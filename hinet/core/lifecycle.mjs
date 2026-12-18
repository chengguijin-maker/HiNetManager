import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { applyPortOffset, generateConfig, getDefaultPaths, loadNetworkFacts, loadRulesFile, parseGenArgs } from './config.mjs';
import {
  cleanupOrphanWinHiNetProcesses, countExtraNonSandboxHinetProcs, countWinDesktopProcesses, execFileAsync, filterOrphanPids,
  findWinHiNetPid, findWinHubPid, inspectFileFreshness, inspectWinBatchAsync, isPidAlive, isWinAdmin,
  killWinProcessTree, listWinHiNetProcesses, probeTcpPort, querySysProxyAsync,
  resolveGsudoPath, resolveRuntimeDir, sleep,
} from './sys.mjs';
import { disableSysProxy, enableSysProxy } from '../sysproxy.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, '..', '..');
export const DEFAULT_HUB_PORT = 19091;

export function getRuntimePaths(sandboxDir = null) {
  const defaults = getDefaultPaths();
  if (sandboxDir) {
    const sb = path.resolve(sandboxDir);
    return {
      isSandbox: true, sandbox: true, sandboxDir: sb, tmpDir: sb, logDir: sb, workDir: sb,
      uiDir: defaults.uiDir, rulesDir: defaults.rulesDir,
      providersDir: path.join(sb, 'providers'), snapshotsDir: path.join(sb, 'snapshots'),
      rulesFile: path.join(sb, 'hinet-rules.yaml'), configFile: path.join(sb, 'runtime-config.yaml'),
      pidFile: path.join(sb, 'HiNetManager.pid'), metaFile: path.join(sb, 'HiNetManager.meta.json'),
      hubPidFile: path.join(sb, 'HiNetHub.pid'), logFile: path.join(sb, 'HiNetManager.log'),
      cnIpFile: defaults.cnIpFile, cnDomainFile: defaults.cnDomainFile,
      geoipMetadbFile: path.join(defaults.appCache, 'geoip.metadb'), geoipDatFile: path.join(defaults.appCache, 'geoip.dat'),
      subCacheFile: defaults.subCacheFile,
    };
  }
  const tmpDir = resolveRuntimeDir('HiNetManager', 'DEV_TMP', 'C:\\dev\\tmp', '/tmp');
  const logDir = resolveRuntimeDir('HiNetManager', 'DEV_LOGS', 'C:\\dev\\logs', '/tmp');
  return {
    isSandbox: false, sandbox: false, sandboxDir: null, tmpDir, logDir, workDir: defaults.appCache,
    uiDir: defaults.uiDir, rulesDir: defaults.rulesDir, providersDir: defaults.providersDir,
    snapshotsDir: path.join(defaults.appCache, 'snapshots'),
    rulesFile: defaults.rulesFile, configFile: path.join(tmpDir, 'runtime-config.yaml'),
    pidFile: path.join(tmpDir, 'HiNetManager.pid'), metaFile: path.join(tmpDir, 'HiNetManager.meta.json'),
    hubPidFile: path.join(tmpDir, 'HiNetHub.pid'), logFile: path.join(logDir, 'HiNetManager.log'),
    cnIpFile: defaults.cnIpFile, cnDomainFile: defaults.cnDomainFile,
    geoipMetadbFile: path.join(defaults.appCache, 'geoip.metadb'), geoipDatFile: path.join(defaults.appCache, 'geoip.dat'),
    subCacheFile: defaults.subCacheFile,
  };
}

export function resolveBinaryPath(explicitBin = null) {
  const candidates = [explicitBin, process.env.HINET_BIN?.trim()].filter(Boolean);
  if (process.platform === 'win32') candidates.push(path.join(REPO_ROOT, 'bin', 'HiNetManager.exe'), path.join(REPO_ROOT, 'bin', 'HiNetManager'));
  else candidates.push(path.join(REPO_ROOT, 'bin', 'HiNetManager'), path.join(REPO_ROOT, 'bin', 'HiNetManager.exe'));
  for (const p of candidates) if (fs.existsSync(p)) return path.resolve(p);
  throw new Error(`未找到 HiNetManager 可执行文件（请先在仓库执行 make hinet-linux / make hinet-windows）：${candidates.join(', ')}`);
}

const probeApi = (ctlAddr, secret, apiPath, method = 'GET', bodyObj = null, timeoutMs = 2000) => {
  const headers = secret ? { Authorization: `Bearer ${secret}` } : {};
  const init = { method, headers, signal: AbortSignal.timeout(timeoutMs) };
  if (bodyObj !== null) { headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(bodyObj); }
  return fetch(`http://${ctlAddr}${apiPath}`, init);
};

async function waitForReady(ctlAddr, secret, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = '';
  while (Date.now() < deadline) {
    try {
      const [ver, ui] = await Promise.all([probeApi(ctlAddr, secret, '/version'), probeApi(ctlAddr, secret, '/ui/')]);
      if (ver.ok && ui.ok) return await ver.json();
      lastErr = `HTTP version=${ver.status}, ui=${ui.status}`;
    } catch (err) { lastErr = err?.message || String(err); }
    await sleep(250);
  }
  throw new Error(`等待 Controller/WebUI 就绪超时 (${timeoutMs}ms): ${lastErr}`);
}

export const readSinglePidFile = (filePath) => {
  if (!filePath || !fs.existsSync(filePath)) return null;
  const pid = Number(fs.readFileSync(filePath, 'utf8').trim());
  return Number.isInteger(pid) && pid > 0 ? { pid, alive: isPidAlive(pid) } : null;
};

export function buildSafePaths(rt, genOpts = {}, extra = []) {
  const defaults = getDefaultPaths();
  return [...new Set([
    rt?.workDir, rt?.tmpDir, rt?.sandboxDir, rt?.providersDir, rt?.rulesDir, rt?.uiDir,
    rt?.configFile ? path.dirname(rt.configFile) : null,
    genOpts?.out ? path.dirname(path.resolve(genOpts.out)) : null,
    defaults.appCache, defaults.providersDir, defaults.rulesDir, defaults.uiDir,
    genOpts?.providersDir, genOpts?.rulesDir, genOpts?.uiDir,
    ...(Array.isArray(extra) ? extra : []),
  ].filter(Boolean))].join(path.delimiter);
}

function runOfflineConfigTest(binPath, workDir, configPath, rt = null, genOpts = {}) {
  const safePaths = buildSafePaths(rt || { workDir }, genOpts, [workDir]);
  const res = spawnSync(binPath, ['-t', '-d', workDir, '-f', configPath], {
    encoding: 'utf8', windowsHide: true, timeout: 30000, env: { ...process.env, SAFE_PATHS: safePaths },
  });
  if (res.status !== 0) throw new Error(`HiNetManager -t 校验失败 (exit=${res.status}):\n${res.stdout || ''}\n${res.stderr || ''}`.trim());
  return (res.stdout || '').trim();
}

export async function runDryRun(genOpts, binPath, rt, { sandbox = true } = {}) {
  const steps = [];
  const step = async (name, fn) => {
    const t0 = Date.now();
    try { const detail = await fn(); steps.push({ name, ok: true, detail, ms: Date.now() - t0 }); return detail; }
    catch (err) { steps.push({ name, ok: false, detail: err?.message || String(err), ms: Date.now() - t0 }); throw err; }
  };

  fs.mkdirSync(rt.tmpDir, { recursive: true });
  fs.mkdirSync(rt.workDir, { recursive: true });
  const stage1Path = path.join(rt.tmpDir, `dryrun-stage1-${process.pid}.yaml`);
  const stage2Path = path.join(rt.tmpDir, `dryrun-stage2-${process.pid}.yaml`);
  let summary = null;
  const sandboxApi = {};
  try {
    await step('stage1_generate_and_test', async () => {
      const gen1 = await generateConfig({ ...genOpts, out: stage1Path });
      summary = gen1.summary;
      runOfflineConfigTest(binPath, rt.workDir, stage1Path, rt, genOpts);
      return `规则=${summary.ruleCount}, 策略=${summary.policyCount}`;
    });
    if (!sandbox) return { ok: true, stage1: 'passed', stage2: 'skipped', summary, steps };

    const sbOffset = Number(genOpts.portOffset) ? Number(genOpts.portOffset) + 1000 : 12000;
    const sbCtl = applyPortOffset(genOpts.portCtl, sbOffset);
    await step('stage2_sandbox_boot_and_probe', async () => {
      await generateConfig({ ...genOpts, portOffset: sbOffset, forceDisableTun: true, out: stage2Path });
      const safePaths = buildSafePaths(rt, genOpts);
      const child = spawn(binPath, ['-d', rt.workDir, '-f', stage2Path], { stdio: 'ignore', windowsHide: true, env: { ...process.env, SAFE_PATHS: safePaths } });
      try {
        await waitForReady(sbCtl, genOpts.secret, 12000);
        for (const ep of ['/version', '/proxies', '/providers/proxies', '/providers/rules']) {
          const r = await probeApi(sbCtl, genOpts.secret, ep);
          sandboxApi[ep] = r.status;
          if (!r.ok) throw new Error(`沙箱探测 ${ep} 失败: HTTP ${r.status}`);
        }
        const provData = await (await probeApi(sbCtl, genOpts.secret, '/providers/proxies')).json();
        const errs = [];
        for (const [id, p] of Object.entries(provData?.providers || {})) {
          if (p.vehicleType !== 'Compatible' && (!Array.isArray(p.proxies) || p.proxies.length === 0)) errs.push(`provider ${id} 节点数为 0`);
        }
        if (errs.length > 0 && summary.providerCount > 0) throw new Error(`沙箱 Provider 节点为空: ${errs.join('; ')}`);
        return `4 端点全通 (${sbCtl})`;
      } finally {
        if (process.platform === 'win32') killWinProcessTree(child.pid, resolveGsudoPath());
        else try { child.kill('SIGTERM'); } catch {}
      }
    });
    return { ok: true, stage1: 'passed', stage2: 'passed', sandboxApi, summary, steps };
  } finally {
    for (const f of [stage1Path, stage2Path]) if (fs.existsSync(f)) try { fs.rmSync(f, { force: true }); } catch {}
  }
}

export function createSnapshot(rt, rulesPath, reason = 'manual', overrideRulesContent = null) {
  fs.mkdirSync(rt.snapshotsDir, { recursive: true });
  const id = new Date().toISOString().replace(/[:.]/g, '-');
  const dir = path.join(rt.snapshotsDir, id);
  fs.mkdirSync(dir, { recursive: true });
  if (overrideRulesContent !== null) fs.writeFileSync(path.join(dir, 'hinet-rules.yaml'), overrideRulesContent, 'utf8');
  else if (fs.existsSync(rulesPath)) fs.copyFileSync(rulesPath, path.join(dir, 'hinet-rules.yaml'));
  if (fs.existsSync(rt.configFile)) fs.copyFileSync(rt.configFile, path.join(dir, 'runtime-config.yaml'));
  const shareTxt = path.join(rt.providersDir, 'share-links.txt');
  if (fs.existsSync(shareTxt)) fs.copyFileSync(shareTxt, path.join(dir, 'share-links.txt'));
  const meta = { id, createdAt: new Date().toISOString(), reason };
  fs.writeFileSync(path.join(dir, 'meta.json'), `${JSON.stringify(meta, null, 2)}\n`, 'utf8');
  const all = listSnapshots(rt);
  for (const old of all.slice(20)) fs.rmSync(path.join(rt.snapshotsDir, old.id), { recursive: true, force: true });
  return meta;
}

export function restoreSnapshotFiles(rt, snapshotId, rulesFile) {
  const list = listSnapshots(rt);
  const targetId = snapshotId || list[0]?.id;
  if (!targetId) throw new Error('没有可用的历史快照');
  const dir = path.join(rt.snapshotsDir, targetId);
  if (!fs.existsSync(dir)) throw new Error(`未找到快照: ${targetId}`);
  const snapRules = path.join(dir, 'hinet-rules.yaml');
  if (fs.existsSync(snapRules)) fs.copyFileSync(snapRules, rulesFile);
  const snapShare = path.join(dir, 'share-links.txt');
  const dstShare = path.join(rt.providersDir, 'share-links.txt');
  if (fs.existsSync(snapShare)) { fs.mkdirSync(path.dirname(dstShare), { recursive: true }); fs.copyFileSync(snapShare, dstShare); }
  else if (fs.existsSync(dstShare)) fs.rmSync(dstShare, { force: true });
  return { restoredId: targetId };
}

export function listSnapshots(rt) {
  if (!fs.existsSync(rt.snapshotsDir)) return [];
  return fs.readdirSync(rt.snapshotsDir, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => {
    const mp = path.join(rt.snapshotsDir, d.name, 'meta.json');
    try { return JSON.parse(fs.readFileSync(mp, 'utf8')); } catch { return { id: d.name, createdAt: null, reason: 'unknown' }; }
  }).sort((a, b) => String(b.id).localeCompare(String(a.id)));
}

function syncSystemProxyForMode(rulesCfg, genOpts, rt) {
  if (rt.sandbox || process.platform !== 'win32') return { skipped: true, reason: rt.sandbox ? 'sandbox' : 'non-windows' };
  const mixedHostPort = `127.0.0.1:${applyPortOffset(genOpts.portMixed, genOpts.portOffset)}`;
  if (rulesCfg.takeover_mode === 'system_proxy') return enableSysProxy(mixedHostPort);
  return disableSysProxy(mixedHostPort);
}

export async function safeApplyAndReload(genOpts, explicitBin = null, reason = 'reload', options = {}) {
  const rt = options.rt || getRuntimePaths();
  const binPath = resolveBinaryPath(explicitBin);
  const rulesFile = genOpts.rulesFile || rt.rulesFile;
  const effectiveCtl = applyPortOffset(genOpts.portCtl, genOpts.portOffset);

  const dryRun = await runDryRun(genOpts, binPath, rt, { sandbox: options.sandbox !== false });
  const steps = [...(dryRun.steps || [])];

  const tSnap = Date.now();
  const snap = createSnapshot(rt, rulesFile, reason, options.previousRulesContent ?? null);
  steps.push({ name: 'snapshot_saved', ok: true, detail: snap.id, ms: Date.now() - tSnap });

  const tGen = Date.now();
  const { summary } = await generateConfig({ ...genOpts, rulesFile, out: rt.configFile });
  steps.push({ name: 'write_runtime_config', ok: true, detail: rt.configFile, ms: Date.now() - tGen });

  const tReload = Date.now();
  const res = await probeApi(effectiveCtl, genOpts.secret, '/configs?force=true', 'PUT', { path: rt.configFile }, 10000);
  if (!res.ok) {
    const body = await res.text();
    steps.push({ name: 'kernel_hot_reload', ok: false, detail: `HTTP ${res.status}`, ms: Date.now() - tReload });
    throw new Error(`Controller PUT /configs?force=true 失败 (HTTP ${res.status}): ${body}`);
  }
  await waitForReady(effectiveCtl, genOpts.secret, 5000);
  steps.push({ name: 'kernel_hot_reload', ok: true, detail: 'PUT /configs?force=true + 5s 自检通过', ms: Date.now() - tReload });

  const sysproxy = syncSystemProxyForMode(loadRulesFile(rulesFile), genOpts, rt);
  const pidState = readSinglePidFile(rt.pidFile);
  return { ok: true, reloaded: true, method: 'rc_api', snapshotId: snap.id, pid: pidState?.pid ?? null, pidUnchanged: Boolean(pidState?.alive), dryRun: { stage1: dryRun.stage1, stage2: dryRun.stage2 }, sysproxy, summary, steps };
}

export function decideKernelStartAction({ apiOk = false, winPid = null, pidFileState = null, platform = process.platform } = {}) {
  const realPid = platform === 'win32' ? (winPid || (pidFileState?.alive ? pidFileState.pid : null)) : (pidFileState?.alive ? pidFileState.pid : null);
  if (apiOk && realPid) return { mode: 'adopt', realPid, stalePid: null };
  if (!apiOk && platform === 'win32' && winPid) return { mode: 'cleanup_stale', realPid: null, stalePid: winPid };
  return { mode: 'fresh_start', realPid: null, stalePid: null };
}

export const getDesktopSpawnOptions = (minimized = false) => ({ detached: true, stdio: 'ignore', windowsHide: Boolean(minimized) });

export function cmdSpawnDetached(specPath) {
  if (!specPath || !fs.existsSync(specPath)) throw new Error(`未找到提权启动描述文件: ${specPath}`);
  let spec = null;
  try {
    spec = JSON.parse(fs.readFileSync(specPath, 'utf8'));
  } finally {
    try { fs.rmSync(specPath, { force: true }); } catch {}
  }
  const args = Array.isArray(spec.args) ? spec.args : ['-d', spec.workDir, '-f', spec.configPath];
  fs.mkdirSync(path.dirname(spec.logFile), { recursive: true });
  const outFd = fs.openSync(spec.logFile, 'a');
  const child = spawn(spec.binPath, args, {
    detached: true,
    stdio: ['ignore', outFd, outFd],
    windowsHide: true,
    env: { ...process.env, ...(spec.safePaths ? { SAFE_PATHS: spec.safePaths } : {}) },
  });
  child.unref();
  fs.closeSync(outFd);
  return { ok: true, pid: child.pid };
}

export function buildElevatedLaunchPsCmd(nodePath, ctlScript, specPath) {
  const q = (s) => `'${String(s).replace(/'/g, "''")}'`;
  return `Start-Process -FilePath ${q(nodePath)} -ArgumentList @(${q(ctlScript)},'__spawn-detached',${q(specPath)}) -Verb RunAs -WindowStyle Hidden`;
}

export function ensureDesktopTrayRunning(rt, hubPort = DEFAULT_HUB_PORT, {
  platform = process.platform,
  desktopExe = process.env.HINET_DESKTOP_BIN?.trim() || path.join(REPO_ROOT, 'bin', 'HiNetDesktop.exe'),
  findDesktopCount = countWinDesktopProcesses,
  spawnFn = spawn,
} = {}) {
  if (rt?.sandbox || platform !== 'win32') return { ok: true, skipped: true, reason: rt?.sandbox ? 'sandbox' : 'non-windows' };
  if (!desktopExe || !fs.existsSync(desktopExe)) return { ok: true, skipped: true, reason: 'missing_desktop_exe' };
  const pidFile = path.join(rt.tmpDir, 'HiNetDesktop.pid');
  const existing = readSinglePidFile(pidFile);
  if (existing?.alive || findDesktopCount() > 0) {
    return { ok: true, started: false, alreadyRunning: true, pid: existing?.alive ? existing.pid : null };
  }
  const hubUrl = `http://127.0.0.1:${hubPort}/`;
  fs.mkdirSync(rt.tmpDir, { recursive: true });
  const c = spawnFn(desktopExe, ['--hub-url', hubUrl, '--minimized'], getDesktopSpawnOptions(true));
  c?.unref?.();
  if (c?.pid) fs.writeFileSync(pidFile, `${c.pid}\n`, 'utf8');
  return { ok: true, started: true, alreadyRunning: false, pid: c?.pid ?? null, hubUrl };
}

async function launchKernel(rt, binPath, configPath, genOpts, hubPort, foreground, noHub) {
  const safePaths = buildSafePaths(rt, genOpts);
  const env = { ...process.env, SAFE_PATHS: safePaths };
  const effectiveCtl = applyPortOffset(genOpts.portCtl, genOpts.portOffset);
  const gsudoPath = resolveGsudoPath();
  const rulesCfg = loadRulesFile(genOpts.rulesFile || rt.rulesFile);
  const needsElevation = !rt.sandbox && !genOpts.forceDisableTun && process.platform === 'win32' && rulesCfg.tun?.enable && !isWinAdmin();

  fs.mkdirSync(rt.logDir, { recursive: true });
  let childPid = null;
  if (needsElevation) {
    fs.mkdirSync(rt.tmpDir, { recursive: true });
    const specPath = path.join(rt.tmpDir, `elevated-launch-${process.pid}.json`);
    fs.writeFileSync(specPath, JSON.stringify({ binPath, workDir: rt.workDir, configPath, logFile: rt.logFile, safePaths }), 'utf8');
    const ctlScript = path.join(REPO_ROOT, 'hinet', 'hinet-ctl.mjs');
    const psCmd = buildElevatedLaunchPsCmd(process.execPath, ctlScript, specPath);
    const er = spawnSync('powershell', ['-NoProfile', '-InputFormat', 'None', '-Command', psCmd], { stdio: 'ignore', windowsHide: true, timeout: 10000 });
    if (er.status !== 0 && fs.existsSync(specPath)) try { fs.rmSync(specPath, { force: true }); } catch {}
    const dl = Date.now() + 12000;
    while (Date.now() < dl && !childPid) { childPid = findWinHiNetPid(Number(String(effectiveCtl).split(':')[1]) || 19090); if (!childPid) await sleep(250); }
    if (fs.existsSync(specPath)) try { fs.rmSync(specPath, { force: true }); } catch {}
  } else {
    const outFd = fs.openSync(rt.logFile, 'a');
    const c = spawn(binPath, ['-d', rt.workDir, '-f', configPath], { detached: !foreground, stdio: ['ignore', outFd, outFd], windowsHide: true, env });
    if (!foreground) c.unref();
    fs.closeSync(outFd);
    childPid = c.pid;
  }

  fs.writeFileSync(rt.pidFile, `${childPid}\n`, 'utf8');
  fs.writeFileSync(rt.metaFile, `${JSON.stringify({ pid: childPid, controller: effectiveCtl, secret: genOpts.secret, mixedPort: applyPortOffset(genOpts.portMixed, genOpts.portOffset), officePort: applyPortOffset(genOpts.portOffice, genOpts.portOffset), configPath, logPath: rt.logFile, sandbox: rt.sandbox, startedAt: new Date().toISOString() }, null, 2)}\n`, 'utf8');
  const verInfo = await waitForReady(effectiveCtl, genOpts.secret, 15000);
  if (!rt.sandbox) cleanupOrphanWinHiNetProcesses([childPid], gsudoPath);
  const sysproxy = syncSystemProxyForMode(rulesCfg, genOpts, rt);

  let hubHandle = null;
  if (!noHub) {
    if (foreground) {
      const { startHubServer } = await import('../hub-server.mjs');
      hubHandle = await startHubServer({ host: '127.0.0.1', port: hubPort, rt, genOpts, ctlAddr: effectiveCtl, secret: genOpts.secret });
    } else {
      const hubScript = path.join(REPO_ROOT, 'hinet', 'hub-server.mjs');
      const hubArgs = [
        hubScript, '--port', String(hubPort), '--ctl', effectiveCtl,
        ...(rt.sandbox ? ['--sandbox'] : []),
        ...(genOpts.rulesFile ? ['--rules', genOpts.rulesFile] : []),
        ...(genOpts.portOffset ? ['--port-offset', String(genOpts.portOffset)] : []),
        ...(genOpts.forceDisableTun ? ['--force-disable-tun'] : []),
        ...(genOpts.secret ? ['--secret', genOpts.secret] : []),
      ];
      const hc = spawn(process.execPath, hubArgs, { detached: true, stdio: 'ignore', windowsHide: true });
      hc.unref();
      fs.writeFileSync(rt.hubPidFile, `${hc.pid}\n`, 'utf8');
      const dl = Date.now() + 8000;
      let hubReady = false;
      while (Date.now() < dl && !hubReady) {
        try { hubReady = (await fetch(`http://127.0.0.1:${hubPort}/api/overview`, { signal: AbortSignal.timeout(1000) })).ok; } catch {}
        if (!hubReady) await sleep(200);
      }
      if (!hubReady) throw new Error(`等待 Hub 控制台就绪超时 (127.0.0.1:${hubPort})`);
    }
    try { ensureDesktopTrayRunning(rt, hubPort); } catch {}
  }
  return { childPid, verInfo, sysproxy, hubHandle };
}

export async function cmdStart(foreground, noHub, explicitBin, passThrough, rt = getRuntimePaths(), hubPort = DEFAULT_HUB_PORT) {
  const genOpts = parseGenArgs(passThrough);
  const targetConfig = genOpts.out || rt.configFile;
  const binPath = resolveBinaryPath(explicitBin);
  const effectiveCtl = applyPortOffset(genOpts.portCtl, genOpts.portOffset);
  const ctlPort = Number(String(effectiveCtl).split(':')[1]) || 19090;

  let apiOk = false;
  try { apiOk = (await probeApi(effectiveCtl, genOpts.secret, '/version')).ok; } catch {}
  const winPid = process.platform === 'win32' ? findWinHiNetPid(ctlPort) : null;
  const decision = decideKernelStartAction({ apiOk, winPid, pidFileState: readSinglePidFile(rt.pidFile), platform: process.platform });

  if (decision.mode === 'adopt') {
    const realPid = decision.realPid;
    fs.mkdirSync(rt.tmpDir, { recursive: true });
    fs.writeFileSync(rt.pidFile, `${realPid}\n`, 'utf8');
    const reloadRes = await safeApplyAndReload(genOpts, explicitBin, 'adopt-reload', { rt, sandbox: !rt.sandbox ? true : false });
    if (!rt.sandbox) cleanupOrphanWinHiNetProcesses([realPid], resolveGsudoPath());
    let hubHandle = null;
    if (foreground && !noHub) {
      const { startHubServer } = await import('../hub-server.mjs');
      hubHandle = await startHubServer({ host: '127.0.0.1', port: hubPort, rt, genOpts, ctlAddr: effectiveCtl, secret: genOpts.secret });
      try { ensureDesktopTrayRunning(rt, hubPort); } catch {}
    }
    const result = { ok: true, action: 'start', adopted: true, pid: realPid, hubUrl: noHub ? null : `http://127.0.0.1:${hubPort}/`, reloaded: reloadRes.reloaded, sysproxy: reloadRes.sysproxy, summary: reloadRes.summary };
    if (foreground) {
      console.log(JSON.stringify(result));
      const shutdown = async () => { if (hubHandle) await hubHandle.close().catch(() => {}); process.exit(0); };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
      while (isPidAlive(realPid)) await sleep(500);
      process.exit(0);
    }
    return result;
  }

  if (decision.mode === 'cleanup_stale') {
    killWinProcessTree(decision.stalePid, resolveGsudoPath());
    await sleep(400);
  }
  const { summary } = await generateConfig({ ...genOpts, out: targetConfig });
  runOfflineConfigTest(binPath, rt.workDir, targetConfig, rt, genOpts);
  const { childPid, verInfo, sysproxy, hubHandle } = await launchKernel(rt, binPath, targetConfig, genOpts, hubPort, foreground, noHub);
  const result = { ok: true, action: 'start', pid: childPid, controller: effectiveCtl, webuiUrl: `http://${effectiveCtl}/ui/`, hubUrl: noHub ? null : `http://127.0.0.1:${hubPort}/`, version: verInfo, sysproxy, summary };
  if (foreground) {
    console.log(JSON.stringify(result));
    const shutdown = async () => { if (hubHandle) await hubHandle.close().catch(() => {}); if (process.platform === 'win32') killWinProcessTree(childPid, resolveGsudoPath()); else try { process.kill(childPid, 'SIGTERM'); } catch {} process.exit(0); };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    while (isPidAlive(childPid)) await sleep(500);
    process.exit(1);
  }
  return result;
}

export async function cmdStop(rt = getRuntimePaths(), passThrough = [], hubPort = DEFAULT_HUB_PORT) {
  const genOpts = parseGenArgs(passThrough);
  const pidState = readSinglePidFile(rt.pidFile);
  let stopped = false;
  if (pidState?.alive) {
    if (process.platform === 'win32') stopped = killWinProcessTree(pidState.pid, resolveGsudoPath());
    else { try { process.kill(pidState.pid, 'SIGTERM'); stopped = true; } catch {} }
  }
  if (fs.existsSync(rt.pidFile)) fs.rmSync(rt.pidFile, { force: true });
  if (!rt.sandbox) {
    cleanupOrphanWinHiNetProcesses([], resolveGsudoPath());
    if (process.platform === 'win32') disableSysProxy(`127.0.0.1:${genOpts.portMixed}`);
  }

  let hubStopped = false;
  const hubPidState = readSinglePidFile(rt.hubPidFile);
  if (hubPidState?.alive && hubPidState.pid !== process.pid) {
    if (process.platform === 'win32') hubStopped = killWinProcessTree(hubPidState.pid, resolveGsudoPath());
    else { try { process.kill(hubPidState.pid, 'SIGTERM'); hubStopped = true; } catch {} }
  }
  if (fs.existsSync(rt.hubPidFile)) fs.rmSync(rt.hubPidFile, { force: true });

  if (!rt.sandbox && process.platform === 'win32') {
    const deadline = Date.now() + 1500;
    let hubPid = findWinHubPid(hubPort);
    while (hubPid && hubPid !== process.pid && Date.now() < deadline) {
      await sleep(200);
      hubPid = findWinHubPid(hubPort);
    }
    if (hubPid && hubPid !== process.pid) {
      hubStopped = killWinProcessTree(hubPid, resolveGsudoPath()) || hubStopped;
      await sleep(300);
    }
  }
  return { ok: true, action: 'stop', stopped, pid: pidState?.pid ?? null, hubStopped };
}

export async function cmdStatus(passThrough = [], overrideCtl = null, rt = getRuntimePaths(), hubPort = DEFAULT_HUB_PORT) {
  const genOpts = parseGenArgs(passThrough);
  const ctlAddr = overrideCtl || genOpts.portCtl;
  const pidState = readSinglePidFile(rt.pidFile);
  let apiReachable = false, webuiReachable = false, version = null;
  try {
    const [verRes, uiRes] = await Promise.all([probeApi(ctlAddr, genOpts.secret, '/version'), probeApi(ctlAddr, genOpts.secret, '/ui/')]);
    apiReachable = verRes.ok; webuiReachable = uiRes.ok;
    if (verRes.ok) version = await verRes.json();
  } catch {}
  return {
    ok: true, action: 'status', running: Boolean(pidState?.alive || apiReachable), pid: pidState?.alive ? pidState.pid : null,
    apiReachable, webuiReachable, version, controller: ctlAddr, webuiUrl: `http://${ctlAddr}/ui/`, hubUrl: `http://127.0.0.1:${hubPort}/`,
    mixedPort: genOpts.portMixed, officePort: genOpts.portOffice, configPath: rt.configFile, logPath: rt.logFile,
  };
}

export async function cmdDoctor(explicitBin = null, passThrough = [], rt = getRuntimePaths(), { portOffset = 0, skipSysProxy = false } = {}) {
  const genOpts = parseGenArgs(passThrough);
  const facts = loadNetworkFacts({ ...genOpts, skipAdapterProbe: true });
  let binPath = null;
  try { binPath = resolveBinaryPath(explicitBin); } catch {}
  const wintunPath = binPath ? path.join(path.dirname(binPath), 'wintun.dll') : null;
  const gsudoPath = resolveGsudoPath();
  const ctlPort = Number(String(applyPortOffset(genOpts.portCtl, portOffset)).split(':')[1]) || 19090;
  const hubPort = DEFAULT_HUB_PORT + portOffset;
  const mixedPort = applyPortOffset(genOpts.portMixed, portOffset);
  const officePort = applyPortOffset(genOpts.portOffice, portOffset);

  const [winBatch, sysproxy, pCtl, pHub, pMixed, pOffice, p10820] = await Promise.all([
    inspectWinBatchAsync({ officeIf: facts.officeIf, publicIf: facts.publicIf }),
    skipSysProxy ? Promise.resolve(null) : querySysProxyAsync(),
    probeTcpPort(ctlPort), probeTcpPort(hubPort), probeTcpPort(mixedPort), probeTcpPort(officePort),
    portOffset === 0 ? probeTcpPort(10820) : Promise.resolve(false),
  ]);

  const rules = {
    'gfw.mrs': inspectFileFreshness(path.join(rt.rulesDir, 'gfw.mrs')),
    'cn-domain.mrs': inspectFileFreshness(rt.cnDomainFile),
    'cn-ip.mrs': inspectFileFreshness(rt.cnIpFile),
    'private-domain.mrs': inspectFileFreshness(path.join(rt.rulesDir, 'private-domain.mrs')),
    'geoip.metadb': inspectFileFreshness(rt.geoipMetadbFile),
    'geoip.dat': inspectFileFreshness(rt.geoipDatFile),
  };
  const issues = [];
  if (!binPath) issues.push('missing_binary');
  if (process.platform === 'win32' && (!wintunPath || !fs.existsSync(wintunPath))) issues.push('missing_wintun_dll');
  if (!pCtl) issues.push(`port_down_${ctlPort}`);
  if (!pMixed) issues.push(`port_down_${mixedPort}`);
  if (!pOffice) issues.push(`port_down_${officePort}`);
  if (winBatch.legacyTasks.length > 0) issues.push(`legacy_tasks:${winBatch.legacyTasks.join(',')}`);
  const extraProcs = rt.sandbox ? 0 : countExtraNonSandboxHinetProcs(winBatch.hinetManagerProcs);
  if (extraProcs > 0) issues.push(`orphan_hinet_processes:${extraProcs}`);

  return {
    ok: issues.length === 0, action: 'doctor', sandbox: rt.sandbox, issues,
    binary: { exists: Boolean(binPath), path: binPath },
    wintun: { exists: Boolean(wintunPath && fs.existsSync(wintunPath)), path: wintunPath },
    gsudo: { available: Boolean(gsudoPath), path: gsudoPath },
    sysproxy, rules, subCache: inspectFileFreshness(rt.subCacheFile),
    ports: { ...(portOffset === 0 ? { 10820: p10820 } : {}), [officePort]: pOffice, [mixedPort]: pMixed, [ctlPort]: pCtl, [hubPort]: pHub },
    adapters: winBatch.adapters, legacyTasks: { residual: winBatch.legacyTasks },
    processCounts: { hinetManager: winBatch.hinetManagerProcs.length, hinetDesktop: winBatch.hinetDesktopCount },
  };
}

export async function cmdUpdateRules(explicitBin = null, passThrough = []) {
  const rt = getRuntimePaths();
  const targets = [
    ['gfw.mrs', path.join(rt.rulesDir, 'gfw.mrs'), 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/gfw.mrs'],
    ['cn-domain.mrs', rt.cnDomainFile, 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs'],
    ['cn-ip.mrs', rt.cnIpFile, 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs'],
    ['private-domain.mrs', path.join(rt.rulesDir, 'private-domain.mrs'), 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs'],
    ['geoip.metadb', path.join(rt.workDir, 'geoip.metadb'), 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.metadb'],
    ['geoip.dat', path.join(rt.workDir, 'geoip.dat'), 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat'],
  ];
  const results = await Promise.all(targets.map(async ([name, dest, url]) => {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    const tmp = `${dest}.tmp-${process.pid}`;
    const r = await execFileAsync('curl', ['-fsSL', '-4', '--max-time', '25', url, '-o', tmp], { timeout: 30000 });
    if (r.ok && fs.existsSync(tmp) && fs.statSync(tmp).size > 0) {
      fs.renameSync(tmp, dest);
      return { name, ok: true, path: dest, size: fs.statSync(dest).size };
    }
    if (fs.existsSync(tmp)) fs.rmSync(tmp, { force: true });
    return { name, ok: false, path: dest, error: r.stderr || `exit=${r.code}` };
  }));
  const allOk = results.every((r) => r.ok);
  const st = await cmdStatus(passThrough);
  const reloadRes = (st.running && allOk) ? await safeApplyAndReload(parseGenArgs(passThrough), explicitBin, 'update-rules') : null;
  return { ok: allOk, action: 'update-rules', results, reloaded: Boolean(reloadRes?.reloaded), pid: reloadRes?.pid ?? st.pid };
}

export async function cmdDevSandbox(action = 'status', explicitBin = null, passThrough = []) {
  const OFFSET = 10000;
  const hubPort = DEFAULT_HUB_PORT + OFFSET;
  const sbCtl = `127.0.0.1:${19090 + OFFSET}`;
  const sandboxDir = path.join(getDefaultPaths().devTmp, 'HiNetManager', 'dev-sandbox');
  const rt = getRuntimePaths(sandboxDir);
  if (action === 'status') {
    const st = await cmdStatus(passThrough, sbCtl, rt, hubPort);
    const corePid = readSinglePidFile(rt.pidFile);
    const hubPid = readSinglePidFile(rt.hubPidFile);
    return { ok: true, action: 'dev-sandbox:status', sandboxDir, running: Boolean(corePid?.alive || st.apiReachable), pid: corePid?.alive ? corePid.pid : null, hubRunning: Boolean(hubPid?.alive), hubPid: hubPid?.alive ? hubPid.pid : null, controller: sbCtl, hubUrl: `http://127.0.0.1:${hubPort}/` };
  }
  if (action === 'stop') {
    const hubPid = readSinglePidFile(rt.hubPidFile);
    if (hubPid?.alive) killWinProcessTree(hubPid.pid, resolveGsudoPath());
    if (fs.existsSync(rt.hubPidFile)) fs.rmSync(rt.hubPidFile, { force: true });
    const core = await cmdStop(rt, passThrough);
    return { ok: true, action: 'dev-sandbox:stop', sandboxDir, core };
  }
  const defaults = getDefaultPaths();
  fs.mkdirSync(rt.sandboxDir, { recursive: true });
  fs.mkdirSync(rt.providersDir, { recursive: true });
  fs.copyFileSync(defaults.rulesFile, rt.rulesFile);
  for (const g of ['geoip.metadb', 'geoip.dat']) {
    const src = path.join(defaults.appCache, g);
    const dst = path.join(rt.workDir, g);
    if (fs.existsSync(src) && !fs.existsSync(dst)) fs.copyFileSync(src, dst);
  }
  return cmdStart(false, false, explicitBin, [...passThrough, '--rules', rt.rulesFile, '--providers-dir', rt.providersDir, '--port-offset', String(OFFSET), '--force-disable-tun'], rt, hubPort);
}

export async function cmdDesktop(passThrough = []) {
  let minimized = false, sandbox = false, stop = false, statusOnly = false, hubUrl = '';
  for (let i = 0; i < passThrough.length; i += 1) {
    const a = passThrough[i];
    if (a === '--minimized') minimized = true;
    else if (a === '--sandbox') sandbox = true;
    else if (a === '--stop') stop = true;
    else if (a === '--status') statusOnly = true;
    else if (a === '--hub-url' && i + 1 < passThrough.length) hubUrl = passThrough[++i];
  }
  const rt = sandbox ? getRuntimePaths(path.join(getDefaultPaths().devTmp, 'HiNetManager', 'dev-sandbox')) : getRuntimePaths();
  const effectiveHubUrl = hubUrl || (sandbox ? 'http://127.0.0.1:29091/' : `http://127.0.0.1:${DEFAULT_HUB_PORT}/`);
  const pidFile = path.join(rt.tmpDir, 'HiNetDesktop.pid');
  const desktopExe = process.env.HINET_DESKTOP_BIN?.trim() || path.join(REPO_ROOT, 'bin', 'HiNetDesktop.exe');
  if (statusOnly) {
    const st = readSinglePidFile(pidFile);
    return { ok: true, action: 'desktop:status', sandbox, running: Boolean(st?.alive), pid: st?.alive ? st.pid : null, hubUrl: effectiveHubUrl, desktopExe };
  }
  if (stop) {
    const st = readSinglePidFile(pidFile);
    let stopped = false;
    if (st?.alive) { if (process.platform === 'win32') stopped = killWinProcessTree(st.pid, resolveGsudoPath()); else try { process.kill(st.pid, 'SIGTERM'); stopped = true; } catch {} }
    if (fs.existsSync(pidFile)) fs.rmSync(pidFile, { force: true });
    return { ok: true, action: 'desktop:stop', sandbox, stopped, pid: st?.pid ?? null };
  }
  if (!fs.existsSync(desktopExe)) throw new Error(`未找到 HiNetDesktop.exe: ${desktopExe}`);
  fs.mkdirSync(rt.tmpDir, { recursive: true });
  const existing = readSinglePidFile(pidFile);
  const c = spawn(desktopExe, ['--hub-url', effectiveHubUrl, ...(minimized ? ['--minimized'] : [])], getDesktopSpawnOptions(minimized));
  c.unref();
  if (!existing?.alive) fs.writeFileSync(pidFile, `${c.pid}\n`, 'utf8');
  return { ok: true, action: 'desktop:start', sandbox, pid: c.pid, hubUrl: effectiveHubUrl, minimized, desktopExe };
}

export { filterOrphanPids, countExtraNonSandboxHinetProcs, listWinHiNetProcesses, cleanupOrphanWinHiNetProcesses };
