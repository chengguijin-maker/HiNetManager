import { AsyncLocalStorage } from 'node:async_hooks';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import {
  applyPortOffset, generateConfig, getDefaultPaths, loadNetworkFacts,
  loadRulesFile, parseGenArgs, resolveRulesFile, VALID_ENGINES,
} from './config.mjs';
import {
  atomicWriteFileSync, cleanupOrphanWinHiNetProcesses, countExtraNonSandboxHinetProcs,
  countWinDesktopProcesses, execFileAsync, filterOrphanPids, findWinHiNetPid, findWinHubPid,
  inspectFileFreshness, inspectWinBatchAsync, isPidAlive, isWinAdmin, killWinProcessTree,
  listWinHiNetProcesses, probeTcpPort, querySysProxyAsync, resolveGsudoPath,
  resolveRuntimeDir, sleep, stopPidGracefully,
} from './sys.mjs';
import { disableSysProxy, enableSysProxy } from '../sysproxy.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, '..', '..');
export const DEFAULT_HUB_PORT = 19091;

const configLockStorage = new AsyncLocalStorage();

export function getRuntimePaths(sandboxDir = null, { dataDir = null } = {}) {
  const defaults = getDefaultPaths(dataDir);
  if (sandboxDir) {
    const sb = path.resolve(sandboxDir);
    return {
      isSandbox: true, sandbox: true, sandboxDir: sb, appHome: defaults.appHome, dataDir: defaults.dataDir,
      tmpDir: sb, logDir: sb, workDir: sb,
      uiDir: defaults.uiDir, rulesDir: defaults.rulesDir,
      providersDir: path.join(sb, 'providers'), snapshotsDir: path.join(sb, 'snapshots'),
      lastKnownGoodDir: path.join(sb, 'last-known-good'),
      rulesFile: path.join(sb, 'hinet-rules.yaml'), configFile: path.join(sb, 'runtime-config.yaml'),
      pidFile: path.join(sb, 'HiNetManager.pid'), metaFile: path.join(sb, 'HiNetManager.meta.json'),
      hubPidFile: path.join(sb, 'HiNetHub.pid'), logFile: path.join(sb, 'HiNetManager.log'),
      cnIpFile: defaults.cnIpFile, cnDomainFile: defaults.cnDomainFile,
      geoipMetadbFile: path.join(defaults.dataDir, 'geoip.metadb'), geoipDatFile: path.join(defaults.dataDir, 'geoip.dat'),
      subCacheFile: defaults.subCacheFile,
    };
  }
  const tmpDir = defaults.runtimeDir;
  const logDir = defaults.logsDir;
  return {
    isSandbox: false, sandbox: false, sandboxDir: null, appHome: defaults.appHome, dataDir: defaults.dataDir,
    tmpDir, logDir, workDir: defaults.dataDir,
    uiDir: defaults.uiDir, rulesDir: defaults.rulesDir, providersDir: defaults.providersDir,
    snapshotsDir: path.join(defaults.dataDir, 'snapshots'),
    lastKnownGoodDir: path.join(defaults.dataDir, 'last-known-good'),
    rulesFile: defaults.rulesFile, configFile: path.join(tmpDir, 'runtime-config.yaml'),
    pidFile: path.join(tmpDir, 'HiNetManager.pid'), metaFile: path.join(tmpDir, 'HiNetManager.meta.json'),
    hubPidFile: path.join(tmpDir, 'HiNetHub.pid'), logFile: path.join(logDir, 'HiNetManager.log'),
    cnIpFile: defaults.cnIpFile, cnDomainFile: defaults.cnDomainFile,
    geoipMetadbFile: path.join(defaults.dataDir, 'geoip.metadb'), geoipDatFile: path.join(defaults.dataDir, 'geoip.dat'),
    subCacheFile: defaults.subCacheFile,
  };
}

export function detectEngine(explicitEngine = null, binPath = null) {
  const norm = String(explicitEngine || '').trim().toLowerCase();
  if (norm === 'concord' || norm === 'mihomo') return norm;
  if (binPath) {
    const base = path.basename(String(binPath)).toLowerCase();
    if (base === 'concord' || base === 'concord.exe' || base.startsWith('concord-')) return 'concord';
  }
  return 'mihomo';
}

export function buildKernelTestArgs(engine, workDir, configPath) {
  // 实测官方 concord v0.1.1+3：-t 仅接受 -c <file>，严禁传 -d 或 -f
  if (engine === 'concord') return ['-t', '-c', configPath];
  return ['-t', '-d', workDir, '-f', configPath];
}

export function buildKernelRunArgs(engine, workDir, configPath) {
  if (engine === 'concord') return ['run', '-d', workDir, '-c', configPath];
  return ['-d', workDir, '-f', configPath];
}

function buildReloadPayload(configPath, engine = 'mihomo') {
  if (engine === 'concord') {
    try {
      return { payload: fs.readFileSync(configPath, 'utf8') };
    } catch {
      return { path: configPath };
    }
  }
  return { path: configPath };
}

function resolveRulesEngineSafe(rulesFile) {
  try {
    if (!rulesFile) return 'mihomo';
    return loadRulesFile(rulesFile).engine || 'mihomo';
  } catch {
    return 'mihomo';
  }
}

const binEngineCache = new Map();

export function probeBinaryEngine(binPath) {
  if (!binPath) return null;
  const resolved = path.resolve(String(binPath));
  const base = path.basename(resolved).toLowerCase();
  if (base === 'concord' || base === 'concord.exe' || base.startsWith('concord-')) return 'concord';
  if (base === 'mihomo' || base === 'mihomo.exe' || base.startsWith('mihomo-')) return 'mihomo';
  if (!fs.existsSync(resolved)) return null;

  const sidecar = `${resolved}.engine`;
  if (fs.existsSync(sidecar)) {
    try {
      const tag = fs.readFileSync(sidecar, 'utf8').trim().toLowerCase();
      if (tag === 'concord' || tag === 'mihomo') return tag;
    } catch {}
  }

  let cacheKey = resolved;
  try {
    const st = fs.statSync(resolved);
    cacheKey = `${resolved}:${st.size}:${Math.trunc(st.mtimeMs)}`;
  } catch {}
  if (binEngineCache.has(cacheKey)) return binEngineCache.get(cacheKey);

  let detected = 'mihomo';
  const canExecHere = process.platform === 'win32' || !base.endsWith('.exe');
  if (canExecHere) {
    try {
      const r = spawnSync(resolved, ['--version'], { encoding: 'utf8', windowsHide: true, timeout: 1500 });
      const out = `${r.stdout || ''}\n${r.stderr || ''}`.trim();
      if (/mihomo/i.test(out)) detected = 'mihomo';
      else if (/^\d+\.\d+\.\d+/m.test(out) || /session token:\s*missing/i.test(out)) detected = 'concord';
    } catch {}
  }
  binEngineCache.set(cacheKey, detected);
  return detected;
}

export function resolveBinaryPath(explicitBin = null, engine = 'mihomo', { binDir = path.join(REPO_ROOT, 'bin'), platform = process.platform } = {}) {
  const eng = detectEngine(engine, explicitBin);
  if (explicitBin) {
    const resolved = path.resolve(explicitBin);
    if (fs.existsSync(resolved)) return resolved;
  }
  const primaryWin = path.join(binDir, 'HiNetManager.exe');
  const primaryLinux = path.join(binDir, 'HiNetManager');

  if (eng === 'concord') {
    const envBin = process.env.HINET_CONCORD_BIN?.trim();
    if (envBin && fs.existsSync(envBin)) return path.resolve(envBin);
    // 支持将 Concord 官方二进制直接命名为 HiNetManager(.exe) 作为主进程（配合 .engine 标记或 --version 自动识别）
    const primaryOrder = platform === 'win32' ? [primaryWin, primaryLinux] : [primaryLinux, primaryWin];
    for (const p of primaryOrder) {
      if (fs.existsSync(p) && probeBinaryEngine(p) === 'concord') return path.resolve(p);
    }
    const candidates = platform === 'win32'
      ? [path.join(binDir, 'concord.exe'), path.join(binDir, 'concord')]
      : [
          path.join(binDir, 'concord'),
          path.join(REPO_ROOT, 'data', 'tmp', 'concord-wsl-test', 'concord'),
          path.join(binDir, 'concord.exe'),
        ];
    for (const p of candidates) if (fs.existsSync(p)) return path.resolve(p);
    throw new Error(`未找到 concord 可执行文件（请放置于 bin/HiNetManager(.exe)（含 .engine=concord）或 bin/concord(.exe)）：${candidates.join(', ')}`);
  }

  const envBin = process.env.HINET_BIN?.trim();
  if (envBin && fs.existsSync(envBin)) return path.resolve(envBin);
  const mihomoNamed = platform === 'win32'
    ? [path.join(binDir, 'mihomo.exe'), path.join(binDir, 'mihomo')]
    : [path.join(binDir, 'mihomo'), path.join(binDir, 'mihomo.exe')];
  for (const p of mihomoNamed) if (fs.existsSync(p)) return path.resolve(p);
  const primaryOrder = platform === 'win32' ? [primaryWin, primaryLinux] : [primaryLinux, primaryWin];
  for (const p of primaryOrder) {
    if (fs.existsSync(p) && probeBinaryEngine(p) === 'mihomo') return path.resolve(p);
  }
  throw new Error(`未找到 Mihomo 可执行文件（请放置于 bin/mihomo(.exe) 或 bin/HiNetManager(.exe)）`);
}

const probeApi = (ctlAddr, secret, apiPath, method = 'GET', bodyObj = null, timeoutMs = 2000) => {
  const headers = secret ? { Authorization: `Bearer ${secret}` } : {};
  const init = { method, headers, signal: AbortSignal.timeout(timeoutMs) };
  if (bodyObj !== null) { headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(bodyObj); }
  return fetch(`http://${ctlAddr}${apiPath}`, init);
};

async function waitForReady(ctlAddr, secret, timeoutMs = 15000, { checkUi = false, probeApiFn = probeApi, sleepFn = sleep } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = '';
  while (Date.now() < deadline) {
    try {
      const ver = await probeApiFn(ctlAddr, secret, '/version');
      if (ver.ok) {
        if (!checkUi) return await ver.json();
        const ui = await probeApiFn(ctlAddr, secret, '/ui/');
        if (ui.ok) return await ver.json();
        lastErr = `HTTP version=${ver.status}, ui=${ui.status}`;
      } else {
        lastErr = `HTTP version=${ver.status}`;
      }
    } catch (err) { lastErr = err?.message || String(err); }
    await sleepFn(250);
  }
  throw new Error(`等待 Controller/WebUI 就绪超时 (${timeoutMs}ms): ${lastErr}`);
}

export const readSinglePidFile = (filePath) => {
  if (!filePath || !fs.existsSync(filePath)) return null;
  const pid = Number(fs.readFileSync(filePath, 'utf8').trim());
  return Number.isInteger(pid) && pid > 0 ? { pid, alive: isPidAlive(pid) } : null;
};

function normalizePathForCompare(p) {
  if (!p) return '';
  const resolved = path.resolve(String(p));
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

export function isSafePathsMismatchError(status, body = '') {
  const text = String(body || '');
  return Number(status) === 400 && /safe[_\s-]?paths|path is not safe|not in safe|not allowed/i.test(text);
}

export function inspectKernelPathMismatch(rt, runningPid = null) {
  if (!rt?.metaFile) return { mismatch: false, reason: null, meta: null };
  if (!fs.existsSync(rt.metaFile)) {
    return {
      mismatch: true,
      reason: 'missing_meta_file',
      expectedConfigPath: rt.configFile || null,
      actualConfigPath: null,
      expectedPid: runningPid || null,
      metaPid: null,
      meta: null,
    };
  }
  let meta = null;
  try { meta = JSON.parse(fs.readFileSync(rt.metaFile, 'utf8')); } catch {}
  if (!meta || typeof meta !== 'object') {
    return {
      mismatch: true,
      reason: 'invalid_meta_file',
      expectedConfigPath: rt.configFile || null,
      actualConfigPath: null,
      expectedPid: runningPid || null,
      metaPid: null,
      meta: null,
    };
  }
  const metaPid = Number(meta.pid);
  if (runningPid && Number.isInteger(metaPid) && metaPid > 0 && metaPid !== Number(runningPid)) {
    return {
      mismatch: true,
      reason: 'pid_mismatch',
      expectedConfigPath: rt.configFile || null,
      actualConfigPath: meta.configPath || null,
      expectedPid: Number(runningPid),
      metaPid,
      meta,
    };
  }
  if (rt.configFile && meta.configPath && normalizePathForCompare(meta.configPath) !== normalizePathForCompare(rt.configFile)) {
    return {
      mismatch: true,
      reason: 'config_path_mismatch',
      expectedConfigPath: rt.configFile,
      actualConfigPath: meta.configPath,
      expectedPid: runningPid || null,
      metaPid: Number.isInteger(metaPid) ? metaPid : null,
      meta,
    };
  }
  return {
    mismatch: false,
    reason: null,
    expectedConfigPath: rt.configFile || null,
    actualConfigPath: meta.configPath || null,
    expectedPid: runningPid || null,
    metaPid: Number.isInteger(metaPid) ? metaPid : null,
    meta,
  };
}

export function buildSafePaths(rt, genOpts = {}, extra = []) {
  const defaults = getDefaultPaths(rt?.dataDir || genOpts?.dataDir || null);
  return [...new Set([
    rt?.dataDir, rt?.workDir, rt?.tmpDir, rt?.sandboxDir, rt?.providersDir, rt?.rulesDir, rt?.uiDir,
    rt?.lastKnownGoodDir, rt?.snapshotsDir,
    rt?.configFile ? path.dirname(rt.configFile) : null,
    genOpts?.out ? path.dirname(path.resolve(genOpts.out)) : null,
    defaults.dataDir, defaults.providersDir, defaults.rulesDir, defaults.uiDir,
    genOpts?.dataDir, genOpts?.providersDir, genOpts?.rulesDir, genOpts?.uiDir,
    ...(Array.isArray(extra) ? extra : []),
  ].filter(Boolean))].join(path.delimiter);
}

function readLockInfoSafe(lockPath) {
  try {
    const raw = fs.readFileSync(lockPath, 'utf8');
    const st = fs.statSync(lockPath);
    let parsed = null;
    try { parsed = JSON.parse(raw); } catch {}
    return { exists: true, raw, parsed, mtimeMs: st.mtimeMs };
  } catch (err) {
    if (err?.code === 'ENOENT') return { exists: false, raw: '', parsed: null, mtimeMs: 0 };
    return { exists: true, raw: '', parsed: null, mtimeMs: 0 };
  }
}

export async function withConfigLock(rt, fn, opts = {}) {
  const lockDir = rt?.tmpDir || rt?.sandboxDir || rt?.workDir || os.tmpdir();
  const lockPath = path.resolve(lockDir, 'config.lock');
  const held = configLockStorage.getStore();
  if (held && held.has(lockPath)) {
    return await fn();
  }

  const timeoutMs = Number.isFinite(opts.timeoutMs) ? Number(opts.timeoutMs) : 15000;
  const staleMs = Number.isFinite(opts.staleMs) ? Number(opts.staleMs) : 60000;
  const retryIntervalMs = Number.isFinite(opts.retryIntervalMs) ? Number(opts.retryIntervalMs) : 100;
  const reason = String(opts.reason || 'config-op');
  const isPidAliveFn = opts.isPidAliveFn || isPidAlive;
  const sleepFn = opts.sleepFn || sleep;

  fs.mkdirSync(lockDir, { recursive: true });
  const token = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
  const payload = JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString(), reason, token }, null, 2);
  const deadline = Date.now() + timeoutMs;

  let acquired = false;
  let lastHolder = null;

  while (!acquired) {
    try {
      const fd = fs.openSync(lockPath, 'wx');
      try {
        fs.writeFileSync(fd, `${payload}\n`, 'utf8');
      } finally {
        fs.closeSync(fd);
      }
      acquired = true;
      break;
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
    }

    const info = readLockInfoSafe(lockPath);
    if (!info.exists) continue;

    lastHolder = info.parsed || null;
    const now = Date.now();
    let isStale = false;
    if (info.parsed && Number.isInteger(Number(info.parsed.pid))) {
      const holderPid = Number(info.parsed.pid);
      if (!isPidAliveFn(holderPid)) {
        isStale = true;
      } else {
        // 仅当持有者进程已失去心跳（文件 mtime 超过 staleMs，且非刚创建）才判定为卡死僵锁；
        // 正常持锁方会定时刷新 mtime，绝不会被活跃并发操作误抢。
        const lastBeatMs = info.mtimeMs || (info.parsed.startedAt ? Date.parse(info.parsed.startedAt) : NaN);
        if (Number.isFinite(lastBeatMs) && (now - lastBeatMs) > staleMs) {
          isStale = true;
        }
      }
    } else if (info.mtimeMs > 0 && (now - info.mtimeMs) > Math.min(staleMs, 5000)) {
      isStale = true;
    }

    if (isStale) {
      const verify = readLockInfoSafe(lockPath);
      if (verify.exists && verify.raw === info.raw && verify.mtimeMs === info.mtimeMs) {
        try { fs.rmSync(lockPath, { force: true }); } catch {}
      }
      continue;
    }

    if (Date.now() >= deadline) {
      const holderDesc = lastHolder ? `pid=${lastHolder.pid}, reason=${lastHolder.reason || 'unknown'}, startedAt=${lastHolder.startedAt || 'unknown'}` : 'unknown';
      const err = new Error(`获取配置写锁超时 (${timeoutMs}ms): ${lockPath} (${holderDesc})`);
      err.code = 'CONFIG_LOCK_TIMEOUT';
      err.lockPath = lockPath;
      err.holder = lastHolder;
      throw err;
    }
    await sleepFn(retryIntervalMs);
  }

  const heartbeatMs = Math.max(10, Math.min(Math.floor(staleMs / 3), 5000));
  const heartbeatTimer = setInterval(() => {
    try {
      const cur = readLockInfoSafe(lockPath);
      if (cur.exists && cur.parsed?.token === token) {
        const nowDate = new Date();
        fs.utimesSync(lockPath, nowDate, nowDate);
      }
    } catch {}
  }, heartbeatMs);
  heartbeatTimer.unref?.();

  const nextHeld = new Set(held || []);
  nextHeld.add(lockPath);
  try {
    return await configLockStorage.run(nextHeld, fn);
  } finally {
    clearInterval(heartbeatTimer);
    try {
      const cur = readLockInfoSafe(lockPath);
      if (cur.exists && cur.parsed?.token === token) {
        fs.rmSync(lockPath, { force: true });
      }
    } catch {}
  }
}

export async function probeKernelControlWithRetry({
  ctlAddr,
  secret = '',
  retries = 3,
  intervalMs = 1000,
  probeApiFn = probeApi,
  sleepFn = sleep,
} = {}) {
  const maxAttempts = Math.max(1, Number(retries) || 1);
  let lastError = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      const res = await probeApiFn(ctlAddr, secret, '/version', 'GET', null, 2000);
      if (res?.ok) return { ok: true, attempts: attempt, lastError: null };
      lastError = `HTTP ${res?.status ?? 'unknown'}`;
    } catch (err) {
      lastError = err?.message || String(err);
    }
    if (attempt < maxAttempts && intervalMs > 0) await sleepFn(intervalMs);
  }
  return { ok: false, attempts: maxAttempts, lastError };
}

export async function verifyKernelPostApply({
  ctlAddr,
  secret = '',
  mixedPort = null,
  officePort = null,
  expectTun = false,
  rt = null,
  timeoutMs = 5000,
  retryIntervalMs = 200,
  probeApiFn = probeApi,
  probeTcpPortFn = probeTcpPort,
  sleepFn = sleep,
} = {}) {
  const deadline = Date.now() + Math.max(0, Number(timeoutMs) || 0);
  let lastFailures = [];

  while (true) {
    const failures = [];
    let version = null;
    let configsData = null;

    const [verOut, cfgOut, mixedUp, officeUp] = await Promise.all([
      Promise.resolve().then(() => probeApiFn(ctlAddr, secret, '/version', 'GET', null, 2000)).catch((e) => ({ _err: e })),
      Promise.resolve().then(() => probeApiFn(ctlAddr, secret, '/configs', 'GET', null, 2000)).catch((e) => ({ _err: e })),
      mixedPort ? Promise.resolve().then(() => probeTcpPortFn(mixedPort)).catch(() => false) : Promise.resolve(true),
      officePort ? Promise.resolve().then(() => probeTcpPortFn(officePort)).catch(() => false) : Promise.resolve(true),
    ]);

    if (verOut?._err) failures.push(`/version 不可达: ${verOut._err?.message || verOut._err}`);
    else if (!verOut?.ok) failures.push(`/version 返回 HTTP ${verOut?.status ?? 'unknown'}`);
    else {
      try { version = await verOut.json(); } catch { version = {}; }
    }

    if (cfgOut?._err) failures.push(`/configs 不可达: ${cfgOut._err?.message || cfgOut._err}`);
    else if (!cfgOut?.ok) failures.push(`/configs 返回 HTTP ${cfgOut?.status ?? 'unknown'}`);
    else {
      try { configsData = await cfgOut.json(); } catch { failures.push('/configs 返回非法 JSON'); }
    }

    if (mixedPort && !mixedUp) failures.push(`mixedPort(${mixedPort}) TCP 不可连`);
    if (officePort && !officeUp) failures.push(`officePort(${officePort}) TCP 不可连`);
    if (expectTun !== null && expectTun !== undefined && configsData) {
      const actualTun = Boolean(configsData?.tun?.enable);
      if (actualTun !== Boolean(expectTun)) {
        failures.push(`预期 TUN ${expectTun ? '开启' : '关闭'} 但内核返回 tun.enable=${String(configsData?.tun?.enable)}`);
      }
    }

    if (failures.length === 0) {
      return {
        ok: true,
        sandbox: Boolean(rt?.sandbox),
        version,
        tunEnabled: Boolean(configsData?.tun?.enable),
        ports: {
          ...(mixedPort ? { [mixedPort]: true } : {}),
          ...(officePort ? { [officePort]: true } : {}),
        },
      };
    }

    lastFailures = failures;
    if (Date.now() >= deadline) break;
    await sleepFn(retryIntervalMs);
  }

  const err = new Error(`上线后本机确定性校验失败: ${lastFailures.join('; ')}`);
  err.code = 'POST_APPLY_VERIFY_FAILED';
  err.failures = lastFailures;
  throw err;
}

export function saveLastKnownGood(rt, { configFile = null, rulesFile = null, reason = 'verified', takeoverMode = null } = {}) {
  const lkgDir = rt?.lastKnownGoodDir;
  if (!lkgDir) return { saved: false, dir: null, meta: null };
  fs.mkdirSync(lkgDir, { recursive: true });

  const srcConfig = configFile || rt.configFile;
  const srcRules = resolveRulesFile(rulesFile || rt.rulesFile);

  if (srcConfig && fs.existsSync(srcConfig)) {
    atomicWriteFileSync(path.join(lkgDir, 'runtime-config.yaml'), fs.readFileSync(srcConfig));
  }
  if (srcRules && fs.existsSync(srcRules)) {
    atomicWriteFileSync(path.join(lkgDir, 'hinet-rules.yaml'), fs.readFileSync(srcRules));
  }
  const srcShare = rt?.providersDir ? path.join(rt.providersDir, 'share-links.txt') : null;
  const dstShare = path.join(lkgDir, 'share-links.txt');
  if (srcShare && fs.existsSync(srcShare)) {
    atomicWriteFileSync(dstShare, fs.readFileSync(srcShare));
  } else if (fs.existsSync(dstShare)) {
    try { fs.rmSync(dstShare, { force: true }); } catch {}
  }

  let resolvedTakeoverMode = takeoverMode;
  if (!resolvedTakeoverMode && srcRules && fs.existsSync(srcRules)) {
    try { resolvedTakeoverMode = loadRulesFile(srcRules).takeover_mode; } catch {}
  }

  const meta = {
    savedAt: new Date().toISOString(),
    reason,
    takeover_mode: resolvedTakeoverMode || null,
  };
  atomicWriteFileSync(path.join(lkgDir, 'meta.json'), `${JSON.stringify(meta, null, 2)}\n`);
  return { saved: true, dir: lkgDir, meta };
}

export function rotateLogIfNeeded(filePath, { maxBytes = 5 * 1024 * 1024, keep = 3, fsImpl = fs } = {}) {
  try {
    if (!filePath || !fsImpl.existsSync(filePath)) return false;
    const size = fsImpl.statSync(filePath).size;
    if (!Number.isFinite(size) || size < maxBytes) return false;
    for (let i = keep; i >= 1; i -= 1) {
      const src = i === 1 ? filePath : `${filePath}.${i - 1}`;
      const dst = `${filePath}.${i}`;
      if (!fsImpl.existsSync(src)) continue;
      if (fsImpl.existsSync(dst)) fsImpl.rmSync(dst, { force: true });
      fsImpl.renameSync(src, dst);
    }
    return true;
  } catch { return false; }
}

function parseConcordTestJson(stdout = '') {
  const trimmed = String(stdout || '').trim();
  if (!trimmed) return null;
  try { return JSON.parse(trimmed); } catch {}
  const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    if (lines[i].startsWith('{') && lines[i].endsWith('}')) {
      try { return JSON.parse(lines[i]); } catch {}
    }
  }
  return null;
}

function runOfflineConfigTest(binPath, workDir, configPath, rt = null, genOpts = {}, engine = null) {
  const eng = detectEngine(engine, binPath);
  const args = buildKernelTestArgs(eng, workDir, configPath);
  const safePaths = buildSafePaths(rt || { workDir }, genOpts, [workDir]);
  return new Promise((resolve, reject) => {
    let stdout = '', stderr = '', settled = false, timer = null;
    const finish = (err, code) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (err) return reject(err);
      if (eng === 'concord') {
        const parsed = parseConcordTestJson(stdout);
        if (code !== 0) {
          const detail = parsed?.error ? String(parsed.error) : `${stdout}\n${stderr}`.trim();
          return reject(new Error(`Concord -t 校验失败 (exit=${code}): ${detail}`));
        }
        const warnings = Array.isArray(parsed?.warnings) ? parsed.warnings : [];
        return resolve({ engine: 'concord', stdout: stdout.trim(), warnings });
      }
      if (code !== 0) return reject(new Error(`HiNetManager -t 校验失败 (exit=${code}):\n${stdout}\n${stderr}`.trim()));
      resolve({ engine: 'mihomo', stdout: stdout.trim(), warnings: [] });
    };
    const child = spawn(binPath, args, {
      cwd: workDir,
      windowsHide: true,
      env: { ...process.env, ...(eng === 'mihomo' ? { SAFE_PATHS: safePaths } : {}) },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
    child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
    child.on('error', (err) => finish(err));
    child.on('close', (code) => finish(null, code));
    timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      finish(new Error(`${eng === 'concord' ? 'Concord' : 'HiNetManager'} -t 校验超时 (30000ms)`));
    }, 30000);
  });
}

export async function runDryRun(genOpts, binPath, rt, { sandbox = true } = {}) {
  const steps = [];
  const step = async (name, fn) => {
    const t0 = Date.now();
    try { const detail = await fn(); steps.push({ name, ok: true, detail, ms: Date.now() - t0 }); return detail; }
    catch (err) { steps.push({ name, ok: false, detail: err?.message || String(err), ms: Date.now() - t0 }); throw err; }
  };

  fs.mkdirSync(rt.tmpDir, { recursive: true });
  const runNonce = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
  // 每次预检使用完全独立的工作根：配置、providers、rules、geo、cache 均不触碰正式 data 目录
  const dryWorkDir = path.join(rt.tmpDir, `dryrun-work-${runNonce}`);
  const dryRulesDir = path.join(dryWorkDir, 'rules');
  const dryProvidersDir = path.join(dryWorkDir, 'providers');
  fs.mkdirSync(dryRulesDir, { recursive: true });
  fs.mkdirSync(dryProvidersDir, { recursive: true });
  const stage1Path = path.join(dryWorkDir, 'stage1.yaml');
  const stage2Path = path.join(dryWorkDir, 'stage2.yaml');
  const liveProvidersDir = genOpts.providersDir || rt.providersDir;
  if (liveProvidersDir && fs.existsSync(liveProvidersDir)) {
    try {
      for (const ent of fs.readdirSync(liveProvidersDir, { withFileTypes: true })) {
        if (ent.isFile()) {
          fs.copyFileSync(path.join(liveProvidersDir, ent.name), path.join(dryProvidersDir, ent.name));
        }
      }
    } catch {}
  }
  const legacyCacheDir = path.join(process.env.DEV_CACHE?.trim() || path.join(os.homedir(), '.cache'), 'HiNetManager');
  const ruleSeedDirs = [genOpts.rulesDir, rt.rulesDir, path.join(legacyCacheDir, 'rules')].filter(Boolean);
  for (const dir of ruleSeedDirs) {
    if (!fs.existsSync(dir)) continue;
    try {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        if (!ent.isFile()) continue;
        const dst = path.join(dryRulesDir, ent.name);
        if (!fs.existsSync(dst)) fs.copyFileSync(path.join(dir, ent.name), dst);
      }
    } catch {}
  }
  const geoSeedBases = [rt.workDir, rt.dataDir, legacyCacheDir].filter(Boolean);
  for (const geoName of ['geoip.metadb', 'geoip.dat']) {
    const dst = path.join(dryWorkDir, geoName);
    const directFile = geoName === 'geoip.metadb' ? rt.geoipMetadbFile : rt.geoipDatFile;
    const src = [directFile, ...geoSeedBases.map((b) => path.join(b, geoName))].find((p) => p && fs.existsSync(p));
    try { if (src && !fs.existsSync(dst)) fs.copyFileSync(src, dst); } catch {}
  }
  if (genOpts.cnIpFile && fs.existsSync(genOpts.cnIpFile)) { try { fs.copyFileSync(genOpts.cnIpFile, path.join(dryRulesDir, path.basename(genOpts.cnIpFile))); } catch {} }
  if (genOpts.cnDomainFile && fs.existsSync(genOpts.cnDomainFile)) { try { fs.copyFileSync(genOpts.cnDomainFile, path.join(dryRulesDir, path.basename(genOpts.cnDomainFile))); } catch {} }
  const isolatedGenOpts = { ...genOpts, providersDir: dryProvidersDir, rulesDir: dryRulesDir, uiDir: '', workDir: dryWorkDir };
  let summary = null;
  let effectiveEngine = 'mihomo';
  let warnings = [];
  const sandboxApi = {};
  try {
    await step('stage1_generate_and_test', async () => {
      const gen1 = await generateConfig({ ...isolatedGenOpts, out: stage1Path });
      summary = gen1.summary;
      effectiveEngine = detectEngine(summary.engine, binPath);
      const effectiveBin = binPath || resolveBinaryPath(null, effectiveEngine);
      const testRes = await runOfflineConfigTest(effectiveBin, dryWorkDir, stage1Path, rt, isolatedGenOpts, effectiveEngine);
      warnings = Array.isArray(testRes?.warnings) ? testRes.warnings : [];
      return `引擎=${effectiveEngine}, 规则=${summary.ruleCount}, 策略=${summary.policyCount}${warnings.length ? `, 告警=${warnings.length}` : ''}`;
    });
    if (!sandbox) return { ok: true, engine: effectiveEngine, warnings, stage1: 'passed', stage2: 'skipped', summary, steps };

    const sbOffset = Number(genOpts.portOffset) ? Number(genOpts.portOffset) + 1000 : 12000;
    const sbCtl = applyPortOffset(genOpts.portCtl, sbOffset);
    await step('stage2_sandbox_boot_and_probe', async () => {
      await generateConfig({ ...isolatedGenOpts, portOffset: sbOffset, forceDisableTun: true, out: stage2Path });
      const effectiveBin = binPath || resolveBinaryPath(null, effectiveEngine);
      const runArgs = buildKernelRunArgs(effectiveEngine, dryWorkDir, stage2Path);
      const safePaths = buildSafePaths(rt, isolatedGenOpts, [dryWorkDir, dryProvidersDir, dryRulesDir]);
      const child = spawn(effectiveBin, runArgs, {
        cwd: dryWorkDir,
        stdio: 'ignore',
        windowsHide: true,
        env: { ...process.env, ...(effectiveEngine === 'mihomo' ? { SAFE_PATHS: safePaths } : {}) },
      });
      try {
        await waitForReady(sbCtl, genOpts.secret, 12000, { checkUi: false });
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
    return { ok: true, engine: effectiveEngine, warnings, stage1: 'passed', stage2: 'passed', sandboxApi, summary, steps };
  } finally {
    if (fs.existsSync(dryWorkDir)) try { fs.rmSync(dryWorkDir, { recursive: true, force: true }); } catch {}
  }
}

export function createSnapshot(rt, rulesPath, reason = 'manual', overrideRulesContent = null) {
  fs.mkdirSync(rt.snapshotsDir, { recursive: true });
  const id = new Date().toISOString().replace(/[:.]/g, '-');
  const dir = path.join(rt.snapshotsDir, id);
  fs.mkdirSync(dir, { recursive: true });
  if (overrideRulesContent !== null) {
    atomicWriteFileSync(path.join(dir, 'hinet-rules.yaml'), overrideRulesContent);
  } else {
    const srcRules = resolveRulesFile(rulesPath);
    if (srcRules && fs.existsSync(srcRules)) atomicWriteFileSync(path.join(dir, 'hinet-rules.yaml'), fs.readFileSync(srcRules));
  }
  if (rt.configFile && fs.existsSync(rt.configFile)) {
    atomicWriteFileSync(path.join(dir, 'runtime-config.yaml'), fs.readFileSync(rt.configFile));
  }
  const shareTxt = rt.providersDir ? path.join(rt.providersDir, 'share-links.txt') : null;
  if (shareTxt && fs.existsSync(shareTxt)) {
    atomicWriteFileSync(path.join(dir, 'share-links.txt'), fs.readFileSync(shareTxt));
  }
  const meta = { id, createdAt: new Date().toISOString(), reason };
  atomicWriteFileSync(path.join(dir, 'meta.json'), `${JSON.stringify(meta, null, 2)}\n`);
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
  if (fs.existsSync(snapRules)) atomicWriteFileSync(rulesFile, fs.readFileSync(snapRules));
  const snapShare = path.join(dir, 'share-links.txt');
  const dstShare = path.join(rt.providersDir, 'share-links.txt');
  if (fs.existsSync(snapShare)) atomicWriteFileSync(dstShare, fs.readFileSync(snapShare));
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

async function performAutoRollbackInLock({
  rt, snapId, rulesFile, previousRulesContent, effectiveCtl, secret,
  mixedPort = null, officePort = null, genOpts = {},
  probeApiFn, probeTcpPortFn = probeTcpPort, sleepFn = sleep,
  verifyFn = verifyKernelPostApply, verifyTimeoutMs = 5000, verifyRetryIntervalMs = 200,
}) {
  const lkgCfg = rt?.lastKnownGoodDir ? path.join(rt.lastKnownGoodDir, 'runtime-config.yaml') : null;
  const lkgRules = rt?.lastKnownGoodDir ? path.join(rt.lastKnownGoodDir, 'hinet-rules.yaml') : null;
  const lkgShare = rt?.lastKnownGoodDir ? path.join(rt.lastKnownGoodDir, 'share-links.txt') : null;
  const snapDir = snapId && rt?.snapshotsDir ? path.join(rt.snapshotsDir, snapId) : null;
  const snapCfg = snapDir ? path.join(snapDir, 'runtime-config.yaml') : null;
  const snapRules = snapDir ? path.join(snapDir, 'hinet-rules.yaml') : null;
  const snapShare = snapDir ? path.join(snapDir, 'share-links.txt') : null;

  let rollbackSource = 'none';
  let fallbackCfgPath = null;
  if (lkgCfg && fs.existsSync(lkgCfg)) {
    rollbackSource = 'last-known-good';
    fallbackCfgPath = lkgCfg;
  } else if (snapCfg && fs.existsSync(snapCfg)) {
    rollbackSource = `snapshot:${snapId}`;
    fallbackCfgPath = snapCfg;
  }

  let rulesRestored = false;
  try {
    if (rollbackSource === 'last-known-good' && lkgRules && fs.existsSync(lkgRules)) {
      atomicWriteFileSync(rulesFile, fs.readFileSync(lkgRules));
      rulesRestored = true;
    } else if (previousRulesContent !== null && previousRulesContent !== undefined && previousRulesContent !== '') {
      atomicWriteFileSync(rulesFile, previousRulesContent);
      rulesRestored = true;
    } else if (snapRules && fs.existsSync(snapRules)) {
      atomicWriteFileSync(rulesFile, fs.readFileSync(snapRules));
      rulesRestored = true;
    }
    if (rt?.providersDir) {
      const dstShare = path.join(rt.providersDir, 'share-links.txt');
      const srcShare = rollbackSource === 'last-known-good' ? lkgShare : snapShare;
      if (srcShare && fs.existsSync(srcShare)) atomicWriteFileSync(dstShare, fs.readFileSync(srcShare));
    }
  } catch {}

  if (!fallbackCfgPath) {
    return { autoRolledBack: false, rollbackSource: 'none', rulesRestored, rollbackError: '未找到 last-known-good 或快照 runtime-config.yaml' };
  }

  try {
    atomicWriteFileSync(rt.configFile, fs.readFileSync(fallbackCfgPath));
    const rbEngine = resolveRulesEngineSafe(rulesFile);
    const rbRes = await probeApiFn(effectiveCtl, secret, '/configs?force=true', 'PUT', buildReloadPayload(rt.configFile, rbEngine), 10000);
    if (!rbRes?.ok) {
      const body = typeof rbRes?.text === 'function' ? await rbRes.text().catch(() => '') : '';
      return {
        autoRolledBack: false,
        rollbackSource,
        rulesRestored,
        rollbackError: `回退 PUT /configs?force=true 失败 (HTTP ${rbRes?.status ?? 'unknown'}): ${body}`,
      };
    }

    // 回退后必须再次执行本机确定性校验，确认代理端口与 TUN 状态真恢复才报告 autoRolledBack: true
    const rbMeta = parseOfflineConfigMeta(rt.configFile, genOpts);
    await verifyFn({
      ctlAddr: effectiveCtl,
      secret,
      mixedPort: mixedPort ?? rbMeta.mixedPort,
      officePort: officePort ?? rbMeta.officePort,
      expectTun: Boolean(rbMeta.tunEnable) && !rt?.sandbox && !genOpts?.forceDisableTun,
      rt,
      timeoutMs: verifyTimeoutMs,
      retryIntervalMs: verifyRetryIntervalMs,
      probeApiFn,
      probeTcpPortFn,
      sleepFn,
    });
    return { autoRolledBack: true, rollbackSource, rulesRestored, rollbackError: null };
  } catch (rbErr) {
    return {
      autoRolledBack: false,
      rollbackSource,
      rulesRestored,
      rollbackError: rbErr?.message || String(rbErr),
    };
  }
}

export async function safeApplyAndReload(genOpts, explicitBin = null, reason = 'reload', options = {}) {
  const rt = options.rt || getRuntimePaths();
  return withConfigLock(rt, async () => {
    const rulesFile = genOpts.rulesFile || rt.rulesFile;
    const engine = resolveRulesEngineSafe(rulesFile);
    const binPath = options.skipDryRun ? null : resolveBinaryPath(explicitBin, engine);
    const effectiveCtl = applyPortOffset(genOpts.portCtl, genOpts.portOffset);
    const effectiveMixed = applyPortOffset(genOpts.portMixed, genOpts.portOffset);
    const effectiveOffice = applyPortOffset(genOpts.portOffice, genOpts.portOffset);
    const probeApiFn = options.probeApiFn || probeApi;
    const probeTcpPortFn = options.probeTcpPortFn || probeTcpPort;
    const sleepFn = options.sleepFn || sleep;

    const dryRun = options.skipDryRun
      ? { engine, warnings: [], stage1: 'skipped', stage2: 'skipped', steps: [] }
      : await runDryRun({ ...genOpts, rulesFile }, binPath, rt, { sandbox: options.sandbox !== false });
    const steps = [...(dryRun.steps || [])];

    const rulesCfg = loadRulesFile(rulesFile);
    const effectiveEngine = rulesCfg.engine || 'mihomo';
    const expectTun = options.expectTun !== undefined
      ? Boolean(options.expectTun)
      : (rulesCfg.takeover_mode === 'tun' && !genOpts.forceDisableTun && !rt.sandbox);

    const tSnap = Date.now();
    const snap = createSnapshot(rt, rulesFile, reason, options.previousRulesContent ?? null);
    steps.push({ name: 'snapshot_saved', ok: true, detail: snap.id, ms: Date.now() - tSnap });

    const tGen = Date.now();
    const { summary } = await generateConfig({ ...genOpts, rulesFile, out: rt.configFile });
    steps.push({ name: 'write_runtime_config', ok: true, detail: rt.configFile, ms: Date.now() - tGen });

    const tReload = Date.now();
    try {
      const res = await probeApiFn(effectiveCtl, genOpts.secret, '/configs?force=true', 'PUT', buildReloadPayload(rt.configFile, effectiveEngine), 10000);
      if (!res?.ok) {
        const body = typeof res?.text === 'function' ? await res.text().catch(() => '') : '';
        const safePathErr = isSafePathsMismatchError(res?.status, body);
        steps.push({
          name: 'kernel_hot_reload',
          ok: false,
          detail: safePathErr ? 'HTTP 400 (SAFE_PATHS 不匹配，现役核心启动自旧路径)' : `HTTP ${res?.status ?? 'unknown'}`,
          ms: Date.now() - tReload,
        });
        const err = safePathErr
          ? new Error(`现役 HiNetManager 核心启动自旧路径或缺少 SAFE_PATHS 授权，拒绝热重载 ${rt.configFile}（${body.trim()}）；请重启核心切换到当前目录后再试`)
          : new Error(`Controller PUT /configs?force=true 失败 (HTTP ${res?.status ?? 'unknown'}): ${body}`);
        err.code = safePathErr ? 'KERNEL_SAFE_PATHS_MISMATCH' : 'KERNEL_RELOAD_FAILED';
        if (safePathErr) {
          err.statusCode = 409;
          err.requiresKernelRestart = true;
        }
        throw err;
      }
      steps.push({ name: 'kernel_hot_reload', ok: true, detail: 'PUT /configs?force=true 已接受', ms: Date.now() - tReload });

      const tVerify = Date.now();
      const verifyFn = options.verifyFn || verifyKernelPostApply;
      await verifyFn({
        ctlAddr: effectiveCtl,
        secret: genOpts.secret,
        mixedPort: effectiveMixed,
        officePort: effectiveOffice,
        expectTun,
        rt,
        timeoutMs: options.verifyTimeoutMs ?? 5000,
        retryIntervalMs: options.verifyRetryIntervalMs ?? 200,
        probeApiFn,
        probeTcpPortFn,
        sleepFn,
      });
      steps.push({ name: 'post_apply_verify', ok: true, detail: `本机确定性校验通过 (expectTun=${expectTun})`, ms: Date.now() - tVerify });
    } catch (reloadErr) {
      const tRb = Date.now();
      if (reloadErr?.code === 'KERNEL_SAFE_PATHS_MISMATCH') {
        const snapDir = rt?.snapshotsDir ? path.join(rt.snapshotsDir, snap.id) : null;
        const snapCfg = snapDir ? path.join(snapDir, 'runtime-config.yaml') : null;
        const snapRules = snapDir ? path.join(snapDir, 'hinet-rules.yaml') : null;
        const snapShare = snapDir ? path.join(snapDir, 'share-links.txt') : null;
        try {
          if (options.previousRulesContent !== null && options.previousRulesContent !== undefined && options.previousRulesContent !== '') {
            atomicWriteFileSync(rulesFile, options.previousRulesContent);
          } else if (snapRules && fs.existsSync(snapRules)) {
            atomicWriteFileSync(rulesFile, fs.readFileSync(snapRules));
          }
          if (snapCfg && fs.existsSync(snapCfg)) {
            atomicWriteFileSync(rt.configFile, fs.readFileSync(snapCfg));
          }
          if (rt?.providersDir && snapShare && fs.existsSync(snapShare)) {
            atomicWriteFileSync(path.join(rt.providersDir, 'share-links.txt'), fs.readFileSync(snapShare));
          }
        } catch {}
        steps.push({
          name: 'auto_rollback',
          ok: true,
          detail: `已恢复磁盘配置 (snapshot:${snap.id})，现役旧核心未受影响但需重启切换目录`,
          ms: Date.now() - tRb,
        });
        reloadErr.autoRolledBack = true;
        reloadErr.rollbackSource = `disk:snapshot:${snap.id}`;
        reloadErr.rollbackError = null;
        reloadErr.steps = steps;
        throw reloadErr;
      }
      const rb = await performAutoRollbackInLock({
        rt,
        snapId: snap.id,
        rulesFile,
        previousRulesContent: options.previousRulesContent ?? null,
        effectiveCtl,
        secret: genOpts.secret,
        mixedPort: effectiveMixed,
        officePort: effectiveOffice,
        genOpts,
        probeApiFn,
        probeTcpPortFn,
        sleepFn,
        verifyFn: options.rollbackVerifyFn || options.verifyFn || verifyKernelPostApply,
        verifyTimeoutMs: options.verifyTimeoutMs ?? 5000,
        verifyRetryIntervalMs: options.verifyRetryIntervalMs ?? 200,
      });
      steps.push({
        name: 'auto_rollback',
        ok: rb.autoRolledBack,
        detail: rb.autoRolledBack ? `已自动回退并复验通过 (${rb.rollbackSource})` : (rb.rollbackError || '回退失败'),
        ms: Date.now() - tRb,
      });
      reloadErr.autoRolledBack = rb.autoRolledBack;
      reloadErr.rollbackSource = rb.rollbackSource;
      reloadErr.rollbackError = rb.rollbackError;
      reloadErr.steps = steps;
      throw reloadErr;
    }

    const sysproxy = syncSystemProxyForMode(rulesCfg, genOpts, rt);

    const tLkg = Date.now();
    const lkg = saveLastKnownGood(rt, {
      configFile: rt.configFile,
      rulesFile,
      reason,
      takeoverMode: rulesCfg.takeover_mode,
    });
    steps.push({ name: 'last_known_good_saved', ok: lkg.saved, detail: lkg.dir || 'skipped', ms: Date.now() - tLkg });
    const pidState = readSinglePidFile(rt.pidFile);
    return {
      ok: true,
      engine: effectiveEngine,
      reloaded: true,
      verified: true,
      method: 'rc_api',
      snapshotId: snap.id,
      lastKnownGoodDir: lkg.dir,
      pid: pidState?.pid ?? null,
      pidUnchanged: Boolean(pidState?.alive),
      dryRun: { stage1: dryRun.stage1, stage2: dryRun.stage2, warnings: dryRun.warnings || [] },
      warnings: dryRun.warnings || [],
      sysproxy,
      summary,
      steps,
    };
  }, { reason: `apply:${reason}`, ...(options.lockOpts || {}) });
}

export function decideKernelStartAction({
  apiOk = false,
  winPid = null,
  pidFileState = null,
  platform = process.platform,
  proxyPortsListening = false,
  force = false,
} = {}) {
  const aliveFilePid = pidFileState?.alive ? pidFileState.pid : null;
  const realPid = platform === 'win32' ? (winPid || aliveFilePid) : aliveFilePid;
  if (apiOk) return { mode: 'adopt', realPid: realPid || null, stalePid: null };
  if (!apiOk && proxyPortsListening) {
    if (force) {
      if (realPid) return { mode: 'cleanup_stale', realPid: null, stalePid: realPid };
      return { mode: 'fresh_start', realPid: null, stalePid: null };
    }
    return { mode: 'abort_busy', realPid: realPid || null, stalePid: null };
  }
  if (!apiOk && platform === 'win32' && winPid) return { mode: 'cleanup_stale', realPid: null, stalePid: winPid };
  if (!apiOk && platform !== 'win32' && aliveFilePid) return { mode: 'cleanup_stale', realPid: null, stalePid: aliveFilePid };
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
  rotateLogIfNeeded(spec.logFile);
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

export function buildElevatedHandoverPsCmd(nodePath, ctlScript, specPath) {
  const q = (s) => `'${String(s).replace(/'/g, "''")}'`;
  // 严禁加 -Wait：Windows Start-Process -Verb RunAs -Wait 会卡在子进程派生的常驻守护进程（concord.exe/HiNetManager.exe）句柄上；
  // 去掉 -Wait 后 UAC 放行即返回 0，由调用方轮询原子落盘的 resultFile（ms 级返回，绝不卡死）。
  return `try { Start-Process -FilePath ${q(nodePath)} -ArgumentList @(${q(ctlScript)},'__engine-handover',${q(specPath)}) -Verb RunAs -WindowStyle Hidden; exit 0 } catch { Write-Error $_.Exception.Message; exit 1223 }`;
}

export function isExpectedWinTunAdapter(adapter) {
  const name = String(adapter?.Name || adapter?.name || '').trim();
  const desc = String(adapter?.InterfaceDescription || adapter?.description || '').trim();
  return name === 'Meta'
    || /^(tun\d*|utun\d*)$/i.test(name)
    || /Concord|Wintun|utun/i.test(name)
    || /Wintun|WireGuard|Meta|Concord/i.test(desc);
}

export function probeWinTunAdapterFromInterfaces(ifaces = os.networkInterfaces()) {
  for (const [name, addrs] of Object.entries(ifaces || {})) {
    const v4 = (addrs || []).filter((a) => !a.internal && (a.family === 'IPv4' || a.family === 4));
    const hasTunCidr = v4.some((a) => /^198\.1[89]\./.test(String(a.address || '')));
    if (isExpectedWinTunAdapter({ Name: name }) || hasTunCidr) {
      return { checked: true, up: true, name, addresses: v4.map((a) => a.address) };
    }
  }
  return { checked: true, up: false, name: null, addresses: [] };
}

function probeWinTunAdapterUp() {
  if (process.platform !== 'win32') return { checked: false, up: true, name: null };
  // 直接调用原生 Win32 GetAdaptersAddresses（<1ms），彻底规避 PowerShell WMI Get-NetAdapter 在 Wintun 创建期卡顿 4s+ 超时
  return probeWinTunAdapterFromInterfaces(os.networkInterfaces());
}

// Windows 双网卡强主机模型（Strong Host）护栏：非 TUN 物理网卡（办公/NET）必须保持 WeakHostSend=Disabled，
// 否则 Windows 会忽略 interface-name 绑定，导致 TUN 回环风暴（reject loopback）与办公出口跨网卡泄漏超时。
export function ensureWinStrongHostSend() {
  if (process.platform !== 'win32') return { skipped: true, restored: [] };
  const ps = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $rest=@(); Get-NetIPInterface -AddressFamily IPv4 -EA SilentlyContinue | Where-Object { $_.InterfaceAlias -notmatch 'Meta|Wintun|Concord|Loopback|^tun\\d*$|^utun\\d*$' -and $_.WeakHostSend -eq 'Enabled' } | ForEach-Object { try { Set-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -WeakHostSend Disabled -EA Stop; $rest += $_.InterfaceAlias } catch {} }; $rest | ConvertTo-Json -Compress";
  const r = spawnSync('powershell', ['-NoProfile', '-InputFormat', 'None', '-Command', ps], { encoding: 'utf8', windowsHide: true, timeout: 6000 });
  try {
    const raw = String(r.stdout || '').trim();
    const parsed = raw ? JSON.parse(raw) : [];
    return { ok: r.status === 0, restored: Array.isArray(parsed) ? parsed : (parsed ? [parsed] : []) };
  } catch {
    return { ok: r.status === 0, restored: [] };
  }
}

async function waitForPortsFree(ports = [], timeoutMs = 2000) {
  const validPorts = [...new Set(ports.map(Number).filter((p) => Number.isInteger(p) && p > 0))];
  const deadline = Date.now() + Math.max(200, Number(timeoutMs) || 2000);
  while (Date.now() < deadline) {
    const states = await Promise.all(validPorts.map((p) => probeTcpPort(p, '127.0.0.1', 120)));
    if (states.every((up) => !up)) return true;
    await sleep(60);
  }
  return false;
}

function spawnDetachedKernelProcess(binPath, args, { workDir, logFile, safePaths = '' }) {
  fs.mkdirSync(path.dirname(logFile), { recursive: true });
  rotateLogIfNeeded(logFile);
  const outFd = fs.openSync(logFile, 'a');
  try {
    const c = spawn(binPath, args, {
      cwd: workDir,
      detached: true,
      stdio: ['ignore', outFd, outFd],
      windowsHide: true,
      env: safePaths ? { ...process.env, SAFE_PATHS: safePaths } : process.env,
    });
    c.unref();
    return c.pid;
  } finally {
    fs.closeSync(outFd);
  }
}

function killEngineProcessHard(pid, engine = null) {
  const n = Number(pid);
  if (process.platform === 'win32') {
    if (Number.isInteger(n) && n > 0) {
      spawnSync('taskkill', ['/PID', String(n), '/T', '/F'], { stdio: 'ignore', windowsHide: true, timeout: 4000 });
    }
    if (engine === 'concord') {
      spawnSync('taskkill', ['/IM', 'concord.exe', '/F'], { stdio: 'ignore', windowsHide: true, timeout: 4000 });
    }
    return;
  }
  if (Number.isInteger(n) && n > 0) {
    try { process.kill(n, 'SIGTERM'); } catch {}
    try { process.kill(n, 'SIGKILL'); } catch {}
  }
}

async function verifyHandoverKernel({
  ctlAddr, secret = '', mixedPort, officePort, expectTun = false,
  targetEngine = 'mihomo', timeoutMs = 8000,
} = {}) {
  const deadline = Date.now() + Math.max(1000, Number(timeoutMs) || 8000);
  let lastFailures = [];
  let lastVersion = null;
  let lastTunInfo = null;
  while (true) {
    const failures = [];
    let version = null;
    let configsData = null;
    const [verOut, cfgOut, mixedUp, officeUp] = await Promise.all([
      Promise.resolve().then(() => probeApi(ctlAddr, secret, '/version', 'GET', null, 1500)).catch((e) => ({ _err: e })),
      Promise.resolve().then(() => probeApi(ctlAddr, secret, '/configs', 'GET', null, 1500)).catch((e) => ({ _err: e })),
      mixedPort ? probeTcpPort(mixedPort, '127.0.0.1', 300) : Promise.resolve(true),
      officePort ? probeTcpPort(officePort, '127.0.0.1', 300) : Promise.resolve(true),
    ]);
    if (verOut?._err) failures.push(`/version 不可达: ${verOut._err?.message || verOut._err}`);
    else if (!verOut?.ok) failures.push(`/version HTTP ${verOut?.status ?? 'unknown'}`);
    else { try { version = await verOut.json(); } catch { failures.push('/version 非法 JSON'); } }

    if (cfgOut?._err) failures.push(`/configs 不可达: ${cfgOut._err?.message || cfgOut._err}`);
    else if (!cfgOut?.ok) failures.push(`/configs HTTP ${cfgOut?.status ?? 'unknown'}`);
    else { try { configsData = await cfgOut.json(); } catch { failures.push('/configs 非法 JSON'); } }

    if (mixedPort && !mixedUp) failures.push(`mixedPort(${mixedPort}) 尚未监听`);
    if (officePort && !officeUp) failures.push(`officePort(${officePort}) 尚未监听`);

    if (expectTun && configsData) {
      if (!Boolean(configsData?.tun?.enable)) {
        failures.push(`预期 tun.enable=true 但返回 ${String(configsData?.tun?.enable)}`);
      } else if (process.platform === 'win32') {
        lastTunInfo = probeWinTunAdapterUp();
        if (!lastTunInfo.up) failures.push('Windows Wintun/TUN 网卡尚未 Up');
      }
    }
    if (targetEngine === 'concord' && version && version.version) {
      // Concord 返回 v0.1.x；容忍版本串格式，仅记录
      lastVersion = version;
    } else if (version) {
      lastVersion = version;
    }

    if (failures.length === 0) {
      return { ok: true, version: lastVersion, tunAdapter: lastTunInfo?.name || null, tunVerified: !expectTun || Boolean(configsData?.tun?.enable) };
    }
    lastFailures = failures;
    if (Date.now() >= deadline) break;
    await sleep(120);
  }
  const err = new Error(`8 秒死人开关校验失败: ${lastFailures.join('; ')}`);
  err.failures = lastFailures;
  throw err;
}

export async function cmdEngineHandover(specPath) {
  if (!specPath || !fs.existsSync(specPath)) throw new Error(`未找到引擎原子交接描述文件: ${specPath}`);
  const spec = JSON.parse(fs.readFileSync(specPath, 'utf8'));
  const writeResult = (obj) => {
    if (spec.resultFile) atomicWriteFileSync(spec.resultFile, `${JSON.stringify(obj, null, 2)}\n`);
    try {
      const auditLog = path.join(path.dirname(spec.logFile || path.join(spec.workDir || '.', 'logs', 'HiNetManager.log')), 'engine-handover.log');
      fs.mkdirSync(path.dirname(auditLog), { recursive: true });
      fs.appendFileSync(auditLog, `${new Date().toISOString()} ${JSON.stringify({ targetEngine: spec.targetEngine, prevEngine: spec.prevEngine, ...obj })}\n`, 'utf8');
    } catch {}
    return obj;
  };
  const ctlPort = Number(String(spec.ctlAddr || '127.0.0.1:19090').split(':')[1]) || 19090;
  const portsToRelease = [ctlPort, spec.mixedPort, spec.officePort].filter(Boolean);
  const tCutoverStart = Date.now();
  let newPid = null;

  try {
    // 1) 停止现役旧核（此刻已在高权限进程内，不会再有二次 UAC）
    if (spec.prevPid) {
      killEngineProcessHard(spec.prevPid, spec.prevEngine);
    }
    if (process.platform === 'win32') {
      const stillPid = findWinHiNetPid(ctlPort);
      if (stillPid) killEngineProcessHard(stillPid, spec.prevEngine);
    }
    await waitForPortsFree(portsToRelease, 2000);

    // 1.5) 启动新核前强制确保非 TUN 物理网卡保持 Strong Host（WeakHostSend=Disabled），杜绝 TUN 回环风暴
    ensureWinStrongHostSend();

    // 2) 原子写入目标运行期配置并立即拉起目标引擎
    atomicWriteFileSync(spec.liveConfigPath, fs.readFileSync(spec.stagedConfigPath));
    newPid = spawnDetachedKernelProcess(spec.targetBin, spec.targetArgs, {
      workDir: spec.workDir,
      logFile: spec.logFile,
      safePaths: spec.targetEngine === 'mihomo' ? spec.safePaths : '',
    });

    // 3) 8 秒死人开关强验（/version + mixedPort + officePort + TUN Up）
    const verified = await verifyHandoverKernel({
      ctlAddr: spec.ctlAddr,
      secret: spec.secret,
      mixedPort: spec.mixedPort,
      officePort: spec.officePort,
      expectTun: Boolean(spec.expectTun),
      targetEngine: spec.targetEngine,
      timeoutMs: Number(spec.deadmanTimeoutMs) || 8000,
    });
    const downtimeMs = Math.max(0, Date.now() - tCutoverStart);

    // 若 Windows 提权或子进程复用，优先取控制口真实监听 PID
    const finalPid = (process.platform === 'win32' ? findWinHiNetPid(ctlPort) : null) || newPid;
    atomicWriteFileSync(spec.pidFile, `${finalPid}\n`);
    atomicWriteFileSync(spec.metaFile, `${JSON.stringify({
      pid: finalPid,
      engine: spec.targetEngine,
      controller: spec.ctlAddr,
      secret: spec.secret || '',
      mixedPort: spec.mixedPort,
      officePort: spec.officePort,
      configPath: spec.liveConfigPath,
      logPath: spec.logFile,
      sandbox: Boolean(spec.sandbox),
      startedAt: new Date().toISOString(),
    }, null, 2)}\n`);

    return writeResult({
      ok: true,
      rolledBack: false,
      engine: spec.targetEngine,
      pid: finalPid,
      prevPid: spec.prevPid || null,
      downtimeMs,
      version: verified.version,
      tunAdapter: verified.tunAdapter,
      tunVerified: verified.tunVerified,
    });
  } catch (err) {
    // 死人开关触发：终止失败新核 + 确保非 TUN 网卡 WeakHostSend=Disabled（Strong Host）+ 立即拉起旧核 LKG 复验
    if (newPid) killEngineProcessHard(newPid, spec.targetEngine);
    const weakHost = ensureWinStrongHostSend();
    await waitForPortsFree(portsToRelease, 2000);

    let rollbackVerified = false;
    let restoredPid = null;
    let rollbackError = null;
    const persistRestoredMeta = (pidVal) => {
      if (!pidVal) return;
      try { atomicWriteFileSync(spec.pidFile, `${pidVal}\n`); } catch {}
      try {
        atomicWriteFileSync(spec.metaFile, `${JSON.stringify({
          pid: pidVal,
          engine: spec.prevEngine,
          controller: spec.ctlAddr,
          secret: spec.secret || '',
          mixedPort: spec.mixedPort,
          officePort: spec.officePort,
          configPath: spec.liveConfigPath,
          logPath: spec.logFile,
          sandbox: Boolean(spec.sandbox),
          startedAt: new Date().toISOString(),
        }, null, 2)}\n`);
      } catch {}
    };
    try {
      if (spec.lkgConfigPath && fs.existsSync(spec.lkgConfigPath)) {
        atomicWriteFileSync(spec.liveConfigPath, fs.readFileSync(spec.lkgConfigPath));
      }
      if (spec.prevBin && fs.existsSync(spec.prevBin)) {
        restoredPid = spawnDetachedKernelProcess(spec.prevBin, spec.prevArgs, {
          workDir: spec.workDir,
          logFile: spec.logFile,
          safePaths: spec.prevEngine === 'mihomo' ? spec.safePaths : '',
        });
        persistRestoredMeta(restoredPid);
        await verifyHandoverKernel({
          ctlAddr: spec.ctlAddr,
          secret: spec.secret,
          mixedPort: spec.mixedPort,
          officePort: spec.officePort,
          expectTun: Boolean(spec.expectTun),
          targetEngine: spec.prevEngine,
          timeoutMs: 8000,
        });
        const finalRestoredPid = (process.platform === 'win32' ? findWinHiNetPid(ctlPort) : null) || restoredPid;
        restoredPid = finalRestoredPid;
        persistRestoredMeta(finalRestoredPid);
        rollbackVerified = true;
      } else {
        rollbackError = `未找到旧核二进制: ${spec.prevBin}`;
      }
    } catch (rbErr) {
      rollbackError = rbErr?.message || String(rbErr);
      const liveRestoredPid = (process.platform === 'win32' ? findWinHiNetPid(ctlPort) : null) || restoredPid;
      if (liveRestoredPid) {
        restoredPid = liveRestoredPid;
        persistRestoredMeta(liveRestoredPid);
      }
    }

    return writeResult({
      ok: false,
      rolledBack: rollbackVerified,
      rollbackVerified,
      rollbackError,
      restoredPid,
      weakHostRestored: weakHost.restored || [],
      engine: spec.prevEngine,
      error: err?.message || String(err),
      failures: err?.failures || [],
    });
  } finally {
    try { if (fs.existsSync(specPath)) fs.rmSync(specPath, { force: true }); } catch {}
    try { if (spec.stagedConfigPath && fs.existsSync(spec.stagedConfigPath)) fs.rmSync(spec.stagedConfigPath, { force: true }); } catch {}
  }
}

export async function cmdSwitchEngine({
  rt = getRuntimePaths(),
  genOpts = parseGenArgs([]),
  targetEngine,
  dryRunOnly = false,
  rulesFile: explicitRulesFile = null,
  ctlAddr: explicitCtlAddr = null,
  secret: explicitSecret = null,
  platform = process.platform,
  deadmanTimeoutMs = 12000,
  uacTimeoutMs = 90000,
} = {}) {
  const normTarget = String(targetEngine || '').trim().toLowerCase();
  if (!VALID_ENGINES.includes(normTarget)) {
    const err = new Error(`无效 engine: ${targetEngine}（仅支持 mihomo | concord）`);
    err.statusCode = 400;
    throw err;
  }

  const rulesFile = explicitRulesFile || genOpts.rulesFile || rt.rulesFile;
  const offset = Number(genOpts.portOffset) || 0;
  const effectiveCtl = explicitCtlAddr || applyPortOffset(genOpts.portCtl, offset);
  const effectiveMixed = applyPortOffset(genOpts.portMixed, offset);
  const effectiveOffice = applyPortOffset(genOpts.portOffice, offset);
  const effectiveSecret = explicitSecret !== null ? explicitSecret : (genOpts.secret || '');
  const ctlPort = Number(String(effectiveCtl).split(':')[1]) || 19090;

  const readablePath = resolveRulesFile(rulesFile);
  const prevRaw = readablePath && fs.existsSync(readablePath) ? fs.readFileSync(readablePath, 'utf8') : '';
  const prevObj = YAML.parse(prevRaw || '{}') || {};
  const prevEngine = VALID_ENGINES.includes(String(prevObj.engine || '').toLowerCase()) ? String(prevObj.engine).toLowerCase() : 'mihomo';
  const mergedObj = { ...prevObj, engine: normTarget };

  fs.mkdirSync(rt.tmpDir, { recursive: true });
  const nonce = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
  const tmpRules = path.join(rt.tmpDir, `engine-switch-rules-${nonce}.yaml`);
  atomicWriteFileSync(tmpRules, YAML.stringify(mergedObj, { lineWidth: 0 }));

  const steps = [];
  try {
    // Phase 0: 在线预热（现役内核 100% 在线，绝不触碰）
    let targetBin = null;
    try { targetBin = resolveBinaryPath(null, normTarget); } catch {}
    if (!targetBin) {
      await generateConfig({ ...genOpts, rulesFile: tmpRules, workDir: rt.dataDir });
      return {
        ok: false,
        statusCode: dryRunOnly ? 200 : 400,
        engine: normTarget,
        dryRunOnly: Boolean(dryRunOnly),
        binaryAvailable: false,
        warnings: [],
        error: `未找到 ${normTarget} 可执行文件，无法切换到 ${normTarget}`,
      };
    }

    if (normTarget === 'concord' && rt.geoipMetadbFile && !fs.existsSync(rt.geoipMetadbFile)) {
      const legacyMeta = path.join(process.env.DEV_CACHE?.trim() || path.join(os.homedir(), '.cache'), 'HiNetManager', 'geoip.metadb');
      if (fs.existsSync(legacyMeta)) {
        try { fs.copyFileSync(legacyMeta, rt.geoipMetadbFile); } catch {}
      }
      if (!dryRunOnly && !fs.existsSync(rt.geoipMetadbFile)) {
        const err = new Error(`切换到 concord 前缺少必需的 geoip.metadb: ${rt.geoipMetadbFile}`);
        err.statusCode = 400;
        throw err;
      }
    }

    // dryRunOnly 仅跑 Stage 1（快且零端口占用），正式切换跑完整 Stage 1 + Stage 2（顺带预热 Windows Defender 冷扫描）
    const dryRes = await runDryRun({ ...genOpts, rulesFile: tmpRules }, targetBin, rt, { sandbox: !dryRunOnly && !rt.sandbox });
    steps.push(...(dryRes.steps || []));

    if (dryRunOnly) {
      return {
        ok: true,
        engine: normTarget,
        dryRunOnly: true,
        binaryAvailable: true,
        warnings: dryRes.warnings || [],
        steps,
        summary: dryRes.summary,
      };
    }

    // 正式热切换必须在配置写锁内执行，且 Hub :19091 全程常驻不重启
    return await withConfigLock(rt, async () => {
      const liveVer = await probeApi(effectiveCtl, effectiveSecret, '/version', 'GET', null, 1000).then((r) => (r.ok ? r.json() : null)).catch(() => null);
      const tSnap = Date.now();
      const snap = createSnapshot(rt, rulesFile, `engine-switch:${prevEngine}->${normTarget}`, prevRaw);
      saveLastKnownGood(rt, { configFile: rt.configFile, rulesFile, reason: `pre-engine-switch:${prevEngine}` });
      steps.push({ name: 'snapshot_and_lkg_saved', ok: true, detail: snap.id, ms: Date.now() - tSnap });

      const stagedConfigPath = path.join(rt.tmpDir, `handover-target-${nonce}.yaml`);
      const tGen = Date.now();
      const { summary } = await generateConfig({ ...genOpts, rulesFile: tmpRules, workDir: rt.workDir, out: stagedConfigPath });
      steps.push({ name: 'stage_target_config', ok: true, detail: `rules=${summary.ruleCount}, policy=${summary.policyCount}`, ms: Date.now() - tGen });

      // 若当前没有运行中的内核，直接写入 rulesFile 与 runtime-config.yaml 即可
      if (!liveVer) {
        atomicWriteFileSync(rulesFile, YAML.stringify(mergedObj, { lineWidth: 0 }));
        atomicWriteFileSync(rt.configFile, fs.readFileSync(stagedConfigPath));
        try { if (fs.existsSync(stagedConfigPath)) fs.rmSync(stagedConfigPath, { force: true }); } catch {}
        return {
          ok: true,
          engine: normTarget,
          dryRunOnly: false,
          restarted: false,
          hubTouched: false,
          downtimeMs: 0,
          warnings: dryRes.warnings || [],
          steps,
          summary,
        };
      }

      const prevPid = readSinglePidFile(rt.pidFile)?.pid || (platform === 'win32' ? findWinHiNetPid(ctlPort) : null);
      let prevBin = null;
      try { prevBin = resolveBinaryPath(null, prevEngine); } catch {}
      const expectTun = Boolean(summary.tunEnabled && !rt.sandbox && !genOpts.forceDisableTun);
      const specPath = path.join(rt.tmpDir, `engine-handover-spec-${nonce}.json`);
      const resultFile = path.join(rt.tmpDir, `engine-handover-result-${nonce}.json`);
      const spec = {
        targetEngine: normTarget,
        targetBin,
        targetArgs: buildKernelRunArgs(normTarget, rt.workDir, rt.configFile),
        stagedConfigPath,
        liveConfigPath: rt.configFile,
        prevEngine,
        prevBin,
        prevArgs: buildKernelRunArgs(prevEngine, rt.workDir, rt.configFile),
        prevPid,
        lkgConfigPath: path.join(rt.lastKnownGoodDir, 'runtime-config.yaml'),
        workDir: rt.workDir,
        pidFile: rt.pidFile,
        metaFile: rt.metaFile,
        logFile: rt.logFile,
        safePaths: buildSafePaths(rt, genOpts),
        ctlAddr: effectiveCtl,
        secret: effectiveSecret,
        mixedPort: effectiveMixed,
        officePort: effectiveOffice,
        expectTun,
        sandbox: Boolean(rt.sandbox),
        deadmanTimeoutMs,
        resultFile,
      };
      atomicWriteFileSync(specPath, `${JSON.stringify(spec, null, 2)}\n`);

      const tHandover = Date.now();
      let handoverResult = null;
      const needsElevation = !rt.sandbox && platform === 'win32' && !isWinAdmin();
      if (needsElevation) {
        // Phase 1：先提权，后动旧核！若用户取消 UAC，旧核 0ms 零触碰；UAC 放行后轮询原子落盘的 resultFile
        const ctlScript = path.join(REPO_ROOT, 'hinet', 'hinet-ctl.mjs');
        const psCmd = buildElevatedHandoverPsCmd(process.execPath, ctlScript, specPath);
        const er = await execFileAsync('powershell', ['-NoProfile', '-InputFormat', 'None', '-Command', psCmd], { timeout: uacTimeoutMs });
        if (er.ok) {
          const pollDeadline = Date.now() + Math.max(25000, Number(deadmanTimeoutMs || 12000) * 2 + 8000);
          while (Date.now() < pollDeadline) {
            if (fs.existsSync(resultFile)) {
              try {
                handoverResult = JSON.parse(fs.readFileSync(resultFile, 'utf8'));
                break;
              } catch {}
            }
            await sleep(150);
          }
        }
        try { if (fs.existsSync(resultFile)) fs.rmSync(resultFile, { force: true }); } catch {}
        try { if (fs.existsSync(specPath)) fs.rmSync(specPath, { force: true }); } catch {}
        try { if (fs.existsSync(stagedConfigPath)) fs.rmSync(stagedConfigPath, { force: true }); } catch {}

        if (!handoverResult) {
          const cancelled = er.code === 1223 || /cancel|拒绝|取消|access is denied/i.test(er.stderr || '');
          const err = new Error(cancelled
            ? '用户取消或拒绝了 UAC 提权，已中止切换；现役核心未受任何影响（0ms 中断）。'
            : `提权原子交接未能产出结果 (exit=${er.code}): ${er.stderr || 'unknown'}；现役核心未受影响。`);
          err.code = cancelled ? 'UAC_CANCELLED' : 'ELEVATED_HANDOVER_FAILED';
          err.statusCode = cancelled ? 409 : 500;
          err.steps = [...steps, { name: 'elevated_atomic_handover', ok: false, detail: err.message, ms: Date.now() - tHandover }];
          throw err;
        }
      } else {
        handoverResult = await cmdEngineHandover(specPath);
        try { if (fs.existsSync(resultFile)) fs.rmSync(resultFile, { force: true }); } catch {}
      }

      if (!handoverResult.ok) {
        steps.push({
          name: 'atomic_handover',
          ok: false,
          detail: `${handoverResult.error} (已自动回滚=${Boolean(handoverResult.rolledBack)})`,
          ms: Date.now() - tHandover,
        });
        const err = new Error(`切换至 ${normTarget} 失败：${handoverResult.error}`);
        err.code = 'ENGINE_HANDOVER_FAILED';
        err.autoRolledBack = Boolean(handoverResult.rolledBack);
        err.rollbackSource = 'last-known-good';
        err.rollbackError = handoverResult.rollbackError || null;
        err.steps = steps;
        throw err;
      }

      steps.push({
        name: 'atomic_handover',
        ok: true,
        detail: `PID ${handoverResult.prevPid ?? '-'} -> ${handoverResult.pid}, 中断=${handoverResult.downtimeMs}ms${handoverResult.tunAdapter ? `, TUN=${handoverResult.tunAdapter}` : ''}`,
        ms: Date.now() - tHandover,
      });

      // Phase 2: 切换成功后才更新 hinet-rules.yaml 与 LKG（Hub :19091 零重启）
      atomicWriteFileSync(rulesFile, YAML.stringify(mergedObj, { lineWidth: 0 }));
      saveLastKnownGood(rt, { configFile: rt.configFile, rulesFile, reason: `engine-switch:${normTarget}` });
      return {
        ok: true,
        engine: normTarget,
        dryRunOnly: false,
        restarted: true,
        hubTouched: false,
        pid: handoverResult.pid,
        prevPid: handoverResult.prevPid,
        downtimeMs: handoverResult.downtimeMs,
        version: handoverResult.version,
        tunAdapter: handoverResult.tunAdapter,
        tunVerified: handoverResult.tunVerified,
        snapshotId: snap.id,
        warnings: dryRes.warnings || [],
        steps,
        summary,
      };
    }, { reason: `engine-switch:${normTarget}` });
  } finally {
    try { if (fs.existsSync(tmpRules)) fs.rmSync(tmpRules, { force: true }); } catch {}
  }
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
  if (c?.pid) atomicWriteFileSync(pidFile, `${c.pid}\n`);
  return { ok: true, started: true, alreadyRunning: false, pid: c?.pid ?? null, hubUrl };
}

async function isHubReachable(hubPort) {
  try {
    const r = await fetch(`http://127.0.0.1:${hubPort}/api/overview`, { signal: AbortSignal.timeout(1000) });
    return r.ok;
  } catch {
    return false;
  }
}

async function spawnHubDetached(rt, genOpts, effectiveCtl, hubPort) {
  const hubScript = path.join(REPO_ROOT, 'hinet', 'hub-server.mjs');
  const effectiveRulesFile = genOpts.rulesFile || rt.rulesFile;
  const hubArgs = [
    hubScript, '--port', String(hubPort), '--ctl', effectiveCtl,
    ...(genOpts.platform ? ['--platform', genOpts.platform] : []),
    ...(rt.sandbox ? ['--sandbox', '--sandbox-dir', rt.sandboxDir] : (rt.dataDir ? ['--data-dir', rt.dataDir] : [])),
    ...(effectiveRulesFile ? ['--rules', effectiveRulesFile] : []),
    ...(genOpts.portOffset ? ['--port-offset', String(genOpts.portOffset)] : []),
    ...(genOpts.forceDisableTun ? ['--force-disable-tun'] : []),
    ...(genOpts.secret ? ['--secret', genOpts.secret] : []),
  ];
  const hc = spawn(process.execPath, hubArgs, { detached: true, stdio: 'ignore', windowsHide: true });
  hc.unref();
  atomicWriteFileSync(rt.hubPidFile, `${hc.pid}\n`);
  const dl = Date.now() + 8000;
  let hubReady = false;
  while (Date.now() < dl && !hubReady) {
    hubReady = await isHubReachable(hubPort);
    if (!hubReady) await sleep(200);
  }
  if (!hubReady) throw new Error(`等待 Hub 控制台就绪超时 (127.0.0.1:${hubPort})`);
  return { pid: hc.pid };
}

function ensureSandboxGeoAssets(rt) {
  if (!rt?.sandbox || !rt?.workDir) return;
  const defaults = getDefaultPaths(rt?.dataDir || null);
  const legacyCache = path.join(process.env.DEV_CACHE?.trim() || path.join(os.homedir(), '.cache'), 'HiNetManager');
  const seedDirs = [...new Set([rt.dataDir, defaults.dataDir, legacyCache].filter(Boolean))];
  fs.mkdirSync(rt.workDir, { recursive: true });
  for (const g of ['geoip.metadb', 'geoip.dat']) {
    const dst = path.join(rt.workDir, g);
    if (fs.existsSync(dst)) continue;
    const src = seedDirs.map((d) => path.join(d, g)).find((p) => fs.existsSync(p));
    if (src) {
      try { fs.copyFileSync(src, dst); } catch {}
    }
  }
}

async function launchKernel(rt, binPath, configPath, genOpts, hubPort, foreground, noHub, launchOpts = {}) {
  const safePaths = buildSafePaths(rt, genOpts);
  const env = { ...process.env, SAFE_PATHS: safePaths };
  const effectiveCtl = launchOpts.ctlAddr || applyPortOffset(genOpts.portCtl, genOpts.portOffset);
  const effectiveMixed = launchOpts.mixedPort ?? applyPortOffset(genOpts.portMixed, genOpts.portOffset);
  const effectiveOffice = launchOpts.officePort ?? applyPortOffset(genOpts.portOffice, genOpts.portOffset);
  const effectiveSecret = launchOpts.secret ?? genOpts.secret;
  const gsudoPath = resolveGsudoPath();
  const rulesFile = genOpts.rulesFile || rt.rulesFile;
  let rulesCfg = null;
  try { rulesCfg = loadRulesFile(rulesFile); } catch {}
  const engine = detectEngine(launchOpts.engine || rulesCfg?.engine, binPath);
  const runArgs = buildKernelRunArgs(engine, rt.workDir, configPath);
  const expectTun = launchOpts.expectTun !== undefined
    ? Boolean(launchOpts.expectTun)
    : Boolean(rulesCfg && rulesCfg.takeover_mode === 'tun' && !genOpts.forceDisableTun && !rt.sandbox);
  const needsElevation = !rt.sandbox && !genOpts.forceDisableTun && process.platform === 'win32' && Boolean(expectTun || rulesCfg?.tun?.enable) && !isWinAdmin();

  fs.mkdirSync(rt.logDir, { recursive: true });
  let childPid = null;
  if (needsElevation) {
    fs.mkdirSync(rt.tmpDir, { recursive: true });
    const specPath = path.join(rt.tmpDir, `elevated-launch-${process.pid}.json`);
    atomicWriteFileSync(specPath, JSON.stringify({ binPath, args: runArgs, workDir: rt.workDir, configPath, logFile: rt.logFile, safePaths: engine === 'mihomo' ? safePaths : '' }));
    const ctlScript = path.join(REPO_ROOT, 'hinet', 'hinet-ctl.mjs');
    const psCmd = buildElevatedLaunchPsCmd(process.execPath, ctlScript, specPath);
    const er = spawnSync('powershell', ['-NoProfile', '-InputFormat', 'None', '-Command', psCmd], { stdio: 'ignore', windowsHide: true, timeout: 10000 });
    if (er.status !== 0 && fs.existsSync(specPath)) try { fs.rmSync(specPath, { force: true }); } catch {}
    const dl = Date.now() + 12000;
    while (Date.now() < dl && !childPid) { childPid = findWinHiNetPid(Number(String(effectiveCtl).split(':')[1]) || 19090); if (!childPid) await sleep(250); }
    if (fs.existsSync(specPath)) try { fs.rmSync(specPath, { force: true }); } catch {}
  } else {
    rotateLogIfNeeded(rt.logFile);
    const outFd = fs.openSync(rt.logFile, 'a');
    const c = spawn(binPath, runArgs, { cwd: rt.workDir, detached: !foreground, stdio: ['ignore', outFd, outFd], windowsHide: true, env: engine === 'mihomo' ? env : process.env });
    if (!foreground) c.unref();
    fs.closeSync(outFd);
    childPid = c.pid;
  }

  atomicWriteFileSync(rt.pidFile, `${childPid}\n`);
  atomicWriteFileSync(rt.metaFile, `${JSON.stringify({
    pid: childPid, engine, controller: effectiveCtl, secret: effectiveSecret,
    mixedPort: effectiveMixed, officePort: effectiveOffice,
    configPath, logPath: rt.logFile, sandbox: rt.sandbox, startedAt: new Date().toISOString(),
  }, null, 2)}\n`);

  const hasUiIndex = Boolean(genOpts.uiDir && fs.existsSync(path.join(genOpts.uiDir, 'index.html')));
  const verInfo = await waitForReady(effectiveCtl, effectiveSecret, 15000, {
    checkUi: hasUiIndex,
    probeApiFn: launchOpts.probeApiFn || probeApi,
  });
  await verifyKernelPostApply({
    ctlAddr: effectiveCtl,
    secret: effectiveSecret,
    mixedPort: effectiveMixed,
    officePort: effectiveOffice,
    expectTun,
    rt,
    timeoutMs: 5000,
    probeApiFn: launchOpts.probeApiFn || probeApi,
    probeTcpPortFn: launchOpts.probeTcpPortFn || probeTcpPort,
  });

  if (!launchOpts.skipSaveLkg) {
    saveLastKnownGood(rt, {
      configFile: configPath,
      rulesFile,
      reason: launchOpts.lkgReason || 'kernel-start',
      takeoverMode: rulesCfg?.takeover_mode || null,
    });
  }

  if (!rt.sandbox) cleanupOrphanWinHiNetProcesses([childPid], gsudoPath);
  const sysproxy = rulesCfg ? syncSystemProxyForMode(rulesCfg, genOpts, rt) : { skipped: true, reason: 'no-rules' };

  let hubHandle = null;
  let hubReused = false;
  if (!noHub) {
    const hubAlive = await isHubReachable(hubPort);
    if (hubAlive) {
      hubReused = true;
    } else if (foreground) {
      const { startHubServer } = await import('../hub-server.mjs');
      hubHandle = await startHubServer({ host: '127.0.0.1', port: hubPort, rt, genOpts, ctlAddr: effectiveCtl, secret: effectiveSecret });
    } else {
      await spawnHubDetached(rt, genOpts, effectiveCtl, hubPort);
    }
    try { ensureDesktopTrayRunning(rt, hubPort); } catch {}
  }
  return { childPid, verInfo, sysproxy, hubHandle, hubReused };
}

function extractForceFlag(passThrough = []) {
  let hasForce = false;
  const cleaned = [];
  for (const arg of passThrough || []) {
    if (arg === '--force') hasForce = true;
    else cleaned.push(arg);
  }
  return { hasForce, cleaned };
}

export async function cmdStart(foreground, noHub, explicitBin, passThrough = [], rt = getRuntimePaths(), hubPort = DEFAULT_HUB_PORT, options = {}) {
  const { hasForce, cleaned } = extractForceFlag(passThrough);
  const force = Boolean(options.force || hasForce);
  const genOpts = parseGenArgs(cleaned);
  const targetConfig = genOpts.out || rt.configFile;
  const startEngine = resolveRulesEngineSafe(genOpts.rulesFile || rt.rulesFile);
  const binPath = resolveBinaryPath(explicitBin, startEngine);
  const effectiveCtl = applyPortOffset(genOpts.portCtl, genOpts.portOffset);
  const effectiveMixed = applyPortOffset(genOpts.portMixed, genOpts.portOffset);
  const effectiveOffice = applyPortOffset(genOpts.portOffice, genOpts.portOffset);
  const ctlPort = Number(String(effectiveCtl).split(':')[1]) || 19090;
  const platform = options.platform || process.platform;
  const probeApiFn = options.probeApiFn || probeApi;
  const probeTcpPortFn = options.probeTcpPortFn || probeTcpPort;
  const findWinHiNetPidFn = options.findWinHiNetPidFn || findWinHiNetPid;
  const sleepFn = options.sleepFn || sleep;
  const probeRetries = options.probeRetries ?? 3;
  const probeIntervalMs = options.probeIntervalMs ?? 1000;

  const [ctrlProbe, mixedListening, officeListening] = await Promise.all([
    probeKernelControlWithRetry({ ctlAddr: effectiveCtl, secret: genOpts.secret, retries: probeRetries, intervalMs: probeIntervalMs, probeApiFn, sleepFn }),
    Promise.resolve().then(() => probeTcpPortFn(effectiveMixed)).catch(() => false),
    Promise.resolve().then(() => probeTcpPortFn(effectiveOffice)).catch(() => false),
  ]);
  const apiOk = ctrlProbe.ok;
  const proxyPortsListening = Boolean(mixedListening || officeListening);
  const winPid = platform === 'win32' ? findWinHiNetPidFn(ctlPort) : null;
  const pidFileState = readSinglePidFile(rt.pidFile);
  const decision = decideKernelStartAction({ apiOk, winPid, pidFileState, platform, proxyPortsListening, force });

  if (decision.mode === 'abort_busy') {
    const err = new Error(
      `HiNetManager 控制接口 ${effectiveCtl} 连续 ${ctrlProbe.attempts} 次探测不可达（${ctrlProbe.lastError || 'unreachable'}），`
      + `但代理端口仍在监听（mixed:${effectiveMixed}=${mixedListening}, office:${effectiveOffice}=${officeListening}）。`
      + '为防止误杀正常转发中的核心导致断网，已中止启动；请人工排查后重试，或显式传入 --force 强制清理重启。'
    );
    err.code = 'KERNEL_API_UNREACHABLE_PORTS_BUSY';
    err.pid = decision.realPid;
    err.controller = effectiveCtl;
    err.ports = { mixedPort: effectiveMixed, mixedListening, officePort: effectiveOffice, officeListening };
    throw err;
  }

  const pathCheck = decision.mode === 'adopt' ? inspectKernelPathMismatch(rt, decision.realPid) : { mismatch: false, reason: null };

  if (decision.mode === 'adopt' && !(force && pathCheck.mismatch)) {
    const realPid = decision.realPid;
    fs.mkdirSync(rt.tmpDir, { recursive: true });
    if (realPid && !pathCheck.mismatch) atomicWriteFileSync(rt.pidFile, `${realPid}\n`);
    if (!rt.sandbox && realPid) cleanupOrphanWinHiNetProcesses([realPid], resolveGsudoPath());

    let hubHandle = null;
    let hubStarted = false;
    if (!noHub) {
      const hubAlive = await isHubReachable(hubPort);
      if (!hubAlive) {
        if (foreground) {
          const { startHubServer } = await import('../hub-server.mjs');
          hubHandle = await startHubServer({ host: '127.0.0.1', port: hubPort, rt, genOpts, ctlAddr: effectiveCtl, secret: genOpts.secret });
        } else {
          await spawnHubDetached(rt, genOpts, effectiveCtl, hubPort);
        }
        hubStarted = true;
      }
      try { ensureDesktopTrayRunning(rt, hubPort); } catch {}
    }

    const result = {
      ok: true,
      action: 'start',
      adopted: true,
      reloaded: false,
      pid: realPid,
      controller: effectiveCtl,
      webuiUrl: `http://${effectiveCtl}/ui/`,
      hubUrl: noHub ? null : `http://127.0.0.1:${hubPort}/`,
      hubStarted,
      ...(pathCheck.mismatch ? {
        pathMismatch: true,
        pathMismatchReason: pathCheck.reason,
        warning: `检测到现役 HiNetManager 核心 (PID=${realPid ?? 'unknown'}) 与当前数据目录不匹配 (${pathCheck.reason})，热重载与模式切换可能因 SAFE_PATHS 限制被拒绝；已按防断网策略保持运行，请在维护窗口执行 --force 重启切换目录。`,
      } : {}),
    };
    if (foreground) {
      console.log(JSON.stringify(result));
      const shutdown = async () => { if (hubHandle) await hubHandle.close().catch(() => {}); process.exit(0); };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
      while (realPid && isPidAlive(realPid)) await sleep(500);
      process.exit(0);
    }
    return result;
  }

  const launchResult = await withConfigLock(rt, async () => {
    ensureSandboxGeoAssets(rt);
    const { summary } = await generateConfig({ ...genOpts, out: targetConfig });
    const launchEngine = detectEngine(summary.engine, binPath);
    await runOfflineConfigTest(binPath, rt.workDir, targetConfig, rt, genOpts, launchEngine);
    const pidToStop = decision.mode === 'cleanup_stale'
      ? decision.stalePid
      : (decision.mode === 'adopt' && force && pathCheck.mismatch ? decision.realPid : null);
    if (pidToStop) {
      if (options.killPidFn) await options.killPidFn(pidToStop);
      else await stopPidGracefully(pidToStop, { platform });
      await sleepFn(200);
    }
    const launched = await launchKernel(rt, binPath, targetConfig, genOpts, hubPort, foreground, noHub, {
      lkgReason: 'kernel-start',
      probeApiFn,
      probeTcpPortFn,
    });
    return { summary, ...launched };
  }, { reason: 'start' });

  const { childPid, verInfo, sysproxy, hubHandle, hubReused, summary } = launchResult;
  const result = {
    ok: true,
    action: 'start',
    adopted: false,
    reloaded: false,
    pid: childPid,
    controller: effectiveCtl,
    webuiUrl: `http://${effectiveCtl}/ui/`,
    hubUrl: noHub ? null : `http://127.0.0.1:${hubPort}/`,
    ...(hubReused ? { hubReused: true } : {}),
    version: verInfo,
    sysproxy,
    summary,
  };
  if (foreground) {
    console.log(JSON.stringify(result));
    const shutdown = async () => {
      if (hubHandle) await hubHandle.close().catch(() => {});
      await stopPidGracefully(childPid, { platform });
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    while (isPidAlive(childPid)) await sleep(500);
    process.exit(1);
  }
  return result;
}

export async function cmdHubRestart(passThroughOrOpts = [], rtArg = null, hubPortArg = null, options = {}) {
  let passThrough = [];
  let rt = rtArg;
  let hubPort = hubPortArg;
  let opts = options;
  if (passThroughOrOpts && !Array.isArray(passThroughOrOpts) && typeof passThroughOrOpts === 'object') {
    passThrough = passThroughOrOpts.passThrough || [];
    rt = passThroughOrOpts.rt || null;
    hubPort = passThroughOrOpts.hubPort ?? null;
    opts = passThroughOrOpts;
  } else {
    passThrough = Array.isArray(passThroughOrOpts) ? passThroughOrOpts : [];
    rt = rtArg || null;
    hubPort = hubPortArg ?? null;
  }

  let sandboxFlag = Boolean(opts.sandbox);
  const cleanedArgs = [];
  let hasExplicitRules = false;
  let hasExplicitProviders = false;
  let hasExplicitOffset = false;
  let explicitDataDir = opts.dataDir || null;
  for (let i = 0; i < passThrough.length; i += 1) {
    const a = passThrough[i];
    if (a === '--sandbox') { sandboxFlag = true; continue; }
    if (a === '--data-dir' && i + 1 < passThrough.length) explicitDataDir = path.resolve(passThrough[i + 1]);
    if (a === '--rules') hasExplicitRules = true;
    else if (a === '--providers-dir') hasExplicitProviders = true;
    else if (a === '--port-offset') hasExplicitOffset = true;
    cleanedArgs.push(a);
  }

  const defaults = getDefaultPaths(explicitDataDir);
  if (!rt) {
    rt = sandboxFlag
      ? getRuntimePaths(defaults.sandboxBaseDir, { dataDir: defaults.dataDir })
      : getRuntimePaths(null, { dataDir: defaults.dataDir });
  } else if (sandboxFlag && !rt.sandbox) {
    rt = getRuntimePaths(getDefaultPaths(rt.dataDir || explicitDataDir).sandboxBaseDir, { dataDir: rt.dataDir || explicitDataDir });
  }

  const genOpts = parseGenArgs(cleanedArgs);
  if (rt.sandbox || sandboxFlag) {
    if (!hasExplicitOffset && !genOpts.portOffset) genOpts.portOffset = 10000;
    if (!hasExplicitRules) genOpts.rulesFile = rt.rulesFile;
    if (!hasExplicitProviders) genOpts.providersDir = rt.providersDir;
    genOpts.forceDisableTun = true;
  }

  const effectivePort = Number(hubPort) || (DEFAULT_HUB_PORT + (Number(genOpts.portOffset) || 0));
  const effectiveCtl = opts.ctlAddr || applyPortOffset(genOpts.portCtl, genOpts.portOffset);
  const platform = opts.platform || process.platform;

  const oldHub = readSinglePidFile(rt.hubPidFile);
  let oldPid = oldHub?.alive ? oldHub.pid : null;
  if (oldPid && oldPid !== process.pid) {
    await stopPidGracefully(oldPid, { platform });
  }
  if (fs.existsSync(rt.hubPidFile)) fs.rmSync(rt.hubPidFile, { force: true });

  if (platform === 'win32') {
    const foundPid = findWinHubPid(effectivePort);
    if (foundPid && foundPid !== process.pid) {
      oldPid = oldPid || foundPid;
      await stopPidGracefully(foundPid, { platform });
    }
  }

  const waitFreeDeadline = Date.now() + 3000;
  while (Date.now() < waitFreeDeadline) {
    const busy = await probeTcpPort(effectivePort);
    if (!busy) break;
    await sleep(150);
  }

  const { pid } = await spawnHubDetached(rt, genOpts, effectiveCtl, effectivePort);
  return {
    ok: true,
    action: 'hub-restart',
    sandbox: Boolean(rt.sandbox),
    oldPid,
    pid,
    hubPort: effectivePort,
    hubUrl: `http://127.0.0.1:${effectivePort}/`,
    controller: effectiveCtl,
    kernelTouched: false,
  };
}

function parseOfflineConfigMeta(configPath, fallbackGenOpts) {
  const parsed = YAML.parse(fs.readFileSync(configPath, 'utf8')) || {};
  const ctlAddr = parsed['external-controller'] || applyPortOffset(fallbackGenOpts.portCtl, fallbackGenOpts.portOffset);
  const mixedPort = Number(parsed['mixed-port']) || applyPortOffset(fallbackGenOpts.portMixed, fallbackGenOpts.portOffset);
  const officePort = Number(parsed.listeners?.[0]?.port) || applyPortOffset(fallbackGenOpts.portOffice, fallbackGenOpts.portOffset);
  const secret = parsed.secret !== undefined ? String(parsed.secret) : fallbackGenOpts.secret;
  const tunEnable = Boolean(parsed.tun?.enable);
  return { ctlAddr, mixedPort, officePort, secret, tunEnable };
}

export async function cmdRollback({
  rt = getRuntimePaths(),
  snapshotId = null,
  offline = false,
  explicitBin = null,
  passThrough = [],
  genOpts: providedGenOpts = null,
  hubPort = DEFAULT_HUB_PORT,
  noHub = true,
  sandbox = undefined,
  probeApiFn = probeApi,
  probeTcpPortFn = probeTcpPort,
} = {}) {
  return withConfigLock(rt, async () => {
    const genOpts = providedGenOpts || parseGenArgs(passThrough);
    const rulesFile = genOpts.rulesFile || rt.rulesFile;
    const effectiveCtl = applyPortOffset(genOpts.portCtl, genOpts.portOffset);

    let kernelApiReachable = false;
    if (!offline) {
      try { kernelApiReachable = Boolean((await probeApiFn(effectiveCtl, genOpts.secret, '/version', 'GET', null, 2000))?.ok); } catch {}
    }

    // 分支 a：核心活着且控制接口可达且未指定 --offline -> 先校验快照再覆盖正式规则并热加载
    if (!offline && kernelApiReachable) {
      const readableRules = resolveRulesFile(rulesFile);
      const prevRaw = readableRules && fs.existsSync(readableRules) ? fs.readFileSync(readableRules, 'utf8') : '';
      const dstShare = rt.providersDir ? path.join(rt.providersDir, 'share-links.txt') : null;
      const prevShare = dstShare && fs.existsSync(dstShare) ? fs.readFileSync(dstShare) : null;
      const snaps = listSnapshots(rt);
      if (snapshotId || snaps.length > 0) {
        const targetId = snapshotId || snaps[0]?.id;
        if (!targetId) throw new Error('没有可用的历史快照');
        const snapDir = path.join(rt.snapshotsDir, targetId);
        if (!fs.existsSync(snapDir)) throw new Error(`未找到快照: ${targetId}`);
        const snapRules = path.join(snapDir, 'hinet-rules.yaml');
        if (!fs.existsSync(snapRules)) throw new Error(`快照缺少规则文件: ${snapRules}`);

        // 先在未改动正式 rulesFile 前完成 YAML 校验与预检，失败绝不污染现役磁盘配置
        const snapCfg = loadRulesFile(snapRules);
        const binPath = resolveBinaryPath(explicitBin, snapCfg.engine);
        await runDryRun({ ...genOpts, rulesFile: snapRules }, binPath, rt, { sandbox: sandbox !== undefined ? sandbox : !rt.sandbox });

        const restored = restoreSnapshotFiles(rt, targetId, rulesFile);
        try {
          const rel = await safeApplyAndReload(
            { ...genOpts, rulesFile },
            explicitBin,
            `rollback:${restored.restoredId}`,
            {
              rt,
              skipDryRun: true,
              sandbox: sandbox !== undefined ? sandbox : !rt.sandbox,
              previousRulesContent: prevRaw,
              probeApiFn,
              probeTcpPortFn,
            },
          );
          return { ok: true, action: 'rollback', mode: 'online', ...restored, ...rel };
        } catch (err) {
          if (err?.autoRolledBack === undefined) {
            if (prevRaw) atomicWriteFileSync(rulesFile, prevRaw);
            if (dstShare) {
              if (prevShare !== null) atomicWriteFileSync(dstShare, prevShare);
              else if (fs.existsSync(dstShare)) fs.rmSync(dstShare, { force: true });
            }
          }
          throw err;
        }
      }

      const lkgCfg = rt.lastKnownGoodDir ? path.join(rt.lastKnownGoodDir, 'runtime-config.yaml') : null;
      const lkgRules = rt.lastKnownGoodDir ? path.join(rt.lastKnownGoodDir, 'hinet-rules.yaml') : null;
      if (!lkgCfg || !fs.existsSync(lkgCfg)) {
        throw new Error('没有可用的历史快照或 last-known-good 配置');
      }
      const lkgEngine = resolveRulesEngineSafe(lkgRules);
      const binPath = resolveBinaryPath(explicitBin, lkgEngine);
      await runOfflineConfigTest(binPath, rt.workDir, lkgCfg, rt, genOpts, lkgEngine);
      if (lkgRules && fs.existsSync(lkgRules)) atomicWriteFileSync(rulesFile, fs.readFileSync(lkgRules));
      atomicWriteFileSync(rt.configFile, fs.readFileSync(lkgCfg));
      const cfgMeta = parseOfflineConfigMeta(rt.configFile, genOpts);
      const res = await probeApiFn(cfgMeta.ctlAddr, cfgMeta.secret, '/configs?force=true', 'PUT', buildReloadPayload(rt.configFile, lkgEngine), 10000);
      if (!res?.ok) throw new Error(`在线回滚 last-known-good 失败: HTTP ${res?.status ?? 'unknown'}`);
      await verifyKernelPostApply({
        ctlAddr: cfgMeta.ctlAddr,
        secret: cfgMeta.secret,
        mixedPort: cfgMeta.mixedPort,
        officePort: cfgMeta.officePort,
        expectTun: cfgMeta.tunEnable && !rt.sandbox,
        rt,
        timeoutMs: 5000,
        probeApiFn,
        probeTcpPortFn,
      });
      return { ok: true, action: 'rollback', mode: 'online', source: 'last-known-good', reloaded: true, verified: true };
    }

    // 分支 b：核心已死或接口不可达或指定 --offline -> 先离线 -t 校验再停现役核心与写配置
    let srcConfig = null;
    let srcRules = null;
    let srcShare = null;
    let source = 'last-known-good';

    if (snapshotId) {
      const snapDir = path.join(rt.snapshotsDir, snapshotId);
      srcConfig = path.join(snapDir, 'runtime-config.yaml');
      srcRules = path.join(snapDir, 'hinet-rules.yaml');
      srcShare = path.join(snapDir, 'share-links.txt');
      source = `snapshot:${snapshotId}`;
    } else {
      srcConfig = path.join(rt.lastKnownGoodDir, 'runtime-config.yaml');
      srcRules = path.join(rt.lastKnownGoodDir, 'hinet-rules.yaml');
      srcShare = path.join(rt.lastKnownGoodDir, 'share-links.txt');
      source = 'last-known-good';
    }

    if (!srcConfig || !fs.existsSync(srcConfig)) {
      const err = new Error(`离线回滚失败：未找到可用配置 ${srcConfig}`);
      err.code = 'OFFLINE_ROLLBACK_CONFIG_MISSING';
      throw err;
    }

    const offlineEngine = resolveRulesEngineSafe(srcRules);
    const binPath = resolveBinaryPath(explicitBin, offlineEngine);
    ensureSandboxGeoAssets(rt);
    // 先校验待恢复配置有效，校验失败绝不停止当前运行的核心，也不覆写磁盘配置
    await runOfflineConfigTest(binPath, rt.workDir, srcConfig, rt, genOpts, offlineEngine);
    const cfgMeta = parseOfflineConfigMeta(srcConfig, genOpts);

    const pidState = readSinglePidFile(rt.pidFile);
    if (pidState?.alive) {
      await stopPidGracefully(pidState.pid);
      await sleep(200);
    }

    atomicWriteFileSync(rt.configFile, fs.readFileSync(srcConfig));
    if (srcRules && fs.existsSync(srcRules)) {
      atomicWriteFileSync(rulesFile, fs.readFileSync(srcRules));
    }
    if (rt.providersDir) {
      const dstShare = path.join(rt.providersDir, 'share-links.txt');
      if (srcShare && fs.existsSync(srcShare)) atomicWriteFileSync(dstShare, fs.readFileSync(srcShare));
      else if (snapshotId && fs.existsSync(dstShare)) fs.rmSync(dstShare, { force: true });
    }
    const { childPid, verInfo, sysproxy } = await launchKernel(
      rt,
      binPath,
      rt.configFile,
      { ...genOpts, rulesFile },
      hubPort,
      false,
      noHub,
      {
        ctlAddr: cfgMeta.ctlAddr,
        mixedPort: cfgMeta.mixedPort,
        officePort: cfgMeta.officePort,
        secret: cfgMeta.secret,
        expectTun: cfgMeta.tunEnable && !rt.sandbox,
        skipSaveLkg: true,
        probeApiFn,
        probeTcpPortFn,
      },
    );

    return {
      ok: true,
      action: 'rollback',
      mode: 'offline',
      source,
      restoredId: snapshotId || null,
      pid: childPid,
      controller: cfgMeta.ctlAddr,
      mixedPort: cfgMeta.mixedPort,
      officePort: cfgMeta.officePort,
      configPath: rt.configFile,
      version: verInfo,
      sysproxy,
    };
  }, { reason: offline ? 'rollback-offline' : 'rollback' });
}

export async function cmdStop(rt = getRuntimePaths(), passThrough = [], hubPort = DEFAULT_HUB_PORT) {
  const genOpts = parseGenArgs(passThrough);
  const pidState = readSinglePidFile(rt.pidFile);
  let stopped = false;
  if (pidState?.alive) {
    stopped = await stopPidGracefully(pidState.pid);
  }
  if (fs.existsSync(rt.pidFile)) fs.rmSync(rt.pidFile, { force: true });
  if (!rt.sandbox) {
    cleanupOrphanWinHiNetProcesses([], resolveGsudoPath());
    if (process.platform === 'win32') disableSysProxy(`127.0.0.1:${genOpts.portMixed}`);
  }

  let hubStopped = false;
  const hubPidState = readSinglePidFile(rt.hubPidFile);
  if (hubPidState?.alive && hubPidState.pid !== process.pid) {
    hubStopped = await stopPidGracefully(hubPidState.pid);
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
  const ctlAddr = overrideCtl || applyPortOffset(genOpts.portCtl, genOpts.portOffset);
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
    mixedPort: applyPortOffset(genOpts.portMixed, genOpts.portOffset), officePort: applyPortOffset(genOpts.portOffice, genOpts.portOffset), configPath: rt.configFile, logPath: rt.logFile,
  };
}

export async function cmdDoctor(explicitBin = null, passThrough = [], rt = getRuntimePaths(), { portOffset = 0, skipSysProxy = false } = {}) {
  const genOpts = parseGenArgs(passThrough);
  const facts = loadNetworkFacts({ ...genOpts, skipAdapterProbe: true });
  const rulesEngine = resolveRulesEngineSafe(genOpts.rulesFile || rt.rulesFile);
  let binPath = null;
  try { binPath = resolveBinaryPath(explicitBin, rulesEngine); } catch {}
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
  if (rulesEngine === 'concord' && !rules['geoip.metadb'].exists) issues.push('missing_geoip_metadb');
  if (process.platform === 'win32' && (!wintunPath || !fs.existsSync(wintunPath))) issues.push('missing_wintun_dll');
  if (!pCtl) issues.push(`port_down_${ctlPort}`);
  if (!pMixed) issues.push(`port_down_${mixedPort}`);
  if (!pOffice) issues.push(`port_down_${officePort}`);
  if (winBatch.legacyTasks.length > 0) issues.push(`legacy_tasks:${winBatch.legacyTasks.join(',')}`);
  const weakHostEnabledList = Array.isArray(winBatch.weakHostEnabledAdapters) ? winBatch.weakHostEnabledAdapters : [];
  if (weakHostEnabledList.length > 0) {
    issues.push(`weak_host_send_enabled:${weakHostEnabledList.join(',')}`);
  }
  const extraProcs = rt.sandbox ? 0 : countExtraNonSandboxHinetProcs(winBatch.hinetManagerProcs);
  if (extraProcs > 0) issues.push(`orphan_hinet_processes:${extraProcs}`);
  const liveKernelPid = !rt.sandbox && pCtl
    ? (winBatch.hinetManagerProcs.find((p) => p.listeningPorts.includes(ctlPort))?.pid || readSinglePidFile(rt.pidFile)?.pid || null)
    : null;
  const kernelPathCheck = (!rt.sandbox && pCtl) ? inspectKernelPathMismatch(rt, liveKernelPid) : { mismatch: false, reason: null };
  if (kernelPathCheck.mismatch) issues.push(`kernel_path_mismatch:${kernelPathCheck.reason}`);

  const rulesFresh = Boolean(
    rules['gfw.mrs'].exists && rules['cn-domain.mrs'].exists && rules['cn-ip.mrs'].exists
    && (rules['gfw.mrs'].ageDays == null || rules['gfw.mrs'].ageDays <= 14),
  );
  return {
    ok: issues.length === 0, action: 'doctor', engine: rulesEngine, sandbox: rt.sandbox, issues,
    binary: { exists: Boolean(binPath), path: binPath },
    wintun: { exists: Boolean(wintunPath && fs.existsSync(wintunPath)), path: wintunPath },
    gsudo: { available: Boolean(gsudoPath), path: gsudoPath },
    sysproxy, rules,
    assets: {
      geoipMetadb: Boolean(rules['geoip.metadb'].exists),
      geoipDat: Boolean(rules['geoip.dat'].exists),
      rulesFresh,
    },
    subCache: inspectFileFreshness(rt.subCacheFile),
    ports: { ...(portOffset === 0 ? { 10820: p10820 } : {}), [officePort]: pOffice, [mixedPort]: pMixed, [ctlPort]: pCtl, [hubPort]: pHub },
    adapters: winBatch.adapters,
    weakHostEnabledAdapters: weakHostEnabledList,
    weakHostDisabledAdapters: [],
    weakHostSendWarning: weakHostEnabledList.length > 0 ? `非 TUN 网卡 WeakHostSend=Enabled（${weakHostEnabledList.join(', ')}），会导致双网卡绑定失效、TUN 回环风暴与办公超时，请以管理员执行 rescue.cmd --native 或恢复为 Disabled` : null,
    legacyTasks: { residual: winBatch.legacyTasks },
    processCounts: { hinetManager: winBatch.hinetManagerProcs.length, hinetDesktop: winBatch.hinetDesktopCount },
    kernelPathCheck,
  };
}

export async function cmdUpdateRules(explicitBin = null, passThrough = [], rt = getRuntimePaths(), { execFileFn = execFileAsync } = {}) {
  return withConfigLock(rt, async () => {
    const targets = [
      ['gfw.mrs', path.join(rt.rulesDir, 'gfw.mrs'), 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/gfw.mrs'],
      ['cn-domain.mrs', rt.cnDomainFile, 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs'],
      ['cn-ip.mrs', rt.cnIpFile, 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs'],
      ['private-domain.mrs', path.join(rt.rulesDir, 'private-domain.mrs'), 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs'],
      ['geoip.metadb', rt.geoipMetadbFile, 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.metadb'],
      ['geoip.dat', rt.geoipDatFile, 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat'],
    ];
    const staged = await Promise.all(targets.map(async ([name, dest, url]) => {
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      const tmp = `${dest}.tmp-${process.pid}-${Date.now()}`;
      const r = await execFileFn('curl', ['-fsSL', '-4', '--max-time', '25', url, '-o', tmp], { timeout: 30000 });
      if (r.ok && fs.existsSync(tmp) && fs.statSync(tmp).size > 0) {
        return { name, dest, tmp, ok: true, size: fs.statSync(tmp).size };
      }
      if (fs.existsSync(tmp)) fs.rmSync(tmp, { force: true });
      return { name, dest, tmp: null, ok: false, error: r.stderr || `exit=${r.code}` };
    }));
    const allOk = staged.every((r) => r.ok);
    const results = [];
    if (allOk) {
      // 全部文件下载校验通过后再统一切换，杜绝新旧规则库混杂
      for (const item of staged) {
        fs.renameSync(item.tmp, item.dest);
        results.push({ name: item.name, ok: true, path: item.dest, size: item.size });
      }
    } else {
      for (const item of staged) {
        if (item.tmp && fs.existsSync(item.tmp)) {
          try { fs.rmSync(item.tmp, { force: true }); } catch {}
        }
        results.push({ name: item.name, ok: item.ok, path: item.dest, ...(item.ok ? { size: item.size, committed: false } : { error: item.error }) });
      }
    }
    const st = await cmdStatus(passThrough, null, rt);
    const reloadRes = (st.running && allOk) ? await safeApplyAndReload(parseGenArgs(passThrough), explicitBin, 'update-rules', { rt }) : null;
    return { ok: allOk, action: 'update-rules', results, reloaded: Boolean(reloadRes?.reloaded), pid: reloadRes?.pid ?? st.pid };
  }, { reason: 'update-rules' });
}

export async function cmdDevSandbox(action = 'status', explicitBin = null, passThrough = []) {
  const OFFSET = 10000;
  const hubPort = DEFAULT_HUB_PORT + OFFSET;
  const sbCtl = `127.0.0.1:${19090 + OFFSET}`;
  const defaults = getDefaultPaths();
  const sandboxDir = defaults.sandboxBaseDir;
  const rt = getRuntimePaths(sandboxDir, { dataDir: defaults.dataDir });
  if (action === 'status') {
    const st = await cmdStatus(passThrough, sbCtl, rt, hubPort);
    const corePid = readSinglePidFile(rt.pidFile);
    const hubPid = readSinglePidFile(rt.hubPidFile);
    return { ok: true, action: 'dev-sandbox:status', sandboxDir, running: Boolean(corePid?.alive || st.apiReachable), pid: corePid?.alive ? corePid.pid : null, hubRunning: Boolean(hubPid?.alive), hubPid: hubPid?.alive ? hubPid.pid : null, controller: sbCtl, hubUrl: `http://127.0.0.1:${hubPort}/` };
  }
  if (action === 'stop') {
    const hubPid = readSinglePidFile(rt.hubPidFile);
    if (hubPid?.alive) await stopPidGracefully(hubPid.pid);
    if (fs.existsSync(rt.hubPidFile)) fs.rmSync(rt.hubPidFile, { force: true });
    const core = await cmdStop(rt, passThrough);
    return { ok: true, action: 'dev-sandbox:stop', sandboxDir, core };
  }
  fs.mkdirSync(rt.sandboxDir, { recursive: true });
  fs.mkdirSync(rt.providersDir, { recursive: true });
  const srcRules = resolveRulesFile(defaults.rulesFile, defaults);
  atomicWriteFileSync(rt.rulesFile, fs.readFileSync(srcRules));
  ensureSandboxGeoAssets(rt);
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
  const defaults = getDefaultPaths();
  const rt = sandbox ? getRuntimePaths(defaults.sandboxBaseDir, { dataDir: defaults.dataDir }) : getRuntimePaths();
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
    if (st?.alive) stopped = await stopPidGracefully(st.pid);
    if (fs.existsSync(pidFile)) fs.rmSync(pidFile, { force: true });
    return { ok: true, action: 'desktop:stop', sandbox, stopped, pid: st?.pid ?? null };
  }
  if (!fs.existsSync(desktopExe)) throw new Error(`未找到 HiNetDesktop.exe: ${desktopExe}`);
  fs.mkdirSync(rt.tmpDir, { recursive: true });
  const existing = readSinglePidFile(pidFile);
  const c = spawn(desktopExe, ['--hub-url', effectiveHubUrl, ...(minimized ? ['--minimized'] : [])], getDesktopSpawnOptions(minimized));
  c.unref();
  if (!existing?.alive) atomicWriteFileSync(pidFile, `${c.pid}\n`);
  return { ok: true, action: 'desktop:start', sandbox, pid: c.pid, hubUrl: effectiveHubUrl, minimized, desktopExe };
}

export {
  atomicWriteFileSync,
  filterOrphanPids,
  countExtraNonSandboxHinetProcs,
  listWinHiNetProcesses,
  cleanupOrphanWinHiNetProcesses,
};
