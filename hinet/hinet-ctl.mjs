#!/usr/bin/env node
/**
 * HiNetManager 纯 Node 服务控制器 (GPL-3.0)
 *
 * 子命令: start | stop | restart | status | reload | gen-config
 * 零外部 npm 依赖，零硬编码个人绝对路径，支持 Windows TUN gsudo 提权与优雅停止。
 */

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateConfig, getDefaultPaths, parseGenArgs } from './gen-config.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function getRuntimePaths() {
  const defaults = getDefaultPaths();
  const devLogs = process.env.DEV_LOGS?.trim() || path.join(defaults.devTmp, 'logs');
  const tmpDir = path.join(defaults.devTmp, 'HiNetManager');
  const logDir = path.join(devLogs, 'HiNetManager');
  const workDir = path.join(defaults.devCache, 'HiNetManager');

  return {
    ...defaults,
    tmpDir,
    logDir,
    workDir,
    pidFile: path.join(tmpDir, 'HiNetManager.pid'),
    metaFile: path.join(tmpDir, 'HiNetManager.meta.json'),
    configFile: path.join(tmpDir, 'runtime-config.yaml'),
    logFile: path.join(logDir, 'HiNetManager.log')
  };
}

function resolveBinaryPath(explicitBin) {
  const exeName = process.platform === 'win32' ? 'HiNetManager.exe' : 'HiNetManager';
  const candidates = [
    explicitBin,
    process.env.HINET_BIN?.trim(),
    path.join(REPO_ROOT, 'bin', exeName),
    path.join(REPO_ROOT, exeName),
    path.join(REPO_ROOT, 'bin', 'HiNetManager')
  ].filter(Boolean);

  for (const p of candidates) {
    if (fs.existsSync(p)) return path.resolve(p);
  }
  throw new Error(`未找到 HiNetManager 可执行文件，已检查: ${candidates.join(', ')}`);
}

function resolveGsudoPath() {
  if (process.platform !== 'win32') return null;
  const candidates = [
    process.env.GSUDO_PATH?.trim(),
    'C:\\Program Files\\gsudo\\Current\\sudo.exe',
    'C:\\Program Files\\gsudo\\Current\\gsudo.exe'
  ].filter(Boolean);
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  const whereRes = spawnSync('where', ['gsudo'], { encoding: 'utf8', windowsHide: true });
  if (whereRes.status === 0) {
    const first = (whereRes.stdout || '').split(/\r?\n/)[0]?.trim();
    if (first && fs.existsSync(first)) return first;
  }
  return null;
}

function isWinAdmin() {
  if (process.platform !== 'win32') return true;
  const res = spawnSync('net', ['session'], { encoding: 'utf8', windowsHide: true });
  return res.status === 0;
}

function printHelp() {
  console.log(`用法: node hinet/hinet-ctl.mjs <子命令> [选项]

子命令:
  start       生成并校验配置，启动 HiNetManager（默认后台运行，--foreground 前台托管）
  stop        停止运行的 HiNetManager（Windows TUN 自动经 gsudo 清理）并清理 PID 文件
  restart     重启 HiNetManager（stop + start）
  status      检查进程存活、Controller API 与 WebUI 状态
  reload      重新生成并离线校验配置，通过后原子替换并热重载（保持原 PID）
  gen-config  仅生成并执行 -t 离线校验，不启动服务
  update-rules 原子更新 cn-domain.mrs/cn-ip.mrs/geoip.metadb/geoip.dat 并自动热重载
  doctor      一键只读全面体检（文件、新鲜度、端口、gsudo、残留任务、网卡）

常用选项:
  --foreground              前台运行（仅 start 有效，供 hi-runtime 托管）
  --bin <path>              指定 HiNetManager 二进制路径
  --platform <wsl|windows>  目标平台（Windows 默认 windows，Linux 默认 wsl）
  --port-ctl <host:port>    Controller/WebUI 地址（默认: 127.0.0.1:19090）
  --port-mixed <port>       Mixed 代理端口（默认: 17890）
  --port-office <port>      Office 专用口（默认: 17820）
  --secret <str>            Controller API 密钥
  --rules <path>            外部规则 YAML 路径
  --sub-cred <cred-id>      覆盖凭据 ID 读取私有订阅
  --sub-file <path>         从本地 YAML 文件合并订阅节点
  --out <path>              指定输出配置文件路径`);
}

function splitCtlArgs(argv) {
  let foreground = false;
  let binPath = null;
  const passThrough = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--foreground') {
      foreground = true;
    } else if (arg === '--bin' && i + 1 < argv.length) {
      binPath = argv[++i];
    } else {
      passThrough.push(arg);
    }
  }
  return { foreground, binPath, passThrough };
}

function buildSafeEnv(genOpts, configPath = null) {
  const safeList = [
    genOpts.uiDir,
    genOpts.cnIpFile ? path.dirname(genOpts.cnIpFile) : null,
    genOpts.cnDomainFile ? path.dirname(genOpts.cnDomainFile) : null,
    configPath ? path.dirname(path.resolve(configPath)) : null,
    process.env.SAFE_PATHS
  ].filter(Boolean);
  return {
    ...process.env,
    SAFE_PATHS: [...new Set(safeList)].join(path.delimiter)
  };
}

function verifyConfigWithKernel(binPath, workDir, configPath, env) {
  fs.mkdirSync(workDir, { recursive: true });
  const res = spawnSync(binPath, ['-t', '-d', workDir, '-f', configPath], {
    encoding: 'utf8',
    env,
    windowsHide: true,
    timeout: 20000
  });
  const combined = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  if (res.status !== 0 || !combined.includes('test is successful')) {
    throw new Error(`HiNetManager -t 校验失败 (exit=${res.status}): ${combined}`);
  }
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e?.code === 'EPERM';
  }
}

function readPidState(rt) {
  if (!fs.existsSync(rt.pidFile)) return null;
  const raw = fs.readFileSync(rt.pidFile, 'utf8').trim();
  const pid = Number(raw);
  if (!Number.isInteger(pid) || pid <= 0) return null;
  return { pid, alive: isPidAlive(pid) };
}

function readMeta(rt) {
  if (!fs.existsSync(rt.metaFile)) return {};
  try {
    return JSON.parse(fs.readFileSync(rt.metaFile, 'utf8'));
  } catch {
    return {};
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function probeApi(ctlAddr, secret, pathname) {
  const headers = secret ? { Authorization: `Bearer ${secret}` } : {};
  return fetch(`http://${ctlAddr}${pathname}`, {
    headers,
    signal: AbortSignal.timeout(2000)
  });
}

async function waitForReady(ctlAddr, secret, pid, timeoutMs = 12000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = '';
  while (Date.now() < deadline) {
    if (pid && !isPidAlive(pid)) {
      throw new Error(`HiNetManager 进程 (pid=${pid}) 已提前退出，请检查日志`);
    }
    try {
      const verRes = await probeApi(ctlAddr, secret, '/version');
      const uiRes = await probeApi(ctlAddr, secret, '/ui/');
      if (verRes.ok && uiRes.ok) {
        return await verRes.json();
      }
      lastErr = `HTTP version=${verRes.status}, ui=${uiRes.status}`;
    } catch (err) {
      lastErr = err?.message || String(err);
    }
    await sleep(250);
  }
  throw new Error(`等待 Controller/WebUI 就绪超时 (${timeoutMs}ms): ${lastErr}`);
}

function findWinHiNetPid() {
  if (process.platform !== 'win32') return null;
  const res = spawnSync(
    'powershell',
    ['-NoProfile', '-Command', "(Get-Process -Name 'HiNetManager' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Id)"],
    { encoding: 'utf8', windowsHide: true, timeout: 5000 }
  );
  const pid = Number((res.stdout || '').trim());
  return Number.isInteger(pid) && pid > 0 ? pid : null;
}

function killWinProcessTree(pid, gsudoPath) {
  const tryNormal = spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 5000
  });
  if (tryNormal.status === 0) return true;
  if (gsudoPath) {
    const trySudo = spawnSync(gsudoPath, ['taskkill', '/PID', String(pid), '/T', '/F'], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 8000
    });
    if (trySudo.status === 0) return true;
  }
  return false;
}

async function cmdGenConfig(passThrough, explicitBin) {
  const rt = getRuntimePaths();
  const genOpts = parseGenArgs(passThrough);
  const targetOut = genOpts.out || rt.configFile;
  genOpts.out = targetOut;

  const binPath = resolveBinaryPath(explicitBin);
  const { summary } = await generateConfig(genOpts);
  verifyConfigWithKernel(binPath, rt.workDir, targetOut, buildSafeEnv(genOpts, targetOut));

  return { ...summary, configTest: 'passed', binPath };
}

async function cmdStart(foreground, explicitBin, passThrough) {
  const rt = getRuntimePaths();
  const existing = readPidState(rt);
  if (existing?.alive) {
    throw new Error(`HiNetManager 已在运行中 (pid=${existing.pid})，请先 stop 或使用 restart/reload`);
  }
  if (existing && !existing.alive && fs.existsSync(rt.pidFile)) {
    fs.rmSync(rt.pidFile, { force: true });
  }

  const genOpts = parseGenArgs(passThrough);
  const targetConfig = genOpts.out || rt.configFile;
  const tmpCheckFile = path.join(rt.tmpDir, `runtime-config.check-${process.pid}.yaml`);
  const binPath = resolveBinaryPath(explicitBin);
  const safeEnv = buildSafeEnv(genOpts, targetConfig);

  fs.mkdirSync(rt.tmpDir, { recursive: true });
  fs.mkdirSync(rt.logDir, { recursive: true });
  fs.mkdirSync(rt.workDir, { recursive: true });

  const { summary } = await generateConfig({ ...genOpts, out: tmpCheckFile });
  try {
    verifyConfigWithKernel(binPath, rt.workDir, tmpCheckFile, safeEnv);
    fs.mkdirSync(path.dirname(targetConfig), { recursive: true });
    fs.renameSync(tmpCheckFile, targetConfig);
  } finally {
    if (fs.existsSync(tmpCheckFile)) fs.rmSync(tmpCheckFile, { force: true });
  }

  const needElevate = process.platform === 'win32' && summary.tunEnabled && !isWinAdmin();
  const gsudoPath = needElevate ? resolveGsudoPath() : null;
  if (needElevate && !gsudoPath) {
    throw new Error('Windows 下启用了 TUN 模式且当前非管理员，但未找到 gsudo (sudo.exe)');
  }

  const spawnCmd = needElevate ? gsudoPath : binPath;
  const spawnArgs = needElevate
    ? ['--direct', binPath, '-d', rt.workDir, '-f', targetConfig]
    : ['-d', rt.workDir, '-f', targetConfig];

  const meta = {
    binPath,
    configPath: targetConfig,
    controller: genOpts.portCtl,
    mixedPort: genOpts.portMixed,
    officePort: genOpts.portOffice,
    uiDir: genOpts.uiDir,
    secretSet: Boolean(genOpts.secret),
    platform: genOpts.platform,
    elevated: needElevate
  };

  if (foreground) {
    const child = spawn(spawnCmd, spawnArgs, {
      stdio: 'inherit',
      windowsHide: true,
      env: safeEnv
    });
    fs.writeFileSync(rt.pidFile, `${child.pid}\n`, 'utf8');
    fs.writeFileSync(rt.metaFile, JSON.stringify(meta, null, 2), 'utf8');

    const cleanupChild = () => {
      if (process.platform === 'win32') {
        const realPid = findWinHiNetPid();
        if (realPid) killWinProcessTree(realPid, resolveGsudoPath());
        if (child.pid && isPidAlive(child.pid)) killWinProcessTree(child.pid, resolveGsudoPath());
      } else if (child.pid && isPidAlive(child.pid)) {
        child.kill('SIGTERM');
      }
    };
    process.on('SIGINT', cleanupChild);
    process.on('SIGTERM', cleanupChild);

    const exitCode = await new Promise((resolve) => {
      child.on('exit', (code) => resolve(code ?? 0));
    });
    fs.rmSync(rt.pidFile, { force: true });
    process.exit(exitCode);
  }

  const logFd = fs.openSync(rt.logFile, 'a');
  const child = spawn(spawnCmd, spawnArgs, {
    detached: true,
    stdio: ['ignore', logFd, logFd],
    windowsHide: true,
    env: safeEnv
  });
  fs.closeSync(logFd);
  child.unref();

  await waitForReady(genOpts.portCtl, genOpts.secret, needElevate ? null : child.pid);
  const realPid = needElevate ? (findWinHiNetPid() || child.pid) : child.pid;

  fs.writeFileSync(rt.pidFile, `${realPid}\n`, 'utf8');
  fs.writeFileSync(rt.metaFile, JSON.stringify(meta, null, 2), 'utf8');

  const verRes = await probeApi(genOpts.portCtl, genOpts.secret, '/version');
  const versionInfo = verRes.ok ? await verRes.json() : null;

  return {
    ok: true,
    action: 'start',
    pid: realPid,
    elevated: needElevate,
    version: versionInfo,
    webuiUrl: `http://${genOpts.portCtl}/ui/`,
    controller: genOpts.portCtl,
    mixedPort: genOpts.portMixed,
    officePort: genOpts.portOffice,
    configPath: targetConfig,
    logPath: rt.logFile,
    summary
  };
}

async function cmdStop() {
  const rt = getRuntimePaths();
  const state = readPidState(rt);
  const gsudoPath = resolveGsudoPath();

  if (process.platform === 'win32') {
    let stopped = false;
    let targetPid = state?.pid || null;
    if (targetPid && isPidAlive(targetPid)) {
      stopped = killWinProcessTree(targetPid, gsudoPath) || stopped;
    }
    const winKernelPid = findWinHiNetPid();
    if (winKernelPid) {
      targetPid = winKernelPid;
      stopped = killWinProcessTree(winKernelPid, gsudoPath) || stopped;
    }
    if (fs.existsSync(rt.pidFile)) fs.rmSync(rt.pidFile, { force: true });
    return {
      ok: true,
      action: 'stop',
      stopped,
      pid: targetPid,
      ...(stopped ? {} : { reason: '未检测到运行中的 HiNetManager 进程' })
    };
  }

  if (!state) {
    return { ok: true, action: 'stop', stopped: false, reason: 'pid 文件不存在' };
  }
  if (!state.alive) {
    fs.rmSync(rt.pidFile, { force: true });
    return { ok: true, action: 'stop', stopped: false, pid: state.pid, reason: '进程已不在运行，已清理陈旧 pid 文件' };
  }

  process.kill(state.pid, 'SIGTERM');
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline && isPidAlive(state.pid)) {
    await sleep(150);
  }
  if (isPidAlive(state.pid)) {
    process.kill(state.pid, 'SIGKILL');
    await sleep(200);
  }
  fs.rmSync(rt.pidFile, { force: true });

  return { ok: true, action: 'stop', stopped: true, pid: state.pid };
}

async function cmdStatus(passThrough) {
  const rt = getRuntimePaths();
  const opts = parseGenArgs(passThrough);
  const meta = readMeta(rt);
  const ctlAddr = passThrough.includes('--port-ctl') ? opts.portCtl : (meta.controller || opts.portCtl);
  const state = readPidState(rt);

  let effectivePid = state?.alive ? state.pid : null;
  if (!effectivePid && process.platform === 'win32') {
    effectivePid = findWinHiNetPid();
  }

  let apiOk = false;
  let uiOk = false;
  let version = null;

  try {
    const verRes = await probeApi(ctlAddr, opts.secret, '/version');
    if (verRes.ok) {
      apiOk = true;
      version = await verRes.json();
    }
    const uiRes = await probeApi(ctlAddr, opts.secret, '/ui/');
    uiOk = uiRes.ok;
  } catch {
    apiOk = false;
  }

  return {
    ok: true,
    action: 'status',
    running: Boolean(effectivePid || apiOk),
    pid: effectivePid,
    apiReachable: apiOk,
    webuiReachable: uiOk,
    version,
    webuiUrl: `http://${ctlAddr}/ui/`,
    controller: ctlAddr,
    mixedPort: meta.mixedPort || opts.portMixed,
    officePort: meta.officePort || opts.portOffice,
    configPath: meta.configPath || rt.configFile,
    logPath: rt.logFile
  };
}

async function cmdReload(explicitBin, passThrough) {
  const rt = getRuntimePaths();
  const statusBefore = await cmdStatus(passThrough);
  if (!statusBefore.running) {
    throw new Error('HiNetManager 当前未运行，无法执行热重载');
  }

  const meta = readMeta(rt);
  const genOpts = parseGenArgs(passThrough);
  const ctlAddr = passThrough.includes('--port-ctl') ? genOpts.portCtl : (meta.controller || genOpts.portCtl);
  const targetConfig = genOpts.out || meta.configPath || rt.configFile;
  const tmpReloadFile = path.join(rt.tmpDir, `runtime-config.reload-${process.pid}.yaml`);
  const binPath = resolveBinaryPath(explicitBin || meta.binPath);
  const safeEnv = buildSafeEnv(genOpts, targetConfig);

  const { summary } = await generateConfig({ ...genOpts, portCtl: ctlAddr, out: tmpReloadFile });
  try {
    verifyConfigWithKernel(binPath, rt.workDir, tmpReloadFile, safeEnv);
    fs.mkdirSync(path.dirname(targetConfig), { recursive: true });
    fs.renameSync(tmpReloadFile, targetConfig);
  } finally {
    if (fs.existsSync(tmpReloadFile)) fs.rmSync(tmpReloadFile, { force: true });
  }

  const headers = { 'Content-Type': 'application/json' };
  if (genOpts.secret) headers.Authorization = `Bearer ${genOpts.secret}`;

  const res = await fetch(`http://${ctlAddr}/configs?force=true`, {
    method: 'PUT',
    headers,
    body: JSON.stringify({ path: targetConfig }),
    signal: AbortSignal.timeout(8000)
  });

  if (!res.ok) {
    const errBody = await res.text().catch(() => '');
    throw new Error(`Controller 热重载失败: HTTP ${res.status} ${errBody}`);
  }

  const statusAfter = await cmdStatus(passThrough);
  return {
    ok: true,
    action: 'reload',
    reloaded: true,
    pid: statusAfter.pid || statusBefore.pid,
    pidUnchanged: statusAfter.pid === statusBefore.pid,
    configPath: targetConfig,
    summary
  };
}

function probeTcpPort(port, host = '127.0.0.1', timeoutMs = 400) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let settled = false;
    const done = (up) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(up);
    };
    socket.setTimeout(timeoutMs);
    socket.on('connect', () => done(true));
    socket.on('timeout', () => done(false));
    socket.on('error', () => done(false));
  });
}

function inspectFileFreshness(filePath) {
  if (!fs.existsSync(filePath)) {
    return { exists: false, path: filePath, sizeBytes: 0, ageDays: null };
  }
  const st = fs.statSync(filePath);
  const ageDays = Number(((Date.now() - st.mtimeMs) / 86400000).toFixed(2));
  return { exists: true, path: filePath, sizeBytes: st.size, ageDays };
}

function checkLegacyTasks() {
  if (process.platform !== 'win32') return { checked: false, residual: [] };
  const residual = [];
  for (const tn of ['\\mihomo-party', '\\v2rayN']) {
    const res = spawnSync('schtasks.exe', ['/Query', '/TN', tn], { encoding: 'utf8', windowsHide: true, timeout: 4000 });
    if (res.status === 0) residual.push(tn);
  }
  return { checked: true, residual };
}

function checkWinAdapters() {
  if (process.platform !== 'win32') return { checked: false, adapters: {} };
  const res = spawnSync(
    'powershell',
    ['-NoProfile', '-Command', "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name, Status | ConvertTo-Json -Compress"],
    { encoding: 'utf8', windowsHide: true, timeout: 5000 }
  );
  if (res.status !== 0 || !(res.stdout || '').trim()) {
    return { checked: false, adapters: {} };
  }
  try {
    const raw = JSON.parse(res.stdout.trim());
    const list = Array.isArray(raw) ? raw : [raw];
    const map = {};
    for (const item of list) {
      if (item?.Name) map[item.Name] = String(item.Status || '');
    }
    return {
      checked: true,
      adapters: {
        office: map['办公'] || 'Missing',
        public: map['NET'] || 'Missing',
        metaTun: map['Meta'] || 'Missing'
      }
    };
  } catch {
    return { checked: false, adapters: {} };
  }
}

async function cmdDoctor(explicitBin, passThrough) {
  const rt = getRuntimePaths();
  let binPath = null;
  let binExists = false;
  try {
    binPath = resolveBinaryPath(explicitBin);
    binExists = fs.existsSync(binPath);
  } catch {
    binExists = false;
  }

  const wintunBin = binPath ? path.join(path.dirname(binPath), 'wintun.dll') : null;
  const wintunCache = path.join(rt.workDir, 'wintun.dll');
  const gsudoPath = resolveGsudoPath();

  const files = {
    binary: { exists: binExists, path: binPath },
    wintunBin: process.platform === 'win32' ? { exists: Boolean(wintunBin && fs.existsSync(wintunBin)), path: wintunBin } : { skipped: true },
    wintunCache: process.platform === 'win32' ? { exists: fs.existsSync(wintunCache), path: wintunCache } : { skipped: true },
    cnDomainMrs: inspectFileFreshness(rt.cnDomainFile),
    cnIpMrs: inspectFileFreshness(rt.cnIpFile),
    geoipMetadb: inspectFileFreshness(path.join(rt.workDir, 'geoip.metadb')),
    geoipDat: inspectFileFreshness(path.join(rt.workDir, 'geoip.dat')),
    subCacheYaml: inspectFileFreshness(rt.subCacheFile)
  };

  const portChecks = await Promise.all([19090, 17890, 17820, 10820].map(async (p) => [p, await probeTcpPort(p)]));
  const ports = Object.fromEntries(portChecks);
  const status = await cmdStatus(passThrough);
  const legacyTasks = checkLegacyTasks();
  const adapters = checkWinAdapters();

  const issues = [];
  if (!binExists) issues.push('missing_binary');
  if (process.platform === 'win32' && !files.wintunBin.exists && !files.wintunCache.exists) issues.push('missing_wintun_dll');
  if (process.platform === 'win32' && !gsudoPath) issues.push('missing_gsudo');
  if (!files.cnDomainMrs.exists || !files.cnIpMrs.exists) issues.push('missing_mrs_rules');
  for (const [p, up] of portChecks) {
    if (!up) issues.push(`port_${p}_down`);
  }
  if (legacyTasks.residual.length > 0) issues.push(`legacy_tasks_present:${legacyTasks.residual.join(',')}`);
  if (adapters.checked && adapters.adapters.metaTun !== 'Up') issues.push(`meta_tun_${adapters.adapters.metaTun}`);

  return {
    ok: issues.length === 0,
    action: 'doctor',
    platform: process.platform,
    issues,
    running: status.running,
    pid: status.pid,
    gsudo: process.platform === 'win32' ? { available: Boolean(gsudoPath), path: gsudoPath } : { skipped: true },
    ports,
    legacyTasks,
    adapters,
    files
  };
}

function downloadWithFallback(urls, destPath) {
  const tmpPath = `${destPath}.tmp-${process.pid}`;
  fs.mkdirSync(path.dirname(destPath), { recursive: true });
  let lastErr = '';
  for (const url of urls) {
    const res = spawnSync('curl', ['-4', '-fSL', '--connect-timeout', '10', '--max-time', '60', url, '-o', tmpPath], {
      encoding: 'utf8',
      windowsHide: true
    });
    if (res.status === 0 && fs.existsSync(tmpPath) && fs.statSync(tmpPath).size > 1024) {
      const sizeBytes = fs.statSync(tmpPath).size;
      fs.renameSync(tmpPath, destPath);
      return { ok: true, path: destPath, sizeBytes, source: url };
    }
    lastErr = (res.stderr || '').trim().slice(0, 180) || `exit=${res.status}`;
    if (fs.existsSync(tmpPath)) fs.rmSync(tmpPath, { force: true });
  }
  return { ok: false, path: destPath, error: lastErr };
}

async function cmdUpdateRules(explicitBin, passThrough) {
  const rt = getRuntimePaths();
  const targets = [
    {
      name: 'cn-domain.mrs',
      dest: rt.cnDomainFile,
      urls: [
        'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs',
        'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs'
      ]
    },
    {
      name: 'cn-ip.mrs',
      dest: rt.cnIpFile,
      urls: [
        'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs',
        'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.mrs'
      ]
    },
    {
      name: 'geoip.metadb',
      dest: path.join(rt.workDir, 'geoip.metadb'),
      urls: [
        'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.metadb',
        'https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geoip.metadb'
      ]
    },
    {
      name: 'geoip.dat',
      dest: path.join(rt.workDir, 'geoip.dat'),
      urls: [
        'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat',
        'https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geoip.dat'
      ]
    }
  ];

  const results = targets.map((t) => ({ name: t.name, ...downloadWithFallback(t.urls, t.dest) }));
  const allOk = results.every((r) => r.ok);

  let reloadResult = null;
  const st = await cmdStatus(passThrough);
  if (st.running) {
    reloadResult = await cmdReload(explicitBin, passThrough);
  }

  return {
    ok: allOk,
    action: 'update-rules',
    results,
    reloaded: Boolean(reloadResult?.reloaded),
    pid: reloadResult?.pid ?? st.pid
  };
}

async function main() {
  const [subcmd, ...rest] = process.argv.slice(2);
  if (!subcmd || subcmd === '--help' || subcmd === '-h') {
    printHelp();
    return;
  }

  const { foreground, binPath, passThrough } = splitCtlArgs(rest);

  let out;
  if (subcmd === 'gen-config') {
    out = await cmdGenConfig(passThrough, binPath);
  } else if (subcmd === 'start') {
    out = await cmdStart(foreground, binPath, passThrough);
  } else if (subcmd === 'stop') {
    out = await cmdStop();
  } else if (subcmd === 'restart') {
    await cmdStop();
    out = await cmdStart(foreground, binPath, passThrough);
  } else if (subcmd === 'status') {
    out = await cmdStatus(passThrough);
  } else if (subcmd === 'reload') {
    out = await cmdReload(binPath, passThrough);
  } else if (subcmd === 'update-rules') {
    out = await cmdUpdateRules(binPath, passThrough);
  } else if (subcmd === 'doctor') {
    out = await cmdDoctor(binPath, passThrough);
  } else {
    throw new Error(`未知子命令: ${subcmd}（可用: start, stop, restart, status, reload, gen-config, update-rules, doctor）`);
  }

  console.log(JSON.stringify(out, null, 2));
  if (out && out.ok === false) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }, null, 2));
  process.exit(1);
});
