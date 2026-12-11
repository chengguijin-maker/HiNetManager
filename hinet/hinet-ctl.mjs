#!/usr/bin/env node
/**
 * HiNetManager 纯 Node 服务控制器 v2.0 (GPL-3.0)
 *
 * 子命令: start | stop | restart | status | reload | gen-config |
 *         dry-run | snapshots | rollback | set-mode | set-profile |
 *         simulate | update-rules | doctor | hub
 *
 * 内置防断网护栏：两级离线 Dry-Run + 快照回滚 + 5 秒死人开关自检 + 伴生 Hub (:19091)
 */

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import {
  applyPortOffset,
  generateConfig,
  getDefaultPaths,
  loadNetworkFacts,
  loadRulesFile,
  parseGenArgs,
  simulateTraffic
} from './gen-config.mjs';
import { disableSysProxy, enableSysProxy, querySysProxy } from './sysproxy.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const MAX_SNAPSHOTS = 15;
const DEFAULT_HUB_PORT = 19091;

export function getRuntimePaths(sandboxDir = null) {
  const defaults = getDefaultPaths();
  if (sandboxDir) {
    const root = path.resolve(sandboxDir);
    return {
      ...defaults,
      isSandbox: true,
      sandboxDir: root,
      tmpDir: root,
      logDir: root,
      workDir: root,
      providersDir: path.join(root, 'providers'),
      snapshotsDir: path.join(root, 'snapshots'),
      pidFile: path.join(root, 'HiNetManager.pid'),
      hubPidFile: path.join(root, 'hub.pid'),
      metaFile: path.join(root, 'HiNetManager.meta.json'),
      configFile: path.join(root, 'runtime-config.yaml'),
      logFile: path.join(root, 'HiNetManager.log'),
      rulesFile: path.join(root, 'rules.yaml')
    };
  }
  const devLogs = process.env.DEV_LOGS?.trim() || path.join(defaults.devTmp, 'logs');
  const tmpDir = path.join(defaults.devTmp, 'HiNetManager');
  const logDir = path.join(devLogs, 'HiNetManager');
  const workDir = path.join(defaults.devCache, 'HiNetManager');
  const snapshotsDir = path.join(workDir, 'snapshots');

  return {
    ...defaults,
    isSandbox: false,
    tmpDir,
    logDir,
    workDir,
    snapshotsDir,
    pidFile: path.join(tmpDir, 'HiNetManager.pid'),
    hubPidFile: path.join(tmpDir, 'hub.pid'),
    metaFile: path.join(tmpDir, 'HiNetManager.meta.json'),
    configFile: path.join(tmpDir, 'runtime-config.yaml'),
    logFile: path.join(logDir, 'HiNetManager.log')
  };
}

export function resolveBinaryPath(explicitBin = null) {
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
  start         生成并校验配置，启动 HiNetManager（--foreground 前台托管并伴生启动 19091 Hub）
  stop          停止运行的 HiNetManager 并清理系统代理与 PID 文件
  restart       重启 HiNetManager（stop + start）
  status        检查进程存活、Controller API 与 WebUI 状态
  reload        两级 Dry-Run 校验 → 快照 → 原子热重载 → 5 秒死人开关自检（失败自动回滚）
  dry-run       两级离线 Dry-Run 校验（Stage 1 内核 -t + Stage 2 旁路沙箱 API 探活）
  snapshots     列出历史配置快照（最多保留 15 份）
  rollback [id] 回滚至指定（或最新）快照并热重载
  set-mode <m>  安全切换接管模式（tun | system_proxy | port_only）
  set-profile <p> 安全切换场景预设（company_direct | cn_anti_gfw）
  simulate      调用 6 层规则与 DNS 模拟器（--target <domain|ip> [--process ...] [--in-port ...]）
  update-rules  原子更新 4 个 .mrs 规则集与 GeoIP 并自动触发热重载
  doctor        一键只读全面体检（二进制/wintun/sysproxy/规则/端口/gsudo/残留任务/网卡/Hub）
  hub           单独启动 HiNet 全局中心 Web 控制台 (127.0.0.1:19091)
  desktop       启动/管理 HiNetDesktop 系统托盘与 WebView2 桌面客户端（--minimized | --sandbox | --stop | --status）
  dev-sandbox   管理隔离双实例开发沙箱（start | stop | status，端口 +10000 且强制无 TUN）
  gen-config    仅生成并执行 -t 离线校验，不启动服务

常用选项:
  --foreground              前台运行（仅 start 有效，伴生启动 19091 Hub）
  --no-hub                  配合 --foreground 禁用伴生 Hub
  --no-sandbox              dry-run 仅执行 Stage 1 (-t)
  --bin <path>              指定 HiNetManager 二进制路径
  --platform <wsl|windows>  目标平台
  --port-ctl <host:port>    Controller/WebUI 地址（默认: 127.0.0.1:19090）
  --port-mixed <port>       Mixed 代理端口（默认: 17890）
  --port-office <port>      Office 专用口（默认: 17820）
  --rules <path>            外部规则 YAML 路径`);
}

function splitCtlArgs(argv) {
  let foreground = false;
  let noHub = false;
  let noSandbox = false;
  let binPath = null;
  let simTarget = null;
  let simProcess = null;
  let simInPort = null;
  const passThrough = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--foreground') foreground = true;
    else if (arg === '--no-hub') noHub = true;
    else if (arg === '--no-sandbox') noSandbox = true;
    else if (arg === '--bin' && i + 1 < argv.length) binPath = argv[++i];
    else if (arg === '--target' && i + 1 < argv.length) simTarget = argv[++i];
    else if (arg === '--process' && i + 1 < argv.length) simProcess = argv[++i];
    else if (arg === '--in-port' && i + 1 < argv.length) simInPort = argv[++i];
    else passThrough.push(arg);
  }
  return { foreground, noHub, noSandbox, binPath, simTarget, simProcess, simInPort, passThrough };
}

function buildSafeEnv(genOpts, extraDirs = []) {
  const safeList = [
    genOpts.uiDir,
    genOpts.rulesDir,
    genOpts.providersDir,
    ...extraDirs.filter(Boolean).map((p) => path.resolve(p)),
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
  return combined;
}

function allocateFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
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

export function filterOrphanPids(procs, keepPids = []) {
  const keepSet = new Set(
    (keepPids || []).map((p) => Number(p)).filter((p) => Number.isInteger(p) && p > 0)
  );
  const out = new Set();
  for (const item of procs || []) {
    const pid = typeof item === 'number' ? item : Number(item?.pid);
    if (!Number.isInteger(pid) || pid <= 0) continue;
    if (keepSet.has(pid)) continue;
    const ports = Array.isArray(item?.listeningPorts) ? item.listeningPorts.map(Number) : [];
    if (ports.includes(29090)) continue;
    out.add(pid);
  }
  return [...out].sort((a, b) => a - b);
}

export function countExtraNonSandboxHinetProcs(procs) {
  const nonSandbox = (procs || []).filter((p) => {
    const ports = Array.isArray(p?.listeningPorts) ? p.listeningPorts.map(Number) : [];
    return !ports.includes(29090);
  });
  return Math.max(0, nonSandbox.length - 1);
}

function inspectWinProcessState() {
  if (process.platform !== 'win32') {
    return { hinetManagerProcs: [], hinetDesktopCount: 0 };
  }
  const psCmd = [
    '$l=@{};',
    'Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $p=[int]$_.OwningProcess; if(-not $l.ContainsKey($p)){$l[$p]=@()}; $l[$p]+=[int]$_.LocalPort };',
    '$hm=@(Get-Process -Name "HiNetManager" -ErrorAction SilentlyContinue | ForEach-Object { $id=[int]$_.Id; [pscustomobject]@{ pid=$id; listeningPorts=@($l[$id]) } });',
    '$hd=(Get-Process -Name "HiNetDesktop" -ErrorAction SilentlyContinue | Measure-Object).Count;',
    '[pscustomobject]@{ hinetManagerProcs=$hm; hinetDesktopCount=[int]$hd } | ConvertTo-Json -Depth 4 -Compress'
  ].join(' ');
  const res = spawnSync(
    'powershell',
    ['-NoProfile', '-Command', psCmd],
    { encoding: 'utf8', windowsHide: true, timeout: 6000 }
  );
  if (res.status !== 0) {
    return { hinetManagerProcs: [], hinetDesktopCount: 0 };
  }
  try {
    const parsed = JSON.parse((res.stdout || '').trim() || '{}');
    const hm = Array.isArray(parsed.hinetManagerProcs)
      ? parsed.hinetManagerProcs
      : (parsed.hinetManagerProcs ? [parsed.hinetManagerProcs] : []);
    return {
      hinetManagerProcs: hm.map((x) => ({
        pid: Number(x.pid),
        listeningPorts: Array.isArray(x.listeningPorts) ? x.listeningPorts.map(Number) : []
      })).filter((x) => Number.isInteger(x.pid) && x.pid > 0),
      hinetDesktopCount: Number(parsed.hinetDesktopCount) || 0
    };
  } catch {
    return { hinetManagerProcs: [], hinetDesktopCount: 0 };
  }
}

export function listWinHiNetProcesses() {
  return inspectWinProcessState().hinetManagerProcs;
}

export function cleanupOrphanWinHiNetProcesses(keepPids = [], gsudoPath = resolveGsudoPath()) {
  if (process.platform !== 'win32') {
    return { ok: true, skipped: true, killed: [] };
  }
  const orphans = filterOrphanPids(listWinHiNetProcesses(), keepPids);
  if (orphans.length === 0) {
    return { ok: true, killed: [] };
  }
  const idList = orphans.join(',');
  const psCmd = `Stop-Process -Id ${idList} -Force -ErrorAction SilentlyContinue`;
  const useSudo = !isWinAdmin() && Boolean(gsudoPath);
  const cmd = useSudo ? gsudoPath : 'powershell';
  const args = useSudo
    ? ['powershell', '-NoProfile', '-Command', psCmd]
    : ['-NoProfile', '-Command', psCmd];
  spawnSync(cmd, args, { encoding: 'utf8', windowsHide: true, timeout: 8000 });
  return { ok: true, killed: orphans };
}

function findWinHiNetPid(ctlPort = 19090) {
  if (process.platform !== 'win32') return null;
  const portNum = Number(ctlPort) || 19090;
  const psCmd = `$p=(Get-NetTCPConnection -LocalPort ${portNum} -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty OwningProcess); if ($p) { $p } else { Get-Process -Name 'HiNetManager' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Id }`;
  const res = spawnSync(
    'powershell',
    ['-NoProfile', '-Command', psCmd],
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

/**
 * 两级离线 Dry-Run 校验：
 * Stage 1: HiNetManager -t 静态校验
 * Stage 2: 旁路沙箱（禁用 TUN、全动态端口）拉起 <= 4s 并验证 4 个核心 API 200
 */
export async function runDryRun(genOpts, binPath, rt, { sandbox = true } = {}) {
  fs.mkdirSync(rt.tmpDir, { recursive: true });
  fs.mkdirSync(rt.workDir, { recursive: true });

  const stage1File = path.join(rt.tmpDir, `dryrun-stage1-${process.pid}.yaml`);
  const sandboxWork = path.join(rt.tmpDir, `dryrun-sandbox-${process.pid}`);
  const stage2File = path.join(sandboxWork, 'sandbox-config.yaml');
  const safeEnv = buildSafeEnv(genOpts, [rt.tmpDir, rt.workDir, sandboxWork]);

  try {
    const { cfg, summary, yamlText } = await generateConfig({ ...genOpts, out: stage1File });
    verifyConfigWithKernel(binPath, rt.workDir, stage1File, safeEnv);

    if (!sandbox) {
      return { ok: true, stage1: 'passed', stage2: 'skipped', summary, yamlText };
    }

    fs.mkdirSync(sandboxWork, { recursive: true });
    for (const geoName of ['geoip.metadb', 'geoip.dat']) {
      const geoSrc = path.join(rt.workDir, geoName);
      const geoDst = path.join(sandboxWork, geoName);
      if (fs.existsSync(geoSrc) && !fs.existsSync(geoDst)) {
        try { fs.linkSync(geoSrc, geoDst); } catch { fs.copyFileSync(geoSrc, geoDst); }
      }
    }
    const sandboxCfg = structuredClone(cfg);
    sandboxCfg.tun = { ...(sandboxCfg.tun || {}), enable: false };
    const ctlPort = await allocateFreePort();
    const mixedPort = await allocateFreePort();
    const dnsPort = await allocateFreePort();

    sandboxCfg['mixed-port'] = mixedPort;
    sandboxCfg['external-controller'] = `127.0.0.1:${ctlPort}`;
    sandboxCfg['bind-address'] = '127.0.0.1';
    sandboxCfg['allow-lan'] = false;
    if (sandboxCfg.dns) sandboxCfg.dns.listen = `127.0.0.1:${dnsPort}`;
    if (Array.isArray(sandboxCfg.listeners)) {
      for (const l of sandboxCfg.listeners) {
        l.listen = '127.0.0.1';
        l.port = await allocateFreePort();
      }
    }

    fs.writeFileSync(stage2File, YAML.stringify(sandboxCfg, { lineWidth: 0 }), 'utf8');

    const child = spawn(binPath, ['-d', sandboxWork, '-f', stage2File], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      env: safeEnv
    });

    let stderrBuf = '';
    child.stderr?.on('data', (d) => { stderrBuf += d.toString(); });

    const sandboxCtl = `127.0.0.1:${ctlPort}`;
    const endpoints = ['/version', '/proxies', '/providers/proxies', '/providers/rules'];
    const deadline = Date.now() + 4000;
    let apiResults = null;
    let lastErr = '';

    try {
      while (Date.now() < deadline) {
        if (child.exitCode !== null) {
          throw new Error(`沙箱进程提前退出 (code=${child.exitCode}): ${stderrBuf.slice(0, 300)}`);
        }
        try {
          const checks = await Promise.all(
            endpoints.map(async (ep) => {
              const r = await probeApi(sandboxCtl, genOpts.secret, ep);
              return [ep, r.status];
            })
          );
          if (checks.every(([, st]) => st === 200)) {
            apiResults = Object.fromEntries(checks);
            break;
          }
          lastErr = JSON.stringify(Object.fromEntries(checks));
        } catch (e) {
          lastErr = e?.message || String(e);
        }
        await sleep(200);
      }

      if (!apiResults) {
        throw new Error(`Stage 2 沙箱 API 探活超时 (4000ms): ${lastErr}`);
      }
    } finally {
      if (child.exitCode === null) {
        if (process.platform === 'win32') {
          spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true });
        } else {
          child.kill('SIGTERM');
        }
      }
    }

    return {
      ok: true,
      stage1: 'passed',
      stage2: 'passed',
      sandboxApi: apiResults,
      summary,
      yamlText
    };
  } finally {
    if (fs.existsSync(stage1File)) fs.rmSync(stage1File, { force: true });
    if (fs.existsSync(sandboxWork)) fs.rmSync(sandboxWork, { recursive: true, force: true });
  }
}

export function createSnapshot(rt, rulesPath, reason = 'manual', overrideRulesContent = null) {
  fs.mkdirSync(rt.snapshotsDir, { recursive: true });
  const id = new Date().toISOString().replace(/[:.]/g, '-');
  const dir = path.join(rt.snapshotsDir, id);
  fs.mkdirSync(dir, { recursive: true });

  if (overrideRulesContent !== null && overrideRulesContent !== undefined) {
    fs.writeFileSync(path.join(dir, 'hinet-rules.yaml'), overrideRulesContent, 'utf8');
  } else if (fs.existsSync(rulesPath)) {
    fs.copyFileSync(rulesPath, path.join(dir, 'hinet-rules.yaml'));
  }

  const shareLinksPath = path.join(rt.providersDir, 'share-links.txt');
  const hasShareLinks = fs.existsSync(shareLinksPath);
  if (hasShareLinks) {
    fs.copyFileSync(shareLinksPath, path.join(dir, 'share-links.txt'));
  }

  if (fs.existsSync(rt.configFile)) {
    fs.copyFileSync(rt.configFile, path.join(dir, 'runtime-config.yaml'));
  }
  const meta = { id, createdAt: new Date().toISOString(), reason, hasShareLinks };
  fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify(meta, null, 2), 'utf8');

  // 仅保留最近 MAX_SNAPSHOTS 份
  const all = fs.readdirSync(rt.snapshotsDir).sort();
  while (all.length > MAX_SNAPSHOTS) {
    const oldest = all.shift();
    if (oldest) fs.rmSync(path.join(rt.snapshotsDir, oldest), { recursive: true, force: true });
  }
  return meta;
}

export function restoreSnapshotFiles(rt, snapshotId, rulesFile) {
  const snapDir = path.join(rt.snapshotsDir, snapshotId);
  const snapRules = path.join(snapDir, 'hinet-rules.yaml');
  if (fs.existsSync(snapRules)) {
    fs.mkdirSync(path.dirname(rulesFile), { recursive: true });
    fs.copyFileSync(snapRules, rulesFile);
  }
  const snapLinks = path.join(snapDir, 'share-links.txt');
  const targetLinks = path.join(rt.providersDir, 'share-links.txt');
  if (fs.existsSync(snapLinks)) {
    fs.mkdirSync(path.dirname(targetLinks), { recursive: true });
    fs.copyFileSync(snapLinks, targetLinks);
  } else if (fs.existsSync(targetLinks)) {
    fs.rmSync(targetLinks, { force: true });
  }
}

export function listSnapshots(rt) {
  if (!fs.existsSync(rt.snapshotsDir)) return [];
  return fs.readdirSync(rt.snapshotsDir)
    .sort()
    .reverse()
    .map((id) => {
      const metaPath = path.join(rt.snapshotsDir, id, 'meta.json');
      if (fs.existsSync(metaPath)) {
        try { return JSON.parse(fs.readFileSync(metaPath, 'utf8')); } catch { /* ignore */ }
      }
      return { id, createdAt: null, reason: 'unknown' };
    });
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

function checkWinAdapters() {
  if (process.platform !== 'win32') return { checked: false, adapters: {}, extraVirtual: [] };
  const res = spawnSync(
    'powershell',
    ['-NoProfile', '-Command', "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name, Status, InterfaceDescription | ConvertTo-Json -Compress"],
    { encoding: 'utf8', windowsHide: true, timeout: 5000 }
  );
  if (res.status !== 0 || !(res.stdout || '').trim()) {
    return { checked: false, adapters: {}, extraVirtual: [] };
  }
  try {
    const raw = JSON.parse(res.stdout.trim());
    const list = Array.isArray(raw) ? raw : [raw];
    const map = {};
    const extraVirtual = [];
    for (const item of list) {
      if (item?.Name) map[item.Name] = String(item.Status || '');
      const desc = `${item?.Name || ''} ${item?.InterfaceDescription || ''}`;
      if (item?.Status === 'Up' && /TAP|TUN|VPN|WireGuard|vEthernet \(Docker/i.test(desc) && item.Name !== 'Meta') {
        extraVirtual.push({ name: item.Name, desc: item.InterfaceDescription || '' });
      }
    }
    return {
      checked: true,
      adapters: {
        office: map['办公'] || 'Missing',
        public: map['NET'] || 'Missing',
        metaTun: map['Meta'] || 'Missing'
      },
      extraVirtual
    };
  } catch {
    return { checked: false, adapters: {}, extraVirtual: [] };
  }
}

function syncSystemProxyForMode(takeoverMode, mixedPort) {
  if (process.platform !== 'win32') return { skipped: true };
  if (takeoverMode === 'system_proxy') {
    return enableSysProxy(`127.0.0.1:${mixedPort}`);
  }
  const cur = querySysProxy();
  if (cur.enabled && cur.server.includes(`:${mixedPort}`)) {
    return disableSysProxy(cur.server);
  }
  return { skipped: true, current: cur };
}

/**
 * 5 秒死人开关自检：验证 Controller /version、TUN Meta 网卡 Up 及公网探针。
 */
async function deadManSwitchCheck(ctlAddr, secret, takeoverMode, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const ver = await probeApi(ctlAddr, secret, '/version');
      if (!ver.ok) {
        await sleep(300);
        continue;
      }
      if (process.platform === 'win32' && takeoverMode === 'tun') {
        const ad = checkWinAdapters();
        if (ad.checked && ad.adapters.metaTun !== 'Up') {
          await sleep(300);
          continue;
        }
      }
      // 公网连通性探针（国内直连 DNS 端口 TCP 或 curl 轻量探测）
      const dnsReachable = await probeTcpPort(53, '223.5.5.5', 1500);
      if (dnsReachable) {
        return { ok: true, takeoverMode, dnsReachable: true };
      }
    } catch {
      // retry
    }
    await sleep(300);
  }
  return { ok: false, error: `5 秒死人开关自检失败 (mode=${takeoverMode})` };
}

async function emergencySafeDegrade(ctlAddr, secret, rt) {
  try {
    await fetch(`http://${ctlAddr}/configs`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        ...(secret ? { Authorization: `Bearer ${secret}` } : {})
      },
      body: JSON.stringify({ tun: { enable: false } }),
      signal: AbortSignal.timeout(3000)
    });
  } catch { /* ignore */ }
  try {
    if (process.platform === 'win32') {
      disableSysProxy();
      spawnSync('ipconfig', ['/flushdns'], { windowsHide: true, timeout: 4000 });
    }
  } catch { /* ignore */ }
  if (fs.existsSync(rt.configFile)) {
    try {
      const doc = YAML.parse(fs.readFileSync(rt.configFile, 'utf8')) || {};
      if (doc.tun) doc.tun.enable = false;
      fs.writeFileSync(rt.configFile, YAML.stringify(doc, { lineWidth: 0 }), 'utf8');
    } catch { /* ignore */ }
  }
}

async function pushConfigToController(ctlAddr, secret, configPath) {
  const headers = { 'Content-Type': 'application/json' };
  if (secret) headers.Authorization = `Bearer ${secret}`;
  const res = await fetch(`http://${ctlAddr}/configs?force=true`, {
    method: 'PUT',
    headers,
    body: JSON.stringify({ path: configPath }),
    signal: AbortSignal.timeout(8000)
  });
  if (!res.ok) {
    const errBody = await res.text().catch(() => '');
    throw new Error(`Controller 热重载失败: HTTP ${res.status} ${errBody}`);
  }
}

/**
 * 安全应用入口：Dry-Run -> 快照 -> 原子写 & Reload -> 5 秒死人开关（失败自动回滚/安全降级）
 */
export async function safeApplyAndReload(genOpts, explicitBin = null, reason = 'reload', options = {}) {
  const {
    beforeRulesText = null,
    rt = getRuntimePaths(),
    skipSysProxy = false,
    forceDisableTun = false,
    portOffset = 0
  } = options;

  const offset = Number(portOffset) || Number(genOpts.portOffset) || 0;
  const effectiveGenOpts = {
    ...genOpts,
    ...(forceDisableTun ? { forceDisableTun: true } : {}),
    ...(offset ? { portOffset: offset } : {}),
    ...(rt.isSandbox ? { providersDir: rt.providersDir } : {})
  };

  const meta = readMeta(rt);
  const ctlAddr = meta.controller || applyPortOffset(effectiveGenOpts.portCtl || '127.0.0.1:19090', offset);
  const statusBefore = await cmdStatus([], ctlAddr, rt, meta.hubPort || (DEFAULT_HUB_PORT + offset));
  if (!statusBefore.running) {
    throw new Error('HiNetManager 当前未运行，无法执行热重载');
  }

  const targetConfig = effectiveGenOpts.out || meta.configPath || rt.configFile;
  const binPath = resolveBinaryPath(explicitBin || meta.binPath);

  // 1. 两级离线 Dry-Run
  const dryRes = await runDryRun(effectiveGenOpts, binPath, rt, { sandbox: true });

  // 2. 创建变更前快照（确保 rollback 能还原修改前的 hinet-rules.yaml 与 share-links.txt）
  const snapshot = createSnapshot(rt, effectiveGenOpts.rulesFile, reason, beforeRulesText);

  // 3. 原子写入新配置并热重载 + 同步系统代理
  const tmpNew = path.join(rt.tmpDir, `runtime-config.apply-${process.pid}.yaml`);
  fs.mkdirSync(path.dirname(targetConfig), { recursive: true });
  fs.writeFileSync(tmpNew, dryRes.yamlText, 'utf8');
  fs.renameSync(tmpNew, targetConfig);

  await pushConfigToController(ctlAddr, effectiveGenOpts.secret, targetConfig);
  const sysproxyResult = skipSysProxy
    ? { skipped: true, reason: 'sandbox' }
    : syncSystemProxyForMode(dryRes.summary.takeoverMode, dryRes.summary.mixedPort);

  // 4. 5 秒死人开关自检
  const checkMode = (skipSysProxy || forceDisableTun) ? 'port_only' : dryRes.summary.takeoverMode;
  const check = await deadManSwitchCheck(ctlAddr, effectiveGenOpts.secret, checkMode, 5000);
  if (!check.ok) {
    restoreSnapshotFiles(rt, snapshot.id, effectiveGenOpts.rulesFile);
    const prevCfg = path.join(rt.snapshotsDir, snapshot.id, 'runtime-config.yaml');
    if (fs.existsSync(prevCfg)) {
      fs.copyFileSync(prevCfg, targetConfig);
      try {
        await pushConfigToController(ctlAddr, effectiveGenOpts.secret, targetConfig);
      } catch { /* ignore */ }
    }
    const rollbackCheck = await deadManSwitchCheck(ctlAddr, effectiveGenOpts.secret, 'port_only', 3000);
    if (!rollbackCheck.ok && !rt.isSandbox) {
      await emergencySafeDegrade(ctlAddr, effectiveGenOpts.secret, rt);
    }
    throw new Error(`${check.error}，已自动回滚快照 ${snapshot.id}`);
  }

  const statusAfter = await cmdStatus([], ctlAddr, rt, meta.hubPort || (DEFAULT_HUB_PORT + offset));
  return {
    ok: true,
    action: reason,
    reloaded: true,
    snapshotId: snapshot.id,
    pid: statusAfter.pid || statusBefore.pid,
    pidUnchanged: statusAfter.pid === statusBefore.pid,
    configPath: targetConfig,
    sysproxy: sysproxyResult,
    summary: dryRes.summary
  };
}

async function cmdGenConfig(passThrough, explicitBin) {
  const rt = getRuntimePaths();
  const genOpts = parseGenArgs(passThrough);
  const targetOut = genOpts.out || rt.configFile;
  genOpts.out = targetOut;

  const binPath = resolveBinaryPath(explicitBin);
  const { summary } = await generateConfig(genOpts);
  verifyConfigWithKernel(binPath, rt.workDir, targetOut, buildSafeEnv(genOpts, [targetOut, rt.workDir]));

  return { ...summary, configTest: 'passed', binPath };
}

export function decideKernelStartAction({ apiOk = false, winPid = null, pidFileState = null, platform = process.platform } = {}) {
  const realPid = platform === 'win32'
    ? (winPid || (pidFileState?.alive ? pidFileState.pid : null))
    : (pidFileState?.alive ? pidFileState.pid : null);
  if (apiOk && realPid) {
    return { mode: 'adopt', realPid, stalePid: null };
  }
  if (!apiOk && platform === 'win32' && winPid) {
    return { mode: 'cleanup_stale', realPid: null, stalePid: winPid };
  }
  return { mode: 'fresh_start', realPid: null, stalePid: null };
}

export function getDesktopSpawnOptions(minimized = false) {
  return {
    detached: true,
    stdio: 'ignore',
    windowsHide: Boolean(minimized)
  };
}

async function cmdStart(foreground, noHub, explicitBin, passThrough) {
  const rt = getRuntimePaths();
  const genOpts = parseGenArgs(passThrough);
  const targetConfig = genOpts.out || rt.configFile;
  const binPath = resolveBinaryPath(explicitBin);
  const existing = readPidState(rt);

  let apiOk = false;
  try {
    const verRes = await probeApi(genOpts.portCtl, genOpts.secret, '/version');
    apiOk = verRes.ok;
  } catch {
    apiOk = false;
  }
  const winPid = process.platform === 'win32' ? findWinHiNetPid() : null;
  const decision = decideKernelStartAction({ apiOk, winPid, pidFileState: existing });

  fs.mkdirSync(rt.tmpDir, { recursive: true });
  fs.mkdirSync(rt.logDir, { recursive: true });
  fs.mkdirSync(rt.workDir, { recursive: true });

  if (decision.mode === 'adopt') {
    const meta = {
      binPath,
      configPath: targetConfig,
      controller: genOpts.portCtl,
      mixedPort: genOpts.portMixed,
      officePort: genOpts.portOffice,
      uiDir: genOpts.uiDir,
      secretSet: Boolean(genOpts.secret),
      platform: genOpts.platform,
      adopted: true
    };
    fs.writeFileSync(rt.pidFile, `${decision.realPid}\n`, 'utf8');
    fs.writeFileSync(rt.metaFile, JSON.stringify(meta, null, 2), 'utf8');

    const reloadRes = await safeApplyAndReload(genOpts, explicitBin, 'adopt-reload', { rt });
    cleanupOrphanWinHiNetProcesses([decision.realPid], resolveGsudoPath());

    if (foreground) {
      let hubHandle = null;
      if (!noHub) {
        try {
          const { startHubServer } = await import('./hub-server.mjs');
          hubHandle = await startHubServer({
            port: DEFAULT_HUB_PORT,
            ctlAddr: genOpts.portCtl,
            secret: genOpts.secret,
            rulesFile: genOpts.rulesFile
          });
        } catch (err) {
          console.error(`[warn] 伴生启动 Hub 失败: ${err?.message || err}`);
        }
      }

      let exiting = false;
      const gracefulDetach = async () => {
        if (exiting) return;
        exiting = true;
        if (hubHandle) {
          try { await hubHandle.close(); } catch { /* ignore */ }
        }
        process.exit(0);
      };
      process.on('SIGINT', gracefulDetach);
      process.on('SIGTERM', gracefulDetach);

      while (!exiting && isPidAlive(decision.realPid)) {
        await sleep(2000);
      }
      await gracefulDetach();
      return;
    }

    return {
      ok: true,
      action: 'start:adopt',
      adopted: true,
      pid: decision.realPid,
      reload: reloadRes,
      webuiUrl: `http://${genOpts.portCtl}/ui/`,
      hubUrl: `http://127.0.0.1:${DEFAULT_HUB_PORT}/`
    };
  }

  if (decision.mode === 'cleanup_stale' && decision.stalePid) {
    killWinProcessTree(decision.stalePid, resolveGsudoPath());
    await sleep(800);
  }
  if (fs.existsSync(rt.pidFile)) {
    fs.rmSync(rt.pidFile, { force: true });
  }

  const safeEnv = buildSafeEnv(genOpts, [targetConfig, rt.workDir]);

  fs.mkdirSync(rt.tmpDir, { recursive: true });
  fs.mkdirSync(rt.logDir, { recursive: true });
  fs.mkdirSync(rt.workDir, { recursive: true });

  // 启动前先做 Stage 1 离线校验
  const tmpCheckFile = path.join(rt.tmpDir, `runtime-config.check-${process.pid}.yaml`);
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
    takeoverMode: summary.takeoverMode,
    elevated: needElevate
  };

  if (foreground) {
    let hubHandle = null;
    if (!noHub) {
      try {
        const { startHubServer } = await import('./hub-server.mjs');
        hubHandle = await startHubServer({
          port: DEFAULT_HUB_PORT,
          ctlAddr: genOpts.portCtl,
          secret: genOpts.secret,
          rulesFile: genOpts.rulesFile
        });
      } catch (err) {
        console.error(`[warn] 伴生启动 Hub 失败: ${err?.message || err}`);
      }
    }

    const child = spawn(spawnCmd, spawnArgs, {
      stdio: 'inherit',
      windowsHide: true,
      env: safeEnv
    });
    fs.writeFileSync(rt.pidFile, `${child.pid}\n`, 'utf8');
    fs.writeFileSync(rt.metaFile, JSON.stringify(meta, null, 2), 'utf8');

    // 启动后同步系统代理（仅 system_proxy 模式开启）
    setTimeout(() => {
      try { syncSystemProxyForMode(summary.takeoverMode, summary.mixedPort); } catch { /* ignore */ }
    }, 1500);

    const cleanupChild = async () => {
      if (hubHandle) {
        try { await hubHandle.close(); } catch { /* ignore */ }
      }
      if (process.platform === 'win32') {
        try {
          const cur = querySysProxy();
          if (cur.enabled && cur.server.includes(`:${summary.mixedPort}`)) disableSysProxy();
        } catch { /* ignore */ }
        const realPid = findWinHiNetPid();
        if (realPid) killWinProcessTree(realPid, resolveGsudoPath());
        if (child.pid && isPidAlive(child.pid)) killWinProcessTree(child.pid, resolveGsudoPath());
      } else if (child.pid && isPidAlive(child.pid)) {
        child.kill('SIGTERM');
      }
    };
    process.on('SIGINT', () => { cleanupChild().finally(() => process.exit(0)); });
    process.on('SIGTERM', () => { cleanupChild().finally(() => process.exit(0)); });

    const exitCode = await new Promise((resolve) => {
      child.on('exit', (code) => resolve(code ?? 0));
    });
    if (hubHandle) {
      try { await hubHandle.close(); } catch { /* ignore */ }
    }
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
  cleanupOrphanWinHiNetProcesses([realPid], gsudoPath);
  syncSystemProxyForMode(summary.takeoverMode, summary.mixedPort);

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
    hubUrl: `http://127.0.0.1:${DEFAULT_HUB_PORT}/`,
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
  const meta = readMeta(rt);
  const gsudoPath = resolveGsudoPath();

  if (process.platform === 'win32') {
    const mixedPort = meta.mixedPort || 17890;
    try {
      const cur = querySysProxy();
      if (cur.enabled && cur.server.includes(`:${mixedPort}`)) disableSysProxy();
    } catch { /* ignore */ }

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
    cleanupOrphanWinHiNetProcesses([], gsudoPath);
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

export async function cmdStatus(passThrough = [], overrideCtl = null, rt = getRuntimePaths(), hubPort = DEFAULT_HUB_PORT) {
  const opts = parseGenArgs(passThrough);
  const meta = readMeta(rt);
  const offset = rt.isSandbox ? (meta.portOffset || 10000) : (opts.portOffset || 0);
  const ctlAddr = overrideCtl || (passThrough.includes('--port-ctl') ? applyPortOffset(opts.portCtl, offset) : (meta.controller || applyPortOffset(opts.portCtl, offset)));
  const state = readPidState(rt);

  let effectivePid = state?.alive ? state.pid : null;
  if (!effectivePid && !rt.isSandbox && process.platform === 'win32') {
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
    hubUrl: `http://127.0.0.1:${meta.hubPort || hubPort}/`,
    controller: ctlAddr,
    mixedPort: meta.mixedPort || applyPortOffset(opts.portMixed, offset),
    officePort: meta.officePort || applyPortOffset(opts.portOffice, offset),
    configPath: meta.configPath || rt.configFile,
    logPath: rt.logFile
  };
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

export async function cmdDoctor(explicitBin = null, passThrough = [], rt = getRuntimePaths(), { portOffset = 0, skipSysProxy = false } = {}) {
  const opts = parseGenArgs(passThrough);
  const offset = Number(portOffset) || (rt.isSandbox ? 10000 : 0);
  const effectiveRulesFile = rt.isSandbox ? rt.rulesFile : opts.rulesFile;
  const rulesCfg = fs.existsSync(effectiveRulesFile) ? loadRulesFile(effectiveRulesFile) : null;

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
    gfwMrs: inspectFileFreshness(path.join(rt.rulesDir, 'gfw.mrs')),
    cnDomainMrs: inspectFileFreshness(rt.cnDomainFile),
    cnIpMrs: inspectFileFreshness(rt.cnIpFile),
    privateDomainMrs: inspectFileFreshness(path.join(rt.rulesDir, 'private-domain.mrs')),
    geoipMetadb: inspectFileFreshness(path.join(rt.workDir, 'geoip.metadb')),
    geoipDat: inspectFileFreshness(path.join(rt.workDir, 'geoip.dat')),
    subCacheYaml: inspectFileFreshness(rt.subCacheFile)
  };

  const basePorts = [19090, 19091, 17890, 17820, 10820];
  const checkPorts = basePorts.map((p) => p + offset);
  const portChecks = await Promise.all(checkPorts.map(async (p) => [p, await probeTcpPort(p)]));
  const ports = Object.fromEntries(portChecks);
  const status = await cmdStatus(passThrough, null, rt, 19091 + offset);
  const legacyTasks = checkLegacyTasks();
  const adapters = checkWinAdapters();
  const sysproxy = skipSysProxy ? { supported: false, skipped: true } : querySysProxy();
  const winProcState = (!rt.isSandbox && process.platform === 'win32')
    ? inspectWinProcessState()
    : { hinetManagerProcs: [], hinetDesktopCount: 0 };
  const processCounts = {
    hinetManager: winProcState.hinetManagerProcs.length,
    hinetDesktop: winProcState.hinetDesktopCount
  };

  const issues = [];
  if (!binExists) issues.push('missing_binary');
  if (!rt.isSandbox && process.platform === 'win32' && !files.wintunBin.exists && !files.wintunCache.exists) issues.push('missing_wintun_dll');
  if (!rt.isSandbox && process.platform === 'win32' && !gsudoPath) issues.push('missing_gsudo');
  if (!files.gfwMrs.exists || !files.cnDomainMrs.exists || !files.cnIpMrs.exists || !files.privateDomainMrs.exists) {
    issues.push('missing_mrs_rules');
  }
  for (const p of [19090 + offset, 17890 + offset, 17820 + offset, 10820 + offset]) {
    if (!ports[p]) issues.push(`port_${p}_down`);
  }
  if (!rt.isSandbox && legacyTasks.residual.length > 0) issues.push(`legacy_tasks_present:${legacyTasks.residual.join(',')}`);
  if (!rt.isSandbox && adapters.checked && rulesCfg?.takeover_mode === 'tun' && adapters.adapters.metaTun !== 'Up') {
    issues.push(`meta_tun_${adapters.adapters.metaTun}`);
  }
  if (!rt.isSandbox && !skipSysProxy && sysproxy.supported && rulesCfg?.takeover_mode === 'system_proxy' && !sysproxy.enabled) {
    issues.push('sysproxy_disabled');
  }
  if (!rt.isSandbox && process.platform === 'win32') {
    const extraOrphans = countExtraNonSandboxHinetProcs(winProcState.hinetManagerProcs);
    if (extraOrphans > 0) {
      issues.push(`orphan_hinet_processes:${extraOrphans}`);
    }
  }

  return {
    ok: issues.length === 0,
    action: 'doctor',
    platform: process.platform,
    takeoverMode: rulesCfg?.takeover_mode || 'unknown',
    profileMode: rulesCfg?.profile_mode || 'unknown',
    issues,
    running: status.running,
    pid: status.pid,
    processCounts,
    gsudo: process.platform === 'win32' ? { available: Boolean(gsudoPath), path: gsudoPath } : { skipped: true },
    sysproxy,
    ports,
    legacyTasks,
    adapters,
    snapshotsCount: listSnapshots(rt).length,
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
    if (res.status === 0 && fs.existsSync(tmpPath) && fs.statSync(tmpPath).size > 100) {
      const sizeBytes = fs.statSync(tmpPath).size;
      fs.renameSync(tmpPath, destPath);
      return { ok: true, path: destPath, sizeBytes, source: url };
    }
    lastErr = (res.stderr || '').trim().slice(0, 180) || `exit=${res.status}`;
    if (fs.existsSync(tmpPath)) fs.rmSync(tmpPath, { force: true });
  }
  return { ok: false, path: destPath, error: lastErr };
}

export async function cmdUpdateRules(explicitBin = null, passThrough = []) {
  const rt = getRuntimePaths();
  const targets = [
    {
      name: 'gfw.mrs',
      dest: path.join(rt.rulesDir, 'gfw.mrs'),
      urls: [
        'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/gfw.mrs',
        'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/gfw.mrs'
      ]
    },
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
      name: 'private-domain.mrs',
      dest: path.join(rt.rulesDir, 'private-domain.mrs'),
      urls: [
        'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs',
        'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/private.mrs'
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
  if (st.running && allOk) {
    const genOpts = parseGenArgs(passThrough);
    reloadResult = await safeApplyAndReload(genOpts, explicitBin, 'update-rules');
  }

  return {
    ok: allOk,
    action: 'update-rules',
    results,
    reloaded: Boolean(reloadResult?.reloaded),
    pid: reloadResult?.pid ?? st.pid
  };
}

async function cmdSetRulesField(field, value, allowedValues, explicitBin, passThrough) {
  if (!allowedValues.includes(value)) {
    throw new Error(`无效 ${field}: ${value}（可选: ${allowedValues.join(' | ')}）`);
  }
  const genOpts = parseGenArgs(passThrough);
  const rawObj = YAML.parse(fs.readFileSync(genOpts.rulesFile, 'utf8')) || {};
  rawObj[field] = value;
  const backupText = fs.readFileSync(genOpts.rulesFile, 'utf8');

  try {
    fs.writeFileSync(genOpts.rulesFile, YAML.stringify(rawObj, { lineWidth: 0 }), 'utf8');
    const st = await cmdStatus(passThrough);
    if (st.running) {
      return await safeApplyAndReload(genOpts, explicitBin, `set-${field}`, { beforeRulesText: backupText });
    }
    const binPath = resolveBinaryPath(explicitBin);
    const dryRes = await runDryRun(genOpts, binPath, getRuntimePaths(), { sandbox: true });
    return { ok: true, action: `set-${field}`, value, appliedOffline: true, dryRun: dryRes.stage2 };
  } catch (err) {
    fs.writeFileSync(genOpts.rulesFile, backupText, 'utf8');
    throw err;
  }
}

async function cmdRollback(snapshotId, explicitBin, passThrough) {
  const rt = getRuntimePaths();
  const list = listSnapshots(rt);
  if (list.length === 0) throw new Error('暂无可回滚的历史快照');
  const target = snapshotId ? list.find((s) => s.id === snapshotId) : list[0];
  if (!target) throw new Error(`未找到快照: ${snapshotId}`);

  const genOpts = parseGenArgs(passThrough);
  const beforeText = fs.existsSync(genOpts.rulesFile) ? fs.readFileSync(genOpts.rulesFile, 'utf8') : null;
  restoreSnapshotFiles(rt, target.id, genOpts.rulesFile);

  const st = await cmdStatus(passThrough);
  if (st.running) {
    return await safeApplyAndReload(genOpts, explicitBin, `rollback:${target.id}`, { beforeRulesText: beforeText });
  }
  return { ok: true, action: 'rollback', snapshotId: target.id, restoredOffline: true };
}

function readSinglePidFile(pidPath) {
  if (!fs.existsSync(pidPath)) return null;
  const pid = Number(fs.readFileSync(pidPath, 'utf8').trim());
  if (!Number.isInteger(pid) || pid <= 0) return null;
  return { pid, alive: isPidAlive(pid) };
}

async function stopPidFileOnly(pidPath, label) {
  const st = readSinglePidFile(pidPath);
  if (!st) {
    return { label, stopped: false, reason: 'pid 文件不存在' };
  }
  if (!st.alive) {
    fs.rmSync(pidPath, { force: true });
    return { label, stopped: false, pid: st.pid, reason: '进程已退出，已清理陈旧 pid 文件' };
  }
  if (process.platform === 'win32') {
    killWinProcessTree(st.pid, null);
  } else {
    try { process.kill(st.pid, 'SIGTERM'); } catch { /* ignore */ }
    const deadline = Date.now() + 4000;
    while (Date.now() < deadline && isPidAlive(st.pid)) {
      await sleep(100);
    }
    if (isPidAlive(st.pid)) {
      try { process.kill(st.pid, 'SIGKILL'); } catch { /* ignore */ }
      await sleep(150);
    }
  }
  fs.rmSync(pidPath, { force: true });
  return { label, stopped: true, pid: st.pid };
}

async function waitForHttpOk(url, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = '';
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(1500) });
      if (res.ok) return true;
      lastErr = `HTTP ${res.status}`;
    } catch (err) {
      lastErr = err?.message || String(err);
    }
    await sleep(200);
  }
  throw new Error(`等待 ${url} 就绪超时 (${timeoutMs}ms): ${lastErr}`);
}

export async function cmdDevSandbox(action = 'status', explicitBin = null, passThrough = []) {
  const SANDBOX_OFFSET = 10000;
  const SANDBOX_HUB_PORT = DEFAULT_HUB_PORT + SANDBOX_OFFSET;
  const SANDBOX_CTL = `127.0.0.1:${19090 + SANDBOX_OFFSET}`;
  const defaults = getDefaultPaths();
  const sandboxDir = path.join(defaults.devTmp, 'HiNetManager', 'dev-sandbox');
  const rt = getRuntimePaths(sandboxDir);

  if (!['start', 'stop', 'status'].includes(action)) {
    throw new Error(`无效 dev-sandbox 动作: ${action}（可选: start | stop | status）`);
  }

  if (action === 'status') {
    const corePid = readSinglePidFile(rt.pidFile);
    const hubPid = readSinglePidFile(rt.hubPidFile);
    const st = await cmdStatus(passThrough, SANDBOX_CTL, rt, SANDBOX_HUB_PORT);
    let hubReachable = false;
    try {
      const res = await fetch(`http://127.0.0.1:${SANDBOX_HUB_PORT}/api/config`, { signal: AbortSignal.timeout(1500) });
      hubReachable = res.ok;
    } catch {
      hubReachable = false;
    }
    return {
      ok: true,
      action: 'dev-sandbox:status',
      sandboxDir,
      rulesFile: rt.rulesFile,
      snapshotsDir: rt.snapshotsDir,
      running: Boolean(corePid?.alive || st.apiReachable),
      pid: corePid?.alive ? corePid.pid : null,
      hubRunning: Boolean(hubPid?.alive || hubReachable),
      hubPid: hubPid?.alive ? hubPid.pid : null,
      hubReachable,
      apiReachable: st.apiReachable,
      webuiReachable: st.webuiReachable,
      controller: SANDBOX_CTL,
      webuiUrl: `http://${SANDBOX_CTL}/ui/`,
      hubUrl: `http://127.0.0.1:${SANDBOX_HUB_PORT}/`,
      mixedPort: st.mixedPort,
      officePort: st.officePort
    };
  }

  if (action === 'stop') {
    const hubRes = await stopPidFileOnly(rt.hubPidFile, 'hub');
    const coreRes = await stopPidFileOnly(rt.pidFile, 'core');
    return {
      ok: true,
      action: 'dev-sandbox:stop',
      sandboxDir,
      hub: hubRes,
      core: coreRes
    };
  }

  // action === 'start'
  const existingCore = readSinglePidFile(rt.pidFile);
  const existingHub = readSinglePidFile(rt.hubPidFile);
  if (existingCore?.alive || existingHub?.alive) {
    throw new Error(`dev-sandbox 已在运行中 (core=${existingCore?.pid || '-'}, hub=${existingHub?.pid || '-'})，请先执行 dev-sandbox stop`);
  }
  if (fs.existsSync(rt.pidFile)) fs.rmSync(rt.pidFile, { force: true });
  if (fs.existsSync(rt.hubPidFile)) fs.rmSync(rt.hubPidFile, { force: true });

  fs.mkdirSync(rt.sandboxDir, { recursive: true });
  fs.mkdirSync(rt.providersDir, { recursive: true });
  fs.mkdirSync(rt.snapshotsDir, { recursive: true });

  if (!fs.existsSync(rt.rulesFile)) {
    if (!fs.existsSync(defaults.rulesFile)) {
      throw new Error(`未找到基础规则文件用于初始化沙箱: ${defaults.rulesFile}`);
    }
    fs.copyFileSync(defaults.rulesFile, rt.rulesFile);
  }

  const liveWorkDir = path.join(defaults.devCache, 'HiNetManager');
  for (const geoName of ['geoip.metadb', 'geoip.dat']) {
    const geoSrc = path.join(liveWorkDir, geoName);
    const geoDst = path.join(rt.workDir, geoName);
    if (fs.existsSync(geoSrc) && !fs.existsSync(geoDst)) {
      try { fs.linkSync(geoSrc, geoDst); } catch { fs.copyFileSync(geoSrc, geoDst); }
    }
  }

  const baseOpts = parseGenArgs(passThrough);
  const genOpts = {
    ...baseOpts,
    rulesFile: rt.rulesFile,
    providersDir: rt.providersDir,
    portOffset: SANDBOX_OFFSET,
    forceDisableTun: true,
    out: rt.configFile
  };

  const binPath = resolveBinaryPath(explicitBin);
  const safeEnv = buildSafeEnv(genOpts, [rt.sandboxDir, rt.workDir, rt.providersDir, rt.rulesDir, rt.uiDir]);

  const tmpCheckFile = path.join(rt.tmpDir, `sandbox-config.check-${process.pid}.yaml`);
  const { summary } = await generateConfig({ ...genOpts, out: tmpCheckFile });
  try {
    verifyConfigWithKernel(binPath, rt.workDir, tmpCheckFile, safeEnv);
    fs.renameSync(tmpCheckFile, rt.configFile);
  } finally {
    if (fs.existsSync(tmpCheckFile)) fs.rmSync(tmpCheckFile, { force: true });
  }

  const meta = {
    isSandbox: true,
    sandboxDir: rt.sandboxDir,
    binPath,
    configPath: rt.configFile,
    rulesFile: rt.rulesFile,
    controller: SANDBOX_CTL,
    mixedPort: summary.mixedPort,
    officePort: summary.officePort,
    hubPort: SANDBOX_HUB_PORT,
    portOffset: SANDBOX_OFFSET,
    forceDisableTun: true,
    uiDir: genOpts.uiDir,
    secretSet: Boolean(genOpts.secret),
    platform: genOpts.platform,
    takeoverMode: summary.takeoverMode
  };

  const logFd = fs.openSync(rt.logFile, 'a');
  const child = spawn(binPath, ['-d', rt.workDir, '-f', rt.configFile], {
    detached: true,
    stdio: ['ignore', logFd, logFd],
    windowsHide: true,
    env: safeEnv
  });
  fs.closeSync(logFd);
  child.unref();

  fs.writeFileSync(rt.pidFile, `${child.pid}\n`, 'utf8');
  fs.writeFileSync(rt.metaFile, JSON.stringify(meta, null, 2), 'utf8');

  await waitForReady(SANDBOX_CTL, genOpts.secret, child.pid, 15000);

  const hubLogFd = fs.openSync(path.join(rt.sandboxDir, 'hub.log'), 'a');
  const hubArgs = [
    path.join(__dirname, 'hub-server.mjs'),
    '--sandbox', rt.sandboxDir,
    '--port', String(SANDBOX_HUB_PORT),
    '--ctl', SANDBOX_CTL,
    '--rules', rt.rulesFile,
    '--port-offset', String(SANDBOX_OFFSET),
    '--force-disable-tun',
    '--skip-sysproxy'
  ];
  if (genOpts.secret) hubArgs.push('--secret', genOpts.secret);
  const hubChild = spawn(process.execPath, hubArgs, {
    detached: true,
    stdio: ['ignore', hubLogFd, hubLogFd],
    windowsHide: true,
    env: safeEnv
  });
  fs.closeSync(hubLogFd);
  hubChild.unref();
  fs.writeFileSync(rt.hubPidFile, `${hubChild.pid}\n`, 'utf8');

  await waitForHttpOk(`http://127.0.0.1:${SANDBOX_HUB_PORT}/api/config`, 8000);

  return {
    ok: true,
    action: 'dev-sandbox:start',
    sandboxDir: rt.sandboxDir,
    pid: child.pid,
    hubPid: hubChild.pid,
    controller: SANDBOX_CTL,
    mixedPort: summary.mixedPort,
    officePort: summary.officePort,
    tunEnabled: false,
    webuiUrl: `http://${SANDBOX_CTL}/ui/`,
    hubUrl: `http://127.0.0.1:${SANDBOX_HUB_PORT}/`,
    rulesFile: rt.rulesFile,
    snapshotsDir: rt.snapshotsDir
  };
}

export async function cmdDesktop(passThrough = []) {
  let minimized = false;
  let sandbox = false;
  let stop = false;
  let statusOnly = false;
  let hubUrl = '';

  for (let i = 0; i < passThrough.length; i++) {
    const a = passThrough[i];
    if (a === '--minimized') minimized = true;
    else if (a === '--sandbox') sandbox = true;
    else if (a === '--stop') stop = true;
    else if (a === '--status') statusOnly = true;
    else if (a === '--hub-url' && i + 1 < passThrough.length) hubUrl = passThrough[++i];
  }

  const defaults = getDefaultPaths();
  const rt = sandbox
    ? getRuntimePaths(path.join(defaults.devTmp, 'HiNetManager', 'dev-sandbox'))
    : getRuntimePaths();
  const effectiveHubUrl = hubUrl || (sandbox ? 'http://127.0.0.1:29091/' : `http://127.0.0.1:${DEFAULT_HUB_PORT}/`);
  const desktopPidFile = path.join(rt.tmpDir, 'HiNetDesktop.pid');
  const desktopExe = process.env.HINET_DESKTOP_BIN?.trim() || path.join(REPO_ROOT, 'bin', 'HiNetDesktop.exe');

  if (statusOnly) {
    const st = readSinglePidFile(desktopPidFile);
    return {
      ok: true,
      action: 'desktop:status',
      sandbox,
      running: Boolean(st?.alive),
      pid: st?.alive ? st.pid : null,
      hubUrl: effectiveHubUrl,
      desktopExe
    };
  }

  if (stop) {
    const stopRes = await stopPidFileOnly(desktopPidFile, 'desktop');
    return {
      ok: true,
      action: 'desktop:stop',
      sandbox,
      ...stopRes
    };
  }

  if (!fs.existsSync(desktopExe)) {
    throw new Error(`未找到 HiNetDesktop.exe: ${desktopExe}`);
  }

  fs.mkdirSync(rt.tmpDir, { recursive: true });
  const existing = readSinglePidFile(desktopPidFile);
  const args = ['--hub-url', effectiveHubUrl, ...(minimized ? ['--minimized'] : [])];
  const child = spawn(desktopExe, args, getDesktopSpawnOptions(minimized));
  child.unref();

  if (!existing?.alive) {
    fs.writeFileSync(desktopPidFile, `${child.pid}\n`, 'utf8');
  }

  return {
    ok: true,
    action: existing?.alive ? 'desktop:wake' : 'desktop:start',
    sandbox,
    pid: existing?.alive ? existing.pid : child.pid,
    hubUrl: effectiveHubUrl,
    minimized,
    desktopExe
  };
}

async function main() {
  const [subcmd, ...rest] = process.argv.slice(2);
  if (!subcmd || subcmd === '--help' || subcmd === '-h') {
    printHelp();
    return;
  }

  const { foreground, noHub, noSandbox, binPath, simTarget, simProcess, simInPort, passThrough } = splitCtlArgs(rest);

  let out;
  if (subcmd === 'gen-config') {
    out = await cmdGenConfig(passThrough, binPath);
  } else if (subcmd === 'dry-run') {
    const genOpts = parseGenArgs(passThrough);
    const resolvedBin = resolveBinaryPath(binPath);
    out = await runDryRun(genOpts, resolvedBin, getRuntimePaths(), { sandbox: !noSandbox });
    delete out.yamlText;
  } else if (subcmd === 'start') {
    out = await cmdStart(foreground, noHub, binPath, passThrough);
  } else if (subcmd === 'stop') {
    out = await cmdStop();
  } else if (subcmd === 'restart') {
    await cmdStop();
    out = await cmdStart(foreground, noHub, binPath, passThrough);
  } else if (subcmd === 'status') {
    out = await cmdStatus(passThrough);
  } else if (subcmd === 'reload') {
    const genOpts = parseGenArgs(passThrough);
    out = await safeApplyAndReload(genOpts, binPath, 'reload');
  } else if (subcmd === 'snapshots') {
    out = { ok: true, action: 'snapshots', snapshots: listSnapshots(getRuntimePaths()) };
  } else if (subcmd === 'rollback') {
    const snapId = passThrough.find((a) => !a.startsWith('-')) || null;
    out = await cmdRollback(snapId, binPath, passThrough);
  } else if (subcmd === 'set-mode') {
    const mode = passThrough.find((a) => !a.startsWith('-')) || '';
    const filtered = passThrough.filter((a) => a !== mode);
    out = await cmdSetRulesField('takeover_mode', mode, ['tun', 'system_proxy', 'port_only'], binPath, filtered);
  } else if (subcmd === 'set-profile') {
    const prof = passThrough.find((a) => !a.startsWith('-')) || '';
    const filtered = passThrough.filter((a) => a !== prof);
    out = await cmdSetRulesField('profile_mode', prof, ['company_direct', 'cn_anti_gfw'], binPath, filtered);
  } else if (subcmd === 'simulate') {
    const genOpts = parseGenArgs(passThrough);
    const rulesCfg = loadRulesFile(genOpts.rulesFile);
    const facts = loadNetworkFacts({ ...genOpts, skipAdapterProbe: true });
    const target = simTarget || passThrough.find((a) => !a.startsWith('-')) || 'www.google.com';
    out = {
      ok: true,
      action: 'simulate',
      query: { target, process: simProcess, inPort: simInPort ? Number(simInPort) : null },
      result: simulateTraffic(rulesCfg, facts, { target, process: simProcess, inPort: simInPort })
    };
  } else if (subcmd === 'update-rules') {
    out = await cmdUpdateRules(binPath, passThrough);
  } else if (subcmd === 'doctor') {
    out = await cmdDoctor(binPath, passThrough);
  } else if (subcmd === 'hub') {
    const { startHubServer } = await import('./hub-server.mjs');
    const genOpts = parseGenArgs(passThrough);
    await startHubServer({ port: DEFAULT_HUB_PORT, ctlAddr: genOpts.portCtl, secret: genOpts.secret, rulesFile: genOpts.rulesFile });
    return;
  } else if (subcmd === 'dev-sandbox') {
    const action = passThrough.find((a) => !a.startsWith('-')) || 'status';
    const filtered = passThrough.filter((a) => a !== action);
    out = await cmdDevSandbox(action, binPath, filtered);
  } else if (subcmd === 'desktop') {
    out = await cmdDesktop(passThrough);
  } else {
    throw new Error(`未知子命令: ${subcmd}`);
  }

  console.log(JSON.stringify(out, null, 2));
  if (out && out.ok === false) {
    process.exit(1);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main().catch((err) => {
    console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }, null, 2));
    process.exit(1);
  });
}
