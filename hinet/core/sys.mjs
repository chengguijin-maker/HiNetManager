import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFile, spawnSync } from 'node:child_process';
import { promisify } from 'node:util';
import { querySysProxy } from '../sysproxy.mjs';

const execFileProm = promisify(execFile);

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function atomicWriteFileSync(filePath, content) {
  const target = path.resolve(filePath);
  const dir = path.dirname(target);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(target)}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`);
  try {
    if (typeof content === 'string') fs.writeFileSync(tmp, content, 'utf8');
    else fs.writeFileSync(tmp, content);
    fs.renameSync(tmp, target);
  } catch (err) {
    try { if (fs.existsSync(tmp)) fs.rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

export async function stopPidGracefully(pid, { platform = process.platform, gsudoPath = null, timeoutMs = 2500 } = {}) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return false;
  if (!isPidAlive(n)) return false;
  if (platform === 'win32') {
    return killWinProcessTree(n, gsudoPath || resolveGsudoPath());
  }
  try { process.kill(n, 'SIGTERM'); } catch (err) { if (err?.code === 'ESRCH') return true; }
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!isPidAlive(n)) return true;
    await sleep(80);
  }
  try { process.kill(n, 'SIGKILL'); } catch (err) { if (err?.code === 'ESRCH') return true; }
  const killDeadline = Date.now() + 800;
  while (Date.now() < killDeadline) {
    if (!isPidAlive(n)) return true;
    await sleep(50);
  }
  return !isPidAlive(n);
}

export async function execFileAsync(cmd, args = [], opts = {}) {
  try {
    const res = await execFileProm(cmd, args, {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 10000,
      maxBuffer: 4 * 1024 * 1024,
      ...opts,
    });
    return { ok: true, code: 0, stdout: String(res.stdout || ''), stderr: String(res.stderr || '') };
  } catch (err) {
    return {
      ok: false,
      code: Number.isInteger(err?.code) ? err.code : 1,
      stdout: String(err?.stdout || ''),
      stderr: String(err?.stderr || err?.message || ''),
    };
  }
}

export function probeTcpPort(port, host = '127.0.0.1', timeoutMs = 400) {
  return new Promise((resolve) => {
    const s = net.createConnection({ host, port: Number(port) });
    let done = false;
    const end = (up) => {
      if (done) return;
      done = true;
      s.destroy();
      resolve(up);
    };
    s.setTimeout(timeoutMs, () => end(false));
    s.on('connect', () => end(true));
    s.on('error', () => end(false));
  });
}

export function inspectFileFreshness(filePath) {
  if (!filePath || !fs.existsSync(filePath)) {
    return { exists: false, size: 0, mtimeMs: null, ageDays: null };
  }
  const st = fs.statSync(filePath);
  const ageDays = Number(((Date.now() - st.mtimeMs) / 86400000).toFixed(2));
  return { exists: true, size: st.size, mtimeMs: st.mtimeMs, ageDays };
}

export function resolveGsudoPath() {
  if (process.platform !== 'win32') return null;
  const candidates = [
    process.env.GSUDO_PATH,
    'C:\\Program Files\\gsudo\\Current\\sudo.exe',
    'C:\\Program Files\\gsudo\\gsudo.exe',
  ].filter(Boolean);
  return candidates.find((p) => fs.existsSync(p)) || null;
}

export function isWinAdmin() {
  if (process.platform !== 'win32') return false;
  const r = spawnSync('net', ['session'], { stdio: 'ignore', windowsHide: true, timeout: 3000 });
  return r.status === 0;
}

export function checkPidAliveWith(pid, killFn = (p, sig) => process.kill(p, sig)) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return false;
  try { killFn(n, 0); return true; }
  catch (err) { return err?.code === 'EPERM'; }
}

export const isPidAlive = (pid) => checkPidAliveWith(pid);

export function filterOrphanPids(procs, keepPids = []) {
  const keepSet = new Set((keepPids || []).map(Number).filter((p) => Number.isInteger(p) && p > 0));
  const out = new Set();
  for (const item of procs || []) {
    const pid = typeof item === 'number' ? item : Number(item?.pid);
    if (!Number.isInteger(pid) || pid <= 0 || keepSet.has(pid)) continue;
    const ports = Array.isArray(item?.listeningPorts) ? item.listeningPorts.map(Number) : [];
    if (ports.includes(29090)) continue;
    out.add(pid);
  }
  return [...out].sort((a, b) => a - b);
}

export function countExtraNonSandboxHinetProcs(procs) {
  const nonSandbox = (procs || []).filter((p) => !(Array.isArray(p?.listeningPorts) ? p.listeningPorts.map(Number) : []).includes(29090));
  return Math.max(0, nonSandbox.length - 1);
}

const NET_ADAPTER_REG_KEY = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}';
const TCPIP_IFACES_REG_KEY = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces';

// Windows 命令行工具输出为控制台代码页（中文系统为 GBK），先严格 UTF-8 解码，失败再按 GBK 解码。
function decodeWinCli(buf) {
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf || ''), 'utf8');
  if (!bytes.length) return '';
  if (typeof TextDecoder === 'function') {
    try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch {}
    try { return new TextDecoder('gbk').decode(bytes); } catch {}
  }
  return bytes.toString('latin1');
}

function execFileRaw(cmd, args, { timeout = 8000, maxBuffer = 8 * 1024 * 1024 } = {}) {
  return new Promise((resolve) => {
    try {
      execFile(cmd, args, { windowsHide: true, timeout, maxBuffer, encoding: 'buffer' }, (err, stdout) => {
        resolve({ ok: !err, stdout: stdout || Buffer.alloc(0) });
      });
    } catch { resolve({ ok: false, stdout: Buffer.alloc(0) }); }
  });
}

function parseTasklistCsv(text) {
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const m = line.match(/^"([^"]+)","(\d+)"/);
    if (!m) continue;
    const pid = Number(m[2]);
    if (!Number.isInteger(pid) || pid <= 0) continue;
    out.push({ name: m[1].replace(/\.exe$/i, ''), pid });
  }
  return out;
}

function parseNetstatListening(text) {
  const byPid = new Map();
  for (const line of String(text || '').split(/\r?\n/)) {
    const m = line.match(/^\s*TCP\s+\S+:(\d+)\s+\S+\s+LISTENING\s+(\d+)\s*$/i);
    if (!m) continue;
    const port = Number(m[1]);
    const pid = Number(m[2]);
    if (!Number.isInteger(port) || !Number.isInteger(pid)) continue;
    if (!byPid.has(pid)) byPid.set(pid, []);
    byPid.get(pid).push(port);
  }
  return byPid;
}

function parseAdapterAliasesByGuid(text) {
  const map = new Map();
  let curGuid = null;
  for (const line of String(text || '').split(/\r?\n/)) {
    const h = line.match(/\\\{([0-9A-Fa-f-]{36})\}\\Connection\s*$/);
    if (h) { curGuid = h[1].toLowerCase(); continue; }
    if (!curGuid) continue;
    const m = line.match(/^\s*Name\s+REG_SZ\s+(.+?)\s*$/);
    if (m && m[1]) { map.set(curGuid, m[1]); curGuid = null; }
  }
  return map;
}

function parseWeakHostEnabledGuids(text) {
  const set = new Set();
  let curGuid = null;
  for (const line of String(text || '').split(/\r?\n/)) {
    const h = line.match(/\\Interfaces\\\{([0-9A-Fa-f-]{36})\}\s*$/);
    if (h) { curGuid = h[1].toLowerCase(); continue; }
    if (!curGuid) continue;
    const m = line.match(/^\s*WeakHostSend\s+REG_DWORD\s+0x([0-9a-f]+)\s*$/i);
    if (m && Number.parseInt(m[1], 16) === 1) set.add(curGuid);
  }
  return set;
}

function activeAdapterNames() {
  return Object.entries(os.networkInterfaces() || {})
    .filter(([, addrs]) => (addrs || []).some((a) => !a.internal))
    .map(([name]) => name);
}

function parseHinetProcsFromTasklist(text, portMap) {
  const hmNames = new Set(['hinetmanager', 'concord', 'mihomo']);
  return parseTasklistCsv(text)
    .filter((p) => hmNames.has(p.name.toLowerCase()))
    .map((p) => ({ pid: p.pid, name: p.name, listeningPorts: portMap.get(p.pid) || [] }));
}

function parseWinBatchJson(raw) {
  const fallback = { hinetManagerProcs: [], hinetDesktopCount: 0, adapters: { office: null, public: null, metaTun: null }, weakHostEnabledAdapters: [], weakHostDisabledAdapters: [], legacyTasks: [], isAdmin: false };
  try {
    const d = JSON.parse(String(raw || '').trim() || '{}');
    const hm = Array.isArray(d.hinetManagerProcs) ? d.hinetManagerProcs : (d.hinetManagerProcs ? [d.hinetManagerProcs] : []);
    const wh = Array.isArray(d.weakHostEnabledAdapters) ? d.weakHostEnabledAdapters : (d.weakHostEnabledAdapters ? [d.weakHostEnabledAdapters] : []);
    return {
      hinetManagerProcs: hm.map((x) => ({
        pid: Number(x.pid),
        ...(x.name ? { name: String(x.name) } : {}),
        listeningPorts: Array.isArray(x.listeningPorts) ? x.listeningPorts.map(Number) : [],
      })).filter((x) => Number.isInteger(x.pid) && x.pid > 0),
      hinetDesktopCount: Number(d.hinetDesktopCount) || 0,
      adapters: d.adapters || fallback.adapters,
      weakHostEnabledAdapters: wh.map(String).filter(Boolean),
      weakHostDisabledAdapters: [],
      legacyTasks: Array.isArray(d.legacyTasks) ? d.legacyTasks : [],
      isAdmin: Boolean(d.isAdmin),
    };
  } catch { return fallback; }
}

// 免 PowerShell 的 Windows 批量体检：注册表 + os.networkInterfaces + tasklist/netstat 轻量命令（毫秒～亚秒级）。
export async function inspectWinBatchAsync({ officeIf = '办公', publicIf = 'NET' } = {}) {
  if (process.platform !== 'win32') {
    return parseWinBatchJson('{}');
  }
  const [procRes, netRes, aliasRes, tcpRes] = await Promise.all([
    execFileRaw('tasklist.exe', ['/FO', 'CSV', '/NH']),
    execFileRaw('netstat.exe', ['-ano', '-p', 'TCP']),
    execFileRaw('reg.exe', ['query', NET_ADAPTER_REG_KEY, '/s', '/v', 'Name']),
    execFileRaw('reg.exe', ['query', TCPIP_IFACES_REG_KEY, '/s']),
  ]);
  const procs = parseTasklistCsv(decodeWinCli(procRes.stdout));
  const portMap = parseNetstatListening(decodeWinCli(netRes.stdout));
  const aliases = parseAdapterAliasesByGuid(decodeWinCli(aliasRes.stdout));
  const upNames = activeAdapterNames();
  const upLower = new Set(upNames.map((n) => n.toLowerCase()));
  const statusOf = (alias) => {
    if (!alias) return null;
    return upLower.has(String(alias).toLowerCase()) ? 'Up' : 'Down';
  };
  let metaTunAlias = null;
  for (const alias of aliases.values()) {
    if (/^Meta$/i.test(alias) || /^(tun\d*|utun\d*)$/i.test(alias)) { metaTunAlias = alias; break; }
  }
  const weakHostEnabledAdapters = [...parseWeakHostEnabledGuids(decodeWinCli(tcpRes.stdout))]
    .map((g) => aliases.get(g))
    .filter((a) => a && !/Meta|Wintun|Concord|Loopback|^tun\d*$|^utun\d*$/i.test(a));
  const tasksDir = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'Tasks');
  const legacyTasks = ['mihomo-party', 'v2rayN', 'WSL-AgentExp-KeepAlive']
    .filter((t) => fs.existsSync(path.join(tasksDir, t)))
    .map((t) => `\\${t}`);
  const hinetDesktopCount = procs.filter((p) => p.name.toLowerCase() === 'hinetdesktop').length;
  return parseWinBatchJson(JSON.stringify({
    hinetManagerProcs: parseHinetProcsFromTasklist(decodeWinCli(procRes.stdout), portMap),
    hinetDesktopCount,
    adapters: { office: statusOf(officeIf), public: statusOf(publicIf), metaTun: statusOf(metaTunAlias) },
    weakHostEnabledAdapters,
    legacyTasks,
    isAdmin: isWinAdmin(),
  }));
}

export function listWinHiNetProcesses() {
  if (process.platform !== 'win32') return [];
  const t = spawnSync('tasklist.exe', ['/FO', 'CSV', '/NH'], { encoding: 'buffer', windowsHide: true, timeout: 6000 });
  if (t.status !== 0) return [];
  const n = spawnSync('netstat.exe', ['-ano', '-p', 'TCP'], { encoding: 'buffer', windowsHide: true, timeout: 6000 });
  const portMap = parseNetstatListening(decodeWinCli(n.status === 0 ? n.stdout : Buffer.alloc(0)));
  return parseHinetProcsFromTasklist(decodeWinCli(t.stdout), portMap);
}

export function cleanupOrphanWinHiNetProcesses(keepPids = [], gsudoPath = resolveGsudoPath()) {
  if (process.platform !== 'win32') return { ok: true, skipped: true, killed: [] };
  const orphans = filterOrphanPids(listWinHiNetProcesses(), keepPids);
  if (orphans.length === 0) return { ok: true, killed: [] };
  if (isWinAdmin()) {
    const pidArgs = orphans.flatMap((id) => ['/PID', String(id)]);
    spawnSync('taskkill', [...pidArgs, '/F'], { encoding: 'utf8', windowsHide: true, timeout: 8000 });
  } else {
    const pidList = orphans.map((id) => `'/PID','${id}'`).join(',');
    const ps = `Start-Process -FilePath 'taskkill.exe' -ArgumentList @(${pidList},'/F') -Verb RunAs -WindowStyle Hidden -Wait`;
    const r = spawnSync('powershell', ['-NoProfile', '-InputFormat', 'None', '-Command', ps], { encoding: 'utf8', windowsHide: true, timeout: 10000 });
    if (r.status !== 0 && gsudoPath) {
      const psCmd = `Stop-Process -Id ${orphans.join(',')} -Force -ErrorAction SilentlyContinue`;
      spawnSync(gsudoPath, ['powershell', '-NoProfile', '-Command', psCmd], { encoding: 'utf8', windowsHide: true, timeout: 8000 });
    }
  }
  return { ok: true, killed: orphans };
}

export function killWinProcessTree(pid, gsudoPath = resolveGsudoPath()) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return false;
  const r = spawnSync('taskkill', ['/PID', String(n), '/T', '/F'], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
  if (r.status === 0 || !isPidAlive(n)) return true;
  const ps = `Start-Process -FilePath 'taskkill.exe' -ArgumentList @('/PID','${n}','/T','/F') -Verb RunAs -WindowStyle Hidden -Wait`;
  const pr = spawnSync('powershell', ['-NoProfile', '-InputFormat', 'None', '-Command', ps], { encoding: 'utf8', windowsHide: true, timeout: 10000 });
  if (pr.status === 0 || !isPidAlive(n)) return true;
  if (gsudoPath) {
    const sr = spawnSync(gsudoPath, ['taskkill', '/PID', String(n), '/T', '/F'], { encoding: 'utf8', windowsHide: true, timeout: 8000 });
    return sr.status === 0 || !isPidAlive(n);
  }
  return false;
}

export async function querySysProxyAsync() {
  return querySysProxy();
}

export function findWinHiNetPid(ctlPort = 19090) {
  if (process.platform !== 'win32') return null;
  const portNum = Number(ctlPort) || 19090;
  const ps = `$p=(Get-NetTCPConnection -LocalPort ${portNum} -State Listen -EA SilentlyContinue|Select -First 1 -Expand OwningProcess);if($p){$p}else{Get-Process -Name 'HiNetManager','concord','mihomo' -EA SilentlyContinue|Select -First 1 -Expand Id}`;
  const res = spawnSync('powershell', ['-NoProfile', '-InputFormat', 'None', '-Command', ps], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
  const pid = Number((res.stdout || '').trim());
  return Number.isInteger(pid) && pid > 0 ? pid : null;
}

export function findWinHubPid(hubPort = 19091) {
  if (process.platform !== 'win32') return null;
  const portNum = Number(hubPort) || 19091;
  const ps = `$p=(Get-NetTCPConnection -LocalPort ${portNum} -State Listen -EA SilentlyContinue|Select -First 1 -Expand OwningProcess);if($p){$c=(Get-CimInstance Win32_Process -Filter "ProcessId=$p" -EA SilentlyContinue|Select -Expand CommandLine);if($c -match 'hinet-ctl\\.mjs|hub-server\\.mjs'){$p}}`;
  const res = spawnSync('powershell', ['-NoProfile', '-InputFormat', 'None', '-Command', ps], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
  const pid = Number((res.stdout || '').trim());
  return Number.isInteger(pid) && pid > 0 ? pid : null;
}

export function countWinDesktopProcesses() {
  if (process.platform !== 'win32') return 0;
  const res = spawnSync('powershell', ['-NoProfile', '-InputFormat', 'None', '-Command', '(Get-Process -Name "HiNetDesktop" -EA SilentlyContinue|Measure-Object).Count'], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
  if (res.status !== 0) return 0;
  const count = Number((res.stdout || '').trim());
  return Number.isInteger(count) && count > 0 ? count : 0;
}

export function resolveRuntimeDir(sub, envVar, winDefault, wslDefault) {
  const v = process.env[envVar];
  if (v && v.trim()) return path.join(v.trim(), sub);
  return path.join(process.platform === 'win32' ? winDefault : wslDefault, sub);
}
