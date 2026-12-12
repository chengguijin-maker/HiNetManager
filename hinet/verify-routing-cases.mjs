#!/usr/bin/env node
/**
 * HiNetManager 双模式分流规则校验器 (离线模拟 + 真机 --live 实测)
 */
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import { extractSimulateTarget, getDefaultPaths, loadNetworkFacts, loadRulesFile, simulateTraffic } from './gen-config.mjs';
import { execFileAsync } from './core/sys.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_CASES_PATH = path.join(__dirname, 'tests', 'routing-cases.yaml');

export function parseVerifyArgs(argv) {
  const defaults = getDefaultPaths();
  const winLogBase = process.env.DEV_LOGS?.trim() || path.join(defaults.devTmp, 'logs');
  const opts = {
    casesPath: DEFAULT_CASES_PATH, rulesPath: path.join(__dirname, 'hinet-rules.yaml'),
    category: '', live: false, json: false, help: false,
    logPath: process.platform === 'win32' ? path.join(winLogBase, 'HiNetManager', 'HiNetManager.log') : '/mnt/c/dev/logs/HiNetManager/HiNetManager.log',
    ctlAddr: '127.0.0.1:19090', mcpUrl: 'http://127.0.0.1:8765/mcp',
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--cases' && i + 1 < argv.length) opts.casesPath = path.resolve(argv[++i]);
    else if (a === '--rules' && i + 1 < argv.length) opts.rulesPath = path.resolve(argv[++i]);
    else if (a === '--category' && i + 1 < argv.length) opts.category = String(argv[++i]).trim();
    else if (a === '--live') opts.live = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--log' && i + 1 < argv.length) opts.logPath = path.resolve(argv[++i]);
    else if (a === '--ctl' && i + 1 < argv.length) opts.ctlAddr = String(argv[++i]).trim();
    else if (a === '--mcp-url' && i + 1 < argv.length) opts.mcpUrl = String(argv[++i]).trim();
    else throw new Error(`未知参数: ${a}`);
  }
  return opts;
}

export function loadRoutingCases(casesPath = DEFAULT_CASES_PATH) {
  const doc = YAML.parse(fs.readFileSync(casesPath, 'utf8'));
  if (!doc || !Array.isArray(doc.cases)) throw new Error(`无效测试用例文件: ${casesPath}`);
  return doc;
}

export function classifyDnsRole(dnsUpstream) {
  const s = String(dnsUpstream || '');
  if (s.includes('#办公')) return 'office';
  if (s.includes('#🚀') || s.includes('#⚡')) return 'proxy';
  return 'public';
}

export function evaluateOfflineCases({ cases, rulesCfg, facts, category = '' }) {
  const filtered = category ? cases.filter((c) => c.category === category) : cases;
  const byCategory = {}, details = [];
  let passed = 0, failed = 0, mrsDependentCount = 0;
  for (const c of filtered) {
    if (!byCategory[c.category]) byCategory[c.category] = { total: 0, passed: 0, failed: 0 };
    byCategory[c.category].total += 1;
    const actual = simulateTraffic(rulesCfg, facts, { target: c.target, process: c.process, inPort: c.inPort, protocol: c.protocol, dstPort: c.dstPort });
    const exp = c.expect || {};
    const expectedOutbound = exp.offlineOutboundGroup || exp.outboundGroup;
    if (exp.offlineOutboundGroup) mrsDependentCount += 1;
    const actualDnsRole = classifyDnsRole(actual.dnsUpstream);
    const mismatches = [];
    if (exp.layer && actual.layer !== exp.layer) mismatches.push(`layer: expected=${exp.layer}, actual=${actual.layer}`);
    if (expectedOutbound && actual.outboundGroup !== expectedOutbound) mismatches.push(`outboundGroup: expected=${expectedOutbound}, actual=${actual.outboundGroup}`);
    if (exp.effectiveInterface && actual.effectiveInterface !== exp.effectiveInterface) mismatches.push(`effectiveInterface: expected=${exp.effectiveInterface}, actual=${actual.effectiveInterface}`);
    if (exp.dnsRole && actualDnsRole !== exp.dnsRole) mismatches.push(`dnsRole: expected=${exp.dnsRole}, actual=${actualDnsRole}`);
    if (typeof exp.sniffSkipped === 'boolean' && actual.sniffSkipped !== exp.sniffSkipped) mismatches.push(`sniffSkipped: expected=${exp.sniffSkipped}, actual=${actual.sniffSkipped}`);
    const ok = mismatches.length === 0;
    if (ok) { passed += 1; byCategory[c.category].passed += 1; } else { failed += 1; byCategory[c.category].failed += 1; }
    details.push({ id: c.id, category: c.category, ok, normalizedTarget: actual.normalizedTarget, actual: { layer: actual.layer, outboundGroup: actual.outboundGroup, effectiveInterface: actual.effectiveInterface, dnsRole: actualDnsRole, matchedRule: actual.matchedRule }, ...(exp.offlineNote ? { offlineNote: exp.offlineNote } : {}), ...(mismatches.length ? { mismatches } : {}) });
  }
  return { ok: failed === 0, mode: 'offline', total: filtered.length, passed, failed, mrsDependentCount, byCategory, details };
}

export function parseCurlWriteout(rawOut) {
  const text = String(rawOut || '');
  const m = (re) => text.match(re);
  return {
    httpCode: m(/code=(\d{3})/) ? Number(m(/code=(\d{3})/)[1]) : null,
    remoteIp: m(/ip=([^\s]+)/)?.[1] || null,
    tlsTimeSec: m(/tls=([0-9.]+)/) ? Number(m(/tls=([0-9.]+)/)[1]) : null,
    totalTimeSec: m(/total=([0-9.]+)/) ? Number(m(/total=([0-9.]+)/)[1]) : null,
  };
}

export function validateCurlMetrics(metrics, lp = {}) {
  const errors = [];
  if (Array.isArray(lp.expectHttpCodes) && !lp.expectHttpCodes.includes(metrics.httpCode)) errors.push(`HTTP code=${metrics.httpCode} not in ${JSON.stringify(lp.expectHttpCodes)}`);
  if (lp.maxTotalSec != null && typeof metrics.totalTimeSec === 'number' && metrics.totalTimeSec > Number(lp.maxTotalSec)) errors.push(`totalTimeSec=${metrics.totalTimeSec}s > maxTotalSec=${lp.maxTotalSec}s`);
  if (lp.expectRemoteIpPattern && (!metrics.remoteIp || !new RegExp(lp.expectRemoteIpPattern).test(metrics.remoteIp))) errors.push(`remoteIp=${metrics.remoteIp} does not match ${lp.expectRemoteIpPattern}`);
  if (lp.forbidRemoteIpPattern && metrics.remoteIp && new RegExp(lp.forbidRemoteIpPattern).test(metrics.remoteIp)) errors.push(`remoteIp=${metrics.remoteIp} matched forbidden pattern ${lp.forbidRemoteIpPattern}`);
  return errors;
}

async function callWindowsMcpPowerShell(mcpUrl, command) {
  const res = await fetch(mcpUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method: 'tools/call', params: { name: 'PowerShell', arguments: { command } } }),
    signal: AbortSignal.timeout(15000),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`windows-mcp HTTP ${res.status}: ${text.slice(0, 200)}`);
  const lines = text.split(/\r?\n/).filter((l) => l.startsWith('data: '));
  const payload = lines.length > 0 ? JSON.parse(lines[lines.length - 1].slice(6)) : JSON.parse(text);
  return payload?.result?.content?.map((c) => c.text || '').join('\n') || '';
}

async function execCurlProbe({ url, mode, mcpUrl, localLinux = false }) {
  const args = ['-sS', '--ssl-no-revoke'];
  if (mode === 'proxy_10820') args.push('--proxy', 'http://127.0.0.1:10820', '--noproxy', '');
  else if (mode === 'proxy_17890') args.push('--proxy', 'http://127.0.0.1:17890', '--noproxy', '');
  args.push('-o', localLinux ? '/dev/null' : 'NUL', '-m', '6', '-w', 'code=%{http_code} ip=%{remote_ip} tls=%{time_appconnect} total=%{time_total}', url);
  if (localLinux) return parseCurlWriteout((await execFileAsync('curl', args.filter((a) => a !== '--ssl-no-revoke'), { timeout: 8000 })).stdout);
  if (process.platform === 'win32') return parseCurlWriteout((await execFileAsync('curl.exe', args, { timeout: 8000 })).stdout);
  const proxyStr = mode === 'proxy_10820' ? '--proxy http://127.0.0.1:10820 --noproxy ""' : (mode === 'proxy_17890' ? '--proxy http://127.0.0.1:17890 --noproxy ""' : '');
  return parseCurlWriteout(await callWindowsMcpPowerShell(mcpUrl, `curl.exe -sS --ssl-no-revoke ${proxyStr} -o NUL -m 6 -w "code=%{http_code} ip=%{remote_ip} tls=%{time_appconnect} total=%{time_total}" "${url}"`));
}

async function probeTcpConnect(host, port, mcpUrl) {
  if (process.platform === 'win32') {
    return new Promise((resolve) => {
      const s = net.createConnection({ host, port });
      const t = setTimeout(() => { s.destroy(); resolve({ ok: false, error: `TCP timeout (${host}:${port})` }); }, 4000);
      s.once('connect', () => { clearTimeout(t); s.destroy(); resolve({ ok: true }); });
      s.once('error', (err) => { clearTimeout(t); s.destroy(); resolve({ ok: false, error: err?.message || String(err) }); });
    });
  }
  const out = await callWindowsMcpPowerShell(mcpUrl, `$c=New-Object System.Net.Sockets.TcpClient;$ar=$c.BeginConnect('${host}',${port},$null,$null);if($ar.AsyncWaitHandle.WaitOne(4000,$false) -and $c.Connected){$c.Close();'TCP_OK'}else{$c.Close();'TCP_FAIL'}`);
  return out.includes('TCP_OK') ? { ok: true } : { ok: false, error: `TCP failed (${host}:${port})` };
}

export function matchesLogDestinationHost(line, host) {
  const text = String(line || '');
  const targetHost = String(host || '').trim().toLowerCase();
  const idx = text.indexOf('-->');
  if (!targetHost || idx < 0) return false;
  let dest = (text.slice(idx + 3).trim().split(/\s+/)[0] || '');
  if (!dest) return false;
  if (dest.startsWith('[')) { const i = dest.indexOf(']'); if (i > 0) dest = dest.slice(1, i); }
  else { const c = dest.lastIndexOf(':'); if (c > 0 && /^\d+$/.test(dest.slice(c + 1))) dest = dest.slice(0, c); }
  return dest.toLowerCase() === targetHost;
}

function readMatchedLogLine(logPath, startOffset, host) {
  if (!logPath || !fs.existsSync(logPath)) return null;
  const newSize = fs.statSync(logPath).size;
  if (newSize <= startOffset) return null;
  const fd = fs.openSync(logPath, 'r');
  try {
    const buf = Buffer.alloc(newSize - startOffset);
    fs.readSync(fd, buf, 0, buf.length, startOffset);
    const lines = buf.toString('utf8').split(/\r?\n/).filter((l) => l.trim() && matchesLogDestinationHost(l, host));
    return lines.length > 0 ? lines[lines.length - 1] : null;
  } finally { fs.closeSync(fd); }
}

async function queryKernelDns(ctlAddr, host, expectPattern) {
  const res = await fetch(`http://${ctlAddr}/dns/query?name=${encodeURIComponent(host)}&type=A`, { signal: AbortSignal.timeout(3000) });
  if (!res.ok) throw new Error(`/dns/query HTTP ${res.status}`);
  const data = await res.json();
  const dnsAnswers = (data?.Answer || []).map((a) => String(a?.data || '')).filter(Boolean);
  if (dnsAnswers.length === 0) throw new Error(`/dns/query empty Answer for ${host}`);
  if (expectPattern && !dnsAnswers.some((ip) => new RegExp(expectPattern).test(ip))) throw new Error(`DNS ${JSON.stringify(dnsAnswers)} != ${expectPattern}`);
  return { dnsAnswers };
}

export async function probeSingleTarget({ target, processName = '', process: procAlias = '', inPort = null, mode = 'tun', ctlAddr = '127.0.0.1:19090', logPath, logFile, mcpUrl = 'http://127.0.0.1:8765/mcp', rulesCfg, facts }) {
  const effectiveLog = logPath || logFile || '/mnt/c/dev/logs/HiNetManager/HiNetManager.log';
  const offline = simulateTraffic(rulesCfg, facts, { target, process: processName || procAlias, inPort });
  const host = offline.normalizedTarget || extractSimulateTarget(target);
  const errors = [];
  let dnsAnswers = [], metrics = { httpCode: null, remoteIp: null, tlsTimeSec: null, totalTimeSec: null }, matchedLogLine = null;
  try { dnsAnswers = (await queryKernelDns(ctlAddr, host, null)).dnsAnswers; } catch (err) { errors.push(`DNS error: ${err?.message || err}`); }
  if (mode !== 'dns_only') {
    const startOffset = fs.existsSync(effectiveLog) ? fs.statSync(effectiveLog).size : 0;
    try { metrics = await execCurlProbe({ url: target, mode, mcpUrl }); } catch (err) { errors.push(`curl error: ${err?.message || err}`); }
    if (fs.existsSync(effectiveLog)) {
      matchedLogLine = readMatchedLogLine(effectiveLog, startOffset, host);
      if (!matchedLogLine) { await new Promise((r) => setTimeout(r, 200)); matchedLogLine = readMatchedLogLine(effectiveLog, startOffset, host); }
    }
  }
  return { target, normalizedTarget: host, mode, offline, live: { dnsAnswers, ...metrics, matchedLogLine, poisonedWarning: metrics.remoteIp === '104.244.46.57' || dnsAnswers.includes('104.244.46.57'), errors } };
}

export async function runLiveProbes({ cases, category = '', logPath, logFile, ctlAddr = '127.0.0.1:19090', mcpUrl = 'http://127.0.0.1:8765/mcp' }) {
  const effectiveLog = logPath || logFile || '/mnt/c/dev/logs/HiNetManager/HiNetManager.log';
  const probeCases = cases.filter((c) => c.liveProbe?.enabled && (!category || c.category === category));
  const details = [];
  let passed = 0, failed = 0, skipped = 0;

  for (const c of probeCases) {
    const lp = c.liveProbe;
    const host = extractSimulateTarget(c.target);
    const errors = [];
    let dnsAnswers = [], metrics = { httpCode: null, remoteIp: null, tlsTimeSec: null, totalTimeSec: null }, matchedLogLine = null;

    if (lp.mode === 'wsl_curl' && process.platform !== 'linux') {
      skipped += 1; details.push({ id: c.id, category: c.category, mode: lp.mode, ok: true, skipped: true, skipReason: 'wsl-only' }); continue;
    }
    if (lp.mode === 'process_sample') {
      const names = (lp.processNames || [c.process, 'Feishu.exe', 'HiChat3.0.exe', 'Lark.exe']).filter(Boolean);
      const conn = await fetch(`http://${ctlAddr}/connections`, { signal: AbortSignal.timeout(2500) }).then((r) => r.json()).catch(() => ({ connections: [] }));
      const matched = (conn.connections || []).find((x) => names.some((p) => String(x.metadata?.process || '').toLowerCase() === p.toLowerCase()));
      const logOk = !matched && fs.existsSync(effectiveLog) && fs.readFileSync(effectiveLog, 'utf8').split(/\r?\n/).slice(-300).some((l) => names.some((p) => l.includes(`(${p})`)));
      if (!matched && !logOk) { skipped += 1; details.push({ id: c.id, category: c.category, mode: lp.mode, ok: true, skipped: true, skipReason: 'no-active-process-sample' }); }
      else { passed += 1; details.push({ id: c.id, category: c.category, mode: lp.mode, ok: true, observed: true }); }
      continue;
    }
    if (lp.mode === 'tcp_port') {
      const m = String(c.target || '').match(/:(\d+)(?:\/|$)/);
      const tcpRes = await probeTcpConnect(lp.probeHost || host, lp.probePort ? Number(lp.probePort) : (m ? Number(m[1]) : 80), mcpUrl);
      if (tcpRes.ok) passed += 1; else failed += 1;
      details.push({ id: c.id, category: c.category, mode: lp.mode, ok: tcpRes.ok, ...(tcpRes.error ? { errors: [tcpRes.error] } : {}) });
      continue;
    }

    if (lp.expectDnsPattern || lp.mode === 'dns_only') {
      try { dnsAnswers = (await queryKernelDns(ctlAddr, host, lp.expectDnsPattern)).dnsAnswers; } catch (err) { errors.push(err?.message || String(err)); }
    }
    if (lp.mode !== 'dns_only') {
      const startOffset = fs.existsSync(effectiveLog) ? fs.statSync(effectiveLog).size : 0;
      try {
        metrics = await execCurlProbe({ url: lp.probeTarget || c.target, mode: lp.mode, mcpUrl, localLinux: lp.mode === 'wsl_curl' });
        errors.push(...validateCurlMetrics(metrics, lp));
      } catch (err) { errors.push(`curl error: ${err?.message || err}`); }
      if (lp.mode !== 'wsl_curl' && fs.existsSync(effectiveLog)) {
        if (lp.mode === 'bypass_tun_ip') {
          matchedLogLine = readMatchedLogLine(effectiveLog, startOffset, host);
          if (matchedLogLine) errors.push(`bypass_tun_ip unexpectedly logged in kernel: ${matchedLogLine}`);
        } else if (lp.expectOutboundLog || lp.expectLogPattern) {
          matchedLogLine = readMatchedLogLine(effectiveLog, startOffset, host);
          if (!matchedLogLine) { await new Promise((r) => setTimeout(r, 200)); matchedLogLine = readMatchedLogLine(effectiveLog, startOffset, host); }
          if (!matchedLogLine) errors.push(`未在日志中匹配到目标 ${host}`);
          else {
            if (lp.expectOutboundLog && !matchedLogLine.includes(lp.expectOutboundLog)) errors.push(`日志出站未匹配 ${lp.expectOutboundLog}`);
            if (lp.expectLogPattern && !new RegExp(lp.expectLogPattern).test(matchedLogLine)) errors.push(`日志未匹配 ${lp.expectLogPattern}`);
          }
        }
      }
    }
    const ok = errors.length === 0;
    if (ok) passed += 1; else failed += 1;
    details.push({ id: c.id, category: c.category, mode: lp.mode, ok, target: c.target, dnsAnswers, ...metrics, matchedLogLine, ...(errors.length ? { errors } : {}) });
  }
  return { ok: failed === 0, enabled: true, mode: 'live', total: probeCases.length, passed, failed, skipped, details, results: details };
}

async function main() {
  const opts = parseVerifyArgs(process.argv.slice(2));
  if (opts.help) { console.log('用法: node hinet/verify-routing-cases.mjs [--category <name>] [--live] [--json]'); return; }
  const doc = loadRoutingCases(opts.casesPath);
  const rulesCfg = loadRulesFile(opts.rulesPath);
  const facts = loadNetworkFacts({ platform: 'windows', skipAdapterProbe: true });
  const offline = evaluateOfflineCases({ cases: doc.cases, rulesCfg, facts, category: opts.category });
  const live = opts.live ? await runLiveProbes({ cases: doc.cases, category: opts.category, logPath: opts.logPath, ctlAddr: opts.ctlAddr, mcpUrl: opts.mcpUrl }) : null;
  const allOk = offline.ok && (!live || live.ok);
  const out = { ok: allOk, offline, ...(live ? { live } : {}) };
  if (opts.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`[offline] total=${offline.total}, passed=${offline.passed}, failed=${offline.failed}`);
    if (live) console.log(`[live] total=${live.total}, passed=${live.passed}, failed=${live.failed}, skipped=${live.skipped}`);
  }
  if (!allOk) process.exit(1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => { console.error(JSON.stringify({ ok: false, error: err?.message || String(err) })); process.exit(1); });
}
