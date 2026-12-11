#!/usr/bin/env node
/**
 * HiNetManager 双模式分流规则校验器 (离线模拟 + 真机 --live 实测)
 */

import { execFile } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import YAML from 'yaml';
import {
  extractSimulateTarget,
  getDefaultPaths,
  loadNetworkFacts,
  loadRulesFile,
  simulateTraffic
} from './gen-config.mjs';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_CASES_PATH = path.join(__dirname, 'tests', 'routing-cases.yaml');

export function parseVerifyArgs(argv) {
  const defaults = getDefaultPaths();
  const winLogBase = process.env.DEV_LOGS?.trim() || path.join(defaults.devTmp, 'logs');
  const opts = {
    casesPath: DEFAULT_CASES_PATH,
    rulesPath: path.join(__dirname, 'hinet-rules.yaml'),
    category: '',
    live: false,
    json: false,
    help: false,
    logPath: process.platform === 'win32'
      ? path.join(winLogBase, 'HiNetManager', 'HiNetManager.log')
      : '/mnt/c/dev/logs/HiNetManager/HiNetManager.log',
    ctlAddr: '127.0.0.1:19090',
    mcpUrl: 'http://127.0.0.1:8765/mcp'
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
  const raw = fs.readFileSync(casesPath, 'utf8');
  const doc = YAML.parse(raw);
  if (!doc || !Array.isArray(doc.cases)) {
    throw new Error(`无效测试用例文件: ${casesPath}`);
  }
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
  const byCategory = {};
  const details = [];
  let passed = 0;
  let failed = 0;
  let mrsDependentCount = 0;

  for (const c of filtered) {
    if (!byCategory[c.category]) {
      byCategory[c.category] = { total: 0, passed: 0, failed: 0 };
    }
    byCategory[c.category].total += 1;

    const actual = simulateTraffic(rulesCfg, facts, {
      target: c.target,
      process: c.process,
      inPort: c.inPort,
      protocol: c.protocol,
      dstPort: c.dstPort
    });

    const exp = c.expect || {};
    const expectedOutbound = exp.offlineOutboundGroup || exp.outboundGroup;
    if (exp.offlineOutboundGroup) mrsDependentCount += 1;

    const actualDnsRole = classifyDnsRole(actual.dnsUpstream);
    const mismatches = [];
    if (exp.layer && actual.layer !== exp.layer) {
      mismatches.push(`layer: expected=${exp.layer}, actual=${actual.layer}`);
    }
    if (expectedOutbound && actual.outboundGroup !== expectedOutbound) {
      mismatches.push(`outboundGroup: expected=${expectedOutbound}, actual=${actual.outboundGroup}`);
    }
    if (exp.effectiveInterface && actual.effectiveInterface !== exp.effectiveInterface) {
      mismatches.push(`effectiveInterface: expected=${exp.effectiveInterface}, actual=${actual.effectiveInterface}`);
    }
    if (exp.dnsRole && actualDnsRole !== exp.dnsRole) {
      mismatches.push(`dnsRole: expected=${exp.dnsRole}, actual=${actualDnsRole}`);
    }
    if (typeof exp.sniffSkipped === 'boolean' && actual.sniffSkipped !== exp.sniffSkipped) {
      mismatches.push(`sniffSkipped: expected=${exp.sniffSkipped}, actual=${actual.sniffSkipped}`);
    }

    const ok = mismatches.length === 0;
    if (ok) {
      passed += 1;
      byCategory[c.category].passed += 1;
    } else {
      failed += 1;
      byCategory[c.category].failed += 1;
    }

    details.push({
      id: c.id,
      category: c.category,
      ok,
      normalizedTarget: actual.normalizedTarget,
      actual: {
        layer: actual.layer,
        outboundGroup: actual.outboundGroup,
        effectiveInterface: actual.effectiveInterface,
        dnsRole: actualDnsRole,
        matchedRule: actual.matchedRule
      },
      ...(exp.offlineNote ? { offlineNote: exp.offlineNote } : {}),
      ...(mismatches.length > 0 ? { mismatches } : {})
    });
  }

  return {
    ok: failed === 0,
    mode: 'offline',
    total: filtered.length,
    passed,
    failed,
    mrsDependentCount,
    byCategory,
    details
  };
}

export function parseCurlWriteout(rawOut) {
  const text = String(rawOut || '');
  const codeM = text.match(/code=(\d{3})/);
  const ipM = text.match(/ip=([^\s]+)/);
  const tlsM = text.match(/tls=([0-9.]+)/);
  const totalM = text.match(/total=([0-9.]+)/);
  return {
    httpCode: codeM ? Number(codeM[1]) : null,
    remoteIp: ipM ? ipM[1] : null,
    tlsTimeSec: tlsM ? Number(tlsM[1]) : null,
    totalTimeSec: totalM ? Number(totalM[1]) : null
  };
}

export function validateCurlMetrics(metrics, lp = {}) {
  const errors = [];
  if (Array.isArray(lp.expectHttpCodes) && !lp.expectHttpCodes.includes(metrics.httpCode)) {
    errors.push(`HTTP code=${metrics.httpCode} not in ${JSON.stringify(lp.expectHttpCodes)}`);
  }
  if (lp.maxTotalSec != null && typeof metrics.totalTimeSec === 'number' && metrics.totalTimeSec > Number(lp.maxTotalSec)) {
    errors.push(`totalTimeSec=${metrics.totalTimeSec}s > maxTotalSec=${lp.maxTotalSec}s`);
  }
  if (lp.expectRemoteIpPattern && (!metrics.remoteIp || !new RegExp(lp.expectRemoteIpPattern).test(metrics.remoteIp))) {
    errors.push(`remoteIp=${metrics.remoteIp} does not match ${lp.expectRemoteIpPattern}`);
  }
  if (lp.forbidRemoteIpPattern && metrics.remoteIp && new RegExp(lp.forbidRemoteIpPattern).test(metrics.remoteIp)) {
    errors.push(`remoteIp=${metrics.remoteIp} matched forbidden pattern ${lp.forbidRemoteIpPattern}`);
  }
  return errors;
}

async function callWindowsMcpPowerShell(mcpUrl, command) {
  const body = {
    jsonrpc: '2.0',
    id: Date.now(),
    method: 'tools/call',
    params: {
      name: 'PowerShell',
      arguments: { command }
    }
  };
  const res = await fetch(mcpUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream'
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15000)
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`windows-mcp HTTP ${res.status}: ${text.slice(0, 200)}`);
  }
  const dataLines = text.split(/\r?\n/).filter((l) => l.startsWith('data: '));
  const payload = dataLines.length > 0 ? JSON.parse(dataLines[dataLines.length - 1].slice(6)) : JSON.parse(text);
  return payload?.result?.content?.map((c) => c.text || '').join('\n') || '';
}

async function execCurlProbe({ url, mode, mcpUrl, localLinux = false }) {
  const args = ['-sS', '--ssl-no-revoke'];
  if (mode === 'proxy_10820') {
    args.push('--proxy', 'http://127.0.0.1:10820', '--noproxy', '');
  } else if (mode === 'proxy_17890') {
    args.push('--proxy', 'http://127.0.0.1:17890', '--noproxy', '');
  }
  const nullDev = localLinux ? '/dev/null' : (process.platform === 'win32' ? 'NUL' : 'NUL');
  args.push('-o', nullDev, '-m', '6', '-w', 'code=%{http_code} ip=%{remote_ip} tls=%{time_appconnect} total=%{time_total}', url);

  if (localLinux) {
    const { stdout } = await execFileAsync('curl', args.filter((a) => a !== '--ssl-no-revoke'), {
      encoding: 'utf8',
      timeout: 8000
    });
    return parseCurlWriteout(stdout);
  }

  if (process.platform === 'win32') {
    const { stdout } = await execFileAsync('curl.exe', args, {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 8000
    });
    return parseCurlWriteout(stdout);
  }

  const proxyStr = mode === 'proxy_10820'
    ? '--proxy http://127.0.0.1:10820 --noproxy ""'
    : (mode === 'proxy_17890' ? '--proxy http://127.0.0.1:17890 --noproxy ""' : '');
  const psCmd = `curl.exe -sS --ssl-no-revoke ${proxyStr} -o NUL -m 6 -w "code=%{http_code} ip=%{remote_ip} tls=%{time_appconnect} total=%{time_total}" "${url}"`;
  const out = await callWindowsMcpPowerShell(mcpUrl, psCmd);
  return parseCurlWriteout(out);
}

function parseHostPort(target, lp = {}) {
  const host = lp.probeHost || extractSimulateTarget(target);
  let port = lp.probePort ? Number(lp.probePort) : null;
  if (!port) {
    const m = String(target || '').match(/:(\d+)(?:\/|$)/);
    port = m ? Number(m[1]) : 80;
  }
  return { host, port };
}

async function probeTcpConnect(host, port, mcpUrl) {
  if (process.platform === 'win32') {
    return new Promise((resolve) => {
      const sock = net.createConnection({ host, port });
      const timer = setTimeout(() => {
        sock.destroy();
        resolve({ ok: false, error: `TCP connect timeout (${host}:${port})` });
      }, 4000);
      sock.once('connect', () => {
        clearTimeout(timer);
        sock.destroy();
        resolve({ ok: true });
      });
      sock.once('error', (err) => {
        clearTimeout(timer);
        sock.destroy();
        resolve({ ok: false, error: err?.message || String(err) });
      });
    });
  }
  const psCmd = `$c = New-Object System.Net.Sockets.TcpClient; $ar = $c.BeginConnect('${host}', ${port}, $null, $null); if ($ar.AsyncWaitHandle.WaitOne(4000, $false) -and $c.Connected) { $c.Close(); Write-Output 'TCP_OK' } else { $c.Close(); Write-Output 'TCP_FAIL' }`;
  const out = await callWindowsMcpPowerShell(mcpUrl, psCmd);
  return out.includes('TCP_OK') ? { ok: true } : { ok: false, error: `TCP connect failed (${host}:${port})` };
}

export function matchesLogDestinationHost(line, host) {
  const text = String(line || '');
  const targetHost = String(host || '').trim().toLowerCase();
  if (!targetHost) return false;
  const idx = text.indexOf('-->');
  if (idx < 0) return false;
  const token = text.slice(idx + 3).trim().split(/\s+/)[0] || '';
  if (!token) return false;
  let destHost = token;
  if (destHost.startsWith('[')) {
    const endIdx = destHost.indexOf(']');
    if (endIdx > 0) destHost = destHost.slice(1, endIdx);
  } else {
    const colonIdx = destHost.lastIndexOf(':');
    if (colonIdx > 0 && /^\d+$/.test(destHost.slice(colonIdx + 1))) {
      destHost = destHost.slice(0, colonIdx);
    }
  }
  return destHost.toLowerCase() === targetHost;
}

function readMatchedLogLine(logPath, startOffset, host) {
  if (!fs.existsSync(logPath)) return null;
  const newSize = fs.statSync(logPath).size;
  if (newSize <= startOffset) return null;
  const fd = fs.openSync(logPath, 'r');
  const buf = Buffer.alloc(newSize - startOffset);
  fs.readSync(fd, buf, 0, buf.length, startOffset);
  fs.closeSync(fd);
  const newLines = buf.toString('utf8').split(/\r?\n/).filter((l) => matchesLogDestinationHost(l, host));
  return newLines.find((l) => l.includes('using ')) || newLines[0] || null;
}

function readLogTail(logPath, maxBytes = 200 * 1024) {
  if (!fs.existsSync(logPath)) return [];
  const size = fs.statSync(logPath).size;
  const start = Math.max(0, size - maxBytes);
  const fd = fs.openSync(logPath, 'r');
  const buf = Buffer.alloc(size - start);
  fs.readSync(fd, buf, 0, buf.length, start);
  fs.closeSync(fd);
  return buf.toString('utf8').split(/\r?\n/).filter(Boolean);
}

async function queryKernelDns(ctlAddr, host, pattern) {
  const dnsRes = await fetch(`http://${ctlAddr}/dns/query?name=${encodeURIComponent(host)}&type=A`, {
    signal: AbortSignal.timeout(5000)
  });
  const dnsJson = await dnsRes.json();
  const dnsAnswers = (dnsJson.Answer || []).map((a) => a.data).filter(Boolean);
  let error = null;
  if (pattern) {
    const re = new RegExp(pattern);
    if (!dnsAnswers.some((ip) => re.test(ip))) {
      error = `DNS mismatch: answers=${JSON.stringify(dnsAnswers)} pattern=${pattern}`;
    }
  }
  return { dnsAnswers, error };
}

async function probeProcessSample({ processNames, ctlAddr, logPath }) {
  const names = (Array.isArray(processNames) ? processNames : [processNames]).filter(Boolean).map((n) => String(n).toLowerCase());
  let observed = false;
  const leaked = [];

  try {
    const res = await fetch(`http://${ctlAddr}/connections`, { signal: AbortSignal.timeout(4000) });
    if (res.ok) {
      const data = await res.json();
      for (const conn of data.connections || []) {
        const proc = String(conn.metadata?.process || '').toLowerCase();
        if (names.includes(proc)) {
          observed = true;
          const chains = (conn.chains || []).join(' > ');
          if (chains.includes('🌐 互联网直连') || chains.includes('🚀 海外代理')) {
            leaked.push(`${proc} -> ${conn.metadata?.host || conn.metadata?.destinationIP} via ${chains}`);
          }
        }
      }
    }
  } catch { /* ignore */ }

  const tailLines = readLogTail(logPath, 200 * 1024);
  for (const line of tailLines) {
    const low = line.toLowerCase();
    if (names.some((n) => low.includes(`(${n})`))) {
      observed = true;
      if (line.includes('using 🌐 互联网直连') || line.includes('using 🚀 海外代理')) {
        leaked.push(line.slice(-180));
      }
    }
  }

  if (leaked.length > 0) {
    return { ok: false, observed: true, error: `办公进程发生外泄: ${leaked.slice(0, 3).join('; ')}` };
  }
  if (!observed) {
    return { ok: true, skipped: true, skipReason: 'process-idle', observed: false };
  }
  return { ok: true, observed: true };
}

export async function probeSingleTarget({
  target,
  processName = '',
  inPort = null,
  mode = 'tun',
  ctlAddr = '127.0.0.1:19090',
  logPath = '/mnt/c/dev/logs/HiNetManager/HiNetManager.log',
  mcpUrl = 'http://127.0.0.1:8765/mcp',
  rulesCfg,
  facts
}) {
  const offline = simulateTraffic(rulesCfg, facts, { target, process: processName, inPort });
  const host = offline.normalizedTarget || extractSimulateTarget(target);
  const errors = [];
  let dnsAnswers = [];
  let metrics = { httpCode: null, remoteIp: null, tlsTimeSec: null, totalTimeSec: null };
  let matchedLogLine = null;

  try {
    const dnsOut = await queryKernelDns(ctlAddr, host, null);
    dnsAnswers = dnsOut.dnsAnswers;
  } catch (err) {
    errors.push(`DNS query error: ${err?.message || err}`);
  }

  if (mode !== 'dns_only') {
    const startOffset = fs.existsSync(logPath) ? fs.statSync(logPath).size : 0;
    try {
      metrics = await execCurlProbe({ url: target, mode, mcpUrl });
    } catch (err) {
      errors.push(`curl probe error: ${err?.message || err}`);
    }
    if (fs.existsSync(logPath)) {
      matchedLogLine = readMatchedLogLine(logPath, startOffset, host);
      if (!matchedLogLine) {
        await new Promise((r) => setTimeout(r, 200));
        matchedLogLine = readMatchedLogLine(logPath, startOffset, host);
      }
    }
  }

  const poisonedWarning = metrics.remoteIp === '104.244.46.57' || dnsAnswers.includes('104.244.46.57');
  return {
    target,
    normalizedTarget: host,
    mode,
    offline,
    live: {
      dnsAnswers,
      ...metrics,
      matchedLogLine,
      poisonedWarning,
      errors
    }
  };
}

export async function runLiveProbes({
  cases,
  category = '',
  logPath = '/mnt/c/dev/logs/HiNetManager/HiNetManager.log',
  ctlAddr = '127.0.0.1:19090',
  mcpUrl = 'http://127.0.0.1:8765/mcp'
}) {
  const probeCases = cases.filter((c) => c.liveProbe?.enabled && (!category || c.category === category));
  const details = [];
  let passed = 0;
  let failed = 0;
  let skipped = 0;

  for (const c of probeCases) {
    const lp = c.liveProbe;
    const host = extractSimulateTarget(c.target);
    const errors = [];
    let dnsAnswers = [];
    let metrics = { httpCode: null, remoteIp: null, tlsTimeSec: null, totalTimeSec: null };
    let matchedLogLine = null;
    let skipInfo = null;

    if (lp.mode === 'wsl_curl' && process.platform !== 'linux') {
      skipped += 1;
      details.push({ id: c.id, category: c.category, mode: lp.mode, ok: true, skipped: true, skipReason: 'wsl-only' });
      continue;
    }

    if (lp.mode === 'process_sample') {
      const sampleRes = await probeProcessSample({
        processNames: lp.processNames || [c.process, 'Feishu.exe', 'HiChat3.0.exe', 'Lark.exe'],
        ctlAddr,
        logPath
      });
      if (sampleRes.skipped) skipped += 1;
      else if (sampleRes.ok) passed += 1;
      else failed += 1;
      details.push({
        id: c.id,
        category: c.category,
        mode: lp.mode,
        ok: sampleRes.ok,
        ...(sampleRes.skipped ? { skipped: true, skipReason: sampleRes.skipReason } : {}),
        observed: sampleRes.observed,
        ...(sampleRes.error ? { errors: [sampleRes.error] } : {})
      });
      continue;
    }

    if (lp.mode === 'tcp_port') {
      const { host: tcpHost, port: tcpPort } = parseHostPort(c.target, lp);
      const tcpRes = await probeTcpConnect(tcpHost, tcpPort, mcpUrl);
      if (tcpRes.ok) passed += 1;
      else failed += 1;
      details.push({
        id: c.id,
        category: c.category,
        mode: lp.mode,
        ok: tcpRes.ok,
        tcpTarget: `${tcpHost}:${tcpPort}`,
        ...(tcpRes.error ? { errors: [tcpRes.error] } : {})
      });
      continue;
    }

    if (lp.expectDnsPattern) {
      try {
        const dnsOut = await queryKernelDns(ctlAddr, host, lp.expectDnsPattern);
        dnsAnswers = dnsOut.dnsAnswers;
        if (dnsOut.error) errors.push(dnsOut.error);
      } catch (err) {
        errors.push(`DNS query error: ${err?.message || err}`);
      }
    }

    if (lp.mode && lp.mode !== 'dns_only') {
      const startOffset = fs.existsSync(logPath) ? fs.statSync(logPath).size : 0;
      const probeUrl = lp.probeTarget || c.target;
      try {
        metrics = await execCurlProbe({
          url: probeUrl,
          mode: lp.mode,
          mcpUrl,
          localLinux: lp.mode === 'wsl_curl'
        });
        errors.push(...validateCurlMetrics(metrics, lp));
      } catch (err) {
        errors.push(`curl probe error: ${err?.message || err}`);
      }

      if (lp.mode !== 'wsl_curl' && fs.existsSync(logPath)) {
        matchedLogLine = readMatchedLogLine(logPath, startOffset, host);
        if (!matchedLogLine && lp.expectOutboundLog) {
          await new Promise((r) => setTimeout(r, 200));
          matchedLogLine = readMatchedLogLine(logPath, startOffset, host);
        }
        if (lp.mode === 'bypass_tun_ip' && matchedLogLine) {
          errors.push(`bypass_tun_ip unexpectedly logged in kernel: ${matchedLogLine}`);
        } else if (lp.expectOutboundLog && (!matchedLogLine || !matchedLogLine.includes(lp.expectOutboundLog))) {
          errors.push(`log outbound mismatch: expected=${lp.expectOutboundLog}, line=${matchedLogLine || '<none>'}`);
        }
      }
    }

    const ok = errors.length === 0;
    if (ok) passed += 1;
    else failed += 1;

    details.push({
      id: c.id,
      category: c.category,
      mode: lp.mode,
      ok,
      ...metrics,
      dnsAnswers,
      matchedLogLine,
      ...(skipInfo || {}),
      ...(errors.length > 0 ? { errors } : {})
    });
  }

  return {
    ok: failed === 0,
    mode: 'live',
    total: probeCases.length,
    passed,
    failed,
    skipped,
    details
  };
}

async function main() {
  const opts = parseVerifyArgs(process.argv.slice(2));
  if (opts.help) {
    console.log('用法: node hinet/verify-routing-cases.mjs [--cases <path>] [--rules <path>] [--category <name>] [--live] [--json]');
    return;
  }

  const doc = loadRoutingCases(opts.casesPath);
  const rulesCfg = loadRulesFile(opts.rulesPath);
  const facts = loadNetworkFacts({
    platform: 'windows',
    skipAdapterProbe: true,
    officeIf: '办公',
    publicIf: 'NET',
    officeDns: ['10.10.2.1']
  });

  const offline = evaluateOfflineCases({
    cases: doc.cases,
    rulesCfg,
    facts,
    category: opts.category
  });

  const result = {
    ok: offline.ok,
    offline,
    ...(opts.live ? {
      live: await runLiveProbes({
        cases: doc.cases,
        category: opts.category,
        logPath: opts.logPath,
        ctlAddr: opts.ctlAddr,
        mcpUrl: opts.mcpUrl
      })
    } : {})
  };
  if (result.live) result.ok = result.ok && result.live.ok;

  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`[offline] total=${offline.total} passed=${offline.passed} failed=${offline.failed} mrsDependent=${offline.mrsDependentCount}`);
    for (const [cat, st] of Object.entries(offline.byCategory)) {
      console.log(`  - ${cat}: ${st.passed}/${st.total} passed`);
    }
    if (offline.failed > 0) {
      for (const d of offline.details.filter((x) => !x.ok)) {
        console.error(`  FAIL [${d.id}]: ${d.mismatches.join('; ')}`);
      }
    }
    if (result.live) {
      console.log(`[live] total=${result.live.total} passed=${result.live.passed} failed=${result.live.failed} skipped=${result.live.skipped}`);
      for (const d of result.live.details.filter((x) => !x.ok)) {
        console.error(`  LIVE FAIL [${d.id}]: ${d.errors.join('; ')}`);
      }
    }
  }

  if (!result.ok) process.exit(1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main().catch((err) => {
    console.error(err?.message || err);
    process.exit(1);
  });
}
