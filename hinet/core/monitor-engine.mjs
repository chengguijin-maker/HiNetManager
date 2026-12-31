import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import tls from 'node:tls';
import { atomicWriteFileSync } from './sys.mjs';
import {
  classifyError,
  computeAmplificationWithMeta,
  roundNum,
} from './monitor-stats.mjs';
import { createMonitorStore } from './monitor-store.mjs';

const VALID_ROUTE_MODES = new Set(['direct', 'proxy_mixed', 'tun']);
const VALID_TARGET_KINDS = new Set(['tcp', 'http', 'https', 'vps_tcp']);
const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);
const VIRTUAL_PROXY_TYPES = new Set([
  'Selector',
  'URLTest',
  'Fallback',
  'LoadBalance',
  'Relay',
  'Direct',
  'Reject',
  'RejectDrop',
  'Compatible',
  'Pass',
  'PassRule',
]);

/**
 * 按探测用途划分的建议默认周期（秒）
 */
export const PURPOSE_DEFAULT_INTERVAL_SEC = Object.freeze({
  current_light: 15,
  current_https: 60,
  cold_warm: 300,
  standby_common: 180,
  standby_low: 900,
  exit_verify: 600,
});

export function parseCloudflareTrace(bodyText) {
  if (!bodyText || typeof bodyText !== 'string') return null;
  if (!bodyText.includes('ip=')) return null;
  const kv = {};
  for (const rawLine of bodyText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim().toLowerCase();
    const v = line.slice(eq + 1).trim();
    if (k && v) kv[k] = v;
  }
  if (!kv.ip || (!kv.loc && !kv.colo)) return null;
  return {
    exitIp: kv.ip,
    exitLoc: kv.loc || null,
    exitColo: kv.colo || null,
    httpProto: kv.http || null,
  };
}

export function getDefaultExpectedStatus(urlStr) {
  if (typeof urlStr === 'string' && /generate_204/i.test(urlStr)) return [204];
  return [200];
}

export function getDefaultMonitorConfig() {
  return {
    enabled: true,
    lightIntervalSec: 30,
    httpIntervalSec: 120,
    retentionRawDays: 30,
    retention5mDays: 90,
    retention1hDays: 365,
    apdexThresholdMs: 300,
    slowThresholdMs: 1000,
    targets: [
      {
        id: 'direct-cn-baidu',
        name: '国内直连基线 (Baidu)',
        url: 'https://www.baidu.com/',
        kind: 'https',
        routeMode: 'direct',
        purpose: 'current_https',
        intervalSec: PURPOSE_DEFAULT_INTERVAL_SEC.current_https,
        expectedStatus: [200],
        allowRedirect: false,
        enabled: true,
      },
      {
        id: 'proxy-overseas-204',
        name: '海外代理连通 (gstatic 204)',
        url: 'https://www.gstatic.com/generate_204',
        kind: 'https',
        routeMode: 'proxy_mixed',
        purpose: 'current_https',
        intervalSec: PURPOSE_DEFAULT_INTERVAL_SEC.current_https,
        expectedStatus: [204],
        allowRedirect: false,
        enabled: true,
      },
      {
        id: 'proxy-cloudflare-trace',
        name: '海外真实访问 (Cloudflare Trace)',
        url: 'https://1.1.1.1/cdn-cgi/trace',
        kind: 'https',
        routeMode: 'proxy_mixed',
        purpose: 'exit_verify',
        intervalSec: PURPOSE_DEFAULT_INTERVAL_SEC.exit_verify,
        expectedStatus: [200],
        allowRedirect: false,
        enabled: true,
      },
    ],
  };
}

function clampInt(val, min, max, label) {
  const n = Number(val);
  if (!Number.isInteger(n) || n < min || n > max) {
    const err = new Error(`${label} 必须为 ${min}–${max} 之间的整数（当前: ${val}）`);
    err.statusCode = 400;
    throw err;
  }
  return n;
}

function normalizeExpectedStatus(raw, urlStr) {
  if (raw === undefined || raw === null || raw === '') {
    return getDefaultExpectedStatus(urlStr);
  }
  const arr = Array.isArray(raw) ? raw : [raw];
  const codes = arr
    .map((v) => Number(v))
    .filter((n) => Number.isInteger(n) && n >= 100 && n <= 599);
  if (codes.length === 0) {
    const err = new Error(`expectedStatus 必须为合法 HTTP 状态码或数组（当前: ${JSON.stringify(raw)}）`);
    err.statusCode = 400;
    throw err;
  }
  return [...new Set(codes)];
}

export function validateMonitorConfig(patch, prev = getDefaultMonitorConfig()) {
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
    const err = new Error('监控配置必须为 JSON 对象');
    err.statusCode = 400;
    throw err;
  }
  const base = { ...getDefaultMonitorConfig(), ...prev };
  const next = {
    enabled: patch.enabled !== undefined ? Boolean(patch.enabled) : Boolean(base.enabled),
    lightIntervalSec: patch.lightIntervalSec !== undefined
      ? clampInt(patch.lightIntervalSec, 10, 300, '轻量探测周期 lightIntervalSec')
      : clampInt(base.lightIntervalSec, 10, 300, 'lightIntervalSec'),
    httpIntervalSec: patch.httpIntervalSec !== undefined
      ? clampInt(patch.httpIntervalSec, 30, 900, '真实 HTTP 探测周期 httpIntervalSec')
      : clampInt(base.httpIntervalSec, 30, 900, 'httpIntervalSec'),
    retentionRawDays: patch.retentionRawDays !== undefined
      ? clampInt(patch.retentionRawDays, 7, 90, '原始明细保留天数 retentionRawDays')
      : clampInt(base.retentionRawDays, 7, 90, 'retentionRawDays'),
    retention5mDays: patch.retention5mDays !== undefined
      ? clampInt(patch.retention5mDays, 7, 180, '5分钟聚合桶保留天数 retention5mDays')
      : clampInt(base.retention5mDays, 7, 180, 'retention5mDays'),
    retention1hDays: patch.retention1hDays !== undefined
      ? clampInt(patch.retention1hDays, 30, 730, '1小时聚合桶保留天数 retention1hDays')
      : clampInt(base.retention1hDays, 30, 730, 'retention1hDays'),
    apdexThresholdMs: patch.apdexThresholdMs !== undefined
      ? clampInt(patch.apdexThresholdMs, 50, 5000, 'Apdex 目标阈值 apdexThresholdMs')
      : clampInt(base.apdexThresholdMs, 50, 5000, 'apdexThresholdMs'),
    slowThresholdMs: patch.slowThresholdMs !== undefined
      ? clampInt(patch.slowThresholdMs, 100, 30000, '慢请求阈值 slowThresholdMs')
      : clampInt(base.slowThresholdMs ?? 1000, 100, 30000, 'slowThresholdMs'),
    targets: Array.isArray(base.targets) ? [...base.targets] : [],
  };

  if (patch.targets !== undefined) {
    if (!Array.isArray(patch.targets)) {
      const err = new Error('targets 必须为数组');
      err.statusCode = 400;
      throw err;
    }
    const seenIds = new Set();
    next.targets = patch.targets.map((raw, idx) => {
      const item = raw && typeof raw === 'object' ? raw : {};
      const id = String(item.id || '').trim();
      if (!id || !/^[a-zA-Z0-9._:-]+$/.test(id)) {
        const err = new Error(`targets[${idx}].id 无效: ${item.id || '(空)'}`);
        err.statusCode = 400;
        throw err;
      }
      if (seenIds.has(id)) {
        const err = new Error(`targets 存在重复 id: ${id}`);
        err.statusCode = 400;
        throw err;
      }
      seenIds.add(id);
      const name = String(item.name || id).trim();
      const urlStr = String(item.url || '').trim();
      let parsedUrl;
      try {
        parsedUrl = new URL(urlStr);
      } catch {
        const err = new Error(`targets[${id}].url 不是合法 URL: ${urlStr}`);
        err.statusCode = 400;
        throw err;
      }
      if (!['http:', 'https:', 'tcp:'].includes(parsedUrl.protocol)) {
        const err = new Error(`targets[${id}].url 仅支持 http/https/tcp 协议`);
        err.statusCode = 400;
        throw err;
      }
      const defaultKind = parsedUrl.protocol === 'http:' ? 'http' : (parsedUrl.protocol === 'tcp:' ? 'tcp' : 'https');
      const kind = String(item.kind || defaultKind).trim().toLowerCase();
      if (!VALID_TARGET_KINDS.has(kind)) {
        const err = new Error(`targets[${id}].kind 无效: ${kind}`);
        err.statusCode = 400;
        throw err;
      }
      const routeMode = String(item.routeMode || 'direct').trim().toLowerCase();
      if (!VALID_ROUTE_MODES.has(routeMode)) {
        const err = new Error(`targets[${id}].routeMode 无效: ${routeMode}`);
        err.statusCode = 400;
        throw err;
      }
      const out = {
        id,
        name,
        url: urlStr,
        kind,
        routeMode,
        enabled: item.enabled !== false,
        allowRedirect: Boolean(item.allowRedirect),
        expectedStatus: normalizeExpectedStatus(item.expectedStatus, urlStr),
      };
      if (item.nodeName) out.nodeName = String(item.nodeName).trim();
      if (item.purpose && Object.hasOwn(PURPOSE_DEFAULT_INTERVAL_SEC, item.purpose)) {
        out.purpose = item.purpose;
      }
      if (item.intervalSec !== undefined && item.intervalSec !== null && item.intervalSec !== '') {
        out.intervalSec = clampInt(item.intervalSec, 10, 3600, `targets[${id}].intervalSec`);
      } else if (out.purpose) {
        out.intervalSec = PURPOSE_DEFAULT_INTERVAL_SEC[out.purpose];
      }
      if (item.expectedBodyContains) out.expectedBodyContains = String(item.expectedBodyContains);
      if (item.expectedExitLoc) out.expectedExitLoc = String(item.expectedExitLoc).trim().toUpperCase();
      if (item.vpsHost) out.vpsHost = String(item.vpsHost).trim();
      if (item.vpsPort !== undefined && item.vpsPort !== null && item.vpsPort !== '') {
        out.vpsPort = clampInt(item.vpsPort, 1, 65535, `targets[${id}].vpsPort`);
      }
      return out;
    });
  }
  return next;
}

function openProxyConnectTunnel({ proxyHost, proxyPort, targetHost, targetPort, timeoutMs = 5000 }) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const sock = net.createConnection({ host: proxyHost, port: Number(proxyPort) });
    let settled = false;
    let headerBuf = '';
    let tcpDoneMs = null;

    const cleanup = () => {
      sock.removeListener('data', onData);
      sock.removeListener('error', onError);
      sock.removeListener('timeout', onTimeout);
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      sock.destroy();
      reject(err);
    };
    const onTimeout = () => {
      const e = new Error(`代理 CONNECT 超时 (${proxyHost}:${proxyPort} -> ${targetHost}:${targetPort})`);
      e.code = 'PROXY_ERR';
      fail(e);
    };
    const onError = (err) => {
      const e = new Error(`代理连接失败: ${err?.message || err}`);
      e.code = err?.code === 'ECONNREFUSED' ? 'ECONNREFUSED' : 'PROXY_ERR';
      fail(e);
    };
    const onData = (chunk) => {
      headerBuf += chunk.toString('latin1');
      const idx = headerBuf.indexOf('\r\n\r\n');
      if (idx === -1) {
        if (headerBuf.length > 16384) {
          const e = new Error('代理 CONNECT 响应头过长');
          e.code = 'PROXY_ERR';
          fail(e);
        }
        return;
      }
      const head = headerBuf.slice(0, idx);
      const statusLine = head.split('\r\n')[0] || '';
      const m = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})/i);
      const code = m ? Number(m[1]) : 0;
      if (code !== 200) {
        const e = new Error(`代理 CONNECT 拒绝: ${statusLine || 'unknown'}`);
        e.code = 'PROXY_ERR';
        fail(e);
        return;
      }
      settled = true;
      cleanup();
      sock.setTimeout(0);
      const connectTotalMs = performance.now() - t0;
      resolve({
        socket: sock,
        tcpMs: tcpDoneMs ?? connectTotalMs,
        tunnelMs: connectTotalMs,
      });
    };

    sock.setTimeout(timeoutMs);
    sock.once('error', onError);
    sock.once('timeout', onTimeout);
    sock.once('connect', () => {
      tcpDoneMs = performance.now() - t0;
      sock.write(`CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\nProxy-Connection: keep-alive\r\n\r\n`);
      sock.on('data', onData);
    });
  });
}

function parseTargetHostPort(urlStr) {
  const u = new URL(urlStr);
  const defaultPort = u.protocol === 'https:' ? 443 : 80;
  return {
    parsedUrl: u,
    host: u.hostname,
    port: u.port ? Number(u.port) : defaultPort,
    isHttps: u.protocol === 'https:',
  };
}

function enrichWithContext(sample, context = null) {
  if (!context || typeof context !== 'object') return sample;
  return {
    ...sample,
    routingMode: sample.routingMode || context.routingMode || null,
    configVersion: sample.configVersion || context.configVersion || null,
    entryKind: sample.entryKind || context.entryKind || null,
    exitNic: sample.exitNic || context.exitNic || null,
    policyGroup: sample.policyGroup || context.policyGroup || null,
    actualChain: sample.actualChain || context.actualChain || null,
  };
}

/**
 * TCP 探测：
 * - 若提供 vpsHost/vpsPort（或 target.vpsHost/vpsPort），绕过本地代理直测真实 VPS TCP RTT（layer='tcp', probeKind='vps_tcp', isRemoteRtt=true）。
 * - 若 routeMode === 'proxy_mixed' 且无 vpsHost，绝不将本地代理 CONNECT 200 记为远端 TCP RTT（layer='local_proxy', probeKind='local_proxy_ack', isRemoteRtt=false, baseRttMs=null）。
 * - 其他直连目标测真实远端 TCP RTT（layer='tcp', probeKind='tcp_connect', probeMethod='direct_tcp', isRemoteRtt=true）。
 */
export async function probeTcpTarget({
  target,
  mixedPort = 17890,
  timeoutMs = 5000,
  triggerSource = 'scheduled',
  vpsHost = null,
  vpsPort = null,
  context = null,
} = {}) {
  const parsed = parseTargetHostPort(target.url);
  const effectiveVpsHost = vpsHost || target.vpsHost || null;
  const effectiveVpsPort = Number(vpsPort || target.vpsPort) || null;
  const isDirectVpsTcp = Boolean(effectiveVpsHost && effectiveVpsPort);

  const epochMs = Date.now();
  const ts = new Date(epochMs).toISOString();
  const t0 = performance.now();

  try {
    // 1) 真实 VPS 直连 TCP（绕过本地混合代理）
    if (isDirectVpsTcp || target.routeMode !== 'proxy_mixed') {
      const host = isDirectVpsTcp ? effectiveVpsHost : parsed.host;
      const port = isDirectVpsTcp ? effectiveVpsPort : parsed.port;
      const probeKind = (isDirectVpsTcp || target.kind === 'vps_tcp') ? 'vps_tcp' : 'tcp_connect';
      const probeMethod = (isDirectVpsTcp || target.kind === 'vps_tcp') ? 'direct_vps_tcp' : 'direct_tcp';

      let dnsMs = 0;
      let connectIp = host;
      if (net.isIP(host) === 0) {
        const d0 = performance.now();
        connectIp = await new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(Object.assign(new Error('DNS 解析超时'), { code: 'ENOTFOUND' })), timeoutMs);
          dns.lookup(host, (err, address) => {
            clearTimeout(timer);
            if (err) reject(err);
            else resolve(address);
          });
        });
        dnsMs = roundNum(performance.now() - d0, 1);
      }

      const c0 = performance.now();
      await new Promise((resolve, reject) => {
        const sock = net.createConnection({ host: connectIp, port });
        let done = false;
        const finish = (err) => {
          if (done) return;
          done = true;
          sock.destroy();
          if (err) reject(err);
          else resolve();
        };
        sock.setTimeout(timeoutMs, () => finish(Object.assign(new Error(`TCP 连接超时 (${host}:${port})`), { code: 'ETIMEDOUT' })));
        sock.once('connect', () => finish(null));
        sock.once('error', (err) => finish(err));
      });
      const tcpMs = roundNum(performance.now() - c0, 1);
      const totalMs = roundNum(performance.now() - t0, 1);
      return enrichWithContext({
        ts,
        epochMs,
        targetId: target.id,
        nodeName: target.nodeName || null,
        layer: 'tcp',
        probeKind,
        probeMethod,
        isRemoteRtt: true,
        ok: true,
        httpCode: null,
        bytes: 0,
        reusedSocket: false,
        dnsMs,
        tcpMs,
        tlsMs: 0,
        ttfbMs: null,
        totalMs,
        baseRttMs: tcpMs,
        amplificationRatio: null,
        errorClass: 'ok',
        errorMessage: null,
        remoteIp: connectIp,
        actualUrl: isDirectVpsTcp ? `tcp://${host}:${port}` : target.url,
        triggerSource,
      }, context);
    }

    // 2) proxy_mixed 且无真实 VPS 地址：仅测量本地代理 CONNECT 应答，绝不伪造远端 RTT！
    const tun = await openProxyConnectTunnel({
      proxyHost: '127.0.0.1',
      proxyPort: mixedPort,
      targetHost: parsed.host,
      targetPort: parsed.port,
      timeoutMs,
    });
    tun.socket.destroy();
    const totalMs = roundNum(performance.now() - t0, 1);
    return enrichWithContext({
      ts,
      epochMs,
      targetId: target.id,
      nodeName: target.nodeName || null,
      layer: 'local_proxy',
      probeKind: 'local_proxy_ack',
      probeMethod: 'local_proxy_ack',
      isRemoteRtt: false,
      ok: true,
      httpCode: null,
      bytes: 0,
      reusedSocket: false,
      dnsMs: 0,
      tcpMs: roundNum(tun.tcpMs, 1),
      tlsMs: 0,
      ttfbMs: null,
      totalMs,
      baseRttMs: null,
      amplificationRatio: null,
      errorClass: 'ok',
      errorMessage: null,
      probeNote: '仅测量本地代理 CONNECT 200 响应，非真实远端 VPS TCP RTT',
      remoteIp: '127.0.0.1',
      actualUrl: target.url,
      triggerSource,
    }, context);
  } catch (err) {
    const totalMs = roundNum(performance.now() - t0, 1);
    const isLocalProxy = !isDirectVpsTcp && target.routeMode === 'proxy_mixed';
    return enrichWithContext({
      ts,
      epochMs,
      targetId: target.id,
      nodeName: target.nodeName || null,
      layer: isLocalProxy ? 'local_proxy' : 'tcp',
      probeKind: isLocalProxy ? 'local_proxy_ack' : (isDirectVpsTcp ? 'vps_tcp' : 'tcp_connect'),
      probeMethod: isLocalProxy ? 'local_proxy_ack' : (isDirectVpsTcp ? 'direct_vps_tcp' : 'direct_tcp'),
      isRemoteRtt: !isLocalProxy,
      ok: false,
      httpCode: null,
      bytes: 0,
      reusedSocket: false,
      dnsMs: 0,
      tcpMs: null,
      tlsMs: 0,
      ttfbMs: null,
      totalMs,
      baseRttMs: null,
      amplificationRatio: null,
      errorClass: classifyError(err),
      errorMessage: err?.message || String(err),
      remoteIp: null,
      actualUrl: isDirectVpsTcp ? `tcp://${effectiveVpsHost}:${effectiveVpsPort}` : target.url,
      triggerSource,
    }, context);
  }
}

function executeSingleHttpRequest({
  parsedUrl,
  routeMode,
  mixedPort,
  agent,
  timeoutMs = 8000,
  rejectUnauthorized = true,
  expectedStatus = null,
  allowRedirect = false,
  expectedBodyContains = null,
  expectedExitLoc = null,
}) {
  const effectiveExpectedStatus = Array.isArray(expectedStatus) && expectedStatus.length > 0
    ? expectedStatus
    : getDefaultExpectedStatus(parsedUrl.toString());

  return new Promise((resolve) => {
    const isHttps = parsedUrl.protocol === 'https:';
    const targetPort = parsedUrl.port ? Number(parsedUrl.port) : (isHttps ? 443 : 80);
    const pathWithQuery = `${parsedUrl.pathname || '/'}${parsedUrl.search || ''}`;
    const t0 = performance.now();

    let lookupAt = null;
    let connectAt = null;
    let secureAt = null;
    let responseAt = null;
    let remoteIp = null;
    let reused = false;
    let settled = false;

    const finalize = (payload) => {
      if (settled) return;
      settled = true;
      resolve(payload);
    };

    const fail = (err, httpCode = null, bytes = 0, extra = {}) => {
      const endAt = performance.now();
      const dnsMs = reused ? 0 : (lookupAt !== null ? roundNum(lookupAt - t0, 1) : 0);
      const tcpStart = lookupAt ?? t0;
      const tcpMs = reused ? 0 : (connectAt !== null ? roundNum(connectAt - tcpStart, 1) : null);
      const tlsStart = connectAt ?? tcpStart;
      const tlsMs = (!isHttps || reused) ? 0 : (secureAt !== null ? roundNum(secureAt - tlsStart, 1) : null);
      const ttfbMs = responseAt !== null ? roundNum(responseAt - t0, 1) : null;
      const totalMs = roundNum(endAt - t0, 1);
      finalize({
        ok: false,
        httpCode,
        bytes,
        reusedSocket: reused,
        dnsMs,
        tcpMs,
        tlsMs,
        ttfbMs,
        totalMs,
        remoteIp,
        errorClass: extra.errorClass || classifyError(err, httpCode, { expectedStatus: effectiveExpectedStatus, allowRedirect }),
        errorMessage: err?.message || (httpCode ? `HTTP ${httpCode}` : 'request failed'),
        expectedStatus: effectiveExpectedStatus,
        redirectBlocked: Boolean(extra.redirectBlocked),
        redirectLocation: extra.redirectLocation || null,
        actualUrl: parsedUrl.toString(),
        exitIp: extra.exitIp || null,
        exitLoc: extra.exitLoc || null,
        exitColo: extra.exitColo || null,
        httpProto: extra.httpProto || null,
      });
    };

    const isHttpOverProxy = routeMode === 'proxy_mixed' && !isHttps;
    const mod = isHttps ? https : http;
    const reqOpts = isHttpOverProxy
      ? {
          hostname: '127.0.0.1',
          port: Number(mixedPort),
          path: parsedUrl.toString(),
          method: 'GET',
          headers: {
            Host: parsedUrl.host,
            'User-Agent': 'HiNetManager-Probe/1.0',
            Connection: 'keep-alive',
          },
          agent,
          timeout: timeoutMs,
        }
      : {
          hostname: parsedUrl.hostname,
          port: targetPort,
          path: pathWithQuery,
          method: 'GET',
          headers: {
            Host: parsedUrl.host,
            'User-Agent': 'HiNetManager-Probe/1.0',
            Connection: 'keep-alive',
          },
          agent,
          timeout: timeoutMs,
          ...(isHttps ? { servername: net.isIP(parsedUrl.hostname) ? undefined : parsedUrl.hostname, rejectUnauthorized } : {}),
        };

    const req = mod.request(reqOpts, (res) => {
      responseAt = performance.now();
      let bytes = 0;
      const bodyChunks = [];
      let capturedBytes = 0;
      const maxCaptureBytes = 65536;

      res.on('data', (chunk) => {
        bytes += chunk.length;
        if (capturedBytes < maxCaptureBytes) {
          const slice = chunk.subarray(0, maxCaptureBytes - capturedBytes);
          bodyChunks.push(slice);
          capturedBytes += slice.length;
        }
      });
      res.on('end', () => {
        const endAt = performance.now();
        const httpCode = res.statusCode ?? null;
        const bodyText = bodyChunks.length > 0 ? Buffer.concat(bodyChunks).toString('utf8') : '';
        const trace = parseCloudflareTrace(bodyText);
        const redirectLocation = res.headers?.location ? String(res.headers.location) : null;
        const isRedirect = httpCode !== null && REDIRECT_CODES.has(httpCode);
        const httpProto = trace?.httpProto || (res.httpVersion ? `http/${res.httpVersion}` : null);

        let ok = true;
        let errorClass = 'ok';
        let errorMessage = null;
        let redirectBlocked = false;

        if (isRedirect && !allowRedirect) {
          ok = false;
          redirectBlocked = true;
          errorClass = 'unexpected_redirect';
          errorMessage = `检测到非预期重定向 ${httpCode}${redirectLocation ? ` -> ${redirectLocation}` : ''}`;
        } else if (httpCode === null || !effectiveExpectedStatus.includes(httpCode)) {
          ok = false;
          errorClass = 'http_status';
          errorMessage = `HTTP ${httpCode}（预期: ${effectiveExpectedStatus.join('/')}）`;
        } else if (expectedBodyContains && !bodyText.includes(expectedBodyContains)) {
          ok = false;
          errorClass = 'body_mismatch';
          errorMessage = `响应体缺少预期内容: ${expectedBodyContains}`;
        } else if (expectedExitLoc && trace?.exitLoc && trace.exitLoc.toUpperCase() !== expectedExitLoc.toUpperCase()) {
          ok = false;
          errorClass = 'exit_loc_mismatch';
          errorMessage = `出口地区不符: 实际 ${trace.exitLoc}，预期 ${expectedExitLoc}`;
        }

        const dnsMs = reused ? 0 : (lookupAt !== null ? roundNum(Math.max(0, lookupAt - t0), 1) : 0);
        const tcpStart = lookupAt ?? t0;
        const tcpMs = reused ? 0 : (connectAt !== null ? roundNum(Math.max(0, connectAt - tcpStart), 1) : 0);
        const tlsStart = connectAt ?? tcpStart;
        const tlsMs = (!isHttps || reused) ? 0 : (secureAt !== null ? roundNum(Math.max(0, secureAt - tlsStart), 1) : 0);
        const ttfbMs = responseAt !== null ? roundNum(Math.max(0, responseAt - t0), 1) : null;
        const totalMs = roundNum(Math.max(0, endAt - t0), 1);

        finalize({
          ok,
          httpCode,
          bytes,
          reusedSocket: reused,
          dnsMs,
          tcpMs,
          tlsMs,
          ttfbMs,
          totalMs,
          remoteIp: remoteIp || res.socket?.remoteAddress || null,
          errorClass,
          errorMessage,
          expectedStatus: effectiveExpectedStatus,
          redirectBlocked,
          redirectLocation,
          actualUrl: redirectLocation || parsedUrl.toString(),
          exitIp: trace?.exitIp || null,
          exitLoc: trace?.exitLoc || null,
          exitColo: trace?.exitColo || null,
          httpProto,
        });
      });
      res.on('error', (err) => fail(err, res.statusCode ?? null, bytes));
    });

    req.on('socket', (sock) => {
      if (req.reusedSocket) {
        reused = true;
        remoteIp = sock.remoteAddress || null;
        return;
      }
      sock.once('lookup', (_err, address) => {
        lookupAt = performance.now();
        if (address) remoteIp = address;
      });
      sock.once('connect', () => {
        connectAt = performance.now();
        if (!remoteIp && sock.remoteAddress) remoteIp = sock.remoteAddress;
      });
      if (isHttps) {
        sock.once('secureConnect', () => {
          secureAt = performance.now();
          if (!remoteIp && sock.remoteAddress) remoteIp = sock.remoteAddress;
        });
      }
    });

    req.setTimeout(timeoutMs, () => {
      req.destroy(Object.assign(new Error(`HTTP 探测超时 (${timeoutMs}ms)`), { code: 'ABORT_ERR' }));
    });
    req.on('error', (err) => fail(err));
    req.end();
  });
}

class TunnelKeepAliveAgent extends https.Agent {
  constructor({ proxyHost, proxyPort, targetHost, targetPort, timeoutMs, rejectUnauthorized }) {
    super({ keepAlive: true, maxSockets: 1 });
    this.proxyHost = proxyHost;
    this.proxyPort = proxyPort;
    this.targetHost = targetHost;
    this.targetPort = targetPort;
    this.tunnelTimeoutMs = timeoutMs;
    this.rejectUnauthorized = rejectUnauthorized;
    this.lastTunnelMetrics = null;
  }

  createConnection(_options, cb) {
    const t0 = performance.now();
    openProxyConnectTunnel({
      proxyHost: this.proxyHost,
      proxyPort: this.proxyPort,
      targetHost: this.targetHost,
      targetPort: this.targetPort,
      timeoutMs: this.tunnelTimeoutMs,
    })
      .then((tun) => {
        const tlsStart = performance.now();
        const tlsSock = tls.connect({
          socket: tun.socket,
          servername: net.isIP(this.targetHost) ? undefined : this.targetHost,
          rejectUnauthorized: this.rejectUnauthorized,
        });
        tlsSock.once('secureConnect', () => {
          this.lastTunnelMetrics = {
            tcpMs: roundNum(tun.tunnelMs, 1),
            tlsMs: roundNum(performance.now() - tlsStart, 1),
            totalConnectMs: roundNum(performance.now() - t0, 1),
          };
        });
        tlsSock.once('error', () => {
          this.lastTunnelMetrics = {
            tcpMs: roundNum(tun.tunnelMs, 1),
            tlsMs: null,
            totalConnectMs: roundNum(performance.now() - t0, 1),
          };
        });
        cb(null, tlsSock);
      })
      .catch((err) => cb(err));
  }
}

export async function probeHttpTarget({
  target,
  mixedPort = 17890,
  includeWarm = true,
  timeoutMs = 8000,
  triggerSource = 'scheduled',
  baseRttMs = null,
  baseRttSource = null,
  rejectUnauthorized = true,
  context = null,
} = {}) {
  const { parsedUrl, host, port, isHttps } = parseTargetHostPort(target.url);
  const useTunnelAgent = target.routeMode === 'proxy_mixed' && isHttps;
  const agent = useTunnelAgent
    ? new TunnelKeepAliveAgent({
        proxyHost: '127.0.0.1',
        proxyPort: mixedPort,
        targetHost: host,
        targetPort: port,
        timeoutMs,
        rejectUnauthorized,
      })
    : (isHttps
      ? new https.Agent({ keepAlive: true, maxSockets: 1, rejectUnauthorized })
      : new http.Agent({ keepAlive: true, maxSockets: 1 }));

  const decorate = (raw, kind) => {
    const epochMs = Date.now();
    const ts = new Date(epochMs).toISOString();
    let tcpMs = raw.tcpMs;
    let tlsMs = raw.tlsMs;
    if (useTunnelAgent && !raw.reusedSocket && agent.lastTunnelMetrics) {
      if (Number.isFinite(agent.lastTunnelMetrics.tcpMs)) tcpMs = agent.lastTunnelMetrics.tcpMs;
      if (Number.isFinite(agent.lastTunnelMetrics.tlsMs)) tlsMs = agent.lastTunnelMetrics.tlsMs;
    }
    const amp = (!raw.reusedSocket && raw.ok)
      ? computeAmplificationWithMeta(raw.totalMs, baseRttMs, baseRttSource)
      : { ratio: null, note: null };

    return enrichWithContext({
      ts,
      epochMs,
      targetId: target.id,
      nodeName: target.nodeName || null,
      layer: 'http',
      probeKind: kind,
      probeMethod: target.routeMode === 'proxy_mixed' ? 'proxy_http' : 'direct_http',
      isRemoteRtt: false,
      ok: raw.ok,
      httpCode: raw.httpCode,
      bytes: raw.bytes,
      reusedSocket: Boolean(raw.reusedSocket),
      dnsMs: raw.dnsMs,
      tcpMs,
      tlsMs,
      ttfbMs: raw.ttfbMs,
      totalMs: raw.totalMs,
      baseRttMs: (baseRttSource !== 'local_proxy_ack' && Number.isFinite(baseRttMs)) ? roundNum(baseRttMs, 1) : null,
      amplificationRatio: amp.ratio,
      amplificationNote: amp.note,
      errorClass: raw.errorClass,
      errorMessage: raw.errorMessage,
      remoteIp: raw.remoteIp,
      expectedStatus: raw.expectedStatus,
      redirectBlocked: raw.redirectBlocked,
      redirectLocation: raw.redirectLocation,
      actualUrl: raw.actualUrl,
      exitIp: raw.exitIp,
      exitLoc: raw.exitLoc,
      exitColo: raw.exitColo,
      httpProto: raw.httpProto,
      triggerSource,
    }, context);
  };

  try {
    const reqOpts = {
      parsedUrl,
      routeMode: target.routeMode,
      mixedPort,
      agent,
      timeoutMs,
      rejectUnauthorized,
      expectedStatus: target.expectedStatus,
      allowRedirect: Boolean(target.allowRedirect),
      expectedBodyContains: target.expectedBodyContains || null,
      expectedExitLoc: target.expectedExitLoc || null,
    };
    const coldRaw = await executeSingleHttpRequest(reqOpts);
    const cold = decorate(coldRaw, 'http_cold');
    let warm = null;
    if (includeWarm && cold.ok) {
      const warmRaw = await executeSingleHttpRequest(reqOpts);
      warm = decorate(warmRaw, 'http_warm');
    }
    return { cold, warm };
  } finally {
    try { agent.destroy(); } catch {}
  }
}

export function createMonitorEngine({
  rt,
  mixedPort = 17890,
  autoStart = false,
  dbPath = null,
  configPath = null,
  rejectUnauthorized = true,
  kernelApiFetcher = null,
  getContext = null,
  onEvent = null,
} = {}) {
  const effectiveDbPath = dbPath || path.join(rt.tmpDir, 'net-monitor.sqlite');
  const effectiveConfigDir = rt.sandbox ? rt.sandboxDir : rt.dataDir;
  const effectiveConfigPath = configPath || path.join(effectiveConfigDir, 'net-monitor-config.json');

  const store = createMonitorStore(effectiveDbPath);

  function loadConfig() {
    try {
      if (fs.existsSync(effectiveConfigPath)) {
        const parsed = JSON.parse(fs.readFileSync(effectiveConfigPath, 'utf8'));
        return validateMonitorConfig(parsed, getDefaultMonitorConfig());
      }
    } catch {}
    return getDefaultMonitorConfig();
  }

  let config = loadConfig();
  let tickTimer = null;
  let rollupTimer = null;
  let stopped = false;
  let lastLightAt = null;
  let lastHttpAt = null;
  let errorCount = 0;
  let lastError = null;
  const lastRemoteRttByTarget = new Map();
  const lastOkByTarget = new Map();
  const okStreakByTarget = new Map();
  const failStreakByTarget = new Map();
  const EVENT_DEBOUNCE_SAMPLES = 3;
  const lastRunByTarget = new Map();
  const targetInFlight = new Set();

  function readContext() {
    if (typeof getContext !== 'function') return null;
    try {
      return getContext() || null;
    } catch {
      return null;
    }
  }

  function recordEvent(evt) {
    const id = store.insertEvent(evt);
    if (typeof onEvent === 'function') {
      try { onEvent({ id, ...evt }); } catch {}
    }
    return id;
  }

  function saveConfig(nextCfg) {
    fs.mkdirSync(path.dirname(effectiveConfigPath), { recursive: true });
    atomicWriteFileSync(effectiveConfigPath, `${JSON.stringify(nextCfg, null, 2)}\n`);
  }

  function clearTimers() {
    if (tickTimer) { clearInterval(tickTimer); tickTimer = null; }
    if (rollupTimer) { clearInterval(rollupTimer); rollupTimer = null; }
  }

  function handleSampleSideEffects(sample) {
    if (!sample) return;
    const stateKey = sample.targetId || sample.nodeName;

    // 出口 IP 变化检测
    if (sample.exitIp && (sample.targetId || sample.nodeName)) {
      const prevIp = store.getLastExitIp({
        targetId: sample.nodeName ? null : sample.targetId,
        nodeName: sample.nodeName || null,
      });
      if (prevIp && prevIp !== sample.exitIp) {
        recordEvent({
          kind: 'exit_ip_change',
          severity: 'warning',
          targetId: sample.targetId || null,
          nodeName: sample.nodeName || null,
          title: `出口 IP 变化: ${prevIp} -> ${sample.exitIp}`,
          detail: {
            prevIp,
            nextIp: sample.exitIp,
            exitLoc: sample.exitLoc || null,
            exitColo: sample.exitColo || null,
          },
        });
      }
    }

    // HTTP 状态跳变检测（ok -> fail / fail -> ok），连续 3 个样本同向才算切换，避免单次抖动刷事件
    if (sample.layer === 'http' && stateKey) {
      const prevOk = lastOkByTarget.get(stateKey);
      const ok = Boolean(sample.ok);
      const okStreak = ok ? ((okStreakByTarget.get(stateKey) || 0) + 1) : 0;
      const failStreak = ok ? 0 : ((failStreakByTarget.get(stateKey) || 0) + 1);
      okStreakByTarget.set(stateKey, okStreak);
      failStreakByTarget.set(stateKey, failStreak);

      if (prevOk === true && !ok && failStreak >= EVENT_DEBOUNCE_SAMPLES) {
        recordEvent({
          kind: 'probe_fail',
          severity: 'error',
          targetId: sample.targetId || null,
          nodeName: sample.nodeName || null,
          title: `探测失败 (${sample.errorClass || 'error'}): ${sample.nodeName || sample.targetId}`,
          detail: {
            errorClass: sample.errorClass,
            errorMessage: sample.errorMessage,
            httpCode: sample.httpCode,
            redirectLocation: sample.redirectLocation || null,
            consecutive: failStreak,
          },
        });
        lastOkByTarget.set(stateKey, false);
      } else if (prevOk === false && ok && okStreak >= EVENT_DEBOUNCE_SAMPLES) {
        recordEvent({
          kind: 'probe_recover',
          severity: 'info',
          targetId: sample.targetId || null,
          nodeName: sample.nodeName || null,
          title: `探测恢复: ${sample.nodeName || sample.targetId}`,
          detail: {
            totalMs: sample.totalMs,
            httpCode: sample.httpCode,
            consecutive: okStreak,
          },
        });
        lastOkByTarget.set(stateKey, true);
      } else if (prevOk === undefined) {
        lastOkByTarget.set(stateKey, ok);
      }
    }
  }

  function persistSample(sample) {
    handleSampleSideEffects(sample);
    store.insertSample(sample);
    if (!sample.ok) {
      errorCount += 1;
      lastError = sample.errorMessage || sample.errorClass;
    }
  }

  function getTargetEffectiveIntervalSec(target) {
    if (Number.isInteger(target.intervalSec) && target.intervalSec > 0) return target.intervalSec;
    if (target.purpose && PURPOSE_DEFAULT_INTERVAL_SEC[target.purpose]) {
      return PURPOSE_DEFAULT_INTERVAL_SEC[target.purpose];
    }
    return target.kind === 'tcp' || target.kind === 'vps_tcp'
      ? config.lightIntervalSec
      : config.httpIntervalSec;
  }

  async function executeTargetOnce(target, { layer = 'all', includeWarm = true, triggerSource = 'scheduled' } = {}) {
    const context = readContext();
    const wantTcp = layer === 'all' || layer === 'tcp';
    const wantHttp = (layer === 'all' || layer === 'http') && target.kind !== 'tcp' && target.kind !== 'vps_tcp';

    let tcp = null;
    let httpRes = null;
    const prevRemote = lastRemoteRttByTarget.get(target.id) || null;
    let baseRttMs = prevRemote ? prevRemote.ms : null;
    let baseRttSource = prevRemote ? prevRemote.source : null;

    if (wantTcp) {
      tcp = await probeTcpTarget({ target, mixedPort, triggerSource, context });
      persistSample(tcp);
      if (tcp.isRemoteRtt && tcp.ok && Number.isFinite(tcp.totalMs)) {
        baseRttMs = tcp.totalMs;
        baseRttSource = tcp.probeKind || 'direct_tcp';
        lastRemoteRttByTarget.set(target.id, { ms: baseRttMs, source: baseRttSource });
      } else if (tcp.probeKind === 'local_proxy_ack' && !prevRemote) {
        baseRttMs = null;
        baseRttSource = 'local_proxy_ack';
      }
      lastLightAt = tcp.ts;
    }

    if (wantHttp) {
      httpRes = await probeHttpTarget({
        target,
        mixedPort,
        includeWarm,
        triggerSource,
        baseRttMs,
        baseRttSource,
        rejectUnauthorized,
        context,
      });
      persistSample(httpRes.cold);
      if (httpRes.warm) persistSample(httpRes.warm);
      lastHttpAt = httpRes.cold.ts;
    }

    return {
      targetId: target.id,
      name: target.name,
      url: target.url,
      routeMode: target.routeMode,
      nodeName: target.nodeName || null,
      tcp,
      cold: httpRes?.cold || null,
      warm: httpRes?.warm || null,
    };
  }

  /**
   * 通过内核原生延迟 API 独立测单个节点（不切换用户当前流量！）
   */
  async function probeNodeViaKernel({
    nodeName,
    url = 'https://www.gstatic.com/generate_204',
    timeoutMs = 5000,
    groupName = null,
    routingMode = null,
    configVersion = null,
    vpsHost = null,
    vpsPort = null,
    triggerSource = 'manual',
  } = {}) {
    if (!nodeName) throw new Error('nodeName 不能为空');
    if (typeof kernelApiFetcher !== 'function') {
      const err = new Error('未注入 kernelApiFetcher，无法执行逐节点独立探测');
      err.statusCode = 501;
      throw err;
    }

    const ctx = readContext() || {};
    const nodeMeta = ctx.nodeMetaByName?.[nodeName] || null;
    const effectiveVpsHost = vpsHost || nodeMeta?.server || null;
    const effectiveVpsPort = Number(vpsPort || nodeMeta?.port) || null;
    const effRoutingMode = routingMode || ctx.routingMode || null;
    const effConfigVersion = configVersion || ctx.configVersion || null;
    const effChain = groupName ? [groupName, nodeName] : [nodeName];
    const targetId = `node:${nodeName}`;

    // 1) 若有真实 VPS host:port，绕过代理直测真实 VPS TCP RTT
    let vpsTcpSample = null;
    if (effectiveVpsHost && effectiveVpsPort) {
      vpsTcpSample = await probeTcpTarget({
        target: {
          id: targetId,
          name: `${nodeName} (VPS TCP)`,
          url: `tcp://${effectiveVpsHost}:${effectiveVpsPort}`,
          kind: 'vps_tcp',
          routeMode: 'direct',
          nodeName,
        },
        vpsHost: effectiveVpsHost,
        vpsPort: effectiveVpsPort,
        timeoutMs,
        triggerSource,
        context: {
          routingMode: effRoutingMode,
          configVersion: effConfigVersion,
          entryKind: 'direct_tcp',
          exitNic: ctx.exitNic || null,
          policyGroup: groupName || null,
          actualChain: [nodeName],
        },
      });
      persistSample(vpsTcpSample);
    }

    // 2) 调用内核 GET /proxies/<node>/delay?url=...&timeout=...
    const epochMs = Date.now();
    const ts = new Date(epochMs).toISOString();
    const t0 = performance.now();
    let httpSample;
    try {
      const qs = `?url=${encodeURIComponent(url)}&timeout=${encodeURIComponent(String(timeoutMs))}`;
      const res = await kernelApiFetcher(`/proxies/${encodeURIComponent(nodeName)}/delay${qs}`, { method: 'GET', timeoutMs: timeoutMs + 2000 });
      const delayMs = Number(res?.delay);
      if (Number.isFinite(delayMs) && delayMs > 0) {
        const amp = vpsTcpSample?.ok
          ? computeAmplificationWithMeta(delayMs, vpsTcpSample.totalMs, 'vps_tcp')
          : { ratio: null, note: '缺少真实 VPS TCP RTT 基准，不计算放大比' };
        httpSample = {
          ts,
          epochMs,
          targetId,
          nodeName,
          layer: 'http',
          probeKind: 'kernel_delay',
          probeMethod: 'kernel_delay_api',
          isRemoteRtt: false,
          ok: true,
          httpCode: /generate_204/i.test(url) ? 204 : 200,
          bytes: 0,
          reusedSocket: false,
          dnsMs: null,
          tcpMs: null,
          tlsMs: null,
          ttfbMs: roundNum(delayMs, 1),
          totalMs: roundNum(delayMs, 1),
          baseRttMs: vpsTcpSample?.ok ? roundNum(vpsTcpSample.totalMs, 1) : null,
          amplificationRatio: amp.ratio,
          amplificationNote: amp.note,
          errorClass: 'ok',
          errorMessage: null,
          actualUrl: url,
          policyGroup: groupName || null,
          actualChain: effChain,
          routingMode: effRoutingMode,
          entryKind: 'kernel_delay_api',
          exitNic: ctx.exitNic || null,
          configVersion: effConfigVersion,
          triggerSource,
        };
      } else {
        throw new Error(res?.message || '内核未返回有效 delay');
      }
    } catch (err) {
      httpSample = {
        ts,
        epochMs,
        targetId,
        nodeName,
        layer: 'http',
        probeKind: 'kernel_delay',
        probeMethod: 'kernel_delay_api',
        isRemoteRtt: false,
        ok: false,
        httpCode: null,
        bytes: 0,
        reusedSocket: false,
        dnsMs: null,
        tcpMs: null,
        tlsMs: null,
        ttfbMs: null,
        totalMs: roundNum(performance.now() - t0, 1),
        baseRttMs: null,
        amplificationRatio: null,
        errorClass: classifyError(err),
        errorMessage: err?.message || String(err),
        actualUrl: url,
        policyGroup: groupName || null,
        actualChain: effChain,
        routingMode: effRoutingMode,
        entryKind: 'kernel_delay_api',
        exitNic: ctx.exitNic || null,
        configVersion: effConfigVersion,
        triggerSource,
      };
    }
    persistSample(httpSample);
    lastHttpAt = httpSample.ts;

    return {
      ok: true,
      nodeName,
      vpsTcp: vpsTcpSample,
      http: httpSample,
    };
  }

  async function probeAllNodes({
    url = 'https://www.gstatic.com/generate_204',
    timeoutMs = 5000,
    maxConcurrency = 3,
    nodeNames = null,
    triggerSource = 'manual',
  } = {}) {
    if (typeof kernelApiFetcher !== 'function') {
      const err = new Error('未注入 kernelApiFetcher，无法探测全部节点');
      err.statusCode = 501;
      throw err;
    }
    let targets = Array.isArray(nodeNames) && nodeNames.length > 0 ? [...nodeNames] : [];
    if (targets.length === 0) {
      const data = await kernelApiFetcher('/proxies', { method: 'GET', timeoutMs: 5000 });
      const proxies = data?.proxies || {};
      targets = Object.entries(proxies)
        .filter(([name, info]) => name && info && !VIRTUAL_PROXY_TYPES.has(info.type) && !String(name).startsWith('GLOBAL'))
        .map(([name]) => name);
    }

    const results = [];
    let idx = 0;
    const workers = Array.from({ length: Math.max(1, Math.min(maxConcurrency, targets.length || 1)) }, async () => {
      while (idx < targets.length && !stopped) {
        const curName = targets[idx];
        idx += 1;
        const r = await probeNodeViaKernel({
          nodeName: curName,
          url,
          timeoutMs,
          triggerSource,
        });
        results.push(r);
      }
    });
    await Promise.all(workers);
    return {
      ok: true,
      total: results.length,
      results,
    };
  }

  async function runScheduledTick() {
    if (stopped || !config.enabled) return;
    const nowMs = Date.now();
    const due = config.targets.filter((t) => {
      if (!t.enabled || targetInFlight.has(t.id)) return false;
      const intervalMs = getTargetEffectiveIntervalSec(t) * 1000;
      const last = lastRunByTarget.get(t.id) || 0;
      return nowMs - last >= intervalMs;
    });
    for (const target of due) {
      if (stopped) break;
      targetInFlight.add(target.id);
      lastRunByTarget.set(target.id, nowMs);
      executeTargetOnce(target, { layer: 'all', includeWarm: true, triggerSource: 'scheduled' })
        .catch((err) => {
          errorCount += 1;
          lastError = err?.message || String(err);
        })
        .finally(() => {
          targetInFlight.delete(target.id);
        });
    }
  }

  function scheduleTimers() {
    clearTimers();
    if (stopped || !config.enabled) return;
    // 每 5 秒检查一次各自目标的 intervalSec 到期情况
    tickTimer = setInterval(() => { void runScheduledTick(); }, 5000);
    tickTimer.unref?.();
    rollupTimer = setInterval(() => {
      if (stopped) return;
      try {
        store.rollupAndPrune({
          retentionRawDays: config.retentionRawDays,
          retention5mDays: config.retention5mDays,
          retention1hDays: config.retention1hDays,
          slowThresholdMs: config.slowThresholdMs,
        });
      } catch (err) {
        errorCount += 1;
        lastError = err?.message || String(err);
      }
    }, 5 * 60 * 1000);
    rollupTimer.unref?.();
  }

  async function triggerProbe({
    targetId = null,
    nodeName = null,
    layer = 'all',
    includeWarm = true,
    triggerSource = 'manual',
  } = {}) {
    const candidates = config.targets.filter((t) => {
      if (targetId && t.id !== targetId) return false;
      if (nodeName && t.nodeName !== nodeName) return false;
      return true;
    });
    if (targetId && candidates.length === 0) {
      const err = new Error(`未找到监控目标 targetId=${targetId}`);
      err.statusCode = 404;
      throw err;
    }
    const results = [];
    for (const target of candidates) {
      const r = await executeTargetOnce(target, { layer, includeWarm, triggerSource });
      lastRunByTarget.set(target.id, Date.now());
      results.push(r);
    }
    return {
      ok: true,
      layer,
      results,
      ...(results.length === 1 ? { cold: results[0].cold, warm: results[0].warm, tcp: results[0].tcp } : {}),
    };
  }

  function updateConfig(patch) {
    const next = validateMonitorConfig(patch, config);
    config = next;
    saveConfig(config);
    scheduleTimers();
    recordEvent({
      kind: 'monitor_config_update',
      severity: 'info',
      title: `更新监控配置（${config.targets.length} 个目标，保留原始明细 ${config.retentionRawDays} 天）`,
      detail: {
        enabled: config.enabled,
        retentionRawDays: config.retentionRawDays,
        targetCount: config.targets.length,
      },
    });
    return config;
  }

  function buildTargetIntervalsMap() {
    const map = {};
    for (const t of config.targets) map[t.id] = getTargetEffectiveIntervalSec(t);
    return map;
  }

  function getStatus() {
    const dbInfo = store.getDbInfo();
    const summaries = store.getLatestSummaryByTarget({
      windowMs: 6 * 3600 * 1000,
      targetIntervals: buildTargetIntervalsMap(),
    });
    return {
      ok: true,
      running: !stopped && config.enabled && Boolean(tickTimer),
      enabled: config.enabled,
      configPath: effectiveConfigPath,
      intervals: {
        lightIntervalSec: config.lightIntervalSec,
        httpIntervalSec: config.httpIntervalSec,
      },
      purposeDefaultIntervals: PURPOSE_DEFAULT_INTERVAL_SEC,
      retention: {
        retentionRawDays: config.retentionRawDays,
        retention5mDays: config.retention5mDays,
        retention1hDays: config.retention1hDays,
      },
      db: dbInfo,
      lastLightAt,
      lastHttpAt,
      errorCount,
      lastError,
      targets: config.targets.map((t) => ({
        ...t,
        effectiveIntervalSec: getTargetEffectiveIntervalSec(t),
        summary: summaries[t.id] || null,
      })),
    };
  }

  function stop() {
    if (stopped) return;
    stopped = true;
    clearTimers();
    store.close();
  }

  if (autoStart) scheduleTimers();

  return {
    store,
    getConfig: () => structuredClone(config),
    updateConfig,
    getStatus,
    triggerProbe,
    probeNodeViaKernel,
    probeAllNodes,
    recordEvent,
    getEvents: (opts) => store.getEvents(opts),
    getStats: (opts) => {
      const target = opts?.targetId ? config.targets.find((t) => t.id === opts.targetId) : null;
      return store.getStats({
        ...opts,
        apdexThresholdMs: config.apdexThresholdMs,
        slowThresholdMs: config.slowThresholdMs,
        expectedIntervalSec: opts?.expectedIntervalSec ?? (target ? getTargetEffectiveIntervalSec(target) : null),
      });
    },
    getSamples: (opts) => store.getSamples(opts),
    getLatestSummaryByTarget: (optsOrWindowMs) => {
      if (typeof optsOrWindowMs === 'object' && optsOrWindowMs !== null) {
        return store.getLatestSummaryByTarget({
          targetIntervals: buildTargetIntervalsMap(),
          ...optsOrWindowMs,
        });
      }
      return store.getLatestSummaryByTarget({
        windowMs: Number(optsOrWindowMs) || 3600 * 1000,
        targetIntervals: buildTargetIntervalsMap(),
      });
    },
    getLatestSummaryByNode: (optsOrWindowMs) => store.getLatestSummaryByNode(optsOrWindowMs),
    rollupAndPrune: (opts) => store.rollupAndPrune({
      retentionRawDays: config.retentionRawDays,
      retention5mDays: config.retention5mDays,
      retention1hDays: config.retention1hDays,
      slowThresholdMs: config.slowThresholdMs,
      ...opts,
    }),
    stop,
  };
}
