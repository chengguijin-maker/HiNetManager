/**
 * HiNetManager 四层链路监控探针引擎 (GPL-3.0)
 * 覆盖：
 *   L1 纯链路层：DNS / TCP / TLS / 透明代理识别 / 多采样抖动与丢包 / 落点 IP
 *   L2 HTTP 协议与网关层：冷连接 vs Keep-Alive 热复用（0 Token）
 *   L3 单纯模型调用层：极简流式 API 冷连接 vs Keep-Alive 热复用 7 段毫秒拆解
 *   L4 自动归因引擎：基于绝对阈值 + 24h 滑动基线判定精确根因码
 * 零明文密钥纪律：凭据统一经 device-ctx 按 cred_id + cred_field 动态读取，绝不写入日志或返回体。
 */
import { spawnSync } from 'node:child_process';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';

export const VALID_MONITOR_PROTOCOLS = ['none', 'anthropic-messages', 'openai-responses', 'openai-chat', 'google-genai'];
export const VALID_MONITOR_ROUTE_MODES = ['tun', 'proxy_mixed', 'direct'];
export const VALID_AUTH_HEADERS = ['auto', 'x-api-key', 'bearer', 'none'];

export const ROOT_CAUSE_META = {
  OK: { level: 'ok', label: '链路健康' },
  NET_LOSS_OR_TIMEOUT: { level: 'crit', label: '网络丢包或建连超时' },
  NET_TLS_SPIKE: { level: 'warn', label: '跨境冷连 TLS 握手抖动' },
  KEEPALIVE_BROKEN: { level: 'warn', label: '长连接 Keep-Alive 复用失效' },
  GATEWAY_HTTP_ERROR: { level: 'crit', label: '网关 HTTP 异常' },
  AUTH_OR_CRED_EXHAUSTED: { level: 'crit', label: '鉴权失败或上游凭证池枯竭' },
  UPSTREAM_RATE_LIMIT_429: { level: 'warn', label: '上游触发 429 限流' },
  INFERENCE_PREFILL_SLOW: { level: 'warn', label: '模型首字推理排队偏慢' },
  STREAM_RETURN_STALL: { level: 'warn', label: '回程流式吐词卡顿' },
  CONFIG_INCOMPLETE: { level: 'warn', label: '监控目标配置或凭据缺失' },
};

export const DEFAULT_MONITOR_TARGETS = [
  {
    id: 'claude-cpa',
    name: 'Claude / Pi · CPA 网关',
    enabled: true,
    group: 'claude-code',
    route_mode: 'tun',
    base_url: 'https://cpa.52oranges.com',
    protocol: 'anthropic-messages',
    auth_header: 'x-api-key',
    cred_id: 'cpa-client',
    cred_field: 'token',
    l1: { enabled: true, interval_sec: 60, samples: 3, timeout_ms: 6000 },
    l2: { enabled: true, interval_sec: 180, path: '/v1/models', method: 'GET', cold_warm: true, timeout_ms: 10000 },
    l3: { enabled: true, interval_sec: 900, model: 'claude-opus-5-5', max_tokens: 24, prompt: 'List 1 to 10 comma-separated.', cold_warm: true, timeout_ms: 20000 },
    thresholds: { loss_crit_pct: 20, tls_warn_ms: 1200, tls_crit_ms: 3500, warm_ttfb_warn_ms: 1200, warm_ttft_warn_ms: 3500, max_chunk_gap_warn_ms: 1800, baseline_multiplier: 2.5 },
  },
  {
    id: 'claude-kiro-rs',
    name: 'Claude / Pi · Kiro-RS 网关',
    enabled: true,
    group: 'claude-code',
    route_mode: 'tun',
    base_url: 'https://kiro.52oranges.com',
    protocol: 'anthropic-messages',
    auth_header: 'x-api-key',
    cred_id: 'kiro-rs-admin',
    cred_field: 'api_key',
    l1: { enabled: true, interval_sec: 60, samples: 3, timeout_ms: 6000 },
    l2: { enabled: true, interval_sec: 180, path: '/v1/models', method: 'GET', cold_warm: true, timeout_ms: 10000 },
    l3: { enabled: true, interval_sec: 900, model: 'claude-opus-5-5', max_tokens: 24, prompt: 'List 1 to 10 comma-separated.', cold_warm: true, timeout_ms: 20000 },
    thresholds: { loss_crit_pct: 20, tls_warn_ms: 1200, tls_crit_ms: 3500, warm_ttfb_warn_ms: 1200, warm_ttft_warn_ms: 3500, max_chunk_gap_warn_ms: 1800, baseline_multiplier: 2.5 },
  },
  {
    id: 'pi-team-rt',
    name: 'Pi · team-rt (GPT-6.3-Astra)',
    enabled: true,
    group: 'pi-codex',
    route_mode: 'tun',
    base_url: 'https://rt.cnlion.qzz.io/v1',
    protocol: 'openai-responses',
    auth_header: 'bearer',
    cred_id: 'team-rt-api',
    cred_field: 'api_key',
    l1: { enabled: true, interval_sec: 60, samples: 3, timeout_ms: 6000 },
    l2: { enabled: true, interval_sec: 180, path: '/models', method: 'GET', cold_warm: true, timeout_ms: 10000 },
    l3: { enabled: true, interval_sec: 900, model: 'gpt-6.3-astra', max_tokens: 24, prompt: 'List 1 to 10 comma-separated.', cold_warm: true, timeout_ms: 20000 },
    thresholds: { loss_crit_pct: 20, tls_warn_ms: 1200, tls_crit_ms: 3500, warm_ttfb_warn_ms: 1200, warm_ttft_warn_ms: 4000, max_chunk_gap_warn_ms: 2000, baseline_multiplier: 2.5 },
  },
  {
    id: 'openai-chatgpt',
    name: 'Codex · ChatGPT 上游',
    enabled: true,
    group: 'pi-codex',
    route_mode: 'tun',
    base_url: 'https://chatgpt.com',
    protocol: 'none',
    auth_header: 'none',
    cred_id: '',
    cred_field: 'api_key',
    l1: { enabled: true, interval_sec: 60, samples: 3, timeout_ms: 6000 },
    l2: { enabled: true, interval_sec: 180, path: '/', method: 'HEAD', cold_warm: true, timeout_ms: 10000 },
    l3: { enabled: false, interval_sec: 1800, model: '', max_tokens: 24, prompt: '', cold_warm: true, timeout_ms: 20000 },
    thresholds: { loss_crit_pct: 20, tls_warn_ms: 1000, tls_crit_ms: 3000, warm_ttfb_warn_ms: 1000, warm_ttft_warn_ms: 3500, max_chunk_gap_warn_ms: 1800, baseline_multiplier: 2.5 },
  },
  {
    id: 'google-cloudcode',
    name: 'Antigravity · Google CloudCode',
    enabled: true,
    group: 'antigravity',
    route_mode: 'tun',
    base_url: 'https://cloudcode-pa.googleapis.com',
    protocol: 'none',
    auth_header: 'none',
    cred_id: '',
    cred_field: 'api_key',
    l1: { enabled: true, interval_sec: 60, samples: 3, timeout_ms: 6000 },
    l2: { enabled: true, interval_sec: 180, path: '/', method: 'HEAD', cold_warm: true, timeout_ms: 10000 },
    l3: { enabled: false, interval_sec: 1800, model: '', max_tokens: 24, prompt: '', cold_warm: true, timeout_ms: 20000 },
    thresholds: { loss_crit_pct: 20, tls_warn_ms: 800, tls_crit_ms: 2500, warm_ttfb_warn_ms: 800, warm_ttft_warn_ms: 3500, max_chunk_gap_warn_ms: 1800, baseline_multiplier: 2.5 },
  },
  {
    id: 'local-hi-mcp',
    name: '本机 · hi-mcp 常驻热池基线',
    enabled: true,
    group: 'local',
    route_mode: 'direct',
    base_url: 'http://127.0.0.1:18406',
    protocol: 'none',
    auth_header: 'none',
    cred_id: '',
    cred_field: 'api_key',
    l1: { enabled: true, interval_sec: 60, samples: 3, timeout_ms: 3000 },
    l2: { enabled: true, interval_sec: 180, path: '/health', method: 'GET', cold_warm: true, timeout_ms: 5000 },
    l3: { enabled: false, interval_sec: 1800, model: '', max_tokens: 24, prompt: '', cold_warm: false, timeout_ms: 10000 },
    thresholds: { loss_crit_pct: 10, tls_warn_ms: 50, tls_crit_ms: 200, warm_ttfb_warn_ms: 100, warm_ttft_warn_ms: 500, max_chunk_gap_warn_ms: 500, baseline_multiplier: 3 },
  },
];

export const DEFAULT_LINK_MONITORS = {
  enabled: true,
  max_concurrency: 2,
  history_retention_days: 14,
  daily_l3_budget: {
    max_calls_per_target: 60,
    max_output_tokens_total: 20000,
  },
  alerting: {
    consecutive_failures: 2,
    cooldown_minutes: 30,
  },
  targets: DEFAULT_MONITOR_TARGETS,
};

function clampInt(val, def, min, max) {
  const n = Number(val);
  if (!Number.isFinite(n)) return def;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function clampNum(val, def, min, max) {
  const n = Number(val);
  if (!Number.isFinite(n)) return def;
  return Math.max(min, Math.min(max, n));
}

export function normalizeMonitorTarget(raw, idx = 0) {
  const t = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const id = String(t.id || `monitor-${idx + 1}`).trim().replace(/[^a-zA-Z0-9._-]/g, '-');
  if (!id) throw new Error(`link_monitors.targets[${idx}] id 不能为空`);
  const baseUrl = String(t.base_url || '').trim().replace(/\/+$/, '');
  if (!/^https?:\/\/[^/\s]+/i.test(baseUrl)) {
    throw new Error(`link_monitors.targets[${id}] base_url 必须为有效 http(s):// 地址: ${t.base_url}`);
  }
  const protocol = String(t.protocol || 'none').trim().toLowerCase();
  if (!VALID_MONITOR_PROTOCOLS.includes(protocol)) {
    throw new Error(`link_monitors.targets[${id}] 无效 protocol: ${t.protocol}（支持 ${VALID_MONITOR_PROTOCOLS.join(' | ')}）`);
  }
  const routeMode = String(t.route_mode || 'tun').trim();
  if (!VALID_MONITOR_ROUTE_MODES.includes(routeMode) && !/^port:\d{1,5}$/.test(routeMode)) {
    throw new Error(`link_monitors.targets[${id}] 无效 route_mode: ${routeMode}（支持 tun | proxy_mixed | direct | port:<N>）`);
  }
  const authHeader = String(t.auth_header || 'auto').trim().toLowerCase();
  if (!VALID_AUTH_HEADERS.includes(authHeader)) {
    throw new Error(`link_monitors.targets[${id}] 无效 auth_header: ${t.auth_header}`);
  }
  const l1Raw = t.l1 && typeof t.l1 === 'object' ? t.l1 : {};
  const l2Raw = t.l2 && typeof t.l2 === 'object' ? t.l2 : {};
  const l3Raw = t.l3 && typeof t.l3 === 'object' ? t.l3 : {};
  const thRaw = t.thresholds && typeof t.thresholds === 'object' ? t.thresholds : {};

  return {
    id,
    name: String(t.name || id).trim() || id,
    enabled: t.enabled !== false,
    group: String(t.group || 'custom').trim() || 'custom',
    route_mode: routeMode,
    base_url: baseUrl,
    protocol,
    auth_header: authHeader,
    cred_id: String(t.cred_id || '').trim(),
    cred_field: String(t.cred_field || 'api_key').trim() || 'api_key',
    // 可选测试/离线明文临时覆盖（保存时仍脱敏，生产推荐 cred_id）
    ...(t.api_key ? { api_key: String(t.api_key) } : {}),
    l1: {
      enabled: l1Raw.enabled !== false,
      interval_sec: clampInt(l1Raw.interval_sec, 60, 10, 86400),
      samples: clampInt(l1Raw.samples, 3, 1, 10),
      timeout_ms: clampInt(l1Raw.timeout_ms, 6000, 1000, 30000),
    },
    l2: {
      enabled: l2Raw.enabled !== false,
      interval_sec: clampInt(l2Raw.interval_sec, 180, 15, 86400),
      path: String(l2Raw.path || '/v1/models').trim() || '/',
      method: ['GET', 'HEAD'].includes(String(l2Raw.method || 'GET').toUpperCase())
        ? String(l2Raw.method || 'GET').toUpperCase()
        : 'GET',
      cold_warm: l2Raw.cold_warm !== false,
      timeout_ms: clampInt(l2Raw.timeout_ms, 10000, 1000, 30000),
    },
    l3: {
      enabled: Boolean(l3Raw.enabled) && protocol !== 'none',
      interval_sec: clampInt(l3Raw.interval_sec, 900, 60, 86400),
      model: String(l3Raw.model || '').trim(),
      max_tokens: clampInt(l3Raw.max_tokens, 24, 8, 256),
      prompt: String(l3Raw.prompt || 'List 1 to 10 comma-separated.').trim() || 'List 1 to 10 comma-separated.',
      cold_warm: l3Raw.cold_warm !== false,
      timeout_ms: clampInt(l3Raw.timeout_ms, 20000, 3000, 60000),
    },
    thresholds: {
      loss_crit_pct: clampNum(thRaw.loss_crit_pct, 20, 1, 100),
      tls_warn_ms: clampInt(thRaw.tls_warn_ms, 1200, 50, 60000),
      tls_crit_ms: clampInt(thRaw.tls_crit_ms, 3500, 100, 60000),
      warm_ttfb_warn_ms: clampInt(thRaw.warm_ttfb_warn_ms, 1200, 20, 30000),
      warm_ttft_warn_ms: clampInt(thRaw.warm_ttft_warn_ms, 3500, 100, 60000),
      max_chunk_gap_warn_ms: clampInt(thRaw.max_chunk_gap_warn_ms, 1800, 100, 30000),
      baseline_multiplier: clampNum(thRaw.baseline_multiplier, 2.5, 1.2, 10),
    },
  };
}

export function normalizeLinkMonitorsConfig(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return structuredClone(DEFAULT_LINK_MONITORS);
  }
  const budget = raw.daily_l3_budget && typeof raw.daily_l3_budget === 'object' ? raw.daily_l3_budget : {};
  const alert = raw.alerting && typeof raw.alerting === 'object' ? raw.alerting : {};
  const seen = new Set();
  const rawTargets = Array.isArray(raw.targets) ? raw.targets : DEFAULT_MONITOR_TARGETS;
  const targets = rawTargets.map((item, idx) => {
    const norm = normalizeMonitorTarget(item, idx);
    if (seen.has(norm.id)) throw new Error(`link_monitors.targets 存在重复 id: ${norm.id}`);
    seen.add(norm.id);
    return norm;
  });
  return {
    enabled: raw.enabled !== false,
    max_concurrency: clampInt(raw.max_concurrency, 2, 1, 8),
    history_retention_days: clampInt(raw.history_retention_days, 14, 1, 90),
    daily_l3_budget: {
      max_calls_per_target: clampInt(budget.max_calls_per_target, 60, 1, 1000),
      max_output_tokens_total: clampInt(budget.max_output_tokens_total, 20000, 500, 500000),
    },
    alerting: {
      consecutive_failures: clampInt(alert.consecutive_failures, 2, 1, 10),
      cooldown_minutes: clampInt(alert.cooldown_minutes, 30, 1, 1440),
    },
    targets,
  };
}

// ---------- 工具函数 ----------
const pct = (arr, q) => {
  if (!arr.length) return null;
  const s = [...arr].sort((a, b) => a - b);
  return +s[Math.max(0, Math.ceil(q * s.length) - 1)].toFixed(1);
};

export function resolveMonitorSecret(target, { agentsRoot = process.env.AGENTS_ROOT || '', secretCache = null } = {}) {
  if (target.api_key) return String(target.api_key).trim();
  if (!target.cred_id) return '';
  const cacheKey = `${target.cred_id}::${target.cred_field || 'api_key'}`;
  if (secretCache && secretCache.has(cacheKey)) {
    const hit = secretCache.get(cacheKey);
    if (Date.now() - hit.at < 300_000) return hit.value;
  }
  const root = String(agentsRoot || '').trim();
  if (!root) return '';
  const bin = path.join(root, 'skills', 'common', 'hi-runtime', 'bin', 'device-ctx.mjs');
  if (!fs.existsSync(bin)) return '';
  const res = spawnSync(
    process.execPath,
    [bin, 'cred-get', target.cred_id, '--field', target.cred_field || 'api_key'],
    { encoding: 'utf8', windowsHide: true, timeout: 8000 },
  );
  const val = res.status === 0 ? String(res.stdout || '').trim() : '';
  if (val && secretCache) secretCache.set(cacheKey, { at: Date.now(), value: val });
  return val;
}

function getProxyPortForRoute(routeMode, mixedPort = 17890) {
  if (routeMode === 'proxy_mixed') return Number(mixedPort) || 17890;
  const m = /^port:(\d+)$/.exec(String(routeMode || ''));
  return m ? Number(m[1]) : null;
}

// 通过本地 HTTP CONNECT 代理建立隧道 socket（用于 route_mode=proxy_mixed 或 port:<N>）
function openProxyTunnelSocket({ proxyHost = '127.0.0.1', proxyPort, targetHost, targetPort, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const req = http.request({
      host: proxyHost,
      port: proxyPort,
      method: 'CONNECT',
      path: `${targetHost}:${targetPort}`,
      timeout: timeoutMs,
    });
    req.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        return reject(new Error(`proxy CONNECT ${res.statusCode}`));
      }
      resolve({ socket, connectMs: +(performance.now() - t0).toFixed(1) });
    });
    req.on('timeout', () => req.destroy(new Error('proxy_connect_timeout')));
    req.on('error', reject);
    req.end();
  });
}

// ---------- L1 纯链路探针（纯 Node DNS + TCP + TLS，无外部二进制依赖） ----------
async function l1SingleSample(urlObj, { timeoutMs, proxyPort, rejectUnauthorized = true }) {
  const host = urlObj.hostname;
  const isHttps = urlObj.protocol === 'https:';
  const port = Number(urlObj.port) || (isHttps ? 443 : 80);
  const t0 = performance.now();

  if (proxyPort) {
    // 经本机代理隧道：dns/tcp 在代理侧完成，本机记录 CONNECT 耗时 + TLS 握手耗时
    const { socket, connectMs } = await openProxyTunnelSocket({ proxyPort, targetHost: host, targetPort: port, timeoutMs });
    if (!isHttps) {
      socket.destroy();
      return { ok: true, remoteIp: `via-proxy:${proxyPort}`, dnsMs: 0, tcpMs: connectMs, tlsMs: 0, connectMs };
    }
    const tTlsStart = performance.now();
    return await new Promise((resolve, reject) => {
      const tlsSock = tls.connect({ socket, servername: host, rejectUnauthorized });
      const timer = setTimeout(() => { tlsSock.destroy(); reject(new Error('tls_timeout')); }, timeoutMs);
      tlsSock.once('secureConnect', () => {
        clearTimeout(timer);
        const tlsMs = +(performance.now() - tTlsStart).toFixed(1);
        tlsSock.destroy();
        resolve({ ok: true, remoteIp: `via-proxy:${proxyPort}`, dnsMs: 0, tcpMs: connectMs, tlsMs, connectMs: +(connectMs + tlsMs).toFixed(1) });
      });
      tlsSock.once('error', (err) => { clearTimeout(timer); tlsSock.destroy(); reject(err); });
    });
  }

  // 直接走系统网络栈（TUN 或直连）
  let ip = host;
  let dnsMs = 0;
  if (net.isIP(host) === 0) {
    const tDns0 = performance.now();
    const looked = await dns.promises.lookup(host, { family: 4 }).catch(() => dns.promises.lookup(host));
    ip = looked.address;
    dnsMs = +(performance.now() - tDns0).toFixed(1);
  }
  const tTcp0 = performance.now();
  const tcpSock = await new Promise((resolve, reject) => {
    const s = net.connect({ host: ip, port });
    const timer = setTimeout(() => { s.destroy(); reject(new Error('tcp_timeout')); }, timeoutMs);
    s.once('connect', () => { clearTimeout(timer); resolve(s); });
    s.once('error', (err) => { clearTimeout(timer); s.destroy(); reject(err); });
  });
  const tcpMs = +(performance.now() - tTcp0).toFixed(1);

  if (!isHttps) {
    tcpSock.destroy();
    return { ok: true, remoteIp: ip, dnsMs, tcpMs, tlsMs: 0, connectMs: +(dnsMs + tcpMs).toFixed(1) };
  }

  const tTls0 = performance.now();
  return await new Promise((resolve, reject) => {
    const tlsSock = tls.connect({ socket: tcpSock, servername: host, rejectUnauthorized });
    const timer = setTimeout(() => { tlsSock.destroy(); reject(new Error('tls_timeout')); }, timeoutMs);
    tlsSock.once('secureConnect', () => {
      clearTimeout(timer);
      const tlsMs = +(performance.now() - tTls0).toFixed(1);
      tlsSock.destroy();
      resolve({ ok: true, remoteIp: ip, dnsMs, tcpMs, tlsMs, connectMs: +(performance.now() - t0).toFixed(1) });
    });
    tlsSock.once('error', (err) => { clearTimeout(timer); tlsSock.destroy(); reject(err); });
  });
}

export async function probeL1PureLink(target, { mixedPort = 17890, rejectUnauthorized = true } = {}) {
  const urlObj = new URL(target.base_url);
  const samples = target.l1?.samples || 3;
  const timeoutMs = target.l1?.timeout_ms || 6000;
  const proxyPort = getProxyPortForRoute(target.route_mode, mixedPort);
  const okList = [];
  const errors = [];
  let remoteIp = '-';

  for (let i = 0; i < samples; i += 1) {
    try {
      const r = await l1SingleSample(urlObj, { timeoutMs, proxyPort, rejectUnauthorized });
      if (r.remoteIp) remoteIp = r.remoteIp;
      okList.push(r);
    } catch (err) {
      errors.push(err?.message || String(err));
    }
  }

  const fails = samples - okList.length;
  const lossPct = +((fails / samples) * 100).toFixed(1);
  const col = (k) => okList.map((x) => x[k]);
  const tlsP50 = pct(col('tlsMs'), 0.5);
  const tlsP90 = pct(col('tlsMs'), 0.9);
  const tcpP50 = pct(col('tcpMs'), 0.5);
  const connP50 = pct(col('connectMs'), 0.5);
  const connP90 = pct(col('connectMs'), 0.9);
  const transparentProxyDetected = Boolean(
    !proxyPort && urlObj.protocol === 'https:' && tcpP50 != null && tlsP50 != null && tcpP50 < 2.5 && tlsP50 > 60,
  );

  return {
    ok: okList.length > 0 && lossPct < (target.thresholds?.loss_crit_pct ?? 20),
    reachable: okList.length > 0,
    samples,
    succeeded: okList.length,
    lossPct,
    remoteIp,
    transparentProxyDetected,
    dnsP50ms: pct(col('dnsMs'), 0.5),
    tcpP50ms: tcpP50,
    tlsP50ms: tlsP50,
    tlsP90ms: tlsP90,
    connectP50ms: connP50,
    jitterMs: connP90 != null && connP50 != null ? +(connP90 - connP50).toFixed(1) : null,
    error: errors.length ? errors[0] : null,
  };
}

// ---------- 通用 HTTP/HTTPS 7 段计时请求器（支持冷连 & Keep-Alive 热复用 & 代理隧道） ----------
function makeProxyAwareAgent({ isHttps, keepAlive, proxyPort, rejectUnauthorized = true }) {
  const BaseAgent = isHttps ? https.Agent : http.Agent;
  if (!proxyPort) {
    return new BaseAgent({ keepAlive, maxSockets: 1, keepAliveMsecs: 30000, rejectUnauthorized });
  }
  class TunnelAgent extends BaseAgent {
    createConnection(options, callback) {
      openProxyTunnelSocket({
        proxyPort,
        targetHost: options.host || options.hostname,
        targetPort: Number(options.port) || (isHttps ? 443 : 80),
        timeoutMs: options.timeout || 15000,
      }).then(({ socket }) => {
        if (!isHttps) return callback(null, socket);
        const tlsSock = tls.connect({ socket, servername: options.servername || options.host, rejectUnauthorized });
        callback(null, tlsSock);
      }).catch((err) => callback(err));
    }
  }
  return new TunnelAgent({ keepAlive, maxSockets: 1, keepAliveMsecs: 30000 });
}

function tracedHttpRequest({ url, method = 'GET', headers = {}, body = null, agent, timeoutMs = 15000, parseSse = false, protocol = 'none' }) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const isHttps = u.protocol === 'https:';
    const mod = isHttps ? https : http;
    const payload = body != null ? Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8') : null;
    const reqHeaders = { ...headers, ...(payload ? { 'content-length': String(payload.length) } : {}) };

    const t0 = performance.now();
    let tDns = null, tTcp = null, tTls = null, tSent = null, tHdr = null;
    let tFirstSse = null, tFirstReasoning = null, tFirstVisible = null, tLastChunk = null;
    let maxChunkGapMs = 0, chunks = 0, outChars = 0, reasoningChars = 0, usageOutTokens = 0;
    let reusedSocket = false, statusCode = 0, errBody = '', buf = '', settled = false;

    const done = (resObj) => {
      if (settled) return;
      settled = true;
      resolve(resObj);
    };

    const req = mod.request({
      hostname: u.hostname,
      port: u.port || (isHttps ? 443 : 80),
      path: u.pathname + u.search,
      method,
      headers: reqHeaders,
      agent,
      timeout: timeoutMs,
    }, (res) => {
      tHdr = performance.now();
      statusCode = res.statusCode || 0;
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        const now = performance.now();
        if (tFirstSse == null) tFirstSse = now;
        if (tLastChunk != null) maxChunkGapMs = Math.max(maxChunkGapMs, now - tLastChunk);
        tLastChunk = now;
        chunks += 1;
        if (statusCode >= 400) {
          if (errBody.length < 300) errBody += chunk.slice(0, 300 - errBody.length);
          return;
        }
        if (!parseSse) return;
        buf += chunk;
        const lines = buf.split('\n');
        buf = lines.pop();
        for (const line of lines) {
          if (!line.startsWith('data:')) continue;
          const raw = line.slice(5).trim();
          if (!raw || raw === '[DONE]') continue;
          try {
            const ev = JSON.parse(raw);
            if (protocol === 'anthropic-messages') {
              if (ev.type === 'content_block_delta') {
                const d = ev.delta || {};
                if (d.type === 'thinking_delta' && d.thinking) { if (tFirstReasoning == null) tFirstReasoning = now; reasoningChars += d.thinking.length; }
                else if (d.type === 'text_delta' && d.text) { if (tFirstVisible == null) tFirstVisible = now; outChars += d.text.length; }
              }
              if (ev.type === 'message_delta' && ev.usage?.output_tokens) usageOutTokens = ev.usage.output_tokens;
            } else if (protocol === 'openai-responses') {
              if ((ev.type === 'response.reasoning_summary_text.delta' || ev.type === 'response.reasoning_text.delta') && ev.delta) {
                if (tFirstReasoning == null) tFirstReasoning = now;
                reasoningChars += ev.delta.length;
              }
              if (ev.type === 'response.output_text.delta' && ev.delta) {
                if (tFirstVisible == null) tFirstVisible = now;
                outChars += ev.delta.length;
              }
              if (ev.type === 'response.completed' && ev.response?.usage?.output_tokens) usageOutTokens = ev.response.usage.output_tokens;
            } else if (protocol === 'openai-chat') {
              const d = ev.choices?.[0]?.delta;
              if (d?.reasoning_content) { if (tFirstReasoning == null) tFirstReasoning = now; reasoningChars += d.reasoning_content.length; }
              if (d?.content) { if (tFirstVisible == null) tFirstVisible = now; outChars += d.content.length; }
              if (ev.usage?.completion_tokens) usageOutTokens = ev.usage.completion_tokens;
            } else if (protocol === 'google-genai') {
              const txt = ev.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('') || '';
              if (txt) { if (tFirstVisible == null) tFirstVisible = now; outChars += txt.length; }
              if (ev.usageMetadata?.candidatesTokenCount) usageOutTokens = ev.usageMetadata.candidatesTokenCount;
            }
          } catch {}
        }
      });
      res.on('end', () => {
        const tEnd = performance.now();
        const dnsMs = reusedSocket ? 0 : (tDns != null ? +(tDns - t0).toFixed(1) : 0);
        const tcpMs = reusedSocket ? 0 : (tTcp != null ? +Math.max(0, tTcp - (tDns ?? t0)).toFixed(1) : 0);
        const tlsMs = reusedSocket ? 0 : (tTls != null ? +Math.max(0, tTls - (tTcp ?? tDns ?? t0)).toFixed(1) : 0);
        const connectMs = reusedSocket ? 0 : +(dnsMs + tcpMs + tlsMs).toFixed(1);
        const uploadBase = reusedSocket ? t0 : (tTls ?? tTcp ?? t0);
        const uploadMs = tSent != null ? +Math.max(0, tSent - uploadBase).toFixed(1) : 0;
        const serverTtfbMs = tHdr != null ? +Math.max(0, tHdr - (tSent ?? uploadBase)).toFixed(1) : null;
        const tFirstTok = (tFirstReasoning != null && tFirstVisible != null)
          ? Math.min(tFirstReasoning, tFirstVisible)
          : (tFirstVisible ?? tFirstReasoning ?? (parseSse ? null : tHdr));
        const ttftMs = tFirstTok != null ? +(tFirstTok - t0).toFixed(1) : (tHdr != null ? +(tHdr - t0).toFixed(1) : null);
        const reasoningMs = (tFirstReasoning != null && tFirstVisible != null && tFirstVisible > tFirstReasoning)
          ? +(tFirstVisible - tFirstReasoning).toFixed(1) : 0;
        const streamGenMs = (parseSse && tFirstTok != null) ? +Math.max(0, tEnd - tFirstTok).toFixed(1) : 0;
        const totalMs = +(tEnd - t0).toFixed(1);
        const estTok = usageOutTokens || (outChars + reasoningChars > 0 ? Math.max(1, Math.round((outChars + reasoningChars) / 3.5)) : 0);
        const tps = (parseSse && streamGenMs > 10 && estTok >= 3) ? +(estTok / (streamGenMs / 1000)).toFixed(1) : null;
        const tpotMs = (parseSse && estTok >= 3) ? +(streamGenMs / estTok).toFixed(1) : null;
        const httpOk = parseSse
          ? (statusCode >= 200 && statusCode < 300 && tFirstTok != null)
          : (statusCode >= 200 && statusCode < 400);
        done({
          ok: httpOk,
          statusCode,
          reusedSocket,
          dnsMs,
          tcpMs,
          tlsMs,
          connectMs,
          uploadMs,
          serverTtfbMs,
          ttftMs,
          reasoningMs,
          streamGenMs,
          totalMs,
          maxChunkGapMs: +maxChunkGapMs.toFixed(1),
          chunks,
          outTokens: usageOutTokens || estTok || 0,
          outChars,
          tps,
          tpotMs,
          error: !httpOk ? (errBody.replace(/\s+/g, ' ').trim() || (statusCode >= 200 && statusCode < 300 && parseSse ? 'empty_sse_stream' : `HTTP_${statusCode}`)) : null,
        });
      });
    });

    req.on('socket', (sock) => {
      if (sock.readyState === 'open' && !sock.connecting) {
        reusedSocket = true;
      } else {
        sock.once('lookup', () => { tDns = performance.now(); });
        sock.once('connect', () => { tTcp = performance.now(); });
        sock.once('secureConnect', () => { tTls = performance.now(); });
      }
    });
    req.on('finish', () => { tSent = performance.now(); });
    req.on('timeout', () => { req.destroy(new Error(`timeout_${timeoutMs}ms`)); });
    req.on('error', (err) => {
      done({
        ok: false,
        statusCode: 0,
        reusedSocket,
        dnsMs: 0,
        tcpMs: 0,
        tlsMs: 0,
        connectMs: 0,
        uploadMs: 0,
        serverTtfbMs: null,
        ttftMs: null,
        reasoningMs: 0,
        streamGenMs: 0,
        totalMs: +(performance.now() - t0).toFixed(1),
        maxChunkGapMs: 0,
        chunks: 0,
        outTokens: 0,
        outChars: 0,
        tps: null,
        tpotMs: null,
        error: String(err?.message || err).slice(0, 180),
      });
    });
    if (payload) req.write(payload);
    req.end();
  });
}

function buildAuthHeaders(target, secret) {
  const h = {};
  const mode = target.auth_header === 'auto'
    ? (target.protocol === 'anthropic-messages' ? 'x-api-key' : target.protocol === 'none' ? 'none' : 'bearer')
    : target.auth_header;
  if (secret && mode === 'x-api-key') h['x-api-key'] = secret;
  else if (secret && mode === 'bearer') h.authorization = `Bearer ${secret}`;
  if (target.protocol === 'anthropic-messages') h['anthropic-version'] = '2023-06-01';
  return h;
}

function joinUrl(base, subPath) {
  const b = String(base || '').replace(/\/+$/, '');
  const p = String(subPath || '/').startsWith('/') ? subPath : `/${subPath}`;
  return `${b}${p}`;
}

// ---------- L2 HTTP 协议与网关层探针（冷连接 vs Keep-Alive 热复用） ----------
export async function probeL2Http(target, opts = {}) {
  const { mixedPort = 17890, rejectUnauthorized = true } = opts;
  const secret = resolveMonitorSecret(target, opts);
  const url = joinUrl(target.base_url, target.l2?.path || '/');
  const u = new URL(url);
  const isHttps = u.protocol === 'https:';
  const proxyPort = getProxyPortForRoute(target.route_mode, mixedPort);
  const headers = buildAuthHeaders(target, secret);
  const method = target.l2?.method || 'GET';
  const timeoutMs = target.l2?.timeout_ms || 10000;

  // 1) 冷连接（强制不复用）
  const coldAgent = makeProxyAwareAgent({ isHttps, keepAlive: false, proxyPort, rejectUnauthorized });
  const cold = await tracedHttpRequest({ url, method, headers, agent: coldAgent, timeoutMs });
  coldAgent.destroy();

  // 2) Keep-Alive 热复用（先预热一次，再测同 Socket 复用）
  let warm = null;
  if (target.l2?.cold_warm !== false) {
    const warmAgent = makeProxyAwareAgent({ isHttps, keepAlive: true, proxyPort, rejectUnauthorized });
    try {
      await tracedHttpRequest({ url, method, headers, agent: warmAgent, timeoutMs });
      warm = await tracedHttpRequest({ url, method, headers, agent: warmAgent, timeoutMs });
    } finally {
      warmAgent.destroy();
    }
  }

  // 对公开无鉴权且仅探活的 L2（如 google/chatgpt 返回 404/401 说明网关已响应），按 protocol=none 宽松判定网关可达
  const gatewayReachable = (r) => Boolean(r && r.statusCode > 0 && (r.ok || (target.protocol === 'none' && r.statusCode < 500)));
  const coldOk = gatewayReachable(cold);
  const warmOk = warm ? gatewayReachable(warm) : coldOk;
  const keepaliveGainMs = (cold.totalMs != null && warm?.totalMs != null)
    ? +(cold.totalMs - warm.totalMs).toFixed(1) : null;

  return {
    ok: coldOk && warmOk,
    url,
    cold,
    warm,
    keepaliveReused: warm ? Boolean(warm.reusedSocket) : null,
    keepaliveGainMs,
    error: !coldOk ? cold.error : (warm && !warmOk ? warm.error : null),
  };
}

// ---------- L3 单纯模型调用层探针（冷连接 vs Keep-Alive 热复用 7 段拆解） ----------
function buildL3RequestSpec(target, secret) {
  const model = target.l3?.model;
  const maxTokens = target.l3?.max_tokens || 24;
  const prompt = target.l3?.prompt || 'List 1 to 10 comma-separated.';
  const headers = {
    'content-type': 'application/json',
    accept: 'text/event-stream',
    ...buildAuthHeaders(target, secret),
  };

  if (target.protocol === 'anthropic-messages') {
    return {
      url: joinUrl(target.base_url, '/v1/messages'),
      headers,
      body: { model, max_tokens: maxTokens, stream: true, messages: [{ role: 'user', content: prompt }] },
    };
  }
  if (target.protocol === 'openai-responses') {
    const endpoint = target.base_url.endsWith('/v1') ? '/responses' : '/v1/responses';
    return {
      url: joinUrl(target.base_url, endpoint),
      headers,
      body: { model, max_output_tokens: maxTokens, stream: true, reasoning: { effort: 'low' }, input: [{ role: 'user', content: prompt }] },
    };
  }
  if (target.protocol === 'openai-chat') {
    const endpoint = target.base_url.endsWith('/v1') ? '/chat/completions' : '/v1/chat/completions';
    return {
      url: joinUrl(target.base_url, endpoint),
      headers,
      body: { model, max_tokens: maxTokens, stream: true, messages: [{ role: 'user', content: prompt }] },
    };
  }
  if (target.protocol === 'google-genai') {
    return {
      url: `${joinUrl(target.base_url, `/v1beta/models/${encodeURIComponent(model)}:streamGenerateContent`)}?alt=sse${secret ? `&key=${encodeURIComponent(secret)}` : ''}`,
      headers: { 'content-type': 'application/json', accept: 'text/event-stream' },
      body: { contents: [{ role: 'user', parts: [{ text: prompt }] }], generationConfig: { maxOutputTokens: maxTokens } },
    };
  }
  throw new Error(`不支持的 L3 协议: ${target.protocol}`);
}

export async function probeL3MinimalCall(target, opts = {}) {
  const { mixedPort = 17890, rejectUnauthorized = true } = opts;
  if (target.protocol === 'none' || !target.l3?.model) {
    return { skipped: true, ok: false, reason: 'l3_not_configured' };
  }
  const secret = resolveMonitorSecret(target, opts);
  if (target.cred_id && !secret) {
    return { skipped: false, ok: false, configError: true, error: `凭据 ${target.cred_id}.${target.cred_field} 读取为空` };
  }
  const spec = buildL3RequestSpec(target, secret);
  const u = new URL(spec.url);
  const isHttps = u.protocol === 'https:';
  const proxyPort = getProxyPortForRoute(target.route_mode, mixedPort);
  const timeoutMs = target.l3?.timeout_ms || 20000;

  // 1) 冷连流式调用
  const coldAgent = makeProxyAwareAgent({ isHttps, keepAlive: false, proxyPort, rejectUnauthorized });
  const cold = await tracedHttpRequest({
    url: spec.url, method: 'POST', headers: spec.headers, body: spec.body,
    agent: coldAgent, timeoutMs, parseSse: true, protocol: target.protocol,
  });
  coldAgent.destroy();

  // 2) Keep-Alive 热复用：用极简预热建连后紧跟一次复用流式调用（若冷连即报 401/403/429，直接跳过热连省额度）
  let warm = null;
  let totalOutTokens = cold.outTokens || 0;
  let callsConsumed = 1;
  if (target.l3?.cold_warm !== false && cold.statusCode !== 401 && cold.statusCode !== 403 && cold.statusCode !== 429) {
    const warmAgent = makeProxyAwareAgent({ isHttps, keepAlive: true, proxyPort, rejectUnauthorized });
    try {
      // 若 L2 已配置，用 L2 轻量路径预热 Socket（0 Token 消耗！）；否则直接发第 1 次热连预热
      if (target.l2?.enabled && target.l2?.path) {
        const warmUrl = joinUrl(target.base_url, target.l2.path);
        await tracedHttpRequest({ url: warmUrl, method: target.l2.method || 'GET', headers: buildAuthHeaders(target, secret), agent: warmAgent, timeoutMs: Math.min(timeoutMs, 10000) });
      } else {
        const w0 = await tracedHttpRequest({ url: spec.url, method: 'POST', headers: spec.headers, body: spec.body, agent: warmAgent, timeoutMs, parseSse: true, protocol: target.protocol });
        totalOutTokens += w0.outTokens || 0;
        callsConsumed += 1;
      }
      warm = await tracedHttpRequest({
        url: spec.url, method: 'POST', headers: spec.headers, body: spec.body,
        agent: warmAgent, timeoutMs, parseSse: true, protocol: target.protocol,
      });
      totalOutTokens += warm.outTokens || 0;
      callsConsumed += 1;
    } finally {
      warmAgent.destroy();
    }
  }

  const coldWarmTtftDeltaMs = (cold.ttftMs != null && warm?.ttftMs != null)
    ? +(cold.ttftMs - warm.ttftMs).toFixed(1) : null;
  const coldWarmTotalDeltaMs = (cold.totalMs != null && warm?.totalMs != null)
    ? +(cold.totalMs - warm.totalMs).toFixed(1) : null;

  return {
    skipped: false,
    ok: cold.ok && (!warm || warm.ok),
    model: target.l3.model,
    protocol: target.protocol,
    cold,
    warm,
    keepaliveReused: warm ? Boolean(warm.reusedSocket) : null,
    coldWarmTtftDeltaMs,
    coldWarmTotalDeltaMs,
    callsConsumed,
    outTokensConsumed: totalOutTokens,
    error: !cold.ok ? cold.error : (warm && !warm.ok ? warm.error : null),
  };
}

// ---------- L4 异常自动归因引擎 ----------
export function diagnoseTargetResult(target, { l1 = null, l2 = null, l3 = null }, baseline = null) {
  const th = target.thresholds || {};
  const mult = th.baseline_multiplier || 2.5;

  // 1) L1 网络丢包/建连失败
  if (l1 && (!l1.reachable || l1.lossPct >= (th.loss_crit_pct ?? 20))) {
    return {
      level: 'crit',
      code: 'NET_LOSS_OR_TIMEOUT',
      label: ROOT_CAUSE_META.NET_LOSS_OR_TIMEOUT.label,
      summary: `纯链路丢包率 ${l1.lossPct}%（成功 ${l1.succeeded}/${l1.samples}）${l1.error ? `：${l1.error}` : ''}`,
    };
  }

  // 2) L3 凭据缺失配置错误
  if (l3 && l3.configError) {
    return {
      level: 'warn',
      code: 'CONFIG_INCOMPLETE',
      label: ROOT_CAUSE_META.CONFIG_INCOMPLETE.label,
      summary: l3.error || '凭据读取失败',
    };
  }

  // 3) L2 网关 HTTP 5xx / 不可达
  if (l2 && !l2.ok) {
    const code = l2.cold?.statusCode || l2.warm?.statusCode || 0;
    if (code === 401 || code === 403) {
      return {
        level: 'crit',
        code: 'AUTH_OR_CRED_EXHAUSTED',
        label: ROOT_CAUSE_META.AUTH_OR_CRED_EXHAUSTED.label,
        summary: `网关 HTTP 鉴权失败 (HTTP ${code})：${l2.error || ''}`,
      };
    }
    return {
      level: 'crit',
      code: 'GATEWAY_HTTP_ERROR',
      label: ROOT_CAUSE_META.GATEWAY_HTTP_ERROR.label,
      summary: `HTTP 探测异常 (status=${code})：${l2.error || ''}`,
    };
  }

  // 4) L3 业务调用级故障（最精准区分 401/403 上游凭证池 vs 429 限流 vs 5xx）
  if (l3 && !l3.skipped && !l3.ok) {
    const st = l3.cold?.statusCode || l3.warm?.statusCode || 0;
    if (st === 401 || st === 403) {
      return {
        level: 'crit',
        code: 'AUTH_OR_CRED_EXHAUSTED',
        label: ROOT_CAUSE_META.AUTH_OR_CRED_EXHAUSTED.label,
        summary: `网络与网关均正常，但模型调用返回 HTTP ${st}：${l3.error || ''}`,
      };
    }
    if (st === 429) {
      return {
        level: 'warn',
        code: 'UPSTREAM_RATE_LIMIT_429',
        label: ROOT_CAUSE_META.UPSTREAM_RATE_LIMIT_429.label,
        summary: `上游模型触发 429 限流：${l3.error || ''}`,
      };
    }
    return {
      level: 'crit',
      code: 'GATEWAY_HTTP_ERROR',
      label: ROOT_CAUSE_META.GATEWAY_HTTP_ERROR.label,
      summary: `模型调用失败 (HTTP ${st})：${l3.error || ''}`,
    };
  }

  // 5) 性能退化归因：优先区分“跨境冷连 TLS 暴飙” vs “Keep-Alive 失效” vs “模型首字推理慢” vs “回程吐词卡顿”
  const tlsVal = Math.max(l1?.tlsP50ms || 0, l2?.cold?.tlsMs || 0, l3?.cold?.tlsMs || 0);
  const tlsBaseLimit = baseline?.tlsP50ms ? Math.max(th.tls_warn_ms || 1200, baseline.tlsP50ms * mult) : (th.tls_warn_ms || 1200);
  if (tlsVal >= (th.tls_crit_ms || 3500)) {
    return {
      level: 'crit',
      code: 'NET_TLS_SPIKE',
      label: ROOT_CAUSE_META.NET_TLS_SPIKE.label,
      summary: `冷连接 TLS 握手高达 ${tlsVal}ms（阈值 ${th.tls_crit_ms || 3500}ms），存在明显跨境丢包重传；热复用可避开该开销`,
    };
  }

  if ((l2?.warm && l2.keepaliveReused === false) || (l3?.warm && l3.keepaliveReused === false)) {
    return {
      level: 'warn',
      code: 'KEEPALIVE_BROKEN',
      label: ROOT_CAUSE_META.KEEPALIVE_BROKEN.label,
      summary: '热复用探测未能复用 TCP/TLS Socket，代理或网关可能强制短连接导致每次重复握手',
    };
  }

  const warmTtft = l3?.warm?.ttftMs ?? l3?.cold?.ttftMs ?? null;
  const ttftLimit = baseline?.warmTtftP50ms ? Math.max(th.warm_ttft_warn_ms || 3500, baseline.warmTtftP50ms * mult) : (th.warm_ttft_warn_ms || 3500);
  if (warmTtft != null && warmTtft >= ttftLimit) {
    return {
      level: 'warn',
      code: 'INFERENCE_PREFILL_SLOW',
      label: ROOT_CAUSE_META.INFERENCE_PREFILL_SLOW.label,
      summary: `热连接首字延迟 ${warmTtft}ms（阈值 ${Math.round(ttftLimit)}ms），主要耗时在网关排队或模型 Prefill`,
    };
  }

  const maxGap = Math.max(l3?.cold?.maxChunkGapMs || 0, l3?.warm?.maxChunkGapMs || 0);
  if (maxGap >= (th.max_chunk_gap_warn_ms || 1800)) {
    return {
      level: 'warn',
      code: 'STREAM_RETURN_STALL',
      label: ROOT_CAUSE_META.STREAM_RETURN_STALL.label,
      summary: `流式回程最大帧间卡顿 ${maxGap}ms（阈值 ${th.max_chunk_gap_warn_ms || 1800}ms），回程网络或上游吐词不稳定`,
    };
  }

  if (tlsVal >= tlsBaseLimit) {
    return {
      level: 'warn',
      code: 'NET_TLS_SPIKE',
      label: ROOT_CAUSE_META.NET_TLS_SPIKE.label,
      summary: `冷连接 TLS 握手 ${tlsVal}ms 偏高（警告线 ${Math.round(tlsBaseLimit)}ms），建议优先长连接复用`,
    };
  }

  const warmTtfb = l2?.warm?.serverTtfbMs ?? null;
  if (warmTtfb != null && warmTtfb >= (th.warm_ttfb_warn_ms || 1200)) {
    return {
      level: 'warn',
      code: 'NET_TLS_SPIKE',
      label: 'HTTP 热连接 TTFB 偏高',
      summary: `HTTP 热复用 TTFB ${warmTtfb}ms 超过 ${th.warm_ttfb_warn_ms || 1200}ms`,
    };
  }

  return {
    level: 'ok',
    code: 'OK',
    label: ROOT_CAUSE_META.OK.label,
    summary: buildHealthySummary({ l1, l2, l3 }),
  };
}

function buildHealthySummary({ l1, l2, l3 }) {
  const parts = [];
  if (l1) parts.push(`L1 ${l1.succeeded}/${l1.samples} (TLS ${l1.tlsP50ms ?? 0}ms)`);
  if (l2) parts.push(`L2 冷${l2.cold?.totalMs ?? '-'}ms/热${l2.warm?.totalMs ?? '-'}ms`);
  if (l3 && !l3.skipped) parts.push(`L3 TTFT 冷${l3.cold?.ttftMs ?? '-'}ms/热${l3.warm?.ttftMs ?? '-'}ms`);
  return parts.join(' · ') || '探测通过';
}

// ---------- 完整单目标递进探测入口 ----------
export async function runTargetProbe(target, opts = {}) {
  const {
    layers = ['l1', 'l2', 'l3'],
    funnel = true,
    baseline = null,
    mixedPort = 17890,
    agentsRoot = process.env.AGENTS_ROOT || '',
    secretCache = null,
    rejectUnauthorized = true,
  } = opts;
  const want = new Set(layers.map((s) => String(s).toLowerCase()));
  const startedAt = Date.now();
  let l1 = null, l2 = null, l3 = null;

  if (want.has('l1') && target.l1?.enabled !== false) {
    l1 = await probeL1PureLink(target, { mixedPort, rejectUnauthorized });
  }
  const l1BlocksUpper = funnel && l1 && !l1.reachable;

  if (want.has('l2') && target.l2?.enabled !== false && !l1BlocksUpper) {
    l2 = await probeL2Http(target, { mixedPort, agentsRoot, secretCache, rejectUnauthorized });
  }
  const l2BlocksL3 = funnel && l2 && !l2.ok && ((l2.cold?.statusCode || 0) === 0 || (l2.cold?.statusCode || 0) >= 500);

  if (want.has('l3') && target.l3?.enabled && target.protocol !== 'none' && !l1BlocksUpper && !l2BlocksL3) {
    l3 = await probeL3MinimalCall(target, { mixedPort, agentsRoot, secretCache, rejectUnauthorized });
  }

  const diagnosis = diagnoseTargetResult(target, { l1, l2, l3 }, baseline);
  return {
    ts: new Date().toISOString(),
    epochMs: Date.now(),
    durationMs: Date.now() - startedAt,
    targetId: target.id,
    name: target.name,
    group: target.group,
    route_mode: target.route_mode,
    base_url: target.base_url,
    protocol: target.protocol,
    layersRun: [l1 ? 'l1' : null, l2 ? 'l2' : null, l3 && !l3.skipped ? 'l3' : null].filter(Boolean),
    l1,
    l2,
    l3,
    diagnosis,
  };
}
