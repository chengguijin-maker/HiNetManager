/**
 * HiNetManager 四层链路监控探针引擎 v2 (GPL-3.0)
 * 覆盖：
 *   - 4 种测试模式：quick（快速连通）/ model_ping（模型验活）/ cold_warm（冷热对照）/ deep（深度诊断）
 *   - L1 纯链路层：DNS / TCP / TLS / 连接探测失败率（实事求是，不虚标网络丢包率）/ 落点 IP
 *   - L2 HTTP 协议与网关层：省预热冷连 vs Keep-Alive 热复用（0 Token，同池首连即冷连、次连即热复用）
 *   - L3 模型流式调用层：严格分离 HTTP TTFB / First SSE / First Reasoning / First Visible Token / Stream Complete / Total
 *     及协议级流式 error/中断校验、冷热分别保存状态码与错误、未复用 Socket 不算收益
 *   - L4 分层独立归因引擎：L1 / L2 / L3 各自独立诊断，汇总取最差层，严禁低层成功覆盖高层故障
 * 零明文密钥纪律：凭据统一经 device-ctx 按 cred_id + cred_field 动态读取，绝不写入日志或返回体。
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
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
export const VALID_PROBE_MODES = ['quick', 'model_ping', 'cold_warm', 'deep'];

export const ROOT_CAUSE_META = {
  OK: { level: 'ok', label: '链路健康' },
  NET_LOSS_OR_TIMEOUT: { level: 'crit', label: '连接探测失败或建连超时' },
  NET_TLS_SPIKE: { level: 'warn', label: 'TLS 握手延迟偏高（原因待核实）' },
  KEEPALIVE_BROKEN: { level: 'warn', label: '本次请求未复用长连接' },
  GATEWAY_HTTP_ERROR: { level: 'crit', label: '网关 HTTP 异常' },
  AUTH_OR_MODEL_DENIED: { level: 'crit', label: '请求鉴权或模型授权异常' },
  AUTH_OR_CRED_EXHAUSTED: { level: 'crit', label: '请求鉴权或模型授权异常' },
  UPSTREAM_RATE_LIMIT_429: { level: 'warn', label: '上游触发 429 限流' },
  STREAM_ABORTED_OR_ERROR: { level: 'crit', label: '模型流式响应报错或中断' },
  INFERENCE_PREFILL_SLOW: { level: 'warn', label: '首次有效内容等待过长' },
  STREAM_RETURN_STALL: { level: 'warn', label: '流式回程帧间卡顿' },
  BUDGET_EXHAUSTED: { level: 'warn', label: '今日模型检测预算已达上限' },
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
    l1: { enabled: true, interval_sec: 120, samples: 3, timeout_ms: 6000 },
    l2: { enabled: true, interval_sec: 180, path: '/v1/models', method: 'GET', cold_warm: true, timeout_ms: 10000 },
    l3: { enabled: true, interval_sec: 1800, model: 'claude-opus-5-5', max_tokens: 24, prompt: 'List 1 to 10 comma-separated.', cold_warm: true, timeout_ms: 20000 },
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
    l1: { enabled: true, interval_sec: 120, samples: 3, timeout_ms: 6000 },
    l2: { enabled: true, interval_sec: 180, path: '/v1/models', method: 'GET', cold_warm: true, timeout_ms: 10000 },
    l3: { enabled: true, interval_sec: 1800, model: 'claude-opus-5-5', max_tokens: 24, prompt: 'List 1 to 10 comma-separated.', cold_warm: true, timeout_ms: 20000 },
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
    l1: { enabled: true, interval_sec: 120, samples: 3, timeout_ms: 6000 },
    l2: { enabled: true, interval_sec: 180, path: '/models', method: 'GET', cold_warm: true, timeout_ms: 10000 },
    l3: { enabled: true, interval_sec: 1800, model: 'gpt-6.3-astra', max_tokens: 24, prompt: 'List 1 to 10 comma-separated.', cold_warm: true, timeout_ms: 20000 },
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
    l1: { enabled: true, interval_sec: 120, samples: 3, timeout_ms: 6000 },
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
    l1: { enabled: true, interval_sec: 120, samples: 3, timeout_ms: 6000 },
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
    l1: { enabled: true, interval_sec: 120, samples: 3, timeout_ms: 3000 },
    l2: { enabled: true, interval_sec: 180, path: '/health', method: 'GET', cold_warm: true, timeout_ms: 5000 },
    l3: { enabled: false, interval_sec: 1800, model: '', max_tokens: 24, prompt: '', cold_warm: false, timeout_ms: 10000 },
    thresholds: { loss_crit_pct: 10, tls_warn_ms: 50, tls_crit_ms: 200, warm_ttfb_warn_ms: 100, warm_ttft_warn_ms: 500, max_chunk_gap_warn_ms: 500, baseline_multiplier: 3 },
  },
];

export const DEFAULT_LINK_MONITORS = {
  enabled: true,
  max_concurrency: 3,
  history_retention_days: 14,
  daily_l3_budget: {
    max_calls_per_target: 120,
    max_output_tokens_total: 24000,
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

export function computeTargetConfigVersion(target) {
  const sig = {
    base_url: target?.base_url || '',
    route_mode: target?.route_mode || 'tun',
    protocol: target?.protocol || 'none',
    auth_header: target?.auth_header || 'auto',
    cred_id: target?.cred_id || '',
    cred_field: target?.cred_field || 'api_key',
    l2_path: target?.l2?.path || '/',
    l2_method: target?.l2?.method || 'GET',
    l3_model: target?.l3?.model || '',
    l3_max_tokens: target?.l3?.max_tokens || 24,
    l3_prompt: target?.l3?.prompt || '',
  };
  return createHash('sha256').update(JSON.stringify(sig)).digest('hex').slice(0, 12);
}

export function estimateDailyL3Demand(config) {
  const cfg = config || DEFAULT_LINK_MONITORS;
  const maxPerTarget = cfg.daily_l3_budget?.max_calls_per_target ?? 120;
  const maxTokens = cfg.daily_l3_budget?.max_output_tokens_total ?? 24000;
  const perTarget = {};
  let totalProjectedCalls = 0;
  let totalProjectedTokens = 0;
  const warnings = [];
  for (const t of cfg.targets || []) {
    if (!t.enabled || !t.l3?.enabled || t.protocol === 'none') continue;
    const interval = Math.max(60, Number(t.l3.interval_sec) || 1800);
    const legsPerRun = t.l3.cold_warm !== false ? 2 : 1;
    const projectedCalls = Math.ceil((86400 / interval) * legsPerRun);
    const projectedTokens = projectedCalls * (Number(t.l3.max_tokens) || 24);
    perTarget[t.id] = {
      projectedCalls,
      maxCallsPerTarget: maxPerTarget,
      exceedsBudget: projectedCalls > maxPerTarget,
      legsPerRun,
      intervalSec: interval,
    };
    totalProjectedCalls += projectedCalls;
    totalProjectedTokens += projectedTokens;
    if (projectedCalls > maxPerTarget) {
      warnings.push(`${t.name} 预计日均自动调用 ${projectedCalls} 次（周期 ${interval}s × ${legsPerRun} 次/轮），超出单目标每日预算上限 ${maxPerTarget} 次`);
    }
  }
  if (totalProjectedTokens > maxTokens) {
    warnings.push(`全部目标预计日均模型输出上限 ${totalProjectedTokens} tokens，高于总预算 ${maxTokens} tokens`);
  }
  return { perTarget, totalProjectedCalls, totalProjectedTokens, maxPerTarget, maxTokens, warnings };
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

  const norm = {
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
    ...(t.api_key ? { api_key: String(t.api_key) } : {}),
    l1: {
      enabled: l1Raw.enabled !== false,
      interval_sec: clampInt(l1Raw.interval_sec, 120, 10, 86400),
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
      interval_sec: clampInt(l3Raw.interval_sec, 1800, 60, 86400),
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
  norm.configVersion = computeTargetConfigVersion(norm);
  return norm;
}

export function normalizeLinkMonitorsConfig(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    const def = structuredClone(DEFAULT_LINK_MONITORS);
    def.targets = def.targets.map((t, i) => normalizeMonitorTarget(t, i));
    return def;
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
    max_concurrency: clampInt(raw.max_concurrency, 3, 1, 8),
    history_retention_days: clampInt(raw.history_retention_days, 14, 1, 90),
    daily_l3_budget: {
      max_calls_per_target: clampInt(budget.max_calls_per_target, 120, 1, 2000),
      max_output_tokens_total: clampInt(budget.max_output_tokens_total, 24000, 500, 500000),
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

function isLoopbackHost(host) {
  return ['127.0.0.1', 'localhost', '::1'].includes(String(host || '').toLowerCase());
}

export function describeRouteObservation(routeMode, baseUrl, { proxyPort = null, transparentProxyDetected = false } = {}) {
  let host = '';
  try { host = new URL(baseUrl).hostname; } catch {}
  if (proxyPort) {
    return {
      mode: routeMode,
      verified: true,
      kind: 'explicit_proxy',
      note: `经显式本地代理隧道 127.0.0.1:${proxyPort}`,
    };
  }
  if (isLoopbackHost(host)) {
    return {
      mode: routeMode,
      verified: true,
      kind: 'loopback_direct',
      note: '本机回环直连',
    };
  }
  if (routeMode === 'direct') {
    return {
      mode: routeMode,
      verified: false,
      kind: 'system_route_unverified_bypass',
      note: transparentProxyDetected
        ? '走系统默认路由且检测到透明代理特征（非独立直连对照）'
        : '走系统默认路由（若开启透明代理，可能仍被接管，不可作严格直连对照）',
    };
  }
  return {
    mode: routeMode,
    verified: transparentProxyDetected,
    kind: transparentProxyDetected ? 'system_route_transparent_proxy' : 'system_route',
    note: transparentProxyDetected ? '走系统默认路由（检测到透明代理建连特征）' : '走系统默认网络路由',
  };
}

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

// ---------- L1 纯链路探针（纯 Node DNS + TCP + TLS） ----------
async function l1SingleSample(urlObj, { timeoutMs, proxyPort, rejectUnauthorized = true }) {
  const host = urlObj.hostname;
  const isHttps = urlObj.protocol === 'https:';
  const port = Number(urlObj.port) || (isHttps ? 443 : 80);
  const t0 = performance.now();

  if (proxyPort) {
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

export async function probeL1PureLink(target, { mixedPort = 17890, rejectUnauthorized = true, samplesOverride = null, signal = null } = {}) {
  const urlObj = new URL(target.base_url);
  const samples = Math.max(1, Number(samplesOverride) || target.l1?.samples || 3);
  const timeoutMs = target.l1?.timeout_ms || 6000;
  const proxyPort = getProxyPortForRoute(target.route_mode, mixedPort);
  const okList = [];
  const errors = [];
  let remoteIp = '-';

  for (let i = 0; i < samples; i += 1) {
    if (signal?.aborted) {
      errors.push('cancelled');
      break;
    }
    try {
      const r = await l1SingleSample(urlObj, { timeoutMs, proxyPort, rejectUnauthorized });
      if (r.remoteIp) remoteIp = r.remoteIp;
      okList.push(r);
    } catch (err) {
      errors.push(err?.message || String(err));
    }
  }

  const fails = samples - okList.length;
  const probeFailureRatePct = +((fails / samples) * 100).toFixed(1);
  const col = (k) => okList.map((x) => x[k]);
  const tlsP50 = pct(col('tlsMs'), 0.5);
  const tlsP90 = pct(col('tlsMs'), 0.9);
  const tcpP50 = pct(col('tcpMs'), 0.5);
  const connP50 = pct(col('connectMs'), 0.5);
  const connP90 = pct(col('connectMs'), 0.9);
  const transparentProxyDetected = Boolean(
    !proxyPort && urlObj.protocol === 'https:' && tcpP50 != null && tlsP50 != null && tcpP50 < 2.5 && tlsP50 > 60,
  );
  const routeObservation = describeRouteObservation(target.route_mode, target.base_url, { proxyPort, transparentProxyDetected });

  return {
    ok: okList.length > 0 && probeFailureRatePct < (target.thresholds?.loss_crit_pct ?? 20),
    reachable: okList.length > 0,
    samples,
    succeeded: okList.length,
    failed: fails,
    probeFailureRatePct,
    lossPct: probeFailureRatePct, // 向后兼容旧字段名
    remoteIp,
    transparentProxyDetected,
    routeObservation,
    dnsP50ms: pct(col('dnsMs'), 0.5),
    tcpP50ms: tcpP50,
    tlsP50ms: tlsP50,
    tlsP90ms: tlsP90,
    connectP50ms: connP50,
    jitterMs: connP90 != null && connP50 != null ? +(connP90 - connP50).toFixed(1) : null,
    error: errors.length ? errors[0] : null,
  };
}

// ---------- 通用 HTTP/HTTPS 精确分段计时与流式校验请求器 ----------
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

function sanitizeErrorSnippet(text) {
  return String(text || '')
    .replace(/(sk-[a-zA-Z0-9_-]{6})[a-zA-Z0-9_-]+/g, '$1***')
    .replace(/(Bearer\s+[a-zA-Z0-9._-]{6})[a-zA-Z0-9._-]+/gi, '$1***')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 220);
}

function extractProtocolError(ev) {
  if (!ev || typeof ev !== 'object') return null;
  if (ev.type === 'error') {
    const msg = ev.error?.message || ev.message || ev.error?.type || 'stream_error';
    const type = ev.error?.type || ev.code || 'error';
    return `${type}: ${msg}`;
  }
  if (ev.type === 'response.failed') {
    const e = ev.response?.error || ev.error || {};
    return `response.failed: ${e.message || e.code || 'failed'}`;
  }
  if (ev.type === 'response.incomplete') {
    const reason = ev.response?.incomplete_details?.reason || 'incomplete';
    return `response.incomplete: ${reason}`;
  }
  if (ev.error && typeof ev.error === 'object') {
    return `${ev.error.type || ev.error.code || 'error'}: ${ev.error.message || JSON.stringify(ev.error)}`;
  }
  if (typeof ev.error === 'string' && ev.error) {
    return ev.error;
  }
  return null;
}

export function tracedHttpRequest({
  url,
  method = 'GET',
  headers = {},
  body = null,
  agent,
  timeoutMs = 15000,
  parseSse = false,
  protocol = 'none',
  signal = null,
}) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const isHttps = u.protocol === 'https:';
    const mod = isHttps ? https : http;
    const payload = body != null ? Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8') : null;
    const reqHeaders = { ...headers, ...(payload ? { 'content-length': String(payload.length) } : {}) };

    const t0 = performance.now();
    let tDns = null, tTcp = null, tTls = null, tSent = null, tHdr = null;
    let tFirstSse = null, tFirstReasoning = null, tFirstVisible = null, tStreamDone = null, tLastChunk = null;
    let maxChunkGapMs = 0, chunks = 0, outChars = 0, reasoningChars = 0, usageOutTokens = 0;
    let reusedSocket = false, statusCode = 0, errBody = '', rawJsonBuf = '', sseBuf = '', settled = false;
    let streamError = null, streamCompleted = false, currentEventName = '', contentType = '';
    let remoteIp = null;
    let visiblePreview = '';

    const done = (resObj) => {
      if (settled) return;
      settled = true;
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
      resolve(resObj);
    };

    const processEventObject = (ev, now) => {
      const protoErr = extractProtocolError(ev);
      if (protoErr) {
        streamError = sanitizeErrorSnippet(protoErr);
        return;
      }
      if (protocol === 'anthropic-messages') {
        if (ev.type === 'content_block_delta') {
          const d = ev.delta || {};
          if (d.type === 'thinking_delta' && d.thinking) {
            if (tFirstReasoning == null) tFirstReasoning = now;
            reasoningChars += d.thinking.length;
          } else if (d.type === 'text_delta' && d.text) {
            if (tFirstVisible == null) tFirstVisible = now;
            outChars += d.text.length;
            if (visiblePreview.length < 80) visiblePreview += d.text.slice(0, 80 - visiblePreview.length);
          }
        } else if (ev.type === 'message_delta') {
          if (ev.usage?.output_tokens) usageOutTokens = ev.usage.output_tokens;
          if (ev.delta?.stop_reason) {
            streamCompleted = true;
            tStreamDone = now;
          }
        } else if (ev.type === 'message_stop') {
          streamCompleted = true;
          tStreamDone = now;
        } else if (ev.type === 'message' && Array.isArray(ev.content)) {
          // 兼容非流式 JSON 响应
          for (const block of ev.content) {
            if (block?.type === 'thinking' && block.thinking) {
              if (tFirstReasoning == null) tFirstReasoning = now;
              reasoningChars += block.thinking.length;
            } else if (block?.type === 'text' && block.text) {
              if (tFirstVisible == null) tFirstVisible = now;
              outChars += block.text.length;
              if (visiblePreview.length < 80) visiblePreview += block.text.slice(0, 80 - visiblePreview.length);
            }
          }
          if (ev.usage?.output_tokens) usageOutTokens = ev.usage.output_tokens;
          streamCompleted = true;
          tStreamDone = now;
        }
      } else if (protocol === 'openai-responses') {
        if ((ev.type === 'response.reasoning_summary_text.delta' || ev.type === 'response.reasoning_text.delta') && ev.delta) {
          if (tFirstReasoning == null) tFirstReasoning = now;
          reasoningChars += ev.delta.length;
        }
        if (ev.type === 'response.output_text.delta' && ev.delta) {
          if (tFirstVisible == null) tFirstVisible = now;
          outChars += ev.delta.length;
          if (visiblePreview.length < 80) visiblePreview += ev.delta.slice(0, 80 - visiblePreview.length);
        }
        if (ev.type === 'response.completed' || ev.type === 'response.done') {
          if (ev.response?.usage?.output_tokens) usageOutTokens = ev.response.usage.output_tokens;
          if (ev.response?.status === 'failed') {
            streamError = sanitizeErrorSnippet(ev.response?.error?.message || 'response_status_failed');
          } else {
            streamCompleted = true;
            tStreamDone = now;
          }
        }
      } else if (protocol === 'openai-chat') {
        const choice = ev.choices?.[0];
        const d = choice?.delta;
        if (d?.reasoning_content) {
          if (tFirstReasoning == null) tFirstReasoning = now;
          reasoningChars += d.reasoning_content.length;
        }
        if (d?.content) {
          if (tFirstVisible == null) tFirstVisible = now;
          outChars += d.content.length;
          if (visiblePreview.length < 80) visiblePreview += d.content.slice(0, 80 - visiblePreview.length);
        }
        if (choice?.finish_reason) {
          streamCompleted = true;
          tStreamDone = now;
        }
        if (ev.usage?.completion_tokens) usageOutTokens = ev.usage.completion_tokens;
      } else if (protocol === 'google-genai') {
        const cand = ev.candidates?.[0];
        const txt = cand?.content?.parts?.map((p) => p.text || '').join('') || '';
        if (txt) {
          if (tFirstVisible == null) tFirstVisible = now;
          outChars += txt.length;
          if (visiblePreview.length < 80) visiblePreview += txt.slice(0, 80 - visiblePreview.length);
        }
        if (cand?.finishReason) {
          streamCompleted = true;
          tStreamDone = now;
        }
        if (ev.usageMetadata?.candidatesTokenCount) usageOutTokens = ev.usageMetadata.candidatesTokenCount;
      }
    };

    const parseSseLine = (line, now) => {
      const trimmed = line.replace(/\r$/, '');
      if (!trimmed) {
        currentEventName = '';
        return;
      }
      if (trimmed.startsWith('event:')) {
        currentEventName = trimmed.slice(6).trim();
        return;
      }
      if (!trimmed.startsWith('data:')) return;
      const raw = trimmed.slice(5).trim();
      if (!raw) return;
      if (raw === '[DONE]') {
        streamCompleted = true;
        tStreamDone = now;
        return;
      }
      try {
        const ev = JSON.parse(raw);
        if (currentEventName === 'error' && !ev.type) ev.type = 'error';
        processEventObject(ev, now);
      } catch {
        // 忽略非 JSON SSE 心跳行
      }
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
      contentType = String(res.headers['content-type'] || '').toLowerCase();
      res.setEncoding('utf8');

      res.on('data', (chunk) => {
        const now = performance.now();
        if (tFirstSse == null) tFirstSse = now;
        if (tLastChunk != null) maxChunkGapMs = Math.max(maxChunkGapMs, now - tLastChunk);
        tLastChunk = now;
        chunks += 1;
        if (statusCode >= 400) {
          if (errBody.length < 400) errBody += chunk.slice(0, 400 - errBody.length);
          return;
        }
        if (!parseSse) return;
        if (!contentType.includes('text/event-stream') && rawJsonBuf.length < 16384) {
          rawJsonBuf += chunk;
        }
        sseBuf += chunk;
        const lines = sseBuf.split('\n');
        sseBuf = lines.pop() ?? '';
        for (const line of lines) parseSseLine(line, now);
      });

      res.on('aborted', () => {
        if (!streamError) streamError = 'stream_aborted_prematurely';
      });

      res.on('end', () => {
        const tEnd = performance.now();
        if (parseSse && statusCode >= 200 && statusCode < 300) {
          if (sseBuf.trim()) parseSseLine(sseBuf, tEnd);
          // 若网关返回的是普通 JSON（非 SSE），解析其错误或正文
          if (!contentType.includes('text/event-stream') && rawJsonBuf.trim().startsWith('{')) {
            try {
              const obj = JSON.parse(rawJsonBuf.trim());
              processEventObject(obj, tEnd);
            } catch {}
          }
          if (!res.complete && !streamError) {
            streamError = 'stream_aborted_prematurely';
          }
        }

        const dnsMs = reusedSocket ? 0 : (tDns != null ? +(tDns - t0).toFixed(1) : 0);
        const tcpMs = reusedSocket ? 0 : (tTcp != null ? +Math.max(0, tTcp - (tDns ?? t0)).toFixed(1) : 0);
        const tlsMs = reusedSocket ? 0 : (tTls != null ? +Math.max(0, tTls - (tTcp ?? tDns ?? t0)).toFixed(1) : 0);
        const connectMs = reusedSocket ? 0 : +(dnsMs + tcpMs + tlsMs).toFixed(1);
        const uploadBase = reusedSocket ? t0 : (tTls ?? tTcp ?? t0);
        const uploadMs = tSent != null ? +Math.max(0, tSent - uploadBase).toFixed(1) : 0;
        const httpTtfbMs = tHdr != null ? +(tHdr - t0).toFixed(1) : null;
        const serverTtfbMs = tHdr != null ? +Math.max(0, tHdr - (tSent ?? uploadBase)).toFixed(1) : null;
        const firstSseMs = (parseSse && tFirstSse != null && statusCode >= 200 && statusCode < 300) ? +(tFirstSse - t0).toFixed(1) : null;
        const firstReasoningMs = (parseSse && tFirstReasoning != null) ? +(tFirstReasoning - t0).toFixed(1) : null;
        const firstVisibleTokenMs = (parseSse && tFirstVisible != null) ? +(tFirstVisible - t0).toFixed(1) : null;

        // 严格规则：SSE 模型调用无真实模型内容时 ttftMs 必须为 null，严禁用 HTTP 响应头时间冒充 TTFT！
        const tFirstEffective = tFirstVisible ?? tFirstReasoning ?? null;
        const ttftMs = parseSse
          ? (tFirstEffective != null ? +(tFirstEffective - t0).toFixed(1) : null)
          : null;
        const reasoningMs = (tFirstReasoning != null && tFirstVisible != null && tFirstVisible > tFirstReasoning)
          ? +(tFirstVisible - tFirstReasoning).toFixed(1) : 0;
        const streamCompleteMs = (parseSse && streamCompleted && !streamError)
          ? +((tStreamDone ?? tEnd) - t0).toFixed(1) : null;
        const streamGenMs = (parseSse && tFirstEffective != null)
          ? +Math.max(0, tEnd - tFirstEffective).toFixed(1) : 0;
        const totalMs = +(tEnd - t0).toFixed(1);
        const estTok = usageOutTokens || (outChars + reasoningChars > 0 ? Math.max(1, Math.round((outChars + reasoningChars) / 3.5)) : 0);
        const tps = (parseSse && !streamError && streamGenMs > 10 && estTok >= 3) ? +(estTok / (streamGenMs / 1000)).toFixed(1) : null;
        const tpotMs = (parseSse && !streamError && estTok >= 3) ? +(streamGenMs / estTok).toFixed(1) : null;
        const answerVerified = parseSse && !streamError && streamCompleted && visiblePreview.trim().length > 0;

        let stageReached = 'NONE';
        if (statusCode > 0) stageReached = 'HTTP_CONNECTED';
        if (parseSse && statusCode >= 200 && statusCode < 300) {
          if (tFirstSse != null) stageReached = 'STREAM_STARTED';
          if (tFirstEffective != null) stageReached = 'FIRST_TOKEN';
          if (outChars > 0 || reasoningChars > 0) stageReached = 'CONTENT_RECEIVED';
          if (streamCompleted && !streamError) stageReached = 'STREAM_COMPLETED';
          if (answerVerified) stageReached = 'ANSWER_VERIFIED';
        }

        const hasValidModelContent = tFirstEffective != null;
        const httpOk = parseSse
          ? (statusCode >= 200 && statusCode < 300 && !streamError && streamCompleted && hasValidModelContent)
          : (statusCode >= 200 && statusCode < 400);

        let errMsg = null;
        if (!httpOk) {
          if (statusCode >= 400) errMsg = sanitizeErrorSnippet(errBody) || `HTTP_${statusCode}`;
          else if (streamError) errMsg = streamError;
          else if (parseSse && !hasValidModelContent) errMsg = 'empty_model_stream';
          else if (parseSse && !streamCompleted) errMsg = 'stream_incomplete_no_stop_event';
          else errMsg = `HTTP_${statusCode}`;
        }

        done({
          ok: httpOk,
          statusCode,
          reusedSocket,
          remoteIp,
          dnsMs,
          tcpMs,
          tlsMs,
          connectMs,
          uploadMs,
          httpTtfbMs,
          serverTtfbMs,
          firstSseMs,
          firstReasoningMs,
          firstVisibleTokenMs,
          ttftMs,
          reasoningMs,
          streamCompleteMs,
          streamGenMs,
          totalMs,
          maxChunkGapMs: +maxChunkGapMs.toFixed(1),
          chunks,
          outTokens: usageOutTokens || estTok || 0,
          outChars,
          reasoningChars,
          tps,
          tpotMs,
          streamCompleted,
          streamError,
          answerVerified,
          stageReached,
          error: errMsg,
        });
      });
    });

    const onAbort = () => {
      req.destroy(new Error('cancelled'));
    };
    if (signal) {
      if (signal.aborted) {
        req.destroy(new Error('cancelled'));
      } else {
        signal.addEventListener('abort', onAbort, { once: true });
      }
    }

    req.on('socket', (sock) => {
      if (sock.readyState === 'open' && !sock.connecting) {
        reusedSocket = true;
        if (sock.remoteAddress) remoteIp = sock.remoteAddress;
      } else {
        sock.once('lookup', (_err, address) => {
          tDns = performance.now();
          if (address) remoteIp = address;
        });
        sock.once('connect', () => {
          tTcp = performance.now();
          if (!remoteIp && sock.remoteAddress) remoteIp = sock.remoteAddress;
        });
        sock.once('secureConnect', () => {
          tTls = performance.now();
          if (!remoteIp && sock.remoteAddress) remoteIp = sock.remoteAddress;
        });
      }
    });
    req.on('finish', () => { tSent = performance.now(); });
    req.on('timeout', () => { req.destroy(new Error(`timeout_${timeoutMs}ms`)); });
    req.on('error', (err) => {
      done({
        ok: false,
        statusCode: 0,
        reusedSocket,
        remoteIp,
        dnsMs: 0,
        tcpMs: 0,
        tlsMs: 0,
        connectMs: 0,
        uploadMs: 0,
        httpTtfbMs: null,
        serverTtfbMs: null,
        firstSseMs: null,
        firstReasoningMs: null,
        firstVisibleTokenMs: null,
        ttftMs: null,
        reasoningMs: 0,
        streamCompleteMs: null,
        streamGenMs: 0,
        totalMs: +(performance.now() - t0).toFixed(1),
        maxChunkGapMs: 0,
        chunks: 0,
        outTokens: 0,
        outChars: 0,
        reasoningChars: 0,
        tps: null,
        tpotMs: null,
        streamCompleted: false,
        streamError: null,
        answerVerified: false,
        stageReached: 'NONE',
        error: sanitizeErrorSnippet(err?.message || err),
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

// ---------- L2 HTTP 协议与网关层探针（省预热：同 Agent 首连即冷连，次连即热复用） ----------
export async function probeL2Http(target, opts = {}) {
  const { mixedPort = 17890, rejectUnauthorized = true, coldWarmOverride = null, signal = null } = opts;
  const secret = resolveMonitorSecret(target, opts);
  const url = joinUrl(target.base_url, target.l2?.path || '/');
  const u = new URL(url);
  const isHttps = u.protocol === 'https:';
  const proxyPort = getProxyPortForRoute(target.route_mode, mixedPort);
  const headers = buildAuthHeaders(target, secret);
  const method = target.l2?.method || 'GET';
  const timeoutMs = target.l2?.timeout_ms || 10000;
  const wantColdWarm = coldWarmOverride !== null ? Boolean(coldWarmOverride) : (target.l2?.cold_warm !== false);

  const gatewayReachable = (r) => Boolean(r && r.statusCode > 0 && (r.ok || (target.protocol === 'none' && r.statusCode < 500)));

  // 关键优化：使用同一个 keepAlive Agent；第 1 次请求本身就是新建冷连接（reusedSocket=false），
  // 紧接着第 2 次请求即直接复用该 Socket（reusedSocket=true），无需多余第 3 次预热请求。
  const poolAgent = makeProxyAwareAgent({ isHttps, keepAlive: wantColdWarm, proxyPort, rejectUnauthorized });
  let cold;
  let warm = null;
  try {
    cold = await tracedHttpRequest({ url, method, headers, agent: poolAgent, timeoutMs, signal });
    const coldReachable = gatewayReachable(cold);
    if (wantColdWarm && coldReachable && !signal?.aborted) {
      warm = await tracedHttpRequest({ url, method, headers, agent: poolAgent, timeoutMs, signal });
    }
  } finally {
    poolAgent.destroy();
  }

  const coldOk = gatewayReachable(cold);
  const warmOk = warm ? gatewayReachable(warm) : coldOk;
  const keepaliveReused = warm ? Boolean(warm.reusedSocket) : null;
  const reuseValid = warm ? Boolean(warm.reusedSocket && !cold.reusedSocket) : null;
  // 仅当真正发生 Socket 复用时才计算冷热收益，严禁对未复用连接算假收益
  const keepaliveGainMs = (reuseValid && cold.totalMs != null && warm?.totalMs != null)
    ? +(cold.totalMs - warm.totalMs).toFixed(1) : null;
  const transparentProxyDetected = Boolean(
    !proxyPort && isHttps && cold.tcpMs != null && cold.tlsMs != null && cold.tcpMs < 2.5 && cold.tlsMs > 60,
  );
  const routeObservation = describeRouteObservation(target.route_mode, target.base_url, { proxyPort, transparentProxyDetected });

  return {
    ok: coldOk && warmOk,
    url,
    cold,
    warm,
    keepaliveReused,
    reuseValid,
    keepaliveGainMs,
    routeObservation,
    error: !coldOk ? cold.error : (warm && !warmOk ? warm.error : null),
  };
}

// ---------- L3 单纯模型调用层探针（省预热：同 Agent 首连即冷连，次连即热复用；独立记录冷热错误） ----------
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
  const { mixedPort = 17890, rejectUnauthorized = true, coldWarmOverride = null, signal = null } = opts;
  if (target.protocol === 'none' || !target.l3?.model) {
    return { skipped: true, ok: false, reason: 'l3_not_configured' };
  }
  const secret = resolveMonitorSecret(target, opts);
  if (target.cred_id && !secret) {
    return { skipped: false, ok: false, configError: true, model: target.l3.model, protocol: target.protocol, error: `凭据 ${target.cred_id}.${target.cred_field} 读取为空` };
  }
  const spec = buildL3RequestSpec(target, secret);
  const u = new URL(spec.url);
  const isHttps = u.protocol === 'https:';
  const proxyPort = getProxyPortForRoute(target.route_mode, mixedPort);
  const timeoutMs = target.l3?.timeout_ms || 20000;
  const wantColdWarm = coldWarmOverride !== null ? Boolean(coldWarmOverride) : (target.l3?.cold_warm !== false);

  // 同一个 Keep-Alive Agent：第 1 次即真实冷连（新建 TCP/TLS），成功后立即复用该连接执行第 2 次热调用，
  // 省去重复建连预热；若冷连已失败（如 401/403/429/5xx/超时），直接跳过热连避免浪费额度与时间。
  const poolAgent = makeProxyAwareAgent({ isHttps, keepAlive: wantColdWarm, proxyPort, rejectUnauthorized });
  let cold;
  let warm = null;
  let callsConsumed = 1;
  let totalOutTokens = 0;

  try {
    cold = await tracedHttpRequest({
      url: spec.url, method: 'POST', headers: spec.headers, body: spec.body,
      agent: poolAgent, timeoutMs, parseSse: true, protocol: target.protocol, signal,
    });
    totalOutTokens += cold.outTokens || 0;

    if (wantColdWarm && cold.ok && !signal?.aborted) {
      warm = await tracedHttpRequest({
        url: spec.url, method: 'POST', headers: spec.headers, body: spec.body,
        agent: poolAgent, timeoutMs, parseSse: true, protocol: target.protocol, signal,
      });
      totalOutTokens += warm.outTokens || 0;
      callsConsumed += 1;
    }
  } finally {
    poolAgent.destroy();
  }

  const keepaliveReused = warm ? Boolean(warm.reusedSocket) : null;
  const reuseValid = warm ? Boolean(warm.reusedSocket && !cold.reusedSocket) : null;
  // 严格：未真实复用 Socket 时严禁计算冷热差值
  const coldWarmTtftDeltaMs = (reuseValid && cold.ttftMs != null && warm?.ttftMs != null)
    ? +(cold.ttftMs - warm.ttftMs).toFixed(1) : null;
  const coldWarmTotalDeltaMs = (reuseValid && cold.totalMs != null && warm?.totalMs != null)
    ? +(cold.totalMs - warm.totalMs).toFixed(1) : null;

  return {
    skipped: false,
    ok: cold.ok && (!warm || warm.ok),
    model: target.l3.model,
    protocol: target.protocol,
    endpointUrl: spec.url.replace(/([?&]key=)[^&]+/gi, '$1***'),
    cold,
    warm,
    keepaliveReused,
    reuseValid,
    coldWarmTtftDeltaMs,
    coldWarmTotalDeltaMs,
    callsConsumed,
    outTokensConsumed: totalOutTokens,
    failedLeg: !cold.ok ? 'cold' : (warm && !warm.ok ? 'warm' : null),
    error: !cold.ok ? cold.error : (warm && !warm.ok ? warm.error : null),
  };
}

// ---------- L4 分层独立归因引擎（L1 / L2 / L3 各自独立，绝不互相覆盖） ----------
const LEVEL_RANK = { ok: 0, unknown: 0, warn: 1, crit: 2 };

export function diagnoseL1(target, l1, baseline = null) {
  if (!l1) return null;
  const th = target.thresholds || {};
  const mult = th.baseline_multiplier || 2.5;
  const failRate = l1.probeFailureRatePct ?? l1.lossPct ?? 0;
  if (!l1.reachable || failRate >= (th.loss_crit_pct ?? 20)) {
    return {
      layer: 'l1',
      level: 'crit',
      code: 'NET_LOSS_OR_TIMEOUT',
      label: ROOT_CAUSE_META.NET_LOSS_OR_TIMEOUT.label,
      summary: `连接探测失败率 ${failRate}%（成功 ${l1.succeeded}/${l1.samples}）${l1.error ? `：${l1.error}` : ''}`,
    };
  }
  const tlsVal = l1.tlsP50ms || 0;
  if (tlsVal >= (th.tls_crit_ms || 3500)) {
    return {
      layer: 'l1',
      level: 'crit',
      code: 'NET_TLS_SPIKE',
      label: ROOT_CAUSE_META.NET_TLS_SPIKE.label,
      summary: `纯链路 TLS 握手 P50 达 ${tlsVal}ms（严重线 ${th.tls_crit_ms || 3500}ms，原因待核实）`,
    };
  }
  const tlsWarnLimit = baseline?.tlsP50ms ? Math.max(th.tls_warn_ms || 1200, baseline.tlsP50ms * mult) : (th.tls_warn_ms || 1200);
  if (tlsVal >= tlsWarnLimit) {
    return {
      layer: 'l1',
      level: 'warn',
      code: 'NET_TLS_SPIKE',
      label: ROOT_CAUSE_META.NET_TLS_SPIKE.label,
      summary: `纯链路 TLS 握手 P50 ${tlsVal}ms 偏高（警告线 ${Math.round(tlsWarnLimit)}ms，原因待核实）`,
    };
  }
  return {
    layer: 'l1',
    level: 'ok',
    code: 'OK',
    label: '纯链路正常',
    summary: `连通 ${l1.succeeded}/${l1.samples} · TLS P50 ${l1.tlsP50ms ?? 0}ms`,
  };
}

export function diagnoseL2(target, l2, baseline = null) {
  if (!l2) return null;
  const th = target.thresholds || {};
  const mult = th.baseline_multiplier || 2.5;
  const failedLeg = l2.cold && !l2.cold.ok && !(target.protocol === 'none' && l2.cold.statusCode > 0 && l2.cold.statusCode < 500)
    ? { leg: 'cold', label: '冷连接', sample: l2.cold }
    : (l2.warm && !l2.warm.ok && !(target.protocol === 'none' && l2.warm.statusCode > 0 && l2.warm.statusCode < 500)
      ? { leg: 'warm', label: '热复用', sample: l2.warm }
      : null);

  if (!l2.ok || failedLeg) {
    const sample = failedLeg?.sample || l2.cold || l2.warm || {};
    const legLabel = failedLeg?.label || 'HTTP';
    const st = sample.statusCode || 0;
    if (st === 401 || st === 403) {
      return {
        layer: 'l2',
        level: 'crit',
        code: 'AUTH_OR_MODEL_DENIED',
        label: ROOT_CAUSE_META.AUTH_OR_MODEL_DENIED.label,
        statusCode: st,
        failedLeg: failedLeg?.leg || 'cold',
        summary: `网关 ${legLabel} HTTP 鉴权拒绝 (HTTP ${st})：${sample.error || l2.error || ''}`,
      };
    }
    if (st === 429) {
      return {
        layer: 'l2',
        level: 'warn',
        code: 'UPSTREAM_RATE_LIMIT_429',
        label: ROOT_CAUSE_META.UPSTREAM_RATE_LIMIT_429.label,
        statusCode: st,
        failedLeg: failedLeg?.leg || 'cold',
        summary: `网关 ${legLabel} HTTP 触发 429 限流：${sample.error || l2.error || ''}`,
      };
    }
    return {
      layer: 'l2',
      level: 'crit',
      code: 'GATEWAY_HTTP_ERROR',
      label: ROOT_CAUSE_META.GATEWAY_HTTP_ERROR.label,
      statusCode: st,
      failedLeg: failedLeg?.leg || 'cold',
      summary: `网关 ${legLabel} HTTP 探测异常 (HTTP ${st})：${sample.error || l2.error || ''}`,
    };
  }

  if (l2.warm && l2.keepaliveReused === false) {
    return {
      layer: 'l2',
      level: 'warn',
      code: 'KEEPALIVE_BROKEN',
      label: ROOT_CAUSE_META.KEEPALIVE_BROKEN.label,
      summary: 'HTTP 热复用探测未能复用 TCP/TLS Socket（复用失效，不计入冷热收益）',
    };
  }

  const tlsVal = l2.cold?.tlsMs || 0;
  const tlsWarnLimit = baseline?.tlsP50ms ? Math.max(th.tls_warn_ms || 1200, baseline.tlsP50ms * mult) : (th.tls_warn_ms || 1200);
  if (tlsVal >= (th.tls_crit_ms || 3500)) {
    return {
      layer: 'l2',
      level: 'crit',
      code: 'NET_TLS_SPIKE',
      label: ROOT_CAUSE_META.NET_TLS_SPIKE.label,
      summary: `HTTP 冷连接 TLS 握手 ${tlsVal}ms 超过严重线 ${th.tls_crit_ms || 3500}ms`,
    };
  }
  if (tlsVal >= tlsWarnLimit) {
    return {
      layer: 'l2',
      level: 'warn',
      code: 'NET_TLS_SPIKE',
      label: ROOT_CAUSE_META.NET_TLS_SPIKE.label,
      summary: `HTTP 冷连接 TLS 握手 ${tlsVal}ms 偏高（警告线 ${Math.round(tlsWarnLimit)}ms）`,
    };
  }

  const warmTtfb = l2.warm?.serverTtfbMs ?? l2.cold?.serverTtfbMs ?? null;
  if (warmTtfb != null && warmTtfb >= (th.warm_ttfb_warn_ms || 1200)) {
    return {
      layer: 'l2',
      level: 'warn',
      code: 'NET_TLS_SPIKE',
      label: 'HTTP 响应延迟偏高',
      summary: `HTTP 服务端响应头延迟 ${warmTtfb}ms 超过 ${th.warm_ttfb_warn_ms || 1200}ms`,
    };
  }

  return {
    layer: 'l2',
    level: 'ok',
    code: 'OK',
    label: 'HTTP 网关正常',
    summary: `冷 ${l2.cold?.totalMs ?? '-'}ms${l2.warm ? ` / 热 ${l2.warm.totalMs}ms` : ''} (HTTP ${l2.cold?.statusCode ?? '-'})`,
  };
}

export function diagnoseL3(target, l3, baseline = null) {
  if (!l3) return null;
  const th = target.thresholds || {};
  const mult = th.baseline_multiplier || 2.5;

  if (l3.budgetExhausted) {
    return {
      layer: 'l3',
      level: 'warn',
      code: 'BUDGET_EXHAUSTED',
      label: ROOT_CAUSE_META.BUDGET_EXHAUSTED.label,
      summary: l3.error || '今日模型探测预算已达上限，已跳过自动调用（不标示为正常）',
    };
  }
  if (l3.skipped) return null;
  if (l3.configError) {
    return {
      layer: 'l3',
      level: 'warn',
      code: 'CONFIG_INCOMPLETE',
      label: ROOT_CAUSE_META.CONFIG_INCOMPLETE.label,
      summary: l3.error || '凭据读取失败',
    };
  }

  // 严格分别检查冷连接和热连接，彻底修复“冷 200 + 热 429 误取冷 200”Bug！
  const coldFailed = l3.cold && !l3.cold.ok;
  const warmFailed = l3.warm && !l3.warm.ok;
  if (!l3.ok || coldFailed || warmFailed) {
    const leg = coldFailed ? 'cold' : 'warm';
    const legLabel = leg === 'cold' ? '冷连接' : '热复用';
    const sample = leg === 'cold' ? l3.cold : l3.warm;
    const st = sample?.statusCode || 0;
    const modelTag = l3.model || target?.l3?.model || '-';
    if (st === 401 || st === 403) {
      return {
        layer: 'l3',
        level: 'crit',
        code: 'AUTH_OR_MODEL_DENIED',
        label: ROOT_CAUSE_META.AUTH_OR_MODEL_DENIED.label,
        statusCode: st,
        failedLeg: leg,
        summary: `模型 ${modelTag} ${legLabel}请求被拒绝 (HTTP ${st})：${sample?.error || l3.error || '需核对模型名、请求头与凭据授权'}`,
      };
    }
    if (st === 429) {
      return {
        layer: 'l3',
        level: 'warn',
        code: 'UPSTREAM_RATE_LIMIT_429',
        label: ROOT_CAUSE_META.UPSTREAM_RATE_LIMIT_429.label,
        statusCode: st,
        failedLeg: leg,
        summary: `模型 ${modelTag} ${legLabel}调用触发 429 限流：${sample?.error || l3.error || ''}`,
      };
    }
    if (st >= 200 && st < 300) {
      return {
        layer: 'l3',
        level: 'crit',
        code: 'STREAM_ABORTED_OR_ERROR',
        label: ROOT_CAUSE_META.STREAM_ABORTED_OR_ERROR.label,
        statusCode: st,
        failedLeg: leg,
        summary: `模型 ${modelTag} ${legLabel}流式响应异常终止 (HTTP ${st}, 阶段 ${sample?.stageReached || 'NONE'})：${sample?.error || l3.error || ''}`,
      };
    }
    return {
      layer: 'l3',
      level: 'crit',
      code: 'GATEWAY_HTTP_ERROR',
      label: ROOT_CAUSE_META.GATEWAY_HTTP_ERROR.label,
      statusCode: st,
      failedLeg: leg,
      summary: `模型 ${modelTag} ${legLabel}调用失败 (HTTP ${st})：${sample?.error || l3.error || ''}`,
    };
  }

  if (l3.warm && l3.keepaliveReused === false) {
    return {
      layer: 'l3',
      level: 'warn',
      code: 'KEEPALIVE_BROKEN',
      label: ROOT_CAUSE_META.KEEPALIVE_BROKEN.label,
      summary: '模型热复用调用未能复用 TCP/TLS Socket（复用失效，不计入冷热收益）',
    };
  }

  const warmTtft = l3.warm?.firstVisibleTokenMs ?? l3.warm?.ttftMs ?? l3.cold?.firstVisibleTokenMs ?? l3.cold?.ttftMs ?? null;
  const ttftLimit = baseline?.warmTtftP50ms ? Math.max(th.warm_ttft_warn_ms || 3500, baseline.warmTtftP50ms * mult) : (th.warm_ttft_warn_ms || 3500);
  if (warmTtft != null && warmTtft >= ttftLimit) {
    return {
      layer: 'l3',
      level: 'warn',
      code: 'INFERENCE_PREFILL_SLOW',
      label: ROOT_CAUSE_META.INFERENCE_PREFILL_SLOW.label,
      summary: `模型首次有效内容等待 ${warmTtft}ms 超过阈值 ${Math.round(ttftLimit)}ms`,
    };
  }

  const maxGap = Math.max(l3.cold?.maxChunkGapMs || 0, l3.warm?.maxChunkGapMs || 0);
  if (maxGap >= (th.max_chunk_gap_warn_ms || 1800)) {
    return {
      layer: 'l3',
      level: 'warn',
      code: 'STREAM_RETURN_STALL',
      label: ROOT_CAUSE_META.STREAM_RETURN_STALL.label,
      summary: `模型流式帧间最大停顿 ${maxGap}ms（阈值 ${th.max_chunk_gap_warn_ms || 1800}ms）`,
    };
  }

  const coldDisp = l3.cold?.firstVisibleTokenMs ?? l3.cold?.ttftMs;
  const warmDisp = l3.warm?.firstVisibleTokenMs ?? l3.warm?.ttftMs;
  return {
    layer: 'l3',
    level: 'ok',
    code: 'OK',
    label: '模型调用正常',
    summary: `模型 ${l3.model} 可见首字 冷${coldDisp ?? '-'}ms${l3.warm ? `/热${warmDisp ?? '-'}ms` : ''}`,
  };
}

export function aggregateLayerDiagnoses({ l1Diag = null, l2Diag = null, l3Diag = null }) {
  const candidates = [l3Diag, l2Diag, l1Diag].filter(Boolean);
  if (!candidates.length) {
    return { level: 'unknown', code: 'PENDING', label: '待检测', summary: '尚未执行检测', sourceLayer: null };
  }
  // 严重度优先（crit > warn > ok）；同级时业务层优先（l3 > l2 > l1）
  let worst = candidates[0];
  for (const d of candidates.slice(1)) {
    if ((LEVEL_RANK[d.level] ?? 0) > (LEVEL_RANK[worst.level] ?? 0)) {
      worst = d;
    }
  }
  if (worst.level === 'ok') {
    const parts = [l1Diag, l2Diag, l3Diag].filter(Boolean).map((d) => `${d.layer.toUpperCase()}: ${d.summary}`);
    return {
      level: 'ok',
      code: 'OK',
      label: ROOT_CAUSE_META.OK.label,
      summary: parts.join(' · ') || '各层检测通过',
      sourceLayer: null,
    };
  }
  return {
    level: worst.level,
    code: worst.code,
    label: worst.label,
    summary: worst.summary,
    sourceLayer: worst.layer,
    ...(worst.statusCode !== undefined ? { statusCode: worst.statusCode } : {}),
    ...(worst.failedLeg ? { failedLeg: worst.failedLeg } : {}),
  };
}

export function diagnoseTargetResult(target, { l1 = null, l2 = null, l3 = null }, baseline = null) {
  const l1Diag = diagnoseL1(target, l1, baseline);
  const l2Diag = diagnoseL2(target, l2, baseline);
  const l3Diag = diagnoseL3(target, l3, baseline);
  return aggregateLayerDiagnoses({ l1Diag, l2Diag, l3Diag });
}

// ---------- 完整单目标探测入口（支持 4 种模式 + 向后兼容 layers） ----------
export async function runTargetProbe(target, opts = {}) {
  const {
    mode = null, // 'quick' | 'model_ping' | 'cold_warm' | 'deep' | null
    layers = null,
    funnel = true,
    baseline = null,
    mixedPort = 17890,
    agentsRoot = process.env.AGENTS_ROOT || '',
    secretCache = null,
    rejectUnauthorized = true,
    triggerSource = 'manual',
    runId = null,
    signal = null,
    l3BudgetBlockedReason = null,
  } = opts;

  const startedAt = Date.now();
  let l1 = null, l2 = null, l3 = null;
  let effectiveMode = mode && VALID_PROBE_MODES.includes(mode) ? mode : null;
  const want = new Set();
  let l1SamplesOverride = null;
  let l2ColdWarmOverride = null;
  let l3ColdWarmOverride = null;

  if (effectiveMode === 'quick') {
    // 快速连通性：优先单次 HTTP 探测（同步测出 DNS/TCP/TLS/HTTP，最快 1 次往返）；无 L2 时跑单次 L1
    if (target.l2?.enabled !== false) {
      want.add('l2');
      l2ColdWarmOverride = false;
    } else if (target.l1?.enabled !== false) {
      want.add('l1');
      l1SamplesOverride = 1;
    }
  } else if (effectiveMode === 'model_ping') {
    // 模型快速验活：对启用 L3 的目标仅发 1 次最小模型调用（不跑冷热双发与 L1 多采样）
    if (target.l3?.enabled && target.protocol !== 'none') {
      want.add('l3');
      l3ColdWarmOverride = false;
    } else if (target.l2?.enabled !== false) {
      want.add('l2');
      l2ColdWarmOverride = false;
    }
  } else if (effectiveMode === 'cold_warm') {
    // 冷热复用对照：L2 冷热（2 次请求）+ 若启 L3 则 L3 冷热（2 次请求），跳过冗余 L1 多采样
    if (target.l2?.enabled !== false) {
      want.add('l2');
      l2ColdWarmOverride = true;
    }
    if (target.l3?.enabled && target.protocol !== 'none') {
      want.add('l3');
      l3ColdWarmOverride = true;
    }
  } else if (effectiveMode === 'deep') {
    want.add('l1');
    want.add('l2');
    want.add('l3');
    l2ColdWarmOverride = true;
    l3ColdWarmOverride = true;
  } else {
    const rawLayers = Array.isArray(layers) && layers.length ? layers : ['l1', 'l2', 'l3'];
    for (const s of rawLayers) want.add(String(s).toLowerCase());
    effectiveMode = want.has('l3') ? (want.has('l1') ? 'deep' : 'cold_warm') : 'quick';
  }

  if (want.has('l1') && target.l1?.enabled !== false && !signal?.aborted) {
    l1 = await probeL1PureLink(target, { mixedPort, rejectUnauthorized, samplesOverride: l1SamplesOverride, signal });
  }
  const l1BlocksUpper = funnel && l1 && !l1.reachable;

  if (want.has('l2') && target.l2?.enabled !== false && !l1BlocksUpper && !signal?.aborted) {
    l2 = await probeL2Http(target, { mixedPort, agentsRoot, secretCache, rejectUnauthorized, coldWarmOverride: l2ColdWarmOverride, signal });
  }
  const l2Status = l2?.cold?.statusCode || 0;
  const l2BlocksL3 = funnel && l2 && !l2.ok && (l2Status === 0 || l2Status >= 500 || l2Status === 401 || l2Status === 403);

  if (want.has('l3') && target.l3?.enabled && target.protocol !== 'none' && !l1BlocksUpper && !l2BlocksL3 && !signal?.aborted) {
    if (l3BudgetBlockedReason) {
      l3 = {
        skipped: true,
        budgetExhausted: true,
        ok: false,
        model: target.l3.model,
        protocol: target.protocol,
        error: l3BudgetBlockedReason,
      };
    } else {
      l3 = await probeL3MinimalCall(target, { mixedPort, agentsRoot, secretCache, rejectUnauthorized, coldWarmOverride: l3ColdWarmOverride, signal });
    }
  }

  const layerDiagnoses = {
    l1: diagnoseL1(target, l1, baseline),
    l2: diagnoseL2(target, l2, baseline),
    l3: diagnoseL3(target, l3, baseline),
  };
  const diagnosis = aggregateLayerDiagnoses({
    l1Diag: layerDiagnoses.l1,
    l2Diag: layerDiagnoses.l2,
    l3Diag: layerDiagnoses.l3,
  });

  const configVersion = target.configVersion || computeTargetConfigVersion(target);
  return {
    ts: new Date().toISOString(),
    epochMs: Date.now(),
    durationMs: Date.now() - startedAt,
    runId,
    triggerSource,
    probeMode: effectiveMode,
    configVersion,
    targetId: target.id,
    name: target.name,
    group: target.group,
    route_mode: target.route_mode,
    base_url: target.base_url,
    protocol: target.protocol,
    model: target.l3?.model || '',
    layersRun: [l1 ? 'l1' : null, l2 ? 'l2' : null, l3 && (!l3.skipped || l3.budgetExhausted) ? 'l3' : null].filter(Boolean),
    l1,
    l2,
    l3,
    layerDiagnoses,
    diagnosis,
  };
}
