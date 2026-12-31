/**
 * 网络探测统计聚合、可合并对数延迟直方图、冷热/协议分离与长期稳定性指标工具
 */

export function roundNum(val, digits = 1) {
  if (val === null || val === undefined || !Number.isFinite(val)) return null;
  const factor = 10 ** digits;
  return Math.round(val * factor) / factor;
}

/**
 * 升序 nearest-rank 分位数: sorted[max(0, ceil(q*n)-1)]
 */
export function percentileFromSorted(sorted, q) {
  if (!Array.isArray(sorted) || sorted.length === 0) return null;
  const n = sorted.length;
  const idx = Math.max(0, Math.min(n - 1, Math.ceil(q * n) - 1));
  return sorted[idx];
}

export function percentile(values, q) {
  const nums = (values || []).filter((v) => Number.isFinite(v));
  if (nums.length === 0) return null;
  nums.sort((a, b) => a - b);
  return percentileFromSorted(nums, q);
}

/**
 * 固定精细分层边界覆盖 0–60000ms，用于跨时间桶无失真合并分位数。
 */
function buildHistogramBounds() {
  const bounds = [];
  const pushRange = (start, end, step) => {
    for (let v = start + step; v <= end; v += step) bounds.push(v);
  };
  pushRange(0, 20, 1);         // 1..20 (20)
  pushRange(20, 100, 2);       // 22..100 (40)
  pushRange(100, 300, 5);      // 105..300 (40)
  pushRange(300, 1000, 20);    // 320..1000 (35)
  pushRange(1000, 3000, 50);   // 1050..3000 (40)
  pushRange(3000, 10000, 250); // 3250..10000 (28)
  pushRange(10000, 30000, 1000); // 11000..30000 (20)
  pushRange(30000, 60000, 3000); // 33000..60000 (10)
  return bounds;
}

export const HISTOGRAM_BOUNDS_MS = Object.freeze(buildHistogramBounds());

function findBinIndex(ms) {
  let lo = 0;
  let hi = HISTOGRAM_BOUNDS_MS.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (HISTOGRAM_BOUNDS_MS[mid] < ms) lo = mid + 1;
    else hi = mid;
  }
  return lo; // === length 表示 > 60000ms 的溢出桶
}

export function createHistogram() {
  return {
    v: 1,
    n: 0,
    min: null,
    max: null,
    sum: 0,
    bins: {},
  };
}

export function addToHistogram(hist, ms) {
  if (!hist || typeof hist !== 'object') return hist;
  const val = Number(ms);
  if (!Number.isFinite(val) || val < 0) return hist;
  const idx = findBinIndex(val);
  if (!hist.bins || typeof hist.bins !== 'object') hist.bins = {};
  const key = String(idx);
  hist.bins[key] = (Number(hist.bins[key]) || 0) + 1;
  hist.n = (Number(hist.n) || 0) + 1;
  hist.sum = (Number(hist.sum) || 0) + val;
  hist.min = hist.min === null || hist.min === undefined ? val : Math.min(hist.min, val);
  hist.max = hist.max === null || hist.max === undefined ? val : Math.max(hist.max, val);
  return hist;
}

export function parseHistogram(raw) {
  if (!raw) return null;
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
      return null;
    }
  }
  return typeof raw === 'object' ? raw : null;
}

export function serializeHistogram(hist) {
  if (!hist || !hist.n) return null;
  return JSON.stringify({
    v: 1,
    n: Math.trunc(hist.n),
    min: roundNum(hist.min, 2),
    max: roundNum(hist.max, 2),
    sum: roundNum(hist.sum, 2),
    bins: hist.bins || {},
  });
}

export function mergeHistograms(hists) {
  const merged = createHistogram();
  for (const item of hists || []) {
    const h = parseHistogram(item);
    if (!h || !Number(h.n)) continue;
    merged.n += Number(h.n) || 0;
    merged.sum += Number(h.sum) || 0;
    if (Number.isFinite(h.min)) merged.min = merged.min === null ? h.min : Math.min(merged.min, h.min);
    if (Number.isFinite(h.max)) merged.max = merged.max === null ? h.max : Math.max(merged.max, h.max);
    if (h.bins && typeof h.bins === 'object') {
      for (const [k, cnt] of Object.entries(h.bins)) {
        const c = Number(cnt) || 0;
        if (c > 0) merged.bins[k] = (merged.bins[k] || 0) + c;
      }
    }
  }
  return merged;
}

export function histogramPercentile(rawHist, q) {
  const hist = parseHistogram(rawHist);
  if (!hist || !Number(hist.n) || hist.n <= 0) return null;
  const clampedQ = Math.max(0, Math.min(1, Number(q) || 0));
  if (hist.n === 1 && Number.isFinite(hist.min)) return roundNum(hist.min, 1);
  if (clampedQ <= 0 && Number.isFinite(hist.min)) return roundNum(hist.min, 1);
  if (clampedQ >= 1 && Number.isFinite(hist.max)) return roundNum(hist.max, 1);

  const targetRank = Math.max(1, Math.min(hist.n, Math.ceil(clampedQ * hist.n)));
  const binKeys = Object.keys(hist.bins || {})
    .map((k) => Number(k))
    .filter((k) => Number.isInteger(k) && k >= 0)
    .sort((a, b) => a - b);

  let cumulative = 0;
  for (const idx of binKeys) {
    const count = Number(hist.bins[String(idx)]) || 0;
    if (count <= 0) continue;
    if (cumulative + count >= targetRank) {
      const upper = idx < HISTOGRAM_BOUNDS_MS.length ? HISTOGRAM_BOUNDS_MS[idx] : (Number.isFinite(hist.max) ? hist.max : 60000);
      const lower = idx === 0 ? 0 : HISTOGRAM_BOUNDS_MS[idx - 1];
      const posInBin = (targetRank - cumulative) / count;
      let est = lower + (upper - lower) * posInBin;
      if (Number.isFinite(hist.min)) est = Math.max(est, hist.min);
      if (Number.isFinite(hist.max)) est = Math.min(est, hist.max);
      return roundNum(est, 1);
    }
    cumulative += count;
  }
  return Number.isFinite(hist.max) ? roundNum(hist.max, 1) : null;
}

/**
 * RFC 3550 风格相邻请求耗时平滑波动均值: J += (|d| - J) / 16
 * 注意：衡量的是应用层请求耗时波动，不等同于 ICMP/RTP 网络包抖动。
 */
export function computeJitter(values) {
  const nums = (values || []).filter((v) => Number.isFinite(v));
  if (nums.length === 0) return null;
  if (nums.length === 1) return 0;
  let jitter = 0;
  for (let i = 1; i < nums.length; i += 1) {
    const diff = Math.abs(nums[i] - nums[i - 1]);
    jitter += (diff - jitter) / 16;
  }
  return jitter;
}

/**
 * 中位绝对偏差 (Median Absolute Deviation)
 */
export function computeMad(values, medianVal = null) {
  const nums = (values || []).filter((v) => Number.isFinite(v));
  if (nums.length === 0) return null;
  const med = Number.isFinite(medianVal) ? medianVal : percentile(nums, 0.5);
  if (!Number.isFinite(med)) return null;
  const devs = nums.map((v) => Math.abs(v - med)).sort((a, b) => a - b);
  return percentileFromSorted(devs, 0.5);
}

/**
 * Apdex 评分: (satisfied + tolerating / 2) / total
 */
export function computeApdex(totalMsValues, failCount = 0, thresholdMs = 300) {
  const t = Number.isFinite(thresholdMs) && thresholdMs > 0 ? thresholdMs : 300;
  const okNums = (totalMsValues || []).filter((v) => Number.isFinite(v));
  const total = okNums.length + Math.max(0, Number(failCount) || 0);
  if (total === 0) return null;
  let satisfied = 0;
  let tolerating = 0;
  for (const v of okNums) {
    if (v <= t) satisfied += 1;
    else if (v <= 4 * t) tolerating += 1;
  }
  return roundNum((satisfied + tolerating * 0.5) / total, 4);
}

export function isRemoteTcpSample(sample) {
  if (!sample || sample.layer !== 'tcp') return false;
  if (sample.isRemoteRtt === false) return false;
  if (sample.probeKind === 'local_proxy_ack' || sample.probeMethod === 'local_proxy_ack') return false;
  return true;
}

export function isLocalProxyAckSample(sample) {
  if (!sample) return false;
  return (
    sample.layer === 'local_proxy'
    || sample.probeKind === 'local_proxy_ack'
    || sample.probeMethod === 'local_proxy_ack'
  );
}

const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);

export function classifyError(err, httpCode = null, { expectedStatus = null, allowRedirect = true } = {}) {
  if (!err) {
    if (httpCode === null || httpCode === undefined) return 'ok';
    if (REDIRECT_CODES.has(httpCode) && !allowRedirect) return 'unexpected_redirect';
    if (Array.isArray(expectedStatus) && expectedStatus.length > 0) {
      return expectedStatus.includes(httpCode) ? 'ok' : 'http_status';
    }
    if (httpCode >= 200 && httpCode < 400) return 'ok';
    return 'http_status';
  }
  const code = String(err.code || '').toUpperCase();
  const msg = String(err.message || err || '').toLowerCase();
  if (code === 'UNEXPECTED_REDIRECT' || /unexpected_redirect|重定向/.test(msg)) return 'unexpected_redirect';
  if (code === 'BODY_MISMATCH') return 'body_mismatch';
  if (code === 'EXIT_LOC_MISMATCH') return 'exit_loc_mismatch';
  if (code === 'PROXY_ERR' || /proxy connect|proxy tunnel|代理/.test(msg)) return 'proxy_err';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN' || /getaddrinfo|dns/.test(msg)) return 'dns';
  if (code === 'ECONNREFUSED' || /econnrefused|connection refused/.test(msg)) return 'tcp_refused';
  if (code === 'ETIMEDOUT' && /connect|tcp/.test(msg)) return 'tcp_timeout';
  if (code === 'ERR_TLS_CERT_ALTNAME_INVALID' || code.startsWith('CERT_') || code.includes('TLS') || code.includes('SSL') || /tls|ssl|handshake|certificate|alpn|wrong version number/.test(msg)) return 'tls';
  if (code === 'ABORT_ERR' || code === 'UND_ERR_CONNECT_TIMEOUT' || /timeout|timed out|aborted/.test(msg)) return 'timeout';
  if (code === 'ECONNRESET' || code === 'EPIPE' || /socket hang up|econnreset/.test(msg)) return 'proxy_err';
  return 'proxy_err';
}

const VALID_AMPLIFICATION_SOURCES = new Set(['vps_tcp', 'direct_tcp', 'direct_vps_tcp', 'tcp_connect']);

/**
 * 计算 HTTP 冷建连耗时与真实远端 TCP RTT 的放大比。
 * 严格门禁：严禁使用 local_proxy_ack 作为分母；且分母必须 >= 1ms。
 */
export function computeAmplificationWithMeta(httpColdP50, tcpRttP50, baseRttSource = null) {
  if (baseRttSource === 'local_proxy_ack' || baseRttSource === 'local_proxy') {
    return {
      ratio: null,
      note: '当前仅有本地代理响应（local_proxy_ack），非真实远端 TCP RTT，不计算放大比',
    };
  }
  if (baseRttSource && !VALID_AMPLIFICATION_SOURCES.has(baseRttSource)) {
    return {
      ratio: null,
      note: `基准来源 (${baseRttSource}) 非真实远端 TCP RTT，不计算放大比`,
    };
  }
  if (!Number.isFinite(httpColdP50)) {
    return { ratio: null, note: '缺少冷建连 HTTPS 样本，不计算放大比' };
  }
  if (!Number.isFinite(tcpRttP50)) {
    return { ratio: null, note: '缺少真实远端 TCP RTT 基准（vps_tcp / direct_tcp），不计算放大比' };
  }
  if (tcpRttP50 < 1) {
    return { ratio: null, note: '远端 TCP RTT 小于 1ms，放大比无统计意义' };
  }
  return {
    ratio: roundNum(httpColdP50 / tcpRttP50, 2),
    note: null,
  };
}

export function computeAmplificationRatio(httpColdP50, tcpRttP50, baseRttSource = null) {
  return computeAmplificationWithMeta(httpColdP50, tcpRttP50, baseRttSource).ratio;
}

export function computePhaseStats(values) {
  const nums = (values || []).filter((v) => Number.isFinite(v) && v >= 0);
  if (nums.length === 0) return { p50: null, p90: null, avg: null };
  nums.sort((a, b) => a - b);
  const avg = nums.reduce((acc, v) => acc + v, 0) / nums.length;
  return {
    p50: roundNum(percentileFromSorted(nums, 0.5), 1),
    p90: roundNum(percentileFromSorted(nums, 0.9), 1),
    avg: roundNum(avg, 1),
  };
}

export function computePhaseBreakdown(samples) {
  const okHttp = (samples || []).filter((s) => s.ok && s.layer === 'http');
  const coldHttp = okHttp.filter((s) => !s.reusedSocket);
  // 优先基于冷连接样本计算建连分阶段耗时，避免 Keep-Alive 复用连接的 0ms 拉低 DNS/TCP/TLS P50；无冷连接时回退全部 ok HTTP 样本。
  const basis = coldHttp.length > 0 ? coldHttp : okHttp;
  return {
    dnsMs: computePhaseStats(basis.map((s) => s.dnsMs)),
    tcpMs: computePhaseStats(basis.map((s) => s.tcpMs)),
    tlsMs: computePhaseStats(basis.map((s) => s.tlsMs)),
    ttfbMs: computePhaseStats(basis.map((s) => s.ttfbMs)),
    totalMs: computePhaseStats(basis.map((s) => s.totalMs)),
    ttfbIsCumulative: true,
    note: 'TTFB 为从请求发起到收到首字节的累计耗时，不与 DNS/TCP/TLS 相加',
  };
}

function computeSingleBucketStats(rows, apdexThresholdMs = 300) {
  const sampleCount = rows.length;
  const okRows = rows.filter((s) => Boolean(s.ok));
  const failRows = rows.filter((s) => !s.ok);
  const successCount = okRows.length;
  const failCount = failRows.length;

  const errorDistribution = {};
  for (const row of failRows) {
    const key = String(row.errorClass || 'proxy_err');
    errorDistribution[key] = (errorDistribution[key] || 0) + 1;
  }

  const okTotalsChrono = okRows
    .map((s) => Number(s.totalMs))
    .filter((v) => Number.isFinite(v) && v >= 0);
  const sorted = [...okTotalsChrono].sort((a, b) => a - b);

  const avg = sorted.length > 0 ? sorted.reduce((acc, v) => acc + v, 0) / sorted.length : null;
  const p25 = percentileFromSorted(sorted, 0.25);
  const p50 = percentileFromSorted(sorted, 0.5);
  const p55 = percentileFromSorted(sorted, 0.55);
  const p75 = percentileFromSorted(sorted, 0.75);
  const p90 = percentileFromSorted(sorted, 0.9);
  const p95 = percentileFromSorted(sorted, 0.95);
  const p99 = percentileFromSorted(sorted, 0.99);
  const iqr = p75 !== null && p25 !== null ? p75 - p25 : null;
  const mad = computeMad(sorted, p50);
  const variation = roundNum(computeJitter(okTotalsChrono), 1);

  return {
    sampleCount,
    successCount,
    failCount,
    successRate: sampleCount > 0 ? roundNum(successCount / sampleCount, 4) : null,
    failRate: sampleCount > 0 ? roundNum(failCount / sampleCount, 4) : null,
    minMs: sorted.length > 0 ? roundNum(sorted[0], 1) : null,
    maxMs: sorted.length > 0 ? roundNum(sorted[sorted.length - 1], 1) : null,
    avgMs: roundNum(avg, 1),
    p50Ms: roundNum(p50, 1),
    p55Ms: roundNum(p55, 1),
    p75Ms: roundNum(p75, 1),
    p90Ms: roundNum(p90, 1),
    p95Ms: roundNum(p95, 1),
    p99Ms: roundNum(p99, 1),
    iqrMs: roundNum(iqr, 1),
    madMs: roundNum(mad, 1),
    latencyVariationMs: variation,
    jitterMs: variation,
    apdex: computeApdex(okTotalsChrono, failCount, apdexThresholdMs),
    errorDistribution,
  };
}

/**
 * 计算长期稳定性指标（HTTP 优先，绝不被 TCP 探活冲淡可用率）
 */
export function computeStabilityMetrics(
  samples,
  {
    nowMs = Date.now(),
    windowSec = 86400,
    expectedIntervalSec = null,
    slowThresholdMs = 1000,
  } = {},
) {
  const rows = [...(Array.isArray(samples) ? samples : [])]
    .sort((a, b) => (Number(a.epochMs) || 0) - (Number(b.epochMs) || 0));
  const httpRows = rows.filter((s) => s.layer === 'http');
  const tcpRows = rows.filter((s) => isRemoteTcpSample(s));
  const httpOk = httpRows.filter((s) => Boolean(s.ok));
  const httpFail = httpRows.filter((s) => !s.ok);

  const availabilityRate = httpRows.length > 0 ? roundNum(httpOk.length / httpRows.length, 4) : null;
  const tcpAvailabilityRate = tcpRows.length > 0
    ? roundNum(tcpRows.filter((s) => Boolean(s.ok)).length / tcpRows.length, 4)
    : null;
  const timeoutCount = httpFail.filter((s) => s.errorClass === 'timeout' || s.errorClass === 'tcp_timeout').length;
  const timeoutRate = httpRows.length > 0 ? roundNum(timeoutCount / httpRows.length, 4) : null;

  let consecutiveFailures = 0;
  for (let i = httpRows.length - 1; i >= 0; i -= 1) {
    if (!httpRows[i].ok) consecutiveFailures += 1;
    else break;
  }

  let lastFailureAt = null;
  let lastRecoveryAt = null;
  for (let i = 0; i < httpRows.length; i += 1) {
    const cur = httpRows[i];
    if (!cur.ok) {
      lastFailureAt = cur.ts || (Number.isFinite(cur.epochMs) ? new Date(cur.epochMs).toISOString() : null);
    } else if (i > 0 && !httpRows[i - 1].ok) {
      lastRecoveryAt = cur.ts || (Number.isFinite(cur.epochMs) ? new Date(cur.epochMs).toISOString() : null);
    }
  }

  const maxStepSec = Math.max(expectedIntervalSec ? expectedIntervalSec * 3 : 600, 600);
  const cutoff24h = nowMs - 86400 * 1000;
  const cutoff7d = nowMs - 7 * 86400 * 1000;

  // 24h 累计中断与单次最长中断
  let downtimeSec24h = 0;
  let maxOutageSec24h = 0;
  let currentOutageSec = 0;
  const rows24h = httpRows.filter((s) => Number.isFinite(s.epochMs) && s.epochMs >= cutoff24h);
  for (let i = 0; i < rows24h.length; i += 1) {
    const cur = rows24h[i];
    if (!cur.ok) {
      const nextEpoch = i + 1 < rows24h.length ? rows24h[i + 1].epochMs : nowMs;
      const stepSec = Math.max(0, Math.min(maxStepSec, (nextEpoch - cur.epochMs) / 1000));
      downtimeSec24h += stepSec;
      currentOutageSec += stepSec;
      if (currentOutageSec > maxOutageSec24h) maxOutageSec24h = currentOutageSec;
    } else {
      currentOutageSec = 0;
    }
  }

  // 7d 中断次数与 MTTR
  const rows7d = httpRows.filter((s) => Number.isFinite(s.epochMs) && s.epochMs >= cutoff7d);
  let outageCount7d = 0;
  let inOutage = false;
  let outageStartMs = null;
  const recoveryDurationsSec = [];
  for (let i = 0; i < rows7d.length; i += 1) {
    const cur = rows7d[i];
    if (!cur.ok && !inOutage) {
      inOutage = true;
      outageStartMs = cur.epochMs;
      outageCount7d += 1;
    } else if (cur.ok && inOutage) {
      inOutage = false;
      if (outageStartMs !== null && cur.epochMs >= outageStartMs) {
        recoveryDurationsSec.push((cur.epochMs - outageStartMs) / 1000);
      }
      outageStartMs = null;
    }
  }
  const mttrSec = recoveryDurationsSec.length > 0
    ? roundNum(recoveryDurationsSec.reduce((a, b) => a + b, 0) / recoveryDurationsSec.length, 1)
    : null;

  const okTotals = httpOk.map((s) => Number(s.totalMs)).filter((v) => Number.isFinite(v) && v >= 0);
  const p50 = percentile(okTotals, 0.5);
  const p90 = percentile(okTotals, 0.9);
  const p90ToP50Ratio = (p50 !== null && p90 !== null && p50 >= 0.1) ? roundNum(p90 / p50, 2) : null;

  const effSlowThreshold = Number.isFinite(slowThresholdMs) && slowThresholdMs > 0 ? slowThresholdMs : 1000;
  const slowCount = okTotals.filter((v) => v > effSlowThreshold).length;
  const slowRequestRate = okTotals.length > 0 ? roundNum(slowCount / okTotals.length, 4) : null;

  let probeCoverage = null;
  if (Number.isFinite(expectedIntervalSec) && expectedIntervalSec > 0 && Number.isFinite(windowSec) && windowSec > 0) {
    const expectedCount = windowSec / expectedIntervalSec;
    probeCoverage = expectedCount > 0 ? roundNum(Math.min(1, httpRows.length / expectedCount), 4) : null;
  }

  let exitIpChangeCount = 0;
  let prevIp = null;
  for (const s of rows) {
    const ip = s.exitIp ? String(s.exitIp).trim() : null;
    if (!ip) continue;
    if (prevIp && prevIp !== ip) exitIpChangeCount += 1;
    prevIp = ip;
  }

  const reusedCount = httpRows.filter((s) => Boolean(s.reusedSocket)).length;
  const connectionReuseRate = httpRows.length > 0 ? roundNum(reusedCount / httpRows.length, 4) : null;

  return {
    availabilityRate,
    tcpAvailabilityRate,
    httpSampleCount: httpRows.length,
    tcpSampleCount: tcpRows.length,
    timeoutRate,
    consecutiveFailures,
    lastFailureAt,
    lastRecoveryAt,
    downtimeSec24h: roundNum(downtimeSec24h, 1),
    maxOutageSec24h: roundNum(maxOutageSec24h, 1),
    outageCount7d,
    mttrSec,
    p90ToP50Ratio,
    slowRequestRate,
    slowThresholdMs: effSlowThreshold,
    probeCoverage,
    exitIpChangeCount,
    connectionReuseRate,
  };
}

/**
 * 综合统计计算（同时分离 cold/warm 与 tcp/http，严格区分请求失败率与延迟波动）
 */
export function computeStats(samples, opts = {}) {
  const {
    apdexThresholdMs = 300,
    tcpRttP50 = null,
    tcpRttSource = null,
    nowMs = Date.now(),
    windowSec = 86400,
    expectedIntervalSec = null,
    slowThresholdMs = 1000,
  } = opts;

  const rows = Array.isArray(samples) ? samples : [];
  const core = computeSingleBucketStats(rows, apdexThresholdMs);

  const httpRows = rows.filter((s) => s.layer === 'http');
  const coldRows = httpRows.filter((s) => !s.reusedSocket);
  const warmRows = httpRows.filter((s) => Boolean(s.reusedSocket));
  const remoteTcpRows = rows.filter((s) => isRemoteTcpSample(s));
  const localProxyRows = rows.filter((s) => isLocalProxyAckSample(s));

  const coldStats = computeSingleBucketStats(coldRows, apdexThresholdMs);
  const warmStats = computeSingleBucketStats(warmRows, apdexThresholdMs);
  const tcpStats = computeSingleBucketStats(remoteTcpRows, apdexThresholdMs);
  const httpStats = computeSingleBucketStats(httpRows, apdexThresholdMs);

  const httpColdOk = coldRows
    .filter((s) => s.ok)
    .map((s) => Number(s.totalMs))
    .filter((v) => Number.isFinite(v) && v >= 0);
  const httpColdP50 = httpColdOk.length > 0 ? percentile(httpColdOk, 0.5) : null;

  const remoteTcpOk = remoteTcpRows
    .filter((s) => s.ok)
    .map((s) => Number(s.totalMs))
    .filter((v) => Number.isFinite(v) && v >= 0);

  let effectiveTcpP50 = null;
  let effectiveTcpSource = tcpRttSource || null;
  if (Number.isFinite(tcpRttP50)) {
    effectiveTcpP50 = tcpRttP50;
  } else if (remoteTcpOk.length > 0) {
    effectiveTcpP50 = percentile(remoteTcpOk, 0.5);
    effectiveTcpSource = remoteTcpRows.find((s) => s.ok && (s.probeKind === 'vps_tcp' || s.probeMethod === 'direct_vps_tcp'))
      ? 'vps_tcp'
      : 'direct_tcp';
  } else if (localProxyRows.length > 0 && !effectiveTcpSource) {
    effectiveTcpSource = 'local_proxy_ack';
  }

  const amp = computeAmplificationWithMeta(httpColdP50, effectiveTcpP50, effectiveTcpSource);
  const stability = computeStabilityMetrics(rows, {
    nowMs,
    windowSec,
    expectedIntervalSec,
    slowThresholdMs,
  });

  return {
    ...core,
    latencyVariationNote: '应用层请求耗时相邻波动，非网络包抖动',
    httpSuccessRate: httpStats.successRate,
    httpFailRate: httpStats.failRate,
    tcpSuccessRate: tcpStats.successRate,
    tcpFailRate: tcpStats.failRate,
    amplificationRatio: amp.ratio,
    amplificationNote: amp.note,
    baseRttSource: effectiveTcpSource,
    coldStats,
    warmStats,
    tcpStats,
    httpStats,
    stability,
  };
}

/**
 * 向后兼容导出名
 */
export function computeStatsSummary(samples, opts = {}) {
  return computeStats(samples, opts);
}
