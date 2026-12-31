import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  addToHistogram,
  computeAmplificationWithMeta,
  computeJitter,
  computePhaseBreakdown,
  computeStabilityMetrics,
  computeStats,
  createHistogram,
  histogramPercentile,
  isLocalProxyAckSample,
  isRemoteTcpSample,
  mergeHistograms,
  parseHistogram,
  percentile,
  roundNum,
  serializeHistogram,
} from './monitor-stats.mjs';

const WINDOW_SEC_MAP = {
  '1h': 3600,
  '6h': 6 * 3600,
  '24h': 24 * 3600,
  '7d': 7 * 86400,
  '30d': 30 * 86400,
  '365d': 365 * 86400,
};

const SERIES_BUCKET_SEC_MAP = {
  '1h': 60,
  '6h': 300,
  '24h': 900,
  '7d': 3600,
  '30d': 21600,
  '365d': 86400,
};

const BUCKET_5M_MS = 5 * 60 * 1000;
const BUCKET_1H_MS = 60 * 60 * 1000;
const RECENT_AVAILABILITY_WINDOW_MS = 5 * 60 * 1000;

// 当前可用性窗口（近 5 分钟）：与历史统计窗口解耦，故障与恢复都能快速反映在“当前状态”里。
function summarizeRecentHttp(items, nowMs, recentWindowMs = RECENT_AVAILABILITY_WINDOW_MS) {
  const sinceMs = nowMs - recentWindowMs;
  const recentItems = (items || []).filter((s) => Number(s.epochMs) >= sinceMs);
  const httpItems = recentItems.filter((s) => s.layer === 'http');
  const okItems = httpItems.filter((s) => s.ok);
  const failItems = httpItems.filter((s) => !s.ok);
  const totals = okItems.map((s) => s.totalMs).filter(Number.isFinite);
  const lastHttp = httpItems.length > 0 ? httpItems[httpItems.length - 1] : null;
  let consecutiveFailures = 0;
  for (let i = httpItems.length - 1; i >= 0; i -= 1) {
    if (!httpItems[i].ok) consecutiveFailures += 1;
    else break;
  }
  return {
    windowSec: Math.round(recentWindowMs / 1000),
    sampleCount: recentItems.length,
    httpSampleCount: httpItems.length,
    httpSuccessCount: okItems.length,
    httpFailCount: failItems.length,
    httpSuccessRate: httpItems.length > 0 ? roundNum(okItems.length / httpItems.length, 4) : null,
    httpTotalP50Ms: totals.length ? roundNum(percentile(totals, 0.5), 1) : null,
    httpTotalP90Ms: totals.length ? roundNum(percentile(totals, 0.9), 1) : null,
    lastHttpOk: lastHttp ? Boolean(lastHttp.ok) : null,
    lastHttpAt: lastHttp?.ts || (lastHttp?.epochMs ? new Date(lastHttp.epochMs).toISOString() : null),
    lastErrorClass: lastHttp && !lastHttp.ok ? (lastHttp.errorClass || null) : null,
    consecutiveFailures,
  };
}

function resolveCurrentStatus({ recent, stale, fallback = 'unknown' }) {
  if (stale) return 'unknown';
  if (!recent || recent.httpSampleCount === 0) return fallback;
  const rate = recent.httpSuccessRate;
  if (recent.consecutiveFailures >= 3) return 'down';
  if (recent.lastHttpOk === false || (rate !== null && rate < 0.99)) return 'degraded';
  return 'ok';
}

function parseJsonSafe(raw, fallback = null) {
  if (!raw || typeof raw !== 'string') return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function rowToSample(row) {
  const probeKind = row.probe_kind || row.layer || 'http';
  const probeMethod = row.probe_method || null;
  const isRemoteRtt = row.is_remote_rtt === null || row.is_remote_rtt === undefined
    ? (row.layer === 'tcp' && probeKind !== 'local_proxy_ack' && probeMethod !== 'local_proxy_ack')
    : Boolean(row.is_remote_rtt);
  return {
    id: row.id,
    ts: row.ts,
    epochMs: row.epoch_ms,
    targetId: row.target_id,
    nodeName: row.node_name || null,
    layer: row.layer,
    probeKind,
    ok: Boolean(row.ok),
    httpCode: row.http_code ?? null,
    bytes: row.bytes ?? null,
    reusedSocket: Boolean(row.reused_socket),
    dnsMs: row.dns_ms ?? null,
    tcpMs: row.tcp_ms ?? null,
    tlsMs: row.tls_ms ?? null,
    ttfbMs: row.ttfb_ms ?? null,
    totalMs: row.total_ms ?? null,
    baseRttMs: row.base_rtt_ms ?? null,
    amplificationRatio: row.amplification_ratio ?? null,
    errorClass: row.error_class || (row.ok ? 'ok' : 'proxy_err'),
    errorMessage: row.error_message || null,
    remoteIp: row.remote_ip || null,
    triggerSource: row.trigger_source || 'scheduled',
    actualChain: parseJsonSafe(row.actual_chain_json, null),
    policyGroup: row.policy_group || null,
    routingMode: row.routing_mode || null,
    entryKind: row.entry_kind || null,
    exitNic: row.exit_nic || null,
    configVersion: row.config_version || null,
    probeMethod,
    isRemoteRtt,
    expectedStatus: parseJsonSafe(row.expected_status, null),
    redirectBlocked: Boolean(row.redirect_blocked),
    redirectLocation: row.redirect_location || null,
    actualUrl: row.actual_url || null,
    exitIp: row.exit_ip || null,
    exitLoc: row.exit_loc || null,
    exitColo: row.exit_colo || null,
    httpProto: row.http_proto || null,
  };
}

function rowToEvent(row) {
  return {
    id: row.id,
    epochMs: row.epoch_ms,
    ts: row.ts,
    kind: row.kind,
    severity: row.severity || 'info',
    targetId: row.target_id || null,
    nodeName: row.node_name || null,
    title: row.title,
    detail: parseJsonSafe(row.detail_json, null),
  };
}

function avgFinite(nums) {
  const valid = (nums || []).filter((v) => Number.isFinite(v));
  if (valid.length === 0) return null;
  return roundNum(valid.reduce((a, b) => a + b, 0) / valid.length, 2);
}

function mergeErrorDists(dists) {
  const out = {};
  for (const d of dists || []) {
    if (!d || typeof d !== 'object') continue;
    for (const [k, v] of Object.entries(d)) {
      const n = Number(v) || 0;
      if (n > 0) out[k] = (out[k] || 0) + n;
    }
  }
  return out;
}

function buildBucketSeriesFromSamples(rows, bucketSizeMs) {
  const groups = new Map();
  for (const s of rows) {
    const bucketEpoch = Math.floor(s.epochMs / bucketSizeMs) * bucketSizeMs;
    if (!groups.has(bucketEpoch)) groups.set(bucketEpoch, []);
    groups.get(bucketEpoch).push(s);
  }
  const sortedKeys = [...groups.keys()].sort((a, b) => a - b);
  return sortedKeys.map((bucketMs) => {
    const items = groups.get(bucketMs);
    const okItems = items.filter((x) => x.ok);
    const tcpTotals = okItems.filter((x) => isRemoteTcpSample(x)).map((x) => x.totalMs).filter(Number.isFinite);
    const httpColdTotals = okItems.filter((x) => x.layer === 'http' && !x.reusedSocket).map((x) => x.totalMs).filter(Number.isFinite);
    const httpAllTotals = okItems.filter((x) => x.layer === 'http').map((x) => x.totalMs).filter(Number.isFinite);
    const tcpRttMs = tcpTotals.length > 0 ? roundNum(percentile(tcpTotals, 0.5), 1) : null;
    const httpTotalMs = httpAllTotals.length > 0 ? roundNum(percentile(httpAllTotals, 0.5), 1) : null;
    const httpColdP50 = httpColdTotals.length > 0 ? percentile(httpColdTotals, 0.5) : null;
    const sum = computeStats(items, { tcpRttP50: tcpRttMs });
    return {
      ts: new Date(bucketMs).toISOString(),
      epochMs: bucketMs,
      sampleCount: items.length,
      successCount: okItems.length,
      failCount: items.length - okItems.length,
      minMs: sum.minMs,
      maxMs: sum.maxMs,
      avgMs: sum.avgMs,
      p50Ms: sum.p50Ms,
      p55Ms: sum.p55Ms,
      p90Ms: sum.p90Ms,
      p95Ms: sum.p95Ms,
      p99Ms: sum.p99Ms,
      latencyVariationMs: sum.latencyVariationMs,
      jitterMs: sum.jitterMs,
      tcpRttMs,
      httpTotalMs,
      amplificationRatio: computeAmplificationWithMeta(
        httpColdP50,
        tcpRttMs,
        tcpRttMs !== null ? 'direct_tcp' : null,
      ).ratio,
      failRate: sum.failRate,
      source: 'raw',
    };
  });
}

function buildHistogramFromSamples(samples) {
  const h = createHistogram();
  for (const s of samples || []) {
    if (s.ok && Number.isFinite(s.totalMs) && s.totalMs >= 0) addToHistogram(h, s.totalMs);
  }
  return h;
}

function getBucketCountsForConnMode(row, connMode = 'all') {
  if (connMode === 'cold') {
    const sampleCount = Number(row.cold_count || 0);
    const okCount = Number(row.cold_ok_count || 0);
    return {
      sampleCount,
      okCount,
      failCount: Math.max(0, sampleCount - okCount),
      hist: parseHistogram(row.hist_cold_json),
    };
  }
  if (connMode === 'warm') {
    const sampleCount = Number(row.warm_count || 0);
    const okCount = Number(row.warm_ok_count || 0);
    return {
      sampleCount,
      okCount,
      failCount: Math.max(0, sampleCount - okCount),
      hist: parseHistogram(row.hist_warm_json),
    };
  }
  const sampleCount = Number(row.sample_count || 0);
  const okCount = Number(row.ok_count || 0);
  const failCount = Number(row.fail_count || Math.max(0, sampleCount - okCount));
  return {
    sampleCount,
    okCount,
    failCount,
    hist: parseHistogram(row.hist_json),
  };
}

function aggregateMergedUnit({ bucketRows, rawRows, connMode = 'all', apdexThresholdMs = 300, tcpRttP50 = null, tcpRttSource = null, nowMs = Date.now(), windowSec = 86400, expectedIntervalSec = null, slowThresholdMs = 1000 }) {
  const rawStats = computeStats(rawRows, {
    apdexThresholdMs,
    tcpRttP50,
    tcpRttSource,
    nowMs,
    windowSec,
    expectedIntervalSec,
    slowThresholdMs,
  });

  if (bucketRows.length === 0) {
    return {
      stats: rawStats,
      percentileSource: 'exact_raw',
      bucketSampleCount: 0,
      rawSampleCount: rawRows.length,
    };
  }

  let bSampleCount = 0;
  let bOkCount = 0;
  let bFailCount = 0;
  let bTimeoutCount = 0;
  let bSlowCount = 0;
  let bSumTotal = 0;
  let bSumCount = 0;
  const bHists = [];
  let missingHist = false;
  const bMins = [];
  const bMaxs = [];
  const bErrorDists = [];
  const bLegacyP50 = [];
  const bLegacyP55 = [];
  const bLegacyP75 = [];
  const bLegacyP90 = [];
  const bLegacyP95 = [];
  const bLegacyP99 = [];
  const bAmps = [];
  const bJitters = [];

  for (const r of bucketRows) {
    const c = getBucketCountsForConnMode(r, connMode);
    if (c.sampleCount <= 0) continue;
    bSampleCount += c.sampleCount;
    bOkCount += c.okCount;
    bFailCount += c.failCount;
    bTimeoutCount += Number(r.timeout_count || 0);
    bSlowCount += Number(r.slow_count || 0);
    if (c.hist && Number(c.hist.n) > 0) {
      bHists.push(c.hist);
      if (Number.isFinite(c.hist.sum)) {
        bSumTotal += Number(c.hist.sum);
        bSumCount += Number(c.hist.n);
      }
      if (Number.isFinite(c.hist.min)) bMins.push(Number(c.hist.min));
      if (Number.isFinite(c.hist.max)) bMaxs.push(Number(c.hist.max));
    } else if (c.okCount > 0) {
      missingHist = true;
      if (Number.isFinite(r.min_ms)) bMins.push(r.min_ms);
      if (Number.isFinite(r.max_ms)) bMaxs.push(r.max_ms);
      if (Number.isFinite(r.avg_ms)) {
        bSumTotal += r.avg_ms * c.okCount;
        bSumCount += c.okCount;
      }
      if (Number.isFinite(r.p50_ms)) bLegacyP50.push(r.p50_ms);
      if (Number.isFinite(r.p55_ms)) bLegacyP55.push(r.p55_ms);
      if (Number.isFinite(r.p75_ms)) bLegacyP75.push(r.p75_ms);
      if (Number.isFinite(r.p90_ms)) bLegacyP90.push(r.p90_ms);
      if (Number.isFinite(r.p95_ms)) bLegacyP95.push(r.p95_ms);
      if (Number.isFinite(r.p99_ms)) bLegacyP99.push(r.p99_ms);
    }
    if (Number.isFinite(r.amp_ratio_avg)) bAmps.push(r.amp_ratio_avg);
    if (Number.isFinite(r.jitter_ms)) bJitters.push(r.jitter_ms);
    const ed = parseJsonSafe(r.error_dist_json, null);
    if (ed) bErrorDists.push(ed);
  }

  if (bSampleCount === 0) {
    return {
      stats: rawStats,
      percentileSource: 'exact_raw',
      bucketSampleCount: 0,
      rawSampleCount: rawRows.length,
    };
  }

  const rawOkRows = rawRows.filter((s) => s.ok);
  const rawHist = buildHistogramFromSamples(rawOkRows);
  const mergedHist = mergeHistograms([...bHists, rawHist]);
  const hasRaw = rawRows.length > 0;

  let percentileSource;
  if (missingHist) percentileSource = 'legacy_bucket_approx';
  else if (hasRaw) percentileSource = 'mixed';
  else percentileSource = 'merged_histogram';

  for (const s of rawOkRows) {
    if (Number.isFinite(s.totalMs)) {
      bMins.push(s.totalMs);
      bMaxs.push(s.totalMs);
      bSumTotal += s.totalMs;
      bSumCount += 1;
    }
  }

  const sampleCount = bSampleCount + rawRows.length;
  const successCount = bOkCount + rawOkRows.length;
  const failCount = bFailCount + (rawRows.length - rawOkRows.length);

  const useHist = !missingHist && mergedHist.n > 0;
  const p50Ms = useHist ? histogramPercentile(mergedHist, 0.5) : roundNum(percentile(bLegacyP50, 0.5), 1);
  const p55Ms = useHist ? histogramPercentile(mergedHist, 0.55) : roundNum(percentile(bLegacyP55, 0.55), 1);
  const p75Ms = useHist ? histogramPercentile(mergedHist, 0.75) : roundNum(percentile(bLegacyP75, 0.75), 1);
  const p90Ms = useHist ? histogramPercentile(mergedHist, 0.9) : roundNum(percentile(bLegacyP90, 0.9), 1);
  const p95Ms = useHist ? histogramPercentile(mergedHist, 0.95) : roundNum(percentile(bLegacyP95, 0.95), 1);
  const p99Ms = useHist ? histogramPercentile(mergedHist, 0.99) : roundNum(percentile(bLegacyP99, 0.99), 1);
  const p25Ms = useHist ? histogramPercentile(mergedHist, 0.25) : null;
  const iqrMs = p75Ms !== null && p25Ms !== null ? roundNum(p75Ms - p25Ms, 1) : null;
  const variation = rawOkRows.length > 1
    ? rawStats.latencyVariationMs
    : (bJitters.length > 0 ? roundNum(avgFinite(bJitters), 1) : null);

  const errorDistribution = mergeErrorDists([...bErrorDists, rawStats.errorDistribution]);

  // 归档桶 + raw 联合稳定性估算（保留 HTTP 优先原则）
  let bHttpCount = 0;
  let bHttpOkCount = 0;
  let bTcpCount = 0;
  let bTcpOkCount = 0;
  let bColdCount = 0;
  let bColdOkCount = 0;
  let bWarmCount = 0;
  let bWarmOkCount = 0;
  for (const r of bucketRows) {
    bHttpCount += Number(r.http_count || (r.layer === 'http' ? r.sample_count : 0));
    bHttpOkCount += Number(r.http_ok_count || (r.layer === 'http' ? r.ok_count : 0));
    bTcpCount += Number(r.tcp_count || (r.layer === 'tcp' ? r.sample_count : 0));
    bTcpOkCount += Number(r.tcp_ok_count || (r.layer === 'tcp' ? r.ok_count : 0));
    bColdCount += Number(r.cold_count || 0);
    bColdOkCount += Number(r.cold_ok_count || 0);
    bWarmCount += Number(r.warm_count || 0);
    bWarmOkCount += Number(r.warm_ok_count || 0);
  }
  const totalHttpCount = bHttpCount + rawStats.httpStats.sampleCount;
  const totalHttpOk = bHttpOkCount + rawStats.httpStats.successCount;
  const totalTcpCount = bTcpCount + rawStats.tcpStats.sampleCount;
  const totalTcpOk = bTcpOkCount + rawStats.tcpStats.successCount;
  const httpSuccessRate = totalHttpCount > 0 ? roundNum(totalHttpOk / totalHttpCount, 4) : null;
  const tcpSuccessRate = totalTcpCount > 0 ? roundNum(totalTcpOk / totalTcpCount, 4) : null;

  const rawTimeoutCount = rawRows.filter((s) => s.layer === 'http' && !s.ok && (s.errorClass === 'timeout' || s.errorClass === 'tcp_timeout')).length;
  const totalTimeoutRate = totalHttpCount > 0
    ? roundNum((bTimeoutCount + rawTimeoutCount) / totalHttpCount, 4)
    : rawStats.stability.timeoutRate;
  const rawSlowCount = rawRows.filter((s) => s.layer === 'http' && s.ok && Number.isFinite(s.totalMs) && s.totalMs > slowThresholdMs).length;
  const totalSlowRate = totalHttpOk > 0
    ? roundNum((bSlowCount + rawSlowCount) / totalHttpOk, 4)
    : rawStats.stability.slowRequestRate;

  const mergedColdTotal = bColdCount + rawStats.coldStats.sampleCount;
  const mergedWarmTotal = bWarmCount + rawStats.warmStats.sampleCount;
  const mergedColdOk = bColdOkCount + rawStats.coldStats.successCount;
  const mergedWarmOk = bWarmOkCount + rawStats.warmStats.successCount;

  const mergedStability = {
    ...rawStats.stability,
    availabilityRate: httpSuccessRate,
    tcpAvailabilityRate: tcpSuccessRate,
    httpSampleCount: totalHttpCount,
    tcpSampleCount: totalTcpCount,
    timeoutRate: totalTimeoutRate,
    slowRequestRate: totalSlowRate,
    p90ToP50Ratio: (p50Ms !== null && p90Ms !== null && p50Ms >= 0.1) ? roundNum(p90Ms / p50Ms, 2) : null,
    probeCoverage: (Number.isFinite(expectedIntervalSec) && expectedIntervalSec > 0 && windowSec > 0)
      ? roundNum(Math.min(1, totalHttpCount / (windowSec / expectedIntervalSec)), 4)
      : null,
    connectionReuseRate: totalHttpCount > 0 ? roundNum(mergedWarmTotal / totalHttpCount, 4) : null,
  };

  // 若 raw 已有足够冷建连样本和真实远端 TCP RTT，用严格函数重算放大比；否则回退桶记录（但仅限非 local_proxy_ack）
  let ampRatio = rawStats.amplificationRatio;
  let ampNote = rawStats.amplificationNote;
  if (ampRatio === null && bAmps.length > 0 && tcpRttSource !== 'local_proxy_ack') {
    ampRatio = roundNum(avgFinite(bAmps), 2);
    ampNote = null;
  }

  const coldHistMerged = mergeHistograms([
    ...bucketRows.filter((r) => r.layer === 'http').map((r) => r.hist_cold_json),
    buildHistogramFromSamples(rawRows.filter((s) => s.layer === 'http' && !s.reusedSocket && s.ok)),
  ]);
  const warmHistMerged = mergeHistograms([
    ...bucketRows.filter((r) => r.layer === 'http').map((r) => r.hist_warm_json),
    buildHistogramFromSamples(rawRows.filter((s) => s.layer === 'http' && s.reusedSocket && s.ok)),
  ]);

  return {
    percentileSource,
    bucketSampleCount: bSampleCount,
    rawSampleCount: rawRows.length,
    stats: {
      sampleCount,
      successCount,
      failCount,
      successRate: sampleCount > 0 ? roundNum(successCount / sampleCount, 4) : null,
      failRate: sampleCount > 0 ? roundNum(failCount / sampleCount, 4) : null,
      httpSuccessRate,
      httpFailRate: httpSuccessRate !== null ? roundNum(1 - httpSuccessRate, 4) : null,
      tcpSuccessRate,
      tcpFailRate: tcpSuccessRate !== null ? roundNum(1 - tcpSuccessRate, 4) : null,
      minMs: bMins.length ? roundNum(Math.min(...bMins), 1) : null,
      maxMs: bMaxs.length ? roundNum(Math.max(...bMaxs), 1) : null,
      avgMs: bSumCount > 0 ? roundNum(bSumTotal / bSumCount, 1) : null,
      p50Ms,
      p55Ms,
      p75Ms,
      p90Ms,
      p95Ms,
      p99Ms,
      iqrMs,
      madMs: rawStats.madMs,
      latencyVariationMs: variation,
      jitterMs: variation,
      latencyVariationNote: '应用层请求耗时相邻波动，非网络包抖动',
      amplificationRatio: ampRatio,
      amplificationNote: ampNote,
      baseRttSource: rawStats.baseRttSource,
      apdex: rawStats.apdex,
      errorDistribution,
      coldStats: {
        ...rawStats.coldStats,
        sampleCount: mergedColdTotal,
        successCount: mergedColdOk,
        failCount: Math.max(0, mergedColdTotal - mergedColdOk),
        successRate: mergedColdTotal > 0 ? roundNum(mergedColdOk / mergedColdTotal, 4) : null,
        failRate: mergedColdTotal > 0 ? roundNum((mergedColdTotal - mergedColdOk) / mergedColdTotal, 4) : null,
        p50Ms: coldHistMerged.n > 0 ? histogramPercentile(coldHistMerged, 0.5) : rawStats.coldStats.p50Ms,
        p90Ms: coldHistMerged.n > 0 ? histogramPercentile(coldHistMerged, 0.9) : rawStats.coldStats.p90Ms,
      },
      warmStats: {
        ...rawStats.warmStats,
        sampleCount: mergedWarmTotal,
        successCount: mergedWarmOk,
        failCount: Math.max(0, mergedWarmTotal - mergedWarmOk),
        successRate: mergedWarmTotal > 0 ? roundNum(mergedWarmOk / mergedWarmTotal, 4) : null,
        failRate: mergedWarmTotal > 0 ? roundNum((mergedWarmTotal - mergedWarmOk) / mergedWarmTotal, 4) : null,
        p50Ms: warmHistMerged.n > 0 ? histogramPercentile(warmHistMerged, 0.5) : rawStats.warmStats.p50Ms,
        p90Ms: warmHistMerged.n > 0 ? histogramPercentile(warmHistMerged, 0.9) : rawStats.warmStats.p90Ms,
      },
      tcpStats: rawStats.tcpStats,
      httpStats: {
        ...rawStats.httpStats,
        sampleCount: totalHttpCount,
        successCount: totalHttpOk,
        failCount: Math.max(0, totalHttpCount - totalHttpOk),
        successRate: httpSuccessRate,
        failRate: httpSuccessRate !== null ? roundNum(1 - httpSuccessRate, 4) : null,
      },
      stability: mergedStability,
    },
  };
}

export function createMonitorStore(dbPath) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec('PRAGMA synchronous = NORMAL;');

  function ensureColumns(tableName, columnDefs) {
    const existing = new Set(db.prepare(`PRAGMA table_info(${tableName})`).all().map((c) => c.name));
    for (const [colName, colDef] of columnDefs) {
      if (!existing.has(colName)) {
        db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${colName} ${colDef};`);
      }
    }
  }

  db.exec(`
    CREATE TABLE IF NOT EXISTS probe_raw (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ts TEXT NOT NULL,
      epoch_ms INTEGER NOT NULL,
      target_id TEXT NOT NULL,
      node_name TEXT,
      layer TEXT NOT NULL,
      probe_kind TEXT NOT NULL,
      ok INTEGER NOT NULL,
      http_code INTEGER,
      bytes INTEGER,
      reused_socket INTEGER NOT NULL DEFAULT 0,
      dns_ms REAL,
      tcp_ms REAL,
      tls_ms REAL,
      ttfb_ms REAL,
      total_ms REAL,
      base_rtt_ms REAL,
      amplification_ratio REAL,
      error_class TEXT,
      error_message TEXT,
      remote_ip TEXT,
      trigger_source TEXT NOT NULL DEFAULT 'scheduled'
    );

    CREATE TABLE IF NOT EXISTS probe_bucket_5m (
      target_id TEXT NOT NULL,
      layer TEXT NOT NULL,
      bucket_ms INTEGER NOT NULL,
      sample_count INTEGER NOT NULL,
      ok_count INTEGER NOT NULL,
      fail_count INTEGER NOT NULL,
      min_ms REAL,
      max_ms REAL,
      avg_ms REAL,
      p50_ms REAL,
      p55_ms REAL,
      p75_ms REAL,
      p90_ms REAL,
      p95_ms REAL,
      p99_ms REAL,
      jitter_ms REAL,
      dns_avg_ms REAL,
      tcp_avg_ms REAL,
      tls_avg_ms REAL,
      ttfb_avg_ms REAL,
      total_avg_ms REAL,
      amp_ratio_avg REAL,
      PRIMARY KEY (target_id, layer, bucket_ms)
    );

    CREATE TABLE IF NOT EXISTS probe_bucket_1h (
      target_id TEXT NOT NULL,
      layer TEXT NOT NULL,
      bucket_ms INTEGER NOT NULL,
      sample_count INTEGER NOT NULL,
      ok_count INTEGER NOT NULL,
      fail_count INTEGER NOT NULL,
      min_ms REAL,
      max_ms REAL,
      avg_ms REAL,
      p50_ms REAL,
      p55_ms REAL,
      p75_ms REAL,
      p90_ms REAL,
      p95_ms REAL,
      p99_ms REAL,
      jitter_ms REAL,
      dns_avg_ms REAL,
      tcp_avg_ms REAL,
      tls_avg_ms REAL,
      ttfb_avg_ms REAL,
      total_avg_ms REAL,
      amp_ratio_avg REAL,
      PRIMARY KEY (target_id, layer, bucket_ms)
    );

    CREATE TABLE IF NOT EXISTS monitor_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      epoch_ms INTEGER NOT NULL,
      ts TEXT NOT NULL,
      kind TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'info',
      target_id TEXT,
      node_name TEXT,
      title TEXT NOT NULL,
      detail_json TEXT
    );

    CREATE TABLE IF NOT EXISTS monitor_meta (
      key TEXT PRIMARY KEY,
      value TEXT
    );
  `);

  // 安全增量迁移（兼容既有旧 SQLite 数据库）
  ensureColumns('probe_raw', [
    ['node_name', 'TEXT'],
    ['http_code', 'INTEGER'],
    ['bytes', 'INTEGER'],
    ['reused_socket', 'INTEGER NOT NULL DEFAULT 0'],
    ['dns_ms', 'REAL'],
    ['tcp_ms', 'REAL'],
    ['tls_ms', 'REAL'],
    ['ttfb_ms', 'REAL'],
    ['base_rtt_ms', 'REAL'],
    ['amplification_ratio', 'REAL'],
    ['error_class', 'TEXT'],
    ['error_message', 'TEXT'],
    ['remote_ip', 'TEXT'],
    ['trigger_source', "TEXT NOT NULL DEFAULT 'scheduled'"],
    ['actual_chain_json', 'TEXT'],
    ['policy_group', 'TEXT'],
    ['routing_mode', 'TEXT'],
    ['entry_kind', 'TEXT'],
    ['exit_nic', 'TEXT'],
    ['config_version', 'TEXT'],
    ['probe_method', 'TEXT'],
    ['is_remote_rtt', 'INTEGER'],
    ['expected_status', 'TEXT'],
    ['redirect_blocked', 'INTEGER NOT NULL DEFAULT 0'],
    ['redirect_location', 'TEXT'],
    ['actual_url', 'TEXT'],
    ['exit_ip', 'TEXT'],
    ['exit_loc', 'TEXT'],
    ['exit_colo', 'TEXT'],
    ['http_proto', 'TEXT'],
  ]);

  const bucketExtraCols = [
    ['node_name', 'TEXT'],
    ['hist_json', 'TEXT'],
    ['hist_cold_json', 'TEXT'],
    ['hist_warm_json', 'TEXT'],
    ['cold_count', 'INTEGER NOT NULL DEFAULT 0'],
    ['cold_ok_count', 'INTEGER NOT NULL DEFAULT 0'],
    ['warm_count', 'INTEGER NOT NULL DEFAULT 0'],
    ['warm_ok_count', 'INTEGER NOT NULL DEFAULT 0'],
    ['tcp_count', 'INTEGER NOT NULL DEFAULT 0'],
    ['tcp_ok_count', 'INTEGER NOT NULL DEFAULT 0'],
    ['http_count', 'INTEGER NOT NULL DEFAULT 0'],
    ['http_ok_count', 'INTEGER NOT NULL DEFAULT 0'],
    ['timeout_count', 'INTEGER NOT NULL DEFAULT 0'],
    ['slow_count', 'INTEGER NOT NULL DEFAULT 0'],
    ['error_dist_json', 'TEXT'],
  ];
  ensureColumns('probe_bucket_5m', bucketExtraCols);
  ensureColumns('probe_bucket_1h', bucketExtraCols);

  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_probe_raw_target_epoch ON probe_raw(target_id, epoch_ms);
    CREATE INDEX IF NOT EXISTS idx_probe_raw_target_layer_epoch ON probe_raw(target_id, layer, epoch_ms);
    CREATE INDEX IF NOT EXISTS idx_probe_raw_node_epoch ON probe_raw(node_name, epoch_ms);
    CREATE INDEX IF NOT EXISTS idx_probe_raw_node_layer_epoch ON probe_raw(node_name, layer, epoch_ms);
    CREATE INDEX IF NOT EXISTS idx_probe_raw_epoch ON probe_raw(epoch_ms);
    CREATE INDEX IF NOT EXISTS idx_probe_5m_bucket ON probe_bucket_5m(bucket_ms);
    CREATE INDEX IF NOT EXISTS idx_probe_1h_bucket ON probe_bucket_1h(bucket_ms);
    CREATE INDEX IF NOT EXISTS idx_monitor_events_epoch ON monitor_events(epoch_ms);
    CREATE INDEX IF NOT EXISTS idx_monitor_events_kind_epoch ON monitor_events(kind, epoch_ms);
    CREATE INDEX IF NOT EXISTS idx_monitor_events_node_epoch ON monitor_events(node_name, epoch_ms);
  `);

  const insertStmt = db.prepare(`
    INSERT INTO probe_raw (
      ts, epoch_ms, target_id, node_name, layer, probe_kind, ok,
      http_code, bytes, reused_socket, dns_ms, tcp_ms, tls_ms, ttfb_ms,
      total_ms, base_rtt_ms, amplification_ratio, error_class, error_message,
      remote_ip, trigger_source,
      actual_chain_json, policy_group, routing_mode, entry_kind, exit_nic,
      config_version, probe_method, is_remote_rtt, expected_status,
      redirect_blocked, redirect_location, actual_url,
      exit_ip, exit_loc, exit_colo, http_proto
    ) VALUES (
      ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?,
      ?, ?,
      ?, ?, ?, ?, ?,
      ?, ?, ?, ?,
      ?, ?, ?,
      ?, ?, ?, ?
    )
  `);

  const upsertBucketSql = (tableName) => `
    INSERT OR REPLACE INTO ${tableName} (
      target_id, layer, bucket_ms, node_name, sample_count, ok_count, fail_count,
      min_ms, max_ms, avg_ms, p50_ms, p55_ms, p75_ms, p90_ms, p95_ms, p99_ms,
      jitter_ms, dns_avg_ms, tcp_avg_ms, tls_avg_ms, ttfb_avg_ms, total_avg_ms, amp_ratio_avg,
      hist_json, hist_cold_json, hist_warm_json,
      cold_count, cold_ok_count, warm_count, warm_ok_count,
      tcp_count, tcp_ok_count, http_count, http_ok_count,
      timeout_count, slow_count, error_dist_json
    ) VALUES (
      ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?,
      ?, ?, ?, ?,
      ?, ?, ?, ?,
      ?, ?, ?
    )
  `;

  const upsertBucket5mStmt = db.prepare(upsertBucketSql('probe_bucket_5m'));
  const upsertBucket1hStmt = db.prepare(upsertBucketSql('probe_bucket_1h'));

  const insertEventStmt = db.prepare(`
    INSERT INTO monitor_events (epoch_ms, ts, kind, severity, target_id, node_name, title, detail_json)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const getMetaStmt = db.prepare('SELECT value FROM monitor_meta WHERE key = ?');
  const setMetaStmt = db.prepare('INSERT OR REPLACE INTO monitor_meta (key, value) VALUES (?, ?)');

  let closed = false;

  function assertOpen() {
    if (closed) throw new Error('monitor store is closed');
  }

  function getMeta(key) {
    assertOpen();
    const row = getMetaStmt.get(String(key));
    return row ? row.value : null;
  }

  function setMeta(key, value) {
    assertOpen();
    setMetaStmt.run(String(key), value === null || value === undefined ? null : String(value));
  }

  function insertEvent({
    epochMs = Date.now(),
    ts = null,
    kind = 'info',
    severity = 'info',
    targetId = null,
    nodeName = null,
    title = '',
    detail = null,
  } = {}) {
    assertOpen();
    const ms = Number.isFinite(epochMs) ? Math.trunc(epochMs) : Date.now();
    const iso = ts || new Date(ms).toISOString();
    const res = insertEventStmt.run(
      ms,
      iso,
      String(kind || 'info'),
      String(severity || 'info'),
      targetId ? String(targetId) : null,
      nodeName ? String(nodeName) : null,
      String(title || kind || 'event').slice(0, 240),
      detail !== null && detail !== undefined ? JSON.stringify(detail) : null,
    );
    return Number(res.lastInsertRowid);
  }

  function getEvents({
    window = '24h',
    kind = null,
    nodeName = null,
    targetId = null,
    limit = 100,
    offset = 0,
    nowMs = Date.now(),
  } = {}) {
    assertOpen();
    const winKey = Object.hasOwn(WINDOW_SEC_MAP, window) ? window : '24h';
    const sinceMs = nowMs - WINDOW_SEC_MAP[winKey] * 1000;
    const clauses = ['epoch_ms >= ?'];
    const params = [sinceMs];
    if (kind) { clauses.push('kind = ?'); params.push(String(kind)); }
    if (nodeName) { clauses.push('node_name = ?'); params.push(String(nodeName)); }
    if (targetId) { clauses.push('target_id = ?'); params.push(String(targetId)); }
    const where = clauses.join(' AND ');
    const safeLimit = Math.max(1, Math.min(500, Number(limit) || 100));
    const safeOffset = Math.max(0, Number(offset) || 0);
    const totalRow = db.prepare(`SELECT COUNT(*) AS cnt FROM monitor_events WHERE ${where}`).get(...params);
    const rows = db.prepare(`SELECT * FROM monitor_events WHERE ${where} ORDER BY epoch_ms DESC, id DESC LIMIT ? OFFSET ?`)
      .all(...params, safeLimit, safeOffset);
    return {
      ok: true,
      window: winKey,
      total: Number(totalRow?.cnt || 0),
      limit: safeLimit,
      offset: safeOffset,
      items: rows.map(rowToEvent),
    };
  }

  function insertSample(sample) {
    assertOpen();
    const epochMs = Number.isFinite(sample.epochMs) ? Math.trunc(sample.epochMs) : Date.now();
    const ts = sample.ts || new Date(epochMs).toISOString();
    const isRemoteFlag = sample.isRemoteRtt === null || sample.isRemoteRtt === undefined
      ? null
      : (sample.isRemoteRtt ? 1 : 0);
    const res = insertStmt.run(
      ts,
      epochMs,
      String(sample.targetId),
      sample.nodeName ? String(sample.nodeName) : null,
      String(sample.layer || 'http'),
      String(sample.probeKind || sample.layer || 'http'),
      sample.ok ? 1 : 0,
      Number.isInteger(sample.httpCode) ? sample.httpCode : null,
      Number.isFinite(sample.bytes) ? Math.trunc(sample.bytes) : null,
      sample.reusedSocket ? 1 : 0,
      Number.isFinite(sample.dnsMs) ? sample.dnsMs : null,
      Number.isFinite(sample.tcpMs) ? sample.tcpMs : null,
      Number.isFinite(sample.tlsMs) ? sample.tlsMs : null,
      Number.isFinite(sample.ttfbMs) ? sample.ttfbMs : null,
      Number.isFinite(sample.totalMs) ? sample.totalMs : null,
      Number.isFinite(sample.baseRttMs) ? sample.baseRttMs : null,
      Number.isFinite(sample.amplificationRatio) ? sample.amplificationRatio : null,
      sample.errorClass ? String(sample.errorClass) : (sample.ok ? 'ok' : 'proxy_err'),
      sample.errorMessage ? String(sample.errorMessage).slice(0, 400) : null,
      sample.remoteIp ? String(sample.remoteIp) : null,
      String(sample.triggerSource || 'scheduled'),
      sample.actualChain ? JSON.stringify(sample.actualChain) : null,
      sample.policyGroup ? String(sample.policyGroup) : null,
      sample.routingMode ? String(sample.routingMode) : null,
      sample.entryKind ? String(sample.entryKind) : null,
      sample.exitNic ? String(sample.exitNic) : null,
      sample.configVersion ? String(sample.configVersion) : null,
      sample.probeMethod ? String(sample.probeMethod) : null,
      isRemoteFlag,
      sample.expectedStatus ? JSON.stringify(sample.expectedStatus) : null,
      sample.redirectBlocked ? 1 : 0,
      sample.redirectLocation ? String(sample.redirectLocation).slice(0, 400) : null,
      sample.actualUrl ? String(sample.actualUrl).slice(0, 400) : null,
      sample.exitIp ? String(sample.exitIp) : null,
      sample.exitLoc ? String(sample.exitLoc) : null,
      sample.exitColo ? String(sample.exitColo) : null,
      sample.httpProto ? String(sample.httpProto) : null,
    );
    return Number(res.lastInsertRowid);
  }

  function insertSamples(samples) {
    assertOpen();
    const ids = [];
    db.exec('BEGIN;');
    try {
      for (const s of samples || []) ids.push(insertSample(s));
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    return ids;
  }

  function rollupRawToTable(bucketSizeMs, upsertStmt, sinceMs = 0, slowThresholdMs = 1000) {
    const alignedSince = Math.max(0, Math.floor(sinceMs / bucketSizeMs) * bucketSizeMs);
    const rawRows = db.prepare(`
      SELECT * FROM probe_raw WHERE epoch_ms >= ? ORDER BY epoch_ms ASC
    `).all(alignedSince);

    const grouped = new Map();
    let maxEpochMs = null;
    for (const raw of rawRows) {
      const sample = rowToSample(raw);
      if (maxEpochMs === null || sample.epochMs > maxEpochMs) maxEpochMs = sample.epochMs;
      const bucketMs = Math.floor(sample.epochMs / bucketSizeMs) * bucketSizeMs;
      const key = `${sample.targetId}\0${sample.layer}\0${bucketMs}`;
      if (!grouped.has(key)) {
        grouped.set(key, {
          targetId: sample.targetId,
          layer: sample.layer,
          bucketMs,
          nodeName: sample.nodeName || null,
          items: [],
        });
      }
      const g = grouped.get(key);
      if (sample.nodeName) g.nodeName = sample.nodeName;
      g.items.push(sample);
    }

    let count = 0;
    db.exec('BEGIN;');
    try {
      for (const g of grouped.values()) {
        const items = g.items;
        const okItems = items.filter((x) => x.ok);
        const coldItems = items.filter((x) => x.layer === 'http' && !x.reusedSocket);
        const warmItems = items.filter((x) => x.layer === 'http' && x.reusedSocket);
        const tcpItems = items.filter((x) => isRemoteTcpSample(x));
        const httpItems = items.filter((x) => x.layer === 'http');
        const timeoutCount = httpItems.filter((x) => !x.ok && (x.errorClass === 'timeout' || x.errorClass === 'tcp_timeout')).length;
        const slowCount = httpItems.filter((x) => x.ok && Number.isFinite(x.totalMs) && x.totalMs > slowThresholdMs).length;

        const sum = computeStats(items, { slowThresholdMs });
        const histAll = buildHistogramFromSamples(okItems);
        const histCold = buildHistogramFromSamples(coldItems.filter((x) => x.ok));
        const histWarm = buildHistogramFromSamples(warmItems.filter((x) => x.ok));

        upsertStmt.run(
          g.targetId,
          g.layer,
          g.bucketMs,
          g.nodeName,
          items.length,
          okItems.length,
          items.length - okItems.length,
          sum.minMs,
          sum.maxMs,
          sum.avgMs,
          sum.p50Ms,
          sum.p55Ms,
          sum.p75Ms,
          sum.p90Ms,
          sum.p95Ms,
          sum.p99Ms,
          sum.jitterMs,
          avgFinite(okItems.map((x) => x.dnsMs)),
          avgFinite(okItems.map((x) => x.tcpMs)),
          avgFinite(okItems.map((x) => x.tlsMs)),
          avgFinite(okItems.map((x) => x.ttfbMs)),
          avgFinite(okItems.map((x) => x.totalMs)),
          avgFinite(okItems.map((x) => x.amplificationRatio)),
          serializeHistogram(histAll),
          serializeHistogram(histCold),
          serializeHistogram(histWarm),
          coldItems.length,
          coldItems.filter((x) => x.ok).length,
          warmItems.length,
          warmItems.filter((x) => x.ok).length,
          tcpItems.length,
          tcpItems.filter((x) => x.ok).length,
          httpItems.length,
          httpItems.filter((x) => x.ok).length,
          timeoutCount,
          slowCount,
          Object.keys(sum.errorDistribution).length > 0 ? JSON.stringify(sum.errorDistribution) : null,
        );
        count += 1;
      }
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    return { count, maxEpochMs };
  }

  function rollupAndPrune({
    nowMs = Date.now(),
    retentionRawDays = 30,
    retention5mDays = 90,
    retention1hDays = 365,
    rollupLookbackMs = null,
    forceFull = false,
    slowThresholdMs = 1000,
  } = {}) {
    assertOpen();
    const cursorRaw = getMeta('last_rollup_raw_epoch_ms');
    const cursorMs = (!forceFull && cursorRaw !== null && Number.isFinite(Number(cursorRaw)))
      ? Number(cursorRaw)
      : null;

    let since5m = 0;
    let since1h = 0;
    if (rollupLookbackMs !== null && Number.isFinite(rollupLookbackMs)) {
      since5m = Math.max(0, nowMs - rollupLookbackMs);
      since1h = Math.max(0, nowMs - rollupLookbackMs);
    } else if (cursorMs !== null) {
      // 增量游标：仅重算包含游标所在完整桶起点之后的数据，绝不扫描全表
      since5m = Math.max(0, Math.floor(cursorMs / BUCKET_5M_MS) * BUCKET_5M_MS);
      since1h = Math.max(0, Math.floor(cursorMs / BUCKET_1H_MS) * BUCKET_1H_MS);
    } else {
      // 首次初始化或老库升级：全量建桶一次确保历史 raw 全部落桶后再允许清理
      since5m = 0;
      since1h = 0;
    }

    const r5m = rollupRawToTable(BUCKET_5M_MS, upsertBucket5mStmt, since5m, slowThresholdMs);
    const r1h = rollupRawToTable(BUCKET_1H_MS, upsertBucket1hStmt, since1h, slowThresholdMs);

    const nextCursor = Math.max(cursorMs ?? 0, r5m.maxEpochMs ?? 0, r1h.maxEpochMs ?? 0);
    if (r5m.maxEpochMs !== null || r1h.maxEpochMs !== null) {
      setMeta('last_rollup_raw_epoch_ms', String(nextCursor));
    }

    // 清理过期 raw 时严格按 5m 桶边界对齐，确保不产生半截桶重叠
    const rawCutoff = nowMs - Math.max(1, retentionRawDays) * 86400 * 1000;
    const alignedRawCutoff = Math.floor(rawCutoff / BUCKET_5M_MS) * BUCKET_5M_MS;
    const b5mCutoff = nowMs - Math.max(1, retention5mDays) * 86400 * 1000;
    const b1hCutoff = nowMs - Math.max(1, retention1hDays) * 86400 * 1000;

    const delRaw = db.prepare('DELETE FROM probe_raw WHERE epoch_ms < ?').run(alignedRawCutoff);
    const del5m = db.prepare('DELETE FROM probe_bucket_5m WHERE bucket_ms < ?').run(b5mCutoff);
    const del1h = db.prepare('DELETE FROM probe_bucket_1h WHERE bucket_ms < ?').run(b1hCutoff);

    return {
      buckets5m: r5m.count,
      buckets1h: r1h.count,
      prunedRaw: Number(delRaw.changes || 0),
      pruned5m: Number(del5m.changes || 0),
      pruned1h: Number(del1h.changes || 0),
      rollupCursorMs: nextCursor || null,
      rawCutoffMs: alignedRawCutoff,
    };
  }

  function queryRawRows({ targetId, nodeName, sinceMs }) {
    const clauses = ['epoch_ms >= ?'];
    const params = [sinceMs];
    if (targetId) { clauses.push('target_id = ?'); params.push(String(targetId)); }
    if (nodeName) { clauses.push('node_name = ?'); params.push(String(nodeName)); }
    return db.prepare(`SELECT * FROM probe_raw WHERE ${clauses.join(' AND ')} ORDER BY epoch_ms ASC`)
      .all(...params)
      .map(rowToSample);
  }

  function queryBucketRows({ tableName, targetId, nodeName, layerFilter, sinceMs }) {
    const clauses = ['bucket_ms >= ?'];
    const params = [sinceMs];
    if (targetId) { clauses.push('target_id = ?'); params.push(String(targetId)); }
    if (nodeName) { clauses.push('node_name = ?'); params.push(String(nodeName)); }
    if (layerFilter !== 'all') { clauses.push('layer = ?'); params.push(layerFilter); }
    return db.prepare(`SELECT * FROM ${tableName} WHERE ${clauses.join(' AND ')} ORDER BY bucket_ms ASC`)
      .all(...params);
  }

  function filterBucketRowsNoOverlap(bucketRows, rawRows, bucketUnitMs) {
    // 按 (target_id, layer) 计算最早 raw 所在桶起点，仅保留严格早于该起点的归档桶，杜绝重叠双算与遗漏
    const earliestByGroup = new Map();
    for (const s of rawRows) {
      const key = `${s.targetId}\0${s.layer}`;
      const aligned = Math.floor(s.epochMs / bucketUnitMs) * bucketUnitMs;
      const prev = earliestByGroup.get(key);
      if (prev === undefined || aligned < prev) earliestByGroup.set(key, aligned);
    }
    return bucketRows.filter((b) => {
      const key = `${b.target_id}\0${b.layer}`;
      const cutoff = earliestByGroup.get(key);
      if (cutoff === undefined) return true; // 该组在 raw 中已完全无记录，归档桶全部保留
      return Number(b.bucket_ms) < cutoff;
    });
  }

  function getStats({
    targetId = null,
    nodeName = null,
    window = '24h',
    layer = 'all',
    connMode = 'all',
    apdexThresholdMs = 300,
    expectedIntervalSec = null,
    slowThresholdMs = 1000,
    nowMs = Date.now(),
  } = {}) {
    assertOpen();
    const winKey = Object.hasOwn(WINDOW_SEC_MAP, window) ? window : '24h';
    const winSec = WINDOW_SEC_MAP[winKey];
    const seriesBucketSec = SERIES_BUCKET_SEC_MAP[winKey] || 900;
    const sinceMs = nowMs - winSec * 1000;
    const layerFilter = ['tcp', 'http', 'local_proxy'].includes(layer) ? layer : 'all';
    const connFilter = connMode === 'cold' || connMode === 'warm' ? connMode : 'all';

    const allRawRows = queryRawRows({ targetId, nodeName, sinceMs });

    const applyFilters = (rows) => rows.filter((s) => {
      if (layerFilter !== 'all' && s.layer !== layerFilter) return false;
      if (connFilter === 'cold' && (s.layer !== 'http' || s.reusedSocket)) return false;
      if (connFilter === 'warm' && (s.layer !== 'http' || !s.reusedSocket)) return false;
      return true;
    });
    const filteredRaw = applyFilters(allRawRows);

    // 决定是否需要合并历史归档桶（支持 7d/30d/365d 及任何 raw 已被清理的窗口）
    const useBucketTable = winKey === '365d' ? 'probe_bucket_1h' : 'probe_bucket_5m';
    const bucketUnitMs = winKey === '365d' ? BUCKET_1H_MS : BUCKET_5M_MS;
    const rawBucketCandidates = queryBucketRows({
      tableName: useBucketTable,
      targetId,
      nodeName,
      layerFilter,
      sinceMs,
    });
    const nonOverlapBuckets = filterBucketRowsNoOverlap(rawBucketCandidates, filteredRaw, bucketUnitMs);

    // 对比指标：严格分离远端 TCP RTT 与本地代理 CONNECT ACK
    const remoteTcpOk = allRawRows.filter((s) => s.ok && isRemoteTcpSample(s)).map((s) => s.totalMs).filter(Number.isFinite);
    const localProxyOk = allRawRows.filter((s) => s.ok && isLocalProxyAckSample(s)).map((s) => s.totalMs).filter(Number.isFinite);
    const httpOkRows = allRawRows.filter((s) => s.ok && s.layer === 'http');
    const httpAllTotals = httpOkRows.map((s) => s.totalMs).filter(Number.isFinite);
    const coldTotals = httpOkRows.filter((s) => !s.reusedSocket).map((s) => s.totalMs).filter(Number.isFinite);
    const warmTotals = httpOkRows.filter((s) => s.reusedSocket).map((s) => s.totalMs).filter(Number.isFinite);

    let tcpRttP50 = remoteTcpOk.length > 0 ? percentile(remoteTcpOk, 0.5) : null;
    let tcpRttSource = remoteTcpOk.length > 0
      ? (allRawRows.some((s) => s.ok && (s.probeKind === 'vps_tcp' || s.probeMethod === 'direct_vps_tcp')) ? 'vps_tcp' : 'direct_tcp')
      : null;

    if (tcpRttP50 === null && localProxyOk.length > 0) {
      tcpRttSource = 'local_proxy_ack';
    }

    const httpTotalP50 = httpAllTotals.length > 0 ? percentile(httpAllTotals, 0.5) : null;
    const httpTotalP90 = httpAllTotals.length > 0 ? percentile(httpAllTotals, 0.9) : null;
    const coldTotalP50 = coldTotals.length > 0 ? percentile(coldTotals, 0.5) : null;
    const warmTotalP50 = warmTotals.length > 0 ? percentile(warmTotals, 0.5) : null;
    const reuseGainMs = coldTotalP50 !== null && warmTotalP50 !== null ? roundNum(coldTotalP50 - warmTotalP50, 1) : null;

    const merged = aggregateMergedUnit({
      bucketRows: nonOverlapBuckets,
      rawRows: filteredRaw,
      connMode: connFilter,
      apdexThresholdMs,
      tcpRttP50,
      tcpRttSource,
      nowMs,
      windowSec: winSec,
      expectedIntervalSec,
      slowThresholdMs,
    });

    // 构建时间序列（合并归档桶点与 raw 桶点，严防丢点或跨桶 p90 求 p90）
    const rawSeries = buildBucketSeriesFromSamples(filteredRaw, seriesBucketSec * 1000);
    const seriesByTs = new Map();
    if (nonOverlapBuckets.length > 0) {
      const grouped = new Map();
      const bSizeMs = seriesBucketSec * 1000;
      for (const r of nonOverlapBuckets) {
        const c = getBucketCountsForConnMode(r, connFilter);
        if (c.sampleCount <= 0) continue;
        const tsKey = Math.floor(Number(r.bucket_ms) / bSizeMs) * bSizeMs;
        if (!grouped.has(tsKey)) grouped.set(tsKey, []);
        grouped.get(tsKey).push({ row: r, counts: c });
      }
      for (const [tsKey, entries] of grouped.entries()) {
        const sc = entries.reduce((a, e) => a + e.counts.sampleCount, 0);
        const oc = entries.reduce((a, e) => a + e.counts.okCount, 0);
        const fc = entries.reduce((a, e) => a + e.counts.failCount, 0);
        const hists = entries.map((e) => e.counts.hist).filter((h) => h && Number(h.n) > 0);
        const mergedH = mergeHistograms(hists);
        const mins = entries.map((e) => e.row.min_ms).filter(Number.isFinite);
        const maxs = entries.map((e) => e.row.max_ms).filter(Number.isFinite);
        const useH = mergedH.n > 0;
        const p50 = useH ? histogramPercentile(mergedH, 0.5) : roundNum(percentile(entries.map((e) => e.row.p50_ms).filter(Number.isFinite), 0.5), 1);
        const p55 = useH ? histogramPercentile(mergedH, 0.55) : roundNum(percentile(entries.map((e) => e.row.p55_ms).filter(Number.isFinite), 0.55), 1);
        const p90 = useH ? histogramPercentile(mergedH, 0.9) : roundNum(percentile(entries.map((e) => e.row.p90_ms).filter(Number.isFinite), 0.9), 1);
        const p95 = useH ? histogramPercentile(mergedH, 0.95) : roundNum(percentile(entries.map((e) => e.row.p95_ms).filter(Number.isFinite), 0.95), 1);
        const p99 = useH ? histogramPercentile(mergedH, 0.99) : roundNum(percentile(entries.map((e) => e.row.p99_ms).filter(Number.isFinite), 0.99), 1);
        const jitterVal = roundNum(avgFinite(entries.map((e) => e.row.jitter_ms)), 1);
        seriesByTs.set(tsKey, {
          ts: new Date(tsKey).toISOString(),
          epochMs: tsKey,
          sampleCount: sc,
          successCount: oc,
          failCount: fc,
          minMs: mins.length ? roundNum(Math.min(...mins), 1) : null,
          maxMs: maxs.length ? roundNum(Math.max(...maxs), 1) : null,
          p50Ms: p50,
          p55Ms: p55,
          p90Ms: p90,
          p95Ms: p95,
          p99Ms: p99,
          latencyVariationMs: jitterVal,
          jitterMs: jitterVal,
          amplificationRatio: tcpRttSource !== 'local_proxy_ack'
            ? roundNum(avgFinite(entries.map((e) => e.row.amp_ratio_avg)), 2)
            : null,
          failRate: sc > 0 ? roundNum(fc / sc, 4) : null,
          source: useH ? 'merged_histogram' : 'legacy_bucket_approx',
        });
      }
    }
    for (const pt of rawSeries) {
      seriesByTs.set(pt.epochMs, pt);
    }
    const series = [...seriesByTs.values()].sort((a, b) => a.epochMs - b.epochMs);

    const phaseBreakdown = computePhaseBreakdown(allRawRows);
    const phaseScope = coldTotals.length > 0 ? 'cold' : (httpOkRows.length > 0 ? 'all' : 'empty');
    const recent = summarizeRecentHttp(allRawRows, nowMs);
    const recentStatus = resolveCurrentStatus({ recent, stale: false, fallback: 'unknown' });

    return {
      ok: true,
      targetId: targetId || null,
      nodeName: nodeName || null,
      window: winKey,
      layer: layerFilter,
      connMode: connFilter,
      bucketSizeSec: seriesBucketSec,
      recent: { ...recent, status: recentStatus },
      percentileSource: merged.percentileSource,
      bucketSampleCount: merged.bucketSampleCount,
      rawSampleCount: merged.rawSampleCount,
      stats: merged.stats,
      amplificationNote: merged.stats.amplificationNote,
      coldStats: merged.stats.coldStats,
      warmStats: merged.stats.warmStats,
      tcpStats: merged.stats.tcpStats,
      httpStats: merged.stats.httpStats,
      stability: merged.stats.stability,
      comparison: {
        tcpRttP50Ms: roundNum(tcpRttP50, 1),
        tcpRttSource,
        localProxyAckP50Ms: localProxyOk.length > 0 ? roundNum(percentile(localProxyOk, 0.5), 1) : null,
        httpTotalP50Ms: roundNum(httpTotalP50, 1),
        httpTotalP90Ms: roundNum(httpTotalP90, 1),
        coldTotalP50Ms: roundNum(coldTotalP50, 1),
        warmTotalP50Ms: roundNum(warmTotalP50, 1),
        reuseGainMs,
        phaseScope,
        coldSampleCount: coldTotals.length,
        warmSampleCount: warmTotals.length,
      },
      phaseBreakdown,
      series,
    };
  }

  function getSamples({
    targetId = null,
    nodeName = null,
    window = '24h',
    layer = 'all',
    connMode = 'all',
    status = 'all',
    limit = 50,
    offset = 0,
    nowMs = Date.now(),
  } = {}) {
    assertOpen();
    const winKey = Object.hasOwn(WINDOW_SEC_MAP, window) ? window : '24h';
    const sinceMs = nowMs - WINDOW_SEC_MAP[winKey] * 1000;
    const clauses = ['epoch_ms >= ?'];
    const params = [sinceMs];
    if (targetId) { clauses.push('target_id = ?'); params.push(String(targetId)); }
    if (nodeName) { clauses.push('node_name = ?'); params.push(String(nodeName)); }
    if (layer === 'tcp' || layer === 'http' || layer === 'local_proxy') {
      clauses.push('layer = ?');
      params.push(layer);
    }
    if (connMode === 'cold') { clauses.push('reused_socket = 0 AND layer = ?'); params.push('http'); }
    else if (connMode === 'warm') { clauses.push('reused_socket = 1 AND layer = ?'); params.push('http'); }
    if (status === 'ok') clauses.push('ok = 1');
    else if (status === 'fail') clauses.push('ok = 0');

    const where = clauses.join(' AND ');
    const safeLimit = Math.max(1, Math.min(500, Number(limit) || 50));
    const safeOffset = Math.max(0, Number(offset) || 0);

    const totalRow = db.prepare(`SELECT COUNT(*) AS cnt FROM probe_raw WHERE ${where}`).get(...params);
    const rows = db.prepare(`SELECT * FROM probe_raw WHERE ${where} ORDER BY epoch_ms DESC, id DESC LIMIT ? OFFSET ?`)
      .all(...params, safeLimit, safeOffset);

    return {
      ok: true,
      targetId: targetId || null,
      nodeName: nodeName || null,
      window: winKey,
      total: Number(totalRow?.cnt || 0),
      limit: safeLimit,
      offset: safeOffset,
      items: rows.map(rowToSample),
    };
  }

  function summarizeSampleGroup({ items, staleThresholdMs, nowMs, expectedIntervalSec = null }) {
    const httpItems = items.filter((x) => x.layer === 'http');
    const tcpItems = items.filter((x) => isRemoteTcpSample(x));
    const localProxyItems = items.filter((x) => isLocalProxyAckSample(x));

    const tcpOk = tcpItems.filter((x) => x.ok).map((x) => x.totalMs).filter(Number.isFinite);
    const localProxyOk = localProxyItems.filter((x) => x.ok).map((x) => x.totalMs).filter(Number.isFinite);
    const httpOk = httpItems.filter((x) => x.ok).map((x) => x.totalMs).filter(Number.isFinite);
    const httpColdOk = httpItems.filter((x) => x.ok && !x.reusedSocket).map((x) => x.totalMs).filter(Number.isFinite);
    const httpWarmOk = httpItems.filter((x) => x.ok && x.reusedSocket).map((x) => x.totalMs).filter(Number.isFinite);

    const tcpP50 = tcpOk.length ? percentile(tcpOk, 0.5) : null;
    const tcpSource = tcpOk.length
      ? (tcpItems.some((s) => s.ok && (s.probeKind === 'vps_tcp' || s.probeMethod === 'direct_vps_tcp')) ? 'vps_tcp' : 'direct_tcp')
      : (localProxyItems.length > 0 ? 'local_proxy_ack' : null);
    const localProxyAckP50 = localProxyOk.length ? percentile(localProxyOk, 0.5) : null;
    const httpP50 = httpOk.length ? percentile(httpOk, 0.5) : null;
    const httpP90 = httpOk.length ? percentile(httpOk, 0.9) : null;
    const httpColdP50 = httpColdOk.length ? percentile(httpColdOk, 0.5) : null;
    const httpWarmP50 = httpWarmOk.length ? percentile(httpWarmOk, 0.5) : null;

    // 严格分离 HTTP 与 TCP 成功率：绝不把 TCP 成功混入 HTTP 可用率！
    const httpSuccessRate = httpItems.length > 0
      ? roundNum(httpItems.filter((x) => x.ok).length / httpItems.length, 4)
      : null;
    const tcpSuccessRate = tcpItems.length > 0
      ? roundNum(tcpItems.filter((x) => x.ok).length / tcpItems.length, 4)
      : null;
    const availabilityRate = httpSuccessRate;

    const amp = computeAmplificationWithMeta(httpColdP50, tcpP50, tcpSource);
    const stability = computeStabilityMetrics(items, {
      nowMs,
      windowSec: 86400,
      expectedIntervalSec,
    });
    const last = items[items.length - 1] || null;
    const lastHttp = httpItems[httpItems.length - 1] || null;
    const lastWithExit = [...items].reverse().find((x) => x.exitIp || x.exitLoc || x.exitColo) || null;
    const latencyVariation = roundNum(computeJitter(httpOk), 1);

    const stale = !last || (nowMs - last.epochMs > staleThresholdMs);
    let status = 'unknown';
    if (!stale && httpItems.length > 0) {
      if ((lastHttp && !lastHttp.ok) || httpSuccessRate < 0.8) status = 'down';
      else if (httpSuccessRate < 0.99) status = 'degraded';
      else status = 'ok';
    }

    return {
      sampleCount: items.length,
      httpSampleCount: httpItems.length,
      tcpSampleCount: tcpItems.length,
      localProxySampleCount: localProxyItems.length,
      vpsTcpRttP50Ms: roundNum(tcpP50, 1),
      rttP50Ms: roundNum(tcpP50, 1),
      localProxyAckP50Ms: roundNum(localProxyAckP50, 1),
      httpColdP50Ms: roundNum(httpColdP50, 1),
      httpWarmP50Ms: roundNum(httpWarmP50, 1),
      httpTotalP50Ms: roundNum(httpP50, 1),
      httpTotalP90Ms: roundNum(httpP90, 1),
      httpSuccessRate,
      tcpSuccessRate,
      availabilityRate,
      successRate: availabilityRate,
      latencyVariationMs: latencyVariation,
      jitterMs: latencyVariation,
      amplificationRatio: amp.ratio,
      amplificationNote: amp.note,
      baseRttSource: tcpSource,
      consecutiveFailures: stability.consecutiveFailures,
      downtimeSec24h: stability.downtimeSec24h,
      maxOutageSec24h: stability.maxOutageSec24h,
      outageCount7d: stability.outageCount7d,
      mttrSec: stability.mttrSec,
      slowRequestRate: stability.slowRequestRate,
      p90ToP50Ratio: stability.p90ToP50Ratio,
      lastFailureAt: stability.lastFailureAt,
      lastRecoveryAt: stability.lastRecoveryAt,
      exitIp: lastWithExit?.exitIp || null,
      exitLoc: lastWithExit?.exitLoc || null,
      exitColo: lastWithExit?.exitColo || null,
      httpProto: lastHttp?.httpProto || null,
      lastProbeAt: last?.ts || null,
      lastOk: lastHttp ? Boolean(lastHttp.ok) : (last ? Boolean(last.ok) : null),
      lastErrorClass: lastHttp && !lastHttp.ok ? lastHttp.errorClass : (last && !last.ok ? last.errorClass : null),
      stale,
      status,
    };
  }

  function getLatestSummaryByTarget(windowMsOrOpts = 3600 * 1000, nowMsArg = Date.now()) {
    assertOpen();
    let windowMs = 3600 * 1000;
    let nowMs = nowMsArg;
    let targetIntervals = {};
    if (typeof windowMsOrOpts === 'object' && windowMsOrOpts !== null) {
      windowMs = Number(windowMsOrOpts.windowMs) || 3600 * 1000;
      nowMs = Number.isFinite(windowMsOrOpts.nowMs) ? windowMsOrOpts.nowMs : Date.now();
      targetIntervals = windowMsOrOpts.targetIntervals || {};
    } else if (Number.isFinite(windowMsOrOpts)) {
      windowMs = windowMsOrOpts;
    }

    const sinceMs = nowMs - windowMs;
    const rows = db.prepare('SELECT * FROM probe_raw WHERE epoch_ms >= ? ORDER BY epoch_ms ASC').all(sinceMs).map(rowToSample);
    const byTarget = new Map();
    for (const r of rows) {
      if (!byTarget.has(r.targetId)) byTarget.set(r.targetId, []);
      byTarget.get(r.targetId).push(r);
    }
    const out = {};
    for (const [tid, items] of byTarget.entries()) {
      const intervalSec = Number(targetIntervals[tid]) || null;
      const staleThresholdMs = intervalSec ? intervalSec * 3 * 1000 : 15 * 60 * 1000;
      const summary = summarizeSampleGroup({ items, staleThresholdMs, nowMs, expectedIntervalSec: intervalSec });
      const recent = summarizeRecentHttp(items, nowMs);
      out[tid] = {
        targetId: tid,
        ...summary,
        status: resolveCurrentStatus({ recent, stale: summary.stale, fallback: summary.status }),
        recentWindowSec: recent.windowSec,
        recentHttpSampleCount: recent.httpSampleCount,
        recentHttpSuccessRate: recent.httpSuccessRate,
        recentHttpTotalP50Ms: recent.httpTotalP50Ms,
        recentHttpTotalP90Ms: recent.httpTotalP90Ms,
        recentLastHttpOk: recent.lastHttpOk,
        recentLastHttpAt: recent.lastHttpAt,
        recentConsecutiveFailures: recent.consecutiveFailures,
      };
    }
    return out;
  }

  function getLatestSummaryByNode(windowMsOrOpts = 24 * 3600 * 1000, nowMsArg = Date.now()) {
    assertOpen();
    let windowMs = 24 * 3600 * 1000;
    let nowMs = nowMsArg;
    let nodeIntervals = {};
    if (typeof windowMsOrOpts === 'object' && windowMsOrOpts !== null) {
      windowMs = Number(windowMsOrOpts.windowMs) || 24 * 3600 * 1000;
      nowMs = Number.isFinite(windowMsOrOpts.nowMs) ? windowMsOrOpts.nowMs : Date.now();
      nodeIntervals = windowMsOrOpts.nodeIntervals || {};
    } else if (Number.isFinite(windowMsOrOpts)) {
      windowMs = windowMsOrOpts;
    }

    const lookbackMs = Math.max(windowMs, 7 * 86400 * 1000);
    const sinceMs = nowMs - lookbackMs;
    const rows = db.prepare('SELECT * FROM probe_raw WHERE node_name IS NOT NULL AND node_name != \'\' AND epoch_ms >= ? ORDER BY epoch_ms ASC')
      .all(sinceMs)
      .map(rowToSample);
    const byNode = new Map();
    for (const r of rows) {
      if (!r.nodeName) continue;
      if (!byNode.has(r.nodeName)) byNode.set(r.nodeName, []);
      byNode.get(r.nodeName).push(r);
    }
    const out = {};
    const metricSinceMs = nowMs - windowMs;
    for (const [nodeName, allItems] of byNode.entries()) {
      const windowItems = allItems.filter((x) => x.epochMs >= metricSinceMs);
      const effectiveItems = windowItems.length > 0 ? windowItems : allItems;
      const intervalSec = Number(nodeIntervals[nodeName]) || null;
      const staleThresholdMs = intervalSec ? intervalSec * 3 * 1000 : 15 * 60 * 1000;
      const summary = summarizeSampleGroup({ items: effectiveItems, staleThresholdMs, nowMs, expectedIntervalSec: intervalSec });
      const recent = summarizeRecentHttp(allItems, nowMs);
      const currentStatus = resolveCurrentStatus({ recent, stale: summary.stale, fallback: summary.status });
      // 用完整 7d 数据覆盖 7d 故障数与 MTTR
      const stability7d = computeStabilityMetrics(allItems, { nowMs, windowSec: 7 * 86400, expectedIntervalSec: intervalSec });
      out[nodeName] = {
        nodeName,
        ...summary,
        status: currentStatus,
        recentWindowSec: recent.windowSec,
        recentHttpSampleCount: recent.httpSampleCount,
        recentHttpSuccessCount: recent.httpSuccessCount,
        recentHttpFailCount: recent.httpFailCount,
        recentHttpSuccessRate: recent.httpSuccessRate,
        recentHttpTotalP50Ms: recent.httpTotalP50Ms,
        recentHttpTotalP90Ms: recent.httpTotalP90Ms,
        recentLastHttpOk: recent.lastHttpOk,
        recentLastHttpAt: recent.lastHttpAt,
        recentLastErrorClass: recent.lastErrorClass,
        recentConsecutiveFailures: recent.consecutiveFailures,
        outageCount7d: stability7d.outageCount7d,
        mttrSec: stability7d.mttrSec,
      };
    }
    return out;
  }

  function getLastExitIp({ targetId = null, nodeName = null } = {}) {
    assertOpen();
    if (nodeName) {
      const row = db.prepare('SELECT exit_ip FROM probe_raw WHERE node_name = ? AND exit_ip IS NOT NULL AND exit_ip != \'\' ORDER BY epoch_ms DESC, id DESC LIMIT 1')
        .get(String(nodeName));
      return row?.exit_ip || null;
    }
    if (targetId) {
      const row = db.prepare('SELECT exit_ip FROM probe_raw WHERE target_id = ? AND exit_ip IS NOT NULL AND exit_ip != \'\' ORDER BY epoch_ms DESC, id DESC LIMIT 1')
        .get(String(targetId));
      return row?.exit_ip || null;
    }
    return null;
  }

  function getDbInfo() {
    assertOpen();
    let sizeBytes = 0;
    try { sizeBytes = fs.statSync(dbPath).size; } catch {}
    const rawCount = Number(db.prepare('SELECT COUNT(*) AS cnt FROM probe_raw').get()?.cnt || 0);
    const bucket5mCount = Number(db.prepare('SELECT COUNT(*) AS cnt FROM probe_bucket_5m').get()?.cnt || 0);
    const bucket1hCount = Number(db.prepare('SELECT COUNT(*) AS cnt FROM probe_bucket_1h').get()?.cnt || 0);
    const eventCount = Number(db.prepare('SELECT COUNT(*) AS cnt FROM monitor_events').get()?.cnt || 0);
    const rollupCursorMs = getMeta('last_rollup_raw_epoch_ms');
    return {
      path: dbPath,
      sizeBytes,
      rawCount,
      bucket5mCount,
      bucket1hCount,
      eventCount,
      rollupCursorMs: rollupCursorMs ? Number(rollupCursorMs) : null,
    };
  }

  function close() {
    if (closed) return;
    closed = true;
    try { db.close(); } catch {}
  }

  return {
    dbPath,
    insertSample,
    insertSamples,
    insertEvent,
    getEvents,
    getMeta,
    setMeta,
    getLastExitIp,
    rollupAndPrune,
    getStats,
    getSamples,
    getLatestSummaryByTarget,
    getLatestSummaryByNode,
    getDbInfo,
    close,
  };
}
