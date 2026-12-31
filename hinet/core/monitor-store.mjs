/**
 * HiNetManager 链路监控 SQLite 持久化存储、分层独立状态机、预算账本与统计引擎 v2 (GPL-3.0)
 * 特性：
 *   - 原生 Node 22 `node:sqlite` (DatabaseSync) + WAL 模式，零外部原生编译依赖
 *   - 自动迁移历史 `data/monitors/*.jsonl` 与 `alerts.jsonl`
 *   - 分层独立状态机与告警防抖（l1 / l2 / l3 互不覆盖，L1 成功绝不清除 L3 故障或重置 L3 失败次数）
 *   - 支持 30m ~ 14d（及自定义时间窗）全量磁盘历史查询、分页明细筛选与同配置环比
 *   - 每日 L3 预算跨重启持久化，写入异常显式记录与暴露，绝不静默吞错
 */
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { aggregateLayerDiagnoses, computeTargetConfigVersion, diagnoseL1, diagnoseL2, diagnoseL3 } from './monitor-probe.mjs';

export function dayKey(ts = Date.now()) {
  // 使用本地日期还是 UTC？沿用 YYYY-MM-DD（UTC）与既有口径一致
  return new Date(ts).toISOString().slice(0, 10);
}

const pct = (arr, q) => {
  if (!arr.length) return null;
  const s = [...arr].sort((a, b) => a - b);
  return +s[Math.max(0, Math.ceil(q * s.length) - 1)].toFixed(1);
};

function safeJsonParse(str, fallback = null) {
  if (!str) return fallback;
  try { return JSON.parse(str); } catch { return fallback; }
}

function deriveLayerDiag(layer, sample) {
  if (sample.layerDiagnoses && sample.layerDiagnoses[layer]) return sample.layerDiagnoses[layer];
  const pseudoTarget = {
    id: sample.targetId,
    protocol: sample.protocol || 'none',
    l3: { model: sample.model || sample.l3?.model || '' },
    thresholds: {},
  };
  if (layer === 'l1' && sample.l1) return diagnoseL1(pseudoTarget, sample.l1);
  if (layer === 'l2' && sample.l2) return diagnoseL2(pseudoTarget, sample.l2);
  if (layer === 'l3' && sample.l3 && (!sample.l3.skipped || sample.l3.budgetExhausted)) {
    return diagnoseL3(pseudoTarget, sample.l3);
  }
  return null;
}

function buildRequestRows(sample, sampleId) {
  const rows = [];
  const base = {
    sample_id: sampleId,
    run_id: sample.runId || null,
    trigger_source: sample.triggerSource || 'auto',
    probe_mode: sample.probeMode || 'legacy',
    target_id: sample.targetId,
    target_name: sample.name || sample.targetId,
    config_version: sample.configVersion || '',
    model: sample.model || sample.l3?.model || '',
    route_mode: sample.route_mode || '',
    ts: sample.ts,
    epoch_ms: sample.epochMs,
  };

  if (sample.l1) {
    const d1 = deriveLayerDiag('l1', sample);
    rows.push({
      ...base,
      layer: 'l1',
      leg: 'summary',
      ok: sample.l1.ok ? 1 : 0,
      status_code: null,
      reused_socket: 0,
      dns_ms: sample.l1.dnsP50ms ?? null,
      tcp_ms: sample.l1.tcpP50ms ?? null,
      tls_ms: sample.l1.tlsP50ms ?? null,
      http_ttfb_ms: null,
      server_ttfb_ms: null,
      first_sse_ms: null,
      first_reasoning_ms: null,
      first_visible_ms: null,
      ttft_ms: null,
      stream_complete_ms: null,
      total_ms: sample.l1.connectP50ms ?? null,
      max_chunk_gap_ms: sample.l1.jitterMs ?? null,
      tps: null,
      stage_reached: sample.l1.reachable ? 'CONNECTED' : 'FAILED',
      error: sample.l1.error || null,
      diag_level: d1?.level || (sample.l1.ok ? 'ok' : 'crit'),
      diag_code: d1?.code || (sample.l1.ok ? 'OK' : 'NET_LOSS_OR_TIMEOUT'),
    });
  }

  const pushHttpLeg = (layer, leg, s, diag) => {
    if (!s) return;
    const isL3 = layer === 'l3';
    // 修复历史迁移数据中的假 TTFT：HTTP >= 400 或无模型输出时强制为 null
    const cleanVisible = isL3 && s.statusCode >= 200 && s.statusCode < 300
      ? (s.firstVisibleTokenMs ?? (s.outChars > 0 ? s.ttftMs : null))
      : null;
    const cleanTtft = isL3 && s.statusCode >= 200 && s.statusCode < 300
      ? (s.firstVisibleTokenMs ?? s.firstReasoningMs ?? (s.outChars > 0 || s.reasoningChars > 0 ? s.ttftMs : null))
      : null;
    rows.push({
      ...base,
      layer,
      leg,
      ok: s.ok ? 1 : 0,
      status_code: s.statusCode ?? null,
      reused_socket: s.reusedSocket ? 1 : 0,
      dns_ms: s.dnsMs ?? null,
      tcp_ms: s.tcpMs ?? null,
      tls_ms: s.tlsMs ?? null,
      http_ttfb_ms: s.httpTtfbMs ?? null,
      server_ttfb_ms: s.serverTtfbMs ?? null,
      first_sse_ms: s.firstSseMs ?? null,
      first_reasoning_ms: s.firstReasoningMs ?? null,
      first_visible_ms: cleanVisible,
      ttft_ms: cleanTtft,
      stream_complete_ms: s.streamCompleteMs ?? null,
      total_ms: s.totalMs ?? null,
      max_chunk_gap_ms: s.maxChunkGapMs ?? null,
      tps: s.tps ?? null,
      stage_reached: s.stageReached || (s.ok ? 'OK' : 'FAILED'),
      error: s.error || null,
      diag_level: s.ok ? (diag?.level || 'ok') : (diag?.level || 'crit'),
      diag_code: s.ok ? (diag?.code || 'OK') : (diag?.code || 'GATEWAY_HTTP_ERROR'),
    });
  };

  if (sample.l2) {
    const d2 = deriveLayerDiag('l2', sample);
    pushHttpLeg('l2', 'cold', sample.l2.cold, d2);
    if (sample.l2.warm) pushHttpLeg('l2', 'warm', sample.l2.warm, d2);
  }

  if (sample.l3 && (!sample.l3.skipped || sample.l3.budgetExhausted)) {
    const d3 = deriveLayerDiag('l3', sample);
    if (sample.l3.budgetExhausted || sample.l3.configError) {
      rows.push({
        ...base,
        layer: 'l3',
        leg: 'summary',
        ok: 0,
        status_code: null,
        reused_socket: 0,
        dns_ms: null,
        tcp_ms: null,
        tls_ms: null,
        http_ttfb_ms: null,
        server_ttfb_ms: null,
        first_sse_ms: null,
        first_reasoning_ms: null,
        first_visible_ms: null,
        ttft_ms: null,
        stream_complete_ms: null,
        total_ms: null,
        max_chunk_gap_ms: null,
        tps: null,
        stage_reached: sample.l3.budgetExhausted ? 'BUDGET_EXHAUSTED' : 'CONFIG_ERROR',
        error: sample.l3.error || null,
        diag_level: d3?.level || 'warn',
        diag_code: d3?.code || (sample.l3.budgetExhausted ? 'BUDGET_EXHAUSTED' : 'CONFIG_INCOMPLETE'),
      });
    } else {
      pushHttpLeg('l3', 'cold', sample.l3.cold, d3);
      if (sample.l3.warm) pushHttpLeg('l3', 'warm', sample.l3.warm, d3);
    }
  }
  return rows;
}

export function createMonitorStore(dataDir, { retentionDays = 14 } = {}) {
  const dir = path.join(dataDir, 'monitors');
  fs.mkdirSync(dir, { recursive: true });
  const dbPath = path.join(dir, 'monitors.sqlite');

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS monitor_meta (
      key TEXT PRIMARY KEY,
      value TEXT
    );

    CREATE TABLE IF NOT EXISTS monitor_samples (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      run_id TEXT,
      trigger_source TEXT NOT NULL DEFAULT 'auto',
      probe_mode TEXT NOT NULL DEFAULT 'legacy',
      target_id TEXT NOT NULL,
      target_name TEXT,
      config_version TEXT NOT NULL DEFAULT '',
      ts TEXT NOT NULL,
      epoch_ms INTEGER NOT NULL,
      duration_ms INTEGER,
      route_mode TEXT,
      protocol TEXT,
      model TEXT,
      layers_run TEXT,
      overall_level TEXT,
      overall_code TEXT,
      l1_ok INTEGER,
      l1_fail_pct REAL,
      l1_tls_p50_ms REAL,
      l1_tcp_p50_ms REAL,
      l2_ok INTEGER,
      l2_cold_ms REAL,
      l2_warm_ms REAL,
      l2_cold_tls_ms REAL,
      l2_warm_ttfb_ms REAL,
      l2_reused INTEGER,
      l2_status INTEGER,
      l3_ok INTEGER,
      l3_budget_exhausted INTEGER DEFAULT 0,
      l3_cold_ttft_ms REAL,
      l3_warm_ttft_ms REAL,
      l3_cold_total_ms REAL,
      l3_warm_total_ms REAL,
      l3_warm_tps REAL,
      l3_max_gap_ms REAL,
      l3_reused INTEGER,
      l3_cold_status INTEGER,
      l3_warm_status INTEGER,
      payload_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_samples_target_epoch ON monitor_samples(target_id, epoch_ms DESC);
    CREATE INDEX IF NOT EXISTS idx_samples_epoch ON monitor_samples(epoch_ms DESC);

    CREATE TABLE IF NOT EXISTS monitor_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sample_id INTEGER NOT NULL,
      run_id TEXT,
      trigger_source TEXT NOT NULL DEFAULT 'auto',
      probe_mode TEXT NOT NULL DEFAULT 'legacy',
      target_id TEXT NOT NULL,
      target_name TEXT,
      config_version TEXT NOT NULL DEFAULT '',
      model TEXT,
      route_mode TEXT,
      layer TEXT NOT NULL,
      leg TEXT NOT NULL,
      ts TEXT NOT NULL,
      epoch_ms INTEGER NOT NULL,
      ok INTEGER,
      status_code INTEGER,
      reused_socket INTEGER,
      dns_ms REAL,
      tcp_ms REAL,
      tls_ms REAL,
      http_ttfb_ms REAL,
      server_ttfb_ms REAL,
      first_sse_ms REAL,
      first_reasoning_ms REAL,
      first_visible_ms REAL,
      ttft_ms REAL,
      stream_complete_ms REAL,
      total_ms REAL,
      max_chunk_gap_ms REAL,
      tps REAL,
      stage_reached TEXT,
      error TEXT,
      diag_level TEXT,
      diag_code TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_req_target_epoch ON monitor_requests(target_id, epoch_ms DESC);
    CREATE INDEX IF NOT EXISTS idx_req_target_layer_leg ON monitor_requests(target_id, layer, leg, epoch_ms DESC);
    CREATE INDEX IF NOT EXISTS idx_req_epoch ON monitor_requests(epoch_ms DESC);

    CREATE TABLE IF NOT EXISTS monitor_layer_state (
      target_id TEXT NOT NULL,
      layer TEXT NOT NULL,
      config_version TEXT NOT NULL DEFAULT '',
      level TEXT NOT NULL DEFAULT 'unknown',
      code TEXT NOT NULL DEFAULT 'PENDING',
      label TEXT,
      summary TEXT,
      status_code INTEGER,
      failed_leg TEXT,
      updated_at TEXT,
      updated_epoch_ms INTEGER,
      consec_fail INTEGER NOT NULL DEFAULT 0,
      last_alert_at INTEGER NOT NULL DEFAULT 0,
      active_code TEXT,
      active_since INTEGER,
      latest_layer_json TEXT,
      PRIMARY KEY (target_id, layer)
    );

    CREATE TABLE IF NOT EXISTS monitor_incidents (
      id TEXT PRIMARY KEY,
      ts TEXT NOT NULL,
      epoch_ms INTEGER NOT NULL,
      target_id TEXT NOT NULL,
      target_name TEXT,
      layer TEXT,
      kind TEXT NOT NULL,
      level TEXT NOT NULL,
      code TEXT NOT NULL,
      consecutive INTEGER,
      duration_sec INTEGER,
      summary TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_incidents_epoch ON monitor_incidents(epoch_ms DESC);
    CREATE INDEX IF NOT EXISTS idx_incidents_target ON monitor_incidents(target_id, epoch_ms DESC);

    CREATE TABLE IF NOT EXISTS monitor_daily_budget (
      budget_day TEXT NOT NULL,
      target_id TEXT NOT NULL,
      calls_used INTEGER NOT NULL DEFAULT 0,
      tokens_used INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (budget_day, target_id)
    );

    CREATE TABLE IF NOT EXISTS monitor_config_versions (
      target_id TEXT NOT NULL,
      config_version TEXT NOT NULL,
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      meta_json TEXT,
      PRIMARY KEY (target_id, config_version)
    );
  `);

  const storageStatus = {
    ok: true,
    engine: 'node:sqlite',
    dbPath,
    lastWriteError: null,
    lastWriteAt: null,
    migratedSamples: 0,
    migratedAlerts: 0,
    migrationWarnings: [],
  };

  // 预编译常用语句
  const stmtInsertSample = db.prepare(`
    INSERT INTO monitor_samples (
      run_id, trigger_source, probe_mode, target_id, target_name, config_version,
      ts, epoch_ms, duration_ms, route_mode, protocol, model, layers_run,
      overall_level, overall_code,
      l1_ok, l1_fail_pct, l1_tls_p50_ms, l1_tcp_p50_ms,
      l2_ok, l2_cold_ms, l2_warm_ms, l2_cold_tls_ms, l2_warm_ttfb_ms, l2_reused, l2_status,
      l3_ok, l3_budget_exhausted, l3_cold_ttft_ms, l3_warm_ttft_ms, l3_cold_total_ms, l3_warm_total_ms, l3_warm_tps, l3_max_gap_ms, l3_reused, l3_cold_status, l3_warm_status,
      payload_json
    ) VALUES (
      ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?,
      ?, ?,
      ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?
    )
  `);

  const stmtInsertReq = db.prepare(`
    INSERT INTO monitor_requests (
      sample_id, run_id, trigger_source, probe_mode, target_id, target_name,
      config_version, model, route_mode, layer, leg, ts, epoch_ms,
      ok, status_code, reused_socket, dns_ms, tcp_ms, tls_ms,
      http_ttfb_ms, server_ttfb_ms, first_sse_ms, first_reasoning_ms, first_visible_ms,
      ttft_ms, stream_complete_ms, total_ms, max_chunk_gap_ms, tps,
      stage_reached, error, diag_level, diag_code
    ) VALUES (
      ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?,
      ?, ?, ?, ?
    )
  `);

  const stmtUpsertLayer = db.prepare(`
    INSERT INTO monitor_layer_state (
      target_id, layer, config_version, level, code, label, summary,
      status_code, failed_leg, updated_at, updated_epoch_ms,
      consec_fail, last_alert_at, active_code, active_since, latest_layer_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, NULL, NULL, ?)
    ON CONFLICT(target_id, layer) DO UPDATE SET
      config_version = excluded.config_version,
      level = excluded.level,
      code = excluded.code,
      label = excluded.label,
      summary = excluded.summary,
      status_code = excluded.status_code,
      failed_leg = excluded.failed_leg,
      updated_at = excluded.updated_at,
      updated_epoch_ms = excluded.updated_epoch_ms,
      latest_layer_json = excluded.latest_layer_json
  `);

  const stmtUpsertConfigVer = db.prepare(`
    INSERT INTO monitor_config_versions (target_id, config_version, first_seen_at, last_seen_at, meta_json)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(target_id, config_version) DO UPDATE SET
      last_seen_at = excluded.last_seen_at,
      meta_json = excluded.meta_json
  `);

  const stmtInsertIncident = db.prepare(`
    INSERT OR IGNORE INTO monitor_incidents (
      id, ts, epoch_ms, target_id, target_name, layer, kind, level, code, consecutive, duration_sec, summary
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  function recordStorageSuccess() {
    storageStatus.ok = true;
    storageStatus.lastWriteError = null;
    storageStatus.lastWriteAt = new Date().toISOString();
  }

  function recordStorageFailure(err) {
    storageStatus.ok = false;
    storageStatus.lastWriteError = String(err?.message || err).slice(0, 240);
  }

  function sanitizeLegacyL3Sample(l3) {
    if (!l3 || typeof l3 !== 'object') return l3;
    const fixLeg = (leg) => {
      if (!leg || typeof leg !== 'object') return leg;
      const badHttp = leg.statusCode >= 400 || leg.statusCode === 0;
      const hasVisible = !badHttp && (leg.firstVisibleTokenMs != null || leg.outChars > 0);
      const hasAnyModel = !badHttp && (hasVisible || leg.firstReasoningMs != null || leg.reasoningChars > 0);
      return {
        ...leg,
        httpTtfbMs: leg.httpTtfbMs ?? (badHttp ? leg.ttftMs : null),
        firstVisibleTokenMs: hasVisible ? (leg.firstVisibleTokenMs ?? leg.ttftMs ?? null) : null,
        ttftMs: hasAnyModel ? (leg.ttftMs ?? null) : null,
      };
    };
    return {
      ...l3,
      cold: fixLeg(l3.cold),
      warm: l3.warm ? fixLeg(l3.warm) : null,
    };
  }

  function appendSampleInternal(sample, { updateLayerState = true } = {}) {
    if (!sample || !sample.targetId) return null;
    const l3Clean = sample.l3 ? sanitizeLegacyL3Sample(sample.l3) : null;
    const cleanSample = l3Clean ? { ...sample, l3: l3Clean } : sample;
    const configVersion = cleanSample.configVersion || computeTargetConfigVersion({
      base_url: cleanSample.base_url,
      route_mode: cleanSample.route_mode,
      protocol: cleanSample.protocol,
      l3: { model: cleanSample.model || cleanSample.l3?.model || '' },
    });
    const d1 = deriveLayerDiag('l1', cleanSample);
    const d2 = deriveLayerDiag('l2', cleanSample);
    const d3 = deriveLayerDiag('l3', cleanSample);
    const aggDiag = cleanSample.diagnosis || aggregateLayerDiagnoses({ l1Diag: d1, l2Diag: d2, l3Diag: d3 });

    const l3ColdTtft = cleanSample.l3?.cold?.firstVisibleTokenMs ?? cleanSample.l3?.cold?.ttftMs ?? null;
    const l3WarmTtft = cleanSample.l3?.warm?.firstVisibleTokenMs ?? cleanSample.l3?.warm?.ttftMs ?? null;
    const l3MaxGap = Math.max(cleanSample.l3?.cold?.maxChunkGapMs || 0, cleanSample.l3?.warm?.maxChunkGapMs || 0) || null;

    const info = stmtInsertSample.run(
      cleanSample.runId || null,
      cleanSample.triggerSource || 'auto',
      cleanSample.probeMode || 'legacy',
      cleanSample.targetId,
      cleanSample.name || cleanSample.targetId,
      configVersion,
      cleanSample.ts,
      cleanSample.epochMs || Date.now(),
      cleanSample.durationMs ?? null,
      cleanSample.route_mode || '',
      cleanSample.protocol || 'none',
      cleanSample.model || cleanSample.l3?.model || '',
      JSON.stringify(cleanSample.layersRun || []),
      aggDiag.level || 'ok',
      aggDiag.code || 'OK',
      cleanSample.l1 ? (cleanSample.l1.ok ? 1 : 0) : null,
      cleanSample.l1 ? (cleanSample.l1.probeFailureRatePct ?? cleanSample.l1.lossPct ?? null) : null,
      cleanSample.l1?.tlsP50ms ?? null,
      cleanSample.l1?.tcpP50ms ?? null,
      cleanSample.l2 ? (cleanSample.l2.ok ? 1 : 0) : null,
      cleanSample.l2?.cold?.totalMs ?? null,
      cleanSample.l2?.warm?.totalMs ?? null,
      cleanSample.l2?.cold?.tlsMs ?? null,
      cleanSample.l2?.warm?.serverTtfbMs ?? null,
      cleanSample.l2?.keepaliveReused == null ? null : (cleanSample.l2.keepaliveReused ? 1 : 0),
      cleanSample.l2?.cold?.statusCode ?? null,
      (cleanSample.l3 && (!cleanSample.l3.skipped || cleanSample.l3.budgetExhausted)) ? (cleanSample.l3.ok ? 1 : 0) : null,
      cleanSample.l3?.budgetExhausted ? 1 : 0,
      l3ColdTtft,
      l3WarmTtft,
      cleanSample.l3?.cold?.totalMs ?? null,
      cleanSample.l3?.warm?.totalMs ?? null,
      cleanSample.l3?.warm?.tps ?? cleanSample.l3?.cold?.tps ?? null,
      l3MaxGap,
      cleanSample.l3?.keepaliveReused == null ? null : (cleanSample.l3.keepaliveReused ? 1 : 0),
      cleanSample.l3?.cold?.statusCode ?? null,
      cleanSample.l3?.warm?.statusCode ?? null,
      JSON.stringify({ ...cleanSample, configVersion, layerDiagnoses: { l1: d1, l2: d2, l3: d3 }, diagnosis: aggDiag }),
    );
    const sampleId = Number(info.lastInsertRowid);

    const reqRows = buildRequestRows({ ...cleanSample, configVersion, layerDiagnoses: { l1: d1, l2: d2, l3: d3 } }, sampleId);
    for (const r of reqRows) {
      stmtInsertReq.run(
        r.sample_id, r.run_id, r.trigger_source, r.probe_mode, r.target_id, r.target_name,
        r.config_version, r.model, r.route_mode, r.layer, r.leg, r.ts, r.epoch_ms,
        r.ok, r.status_code, r.reused_socket, r.dns_ms, r.tcp_ms, r.tls_ms,
        r.http_ttfb_ms, r.server_ttfb_ms, r.first_sse_ms, r.first_reasoning_ms, r.first_visible_ms,
        r.ttft_ms, r.stream_complete_ms, r.total_ms, r.max_chunk_gap_ms, r.tps,
        r.stage_reached, r.error, r.diag_level, r.diag_code,
      );
    }

    stmtUpsertConfigVer.run(
      cleanSample.targetId,
      configVersion,
      cleanSample.ts,
      cleanSample.ts,
      JSON.stringify({
        base_url: cleanSample.base_url || '',
        route_mode: cleanSample.route_mode || '',
        protocol: cleanSample.protocol || 'none',
        model: cleanSample.model || cleanSample.l3?.model || '',
      }),
    );

    if (updateLayerState) {
      const epochMs = cleanSample.epochMs || Date.now();
      // 仅更新本次实际测过的层！L1 成功绝不覆盖 L3 的状态！
      if (cleanSample.l1 && d1) {
        stmtUpsertLayer.run(
          cleanSample.targetId, 'l1', configVersion, d1.level, d1.code, d1.label || '', d1.summary || '',
          null, null, cleanSample.ts, epochMs, JSON.stringify(cleanSample.l1),
        );
      }
      if (cleanSample.l2 && d2) {
        stmtUpsertLayer.run(
          cleanSample.targetId, 'l2', configVersion, d2.level, d2.code, d2.label || '', d2.summary || '',
          d2.statusCode ?? cleanSample.l2.cold?.statusCode ?? null, d2.failedLeg || null,
          cleanSample.ts, epochMs, JSON.stringify(cleanSample.l2),
        );
      }
      if (cleanSample.l3 && (!cleanSample.l3.skipped || cleanSample.l3.budgetExhausted) && d3) {
        stmtUpsertLayer.run(
          cleanSample.targetId, 'l3', configVersion, d3.level, d3.code, d3.label || '', d3.summary || '',
          d3.statusCode ?? cleanSample.l3.cold?.statusCode ?? null, d3.failedLeg || cleanSample.l3.failedLeg || null,
          cleanSample.ts, epochMs, JSON.stringify(cleanSample.l3),
        );
      }
    }
    return sampleId;
  }

  function appendSample(sample) {
    try {
      db.exec('BEGIN IMMEDIATE');
      appendSampleInternal(sample, { updateLayerState: true });
      db.exec('COMMIT');
      recordStorageSuccess();
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch {}
      recordStorageFailure(err);
      throw err;
    }
    return getTargetLatest(sample.targetId);
  }

  // ---------- 分层独立告警评估（每层独立计数与恢复，L1 成功绝不重置 L3 失败次数） ----------
  function evaluateLayerAlert(target, layer, diag, alertCfg = {}, nowMs = Date.now()) {
    if (!diag) return null;
    const consecThreshold = Math.max(1, Number(alertCfg.consecutive_failures) || 2);
    const cooldownMs = Math.max(1, Number(alertCfg.cooldown_minutes) || 30) * 60_000;

    const existing = db.prepare(
      'SELECT consec_fail, last_alert_at, active_code, active_since FROM monitor_layer_state WHERE target_id = ? AND layer = ?',
    ).get(target.id, layer);

    let consecFail = Number(existing?.consec_fail || 0);
    let lastAlertAt = Number(existing?.last_alert_at || 0);
    let activeCode = existing?.active_code || null;
    let activeSince = existing?.active_since ? Number(existing.active_since) : null;
    let emitted = null;

    if (diag.level === 'ok') {
      if (activeCode) {
        emitted = {
          id: `evt-${nowMs}-${layer}-${Math.random().toString(36).slice(2, 6)}`,
          ts: new Date(nowMs).toISOString(),
          epochMs: nowMs,
          targetId: target.id,
          targetName: target.name || target.id,
          layer,
          kind: 'resolved',
          level: 'ok',
          code: activeCode,
          durationSec: Math.max(1, Math.round((nowMs - (activeSince || nowMs)) / 1000)),
          summary: `[${layer.toUpperCase()}] 已恢复正常（原异常：${activeCode}）`,
        };
        activeCode = null;
        activeSince = null;
      }
      consecFail = 0;
    } else {
      consecFail += 1;
      const shouldEmit = consecFail >= consecThreshold
        && (activeCode !== diag.code || (nowMs - lastAlertAt) >= cooldownMs);
      if (shouldEmit) {
        if (!activeCode) activeSince = nowMs;
        activeCode = diag.code;
        lastAlertAt = nowMs;
        emitted = {
          id: `evt-${nowMs}-${layer}-${Math.random().toString(36).slice(2, 6)}`,
          ts: new Date(nowMs).toISOString(),
          epochMs: nowMs,
          targetId: target.id,
          targetName: target.name || target.id,
          layer,
          kind: 'triggered',
          level: diag.level,
          code: diag.code,
          consecutive: consecFail,
          summary: `[${layer.toUpperCase()}] ${diag.summary || diag.code}`,
        };
      }
    }

    if (existing) {
      db.prepare(`
        UPDATE monitor_layer_state
        SET consec_fail = ?, last_alert_at = ?, active_code = ?, active_since = ?
        WHERE target_id = ? AND layer = ?
      `).run(consecFail, lastAlertAt, activeCode, activeSince, target.id, layer);
    } else {
      db.prepare(`
        INSERT INTO monitor_layer_state (
          target_id, layer, config_version, level, code, label, summary,
          updated_at, updated_epoch_ms, consec_fail, last_alert_at, active_code, active_since
        ) VALUES (?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        target.id, layer, diag.level, diag.code, diag.label || '', diag.summary || '',
        new Date(nowMs).toISOString(), nowMs, consecFail, lastAlertAt, activeCode, activeSince,
      );
    }

    if (emitted) {
      stmtInsertIncident.run(
        emitted.id, emitted.ts, emitted.epochMs, emitted.targetId, emitted.targetName, emitted.layer,
        emitted.kind, emitted.level, emitted.code, emitted.consecutive ?? null, emitted.durationSec ?? null, emitted.summary,
      );
    }
    return emitted;
  }

  function evaluateAlerts(target, sample, alertCfg = {}) {
    const events = [];
    const nowMs = sample.epochMs || Date.now();
    const layers = [];
    if (sample.l1) layers.push(['l1', deriveLayerDiag('l1', sample)]);
    if (sample.l2) layers.push(['l2', deriveLayerDiag('l2', sample)]);
    if (sample.l3 && (!sample.l3.skipped || sample.l3.budgetExhausted)) layers.push(['l3', deriveLayerDiag('l3', sample)]);
    // 兼容单测中构造的精简伪样本（仅含 diagnosis，无 l1/l2/l3 对象）
    if (!layers.length && sample.diagnosis) {
      const guessLayer = sample.diagnosis.sourceLayer || (sample.diagnosis.code === 'NET_LOSS_OR_TIMEOUT' ? 'l1' : 'l2');
      layers.push([guessLayer, { layer: guessLayer, ...sample.diagnosis }]);
    }
    try {
      db.exec('BEGIN IMMEDIATE');
      for (const [layer, diag] of layers) {
        const ev = evaluateLayerAlert(target, layer, diag, alertCfg, nowMs);
        if (ev) events.push(ev);
      }
      db.exec('COMMIT');
      recordStorageSuccess();
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch {}
      recordStorageFailure(err);
      throw err;
    }
    return events;
  }

  // 向后兼容接口：返回首条告警或 null
  function evaluateAlert(target, sample, alertCfg = {}) {
    const events = evaluateAlerts(target, sample, alertCfg);
    return events.length ? events[0] : null;
  }

  // ---------- 每日 L3 预算持久化账本（重启不丢失） ----------
  function getDailyBudgetUsage(day = dayKey()) {
    const rows = db.prepare('SELECT target_id, calls_used, tokens_used FROM monitor_daily_budget WHERE budget_day = ?').all(day);
    const callsByTarget = {};
    let totalOutputTokens = 0;
    for (const r of rows) {
      callsByTarget[r.target_id] = Number(r.calls_used || 0);
      totalOutputTokens += Number(r.tokens_used || 0);
    }
    return { budgetDay: day, totalOutputTokens, callsByTarget };
  }

  function recordDailyBudgetUsage(targetId, calls = 1, tokens = 0, day = dayKey()) {
    try {
      db.prepare(`
        INSERT INTO monitor_daily_budget (budget_day, target_id, calls_used, tokens_used, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(budget_day, target_id) DO UPDATE SET
          calls_used = calls_used + excluded.calls_used,
          tokens_used = tokens_used + excluded.tokens_used,
          updated_at = excluded.updated_at
      `).run(day, targetId, Math.max(0, Number(calls) || 0), Math.max(0, Number(tokens) || 0), new Date().toISOString());
      recordStorageSuccess();
    } catch (err) {
      recordStorageFailure(err);
      throw err;
    }
    return getDailyBudgetUsage(day);
  }

  // ---------- 分维度统计与同配置环比 ----------
  function computeBaseline(targetId, { hours = 24, configVersion = null } = {}) {
    const cutoff = Date.now() - Math.max(0.5, Number(hours) || 24) * 3600_000;
    const rows = configVersion
      ? db.prepare(`
          SELECT layer, leg, ok, reused_socket, tls_ms, server_ttfb_ms, total_ms, first_visible_ms, ttft_ms
          FROM monitor_requests
          WHERE target_id = ? AND epoch_ms >= ? AND config_version = ?
        `).all(targetId, cutoff, configVersion)
      : db.prepare(`
          SELECT layer, leg, ok, reused_socket, tls_ms, server_ttfb_ms, total_ms, first_visible_ms, ttft_ms
          FROM monitor_requests
          WHERE target_id = ? AND epoch_ms >= ?
        `).all(targetId, cutoff);

    if (!rows.length) return null;

    const byLayer = { l1: [], l2: [], l3: [] };
    for (const r of rows) {
      if (byLayer[r.layer]) byLayer[r.layer].push(r);
    }

    const rate = (arr) => (arr.length ? +((arr.filter((x) => x.ok === 1).length / arr.length) * 100).toFixed(1) : null);
    const l1Tls = byLayer.l1.map((x) => x.tls_ms).filter((x) => Number.isFinite(x) && x > 0);
    const l2ColdTls = byLayer.l2.filter((x) => x.leg === 'cold').map((x) => x.tls_ms).filter((x) => Number.isFinite(x) && x > 0);
    const tlsAll = l1Tls.length ? l1Tls : l2ColdTls;
    const l2Warm = byLayer.l2.filter((x) => x.leg === 'warm');
    const l2Cold = byLayer.l2.filter((x) => x.leg === 'cold');
    const l3Cold = byLayer.l3.filter((x) => x.leg === 'cold');
    const l3Warm = byLayer.l3.filter((x) => x.leg === 'warm');

    const l2WarmTtfb = l2Warm.map((x) => x.server_ttfb_ms).filter((x) => Number.isFinite(x) && x > 0);
    const l3WarmTtft = l3Warm.map((x) => x.first_visible_ms ?? x.ttft_ms).filter((x) => Number.isFinite(x) && x > 0);
    const l3ColdTtft = l3Cold.map((x) => x.first_visible_ms ?? x.ttft_ms).filter((x) => Number.isFinite(x) && x > 0);

    const l2ReuseValid = l2Warm.filter((x) => x.reused_socket === 1).length;
    const l3ReuseValid = l3Warm.filter((x) => x.reused_socket === 1).length;

    // 分别给出各维度成功率与样本数，不再把每分钟 L1 和每 30 分钟 L3 混算成一个失真数字
    const primaryLayerArr = byLayer.l3.length ? byLayer.l3 : (byLayer.l2.length ? byLayer.l2 : byLayer.l1);
    return {
      windowHours: hours,
      samples: rows.length,
      availabilityPct: rate(primaryLayerArr), // 向后兼容（以最高激活业务层为口径，不再被 L1 稀释）
      tlsP50ms: pct(tlsAll, 0.5),
      tlsP90ms: pct(tlsAll, 0.9),
      warmTtfbP50ms: pct(l2WarmTtfb, 0.5),
      warmTtftP50ms: pct(l3WarmTtft, 0.5),
      warmTtftP90ms: pct(l3WarmTtft, 0.9),
      coldTtftP50ms: pct(l3ColdTtft, 0.5),
      dimensions: {
        l1: {
          samples: byLayer.l1.length,
          okCount: byLayer.l1.filter((x) => x.ok === 1).length,
          successRatePct: rate(byLayer.l1),
          tlsP50ms: pct(l1Tls, 0.5),
          tlsP90ms: pct(l1Tls, 0.9),
        },
        l2: {
          samples: byLayer.l2.length,
          okCount: byLayer.l2.filter((x) => x.ok === 1).length,
          successRatePct: rate(byLayer.l2),
          coldTotalP50ms: pct(l2Cold.map((x) => x.total_ms).filter((x) => Number.isFinite(x) && x > 0), 0.5),
          warmTotalP50ms: pct(l2Warm.map((x) => x.total_ms).filter((x) => Number.isFinite(x) && x > 0), 0.5),
          warmTtfbP50ms: pct(l2WarmTtfb, 0.5),
          reuseSamples: l2Warm.length,
          reuseRatePct: l2Warm.length ? +((l2ReuseValid / l2Warm.length) * 100).toFixed(1) : null,
        },
        l3: {
          samples: byLayer.l3.length,
          okCount: byLayer.l3.filter((x) => x.ok === 1).length,
          successRatePct: rate(byLayer.l3),
          coldTtftP50ms: pct(l3ColdTtft, 0.5),
          warmTtftP50ms: pct(l3WarmTtft, 0.5),
          warmTtftP90ms: pct(l3WarmTtft, 0.9),
          reuseSamples: l3Warm.length,
          reuseRatePct: l3Warm.length ? +((l3ReuseValid / l3Warm.length) * 100).toFixed(1) : null,
        },
      },
    };
  }

  function computeRecentComparison(targetId) {
    const pickPair = (layer, leg, metricCol) => {
      const rows = db.prepare(`
        SELECT ts, epoch_ms, config_version, ok, status_code, ${metricCol} AS val
        FROM monitor_requests
        WHERE target_id = ? AND layer = ? AND leg = ?
        ORDER BY epoch_ms DESC, id DESC
        LIMIT 8
      `).all(targetId, layer, leg);
      if (!rows.length) return null;
      const curr = rows[0];
      const prevSameCfg = rows.slice(1).find((r) => r.config_version === curr.config_version && r.val != null);
      const prevAny = rows[1] || null;
      const deltaMs = (curr.val != null && prevSameCfg?.val != null)
        ? +(curr.val - prevSameCfg.val).toFixed(1) : null;
      const deltaPct = (deltaMs != null && prevSameCfg?.val > 0)
        ? +((deltaMs / prevSameCfg.val) * 100).toFixed(1) : null;
      return {
        layer,
        leg,
        current: { ts: curr.ts, ok: curr.ok === 1, statusCode: curr.status_code, valueMs: curr.val },
        previous: prevSameCfg ? { ts: prevSameCfg.ts, ok: prevSameCfg.ok === 1, statusCode: prevSameCfg.status_code, valueMs: prevSameCfg.val } : null,
        configChangedSinceLast: Boolean(prevAny && prevAny.config_version !== curr.config_version),
        deltaMs,
        deltaPct,
        recentValues: rows.slice(0, 5).map((r) => ({ ts: r.ts, ok: r.ok === 1, statusCode: r.status_code, valueMs: r.val, sameConfig: r.config_version === curr.config_version })),
      };
    };

    return {
      l1Tls: pickPair('l1', 'summary', 'tls_ms'),
      l2Cold: pickPair('l2', 'cold', 'total_ms'),
      l2Warm: pickPair('l2', 'warm', 'total_ms'),
      l3ColdTtft: pickPair('l3', 'cold', 'COALESCE(first_visible_ms, ttft_ms)'),
      l3WarmTtft: pickPair('l3', 'warm', 'COALESCE(first_visible_ms, ttft_ms)'),
    };
  }

  function getTargetLatest(targetId) {
    const layerRows = db.prepare('SELECT * FROM monitor_layer_state WHERE target_id = ?').all(targetId);
    const lastSampleRow = db.prepare('SELECT payload_json, ts, epoch_ms, duration_ms, config_version, layers_run, probe_mode, trigger_source FROM monitor_samples WHERE target_id = ? ORDER BY epoch_ms DESC, id DESC LIMIT 1').get(targetId);
    if (!layerRows.length && !lastSampleRow) return null;

    const layersState = {};
    const layerData = { l1: null, l2: null, l3: null };
    const layerUpdatedAt = { l1: null, l2: null, l3: null };
    const layerDiags = { l1: null, l2: null, l3: null };

    for (const r of layerRows) {
      layersState[r.layer] = {
        layer: r.layer,
        level: r.level,
        code: r.code,
        label: r.label,
        summary: r.summary,
        statusCode: r.status_code,
        failedLeg: r.failed_leg,
        updatedAt: r.updated_at,
        updatedEpochMs: r.updated_epoch_ms,
        consecFail: r.consec_fail,
        activeCode: r.active_code,
        configVersion: r.config_version,
      };
      layerData[r.layer] = safeJsonParse(r.latest_layer_json, null);
      layerUpdatedAt[r.layer] = r.updated_at;
      layerDiags[r.layer] = {
        layer: r.layer,
        level: r.level,
        code: r.code,
        label: r.label,
        summary: r.summary,
        statusCode: r.status_code ?? undefined,
        failedLeg: r.failed_leg || undefined,
      };
    }

    // 核心修正：整体 diagnosis 由各独立层状态聚合得出，L1 成功绝不会把 L3 故障覆盖为绿色 OK！
    const diagnosis = aggregateLayerDiagnoses({
      l1Diag: layerDiags.l1,
      l2Diag: layerDiags.l2,
      l3Diag: layerDiags.l3,
    });

    const lastPayload = safeJsonParse(lastSampleRow?.payload_json, {}) || {};
    return {
      ts: lastSampleRow?.ts || layerUpdatedAt.l3 || layerUpdatedAt.l2 || layerUpdatedAt.l1,
      epochMs: lastSampleRow?.epoch_ms || 0,
      durationMs: lastSampleRow?.duration_ms || 0,
      targetId,
      configVersion: lastSampleRow?.config_version || '',
      probeMode: lastSampleRow?.probe_mode || null,
      triggerSource: lastSampleRow?.trigger_source || null,
      layersRun: safeJsonParse(lastSampleRow?.layers_run, []),
      l1: layerData.l1 ?? lastPayload.l1 ?? null,
      l2: layerData.l2 ?? lastPayload.l2 ?? null,
      l3: layerData.l3 ?? lastPayload.l3 ?? null,
      l1UpdatedAt: layerUpdatedAt.l1,
      l2UpdatedAt: layerUpdatedAt.l2,
      l3UpdatedAt: layerUpdatedAt.l3,
      layerStates: layersState,
      diagnosis,
      baseline: computeBaseline(targetId, { hours: 24 }),
      comparison: computeRecentComparison(targetId),
    };
  }

  function getLatestMap() {
    const ids = db.prepare(`
      SELECT DISTINCT target_id FROM (
        SELECT target_id FROM monitor_layer_state
        UNION
        SELECT target_id FROM monitor_samples
      )
    `).all().map((r) => r.target_id);
    const out = {};
    for (const id of ids) {
      const item = getTargetLatest(id);
      if (item) out[id] = item;
    }
    return out;
  }

  function getHistory(targetId, optsOrHours = 24) {
    const opts = typeof optsOrHours === 'object' && optsOrHours !== null
      ? optsOrHours
      : { hours: Number(optsOrHours) || 24 };
    const hours = Math.max(0.5, Math.min(24 * 90, Number(opts.hours) || 24));
    const toMs = Number(opts.toMs) || Date.now();
    const fromMs = Number(opts.fromMs) || (toMs - hours * 3600_000);
    const maxPoints = Math.max(50, Math.min(2000, Number(opts.limit) || 1200));

    const rows = db.prepare(`
      SELECT id, ts, epoch_ms, trigger_source, probe_mode, config_version, model,
             overall_level, overall_code, layers_run,
             l1_ok, l1_fail_pct, l1_tls_p50_ms, l1_tcp_p50_ms,
             l2_ok, l2_cold_ms, l2_warm_ms, l2_cold_tls_ms, l2_warm_ttfb_ms, l2_reused, l2_status,
             l3_ok, l3_budget_exhausted, l3_cold_ttft_ms, l3_warm_ttft_ms, l3_cold_total_ms, l3_warm_total_ms, l3_warm_tps, l3_max_gap_ms, l3_reused, l3_cold_status, l3_warm_status
      FROM monitor_samples
      WHERE target_id = ? AND epoch_ms >= ? AND epoch_ms <= ?
      ORDER BY epoch_ms ASC, id ASC
    `).all(targetId, fromMs, toMs);

    // 若超长窗口点数超过 maxPoints，按时间均匀保留首尾与异常点，不再硬砍最后 60 个点！
    let selected = rows;
    if (rows.length > maxPoints) {
      const step = rows.length / maxPoints;
      selected = [];
      for (let i = 0; i < maxPoints; i += 1) {
        selected.push(rows[Math.min(rows.length - 1, Math.floor(i * step))]);
      }
      if (selected[selected.length - 1] !== rows[rows.length - 1]) selected[selected.length - 1] = rows[rows.length - 1];
    }

    const points = selected.map((r) => ({
      id: r.id,
      ts: r.ts,
      epochMs: r.epoch_ms,
      triggerSource: r.trigger_source,
      probeMode: r.probe_mode,
      configVersion: r.config_version,
      model: r.model,
      layersRun: safeJsonParse(r.layers_run, []),
      level: r.overall_level || 'ok',
      code: r.overall_code || 'OK',
      l1Ok: r.l1_ok == null ? null : r.l1_ok === 1,
      l1LossPct: r.l1_fail_pct,
      l1FailPct: r.l1_fail_pct,
      l1TlsP50ms: r.l1_tls_p50_ms,
      l1TcpP50ms: r.l1_tcp_p50_ms,
      l2Ok: r.l2_ok == null ? null : r.l2_ok === 1,
      l2ColdMs: r.l2_cold_ms,
      l2WarmMs: r.l2_warm_ms,
      l2ColdTlsMs: r.l2_cold_tls_ms,
      l2WarmTtfbMs: r.l2_warm_ttfb_ms,
      l2Reused: r.l2_reused == null ? null : r.l2_reused === 1,
      l2Status: r.l2_status,
      l3Ok: r.l3_ok == null ? null : r.l3_ok === 1,
      l3BudgetExhausted: r.l3_budget_exhausted === 1,
      l3ColdTtftMs: r.l3_cold_ttft_ms,
      l3WarmTtftMs: r.l3_warm_ttft_ms,
      l3ColdTotalMs: r.l3_cold_total_ms,
      l3WarmTotalMs: r.l3_warm_total_ms,
      l3WarmTps: r.l3_warm_tps,
      l3MaxGapMs: r.l3_max_gap_ms,
      l3Reused: r.l3_reused == null ? null : r.l3_reused === 1,
      l3ColdStatus: r.l3_cold_status,
      l3WarmStatus: r.l3_warm_status,
    }));

    const configChanges = db.prepare(`
      SELECT config_version, first_seen_at, last_seen_at, meta_json
      FROM monitor_config_versions
      WHERE target_id = ?
      ORDER BY first_seen_at ASC
    `).all(targetId).map((r) => ({
      configVersion: r.config_version,
      firstSeenAt: r.first_seen_at,
      lastSeenAt: r.last_seen_at,
      meta: safeJsonParse(r.meta_json, {}),
    }));

    return {
      targetId,
      hours,
      fromMs,
      toMs,
      totalInWindow: rows.length,
      points,
      configChanges,
      baseline: computeBaseline(targetId, { hours }),
      comparison: computeRecentComparison(targetId),
    };
  }

  function getRecords({
    targetId = '',
    hours = 24,
    fromMs = null,
    toMs = null,
    layer = '',
    leg = '',
    status = '', // 'ok' | 'fail' | ''
    triggerSource = '',
    probeMode = '',
    limit = 50,
    offset = 0,
  } = {}) {
    const endMs = Number(toMs) || Date.now();
    const startMs = Number(fromMs) || (endMs - Math.max(0.5, Number(hours) || 24) * 3600_000);
    const lim = Math.max(1, Math.min(200, Number(limit) || 50));
    const off = Math.max(0, Number(offset) || 0);

    const where = ['epoch_ms >= ? AND epoch_ms <= ?'];
    const params = [startMs, endMs];
    if (targetId) { where.push('target_id = ?'); params.push(targetId); }
    if (layer) { where.push('layer = ?'); params.push(layer); }
    if (leg) { where.push('leg = ?'); params.push(leg); }
    if (status === 'ok') where.push('ok = 1');
    else if (status === 'fail') where.push('ok = 0');
    if (triggerSource) { where.push('trigger_source = ?'); params.push(triggerSource); }
    if (probeMode) { where.push('probe_mode = ?'); params.push(probeMode); }

    const whereSql = where.join(' AND ');
    const total = Number(db.prepare(`SELECT COUNT(*) AS cnt FROM monitor_requests WHERE ${whereSql}`).get(...params)?.cnt || 0);
    const rows = db.prepare(`
      SELECT *
      FROM monitor_requests
      WHERE ${whereSql}
      ORDER BY epoch_ms DESC, id DESC
      LIMIT ? OFFSET ?
    `).all(...params, lim, off);

    // 附加同配置同层同冷热前一次观测值，便于历史明细直接展示环比变化
    const prevStmt = db.prepare(`
      SELECT ts, total_ms, first_visible_ms, ttft_ms, tls_ms
      FROM monitor_requests
      WHERE target_id = ? AND layer = ? AND leg = ? AND config_version = ? AND (epoch_ms < ? OR (epoch_ms = ? AND id < ?))
      ORDER BY epoch_ms DESC, id DESC
      LIMIT 1
    `);

    const records = rows.map((r) => {
      const prev = prevStmt.get(r.target_id, r.layer, r.leg, r.config_version, r.epoch_ms, r.epoch_ms, r.id);
      const currPrimary = r.layer === 'l3' ? (r.first_visible_ms ?? r.ttft_ms) : (r.layer === 'l1' ? r.tls_ms : r.total_ms);
      const prevPrimary = prev
        ? (r.layer === 'l3' ? (prev.first_visible_ms ?? prev.ttft_ms) : (r.layer === 'l1' ? prev.tls_ms : prev.total_ms))
        : null;
      const deltaMs = (currPrimary != null && prevPrimary != null) ? +(currPrimary - prevPrimary).toFixed(1) : null;
      return {
        id: r.id,
        sampleId: r.sample_id,
        runId: r.run_id,
        triggerSource: r.trigger_source,
        probeMode: r.probe_mode,
        targetId: r.target_id,
        targetName: r.target_name,
        configVersion: r.config_version,
        model: r.model,
        routeMode: r.route_mode,
        layer: r.layer,
        leg: r.leg,
        ts: r.ts,
        epochMs: r.epoch_ms,
        ok: r.ok === 1,
        statusCode: r.status_code,
        reusedSocket: r.reused_socket === 1,
        dnsMs: r.dns_ms,
        tcpMs: r.tcp_ms,
        tlsMs: r.tls_ms,
        httpTtfbMs: r.http_ttfb_ms,
        serverTtfbMs: r.server_ttfb_ms,
        firstSseMs: r.first_sse_ms,
        firstReasoningMs: r.first_reasoning_ms,
        firstVisibleMs: r.first_visible_ms,
        ttftMs: r.ttft_ms,
        streamCompleteMs: r.stream_complete_ms,
        totalMs: r.total_ms,
        maxChunkGapMs: r.max_chunk_gap_ms,
        tps: r.tps,
        stageReached: r.stage_reached,
        error: r.error,
        diagLevel: r.diag_level,
        diagCode: r.diag_code,
        primaryMetricMs: currPrimary,
        prevPrimaryMetricMs: prevPrimary,
        deltaMs,
      };
    });

    return { total, limit: lim, offset: off, fromMs: startMs, toMs: endMs, records };
  }

  function getAlerts(limit = 50, targetId = '') {
    const lim = Math.max(1, Math.min(200, Number(limit) || 50));
    const rows = targetId
      ? db.prepare('SELECT * FROM monitor_incidents WHERE target_id = ? ORDER BY epoch_ms DESC LIMIT ?').all(targetId, lim)
      : db.prepare('SELECT * FROM monitor_incidents ORDER BY epoch_ms DESC LIMIT ?').all(lim);
    return rows.map((r) => ({
      id: r.id,
      ts: r.ts,
      epochMs: r.epoch_ms,
      targetId: r.target_id,
      targetName: r.target_name,
      layer: r.layer,
      kind: r.kind,
      level: r.level,
      code: r.code,
      consecutive: r.consecutive ?? undefined,
      durationSec: r.duration_sec ?? undefined,
      summary: r.summary,
    }));
  }

  function pruneExpired(days = retentionDays) {
    const keepMs = Math.max(1, Number(days) || 14) * 86400_000;
    const cutoffEpoch = Date.now() - keepMs;
    const cutoffDay = dayKey(cutoffEpoch);
    let removed = 0;
    try {
      const r1 = db.prepare('DELETE FROM monitor_samples WHERE epoch_ms < ?').run(cutoffEpoch);
      db.prepare('DELETE FROM monitor_requests WHERE epoch_ms < ?').run(cutoffEpoch);
      db.prepare('DELETE FROM monitor_incidents WHERE epoch_ms < ?').run(cutoffEpoch);
      db.prepare('DELETE FROM monitor_daily_budget WHERE budget_day < ?').run(cutoffDay);
      removed = Number(r1.changes || 0);
      // 顺带清理过期旧 JSONL 文件（仅早于保留期的）
      for (const f of fs.readdirSync(dir)) {
        const m = /^(\d{4}-\d{2}-\d{2})\.jsonl$/.exec(f);
        if (m && m[1] < cutoffDay) {
          fs.rmSync(path.join(dir, f), { force: true });
          removed += 1;
        }
      }
    } catch (err) {
      recordStorageFailure(err);
    }
    return removed;
  }

  function migrateLegacyJsonlIfNeeded() {
    const done = db.prepare("SELECT value FROM monitor_meta WHERE key = 'migrated_jsonl_v1'").get();
    if (done?.value === '1') return;

    const files = fs.readdirSync(dir).filter((f) => /^\d{4}-\d{2}-\d{2}\.jsonl$/.test(f)).sort();
    const alertsFile = path.join(dir, 'alerts.jsonl');
    const cutoffEpoch = Date.now() - Math.max(1, Number(retentionDays) || 14) * 86400_000;

    try {
      db.exec('BEGIN IMMEDIATE');
      for (const f of files) {
        const fp = path.join(dir, f);
        const lines = fs.readFileSync(fp, 'utf8').split('\n');
        for (const line of lines) {
          if (!line.trim()) continue;
          const obj = safeJsonParse(line);
          if (!obj || !obj.targetId || (obj.epochMs && obj.epochMs < cutoffEpoch)) continue;
          appendSampleInternal(obj, { updateLayerState: true });
          storageStatus.migratedSamples += 1;
        }
      }
      if (fs.existsSync(alertsFile)) {
        const lines = fs.readFileSync(alertsFile, 'utf8').split('\n');
        for (const line of lines) {
          if (!line.trim()) continue;
          const a = safeJsonParse(line);
          if (!a || !a.id || !a.targetId) continue;
          stmtInsertIncident.run(
            a.id, a.ts || new Date().toISOString(), a.epochMs || Date.now(),
            a.targetId, a.targetName || a.targetId, a.layer || null,
            a.kind || 'triggered', a.level || 'warn', a.code || 'LEGACY',
            a.consecutive ?? null, a.durationSec ?? null, a.summary || '',
          );
          storageStatus.migratedAlerts += 1;
        }
      }
      db.prepare("INSERT OR REPLACE INTO monitor_meta (key, value) VALUES ('migrated_jsonl_v1', '1')").run();
      db.exec('COMMIT');
      recordStorageSuccess();
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch {}
      storageStatus.migrationWarnings.push(String(err?.message || err).slice(0, 200));
      recordStorageFailure(err);
    }
  }

  function getStorageHealth() {
    let sampleCount = 0;
    let requestCount = 0;
    try {
      sampleCount = Number(db.prepare('SELECT COUNT(*) AS cnt FROM monitor_samples').get()?.cnt || 0);
      requestCount = Number(db.prepare('SELECT COUNT(*) AS cnt FROM monitor_requests').get()?.cnt || 0);
    } catch {}
    return { ...storageStatus, sampleCount, requestCount };
  }

  function close() {
    try { db.close(); } catch {}
  }

  migrateLegacyJsonlIfNeeded();
  pruneExpired(retentionDays);

  return {
    dir,
    dbPath,
    appendSample,
    computeBaseline,
    evaluateAlert,
    evaluateAlerts,
    getDailyBudgetUsage,
    recordDailyBudgetUsage,
    getHistory,
    getRecords,
    getAlerts,
    getTargetLatest,
    getLatestMap,
    getStorageHealth,
    pruneExpired,
    close,
  };
}
