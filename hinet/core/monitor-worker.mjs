/**
 * HiNetManager 链路监控独立后台 Worker 线程 v2 (GPL-3.0)
 * 职责：
 *   - 错峰周期调度每个目标的 L1 / L2 / L3 探测（同网关互斥、不同目标并发）
 *   - 异步批量/单目标任务引擎（runId + 实时进度广播 + AbortController 取消）
 *   - SQLite 持久化每日 L3 预算闸门（重启不丢失，耗尽显式上报 BUDGET_EXHAUSTED 不伪装绿色）
 *   - 分层独立状态机与告警防抖，向主线程广播实时事件支撑 SSE 自动刷新
 */
import { parentPort, workerData } from 'node:worker_threads';
import { estimateDailyL3Demand, normalizeLinkMonitorsConfig, runTargetProbe, VALID_PROBE_MODES } from './monitor-probe.mjs';
import { createMonitorStore, dayKey } from './monitor-store.mjs';

let cfg = normalizeLinkMonitorsConfig(workerData?.config);
const dataDir = workerData?.dataDir;
const mixedPort = Number(workerData?.mixedPort) || 17890;
const agentsRoot = String(workerData?.agentsRoot || process.env.AGENTS_ROOT || '');
const autoSchedule = workerData?.autoSchedule !== false;
const store = createMonitorStore(dataDir, { retentionDays: cfg.history_retention_days });
const secretCache = new Map();

// 调度状态：targetId -> { nextL1, nextL2, nextL3, l3FailStreak, running, budgetNoticeDay }
const sched = new Map();
const hostLocks = new Set(); // 同网关 hostname 互斥，防止冷热测试互抢连接
const runs = new Map(); // runId -> 异步任务对象（保留最近 30 条）
let activeTasks = 0;
let tickTimer = null;
let lastPruneDay = dayKey();
let stopped = false;

function emitEvent(type, data) {
  try {
    parentPort?.postMessage({ event: 'monitor_event', type, data, ts: new Date().toISOString() });
  } catch {}
}

function getHostKey(target) {
  try {
    const u = new URL(target.base_url);
    return `${u.hostname}:${u.port || (u.protocol === 'https:' ? 443 : 80)}`;
  } catch {
    return target.id;
  }
}

function pruneIfNewDay() {
  const today = dayKey();
  if (today !== lastPruneDay) {
    lastPruneDay = today;
    store.pruneExpired(cfg.history_retention_days);
  }
}

function checkL3Budget(targetId) {
  pruneIfNewDay();
  const usage = store.getDailyBudgetUsage();
  const maxPerTarget = cfg.daily_l3_budget?.max_calls_per_target ?? 120;
  const maxTok = cfg.daily_l3_budget?.max_output_tokens_total ?? 24000;
  const usedCalls = usage.callsByTarget[targetId] || 0;
  if (usedCalls >= maxPerTarget) {
    return {
      allowed: false,
      reason: `今日该目标模型调用已达上限（${usedCalls}/${maxPerTarget} 次），已跳过自动调用`,
    };
  }
  if (usage.totalOutputTokens >= maxTok) {
    return {
      allowed: false,
      reason: `今日全局模型输出 Token 预算已达上限（${usage.totalOutputTokens}/${maxTok} tok），已跳过自动调用`,
    };
  }
  return { allowed: true, reason: null };
}

function recordL3Usage(targetId, l3Res) {
  if (!l3Res || l3Res.skipped || l3Res.configError || l3Res.budgetExhausted) return;
  store.recordDailyBudgetUsage(targetId, l3Res.callsConsumed || 1, l3Res.outTokensConsumed || 0);
}

function initSchedule({ staggered = true } = {}) {
  const now = Date.now();
  const prev = new Map(sched);
  sched.clear();
  cfg.targets.forEach((t, idx) => {
    const old = prev.get(t.id);
    const offset = staggered ? (idx + 1) * 2500 : 0;
    sched.set(t.id, {
      nextL1: old?.nextL1 ?? (now + offset),
      nextL2: old?.nextL2 ?? (now + offset + 4000),
      nextL3: old?.nextL3 ?? (now + offset + 12000),
      l3FailStreak: old?.l3FailStreak ?? 0,
      running: false,
      budgetNoticeDay: old?.budgetNoticeDay ?? null,
    });
  });
}

async function waitForHostLock(hostKey, signal) {
  while (hostLocks.has(hostKey)) {
    if (signal?.aborted) throw new Error('cancelled');
    await new Promise((r) => setTimeout(r, 80));
  }
  hostLocks.add(hostKey);
}

async function executeTarget(target, {
  mode = null,
  layers = null,
  manual = false,
  funnel = true,
  runId = null,
  signal = null,
} = {}) {
  const st = sched.get(target.id) || { nextL1: 0, nextL2: 0, nextL3: 0, l3FailStreak: 0, running: false, budgetNoticeDay: null };
  if (st.running && !manual) return null;

  const hostKey = getHostKey(target);
  await waitForHostLock(hostKey, signal);
  st.running = true;
  activeTasks += 1;

  try {
    let l3BudgetBlockedReason = null;
    const budget = checkL3Budget(target.id);
    const wantsL3 = (mode === 'model_ping' || mode === 'cold_warm' || mode === 'deep')
      || (Array.isArray(layers) && layers.includes('l3'));

    if (!manual && wantsL3 && target.l3?.enabled && target.protocol !== 'none' && !budget.allowed) {
      // 定时巡检预算耗尽时，显式写入一次 BUDGET_EXHAUSTED 样本，避免继续伪装成绿色正常
      const today = dayKey();
      if (st.budgetNoticeDay !== today) {
        st.budgetNoticeDay = today;
        l3BudgetBlockedReason = budget.reason;
      } else {
        // 当日已记录过预算耗尽，跳过重复 L3 写入，仅执行其余层
        if (Array.isArray(layers)) {
          layers = layers.filter((x) => x !== 'l3');
          if (!layers.length) return null;
        } else {
          l3BudgetBlockedReason = budget.reason;
        }
      }
    }

    const baseline = store.computeBaseline(target.id, { hours: 24, configVersion: target.configVersion });
    const result = await runTargetProbe(target, {
      mode,
      layers,
      funnel,
      baseline,
      mixedPort,
      agentsRoot,
      secretCache,
      triggerSource: manual ? 'manual' : 'auto',
      runId,
      signal,
      l3BudgetBlockedReason,
    });
    if (signal?.aborted) return null;

    const merged = store.appendSample(result);
    const alerts = store.evaluateAlerts(target, result, cfg.alerting);

    if (result.l3 && !result.l3.skipped && !result.l3.budgetExhausted) {
      recordL3Usage(target.id, result.l3);
      if (result.l3.ok) st.l3FailStreak = 0;
      else st.l3FailStreak = Math.min(4, st.l3FailStreak + 1);
    }

    const now = Date.now();
    const ran = new Set(result.layersRun || []);
    if (ran.has('l1')) st.nextL1 = now + (target.l1?.interval_sec || 120) * 1000;
    if (ran.has('l2')) st.nextL2 = now + (target.l2?.interval_sec || 180) * 1000;
    if (ran.has('l3')) {
      const backoffFactor = st.l3FailStreak > 0 ? Math.min(4, 2 ** (st.l3FailStreak - 1)) : 1;
      st.nextL3 = now + (target.l3?.interval_sec || 1800) * 1000 * backoffFactor;
    }
    sched.set(target.id, st);

    const out = { ...merged, rawSample: result, alertsEmitted: alerts };
    emitEvent('sample_updated', {
      targetId: target.id,
      runId,
      triggerSource: manual ? 'manual' : 'auto',
      layersRun: result.layersRun,
      diagnosis: merged?.diagnosis || result.diagnosis,
      ts: result.ts,
    });
    return out;
  } finally {
    st.running = false;
    hostLocks.delete(hostKey);
    activeTasks = Math.max(0, activeTasks - 1);
  }
}

function snapshotRun(run) {
  return {
    runId: run.runId,
    status: run.status,
    mode: run.mode,
    layers: run.layers,
    funnel: run.funnel,
    triggerSource: run.triggerSource,
    createdAt: run.createdAt,
    startedAt: run.startedAt,
    finishedAt: run.finishedAt,
    durationMs: run.finishedAt ? (Date.parse(run.finishedAt) - Date.parse(run.startedAt)) : (Date.now() - Date.parse(run.startedAt)),
    cancelled: run.cancelled,
    totalTargets: run.totalTargets,
    completedTargets: run.completedTargets,
    failedTargets: run.failedTargets,
    items: Object.values(run.items),
  };
}

function trimRunsHistory() {
  if (runs.size <= 30) return;
  const keys = [...runs.keys()];
  for (const k of keys.slice(0, keys.length - 30)) {
    const r = runs.get(k);
    if (r && r.status !== 'running') runs.delete(k);
  }
}

function startAsyncRun(payload = {}) {
  const targetId = payload?.id ? String(payload.id).trim() : '';
  const mode = payload?.mode && VALID_PROBE_MODES.includes(String(payload.mode).trim())
    ? String(payload.mode).trim()
    : null;
  let layers = null;
  if (!mode) {
    const rawLayers = Array.isArray(payload?.layers) && payload.layers.length
      ? payload.layers
      : (payload?.layer === 'all' ? ['l1', 'l2', 'l3'] : (payload?.layer ? [String(payload.layer)] : ['l1', 'l2', 'l3']));
    layers = rawLayers.includes('all') ? ['l1', 'l2', 'l3'] : rawLayers;
  }
  const funnel = payload?.funnel !== false;
  const list = targetId
    ? cfg.targets.filter((t) => t.id === targetId)
    : cfg.targets.filter((t) => t.enabled);
  if (targetId && list.length === 0) throw new Error(`未找到监测目标: ${targetId}`);

  const runId = `run-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  const nowIso = new Date().toISOString();
  const controller = new AbortController();

  const items = {};
  for (const t of list) {
    items[t.id] = {
      targetId: t.id,
      name: t.name,
      status: 'queued',
      startedAt: null,
      finishedAt: null,
      durationMs: null,
      diagnosis: null,
      error: null,
    };
  }

  const run = {
    runId,
    status: 'running',
    mode: mode || (layers?.includes('l3') ? 'deep' : 'quick'),
    layers,
    funnel,
    triggerSource: 'manual',
    createdAt: nowIso,
    startedAt: nowIso,
    finishedAt: null,
    cancelled: false,
    totalTargets: list.length,
    completedTargets: 0,
    failedTargets: 0,
    items,
    results: [],
    controller,
    promise: null,
  };
  runs.set(runId, run);
  trimRunsHistory();
  emitEvent('run_started', snapshotRun(run));

  const concurrency = Math.max(1, Math.min(4, cfg.max_concurrency || 3));
  let cursor = 0;

  const workerLoop = async () => {
    while (cursor < list.length) {
      if (controller.signal.aborted) break;
      const target = list[cursor++];
      const it = run.items[target.id];
      it.status = 'running';
      it.startedAt = new Date().toISOString();
      emitEvent('run_progress', snapshotRun(run));

      try {
        const res = await executeTarget(target, {
          mode,
          layers,
          manual: true,
          funnel,
          runId,
          signal: controller.signal,
        });
        if (controller.signal.aborted) {
          it.status = 'cancelled';
          it.finishedAt = new Date().toISOString();
          continue;
        }
        it.finishedAt = new Date().toISOString();
        it.durationMs = Date.parse(it.finishedAt) - Date.parse(it.startedAt);
        if (res) {
          it.diagnosis = res.rawSample?.diagnosis || res.diagnosis;
          it.status = it.diagnosis?.level === 'crit' ? 'failed' : 'done';
          if (it.status === 'failed') run.failedTargets += 1;
          run.results.push(res);
        } else {
          it.status = 'done';
        }
        run.completedTargets += 1;
      } catch (err) {
        it.finishedAt = new Date().toISOString();
        it.durationMs = Date.parse(it.finishedAt) - Date.parse(it.startedAt);
        if (controller.signal.aborted || err?.message === 'cancelled') {
          it.status = 'cancelled';
        } else {
          it.status = 'failed';
          it.error = String(err?.message || err).slice(0, 200);
          run.failedTargets += 1;
          run.completedTargets += 1;
        }
      }
      emitEvent('run_progress', snapshotRun(run));
    }
  };

  run.promise = Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, list.length)) }, () => workerLoop()))
    .finally(() => {
      if (controller.signal.aborted) {
        for (const it of Object.values(run.items)) {
          if (it.status === 'queued' || it.status === 'running') {
            it.status = 'cancelled';
            it.finishedAt = new Date().toISOString();
          }
        }
        run.status = 'cancelled';
      } else {
        run.status = 'completed';
      }
      run.finishedAt = new Date().toISOString();
      emitEvent('run_finished', snapshotRun(run));
    });

  return run;
}

function cancelRun(runId) {
  const run = runs.get(runId);
  if (!run) return { ok: false, error: `未找到任务: ${runId}` };
  if (run.status !== 'running') return { ok: true, alreadyFinished: true, run: snapshotRun(run) };
  run.cancelled = true;
  run.controller.abort();
  return { ok: true, cancelling: true, run: snapshotRun(run) };
}

async function tick() {
  if (stopped || !autoSchedule || !cfg.enabled) return;
  const maxConc = cfg.max_concurrency || 3;
  const now = Date.now();
  for (const target of cfg.targets) {
    if (activeTasks >= maxConc) break;
    if (!target.enabled) continue;
    const st = sched.get(target.id);
    if (!st || st.running) continue;
    if (hostLocks.has(getHostKey(target))) continue;
    const due = [];
    if (target.l1?.enabled && now >= st.nextL1) due.push('l1');
    if (target.l2?.enabled && now >= st.nextL2) due.push('l2');
    if (target.l3?.enabled && target.protocol !== 'none' && now >= st.nextL3) due.push('l3');
    if (due.length > 0) {
      executeTarget(target, { layers: due, manual: false, funnel: true }).catch(() => {});
    }
  }
}

function buildStatusPayload() {
  pruneIfNewDay();
  const usage = store.getDailyBudgetUsage();
  const latestMap = store.getLatestMap();
  const budgetEstimate = estimateDailyL3Demand(cfg);
  const items = cfg.targets.map((t) => {
    const latest = latestMap[t.id] || null;
    const st = sched.get(t.id);
    return {
      target: { ...t, ...(t.api_key ? { api_key: undefined, hasApiKey: true } : {}) },
      latest,
      running: Boolean(st?.running),
      nextRunAt: {
        l1: st?.nextL1 ? new Date(st.nextL1).toISOString() : null,
        l2: st?.nextL2 ? new Date(st.nextL2).toISOString() : null,
        l3: st?.nextL3 ? new Date(st.nextL3).toISOString() : null,
      },
      l3BudgetUsedCalls: usage.callsByTarget[t.id] || 0,
      l3BudgetProjectedCalls: budgetEstimate.perTarget[t.id]?.projectedCalls || 0,
      l3FailStreak: st?.l3FailStreak || 0,
    };
  });
  const counts = { total: items.length, enabled: 0, ok: 0, warn: 0, crit: 0, pending: 0 };
  for (const it of items) {
    if (!it.target.enabled) continue;
    counts.enabled += 1;
    const lv = it.latest?.diagnosis?.level;
    if (lv === 'ok') counts.ok += 1;
    else if (lv === 'warn') counts.warn += 1;
    else if (lv === 'crit') counts.crit += 1;
    else counts.pending += 1;
  }
  const activeRuns = [...runs.values()]
    .filter((r) => r.status === 'running')
    .map(snapshotRun);

  return {
    enabled: cfg.enabled,
    autoSchedule,
    activeTasks,
    budgetDay: usage.budgetDay,
    dailyL3Budget: {
      ...cfg.daily_l3_budget,
      totalOutputTokensUsed: usage.totalOutputTokens,
      callsByTarget: usage.callsByTarget,
      estimate: budgetEstimate,
    },
    storage: store.getStorageHealth(),
    counts,
    activeRuns,
    items,
    alerts: store.getAlerts(30),
  };
}

initSchedule({ staggered: true });
if (autoSchedule) {
  tickTimer = setInterval(() => { tick().catch(() => {}); }, 2000);
  tickTimer.unref?.();
}

parentPort.on('message', async (msg) => {
  const { reqId, action, payload } = msg || {};
  const reply = (ok, dataOrErr) => {
    if (!reqId) return;
    parentPort.postMessage(ok ? { reqId, ok: true, data: dataOrErr } : { reqId, ok: false, error: dataOrErr });
  };
  try {
    if (action === 'getStatus') {
      return reply(true, buildStatusPayload());
    }
    if (action === 'getHistory') {
      return reply(true, store.getHistory(String(payload?.id || ''), {
        hours: payload?.hours,
        fromMs: payload?.fromMs,
        toMs: payload?.toMs,
        limit: payload?.limit,
      }));
    }
    if (action === 'getRecords') {
      return reply(true, store.getRecords(payload || {}));
    }
    if (action === 'getAlerts') {
      return reply(true, { alerts: store.getAlerts(Number(payload?.limit) || 50, String(payload?.id || '')) });
    }
    if (action === 'reloadConfig') {
      cfg = normalizeLinkMonitorsConfig(payload?.config);
      secretCache.clear();
      initSchedule({ staggered: true });
      emitEvent('config_reloaded', { targets: cfg.targets.length, enabled: cfg.enabled });
      return reply(true, { ok: true, targets: cfg.targets.length, enabled: cfg.enabled });
    }
    if (action === 'startRun') {
      const run = startAsyncRun(payload);
      if (payload?.wait) {
        await run.promise;
        return reply(true, { runId: run.runId, run: snapshotRun(run), results: run.results, status: buildStatusPayload() });
      }
      return reply(true, { runId: run.runId, run: snapshotRun(run), status: buildStatusPayload() });
    }
    if (action === 'runNow') {
      const run = startAsyncRun(payload);
      if (payload?.async === true) {
        return reply(true, { runId: run.runId, run: snapshotRun(run) });
      }
      await run.promise;
      return reply(true, { runId: run.runId, run: snapshotRun(run), results: run.results, status: buildStatusPayload() });
    }
    if (action === 'getRun') {
      const run = runs.get(String(payload?.runId || ''));
      if (!run) return reply(false, `未找到任务: ${payload?.runId}`);
      return reply(true, { run: snapshotRun(run) });
    }
    if (action === 'listRuns') {
      const list = [...runs.values()].slice(-20).reverse().map(snapshotRun);
      return reply(true, { runs: list });
    }
    if (action === 'cancelRun') {
      const r = cancelRun(String(payload?.runId || ''));
      return reply(r.ok, r.ok ? r : r.error);
    }
    if (action === 'stop') {
      stopped = true;
      if (tickTimer) clearInterval(tickTimer);
      for (const r of runs.values()) {
        if (r.status === 'running') r.controller.abort();
      }
      store.close();
      reply(true, { stopped: true });
      process.exit(0);
    }
    reply(false, `未知 monitor-worker 指令: ${action}`);
  } catch (err) {
    reply(false, err?.message || String(err));
  }
});
