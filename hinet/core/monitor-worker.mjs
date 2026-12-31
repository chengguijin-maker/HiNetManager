/**
 * HiNetManager 链路监控独立后台 Worker 线程 (GPL-3.0)
 * 职责：
 *   - 错峰周期调度每个目标的 L1 / L2 / L3 探测（不阻塞 hub-server 主循环）
 *   - L3 日预算硬闸门 + 连续失败指数退避（15m -> 30m -> 60m）
 *   - 支持主线程实时指令：reloadConfig / runNow / getStatus / getHistory / getAlerts / stop
 */
import { parentPort, workerData } from 'node:worker_threads';
import { normalizeLinkMonitorsConfig, runTargetProbe } from './monitor-probe.mjs';
import { createMonitorStore } from './monitor-store.mjs';

let cfg = normalizeLinkMonitorsConfig(workerData?.config);
const dataDir = workerData?.dataDir;
const mixedPort = Number(workerData?.mixedPort) || 17890;
const agentsRoot = String(workerData?.agentsRoot || process.env.AGENTS_ROOT || '');
const autoSchedule = workerData?.autoSchedule !== false;
const store = createMonitorStore(dataDir, { retentionDays: cfg.history_retention_days });
const secretCache = new Map();

// 调度状态：targetId -> { nextL1, nextL2, nextL3, l3FailStreak, running }
const sched = new Map();
let budgetDay = new Date().toISOString().slice(0, 10);
let budgetUsage = { totalOutputTokens: 0, callsByTarget: {} };
let activeTasks = 0;
let tickTimer = null;
let stopped = false;

function resetBudgetIfNewDay() {
  const today = new Date().toISOString().slice(0, 10);
  if (today !== budgetDay) {
    budgetDay = today;
    budgetUsage = { totalOutputTokens: 0, callsByTarget: {} };
    store.pruneExpired(cfg.history_retention_days);
  }
}

function canRunL3(targetId) {
  resetBudgetIfNewDay();
  const maxPerTarget = cfg.daily_l3_budget?.max_calls_per_target ?? 60;
  const maxTok = cfg.daily_l3_budget?.max_output_tokens_total ?? 20000;
  const usedCalls = budgetUsage.callsByTarget[targetId] || 0;
  return usedCalls < maxPerTarget && budgetUsage.totalOutputTokens < maxTok;
}

function recordL3Usage(targetId, l3Res) {
  if (!l3Res || l3Res.skipped) return;
  resetBudgetIfNewDay();
  budgetUsage.callsByTarget[targetId] = (budgetUsage.callsByTarget[targetId] || 0) + (l3Res.callsConsumed || 1);
  budgetUsage.totalOutputTokens += l3Res.outTokensConsumed || 0;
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
    });
  });
}

async function executeTarget(target, layers, { manual = false, funnel = true } = {}) {
  const st = sched.get(target.id) || { nextL1: 0, nextL2: 0, nextL3: 0, l3FailStreak: 0, running: false };
  if (st.running && !manual) return null;
  st.running = true;
  activeTasks += 1;
  try {
    const effLayers = [...layers];
    if (!manual && effLayers.includes('l3') && !canRunL3(target.id)) {
      const idx = effLayers.indexOf('l3');
      if (idx >= 0) effLayers.splice(idx, 1);
    }
    if (!effLayers.length) return null;
    const baseline = store.computeBaseline(target.id);
    const result = await runTargetProbe(target, {
      layers: effLayers,
      funnel,
      baseline,
      mixedPort,
      agentsRoot,
      secretCache,
    });
    const merged = store.appendSample(result);
    store.evaluateAlert(target, result, cfg.alerting);
    if (result.l3 && !result.l3.skipped) {
      recordL3Usage(target.id, result.l3);
      if (result.l3.ok) st.l3FailStreak = 0;
      else st.l3FailStreak = Math.min(4, st.l3FailStreak + 1);
    }
    const now = Date.now();
    if (effLayers.includes('l1')) st.nextL1 = now + (target.l1?.interval_sec || 60) * 1000;
    if (effLayers.includes('l2')) st.nextL2 = now + (target.l2?.interval_sec || 180) * 1000;
    if (effLayers.includes('l3')) {
      const backoffFactor = st.l3FailStreak > 0 ? Math.min(4, 2 ** (st.l3FailStreak - 1)) : 1;
      st.nextL3 = now + (target.l3?.interval_sec || 900) * 1000 * backoffFactor;
    }
    sched.set(target.id, st);
    return { ...merged, baseline: store.computeBaseline(target.id) };
  } finally {
    st.running = false;
    activeTasks = Math.max(0, activeTasks - 1);
  }
}

async function tick() {
  if (stopped || !autoSchedule || !cfg.enabled) return;
  const maxConc = cfg.max_concurrency || 2;
  const now = Date.now();
  for (const target of cfg.targets) {
    if (activeTasks >= maxConc) break;
    if (!target.enabled) continue;
    const st = sched.get(target.id);
    if (!st || st.running) continue;
    const due = [];
    if (target.l1?.enabled && now >= st.nextL1) due.push('l1');
    if (target.l2?.enabled && now >= st.nextL2) due.push('l2');
    if (target.l3?.enabled && target.protocol !== 'none' && now >= st.nextL3 && canRunL3(target.id)) due.push('l3');
    if (due.length > 0) {
      executeTarget(target, due, { manual: false, funnel: true }).catch(() => {});
    }
  }
}

function buildStatusPayload() {
  resetBudgetIfNewDay();
  const latestMap = store.getLatestMap();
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
      l3BudgetUsedCalls: budgetUsage.callsByTarget[t.id] || 0,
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
  return {
    enabled: cfg.enabled,
    autoSchedule,
    activeTasks,
    budgetDay,
    dailyL3Budget: {
      ...cfg.daily_l3_budget,
      totalOutputTokensUsed: budgetUsage.totalOutputTokens,
      callsByTarget: { ...budgetUsage.callsByTarget },
    },
    counts,
    items,
    alerts: store.getAlerts(20),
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
      return reply(true, store.getHistory(String(payload?.id || ''), Number(payload?.hours) || 24));
    }
    if (action === 'getAlerts') {
      return reply(true, { alerts: store.getAlerts(Number(payload?.limit) || 50) });
    }
    if (action === 'reloadConfig') {
      cfg = normalizeLinkMonitorsConfig(payload?.config);
      secretCache.clear();
      initSchedule({ staggered: true });
      return reply(true, { ok: true, targets: cfg.targets.length, enabled: cfg.enabled });
    }
    if (action === 'runNow') {
      const targetId = payload?.id ? String(payload.id).trim() : '';
      const rawLayers = Array.isArray(payload?.layers) && payload.layers.length
        ? payload.layers
        : (payload?.layer === 'all' ? ['l1', 'l2', 'l3'] : [String(payload?.layer || 'all')]);
      const layers = rawLayers.includes('all') ? ['l1', 'l2', 'l3'] : rawLayers;
      const funnel = payload?.funnel !== false;
      const list = targetId
        ? cfg.targets.filter((t) => t.id === targetId)
        : cfg.targets.filter((t) => t.enabled);
      if (targetId && list.length === 0) throw new Error(`未找到监测目标: ${targetId}`);
      const results = [];
      for (const t of list) {
        const res = await executeTarget(t, layers, { manual: true, funnel });
        if (res) results.push(res);
      }
      return reply(true, { results, status: buildStatusPayload() });
    }
    if (action === 'stop') {
      stopped = true;
      if (tickTimer) clearInterval(tickTimer);
      reply(true, { stopped: true });
      process.exit(0);
    }
    reply(false, `未知 monitor-worker 指令: ${action}`);
  } catch (err) {
    reply(false, err?.message || String(err));
  }
});
