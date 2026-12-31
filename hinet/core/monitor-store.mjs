/**
 * HiNetManager 链路监控时序存储、24h 滑动基线与告警防抖状态机 (GPL-3.0)
 * 零外部数据库依赖：按天滚动写入 <dataDir>/monitors/YYYY-MM-DD.jsonl，
 * 内存维护最近 24h 滑动窗口用于基线计算与前端趋势图秒级响应。
 */
import fs from 'node:fs';
import path from 'node:path';

function dayKey(ts = Date.now()) {
  return new Date(ts).toISOString().slice(0, 10);
}

const pct = (arr, q) => {
  if (!arr.length) return null;
  const s = [...arr].sort((a, b) => a - b);
  return +s[Math.max(0, Math.ceil(q * s.length) - 1)].toFixed(1);
};

export function createMonitorStore(dataDir, { retentionDays = 14 } = {}) {
  const dir = path.join(dataDir, 'monitors');
  fs.mkdirSync(dir, { recursive: true });
  const alertsFile = path.join(dir, 'alerts.jsonl');

  // 内存索引：targetId -> 最近 24h 精简点列表；latest -> targetId -> 最新完整记录
  const historyByTarget = new Map();
  const latestByTarget = new Map();
  const alertState = new Map(); // targetId -> { consecFail, lastAlertAt, activeCode, activeSince }
  let recentAlerts = [];

  function toCompactPoint(sample) {
    return {
      ts: sample.ts,
      epochMs: sample.epochMs,
      level: sample.diagnosis?.level || 'ok',
      code: sample.diagnosis?.code || 'OK',
      l1LossPct: sample.l1?.lossPct ?? null,
      l1TlsP50ms: sample.l1?.tlsP50ms ?? null,
      l1TcpP50ms: sample.l1?.tcpP50ms ?? null,
      l2ColdMs: sample.l2?.cold?.totalMs ?? null,
      l2WarmMs: sample.l2?.warm?.totalMs ?? null,
      l2ColdTlsMs: sample.l2?.cold?.tlsMs ?? null,
      l2WarmTtfbMs: sample.l2?.warm?.serverTtfbMs ?? null,
      l3ColdTtftMs: sample.l3?.cold?.ttftMs ?? null,
      l3WarmTtftMs: sample.l3?.warm?.ttftMs ?? null,
      l3ColdTotalMs: sample.l3?.cold?.totalMs ?? null,
      l3WarmTotalMs: sample.l3?.warm?.totalMs ?? null,
      l3WarmTps: sample.l3?.warm?.tps ?? sample.l3?.cold?.tps ?? null,
      l3MaxGapMs: Math.max(sample.l3?.cold?.maxChunkGapMs || 0, sample.l3?.warm?.maxChunkGapMs || 0) || null,
    };
  }

  function pushToMemory(sample) {
    const id = sample.targetId;
    if (!id) return;
    // 合并分层最新态（例如仅跑 L1 时不抹掉最近一次 L2/L3 观测值）
    const prev = latestByTarget.get(id);
    const merged = {
      ...(prev || {}),
      ...sample,
      l1: sample.l1 ?? prev?.l1 ?? null,
      l2: sample.l2 ?? prev?.l2 ?? null,
      l3: (sample.l3 && !sample.l3.skipped) ? sample.l3 : (prev?.l3 ?? null),
      l1UpdatedAt: sample.l1 ? sample.ts : (prev?.l1UpdatedAt ?? null),
      l2UpdatedAt: sample.l2 ? sample.ts : (prev?.l2UpdatedAt ?? null),
      l3UpdatedAt: (sample.l3 && !sample.l3.skipped) ? sample.ts : (prev?.l3UpdatedAt ?? null),
    };
    latestByTarget.set(id, merged);

    const list = historyByTarget.get(id) || [];
    list.push(toCompactPoint(sample));
    const cutoff = Date.now() - 24 * 3600 * 1000;
    while (list.length > 0 && (list[0].epochMs < cutoff || list.length > 2000)) list.shift();
    historyByTarget.set(id, list);
  }

  function hydrateFromDisk() {
    const now = Date.now();
    const keys = [dayKey(now - 86400_000), dayKey(now)];
    for (const dk of keys) {
      const fp = path.join(dir, `${dk}.jsonl`);
      if (!fs.existsSync(fp)) continue;
      const lines = fs.readFileSync(fp, 'utf8').split('\n');
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const obj = JSON.parse(line);
          if (obj.epochMs && obj.epochMs >= now - 24 * 3600 * 1000) pushToMemory(obj);
        } catch {}
      }
    }
    if (fs.existsSync(alertsFile)) {
      const lines = fs.readFileSync(alertsFile, 'utf8').split('\n').filter(Boolean).slice(-200);
      recentAlerts = lines.flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } });
    }
  }

  function appendSample(sample) {
    pushToMemory(sample);
    try {
      const fp = path.join(dir, `${dayKey(sample.epochMs)}.jsonl`);
      fs.appendFileSync(fp, `${JSON.stringify(sample)}\n`, 'utf8');
    } catch {}
    return latestByTarget.get(sample.targetId);
  }

  function computeBaseline(targetId) {
    const list = historyByTarget.get(targetId) || [];
    if (!list.length) return null;
    const tlsArr = list.map((p) => p.l1TlsP50ms ?? p.l2ColdTlsMs).filter((x) => Number.isFinite(x) && x > 0);
    const warmTtfbArr = list.map((p) => p.l2WarmTtfbMs).filter((x) => Number.isFinite(x) && x > 0);
    const warmTtftArr = list.map((p) => p.l3WarmTtftMs).filter((x) => Number.isFinite(x) && x > 0);
    const okCount = list.filter((p) => p.level === 'ok').length;
    return {
      samples: list.length,
      availabilityPct: +((okCount / list.length) * 100).toFixed(1),
      tlsP50ms: pct(tlsArr, 0.5),
      tlsP90ms: pct(tlsArr, 0.9),
      warmTtfbP50ms: pct(warmTtfbArr, 0.5),
      warmTtftP50ms: pct(warmTtftArr, 0.5),
      warmTtftP90ms: pct(warmTtftArr, 0.9),
    };
  }

  function evaluateAlert(target, sample, alertCfg = {}) {
    const consecThreshold = Math.max(1, Number(alertCfg.consecutive_failures) || 2);
    const cooldownMs = Math.max(1, Number(alertCfg.cooldown_minutes) || 30) * 60_000;
    const st = alertState.get(target.id) || { consecFail: 0, lastAlertAt: 0, activeCode: null, activeSince: null };
    const diag = sample.diagnosis || { level: 'ok', code: 'OK', summary: '' };
    const now = Date.now();
    let emitted = null;

    if (diag.level === 'ok') {
      if (st.activeCode) {
        emitted = {
          id: `evt-${now}-${Math.random().toString(36).slice(2, 6)}`,
          ts: new Date(now).toISOString(),
          epochMs: now,
          targetId: target.id,
          targetName: target.name,
          kind: 'resolved',
          level: 'ok',
          code: st.activeCode,
          durationSec: Math.max(1, Math.round((now - (st.activeSince || now)) / 1000)),
          summary: `链路已恢复正常（原异常：${st.activeCode}）`,
        };
        st.activeCode = null;
        st.activeSince = null;
      }
      st.consecFail = 0;
    } else {
      st.consecFail += 1;
      const shouldEmit = st.consecFail >= consecThreshold
        && (st.activeCode !== diag.code || (now - st.lastAlertAt) >= cooldownMs);
      if (shouldEmit) {
        if (!st.activeCode) st.activeSince = now;
        st.activeCode = diag.code;
        st.lastAlertAt = now;
        emitted = {
          id: `evt-${now}-${Math.random().toString(36).slice(2, 6)}`,
          ts: new Date(now).toISOString(),
          epochMs: now,
          targetId: target.id,
          targetName: target.name,
          kind: 'triggered',
          level: diag.level,
          code: diag.code,
          consecutive: st.consecFail,
          summary: diag.summary,
        };
      }
    }
    alertState.set(target.id, st);
    if (emitted) {
      recentAlerts.push(emitted);
      if (recentAlerts.length > 200) recentAlerts = recentAlerts.slice(-200);
      try { fs.appendFileSync(alertsFile, `${JSON.stringify(emitted)}\n`, 'utf8'); } catch {}
    }
    return emitted;
  }

  function getHistory(targetId, hours = 24) {
    const cutoff = Date.now() - Math.max(1, Number(hours) || 24) * 3600_000;
    const points = (historyByTarget.get(targetId) || []).filter((p) => p.epochMs >= cutoff);
    return { targetId, hours, points, baseline: computeBaseline(targetId) };
  }

  function getAlerts(limit = 50) {
    const lim = Math.max(1, Math.min(200, Number(limit) || 50));
    return recentAlerts.slice(-lim).reverse();
  }

  function getLatestMap() {
    const out = {};
    for (const [k, v] of latestByTarget.entries()) {
      out[k] = { ...v, baseline: computeBaseline(k) };
    }
    return out;
  }

  function pruneExpired(days = retentionDays) {
    const keepMs = Math.max(1, Number(days) || 14) * 86400_000;
    const cutoffDay = dayKey(Date.now() - keepMs);
    let removed = 0;
    try {
      for (const f of fs.readdirSync(dir)) {
        const m = /^(\d{4}-\d{2}-\d{2})\.jsonl$/.exec(f);
        if (m && m[1] < cutoffDay) {
          fs.rmSync(path.join(dir, f), { force: true });
          removed += 1;
        }
      }
    } catch {}
    return removed;
  }

  hydrateFromDisk();
  pruneExpired(retentionDays);

  return {
    dir,
    appendSample,
    computeBaseline,
    evaluateAlert,
    getHistory,
    getAlerts,
    getLatestMap,
    pruneExpired,
  };
}
