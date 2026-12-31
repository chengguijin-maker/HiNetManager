import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Edit3,
  Loader2,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Save,
  Trash2,
  X,
  XCircle,
  Zap,
} from 'lucide-react';
import type {
  CredentialItem,
  HinetConfig,
  LinkMonitorsConfig,
  LinkMonitorTarget,
  MonitorHistoryResponse,
  MonitorProtocol,
  MonitorStatusResponse,
  TracedHttpSample,
} from '../types/hinet';
import { hinetApi } from '../lib/api';

interface MonitorsViewProps {
  config: HinetConfig;
  credentials: CredentialItem[];
  onRefreshConfig: () => Promise<void>;
  onToast: (type: 'ok' | 'err' | 'info' | 'warn', title: string, detail?: string) => void;
}

function fmtMs(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return '—';
  return v >= 1000 ? `${(v / 1000).toFixed(2)}s` : `${Math.round(v)}ms`;
}

function levelBadge(level?: string) {
  if (level === 'ok') return 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-500/25';
  if (level === 'warn') return 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/25';
  if (level === 'crit') return 'bg-rose-500/12 text-rose-700 dark:text-rose-300 border-rose-500/25';
  return 'bg-slate-500/10 text-[var(--text-muted)] border-[var(--border)]';
}

function WaterfallBar({ label, sample, scaleMax }: { label: string; sample: TracedHttpSample | null | undefined; scaleMax: number }) {
  if (!sample) {
    return (
      <div className="flex items-center gap-3 text-xs text-[var(--text-muted)]">
        <span className="w-20 shrink-0 font-medium">{label}</span>
        <span className="italic">未执行</span>
      </div>
    );
  }
  const max = Math.max(100, scaleMax, sample.totalMs || 0);
  const segs = [
    { key: 'DNS', val: sample.dnsMs || 0, color: 'bg-sky-500' },
    { key: 'TCP', val: sample.tcpMs || 0, color: 'bg-cyan-500' },
    { key: 'TLS', val: sample.tlsMs || 0, color: 'bg-amber-500' },
    { key: 'TTFB', val: sample.serverTtfbMs || 0, color: 'bg-violet-500' },
    { key: '吐词', val: sample.streamGenMs || 0, color: 'bg-emerald-500' },
  ];
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-[11px]">
        <div className="flex items-center gap-2">
          <span className="font-semibold">{label}</span>
          <span className={`px-1.5 py-0.5 rounded text-[10px] ${sample.reusedSocket ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' : 'bg-slate-500/12 text-[var(--text-secondary)]'}`}>
            {sample.reusedSocket ? 'Socket 复用' : '新建冷连'}
          </span>
          {!sample.ok && (
            <span className="text-rose-600 dark:text-rose-400 truncate max-w-[260px]">
              HTTP {sample.statusCode} · {sample.error}
            </span>
          )}
        </div>
        <div className="font-mono text-[var(--text-secondary)] tabular flex items-center gap-2">
          <span>TLS {fmtMs(sample.tlsMs)}</span>
          <span>TTFB {fmtMs(sample.serverTtfbMs)}</span>
          {sample.ttftMs != null && <span>TTFT {fmtMs(sample.ttftMs)}</span>}
          {sample.tps != null && <span>{sample.tps} tok/s</span>}
          <span className="font-semibold text-[var(--text)]">总 {fmtMs(sample.totalMs)}</span>
        </div>
      </div>
      <div className="h-3 w-full rounded-full bg-[var(--surface-hover)] overflow-hidden flex">
        {segs.map((s) => {
          const pctW = (s.val / max) * 100;
          if (pctW <= 0.4) return null;
          return (
            <div
              key={s.key}
              style={{ width: `${Math.min(100, pctW)}%` }}
              title={`${s.key}: ${fmtMs(s.val)}`}
              className={`${s.color} h-full transition-all`}
            />
          );
        })}
      </div>
    </div>
  );
}

function HistoryTrendChart({ history }: { history: MonitorHistoryResponse | null }) {
  if (!history || history.points.length < 2) {
    return (
      <div className="text-xs text-[var(--text-muted)] py-6 text-center">
        暂无足够历史采样点（累计 ≥2 次巡检后自动呈现 24h 冷/热趋势曲线）
      </div>
    );
  }
  const pts = history.points.slice(-60);
  const w = 520;
  const h = 110;
  const vals = pts.flatMap((p) => [p.l1TlsP50ms, p.l2ColdMs, p.l2WarmMs, p.l3WarmTtftMs]).filter((x): x is number => x != null && x > 0);
  const maxVal = Math.max(200, ...vals);

  const linePath = (getter: (p: MonitorHistoryResponse['points'][number]) => number | null) => {
    const segs: string[] = [];
    pts.forEach((p, i) => {
      const v = getter(p);
      if (v == null) return;
      const x = (i / Math.max(1, pts.length - 1)) * w;
      const y = h - 10 - (v / maxVal) * (h - 20);
      segs.push(`${segs.length ? 'L' : 'M'} ${x.toFixed(1)},${y.toFixed(1)}`);
    });
    return segs.join(' ');
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between text-[11px] text-[var(--text-secondary)] gap-2">
        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-0.5 bg-amber-500 inline-block" /> L1/L2 冷 TLS</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-0.5 bg-[var(--primary)] inline-block" /> L2 热总耗时</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-0.5 bg-emerald-500 inline-block" /> L3 热 TTFT</span>
        </div>
        {history.baseline && (
          <div className="font-mono tabular">
            24h 可用率 {history.baseline.availabilityPct}% · TLS P50 {fmtMs(history.baseline.tlsP50ms)} · 热TTFT P50 {fmtMs(history.baseline.warmTtftP50ms)}
          </div>
        )}
      </div>
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-[110px] overflow-visible">
        <line x1="0" y1={h - 10} x2={w} y2={h - 10} stroke="var(--border)" strokeDasharray="3 3" />
        <path d={linePath((p) => p.l1TlsP50ms ?? p.l2ColdTlsMs)} fill="none" stroke="#f59e0b" strokeWidth="1.75" />
        <path d={linePath((p) => p.l2WarmMs)} fill="none" stroke="var(--primary)" strokeWidth="1.75" />
        <path d={linePath((p) => p.l3WarmTtftMs)} fill="none" stroke="#10b981" strokeWidth="1.75" />
      </svg>
    </div>
  );
}

function createEmptyTarget(): LinkMonitorTarget {
  return {
    id: `custom-${Date.now().toString(36).slice(-4)}`,
    name: '自定义 AI 链路',
    enabled: true,
    group: 'custom',
    route_mode: 'tun',
    base_url: 'https://api.example.com',
    protocol: 'anthropic-messages',
    auth_header: 'auto',
    cred_id: '',
    cred_field: 'api_key',
    l1: { enabled: true, interval_sec: 60, samples: 3, timeout_ms: 6000 },
    l2: { enabled: true, interval_sec: 180, path: '/v1/models', method: 'GET', cold_warm: true, timeout_ms: 10000 },
    l3: { enabled: true, interval_sec: 900, model: 'claude-opus-5-5', max_tokens: 24, prompt: 'List 1 to 10 comma-separated.', cold_warm: true, timeout_ms: 20000 },
    thresholds: {
      loss_crit_pct: 20,
      tls_warn_ms: 1200,
      tls_crit_ms: 3500,
      warm_ttfb_warn_ms: 1200,
      warm_ttft_warn_ms: 3500,
      max_chunk_gap_warn_ms: 1800,
      baseline_multiplier: 2.5,
    },
  };
}

export function MonitorsView({ config, credentials, onRefreshConfig, onToast }: MonitorsViewProps) {
  const [status, setStatus] = useState<MonitorStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [runningIds, setRunningIds] = useState<Record<string, boolean>>({});
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [histories, setHistories] = useState<Record<string, MonitorHistoryResponse>>({});
  const [editing, setEditing] = useState<{ isNew: boolean; target: LinkMonitorTarget } | null>(null);
  const [saving, setSaving] = useState(false);

  const loadStatus = useCallback(async () => {
    try {
      const res = await hinetApi.getMonitorsStatus();
      setStatus(res);
    } catch (e) {
      onToast('err', '加载链路监控状态失败', e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    loadStatus();
    const timer = window.setInterval(loadStatus, 15000);
    return () => window.clearInterval(timer);
  }, [loadStatus]);

  const loadHistory = async (id: string) => {
    try {
      const h = await hinetApi.getMonitorHistory(id, 24);
      setHistories((prev) => ({ ...prev, [id]: h }));
    } catch {}
  };

  const toggleExpand = (id: string) => {
    if (expandedId === id) {
      setExpandedId(null);
    } else {
      setExpandedId(id);
      loadHistory(id);
    }
  };

  const handleRun = async (id: string | undefined, layers: string[], label: string) => {
    const key = id || '__ALL__';
    setRunningIds((p) => ({ ...p, [key]: true }));
    try {
      const res = await hinetApi.runMonitors({ id, layers, funnel: false });
      setStatus(res.status);
      if (id && expandedId === id) loadHistory(id);
      onToast('ok', `${label} 完成`);
    } catch (e) {
      onToast('err', `${label} 失败`, e instanceof Error ? e.message : String(e));
    } finally {
      setRunningIds((p) => ({ ...p, [key]: false }));
    }
  };

  const currentLmConfig = (): LinkMonitorsConfig => {
    if (config.link_monitors) return structuredClone(config.link_monitors);
    return {
      enabled: status?.enabled ?? true,
      max_concurrency: 2,
      history_retention_days: 14,
      daily_l3_budget: {
        max_calls_per_target: status?.dailyL3Budget?.max_calls_per_target ?? 60,
        max_output_tokens_total: status?.dailyL3Budget?.max_output_tokens_total ?? 20000,
      },
      alerting: { consecutive_failures: 2, cooldown_minutes: 30 },
      targets: (status?.items || []).map((x) => x.target),
    };
  };

  const saveLinkMonitors = async (next: LinkMonitorsConfig, msg: string) => {
    setSaving(true);
    try {
      const res = await hinetApi.saveMonitorsConfig(next);
      setStatus(res.status);
      await onRefreshConfig();
      onToast('ok', msg);
    } catch (e) {
      onToast('err', '保存监控配置失败', e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };

  const handleToggleGlobal = () => {
    const lm = currentLmConfig();
    lm.enabled = !lm.enabled;
    saveLinkMonitors(lm, lm.enabled ? '已启用后台周期链路巡检' : '已暂停后台周期链路巡检');
  };

  const handleSaveTarget = async () => {
    if (!editing) return;
    const lm = currentLmConfig();
    if (editing.isNew) {
      lm.targets.push(editing.target);
    } else {
      lm.targets = lm.targets.map((t) => (t.id === editing.target.id ? editing.target : t));
    }
    await saveLinkMonitors(lm, `已保存监测目标 ${editing.target.name} 并热重载`);
    setEditing(null);
  };

  const handleDeleteTarget = async (id: string, name: string) => {
    const lm = currentLmConfig();
    lm.targets = lm.targets.filter((t) => t.id !== id);
    await saveLinkMonitors(lm, `已移除监测目标 ${name}`);
  };

  const counts = status?.counts || { total: 0, enabled: 0, ok: 0, warn: 0, crit: 0, pending: 0 };
  const budget = status?.dailyL3Budget;

  return (
    <div className="space-y-5">
      {/* 顶部控制栏与健康摘要 */}
      <div className="tonal-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="h-9 w-9 rounded-xl bg-[var(--primary-soft)] text-[var(--primary)] flex items-center justify-center">
              <Radio className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold">四层链路长期监控 · 冷/热复用对照</h2>
              <p className="text-xs text-[var(--text-secondary)]">
                L1 纯链路 (DNS/TCP/TLS) → L2 HTTP 冷/热 (0 Token) → L3 单纯流式调用冷/热 (7 段拆解) → 自动根因归因
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleToggleGlobal}
              disabled={saving}
              className={`md-btn-tonal !text-xs ${status?.enabled ? '' : 'opacity-70'}`}
            >
              {status?.enabled ? '后台巡检：开启' : '后台巡检：暂停'}
            </button>
            <button
              type="button"
              disabled={Boolean(runningIds.__ALL__)}
              onClick={() => handleRun(undefined, ['l1', 'l2'], '全量 L1+L2 探测')}
              className="md-btn-tonal !text-xs"
            >
              {runningIds.__ALL__ ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
              全量测 L1+L2 (0 Token)
            </button>
            <button
              type="button"
              disabled={Boolean(runningIds.__ALL__)}
              onClick={() => handleRun(undefined, ['l1', 'l2', 'l3'], '全量 L1+L2+L3 探测')}
              className="md-btn-primary !text-xs"
            >
              {runningIds.__ALL__ ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
              全量全层实测
            </button>
            <button
              type="button"
              onClick={() => setEditing({ isNew: true, target: createEmptyTarget() })}
              className="md-btn-tonal !text-xs"
            >
              <Plus className="h-3.5 w-3.5" />
              新增可配置项目
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="tonal-block p-3">
            <div className="text-[11px] text-[var(--text-muted)]">健康链路</div>
            <div className="text-lg font-semibold text-emerald-600 dark:text-emerald-400 tabular">{counts.ok} / {counts.enabled}</div>
          </div>
          <div className="tonal-block p-3">
            <div className="text-[11px] text-[var(--text-muted)]">警告抖动</div>
            <div className="text-lg font-semibold text-amber-600 dark:text-amber-400 tabular">{counts.warn}</div>
          </div>
          <div className="tonal-block p-3">
            <div className="text-[11px] text-[var(--text-muted)]">严重异常</div>
            <div className="text-lg font-semibold text-rose-600 dark:text-rose-400 tabular">{counts.crit}</div>
          </div>
          <div className="tonal-block p-3">
            <div className="text-[11px] text-[var(--text-muted)]">待首次采样</div>
            <div className="text-lg font-semibold tabular">{counts.pending}</div>
          </div>
          <div className="tonal-block p-3">
            <div className="text-[11px] text-[var(--text-muted)]">今日 L3 额度消耗</div>
            <div className="text-sm font-mono font-semibold tabular mt-1">
              {budget ? `${budget.totalOutputTokensUsed} / ${budget.max_output_tokens_total} tok` : '—'}
            </div>
          </div>
        </div>
      </div>

      {/* 四层监控矩阵列表 */}
      <div className="space-y-3">
        {loading && !status ? (
          <div className="tonal-card p-8 text-center text-sm text-[var(--text-muted)]">正在加载链路监控状态...</div>
        ) : (status?.items || []).map(({ target, latest, running }) => {
          const isOpen = expandedId === target.id;
          const busy = running || Boolean(runningIds[target.id]);
          const diag = latest?.diagnosis;
          const l1 = latest?.l1;
          const l2 = latest?.l2;
          const l3 = latest?.l3 && !latest.l3.skipped ? latest.l3 : null;
          const scaleMax = Math.max(
            l2?.cold?.totalMs || 0,
            l2?.warm?.totalMs || 0,
            l3?.cold?.totalMs || 0,
            l3?.warm?.totalMs || 0,
            500
          );

          return (
            <div key={target.id} className="tonal-card overflow-hidden">
              <div className="p-4 flex flex-col gap-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <button
                      type="button"
                      onClick={() => toggleExpand(target.id)}
                      className="p-1 rounded-lg hover:bg-[var(--surface-hover)]"
                      title="展开冷热 7 段瀑布与 24h 趋势"
                    >
                      {isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                    </button>
                    {diag?.level === 'ok' && <CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" />}
                    {diag?.level === 'warn' && <AlertTriangle className="h-4 w-4 text-amber-500 shrink-0" />}
                    {diag?.level === 'crit' && <XCircle className="h-4 w-4 text-rose-500 shrink-0" />}
                    {!diag && <Activity className="h-4 w-4 text-[var(--text-muted)] shrink-0" />}
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-sm">{target.name}</span>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-[var(--surface-hover)] text-[var(--text-secondary)] font-mono">
                          {target.route_mode}
                        </span>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-[var(--surface-hover)] text-[var(--text-secondary)] font-mono">
                          {target.protocol === 'none' ? 'L1/L2' : `${target.protocol} · ${target.l3.model || '-'}`}
                        </span>
                        {!target.enabled && <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-500/20 text-[var(--text-muted)]">已停用</span>}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)] font-mono truncate">{target.base_url}</div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`text-[11px] px-2.5 py-1 rounded-full border font-medium ${levelBadge(diag?.level)}`}>
                      {diag ? `${diag.label} (${diag.code})` : '待首次检测'}
                    </span>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleRun(target.id, ['l1', 'l2'], `${target.name} L1+L2`)}
                      className="md-btn-ghost !px-2 !py-1 !text-xs"
                    >
                      {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                      L1+L2
                    </button>
                    {target.l3.enabled && target.protocol !== 'none' && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleRun(target.id, ['l1', 'l2', 'l3'], `${target.name} 全层`)}
                        className="md-btn-tonal !px-2.5 !py-1 !text-xs"
                      >
                        <Zap className="h-3 w-3" />
                        全层含调用
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setEditing({ isNew: false, target: structuredClone(target) })}
                      className="md-btn-ghost !p-1.5"
                      title="编辑监测配置"
                    >
                      <Edit3 className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteTarget(target.id, target.name)}
                      className="md-btn-ghost !p-1.5 text-rose-500"
                      title="移除监测目标"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                {/* 四层紧凑指标带 */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-xs">
                  <div className="tonal-block p-2.5 space-y-1">
                    <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                      <span>L1 纯链路 (DNS/TCP/TLS)</span>
                      <span className="font-mono">{l1?.remoteIp || '—'}</span>
                    </div>
                    {l1 ? (
                      <div className="font-mono tabular flex flex-wrap gap-x-3 gap-y-0.5">
                        <span>连通 {l1.succeeded}/{l1.samples}</span>
                        <span>TLS {fmtMs(l1.tlsP50ms)}</span>
                        <span>抖动 {fmtMs(l1.jitterMs)}</span>
                        {l1.transparentProxyDetected && <span className="text-sky-600 dark:text-sky-400">透明代理</span>}
                      </div>
                    ) : <div className="text-[var(--text-muted)]">尚未采样</div>}
                  </div>

                  <div className="tonal-block p-2.5 space-y-1">
                    <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                      <span>L2 HTTP 冷连 vs 热复用</span>
                      <span className="font-mono">
                        {l2?.keepaliveReused === true ? 'Keep-Alive 生效' : l2?.keepaliveReused === false ? '未复用!' : '—'}
                      </span>
                    </div>
                    {l2 ? (
                      <div className="font-mono tabular flex flex-wrap gap-x-3 gap-y-0.5">
                        <span>冷 {fmtMs(l2.cold?.totalMs)}</span>
                        <span className="text-emerald-600 dark:text-emerald-400">热 {fmtMs(l2.warm?.totalMs)}</span>
                        {l2.keepaliveGainMs != null && <span>省 {fmtMs(l2.keepaliveGainMs)}</span>}
                        <span>HTTP {l2.cold?.statusCode}</span>
                      </div>
                    ) : <div className="text-[var(--text-muted)]">尚未采样</div>}
                  </div>

                  <div className="tonal-block p-2.5 space-y-1">
                    <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                      <span>L3 单纯模型调用 (冷 vs 热)</span>
                      <span className="font-mono">{target.l3.enabled ? (target.l3.model || '未填模型') : '已关闭 (0 Token)'}</span>
                    </div>
                    {l3 ? (
                      <div className="font-mono tabular flex flex-wrap gap-x-3 gap-y-0.5">
                        <span>冷TTFT {fmtMs(l3.cold?.ttftMs)}</span>
                        <span className="text-emerald-600 dark:text-emerald-400">热TTFT {fmtMs(l3.warm?.ttftMs)}</span>
                        {l3.warm?.tps != null && <span>{l3.warm.tps} tok/s</span>}
                        {!l3.ok && <span className="text-rose-600 dark:text-rose-400">HTTP {l3.cold?.statusCode}</span>}
                      </div>
                    ) : <div className="text-[var(--text-muted)]">{target.l3.enabled ? '待调度或点击全层实测' : '纯网络/HTTP 模式'}</div>}
                  </div>
                </div>

                {diag && (
                  <div className="text-[11px] text-[var(--text-secondary)] bg-[var(--surface-hover)]/60 rounded-lg px-3 py-1.5">
                    诊断结论：{diag.summary}
                  </div>
                )}
              </div>

              {/* 展开区：冷/热 7 段瀑布对比 + 24h 趋势 */}
              {isOpen && (
                <div className="border-t border-[var(--border)] p-4 bg-[var(--surface-hover)]/30 space-y-4">
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    <div className="tonal-block p-3.5 space-y-2.5">
                      <div className="text-xs font-semibold">L2 HTTP 冷连接 vs Keep-Alive 热复用 拆解</div>
                      <WaterfallBar label="L2 冷连" sample={l2?.cold} scaleMax={scaleMax} />
                      <WaterfallBar label="L2 热复用" sample={l2?.warm} scaleMax={scaleMax} />
                    </div>
                    <div className="tonal-block p-3.5 space-y-2.5">
                      <div className="text-xs font-semibold">L3 单纯模型流式调用 冷连接 vs 热复用 7 段拆解</div>
                      <WaterfallBar label="L3 冷连" sample={l3?.cold} scaleMax={scaleMax} />
                      <WaterfallBar label="L3 热复用" sample={l3?.warm} scaleMax={scaleMax} />
                    </div>
                  </div>
                  <div className="tonal-block p-3.5">
                    <div className="text-xs font-semibold mb-2">24 小时趋势曲线</div>
                    <HistoryTrendChart history={histories[target.id] || null} />
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* 异常告警与自动恢复时间线 */}
      <div className="tonal-card p-5 space-y-3">
        <div className="flex items-center justify-between">
          <span className="text-sm font-semibold">异常发现与自动恢复记录</span>
          <span className="text-xs text-[var(--text-muted)]">最近 {status?.alerts?.length || 0} 条</span>
        </div>
        <div className="tonal-block p-3 max-h-48 overflow-y-auto space-y-1.5 text-xs">
          {!status?.alerts?.length ? (
            <div className="text-[var(--text-muted)] text-center py-4">暂无触发告警记录</div>
          ) : status.alerts.map((a) => (
            <div key={a.id} className="flex flex-wrap items-center justify-between gap-2 py-1 border-b border-[var(--border)]/50 last:border-none">
              <div className="flex items-center gap-2 min-w-0">
                <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${a.kind === 'resolved' ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' : levelBadge(a.level)}`}>
                  {a.kind === 'resolved' ? '已恢复' : a.code}
                </span>
                <span className="font-medium">{a.targetName}</span>
                <span className="text-[var(--text-secondary)] truncate">{a.summary}</span>
              </div>
              <span className="font-mono text-[11px] text-[var(--text-muted)] shrink-0">{a.ts.replace('T', ' ').slice(0, 19)}</span>
            </div>
          ))}
        </div>
      </div>

      {/* 可配置项目编辑弹窗 */}
      {editing && (
        <div className="fixed inset-0 z-50 bg-black/45 flex items-center justify-center p-4">
          <div className="tonal-card w-full max-w-2xl max-h-[90vh] overflow-y-auto p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold">{editing.isNew ? '新增链路监控目标' : `编辑监测目标 · ${editing.target.name}`}</h3>
              <button type="button" onClick={() => setEditing(null)} className="md-btn-ghost !p-1">
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">目标 ID</span>
                <input
                  className="md-input w-full font-mono"
                  disabled={!editing.isNew}
                  value={editing.target.id}
                  onChange={(e) => setEditing({ ...editing, target: { ...editing.target, id: e.target.value } })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">显示名称</span>
                <input
                  className="md-input w-full"
                  value={editing.target.name}
                  onChange={(e) => setEditing({ ...editing, target: { ...editing.target, name: e.target.value } })}
                />
              </label>
              <label className="space-y-1 sm:col-span-2">
                <span className="text-[var(--text-secondary)]">网关 Base URL</span>
                <input
                  className="md-input w-full font-mono"
                  value={editing.target.base_url}
                  onChange={(e) => setEditing({ ...editing, target: { ...editing.target, base_url: e.target.value } })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">出口路由模式</span>
                <select
                  className="md-input w-full"
                  value={editing.target.route_mode}
                  onChange={(e) => setEditing({ ...editing, target: { ...editing.target, route_mode: e.target.value } })}
                >
                  <option value="tun">系统当前出口 (tun)</option>
                  <option value="proxy_mixed">经本机代理口 (:17890)</option>
                  <option value="direct">直连 (direct)</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">L3 调用协议</span>
                <select
                  className="md-input w-full"
                  value={editing.target.protocol}
                  onChange={(e) => {
                    const p = e.target.value as MonitorProtocol;
                    setEditing({ ...editing, target: { ...editing.target, protocol: p, l3: { ...editing.target.l3, enabled: p !== 'none' } } });
                  }}
                >
                  <option value="anthropic-messages">anthropic-messages (CPA / Kiro-RS)</option>
                  <option value="openai-responses">openai-responses (team-rt / Codex)</option>
                  <option value="openai-chat">openai-chat (OpenAI Chat)</option>
                  <option value="google-genai">google-genai (Gemini)</option>
                  <option value="none">none (仅 L1+L2 零 Token)</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">凭据 ID (device-ctx 零明文)</span>
                <input
                  list="monitor-cred-list"
                  className="md-input w-full font-mono"
                  placeholder="例如 cpa-client / kiro-rs-admin"
                  value={editing.target.cred_id}
                  onChange={(e) => setEditing({ ...editing, target: { ...editing.target, cred_id: e.target.value } })}
                />
                <datalist id="monitor-cred-list">
                  {credentials.map((c) => <option key={c.id} value={c.id}>{c.label || c.id}</option>)}
                </datalist>
              </label>
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">凭据字段名</span>
                <input
                  className="md-input w-full font-mono"
                  placeholder="api_key 或 token"
                  value={editing.target.cred_field}
                  onChange={(e) => setEditing({ ...editing, target: { ...editing.target, cred_field: e.target.value } })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">L2 HTTP 探测路径</span>
                <input
                  className="md-input w-full font-mono"
                  value={editing.target.l2.path}
                  onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l2: { ...editing.target.l2, path: e.target.value } } })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">L3 测试模型 ID</span>
                <input
                  className="md-input w-full font-mono"
                  value={editing.target.l3.model}
                  onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l3: { ...editing.target.l3, model: e.target.value } } })}
                />
              </label>
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">L1 / L2 / L3 周期 (秒)</span>
                <div className="grid grid-cols-3 gap-1.5">
                  <input type="number" className="md-input font-mono" value={editing.target.l1.interval_sec} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l1: { ...editing.target.l1, interval_sec: Number(e.target.value) || 60 } } })} />
                  <input type="number" className="md-input font-mono" value={editing.target.l2.interval_sec} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l2: { ...editing.target.l2, interval_sec: Number(e.target.value) || 180 } } })} />
                  <input type="number" className="md-input font-mono" value={editing.target.l3.interval_sec} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l3: { ...editing.target.l3, interval_sec: Number(e.target.value) || 900 } } })} />
                </div>
              </label>
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">告警阈值：TLS 警告 / 热 TTFT 警告 (ms)</span>
                <div className="grid grid-cols-2 gap-1.5">
                  <input type="number" className="md-input font-mono" value={editing.target.thresholds.tls_warn_ms} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, thresholds: { ...editing.target.thresholds, tls_warn_ms: Number(e.target.value) || 1200 } } })} />
                  <input type="number" className="md-input font-mono" value={editing.target.thresholds.warm_ttft_warn_ms} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, thresholds: { ...editing.target.thresholds, warm_ttft_warn_ms: Number(e.target.value) || 3500 } } })} />
                </div>
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-4 text-xs pt-1">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={editing.target.enabled} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, enabled: e.target.checked } })} />
                启用该监测目标
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={editing.target.l2.cold_warm} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l2: { ...editing.target.l2, cold_warm: e.target.checked } } })} />
                L2 冷/热复用对比
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={editing.target.l3.enabled} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l3: { ...editing.target.l3, enabled: e.target.checked } } })} />
                启用 L3 单纯调用检测
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={editing.target.l3.cold_warm} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l3: { ...editing.target.l3, cold_warm: e.target.checked } } })} />
                L3 冷/热复用对比
              </label>
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border)]">
              <button type="button" onClick={() => setEditing(null)} className="md-btn-ghost !text-xs">取消</button>
              <button type="button" disabled={saving} onClick={handleSaveTarget} className="md-btn-primary !text-xs">
                {saving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
                保存并热重载监控器
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
