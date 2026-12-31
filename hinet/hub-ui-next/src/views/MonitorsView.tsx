import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Database,
  Edit3,
  Filter,
  Loader2,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Save,
  Square,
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
  MonitorLayerState,
  MonitorMetricComparison,
  MonitorProbeMode,
  MonitorProtocol,
  MonitorRecordsResponse,
  MonitorRunState,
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

const WINDOW_OPTIONS = [
  { label: '30分钟', hours: 0.5 },
  { label: '1小时', hours: 1 },
  { label: '6小时', hours: 6 },
  { label: '24小时', hours: 24 },
  { label: '7天', hours: 168 },
  { label: '14天', hours: 336 },
];

type ChartSeriesMode = 'network' | 'http' | 'model' | 'status';

function fmtMs(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return '—';
  return v >= 1000 ? `${(v / 1000).toFixed(2)}s` : `${Math.round(v)}ms`;
}

function fmtDelta(deltaMs: number | null | undefined): { text: string; cls: string } {
  if (deltaMs === null || deltaMs === undefined || !Number.isFinite(deltaMs)) {
    return { text: '—', cls: 'text-[var(--text-muted)]' };
  }
  const sign = deltaMs > 0 ? '+' : '';
  const abs = Math.abs(deltaMs);
  const txt = abs >= 1000 ? `${sign}${(deltaMs / 1000).toFixed(2)}s` : `${sign}${Math.round(deltaMs)}ms`;
  if (deltaMs <= -30) return { text: txt, cls: 'text-emerald-600 dark:text-emerald-400' };
  if (deltaMs >= 150) return { text: txt, cls: 'text-rose-600 dark:text-rose-400' };
  if (deltaMs >= 50) return { text: txt, cls: 'text-amber-600 dark:text-amber-400' };
  return { text: txt, cls: 'text-[var(--text-secondary)]' };
}

function fmtShortTime(iso: string | null | undefined): string {
  if (!iso) return '未测';
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return iso.slice(11, 19);
  }
}

function fmtFullTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const dd = String(d.getDate()).padStart(2, '0');
    return `${mm}-${dd} ${d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })}`;
  } catch {
    return iso.replace('T', ' ').slice(5, 19);
  }
}

function levelBadge(level?: string) {
  if (level === 'ok') return 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-500/25';
  if (level === 'warn') return 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/25';
  if (level === 'crit') return 'bg-rose-500/12 text-rose-700 dark:text-rose-300 border-rose-500/25';
  return 'bg-slate-500/10 text-[var(--text-muted)] border-[var(--border)]';
}

function dotColor(level?: string) {
  if (level === 'ok') return 'bg-emerald-500';
  if (level === 'warn') return 'bg-amber-500';
  if (level === 'crit') return 'bg-rose-500';
  return 'bg-slate-400';
}

function LayerPill({ label, state, enabled }: { label: string; state?: MonitorLayerState; enabled: boolean }) {
  if (!enabled) {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] bg-slate-500/10 text-[var(--text-muted)] border border-[var(--border)]">
        <span className="h-1.5 w-1.5 rounded-full bg-slate-400" />
        {label}: 未启用
      </span>
    );
  }
  if (!state) {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] bg-slate-500/10 text-[var(--text-muted)] border border-[var(--border)]">
        <span className="h-1.5 w-1.5 rounded-full bg-slate-400" />
        {label}: 待测
      </span>
    );
  }
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] border font-medium ${levelBadge(state.level)}`}
      title={`${state.label || state.code} · 更新于 ${fmtFullTime(state.updatedAt)}${state.consecFail > 0 ? ` · 连续异常 ${state.consecFail} 次` : ''}\n${state.summary || ''}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dotColor(state.level)}`} />
      <span>{label}</span>
      {state.statusCode ? <span className="font-mono">({state.statusCode})</span> : null}
      <span className="opacity-75 font-mono">{fmtShortTime(state.updatedAt)}</span>
      {state.consecFail > 0 && <span className="font-mono">×{state.consecFail}</span>}
    </span>
  );
}

function ComparisonInline({ comp, label }: { comp: MonitorMetricComparison | null | undefined; label: string }) {
  if (!comp) return null;
  const d = fmtDelta(comp.deltaMs);
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono tabular">
      <span className="text-[var(--text-muted)]">{label}:</span>
      <span>{fmtMs(comp.current.valueMs)}</span>
      {comp.configChangedSinceLast ? (
        <span className="text-[10px] px-1 rounded bg-sky-500/15 text-sky-700 dark:text-sky-300" title="配置已变更，不与旧配置混算环比">配置已变</span>
      ) : comp.deltaMs != null ? (
        <span className={d.cls} title={`较上次同配置 (${fmtFullTime(comp.previous?.ts)}) ${fmtMs(comp.previous?.valueMs)}`}>
          ({d.text})
        </span>
      ) : null}
      {comp.recentValues.length > 1 && (
        <span className="inline-flex items-center gap-0.5 ml-1" title="最近 5 次（左新右旧）">
          {comp.recentValues.map((rv, idx) => (
            <span
              key={`${rv.ts}-${idx}`}
              className={`h-1.5 w-1.5 rounded-full ${rv.ok ? 'bg-emerald-500/80' : 'bg-rose-500'}`}
              title={`${fmtFullTime(rv.ts)} · ${rv.ok ? '成功' : '失败'}${rv.statusCode ? ` HTTP ${rv.statusCode}` : ''} · ${fmtMs(rv.valueMs)}`}
            />
          ))}
        </span>
      )}
    </div>
  );
}

function WaterfallBar({ label, sample, scaleMax, isModel = false }: { label: string; sample: TracedHttpSample | null | undefined; scaleMax: number; isModel?: boolean }) {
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
    { key: 'HTTP TTFB', val: sample.serverTtfbMs || 0, color: 'bg-violet-500' },
    { key: '思考', val: sample.reasoningMs || 0, color: 'bg-fuchsia-500' },
    { key: '吐词', val: sample.streamGenMs || 0, color: 'bg-emerald-500' },
  ];
  const visibleTtft = sample.firstVisibleTokenMs ?? sample.ttftMs;
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center justify-between gap-1 text-[11px]">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="font-semibold">{label}</span>
          <span className={`px-1.5 py-0.5 rounded text-[10px] ${sample.reusedSocket ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' : 'bg-slate-500/12 text-[var(--text-secondary)]'}`}>
            {sample.reusedSocket ? 'Socket 复用' : '新建冷连'}
          </span>
          {sample.stageReached && isModel && (
            <span className="px-1.5 py-0.5 rounded text-[10px] bg-[var(--surface-hover)] text-[var(--text-secondary)] font-mono">
              {sample.stageReached}
            </span>
          )}
          {!sample.ok && (
            <span className="text-rose-600 dark:text-rose-400 truncate max-w-[280px]" title={sample.error || ''}>
              HTTP {sample.statusCode} · {sample.error}
            </span>
          )}
        </div>
        <div className="font-mono text-[var(--text-secondary)] tabular flex flex-wrap items-center gap-2">
          <span>TLS {fmtMs(sample.tlsMs)}</span>
          <span>TTFB {fmtMs(sample.httpTtfbMs ?? sample.serverTtfbMs)}</span>
          {isModel && (
            <span>
              可见首字 {visibleTtft != null ? fmtMs(visibleTtft) : '—(无输出)'}
            </span>
          )}
          {isModel && sample.firstReasoningMs != null && <span>思考首字 {fmtMs(sample.firstReasoningMs)}</span>}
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

// 真实时间戳横轴趋势图（不再硬截最后 60 点；自动识别采样缺口断线）
function TimeAxisTrendChart({
  history,
  chartMode,
  onChangeMode,
}: {
  history: MonitorHistoryResponse | null;
  chartMode: ChartSeriesMode;
  onChangeMode: (m: ChartSeriesMode) => void;
}) {
  if (!history || history.points.length === 0) {
    return (
      <div className="text-xs text-[var(--text-muted)] py-6 text-center">
        所选时间窗口内暂无采样记录
      </div>
    );
  }

  const pts = history.points;
  const fromMs = history.fromMs || pts[0].epochMs;
  const toMs = Math.max(history.toMs || Date.now(), pts[pts.length - 1].epochMs);
  const spanMs = Math.max(60_000, toMs - fromMs);
  // 缺测断线阈值：超过窗口 12% 或 35 分钟（对于大窗口放宽）
  const gapThresholdMs = Math.max(15 * 60_000, spanMs * 0.12);

  const w = 640;
  const h = 136;
  const padL = 42;
  const padR = 12;
  const padT = 12;
  const padB = 22;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const xOf = (epochMs: number) => padL + Math.max(0, Math.min(1, (epochMs - fromMs) / spanMs)) * plotW;

  const seriesDefs: Array<{ key: string; label: string; color: string; get: (p: MonitorHistoryResponse['points'][number]) => number | null }> =
    chartMode === 'network'
      ? [
          { key: 'tls', label: '冷连 TLS (ms)', color: '#f59e0b', get: (p) => p.l1TlsP50ms ?? p.l2ColdTlsMs },
          { key: 'fail', label: '连接失败率 (%)', color: '#ef4444', get: (p) => (p.l1FailPct != null && p.l1FailPct > 0 ? p.l1FailPct * 10 : null) },
        ]
      : chartMode === 'http'
        ? [
            { key: 'l2c', label: 'HTTP 冷总耗时', color: '#f59e0b', get: (p) => p.l2ColdMs },
            { key: 'l2w', label: 'HTTP 热复用耗时', color: '#3b82f6', get: (p) => p.l2WarmMs },
            { key: 'ttfb', label: 'HTTP 热 TTFB', color: '#8b5cf6', get: (p) => p.l2WarmTtfbMs },
          ]
        : chartMode === 'model'
          ? [
              { key: 'l3c', label: '模型冷连可见首字 (TTFT)', color: '#f59e0b', get: (p) => p.l3ColdTtftMs },
              { key: 'l3w', label: '模型热复用可见首字 (TTFT)', color: '#10b981', get: (p) => p.l3WarmTtftMs },
              { key: 'gap', label: '最大帧间卡顿', color: '#ec4899', get: (p) => p.l3MaxGapMs },
            ]
          : [];

  const allVals = seriesDefs.flatMap((s) => pts.map((p) => s.get(p)).filter((v): v is number => v != null && Number.isFinite(v) && v >= 0));
  const maxVal = Math.max(100, ...allVals);
  const yOf = (val: number) => padT + plotH - (Math.min(maxVal, Math.max(0, val)) / maxVal) * plotH;

  const buildSegments = (getter: (p: MonitorHistoryResponse['points'][number]) => number | null) => {
    const valid = pts.map((p) => ({ epochMs: p.epochMs, val: getter(p) })).filter((d): d is { epochMs: number; val: number } => d.val != null);
    const paths: string[] = [];
    let curr: string[] = [];
    let prevEpoch = 0;
    for (const d of valid) {
      if (curr.length > 0 && d.epochMs - prevEpoch > gapThresholdMs) {
        paths.push(curr.join(' '));
        curr = [];
      }
      curr.push(`${curr.length ? 'L' : 'M'} ${xOf(d.epochMs).toFixed(1)},${yOf(d.val).toFixed(1)}`);
      prevEpoch = d.epochMs;
    }
    if (curr.length) paths.push(curr.join(' '));
    return { paths, dots: valid };
  };

  const midMs = fromMs + spanMs / 2;
  const dims = history.baseline?.dimensions;

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div className="flex flex-wrap items-center gap-1">
          {([
            ['network', '网络 / TLS'],
            ['http', 'HTTP 冷 vs 热'],
            ['model', '模型可见首字'],
            ['status', '异常状态带'],
          ] as Array<[ChartSeriesMode, string]>).map(([m, lbl]) => (
            <button
              key={m}
              type="button"
              onClick={() => onChangeMode(m)}
              className={`px-2 py-0.5 rounded-full border cursor-pointer transition-colors ${
                chartMode === m
                  ? 'bg-[var(--primary-container)] text-[var(--on-primary-container)] border-transparent font-semibold'
                  : 'border-[var(--border)] text-[var(--text-secondary)] hover:bg-[var(--surface-hover)]'
              }`}
            >
              {lbl}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[var(--text-secondary)] font-mono tabular">
          <span>窗口样本: {history.totalInWindow ?? pts.length}</span>
          {dims?.l1.samples ? <span>L1成功 {dims.l1.successRatePct}% ({dims.l1.okCount}/{dims.l1.samples})</span> : null}
          {dims?.l2.samples ? <span>L2成功 {dims.l2.successRatePct}% ({dims.l2.okCount}/{dims.l2.samples})</span> : null}
          {dims?.l3.samples ? <span>L3成功 {dims.l3.successRatePct}% ({dims.l3.okCount}/{dims.l3.samples})</span> : null}
        </div>
      </div>

      {chartMode !== 'status' ? (
        <>
          <div className="flex flex-wrap items-center gap-3 text-[11px] text-[var(--text-secondary)]">
            {seriesDefs.map((s) => (
              <span key={s.key} className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-0.5 inline-block" style={{ backgroundColor: s.color }} />
                {s.label}
              </span>
            ))}
            <span className="text-[10px] text-[var(--text-muted)]">（横轴按真实时间排列，采样缺口自动断线）</span>
          </div>
          <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-[142px] overflow-visible">
            {[0, 0.5, 1].map((q) => {
              const y = padT + plotH * (1 - q);
              return (
                <g key={q}>
                  <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="var(--border)" strokeDasharray="3 3" />
                  <text x={padL - 4} y={y + 3} textAnchor="end" fontSize="9" fill="var(--text-muted)">
                    {fmtMs(maxVal * q)}
                  </text>
                </g>
              );
            })}
            {/* 配置变更竖线标记 */}
            {(history.configChanges || []).map((chg, idx) => {
              const ms = Date.parse(chg.firstSeenAt);
              if (!Number.isFinite(ms) || ms <= fromMs || ms >= toMs || idx === 0) return null;
              const x = xOf(ms);
              return (
                <g key={chg.configVersion}>
                  <line x1={x} y1={padT} x2={x} y2={padT + plotH} stroke="#0ea5e9" strokeDasharray="2 2" strokeWidth="1" />
                </g>
              );
            })}
            {seriesDefs.map((s) => {
              const { paths, dots } = buildSegments(s.get);
              return (
                <g key={s.key}>
                  {paths.map((d, i) => (
                    <path key={i} d={d} fill="none" stroke={s.color} strokeWidth="1.75" />
                  ))}
                  {dots.length <= 120 && dots.map((d, i) => (
                    <circle key={i} cx={xOf(d.epochMs)} cy={yOf(d.val)} r="2.2" fill={s.color}>
                      <title>{`${s.label}: ${fmtMs(d.val)} @ ${fmtFullTime(new Date(d.epochMs).toISOString())}`}</title>
                    </circle>
                  ))}
                </g>
              );
            })}
            {/* 真实时间轴刻度 */}
            <text x={padL} y={h - 4} textAnchor="start" fontSize="9" fill="var(--text-muted)">{fmtFullTime(new Date(fromMs).toISOString())}</text>
            <text x={padL + plotW / 2} y={h - 4} textAnchor="middle" fontSize="9" fill="var(--text-muted)">{fmtFullTime(new Date(midMs).toISOString())}</text>
            <text x={w - padR} y={h - 4} textAnchor="end" fontSize="9" fill="var(--text-muted)">{fmtFullTime(new Date(toMs).toISOString())}</text>
          </svg>
        </>
      ) : (
        <div className="space-y-2">
          <div className="text-[11px] text-[var(--text-secondary)]">按真实时间轴展示每次采样结果（绿正常 · 黄警告 · 红故障）</div>
          <svg viewBox={`0 0 ${w} 68`} className="w-full h-[72px]">
            <rect x={padL} y={14} width={plotW} height={24} rx="4" fill="var(--surface-hover)" />
            {pts.map((p, idx) => {
              const x = xOf(p.epochMs);
              const color = p.level === 'ok' ? '#10b981' : p.level === 'warn' ? '#f59e0b' : '#ef4444';
              return (
                <rect key={p.id ?? idx} x={x - 1.5} y={14} width="3" height="24" fill={color} opacity="0.9">
                  <title>{`${fmtFullTime(p.ts)} · ${p.level.toUpperCase()} (${p.code}) · 层: ${(p.layersRun || []).join(',')}`}</title>
                </rect>
              );
            })}
            <text x={padL} y={56} textAnchor="start" fontSize="9" fill="var(--text-muted)">{fmtFullTime(new Date(fromMs).toISOString())}</text>
            <text x={padL + plotW / 2} y={56} textAnchor="middle" fontSize="9" fill="var(--text-muted)">{fmtFullTime(new Date(midMs).toISOString())}</text>
            <text x={w - padR} y={56} textAnchor="end" fontSize="9" fill="var(--text-muted)">{fmtFullTime(new Date(toMs).toISOString())}</text>
          </svg>
        </div>
      )}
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
    l1: { enabled: true, interval_sec: 120, samples: 3, timeout_ms: 6000 },
    l2: { enabled: true, interval_sec: 180, path: '/v1/models', method: 'GET', cold_warm: true, timeout_ms: 10000 },
    l3: { enabled: true, interval_sec: 1800, model: 'claude-opus-5-5', max_tokens: 24, prompt: 'List 1 to 10 comma-separated.', cold_warm: true, timeout_ms: 20000 },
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
  const [sseConnected, setSseConnected] = useState(false);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<string | null>(null);
  const [activeRuns, setActiveRuns] = useState<Record<string, MonitorRunState>>({});

  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [windowHours, setWindowHours] = useState<number>(24);
  const [chartMode, setChartMode] = useState<ChartSeriesMode>('model');
  const [histories, setHistories] = useState<Record<string, MonitorHistoryResponse>>({});

  // 逐次历史明细表筛选状态
  const [recordsData, setRecordsData] = useState<Record<string, MonitorRecordsResponse>>({});
  const [recFilter, setRecFilter] = useState<{ layer: string; leg: string; status: string; triggerSource: string }>({
    layer: '',
    leg: '',
    status: '',
    triggerSource: '',
  });
  const [editing, setEditing] = useState<{ isNew: boolean; target: LinkMonitorTarget } | null>(null);
  const [saving, setSaving] = useState(false);

  const expandedIdRef = useRef<string | null>(null);
  const windowHoursRef = useRef<number>(24);
  const recFilterRef = useRef(recFilter);
  expandedIdRef.current = expandedId;
  windowHoursRef.current = windowHours;
  recFilterRef.current = recFilter;

  const loadHistoryAndRecords = useCallback(async (id: string, hours = windowHoursRef.current, filter = recFilterRef.current) => {
    try {
      const [h, rec] = await Promise.all([
        hinetApi.getMonitorHistory(id, hours),
        hinetApi.getMonitorRecords({
          id,
          hours,
          layer: filter.layer || undefined,
          leg: filter.leg || undefined,
          status: filter.status || undefined,
          triggerSource: filter.triggerSource || undefined,
          limit: 30,
        }),
      ]);
      setHistories((prev) => ({ ...prev, [id]: h }));
      setRecordsData((prev) => ({ ...prev, [id]: rec }));
    } catch {}
  }, []);

  const loadStatus = useCallback(async (alsoRefreshExpanded = true) => {
    try {
      const res = await hinetApi.getMonitorsStatus();
      setStatus(res);
      setLastUpdatedAt(new Date().toISOString());
      if (Array.isArray(res.activeRuns)) {
        setActiveRuns((prev) => {
          const next = { ...prev };
          for (const r of res.activeRuns || []) next[r.runId] = r;
          return next;
        });
      }
      if (alsoRefreshExpanded && expandedIdRef.current) {
        void loadHistoryAndRecords(expandedIdRef.current);
      }
    } catch (e) {
      onToast('err', '加载链路监控状态失败', e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [loadHistoryAndRecords, onToast]);

  // 首次加载 + 15s 兜底轮询（同时刷新已展开的历史趋势与明细）
  useEffect(() => {
    void loadStatus(true);
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void loadStatus(true);
    }, 15000);
    return () => window.clearInterval(timer);
  }, [loadStatus]);

  // SSE 实时事件流：后台定时巡检或手动异步任务任一目标完成，立即同步状态、趋势、明细与进度条
  useEffect(() => {
    if (typeof EventSource === 'undefined') return;
    const es = new EventSource('./api/monitors/stream');
    let debounceTimer: number | null = null;
    const scheduleRefresh = () => {
      if (debounceTimer) window.clearTimeout(debounceTimer);
      debounceTimer = window.setTimeout(() => {
        void loadStatus(true);
      }, 250);
    };
    const upsertRun = (ev: MessageEvent) => {
      try {
        const run = JSON.parse(ev.data) as MonitorRunState;
        if (run?.runId) {
          setActiveRuns((prev) => ({ ...prev, [run.runId]: run }));
          if (run.status !== 'running') {
            scheduleRefresh();
            window.setTimeout(() => {
              setActiveRuns((prev) => {
                const copy = { ...prev };
                if (copy[run.runId]?.status !== 'running') delete copy[run.runId];
                return copy;
              });
            }, 8000);
          }
        }
      } catch {}
    };
    es.addEventListener('ready', () => setSseConnected(true));
    es.addEventListener('run_started', upsertRun);
    es.addEventListener('run_progress', upsertRun);
    es.addEventListener('run_finished', upsertRun);
    es.addEventListener('sample_updated', () => scheduleRefresh());
    es.addEventListener('config_reloaded', () => scheduleRefresh());
    es.onerror = () => setSseConnected(false);
    return () => {
      if (debounceTimer) window.clearTimeout(debounceTimer);
      es.close();
    };
  }, [loadStatus]);

  // 展开目标、切换时间窗或筛选条件时立即刷新历史
  useEffect(() => {
    if (expandedId) {
      void loadHistoryAndRecords(expandedId, windowHours, recFilter);
    }
  }, [expandedId, windowHours, recFilter, loadHistoryAndRecords]);

  const toggleExpand = (id: string, hasL3: boolean) => {
    if (expandedId === id) {
      setExpandedId(null);
    } else {
      setExpandedId(id);
      setChartMode(hasL3 ? 'model' : 'http');
    }
  };

  // 异步发起探测任务（立即返回 runId，不阻塞界面，支持取消）
  const handleStartRun = async (id: string | undefined, mode: MonitorProbeMode, label: string) => {
    try {
      const res = await hinetApi.runMonitors({ id, mode, funnel: true });
      if (res.run) {
        setActiveRuns((prev) => ({ ...prev, [res.run.runId]: res.run }));
      }
      onToast('info', `已启动 ${label}`, `任务 ${res.runId} 正在后台执行，结果将实时推送`);
    } catch (e) {
      onToast('err', `启动 ${label} 失败`, e instanceof Error ? e.message : String(e));
    }
  };

  const handleCancelRun = async (runId: string) => {
    try {
      const res = await hinetApi.cancelMonitorRun(runId);
      if (res.run) setActiveRuns((prev) => ({ ...prev, [runId]: res.run }));
      onToast('info', `已请求取消任务 ${runId}`);
    } catch (e) {
      onToast('err', '取消任务失败', e instanceof Error ? e.message : String(e));
    }
  };

  const currentLmConfig = (): LinkMonitorsConfig => {
    if (config.link_monitors) return structuredClone(config.link_monitors);
    return {
      enabled: status?.enabled ?? true,
      max_concurrency: 3,
      history_retention_days: 14,
      daily_l3_budget: {
        max_calls_per_target: status?.dailyL3Budget?.max_calls_per_target ?? 120,
        max_output_tokens_total: status?.dailyL3Budget?.max_output_tokens_total ?? 24000,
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
    void saveLinkMonitors(lm, lm.enabled ? '已启用后台周期链路巡检' : '已暂停后台周期链路巡检');
  };

  const handleSaveTarget = async () => {
    if (!editing) return;
    const lm = currentLmConfig();
    if (editing.isNew) lm.targets.push(editing.target);
    else lm.targets = lm.targets.map((t) => (t.id === editing.target.id ? editing.target : t));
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
  const storage = status?.storage;
  const runList = useMemo(() => Object.values(activeRuns), [activeRuns]);
  const hasRunningJob = runList.some((r) => r.status === 'running');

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
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold">分层链路长期监控 · 历史对比与冷热诊断</h2>
                <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] border ${sseConnected ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/25' : 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/25'}`}>
                  <span className={`h-1.5 w-1.5 rounded-full ${sseConnected ? 'bg-emerald-500' : 'bg-amber-500'}`} />
                  {sseConnected ? '实时推送已连接' : '定时轮询同步'}
                </span>
                {lastUpdatedAt && (
                  <span className="text-[11px] font-mono text-[var(--text-muted)]">
                    更新于 {fmtShortTime(lastUpdatedAt)}
                  </span>
                )}
              </div>
              <p className="text-xs text-[var(--text-secondary)]">
                网络(L1) / HTTP(L2) / 模型(L3) 分层独立状态与告警 · 汇总取最差层不假绿 · SQLite 14天历史与同配置环比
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
              onClick={() => handleStartRun(undefined, 'quick', '全量快速连通')}
              className="md-btn-tonal !text-xs"
              title="每目标仅发 1 次请求，同步获取建连与 HTTP 状态（0 Token，最快）"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              快速连通
            </button>
            <button
              type="button"
              onClick={() => handleStartRun(undefined, 'model_ping', '全量模型验活')}
              className="md-btn-tonal !text-xs"
              title="对已启用模型的目标发 1 次极简流式验活（省额度、验证模型真实可用）"
            >
              <Play className="h-3.5 w-3.5" />
              模型验活
            </button>
            <button
              type="button"
              onClick={() => handleStartRun(undefined, 'cold_warm', '全量冷热对照')}
              className="md-btn-primary !text-xs"
              title="执行 HTTP + 模型配对冷连与热复用对比（同池复用免重复预热）"
            >
              <Zap className="h-3.5 w-3.5" />
              冷热对照
            </button>
            <button
              type="button"
              onClick={() => handleStartRun(undefined, 'deep', '全量深度诊断')}
              className="md-btn-ghost !text-xs border border-[var(--border)]"
              title="执行 L1 多采样 + L2 冷热 + L3 冷热全套深度诊断"
            >
              深度诊断
            </button>
            <button
              type="button"
              onClick={() => setEditing({ isNew: true, target: createEmptyTarget() })}
              className="md-btn-tonal !text-xs"
            >
              <Plus className="h-3.5 w-3.5" />
              新增目标
            </button>
          </div>
        </div>

        {/* 存储错误或预算超支显式告警横幅 */}
        {storage && !storage.ok && (
          <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>SQLite 历史写入异常：{storage.lastWriteError}</span>
          </div>
        )}
        {budget?.estimate?.warnings && budget.estimate.warnings.length > 0 && (
          <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-3.5 py-2 text-xs text-amber-800 dark:text-amber-200 space-y-0.5">
            <div className="font-semibold flex items-center gap-1.5">
              <AlertTriangle className="h-3.5 w-3.5" />
              预算与周期校验提示（防止日内中途预算耗尽）
            </div>
            {budget.estimate.warnings.map((w, i) => <div key={i}>• {w}</div>)}
          </div>
        )}

        {/* 活跃异步任务实时进度条 */}
        {runList.length > 0 && (
          <div className="space-y-2">
            {runList.map((run) => {
              const pctDone = run.totalTargets > 0 ? Math.round((run.completedTargets / run.totalTargets) * 100) : 100;
              return (
                <div key={run.runId} className="tonal-block p-3 space-y-2 border border-[var(--border)]">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2">
                      {run.status === 'running' ? <Loader2 className="h-3.5 w-3.5 animate-spin text-[var(--primary)]" /> : <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />}
                      <span className="font-semibold">
                        异步检测任务 · 模式 {run.mode}
                      </span>
                      <span className="font-mono text-[11px] text-[var(--text-muted)]">
                        {run.completedTargets}/{run.totalTargets} ({pctDone}%) · 耗时 {fmtMs(run.durationMs)}
                      </span>
                    </div>
                    {run.status === 'running' && (
                      <button
                        type="button"
                        onClick={() => handleCancelRun(run.runId)}
                        className="md-btn-ghost !px-2 !py-0.5 !text-[11px] text-rose-600 dark:text-rose-400"
                      >
                        <Square className="h-3 w-3" />
                        取消任务
                      </button>
                    )}
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-[var(--surface-hover)] overflow-hidden">
                    <div className="h-full bg-[var(--primary)] transition-all" style={{ width: `${pctDone}%` }} />
                  </div>
                  <div className="flex flex-wrap gap-1.5 text-[10px]">
                    {run.items.map((it) => (
                      <span
                        key={it.targetId}
                        className={`px-2 py-0.5 rounded-full border font-mono ${
                          it.status === 'running' ? 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30'
                            : it.status === 'done' ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-500/25'
                              : it.status === 'failed' ? 'bg-rose-500/12 text-rose-700 dark:text-rose-300 border-rose-500/25'
                                : 'bg-slate-500/10 text-[var(--text-muted)] border-[var(--border)]'
                        }`}
                      >
                        {it.name}: {it.status === 'queued' ? '排队' : it.status === 'running' ? '检测中…' : it.status === 'done' ? `完成 ${fmtMs(it.durationMs)}` : it.status === 'failed' ? `异常 ${fmtMs(it.durationMs)}` : '已取消'}
                      </span>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        )}

        <div className="grid grid-cols-2 sm:grid-cols-6 gap-3">
          <div className="tonal-block p-3">
            <div className="text-[11px] text-[var(--text-muted)]">全层正常</div>
            <div className="text-lg font-semibold text-emerald-600 dark:text-emerald-400 tabular">{counts.ok} / {counts.enabled}</div>
          </div>
          <div className="tonal-block p-3">
            <div className="text-[11px] text-[var(--text-muted)]">警告 / 退化</div>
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
            <div className="text-[11px] text-[var(--text-muted)]">今日模型额度</div>
            <div className="text-sm font-mono font-semibold tabular mt-1">
              {budget ? `${budget.totalOutputTokensUsed} / ${budget.max_output_tokens_total} tok` : '—'}
            </div>
          </div>
          <div className="tonal-block p-3">
            <div className="text-[11px] text-[var(--text-muted)] flex items-center gap-1"><Database className="h-3 w-3" /> SQLite 历史</div>
            <div className="text-sm font-mono font-semibold tabular mt-1">
              {storage ? `${storage.sampleCount} 样本` : '—'}
            </div>
          </div>
        </div>
      </div>

      {/* 分层监控矩阵列表 */}
      <div className="space-y-3">
        {loading && !status ? (
          <div className="tonal-card p-8 text-center text-sm text-[var(--text-muted)]">正在加载链路监控状态...</div>
        ) : (status?.items || []).map(({ target, latest, running, l3BudgetUsedCalls }) => {
          const isOpen = expandedId === target.id;
          const diag = latest?.diagnosis;
          const l1 = latest?.l1;
          const l2 = latest?.l2;
          const l3 = latest?.l3 && (!latest.l3.skipped || latest.l3.budgetExhausted) ? latest.l3 : null;
          const ls = latest?.layerStates;
          const cmp = latest?.comparison;
          const scaleMax = Math.max(
            l2?.cold?.totalMs || 0,
            l2?.warm?.totalMs || 0,
            l3?.cold?.totalMs || 0,
            l3?.warm?.totalMs || 0,
            500,
          );
          const routeObs = l1?.routeObservation || l2?.routeObservation;
          const targetRecs = recordsData[target.id];

          return (
            <div key={target.id} className="tonal-card overflow-hidden">
              <div className="p-4 flex flex-col gap-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <button
                      type="button"
                      onClick={() => toggleExpand(target.id, Boolean(target.l3.enabled && target.protocol !== 'none'))}
                      className="p-1 rounded-lg hover:bg-[var(--surface-hover)] cursor-pointer"
                      title="展开真实时间轴趋势、7 段瀑布与逐次历史明细"
                    >
                      {isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                    </button>
                    {diag?.level === 'ok' && <CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" />}
                    {diag?.level === 'warn' && <AlertTriangle className="h-4 w-4 text-amber-500 shrink-0" />}
                    {diag?.level === 'crit' && <XCircle className="h-4 w-4 text-rose-500 shrink-0" />}
                    {(!diag || diag.level === 'unknown') && <Activity className="h-4 w-4 text-[var(--text-muted)] shrink-0" />}
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-sm">{target.name}</span>
                        <span
                          className={`text-[10px] px-1.5 py-0.5 rounded font-mono ${routeObs && !routeObs.verified ? 'bg-amber-500/12 text-amber-700 dark:text-amber-300' : 'bg-[var(--surface-hover)] text-[var(--text-secondary)]'}`}
                          title={routeObs?.note || target.route_mode}
                        >
                          {target.route_mode}{routeObs && !routeObs.verified ? ' (系统路由)' : ''}
                        </span>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-[var(--surface-hover)] text-[var(--text-secondary)] font-mono">
                          {target.protocol === 'none' ? '仅网络/HTTP' : `${target.protocol} · ${target.l3.model || '-'}`}
                        </span>
                        {!target.enabled && <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-500/20 text-[var(--text-muted)]">已停用</span>}
                        {running && <Loader2 className="h-3.5 w-3.5 animate-spin text-[var(--primary)]" />}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)] font-mono truncate">{target.base_url}</div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className={`text-[11px] px-2.5 py-1 rounded-full border font-medium ${levelBadge(diag?.level)}`}>
                      {diag ? `${diag.label}${diag.sourceLayer ? ` [${diag.sourceLayer.toUpperCase()}]` : ''}` : '待首次检测'}
                    </span>
                    <button
                      type="button"
                      disabled={running}
                      onClick={() => handleStartRun(target.id, 'quick', `${target.name} 快速连通`)}
                      className="md-btn-ghost !px-2 !py-1 !text-xs"
                      title="单次快速连通（0 Token）"
                    >
                      快测
                    </button>
                    {target.l3.enabled && target.protocol !== 'none' && (
                      <button
                        type="button"
                        disabled={running}
                        onClick={() => handleStartRun(target.id, 'model_ping', `${target.name} 模型验活`)}
                        className="md-btn-ghost !px-2 !py-1 !text-xs"
                        title="单次极简模型验活"
                      >
                        验活
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={running}
                      onClick={() => handleStartRun(target.id, 'cold_warm', `${target.name} 冷热对照`)}
                      className="md-btn-tonal !px-2.5 !py-1 !text-xs"
                      title="冷连接 vs 热复用配对测试"
                    >
                      <Zap className="h-3 w-3" />
                      冷热
                    </button>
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

                {/* 独立分层状态灯（清晰暴露哪一层好、哪一层坏，绝不互相覆盖） */}
                <div className="flex flex-wrap items-center gap-2">
                  <LayerPill label="网络 L1" state={ls?.l1} enabled={target.l1.enabled !== false} />
                  <LayerPill label="HTTP L2" state={ls?.l2} enabled={target.l2.enabled !== false} />
                  <LayerPill label="模型 L3" state={ls?.l3} enabled={Boolean(target.l3.enabled && target.protocol !== 'none')} />
                  {target.l3.enabled && target.protocol !== 'none' && (
                    <span className="text-[10px] font-mono text-[var(--text-muted)] ml-auto">
                      今日模型调用: {l3BudgetUsedCalls}/{budget?.max_calls_per_target ?? 120}
                    </span>
                  )}
                </div>

                {/* 三层核心指标与环比带 */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-xs">
                  <div className="tonal-block p-2.5 space-y-1">
                    <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                      <span>L1 纯链路 (DNS/TCP/TLS)</span>
                      <span className="font-mono">{l1?.remoteIp || '—'}</span>
                    </div>
                    {l1 ? (
                      <>
                        <div className="font-mono tabular flex flex-wrap gap-x-3 gap-y-0.5">
                          <span>成功 {l1.succeeded}/{l1.samples}</span>
                          <span>失败率 {l1.probeFailureRatePct ?? l1.lossPct}%</span>
                          <span>TLS {fmtMs(l1.tlsP50ms)}</span>
                          <span>抖动 {fmtMs(l1.jitterMs)}</span>
                        </div>
                        <ComparisonInline comp={cmp?.l1Tls} label="TLS环比" />
                      </>
                    ) : <div className="text-[var(--text-muted)]">尚未采样</div>}
                  </div>

                  <div className="tonal-block p-2.5 space-y-1">
                    <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                      <span>L2 HTTP 冷连 vs 热复用</span>
                      <span className={`font-mono ${l2?.keepaliveReused === false ? 'text-amber-600 dark:text-amber-400' : ''}`}>
                        {l2?.keepaliveReused === true ? 'Keep-Alive 复用' : l2?.keepaliveReused === false ? '未复用!' : '单次'}
                      </span>
                    </div>
                    {l2 ? (
                      <>
                        <div className="font-mono tabular flex flex-wrap gap-x-3 gap-y-0.5">
                          <span>冷 {fmtMs(l2.cold?.totalMs)}</span>
                          {l2.warm && <span className="text-emerald-600 dark:text-emerald-400">热 {fmtMs(l2.warm.totalMs)}</span>}
                          {l2.reuseValid && l2.keepaliveGainMs != null && <span>差 {fmtMs(l2.keepaliveGainMs)}</span>}
                          <span>HTTP {l2.cold?.statusCode}</span>
                        </div>
                        <ComparisonInline comp={cmp?.l2Warm || cmp?.l2Cold} label={cmp?.l2Warm ? '热连环比' : '冷连环比'} />
                      </>
                    ) : <div className="text-[var(--text-muted)]">尚未采样</div>}
                  </div>

                  <div className="tonal-block p-2.5 space-y-1">
                    <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                      <span>L3 模型可见首字 (TTFT)</span>
                      <span className="font-mono truncate max-w-[160px]">{target.l3.enabled ? (target.l3.model || '未填模型') : '已关闭 (0 Token)'}</span>
                    </div>
                    {l3 ? (
                      l3.budgetExhausted ? (
                        <div className="text-amber-700 dark:text-amber-300 text-[11px]">{l3.error}</div>
                      ) : (
                        <>
                          <div className="font-mono tabular flex flex-wrap gap-x-3 gap-y-0.5">
                            <span>冷 {fmtMs(l3.cold?.firstVisibleTokenMs ?? l3.cold?.ttftMs)}</span>
                            {l3.warm && <span className="text-emerald-600 dark:text-emerald-400">热 {fmtMs(l3.warm.firstVisibleTokenMs ?? l3.warm.ttftMs)}</span>}
                            {l3.warm?.tps != null && <span>{l3.warm.tps} tok/s</span>}
                            {!l3.ok && (
                              <span className="text-rose-600 dark:text-rose-400">
                                {l3.failedLeg === 'warm' ? `热连 HTTP ${l3.warm?.statusCode}` : `冷连 HTTP ${l3.cold?.statusCode}`}
                              </span>
                            )}
                          </div>
                          <ComparisonInline comp={cmp?.l3WarmTtft || cmp?.l3ColdTtft} label={cmp?.l3WarmTtft ? '热首字环比' : '冷首字环比'} />
                        </>
                      )
                    ) : <div className="text-[var(--text-muted)]">{target.l3.enabled ? '待调度或点击验活' : '纯网络/HTTP 模式'}</div>}
                  </div>
                </div>

                {diag && (
                  <div className={`text-[11px] rounded-lg px-3 py-1.5 ${
                    diag.level === 'crit' ? 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                      : diag.level === 'warn' ? 'bg-amber-500/10 text-amber-800 dark:text-amber-200'
                        : 'bg-[var(--surface-hover)]/60 text-[var(--text-secondary)]'
                  }`}>
                    当前汇总诊断：{diag.summary}
                    {routeObs && !routeObs.verified && <span className="ml-2 opacity-80">· 路径说明：{routeObs.note}</span>}
                  </div>
                )}
              </div>

              {/* 展开区：时间窗趋势图 + 7 段瀑布 + 逐次历史明细表 */}
              {isOpen && (
                <div className="border-t border-[var(--border)] p-4 bg-[var(--surface-hover)]/30 space-y-4">
                  {/* 时间窗口切换条 */}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5 text-xs">
                      <Clock className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                      <span className="text-[var(--text-secondary)] mr-1">历史窗口:</span>
                      {WINDOW_OPTIONS.map((opt) => (
                        <button
                          key={opt.hours}
                          type="button"
                          onClick={() => setWindowHours(opt.hours)}
                          className={`px-2.5 py-1 rounded-full text-[11px] cursor-pointer transition-colors ${
                            windowHours === opt.hours
                              ? 'bg-[var(--primary-container)] text-[var(--on-primary-container)] font-semibold'
                              : 'bg-[var(--surface-1)] text-[var(--text-secondary)] hover:bg-[var(--surface-hover)]'
                          }`}
                        >
                          {opt.label}
                        </button>
                      ))}
                    </div>
                    <button
                      type="button"
                      onClick={() => loadHistoryAndRecords(target.id, windowHours, recFilter)}
                      className="md-btn-ghost !px-2 !py-1 !text-[11px]"
                    >
                      <RefreshCw className="h-3 w-3" />
                      刷新历史
                    </button>
                  </div>

                  {/* 7 段瀑布对比 */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    <div className="tonal-block p-3.5 space-y-2.5">
                      <div className="text-xs font-semibold">L2 HTTP 冷连接 vs Keep-Alive 热复用 拆解</div>
                      <WaterfallBar label="L2 冷连" sample={l2?.cold} scaleMax={scaleMax} />
                      <WaterfallBar label="L2 热复用" sample={l2?.warm} scaleMax={scaleMax} />
                    </div>
                    <div className="tonal-block p-3.5 space-y-2.5">
                      <div className="text-xs font-semibold">L3 模型流式调用 7 段拆解（可见首字与 HTTP TTFB 严格分离）</div>
                      <WaterfallBar label="L3 冷连" sample={l3?.cold} scaleMax={scaleMax} isModel />
                      <WaterfallBar label="L3 热复用" sample={l3?.warm} scaleMax={scaleMax} isModel />
                    </div>
                  </div>

                  {/* 真实时间轴趋势图 */}
                  <div className="tonal-block p-3.5">
                    <TimeAxisTrendChart
                      history={histories[target.id] || null}
                      chartMode={chartMode}
                      onChangeMode={setChartMode}
                    />
                  </div>

                  {/* 逐次历史明细表（含筛选与同配置环比） */}
                  <div className="tonal-block p-3.5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="text-xs font-semibold flex items-center gap-1.5">
                        <Filter className="h-3.5 w-3.5 text-[var(--primary)]" />
                        逐次历史检测明细（共 {targetRecs?.total ?? 0} 条 · 展示最新 30 条）
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                        <select
                          className="md-input !py-1 !px-2 !text-[11px]"
                          value={recFilter.layer}
                          onChange={(e) => setRecFilter((f) => ({ ...f, layer: e.target.value }))}
                        >
                          <option value="">全部层</option>
                          <option value="l1">仅 L1 网络</option>
                          <option value="l2">仅 L2 HTTP</option>
                          <option value="l3">仅 L3 模型</option>
                        </select>
                        <select
                          className="md-input !py-1 !px-2 !text-[11px]"
                          value={recFilter.leg}
                          onChange={(e) => setRecFilter((f) => ({ ...f, leg: e.target.value }))}
                        >
                          <option value="">全部连接</option>
                          <option value="cold">仅冷连</option>
                          <option value="warm">仅热复用</option>
                        </select>
                        <select
                          className="md-input !py-1 !px-2 !text-[11px]"
                          value={recFilter.status}
                          onChange={(e) => setRecFilter((f) => ({ ...f, status: e.target.value }))}
                        >
                          <option value="">全部结果</option>
                          <option value="ok">仅成功</option>
                          <option value="fail">仅失败</option>
                        </select>
                        <select
                          className="md-input !py-1 !px-2 !text-[11px]"
                          value={recFilter.triggerSource}
                          onChange={(e) => setRecFilter((f) => ({ ...f, triggerSource: e.target.value }))}
                        >
                          <option value="">全部触发源</option>
                          <option value="auto">定时自动</option>
                          <option value="manual">手动触发</option>
                        </select>
                      </div>
                    </div>

                    <div className="overflow-x-auto">
                      <table className="w-full text-[11px] font-mono tabular border-collapse">
                        <thead>
                          <tr className="text-left text-[var(--text-muted)] border-b border-[var(--border)]">
                            <th className="py-1.5 pr-2">检测时间</th>
                            <th className="py-1.5 pr-2">层 / 连接</th>
                            <th className="py-1.5 pr-2">结果 / HTTP</th>
                            <th className="py-1.5 pr-2 text-right">TLS</th>
                            <th className="py-1.5 pr-2 text-right">TTFB</th>
                            <th className="py-1.5 pr-2 text-right">可见首字</th>
                            <th className="py-1.5 pr-2 text-right">总耗时</th>
                            <th className="py-1.5 pr-2 text-right">同配置环比</th>
                            <th className="py-1.5">来源 / 复用 / 说明</th>
                          </tr>
                        </thead>
                        <tbody>
                          {!targetRecs?.records?.length ? (
                            <tr>
                              <td colSpan={9} className="py-4 text-center text-[var(--text-muted)] font-sans">
                                暂无符合筛选条件的历史记录
                              </td>
                            </tr>
                          ) : targetRecs.records.map((r) => {
                            const d = fmtDelta(r.deltaMs);
                            return (
                              <tr key={r.id} className="border-b border-[var(--border)]/40 last:border-none hover:bg-[var(--surface-hover)]/50">
                                <td className="py-1.5 pr-2 whitespace-nowrap">{fmtFullTime(r.ts)}</td>
                                <td className="py-1.5 pr-2 whitespace-nowrap">
                                  <span className="uppercase font-semibold">{r.layer}</span>
                                  <span className="text-[var(--text-muted)]"> · {r.leg === 'cold' ? '冷连' : r.leg === 'warm' ? '热复用' : '汇总'}</span>
                                </td>
                                <td className="py-1.5 pr-2 whitespace-nowrap">
                                  <span className={`px-1.5 py-0.5 rounded ${r.ok ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' : 'bg-rose-500/15 text-rose-700 dark:text-rose-300'}`}>
                                    {r.ok ? '成功' : '失败'}{r.statusCode ? ` ${r.statusCode}` : ''}
                                  </span>
                                </td>
                                <td className="py-1.5 pr-2 text-right">{fmtMs(r.tlsMs)}</td>
                                <td className="py-1.5 pr-2 text-right">{fmtMs(r.httpTtfbMs ?? r.serverTtfbMs)}</td>
                                <td className="py-1.5 pr-2 text-right">{r.layer === 'l3' ? fmtMs(r.firstVisibleMs ?? r.ttftMs) : '—'}</td>
                                <td className="py-1.5 pr-2 text-right">{fmtMs(r.totalMs)}</td>
                                <td className={`py-1.5 pr-2 text-right ${d.cls}`}>{d.text}</td>
                                <td className="py-1.5 font-sans text-[var(--text-secondary)] max-w-[260px] truncate" title={r.error || r.stageReached || ''}>
                                  <span className="font-mono text-[10px] mr-1.5">{r.triggerSource === 'manual' ? '手动' : '自动'}</span>
                                  {r.leg === 'warm' && (
                                    <span className={`text-[10px] mr-1.5 ${r.reusedSocket ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}`}>
                                      {r.reusedSocket ? '已复用' : '未复用'}
                                    </span>
                                  )}
                                  {r.error ? <span className="text-rose-600 dark:text-rose-400">{r.error}</span> : (r.stageReached || '')}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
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
          <span className="text-sm font-semibold">分层异常告警与自动恢复记录（SQLite 持久化）</span>
          <span className="text-xs text-[var(--text-muted)]">最近 {status?.alerts?.length || 0} 条</span>
        </div>
        <div className="tonal-block p-3 max-h-56 overflow-y-auto space-y-1.5 text-xs">
          {!status?.alerts?.length ? (
            <div className="text-[var(--text-muted)] text-center py-4">暂无触发告警记录</div>
          ) : status.alerts.map((a) => (
            <div key={a.id} className="flex flex-wrap items-center justify-between gap-2 py-1 border-b border-[var(--border)]/50 last:border-none">
              <div className="flex items-center gap-2 min-w-0">
                <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${a.kind === 'resolved' ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' : levelBadge(a.level)}`}>
                  {a.kind === 'resolved' ? '已恢复' : a.code}
                </span>
                {a.layer && <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[var(--surface-hover)] uppercase">{a.layer}</span>}
                <span className="font-medium">{a.targetName}</span>
                <span className="text-[var(--text-secondary)] truncate">{a.summary}</span>
              </div>
              <span className="font-mono text-[11px] text-[var(--text-muted)] shrink-0">{fmtFullTime(a.ts)}</span>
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
                  <option value="proxy_mixed">显式本地代理隧道 (:17890)</option>
                  <option value="direct">系统路由直连 (direct，开启透明代理时仍可能被接管)</option>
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
                  <input type="number" className="md-input font-mono" value={editing.target.l1.interval_sec} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l1: { ...editing.target.l1, interval_sec: Number(e.target.value) || 120 } } })} />
                  <input type="number" className="md-input font-mono" value={editing.target.l2.interval_sec} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l2: { ...editing.target.l2, interval_sec: Number(e.target.value) || 180 } } })} />
                  <input type="number" className="md-input font-mono" value={editing.target.l3.interval_sec} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l3: { ...editing.target.l3, interval_sec: Number(e.target.value) || 1800 } } })} />
                </div>
              </label>
              <label className="space-y-1">
                <span className="text-[var(--text-secondary)]">告警阈值：TLS 警告 / 热可见首字警告 (ms)</span>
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
                启用 L3 模型检测
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={editing.target.l3.cold_warm} onChange={(e) => setEditing({ ...editing, target: { ...editing.target, l3: { ...editing.target.l3, cold_warm: e.target.checked } } })} />
                L3 冷/热复用对比
              </label>
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border)]">
              <button type="button" onClick={() => setEditing(null)} className="md-btn-ghost !text-xs">取消</button>
              <button type="button" disabled={saving || hasRunningJob && false} onClick={handleSaveTarget} className="md-btn-primary !text-xs">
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
