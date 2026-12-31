import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Loader2,
  RefreshCw,
  X,
  XCircle,
  Zap,
} from 'lucide-react';
import type {
  MonitorConnMode,
  MonitorLayer,
  MonitorSampleItem,
  MonitorSampleStatus,
  MonitorSeriesPoint,
  MonitorStatsResponse,
  MonitorWindow,
  TopologyNode,
} from '../../types/hinet';
import { hinetApi } from '../../lib/api';
import {
  ERROR_CLASS_LABELS,
  NODE_STATUS_META,
  PERCENTILE_SOURCE_LABELS,
  describeAmplificationRatio,
  formatBytesCompact,
  formatDurationSec,
  formatMs,
  formatRatePercent,
  formatRatio,
  formatTimestampDateTime,
  formatTimestampShort,
} from '../../lib/topology';

interface NodeHistoryDrawerProps {
  open: boolean;
  node: TopologyNode | null;
  onClose: () => void;
  onToast: (type: 'ok' | 'err' | 'info' | 'warn', title: string, detail?: string) => void;
}

const WINDOW_OPTIONS: Array<{ value: MonitorWindow; label: string }> = [
  { value: '1h', label: '1h' },
  { value: '6h', label: '6h' },
  { value: '24h', label: '24h' },
  { value: '7d', label: '7d' },
  { value: '30d', label: '30d' },
];

type ChartMetricKey = 'p50Ms' | 'p55Ms' | 'p90Ms' | 'p95Ms' | 'range' | 'jitterMs' | 'amplificationRatio' | 'failRate';

const CHART_PRIMARY: Array<{ key: ChartMetricKey; label: string; unit: 'ms' | 'ratio' | 'pct'; color: string }> = [
  { key: 'p50Ms', label: 'P50', unit: 'ms', color: 'var(--primary)' },
  { key: 'p90Ms', label: 'P90', unit: 'ms', color: '#f59e0b' },
  { key: 'failRate', label: '失败率', unit: 'pct', color: '#f43f5e' },
  { key: 'amplificationRatio', label: '放大比', unit: 'ratio', color: '#8b5cf6' },
];

const CHART_MORE: Array<{ key: ChartMetricKey; label: string; unit: 'ms' | 'ratio' | 'pct'; color: string }> = [
  { key: 'p55Ms', label: 'P55', unit: 'ms', color: '#6366f1' },
  { key: 'p95Ms', label: 'P95', unit: 'ms', color: '#f97316' },
  { key: 'range', label: '最小–最大', unit: 'ms', color: 'var(--primary)' },
  { key: 'jitterMs', label: '延迟波动', unit: 'ms', color: '#0ea5e9' },
];

const ALL_CHART_METRICS = [...CHART_PRIMARY, ...CHART_MORE];

function TrendChart({ series, metric }: { series: MonitorSeriesPoint[]; metric: ChartMetricKey }) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const meta = ALL_CHART_METRICS.find((m) => m.key === metric) || CHART_PRIMARY[0];

  const validPoints = useMemo(() => {
    return series
      .map((pt, idx) => {
        if (metric === 'range') {
          const val = pt.p50Ms ?? pt.maxMs ?? pt.minMs;
          return val != null ? { pt, idx, val, min: pt.minMs ?? val, max: pt.maxMs ?? val } : null;
        }
        const raw = pt[metric];
        return raw != null && Number.isFinite(raw) ? { pt, idx, val: raw, min: raw, max: raw } : null;
      })
      .filter(Boolean) as Array<{ pt: MonitorSeriesPoint; idx: number; val: number; min: number; max: number }>;
  }, [series, metric]);

  if (validPoints.length === 0) {
    return (
      <div className="tonal-block h-40 flex items-center justify-center text-xs text-[var(--text-muted)]">
        当前时间窗暂无趋势数据
      </div>
    );
  }

  const w = 640;
  const h = 168;
  const padL = 44;
  const padR = 14;
  const padT = 14;
  const padB = 26;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const minRaw = Math.min(...validPoints.map((v) => v.min));
  const maxRaw = Math.max(...validPoints.map((v) => v.max));
  const span = Math.max(meta.unit === 'pct' ? 0.05 : 1, maxRaw - minRaw);
  const yMin = Math.max(0, minRaw - span * 0.1);
  const yMax = maxRaw + span * 0.12;

  const xOf = (i: number) => (validPoints.length === 1 ? padL + plotW / 2 : padL + (i / (validPoints.length - 1)) * plotW);
  const yOf = (val: number) => padT + plotH - ((val - yMin) / Math.max(0.001, yMax - yMin)) * plotH;
  const formatY = (val: number) =>
    meta.unit === 'pct' ? `${(val <= 1 ? val * 100 : val).toFixed(0)}%` : meta.unit === 'ratio' ? `${val.toFixed(1)}×` : `${val.toFixed(0)}ms`;

  const linePath = validPoints.map((v, i) => `${i === 0 ? 'M' : 'L'} ${xOf(i).toFixed(1)},${yOf(v.val).toFixed(1)}`).join(' ');
  const areaPath =
    metric === 'range'
      ? [
          ...validPoints.map((v, i) => `${i === 0 ? 'M' : 'L'} ${xOf(i).toFixed(1)},${yOf(v.max).toFixed(1)}`),
          ...[...validPoints].reverse().map((v, ri) => `L ${xOf(validPoints.length - 1 - ri).toFixed(1)},${yOf(v.min).toFixed(1)}`),
          'Z',
        ].join(' ')
      : `${linePath} L ${xOf(validPoints.length - 1).toFixed(1)},${(padT + plotH).toFixed(1)} L ${xOf(0).toFixed(1)},${(padT + plotH).toFixed(1)} Z`;

  const hoverPoint = hoverIdx != null && validPoints[hoverIdx] ? validPoints[hoverIdx] : null;

  return (
    <div className="tonal-block p-3.5 space-y-1.5">
      <div className="flex items-center justify-between text-[11px] min-h-[18px]">
        <span className="font-medium text-[var(--text-secondary)]">{meta.label} 趋势</span>
        {hoverPoint ? (
          <span className="font-mono text-[var(--text-primary)] tabular">
            {formatTimestampDateTime(hoverPoint.pt.ts)} · {formatY(hoverPoint.val)}
          </span>
        ) : (
          <span className="text-[var(--text-muted)]">悬停查看数值</span>
        )}
      </div>

      <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-[168px] overflow-visible">
        {[0, 0.5, 1].map((frac) => {
          const val = yMin + (yMax - yMin) * frac;
          const y = yOf(val);
          return (
            <g key={frac}>
              <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="var(--outline-subtle)" strokeWidth={1} strokeDasharray={frac === 0 ? undefined : '4 4'} />
              <text x={padL - 6} y={y + 3.5} textAnchor="end" fontSize={10} fill="var(--text-muted)">
                {formatY(val)}
              </text>
            </g>
          );
        })}
        <path d={areaPath} fill={meta.color} fillOpacity={0.12} />
        <path d={linePath} fill="none" stroke={meta.color} strokeWidth={2.2} strokeLinecap="round" strokeLinejoin="round" />
        {validPoints.map((v, i) => (
          <g key={`${v.pt.ts}-${i}`}>
            <circle cx={xOf(i)} cy={yOf(v.val)} r={hoverIdx === i ? 4.5 : validPoints.length <= 24 ? 2.2 : 0} fill={meta.color} stroke="var(--surface-1)" strokeWidth={1.5} />
            <rect
              x={xOf(i) - plotW / Math.max(2, validPoints.length) / 2}
              y={padT}
              width={Math.max(8, plotW / Math.max(1, validPoints.length))}
              height={plotH}
              fill="transparent"
              onMouseEnter={() => setHoverIdx(i)}
              onMouseLeave={() => setHoverIdx(null)}
            />
          </g>
        ))}
        <text x={padL} y={h - 6} fontSize={10} fill="var(--text-muted)">{formatTimestampDateTime(validPoints[0].pt.ts)}</text>
        <text x={w - padR} y={h - 6} textAnchor="end" fontSize={10} fill="var(--text-muted)">{formatTimestampDateTime(validPoints[validPoints.length - 1].pt.ts)}</text>
      </svg>
    </div>
  );
}

export function NodeHistoryDrawer({ open, node, onClose, onToast }: NodeHistoryDrawerProps) {
  const [windowVal, setWindowVal] = useState<MonitorWindow>('24h');
  const [layer, setLayer] = useState<MonitorLayer>('http');
  const [connMode, setConnMode] = useState<MonitorConnMode>('all');
  const [statusFilter, setStatusFilter] = useState<MonitorSampleStatus>('all');
  const [chartMetric, setChartMetric] = useState<ChartMetricKey>('p50Ms');
  const [moreStatsOpen, setMoreStatsOpen] = useState(false);

  const [loading, setLoading] = useState(false);
  const [probing, setProbing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statsData, setStatsData] = useState<MonitorStatsResponse | null>(null);
  const [samples, setSamples] = useState<MonitorSampleItem[]>([]);
  const [totalSamples, setTotalSamples] = useState(0);
  const [offset, setOffset] = useState(0);

  const isConcreteProxyNode = node?.kind === 'node' || node?.kind === 'group';
  const queryNodeName = isConcreteProxyNode && !node?.probeTargetId ? node?.label : undefined;
  const queryTargetId = queryNodeName ? undefined : (node?.probeTargetId || node?.id || undefined);

  const loadData = useCallback(
    async (opts?: { resetOffset?: boolean; nextOffset?: number }) => {
      if (!open || (!queryTargetId && !queryNodeName)) return;
      const curOffset = opts?.resetOffset ? 0 : (opts?.nextOffset ?? offset);
      setLoading(true);
      setErrorMsg(null);
      try {
        const [stRes, smRes] = await Promise.all([
          hinetApi.getMonitorStats({
            targetId: queryTargetId,
            nodeName: queryNodeName,
            window: windowVal,
            layer,
            connMode,
          }),
          hinetApi.getMonitorSamples({
            targetId: queryTargetId,
            nodeName: queryNodeName,
            window: windowVal,
            layer,
            status: statusFilter,
            limit: 30,
            offset: curOffset,
          }),
        ]);
        setStatsData(stRes);
        setSamples(smRes.items || []);
        setTotalSamples(smRes.total ?? (smRes.items?.length || 0));
        setOffset(curOffset);
      } catch (e) {
        setErrorMsg(e instanceof Error ? e.message : String(e));
        setStatsData(null);
        setSamples([]);
        setTotalSamples(0);
      } finally {
        setLoading(false);
      }
    },
    [open, queryTargetId, queryNodeName, windowVal, layer, connMode, statusFilter, offset]
  );

  useEffect(() => {
    if (open && (queryTargetId || queryNodeName)) {
      void loadData({ resetOffset: true });
    }
  }, [open, queryTargetId, queryNodeName, windowVal, layer, connMode, statusFilter]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  const handleProbeNow = async () => {
    if (!node) return;
    setProbing(true);
    try {
      await hinetApi.triggerMonitorProbe({
        targetId: node.probeTargetId || undefined,
        nodeName: isConcreteProxyNode ? node.label : undefined,
        layer: 'all',
        includeWarm: true,
      });
      onToast('ok', `已完成「${node.label}」实测`);
      await loadData({ resetOffset: true });
    } catch (e) {
      onToast('err', '实测失败', e instanceof Error ? e.message : String(e));
    } finally {
      setProbing(false);
    }
  };

  if (!open || !node) return null;

  const statusMeta = NODE_STATUS_META[node.status] || NODE_STATUS_META.unknown;
  const stats = statsData?.stats;
  const stability = statsData?.stability;
  const comparison = statsData?.comparison;
  const recent = statsData?.recent;
  const recentRate = recent?.httpSuccessRate ?? stability?.availabilityRate ?? stats?.successRate;
  const recentBad = recent?.status === 'down' || recent?.status === 'degraded';
  const failStreak = recent?.consecutiveFailures ?? stability?.consecutiveFailures ?? 0;
  const tcpLabel = comparison?.tcpRttSource === 'local_proxy_ack' ? '本地代理 ACK' : '本机 TCP 握手';
  const phases = statsData?.phaseBreakdown;
  const ampDesc = describeAmplificationRatio(stats?.amplificationRatio);
  const percentileLabel = statsData?.percentileSource
    ? PERCENTILE_SOURCE_LABELS[statsData.percentileSource] || statsData.percentileSource
    : null;

  const phaseItems = phases
    ? [
        { key: 'dnsMs', label: 'DNS', color: 'bg-sky-500', data: phases.dnsMs },
        { key: 'tcpMs', label: 'TCP', color: 'bg-emerald-500', data: phases.tcpMs },
        { key: 'tlsMs', label: 'TLS', color: 'bg-violet-500', data: phases.tlsMs },
        { key: 'ttfbMs', label: 'TTFB', color: 'bg-amber-500', data: phases.ttfbMs },
        { key: 'totalMs', label: '总耗时', color: 'bg-[var(--primary)]', data: phases.totalMs },
      ]
    : [];

  const maxPhaseRef = Math.max(1, ...(phaseItems.map((p) => Math.max(p.data?.p50 || 0, p.data?.p90 || 0))));
  const variationVal = stats?.latencyVariationMs ?? stats?.jitterMs;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/40 backdrop-blur-xs p-0 sm:p-3"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={`${node.label} 历史数据与稳定性详情`}
    >
      <div
        style={{ boxShadow: 'var(--shadow-float)' }}
        className="h-full w-full max-w-2xl bg-[var(--surface-1)] sm:rounded-[24px] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* 精简头部 */}
        <div className="border-b md-divider px-6 py-4 flex items-center justify-between gap-3">
          <div className="min-w-0 space-y-0.5">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-[var(--primary)] shrink-0" />
              <h2 className="text-base font-semibold text-[var(--text-primary)] truncate">{node.label}</h2>
              <span className={`h-2 w-2 rounded-full shrink-0 ${statusMeta.dot}`} title={statusMeta.label} />
              {percentileLabel && (
                <span className="rounded-full bg-[var(--surface-2)] px-2 py-0.5 text-[10px] text-[var(--text-muted)] shrink-0">
                  {percentileLabel}
                </span>
              )}
            </div>
            <div className="text-xs text-[var(--text-muted)] truncate">
              {queryNodeName ? `节点: ${queryNodeName}` : queryTargetId ? `目标: ${queryTargetId}` : node.subtitle || '历史稳定性详情'}
              {stats?.sampleCount != null ? ` · ${stats.sampleCount} 条样本` : ''}
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            <button type="button" disabled={probing} onClick={() => void handleProbeNow()} className="md-btn-primary !py-1.5 !px-3">
              {probing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
              实测
            </button>
            <button type="button" disabled={loading} onClick={() => void loadData()} className="md-btn-ghost !p-2" aria-label="刷新统计">
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
            <button type="button" onClick={onClose} className="md-btn-ghost !p-1.5" aria-label="关闭详情抽屉">
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {/* 时间窗 & 精简分层筛选 */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex items-center rounded-full bg-[var(--surface-2)] p-0.5">
              {WINDOW_OPTIONS.map((w) => (
                <button
                  key={w.value}
                  type="button"
                  onClick={() => setWindowVal(w.value)}
                  className={`rounded-full px-3 py-1 text-xs font-medium cursor-pointer transition-colors ${
                    windowVal === w.value
                      ? 'bg-[var(--surface-1)] text-[var(--text-primary)] font-semibold shadow-2xs'
                      : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {w.label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-1.5">
              <select
                aria-label="探测层次"
                value={layer}
                onChange={(e) => setLayer(e.target.value as MonitorLayer)}
                className="md-input !py-1 !text-[11px]"
              >
                <option value="http">真实 HTTPS</option>
                <option value="tcp">VPS TCP</option>
                <option value="local_proxy">本地代理 ACK</option>
                <option value="all">全部层次</option>
              </select>
              {layer === 'http' && (
                <select
                  aria-label="连接复用"
                  value={connMode}
                  onChange={(e) => setConnMode(e.target.value as MonitorConnMode)}
                  className="md-input !py-1 !text-[11px]"
                >
                  <option value="all">全部连接</option>
                  <option value="cold">冷连接</option>
                  <option value="warm">热连接</option>
                </select>
              )}
            </div>
          </div>

          {errorMsg && (
            <div className="rounded-2xl bg-amber-500/10 p-3 text-xs text-amber-800 dark:text-amber-200 flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>暂未获取到历史数据：{errorMsg}</span>
            </div>
          )}

          {/* 1. 核心 4 大字 KPI（第一眼看懂稳不稳） */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="tonal-block p-3.5 space-y-1">
              <div className="text-[11px] text-[var(--text-muted)]">中位数 (P50)</div>
              <div className="text-xl font-semibold font-mono text-[var(--text-primary)] tabular">
                {formatMs(stats?.p50Ms)}
              </div>
            </div>
            <div className="tonal-block p-3.5 space-y-1">
              <div className="text-[11px] text-[var(--text-muted)]">P90</div>
              <div className="text-xl font-semibold font-mono text-[var(--text-primary)] tabular">
                {formatMs(stats?.p90Ms)}
              </div>
            </div>
            <div className="tonal-block p-3.5 space-y-1">
              <div className="text-[11px] text-[var(--text-muted)]">近 5 分钟可用率</div>
              <div className={`text-xl font-semibold font-mono tabular ${recentBad ? 'text-rose-600 dark:text-rose-400' : 'text-emerald-600 dark:text-emerald-400'}`}>
                {formatRatePercent(recentRate)}
              </div>
              <div className="text-[10px] text-[var(--text-muted)] truncate">
                窗口可用率 {formatRatePercent(stability?.availabilityRate ?? stats?.successRate)}{failStreak > 0 ? ` · 连败 ${failStreak} 次` : ''}
              </div>
            </div>
            <div className="tonal-block p-3.5 space-y-1">
              <div className="text-[11px] text-[var(--text-muted)]" title="本机发起节点端口 TCP 握手耗时；TUN 接管下可能被本机路由拦截，只作端口可达参考，不代表真实代理隧道 RTT">{tcpLabel}</div>
              <div className="text-xl font-semibold font-mono text-[var(--text-primary)] tabular">
                {formatMs(comparison?.tcpRttP50Ms)}
              </div>
            </div>
          </div>

          {/* 2. 趋势折线图（核心 4 指标按钮 + 下拉扩展） */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1">
                {CHART_PRIMARY.map((m) => (
                  <button
                    key={m.key}
                    type="button"
                    onClick={() => setChartMetric(m.key)}
                    className={
                      chartMetric === m.key
                        ? 'tonal-pill-active !py-1 !px-2.5 !text-[11px]'
                        : 'tonal-pill !py-1 !px-2.5 !text-[11px]'
                    }
                  >
                    {m.label}
                  </button>
                ))}
              </div>
              <select
                aria-label="更多趋势指标"
                value={CHART_MORE.some((m) => m.key === chartMetric) ? chartMetric : ''}
                onChange={(e) => {
                  if (e.target.value) setChartMetric(e.target.value as ChartMetricKey);
                }}
                className="md-input !py-1 !text-[11px]"
              >
                <option value="">更多指标...</option>
                {CHART_MORE.map((m) => (
                  <option key={m.key} value={m.key}>{m.label}</option>
                ))}
              </select>
            </div>
            <TrendChart series={statsData?.series || []} metric={chartMetric} />
          </div>

          {/* 3. 精简分阶段耗时 + 冷热对比 */}
          <div className="grid sm:grid-cols-12 gap-3">
            <div className="sm:col-span-7 tonal-block p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[var(--text-primary)]">分阶段耗时 (P50)</span>
                <span className="text-[10px] text-[var(--text-muted)]">TTFB 含前三阶段</span>
              </div>
              <div className="space-y-2">
                {phaseItems.map((p) => {
                  const p50 = p.data?.p50;
                  const p90 = p.data?.p90;
                  const w50 = p50 != null ? Math.min(100, Math.max(2, (p50 / maxPhaseRef) * 100)) : 0;
                  const w90 = p90 != null ? Math.min(100, Math.max(w50, (p90 / maxPhaseRef) * 100)) : 0;
                  return (
                    <div key={p.key} className="flex items-center gap-2 text-[11px] tabular">
                      <span className="w-10 text-[var(--text-secondary)] shrink-0">{p.label}</span>
                      <div className="relative flex-1 h-1.5 rounded-full bg-[var(--surface-1)] overflow-hidden">
                        {p90 != null && <div className={`absolute inset-y-0 left-0 rounded-full ${p.color} opacity-25`} style={{ width: `${w90}%` }} />}
                        {p50 != null && <div className={`absolute inset-y-0 left-0 rounded-full ${p.color}`} style={{ width: `${w50}%` }} />}
                      </div>
                      <span className="w-14 text-right font-mono text-[var(--text-primary)] shrink-0">{formatMs(p50)}</span>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="sm:col-span-5 tonal-block p-4 space-y-2 text-xs tabular">
              <div className="font-semibold text-[var(--text-primary)]">冷 / 热连接对比</div>
              <div className="flex justify-between">
                <span className="text-[var(--text-muted)]">冷连接</span>
                <span className="font-mono">{formatMs(comparison?.coldTotalP50Ms)}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[var(--text-muted)]">热连接复用</span>
                <span className="font-mono">{formatMs(comparison?.warmTotalP50Ms)}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[var(--text-muted)]">复用节省</span>
                <span className="font-mono text-emerald-600 dark:text-emerald-400">{formatMs(comparison?.reuseGainMs)}</span>
              </div>
              {comparison?.localProxyAckP50Ms != null && (
                <div className="flex justify-between pt-1 border-t md-divider text-[11px]">
                  <span className="text-[var(--text-muted)]">本地代理 ACK</span>
                  <span className="font-mono text-[var(--text-muted)]">{formatMs(comparison.localProxyAckP50Ms)}</span>
                </div>
              )}
            </div>
          </div>

          {/* 4. 渐进式披露：更多统计指标（P55 / 中断 / 放大比…）默认折叠 */}
          <div className="md-disclosure">
            <button
              type="button"
              aria-expanded={moreStatsOpen}
              onClick={() => setMoreStatsOpen((v) => !v)}
              className="w-full px-4 py-3 flex items-center justify-between text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--surface-hover)] transition-colors cursor-pointer"
            >
              <span className="flex items-center gap-1.5">
                {moreStatsOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                更多统计指标（P55 / 中断 / 放大比…）
              </span>
              <span className="text-[11px] font-mono text-[var(--text-muted)] tabular">
                P55 {formatMs(stats?.p55Ms)} · 放大比 {formatRatio(stats?.amplificationRatio)}
              </span>
            </button>

            {moreStatsOpen && (
              <div className="px-4 pb-4 pt-1 space-y-3">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs tabular">
                  {[
                    { label: '最小值', value: formatMs(stats?.minMs) },
                    { label: 'P55', value: formatMs(stats?.p55Ms) },
                    { label: 'P95', value: formatMs(stats?.p95Ms) },
                    { label: 'P99', value: formatMs(stats?.p99Ms) },
                    { label: '最大值', value: formatMs(stats?.maxMs) },
                    { label: '请求失败率', value: formatRatePercent(stats?.failRate) },
                    { label: '窗口可用率', value: formatRatePercent(stability?.availabilityRate ?? stats?.successRate) },
                    { label: '近 5m 可用率', value: formatRatePercent(recentRate) },
                    { label: '延迟波动', value: formatMs(variationVal) },
                    { label: '多 RTT 放大比', value: formatRatio(stats?.amplificationRatio) },
                    { label: 'Apdex', value: stats?.apdex != null ? stats.apdex.toFixed(2) : '—' },
                    { label: '四分位距 (IQR)', value: formatMs(stats?.iqrMs) },
                    ...(stability
                      ? [
                          { label: '连续失败', value: `${stability.consecutiveFailures ?? 0} 次` },
                          { label: '24h 累计中断', value: formatDurationSec(stability.downtimeSec24h) },
                          { label: '最长单次中断', value: formatDurationSec(stability.maxOutageSec24h) },
                          { label: '7d 故障数', value: stability.outageCount7d != null ? `${stability.outageCount7d} 次` : '—' },
                          { label: '平均恢复 MTTR', value: formatDurationSec(stability.mttrSec) },
                          { label: '慢请求率', value: formatRatePercent(stability.slowRequestRate) },
                          { label: '探测覆盖率', value: formatRatePercent(stability.probeCoverage) },
                          { label: 'P90/P50 比', value: formatRatio(stability.p90ToP50Ratio) },
                          { label: '连接复用率', value: formatRatePercent(stability.connectionReuseRate) },
                          { label: '出口 IP 变更', value: stability.exitIpChangeCount != null ? `${stability.exitIpChangeCount} 次` : '—' },
                        ]
                      : []),
                  ].map((item) => (
                    <div key={item.label} className="rounded-xl bg-[var(--surface-1)] px-2.5 py-2 space-y-0.5">
                      <div className="text-[10px] text-[var(--text-muted)] truncate">{item.label}</div>
                      <div className="font-mono font-semibold text-[var(--text-primary)]">{item.value}</div>
                    </div>
                  ))}
                </div>

                <div className="text-[11px] text-[var(--text-muted)]">
                  <strong>放大比：</strong>{stats?.amplificationNote || ampDesc.text}
                </div>

                {stats?.errorDistribution && Object.keys(stats.errorDistribution).length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    <span className="text-[var(--text-muted)]">失败分布：</span>
                    {Object.entries(stats.errorDistribution).map(([k, count]) => (
                      <span key={k} className="rounded-full bg-rose-500/12 text-rose-700 dark:text-rose-300 px-2 py-0.5 tabular">
                        {ERROR_CLASS_LABELS[k] || k} × {count}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* 5. 最近探测明细 */}
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[var(--text-primary)]">最近探测明细 ({totalSamples})</span>
              <div className="inline-flex items-center gap-0.5 rounded-full bg-[var(--surface-2)] p-0.5 text-[11px]">
                {(['all', 'ok', 'fail'] as const).map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => setStatusFilter(s)}
                    className={`rounded-full px-2.5 py-0.5 cursor-pointer ${
                      statusFilter === s ? 'bg-[var(--surface-1)] text-[var(--text-primary)] font-semibold shadow-2xs' : 'text-[var(--text-muted)]'
                    }`}
                  >
                    {s === 'all' ? '全部' : s === 'ok' ? '成功' : '失败'}
                  </button>
                ))}
              </div>
            </div>

            <div className="tonal-block overflow-x-auto max-h-60">
              <table className="w-full text-left text-[11px] tabular">
                <thead className="sticky top-0 bg-[var(--surface-2)] text-[var(--text-muted)] border-b md-divider">
                  <tr>
                    <th className="px-2.5 py-2 font-medium">时间</th>
                    <th className="px-2.5 py-2 font-medium">类型</th>
                    <th className="px-2.5 py-2 font-medium">结果</th>
                    <th className="px-2.5 py-2 font-medium">总耗时</th>
                    <th className="px-2.5 py-2 font-medium">字节</th>
                    <th className="px-2.5 py-2 font-medium">来源</th>
                  </tr>
                </thead>
                <tbody className="divide-y md-divider">
                  {samples.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-6 text-center text-[var(--text-muted)]">
                        {loading ? '正在加载...' : '暂无明细'}
                      </td>
                    </tr>
                  ) : (
                    samples.map((s) => (
                      <tr key={s.id} className="hover:bg-[var(--surface-hover)]/50">
                        <td className="px-2.5 py-2 font-mono whitespace-nowrap">{formatTimestampShort(s.ts)}</td>
                        <td className="px-2.5 py-2 whitespace-nowrap">
                          {s.layer === 'local_proxy' || s.probeKind === 'local_proxy_ack'
                            ? '本地 ACK'
                            : s.layer === 'tcp'
                              ? 'VPS TCP'
                              : s.reusedSocket ? 'HTTPS 热' : 'HTTPS 冷'}
                        </td>
                        <td className="px-2.5 py-2 whitespace-nowrap">
                          {s.ok ? (
                            <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                              <CheckCircle2 className="h-3 w-3" />{s.httpCode || '正常'}
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-rose-500" title={s.errorMessage || ''}>
                              <XCircle className="h-3 w-3" />{ERROR_CLASS_LABELS[s.errorClass || ''] || s.errorClass || '失败'}
                            </span>
                          )}
                        </td>
                        <td className="px-2.5 py-2 font-mono font-semibold text-[var(--text-primary)]">{formatMs(s.totalMs)}</td>
                        <td className="px-2.5 py-2 font-mono text-[var(--text-muted)]">{formatBytesCompact(s.bytes)}</td>
                        <td className="px-2.5 py-2 text-[var(--text-muted)]">{s.triggerSource === 'manual' ? '手动' : '定时'}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            {totalSamples > 30 && (
              <div className="flex items-center justify-end gap-2 text-xs">
                <button type="button" disabled={offset <= 0 || loading} onClick={() => void loadData({ nextOffset: Math.max(0, offset - 30) })} className="md-btn-tonal !py-1">
                  上一页
                </button>
                <span className="text-[var(--text-muted)] tabular">{Math.floor(offset / 30) + 1} / {Math.ceil(totalSamples / 30)}</span>
                <button type="button" disabled={offset + 30 >= totalSamples || loading} onClick={() => void loadData({ nextOffset: offset + 30 })} className="md-btn-tonal !py-1">
                  下一页
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
