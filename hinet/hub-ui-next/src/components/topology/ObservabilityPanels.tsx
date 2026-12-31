import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Clock,
  Loader2,
  RefreshCw,
  Server,
  ShieldCheck,
  XCircle,
  Zap,
} from 'lucide-react';
import type {
  MonitorEventItem,
  MonitorNodeSummary,
  RoutingVerifyCheck,
  TopologyNode,
} from '../../types/hinet';
import { hinetApi } from '../../lib/api';
import {
  NODE_STATUS_META,
  formatMs,
  formatRatePercent,
  formatTimestampDateTime,
} from '../../lib/topology';

type PanelTab = 'nodes' | 'verify' | 'events';

interface ObservabilityPanelsProps {
  onSelectNode: (node: TopologyNode) => void;
  onToast: (type: 'ok' | 'err' | 'info' | 'warn', title: string, detail?: string) => void;
  refreshToken?: number;
}

const EVENT_KIND_LABEL: Record<string, string> = {
  probe_fail: '探测失败',
  probe_recover: '探测恢复',
  exit_ip_change: 'IP 变更',
  mode_switch: '模式切换',
  proxy_switch: '节点切换',
  config_apply: '配置应用',
  global_lock_rollback: '锁定回滚',
};

export function ObservabilityPanels({
  onSelectNode,
  onToast,
  refreshToken = 0,
}: ObservabilityPanelsProps) {
  const [tab, setTab] = useState<PanelTab>('nodes');
  const [nodes, setNodes] = useState<MonitorNodeSummary[]>([]);
  const [checks, setChecks] = useState<RoutingVerifyCheck[]>([]);
  const [events, setEvents] = useState<MonitorEventItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [probingNodes, setProbingNodes] = useState(false);
  const [verifying, setVerifying] = useState(false);

  const fetchTabData = useCallback(async (targetTab: PanelTab) => {
    setLoading(true);
    try {
      if (targetTab === 'nodes') {
        const res = await hinetApi.getMonitorNodes('24h');
        setNodes(res.nodes || []);
      } else if (targetTab === 'verify') {
        const res = await hinetApi.getRoutingVerify();
        setChecks(res.checks || []);
      } else {
        const res = await hinetApi.getMonitorEvents({ window: '7d', limit: 60 });
        setEvents(res.items || []);
      }
    } catch {
      // 静默保底空态
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchTabData(tab);
  }, [tab, refreshToken, fetchTabData]);

  const handleProbeAllNodes = async () => {
    setProbingNodes(true);
    try {
      await hinetApi.triggerMonitorProbe({ allNodes: true, layer: 'all', includeWarm: true });
      onToast('ok', '已完成全部节点独立实测');
      await fetchTabData('nodes');
    } catch (e) {
      onToast('err', '全节点探测失败', e instanceof Error ? e.message : String(e));
    } finally {
      setProbingNodes(false);
    }
  };

  const handleRunVerify = async () => {
    setVerifying(true);
    try {
      const res = await hinetApi.runRoutingVerify({ liveTrace: false });
      setChecks(res.checks || []);
      const failed = (res.checks || []).filter((c) => c.status === 'fail').length;
      onToast(failed > 0 ? 'warn' : 'ok', failed > 0 ? `分流校验发现 ${failed} 项异常` : '分流校验通过');
    } catch (e) {
      onToast('err', '分流校验失败', e instanceof Error ? e.message : String(e));
    } finally {
      setVerifying(false);
    }
  };

  return (
    <section className="tonal-card !rounded-[24px] p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex items-center rounded-full bg-[var(--surface-2)] p-0.5 gap-0.5">
          {(
            [
              { id: 'nodes', label: '节点排行', icon: Server },
              { id: 'verify', label: '分流校验', icon: ShieldCheck },
              { id: 'events', label: '事件记录', icon: Clock },
            ] as const
          ).map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium cursor-pointer transition-colors ${
                  active
                    ? 'bg-[var(--surface-1)] text-[var(--text-primary)] font-semibold shadow-2xs'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2">
          {tab === 'nodes' && (
            <button
              type="button"
              disabled={probingNodes}
              onClick={() => void handleProbeAllNodes()}
              className="md-btn-tonal !py-1.5"
            >
              {probingNodes ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
              实测全部
            </button>
          )}
          {tab === 'verify' && (
            <button
              type="button"
              disabled={verifying}
              onClick={() => void handleRunVerify()}
              className="md-btn-tonal !py-1.5"
            >
              {verifying ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
              立即校验
            </button>
          )}
          <button
            type="button"
            disabled={loading}
            onClick={() => void fetchTabData(tab)}
            className="md-btn-ghost !p-2"
            aria-label="刷新观测面板"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Tab 1: 极简节点排行 */}
      {tab === 'nodes' && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs tabular">
            <thead className="text-[11px] text-[var(--text-muted)] border-b md-divider">
              <tr>
                <th className="px-3 py-2 font-medium">节点</th>
                <th className="px-3 py-2 font-medium">当前状态</th>
                <th className="px-3 py-2 font-medium">近 5m 可用率</th>
                <th className="px-3 py-2 font-medium">HTTPS P50 (5m)</th>
                <th className="px-3 py-2 font-medium">P90 (5m)</th>
                <th className="px-3 py-2 font-medium text-right">趋势</th>
              </tr>
            </thead>
            <tbody className="divide-y md-divider">
              {nodes.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-[var(--text-muted)]">
                    暂无独立节点探测数据，点击「实测全部」开始采集。
                  </td>
                </tr>
              ) : (
                nodes.map((n) => {
                  const stMeta = NODE_STATUS_META[n.stale ? 'unknown' : n.status] || NODE_STATUS_META.unknown;
                  const hasRecent = (n.recentHttpSampleCount ?? 0) > 0;
                  const currentRate = hasRecent ? n.recentHttpSuccessRate : n.httpSuccessRate;
                  const p50Val = hasRecent ? n.recentHttpTotalP50Ms : n.httpTotalP50Ms;
                  const p90Val = hasRecent ? n.recentHttpTotalP90Ms : n.httpTotalP90Ms;
                  const failStreak = n.recentConsecutiveFailures ?? n.consecutiveFailures ?? 0;
                  const rateClass = currentRate != null && currentRate < 0.8
                    ? 'text-rose-600 dark:text-rose-400'
                    : (currentRate != null && currentRate < 0.99 ? 'text-amber-600 dark:text-amber-400' : 'text-[var(--text-primary)]');
                  return (
                    <tr
                      key={n.nodeName}
                      onClick={() =>
                        onSelectNode({
                          id: n.nodeName,
                          label: n.nodeName,
                          subtitle: n.exitIp ? `出口 ${n.exitIp}${n.exitLoc ? ` (${n.exitLoc})` : ''}` : undefined,
                          layer: 3,
                          kind: 'node',
                          active: true,
                          optional: true,
                          status: n.stale ? 'unknown' : n.status,
                          metricsSource: n.sampleCount > 0 ? 'node' : 'none',
                        })
                      }
                      className="hover:bg-[var(--surface-2)]/60 cursor-pointer transition-colors"
                    >
                      <td className="px-3 py-3 font-semibold text-[var(--text-primary)] whitespace-nowrap">
                        {n.nodeName}
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <span className={`inline-flex items-center gap-1.5 ${n.status === 'down' ? 'text-rose-600 dark:text-rose-400 font-medium' : 'text-[var(--text-secondary)]'}`}>
                          <span className={`h-1.5 w-1.5 rounded-full ${stMeta.dot}`} />
                          {n.stale ? '过期' : n.sampleCount === 0 ? '待测' : stMeta.label}
                          {failStreak >= 3 && !n.stale ? ` · 连败 ${failStreak}` : ''}
                        </span>
                      </td>
                      <td className={`px-3 py-3 font-mono whitespace-nowrap ${rateClass}`}>
                        {currentRate != null ? formatRatePercent(currentRate) : '—'}
                      </td>
                      <td className="px-3 py-3 font-mono whitespace-nowrap">
                        {formatMs(p50Val)}
                      </td>
                      <td className="px-3 py-3 font-mono whitespace-nowrap text-[var(--text-secondary)]">
                        {formatMs(p90Val)}
                      </td>
                      <td className="px-3 py-3 text-right text-[var(--text-muted)]">
                        <ChevronRight className="h-3.5 w-3.5 inline" />
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Tab 2: 分流校验 */}
      {tab === 'verify' && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] text-[var(--text-muted)] border-b md-divider">
              <tr>
                <th className="px-3 py-2 font-medium">目标</th>
                <th className="px-3 py-2 font-medium">预期</th>
                <th className="px-3 py-2 font-medium">实际</th>
                <th className="px-3 py-2 font-medium">命中规则</th>
                <th className="px-3 py-2 font-medium">结果</th>
              </tr>
            </thead>
            <tbody className="divide-y md-divider">
              {checks.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-[var(--text-muted)]">
                    点击「立即校验」检查办公、国内与海外流量是否按预期分流。
                  </td>
                </tr>
              ) : (
                checks.map((c, idx) => (
                  <tr key={`${c.target}-${idx}`} className="hover:bg-[var(--surface-2)]/50">
                    <td className="px-3 py-2.5 font-mono text-[var(--text-primary)] whitespace-nowrap">
                      {c.label || c.target}
                    </td>
                    <td className="px-3 py-2.5 text-[var(--text-secondary)] whitespace-nowrap">{c.expectedOutbound}</td>
                    <td className="px-3 py-2.5 font-medium text-[var(--text-primary)] whitespace-nowrap">{c.actualOutbound}</td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-[var(--text-muted)] max-w-[240px] truncate" title={c.reason || c.matchedRule}>
                      {c.matchedRule || c.reason || '—'}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      {c.status === 'pass' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                          <CheckCircle2 className="h-3.5 w-3.5" />通过
                        </span>
                      ) : c.status === 'fail' ? (
                        <span className="inline-flex items-center gap-1 text-rose-500 font-medium">
                          <XCircle className="h-3.5 w-3.5" />异常
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400 font-medium">
                          <AlertTriangle className="h-3.5 w-3.5" />{c.status === 'warn' ? '告警' : '未知'}
                        </span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Tab 3: 事件记录 */}
      {tab === 'events' && (
        <div className="max-h-64 overflow-y-auto divide-y md-divider">
          {events.length === 0 ? (
            <div className="py-8 text-center text-xs text-[var(--text-muted)]">
              暂无变更或故障事件记录。
            </div>
          ) : (
            events.map((evt) => {
              const sev = evt.severity || 'info';
              const dot =
                sev === 'error' ? 'bg-rose-500' : sev === 'warn' || sev === 'warning' ? 'bg-amber-500' : sev === 'ok' ? 'bg-emerald-500' : 'bg-slate-400';
              return (
                <div key={evt.id} className="py-2.5 px-2 flex items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className={`h-1.5 w-1.5 rounded-full shrink-0 ${dot}`} />
                    <span className="text-[11px] text-[var(--text-muted)] shrink-0">
                      {EVENT_KIND_LABEL[evt.kind] || evt.kind}
                    </span>
                    <span className="font-medium text-[var(--text-primary)] truncate">
                      {evt.title}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-[var(--text-muted)] tabular shrink-0">
                    {formatTimestampDateTime(evt.ts)}
                  </span>
                </div>
              );
            })
          )}
        </div>
      )}
    </section>
  );
}
