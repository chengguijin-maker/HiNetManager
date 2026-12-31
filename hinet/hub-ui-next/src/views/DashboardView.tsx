import {
  ArrowDown,
  ArrowUp,
  Cpu,
  Home,
  Layers,
  Wand2,
} from 'lucide-react';
import type {
  AdapterInfo,
  HinetConfig,
  HinetSchema,
  LogEntry,
  NavViewId,
  OverviewData,
  RoutingMode,
  RoutingModeProtection,
  RoutingModeTarget,
  TopologyConsistency,
  TopologyDnsPolicy,
  TopologyExceptionItem,
  TopologyNode,
  TopologyResponse,
  TrafficPoint,
  UdpPolicyMode,
} from '../types/hinet';
import { SegmentedControl } from '../components/ui/SegmentedControl';
import { RoutingModeBar } from '../components/topology/RoutingModeBar';
import { TrafficTopologyGraph } from '../components/topology/TrafficTopologyGraph';
import { ObservabilityPanels } from '../components/topology/ObservabilityPanels';
import { formatBytesRate } from '../lib/validators';

interface DashboardViewProps {
  config: HinetConfig;
  schema: HinetSchema | null;
  overview: OverviewData | null;
  adapters: AdapterInfo[];
  degradedSingleNic: boolean;
  trafficHistory: TrafficPoint[];
  latestRate: { up: number; down: number };
  logs: LogEntry[];
  wsStatus: string;
  topology: TopologyResponse;
  topologyView: 'logical' | 'physical';
  topologyIsFallback: boolean;
  topologyLoading: boolean;
  probingAll: boolean;
  routingModeBusy: boolean;
  routingTargets: RoutingModeTarget[];
  routingProtection?: RoutingModeProtection;
  consistency?: TopologyConsistency;
  udpPolicy?: UdpPolicyMode;
  udpSupported?: boolean | null;
  udpReason?: string | null;
  exceptions?: TopologyExceptionItem[];
  dnsPolicy?: TopologyDnsPolicy;
  observabilityRefreshToken?: number;
  onPatchConfig: (updater: (prev: HinetConfig) => HinetConfig) => void;
  onApplyRoutingMode: (mode: RoutingMode, globalProxy?: string, globalStrict?: boolean) => Promise<void>;
  onTopologyViewChange: (view: 'logical' | 'physical') => void;
  onRefreshTopology: () => void;
  onProbeAll: () => void;
  onOpenMonitorConfig: () => void;
  onSelectTopologyNode: (node: TopologyNode) => void;
  onNavigate: (view: NavViewId) => void;
  onOpenWizard: () => void;
  onToast: (type: 'ok' | 'err' | 'info' | 'warn', title: string, detail?: string) => void;
}

function TrafficSparkline({ points }: { points: TrafficPoint[] }) {
  const w = 320;
  const h = 48;
  const data = points.length >= 2 ? points : [{ ts: 0, up: 0, down: 0 }, { ts: 1, up: 0, down: 0 }];
  const maxVal = Math.max(1024, ...data.map((p) => Math.max(p.up, p.down)));

  const buildPath = (key: 'up' | 'down', closeArea: boolean) => {
    const coords = data.map((pt, i) => {
      const x = (i / Math.max(1, data.length - 1)) * w;
      const y = h - 4 - (pt[key] / maxVal) * (h - 10);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    if (!closeArea) return `M ${coords.join(' L ')}`;
    return `M 0,${h} L ${coords.join(' L ')} L ${w},${h} Z`;
  };

  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-[48px] overflow-visible">
      <defs>
        <linearGradient id="gradDown" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="var(--primary)" stopOpacity="0.24" />
          <stop offset="100%" stopColor="var(--primary)" stopOpacity="0.01" />
        </linearGradient>
        <linearGradient id="gradUp" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#10b981" stopOpacity="0.2" />
          <stop offset="100%" stopColor="#10b981" stopOpacity="0.01" />
        </linearGradient>
      </defs>
      <path d={buildPath('down', true)} fill="url(#gradDown)" />
      <path d={buildPath('down', false)} fill="none" stroke="var(--primary)" strokeWidth="1.75" strokeLinecap="round" />
      <path d={buildPath('up', true)} fill="url(#gradUp)" />
      <path d={buildPath('up', false)} fill="none" stroke="#10b981" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

export function DashboardView({
  config,
  schema,
  overview,
  degradedSingleNic,
  trafficHistory,
  latestRate,
  wsStatus,
  topology,
  topologyView,
  topologyIsFallback,
  topologyLoading,
  probingAll,
  routingModeBusy,
  routingTargets,
  routingProtection,
  consistency,
  udpPolicy,
  udpSupported,
  udpReason,
  exceptions,
  dnsPolicy,
  observabilityRefreshToken,
  onPatchConfig,
  onApplyRoutingMode,
  onTopologyViewChange,
  onRefreshTopology,
  onProbeAll,
  onOpenMonitorConfig,
  onSelectTopologyNode,
  onNavigate,
  onOpenWizard,
  onToast,
}: DashboardViewProps) {
  const isConcord = config.engine === 'concord';
  const tunLabel =
    config.takeover_mode === 'tun'
      ? isConcord ? 'TUN · Rust' : `TUN · ${config.tun.stack}`
      : config.takeover_mode === 'system_proxy' ? '系统代理' : '纯端口';

  const dnsSafe = overview?.runtimeDnsSummary?.directNameserverRemoved !== false;
  const policyCount = overview?.runtimeDnsSummary?.policyCount ?? 0;

  const takeoverOptions = (schema?.takeoverModes || [
    { id: 'tun', label: 'TUN 全局', badge: '推荐' },
    { id: 'system_proxy', label: '系统代理', badge: '零 TUN' },
    { id: 'port_only', label: '纯端口', badge: '极简' },
  ]).map((m) => ({
    value: m.id as HinetConfig['takeover_mode'],
    label: m.label,
    badge: m.badge,
    summary: m.summary,
    pros: m.pros,
    cons: m.cons,
  }));

  const profileOptions = (schema?.profileModes || [
    { id: 'company_direct', label: '公司直连默认', badge: '办公' },
    { id: 'cn_anti_gfw', label: '绕过大陆+防投毒', badge: '出海' },
  ]).map((m) => ({
    value: m.id as HinetConfig['profile_mode'],
    label: m.label,
    badge: m.badge,
    summary: m.summary,
    pros: m.pros,
    cons: m.cons,
  }));

  return (
    <div className="space-y-4">
      {/* 极简页头 */}
      <div className="flex items-center justify-between gap-3">
        <h1 className="text-lg font-semibold tracking-tight text-[var(--text-primary)]">
          流量主线与全局概览
        </h1>
        <button type="button" onClick={onOpenWizard} className="md-btn-ghost !text-xs text-[var(--text-secondary)]">
          <Wand2 className="h-3.5 w-3.5 text-[var(--primary)]" />
          初始化向导
        </button>
      </div>

      {/* 1. 单行优雅总控条（直连 / 规则分流 / 全局） */}
      <RoutingModeBar
        currentMode={topology.summary.routingMode || config.routing_mode || 'rule'}
        currentGlobalProxy={topology.summary.globalProxyTarget || config.global_proxy || ''}
        currentGlobalStrict={config.global_strict !== false}
        availableTargets={routingTargets}
        protection={routingProtection}
        consistency={consistency || topology.consistency || topology.summary.consistency}
        udpPolicy={udpPolicy || topology.udpPolicy}
        udpSupported={udpSupported ?? topology.udpSupported}
        udpReason={udpReason ?? topology.udpReason}
        exceptions={exceptions || topology.exceptions}
        dnsPolicy={dnsPolicy || topology.dnsPolicy}
        busy={routingModeBusy}
        onApplyMode={onApplyRoutingMode}
      />

      {/* 2. 主角：干净呼吸的动态流量地图 */}
      <TrafficTopologyGraph
        topology={topology}
        topologyView={topologyView}
        isFallback={topologyIsFallback}
        loading={topologyLoading}
        probing={probingAll}
        onViewChange={onTopologyViewChange}
        onRefresh={onRefreshTopology}
        onProbeAll={onProbeAll}
        onOpenMonitorConfig={onOpenMonitorConfig}
        onSelectNode={onSelectTopologyNode}
      />

      {/* 3. 轻薄合并辅助条：实时速率 + 接管/场景 + 快捷入口（去除冗余 4 卡与重复事件流） */}
      <div className="grid lg:grid-cols-12 gap-4">
        <div className="lg:col-span-4 tonal-card !rounded-[20px] p-4 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="font-medium text-[var(--text-muted)]">实时速率</span>
            <div className="flex items-center gap-2.5 font-mono text-[11px] tabular">
              <span className="inline-flex items-center gap-0.5 text-emerald-600 dark:text-emerald-400 font-semibold">
                <ArrowUp className="h-3 w-3" />{formatBytesRate(latestRate.up)}
              </span>
              <span className="inline-flex items-center gap-0.5 text-[var(--primary)] font-semibold">
                <ArrowDown className="h-3 w-3" />{formatBytesRate(latestRate.down)}
              </span>
            </div>
          </div>
          <TrafficSparkline points={trafficHistory} />
          <div className="flex items-center justify-between text-[10.5px] text-[var(--text-muted)]">
            <span className="inline-flex items-center gap-1.5">
              <span className={`h-1.5 w-1.5 rounded-full ${degradedSingleNic ? 'bg-amber-500' : 'bg-emerald-500'}`} />
              {degradedSingleNic ? '办公离线 · 防泄漏' : '双网卡在线'}
            </span>
            <span>{wsStatus === 'connected' ? '实时流' : wsStatus}</span>
          </div>
        </div>

        <div className="lg:col-span-8 tonal-card !rounded-[20px] p-4 flex flex-col justify-between gap-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <SegmentedControl
              size="sm"
              options={takeoverOptions}
              value={config.takeover_mode}
              onChange={(v) => onPatchConfig((p) => ({ ...p, takeover_mode: v }))}
              showDetailsToggle
            />
            <SegmentedControl
              size="sm"
              options={profileOptions}
              value={config.profile_mode}
              onChange={(v) => onPatchConfig((p) => ({ ...p, profile_mode: v }))}
            />
          </div>

          <div className="pt-2.5 border-t md-divider flex flex-wrap items-center gap-2">
            <button type="button" onClick={() => onNavigate('routing')} className="tonal-pill !py-1 !text-[11px]">
              <Cpu className="h-3 w-3 text-[var(--primary)]" />
              ① 入口接管 · {tunLabel}
            </button>
            <button type="button" onClick={() => onNavigate('routing')} className="tonal-pill !py-1 !text-[11px]">
              <Layers className="h-3 w-3 text-indigo-500" />
              ② 分流与 DNS · {dnsSafe ? `${policyCount} 策略` : '需重载'}
            </button>
            <button type="button" onClick={() => onNavigate('homeport')} className="tonal-pill !py-1 !text-[11px]">
              <Home className="h-3 w-3 text-amber-500" />
              链式住宅 · {config.homeport.enabled ? '琥珀链' : '未启用'}
            </button>
          </div>
        </div>
      </div>

      {/* 4. 干净的 3-Tab 可观测性卡：节点排行 | 分流校验 | 事件记录 */}
      <ObservabilityPanels
        onSelectNode={onSelectTopologyNode}
        onToast={onToast}
        refreshToken={observabilityRefreshToken}
      />
    </div>
  );
}
