import {
  ArrowDown,
  ArrowUp,
  Building2,
  ChevronRight,
  Cpu,
  Globe,
  Home,
  Layers,
  Radio,
  Rocket,
  Wand2,
} from 'lucide-react';
import type {
  AdapterInfo,
  HinetConfig,
  HinetSchema,
  LogEntry,
  NavViewId,
  OverviewData,
  TrafficPoint,
} from '../types/hinet';
import { SegmentedControl } from '../components/ui/SegmentedControl';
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
  onPatchConfig: (updater: (prev: HinetConfig) => HinetConfig) => void;
  onNavigate: (view: NavViewId) => void;
  onOpenWizard: () => void;
}

function TrafficSparkline({ points }: { points: TrafficPoint[] }) {
  const w = 420;
  const h = 86;
  const data = points.length >= 2 ? points : [{ ts: 0, up: 0, down: 0 }, { ts: 1, up: 0, down: 0 }];
  const maxVal = Math.max(1024, ...data.map((p) => Math.max(p.up, p.down)));

  const buildPath = (key: 'up' | 'down', closeArea: boolean) => {
    const coords = data.map((pt, i) => {
      const x = (i / Math.max(1, data.length - 1)) * w;
      const y = h - 6 - (pt[key] / maxVal) * (h - 14);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    if (!closeArea) return `M ${coords.join(' L ')}`;
    return `M 0,${h} L ${coords.join(' L ')} L ${w},${h} Z`;
  };

  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-[86px] overflow-visible">
      <defs>
        <linearGradient id="gradDown" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="var(--primary)" stopOpacity="0.26" />
          <stop offset="100%" stopColor="var(--primary)" stopOpacity="0.01" />
        </linearGradient>
        <linearGradient id="gradUp" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#10b981" stopOpacity="0.22" />
          <stop offset="100%" stopColor="#10b981" stopOpacity="0.01" />
        </linearGradient>
      </defs>
      <path d={buildPath('down', true)} fill="url(#gradDown)" />
      <path d={buildPath('down', false)} fill="none" stroke="var(--primary)" strokeWidth="2" strokeLinecap="round" />
      <path d={buildPath('up', true)} fill="url(#gradUp)" />
      <path d={buildPath('up', false)} fill="none" stroke="#10b981" strokeWidth="1.75" strokeLinecap="round" />
    </svg>
  );
}

export function DashboardView({
  config,
  schema,
  overview,
  adapters,
  degradedSingleNic,
  trafficHistory,
  latestRate,
  logs,
  wsStatus,
  onPatchConfig,
  onNavigate,
  onOpenWizard,
}: DashboardViewProps) {
  const isConcord = config.engine === 'concord';
  const tunLabel =
    config.takeover_mode === 'tun'
      ? isConcord
        ? 'TUN · Rust'
        : `TUN · ${config.tun.stack}`
      : config.takeover_mode === 'system_proxy'
        ? '系统代理'
        : '纯端口';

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

  const officeAdapter = adapters.find((a) => a.role === 'office' || a.name === (config.office_if || '办公'));
  const publicAdapter = adapters.find((a) => a.role === 'public' || a.name === (config.public_if || 'NET'));

  return (
    <div className="space-y-5">
      {/* 极简页头 */}
      <div className="flex items-center justify-between gap-3">
        <h1 className="text-xl font-semibold tracking-tight">流量主线与全局概览</h1>
        <button type="button" onClick={onOpenWizard} className="md-btn-tonal">
          <Wand2 className="h-3.5 w-3.5 text-[var(--primary)]" />
          3 步初始化向导
        </button>
      </div>

      {/* 第 1 行：FlClash 标志性 2 列主 Widget（实时吞吐 + 运行模式） */}
      <div className="grid lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 tonal-card !rounded-[24px] p-5 flex flex-col justify-between gap-3">
          <div className="flex items-start justify-between gap-2">
            <span className="text-xs font-medium text-[var(--text-muted)]">实时吞吐速率</span>
            <div className="flex items-center gap-3 font-mono text-xs tabular">
              <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-semibold">
                <ArrowUp className="h-3.5 w-3.5" />
                {formatBytesRate(latestRate.up)}
              </span>
              <span className="inline-flex items-center gap-1 text-[var(--primary)] font-semibold">
                <ArrowDown className="h-3.5 w-3.5" />
                {formatBytesRate(latestRate.down)}
              </span>
            </div>
          </div>

          <TrafficSparkline points={trafficHistory} />

          <div className="pt-2.5 border-t md-divider flex items-center justify-between text-[11px] text-[var(--text-muted)]">
            <span className="inline-flex items-center gap-1.5">
              <span className={`h-1.5 w-1.5 rounded-full ${degradedSingleNic ? 'bg-amber-500' : 'bg-emerald-500'}`} />
              {degradedSingleNic ? '办公离线 · 防泄漏保护' : '双网卡在线'}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className={`h-1.5 w-1.5 rounded-full ${wsStatus === 'connected' ? 'bg-emerald-500' : 'bg-amber-500'}`} />
              {wsStatus === 'connected' ? '实时流' : wsStatus}
            </span>
          </div>
        </div>

        <div className="lg:col-span-7 tonal-card !rounded-[24px] p-5 flex flex-col justify-between gap-4">
          <div className="space-y-2">
            <div className="text-xs font-medium text-[var(--text-muted)]">接管模式</div>
            <SegmentedControl
              options={takeoverOptions}
              value={config.takeover_mode}
              onChange={(v) => onPatchConfig((p) => ({ ...p, takeover_mode: v }))}
              showDetailsToggle
            />
          </div>
          <div className="pt-3.5 border-t md-divider space-y-2">
            <div className="text-xs font-medium text-[var(--text-muted)]">默认分流场景</div>
            <SegmentedControl
              options={profileOptions}
              value={config.profile_mode}
              onChange={(v) => onPatchConfig((p) => ({ ...p, profile_mode: v }))}
              showDetailsToggle
            />
          </div>
        </div>
      </div>

      {/* 第 2 行：精简入口胶囊 + 四路出站 Tonal 卡片（零彩色外框） */}
      <div className="tonal-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-sm font-semibold">出站与链路状态</span>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onNavigate('routing')}
              className="tonal-pill"
            >
              <Cpu className="h-3.5 w-3.5 text-[var(--primary)]" />
              <span>① 入口接管</span>
              <span className="text-[var(--text-muted)] tabular">
                {tunLabel} · :{overview?.status?.mixedPort || 17890}
              </span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('routing')}
              className="tonal-pill"
            >
              <Layers className="h-3.5 w-3.5 text-indigo-500" />
              <span>② 分流与 DNS</span>
              <span className="text-[var(--text-muted)] tabular">
                {dnsSafe ? `DoH · ${policyCount} 策略` : '需重载'}
              </span>
            </button>
          </div>
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <button
            type="button"
            onClick={() => onNavigate('routing')}
            className="tonal-block hover:bg-[var(--surface-hover)] p-4 text-left transition-colors cursor-pointer group space-y-2"
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 text-xs font-semibold">
                <span className={`h-2 w-2 rounded-full ${degradedSingleNic ? 'bg-rose-500' : 'bg-blue-500'}`} />
                <Building2 className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                办公内网
              </span>
              <ChevronRight className="h-3.5 w-3.5 text-[var(--text-muted)] opacity-0 group-hover:opacity-100 transition-opacity" />
            </div>
            <div className="text-xs text-[var(--text-secondary)] truncate">
              {degradedSingleNic ? 'fail-closed 已拒绝' : `${officeAdapter?.name || config.office_if || '办公'} 网卡`}
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('routing')}
            className="tonal-block hover:bg-[var(--surface-hover)] p-4 text-left transition-colors cursor-pointer group space-y-2"
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 text-xs font-semibold">
                <span className="h-2 w-2 rounded-full bg-emerald-500" />
                <Globe className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                国内直连
              </span>
              <ChevronRight className="h-3.5 w-3.5 text-[var(--text-muted)] opacity-0 group-hover:opacity-100 transition-opacity" />
            </div>
            <div className="text-xs text-[var(--text-secondary)] truncate">
              {publicAdapter?.name || config.public_if || 'NET'} 物理直出
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('proxies')}
            className="tonal-block hover:bg-[var(--surface-hover)] p-4 text-left transition-colors cursor-pointer group space-y-2"
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 text-xs font-semibold">
                <span className="h-2 w-2 rounded-full bg-violet-500" />
                <Rocket className="h-3.5 w-3.5 text-violet-600 dark:text-violet-400" />
                海外代理
              </span>
              <ChevronRight className="h-3.5 w-3.5 text-[var(--text-muted)] opacity-0 group-hover:opacity-100 transition-opacity" />
            </div>
            <div className="text-xs text-[var(--text-secondary)] truncate">
              {overview?.kernel?.overseasNow || '未连接'}
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('homeport')}
            className="tonal-block hover:bg-[var(--surface-hover)] p-4 text-left transition-colors cursor-pointer group space-y-2"
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 text-xs font-semibold">
                <span className={`h-2 w-2 rounded-full ${config.homeport.enabled ? 'bg-amber-500' : 'bg-slate-400'}`} />
                <Home className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
                链式住宅
              </span>
              <span className="text-[10px] text-[var(--text-muted)]">
                {config.homeport.enabled ? '琥珀链' : '未启用'}
              </span>
            </div>
            <div className="text-xs text-[var(--text-secondary)] truncate">
              {config.homeport.enabled
                ? `${config.homeport.dialer_proxy} → ${config.homeport.server || '待配置'}`
                : '点击配置静态住宅'}
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('monitors')}
            className="tonal-block hover:bg-[var(--surface-hover)] p-4 text-left transition-colors cursor-pointer group space-y-2"
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 text-xs font-semibold">
                <span
                  className={`h-2 w-2 rounded-full ${
                    (overview?.monitorSummary?.counts?.crit || 0) > 0
                      ? 'bg-rose-500'
                      : (overview?.monitorSummary?.counts?.warn || 0) > 0
                        ? 'bg-amber-500'
                        : 'bg-emerald-500'
                  }`}
                />
                <Radio className="h-3.5 w-3.5 text-[var(--primary)]" />
                AI 链路监控
              </span>
              <span className="text-[10px] text-[var(--text-muted)]">
                L1/L2/L3 · 冷/热
              </span>
            </div>
            <div className="text-xs text-[var(--text-secondary)] truncate">
              {overview?.monitorSummary?.counts
                ? `健康 ${overview.monitorSummary.counts.ok} · 警告 ${overview.monitorSummary.counts.warn} · 异常 ${overview.monitorSummary.counts.crit}`
                : '点击查看 CPA / Kiro-RS / 代理链路'}
            </div>
          </button>
        </div>
      </div>

      {/* 第 3 行：紧凑实时事件流（最近 8 条） */}
      <div className="tonal-card p-5 space-y-3">
        <div className="flex items-center justify-between">
          <span className="text-sm font-semibold">实时事件流</span>
          <button
            type="button"
            onClick={() => onNavigate('diagnostics')}
            className="md-btn-ghost !text-xs !text-[var(--primary)]"
          >
            完整日志与审计
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>
        <div className="tonal-block p-3.5 h-32 overflow-y-auto font-mono text-[11px] space-y-1">
          {logs.length === 0 ? (
            <div className="text-[var(--text-muted)] py-8 text-center">等待实时日志...</div>
          ) : (
            logs.slice(-8).map((l) => (
              <div
                key={l.id}
                className={`truncate ${
                  l.type === 'error'
                    ? 'text-rose-600 dark:text-rose-400'
                    : l.type === 'warning'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-[var(--text-secondary)]'
                }`}
              >
                <span className="opacity-50 mr-2 tabular">{l.ts}</span>
                <span className="uppercase mr-1.5">[{l.type}]</span>
                <span>{l.payload}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
