import {
  Activity,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Building2,
  Cpu,
  Globe,
  Home,
  Layers,
  Rocket,
  ShieldAlert,
  ShieldCheck,
  Wand2,
  Wifi,
  WifiOff,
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
  const h = 92;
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
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-24 overflow-visible">
      <defs>
        <linearGradient id="gradDown" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.32" />
          <stop offset="100%" stopColor="#3b82f6" stopOpacity="0.02" />
        </linearGradient>
        <linearGradient id="gradUp" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#10b981" stopOpacity="0.28" />
          <stop offset="100%" stopColor="#10b981" stopOpacity="0.02" />
        </linearGradient>
      </defs>
      <path d={buildPath('down', true)} fill="url(#gradDown)" />
      <path d={buildPath('down', false)} fill="none" stroke="#3b82f6" strokeWidth="2" />
      <path d={buildPath('up', true)} fill="url(#gradUp)" />
      <path d={buildPath('up', false)} fill="none" stroke="#10b981" strokeWidth="1.75" />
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
        ? 'TUN (Rust 用户态栈)'
        : `TUN (${config.tun.stack})`
      : config.takeover_mode === 'system_proxy'
        ? '系统代理'
        : '纯端口监听';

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
      {/* 顶部快速欢迎与向导横幅 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">流量主线与全局概览</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            四路分流实时状态 · 双网卡安全隔离 · {isConcord ? 'Concord Rust 内核' : 'Mihomo 内核'}
          </p>
        </div>
        <button
          type="button"
          onClick={onOpenWizard}
          className="inline-flex items-center gap-1.5 rounded-xl border border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300 hover:bg-blue-500/20 px-3.5 py-2 text-xs font-medium transition-colors cursor-pointer"
        >
          <Wand2 className="h-3.5 w-3.5" />
          3 步初始化向导
        </button>
      </div>

      {/* 交互式 4 路流量链路拓扑图 */}
      <div className="surface-card rounded-2xl p-4 sm:p-5">
        <div className="flex items-center justify-between mb-3">
          <div className="text-xs font-semibold uppercase tracking-wide text-slate-500 flex items-center gap-1.5">
            <Activity className="h-3.5 w-3.5 text-blue-500" />
            交互式流量链路拓扑（点击任意节点直达配置）
          </div>
          <span className="text-[11px] text-slate-400">
            {config.homeport.enabled ? '已启用 4 路分流（含链式住宅）' : '当前 3 路分流（链式住宅未开启）'}
          </span>
        </div>

        <div className="grid lg:grid-cols-[1fr_auto_1fr_auto_1.45fr] items-center gap-3">
          {/* 1. 入口层 */}
          <button
            type="button"
            onClick={() => onNavigate('routing')}
            className="text-left rounded-xl p-3.5 surface-muted hover:border-blue-500/60 transition-all cursor-pointer group"
          >
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-xs font-semibold flex items-center gap-1.5">
                <Cpu className="h-3.5 w-3.5 text-blue-500" />
                ① 入口接管
              </span>
              <span className="rounded-full bg-blue-500/15 text-blue-700 dark:text-blue-300 px-2 py-0.5 text-[10px] font-medium">
                {tunLabel}
              </span>
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular space-y-0.5">
              <div>主代理口 :{overview?.status?.mixedPort || 17890} · 办公口 :{overview?.status?.officePort || 17820}</div>
              <div>
                P2 专道 {config.app_listeners.length} 条
                {config.homeport.enabled && config.homeport.local_port ? ` + 住宅 :${config.homeport.local_port}` : ''}
              </div>
            </div>
          </button>

          <ArrowRight className="hidden lg:block h-4 w-4 text-slate-400 mx-auto" />

          {/* 2. 规则与 DNS 引擎 */}
          <button
            type="button"
            onClick={() => onNavigate('routing')}
            className="text-left rounded-xl p-3.5 surface-muted hover:border-blue-500/60 transition-all cursor-pointer"
          >
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-xs font-semibold flex items-center gap-1.5">
                <Layers className="h-3.5 w-3.5 text-indigo-500" />
                ② 分流与 DNS
              </span>
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                  dnsSafe
                    ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                    : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                }`}
              >
                {dnsSafe ? 'DoH 防投毒正常' : '需重载'}
              </span>
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular space-y-0.5">
              <div>P1–P6 分层 · Policy {policyCount} 条 · redir-host</div>
              <div>场景: {config.profile_mode === 'cn_anti_gfw' ? '绕过大陆+防投毒' : '公司直连默认'}</div>
            </div>
          </button>

          <ArrowRight className="hidden lg:block h-4 w-4 text-slate-400 mx-auto" />

          {/* 3. 四路色标出口 */}
          <div className="grid sm:grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => onNavigate('routing')}
              className={`text-left rounded-xl p-2.5 border transition-all cursor-pointer ${
                degradedSingleNic
                  ? 'border-rose-500/40 bg-rose-500/10'
                  : 'border-blue-500/35 bg-blue-500/10 hover:border-blue-500'
              }`}
            >
              <div className="flex items-center justify-between text-xs font-semibold text-blue-700 dark:text-blue-300">
                <span className="flex items-center gap-1">
                  <Building2 className="h-3.5 w-3.5" />
                  办公内网
                </span>
                <span className="text-[10px]">{degradedSingleNic ? '已拒绝' : '蓝通道'}</span>
              </div>
              <div className="text-[11px] text-slate-600 dark:text-slate-300 truncate mt-0.5">
                {degradedSingleNic ? 'fail-closed 防外泄' : `${officeAdapter?.name || config.office_if || '办公'} 网卡直出`}
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigate('routing')}
              className="text-left rounded-xl p-2.5 border border-emerald-500/35 bg-emerald-500/10 hover:border-emerald-500 transition-all cursor-pointer"
            >
              <div className="flex items-center justify-between text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                <span className="flex items-center gap-1">
                  <Globe className="h-3.5 w-3.5" />
                  国内直连
                </span>
                <span className="text-[10px]">绿通道</span>
              </div>
              <div className="text-[11px] text-slate-600 dark:text-slate-300 truncate mt-0.5">
                {publicAdapter?.name || config.public_if || 'NET'} 物理直出
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigate('proxies')}
              className="text-left rounded-xl p-2.5 border border-violet-500/35 bg-violet-500/10 hover:border-violet-500 transition-all cursor-pointer"
            >
              <div className="flex items-center justify-between text-xs font-semibold text-violet-700 dark:text-violet-300">
                <span className="flex items-center gap-1">
                  <Rocket className="h-3.5 w-3.5" />
                  海外代理
                </span>
                <span className="text-[10px]">紫通道</span>
              </div>
              <div className="text-[11px] text-slate-600 dark:text-slate-300 truncate mt-0.5">
                {overview?.kernel?.overseasNow || '未连接'}
              </div>
            </button>

            <button
              type="button"
              onClick={() => onNavigate('homeport')}
              className={`text-left rounded-xl p-2.5 border transition-all cursor-pointer ${
                config.homeport.enabled
                  ? 'border-amber-500/45 bg-amber-500/12 hover:border-amber-500'
                  : 'border-dashed border-slate-300 dark:border-slate-700 opacity-75 hover:opacity-100'
              }`}
            >
              <div className="flex items-center justify-between text-xs font-semibold text-amber-700 dark:text-amber-300">
                <span className="flex items-center gap-1">
                  <Home className="h-3.5 w-3.5" />
                  链式住宅
                </span>
                <span className="text-[10px]">{config.homeport.enabled ? '琥珀链' : '未启用'}</span>
              </div>
              <div className="text-[11px] text-slate-600 dark:text-slate-300 truncate mt-0.5">
                {config.homeport.enabled
                  ? `${config.homeport.dialer_proxy} → ${config.homeport.server || '未填'}`
                  : '点击启用 Claude/支付住宅'}
              </div>
            </button>
          </div>
        </div>
      </div>

      {/* 实时速率 + 快捷分段模式控制 */}
      <div className="grid lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 surface-card rounded-2xl p-4 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold text-slate-500">实时吞吐速率</span>
            <div className="flex items-center gap-3 text-xs font-mono tabular">
              <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                <ArrowUp className="h-3.5 w-3.5" />
                {formatBytesRate(latestRate.up)}
              </span>
              <span className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400">
                <ArrowDown className="h-3.5 w-3.5" />
                {formatBytesRate(latestRate.down)}
              </span>
            </div>
          </div>
          <TrafficSparkline points={trafficHistory} />
          <div className="mt-2 pt-2 border-t border-slate-200/70 dark:border-slate-800 flex items-center justify-between text-[11px] text-slate-500">
            <span className="flex items-center gap-1.5">
              {degradedSingleNic ? (
                <>
                  <ShieldAlert className="h-3.5 w-3.5 text-amber-500" />
                  办公网卡离线 · fail-closed 保护中
                </>
              ) : (
                <>
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
                  双网卡与防泄漏护栏正常
                </>
              )}
            </span>
            <span className="inline-flex items-center gap-1">
              {wsStatus === 'connected' ? <Wifi className="h-3 w-3 text-emerald-500" /> : <WifiOff className="h-3 w-3 text-amber-500" />}
              {wsStatus === 'connected' ? '实时流已连' : wsStatus}
            </span>
          </div>
        </div>

        <div className="lg:col-span-7 surface-card rounded-2xl p-4 space-y-4">
          <div>
            <div className="text-xs font-semibold text-slate-600 dark:text-slate-300 mb-2">接管模式（局部草稿，绝不覆盖其他修改）</div>
            <SegmentedControl
              options={takeoverOptions}
              value={config.takeover_mode}
              onChange={(v) => onPatchConfig((p) => ({ ...p, takeover_mode: v }))}
              showDetailsToggle
            />
          </div>
          <div className="pt-3 border-t border-slate-200/70 dark:border-slate-800">
            <div className="text-xs font-semibold text-slate-600 dark:text-slate-300 mb-2">默认分流场景</div>
            <SegmentedControl
              options={profileOptions}
              value={config.profile_mode}
              onChange={(v) => onPatchConfig((p) => ({ ...p, profile_mode: v }))}
              showDetailsToggle
            />
          </div>
        </div>
      </div>

      {/* 实时事件流摘要 */}
      <div className="surface-card rounded-2xl p-4">
        <div className="flex items-center justify-between mb-2.5">
          <span className="text-xs font-semibold text-slate-600 dark:text-slate-300">
            实时事件流（最近 12 条）
          </span>
          <button
            type="button"
            onClick={() => onNavigate('diagnostics')}
            className="text-xs text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
          >
            查看完整日志与连接审计 →
          </button>
        </div>
        <div className="rounded-xl surface-muted p-3 h-40 overflow-y-auto font-mono text-[11px] space-y-1">
          {logs.length === 0 ? (
            <div className="text-slate-400 py-8 text-center">等待内核实时日志推送...</div>
          ) : (
            logs.slice(-12).map((l) => (
              <div
                key={l.id}
                className={`truncate ${
                  l.type === 'error'
                    ? 'text-rose-600 dark:text-rose-400'
                    : l.type === 'warning'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-slate-600 dark:text-slate-300'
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
