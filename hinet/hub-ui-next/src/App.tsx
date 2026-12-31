import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Command,
  History,
  Home,
  LayoutDashboard,
  Layers,
  Menu,
  Monitor,
  Moon,
  Network,
  Play,
  ShieldCheck,
  Sparkles,
  Sun,
  X,
} from 'lucide-react';
import type {
  AdapterInfo,
  CredentialItem,
  DoctorReport,
  EngineType,
  HinetConfig,
  HinetSchema,
  NavViewId,
  OverviewData,
  RoutingMode,
  RoutingModeProtection,
  RoutingModeResponse,
  RoutingModeTarget,
  SnapshotItem,
  ToastMessage,
  TopologyNode,
  TopologyResponse,
} from './types/hinet';
import { ApiError, hinetApi, normalizeConfig } from './lib/api';
import { computeConfigDiff } from './lib/diff';
import { buildFallbackTopology } from './lib/topology';
import { useTheme } from './hooks/useTheme';
import { useKernelStreams } from './hooks/useKernelStreams';
import { ToastContainer } from './components/ui/ToastContainer';
import { CommandPalette } from './components/ui/CommandPalette';
import { ApplyDrawer } from './components/ui/ApplyDrawer';
import { OnboardingWizard } from './components/ui/OnboardingWizard';
import { NodeHistoryDrawer } from './components/topology/NodeHistoryDrawer';
import { MonitorConfigModal } from './components/topology/MonitorConfigModal';
import { DashboardView } from './views/DashboardView';
import { ProxiesView } from './views/ProxiesView';
import { HomeportView } from './views/HomeportView';
import { RoutingView } from './views/RoutingView';
import { ProfilesView } from './views/ProfilesView';
import { DiagnosticsView } from './views/DiagnosticsView';

const NAV_ITEMS: Array<{ id: NavViewId; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'dashboard', label: '概览 · 流量拓扑', icon: LayoutDashboard },
  { id: 'proxies', label: '代理与节点', icon: Network },
  { id: 'homeport', label: '链式住宅 Homeport', icon: Home },
  { id: 'routing', label: '分流与规则', icon: Layers },
  { id: 'profiles', label: '订阅与配置', icon: Sparkles },
  { id: 'diagnostics', label: '诊断与回滚', icon: Activity },
];

export function App() {
  const { theme, setTheme } = useTheme();
  const [activeView, setActiveView] = useState<NavViewId>('dashboard');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [schema, setSchema] = useState<HinetSchema | null>(null);
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [savedConfig, setSavedConfig] = useState<HinetConfig | null>(null);
  const [draftConfig, setDraftConfig] = useState<HinetConfig | null>(null);
  const [snapshots, setSnapshots] = useState<SnapshotItem[]>([]);
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [adapters, setAdapters] = useState<AdapterInfo[]>([]);
  const [degradedSingleNic, setDegradedSingleNic] = useState(false);
  const [officeDns, setOfficeDns] = useState<string[]>([]);
  const [credentials, setCredentials] = useState<CredentialItem[]>([]);
  const [delaysMap, setDelaysMap] = useState<Record<string, number | null>>({});
  const [activeProcesses, setActiveProcesses] = useState<string[]>([]);

  const [logsPaused, setLogsPaused] = useState(false);
  const [applyOpen, setApplyOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [wizardOpen, setWizardOpen] = useState(false);
  const [topologyData, setTopologyData] = useState<TopologyResponse | null>(null);
  const [topologyView, setTopologyView] = useState<'logical' | 'physical'>('logical');
  const [topologyLoading, setTopologyLoading] = useState(false);
  const [probingAll, setProbingAll] = useState(false);
  const [routingModeBusy, setRoutingModeBusy] = useState(false);
  const [routingTargets, setRoutingTargets] = useState<RoutingModeTarget[]>([]);
  const [routingProtection, setRoutingProtection] = useState<RoutingModeProtection | undefined>(undefined);
  const [routingMeta, setRoutingMeta] = useState<Partial<RoutingModeResponse>>({});
  const [observabilityRefreshToken, setObservabilityRefreshToken] = useState(0);
  const [historyNode, setHistoryNode] = useState<TopologyNode | null>(null);
  const [monitorModalOpen, setMonitorModalOpen] = useState(false);
  const [updateAvailable, setUpdateAvailable] = useState<{ hash: string; builtAt: string | null } | null>(null);
  const initialBuildHashRef = useRef<string | null>(null);

  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const toastIdRef = useRef(1);

  const pushToast = useCallback((type: ToastMessage['type'], title: string, detail?: string) => {
    const id = toastIdRef.current++;
    setToasts((prev) => [...prev.slice(-3), { id, type, title, detail }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, type === 'err' ? 9000 : 4500);
  }, []);

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const diffs = useMemo(() => computeConfigDiff(savedConfig, draftConfig), [savedConfig, draftConfig]);
  const isDirty = diffs.length > 0;

  // 防止未保存变更误关页面
  useEffect(() => {
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (!isDirty) return;
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [isDirty]);

  // Ctrl+K / Cmd+K 命令面板快捷键
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const loadTopologyAndRouting = useCallback(async (viewOverride?: 'logical' | 'physical') => {
    const view = viewOverride || topologyView;
    setTopologyLoading(true);
    try {
      const [topoRes, rmRes] = await Promise.allSettled([
        hinetApi.getTopology(view),
        hinetApi.getRoutingMode(),
      ]);
      if (topoRes.status === 'fulfilled' && topoRes.value?.nodes?.length) {
        setTopologyData(topoRes.value);
      }
      if (rmRes.status === 'fulfilled' && rmRes.value?.ok) {
        setRoutingTargets(rmRes.value.availableTargets || []);
        setRoutingProtection(rmRes.value.protection);
        setRoutingMeta({
          consistency: rmRes.value.consistency,
          udpPolicy: rmRes.value.udpPolicy,
          udpSupported: rmRes.value.udpSupported,
          udpReason: rmRes.value.udpReason,
          exceptions: rmRes.value.exceptions,
          dnsPolicy: rmRes.value.dnsPolicy,
        });
      }
    } finally {
      setTopologyLoading(false);
    }
  }, [topologyView]);

  const loadAll = useCallback(
    async ({ fetchDoctor = true, preserveDraft = false } = {}) => {
      try {
        const adaptersPromise = hinetApi.getAdapters();
        const credentialsPromise = hinetApi.getCredentials();
        const [schRes, ovRes, cfgRes, snapRes] = await Promise.all([
          schema ? Promise.resolve({ ok: true, schema }) : hinetApi.getSchema(),
          hinetApi.getOverview(),
          hinetApi.getConfig(),
          hinetApi.getSnapshots(),
        ]);

        setSchema(schRes.schema);
        setOverview(ovRes);
        setSnapshots(snapRes.snapshots || []);
        setDegradedSingleNic(Boolean(ovRes.doctor?.adapters?.degradedSingleNic));
        void credentialsPromise.then((credList) => setCredentials(credList)).catch(() => {});
        void adaptersPromise.then((adRes) => {
          setAdapters(adRes.adapters || []);
          setDegradedSingleNic(Boolean(adRes.degradedSingleNic) || Boolean(ovRes.doctor?.adapters?.degradedSingleNic));
          setOfficeDns(adRes.officeDns || []);
        }).catch(() => {});

        const nextCfg = normalizeConfig({
          ...cfgRes.config,
          engine: cfgRes.config.engine || ovRes.engine || ovRes.status?.engine || 'mihomo',
          routing_mode: cfgRes.config.routing_mode || ovRes.routing_mode || 'rule',
          global_proxy: cfgRes.config.global_proxy || ovRes.global_proxy || '',
        });
        setSavedConfig(nextCfg);
        setDraftConfig((prev) => (preserveDraft && prev ? prev : structuredClone(nextCfg)));

        void loadTopologyAndRouting();

        if (fetchDoctor) {
          hinetApi
            .getDoctor(false)
            .then((d) => setDoctor(d.doctor))
            .catch(() => {});
        }
        hinetApi
          .getConnections(40)
          .then((c) => {
            const procs = [...new Set((c.connections || []).map((x) => x.process).filter(Boolean))];
            setActiveProcesses(procs);
          })
          .catch(() => {});
      } catch (e) {
        pushToast('err', '加载控制台数据失败', e instanceof Error ? e.message : String(e));
      }
    },
    [loadTopologyAndRouting, pushToast, schema]
  );

  useEffect(() => {
    void loadAll({ fetchDoctor: true, preserveDraft: false });
  }, []);

  // 页面构建版本检测：部署新版本前端时提示更新，并在无未保存草稿时支持一键安全刷新（解决 WebView2 需手动 Ctrl+F5 问题）
  useEffect(() => {
    let active = true;
    const checkVersion = async () => {
      try {
        const ver = await hinetApi.getVersion();
        if (!active || !ver?.uiBuildHash) return;
        if (!initialBuildHashRef.current) {
          initialBuildHashRef.current = ver.uiBuildHash;
        } else if (ver.uiBuildHash !== initialBuildHashRef.current) {
          setUpdateAvailable({ hash: ver.uiBuildHash, builtAt: ver.uiBuiltAt });
        }
      } catch {}
    };
    void checkVersion();
    const timer = window.setInterval(checkVersion, 25000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  const wsBaseUrl =
    overview?.status?.wsBaseUrl ||
    (overview?.status?.controller ? `ws://${overview.status.controller}` : '');

  const { trafficHistory, latestRate, logs, unreadErrors, wsStatus, clearLogs } = useKernelStreams({
    wsBaseUrl,
    secret: overview?.status?.secret,
    logsPaused,
    isDiagnosticsActive: activeView === 'diagnostics',
  });

  const patchDraftConfig = useCallback((updater: (prev: HinetConfig) => HinetConfig) => {
    setDraftConfig((prev) => (prev ? updater(prev) : prev));
  }, []);

  const handleQuickAddRule = useCallback(
    (bucket: 'direct' | 'proxy' | 'office' | 'homeport', host: string) => {
      if (!host || host === '-') return;
      patchDraftConfig((prev) => {
        if (bucket === 'homeport') {
          if (prev.homeport.custom_domains.includes(host)) return prev;
          return {
            ...prev,
            homeport: { ...prev.homeport, custom_domains: [...prev.homeport.custom_domains, host] },
          };
        }
        if (prev.custom[bucket].includes(host)) return prev;
        return {
          ...prev,
          custom: { ...prev.custom, [bucket]: [...prev.custom[bucket], host] },
        };
      });
      pushToast('info', `已将 ${host} 加入草稿 (${bucket})`, '点击右上角「预览并应用」生效');
    },
    [patchDraftConfig, pushToast]
  );

  const handleApplyRoutingMode = useCallback(
    async (mode: RoutingMode, globalProxy?: string, globalStrict?: boolean) => {
      setRoutingModeBusy(true);
      try {
        const res = await hinetApi.setRoutingMode({
          routing_mode: mode,
          ...(mode === 'global'
            ? { global_proxy: globalProxy || '', global_strict: globalStrict !== false }
            : {}),
        });
        setSavedConfig((prev) =>
          prev
            ? {
                ...prev,
                routing_mode: res.routing_mode || mode,
                global_proxy: res.global_proxy ?? (mode === 'global' ? globalProxy || '' : ''),
                global_strict: res.global_strict ?? (globalStrict !== false),
              }
            : prev
        );
        setDraftConfig((prev) =>
          prev
            ? {
                ...prev,
                routing_mode: res.routing_mode || mode,
                global_proxy: res.global_proxy ?? (mode === 'global' ? globalProxy || '' : ''),
                global_strict: res.global_strict ?? (globalStrict !== false),
              }
            : prev
        );
        if (res.availableTargets?.length) setRoutingTargets(res.availableTargets);
        if (res.protection) setRoutingProtection(res.protection);
        setRoutingMeta({
          consistency: res.consistency,
          udpPolicy: res.udpPolicy,
          udpSupported: res.udpSupported,
          udpReason: res.udpReason,
          exceptions: res.exceptions,
          dnsPolicy: res.dnsPolicy,
        });
        setObservabilityRefreshToken((n) => n + 1);
        pushToast(
          res.globalProxyLockWarning || res.consistency?.ok === false ? 'warn' : 'ok',
          mode === 'global'
            ? `已切换为全局指定代理：${globalProxy || res.global_proxy}`
            : mode === 'direct'
              ? '已切换为直连模式'
              : '已切换为规则分流模式',
          res.globalProxyLockWarning ||
            res.consistency?.message ||
            (res.snapshotId ? `快照 ${res.snapshotId}` : '防环回与管理面保护已生效')
        );
        await loadAll({ fetchDoctor: false, preserveDraft: true });
      } finally {
        setRoutingModeBusy(false);
      }
    },
    [loadAll, pushToast]
  );

  const handleProbeAll = useCallback(async () => {
    setProbingAll(true);
    try {
      await hinetApi.triggerMonitorProbe({ layer: 'all', includeWarm: true });
      pushToast('ok', '已完成真实协议与轻量探测', '拓扑指标与历史趋势已刷新');
      setObservabilityRefreshToken((n) => n + 1);
      await loadTopologyAndRouting();
    } catch (e) {
      pushToast('err', '立即实测失败', e instanceof Error ? e.message : String(e));
    } finally {
      setProbingAll(false);
    }
  }, [loadTopologyAndRouting, pushToast]);

  const effectiveTopology = useMemo<TopologyResponse>(() => {
    if (topologyData && topologyData.nodes?.length > 0) return topologyData;
    const baseCfg = draftConfig || normalizeConfig({});
    return buildFallbackTopology(baseCfg, overview, adapters, degradedSingleNic);
  }, [topologyData, draftConfig, overview, adapters, degradedSingleNic]);

  const effectiveRoutingTargets = useMemo<RoutingModeTarget[]>(() => {
    if (routingTargets.length > 0) return routingTargets;
    const out: RoutingModeTarget[] = [];
    const seen = new Set<string>();
    for (const [name, entry] of Object.entries(overview?.kernel?.proxies || {})) {
      if (
        name === 'GLOBAL' ||
        name === 'DIRECT' ||
        name === 'REJECT' ||
        name === '🔁 本机回环' ||
        name === '🎯 全局出口' ||
        seen.has(name)
      ) {
        continue;
      }
      seen.add(name);
      out.push({
        name,
        kind: Array.isArray(entry?.all) && entry.all.length > 0 ? 'group' : 'node',
        type: entry?.type,
      });
    }
    return out;
  }, [routingTargets, overview]);

  const running = Boolean(overview?.status?.running);
  const currentEngine: EngineType = draftConfig?.engine || overview?.engine || 'mihomo';
  const isSandbox = Boolean(overview?.sandbox) || window.location.port === '29091';
  const adapterNames = useMemo(() => adapters.map((a) => a.name), [adapters]);

  const cycleTheme = () => {
    const order: Array<'light' | 'dark' | 'system'> = ['light', 'dark', 'system'];
    setTheme(order[(order.indexOf(theme) + 1) % order.length]);
  };

  const ThemeIcon = theme === 'light' ? Sun : theme === 'dark' ? Moon : Monitor;

  return (
    <div className="flex h-full overflow-hidden bg-[var(--surface-0)]">
      {/* 极简 FlClash 侧栏（宽 204px，与画布同底色） */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/40 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-[204px] bg-[var(--surface-0)] border-r md-divider flex flex-col transition-transform lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0 shadow-2xl lg:shadow-none' : '-translate-x-full'
        }`}
      >
        <div className="px-4 h-[56px] flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="h-8 w-8 rounded-2xl bg-[var(--primary-container)] text-[var(--on-primary-container)] flex items-center justify-center shrink-0">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold tracking-tight truncate">HiNetManager</div>
              <div className="text-[10px] text-[var(--text-muted)] flex items-center gap-1.5 tabular">
                <span className={`h-1.5 w-1.5 rounded-full ${running ? 'bg-emerald-500' : 'bg-rose-500'}`} />
                <span className="truncate">
                  {running ? `PID ${overview?.status?.pid ?? '-'}` : '离线'}
                </span>
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="lg:hidden md-btn-ghost !p-1"
            aria-label="关闭菜单"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Material You 药丸导航项 */}
        <nav className="flex-1 overflow-y-auto px-3 py-2 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveView(item.id);
                  setMobileNavOpen(false);
                }}
                className={`w-full flex items-center justify-between gap-2 rounded-full px-3.5 py-2.5 text-xs transition-colors cursor-pointer ${
                  active
                    ? 'bg-[var(--primary-container)] text-[var(--on-primary-container)] font-semibold'
                    : 'text-[var(--text-secondary)] hover:bg-[var(--surface-2)] hover:text-[var(--text-primary)] font-medium'
                }`}
              >
                <span className="flex items-center gap-2.5 truncate">
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.id === 'diagnostics' && unreadErrors > 0 && (
                  <span className="rounded-full bg-rose-500 text-white px-1.5 py-0.5 text-[10px] leading-none tabular">
                    {unreadErrors > 99 ? '99+' : unreadErrors}
                  </span>
                )}
                {item.id === 'homeport' && draftConfig?.homeport.enabled && (
                  <span className="h-2 w-2 rounded-full bg-amber-500 shrink-0" />
                )}
              </button>
            );
          })}
        </nav>

        {/* 底部唯一轻量化旧版 UI 入口 */}
        <div className="px-3 py-3">
          <a
            href="/?ui=legacy"
            className="w-full md-btn-ghost !justify-start !px-3.5 !py-2 !text-[11px] !text-[var(--text-muted)]"
          >
            <History className="h-3.5 w-3.5" />
            <span>旧版 UI</span>
          </a>
        </div>
      </aside>

      {/* 右侧主区域 */}
      <div className="flex-1 min-w-0 flex flex-col overflow-hidden">
        {/* 56px 透底极简毛玻璃顶栏（无硬底边） */}
        <header className="h-[56px] shrink-0 glass-bar px-4 sm:px-7 flex items-center justify-between gap-3 z-20">
          <div className="flex items-center gap-2 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden md-btn-ghost !p-1.5"
              aria-label="打开菜单"
            >
              <Menu className="h-4 w-4" />
            </button>

            <span className="inline-flex items-center gap-1.5 rounded-full bg-[var(--surface-2)] px-3 py-1 text-[11px] font-semibold uppercase text-[var(--text-primary)]">
              <span className={`h-1.5 w-1.5 rounded-full ${running ? 'bg-emerald-500' : 'bg-rose-500'}`} />
              {currentEngine}
            </span>

            {isSandbox && (
              <span className="rounded-full bg-amber-500/12 text-amber-700 dark:text-amber-300 px-2.5 py-1 text-[11px] font-medium">
                沙箱模式
              </span>
            )}

            {updateAvailable && (
              <button
                type="button"
                onClick={() => window.location.reload()}
                className="inline-flex items-center gap-1.5 rounded-full bg-sky-500/15 text-sky-700 dark:text-sky-300 border border-sky-500/30 px-2.5 py-1 text-[11px] font-medium hover:bg-sky-500/25 cursor-pointer"
                title={`检测到新版本前端 (${updateAvailable.hash})，点击立即安全刷新页面`}
              >
                <Sparkles className="h-3 w-3" />
                <span>控制台已更新 ({updateAvailable.hash.slice(0, 6)}) · 点击刷新</span>
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="hidden sm:inline-flex md-btn-tonal !py-1.5 !px-3 text-[var(--text-secondary)]"
            >
              <Command className="h-3.5 w-3.5" />
              <span>快捷指令</span>
              <kbd className="rounded-full bg-[var(--surface-1)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]">⌘K</kbd>
            </button>

            <button
              type="button"
              onClick={cycleTheme}
              title={`外观主题: ${theme}`}
              className="md-btn-tonal !p-2"
            >
              <ThemeIcon className="h-4 w-4" />
            </button>

            <button
              type="button"
              onClick={() => setApplyOpen(true)}
              className={isDirty ? 'md-btn-primary' : 'md-btn-tonal'}
            >
              <Play className="h-3.5 w-3.5" />
              <span>{isDirty ? `预览并应用 (${diffs.length})` : '校验与应用'}</span>
            </button>
          </div>
        </header>

        {/* 主视图滚动容器 */}
        <main className="flex-1 overflow-y-auto p-4 sm:p-6">
          <div className="max-w-[1400px] mx-auto">
            {!draftConfig ? (
              <div className="tonal-card p-12 text-center text-sm text-[var(--text-muted)]">
                正在连接本地控制面...
              </div>
            ) : (
              <>
                {activeView === 'dashboard' && (
                  <DashboardView
                    config={draftConfig}
                    schema={schema}
                    overview={overview}
                    adapters={adapters}
                    degradedSingleNic={degradedSingleNic}
                    trafficHistory={trafficHistory}
                    latestRate={latestRate}
                    logs={logs}
                    wsStatus={wsStatus}
                    topology={effectiveTopology}
                    topologyView={topologyView}
                    topologyIsFallback={!topologyData || !topologyData.nodes?.length}
                    topologyLoading={topologyLoading}
                    probingAll={probingAll}
                    routingModeBusy={routingModeBusy}
                    routingTargets={effectiveRoutingTargets}
                    routingProtection={routingProtection}
                    consistency={routingMeta.consistency}
                    udpPolicy={routingMeta.udpPolicy}
                    udpSupported={routingMeta.udpSupported}
                    udpReason={routingMeta.udpReason}
                    exceptions={routingMeta.exceptions}
                    dnsPolicy={routingMeta.dnsPolicy}
                    observabilityRefreshToken={observabilityRefreshToken}
                    onPatchConfig={patchDraftConfig}
                    onApplyRoutingMode={handleApplyRoutingMode}
                    onTopologyViewChange={(view) => {
                      setTopologyView(view);
                      void loadTopologyAndRouting(view);
                    }}
                    onRefreshTopology={() => void loadTopologyAndRouting()}
                    onProbeAll={() => void handleProbeAll()}
                    onOpenMonitorConfig={() => setMonitorModalOpen(true)}
                    onSelectTopologyNode={(node) => setHistoryNode(node)}
                    onNavigate={setActiveView}
                    onOpenWizard={() => setWizardOpen(true)}
                    onToast={pushToast}
                  />
                )}
                {activeView === 'proxies' && (
                  <ProxiesView
                    engine={currentEngine}
                    overview={overview}
                    delaysMap={delaysMap}
                    onSwitchProxy={async (group, name) => {
                      try {
                        await hinetApi.switchProxy(group, name);
                        pushToast('ok', `已切换 ${group}`, name);
                        await loadAll({ fetchDoctor: false, preserveDraft: true });
                      } catch (e) {
                        pushToast('err', '切换节点失败', e instanceof Error ? e.message : String(e));
                      }
                    }}
                    onTestGroupDelay={async (group) => {
                      try {
                        const res = await hinetApi.testDelay({ group });
                        setDelaysMap((prev) => ({ ...prev, ...(res.delays || {}) }));
                        pushToast('ok', `${group} 测速完成`);
                      } catch (e) {
                        pushToast('err', '分组测速失败', e instanceof Error ? e.message : String(e));
                      }
                    }}
                    onTestSingleDelay={async (name) => {
                      try {
                        const res = await hinetApi.testDelay({ name });
                        setDelaysMap((prev) => ({ ...prev, ...(res.delays || {}) }));
                      } catch (e) {
                        pushToast('err', `节点 ${name} 测速失败`, e instanceof Error ? e.message : String(e));
                      }
                    }}
                    onInspectNode={(nodeName, subtitle) => {
                      setHistoryNode({
                        id: nodeName,
                        label: nodeName,
                        subtitle,
                        layer: 3,
                        kind: 'node',
                        active: true,
                        optional: true,
                        status: 'unknown',
                        probeTargetId: nodeName,
                      });
                    }}
                    onRefreshOverview={() => loadAll({ fetchDoctor: false, preserveDraft: true })}
                  />
                )}
                {activeView === 'homeport' && (
                  <HomeportView
                    config={draftConfig}
                    overview={overview}
                    credentials={credentials}
                    adapterNames={adapterNames}
                    onPatchConfig={patchDraftConfig}
                    onRunVerify={() => hinetApi.verifyHomeport()}
                    onToast={pushToast}
                  />
                )}
                {activeView === 'routing' && (
                  <RoutingView
                    config={draftConfig}
                    schema={schema}
                    overview={overview}
                    adapters={adapters}
                    degradedSingleNic={degradedSingleNic}
                    officeDns={officeDns}
                    activeProcesses={activeProcesses}
                    onPatchConfig={patchDraftConfig}
                    onToast={pushToast}
                  />
                )}
                {activeView === 'profiles' && (
                  <ProfilesView
                    config={draftConfig}
                    overview={overview}
                    credentials={credentials}
                    onPatchConfig={patchDraftConfig}
                    onRefreshProvider={async (type, id) => {
                      try {
                        await hinetApi.refreshProviders(type, id);
                        pushToast('ok', id ? `已刷新 ${id}` : '订阅源刷新完成');
                        await loadAll({ fetchDoctor: false, preserveDraft: true });
                      } catch (e) {
                        pushToast('err', '刷新订阅失败', e instanceof Error ? e.message : String(e));
                      }
                    }}
                    onToast={pushToast}
                  />
                )}
                {activeView === 'diagnostics' && (
                  <DiagnosticsView
                    config={draftConfig}
                    doctor={doctor}
                    snapshots={snapshots}
                    logs={logs}
                    logsPaused={logsPaused}
                    wsStatus={wsStatus}
                    onTogglePauseLogs={() => setLogsPaused((v) => !v)}
                    onClearLogs={clearLogs}
                    onSimulate={async (payload) => (await hinetApi.simulate(payload)).result}
                    onProbe={(payload) => hinetApi.probe(payload)}
                    onVerifySuite={(live, category) => hinetApi.verifySuite({ live, category })}
                    onFetchConnections={(limit) => hinetApi.getConnections(limit)}
                    onCloseConnection={async (id) => {
                      await hinetApi.closeConnection(id);
                      pushToast('info', '已关闭该连接');
                    }}
                    onQuickAddRule={handleQuickAddRule}
                    onRefreshDoctor={async () => {
                      try {
                        const d = await hinetApi.getDoctor(true);
                        setDoctor(d.doctor);
                        pushToast('ok', '系统体检完成');
                      } catch (e) {
                        pushToast('err', '体检失败', e instanceof Error ? e.message : String(e));
                      }
                    }}
                    onUpdateRules={async () => {
                      try {
                        await hinetApi.refreshProviders('rules');
                        pushToast('ok', '规则集 (.mrs) 已触发更新');
                        await loadAll({ fetchDoctor: true, preserveDraft: true });
                      } catch (e) {
                        pushToast('err', '更新规则集失败', e instanceof Error ? e.message : String(e));
                      }
                    }}
                    onRollback={async (id) => {
                      try {
                        await hinetApi.rollbackSnapshot(id);
                        pushToast('ok', `已回滚至快照 ${id}`);
                        await loadAll({ fetchDoctor: true, preserveDraft: false });
                      } catch (e) {
                        pushToast('err', '回滚失败', e instanceof Error ? e.message : String(e));
                      }
                    }}
                    onSwitchEngine={async (engine, dryRunOnly) => {
                      try {
                        const res = await hinetApi.switchEngine(engine, dryRunOnly);
                        pushToast(
                          'ok',
                          dryRunOnly ? `引擎 ${engine} 预检通过` : `已切换至 ${engine} 内核`,
                          res.message || (res.warnings?.length ? `含 ${res.warnings.length} 条告警` : undefined)
                        );
                        if (!dryRunOnly) {
                          await loadAll({ fetchDoctor: true, preserveDraft: false });
                        }
                      } catch (e) {
                        const err = e as ApiError;
                        pushToast('err', `引擎切换${dryRunOnly ? '预检' : ''}失败`, err.message);
                      }
                    }}
                    onToast={pushToast}
                  />
                )}
              </>
            )}
          </div>
        </main>
      </div>

      {/* 全局浮层 */}
      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
      <CommandPalette
        open={cmdOpen}
        onClose={() => setCmdOpen(false)}
        onNavigate={setActiveView}
        onOpenApply={() => setApplyOpen(true)}
        onOpenWizard={() => setWizardOpen(true)}
        onSetTheme={setTheme}
        zashboardUrl={overview?.status?.webuiUrl || 'http://127.0.0.1:19090/ui/'}
      />
      {draftConfig && (
        <>
          <ApplyDrawer
            open={applyOpen}
            onClose={() => setApplyOpen(false)}
            diffs={diffs}
            draftConfig={draftConfig}
            onDiscard={() => {
              if (savedConfig) setDraftConfig(structuredClone(savedConfig));
              pushToast('info', '已放弃全部未保存修改');
            }}
            onDryRun={() => hinetApi.dryRun(draftConfig)}
            onApply={async () => {
              const res = await hinetApi.applyConfig(draftConfig);
              pushToast('ok', '配置已安全应用并热重载', res.snapshotId ? `快照 ${res.snapshotId}` : undefined);
              await loadAll({ fetchDoctor: true, preserveDraft: false });
              return res;
            }}
          />
          <OnboardingWizard
            open={wizardOpen}
            onClose={() => setWizardOpen(false)}
            config={draftConfig}
            adapters={adapters}
            credentials={credentials}
            onPatchConfig={patchDraftConfig}
            onFinishOpenApply={() => setApplyOpen(true)}
          />
        </>
      )}
      <NodeHistoryDrawer
        open={Boolean(historyNode)}
        node={historyNode}
        onClose={() => setHistoryNode(null)}
        onToast={pushToast}
      />
      <MonitorConfigModal
        open={monitorModalOpen}
        onClose={() => setMonitorModalOpen(false)}
        onSaved={() => void loadTopologyAndRouting()}
        onToast={pushToast}
      />
    </div>
  );
}

export default App;
