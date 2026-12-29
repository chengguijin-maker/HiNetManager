import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowDown,
  ArrowUp,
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
  SnapshotItem,
  ToastMessage,
} from './types/hinet';
import { ApiError, hinetApi, normalizeConfig } from './lib/api';
import { computeConfigDiff } from './lib/diff';
import { formatBytesRate } from './lib/validators';
import { useTheme } from './hooks/useTheme';
import { useKernelStreams } from './hooks/useKernelStreams';
import { ToastContainer } from './components/ui/ToastContainer';
import { CommandPalette } from './components/ui/CommandPalette';
import { ApplyDrawer } from './components/ui/ApplyDrawer';
import { OnboardingWizard } from './components/ui/OnboardingWizard';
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

  const loadAll = useCallback(
    async ({ fetchDoctor = true, preserveDraft = false } = {}) => {
      try {
        const [schRes, ovRes, cfgRes, snapRes, adRes, credList] = await Promise.all([
          schema ? Promise.resolve({ ok: true, schema }) : hinetApi.getSchema(),
          hinetApi.getOverview(),
          hinetApi.getConfig(),
          hinetApi.getSnapshots(),
          hinetApi.getAdapters(),
          hinetApi.getCredentials(),
        ]);

        setSchema(schRes.schema);
        setOverview(ovRes);
        setSnapshots(snapRes.snapshots || []);
        setAdapters(adRes.adapters || []);
        setDegradedSingleNic(Boolean(adRes.degradedSingleNic || ovRes.doctor?.adapters?.degradedSingleNic));
        setOfficeDns(adRes.officeDns || []);
        setCredentials(credList);

        const nextCfg = normalizeConfig({
          ...cfgRes.config,
          engine: cfgRes.config.engine || ovRes.engine || ovRes.status?.engine || 'mihomo',
        });
        setSavedConfig(nextCfg);
        setDraftConfig((prev) => (preserveDraft && prev ? prev : structuredClone(nextCfg)));

        if (fetchDoctor) {
          hinetApi
            .getDoctor(false)
            .then((d) => setDoctor(d.doctor))
            .catch(() => {});
        }
        // 顺带采集活跃连接进程名用于 P3 Combobox 自动补全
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
    [pushToast, schema]
  );

  useEffect(() => {
    void loadAll({ fetchDoctor: true, preserveDraft: false });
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

  // 局部状态更新函数（彻底消除旧 UI 切卡片重置表单草稿的 Bug）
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
    <div className="flex h-full overflow-hidden">
      {/* 左侧导航栏（桌面固定 228px / 窄屏抽屉） */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-950/50 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-[228px] surface-card border-r flex flex-col transition-transform lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="px-4 py-3.5 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="h-8 w-8 rounded-xl bg-gradient-to-br from-blue-600 to-indigo-600 text-white flex items-center justify-center shadow-sm shrink-0">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-bold tracking-tight truncate">HiNetManager</div>
              <div className="text-[10px] text-slate-500 flex items-center gap-1.5">
                <span className={`h-1.5 w-1.5 rounded-full ${running ? 'bg-emerald-500' : 'bg-rose-500'}`} />
                <span className="truncate tabular">
                  {running ? `PID ${overview?.status?.pid ?? '-'}` : '核心离线'}
                </span>
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="lg:hidden rounded-lg p-1 text-slate-400"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* 侧栏导航列表 */}
        <nav className="flex-1 overflow-y-auto p-2.5 space-y-1">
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
                className={`w-full flex items-center justify-between gap-2 rounded-xl px-3 py-2 text-xs font-medium transition-all cursor-pointer ${
                  active
                    ? 'bg-blue-600/12 text-blue-700 dark:bg-blue-500/18 dark:text-blue-300 font-semibold'
                    : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70'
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

        {/* 侧栏底部实时速率 + 切换旧版入口 */}
        <div className="p-3 border-t border-slate-200/80 dark:border-slate-800 space-y-2 text-[11px]">
          <div className="rounded-xl p-2.5 surface-muted space-y-1 font-mono tabular">
            <div className="flex items-center justify-between text-emerald-600 dark:text-emerald-400">
              <span className="inline-flex items-center gap-1">
                <ArrowUp className="h-3 w-3" /> 上传
              </span>
              <span>{formatBytesRate(latestRate.up)}</span>
            </div>
            <div className="flex items-center justify-between text-blue-600 dark:text-blue-400">
              <span className="inline-flex items-center gap-1">
                <ArrowDown className="h-3 w-3" /> 下载
              </span>
              <span>{formatBytesRate(latestRate.down)}</span>
            </div>
          </div>
          <a
            href="/?ui=legacy"
            className="flex items-center justify-center gap-1.5 rounded-lg py-1.5 text-[11px] text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <History className="h-3 w-3" />
            切换旧版 UI (Legacy)
          </a>
        </div>
      </aside>

      {/* 右侧主区域 */}
      <div className="flex-1 min-w-0 flex flex-col overflow-hidden">
        {/* 52px 毛玻璃固定顶栏 */}
        <header className="h-[52px] shrink-0 glass-bar px-3 sm:px-5 flex items-center justify-between gap-2 z-20">
          <div className="flex items-center gap-2 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden rounded-lg p-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              aria-label="打开菜单"
            >
              <Menu className="h-4 w-4" />
            </button>

            <span
              className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                currentEngine === 'concord'
                  ? 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300'
                  : 'bg-slate-200/80 text-slate-700 dark:bg-slate-800 dark:text-slate-300'
              }`}
            >
              {currentEngine}
            </span>

            {isSandbox && (
              <span className="rounded-full bg-amber-500/15 border border-amber-500/40 text-amber-700 dark:text-amber-300 px-2 py-0.5 text-[11px] font-medium">
                沙箱模式
              </span>
            )}

            <span className="hidden md:inline-flex items-center gap-1.5 text-[11px] text-slate-500 truncate">
              <span className={`h-2 w-2 rounded-full ${degradedSingleNic ? 'bg-rose-500' : 'bg-blue-500'}`} />
              办公 {degradedSingleNic ? '离线' : 'Up'}
              <span className="opacity-40">|</span>
              <span className="h-2 w-2 rounded-full bg-emerald-500" />
              NET Up
            </span>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="hidden sm:inline-flex items-center gap-1.5 rounded-xl border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 text-xs text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 hover:bg-slate-100/70 dark:hover:bg-slate-800/70 cursor-pointer"
            >
              <Command className="h-3.5 w-3.5" />
              <span>快捷指令</span>
              <kbd className="rounded bg-slate-200/70 dark:bg-slate-800 px-1 text-[10px]">⌘K</kbd>
            </button>

            <button
              type="button"
              onClick={cycleTheme}
              title={`外观主题: ${theme}`}
              className="rounded-xl border border-slate-300 dark:border-slate-700 p-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <ThemeIcon className="h-4 w-4" />
            </button>

            <a
              href="/?ui=legacy"
              className="hidden xl:inline-flex items-center rounded-xl border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 text-[11px] text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
            >
              旧版 UI
            </a>

            <button
              type="button"
              onClick={() => setApplyOpen(true)}
              className={`inline-flex items-center gap-1.5 rounded-xl px-3.5 py-1.5 text-xs font-semibold transition-all cursor-pointer shadow-xs ${
                isDirty
                  ? 'bg-blue-600 hover:bg-blue-700 text-white ring-2 ring-blue-500/30'
                  : 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90'
              }`}
            >
              <Play className="h-3.5 w-3.5" />
              <span>{isDirty ? `预览并应用 (${diffs.length})` : '校验与应用'}</span>
            </button>
          </div>
        </header>

        {/* 主视图滚动容器 */}
        <main className="flex-1 overflow-y-auto p-4 sm:p-6">
          <div className="max-w-7xl mx-auto">
            {!draftConfig ? (
              <div className="surface-card rounded-2xl p-12 text-center text-sm text-slate-400">
                正在连接 HiNetManager 本地控制面...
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
                    onPatchConfig={patchDraftConfig}
                    onNavigate={setActiveView}
                    onOpenWizard={() => setWizardOpen(true)}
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

      {/* 全局浮层：通知、命令面板、Diff 安全提交抽屉、3 步初始化向导 */}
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
    </div>
  );
}

export default App;
