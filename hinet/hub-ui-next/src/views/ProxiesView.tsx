import { useMemo, useState } from 'react';
import {
  Activity,
  Check,
  ExternalLink,
  Info,
  Loader2,
  RefreshCw,
  Search,
  SlidersHorizontal,
  Zap,
} from 'lucide-react';
import type { EngineType, KernelProxyEntry, OverviewData } from '../types/hinet';

interface ProxiesViewProps {
  engine: EngineType;
  overview: OverviewData | null;
  delaysMap: Record<string, number | null>;
  onSwitchProxy: (group: string, name: string) => Promise<void>;
  onTestGroupDelay: (group: string) => Promise<void>;
  onTestSingleDelay: (name: string) => Promise<void>;
  onInspectNode?: (nodeName: string, subtitle?: string) => void;
  onRefreshOverview: () => Promise<void>;
}

const REGION_CHIPS = [
  { id: 'all', label: '全部' },
  { id: 'hk', label: '香港', re: /香港|HK|Hong/i },
  { id: 'jp', label: '日本', re: /日本|JP|Japan|东京|大阪/i },
  { id: 'sg', label: '新加坡', re: /新加坡|SG|Singapore|狮城/i },
  { id: 'us', label: '美国', re: /美国|US|United States|洛杉矶|硅谷/i },
  { id: 'tw', label: '台湾', re: /台湾|TW|Taiwan/i },
  { id: 'special', label: '直连/策略', re: /直连|测速|故障|办公|住宅|DIRECT|REJECT/i },
];

const GROUP_PRIORITY = ['🚀 海外代理', '🪜 住宅前置跳板', '🏠 静态住宅出口', '🏢 办公出口', '⚡ 自动测速', '🛡️ 故障转移'];

export function ProxiesView({
  engine,
  overview,
  delaysMap,
  onSwitchProxy,
  onTestGroupDelay,
  onTestSingleDelay,
  onInspectNode,
  onRefreshOverview,
}: ProxiesViewProps) {
  const proxiesMap = overview?.kernel?.proxies || {};

  const groups = useMemo(() => {
    const list: Array<{ name: string; entry: KernelProxyEntry }> = [];
    for (const [name, entry] of Object.entries(proxiesMap)) {
      if (Array.isArray(entry?.all) && entry.all.length > 0 && name !== 'GLOBAL') {
        list.push({ name, entry });
      }
    }
    list.sort((a, b) => {
      const ia = GROUP_PRIORITY.indexOf(a.name);
      const ib = GROUP_PRIORITY.indexOf(b.name);
      if (ia !== -1 || ib !== -1) return (ia === -1 ? 999 : ia) - (ib === -1 ? 999 : ib);
      return a.name.localeCompare(b.name);
    });
    return list;
  }, [proxiesMap]);

  const [selectedGroup, setSelectedGroup] = useState<string>('');
  const [search, setSearch] = useState('');
  const [region, setRegion] = useState('all');
  const [sortByDelay, setSortByDelay] = useState(false);
  const [testingGroup, setTestingGroup] = useState(false);
  const [testingNode, setTestingNode] = useState<string | null>(null);
  const [switchingNode, setSwitchingNode] = useState<string | null>(null);
  const [showZashboardTip, setShowZashboardTip] = useState(false);

  const activeGroupName =
    selectedGroup && groups.some((g) => g.name === selectedGroup)
      ? selectedGroup
      : groups[0]?.name || '🚀 海外代理';

  const activeGroup = groups.find((g) => g.name === activeGroupName)?.entry;

  const getDelay = (name: string): number | null => {
    if (delaysMap[name] !== undefined) return delaysMap[name];
    const hist = proxiesMap[name]?.history;
    if (Array.isArray(hist) && hist.length > 0) return hist[hist.length - 1].delay;
    return null;
  };

  const nodes = useMemo(() => {
    const raw = activeGroup?.all || [];
    const regionMeta = REGION_CHIPS.find((r) => r.id === region);
    const kw = search.trim().toLowerCase();
    let list = raw.filter((n) => {
      if (kw && !n.toLowerCase().includes(kw)) return false;
      if (regionMeta?.re && !regionMeta.re.test(n)) return false;
      return true;
    });
    if (sortByDelay) {
      list = [...list].sort((a, b) => {
        const da = getDelay(a);
        const db = getDelay(b);
        const va = da == null || da <= 0 ? 99999 : da;
        const vb = db == null || db <= 0 ? 99999 : db;
        return va - vb;
      });
    }
    return list;
  }, [activeGroup, region, search, sortByDelay, delaysMap, proxiesMap]);

  const zashboardUrl = overview?.status?.webuiUrl || 'http://127.0.0.1:19090/ui/';
  const isSelector =
    !activeGroup?.type ||
    activeGroup.type.toLowerCase() === 'selector' ||
    activeGroup.type.toLowerCase() === 'select';

  return (
    <div className="space-y-5">
      {/* 极简页头 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold tracking-tight">代理与策略组</h1>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void onRefreshOverview()}
            className="md-btn-tonal !p-2"
            title="刷新状态"
            aria-label="刷新状态"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
          <a
            href={zashboardUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="md-btn-tonal"
            title={engine === 'concord' ? 'Zashboard 仅用于查看连接与分流；核心重启、引擎切换与升级请在本控制台操作' : '打开 Zashboard 深度面板'}
          >
            <ExternalLink className="h-3.5 w-3.5" />
            打开 Zashboard 深度面板
          </a>
          {engine === 'concord' && (
            <button
              type="button"
              onClick={() => setShowZashboardTip((v) => !v)}
              className="md-btn-ghost !p-2 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              title="Zashboard 兼容说明"
              aria-label="Zashboard 兼容说明"
              aria-expanded={showZashboardTip}
            >
              <Info className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Concord 与 Zashboard 兼容说明：默认折叠不占屏，点击右上角 ⓘ 展开 */}
      {engine === 'concord' && showZashboardTip && (
        <div className="tonal-block px-4 py-2.5 text-xs text-[var(--text-secondary)] flex items-center justify-between gap-3">
          <span>
            Concord 内核由本控制台统一管理进程生命周期，Zashboard 中的「重启/升级核心」按钮不可用（返回 501）；核心切换与维护请在本页或「诊断与回滚」操作。
          </span>
          <button
            type="button"
            onClick={() => setShowZashboardTip(false)}
            className="md-btn-ghost !px-2 !py-1 shrink-0 text-[11px]"
          >
            收起
          </button>
        </div>
      )}

      {/* FlClash 风格单行横向策略组药丸 Tabs */}
      {groups.length === 0 ? (
        <div className="tonal-card p-10 text-center text-xs text-[var(--text-muted)]">
          暂无策略组数据，请确认核心已运行后刷新。
        </div>
      ) : (
        <>
          <div className="flex items-center gap-2 overflow-x-auto pb-1">
            {groups.map(({ name, entry }) => {
              const active = name === activeGroupName;
              return (
                <button
                  key={name}
                  type="button"
                  onClick={() => setSelectedGroup(name)}
                  className={`shrink-0 ${active ? 'tonal-pill-active !py-2 !px-4' : 'tonal-pill !py-2 !px-4'}`}
                >
                  <span>{name}</span>
                  <span className="text-[10px] opacity-70 tabular">{entry.all?.length || 0}</span>
                </button>
              );
            })}
          </div>

          {activeGroup && (
            <div className="tonal-card p-5 space-y-4">
              {/* 工具栏：搜索 + 排序 + 当前节点副标 + 测速 */}
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[220px]">
                  <div className="relative flex-1 max-w-xs">
                    <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="搜索节点..."
                      className="w-full md-input !pl-8"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() => setSortByDelay((v) => !v)}
                    className={sortByDelay ? 'tonal-pill-active !py-1.5' : 'tonal-pill !py-1.5'}
                  >
                    <SlidersHorizontal className="h-3.5 w-3.5" />
                    按延迟排序
                  </button>
                  <span className="text-xs text-[var(--text-muted)] truncate max-w-[200px]">
                    {`当前: ${activeGroup.now || '-'}`}
                  </span>
                </div>

                <button
                  type="button"
                  disabled={testingGroup}
                  onClick={async () => {
                    setTestingGroup(true);
                    try {
                      await onTestGroupDelay(activeGroupName);
                    } finally {
                      setTestingGroup(false);
                    }
                  }}
                  className="md-btn-primary"
                >
                  {testingGroup ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
                  测速当前分组
                </button>
              </div>

              {/* 地区药丸筛选 */}
              <div className="flex flex-wrap items-center gap-1.5">
                {REGION_CHIPS.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => setRegion(c.id)}
                    className={region === c.id ? 'tonal-pill-active !py-1 !text-[11px]' : 'tonal-pill !py-1 !text-[11px]'}
                  >
                    {c.label}
                  </button>
                ))}
                {!isSelector && (
                  <span className="ml-auto text-[11px] text-[var(--text-muted)]">
                    自动优选（{activeGroup.type}）
                  </span>
                )}
              </div>

              {/* 规整紧凑 3–4 列无重框节点卡片网格 */}
              <div className="grid sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
                {nodes.map((nodeName) => {
                  const info = proxiesMap[nodeName];
                  const active = activeGroup.now === nodeName;
                  const delay = getDelay(nodeName);
                  const dialer = info?.['dialer-proxy'] || info?.dialerProxy;
                  const delayColor =
                    delay == null
                      ? 'text-[var(--text-muted)]'
                      : delay === 0 || delay >= 600
                        ? 'text-rose-500'
                        : delay < 200
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-amber-600 dark:text-amber-400';

                  return (
                    <div
                      key={nodeName}
                      onClick={async () => {
                        if (!isSelector || switchingNode) return;
                        setSwitchingNode(nodeName);
                        try {
                          await onSwitchProxy(activeGroupName, nodeName);
                        } finally {
                          setSwitchingNode(null);
                        }
                      }}
                      className={`rounded-2xl p-3.5 transition-all flex items-center justify-between gap-2 ${
                        isSelector ? 'cursor-pointer' : ''
                      } ${
                        active
                          ? 'bg-[var(--primary-container)] text-[var(--on-primary-container)] ring-1 ring-[var(--primary)]/35'
                          : 'tonal-block hover:bg-[var(--surface-hover)]'
                      }`}
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="text-xs font-medium truncate flex items-center gap-1.5" title={nodeName}>
                          {active && <Check className="h-3.5 w-3.5 shrink-0" />}
                          <span className="truncate">{nodeName}</span>
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5 text-[10px] opacity-75">
                          {info?.type && <span>{info.type}</span>}
                          {dialer && <span className="text-amber-700 dark:text-amber-300">· 链式 {dialer}</span>}
                        </div>
                      </div>

                      <div className="shrink-0 flex items-center gap-0.5">
                        {onInspectNode && (
                          <button
                            type="button"
                            title="查看历史趋势与稳定性"
                            aria-label={`查看 ${nodeName} 历史趋势`}
                            onClick={(e) => {
                              e.stopPropagation();
                              onInspectNode(nodeName, info?.type ? `${info.type} · ${activeGroupName}` : activeGroupName);
                            }}
                            className="rounded-full p-1 text-[var(--text-muted)] hover:text-[var(--primary)] hover:bg-black/5 dark:hover:bg-white/10 cursor-pointer"
                          >
                            <Activity className="h-3.5 w-3.5" />
                          </button>
                        )}
                        <button
                          type="button"
                          title="单节点测速"
                          onClick={async (e) => {
                            e.stopPropagation();
                            setTestingNode(nodeName);
                            try {
                              await onTestSingleDelay(nodeName);
                            } finally {
                              setTestingNode(null);
                            }
                          }}
                          className={`rounded-full px-2 py-0.5 text-[11px] font-mono tabular hover:bg-black/5 dark:hover:bg-white/10 cursor-pointer ${delayColor}`}
                        >
                          {testingNode === nodeName ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <span>{delay == null ? '-' : delay === 0 ? '超时' : `${delay}ms`}</span>
                          )}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
