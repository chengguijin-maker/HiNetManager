import { useMemo, useState } from 'react';
import {
  AlertCircle,
  Check,
  ExternalLink,
  Gauge,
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

  const activeGroupName = selectedGroup && groups.some((g) => g.name === selectedGroup)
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
  const isSelector = !activeGroup?.type || activeGroup.type.toLowerCase() === 'selector' || activeGroup.type.toLowerCase() === 'select';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">代理与策略组</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            全策略组动态展示 · 切节点实时生效 · 测速兼容大组高并发超时预算
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void onRefreshOverview()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            刷新状态
          </button>
          <a
            href={zashboardUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 px-3 py-1.5 text-xs font-medium hover:opacity-90"
          >
            <ExternalLink className="h-3.5 w-3.5" />
            打开 Zashboard 深度面板
          </a>
        </div>
      </div>

      {/* Concord + Zashboard 501 兼容指引条（对齐 #9 修正项 #4） */}
      {engine === 'concord' && (
        <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-800 dark:text-amber-300 flex items-start gap-2">
          <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold">Concord 内核与 Zashboard 联动提示：</span>
            Zashboard 的「重启内核 / 升级核心」在 Concord 引擎下会返回 HTTP 501，且可能因版本标识误报可更新。重启、切换引擎与热重载请统一使用本控制台。
          </div>
        </div>
      )}

      {/* 策略组切换标签 */}
      <div className="flex flex-wrap gap-2">
        {groups.length === 0 ? (
          <div className="surface-card rounded-2xl p-6 w-full text-center text-xs text-slate-500">
            内核尚未返回策略组数据，请检查核心是否正在运行或点击右上角刷新。
          </div>
        ) : (
          groups.map(({ name, entry }) => {
            const active = name === activeGroupName;
            return (
              <button
                key={name}
                type="button"
                onClick={() => setSelectedGroup(name)}
                className={`rounded-xl border px-3.5 py-2 text-left transition-all cursor-pointer ${
                  active
                    ? 'border-blue-500 bg-blue-500/12 shadow-xs'
                    : 'surface-card hover:border-slate-400 dark:hover:border-slate-600'
                }`}
              >
                <div className="flex items-center gap-2 text-xs font-semibold">
                  <span>{name}</span>
                  <span className="rounded-full bg-slate-200/80 dark:bg-slate-700 px-1.5 py-0.5 text-[10px] font-normal">
                    {entry.all?.length || 0}
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 truncate max-w-[180px]">
                  当前: {entry.now || '-'}
                </div>
              </button>
            );
          })
        )}
      </div>

      {/* 节点筛选与测速工具栏 */}
      {activeGroup && (
        <div className="surface-card rounded-2xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[220px]">
              <div className="relative flex-1 max-w-xs">
                <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="搜索节点名称..."
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 pl-8 pr-3 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/40"
                />
              </div>
              <button
                type="button"
                onClick={() => setSortByDelay((v) => !v)}
                className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-xs cursor-pointer ${
                  sortByDelay
                    ? 'border-blue-500 bg-blue-500/10 text-blue-600 dark:text-blue-400 font-medium'
                    : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300'
                }`}
              >
                <SlidersHorizontal className="h-3.5 w-3.5" />
                按延迟排序
              </button>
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
              className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white px-3.5 py-1.5 text-xs font-medium disabled:opacity-50 cursor-pointer"
            >
              {testingGroup ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
              测速当前分组
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {REGION_CHIPS.map((c) => (
              <button
                key={c.id}
                type="button"
                onClick={() => setRegion(c.id)}
                className={`rounded-full px-2.5 py-0.5 text-[11px] border transition-colors cursor-pointer ${
                  region === c.id
                    ? 'border-blue-500 bg-blue-500/15 text-blue-700 dark:text-blue-300 font-medium'
                    : 'border-slate-200 dark:border-slate-700 text-slate-500 hover:border-slate-400'
                }`}
              >
                {c.label}
              </button>
            ))}
            {!isSelector && (
              <span className="ml-auto text-[11px] text-slate-400">
                自动策略组（{activeGroup.type}），当前由内核自动优选：{activeGroup.now || '-'}
              </span>
            )}
          </div>

          {/* 节点网格 */}
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-2.5 pt-1">
            {nodes.map((nodeName) => {
              const info = proxiesMap[nodeName];
              const active = activeGroup.now === nodeName;
              const delay = getDelay(nodeName);
              const dialer = info?.['dialer-proxy'] || info?.dialerProxy;
              const delayColor =
                delay == null
                  ? 'text-slate-400'
                  : delay === 0
                    ? 'text-rose-500'
                    : delay < 200
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : delay < 600
                        ? 'text-amber-600 dark:text-amber-400'
                        : 'text-rose-500';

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
                  className={`rounded-xl border p-3 transition-all flex flex-col justify-between gap-2 ${
                    isSelector ? 'cursor-pointer' : ''
                  } ${
                    active
                      ? 'border-emerald-500 bg-emerald-500/10 shadow-xs'
                      : 'surface-muted hover:border-blue-500/60'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-xs font-medium truncate flex items-center gap-1" title={nodeName}>
                        {active && <Check className="h-3.5 w-3.5 text-emerald-500 shrink-0" />}
                        <span className="truncate">{nodeName}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1 mt-1">
                        {info?.type && (
                          <span className="rounded bg-slate-200/70 dark:bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-600 dark:text-slate-300">
                            {info.type}
                          </span>
                        )}
                        {dialer && (
                          <span className="rounded bg-amber-500/15 text-amber-700 dark:text-amber-300 px-1.5 py-0.5 text-[10px]">
                            链式: {dialer}
                          </span>
                        )}
                      </div>
                    </div>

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
                      className={`shrink-0 inline-flex items-center gap-1 rounded-lg px-1.5 py-0.5 text-[11px] font-mono tabular hover:bg-slate-200/60 dark:hover:bg-slate-700/60 cursor-pointer ${delayColor}`}
                    >
                      {testingNode === nodeName ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : (
                        <>
                          <Gauge className="h-3 w-3 opacity-60" />
                          <span>{delay == null ? '-' : delay === 0 ? '超时' : `${delay}ms`}</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
