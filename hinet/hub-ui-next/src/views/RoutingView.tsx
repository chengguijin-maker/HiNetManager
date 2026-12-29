import { useMemo, useState } from 'react';
import {
  Building2,
  ChevronDown,
  ChevronRight,
  Cpu,
  Globe,
  Layers,
  Lock,
  Network,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type {
  AdapterInfo,
  AppListenerItem,
  HinetConfig,
  HinetSchema,
  OverviewData,
} from '../types/hinet';
import { SegmentedControl } from '../components/ui/SegmentedControl';
import { TagInput } from '../components/ui/TagInput';
import { checkAdapterNameCollision, extractHost, isValidCidr, isValidDomain } from '../lib/validators';

interface RoutingViewProps {
  config: HinetConfig;
  schema: HinetSchema | null;
  overview: OverviewData | null;
  adapters: AdapterInfo[];
  degradedSingleNic: boolean;
  officeDns: string[];
  activeProcesses: string[];
  onPatchConfig: (updater: (prev: HinetConfig) => HinetConfig) => void;
  onToast: (type: 'ok' | 'err' | 'info' | 'warn', title: string, detail?: string) => void;
}

const DEFAULT_ROUTE_EXCLUDES = [
  '127.0.0.0/8',
  '192.168.0.0/16',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '100.64.0.0/10',
  '224.0.0.0/4',
  '255.255.255.255/32',
];

const LISTENER_PRESETS: Array<{ label: string; item: AppListenerItem }> = [
  {
    label: '飞书纯办公专道 (:10820)',
    item: { name: 'office-feishu-10820', port: 10820, protocol: 'mixed', target: '🏢 办公内网', lock_target: true, remark: '飞书 / lark-cli 纯办公内网专道' },
  },
  {
    label: 'AI 链式住宅专口 (:10830)',
    item: { name: 'homeport-10830', port: 10830, protocol: 'mixed', target: '🏠 静态住宅出口', lock_target: true, remark: 'Claude / AI 静态住宅固定专口' },
  },
  {
    label: '海外高速代理专口 (:10840)',
    item: { name: 'overseas-10840', port: 10840, protocol: 'mixed', target: '🚀 海外代理', lock_target: true, remark: '终端 / 开发工具专用海外口' },
  },
  {
    label: '国内物理直连专口 (:10850)',
    item: { name: 'direct-10850', port: 10850, protocol: 'mixed', target: '🌐 互联网直连', lock_target: true, remark: '绕过代理强制 NET 物理直连' },
  },
];

const PUBLIC_DNS_PRESETS = [
  { label: '阿里 + 腾讯 DNSPod（推荐）', servers: ['223.5.5.5', '119.29.29.29'] },
  { label: '阿里 + 114 DNS', servers: ['223.5.5.5', '114.114.114.114'] },
  { label: '腾讯 + 百度 DNS', servers: ['119.29.29.29', '180.76.76.76'] },
];

const PROXY_DNS_PRESETS = [
  { label: 'Cloudflare + Google DoH（推荐）', servers: ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'] },
  { label: 'Cloudflare + Quad9 DoH', servers: ['https://1.1.1.1/dns-query', 'https://9.9.9.9/dns-query'] },
];

type RuleBucket = 'office' | 'feishu' | 'custom_office' | 'custom_direct' | 'custom_proxy' | 'homeport';

const BUCKET_META: Record<RuleBucket, { label: string; dot: string; tone: string; desc: string }> = {
  custom_direct: { label: 'P4 自定义直连', dot: 'bg-emerald-500', tone: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300', desc: '🌐 互联网直连' },
  custom_proxy: { label: 'P4 自定义代理', dot: 'bg-violet-500', tone: 'bg-violet-500/12 text-violet-700 dark:text-violet-300', desc: '🚀 海外代理' },
  custom_office: { label: 'P4 自定义办公', dot: 'bg-blue-500', tone: 'bg-blue-500/12 text-blue-700 dark:text-blue-300', desc: '🏢 办公内网' },
  office: { label: 'P5 企业办公域', dot: 'bg-blue-500', tone: 'bg-blue-500/12 text-blue-700 dark:text-blue-300', desc: '🏢 办公内网' },
  feishu: { label: 'P5 飞书协同域', dot: 'bg-sky-500', tone: 'bg-sky-500/12 text-sky-700 dark:text-sky-300', desc: '🏢 办公内网' },
  homeport: { label: '链式住宅自定义', dot: 'bg-amber-500', tone: 'bg-amber-500/12 text-amber-700 dark:text-amber-300', desc: '🏠 静态住宅出口' },
};

const RESERVED_PORTS = new Set([17890, 17820, 19090, 19091, 15353]);

export function RoutingView({
  config,
  schema,
  overview,
  adapters,
  degradedSingleNic,
  officeDns,
  activeProcesses,
  onPatchConfig,
  onToast,
}: RoutingViewProps) {
  const isConcord = config.engine === 'concord';
  const adapterNames = useMemo(() => adapters.map((a) => a.name), [adapters]);

  // 动态出口选项
  const dynamicTargets = useMemo(() => {
    const set = new Set<string>([
      '🏢 办公内网',
      '🌐 互联网直连',
      '🚀 海外代理',
      '⚡ 自动测速',
      '🛡️ 故障转移',
      '🏢 办公出口',
    ]);
    if (config.homeport.enabled) {
      set.add('🏠 静态住宅出口');
      set.add(config.homeport.dialer_proxy || '🪜 住宅前置跳板');
    }
    for (const [name, entry] of Object.entries(overview?.kernel?.proxies || {})) {
      if (Array.isArray(entry?.all) && name !== 'GLOBAL') set.add(name);
    }
    return [...set];
  }, [config.homeport.enabled, config.homeport.dialer_proxy, overview]);

  // 低频参数折叠控制（默认全部收起）
  const [p3Open, setP3Open] = useState(false);
  const [tunAdvOpen, setTunAdvOpen] = useState(false);
  const [dnsAdvOpen, setDnsAdvOpen] = useState(false);

  // P2 专道表单
  const [newListener, setNewListener] = useState<{
    name: string;
    port: string;
    protocol: string;
    target: string;
    lock_target: boolean;
    remark: string;
  }>({ name: '', port: '', protocol: 'mixed', target: '🏢 办公内网', lock_target: true, remark: '' });

  // Rule Composer 状态
  const [ruleType, setRuleType] = useState<'domain' | 'cidr'>('domain');
  const [ruleValue, setRuleValue] = useState('');
  const [ruleBucket, setRuleBucket] = useState<RuleBucket>('custom_proxy');
  const [ruleSearch, setRuleSearch] = useState('');
  const [ruleFilterBucket, setRuleFilterBucket] = useState<'all' | RuleBucket>('all');
  const [bulkMode, setBulkMode] = useState(false);
  const [bulkText, setBulkText] = useState('');

  const allRuleRows = useMemo(() => {
    const rows: Array<{ bucket: RuleBucket; value: string }> = [];
    for (const v of config.custom.direct) rows.push({ bucket: 'custom_direct', value: v });
    for (const v of config.custom.proxy) rows.push({ bucket: 'custom_proxy', value: v });
    for (const v of config.custom.office) rows.push({ bucket: 'custom_office', value: v });
    for (const v of config.office_domains) rows.push({ bucket: 'office', value: v });
    for (const v of config.feishu_domains) rows.push({ bucket: 'feishu', value: v });
    for (const v of config.homeport.custom_domains) rows.push({ bucket: 'homeport', value: v });
    const q = ruleSearch.trim().toLowerCase();
    return rows.filter(
      (r) =>
        (ruleFilterBucket === 'all' || r.bucket === ruleFilterBucket) &&
        (!q || r.value.toLowerCase().includes(q) || BUCKET_META[r.bucket].label.toLowerCase().includes(q))
    );
  }, [config, ruleFilterBucket, ruleSearch]);

  const mutateBucket = (bucket: RuleBucket, fn: (arr: string[]) => string[]) => {
    onPatchConfig((prev) => {
      if (bucket === 'custom_direct') return { ...prev, custom: { ...prev.custom, direct: fn(prev.custom.direct) } };
      if (bucket === 'custom_proxy') return { ...prev, custom: { ...prev.custom, proxy: fn(prev.custom.proxy) } };
      if (bucket === 'custom_office') return { ...prev, custom: { ...prev.custom, office: fn(prev.custom.office) } };
      if (bucket === 'office') return { ...prev, office_domains: fn(prev.office_domains) };
      if (bucket === 'feishu') return { ...prev, feishu_domains: fn(prev.feishu_domains) };
      return { ...prev, homeport: { ...prev.homeport, custom_domains: fn(prev.homeport.custom_domains) } };
    });
  };

  const handleAddRule = () => {
    const extracted = extractHost(ruleValue).replace(/^\+?\.?/, '');
    if (!extracted) return onToast('warn', '请输入域名或 IP-CIDR');
    if (ruleType === 'cidr' && !isValidCidr(extracted)) {
      return onToast('err', '无效 CIDR 格式', '示例：198.51.100.0/24');
    }
    if (ruleType === 'domain' && !isValidDomain(extracted) && !isValidCidr(extracted)) {
      return onToast('err', '无效域名格式', `请检查输入: ${extracted}`);
    }
    mutateBucket(ruleBucket, (arr) => (arr.includes(extracted) ? arr : [...arr, extracted]));
    setRuleValue('');
  };

  const handleMoveRule = (from: RuleBucket, to: RuleBucket, value: string) => {
    if (from === to) return;
    mutateBucket(from, (arr) => arr.filter((x) => x !== value));
    mutateBucket(to, (arr) => (arr.includes(value) ? arr : [...arr, value]));
  };

  const handleBulkImport = () => {
    const items = bulkText
      .split(/[\r\n,]+/)
      .map((s) => extractHost(s).replace(/^\+?\.?/, ''))
      .filter((s) => isValidDomain(s) || isValidCidr(s));
    if (!items.length) return onToast('warn', '未识别到有效域名或 CIDR');
    mutateBucket(ruleBucket, (arr) => [...new Set([...arr, ...items])]);
    setBulkText('');
    setBulkMode(false);
    onToast('ok', `已批量加入 ${items.length} 条规则至 ${BUCKET_META[ruleBucket].label}`);
  };

  const listenerPortNum = Number(newListener.port);
  const listenerPortConflict =
    Boolean(newListener.port) &&
    (RESERVED_PORTS.has(listenerPortNum) ||
      config.app_listeners.some((l) => Number(l.port) === listenerPortNum));
  const listenerNameCollision = checkAdapterNameCollision(newListener.name, adapterNames);

  const handleAddListener = () => {
    const name = newListener.name.trim();
    const port = Number(newListener.port);
    if (!name || !Number.isInteger(port) || port < 1 || port > 65535) {
      return onToast('err', '请输入有效的专道名称和端口 (1-65535)');
    }
    if (listenerPortConflict) return onToast('err', `端口 ${port} 已被系统或已有专道占用`);
    if (listenerNameCollision) return onToast('err', listenerNameCollision);

    onPatchConfig((prev) => ({
      ...prev,
      app_listeners: [
        ...prev.app_listeners,
        {
          name,
          port,
          protocol: newListener.protocol || 'mixed',
          target: newListener.target,
          lock_target: newListener.lock_target,
          remark: newListener.remark.trim(),
        },
      ],
    }));
    setNewListener({ name: '', port: '', protocol: 'mixed', target: '🏢 办公内网', lock_target: true, remark: '' });
  };

  const processSuggestions = useMemo(() => {
    const base = ['Feishu.exe', 'HiChat3.0.exe', 'WeChat.exe', 'Code.exe', 'Cursor.exe', 'msedge.exe', 'chrome.exe'];
    return [...new Set([...activeProcesses, ...base])];
  }, [activeProcesses]);

  const dnsPolicyCount = overview?.runtimeDnsSummary?.policyCount ?? 0;

  return (
    <div className="space-y-5">
      {/* 顶行：极简标题 + 双网卡状态胶囊 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-lg sm:text-xl font-semibold tracking-tight text-[var(--text-primary)]">
          分流与规则管理
        </h1>
        {degradedSingleNic ? (
          <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/12 text-rose-600 dark:text-rose-300 px-3 py-1 text-xs font-medium">
            <ShieldAlert className="h-3.5 w-3.5" />
            办公网卡离线 · fail-closed 已拒绝办公域防外泄
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 px-3 py-1 text-xs font-medium">
            <ShieldCheck className="h-3.5 w-3.5" />
            双网卡隔离在线
          </span>
        )}
      </div>

      {/* 块 1：双网卡实时绑定 */}
      <div className="tonal-card p-5 space-y-3.5">
        <div className="text-sm font-semibold flex items-center gap-2 text-[var(--text-primary)]">
          <Network className="h-4 w-4 text-[var(--primary)]" />
          双网卡实时绑定
        </div>

        <div className="grid sm:grid-cols-2 gap-3.5">
          <div className="tonal-block p-3.5 space-y-2">
            <label className="text-xs font-medium text-[var(--text-secondary)] flex items-center gap-1.5">
              <Building2 className="h-3.5 w-3.5 text-blue-500" />
              办公内网网卡（office_if）
            </label>
            <select
              value={config.office_if || ''}
              onChange={(e) => onPatchConfig((p) => ({ ...p, office_if: e.target.value }))}
              className="md-input w-full bg-[var(--surface-1)]"
            >
              <option value="">自动探测</option>
              {adapters.map((a) => (
                <option key={a.name} value={a.name}>
                  [{a.status}] {a.name} {a.ipv4 ? `· ${a.ipv4}` : ''}
                </option>
              ))}
            </select>
            <div className="text-[11px] text-[var(--text-muted)] font-mono">
              企业 DNS: {officeDns.length ? officeDns.join(', ') : degradedSingleNic ? 'rcode://refused' : '自动探测'}
            </div>
          </div>

          <div className="tonal-block p-3.5 space-y-2">
            <label className="text-xs font-medium text-[var(--text-secondary)] flex items-center gap-1.5">
              <Globe className="h-3.5 w-3.5 text-emerald-500" />
              公网出口网卡（public_if）
            </label>
            <select
              value={config.public_if || ''}
              onChange={(e) => onPatchConfig((p) => ({ ...p, public_if: e.target.value }))}
              className="md-input w-full bg-[var(--surface-1)]"
            >
              <option value="">自动探测</option>
              {adapters.map((a) => (
                <option key={a.name} value={a.name}>
                  [{a.status}] {a.name} {a.ipv4 ? `· ${a.ipv4}` : ''}
                </option>
              ))}
            </select>
            <div className="text-[11px] text-[var(--text-muted)] tabular">
              在线探测 {adapters.length} 张网卡 · 订阅节点自动绑定此口
            </div>
          </div>
        </div>
      </div>

      {/* 块 2：Rule Composer 结构化规则组合器（独立主位卡片） */}
      <div className="tonal-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-[var(--primary)]" />
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">分流规则组合器</h2>
            <span className="tonal-pill py-0.5 text-[11px] tabular cursor-default">
              {allRuleRows.length} 条
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={ruleSearch}
                onChange={(e) => setRuleSearch(e.target.value)}
                placeholder="过滤规则..."
                className="md-input pl-8 w-40"
              />
            </div>
            <button
              type="button"
              onClick={() => setBulkMode((v) => !v)}
              className={bulkMode ? 'tonal-pill-active' : 'md-btn-tonal'}
            >
              {bulkMode ? '关闭批量导入' : '批量粘贴导入'}
            </button>
          </div>
        </div>

        {/* 单行结构化 Rule Composer */}
        <div className="grid sm:grid-cols-12 gap-2">
          <select
            value={ruleType}
            onChange={(e) => setRuleType(e.target.value as 'domain' | 'cidr')}
            className="sm:col-span-2 md-input"
          >
            <option value="domain">域名后缀</option>
            <option value="cidr">IP-CIDR</option>
          </select>
          <input
            value={ruleValue}
            onChange={(e) => setRuleValue(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') handleAddRule();
            }}
            placeholder={ruleType === 'cidr' ? '198.51.100.0/24' : '输入域名或粘贴 URL（自动抽 Host）'}
            className="sm:col-span-5 md-input font-mono"
          />
          <select
            value={ruleBucket}
            onChange={(e) => setRuleBucket(e.target.value as RuleBucket)}
            className="sm:col-span-3 md-input"
          >
            {(Object.keys(BUCKET_META) as RuleBucket[]).map((k) => (
              <option key={k} value={k}>
                {BUCKET_META[k].label} ({BUCKET_META[k].desc})
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={handleAddRule}
            className="sm:col-span-2 md-btn-primary"
          >
            <Plus className="h-3.5 w-3.5" />
            添加规则
          </button>
        </div>

        {/* 筛选胶囊条 */}
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => setRuleFilterBucket('all')}
            className={ruleFilterBucket === 'all' ? 'tonal-pill-active' : 'tonal-pill'}
          >
            全部
          </button>
          {(Object.keys(BUCKET_META) as RuleBucket[]).map((k) => (
            <button
              key={k}
              type="button"
              onClick={() => setRuleFilterBucket(k)}
              className={ruleFilterBucket === k ? 'tonal-pill-active' : 'tonal-pill'}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${BUCKET_META[k].dot}`} />
              {BUCKET_META[k].label}
            </button>
          ))}
        </div>

        {bulkMode && (
          <div className="tonal-block p-3.5 space-y-2.5">
            <div className="text-xs text-[var(--text-secondary)]">
              批量加入目标：{BUCKET_META[ruleBucket].label}（每行或逗号分隔）
            </div>
            <textarea
              rows={4}
              value={bulkText}
              onChange={(e) => setBulkText(e.target.value)}
              placeholder={'example.com\nhttps://sub.domain.org/path\n198.51.100.0/24'}
              className="md-input w-full bg-[var(--surface-1)] font-mono"
            />
            <button
              type="button"
              onClick={handleBulkImport}
              className="md-btn-primary"
            >
              解析并加入
            </button>
          </div>
        )}

        {/* 极简规则列表（无外框，极细 divider） */}
        <div className="max-h-72 overflow-y-auto divide-y md-divider">
          {allRuleRows.length === 0 ? (
            <div className="py-6 text-center text-xs text-[var(--text-muted)]">暂无匹配规则</div>
          ) : (
            allRuleRows.map((row) => (
              <div
                key={`${row.bucket}-${row.value}`}
                className="flex flex-wrap items-center justify-between gap-2 py-2.5 px-1 text-xs hover:bg-[var(--surface-2)]/60 rounded-lg transition-colors"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="font-mono text-[var(--text-primary)] truncate">{row.value}</span>
                  <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${BUCKET_META[row.bucket].tone}`}>
                    {BUCKET_META[row.bucket].desc}
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  <select
                    value={row.bucket}
                    onChange={(e) => handleMoveRule(row.bucket, e.target.value as RuleBucket, row.value)}
                    className="md-input py-1 text-[11px]"
                  >
                    {(Object.keys(BUCKET_META) as RuleBucket[]).map((k) => (
                      <option key={k} value={k}>
                        {BUCKET_META[k].label}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    onClick={() => mutateBucket(row.bucket, (arr) => arr.filter((x) => x !== row.value))}
                    className="md-btn-ghost p-1.5 hover:text-rose-500"
                    title="移除规则"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* 块 3：应用与进程路由（P2 默认展开 + P3 默认折叠） */}
      <div className="tonal-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">应用专道与进程路由</h2>
          <span className="text-xs text-[var(--text-muted)] tabular">
            {config.app_listeners.length} 条专道
          </span>
        </div>

        {/* P2 预设胶囊 */}
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-[var(--text-muted)] inline-flex items-center gap-1 mr-1">
            <Sparkles className="h-3 w-3" />
            快捷预设:
          </span>
          {LISTENER_PRESETS.map((pr) => {
            const exists = config.app_listeners.some((l) => Number(l.port) === pr.item.port);
            return (
              <button
                key={pr.item.port}
                type="button"
                disabled={exists}
                onClick={() =>
                  onPatchConfig((p) => ({ ...p, app_listeners: [...p.app_listeners, { ...pr.item }] }))
                }
                className="tonal-pill"
              >
                + {pr.label}
              </button>
            );
          })}
        </div>

        {/* 已有专道列表 */}
        {config.app_listeners.length > 0 && (
          <div className="space-y-2">
            {config.app_listeners.map((l, idx) => (
              <div
                key={`${l.name}-${l.port}`}
                className="tonal-block px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="font-semibold text-[var(--text-primary)]">{l.name}</span>
                  <span className="rounded-full bg-[var(--primary-container)] text-[var(--on-primary-container)] px-2 py-0.5 font-mono text-[11px] tabular">
                    :{l.port}
                  </span>
                  <select
                    value={l.target}
                    onChange={(e) =>
                      onPatchConfig((p) => ({
                        ...p,
                        app_listeners: p.app_listeners.map((x, i) =>
                          i === idx ? { ...x, target: e.target.value } : x
                        ),
                      }))
                    }
                    className="md-input bg-[var(--surface-1)] py-1"
                  >
                    {dynamicTargets.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                  {l.remark && <span className="text-[11px] text-[var(--text-muted)]">{l.remark}</span>}
                </div>
                <button
                  type="button"
                  onClick={() =>
                    onPatchConfig((p) => ({
                      ...p,
                      app_listeners: p.app_listeners.filter((_, i) => i !== idx),
                    }))
                  }
                  className="md-btn-ghost p-1.5 hover:text-rose-500"
                  title="移除专道"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}

        {/* 新增专道行 */}
        <div className="grid sm:grid-cols-12 gap-2">
          <input
            value={newListener.name}
            onChange={(e) => setNewListener((s) => ({ ...s, name: e.target.value }))}
            placeholder="名称 (如 ai-10830)"
            className="sm:col-span-3 md-input"
          />
          <input
            type="number"
            value={newListener.port}
            onChange={(e) => setNewListener((s) => ({ ...s, port: e.target.value }))}
            placeholder="端口"
            className={`sm:col-span-2 md-input font-mono tabular ${
              listenerPortConflict ? '!border-rose-500 text-rose-600 dark:text-rose-400' : ''
            }`}
          />
          <select
            value={newListener.target}
            onChange={(e) => setNewListener((s) => ({ ...s, target: e.target.value }))}
            className="sm:col-span-3 md-input"
          >
            {dynamicTargets.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          <input
            value={newListener.remark}
            onChange={(e) => setNewListener((s) => ({ ...s, remark: e.target.value }))}
            placeholder="备注（可选）"
            className="sm:col-span-2 md-input"
          />
          <button
            type="button"
            onClick={handleAddListener}
            className="sm:col-span-2 md-btn-primary"
          >
            <Plus className="h-3.5 w-3.5" />
            添加专道
          </button>
        </div>
        {listenerPortConflict && (
          <p className="text-[11px] text-rose-500">端口 {listenerPortNum} 与系统端口或已有专道冲突。</p>
        )}
        {listenerNameCollision && <p className="text-[11px] text-rose-500">{listenerNameCollision}</p>}

        {/* P3 进程白名单（默认折叠） */}
        <div className="md-disclosure">
          <button
            type="button"
            onClick={() => setP3Open((v) => !v)}
            className="w-full px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs hover:bg-[var(--surface-hover)] transition-colors cursor-pointer"
          >
            <span className="flex items-center gap-2 font-semibold text-[var(--text-primary)]">
              {p3Open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
              P3 · 进程级白名单
            </span>
            <span className="text-[11px] text-[var(--text-muted)]">
              {config.bypass_processes.length + config.office_processes.length === 0
                ? '空 · 已自动关闭进程扫描零开销'
                : `直连 ${config.bypass_processes.length} / 办公 ${config.office_processes.length}`}
            </span>
          </button>
          {p3Open && (
            <div className="px-4 pb-4 pt-1 grid md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-emerald-700 dark:text-emerald-300">
                  直连放行进程（bypass_processes）
                </div>
                <TagInput
                  values={config.bypass_processes}
                  onChange={(next) => onPatchConfig((p) => ({ ...p, bypass_processes: next }))}
                  placeholder="输入进程名如 WeChat.exe"
                  suggestions={processSuggestions}
                  emptyText="留空不开启进程扫描"
                />
              </div>
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-blue-700 dark:text-blue-300">
                  办公内网进程（office_processes）
                </div>
                <TagInput
                  values={config.office_processes}
                  onChange={(next) => onPatchConfig((p) => ({ ...p, office_processes: next }))}
                  placeholder="输入进程名如 Feishu.exe"
                  suggestions={processSuggestions}
                  emptyText="域名规则已覆盖，通常留空"
                />
              </div>
            </div>
          )}
        </div>
      </div>

      {/* 块 4：TUN & DNS 精简双卡 + 低频高级参数折叠 */}
      <div className="grid lg:grid-cols-2 gap-4">
        {/* TUN 卡片 */}
        <div className="tonal-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold flex items-center gap-2 text-[var(--text-primary)]">
              <Cpu className="h-4 w-4 text-[var(--primary)]" />
              TUN 协议栈
            </h2>
            {isConcord && (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-[var(--primary-container)] text-[var(--on-primary-container)] px-3 py-1 text-[11px] font-medium">
                <Lock className="h-3 w-3" />
                Rust 用户态栈（Concord 内置）
              </span>
            )}
          </div>

          {!isConcord && (
            <SegmentedControl
              size="sm"
              options={(schema?.tunStacks || [
                { id: 'mixed', label: 'Mixed 混合栈', badge: '推荐' },
                { id: 'system', label: 'System 内核栈' },
                { id: 'gvisor', label: 'gVisor 强兼容' },
              ]).map((s) => ({
                value: s.id as HinetConfig['tun']['stack'],
                label: s.label,
                badge: s.badge,
                summary: s.summary,
              }))}
              value={config.tun.stack}
              onChange={(v) => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, stack: v } }))}
            />
          )}

          {/* 低频 TUN 高级参数默认折叠 */}
          <div className="md-disclosure">
            <button
              type="button"
              onClick={() => setTunAdvOpen((v) => !v)}
              className="w-full px-4 py-3 flex items-center justify-between gap-2 text-xs hover:bg-[var(--surface-hover)] transition-colors cursor-pointer"
            >
              <span className="flex items-center gap-2 font-medium text-[var(--text-primary)]">
                {tunAdvOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                TUN 高级参数
              </span>
              <span className="text-[11px] font-mono text-[var(--text-muted)] tabular">
                MTU {config.tun.mtu} · 排除 {config.tun.route_exclude_address.length} 段
              </span>
            </button>

            {tunAdvOpen && (
              <div className="px-4 pb-4 pt-1 space-y-4">
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-[var(--text-secondary)]">
                      MTU <span className="font-mono text-[var(--primary)] tabular">{config.tun.mtu}</span>
                    </span>
                    <div className="flex items-center gap-1.5">
                      {[1280, 1400, 1500].map((v) => (
                        <button
                          key={v}
                          type="button"
                          onClick={() => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, mtu: v } }))}
                          className={config.tun.mtu === v ? 'tonal-pill-active font-mono py-0.5' : 'tonal-pill font-mono py-0.5 bg-[var(--surface-1)]'}
                        >
                          {v}
                        </button>
                      ))}
                    </div>
                  </div>
                  <input
                    type="range"
                    min={1200}
                    max={1500}
                    step={10}
                    value={config.tun.mtu}
                    onChange={(e) => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, mtu: Number(e.target.value) } }))}
                    className="w-full accent-[var(--primary)]"
                  />
                </div>

                <div className="grid grid-cols-2 gap-2 text-xs">
                  {[
                    { key: 'allow_lan', label: '允许局域网 (allow-lan)', checked: config.allow_lan, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, allow_lan: v })) },
                    { key: 'quic', label: '拦截代理 QUIC', checked: config.block_quic_on_proxy, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, block_quic_on_proxy: v })) },
                    { key: 'auto_route', label: 'TUN auto_route', checked: config.tun.auto_route, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, auto_route: v } })) },
                    { key: 'strict_route', label: 'strict_route', checked: config.tun.strict_route, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, strict_route: v } })) },
                    { key: 'gso', label: 'GSO 分段卸载', checked: config.tun.gso, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, gso: v } })) },
                    { key: 'icmp', label: '防 ICMP 自环转发', checked: config.tun.disable_icmp_forwarding, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, disable_icmp_forwarding: v } })) },
                  ].map((sw) => (
                    <label key={sw.key} className="flex items-center gap-2 rounded-xl bg-[var(--surface-1)] px-2.5 py-2 cursor-pointer text-[var(--text-primary)]">
                      <input
                        type="checkbox"
                        checked={sw.checked}
                        onChange={(e) => sw.onChange(e.target.checked)}
                        className="accent-[var(--primary)]"
                      />
                      <span className="truncate">{sw.label}</span>
                    </label>
                  ))}
                </div>

                <div className="space-y-1.5">
                  <div className="text-xs font-medium text-[var(--text-secondary)]">
                    路由排除网段（route_exclude_address）
                  </div>
                  <TagInput
                    values={config.tun.route_exclude_address}
                    onChange={(next) => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, route_exclude_address: next } }))}
                    placeholder="输入 CIDR 回车添加，如 10.0.0.0/8"
                    validate={(v) => (isValidCidr(v) ? null : `无效 CIDR: ${v}`)}
                    defaultValues={DEFAULT_ROUTE_EXCLUDES}
                  />
                </div>
              </div>
            )}
          </div>
        </div>

        {/* DNS 与 Sniffer 卡片 */}
        <div className="tonal-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">DNS 防投毒</h2>
            <span
              className="inline-flex items-center gap-1 rounded-full bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 px-2.5 py-1 text-[11px] font-medium tabular"
              title="强制锁定 redir-host 返回真实 IP 以兼容 WSL2 mirrored dnsTunneling"
            >
              <Lock className="h-3 w-3" />
              redir-host（WSL2 必选）· Policy {dnsPolicyCount} 条
            </span>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-medium text-[var(--text-secondary)]">国内直连 DNS</span>
              <select
                defaultValue=""
                onChange={(e) => {
                  const found = PUBLIC_DNS_PRESETS.find((p) => p.label === e.target.value);
                  if (found) onPatchConfig((p) => ({ ...p, dns: { ...p.dns, public_nameservers: [...found.servers] } }));
                }}
                className="md-input py-1 text-[11px]"
              >
                <option value="">套用预设模板...</option>
                {PUBLIC_DNS_PRESETS.map((p) => (
                  <option key={p.label} value={p.label}>
                    {p.label}
                  </option>
                ))}
              </select>
            </div>
            <TagInput
              values={config.dns.public_nameservers}
              onChange={(next) => {
                if (!next.length) return onToast('warn', '至少保留 1 条国内 DNS');
                onPatchConfig((p) => ({ ...p, dns: { ...p.dns, public_nameservers: next } }));
              }}
              placeholder="输入国内 DNS IP 回车添加"
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-medium text-[var(--text-secondary)]">海外防污染 DoH</span>
              <select
                defaultValue=""
                onChange={(e) => {
                  const found = PROXY_DNS_PRESETS.find((p) => p.label === e.target.value);
                  if (found) onPatchConfig((p) => ({ ...p, dns: { ...p.dns, proxy_nameservers: [...found.servers] } }));
                }}
                className="md-input py-1 text-[11px]"
              >
                <option value="">套用 DoH 预设...</option>
                {PROXY_DNS_PRESETS.map((p) => (
                  <option key={p.label} value={p.label}>
                    {p.label}
                  </option>
                ))}
              </select>
            </div>
            <TagInput
              values={config.dns.proxy_nameservers}
              onChange={(next) => {
                if (!next.length) return onToast('warn', '至少保留 1 条海外 DoH');
                onPatchConfig((p) => ({ ...p, dns: { ...p.dns, proxy_nameservers: next } }));
              }}
              placeholder="输入 https://.../dns-query 回车添加"
            />
          </div>

          {/* 低频 DNS 监听与 Sniffer 嗅探默认折叠 */}
          <div className="md-disclosure">
            <button
              type="button"
              onClick={() => setDnsAdvOpen((v) => !v)}
              className="w-full px-4 py-3 flex items-center justify-between gap-2 text-xs hover:bg-[var(--surface-hover)] transition-colors cursor-pointer"
            >
              <span className="flex items-center gap-2 font-medium text-[var(--text-primary)]">
                {dnsAdvOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                DNS 监听与 Sniffer 嗅探
              </span>
              <span className="text-[11px] font-mono text-[var(--text-muted)]">
                {config.sniffer.enable ? 'Sniffer 开' : 'Sniffer 关'} · {config.dns.listen}
              </span>
            </button>

            {dnsAdvOpen && (
              <div className="px-4 pb-4 pt-1 space-y-3.5 text-xs">
                <div className="flex flex-wrap items-center gap-3">
                  <label className="flex items-center gap-1.5 cursor-pointer text-[var(--text-primary)]">
                    <input
                      type="checkbox"
                      checked={config.dns.respect_rules}
                      onChange={(e) => onPatchConfig((p) => ({ ...p, dns: { ...p.dns, respect_rules: e.target.checked } }))}
                      className="accent-[var(--primary)]"
                    />
                    respect_rules
                  </label>
                  <input
                    value={config.dns.listen}
                    onChange={(e) => onPatchConfig((p) => ({ ...p, dns: { ...p.dns, listen: e.target.value } }))}
                    className="md-input bg-[var(--surface-1)] font-mono w-40"
                    placeholder="127.0.0.1:15353"
                  />
                </div>

                <div className="flex flex-wrap gap-2">
                  {[
                    { label: '启用 Sniffer', checked: config.sniffer.enable, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, sniffer: { ...p.sniffer, enable: v } })) },
                    { label: 'force_dns_mapping', checked: config.sniffer.force_dns_mapping, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, sniffer: { ...p.sniffer, force_dns_mapping: v } })) },
                    { label: 'parse_pure_ip', checked: config.sniffer.parse_pure_ip, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, sniffer: { ...p.sniffer, parse_pure_ip: v } })) },
                  ].map((item) => (
                    <label key={item.label} className="flex items-center gap-1.5 rounded-xl bg-[var(--surface-1)] px-2.5 py-1.5 cursor-pointer text-[var(--text-primary)]">
                      <input type="checkbox" checked={item.checked} onChange={(e) => item.onChange(e.target.checked)} className="accent-[var(--primary)]" />
                      {item.label}
                    </label>
                  ))}
                </div>

                <div className="space-y-1.5">
                  <div className="text-xs font-medium text-[var(--text-secondary)]">跳过嗅探域名（skip_domains）</div>
                  <TagInput
                    values={config.sniffer.skip_domains}
                    onChange={(next) => onPatchConfig((p) => ({ ...p, sniffer: { ...p.sniffer, skip_domains: next } }))}
                    placeholder="如 +.hisense.com"
                    defaultValues={['Mijia Cloud', '+.hisense.com', '+.hisense.ad', '+.msftconnecttest.com', '+.msftncsi.com']}
                  />
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* 底部一行兜底策略摘要（合并原 P1 + P6） */}
      <div className="tonal-block px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--text-secondary)]">
        <span>
          <strong className="text-[var(--text-primary)] font-medium">P1 本机回环与私网</strong> 最高优直达
        </span>
        <span>
          <strong className="text-[var(--text-primary)] font-medium">P6 兜底策略</strong> 国内（cn-domain / cn-ip）→ NET 直连 · 其余 → 🚀 海外代理
        </span>
      </div>
    </div>
  );
}
