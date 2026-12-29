import { useMemo, useState } from 'react';
import {
  Building2,
  ChevronDown,
  ChevronRight,
  Cpu,
  Globe,
  Info,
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
  '255.255.255.32/32'.replace('255.255.255.32/32', '255.255.255.255/32'),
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

const BUCKET_META: Record<RuleBucket, { label: string; color: string; desc: string }> = {
  custom_direct: { label: 'P4 自定义直连', color: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30', desc: '🌐 互联网直连' },
  custom_proxy: { label: 'P4 自定义代理', color: 'bg-violet-500/15 text-violet-700 dark:text-violet-300 border-violet-500/30', desc: '🚀 海外代理' },
  custom_office: { label: 'P4 自定义办公', color: 'bg-blue-500/15 text-blue-700 dark:text-blue-300 border-blue-500/30', desc: '🏢 办公内网' },
  office: { label: 'P5 企业办公域', color: 'bg-blue-500/15 text-blue-700 dark:text-blue-300 border-blue-500/30', desc: '🏢 办公内网 + #办公 DNS' },
  feishu: { label: 'P5 飞书协同域', color: 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30', desc: '🏢 办公内网 + #办公 DNS' },
  homeport: { label: '链式住宅自定义', color: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30', desc: '🏠 静态住宅出口' },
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

  // 动态出口选项（不再硬编码死列表）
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

  // P1-P6 折叠控制（默认展开 P2/P4）
  const [openLayers, setOpenLayers] = useState<Record<string, boolean>>({ P2: true, P4: true });
  const toggleLayer = (id: string) => setOpenLayers((prev) => ({ ...prev, [id]: !prev[id] }));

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
      <div>
        <h1 className="text-lg font-semibold tracking-tight">分流与规则管理</h1>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          双网卡实时绑定 · 结构化规则组合器（零手写纯文本） · P1–P6 管道与 DNS 防投毒
        </p>
      </div>

      {/* 1. 双网卡实时探测与绑定卡片 */}
      <div className="surface-card rounded-2xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold flex items-center gap-2">
            <Network className="h-4 w-4 text-blue-500" />
            双网卡实时绑定与隔离状态
          </div>
          {degradedSingleNic ? (
            <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 text-rose-600 dark:text-rose-300 px-2.5 py-0.5 text-xs font-medium">
              <ShieldAlert className="h-3.5 w-3.5" />
              办公网卡离线 · fail-closed 已拒绝办公域防外泄
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 px-2.5 py-0.5 text-xs font-medium">
              <ShieldCheck className="h-3.5 w-3.5" />
              双网卡隔离在线
            </span>
          )}
        </div>

        <div className="grid sm:grid-cols-2 gap-3">
          <div className="rounded-xl p-3 surface-muted space-y-1.5">
            <label className="text-xs font-medium text-blue-700 dark:text-blue-300 flex items-center gap-1.5">
              <Building2 className="h-3.5 w-3.5" />
              🏢 办公内网网卡（office_if）
            </label>
            <select
              value={config.office_if || ''}
              onChange={(e) => onPatchConfig((p) => ({ ...p, office_if: e.target.value }))}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs"
            >
              <option value="">自动探测（按设备网卡事实）</option>
              {adapters.map((a) => (
                <option key={a.name} value={a.name}>
                  [{a.status}] {a.name} {a.ipv4 ? `· ${a.ipv4}` : ''}
                </option>
              ))}
            </select>
            <div className="text-[11px] text-slate-500">
              企业 DNS: {officeDns.length ? officeDns.join(', ') : degradedSingleNic ? 'rcode://refused (离线保护)' : '自动探测'}
            </div>
          </div>

          <div className="rounded-xl p-3 surface-muted space-y-1.5">
            <label className="text-xs font-medium text-emerald-700 dark:text-emerald-300 flex items-center gap-1.5">
              <Globe className="h-3.5 w-3.5" />
              🌐 公网出口网卡（public_if）
            </label>
            <select
              value={config.public_if || ''}
              onChange={(e) => onPatchConfig((p) => ({ ...p, public_if: e.target.value }))}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs"
            >
              <option value="">自动探测（按设备网卡事实）</option>
              {adapters.map((a) => (
                <option key={a.name} value={a.name}>
                  [{a.status}] {a.name} {a.ipv4 ? `· ${a.ipv4}` : ''}
                </option>
              ))}
            </select>
            <div className="text-[11px] text-slate-500">
              在线探测网卡共 {adapters.length} 张 · 所有订阅节点自动绑定此公网口防回环
            </div>
          </div>
        </div>
      </div>

      {/* 2. 入口性能与 TUN 引擎（按 Concord / Mihomo 条件渲染） */}
      <div className="surface-card rounded-2xl p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold flex items-center gap-2">
            <Cpu className="h-4 w-4 text-indigo-500" />
            TUN 协议栈与入口性能参数
          </div>
          {isConcord ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-indigo-500/35 bg-indigo-500/12 text-indigo-700 dark:text-indigo-300 px-3 py-1 text-xs font-medium">
              <Lock className="h-3 w-3" />
              Rust 用户态栈（Concord 内置，自动忽略 gvisor/mixed/system）
            </span>
          ) : (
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
        </div>

        <div className="grid md:grid-cols-2 gap-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3">
              <div className="text-xs font-medium">
                TUN MTU <span className="font-mono text-blue-600 dark:text-blue-400 tabular">{config.tun.mtu}</span>
              </div>
              <div className="flex items-center gap-1.5">
                {[1280, 1400, 1500].map((v) => (
                  <button
                    key={v}
                    type="button"
                    onClick={() => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, mtu: v } }))}
                    className={`rounded-md px-2 py-0.5 text-[11px] font-mono border cursor-pointer ${
                      config.tun.mtu === v
                        ? 'border-blue-500 bg-blue-500/15 text-blue-600 dark:text-blue-300'
                        : 'border-slate-300 dark:border-slate-700 text-slate-500'
                    }`}
                  >
                    {v}{v === 1400 ? ' 推荐' : ''}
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
              className="w-full accent-blue-600"
            />
            <div className="grid grid-cols-2 gap-2 text-xs">
              {[
                { key: 'allow_lan', label: '允许局域网 (allow-lan)', checked: config.allow_lan, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, allow_lan: v })) },
                { key: 'quic', label: '拦截代理 QUIC (UDP 443)', checked: config.block_quic_on_proxy, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, block_quic_on_proxy: v })) },
                { key: 'auto_route', label: 'TUN auto_route', checked: config.tun.auto_route, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, auto_route: v } })) },
                { key: 'strict_route', label: 'strict_route (双网卡慎开)', checked: config.tun.strict_route, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, strict_route: v } })) },
                { key: 'gso', label: 'GSO 通用分段卸载', checked: config.tun.gso, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, gso: v } })) },
                { key: 'icmp', label: '防 ICMP 自环转发（必开）', checked: config.tun.disable_icmp_forwarding, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, tun: { ...p.tun, disable_icmp_forwarding: v } })) },
              ].map((sw) => (
                <label key={sw.key} className="flex items-center gap-2 rounded-lg p-2 surface-muted cursor-pointer">
                  <input
                    type="checkbox"
                    checked={sw.checked}
                    onChange={(e) => sw.onChange(e.target.checked)}
                    className="accent-blue-600"
                  />
                  <span className="truncate">{sw.label}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-xs font-medium text-slate-600 dark:text-slate-300">
              TUN 路由排除网段（route_exclude_address）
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
      </div>

      {/* 3. P1–P6 分流管道折叠视图 + 结构化编辑器 */}
      <div className="surface-card rounded-2xl p-4 space-y-3">
        <div className="text-sm font-semibold flex items-center gap-2">
          <Layers className="h-4 w-4 text-blue-500" />
          P1–P6 优先级分流管道（点击展开对应层配置）
        </div>

        <div className="space-y-2">
          {/* P1 */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div>
              <span className="font-semibold mr-2">P1 · 本机回环与私网段</span>
              <span className="text-slate-500">localhost / 127.0.0.0/8 / 192.168/16 / 10/8 / 172.16/12</span>
            </div>
            <span className="rounded-full px-2.5 py-0.5 text-[11px] bg-slate-200/80 dark:bg-slate-800">
              最高优直达，永不绕行代理
            </span>
          </div>

          {/* P2 应用专道 */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden">
            <button
              type="button"
              onClick={() => toggleLayer('P2')}
              className="w-full px-3.5 py-2.5 flex items-center justify-between text-xs hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer"
            >
              <div className="flex items-center gap-2">
                {openLayers.P2 ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                <span className="font-semibold">P2 · 应用专属入口（app_listeners）</span>
                <span className="rounded-full bg-blue-500/15 text-blue-700 dark:text-blue-300 px-2 py-0.5 text-[10px]">
                  {config.app_listeners.length} 条专道
                </span>
              </div>
              <span className="text-slate-500 hidden sm:inline">本地端口直锁固定出口，不受切组影响</span>
            </button>

            {openLayers.P2 && (
              <div className="border-t border-slate-200 dark:border-slate-800 p-3.5 space-y-3">
                {/* 一键预设模板 */}
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-slate-400 flex items-center gap-1">
                    <Sparkles className="h-3 w-3" />
                    一键预设专道:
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
                        className="rounded-full border border-slate-300 dark:border-slate-700 px-2.5 py-0.5 text-[11px] hover:border-blue-500 hover:text-blue-600 disabled:opacity-40 cursor-pointer"
                      >
                        + {pr.label}
                      </button>
                    );
                  })}
                </div>

                {/* 已有专道列表 */}
                <div className="space-y-1.5">
                  {config.app_listeners.map((l, idx) => (
                    <div
                      key={`${l.name}-${l.port}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl p-2.5 surface-muted text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold">{l.name}</span>
                        <span className="rounded bg-blue-500/15 text-blue-700 dark:text-blue-300 px-1.5 py-0.5 font-mono text-[11px] tabular">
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
                          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-0.5 text-xs"
                        >
                          {dynamicTargets.map((t) => (
                            <option key={t} value={t}>
                              {t}
                            </option>
                          ))}
                        </select>
                        {l.remark && <span className="text-[11px] text-slate-500">{l.remark}</span>}
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          onPatchConfig((p) => ({
                            ...p,
                            app_listeners: p.app_listeners.filter((_, i) => i !== idx),
                          }))
                        }
                        className="text-slate-400 hover:text-rose-500 cursor-pointer p-1"
                        title="移除专道"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>

                {/* 新增专道组合行 */}
                <div className="grid sm:grid-cols-12 gap-2 pt-1">
                  <input
                    value={newListener.name}
                    onChange={(e) => setNewListener((s) => ({ ...s, name: e.target.value }))}
                    placeholder="名称 (如 ai-10830)"
                    className="sm:col-span-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
                  />
                  <input
                    type="number"
                    value={newListener.port}
                    onChange={(e) => setNewListener((s) => ({ ...s, port: e.target.value }))}
                    placeholder="端口"
                    className={`sm:col-span-2 rounded-lg border px-2.5 py-1.5 text-xs font-mono tabular bg-white dark:bg-slate-900 ${
                      listenerPortConflict ? 'border-rose-500 text-rose-600' : 'border-slate-300 dark:border-slate-700'
                    }`}
                  />
                  <select
                    value={newListener.target}
                    onChange={(e) => setNewListener((s) => ({ ...s, target: e.target.value }))}
                    className="sm:col-span-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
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
                    className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
                  />
                  <button
                    type="button"
                    onClick={handleAddListener}
                    className="sm:col-span-2 inline-flex items-center justify-center gap-1 rounded-lg bg-blue-600 hover:bg-blue-700 text-white px-3 py-1.5 text-xs font-medium cursor-pointer"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    添加专道
                  </button>
                </div>
                {listenerPortConflict && (
                  <p className="text-[11px] text-rose-500">端口 {listenerPortNum} 与系统端口或已有专道冲突。</p>
                )}
                {listenerNameCollision && <p className="text-[11px] text-rose-500">{listenerNameCollision}</p>}
              </div>
            )}
          </div>

          {/* P3 进程白名单 */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden">
            <button
              type="button"
              onClick={() => toggleLayer('P3')}
              className="w-full px-3.5 py-2.5 flex items-center justify-between text-xs hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer"
            >
              <div className="flex items-center gap-2">
                {openLayers.P3 ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                <span className="font-semibold">P3 · 进程级白名单（活跃进程自动补全）</span>
                <span className="rounded-full bg-slate-200/80 dark:bg-slate-800 px-2 py-0.5 text-[10px]">
                  {config.bypass_processes.length + config.office_processes.length === 0
                    ? '空 · 已自动关闭进程扫描零开销'
                    : `直连 ${config.bypass_processes.length} / 办公 ${config.office_processes.length}`}
                </span>
              </div>
            </button>
            {openLayers.P3 && (
              <div className="border-t border-slate-200 dark:border-slate-800 p-3.5 grid md:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <div className="text-xs font-medium text-emerald-700 dark:text-emerald-300">
                    直连放行进程（bypass_processes → 🌐 互联网直连）
                  </div>
                  <TagInput
                    values={config.bypass_processes}
                    onChange={(next) => onPatchConfig((p) => ({ ...p, bypass_processes: next }))}
                    placeholder="输入进程名如 WeChat.exe 或点下方活跃进程"
                    suggestions={processSuggestions}
                    emptyText="留空则不开启进程表遍历（推荐）"
                  />
                </div>
                <div className="space-y-1.5">
                  <div className="text-xs font-medium text-blue-700 dark:text-blue-300">
                    办公内网进程（office_processes → 🏢 办公内网）
                  </div>
                  <TagInput
                    values={config.office_processes}
                    onChange={(next) => onPatchConfig((p) => ({ ...p, office_processes: next }))}
                    placeholder="输入进程名如 Feishu.exe 或点下方快捷芯片"
                    suggestions={processSuggestions}
                    emptyText="域名规则已覆盖海信/飞书，通常保持为空"
                  />
                </div>
              </div>
            )}
          </div>

          {/* P4 & P5 结构化规则组合器（彻底替换 7 个 textarea） */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden">
            <button
              type="button"
              onClick={() => toggleLayer('P4')}
              className="w-full px-3.5 py-2.5 flex items-center justify-between text-xs hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer"
            >
              <div className="flex items-center gap-2">
                {openLayers.P4 ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                <span className="font-semibold">P4 & P5 · 结构化分流规则组合器（自定义 / 办公域 / 飞书域）</span>
                <span className="rounded-full bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 px-2 py-0.5 text-[10px]">
                  共 {allRuleRows.length} 条
                </span>
              </div>
              <span className="text-slate-500 hidden sm:inline">支持粘贴 URL 自动抽 Host · 行内切出口</span>
            </button>

            {openLayers.P4 && (
              <div className="border-t border-slate-200 dark:border-slate-800 p-3.5 space-y-3">
                {/* 单行结构化 Rule Composer */}
                <div className="grid sm:grid-cols-12 gap-2">
                  <select
                    value={ruleType}
                    onChange={(e) => setRuleType(e.target.value as 'domain' | 'cidr')}
                    className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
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
                    className="sm:col-span-5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-mono"
                  />
                  <select
                    value={ruleBucket}
                    onChange={(e) => setRuleBucket(e.target.value as RuleBucket)}
                    className="sm:col-span-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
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
                    className="sm:col-span-2 inline-flex items-center justify-center gap-1 rounded-lg bg-blue-600 hover:bg-blue-700 text-white px-3 py-1.5 text-xs font-medium cursor-pointer"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    添加规则
                  </button>
                </div>

                {/* 筛选栏 + 批量模式切换 */}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => setRuleFilterBucket('all')}
                      className={`rounded-full px-2.5 py-0.5 text-[11px] border cursor-pointer ${
                        ruleFilterBucket === 'all'
                          ? 'border-blue-500 bg-blue-500/15 text-blue-700 dark:text-blue-300 font-medium'
                          : 'border-slate-300 dark:border-slate-700 text-slate-500'
                      }`}
                    >
                      全部
                    </button>
                    {(Object.keys(BUCKET_META) as RuleBucket[]).map((k) => (
                      <button
                        key={k}
                        type="button"
                        onClick={() => setRuleFilterBucket(k)}
                        className={`rounded-full px-2.5 py-0.5 text-[11px] border cursor-pointer ${
                          ruleFilterBucket === k
                            ? 'border-blue-500 bg-blue-500/15 text-blue-700 dark:text-blue-300 font-medium'
                            : 'border-slate-300 dark:border-slate-700 text-slate-500'
                        }`}
                      >
                        {BUCKET_META[k].label}
                      </button>
                    ))}
                  </div>

                  <div className="flex items-center gap-2">
                    <div className="relative">
                      <Search className="h-3 w-3 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                      <input
                        value={ruleSearch}
                        onChange={(e) => setRuleSearch(e.target.value)}
                        placeholder="过滤规则..."
                        className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 pl-7 pr-2.5 py-1 text-xs w-40"
                      />
                    </div>
                    <button
                      type="button"
                      onClick={() => setBulkMode((v) => !v)}
                      className="rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-[11px] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                    >
                      {bulkMode ? '关闭批量导入' : '批量粘贴导入'}
                    </button>
                  </div>
                </div>

                {bulkMode && (
                  <div className="rounded-xl p-3 surface-muted space-y-2">
                    <div className="text-[11px] text-slate-500">
                      批量粘贴域名/URL/CIDR（每行或逗号分隔），将一键加入当前所选目标桶：{BUCKET_META[ruleBucket].label}
                    </div>
                    <textarea
                      rows={4}
                      value={bulkText}
                      onChange={(e) => setBulkText(e.target.value)}
                      placeholder={'example.com\nhttps://sub.domain.org/path\n198.51.100.0/24'}
                      className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 p-2 text-xs font-mono"
                    />
                    <button
                      type="button"
                      onClick={handleBulkImport}
                      className="rounded-lg bg-blue-600 text-white px-3 py-1 text-xs font-medium cursor-pointer"
                    >
                      解析并加入
                    </button>
                  </div>
                )}

                {/* 规则行列表 */}
                <div className="max-h-72 overflow-y-auto divide-y divide-slate-200/70 dark:divide-slate-800 rounded-xl border border-slate-200 dark:border-slate-800">
                  {allRuleRows.length === 0 ? (
                    <div className="py-6 text-center text-xs text-slate-400">暂无匹配规则</div>
                  ) : (
                    allRuleRows.map((row) => (
                      <div
                        key={`${row.bucket}-${row.value}`}
                        className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs hover:bg-slate-50/70 dark:hover:bg-slate-800/40"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="font-mono text-slate-800 dark:text-slate-100 truncate">{row.value}</span>
                          <span className={`rounded-full border px-2 py-0.5 text-[10px] ${BUCKET_META[row.bucket].color}`}>
                            {BUCKET_META[row.bucket].desc}
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          <select
                            value={row.bucket}
                            onChange={(e) => handleMoveRule(row.bucket, e.target.value as RuleBucket, row.value)}
                            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-0.5 text-[11px]"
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
                            className="text-slate-400 hover:text-rose-500 cursor-pointer p-1"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>

          {/* P6 */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div>
              <span className="font-semibold mr-2">P6 · 国内直连与海外兜底</span>
              <span className="text-slate-500">NCSI / cn-domain.mrs / cn-ip.mrs / gfw.mrs / MATCH</span>
            </div>
            <span className="rounded-full px-2.5 py-0.5 text-[11px] bg-violet-500/15 text-violet-700 dark:text-violet-300">
              国内 → NET 直连，其余 → 🚀 海外代理
            </span>
          </div>
        </div>
      </div>

      {/* 4. DNS 防投毒与 Sniffer（修复假 fake-ip 下拉与真实 policyCount） */}
      <div className="grid lg:grid-cols-2 gap-4">
        <div className="surface-card rounded-2xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold">DNS 防投毒配置</h2>
            <span
              className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 px-2.5 py-0.5 text-[11px] font-medium"
              title="config.mjs 强制锁定 redir-host 返回真实 IP 以兼容 WSL2 mirrored dnsTunneling，不再展示无效 fake-ip 选项"
            >
              <Lock className="h-3 w-3" />
              redir-host（WSL2 必选）· Policy {dnsPolicyCount} 条
            </span>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-slate-600 dark:text-slate-300">国内直连 DNS（自动绑定公网口）</span>
              <select
                defaultValue=""
                onChange={(e) => {
                  const found = PUBLIC_DNS_PRESETS.find((p) => p.label === e.target.value);
                  if (found) onPatchConfig((p) => ({ ...p, dns: { ...p.dns, public_nameservers: [...found.servers] } }));
                }}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-0.5 text-[11px]"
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
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-slate-600 dark:text-slate-300">海外防污染 DoH</span>
              <select
                defaultValue=""
                onChange={(e) => {
                  const found = PROXY_DNS_PRESETS.find((p) => p.label === e.target.value);
                  if (found) onPatchConfig((p) => ({ ...p, dns: { ...p.dns, proxy_nameservers: [...found.servers] } }));
                }}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-0.5 text-[11px]"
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

          <div className="flex flex-wrap items-center gap-3 pt-1 text-xs">
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={config.dns.respect_rules}
                onChange={(e) => onPatchConfig((p) => ({ ...p, dns: { ...p.dns, respect_rules: e.target.checked } }))}
                className="accent-blue-600"
              />
              respect_rules（DNS 遵循分流防泄漏）
            </label>
            <input
              value={config.dns.listen}
              onChange={(e) => onPatchConfig((p) => ({ ...p, dns: { ...p.dns, listen: e.target.value } }))}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-xs font-mono w-40"
              placeholder="127.0.0.1:15353"
            />
          </div>
        </div>

        <div className="surface-card rounded-2xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Sniffer 流量域名嗅探</h2>
            <span className="text-[11px] text-slate-400 flex items-center gap-1">
              <Info className="h-3.5 w-3.5" />
              补全纯 IP 连接的域名匹配
            </span>
          </div>

          <div className="flex flex-wrap gap-3 text-xs">
            {[
              { label: '启用 Sniffer', checked: config.sniffer.enable, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, sniffer: { ...p.sniffer, enable: v } })) },
              { label: 'force_dns_mapping', checked: config.sniffer.force_dns_mapping, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, sniffer: { ...p.sniffer, force_dns_mapping: v } })) },
              { label: 'parse_pure_ip', checked: config.sniffer.parse_pure_ip, onChange: (v: boolean) => onPatchConfig((p) => ({ ...p, sniffer: { ...p.sniffer, parse_pure_ip: v } })) },
            ].map((item) => (
              <label key={item.label} className="flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 surface-muted cursor-pointer">
                <input type="checkbox" checked={item.checked} onChange={(e) => item.onChange(e.target.checked)} className="accent-blue-600" />
                {item.label}
              </label>
            ))}
          </div>

          <div className="space-y-1.5">
            <div className="text-xs font-medium text-slate-600 dark:text-slate-300">跳过嗅探域名（skip_domains）</div>
            <TagInput
              values={config.sniffer.skip_domains}
              onChange={(next) => onPatchConfig((p) => ({ ...p, sniffer: { ...p.sniffer, skip_domains: next } }))}
              placeholder="如 +.hisense.com"
              defaultValues={['Mijia Cloud', '+.hisense.com', '+.hisense.ad', '+.msftconnecttest.com', '+.msftncsi.com']}
            />
          </div>
        </div>
      </div>
    </div>
  );
}
