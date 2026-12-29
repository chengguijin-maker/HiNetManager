import { useEffect, useMemo, useState } from 'react';
import QRCode from 'qrcode';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ClipboardPaste,
  Copy,
  Download,
  Eye,
  EyeOff,
  Home,
  Loader2,
  QrCode,
  ShieldCheck,
  Sparkles,
  XCircle,
} from 'lucide-react';
import type {
  CredentialItem,
  HinetConfig,
  HomeportGroupId,
  HomeportVerifyResponse,
  OverviewData,
} from '../types/hinet';
import {
  collectSelectedDomains,
  generateHomeportExport,
  HOMEPORT_GROUPS,
  parseResidentialProxyString,
  type ExportTargetClient,
} from '../lib/homeport';
import {
  checkAdapterNameCollision,
  extractHost,
  isIncompatibleDialerProtocol,
  isValidDomain,
} from '../lib/validators';
import { SegmentedControl } from '../components/ui/SegmentedControl';
import { TagInput } from '../components/ui/TagInput';

interface HomeportViewProps {
  config: HinetConfig;
  overview: OverviewData | null;
  credentials: CredentialItem[];
  adapterNames: string[];
  onPatchConfig: (updater: (prev: HinetConfig) => HinetConfig) => void;
  onRunVerify: () => Promise<HomeportVerifyResponse>;
  onToast: (type: 'ok' | 'err' | 'info' | 'warn', title: string, detail?: string) => void;
}

const EXPORT_CLIENTS: Array<{ value: ExportTargetClient; label: string }> = [
  { value: 'flclash', label: 'FlClash 脚本' },
  { value: 'clash-verge', label: 'Verge / Party' },
  { value: 'shadowrocket', label: 'Shadowrocket' },
  { value: 'surge', label: 'Surge' },
  { value: 'yaml', label: 'Mihomo / Concord YAML' },
];

export function HomeportView({
  config,
  overview,
  credentials,
  adapterNames,
  onPatchConfig,
  onRunVerify,
  onToast,
}: HomeportViewProps) {
  const hp = config.homeport;
  const [pasteInput, setPasteInput] = useState('');
  const [authSource, setAuthSource] = useState<'cred' | 'local'>(hp.cred_id ? 'cred' : 'local');
  const [expandedGroup, setExpandedGroup] = useState<HomeportGroupId | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verifyReport, setVerifyReport] = useState<HomeportVerifyResponse | null>(null);

  // 导出模块状态
  const [exportClient, setExportClient] = useState<ExportTargetClient>('flclash');
  const [includeSecret, setIncludeSecret] = useState(false);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [qrCountdown, setQrCountdown] = useState(0);

  const patchHp = (patch: Partial<HinetConfig['homeport']>) => {
    onPatchConfig((prev) => ({
      ...prev,
      homeport: { ...prev.homeport, ...patch },
    }));
  };

  // 可选跳板策略组/节点（排除直连、办公与静态住宅自身防止循环）
  const dialerCandidates = useMemo(() => {
    const out = new Set<string>(['🪜 住宅前置跳板', '⚡ 自动测速', '🛡️ 故障转移', '🚀 海外代理']);
    const proxies = overview?.kernel?.proxies || {};
    for (const [name, entry] of Object.entries(proxies)) {
      if (
        name === 'GLOBAL' ||
        name === 'DIRECT' ||
        name === 'REJECT' ||
        name.includes('直连') ||
        name.includes('办公') ||
        name.includes('回环') ||
        name.includes('局域网') ||
        name === '🏠 静态住宅出口'
      ) {
        continue;
      }
      if (Array.isArray(entry?.all) || entry?.type) {
        out.add(name);
      }
    }
    return [...out];
  }, [overview]);

  const selectedDialerInfo = overview?.kernel?.proxies?.[hp.dialer_proxy];
  const dialerCurrentNode = selectedDialerInfo?.now || hp.dialer_proxy;
  const dialerActualType = overview?.kernel?.proxies?.[dialerCurrentNode]?.type || selectedDialerInfo?.type;
  const dialerProtoWarn = isIncompatibleDialerProtocol(dialerActualType);
  const dialerNameCollision = checkAdapterNameCollision(hp.dialer_proxy, adapterNames);

  const exported = useMemo(
    () => generateHomeportExport(hp, exportClient, includeSecret),
    [hp, exportClient, includeSecret]
  );

  // 防肩窥二维码 30 秒倒计时自动模糊
  useEffect(() => {
    if (qrCountdown <= 0) return;
    const t = window.setInterval(() => {
      setQrCountdown((c) => {
        if (c <= 1) {
          setQrDataUrl(null);
          return 0;
        }
        return c - 1;
      });
    }, 1000);
    return () => window.clearInterval(t);
  }, [qrCountdown]);

  const handleShowQr = async () => {
    try {
      const payload = exported.qrPayload || exported.content.slice(0, 1400);
      const url = await QRCode.toDataURL(payload, { width: 220, margin: 2 });
      setQrDataUrl(url);
      setQrCountdown(30);
    } catch (e) {
      onToast('err', '生成二维码失败', e instanceof Error ? e.message : String(e));
    }
  };

  const handleSmartPaste = () => {
    const parsed = parseResidentialProxyString(pasteInput);
    if (!parsed) {
      onToast('warn', '未能识别代理格式', '支持 socks5://user:pass@host:port、http://... 或 host:port:user:pass');
      return;
    }
    setAuthSource('local');
    patchHp({
      enabled: true,
      protocol: parsed.protocol || hp.protocol,
      server: parsed.server,
      port: parsed.port,
      cred_id: '',
      username: parsed.username ?? hp.username,
      password: parsed.password ?? hp.password,
    });
    setPasteInput('');
    onToast('ok', '已智能拆解住宅代理参数', `${parsed.server}:${parsed.port}`);
  };

  const totalDomainsCount = collectSelectedDomains(hp).length;

  return (
    <div className="space-y-5">
      {/* 标题与总开关 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight flex items-center gap-2">
            <Home className="h-5 w-5 text-amber-500" />
            链式住宅代理（Homeport）
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            高速机场作跳板 → 静态住宅固定出口 → Claude / AI / Google / Stripe 防风控（严格避开 P5 办公内网域）
          </p>
        </div>

        <label className="inline-flex items-center gap-2.5 surface-card rounded-xl px-3.5 py-2 cursor-pointer">
          <span className="text-xs font-semibold">
            {hp.enabled ? '链式住宅已开启' : '链式住宅已停用'}
          </span>
          <input
            type="checkbox"
            checked={hp.enabled}
            onChange={(e) => patchHp({ enabled: e.target.checked })}
            className="h-4 w-4 accent-amber-500 cursor-pointer"
          />
        </label>
      </div>

      {/* 顶部可视化链路卡 */}
      <div className="surface-card rounded-2xl p-4 border-amber-500/30">
        <div className="grid md:grid-cols-[1fr_auto_1.2fr_auto_1.3fr_auto_1.2fr] items-center gap-2.5 text-xs">
          <div className="rounded-xl p-3 surface-muted">
            <div className="text-[10px] text-slate-400">1. 本地应用</div>
            <div className="font-semibold mt-0.5">TUN / 专口</div>
            <div className="text-[11px] text-slate-500 tabular">
              {hp.local_port ? `独立专口 :${hp.local_port}` : '按规则自动接管'}
            </div>
          </div>

          <ArrowRight className="hidden md:block h-4 w-4 text-amber-500 mx-auto" />

          <div className="rounded-xl p-3 bg-violet-500/10 border border-violet-500/30">
            <div className="text-[10px] text-violet-600 dark:text-violet-300">2. 前置跳板 (dialer-proxy)</div>
            <div className="font-semibold mt-0.5 truncate">{hp.dialer_proxy || '🪜 住宅前置跳板'}</div>
            <div className="text-[11px] text-slate-500 truncate">
              当前: {dialerCurrentNode || '未就绪'}
            </div>
          </div>

          <ArrowRight className="hidden md:block h-4 w-4 text-amber-500 mx-auto" />

          <div className="rounded-xl p-3 bg-amber-500/12 border border-amber-500/40">
            <div className="text-[10px] text-amber-700 dark:text-amber-300">3. 静态住宅出口</div>
            <div className="font-semibold mt-0.5 truncate">
              {hp.server ? `${hp.server}:${hp.port || '?'}` : '待填写住宅地址'}
            </div>
            <div className="text-[11px] text-slate-500 uppercase">
              {hp.protocol} · {hp.cred_id ? `cred:${hp.cred_id}` : hp.hasPassword || hp.password ? '凭据已配置' : '无密码'}
            </div>
          </div>

          <ArrowRight className="hidden md:block h-4 w-4 text-amber-500 mx-auto" />

          <div className="rounded-xl p-3 bg-emerald-500/10 border border-emerald-500/30">
            <div className="text-[10px] text-emerald-700 dark:text-emerald-300">4. 风控分流覆盖</div>
            <div className="font-semibold mt-0.5 tabular">{hp.groups.length} 分组 · {totalDomainsCount} 域</div>
            <div className="text-[11px] text-slate-500">办公/飞书域零误伤</div>
          </div>
        </div>
      </div>

      {/* 主配置区 */}
      <div className="grid lg:grid-cols-12 gap-4">
        {/* 左侧：出口参数 + 跳板 + 高级护栏 */}
        <div className="lg:col-span-7 surface-card rounded-2xl p-4 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">静态住宅出口与跳板设置</h2>
            <span className="text-[11px] text-slate-400">零 YAML 手写 · 密码脱敏留存</span>
          </div>

          {/* 智能粘贴解析条 */}
          <div className="rounded-xl border border-amber-500/35 bg-amber-500/8 p-3 space-y-2">
            <div className="text-xs font-medium text-amber-800 dark:text-amber-300 flex items-center gap-1.5">
              <ClipboardPaste className="h-3.5 w-3.5" />
              智能粘贴一键解析（支持 socks5://user:pass@host:port 或 host:port:user:pass）
            </div>
            <div className="flex gap-2">
              <input
                value={pasteInput}
                onChange={(e) => setPasteInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') handleSmartPaste();
                }}
                placeholder="粘贴供应商提供的住宅代理字符串..."
                className="flex-1 rounded-lg border border-amber-400/40 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-mono"
              />
              <button
                type="button"
                onClick={handleSmartPaste}
                className="rounded-lg bg-amber-600 hover:bg-amber-700 text-white px-3 py-1.5 text-xs font-medium cursor-pointer"
              >
                自动填表
              </button>
            </div>
          </div>

          {/* 协议分段器 + 凭据方式 */}
          <div className="grid sm:grid-cols-2 gap-3">
            <div>
              <div className="text-xs font-medium text-slate-600 dark:text-slate-300 mb-1.5">住宅代理协议</div>
              <SegmentedControl
                size="sm"
                options={[
                  { value: 'socks5', label: 'SOCKS5', badge: '推荐' },
                  { value: 'http', label: 'HTTP / HTTPS' },
                ]}
                value={hp.protocol}
                onChange={(v) => patchHp({ protocol: v })}
              />
            </div>

            <div>
              <div className="text-xs font-medium text-slate-600 dark:text-slate-300 mb-1.5">凭据托管方式</div>
              <SegmentedControl
                size="sm"
                options={[
                  { value: 'local', label: '本地脱敏存储' },
                  { value: 'cred', label: 'device-ctx 凭据' },
                ]}
                value={authSource}
                onChange={(v) => {
                  setAuthSource(v);
                  if (v === 'local') patchHp({ cred_id: '' });
                }}
              />
            </div>
          </div>

          {/* 服务器与端口 */}
          <div className="grid sm:grid-cols-3 gap-3">
            <label className="sm:col-span-2 space-y-1 text-xs">
              <span className="font-medium text-slate-600 dark:text-slate-300">服务器地址（IP 或域名）</span>
              <input
                value={hp.server}
                onChange={(e) => patchHp({ server: e.target.value.trim() })}
                placeholder="如 198.51.100.20 或 us-isp.provider.com"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-mono"
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium text-slate-600 dark:text-slate-300">端口</span>
              <input
                type="number"
                min={1}
                max={65535}
                value={hp.port || ''}
                onChange={(e) => patchHp({ port: Number(e.target.value) || 0 })}
                placeholder="1080"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-mono tabular"
              />
            </label>
          </div>

          {/* 认证字段 */}
          {authSource === 'cred' ? (
            <label className="block space-y-1 text-xs">
              <span className="font-medium text-slate-600 dark:text-slate-300">选择 device-ctx 凭据 ID（脱敏读取）</span>
              <select
                value={hp.cred_id}
                onChange={(e) => patchHp({ cred_id: e.target.value })}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs"
              >
                <option value="">-- 请选择住宅代理凭据 --</option>
                {credentials.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.id}{c.label ? ` (${c.label})` : ''}
                  </option>
                ))}
              </select>
            </label>
          ) : (
            <div className="grid sm:grid-cols-2 gap-3">
              <label className="space-y-1 text-xs">
                <span className="font-medium text-slate-600 dark:text-slate-300">用户名</span>
                <input
                  value={hp.username}
                  onChange={(e) => patchHp({ username: e.target.value })}
                  placeholder="住宅代理用户名"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-mono"
                />
              </label>
              <label className="space-y-1 text-xs">
                <span className="font-medium text-slate-600 dark:text-slate-300">
                  密码 {hp.hasPassword ? '（留空保留已存密码）' : ''}
                </span>
                <input
                  type="password"
                  value={hp.password || ''}
                  onChange={(e) => patchHp({ password: e.target.value })}
                  placeholder={hp.hasPassword ? hp.passwordMasked || '已安全保存，留空不修改' : '输入密码'}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-mono"
                />
              </label>
            </div>
          )}

          {/* 前置跳板下拉 */}
          <div className="space-y-1.5">
            <label className="block space-y-1 text-xs">
              <span className="font-medium text-slate-600 dark:text-slate-300">前置跳板策略组 / 节点（dialer-proxy）</span>
              <select
                value={hp.dialer_proxy}
                onChange={(e) => patchHp({ dialer_proxy: e.target.value })}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
              >
                {dialerCandidates.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </label>
            {dialerProtoWarn && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-800 dark:text-amber-300 flex items-center gap-1.5">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                当前跳板节点协议为 {dialerActualType}，作为 dialer-proxy 跳板时可能握手不稳定，建议选用 Shadowsocks / VMess / Trojan 节点。
              </div>
            )}
            {dialerNameCollision && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-700 dark:text-rose-300">
                {dialerNameCollision}
              </div>
            )}
          </div>

          {/* 护栏与专口开关 */}
          <div className="grid sm:grid-cols-3 gap-2.5 pt-2 border-t border-slate-200/70 dark:border-slate-800 text-xs">
            <label className="flex items-start gap-2 rounded-xl p-2.5 surface-muted cursor-pointer">
              <input
                type="checkbox"
                checked={hp.local_port !== null}
                onChange={(e) => patchHp({ local_port: e.target.checked ? 10830 : null })}
                className="mt-0.5 accent-amber-500"
              />
              <div>
                <div className="font-medium">开启 :10830 专口</div>
                <div className="text-[10px] text-slate-500">锁定住宅出口供 Claude CLI / 独立浏览器</div>
              </div>
            </label>

            <label className="flex items-start gap-2 rounded-xl p-2.5 surface-muted cursor-pointer">
              <input
                type="checkbox"
                checked={hp.force_doh}
                onChange={(e) => patchHp({ force_doh: e.target.checked })}
                className="mt-0.5 accent-amber-500"
              />
              <div>
                <div className="font-medium">敏感域强制 DoH</div>
                <div className="text-[10px] text-slate-500">防 DNS 地域与住宅 IP 错位触发风控</div>
              </div>
            </label>

            <label className="flex items-start gap-2 rounded-xl p-2.5 surface-muted cursor-pointer">
              <input
                type="checkbox"
                checked={hp.block_anthropic_ipv6}
                onChange={(e) => patchHp({ block_anthropic_ipv6: e.target.checked })}
                className="mt-0.5 accent-amber-500"
              />
              <div>
                <div className="font-medium">防 Anthropic IPv6</div>
                <div className="text-[10px] text-slate-500">阻断 IPv6 旁路确保 100% 走住宅 IPv4</div>
              </div>
            </label>
          </div>
        </div>

        {/* 右侧：预设风控服务多选芯片 + 自定义域名 */}
        <div className="lg:col-span-5 surface-card rounded-2xl p-4 space-y-4">
          <div>
            <h2 className="text-sm font-semibold">预设风控服务场景（多选芯片）</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              点击芯片启用/关闭，点击「查看域名」预览内含规则。规则自动排在 P5 办公域之后。
            </p>
          </div>

          <div className="grid grid-cols-1 gap-2">
            {HOMEPORT_GROUPS.map((g) => {
              const active = hp.groups.includes(g.id);
              const expanded = expandedGroup === g.id;
              return (
                <div
                  key={g.id}
                  className={`rounded-xl border p-2.5 transition-all ${
                    active
                      ? 'border-amber-500/50 bg-amber-500/10'
                      : 'surface-muted opacity-80'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        patchHp({
                          groups: active ? hp.groups.filter((x) => x !== g.id) : [...hp.groups, g.id],
                        })
                      }
                      className="flex items-center gap-2 text-left flex-1 cursor-pointer"
                    >
                      <span
                        className={`h-4 w-4 rounded flex items-center justify-center border text-[10px] ${
                          active
                            ? 'bg-amber-500 border-amber-500 text-white'
                            : 'border-slate-400'
                        }`}
                      >
                        {active ? '✓' : ''}
                      </span>
                      <div>
                        <div className="text-xs font-semibold">{g.label}</div>
                        <div className="text-[10px] text-slate-500">{g.desc}</div>
                      </div>
                    </button>
                    <button
                      type="button"
                      onClick={() => setExpandedGroup(expanded ? null : g.id)}
                      className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline shrink-0 cursor-pointer"
                    >
                      {expanded ? '收起' : `${g.domains.length} 域`}
                    </button>
                  </div>
                  {expanded && (
                    <div className="mt-2 pt-2 border-t border-amber-500/20 flex flex-wrap gap-1">
                      {g.domains.map((d) => (
                        <span key={d} className="rounded bg-white/70 dark:bg-slate-900/70 px-1.5 py-0.5 text-[10px] font-mono">
                          {d}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          <div className="pt-2 border-t border-slate-200/70 dark:border-slate-800 space-y-1.5">
            <div className="text-xs font-medium text-slate-600 dark:text-slate-300">额外自定义走住宅的域名</div>
            <TagInput
              values={hp.custom_domains}
              onChange={(next) => patchHp({ custom_domains: next })}
              placeholder="输入域名或粘贴 URL 后回车，如 x.com"
              normalize={(v) => extractHost(v).replace(/^\+?\.?/, '')}
              validate={(v) => (isValidDomain(v) ? null : `无效域名格式: ${v}`)}
              suggestions={['x.com', 'twitter.com', 'copilot.github.com', 'wise.com']}
              emptyText="暂无额外自定义域名"
            />
          </div>
        </div>
      </div>

      {/* 一键分流一致性核验 + 纯本地多端导出 */}
      <div className="grid lg:grid-cols-2 gap-4">
        {/* 核验面板 */}
        <div className="surface-card rounded-2xl p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold flex items-center gap-1.5">
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
                一键分流一致性核验
              </h2>
              <p className="text-[11px] text-slate-500">
                核实跳板握手、住宅 IP ≠ 机场 IP、办公域防串流与 DNS 防泄漏
              </p>
            </div>
            <button
              type="button"
              disabled={verifying}
              onClick={async () => {
                setVerifying(true);
                try {
                  const res = await onRunVerify();
                  setVerifyReport(res);
                  onToast(
                    res.ok ? 'ok' : 'warn',
                    res.ok ? '链式住宅分流一致性核验通过' : '核验发现异常项，请查看明细',
                    res.durationMs != null ? `耗时 ${res.durationMs}ms` : undefined
                  );
                } catch (e) {
                  onToast('err', '核验请求失败', e instanceof Error ? e.message : String(e));
                } finally {
                  setVerifying(false);
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white px-3.5 py-2 text-xs font-semibold disabled:opacity-50 cursor-pointer shrink-0"
            >
              {verifying ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5" />}
              一键核验
            </button>
          </div>

          {!verifyReport ? (
            <div className="rounded-xl p-6 text-center text-xs text-slate-400 surface-muted">
              应用配置后点击「一键核验」，将通过 <code>POST /api/homeport/verify</code> 并发检测 4 项一致性指标。
            </div>
          ) : (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className={`font-semibold ${verifyReport.ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-500'}`}>
                  {verifyReport.ok ? '✓ 全部核验通过' : '✗ 存在待修复项'}
                </span>
                <span className="text-[11px] text-slate-500 tabular">
                  {verifyReport.durationMs != null ? `耗时 ${verifyReport.durationMs}ms` : ''}
                  {verifyReport.residentialIp ? ` · 住宅 IP: ${verifyReport.residentialIp}` : ''}
                  {verifyReport.airportIp ? ` · 机场 IP: ${verifyReport.airportIp}` : ''}
                </span>
              </div>
              <div className="space-y-1.5">
                {(verifyReport.checks || []).map((c) => (
                  <div
                    key={c.id}
                    className={`rounded-xl border p-2.5 text-xs flex items-start justify-between gap-2 ${
                      c.ok
                        ? 'border-emerald-500/30 bg-emerald-500/8'
                        : 'border-rose-500/35 bg-rose-500/8'
                    }`}
                  >
                    <div className="flex items-start gap-2 min-w-0">
                      {c.ok ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0 mt-0.5" />
                      ) : (
                        <XCircle className="h-4 w-4 text-rose-500 shrink-0 mt-0.5" />
                      )}
                      <div className="min-w-0">
                        <div className="font-medium">{c.name}</div>
                        {c.detail && <div className="text-[11px] text-slate-500 break-all">{c.detail}</div>}
                      </div>
                    </div>
                    {c.ms != null && <span className="text-[10px] font-mono text-slate-400 tabular">{c.ms}ms</span>}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* 纯本地多端 / 手机端导出 */}
        <div className="surface-card rounded-2xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold">纯本地多端 / 手机端导出</h2>
              <p className="text-[11px] text-slate-500">100% 浏览器本地生成，零上传，默认密码脱敏</p>
            </div>
            <button
              type="button"
              onClick={() => setIncludeSecret((v) => !v)}
              className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] cursor-pointer ${
                includeSecret
                  ? 'border-amber-500 bg-amber-500/15 text-amber-700 dark:text-amber-300'
                  : 'border-slate-300 dark:border-slate-700 text-slate-500'
              }`}
            >
              {includeSecret ? <Eye className="h-3 w-3" /> : <EyeOff className="h-3 w-3" />}
              {includeSecret ? '已含真实凭据' : '脱敏预览中'}
            </button>
          </div>

          <SegmentedControl
            size="sm"
            options={EXPORT_CLIENTS}
            value={exportClient}
            onChange={(v) => {
              setExportClient(v);
              setQrDataUrl(null);
              setQrCountdown(0);
            }}
          />

          <div className="text-[11px] text-slate-500 dark:text-slate-400">{exported.note}</div>

          <pre className="rounded-xl surface-muted p-3 text-[11px] font-mono overflow-auto max-h-48 whitespace-pre-wrap break-all">
            {exported.content}
          </pre>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(exported.content);
                onToast('ok', `已复制 ${exported.filename}`, includeSecret ? '含凭据内容，请注意剪贴板安全' : '已复制脱敏版本');
              }}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 px-3 py-1.5 text-xs font-medium cursor-pointer"
            >
              <Copy className="h-3.5 w-3.5" />
              复制配置
            </button>
            <button
              type="button"
              onClick={() => {
                const blob = new Blob([exported.content], { type: 'text/plain;charset=utf-8' });
                const a = document.createElement('a');
                a.href = URL.createObjectURL(blob);
                a.download = exported.filename;
                a.click();
                URL.revokeObjectURL(a.href);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <Download className="h-3.5 w-3.5" />
              下载文件
            </button>
            <button
              type="button"
              onClick={() => void handleShowQr()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <QrCode className="h-3.5 w-3.5" />
              防肩窥二维码 (30s)
            </button>
          </div>

          {qrDataUrl && (
            <div className="rounded-xl border border-amber-500/40 bg-white dark:bg-slate-900 p-3 flex items-center gap-4">
              <img src={qrDataUrl} alt="Homeport 导入二维码" className="w-28 h-28 rounded-lg border" />
              <div className="space-y-1 text-xs">
                <div className="font-semibold">手机端扫码导入</div>
                <div className="text-[11px] text-slate-500">
                  {exported.qrPayload ? '包含 Shadowrocket 静态住宅节点链接' : '包含当前导出配置片段'}
                </div>
                <div className="text-[11px] font-mono text-amber-600 dark:text-amber-400 tabular">
                  {qrCountdown} 秒后自动销毁防肩窥
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
