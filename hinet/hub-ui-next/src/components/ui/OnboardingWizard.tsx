import { useState } from 'react';
import { Check, ChevronLeft, ChevronRight, Home, Network, Shield, Sparkles, X } from 'lucide-react';
import type { AdapterInfo, CredentialItem, HinetConfig } from '../../types/hinet';
import { HOMEPORT_GROUPS, parseResidentialProxyString } from '../../lib/homeport';

interface OnboardingWizardProps {
  open: boolean;
  onClose: () => void;
  config: HinetConfig;
  adapters: AdapterInfo[];
  credentials: CredentialItem[];
  onPatchConfig: (updater: (prev: HinetConfig) => HinetConfig) => void;
  onFinishOpenApply: () => void;
}

export function OnboardingWizard({
  open,
  onClose,
  config,
  adapters,
  credentials,
  onPatchConfig,
  onFinishOpenApply,
}: OnboardingWizardProps) {
  const [step, setStep] = useState(0);
  const [pasteRaw, setPasteRaw] = useState('');

  if (!open) return null;

  const stepsMeta = [
    { title: '双网卡与接管模式', icon: Network },
    { title: '订阅源绑定', icon: Sparkles },
    { title: '链式住宅代理（可选）', icon: Home },
  ];

  const handleParsePaste = (val: string) => {
    setPasteRaw(val);
    const parsed = parseResidentialProxyString(val);
    if (parsed) {
      onPatchConfig((prev) => ({
        ...prev,
        homeport: {
          ...prev.homeport,
          enabled: true,
          protocol: parsed.protocol || prev.homeport.protocol,
          server: parsed.server,
          port: parsed.port,
          username: parsed.username ?? prev.homeport.username,
          password: parsed.password ?? prev.homeport.password,
        },
      }));
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 backdrop-blur-xs p-4" onClick={onClose}>
      <div
        className="w-full max-w-2xl rounded-2xl surface-card shadow-2xl overflow-hidden flex flex-col max-h-[88vh]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            <h2 className="text-base font-semibold">3 步快速初始化向导</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* 步骤指示 */}
        <div className="grid grid-cols-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900/40 px-5 py-3 gap-2">
          {stepsMeta.map((s, idx) => {
            const Icon = s.icon;
            const active = idx === step;
            const done = idx < step;
            return (
              <button
                key={s.title}
                type="button"
                onClick={() => setStep(idx)}
                className={`flex items-center gap-2 rounded-xl px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
                  active
                    ? 'bg-blue-600 text-white'
                    : done
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      : 'text-slate-500 hover:bg-slate-200/60 dark:hover:bg-slate-800'
                }`}
              >
                {done ? <Check className="h-3.5 w-3.5" /> : <Icon className="h-3.5 w-3.5" />}
                <span className="truncate">{idx + 1}. {s.title}</span>
              </button>
            );
          })}
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {step === 0 && (
            <div className="space-y-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                确认办公与公网物理网卡以及日常接管方式。办公网卡离线时将自动启用 fail-closed 防泄漏保护。
              </p>
              <div className="grid sm:grid-cols-2 gap-3">
                <label className="space-y-1 text-xs">
                  <span className="font-medium">🏢 办公内网网卡</span>
                  <select
                    value={config.office_if || ''}
                    onChange={(e) => onPatchConfig((p) => ({ ...p, office_if: e.target.value }))}
                    className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  >
                    <option value="">自动探测（推荐）</option>
                    {adapters.map((a) => (
                      <option key={a.name} value={a.name}>
                        {a.name} ({a.status}{a.ipv4 ? ` · ${a.ipv4}` : ''})
                      </option>
                    ))}
                  </select>
                </label>
                <label className="space-y-1 text-xs">
                  <span className="font-medium">🌐 公网出口网卡</span>
                  <select
                    value={config.public_if || ''}
                    onChange={(e) => onPatchConfig((p) => ({ ...p, public_if: e.target.value }))}
                    className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  >
                    <option value="">自动探测（推荐）</option>
                    {adapters.map((a) => (
                      <option key={a.name} value={a.name}>
                        {a.name} ({a.status}{a.ipv4 ? ` · ${a.ipv4}` : ''})
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <div className="grid sm:grid-cols-2 gap-3">
                <label className="space-y-1 text-xs">
                  <span className="font-medium">接管模式</span>
                  <select
                    value={config.takeover_mode}
                    onChange={(e) =>
                      onPatchConfig((p) => ({
                        ...p,
                        takeover_mode: e.target.value as HinetConfig['takeover_mode'],
                      }))
                    }
                    className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  >
                    <option value="tun">TUN 全局接管（推荐）</option>
                    <option value="system_proxy">系统代理模式（零 TUN 开销）</option>
                    <option value="port_only">纯端口模式（仅开本地端口）</option>
                  </select>
                </label>
                <label className="space-y-1 text-xs">
                  <span className="font-medium">默认分流场景</span>
                  <select
                    value={config.profile_mode}
                    onChange={(e) =>
                      onPatchConfig((p) => ({
                        ...p,
                        profile_mode: e.target.value as HinetConfig['profile_mode'],
                      }))
                    }
                    className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  >
                    <option value="company_direct">公司办公直连（按需切海外节点）</option>
                    <option value="cn_anti_gfw">绕过大陆 + 海外防投毒代理</option>
                  </select>
                </label>
              </div>
            </div>
          )}

          {step === 1 && (
            <div className="space-y-3">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                当前已配置 {config.subscriptions.length} 个订阅源。可直接从脱敏凭据库选择，避免明文订阅链接落盘。
              </p>
              <div className="space-y-2">
                {config.subscriptions.map((s) => (
                  <div key={s.id} className="flex items-center justify-between rounded-xl p-3 surface-muted text-xs">
                    <div>
                      <div className="font-medium">{s.name || s.id}</div>
                      <div className="text-[11px] text-slate-500">
                        {s.cred_id ? `凭据: ${s.cred_id}` : s.urlMasked || 'URL 订阅'} · {s.interval}s
                      </div>
                    </div>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={s.enabled !== false}
                        onChange={(e) =>
                          onPatchConfig((p) => ({
                            ...p,
                            subscriptions: p.subscriptions.map((item) =>
                              item.id === s.id ? { ...item, enabled: e.target.checked } : item
                            ),
                          }))
                        }
                      />
                      启用
                    </label>
                  </div>
                ))}
              </div>
              {credentials.length > 0 && (
                <div className="rounded-xl p-3 surface-muted space-y-2">
                  <div className="text-xs font-medium">从 device-ctx 凭据库一键追加订阅</div>
                  <div className="flex flex-wrap gap-1.5">
                    {credentials.map((c) => (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => {
                          if (config.subscriptions.some((s) => s.cred_id === c.id)) return;
                          onPatchConfig((p) => ({
                            ...p,
                            subscriptions: [
                              ...p.subscriptions,
                              {
                                id: c.id.replace(/[^a-zA-Z0-9_-]/g, '-'),
                                name: c.label || c.id,
                                enabled: true,
                                sourceType: 'cred',
                                cred_id: c.id,
                                field: 'secret',
                                interval: 3600,
                              },
                            ],
                          }));
                        }}
                        className="rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs hover:border-blue-500 cursor-pointer"
                      >
                        + {c.label || c.id}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {step === 2 && (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  可选开启 0xkaka/homeport 链式住宅出口：敏感 AI/支付走静态住宅 IP，普通流量继续走高速机场。
                </p>
                <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer shrink-0">
                  <input
                    type="checkbox"
                    checked={config.homeport.enabled}
                    onChange={(e) =>
                      onPatchConfig((p) => ({
                        ...p,
                        homeport: { ...p.homeport, enabled: e.target.checked },
                      }))
                    }
                  />
                  启用链式住宅
                </label>
              </div>

              {config.homeport.enabled && (
                <div className="space-y-3 rounded-xl p-3.5 surface-muted">
                  <input
                    value={pasteRaw}
                    onChange={(e) => handleParsePaste(e.target.value)}
                    placeholder="快捷粘贴 socks5://user:pass@host:port 或 host:port:user:pass 自动拆解..."
                    className="w-full rounded-lg border border-amber-400/50 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  />
                  <div className="grid sm:grid-cols-3 gap-2">
                    <input
                      value={config.homeport.server}
                      onChange={(e) =>
                        onPatchConfig((p) => ({ ...p, homeport: { ...p.homeport, server: e.target.value.trim() } }))
                      }
                      placeholder="住宅服务器 IP / 域名"
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
                    />
                    <input
                      type="number"
                      value={config.homeport.port || ''}
                      onChange={(e) =>
                        onPatchConfig((p) => ({ ...p, homeport: { ...p.homeport, port: Number(e.target.value) || 0 } }))
                      }
                      placeholder="端口"
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
                    />
                    <input
                      value={config.homeport.username}
                      onChange={(e) =>
                        onPatchConfig((p) => ({ ...p, homeport: { ...p.homeport, username: e.target.value } }))
                      }
                      placeholder="用户名"
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
                    />
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {HOMEPORT_GROUPS.map((g) => {
                      const on = config.homeport.groups.includes(g.id);
                      return (
                        <button
                          key={g.id}
                          type="button"
                          onClick={() =>
                            onPatchConfig((p) => ({
                              ...p,
                              homeport: {
                                ...p.homeport,
                                groups: on
                                  ? p.homeport.groups.filter((x) => x !== g.id)
                                  : [...p.homeport.groups, g.id],
                              },
                            }))
                          }
                          className={`rounded-full px-2.5 py-1 text-xs border transition-colors cursor-pointer ${
                            on
                              ? 'border-amber-500 bg-amber-500/15 text-amber-700 dark:text-amber-300 font-medium'
                              : 'border-slate-300 dark:border-slate-700 text-slate-500'
                          }`}
                        >
                          {g.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="border-t border-slate-200 dark:border-slate-800 px-5 py-3.5 flex items-center justify-between">
          <button
            type="button"
            disabled={step === 0}
            onClick={() => setStep((s) => Math.max(0, s - 1))}
            className="inline-flex items-center gap-1 rounded-xl border border-slate-300 dark:border-slate-700 px-3.5 py-1.5 text-xs font-medium disabled:opacity-40 cursor-pointer"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
            上一步
          </button>
          {step < 2 ? (
            <button
              type="button"
              onClick={() => setStep((s) => s + 1)}
              className="inline-flex items-center gap-1 rounded-xl bg-blue-600 hover:bg-blue-700 text-white px-4 py-1.5 text-xs font-semibold cursor-pointer"
            >
              下一步
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                onClose();
                onFinishOpenApply();
              }}
              className="inline-flex items-center gap-1 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white px-4 py-1.5 text-xs font-semibold cursor-pointer"
            >
              <Check className="h-3.5 w-3.5" />
              完成并预览应用
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
