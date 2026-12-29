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
    { title: '网卡与模式', icon: Network },
    { title: '订阅源', icon: Sparkles },
    { title: '链式住宅', icon: Home },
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
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 backdrop-blur-xs p-4" onClick={onClose}>
      <div
        style={{ boxShadow: 'var(--shadow-float)' }}
        className="w-full max-w-2xl rounded-[24px] bg-[var(--surface-1)] overflow-hidden flex flex-col max-h-[88vh]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b md-divider px-6 py-4">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-[var(--primary)]" />
            <h2 className="text-base font-semibold">3 步快速初始化向导</h2>
          </div>
          <button type="button" onClick={onClose} className="md-btn-ghost !p-1.5" aria-label="关闭向导">
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* 步骤药丸指示 */}
        <div className="grid grid-cols-3 gap-2 px-6 pt-4">
          {stepsMeta.map((s, idx) => {
            const Icon = s.icon;
            const active = idx === step;
            const done = idx < step;
            return (
              <button
                key={s.title}
                type="button"
                onClick={() => setStep(idx)}
                className={`flex items-center justify-center gap-2 rounded-full px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
                  active
                    ? 'bg-[var(--primary-container)] text-[var(--on-primary-container)] font-semibold'
                    : done
                      ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                      : 'bg-[var(--surface-2)] text-[var(--text-muted)] hover:bg-[var(--surface-hover)]'
                }`}
              >
                {done ? <Check className="h-3.5 w-3.5" /> : <Icon className="h-3.5 w-3.5" />}
                <span className="truncate">{idx + 1}. {s.title}</span>
              </button>
            );
          })}
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          {step === 0 && (
            <div className="space-y-4">
              <div className="grid sm:grid-cols-2 gap-3">
                <label className="space-y-1.5 text-xs">
                  <span className="font-medium text-[var(--text-secondary)]">办公内网网卡</span>
                  <select
                    value={config.office_if || ''}
                    onChange={(e) => onPatchConfig((p) => ({ ...p, office_if: e.target.value }))}
                    className="w-full md-input"
                  >
                    <option value="">自动探测（推荐）</option>
                    {adapters.map((a) => (
                      <option key={a.name} value={a.name}>
                        {a.name} ({a.status}{a.ipv4 ? ` · ${a.ipv4}` : ''})
                      </option>
                    ))}
                  </select>
                </label>
                <label className="space-y-1.5 text-xs">
                  <span className="font-medium text-[var(--text-secondary)]">公网出口网卡</span>
                  <select
                    value={config.public_if || ''}
                    onChange={(e) => onPatchConfig((p) => ({ ...p, public_if: e.target.value }))}
                    className="w-full md-input"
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
                <label className="space-y-1.5 text-xs">
                  <span className="font-medium text-[var(--text-secondary)]">接管模式</span>
                  <select
                    value={config.takeover_mode}
                    onChange={(e) =>
                      onPatchConfig((p) => ({
                        ...p,
                        takeover_mode: e.target.value as HinetConfig['takeover_mode'],
                      }))
                    }
                    className="w-full md-input"
                  >
                    <option value="tun">TUN 全局接管（推荐）</option>
                    <option value="system_proxy">系统代理模式（零 TUN 开销）</option>
                    <option value="port_only">纯端口模式（仅开本地端口）</option>
                  </select>
                </label>
                <label className="space-y-1.5 text-xs">
                  <span className="font-medium text-[var(--text-secondary)]">默认分流场景</span>
                  <select
                    value={config.profile_mode}
                    onChange={(e) =>
                      onPatchConfig((p) => ({
                        ...p,
                        profile_mode: e.target.value as HinetConfig['profile_mode'],
                      }))
                    }
                    className="w-full md-input"
                  >
                    <option value="company_direct">公司办公直连</option>
                    <option value="cn_anti_gfw">绕过大陆 + 海外代理</option>
                  </select>
                </label>
              </div>
            </div>
          )}

          {step === 1 && (
            <div className="space-y-3">
              <div className="space-y-2">
                {config.subscriptions.map((s) => (
                  <div key={s.id} className="flex items-center justify-between tonal-block p-3.5 text-xs">
                    <div>
                      <div className="font-medium">{s.name || s.id}</div>
                      <div className="text-[11px] text-[var(--text-muted)]">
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
                        className="accent-[var(--primary)]"
                      />
                      启用
                    </label>
                  </div>
                ))}
              </div>
              {credentials.length > 0 && (
                <div className="tonal-block p-3.5 space-y-2">
                  <div className="text-xs font-medium text-[var(--text-secondary)]">从凭据库追加订阅</div>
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
                        className="tonal-pill !bg-[var(--surface-1)]"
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
                <span className="text-xs text-[var(--text-secondary)]">可选开启链式静态住宅出口</span>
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
                    className="accent-amber-500"
                  />
                  启用链式住宅
                </label>
              </div>

              {config.homeport.enabled && (
                <div className="space-y-3 tonal-block p-4">
                  <input
                    value={pasteRaw}
                    onChange={(e) => handleParsePaste(e.target.value)}
                    placeholder="快捷粘贴 socks5://user:pass@host:port 或 host:port:user:pass 自动拆解..."
                    className="w-full md-input !bg-[var(--surface-1)]"
                  />
                  <div className="grid sm:grid-cols-3 gap-2">
                    <input
                      value={config.homeport.server}
                      onChange={(e) =>
                        onPatchConfig((p) => ({ ...p, homeport: { ...p.homeport, server: e.target.value.trim() } }))
                      }
                      placeholder="住宅服务器 IP / 域名"
                      className="md-input !bg-[var(--surface-1)]"
                    />
                    <input
                      type="number"
                      value={config.homeport.port || ''}
                      onChange={(e) =>
                        onPatchConfig((p) => ({ ...p, homeport: { ...p.homeport, port: Number(e.target.value) || 0 } }))
                      }
                      placeholder="端口"
                      className="md-input !bg-[var(--surface-1)] tabular"
                    />
                    <input
                      value={config.homeport.username}
                      onChange={(e) =>
                        onPatchConfig((p) => ({ ...p, homeport: { ...p.homeport, username: e.target.value } }))
                      }
                      placeholder="用户名"
                      className="md-input !bg-[var(--surface-1)]"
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
                          className={on ? 'tonal-pill-active' : 'tonal-pill !bg-[var(--surface-1)]'}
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

        <div className="border-t md-divider px-6 py-4 flex items-center justify-between">
          <button
            type="button"
            disabled={step === 0}
            onClick={() => setStep((s) => Math.max(0, s - 1))}
            className="md-btn-tonal"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
            上一步
          </button>
          {step < 2 ? (
            <button type="button" onClick={() => setStep((s) => s + 1)} className="md-btn-primary">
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
              className="md-btn-primary"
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
