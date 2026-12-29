import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Edit3,
  Link2,
  Loader2,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type { CredentialItem, HinetConfig, OverviewData, SubscriptionItem } from '../types/hinet';
import { SegmentedControl } from '../components/ui/SegmentedControl';
import { validateRustRegex } from '../lib/validators';

interface ProfilesViewProps {
  config: HinetConfig;
  overview: OverviewData | null;
  credentials: CredentialItem[];
  onPatchConfig: (updater: (prev: HinetConfig) => HinetConfig) => void;
  onRefreshProvider: (type: 'proxies' | 'rules' | 'all', id?: string) => Promise<void>;
  onToast: (type: 'ok' | 'err' | 'info' | 'warn', title: string, detail?: string) => void;
}

const INTERVAL_OPTIONS = [
  { value: '3600', label: '1 小时' },
  { value: '21600', label: '6 小时' },
  { value: '43200', label: '12 小时' },
  { value: '86400', label: '24 小时' },
];

const REGEX_PRESETS = {
  include: [
    { label: '仅港/日/新/美', pattern: '香港|日本|新加坡|美国|HK|JP|SG|US' },
    { label: '仅专线 / IPLC', pattern: '专线|IPLC|IEPL|BGP' },
  ],
  exclude: [
    { label: '排除信息节点', pattern: '剩余|到期|官网|重置|流量|套餐|邀请' },
    { label: '排除高倍率', pattern: '3x|4x|5x|10x|倍率' },
  ],
};

function parseShareLinkProtocol(uri: string): string {
  const m = uri.trim().match(/^([a-zA-Z0-9+.-]+):\/\//);
  return m ? m[1].toUpperCase() : 'UNKNOWN';
}

export function ProfilesView({
  config,
  overview,
  credentials,
  onPatchConfig,
  onRefreshProvider,
  onToast,
}: ProfilesViewProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [refreshingId, setRefreshingId] = useState<string | null>(null);

  // 新建订阅表单
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState<{
    id: string;
    name: string;
    sourceType: 'cred' | 'url';
    cred_id: string;
    url: string;
    interval: string;
    prefix: string;
    filter: string;
    exclude_filter: string;
  }>({
    id: '',
    name: '',
    sourceType: credentials.length > 0 ? 'cred' : 'url',
    cred_id: credentials[0]?.id || '',
    url: '',
    interval: '3600',
    prefix: '',
    filter: '',
    exclude_filter: '剩余|到期|官网|重置',
  });

  const filterErr = validateRustRegex(form.filter);
  const excludeErr = validateRustRegex(form.exclude_filter);

  const handleAddSub = () => {
    const id = form.id.trim() || (form.sourceType === 'cred' ? form.cred_id.trim() : `sub-${Date.now().toString().slice(-4)}`);
    if (!/^[a-zA-Z0-9_-]+$/.test(id)) return onToast('err', '订阅 ID 仅支持字母、数字、下划线和连字符');
    if (config.subscriptions.some((s) => s.id === id)) return onToast('err', `订阅 ID ${id} 已存在`);
    if (form.sourceType === 'cred' && !form.cred_id.trim()) return onToast('err', '请选择或填写凭据 ID');
    if (form.sourceType === 'url' && !form.url.trim()) return onToast('err', '请填写订阅 URL');
    if (filterErr || excludeErr) return onToast('err', filterErr || excludeErr || '正则格式不兼容 Concord Rust 引擎');

    const item: SubscriptionItem = {
      id,
      name: form.name.trim() || id,
      enabled: true,
      sourceType: form.sourceType,
      interval: Number(form.interval) || 3600,
      ...(form.prefix.trim() ? { prefix: form.prefix.trim() } : {}),
      ...(form.filter.trim() ? { filter: form.filter.trim() } : {}),
      ...(form.exclude_filter.trim() ? { exclude_filter: form.exclude_filter.trim() } : {}),
      ...(form.sourceType === 'cred'
        ? { cred_id: form.cred_id.trim(), field: 'secret' }
        : { url: form.url.trim(), hasUrl: true }),
    };

    onPatchConfig((p) => ({ ...p, subscriptions: [...p.subscriptions, item] }));
    setShowAdd(false);
    setForm((s) => ({ ...s, id: '', name: '', url: '', prefix: '', filter: '' }));
    onToast('ok', `已添加订阅 ${item.name} 至草稿`);
  };

  const shareLines = useMemo(
    () =>
      config.share_links
        .map((x) => (typeof x === 'string' ? x : x.uri || ''))
        .map((s) => s.trim())
        .filter(Boolean),
    [config.share_links]
  );

  const protoStats = useMemo(() => {
    const map: Record<string, number> = {};
    for (const line of shareLines) {
      const p = parseShareLinkProtocol(line);
      map[p] = (map[p] || 0) + 1;
    }
    return Object.entries(map);
  }, [shareLines]);

  const providersMap = overview?.kernel?.proxyProviders || {};

  return (
    <div className="space-y-5">
      {/* 顶行 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-lg sm:text-xl font-semibold tracking-tight text-[var(--text-primary)]">
          订阅源与单链接管理
        </h1>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={refreshingId === '__all__'}
            onClick={async () => {
              setRefreshingId('__all__');
              try {
                await onRefreshProvider('proxies');
              } finally {
                setRefreshingId(null);
              }
            }}
            className="md-btn-tonal"
          >
            {refreshingId === '__all__' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
            刷新全部订阅
          </button>
          <button
            type="button"
            onClick={() => setShowAdd((v) => !v)}
            className="md-btn-primary"
          >
            <Plus className="h-3.5 w-3.5" />
            添加订阅源
          </button>
        </div>
      </div>

      {/* 添加订阅面板 */}
      {showAdd && (
        <div className="tonal-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">新增订阅源</h2>
            <SegmentedControl
              size="sm"
              options={[
                { value: 'cred', label: 'device-ctx 凭据' },
                { value: 'url', label: '订阅 URL' },
              ]}
              value={form.sourceType}
              onChange={(v) => setForm((s) => ({ ...s, sourceType: v }))}
            />
          </div>

          <div className="grid sm:grid-cols-3 gap-3 text-xs">
            <input
              value={form.id}
              onChange={(e) => setForm((s) => ({ ...s, id: e.target.value }))}
              placeholder="订阅 ID（如 sub-backup）"
              className="md-input"
            />
            <input
              value={form.name}
              onChange={(e) => setForm((s) => ({ ...s, name: e.target.value }))}
              placeholder="显示名称"
              className="md-input"
            />
            {form.sourceType === 'cred' ? (
              credentials.length > 0 ? (
                <select
                  value={form.cred_id}
                  onChange={(e) => setForm((s) => ({ ...s, cred_id: e.target.value }))}
                  className="md-input"
                >
                  <option value="">-- 选择凭据 ID --</option>
                  {credentials.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.id}{c.label ? ` (${c.label})` : ''}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  value={form.cred_id}
                  onChange={(e) => setForm((s) => ({ ...s, cred_id: e.target.value }))}
                  placeholder="凭据 ID（如 sublink-52oranges）"
                  className="md-input"
                />
              )
            ) : (
              <input
                value={form.url}
                onChange={(e) => setForm((s) => ({ ...s, url: e.target.value }))}
                placeholder="https://..."
                className="md-input font-mono"
              />
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <span className="text-xs text-[var(--text-muted)]">更新周期</span>
            <SegmentedControl
              size="sm"
              options={INTERVAL_OPTIONS}
              value={form.interval}
              onChange={(v) => setForm((s) => ({ ...s, interval: v }))}
            />
            <input
              value={form.prefix}
              onChange={(e) => setForm((s) => ({ ...s, prefix: e.target.value }))}
              placeholder="节点前缀（可选）"
              className="md-input"
            />
          </div>

          <div className="grid sm:grid-cols-2 gap-3 text-xs">
            <div className="space-y-1.5">
              <input
                value={form.filter}
                onChange={(e) => setForm((s) => ({ ...s, filter: e.target.value }))}
                placeholder="包含正则（可选，Rust regex 兼容）"
                className={`md-input w-full font-mono ${filterErr ? '!border-rose-500' : ''}`}
              />
              {filterErr && <div className="text-[11px] text-rose-500">{filterErr}</div>}
              <div className="flex flex-wrap gap-1.5">
                {REGEX_PRESETS.include.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => setForm((s) => ({ ...s, filter: p.pattern }))}
                    className="tonal-pill py-0.5 text-[11px]"
                  >
                    + {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-1.5">
              <input
                value={form.exclude_filter}
                onChange={(e) => setForm((s) => ({ ...s, exclude_filter: e.target.value }))}
                placeholder="排除正则（可选，如 剩余|到期|官网）"
                className={`md-input w-full font-mono ${excludeErr ? '!border-rose-500' : ''}`}
              />
              {excludeErr && <div className="text-[11px] text-rose-500">{excludeErr}</div>}
              <div className="flex flex-wrap gap-1.5">
                {REGEX_PRESETS.exclude.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => setForm((s) => ({ ...s, exclude_filter: p.pattern }))}
                    className="tonal-pill py-0.5 text-[11px]"
                  >
                    + {p.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setShowAdd(false)} className="md-btn-tonal">
              取消
            </button>
            <button type="button" onClick={handleAddSub} className="md-btn-primary">
              加入草稿
            </button>
          </div>
        </div>
      )}

      {/* 2 列极简订阅卡片 */}
      <div className="grid md:grid-cols-2 gap-4">
        {config.subscriptions.map((sub, idx) => {
          const count = providersMap[sub.id]?.proxies?.length;
          const isEditing = editingId === sub.id;
          const subFilterErr = validateRustRegex(sub.filter || '');
          const subExcludeErr = validateRustRegex(sub.exclude_filter || '');

          return (
            <div key={sub.id} className="tonal-card p-5 space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0 space-y-1">
                  <div className="flex items-center gap-2">
                    <span
                      className={`h-2 w-2 rounded-full shrink-0 ${
                        sub.enabled !== false ? 'bg-emerald-500' : 'bg-slate-400/60'
                      }`}
                    />
                    <span className="text-sm font-semibold text-[var(--text-primary)] truncate">
                      {sub.name || sub.id}
                    </span>
                    <span className="text-[11px] font-mono text-[var(--text-muted)]">{sub.id}</span>
                  </div>
                  <div className="text-xs text-[var(--text-secondary)] flex flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span className="inline-flex items-center gap-1">
                      <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
                      {sub.cred_id ? sub.cred_id : sub.urlMasked || 'URL [已脱敏]'}
                    </span>
                    <span className="tabular text-[var(--text-muted)]">
                      · {Math.round((sub.interval || 3600) / 3600)}h
                    </span>
                    <span className="tabular text-[var(--text-muted)]">· {count ?? '-'} 节点</span>
                  </div>
                </div>

                <div className="flex items-center gap-1 shrink-0">
                  <input
                    type="checkbox"
                    checked={sub.enabled !== false}
                    onChange={(e) =>
                      onPatchConfig((p) => ({
                        ...p,
                        subscriptions: p.subscriptions.map((x, i) =>
                          i === idx ? { ...x, enabled: e.target.checked } : x
                        ),
                      }))
                    }
                    className="accent-[var(--primary)] cursor-pointer mr-1"
                    title="启用/停用"
                  />
                  <button
                    type="button"
                    onClick={() => setEditingId(isEditing ? null : sub.id)}
                    className="md-btn-ghost p-1.5"
                    title="编辑订阅"
                  >
                    <Edit3 className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    disabled={refreshingId === sub.id}
                    onClick={async () => {
                      setRefreshingId(sub.id);
                      try {
                        await onRefreshProvider('proxies', sub.id);
                      } finally {
                        setRefreshingId(null);
                      }
                    }}
                    className="md-btn-ghost p-1.5"
                    title="立即拉取更新"
                  >
                    {refreshingId === sub.id ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <RefreshCw className="h-3.5 w-3.5" />
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      onPatchConfig((p) => ({
                        ...p,
                        subscriptions: p.subscriptions.filter((_, i) => i !== idx),
                      }))
                    }
                    className="md-btn-ghost p-1.5 hover:text-rose-500"
                    title="删除订阅"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {(subFilterErr || subExcludeErr) && (
                <div className="rounded-xl bg-rose-500/12 px-3 py-2 text-[11px] text-rose-600 dark:text-rose-300 flex items-center gap-1.5">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  {subFilterErr || subExcludeErr}
                </div>
              )}

              {isEditing && (
                <div className="pt-3 border-t md-divider space-y-2.5 text-xs">
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      value={sub.name}
                      onChange={(e) =>
                        onPatchConfig((p) => ({
                          ...p,
                          subscriptions: p.subscriptions.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)),
                        }))
                      }
                      placeholder="名称"
                      className="md-input"
                    />
                    <input
                      value={sub.prefix || ''}
                      onChange={(e) =>
                        onPatchConfig((p) => ({
                          ...p,
                          subscriptions: p.subscriptions.map((x, i) => (i === idx ? { ...x, prefix: e.target.value } : x)),
                        }))
                      }
                      placeholder="节点前缀"
                      className="md-input"
                    />
                  </div>
                  <SegmentedControl
                    size="sm"
                    options={INTERVAL_OPTIONS}
                    value={String(sub.interval || 3600)}
                    onChange={(v) =>
                      onPatchConfig((p) => ({
                        ...p,
                        subscriptions: p.subscriptions.map((x, i) => (i === idx ? { ...x, interval: Number(v) } : x)),
                      }))
                    }
                  />
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      value={sub.filter || ''}
                      onChange={(e) =>
                        onPatchConfig((p) => ({
                          ...p,
                          subscriptions: p.subscriptions.map((x, i) => (i === idx ? { ...x, filter: e.target.value } : x)),
                        }))
                      }
                      placeholder="包含正则"
                      className="md-input font-mono"
                    />
                    <input
                      value={sub.exclude_filter || ''}
                      onChange={(e) =>
                        onPatchConfig((p) => ({
                          ...p,
                          subscriptions: p.subscriptions.map((x, i) => (i === idx ? { ...x, exclude_filter: e.target.value } : x)),
                        }))
                      }
                      placeholder="排除正则"
                      className="md-input font-mono"
                    />
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* 单节点分享链接卡 */}
      <div className="tonal-card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold flex items-center gap-2 text-[var(--text-primary)]">
            <Link2 className="h-4 w-4 text-[var(--primary)]" />
            单节点分享链接
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {protoStats.length === 0 ? (
              <span className="text-xs text-[var(--text-muted)]">0 条链接</span>
            ) : (
              protoStats.map(([proto, n]) => (
                <span
                  key={proto}
                  className="tonal-pill-active py-0.5 text-[11px] font-mono tabular cursor-default"
                >
                  <Sparkles className="h-3 w-3" />
                  {proto} × {n}
                </span>
              ))
            )}
          </div>
        </div>
        <textarea
          rows={5}
          value={shareLines.join('\n')}
          onChange={(e) => {
            const lines = e.target.value
              .split(/\r?\n/)
              .map((s) => s.trim())
              .filter(Boolean);
            onPatchConfig((p) => ({ ...p, share_links: lines }));
          }}
          placeholder="每行粘贴一条节点分享链接（vless:// / hy2:// / vmess:// / trojan:// / ss:// / socks5://）"
          className="md-input w-full p-3 font-mono"
        />
      </div>
    </div>
  );
}
