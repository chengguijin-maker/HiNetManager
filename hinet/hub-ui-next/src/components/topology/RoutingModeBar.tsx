import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  GitBranch,
  Globe,
  Info,
  Loader2,
  Radio,
  ShieldAlert,
} from 'lucide-react';
import type {
  RoutingMode,
  RoutingModeProtection,
  RoutingModeTarget,
  TopologyConsistency,
  TopologyDnsPolicy,
  TopologyExceptionItem,
  UdpPolicyMode,
} from '../../types/hinet';
import { ROUTING_MODE_META, UDP_POLICY_LABELS } from '../../lib/topology';

interface RoutingModeBarProps {
  currentMode: RoutingMode;
  currentGlobalProxy: string;
  currentGlobalStrict?: boolean;
  availableTargets: RoutingModeTarget[];
  protection?: RoutingModeProtection;
  consistency?: TopologyConsistency;
  udpPolicy?: UdpPolicyMode;
  udpSupported?: boolean | null;
  udpReason?: string | null;
  exceptions?: TopologyExceptionItem[];
  dnsPolicy?: TopologyDnsPolicy;
  busy?: boolean;
  onApplyMode: (mode: RoutingMode, globalProxy?: string, globalStrict?: boolean) => Promise<void>;
}

const MODE_ORDER: Array<{
  mode: RoutingMode;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { mode: 'direct', label: '直连', icon: Globe },
  { mode: 'rule', label: '规则分流', icon: GitBranch },
  { mode: 'global', label: '全局', icon: Radio },
];

export function RoutingModeBar({
  currentMode,
  currentGlobalProxy,
  currentGlobalStrict = true,
  availableTargets,
  protection,
  consistency,
  udpPolicy,
  udpSupported,
  udpReason,
  exceptions = [],
  dnsPolicy,
  busy = false,
  onApplyMode,
}: RoutingModeBarProps) {
  const [selectedMode, setSelectedMode] = useState<RoutingMode>(currentMode);
  const [selectedProxy, setSelectedProxy] = useState<string>(currentGlobalProxy);
  const [strictMode, setStrictMode] = useState<boolean>(currentGlobalStrict);
  const [localError, setLocalError] = useState<string | null>(null);
  const [detailsOpen, setDetailsOpen] = useState(false);

  useEffect(() => {
    setSelectedMode(currentMode);
  }, [currentMode]);

  useEffect(() => {
    setStrictMode(currentGlobalStrict);
  }, [currentGlobalStrict]);

  useEffect(() => {
    if (currentGlobalProxy) {
      setSelectedProxy(currentGlobalProxy);
    } else if (!selectedProxy && availableTargets.length > 0) {
      setSelectedProxy(availableTargets[0].name);
    }
  }, [currentGlobalProxy, availableTargets]);

  const isInconsistent = consistency?.ok === false;
  const hasPendingChange =
    selectedMode !== currentMode ||
    (selectedMode === 'global' &&
      (selectedProxy !== currentGlobalProxy || strictMode !== currentGlobalStrict));

  const handleConfirm = async () => {
    setLocalError(null);
    if (selectedMode === 'global' && !selectedProxy.trim()) {
      setLocalError('请选择全局出口节点');
      return;
    }
    try {
      await onApplyMode(
        selectedMode,
        selectedMode === 'global' ? selectedProxy.trim() : '',
        selectedMode === 'global' ? strictMode : undefined
      );
    } catch (e) {
      setLocalError(e instanceof Error ? e.message : String(e));
    }
  };

  const excludedRaw = protection?.proxyServersExcluded;
  const excludedCount =
    protection?.proxyServersExcludedCount ?? (Array.isArray(excludedRaw) ? excludedRaw.length : undefined);
  const proxyServersExcludedActive = Array.isArray(excludedRaw)
    ? excludedRaw.length > 0
    : excludedRaw !== false;

  const protectionItems = [
    protection?.loopbackProtected !== false ? '本机回环' : null,
    protection?.lanProtected !== false ? '局域网私网' : null,
    protection?.controlPortProtected !== false ? '控制面板端口' : null,
    proxyServersExcludedActive
      ? excludedCount != null && excludedCount > 0
        ? `代理服务器自身 (${excludedCount})`
        : '代理服务器自身'
      : null,
  ].filter(Boolean) as string[];

  const udpMeta = udpPolicy ? UDP_POLICY_LABELS[udpPolicy] : null;

  return (
    <div className="tonal-card px-4 py-2.5 space-y-2.5">
      {/* 仅在配置与内核不一致时显示醒目红灯告警条 */}
      {isInconsistent && (
        <div
          role="alert"
          className="rounded-xl bg-rose-500/12 border border-rose-500/35 px-3 py-2 text-xs text-rose-800 dark:text-rose-200 flex flex-wrap items-center justify-between gap-2"
        >
          <span className="flex items-center gap-2 font-medium">
            <ShieldAlert className="h-4 w-4 text-rose-500 shrink-0" />
            配置与内核出口不一致：配置「{consistency?.configured || currentGlobalProxy || '—'}」，实际「{consistency?.actual || '未知'}」
          </span>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleConfirm()}
            className="rounded-full bg-rose-500 hover:bg-rose-600 text-white px-3 py-1 text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer shrink-0"
          >
            {busy ? <Loader2 className="h-3 w-3 animate-spin" /> : <AlertTriangle className="h-3 w-3" />}
            重新锁定
          </button>
        </div>
      )}

      {/* 极简单行总控条 */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 min-h-[36px]">
        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
          <div
            className="inline-flex items-center rounded-full p-0.5 bg-[var(--surface-2)] gap-0.5"
            role="radiogroup"
            aria-label="路由模式切换"
          >
            {MODE_ORDER.map((item) => {
              const Icon = item.icon;
              const active = selectedMode === item.mode;
              return (
                <button
                  key={item.mode}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  aria-label={item.mode === 'global' ? '全局指定代理' : item.label}
                  disabled={busy}
                  onClick={() => {
                    setSelectedMode(item.mode);
                    setLocalError(null);
                    if (item.mode === 'global' && !selectedProxy && availableTargets.length > 0) {
                      setSelectedProxy(availableTargets[0].name);
                    }
                  }}
                  title={ROUTING_MODE_META[item.mode].summary}
                  className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1.5 text-xs transition-all cursor-pointer disabled:opacity-50 ${
                    active
                      ? 'bg-[var(--surface-1)] text-[var(--text-primary)] font-semibold shadow-2xs'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] font-medium'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>

          {selectedMode === 'global' && (
            <select
              id="global-proxy-select"
              aria-label="指定出口"
              value={selectedProxy}
              disabled={busy}
              onChange={(e) => {
                setSelectedProxy(e.target.value);
                setLocalError(null);
              }}
              className="md-input !py-1.5 min-w-[160px] max-w-[260px] font-medium"
            >
              {availableTargets.length === 0 ? (
                <option value="">暂无可选代理节点</option>
              ) : (
                <>
                  {!selectedProxy && <option value="">选择出口节点...</option>}
                  {availableTargets.map((t) => (
                    <option key={`${t.kind}-${t.name}`} value={t.name}>
                      {t.kind === 'group' ? `[组] ${t.name}` : t.name}
                      {t.type ? ` (${t.type})` : ''}
                    </option>
                  ))}
                </>
              )}
            </select>
          )}
        </div>

        <div className="flex items-center gap-2 ml-auto">
          {!hasPendingChange && !isInconsistent && (
            <span className="inline-flex items-center gap-1.5 text-xs text-[var(--text-muted)] px-1">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              已保护
            </span>
          )}

          {hasPendingChange && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleConfirm()}
              className="md-btn-primary !py-1.5 !px-3"
            >
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <CheckCircle2 className="h-3.5 w-3.5" />}
              应用切换
            </button>
          )}

          <button
            type="button"
            onClick={() => setDetailsOpen((v) => !v)}
            aria-expanded={detailsOpen}
            className="md-btn-ghost !py-1.5 !px-2.5 text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
          >
            <Info className="h-3.5 w-3.5" />
            <span>策略详情</span>
          </button>
        </div>
      </div>

      {localError && (
        <div className="rounded-xl bg-rose-500/12 px-3 py-1.5 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span>{localError}</span>
        </div>
      )}

      {/* 渐进式披露：策略详情面板（默认完全折叠，首屏干净清爽） */}
      {detailsOpen && (
        <div className="pt-2.5 border-t md-divider grid sm:grid-cols-3 gap-3 text-[11px]">
          <div className="tonal-block p-3 space-y-2">
            <div className="font-semibold text-[var(--text-primary)]">UDP 防泄露与保护</div>
            <label className="flex items-center gap-2 cursor-pointer text-[var(--text-secondary)]">
              <input
                type="checkbox"
                checked={strictMode}
                disabled={busy}
                onChange={(e) => setStrictMode(e.target.checked)}
                className="accent-[var(--primary)]"
              />
              <span>严格模式（防 UDP 泄露直连）</span>
            </label>
            {udpMeta && (
              <div className={`inline-flex rounded-full px-2 py-0.5 text-[10px] font-medium ${udpMeta.tone}`}>
                {udpMeta.label}
              </div>
            )}
            <div className="text-[var(--text-muted)]">
              UDP 支持：{udpSupported === true ? '支持' : udpSupported === false ? '不支持' : '待确认'} · 已排除 {protectionItems.join('、')}
            </div>
            {udpReason && <div className="text-[var(--text-muted)]">{udpReason}</div>}
          </div>

          <div className="tonal-block p-3 space-y-1.5">
            <div className="font-semibold text-[var(--text-primary)]">DNS 解析策略</div>
            <div className="text-[var(--text-secondary)] font-mono">模式：{dnsPolicy?.mode || 'redir-host'}</div>
            {dnsPolicy?.domesticDns?.length ? (
              <div className="text-[var(--text-muted)] truncate" title={dnsPolicy.domesticDns.join(', ')}>
                国内：{dnsPolicy.domesticDns.join(', ')}
              </div>
            ) : null}
            {dnsPolicy?.overseasDns?.length ? (
              <div className="text-[var(--text-muted)] truncate" title={dnsPolicy.overseasDns.join(', ')}>
                海外：{dnsPolicy.overseasDns.join(', ')}
              </div>
            ) : null}
            {dnsPolicy?.bootstrapDns?.length ? (
              <div className="text-[var(--text-muted)] truncate" title={dnsPolicy.bootstrapDns.join(', ')}>
                引导：{dnsPolicy.bootstrapDns.join(', ')}
              </div>
            ) : null}
          </div>

          <div className="tonal-block p-3 space-y-1.5">
            <div className="font-semibold text-[var(--text-primary)]">
              独立例外清单 ({exceptions.length})
            </div>
            {exceptions.length === 0 ? (
              <div className="text-[var(--text-muted)]">默认仅保留基础回环与私网保护</div>
            ) : (
              <ul className="space-y-1 max-h-40 overflow-y-auto text-[var(--text-secondary)]">
                {exceptions.map((ex, i) => (
                  <li key={`${ex.id || ex.label}-${i}`} className="truncate" title={`${ex.label}: ${ex.detail || ex.target || ex.reason || ''}`}>
                    • <strong>{ex.label}</strong>
                    {ex.detail || ex.target || ex.scope ? `：${ex.detail || ex.target || ex.scope}` : ''}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
