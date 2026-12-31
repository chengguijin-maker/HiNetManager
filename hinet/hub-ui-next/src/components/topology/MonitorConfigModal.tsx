import { useEffect, useState } from 'react';
import {
  Database,
  HelpCircle,
  Loader2,
  Save,
  Settings2,
  X,
  Zap,
} from 'lucide-react';
import type { MonitorConfig, MonitorStatusResponse } from '../../types/hinet';
import { hinetApi } from '../../lib/api';
import { formatBytesCompact, formatTimestampDateTime } from '../../lib/topology';

interface MonitorConfigModalProps {
  open: boolean;
  onClose: () => void;
  onSaved: () => void;
  onToast: (type: 'ok' | 'err' | 'info' | 'warn', title: string, detail?: string) => void;
}

const LIGHT_PRESETS = [
  { sec: 10, label: '10 秒' },
  { sec: 30, label: '30 秒（推荐）' },
  { sec: 60, label: '60 秒' },
  { sec: 120, label: '2 分钟' },
];

const HTTP_PRESETS = [
  { sec: 60, label: '1 分钟' },
  { sec: 120, label: '2 分钟（推荐）' },
  { sec: 300, label: '5 分钟' },
  { sec: 600, label: '10 分钟' },
];

const DEFAULT_CONFIG: MonitorConfig = {
  enabled: true,
  lightIntervalSec: 30,
  httpIntervalSec: 120,
  retentionRawDays: 7,
  retention5mDays: 30,
  retention1hDays: 365,
  apdexThresholdMs: 300,
  targets: [],
};

export function MonitorConfigModal({
  open,
  onClose,
  onSaved,
  onToast,
}: MonitorConfigModalProps) {
  const [config, setConfig] = useState<MonitorConfig>(DEFAULT_CONFIG);
  const [status, setStatus] = useState<MonitorStatusResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [probing, setProbing] = useState(false);

  useEffect(() => {
    if (!open) return;
    let active = true;
    setLoading(true);
    Promise.all([hinetApi.getMonitorConfig(), hinetApi.getMonitorStatus()])
      .then(([cfgRes, stRes]) => {
        if (!active) return;
        if (cfgRes?.config) setConfig({ ...DEFAULT_CONFIG, ...cfgRes.config });
        setStatus(stRes);
      })
      .catch((e) => {
        if (!active) return;
        onToast('err', '读取监控配置失败', e instanceof Error ? e.message : String(e));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [open, onToast]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const handleSave = async () => {
    setSaving(true);
    try {
      const res = await hinetApi.updateMonitorConfig(config);
      if (res?.config) setConfig({ ...DEFAULT_CONFIG, ...res.config });
      onToast('ok', '监控配置已保存', '调度频率已更新，不会重载代理内核');
      onSaved();
      onClose();
    } catch (e) {
      onToast('err', '保存监控配置失败', e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };

  const handleProbeAll = async () => {
    setProbing(true);
    try {
      await hinetApi.triggerMonitorProbe({ layer: 'all', includeWarm: true });
      onToast('ok', '已完成一轮真实协议与轻量探测', '历史趋势与拓扑指标即将刷新');
      onSaved();
      const st = await hinetApi.getMonitorStatus();
      setStatus(st);
    } catch (e) {
      onToast('err', '立即实测失败', e instanceof Error ? e.message : String(e));
    } finally {
      setProbing(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 backdrop-blur-xs p-4"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="真实协议探测与监控配置"
    >
      <div
        style={{ boxShadow: 'var(--shadow-float)' }}
        className="w-full max-w-2xl max-h-[90vh] rounded-[24px] bg-[var(--surface-1)] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* 头部 */}
        <div className="border-b md-divider px-6 py-4 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Settings2 className="h-4 w-4 text-[var(--primary)]" />
            <h2 className="text-base font-semibold text-[var(--text-primary)]">
              真实协议探测与监控配置
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="md-btn-ghost !p-1.5"
            aria-label="关闭监控配置"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* 内容 */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {loading ? (
            <div className="py-12 text-center text-xs text-[var(--text-muted)]">正在加载监控配置...</div>
          ) : (
            <>
              {/* 开关与库状态 */}
              <div className="flex flex-wrap items-center justify-between gap-3 tonal-block p-3.5 text-xs">
                <label className="flex items-center gap-2 cursor-pointer font-semibold text-[var(--text-primary)]">
                  <input
                    type="checkbox"
                    checked={config.enabled}
                    onChange={(e) => setConfig((prev) => ({ ...prev, enabled: e.target.checked }))}
                    className="h-4 w-4 accent-[var(--primary)]"
                  />
                  启用后台分层自动监控
                </label>

                <div className="flex flex-wrap items-center gap-3 text-[11px] text-[var(--text-muted)] tabular">
                  <span className="inline-flex items-center gap-1">
                    <Database className="h-3.5 w-3.5" />
                    库体积 {formatBytesCompact(status?.db?.sizeBytes ?? status?.dbSizeBytes)}
                  </span>
                  <span>样本 {status?.db?.rawCount ?? status?.rawCount ?? status?.totalSamples ?? 0} 条</span>
                  <span>最近探测 {formatTimestampDateTime(status?.lastHttpAt || status?.lastLightAt || status?.lastProbeAt)}</span>
                </div>
              </div>

              {/* 双层周期配置 */}
              <div className="grid sm:grid-cols-2 gap-4">
                <div className="tonal-block p-4 space-y-2.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-[var(--text-primary)]">轻量连通探测周期</span>
                    <span className="text-[11px] text-[var(--text-muted)]">TCP 握手 RTT</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={10}
                      max={300}
                      value={config.lightIntervalSec}
                      onChange={(e) =>
                        setConfig((p) => ({
                          ...p,
                          lightIntervalSec: Math.min(300, Math.max(10, Number(e.target.value) || 30)),
                        }))
                      }
                      className="md-input w-24 font-mono tabular bg-[var(--surface-1)]"
                    />
                    <span className="text-xs text-[var(--text-secondary)]">秒（范围 10–300）</span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {LIGHT_PRESETS.map((p) => (
                      <button
                        key={p.sec}
                        type="button"
                        onClick={() => setConfig((c) => ({ ...c, lightIntervalSec: p.sec }))}
                        className={
                          config.lightIntervalSec === p.sec
                            ? 'tonal-pill-active !py-0.5 !text-[11px]'
                            : 'tonal-pill !py-0.5 !text-[11px] bg-[var(--surface-1)]'
                        }
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="tonal-block p-4 space-y-2.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-[var(--text-primary)]">真实 HTTPS 探测周期</span>
                    <span className="text-[11px] text-[var(--text-muted)]">完整多 RTT 开销</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={30}
                      max={900}
                      value={config.httpIntervalSec}
                      onChange={(e) =>
                        setConfig((p) => ({
                          ...p,
                          httpIntervalSec: Math.min(900, Math.max(30, Number(e.target.value) || 120)),
                        }))
                      }
                      className="md-input w-24 font-mono tabular bg-[var(--surface-1)]"
                    />
                    <span className="text-xs text-[var(--text-secondary)]">秒（范围 30–900）</span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {HTTP_PRESETS.map((p) => (
                      <button
                        key={p.sec}
                        type="button"
                        onClick={() => setConfig((c) => ({ ...c, httpIntervalSec: p.sec }))}
                        className={
                          config.httpIntervalSec === p.sec
                            ? 'tonal-pill-active !py-0.5 !text-[11px]'
                            : 'tonal-pill !py-0.5 !text-[11px] bg-[var(--surface-1)]'
                        }
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* 数据保留与目标耗时阈值 */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <label className="tonal-block p-3 space-y-1.5">
                  <span className="text-[11px] text-[var(--text-muted)] block">原始明细保留</span>
                  <div className="flex items-center gap-1.5">
                    <input
                      type="number"
                      min={1}
                      max={30}
                      value={config.retentionRawDays}
                      onChange={(e) => setConfig((p) => ({ ...p, retentionRawDays: Number(e.target.value) || 7 }))}
                      className="md-input flex-1 min-w-[72px] w-20 font-mono tabular bg-[var(--surface-1)]"
                    />
                    <span className="shrink-0">天</span>
                  </div>
                  <span className="text-[10px] text-[var(--text-muted)] block">1–30 天</span>
                </label>
                <label className="tonal-block p-3 space-y-1.5">
                  <span className="text-[11px] text-[var(--text-muted)] block">5 分钟桶保留</span>
                  <div className="flex items-center gap-1.5">
                    <input
                      type="number"
                      min={7}
                      max={90}
                      value={config.retention5mDays}
                      onChange={(e) => setConfig((p) => ({ ...p, retention5mDays: Math.min(90, Math.max(7, Number(e.target.value) || 30)) }))}
                      className="md-input flex-1 min-w-[72px] w-20 font-mono tabular bg-[var(--surface-1)]"
                    />
                    <span className="shrink-0">天</span>
                  </div>
                  <span className="text-[10px] text-[var(--text-muted)] block">7–90 天</span>
                </label>
                <label className="tonal-block p-3 space-y-1.5">
                  <span className="text-[11px] text-[var(--text-muted)] block">1 小时桶保留</span>
                  <div className="flex items-center gap-1.5">
                    <input
                      type="number"
                      min={30}
                      max={730}
                      value={config.retention1hDays}
                      onChange={(e) => setConfig((p) => ({ ...p, retention1hDays: Number(e.target.value) || 365 }))}
                      className="md-input flex-1 min-w-[72px] w-20 font-mono tabular bg-[var(--surface-1)]"
                    />
                    <span className="shrink-0">天</span>
                  </div>
                  <span className="text-[10px] text-[var(--text-muted)] block">30–730 天</span>
                </label>
                <label className="tonal-block p-3 space-y-1.5">
                  <span className="text-[11px] text-[var(--text-muted)] block">满意阈值 (Apdex)</span>
                  <div className="flex items-center gap-1.5">
                    <input
                      type="number"
                      min={50}
                      max={3000}
                      step={50}
                      value={config.apdexThresholdMs}
                      onChange={(e) => setConfig((p) => ({ ...p, apdexThresholdMs: Number(e.target.value) || 300 }))}
                      className="md-input flex-1 min-w-[76px] w-20 font-mono tabular bg-[var(--surface-1)]"
                    />
                    <span className="shrink-0">ms</span>
                  </div>
                  <span className="text-[10px] text-[var(--text-muted)] block">50–3000 ms</span>
                </label>
              </div>

              {/* 探测目标列表 */}
              {config.targets.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-[var(--text-primary)]">
                    已纳管探测目标 ({config.targets.length})
                  </div>
                  <div className="tonal-block divide-y md-divider max-h-40 overflow-y-auto">
                    {config.targets.map((t, idx) => (
                      <div key={t.id} className="px-3.5 py-2 flex items-center justify-between gap-2 text-xs">
                        <label className="flex items-center gap-2 min-w-0 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={t.enabled}
                            onChange={(e) =>
                              setConfig((prev) => ({
                                ...prev,
                                targets: prev.targets.map((x, i) =>
                                  i === idx ? { ...x, enabled: e.target.checked } : x
                                ),
                              }))
                            }
                            className="accent-[var(--primary)]"
                          />
                          <span className="font-medium text-[var(--text-primary)] truncate">{t.name}</span>
                          <span className="text-[11px] font-mono text-[var(--text-muted)] truncate">{t.url}</span>
                        </label>
                        <span className="shrink-0 text-[10px] rounded-full bg-[var(--surface-1)] px-2 py-0.5 text-[var(--text-muted)]">
                          {t.routeMode || t.kind || 'probe'}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* 人话科普：关键指标与建议监控频率 */}
              <div className="rounded-2xl bg-[var(--primary-container)]/35 p-4 space-y-2 text-xs">
                <div className="font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                  <HelpCircle className="h-4 w-4 text-[var(--primary)]" />
                  关键指标与建议监控频率说明
                </div>
                <ul className="space-y-1.5 text-[11px] text-[var(--text-secondary)] leading-relaxed">
                  <li>
                    <strong>为什么不能只看 ping / TCP RTT：</strong>单次握手很快不代表打开网页快。真实 HTTPS 访问还要经历 DNS 解析、代理建连、TLS 加密握手与等待服务器首字节（TTFB）。
                  </li>
                  <li>
                    <strong>中位数 (P50)、P55 与 P90 / P95 / P99：</strong>把耗时从小到大排队，P55 代表 55% 的请求比这个值快，P90 代表 90% 的请求比它快。看 P90/P99 能发现“平时顺畅但偶尔卡顿”的问题。
                  </li>
                  <li>
                    <strong>多 RTT 放大比：</strong>冷连接 HTTPS 总耗时 ÷ 轻量 TCP 握手耗时。正常经代理约为 3–5 倍；若长期大于 6 倍，通常意味着握手慢、DNS 绕路或中转拥塞。
                  </li>
                  <li>
                    <strong>推荐监控频率：</strong>轻量 TCP 探测建议 <strong>30 秒</strong>（几乎不耗流量，能及时捕捉路由抖动）；真实 HTTPS 探测建议 <strong>2 分钟</strong>（平衡趋势准确度与节点流量/限流保护）。修改频率不会重载代理内核。
                  </li>
                </ul>
              </div>
            </>
          )}
        </div>

        {/* 底部操作栏 */}
        <div className="border-t md-divider px-6 py-4 flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            disabled={probing || loading}
            onClick={() => void handleProbeAll()}
            className="md-btn-tonal"
          >
            {probing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
            立即全面实测
          </button>

          <div className="flex items-center gap-2">
            <button type="button" onClick={onClose} className="md-btn-ghost">
              取消
            </button>
            <button
              type="button"
              disabled={saving || loading}
              onClick={() => void handleSave()}
              className="md-btn-primary"
            >
              {saving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
              保存配置
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
