import { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Loader2,
  Play,
  RotateCcw,
  ShieldCheck,
  X,
  XCircle,
} from 'lucide-react';
import type { ApplyResponse, DryRunResponse, DryRunWarning, HinetConfig } from '../../types/hinet';
import type { ConfigDiffItem } from '../../lib/diff';
import { ApiError } from '../../lib/api';

interface ApplyDrawerProps {
  open: boolean;
  onClose: () => void;
  diffs: ConfigDiffItem[];
  draftConfig: HinetConfig;
  onDiscard: () => void;
  onDryRun: () => Promise<DryRunResponse>;
  onApply: () => Promise<ApplyResponse>;
}

function normalizeWarning(w: DryRunWarning | string): DryRunWarning {
  if (typeof w === 'string') return { level: 'warning', message: w };
  return w;
}

export function ApplyDrawer({
  open,
  onClose,
  diffs,
  draftConfig,
  onDiscard,
  onDryRun,
  onApply,
}: ApplyDrawerProps) {
  const [busy, setBusy] = useState<'idle' | 'dryrun' | 'apply'>('idle');
  const [dryRunResult, setDryRunResult] = useState<DryRunResponse | null>(null);
  const [applyResult, setApplyResult] = useState<ApplyResponse | null>(null);
  const [errorInfo, setErrorInfo] = useState<{
    message: string;
    steps?: ApplyResponse['steps'];
    autoRolledBack?: boolean;
    rollbackSource?: string;
    requiresKernelRestart?: boolean;
  } | null>(null);
  const [ackWarnings, setAckWarnings] = useState(false);

  if (!open) return null;

  const warnings = (dryRunResult?.warnings || applyResult?.warnings || []).map(normalizeWarning);
  const hasWarnings = warnings.length > 0;

  const handleDryRun = async () => {
    setBusy('dryrun');
    setErrorInfo(null);
    setApplyResult(null);
    setAckWarnings(false);
    try {
      const res = await onDryRun();
      setDryRunResult(res);
    } catch (e) {
      const err = e as ApiError;
      setErrorInfo({
        message: err.message,
        steps: err.steps,
        autoRolledBack: err.autoRolledBack,
        rollbackSource: err.rollbackSource,
        requiresKernelRestart: err.requiresKernelRestart,
      });
    } finally {
      setBusy('idle');
    }
  };

  const handleApply = async () => {
    setBusy('apply');
    setErrorInfo(null);
    try {
      const res = await onApply();
      setApplyResult(res);
    } catch (e) {
      const err = e as ApiError;
      setErrorInfo({
        message: err.message,
        steps: err.steps,
        autoRolledBack: err.autoRolledBack,
        rollbackSource: err.rollbackSource,
        requiresKernelRestart: err.requiresKernelRestart,
      });
    } finally {
      setBusy('idle');
    }
  };

  const steps = applyResult?.steps || errorInfo?.steps || dryRunResult?.steps || [];

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/40 backdrop-blur-xs p-0 sm:p-3" onClick={onClose}>
      <div
        style={{ boxShadow: 'var(--shadow-float)' }}
        className="h-full w-full max-w-xl bg-[var(--surface-1)] sm:rounded-[24px] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b md-divider px-6 py-4">
          <h2 className="text-base font-semibold flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[var(--primary)]" />
            预览变更并安全应用
          </h2>
          <button type="button" onClick={onClose} className="md-btn-ghost !p-1.5" aria-label="关闭抽屉">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {/* 1. 变更列表 */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-[var(--text-muted)]">
                待生效变更 ({diffs.length})
              </span>
              {diffs.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    onDiscard();
                    setDryRunResult(null);
                    setApplyResult(null);
                    setErrorInfo(null);
                  }}
                  className="inline-flex items-center gap-1 text-xs text-rose-500 hover:text-rose-600 cursor-pointer"
                >
                  <RotateCcw className="h-3 w-3" />
                  放弃全部草稿
                </button>
              )}
            </div>

            {diffs.length === 0 ? (
              <div className="tonal-block p-4 text-xs text-[var(--text-muted)] text-center">
                配置与基线一致，可直接预演或热重载。
              </div>
            ) : (
              <div className="space-y-2">
                {diffs.map((d, idx) => (
                  <div key={`${d.section}-${d.label}-${idx}`} className="tonal-block p-3 text-xs space-y-1.5">
                    <div className="flex items-center gap-2">
                      <span className="rounded-full bg-[var(--primary-container)] text-[var(--on-primary-container)] px-2 py-0.5 text-[10px] font-medium">
                        {d.section}
                      </span>
                      <span className="font-medium text-[var(--text-primary)]">{d.label}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                      <span className="rounded-lg bg-rose-500/10 text-rose-600 dark:text-rose-400 px-2 py-0.5 break-all">
                        {d.before}
                      </span>
                      <ArrowRight className="h-3 w-3 text-[var(--text-muted)] shrink-0" />
                      <span className="rounded-lg bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 px-2 py-0.5 break-all">
                        {d.after}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* 2. Concord -t 隔离告警确认区 */}
          {hasWarnings && (
            <div className="rounded-2xl bg-amber-500/10 p-4 space-y-2.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-amber-800 dark:text-amber-300">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                检测到 {warnings.length} 条内核隔离告警（{draftConfig.engine === 'concord' ? 'concord -t' : '预演'}）
              </div>
              <ul className="space-y-1 text-[11px] text-amber-900/90 dark:text-amber-200/90 max-h-40 overflow-y-auto">
                {warnings.map((w, i) => (
                  <li key={i} className="rounded-xl bg-amber-500/10 px-2.5 py-1.5 font-mono break-all">
                    [{w.level || 'warning'}]
                    {w.code ? ` ${w.code}` : ''}
                    {w.path ? ` (${w.path})` : w.node ? ` (${w.node})` : ''} {w.message}
                  </li>
                ))}
              </ul>
              <label className="flex items-center gap-2 text-xs text-amber-900 dark:text-amber-200 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={ackWarnings}
                  onChange={(e) => setAckWarnings(e.target.checked)}
                  className="accent-amber-600"
                />
                我已核阅上述隔离告警，确认继续应用配置
              </label>
            </div>
          )}

          {/* 3. 分步流水线 */}
          {steps.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-medium text-[var(--text-muted)]">执行流水线</div>
              <div className="flex flex-wrap gap-1.5">
                {steps.map((s, idx) => (
                  <span
                    key={`${s.name}-${idx}`}
                    className={`inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] tabular ${
                      s.ok
                        ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                        : 'bg-rose-500/12 text-rose-700 dark:text-rose-300'
                    }`}
                  >
                    {s.ok ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
                    <span>{s.name}</span>
                    {s.ms != null && <span className="opacity-70">{s.ms}ms</span>}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* 4. 预演通过 */}
          {dryRunResult && !applyResult && !errorInfo && (
            <div className="rounded-2xl bg-emerald-500/10 p-3.5 text-xs text-emerald-800 dark:text-emerald-300">
              预演通过：{dryRunResult.summary?.ruleCount ?? '-'} 条规则 · {dryRunResult.summary?.groupCount ?? '-'} 策略组 · {dryRunResult.summary?.providerCount ?? '-'} 订阅
            </div>
          )}

          {/* 5. 应用通过 */}
          {applyResult && (
            <div className="rounded-2xl bg-emerald-500/12 p-4 text-xs text-emerald-800 dark:text-emerald-300 space-y-1">
              <div className="font-semibold flex items-center gap-1.5">
                <CheckCircle2 className="h-4 w-4" />
                已安全应用并完成探活
              </div>
              {applyResult.snapshotId && (
                <div className="font-mono text-[11px] opacity-85">快照 ID: {applyResult.snapshotId}</div>
              )}
            </div>
          )}

          {/* 6. 错误与回滚 */}
          {errorInfo && (
            <div className="rounded-2xl bg-rose-500/12 p-4 text-xs text-rose-800 dark:text-rose-300 space-y-1.5">
              <div className="font-semibold flex items-center gap-1.5">
                <XCircle className="h-4 w-4 shrink-0" />
                校验或应用未通过
              </div>
              <div className="font-mono text-[11px] break-all">{errorInfo.message}</div>
              {errorInfo.autoRolledBack && (
                <div className="text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                  已自动回退至上次正常状态（{errorInfo.rollbackSource || 'LKG'}）。
                </div>
              )}
              {errorInfo.requiresKernelRestart && (
                <div className="text-[11px] font-medium text-amber-700 dark:text-amber-300">
                  本次变更需要重启核心生效。
                </div>
              )}
            </div>
          )}
        </div>

        <div className="border-t md-divider px-6 py-4 flex items-center justify-between gap-3">
          <button
            type="button"
            disabled={busy !== 'idle'}
            onClick={handleDryRun}
            className="md-btn-tonal"
          >
            {busy === 'dryrun' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
            仅预演校验 (Dry-Run)
          </button>
          <button
            type="button"
            disabled={busy !== 'idle' || (hasWarnings && !ackWarnings)}
            onClick={handleApply}
            className="md-btn-primary"
          >
            {busy === 'apply' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            确认应用并热重载
          </button>
        </div>
      </div>
    </div>
  );
}
