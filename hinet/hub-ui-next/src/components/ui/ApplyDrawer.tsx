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
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/50 backdrop-blur-xs" onClick={onClose}>
      <div
        className="h-full w-full max-w-xl surface-card border-l flex flex-col shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 px-5 py-4">
          <div>
            <h2 className="text-base font-semibold flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              预览变更并安全应用
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              两级 Dry-Run → LKG 快照 → 热重载 → 5s 死人开关探活（失败自动回滚）
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {/* 1. 语义化 Diff 清单 */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                本次待生效变更 ({diffs.length})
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
              <div className="rounded-xl p-4 text-xs text-slate-500 surface-muted text-center">
                当前配置与已保存基线一致；你仍可执行一次 Dry-Run 或重新热重载校验运行态。
              </div>
            ) : (
              <div className="space-y-1.5">
                {diffs.map((d, idx) => (
                  <div key={`${d.section}-${d.label}-${idx}`} className="rounded-xl p-2.5 surface-muted text-xs">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="rounded bg-blue-500/10 text-blue-600 dark:text-blue-400 px-1.5 py-0.5 text-[10px] font-medium">
                        {d.section}
                      </span>
                      <span className="font-medium text-slate-800 dark:text-slate-100">{d.label}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                      <span className="rounded bg-rose-500/10 text-rose-600 dark:text-rose-400 px-1.5 py-0.5 break-all">
                        {d.before}
                      </span>
                      <ArrowRight className="h-3 w-3 text-slate-400 shrink-0" />
                      <span className="rounded bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 px-1.5 py-0.5 break-all">
                        {d.after}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* 2. Concord -t 告警隔离态（关键增强） */}
          {hasWarnings && (
            <div className="rounded-xl border border-amber-500/40 bg-amber-50/70 dark:bg-amber-950/30 p-3.5 space-y-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-amber-800 dark:text-amber-300">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                检测到 {warnings.length} 条内核隔离告警（{draftConfig.engine === 'concord' ? 'concord -t 隔离单节点不阻塞整体' : '预演警告'}）
              </div>
              <ul className="space-y-1 text-[11px] text-amber-900/90 dark:text-amber-200/90 max-h-40 overflow-y-auto">
                {warnings.map((w, i) => (
                  <li key={i} className="rounded bg-amber-500/10 px-2 py-1 font-mono break-all">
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
                  className="rounded border-amber-400"
                />
                我已核阅上述隔离告警，确认继续应用配置
              </label>
            </div>
          )}

          {/* 3. 分步流水线状态 */}
          {steps.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-slate-500">执行流水线</div>
              <div className="flex flex-wrap gap-1.5">
                {steps.map((s, idx) => (
                  <span
                    key={`${s.name}-${idx}`}
                    className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] tabular ${
                      s.ok
                        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                        : 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300'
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

          {/* 4. 预演成功摘要 */}
          {dryRunResult && !applyResult && !errorInfo && (
            <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-800 dark:text-emerald-300">
              两级 Dry-Run 通过：生成 {dryRunResult.summary?.ruleCount ?? '-'} 条规则，
              {dryRunResult.summary?.groupCount ?? '-'} 个策略组，
              {dryRunResult.summary?.providerCount ?? '-'} 个订阅提供者。
            </div>
          )}

          {/* 5. 应用成功摘要 */}
          {applyResult && (
            <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3.5 text-xs text-emerald-800 dark:text-emerald-300 space-y-1">
              <div className="font-semibold flex items-center gap-1.5">
                <CheckCircle2 className="h-4 w-4" />
                已安全应用并完成死人开关探活
              </div>
              {applyResult.snapshotId && (
                <div className="font-mono text-[11px] opacity-90">快照 ID: {applyResult.snapshotId}</div>
              )}
            </div>
          )}

          {/* 6. 错误与自动回滚反馈 */}
          {errorInfo && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-800 dark:text-rose-300 space-y-1.5">
              <div className="font-semibold flex items-center gap-1.5">
                <XCircle className="h-4 w-4 shrink-0" />
                校验或应用未通过
              </div>
              <div className="font-mono text-[11px] break-all">{errorInfo.message}</div>
              {errorInfo.autoRolledBack && (
                <div className="text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                  死人开关已触发：自动回退至上次正常状态（{errorInfo.rollbackSource || 'LKG'}），网络未中断。
                </div>
              )}
              {errorInfo.requiresKernelRestart && (
                <div className="text-[11px] font-medium text-amber-700 dark:text-amber-300">
                  提示：运行目录/核心参数变动需要重启 HiNetManager 核心生效。
                </div>
              )}
            </div>
          )}
        </div>

        <div className="border-t border-slate-200 dark:border-slate-800 px-5 py-3.5 flex items-center justify-between gap-3">
          <button
            type="button"
            disabled={busy !== 'idle'}
            onClick={handleDryRun}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 dark:border-slate-700 px-4 py-2 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
          >
            {busy === 'dryrun' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
            仅预演校验 (Dry-Run)
          </button>
          <button
            type="button"
            disabled={busy !== 'idle' || (hasWarnings && !ackWarnings)}
            onClick={handleApply}
            className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white px-4 py-2 text-xs font-semibold shadow-sm disabled:opacity-50 cursor-pointer"
          >
            {busy === 'apply' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            确认应用并热重载
          </button>
        </div>
      </div>
    </div>
  );
}
