import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';
import type { ToastMessage } from '../../types/hinet';

interface ToastContainerProps {
  toasts: ToastMessage[];
  onDismiss: (id: number) => void;
}

export function ToastContainer({ toasts, onDismiss }: ToastContainerProps) {
  if (!toasts.length) return null;

  return (
    <div className="fixed top-16 right-4 z-50 flex flex-col gap-2 max-w-md w-[calc(100vw-2rem)] pointer-events-none">
      {toasts.map((t) => {
        const tone =
          t.type === 'ok'
            ? 'border-emerald-500/40 bg-emerald-50/95 text-emerald-900 dark:bg-emerald-950/90 dark:text-emerald-100'
            : t.type === 'err'
              ? 'border-rose-500/40 bg-rose-50/95 text-rose-900 dark:bg-rose-950/90 dark:text-rose-100'
              : t.type === 'warn'
                ? 'border-amber-500/40 bg-amber-50/95 text-amber-900 dark:bg-amber-950/90 dark:text-amber-100'
                : 'border-blue-500/40 bg-white/95 text-slate-900 dark:bg-slate-900/95 dark:text-slate-100';

        const Icon =
          t.type === 'ok'
            ? CheckCircle2
            : t.type === 'err'
              ? XCircle
              : t.type === 'warn'
                ? AlertTriangle
                : Info;

        return (
          <div
            key={t.id}
            className={`pointer-events-auto flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 shadow-lg backdrop-blur-md transition-all ${tone}`}
          >
            <Icon className="h-4 w-4 shrink-0 mt-0.5" />
            <div className="min-w-0 flex-1">
              <div className="text-xs font-semibold leading-5">{t.title}</div>
              {t.detail && <div className="text-[11px] opacity-85 mt-0.5 break-all">{t.detail}</div>}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              className="opacity-60 hover:opacity-100 cursor-pointer"
              aria-label="关闭通知"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
