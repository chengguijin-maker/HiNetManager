import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';
import type { ToastMessage } from '../../types/hinet';

interface ToastContainerProps {
  toasts: ToastMessage[];
  onDismiss: (id: number) => void;
}

export function ToastContainer({ toasts, onDismiss }: ToastContainerProps) {
  if (!toasts.length) return null;

  return (
    <div className="fixed top-16 right-5 z-50 flex flex-col gap-2 max-w-sm w-[calc(100vw-2.5rem)] pointer-events-none">
      {toasts.map((t) => {
        const iconTone =
          t.type === 'ok'
            ? 'text-emerald-600 dark:text-emerald-400'
            : t.type === 'err'
              ? 'text-rose-600 dark:text-rose-400'
              : t.type === 'warn'
                ? 'text-amber-600 dark:text-amber-400'
                : 'text-[var(--primary)]';

        const bgTone =
          t.type === 'ok'
            ? 'bg-emerald-50/95 dark:bg-emerald-950/90 text-emerald-950 dark:text-emerald-100'
            : t.type === 'err'
              ? 'bg-rose-50/95 dark:bg-rose-950/90 text-rose-950 dark:text-rose-100'
              : t.type === 'warn'
                ? 'bg-amber-50/95 dark:bg-amber-950/90 text-amber-950 dark:text-amber-100'
                : 'bg-[var(--surface-1)]/95 text-[var(--text-primary)]';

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
            style={{ boxShadow: 'var(--shadow-float)' }}
            className={`pointer-events-auto flex items-start gap-2.5 rounded-2xl px-4 py-3 backdrop-blur-md transition-all ${bgTone}`}
          >
            <Icon className={`h-4 w-4 shrink-0 mt-0.5 ${iconTone}`} />
            <div className="min-w-0 flex-1">
              <div className="text-xs font-semibold leading-5">{t.title}</div>
              {t.detail && <div className="text-[11px] opacity-80 mt-0.5 break-all">{t.detail}</div>}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              className="opacity-55 hover:opacity-100 cursor-pointer p-0.5"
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
