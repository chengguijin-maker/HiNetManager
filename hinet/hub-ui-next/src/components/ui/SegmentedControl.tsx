import { useState } from 'react';
import { HelpCircle } from 'lucide-react';

export interface SegmentOption<T extends string> {
  value: T;
  label: string;
  badge?: string;
  summary?: string;
  pros?: string[];
  cons?: string[];
  disabled?: boolean;
}

interface SegmentedControlProps<T extends string> {
  options: SegmentOption<T>[];
  value: T;
  onChange: (value: T) => void;
  size?: 'sm' | 'md';
  showDetailsToggle?: boolean;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  size = 'md',
  showDetailsToggle = false,
}: SegmentedControlProps<T>) {
  const [showInfo, setShowInfo] = useState(false);
  const activeOption = options.find((o) => o.value === value);

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <div
          className="inline-flex flex-wrap items-center rounded-xl p-1 surface-muted gap-1"
          role="radiogroup"
        >
          {options.map((opt) => {
            const active = opt.value === value;
            return (
              <button
                key={opt.value}
                type="button"
                disabled={opt.disabled}
                onClick={() => onChange(opt.value)}
                title={opt.summary}
                className={`inline-flex items-center gap-1.5 rounded-lg font-medium transition-all cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${
                  size === 'sm' ? 'px-2.5 py-1 text-xs' : 'px-3 py-1.5 text-xs sm:text-sm'
                } ${
                  active
                    ? 'bg-blue-600 text-white shadow-sm dark:bg-blue-500'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-white/60 dark:text-slate-300 dark:hover:text-white dark:hover:bg-slate-800/70'
                }`}
              >
                <span>{opt.label}</span>
                {opt.badge && (
                  <span
                    className={`rounded-full px-1.5 py-0.5 text-[10px] leading-none ${
                      active
                        ? 'bg-white/20 text-white'
                        : 'bg-slate-200/80 text-slate-600 dark:bg-slate-700/80 dark:text-slate-300'
                    }`}
                  >
                    {opt.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
        {showDetailsToggle && activeOption?.summary && (
          <button
            type="button"
            onClick={() => setShowInfo((v) => !v)}
            className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-blue-600 dark:text-slate-400 dark:hover:text-blue-400 cursor-pointer"
          >
            <HelpCircle className="h-3.5 w-3.5" />
            <span>{showInfo ? '收起说明' : '利弊说明'}</span>
          </button>
        )}
      </div>

      {showDetailsToggle && showInfo && activeOption && (
        <div className="rounded-xl p-3 text-xs surface-muted space-y-1.5">
          <div className="font-medium text-slate-800 dark:text-slate-100">{activeOption.summary}</div>
          {activeOption.pros && activeOption.pros.length > 0 && (
            <ul className="space-y-0.5 text-emerald-700 dark:text-emerald-400">
              {activeOption.pros.map((p) => (
                <li key={p}>+ {p}</li>
              ))}
            </ul>
          )}
          {activeOption.cons && activeOption.cons.length > 0 && (
            <ul className="space-y-0.5 text-amber-700 dark:text-amber-400">
              {activeOption.cons.map((c) => (
                <li key={c}>- {c}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
