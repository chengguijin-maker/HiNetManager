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
          className="inline-flex flex-wrap items-center rounded-full p-1 bg-[var(--surface-2)] gap-0.5"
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
                className={`inline-flex items-center gap-1.5 rounded-full font-medium transition-all cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${
                  size === 'sm' ? 'px-3 py-1 text-xs' : 'px-3.5 py-1.5 text-xs'
                } ${
                  active
                    ? 'bg-[var(--primary-container)] text-[var(--on-primary-container)] font-semibold shadow-2xs'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--surface-hover)]/70'
                }`}
              >
                <span>{opt.label}</span>
                {opt.badge && (
                  <span
                    className={`rounded-full px-1.5 py-0.5 text-[10px] leading-none ${
                      active
                        ? 'bg-[var(--primary)]/15 text-[var(--on-primary-container)]'
                        : 'bg-[var(--surface-1)]/80 text-[var(--text-muted)]'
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
            className="md-btn-ghost text-[11px] !px-2 !py-1"
          >
            <HelpCircle className="h-3.5 w-3.5" />
            <span>{showInfo ? '收起说明' : '利弊说明'}</span>
          </button>
        )}
      </div>

      {showDetailsToggle && showInfo && activeOption && (
        <div className="tonal-block p-3.5 text-xs space-y-1.5">
          <div className="font-medium text-[var(--text-primary)]">{activeOption.summary}</div>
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
