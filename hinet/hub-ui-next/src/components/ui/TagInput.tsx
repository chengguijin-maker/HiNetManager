import { useState } from 'react';
import { Plus, RotateCcw, X } from 'lucide-react';

interface TagInputProps {
  values: string[];
  onChange: (next: string[]) => void;
  placeholder?: string;
  validate?: (val: string) => string | null;
  normalize?: (val: string) => string;
  suggestions?: string[];
  defaultValues?: string[];
  emptyText?: string;
}

export function TagInput({
  values,
  onChange,
  placeholder = '输入后按回车添加...',
  validate,
  normalize,
  suggestions = [],
  defaultValues,
  emptyText = '暂无条目',
}: TagInputProps) {
  const [input, setInput] = useState('');
  const [err, setErr] = useState<string | null>(null);

  const addRaw = (raw: string) => {
    const parts = raw
      .split(/[\n,]+/)
      .map((s) => (normalize ? normalize(s) : s.trim()))
      .filter(Boolean);
    if (!parts.length) return;

    const next = [...values];
    for (const p of parts) {
      if (validate) {
        const msg = validate(p);
        if (msg) {
          setErr(msg);
          return;
        }
      }
      if (!next.includes(p)) next.push(p);
    }
    setErr(null);
    setInput('');
    onChange(next);
  };

  const remove = (item: string) => {
    onChange(values.filter((v) => v !== item));
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap gap-1.5 min-h-[34px] rounded-xl p-2 surface-muted">
        {values.length === 0 ? (
          <span className="text-xs text-slate-400 self-center px-1">{emptyText}</span>
        ) : (
          values.map((v) => (
            <span
              key={v}
              className="inline-flex items-center gap-1 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 px-2 py-0.5 text-xs font-mono text-slate-700 dark:text-slate-200"
            >
              <span>{v}</span>
              <button
                type="button"
                onClick={() => remove(v)}
                className="text-slate-400 hover:text-rose-500 cursor-pointer"
                aria-label={`移除 ${v}`}
              >
                <X className="h-3 w-3" />
              </button>
            </span>
          ))
        )}
      </div>

      <div className="flex items-center gap-2">
        <input
          value={input}
          onChange={(e) => {
            setInput(e.target.value);
            if (err) setErr(null);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              addRaw(input);
            }
          }}
          placeholder={placeholder}
          className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/40"
        />
        <button
          type="button"
          onClick={() => addRaw(input)}
          className="inline-flex items-center gap-1 rounded-lg bg-slate-800 text-white dark:bg-slate-700 hover:bg-slate-700 dark:hover:bg-slate-600 px-2.5 py-1.5 text-xs font-medium cursor-pointer"
        >
          <Plus className="h-3.5 w-3.5" />
          添加
        </button>
        {defaultValues && (
          <button
            type="button"
            onClick={() => {
              setErr(null);
              onChange([...defaultValues]);
            }}
            title="恢复推荐默认"
            className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            默认
          </button>
        )}
      </div>

      {err && <p className="text-xs text-rose-500">{err}</p>}

      {suggestions.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-slate-400">快捷添加:</span>
          {suggestions
            .filter((s) => !values.includes(s))
            .slice(0, 10)
            .map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => addRaw(s)}
                className="rounded-full border border-slate-200 dark:border-slate-700 px-2 py-0.5 text-[11px] text-slate-600 dark:text-slate-300 hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-400 cursor-pointer transition-colors"
              >
                + {s}
              </button>
            ))}
        </div>
      )}
    </div>
  );
}
