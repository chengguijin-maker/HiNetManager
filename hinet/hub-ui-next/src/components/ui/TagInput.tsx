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
      <div className="flex flex-wrap gap-1.5 min-h-[38px] tonal-block p-2.5">
        {values.length === 0 ? (
          <span className="text-xs text-[var(--text-muted)] self-center px-1">{emptyText}</span>
        ) : (
          values.map((v) => (
            <span
              key={v}
              className="inline-flex items-center gap-1 rounded-full bg-[var(--surface-1)] shadow-2xs px-2.5 py-0.5 text-xs font-mono text-[var(--text-primary)]"
            >
              <span>{v}</span>
              <button
                type="button"
                onClick={() => remove(v)}
                className="text-[var(--text-muted)] hover:text-rose-500 cursor-pointer"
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
          className="flex-1 md-input"
        />
        <button type="button" onClick={() => addRaw(input)} className="md-btn-tonal">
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
            className="md-btn-ghost"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            默认
          </button>
        )}
      </div>

      {err && <p className="text-xs text-rose-500">{err}</p>}

      {suggestions.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-[var(--text-muted)]">快捷添加:</span>
          {suggestions
            .filter((s) => !values.includes(s))
            .slice(0, 10)
            .map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => addRaw(s)}
                className="tonal-pill !py-0.5 !px-2.5 !text-[11px]"
              >
                + {s}
              </button>
            ))}
        </div>
      )}
    </div>
  );
}
