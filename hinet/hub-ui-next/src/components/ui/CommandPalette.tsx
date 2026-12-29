import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ExternalLink,
  Home,
  LayoutDashboard,
  Layers,
  Moon,
  Network,
  Play,
  Search,
  Sparkles,
  Sun,
  Wand2,
} from 'lucide-react';
import type { NavViewId, ThemePreference } from '../../types/hinet';

interface CommandItem {
  id: string;
  label: string;
  desc: string;
  group: string;
  icon: React.ReactNode;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (view: NavViewId) => void;
  onOpenApply: () => void;
  onOpenWizard: () => void;
  onSetTheme: (t: ThemePreference) => void;
  zashboardUrl: string;
}

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  onOpenApply,
  onOpenWizard,
  onSetTheme,
  zashboardUrl,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');

  useEffect(() => {
    if (!open) setQuery('');
  }, [open]);

  const items = useMemo<CommandItem[]>(
    () => [
      { id: 'nav-dashboard', group: '导航', label: '概览 · 流量拓扑', desc: '查看四路流量链路与实时速率', icon: <LayoutDashboard className="h-4 w-4" />, run: () => onNavigate('dashboard') },
      { id: 'nav-proxies', group: '导航', label: '代理与节点', desc: '全策略组管理、搜索过滤与并发测速', icon: <Network className="h-4 w-4" />, run: () => onNavigate('proxies') },
      { id: 'nav-homeport', group: '导航', label: '链式住宅 Homeport', desc: '配置跳板→静态住宅、分流核验与手机导出', icon: <Home className="h-4 w-4" />, run: () => onNavigate('homeport') },
      { id: 'nav-routing', group: '导航', label: '分流与规则', desc: '双网卡绑定、P1–P6 规则组合器与 P2 专口', icon: <Layers className="h-4 w-4" />, run: () => onNavigate('routing') },
      { id: 'nav-profiles', group: '导航', label: '订阅与配置', desc: '管理凭据订阅源、正则过滤与单链接导入', icon: <Sparkles className="h-4 w-4" />, run: () => onNavigate('profiles') },
      { id: 'nav-diag', group: '导航', label: '诊断与回滚', desc: '双引擎切换、探针、88 用例验收、连接审计与 LKG 快照', icon: <Activity className="h-4 w-4" />, run: () => onNavigate('diagnostics') },
      { id: 'act-apply', group: '操作', label: '预览 Diff 并安全应用', desc: '执行两级 Dry-Run、快照并热重载', icon: <Play className="h-4 w-4" />, run: onOpenApply },
      { id: 'act-wizard', group: '操作', label: '打开 3 步初始化向导', desc: '快速配置双网卡、订阅与链式住宅代理', icon: <Wand2 className="h-4 w-4" />, run: onOpenWizard },
      { id: 'act-zash', group: '操作', label: '在新标签页打开 Zashboard', desc: zashboardUrl, icon: <ExternalLink className="h-4 w-4" />, run: () => window.open(zashboardUrl, '_blank', 'noopener') },
      { id: 'theme-light', group: '外观', label: '切换亮色主题', desc: '高可读清透浅色界面', icon: <Sun className="h-4 w-4" />, run: () => onSetTheme('light') },
      { id: 'theme-dark', group: '外观', label: '切换暗色主题', desc: '石墨深蓝暗色界面', icon: <Moon className="h-4 w-4" />, run: () => onSetTheme('dark') },
    ],
    [onNavigate, onOpenApply, onOpenWizard, onSetTheme, zashboardUrl]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (i) => i.label.toLowerCase().includes(q) || i.desc.toLowerCase().includes(q) || i.group.includes(q)
    );
  }, [items, query]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-slate-950/50 backdrop-blur-xs pt-[12vh] px-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-2xl surface-card shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 border-b border-slate-200 dark:border-slate-800 px-4 py-3">
          <Search className="h-4 w-4 text-slate-400" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') onClose();
              if (e.key === 'Enter' && filtered[0]) {
                filtered[0].run();
                onClose();
              }
            }}
            placeholder="搜索视图、操作、外观切换..."
            className="flex-1 bg-transparent text-sm focus:outline-none"
          />
          <kbd className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-500">ESC</kbd>
        </div>
        <div className="max-h-80 overflow-y-auto p-2 space-y-1">
          {filtered.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-400">未找到匹配指令</div>
          ) : (
            filtered.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  item.run();
                  onClose();
                }}
                className="w-full flex items-center gap-3 rounded-xl px-3 py-2 text-left hover:bg-slate-100 dark:hover:bg-slate-800/80 transition-colors cursor-pointer"
              >
                <span className="text-slate-500 dark:text-slate-400">{item.icon}</span>
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-medium text-slate-800 dark:text-slate-100">{item.label}</div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">{item.desc}</div>
                </div>
                <span className="text-[10px] rounded-full px-2 py-0.5 surface-muted text-slate-500">
                  {item.group}
                </span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
