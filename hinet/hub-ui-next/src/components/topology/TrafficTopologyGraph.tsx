import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Building2,
  Cpu,
  GitFork,
  Globe,
  Home,
  Loader2,
  MoreHorizontal,
  Network,
  Pause,
  Play,
  RefreshCw,
  Rocket,
  Server,
  Settings2,
  Shield,
  Target,
  Zap,
} from 'lucide-react';
import type {
  TopologyEdge,
  TopologyNode,
  TopologyResponse,
} from '../../types/hinet';
import {
  ROUTING_MODE_META,
  formatMs,
  formatRatePercent,
} from '../../lib/topology';
import { formatBytesRate } from '../../lib/validators';

interface TrafficTopologyGraphProps {
  topology: TopologyResponse;
  topologyView: 'logical' | 'physical';
  isFallback?: boolean;
  loading?: boolean;
  probing?: boolean;
  onViewChange: (view: 'logical' | 'physical') => void;
  onRefresh: () => void;
  onProbeAll: () => void;
  onOpenMonitorConfig: () => void;
  onSelectNode: (node: TopologyNode) => void;
}

type PathFilterMode = 'all' | 'live';
type EdgeTone = 'proxy' | 'chain' | 'direct' | 'office' | 'protected' | 'standby' | 'down' | 'unknown';
type EffectiveEdgeState = 'active_traffic' | 'selected_idle' | 'standby' | 'protected' | 'error' | 'mismatch' | 'unknown';

interface EdgePathGeom {
  edge: TopologyEdge;
  d: string;
  tone: EdgeTone;
  effState: EffectiveEdgeState;
  totalBps: number;
}

interface LayoutColumn {
  key: string;
  title: string;
  nodes: TopologyNode[];
}

const NODE_TONE_STYLE: Record<
  'proxy' | 'chain' | 'direct' | 'office' | 'protected' | 'down' | 'unknown' | 'neutral',
  { slotBg: string; iconColor: string; dot: string }
> = {
  proxy: { slotBg: 'bg-indigo-500/12 dark:bg-indigo-400/15', iconColor: 'text-indigo-600 dark:text-indigo-300', dot: 'bg-indigo-500' },
  chain: { slotBg: 'bg-amber-500/12 dark:bg-amber-400/15', iconColor: 'text-amber-600 dark:text-amber-300', dot: 'bg-amber-500' },
  direct: { slotBg: 'bg-emerald-500/12 dark:bg-emerald-400/15', iconColor: 'text-emerald-600 dark:text-emerald-300', dot: 'bg-emerald-500' },
  office: { slotBg: 'bg-sky-500/12 dark:bg-sky-400/15', iconColor: 'text-sky-600 dark:text-sky-300', dot: 'bg-sky-500' },
  protected: { slotBg: 'bg-slate-500/10 dark:bg-slate-400/12', iconColor: 'text-slate-500 dark:text-slate-400', dot: 'bg-slate-400' },
  down: { slotBg: 'bg-rose-500/12 dark:bg-rose-400/18', iconColor: 'text-rose-600 dark:text-rose-300', dot: 'bg-rose-500' },
  unknown: { slotBg: 'bg-slate-400/10 dark:bg-slate-500/15', iconColor: 'text-slate-500 dark:text-slate-400', dot: 'border border-slate-400 bg-transparent' },
  neutral: { slotBg: 'bg-[var(--surface-2)]', iconColor: 'text-[var(--text-muted)]', dot: 'bg-slate-400/55' },
};

const GROUPED_PROTECTED_ID = 'policy-protected-group';

function isProtectedNode(node: TopologyNode): boolean {
  return Boolean(
    node.id === GROUPED_PROTECTED_ID ||
      node.meta?.isLoopbackProtected ||
      node.id === 'policy-loopback' ||
      node.id === 'policy-lan' ||
      node.id === 'policy-vps-bypass' ||
      node.id === 'policy-protected'
  );
}

function getEffectiveEdgeState(edge: TopologyEdge): EffectiveEdgeState {
  if (edge.state === 'mismatch') return 'mismatch';
  if (edge.state === 'error' || edge.state === 'blocked' || edge.state === 'down') return 'error';
  if (edge.state === 'unknown') return 'unknown';
  if (edge.state === 'protected' || edge.kind === 'protected') {
    return edge.trafficActive ? 'active_traffic' : 'protected';
  }
  const hasRealTraffic = Boolean(
    edge.state === 'active_traffic' ||
      edge.trafficActive ||
      (edge.activeConnections ?? 0) > 0 ||
      (edge.uploadBps ?? 0) + (edge.downloadBps ?? 0) > 0 ||
      (edge.trafficHint?.connections ?? 0) > 0
  );
  if (hasRealTraffic) return 'active_traffic';
  if (edge.state === 'selected_idle') return 'selected_idle';
  if (edge.state === 'standby' || (!edge.active && !edge.configSelected)) return 'standby';
  return 'selected_idle';
}

function getNodeTone(node: TopologyNode): keyof typeof NODE_TONE_STYLE {
  if (node.status === 'mismatch' || node.status === 'down' || node.state === 'mismatch' || node.state === 'error') {
    return 'down';
  }
  if (node.status === 'unknown' && !node.trafficActive && !node.configSelected) return 'unknown';
  if (!node.active && !node.configSelected) return 'neutral';
  if (isProtectedNode(node)) return 'protected';
  if (node.kind === 'relay' || node.label.includes('住宅') || node.id.includes('homeport') || node.id.includes('chain')) return 'chain';
  if (node.label.includes('办公') || node.label.includes('飞书') || node.id.includes('office')) return 'office';
  if (node.label.includes('直连') || node.id.includes('direct')) return 'direct';
  if (node.meta?.isGlobalTarget || node.kind === 'group' || node.kind === 'node' || node.kind === 'router' || node.kind === 'entry' || node.kind === 'target') {
    return 'proxy';
  }
  return 'neutral';
}

function getStatusDotClass(node: TopologyNode): { cls: string; pulse: boolean } {
  if (node.status === 'mismatch' || node.status === 'down') return { cls: 'bg-rose-500', pulse: false };
  if (node.status === 'warn' || node.status === 'degraded') return { cls: 'bg-amber-500', pulse: false };
  if (node.trafficActive || (node.activeConnections ?? 0) > 0) return { cls: 'bg-indigo-500', pulse: true };
  if (node.status === 'unknown' || node.metrics?.stale) return { cls: 'border border-slate-400 bg-transparent', pulse: false };
  if (node.status === 'ok' && (node.active || node.configSelected)) return { cls: 'bg-emerald-500', pulse: false };
  return { cls: 'bg-slate-400/50', pulse: false };
}

function getNodeIcon(node: TopologyNode) {
  if (node.meta?.isGlobalTarget) return Target;
  if (isProtectedNode(node)) return Shield;
  switch (node.kind) {
    case 'entry':
      return Cpu;
    case 'router':
      return GitFork;
    case 'nic':
      if (node.label.includes('办公')) return Building2;
      if (node.label.includes('回环') || node.meta?.iface === 'lo') return Shield;
      return Network;
    case 'relay':
      return Home;
    case 'node':
      return node.label.includes('住宅') ? Home : Server;
    case 'group':
      return Rocket;
    case 'target':
      return Globe;
    case 'policy':
    default:
      if (node.label.includes('办公')) return Building2;
      if (node.label.includes('住宅')) return Home;
      if (node.label.includes('代理') || node.label.includes('全局')) return Rocket;
      return Globe;
  }
}

function stripLeadingEmoji(label: string): string {
  return label.replace(/^[\p{Extended_Pictographic}\uFE0F\u200D]+\s*/u, '').trim() || label;
}

function splitLabelAndTag(rawLabel: string): { title: string; tag: string | null } {
  const cleaned = stripLeadingEmoji(rawLabel);
  const m = cleaned.match(/^(.+?)\s*[（(]([^()（）]{1,18})[）)]\s*$/);
  if (m && m[1].trim().length >= 2) {
    return { title: m[1].trim(), tag: m[2].trim() };
  }
  return { title: cleaned, tag: null };
}

function getEdgeTone(edge: TopologyEdge, effState: EffectiveEdgeState, nodeById: Map<string, TopologyNode>): EdgeTone {
  if (effState === 'error' || effState === 'mismatch') return 'down';
  if (effState === 'unknown') return 'unknown';
  if (effState === 'standby') return 'standby';
  if (effState === 'protected') return 'protected';
  if (edge.kind === 'chain') return 'chain';

  const src = nodeById.get(edge.source);
  const dst = nodeById.get(edge.target);
  const labelHint = `${src?.label || ''} ${dst?.label || ''} ${edge.label || ''}`;
  if (edge.kind === 'bypass' || (labelHint.includes('直连') && !labelHint.includes('全局指定代理'))) return 'direct';
  if (labelHint.includes('办公') || labelHint.includes('飞书')) return 'office';
  if (labelHint.includes('住宅')) return 'chain';
  return 'proxy';
}

function getEdgeColors(tone: EdgeTone) {
  switch (tone) {
    case 'proxy':
      return { stroke: 'url(#grad-edge-proxy)', glow: 'var(--topo-proxy-a)', particle: '#a5b4fc', baseDur: 2.8 };
    case 'chain':
      return { stroke: 'url(#grad-edge-chain)', glow: '#f59e0b', particle: '#fcd34d', baseDur: 3.0 };
    case 'direct':
      return { stroke: 'url(#grad-edge-direct)', glow: '#10b981', particle: '#6ee7b7', baseDur: 3.2 };
    case 'office':
      return { stroke: 'url(#grad-edge-office)', glow: '#3b82f6', particle: '#93c5fd', baseDur: 3.1 };
    case 'down':
      return { stroke: '#f43f5e', glow: '#f43f5e', particle: '#fda4af', baseDur: 2.2 };
    case 'protected':
      return { stroke: '#64748b', glow: '#64748b', particle: '#94a3b8', baseDur: 0 };
    case 'unknown':
    case 'standby':
    default:
      return { stroke: 'var(--text-muted)', glow: 'var(--text-muted)', particle: 'var(--text-muted)', baseDur: 0 };
  }
}

function scaleSpeedByBps(baseDur: number, totalBps: number): string {
  if (totalBps <= 0) return `${baseDur.toFixed(2)}s`;
  const log = Math.log10(Math.max(1024, totalBps));
  const factor = Math.min(1.85, Math.max(0.85, 0.85 + (log - 3) * 0.2));
  return `${Math.max(1.1, baseDur / factor).toFixed(2)}s`;
}

function scaleWidthByBps(baseWidth: number, totalBps: number, hasLiveTraffic: boolean): number {
  if (!hasLiveTraffic) return baseWidth;
  if (totalBps <= 0) return baseWidth + 0.3;
  const log = Math.log10(Math.max(1024, totalBps));
  return Math.min(3.8, baseWidth + Math.max(0.2, (log - 3) * 0.26));
}

/**
 * 将多个保护旁路节点（回环保护 / 局域网直连 / VPS 自身直连）合并为 1 个极简节点，
 * 减少画布噪音，同时完整保留明细供悬停状态条展示。
 */
function collapseProtectedNodes(rawNodes: TopologyNode[], rawEdges: TopologyEdge[]) {
  const protNodes = rawNodes.filter((n) => n.layer === 2 && isProtectedNode(n));
  if (protNodes.length <= 1) {
    return { nodes: rawNodes, edges: rawEdges, protectedSummary: protNodes.map((p) => stripLeadingEmoji(p.label)) };
  }

  const protIds = new Set(protNodes.map((n) => n.id));
  const summaryNames = protNodes.map((p) => stripLeadingEmoji(p.label));
  const mergedNode: TopologyNode = {
    id: GROUPED_PROTECTED_ID,
    label: `内网与保护 (${protNodes.length})`,
    subtitle: summaryNames.join(' · '),
    layer: 2,
    kind: 'policy',
    active: true,
    optional: false,
    status: 'ok',
    configSelected: true,
    trafficActive: protNodes.some((n) => n.trafficActive),
    meta: { isLoopbackProtected: true },
  };

  const nodes = [...rawNodes.filter((n) => !protIds.has(n.id)), mergedNode];
  const seenEdgeKeys = new Set<string>();
  const edges: TopologyEdge[] = [];

  for (const e of rawEdges) {
    const src = protIds.has(e.source) ? GROUPED_PROTECTED_ID : e.source;
    const dst = protIds.has(e.target) ? GROUPED_PROTECTED_ID : e.target;
    if (src === dst) continue;
    const key = `${src}::${dst}`;
    if (seenEdgeKeys.has(key)) continue;
    seenEdgeKeys.add(key);
    edges.push({ ...e, id: protIds.has(e.source) || protIds.has(e.target) ? `merged-${key}` : e.id, source: src, target: dst });
  }

  return { nodes, edges, protectedSummary: summaryNames };
}

function buildMonotonicColumns(nodes: TopologyNode[], edges: TopologyEdge[]): LayoutColumn[] {
  const layer3Ids = new Set(nodes.filter((n) => n.layer === 3).map((n) => n.id));
  const layer3Parents = new Set<string>();
  const layer3Children = new Set<string>();

  for (const e of edges) {
    if (layer3Ids.has(e.source) && layer3Ids.has(e.target) && e.source !== e.target) {
      layer3Parents.add(e.source);
      layer3Children.add(e.target);
    }
  }

  const col0: TopologyNode[] = [];
  const col1: TopologyNode[] = [];
  const col2: TopologyNode[] = [];
  const col3a: TopologyNode[] = [];
  const col3b: TopologyNode[] = [];
  const col4a: TopologyNode[] = [];
  const col4b: TopologyNode[] = [];

  for (const n of nodes) {
    if (n.layer === 0) col0.push(n);
    else if (n.layer === 1) col1.push(n);
    else if (n.layer === 2) col2.push(n);
    else if (n.layer === 3) {
      const isUpstreamGroup =
        layer3Parents.has(n.id) ||
        ((n.kind === 'group' || n.kind === 'relay') && !layer3Children.has(n.id));
      if (isUpstreamGroup) col3a.push(n);
      else col3b.push(n);
    } else {
      if (n.kind === 'target') col4b.push(n);
      else col4a.push(n);
    }
  }

  const sortPolicy = (list: TopologyNode[]) => {
    const rank = (n: TopologyNode) => {
      if (isProtectedNode(n)) return 0;
      if ((n.active || n.configSelected) && n.label.includes('办公')) return 1;
      if ((n.active || n.configSelected) && (n.meta?.isGlobalTarget || n.label.includes('海外') || n.label.includes('代理'))) return 2;
      if ((n.active || n.configSelected) && n.label.includes('直连')) return 3;
      if ((n.active || n.configSelected) && n.label.includes('住宅')) return 4;
      if (n.active || n.configSelected) return 5;
      return 6;
    };
    return [...list].sort((a, b) => rank(a) - rank(b));
  };

  const sortByActive = (list: TopologyNode[]) =>
    [...list].sort((a, b) => {
      const ga = a.meta?.isGlobalTarget ? -1 : 0;
      const gb = b.meta?.isGlobalTarget ? -1 : 0;
      if (ga !== gb) return ga - gb;
      if (Boolean(a.trafficActive) !== Boolean(b.trafficActive)) return a.trafficActive ? -1 : 1;
      if (a.active !== b.active) return a.active ? -1 : 1;
      return 0;
    });

  return [
    { key: 'entry', title: '入口', nodes: sortByActive(col0) },
    { key: 'router', title: '路由', nodes: col1 },
    { key: 'policy', title: '策略', nodes: sortPolicy(col2) },
    { key: 'group', title: '策略组', nodes: sortByActive(col3a) },
    { key: 'node', title: '出口节点', nodes: sortByActive(col3b) },
    { key: 'nic', title: '网卡', nodes: sortByActive(col4a) },
    { key: 'target', title: '目标', nodes: col4b },
  ].filter((c) => c.nodes.length > 0);
}

function traceFullPath(
  startNodes: string[],
  edges: TopologyEdge[]
): { nodeIds: Set<string>; edgeIds: Set<string> } {
  const incoming = new Map<string, TopologyEdge[]>();
  const outgoing = new Map<string, TopologyEdge[]>();
  for (const e of edges) {
    if (!incoming.has(e.target)) incoming.set(e.target, []);
    incoming.get(e.target)!.push(e);
    if (!outgoing.has(e.source)) outgoing.set(e.source, []);
    outgoing.get(e.source)!.push(e);
  }

  const nodeIds = new Set<string>(startNodes);
  const edgeIds = new Set<string>();

  const upQueue = [...startNodes];
  while (upQueue.length > 0) {
    const cur = upQueue.shift()!;
    for (const e of incoming.get(cur) || []) {
      edgeIds.add(e.id);
      if (!nodeIds.has(e.source)) {
        nodeIds.add(e.source);
        upQueue.push(e.source);
      }
    }
  }

  const downQueue = [...startNodes];
  while (downQueue.length > 0) {
    const cur = downQueue.shift()!;
    for (const e of outgoing.get(cur) || []) {
      edgeIds.add(e.id);
      if (!nodeIds.has(e.target)) {
        nodeIds.add(e.target);
        downQueue.push(e.target);
      }
    }
  }

  return { nodeIds, edgeIds };
}

/** 节点第二行最多显示 1 条极简轻字，绝不堆砌胶囊徽章 */
function pickSingleLineMeta(node: TopologyNode, fallbackSub?: string): string {
  if (node.metrics?.stale) return '数据已过期';
  const avail = node.metrics?.httpSuccessRate ?? node.metrics?.availabilityRate ?? node.metrics?.successRate;
  const failStreak = node.metrics?.consecutiveFailures ?? 0;
  const st = String(node.status);
  if ((st === 'down' || st === 'error') && failStreak > 0) return `不可用 · 连败 ${failStreak}`;
  if (node.metrics?.httpTotalP50Ms != null) {
    const ms = formatMs(node.metrics.httpTotalP50Ms).replace(/\s+ms$/, 'ms');
    return avail != null ? `${ms} · ${formatRatePercent(avail)}` : ms;
  }
  if (avail != null) return `可用率 ${formatRatePercent(avail)}`;
  if (node.metrics?.rttP50Ms != null) {
    return `TCP 建连 ${formatMs(node.metrics.rttP50Ms).replace(/\s+ms$/, 'ms')}`;
  }
  if ((node.activeConnections ?? 0) > 0) {
    return `${node.activeConnections} 连接`;
  }
  if (node.metricsSource === 'none' && (node.kind === 'node' || node.kind === 'group')) {
    return '待测';
  }
  return fallbackSub || (node.active ? '已选中' : '备用');
}

export function TrafficTopologyGraph({
  topology,
  topologyView,
  isFallback = false,
  loading = false,
  probing = false,
  onViewChange,
  onRefresh,
  onProbeAll,
  onOpenMonitorConfig,
  onSelectNode,
}: TrafficTopologyGraphProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const nodeRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);
  const [pathFilter, setPathFilter] = useState<PathFilterMode>('all');
  const [animated, setAnimated] = useState(true);
  const [showStandbyExpanded, setShowStandbyExpanded] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [prefersReducedMotion, setPrefersReducedMotion] = useState(false);
  const [canvasSize, setCanvasSize] = useState({ width: 0, height: 0 });
  const [geoms, setGeoms] = useState<EdgePathGeom[]>([]);

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setPrefersReducedMotion(mq.matches);
    const onChange = (ev: MediaQueryListEvent) => setPrefersReducedMotion(ev.matches);
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, []);

  useEffect(() => {
    if (!menuOpen) return;
    const onDocClick = (ev: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(ev.target as Node)) {
        setMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, [menuOpen]);

  const effectiveAnimated = animated && !prefersReducedMotion;

  const { nodes: collapsedNodes, edges: collapsedEdges } = useMemo(
    () => collapseProtectedNodes(topology.nodes, topology.edges),
    [topology.nodes, topology.edges]
  );

  const visibleNodes = useMemo(() => {
    return collapsedNodes.filter((n) => {
      if (pathFilter === 'live') {
        return Boolean(n.trafficActive || (n.activeConnections ?? 0) > 0 || n.status === 'mismatch' || n.status === 'down' || !n.optional);
      }
      if (!showStandbyExpanded && !n.active && !n.configSelected && n.optional && n.layer === 3) {
        return false;
      }
      return true;
    });
  }, [collapsedNodes, pathFilter, showStandbyExpanded]);

  const visibleNodeIdSet = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);
  const visibleEdges = useMemo(
    () => collapsedEdges.filter((e) => visibleNodeIdSet.has(e.source) && visibleNodeIdSet.has(e.target)),
    [collapsedEdges, visibleNodeIdSet]
  );
  const nodeById = useMemo(() => new Map(collapsedNodes.map((n) => [n.id, n])), [collapsedNodes]);
  const columns = useMemo(() => buildMonotonicColumns(visibleNodes, visibleEdges), [visibleNodes, visibleEdges]);

  const computeGeoms = useCallback(() => {
    const container = containerRef.current;
    if (!container) return;
    const cRect = container.getBoundingClientRect();
    if (cRect.width === 0 || cRect.height === 0) {
      setGeoms([]);
      return;
    }

    const nextGeoms: EdgePathGeom[] = [];
    for (const edge of visibleEdges) {
      const srcEl = nodeRefs.current.get(edge.source);
      const dstEl = nodeRefs.current.get(edge.target);
      if (!srcEl || !dstEl) continue;
      const sRect = srcEl.getBoundingClientRect();
      const dRect = dstEl.getBoundingClientRect();

      const sRight = sRect.right - cRect.left;
      const dLeft = dRect.left - cRect.left;
      const y1 = sRect.top + sRect.height / 2 - cRect.top;
      const y2 = dRect.top + dRect.height / 2 - cRect.top;
      const hGap = dLeft - sRight;

      let d: string;
      if (Math.abs(dLeft - (sRect.left - cRect.left)) < 36) {
        const sx = Math.max(sRight, dRect.right - cRect.left) + 18;
        d = `M ${sRight.toFixed(1)},${y1.toFixed(1)} C ${sx.toFixed(1)},${y1.toFixed(1)} ${sx.toFixed(1)},${y2.toFixed(1)} ${(dRect.right - cRect.left).toFixed(1)},${y2.toFixed(1)}`;
      } else if (hGap > 220) {
        const c1x = sRight + hGap * 0.3;
        const c2x = dLeft - hGap * 0.3;
        const liftY = Math.max(30, Math.min(y1, y2) - 18);
        d = `M ${sRight.toFixed(1)},${y1.toFixed(1)} C ${c1x.toFixed(1)},${liftY.toFixed(1)} ${c2x.toFixed(1)},${liftY.toFixed(1)} ${dLeft.toFixed(1)},${y2.toFixed(1)}`;
      } else {
        const pull = Math.max(26, hGap * 0.5);
        d = `M ${sRight.toFixed(1)},${y1.toFixed(1)} C ${(sRight + pull).toFixed(1)},${y1.toFixed(1)} ${(dLeft - pull).toFixed(1)},${y2.toFixed(1)} ${dLeft.toFixed(1)},${y2.toFixed(1)}`;
      }

      const effState = getEffectiveEdgeState(edge);
      const totalBps = (edge.uploadBps ?? 0) + (edge.downloadBps ?? 0);
      nextGeoms.push({ edge, d, effState, totalBps, tone: getEdgeTone(edge, effState, nodeById) });
    }

    setCanvasSize({ width: cRect.width, height: cRect.height });
    setGeoms(nextGeoms);
  }, [visibleEdges, nodeById]);

  useLayoutEffect(() => {
    computeGeoms();
    const raf = requestAnimationFrame(computeGeoms);
    return () => cancelAnimationFrame(raf);
  }, [computeGeoms, columns, topologyView]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => computeGeoms());
    ro.observe(container);
    return () => ro.disconnect();
  }, [computeGeoms]);

  const highlight = useMemo(() => {
    if (hoveredNodeId) return traceFullPath([hoveredNodeId], visibleEdges);
    if (hoveredEdgeId) {
      const e = visibleEdges.find((x) => x.id === hoveredEdgeId);
      if (e) {
        const traced = traceFullPath([e.source, e.target], visibleEdges);
        traced.edgeIds.add(e.id);
        return traced;
      }
    }
    return null;
  }, [hoveredNodeId, hoveredEdgeId, visibleEdges]);

  const liveReadout = useMemo(() => {
    if (hoveredNodeId) {
      const n = nodeById.get(hoveredNodeId);
      if (n) {
        const parts = [stripLeadingEmoji(n.label)];
        if (n.subtitle) parts.push(n.subtitle);
        if ((n.activeConnections ?? 0) > 0) parts.push(`${n.activeConnections} 连接`);
        const bps = (n.uploadBps ?? 0) + (n.downloadBps ?? 0);
        if (bps > 0) parts.push(formatBytesRate(bps));
        if (n.metrics?.httpTotalP50Ms != null) parts.push(`HTTPS ${formatMs(n.metrics.httpTotalP50Ms)}`);
        if (n.metrics?.rttP50Ms != null) parts.push(`本机TCP ${formatMs(n.metrics.rttP50Ms)}`);
        if (n.metrics?.httpTotalP90Ms != null) parts.push(`P90 ${formatMs(n.metrics.httpTotalP90Ms)}`);
        const avail = n.metrics?.httpSuccessRate ?? n.metrics?.availabilityRate ?? n.metrics?.successRate;
        if (avail != null) parts.push(`近5m可用率 ${formatRatePercent(avail)}`);
        if ((n.metrics?.consecutiveFailures ?? 0) > 0) parts.push(`连败 ${n.metrics?.consecutiveFailures} 次`);
        return parts.join(' · ');
      }
    }
    if (hoveredEdgeId) {
      const e = visibleEdges.find((x) => x.id === hoveredEdgeId);
      if (e) {
        const s = stripLeadingEmoji(nodeById.get(e.source)?.label || e.source);
        const t = stripLeadingEmoji(nodeById.get(e.target)?.label || e.target);
        const eff = getEffectiveEdgeState(e);
        const st =
          eff === 'active_traffic' ? '实时流量' : eff === 'selected_idle' ? '已选中（无连接）' : eff === 'mismatch' ? '不一致' : eff === 'error' ? '异常' : '备用/保护';
        return `${s} → ${t} · ${st}`;
      }
    }
    const chain = topology.summary.activeChainLabels?.map(stripLeadingEmoji);
    return chain?.length ? chain.join(' → ') : '悬停查看链路细节，点击节点查看历史';
  }, [hoveredNodeId, hoveredEdgeId, nodeById, visibleEdges, topology.summary.activeChainLabels]);

  const hiddenLayer3StandbyCount = useMemo(
    () => collapsedNodes.filter((n) => !n.active && !n.configSelected && n.optional && n.layer === 3).length,
    [collapsedNodes]
  );

  const { summary } = topology;
  const modeMeta = ROUTING_MODE_META[summary.routingMode] || ROUTING_MODE_META.rule;
  const totalRateBps = (summary.totalUploadBps ?? 0) + (summary.totalDownloadBps ?? 0);
  const hasConsistencyError = topology.consistency?.ok === false || summary.consistency?.ok === false;

  const physicalSteps = useMemo(() => {
    if (topology.physicalChain && topology.physicalChain.length > 0) return topology.physicalChain;
    return [...topology.nodes]
      .sort((a, b) => (a.physicalOrder ?? a.layer * 10) - (b.physicalOrder ?? b.layer * 10))
      .slice(0, 8)
      .map((n) => ({ id: n.id, label: stripLeadingEmoji(n.label), subtitle: n.subtitle, status: n.status }));
  }, [topology.physicalChain, topology.nodes]);

  return (
    <section className="tonal-card !rounded-[24px] p-5 space-y-4">
      {/* 极简头部：仅 3 个清晰操作 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
              流量去向
            </h2>
            {hasConsistencyError && (
              <span className="rounded-full bg-rose-500/15 text-rose-700 dark:text-rose-300 px-2 py-0.5 text-[10px] font-semibold">
                不一致
              </span>
            )}
            {isFallback && (
              <span className="rounded-full bg-amber-500/12 text-amber-700 dark:text-amber-300 px-2 py-0.5 text-[10px] font-medium">
                预览
              </span>
            )}
          </div>
          <p className="text-xs text-[var(--text-muted)] tabular">
            {modeMeta.label}
            {summary.routingMode === 'global' && summary.globalProxyTarget ? ` (${summary.globalProxyTarget})` : ''}
            {` · ${summary.activeConnections ?? 0} 活跃连接 · ${formatBytesRate(totalRateBps)}`}
          </p>
        </div>

        <div className="flex items-center gap-2">
          {/* 1. 全部 / 仅活跃 */}
          <div className="inline-flex items-center rounded-full bg-[var(--surface-2)] p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setPathFilter('all')}
              className={`rounded-full px-3 py-1 font-medium cursor-pointer transition-colors ${
                pathFilter === 'all'
                  ? 'bg-[var(--surface-1)] text-[var(--text-primary)] shadow-2xs'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              全部
            </button>
            <button
              type="button"
              onClick={() => setPathFilter('live')}
              className={`rounded-full px-3 py-1 font-medium cursor-pointer transition-colors ${
                pathFilter === 'live'
                  ? 'bg-[var(--surface-1)] text-[var(--text-primary)] shadow-2xs'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              仅活跃
            </button>
          </div>

          {/* 2. 实测 */}
          <button
            type="button"
            disabled={probing}
            onClick={onProbeAll}
            className="md-btn-primary !py-1.5 !px-3.5"
          >
            {probing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
            实测
          </button>

          {/* 3. ⋯ 更多菜单 */}
          <div className="relative" ref={menuRef}>
            <button
              type="button"
              aria-label="更多拓扑选项"
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen((v) => !v)}
              className="md-btn-tonal !p-2"
            >
              <MoreHorizontal className="h-4 w-4" />
            </button>

            {menuOpen && (
              <div
                style={{ boxShadow: 'var(--shadow-float)' }}
                className="absolute right-0 mt-2 w-56 z-30 rounded-2xl bg-[var(--surface-1)] border md-divider p-1.5 space-y-0.5 text-xs"
              >
                <div className="px-2.5 py-1.5 text-[10px] text-[var(--text-muted)] tabular">
                  路径 {summary.totalPaths} · 选中 {summary.selectedPathCount ?? summary.activePathCount} · 实时 {summary.liveTrafficPathCount ?? 0} · 分叉 {summary.forkCount}
                </div>
                <div className="border-t md-divider my-1" />
                <button
                  type="button"
                  onClick={() => {
                    onViewChange(topologyView === 'logical' ? 'physical' : 'logical');
                    setMenuOpen(false);
                  }}
                  className="w-full flex items-center justify-between rounded-xl px-2.5 py-2 hover:bg-[var(--surface-2)] text-[var(--text-primary)] cursor-pointer"
                >
                  <span>视图：{topologyView === 'logical' ? '逻辑策略' : '物理链路'}</span>
                  <span className="text-[10px] text-[var(--primary)]">切换</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAnimated((v) => !v);
                    setMenuOpen(false);
                  }}
                  className="w-full flex items-center justify-between rounded-xl px-2.5 py-2 hover:bg-[var(--surface-2)] text-[var(--text-primary)] cursor-pointer"
                >
                  <span className="inline-flex items-center gap-1.5">
                    {effectiveAnimated ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                    流向动画：{effectiveAnimated ? '开' : '关'}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onOpenMonitorConfig();
                    setMenuOpen(false);
                  }}
                  className="w-full flex items-center gap-2 rounded-xl px-2.5 py-2 hover:bg-[var(--surface-2)] text-[var(--text-primary)] cursor-pointer"
                >
                  <Settings2 className="h-3.5 w-3.5" />
                  监控配置与频率
                </button>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => {
                    onRefresh();
                    setMenuOpen(false);
                  }}
                  className="w-full flex items-center gap-2 rounded-xl px-2.5 py-2 hover:bg-[var(--surface-2)] text-[var(--text-primary)] cursor-pointer"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
                  刷新拓扑数据
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* 物理链路视图 */}
      {topologyView === 'physical' ? (
        <div className="topo-canvas rounded-[20px] border md-divider p-5 overflow-x-auto">
          <div className="text-[11px] text-[var(--text-muted)] mb-3">
            物理发包顺序（数据包在网卡与节点间的真实穿越顺序）
          </div>
          <div className="flex items-center gap-2 min-w-[760px]">
            {physicalSteps.map((step, idx) => (
              <div key={`${step.id || step.label}-${idx}`} className="flex items-center gap-2 flex-1 min-w-0">
                <div className="flex-1 min-w-0 rounded-2xl topo-node-card p-3 space-y-0.5">
                  <div className="text-[10px] font-mono text-[var(--text-muted)]">#{idx + 1}</div>
                  <div className="text-xs font-semibold text-[var(--text-primary)] truncate" title={step.label}>
                    {step.label}
                  </div>
                  {step.subtitle && <div className="text-[10px] text-[var(--text-muted)] truncate">{step.subtitle}</div>}
                </div>
                {idx < physicalSteps.length - 1 && <span className="text-[var(--primary)] text-sm font-semibold shrink-0">→</span>}
              </div>
            ))}
          </div>
        </div>
      ) : (
        /* 通透呼吸的微点阵流量画布 */
        <div className="overflow-x-auto rounded-[20px] border md-divider">
          <div
            ref={containerRef}
            className="topo-canvas relative min-w-[980px] px-4 pt-4 pb-12"
            aria-label="流量链路拓扑画布"
            onMouseLeave={() => {
              setHoveredNodeId(null);
              setHoveredEdgeId(null);
            }}
          >
            {canvasSize.width > 0 && geoms.length > 0 && (
              <svg
                width={canvasSize.width}
                height={canvasSize.height}
                viewBox={`0 0 ${canvasSize.width} ${canvasSize.height}`}
                className="absolute inset-0 z-0"
                aria-hidden="true"
              >
                <defs>
                  <linearGradient id="grad-edge-proxy" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="var(--topo-proxy-a)" />
                    <stop offset="100%" stopColor="var(--topo-proxy-b)" />
                  </linearGradient>
                  <linearGradient id="grad-edge-chain" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#f59e0b" />
                    <stop offset="100%" stopColor="#ea580c" />
                  </linearGradient>
                  <linearGradient id="grad-edge-direct" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#10b981" />
                    <stop offset="100%" stopColor="#059669" />
                  </linearGradient>
                  <linearGradient id="grad-edge-office" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#3b82f6" />
                    <stop offset="100%" stopColor="#0ea5e9" />
                  </linearGradient>
                  <filter id="topo-dot-glow" x="-80%" y="-80%" width="260%" height="260%">
                    <feGaussianBlur stdDeviation="2" result="blur" />
                    <feMerge>
                      <feMergeNode in="blur" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>
                </defs>

                {geoms.map(({ edge, d, tone, effState, totalBps }) => {
                  const col = getEdgeColors(tone);
                  const isLit = highlight ? highlight.edgeIds.has(edge.id) : false;
                  const dimmed = Boolean(highlight && !isLit);
                  const pathId = `topo-path-${edge.id.replace(/[^a-zA-Z0-9_-]/g, '_')}`;

                  const isLiveTraffic = effState === 'active_traffic';
                  const isErrorOrMismatch = effState === 'error' || effState === 'mismatch';
                  const isDashed = isErrorOrMismatch || effState === 'standby' || effState === 'protected' || effState === 'unknown';

                  const baseWidth = isLiveTraffic ? 2.4 : effState === 'selected_idle' ? 1.8 : isErrorOrMismatch ? 2.0 : 1.1;
                  const strokeWidth = scaleWidthByBps(isLit ? baseWidth + 0.7 : baseWidth, totalBps, isLiveTraffic);

                  const strokeOpacity = dimmed
                    ? 0.1
                    : isLiveTraffic
                      ? 0.95
                      : effState === 'selected_idle'
                        ? 0.56
                        : isErrorOrMismatch
                          ? 0.9
                          : effState === 'protected'
                            ? isLit ? 0.75 : 0.28
                            : 0.22;

                  const showParticles = effectiveAnimated && isLiveTraffic && !dimmed && col.baseDur > 0;
                  const dur = scaleSpeedByBps(isLit ? Math.max(1.1, col.baseDur * 0.68) : col.baseDur, totalBps);
                  const particles = totalBps >= 500 * 1024 ? 2 : 1;

                  return (
                    <g
                      key={edge.id}
                      data-edge-state={effState}
                      style={{ opacity: strokeOpacity, transition: 'opacity 180ms ease' }}
                    >
                      <path
                        d={d}
                        fill="none"
                        stroke="transparent"
                        strokeWidth={14}
                        className="cursor-pointer pointer-events-stroke"
                        onMouseEnter={() => {
                          setHoveredEdgeId(edge.id);
                          setHoveredNodeId(null);
                        }}
                        onMouseLeave={() => setHoveredEdgeId(null)}
                      />

                      {(isLiveTraffic || isErrorOrMismatch) && (
                        <path
                          d={d}
                          fill="none"
                          stroke={col.glow}
                          strokeWidth={strokeWidth + (isLit ? 5 : 3.4)}
                          strokeOpacity={isLit ? 0.24 : 0.13}
                          strokeLinecap="round"
                          className="pointer-events-none"
                        />
                      )}

                      <path
                        id={pathId}
                        d={d}
                        fill="none"
                        stroke={col.stroke}
                        strokeWidth={strokeWidth}
                        strokeDasharray={isDashed ? (effState === 'standby' ? '3 5' : '5 5') : undefined}
                        strokeLinecap="round"
                        className={`pointer-events-none ${isErrorOrMismatch && effectiveAnimated ? 'topo-edge-down-pulse' : ''}`}
                      />

                      {showParticles && (
                        <path
                          d={d}
                          fill="none"
                          stroke="#ffffff"
                          strokeOpacity={isLit ? 0.72 : 0.42}
                          strokeWidth={Math.max(1.2, strokeWidth - 0.8)}
                          strokeLinecap="round"
                          className={`pointer-events-none ${isLit ? 'topo-edge-flow-fast' : 'topo-edge-flow'}`}
                        />
                      )}

                      {showParticles &&
                        Array.from({ length: particles }).map((_, idx) => {
                          const begin = idx === 0 ? '0s' : `-${(parseFloat(dur) / particles).toFixed(2)}s`;
                          return (
                            <g key={`${edge.id}-pt-${idx}`} className="pointer-events-none">
                              <circle
                                r={isLit ? 4.2 : 3.3}
                                fill={col.particle}
                                fillOpacity={0.52}
                                filter="url(#topo-dot-glow)"
                              >
                                <animateMotion dur={dur} begin={begin} repeatCount="indefinite" rotate="auto">
                                  <mpath href={`#${pathId}`} />
                                </animateMotion>
                              </circle>
                              <circle r={isLit ? 2.0 : 1.6} fill="#ffffff">
                                <animateMotion dur={dur} begin={begin} repeatCount="indefinite" rotate="auto">
                                  <mpath href={`#${pathId}`} />
                                </animateMotion>
                              </circle>
                            </g>
                          );
                        })}
                    </g>
                  );
                })}
              </svg>
            )}

            <div
              className="relative z-10 grid items-stretch"
              style={{
                gridTemplateColumns: columns
                  .map((c) => {
                    if (c.key === 'entry') return 'minmax(138px, 1.12fr)';
                    if (c.key === 'router') return 'minmax(140px, 1.14fr)';
                    if (c.key === 'node' || c.key === 'policy') return 'minmax(138px, 1.12fr)';
                    if (c.key === 'group' || c.key === 'nic' || c.key === 'target') return 'minmax(118px, 1fr)';
                    return 'minmax(116px, 1fr)';
                  })
                  .join(' '),
                columnGap: columns.length >= 7 ? '1.15rem' : columns.length === 6 ? '2rem' : '2.8rem',
              }}
            >
              {columns.map((col) => (
                <div key={col.key} className="flex flex-col gap-2 min-w-0">
                  <div className="px-1 pb-1 text-[10px] font-medium tracking-wider text-[var(--text-muted)] truncate">
                    {col.title}
                  </div>

                  <div className="flex-1 flex flex-col justify-center gap-2">
                    {col.nodes.map((node) => {
                      const tone = getNodeTone(node);
                      const toneStyle = NODE_TONE_STYLE[tone];
                      const Icon = getNodeIcon(node);
                      const { title: cleanLabel, tag: labelTag } = splitLabelAndTag(node.label);
                      const displaySub = labelTag || node.subtitle;
                      const singleMeta = pickSingleLineMeta(node, displaySub);
                      const prot = isProtectedNode(node);
                      const isLit = highlight ? highlight.nodeIds.has(node.id) : false;
                      const dimmed = Boolean(highlight && !isLit);
                      const dotInfo = getStatusDotClass(node);
                      const isSevereMismatch = node.status === 'mismatch';

                      if (prot) {
                        return (
                          <button
                            key={node.id}
                            ref={(el) => {
                              if (el) nodeRefs.current.set(node.id, el);
                              else nodeRefs.current.delete(node.id);
                            }}
                            type="button"
                            onMouseEnter={() => {
                              setHoveredNodeId(node.id);
                              setHoveredEdgeId(null);
                            }}
                            onMouseLeave={() => setHoveredNodeId(null)}
                            onFocus={() => setHoveredNodeId(node.id)}
                            onBlur={() => setHoveredNodeId(null)}
                            onClick={() => onSelectNode(node)}
                            style={{ opacity: dimmed ? 0.18 : 0.78 }}
                            title={node.subtitle || cleanLabel}
                            className="group w-full h-[32px] rounded-full topo-node-card px-2.5 flex items-center gap-1.5 text-left transition-all cursor-pointer hover:opacity-100"
                          >
                            <Shield className="h-3 w-3 shrink-0 text-slate-400" />
                            <span className="text-[10.5px] font-medium text-[var(--text-secondary)] truncate flex-1">
                              {cleanLabel}
                            </span>
                            <span className="h-1.5 w-1.5 rounded-full bg-slate-400/70 shrink-0" />
                          </button>
                        );
                      }

                      return (
                        <button
                          key={node.id}
                          ref={(el) => {
                            if (el) nodeRefs.current.set(node.id, el);
                            else nodeRefs.current.delete(node.id);
                          }}
                          type="button"
                          onMouseEnter={() => {
                            setHoveredNodeId(node.id);
                            setHoveredEdgeId(null);
                          }}
                          onMouseLeave={() => setHoveredNodeId(null)}
                          onFocus={() => setHoveredNodeId(node.id)}
                          onBlur={() => setHoveredNodeId(null)}
                          onClick={() => onSelectNode(node)}
                          style={{ opacity: dimmed ? 0.18 : node.active || node.configSelected ? 1 : 0.56 }}
                          title={`${stripLeadingEmoji(node.label)}${node.subtitle ? ` · ${node.subtitle}` : ''}`}
                          className={`group relative w-full min-h-[50px] rounded-[14px] topo-node-card px-2.5 py-2 text-left transition-all cursor-pointer ${
                            isSevereMismatch
                              ? 'ring-1 ring-rose-500/70'
                              : isLit
                                ? 'topo-node-card-glow'
                                : ''
                          }`}
                        >
                          {isSevereMismatch && (
                            <span className="absolute -top-2 right-2.5 z-10 rounded-full bg-rose-500 text-white px-1.5 py-0.5 text-[9px] font-semibold leading-none shadow-xs">
                              不一致
                            </span>
                          )}
                          <div className="space-y-1 min-w-0">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span
                                className={`h-5 w-5 rounded-md shrink-0 flex items-center justify-center ${toneStyle.slotBg}`}
                              >
                                <Icon className={`h-3 w-3 ${toneStyle.iconColor}`} />
                              </span>
                              <span className="text-[11.5px] font-semibold leading-tight text-[var(--text-primary)] truncate flex-1">
                                {cleanLabel}
                              </span>
                              <span className="relative flex h-2 w-2 shrink-0 items-center justify-center">
                                {dotInfo.pulse && effectiveAnimated && (
                                  <span className="topo-pulse-ring absolute inline-flex h-full w-full rounded-full bg-indigo-500" />
                                )}
                                <span
                                  className={`relative inline-flex h-1.5 w-1.5 rounded-full ${
                                    isSevereMismatch ? 'bg-rose-500' : dotInfo.cls
                                  }`}
                                />
                              </span>
                            </div>

                            <div className="text-[10.5px] leading-tight text-[var(--text-muted)] tabular truncate pl-0.5">
                              {singleMeta}
                            </div>
                          </div>
                        </button>
                      );
                    })}

                    {col.key === 'node' && pathFilter === 'all' && hiddenLayer3StandbyCount > 0 && (
                      <button
                        type="button"
                        onClick={() => setShowStandbyExpanded((v) => !v)}
                        className="w-full rounded-full border border-dashed border-[var(--outline-subtle)] px-2.5 py-1 text-[10px] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
                      >
                        {showStandbyExpanded ? '收起备用' : `+ ${hiddenLayer3StandbyCount} 备用`}
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>

            {/* 极简底部状态条：1 行路径摘要 + 4 个轻图例点 */}
            <div className="absolute left-3 right-3 bottom-2 z-20 flex items-center justify-between gap-3 rounded-full bg-[var(--surface-1)]/80 backdrop-blur-md border md-divider px-3.5 py-1 text-[11px]">
              <span className="flex items-center gap-2 min-w-0">
                <Activity className="h-3.5 w-3.5 text-[var(--primary)] shrink-0" />
                <span className="text-[var(--text-secondary)] truncate tabular">{liveReadout}</span>
              </span>
              <div className="hidden lg:flex items-center gap-3 text-[10px] text-[var(--text-muted)] shrink-0">
                <span className="inline-flex items-center gap-1">
                  <span className="h-1.5 w-1.5 rounded-full bg-indigo-500" />实时
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />正常
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />偏慢
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-1.5 w-1.5 rounded-full border border-slate-400" />待测
                </span>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
