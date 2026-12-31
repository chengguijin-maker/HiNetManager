import type {
  AdapterInfo,
  HinetConfig,
  OverviewData,
  RoutingMode,
  TopologyEdge,
  TopologyNode,
  TopologyNodeStatus,
  TopologyResponse,
} from '../types/hinet';

export const ROUTING_MODE_META: Record<
  RoutingMode,
  { label: string; shortLabel: string; summary: string; badge: string }
> = {
  direct: {
    label: '直连',
    shortLabel: '直连',
    badge: '绕过代理',
    summary: '所有公网流量直接走物理网卡出去，仅保留本机回环与内网保护。',
  },
  rule: {
    label: '规则分流',
    shortLabel: '规则分流',
    badge: '日常推荐',
    summary: '按规则自动区分办公内网、国内直连、海外代理与链式住宅出口。',
  },
  global: {
    label: '全局指定代理',
    shortLabel: '全局代理',
    badge: '单出口收敛',
    summary: '除回环、局域网与代理服务器自身外，全部公网流量走所选指定节点出去。',
  },
};

export const NODE_STATUS_META: Record<
  TopologyNodeStatus,
  { label: string; dot: string; badge: string }
> = {
  ok: { label: '正常', dot: 'bg-emerald-500', badge: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300' },
  warn: { label: '偏慢', dot: 'bg-amber-500', badge: 'bg-amber-500/12 text-amber-700 dark:text-amber-300' },
  degraded: { label: '降级', dot: 'bg-orange-500', badge: 'bg-orange-500/12 text-orange-700 dark:text-orange-300' },
  down: { label: '异常', dot: 'bg-rose-500', badge: 'bg-rose-500/12 text-rose-700 dark:text-rose-300' },
  mismatch: { label: '不一致', dot: 'bg-rose-500', badge: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' },
  idle: { label: '待机', dot: 'bg-slate-400', badge: 'bg-[var(--surface-1)] text-[var(--text-muted)]' },
  unknown: { label: '待测', dot: 'border border-slate-400 bg-transparent', badge: 'bg-[var(--surface-1)] text-[var(--text-muted)]' },
};

export const ERROR_CLASS_LABELS: Record<string, string> = {
  ok: '正常',
  dns: 'DNS 解析失败',
  tcp_timeout: 'TCP 连接超时',
  tcp_refused: 'TCP 连接被拒',
  tls: 'TLS 握手失败',
  http_status: 'HTTP 状态异常',
  unexpected_redirect: '异常重定向 (302)',
  body_mismatch: '响应内容不匹配',
  exit_loc_mismatch: '出口地区不匹配',
  proxy_err: '代理链路错误',
  timeout: '请求超时',
};

export const PERCENTILE_SOURCE_LABELS: Record<string, string> = {
  exact_raw: '精确原始样本',
  merged_histogram: '合并直方图近似',
  mixed: '混合口径（归档桶+原始样本）',
  legacy_bucket_approx: '旧桶近似',
};

export const UDP_POLICY_LABELS: Record<string, { label: string; tone: string }> = {
  proxy: { label: 'UDP 经代理转发', tone: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300' },
  reject_no_leak: { label: '已阻断 UDP 防直连泄露', tone: 'bg-amber-500/12 text-amber-800 dark:text-amber-300' },
  warn_may_leak: { label: '警告：UDP 可能泄露直连', tone: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' },
};

export function formatDurationSec(sec: number | null | undefined): string {
  if (sec == null || !Number.isFinite(sec)) return '—';
  if (sec <= 0) return '0s';
  if (sec < 60) return `${Math.round(sec)}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${Math.round(sec % 60)}s`;
  return `${(sec / 3600).toFixed(1)}h`;
}

export const LAYER_TITLES: Array<{ layer: 0 | 1 | 2 | 3 | 4; title: string; hint: string }> = [
  { layer: 0, title: '本机入口', hint: '流量起点' },
  { layer: 1, title: '路由模式', hint: '分叉决策' },
  { layer: 2, title: '分叉策略', hint: '去向分类' },
  { layer: 3, title: '代理 / 中转节点', hint: '出口选择' },
  { layer: 4, title: '出口与互联网', hint: '最终落地' },
];

export function formatMs(val: number | null | undefined, digits = 0): string {
  if (val == null || !Number.isFinite(val)) return '—';
  if (val < 1 && val > 0) return `${val.toFixed(1)} ms`;
  return `${val.toFixed(digits)} ms`;
}

export function formatRatePercent(val: number | null | undefined, digits = 1): string {
  if (val == null || !Number.isFinite(val)) return '—';
  const pct = val <= 1 && val >= 0 ? val * 100 : val;
  return `${pct.toFixed(digits)}%`;
}

export function formatRatio(val: number | null | undefined): string {
  if (val == null || !Number.isFinite(val)) return '—';
  return `${val.toFixed(1)}×`;
}

export function describeAmplificationRatio(val: number | null | undefined): {
  text: string;
  tone: 'good' | 'warn' | 'bad' | 'muted';
} {
  if (val == null || !Number.isFinite(val)) {
    return { text: '暂无 TCP 基线或 HTTPS 冷连接样本', tone: 'muted' };
  }
  if (val <= 5.0) {
    return { text: '正常（典型冷 HTTPS 经代理约 3–5 倍）', tone: 'good' };
  }
  if (val <= 6.0) {
    return { text: '略偏高，建议关注 TLS 与代理握手耗时', tone: 'warn' };
  }
  return { text: '偏高（>6×），握手、DNS 或中转链路可能拥塞', tone: 'bad' };
}

export function formatTimestampShort(ts: string | number | null | undefined): string {
  if (ts == null || ts === '') return '—';
  const d = new Date(typeof ts === 'number' && ts < 1e12 ? ts * 1000 : ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toLocaleTimeString('zh-CN', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function formatTimestampDateTime(ts: string | number | null | undefined): string {
  if (ts == null || ts === '') return '—';
  const d = new Date(typeof ts === 'number' && ts < 1e12 ? ts * 1000 : ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  const time = d.toLocaleTimeString('zh-CN', { hour12: false, hour: '2-digit', minute: '2-digit' });
  return `${mm}-${dd} ${time}`;
}

export function formatBytesCompact(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes)) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(2)} MB`;
}

/**
 * 在后端 /api/topology 尚未就绪或暂时离线时，基于本地 config + overview 构造兜底拓扑图，
 * 保证界面在任何时候都不会空白或崩溃。
 */
export function buildFallbackTopology(
  config: HinetConfig,
  overview: OverviewData | null,
  adapters: AdapterInfo[],
  degradedSingleNic: boolean
): TopologyResponse {
  const mode: RoutingMode = config.routing_mode || overview?.routing_mode || 'rule';
  const globalTarget = config.global_proxy || overview?.global_proxy || overview?.kernel?.overseasNow || '';
  const officeAdapter = adapters.find((a) => a.role === 'office' || a.name === (config.office_if || '办公'));
  const publicAdapter = adapters.find((a) => a.role === 'public' || a.name === (config.public_if || 'NET'));
  const overseasNow = overview?.kernel?.overseasNow || '待选择节点';
  const mixedPort = overview?.status?.mixedPort || 17890;

  const takeoverText =
    config.takeover_mode === 'tun'
      ? `TUN 虚拟网卡 · :${mixedPort}`
      : config.takeover_mode === 'system_proxy'
        ? `系统代理 · :${mixedPort}`
        : `纯端口监听 · :${mixedPort}`;

  const proxyDelay = (() => {
    const entry = overview?.kernel?.proxies?.[mode === 'global' ? globalTarget : overseasNow];
    const hist = entry?.history;
    if (Array.isArray(hist) && hist.length > 0 && hist[hist.length - 1].delay > 0) {
      return hist[hist.length - 1].delay;
    }
    return null;
  })();

  const nodes: TopologyNode[] = [
    {
      id: 'entry-local',
      label: '本机流量入口',
      subtitle: takeoverText,
      layer: 0,
      kind: 'entry',
      active: true,
      optional: false,
      status: overview?.status?.running ? 'ok' : 'down',
    },
    {
      id: 'router-mode',
      label: ROUTING_MODE_META[mode].label,
      subtitle:
        mode === 'global'
          ? `全部公网 → ${globalTarget || '待选节点'}`
          : mode === 'direct'
            ? '全部公网直连物理网卡'
            : config.profile_mode === 'cn_anti_gfw'
              ? '绕过大陆 + 防投毒'
              : '公司直连默认',
      layer: 1,
      kind: 'router',
      active: true,
      optional: false,
      status: 'ok',
    },
    {
      id: 'policy-protected',
      label: '本机回环 / 局域网保护',
      subtitle: '127.0.0.1 · 私网 · 控制面',
      layer: 2,
      kind: 'policy',
      active: true,
      optional: false,
      status: 'ok',
      meta: { isLoopbackProtected: true },
    },
    {
      id: 'policy-office',
      label: '办公内网分叉',
      subtitle: degradedSingleNic ? '办公网卡离线 · 拒绝外泄' : `${config.office_domains.length} 办公域 + 飞书`,
      layer: 2,
      kind: 'policy',
      active: mode === 'rule' && !degradedSingleNic,
      optional: true,
      status: degradedSingleNic ? 'degraded' : mode === 'rule' ? 'ok' : 'idle',
    },
    {
      id: 'policy-direct',
      label: '国内 / 直连分叉',
      subtitle: mode === 'direct' ? '全局直连主路径' : '国内网站直出物理网卡',
      layer: 2,
      kind: 'policy',
      active: mode === 'direct' || mode === 'rule',
      optional: true,
      status: mode === 'global' ? 'idle' : 'ok',
      probeTargetId: 'direct',
    },
    {
      id: 'policy-proxy',
      label: mode === 'global' ? '🎯 全局出口' : '海外代理分叉',
      subtitle: mode === 'global' ? '公网流量全部收敛于此' : '境外与自定义代理域',
      layer: 2,
      kind: 'policy',
      active: mode === 'rule' || mode === 'global',
      optional: true,
      status: mode === 'direct' ? 'idle' : 'ok',
      probeTargetId: 'overseas',
    },
    ...(config.homeport.enabled
      ? [
          {
            id: 'policy-homeport',
            label: '链式住宅分叉',
            subtitle: `${config.homeport.groups.length} 组风控场景`,
            layer: 2 as const,
            kind: 'policy' as const,
            active: mode === 'rule',
            optional: true,
            status: mode === 'rule' ? ('ok' as const) : ('idle' as const),
            probeTargetId: 'homeport',
          },
        ]
      : []),
    {
      id: 'node-office-if',
      label: officeAdapter?.name || config.office_if || '办公网卡',
      subtitle: degradedSingleNic ? '离线保护' : officeAdapter?.ipv4 || '内网专口',
      layer: 3,
      kind: 'nic',
      active: mode === 'rule' && !degradedSingleNic,
      optional: true,
      status: degradedSingleNic ? 'down' : mode === 'rule' ? 'ok' : 'idle',
    },
    {
      id: 'node-active-proxy',
      label: mode === 'global' ? globalTarget || '未指定代理' : overseasNow,
      subtitle: mode === 'global' ? '当前全局指定节点' : '海外代理当前出口',
      layer: 3,
      kind: 'node',
      active: mode !== 'direct',
      optional: true,
      status: mode === 'direct' ? 'idle' : proxyDelay ? 'ok' : 'unknown',
      probeTargetId: 'overseas',
      metrics: {
        rttP50Ms: proxyDelay,
        httpTotalP50Ms: null,
        httpTotalP90Ms: null,
        successRate: null,
        jitterMs: null,
        amplificationRatio: null,
        lastProbeAt: null,
      },
    },
    ...(config.homeport.enabled
      ? [
          {
            id: 'node-homeport-exit',
            label: config.homeport.server ? `${config.homeport.server}:${config.homeport.port}` : '静态住宅出口',
            subtitle: `经 ${config.homeport.dialer_proxy}`,
            layer: 3 as const,
            kind: 'relay' as const,
            active: mode === 'rule',
            optional: true,
            status: mode === 'rule' ? ('ok' as const) : ('idle' as const),
            probeTargetId: 'homeport',
          },
        ]
      : []),
    {
      id: 'target-lan',
      label: '本机与局域网',
      subtitle: '不经代理直接放行',
      layer: 4,
      kind: 'target',
      active: true,
      optional: false,
      status: 'ok',
    },
    {
      id: 'target-internet',
      label: `互联网目标 (${publicAdapter?.name || config.public_if || 'NET'})`,
      subtitle: '最终公网访问出口',
      layer: 4,
      kind: 'target',
      active: true,
      optional: false,
      status: 'ok',
    },
  ];

  const edges: TopologyEdge[] = [
    { id: 'e-entry-router', source: 'entry-local', target: 'router-mode', active: true, state: 'active', kind: 'primary' },
    { id: 'e-router-prot', source: 'router-mode', target: 'policy-protected', label: '防环回', active: true, state: 'active', kind: 'protected' },
    { id: 'e-prot-lan', source: 'policy-protected', target: 'target-lan', active: true, state: 'active', kind: 'protected' },
    {
      id: 'e-router-office',
      source: 'router-mode',
      target: 'policy-office',
      label: degradedSingleNic ? '离线拒发' : '内网规则',
      active: mode === 'rule' && !degradedSingleNic,
      state: degradedSingleNic ? 'blocked' : mode === 'rule' ? 'active' : 'standby',
      kind: 'branch',
    },
    {
      id: 'e-office-nic',
      source: 'policy-office',
      target: 'node-office-if',
      active: mode === 'rule' && !degradedSingleNic,
      state: degradedSingleNic ? 'blocked' : mode === 'rule' ? 'active' : 'standby',
      kind: 'branch',
    },
    {
      id: 'e-office-lan',
      source: 'node-office-if',
      target: 'target-lan',
      active: mode === 'rule' && !degradedSingleNic,
      state: degradedSingleNic ? 'blocked' : mode === 'rule' ? 'active' : 'standby',
      kind: 'branch',
    },
    {
      id: 'e-router-direct',
      source: 'router-mode',
      target: 'policy-direct',
      label: mode === 'direct' ? '全部直连' : '国内直连',
      active: mode !== 'global',
      state: mode === 'global' ? 'standby' : 'active',
      kind: mode === 'direct' ? 'primary' : 'bypass',
    },
    {
      id: 'e-direct-net',
      source: 'policy-direct',
      target: 'target-internet',
      active: mode !== 'global',
      state: mode === 'global' ? 'standby' : 'active',
      kind: mode === 'direct' ? 'primary' : 'bypass',
    },
    {
      id: 'e-router-proxy',
      source: 'router-mode',
      target: 'policy-proxy',
      label: mode === 'global' ? '全部收敛' : '海外规则',
      active: mode !== 'direct',
      state: mode === 'direct' ? 'standby' : 'active',
      kind: mode === 'global' ? 'primary' : 'branch',
    },
    {
      id: 'e-proxy-node',
      source: 'policy-proxy',
      target: 'node-active-proxy',
      active: mode !== 'direct',
      state: mode === 'direct' ? 'standby' : 'active',
      kind: mode === 'global' ? 'primary' : 'branch',
    },
    {
      id: 'e-node-net',
      source: 'node-active-proxy',
      target: 'target-internet',
      active: mode !== 'direct',
      state: mode === 'direct' ? 'standby' : 'active',
      kind: mode === 'global' ? 'primary' : 'branch',
    },
  ];

  if (config.homeport.enabled) {
    edges.push(
      {
        id: 'e-router-hp',
        source: 'router-mode',
        target: 'policy-homeport',
        label: '风控场景',
        active: mode === 'rule',
        state: mode === 'rule' ? 'active' : 'standby',
        kind: 'chain',
      },
      {
        id: 'e-hp-exit',
        source: 'policy-homeport',
        target: 'node-homeport-exit',
        active: mode === 'rule',
        state: mode === 'rule' ? 'active' : 'standby',
        kind: 'chain',
      },
      {
        id: 'e-hp-net',
        source: 'node-homeport-exit',
        target: 'target-internet',
        active: mode === 'rule',
        state: mode === 'rule' ? 'active' : 'standby',
        kind: 'chain',
      }
    );
  }

  const branchCount = config.homeport.enabled ? 4 : 3;
  const activeCount =
    mode === 'direct' ? 1 : mode === 'global' ? 1 : config.homeport.enabled ? (degradedSingleNic ? 3 : 4) : degradedSingleNic ? 2 : 3;

  return {
    ok: true,
    updatedAt: new Date().toISOString(),
    summary: {
      routingMode: mode,
      globalProxyTarget: mode === 'global' ? globalTarget || null : null,
      totalPaths: branchCount,
      activePathCount: activeCount,
      forkCount: branchCount,
      activeChainLabels:
        mode === 'global'
          ? ['本机入口', '全局指定代理', globalTarget || '未指定节点', '互联网']
          : mode === 'direct'
            ? ['本机入口', '全部直连', publicAdapter?.name || config.public_if || 'NET', '互联网']
            : ['本机入口', '规则分流', '办公/国内/海外', '出口网卡'],
    },
    nodes,
    edges,
  };
}
