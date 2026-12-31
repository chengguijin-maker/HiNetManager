import type {
  AdaptersResponse,
  ApplyResponse,
  ConnectionsSummaryResponse,
  CredentialItem,
  DoctorReport,
  DryRunResponse,
  EngineType,
  HinetConfig,
  HinetSchema,
  HomeportVerifyResponse,
  LiveProbeResult,
  MonitorConfig,
  MonitorConnMode,
  MonitorEventsResponse,
  MonitorLayer,
  MonitorNodesResponse,
  MonitorProbeResponse,
  MonitorSampleStatus,
  MonitorSamplesResponse,
  MonitorStatsResponse,
  MonitorStatusResponse,
  MonitorWindow,
  OverviewData,
  RoutingMode,
  RoutingModeResponse,
  RoutingVerifyResponse,
  SimulateResult,
  SnapshotItem,
  TopologyResponse,
  UiVersionInfo,
  VerifyResponse,
} from '../types/hinet';
import { DEFAULT_HOMEPORT } from '../types/hinet';

export class ApiError extends Error {
  code?: string;
  status?: number;
  steps?: ApplyResponse['steps'];
  warnings?: ApplyResponse['warnings'];
  autoRolledBack?: boolean;
  rollbackSource?: string;
  rollbackError?: string;
  requiresKernelRestart?: boolean;

  constructor(message: string, data?: Record<string, unknown>, status?: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    if (data) {
      if (typeof data.code === 'string') this.code = data.code;
      if (Array.isArray(data.steps)) this.steps = data.steps as ApplyResponse['steps'];
      if (Array.isArray(data.warnings)) this.warnings = data.warnings as ApplyResponse['warnings'];
      if (data.autoRolledBack !== undefined) this.autoRolledBack = Boolean(data.autoRolledBack);
      if (typeof data.rollbackSource === 'string') this.rollbackSource = data.rollbackSource;
      if (typeof data.rollbackError === 'string') this.rollbackError = data.rollbackError;
      if (data.requiresKernelRestart) this.requiresKernelRestart = true;
    }
  }
}

async function request<T>(
  url: string,
  opts: RequestInit & { timeoutMs?: number; allowReportFalse?: boolean } = {}
): Promise<T> {
  const { timeoutMs = 15000, allowReportFalse = false, headers, ...rest } = opts;
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      ...rest,
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        ...(headers || {}),
      },
    });
    const text = await res.text();
    let data: Record<string, unknown> = {};
    if (text) {
      try {
        data = JSON.parse(text) as Record<string, unknown>;
      } catch {
        data = { error: text };
      }
    }
    const isErrorResponse = !res.ok || (data.ok === false && (!allowReportFalse || Boolean(data.error)));
    if (isErrorResponse) {
      throw new ApiError(
        String(data.error || `HTTP ${res.status}`),
        data,
        res.status
      );
    }
    return data as unknown as T;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new ApiError(`请求超时 (${Math.round(timeoutMs / 1000)}s): ${url}`);
    }
    throw new ApiError(err instanceof Error ? err.message : String(err));
  } finally {
    window.clearTimeout(timer);
  }
}

export function normalizeConfig(raw: Partial<HinetConfig>): HinetConfig {
  return {
    engine: raw.engine === 'concord' ? 'concord' : 'mihomo',
    takeover_mode: raw.takeover_mode || 'tun',
    profile_mode: raw.profile_mode || 'company_direct',
    routing_mode:
      raw.routing_mode === 'direct' || raw.routing_mode === 'global' || raw.routing_mode === 'rule'
        ? raw.routing_mode
        : 'rule',
    global_proxy: typeof raw.global_proxy === 'string' ? raw.global_proxy : '',
    global_strict: raw.global_strict !== false,
    office_if: raw.office_if || '',
    public_if: raw.public_if || '',
    allow_lan: raw.allow_lan !== false,
    listen_host: raw.listen_host || '',
    block_quic_on_proxy: Boolean(raw.block_quic_on_proxy),
    subscriptions: Array.isArray(raw.subscriptions) ? raw.subscriptions : [],
    share_links: Array.isArray(raw.share_links) ? raw.share_links : [],
    dns: {
      enhanced_mode: 'redir-host',
      respect_rules: raw.dns?.respect_rules !== false,
      listen: raw.dns?.listen || '127.0.0.1:15353',
      public_nameservers: raw.dns?.public_nameservers?.length
        ? raw.dns.public_nameservers
        : ['223.5.5.5', '119.29.29.29'],
      proxy_nameservers: raw.dns?.proxy_nameservers?.length
        ? raw.dns.proxy_nameservers
        : ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'],
    },
    sniffer: {
      enable: raw.sniffer?.enable !== false,
      force_dns_mapping: raw.sniffer?.force_dns_mapping !== false,
      parse_pure_ip: raw.sniffer?.parse_pure_ip !== false,
      skip_domains: Array.isArray(raw.sniffer?.skip_domains) ? raw.sniffer.skip_domains : [],
    },
    tun: {
      enable: raw.takeover_mode === 'tun',
      stack: raw.tun?.stack || 'mixed',
      mtu: Number(raw.tun?.mtu) || 1400,
      gso: Boolean(raw.tun?.gso),
      auto_route: raw.tun?.auto_route !== false,
      auto_detect_interface: Boolean(raw.tun?.auto_detect_interface),
      strict_route: Boolean(raw.tun?.strict_route),
      disable_icmp_forwarding: raw.tun?.disable_icmp_forwarding !== false,
      dns_hijack: raw.tun?.dns_hijack || ['any:53'],
      route_exclude_address: Array.isArray(raw.tun?.route_exclude_address)
        ? raw.tun.route_exclude_address
        : ['127.0.0.0/8', '192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12', '100.64.0.0/10'],
    },
    bypass_processes: Array.isArray(raw.bypass_processes) ? raw.bypass_processes : [],
    office_processes: Array.isArray(raw.office_processes) ? raw.office_processes : [],
    office_domains: Array.isArray(raw.office_domains) ? raw.office_domains : [],
    feishu_domains: Array.isArray(raw.feishu_domains) ? raw.feishu_domains : [],
    custom: {
      direct: Array.isArray(raw.custom?.direct) ? raw.custom.direct : [],
      proxy: Array.isArray(raw.custom?.proxy) ? raw.custom.proxy : [],
      office: Array.isArray(raw.custom?.office) ? raw.custom.office : [],
    },
    app_listeners: Array.isArray(raw.app_listeners) ? raw.app_listeners : [],
    homeport: {
      ...DEFAULT_HOMEPORT,
      ...(raw.homeport || {}),
      groups: Array.isArray(raw.homeport?.groups) ? raw.homeport.groups : [...DEFAULT_HOMEPORT.groups],
      custom_domains: Array.isArray(raw.homeport?.custom_domains) ? raw.homeport.custom_domains : [],
      local_port:
        raw.homeport?.local_port === undefined || raw.homeport?.local_port === null || raw.homeport?.local_port === 0
          ? null
          : Number(raw.homeport.local_port),
    },
  };
}

export const hinetApi = {
  getSchema: () => request<{ ok: boolean; schema: HinetSchema }>('./api/schema'),
  getOverview: () => request<OverviewData>('./api/overview'),
  getConfig: async () => {
    const res = await request<{ ok: boolean; config: Partial<HinetConfig> }>('./api/config');
    return { ...res, config: normalizeConfig(res.config || {}) };
  },
  getSnapshots: () => request<{ ok: boolean; snapshots: SnapshotItem[] }>('./api/snapshots'),
  getDoctor: (fresh = false) =>
    request<{ ok: boolean; doctor: DoctorReport; cached?: boolean; updatedAt?: number }>(
      fresh ? './api/doctor?fresh=1' : './api/doctor',
      { timeoutMs: 45000 }
    ),
  getAdapters: async (): Promise<AdaptersResponse> => {
    try {
      return await request<AdaptersResponse>('./api/network/adapters');
    } catch {
      return { ok: false, adapters: [] };
    }
  },
  getCredentials: async (): Promise<CredentialItem[]> => {
    try {
      const res = await request<{ ok: boolean; credentials?: CredentialItem[]; items?: CredentialItem[] }>(
        './api/credentials/list'
      );
      return res.credentials || res.items || [];
    } catch {
      return [];
    }
  },
  dryRun: (config: HinetConfig) =>
    request<DryRunResponse>('./api/config/dry-run', {
      method: 'POST',
      body: JSON.stringify({ config }),
      timeoutMs: 30000,
    }),
  applyConfig: (config: HinetConfig) =>
    request<ApplyResponse>('./api/config/apply', {
      method: 'POST',
      body: JSON.stringify({ config }),
      timeoutMs: 45000,
    }),
  switchEngine: (engine: EngineType, dryRunOnly = false) =>
    request<{
      ok: boolean;
      engine: EngineType;
      dryRunOnly?: boolean;
      steps?: ApplyResponse['steps'];
      warnings?: ApplyResponse['warnings'];
      message?: string;
    }>('./api/engine', {
      method: 'POST',
      body: JSON.stringify({ engine, dryRunOnly }),
      timeoutMs: 110000,
    }),
  switchProxy: (group: string, name: string) =>
    request<{ ok: boolean; group: string; name: string }>(
      `./api/proxies/${encodeURIComponent(group)}`,
      { method: 'PUT', body: JSON.stringify({ name }) }
    ),
  testDelay: (params: { group?: string; name?: string; timeout?: number }) =>
    request<{ ok: boolean; delays: Record<string, number | null> }>('./api/proxies/delay', {
      method: 'POST',
      body: JSON.stringify({ timeout: params.timeout || 5000, ...params }),
      timeoutMs: 38000,
    }),
  refreshProviders: (type: 'proxies' | 'rules' | 'all', id?: string) =>
    request<{ ok: boolean; results?: Array<{ id: string; ok: boolean; error?: string }> }>(
      './api/providers/refresh',
      {
        method: 'POST',
        body: JSON.stringify({ type, ...(id ? { id } : {}) }),
        timeoutMs: 30000,
      }
    ),
  simulate: (payload: { target: string; process?: string; inPort?: number | null }) =>
    request<{ ok: boolean; result: SimulateResult }>('./api/simulate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  probe: (payload: { target: string; process?: string; inPort?: number | null; mode: string }) =>
    request<{ ok: boolean; offline: SimulateResult; live: LiveProbeResult }>('./api/probe', {
      method: 'POST',
      body: JSON.stringify(payload),
      timeoutMs: 25000,
    }),
  verifySuite: (payload: { live: boolean; category?: string }) =>
    request<VerifyResponse>('./api/verify', {
      method: 'POST',
      body: JSON.stringify(payload),
      timeoutMs: payload.live ? 90000 : 20000,
      allowReportFalse: true,
    }),
  verifyHomeport: () =>
    request<HomeportVerifyResponse>('./api/homeport/verify', {
      method: 'POST',
      body: JSON.stringify({}),
      timeoutMs: 35000,
      allowReportFalse: true,
    }),
  getConnections: (limit = 50) =>
    request<ConnectionsSummaryResponse>(`./api/connections/summary?limit=${limit}`),
  closeConnection: (id: string) =>
    request<{ ok: boolean }>(`./api/connections/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  rollbackSnapshot: (id: string) =>
    request<{ ok: boolean; snapshotId?: string; message?: string }>('./api/snapshots/rollback', {
      method: 'POST',
      body: JSON.stringify({ id }),
      timeoutMs: 30000,
    }),
  getVersion: () =>
    request<UiVersionInfo>('./api/version', { timeoutMs: 8000, cache: 'no-store' }),
  getTopology: (view: 'logical' | 'physical' = 'logical') =>
    request<TopologyResponse>(`./api/topology?view=${view}`, { timeoutMs: 12000, cache: 'no-store' }),
  getRoutingMode: () =>
    request<RoutingModeResponse>('./api/routing-mode', { timeoutMs: 12000, cache: 'no-store' }),
  setRoutingMode: (payload: { routing_mode: RoutingMode; global_proxy?: string; global_strict?: boolean }) =>
    request<RoutingModeResponse>('./api/routing-mode', {
      method: 'POST',
      body: JSON.stringify(payload),
      timeoutMs: 45000,
    }),
  getMonitorStatus: () =>
    request<MonitorStatusResponse>('./api/monitor/status', { timeoutMs: 10000, cache: 'no-store' }),
  getMonitorNodes: (window: MonitorWindow = '24h') =>
    request<MonitorNodesResponse>(`./api/monitor/nodes?window=${encodeURIComponent(window)}`, {
      timeoutMs: 12000,
      cache: 'no-store',
    }),
  getMonitorEvents: (params: { window?: string; kind?: string; nodeName?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.window) qs.set('window', params.window);
    if (params.kind) qs.set('kind', params.kind);
    if (params.nodeName) qs.set('nodeName', params.nodeName);
    qs.set('limit', String(params.limit ?? 80));
    return request<MonitorEventsResponse>(`./api/monitor/events?${qs.toString()}`, {
      timeoutMs: 12000,
      cache: 'no-store',
    });
  },
  getRoutingVerify: () =>
    request<RoutingVerifyResponse>('./api/routing/verify', { timeoutMs: 15000, cache: 'no-store' }),
  runRoutingVerify: (payload: { liveTrace?: boolean } = {}) =>
    request<RoutingVerifyResponse>('./api/routing/verify', {
      method: 'POST',
      body: JSON.stringify(payload),
      timeoutMs: 35000,
    }),
  getMonitorConfig: () =>
    request<{ ok: boolean; config: MonitorConfig }>('./api/monitor/config', {
      timeoutMs: 10000,
      cache: 'no-store',
    }),
  updateMonitorConfig: (config: Partial<MonitorConfig>) =>
    request<{ ok: boolean; config: MonitorConfig }>('./api/monitor/config', {
      method: 'PUT',
      body: JSON.stringify(config),
      timeoutMs: 15000,
    }),
  triggerMonitorProbe: (payload: {
    targetId?: string;
    nodeName?: string;
    allNodes?: boolean;
    layer?: MonitorLayer;
    includeWarm?: boolean;
  }) =>
    request<MonitorProbeResponse>('./api/monitor/probe', {
      method: 'POST',
      body: JSON.stringify(payload),
      timeoutMs: 60000,
    }),
  getMonitorStats: (params: {
    targetId?: string;
    nodeName?: string;
    window: MonitorWindow;
    layer?: MonitorLayer;
    connMode?: MonitorConnMode;
  }) => {
    const qs = new URLSearchParams({
      window: params.window,
      layer: params.layer || 'all',
    });
    if (params.targetId) qs.set('targetId', params.targetId);
    if (params.nodeName) qs.set('nodeName', params.nodeName);
    if (params.connMode) qs.set('connMode', params.connMode);
    return request<MonitorStatsResponse>(`./api/monitor/stats?${qs.toString()}`, {
      timeoutMs: 15000,
      cache: 'no-store',
    });
  },
  getMonitorSamples: (params: {
    targetId?: string;
    nodeName?: string;
    window: MonitorWindow;
    layer?: MonitorLayer;
    status?: MonitorSampleStatus;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams({
      window: params.window,
      layer: params.layer || 'all',
      status: params.status || 'all',
      limit: String(params.limit ?? 50),
      offset: String(params.offset ?? 0),
    });
    if (params.targetId) qs.set('targetId', params.targetId);
    if (params.nodeName) qs.set('nodeName', params.nodeName);
    return request<MonitorSamplesResponse>(`./api/monitor/samples?${qs.toString()}`, {
      timeoutMs: 15000,
      cache: 'no-store',
    });
  },
};
