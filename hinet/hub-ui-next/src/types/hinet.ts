export type EngineType = 'mihomo' | 'concord';
export type TakeoverMode = 'tun' | 'system_proxy' | 'port_only';
export type ProfileMode = 'company_direct' | 'cn_anti_gfw';
export type TunStack = 'mixed' | 'system' | 'gvisor';
export type HomeportProtocol = 'socks5' | 'http';
export type HomeportGroupId =
  | 'claude'
  | 'openai'
  | 'risk'
  | 'captcha'
  | 'pay'
  | 'google'
  | 'x'
  | 'github'
  | 'ipcheck';
export type NavViewId = 'dashboard' | 'proxies' | 'homeport' | 'routing' | 'profiles' | 'diagnostics';
export type ThemePreference = 'light' | 'dark' | 'system';

export interface SubscriptionItem {
  id: string;
  name: string;
  enabled: boolean;
  sourceType?: 'cred' | 'url';
  cred_id?: string;
  field?: string;
  url?: string;
  hasUrl?: boolean;
  urlMasked?: string;
  interval: number;
  prefix?: string;
  filter?: string;
  exclude_filter?: string;
}

export interface AppListenerItem {
  name: string;
  port: number;
  protocol: 'mixed' | 'http' | 'socks' | string;
  target: string;
  listen_host?: string;
  lock_target: boolean;
  remark?: string;
}

export interface HomeportConfig {
  enabled: boolean;
  protocol: HomeportProtocol;
  server: string;
  port: number;
  cred_id: string;
  username: string;
  password?: string;
  hasPassword?: boolean;
  passwordMasked?: string;
  dialer_proxy: string;
  groups: HomeportGroupId[];
  custom_domains: string[];
  local_port: number | null;
  block_anthropic_ipv6: boolean;
  force_doh: boolean;
}

export interface HinetConfig {
  engine: EngineType;
  takeover_mode: TakeoverMode;
  profile_mode: ProfileMode;
  office_if?: string;
  public_if?: string;
  allow_lan: boolean;
  listen_host?: string;
  block_quic_on_proxy: boolean;
  subscriptions: SubscriptionItem[];
  share_links: Array<string | { uri: string; enabled?: boolean }>;
  dns: {
    enhanced_mode: string;
    respect_rules: boolean;
    listen: string;
    public_nameservers: string[];
    proxy_nameservers: string[];
  };
  sniffer: {
    enable: boolean;
    force_dns_mapping: boolean;
    parse_pure_ip: boolean;
    skip_domains: string[];
  };
  tun: {
    enable?: boolean;
    stack: TunStack;
    mtu: number;
    gso: boolean;
    auto_route: boolean;
    auto_detect_interface?: boolean;
    strict_route: boolean;
    disable_icmp_forwarding: boolean;
    dns_hijack?: string[];
    route_exclude_address: string[];
  };
  bypass_processes: string[];
  office_processes: string[];
  office_domains: string[];
  feishu_domains: string[];
  custom: {
    direct: string[];
    proxy: string[];
    office: string[];
  };
  app_listeners: AppListenerItem[];
  homeport: HomeportConfig;
}

export interface SchemaChoice {
  id: string;
  label: string;
  badge?: string;
  recommended?: boolean;
  summary?: string;
  pros?: string[];
  cons?: string[];
}

export interface SchemaRuleLayer {
  id: string;
  title: string;
  matchDesc: string;
  outboundDesc: string;
  note?: string;
  editableField?: string;
}

export interface HinetSchema {
  takeoverModes: SchemaChoice[];
  tunStacks: SchemaChoice[];
  profileModes: SchemaChoice[];
  ruleLayers: SchemaRuleLayer[];
  fieldHints: Record<string, { label: string; hint: string; recommended?: string; range?: string }>;
}

export interface KernelProxyEntry {
  name?: string;
  type?: string;
  now?: string;
  all?: string[];
  udp?: boolean;
  history?: Array<{ time?: string; delay: number }>;
  dialerProxy?: string;
  'dialer-proxy'?: string;
}

export interface OverviewData {
  ok: boolean;
  sandbox?: boolean;
  engine?: EngineType;
  takeover_mode: TakeoverMode;
  profile_mode: ProfileMode;
  tun_stack?: TunStack;
  allow_lan?: boolean;
  block_quic_on_proxy?: boolean;
  runtimeDnsSummary?: {
    enhancedMode?: string | null;
    respectRules?: boolean;
    directNameserverPresent?: boolean;
    directNameserverRemoved?: boolean;
    fallbackCount?: number;
    policyCount?: number;
    listen?: string | null;
  } | null;
  doctorSummary?: {
    ok: boolean | null;
    pending?: boolean;
    updatedAt?: number | null;
    durationMs?: number;
    issues?: string[];
  };
  doctor?: DoctorReport | null;
  status?: {
    running: boolean;
    pid: number | null;
    controller: string;
    mixedPort: number;
    officePort: number;
    webuiUrl: string;
    wsBaseUrl: string;
    secret?: string;
    engine?: EngineType;
  };
  kernel?: {
    version?: { version?: string; meta?: boolean; premium?: boolean; engine?: string } | null;
    overseasNow?: string | null;
    officeNow?: string | null;
    homeportNow?: string | null;
    proxies?: Record<string, KernelProxyEntry>;
    proxyProviders?: Record<string, { proxies?: Array<{ name: string; type?: string }>; updatedAt?: string }>;
    ruleProviders?: Record<string, { ruleCount?: number; updatedAt?: string; behavior?: string }>;
  };
}

export interface DoctorReport {
  ok: boolean;
  issues?: string[];
  processCounts?: { hinetManager?: number; hinetDesktop?: number; concord?: number };
  ports?: Record<string, boolean>;
  adapters?: {
    adapters?: { office?: string; public?: string; metaTun?: string; [k: string]: string | undefined };
    officeIf?: string;
    publicIf?: string;
    degradedSingleNic?: boolean;
  };
  assets?: {
    geoipMetadb?: boolean;
    geoipDat?: boolean;
    rulesFresh?: boolean;
    [k: string]: unknown;
  };
  weakHostSendWarning?: string | null;
}

export interface AdapterInfo {
  name: string;
  status: 'Up' | 'Down' | 'Unknown' | string;
  ipv4?: string;
  dns?: string[];
  role?: 'office' | 'public' | 'tun' | 'other' | string;
  description?: string;
}

export interface AdaptersResponse {
  ok: boolean;
  adapters: AdapterInfo[];
  officeIf?: string;
  publicIf?: string;
  degradedSingleNic?: boolean;
  officeDns?: string[];
}

export interface CredentialItem {
  id: string;
  label?: string;
  category?: string;
  fields?: string[];
  maskedHint?: string;
}

export interface StepResult {
  name: string;
  ok: boolean;
  ms?: number;
  detail?: string;
}

export interface DryRunWarning {
  level?: 'warning' | 'info' | 'error' | string;
  code?: string;
  path?: string;
  node?: string;
  message: string;
}

export interface DryRunResponse {
  ok: boolean;
  engine?: EngineType;
  steps?: StepResult[];
  warnings?: Array<DryRunWarning | string>;
  summary?: {
    ruleCount?: number;
    proxyCount?: number;
    groupCount?: number;
    providerCount?: number;
    officeIf?: string;
    publicIf?: string;
    degradedSingleNic?: boolean;
  };
}

export interface ApplyResponse extends DryRunResponse {
  snapshotId?: string;
  autoRolledBack?: boolean;
  rollbackSource?: string;
  rollbackError?: string;
  requiresKernelRestart?: boolean;
}

export interface SnapshotItem {
  id: string;
  reason?: string;
  createdAt?: string;
  sizeBytes?: number;
}

export interface SimulateResult {
  layer: string;
  matchedRule: string;
  outboundGroup: string;
  effectiveInterface: string;
  dnsUpstream?: string;
  sniffSkipped?: boolean;
  explanation?: string;
  normalizedTarget?: string;
  officeDegraded?: boolean;
}

export interface LiveProbeResult {
  dnsAnswers?: string[];
  remoteIp?: string;
  httpCode?: number | null;
  totalTimeSec?: number | null;
  poisonedWarning?: boolean;
  matchedLogLine?: string;
  errors?: string[];
}

export interface VerifyFailureItem {
  id?: string;
  name?: string;
  category?: string;
  target?: string;
  expected?: string;
  actual?: string;
  error?: string;
}

export interface VerifyResponse {
  ok: boolean;
  durationMs?: number;
  sandboxSkippedLive?: boolean;
  failures?: VerifyFailureItem[];
  offline: {
    passed: number;
    failed: number;
    total: number;
    byCategory?: Record<string, { passed: number; total: number; failed?: number }>;
    failures?: VerifyFailureItem[];
  };
  live?: {
    ok: boolean;
    passed: number;
    failed: number;
    total: number;
    failures?: VerifyFailureItem[];
  } | null;
}

export interface HomeportCheckItem {
  id: string;
  name: string;
  ok: boolean;
  status?: 'pass' | 'warn' | 'fail' | string;
  detail?: string;
  expected?: string;
  actual?: string;
  ms?: number;
}

export interface HomeportVerifyResponse {
  ok: boolean;
  enabled: boolean;
  durationMs?: number;
  checks: HomeportCheckItem[];
  residentialIp?: string;
  airportIp?: string;
  summary?: string;
}

export interface ConnectionItem {
  id: string;
  host: string;
  destinationIP?: string;
  process: string;
  network?: string;
  rule?: string;
  rulePayload?: string;
  chains: string[];
  upload: number;
  download: number;
}

export interface ConnectionsSummaryResponse {
  ok: boolean;
  uploadTotal: number;
  downloadTotal: number;
  activeCount: number;
  displayedCount?: number;
  connections: ConnectionItem[];
  recentLogs?: string[];
  warningLogs?: string[];
  warningLogsCount?: number;
}

export interface LogEntry {
  id: number;
  ts: string;
  type: 'info' | 'warning' | 'error' | 'debug' | string;
  payload: string;
}

export interface TrafficPoint {
  ts: number;
  up: number;
  down: number;
}

export interface ToastMessage {
  id: number;
  type: 'info' | 'ok' | 'warn' | 'err';
  title: string;
  detail?: string;
}

export const DEFAULT_HOMEPORT: HomeportConfig = {
  enabled: false,
  protocol: 'socks5',
  server: '',
  port: 0,
  cred_id: '',
  username: '',
  password: '',
  dialer_proxy: '🪜 住宅前置跳板',
  groups: ['claude', 'risk', 'captcha', 'pay', 'google', 'ipcheck'],
  custom_domains: [],
  local_port: null,
  block_anthropic_ipv6: true,
  force_doh: true,
};

export interface UiVersionInfo {
  ok: boolean;
  uiMode: 'next' | 'legacy';
  uiBuildHash: string;
  uiBuiltAt: string | null;
  hubStartedAt: string;
}
