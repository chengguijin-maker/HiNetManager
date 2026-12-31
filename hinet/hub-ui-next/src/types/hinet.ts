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
export type NavViewId = 'dashboard' | 'proxies' | 'homeport' | 'routing' | 'profiles' | 'monitors' | 'diagnostics';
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
  link_monitors?: LinkMonitorsConfig;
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
  monitorSummary?: {
    enabled: boolean;
    counts: { total: number; enabled: number; ok: number; warn: number; crit: number; pending: number };
    alertsCount: number;
    updatedAt?: number;
  } | null;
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

export type MonitorProtocol = 'none' | 'anthropic-messages' | 'openai-responses' | 'openai-chat' | 'google-genai';
export type MonitorAuthHeader = 'auto' | 'x-api-key' | 'bearer' | 'none';
export type MonitorProbeMode = 'quick' | 'model_ping' | 'cold_warm' | 'deep';

export interface UiVersionInfo {
  ok: boolean;
  uiMode: 'next' | 'legacy';
  uiBuildHash: string;
  uiBuiltAt: string | null;
  hubStartedAt: string;
}

export interface LinkMonitorTarget {
  id: string;
  name: string;
  enabled: boolean;
  group: string;
  route_mode: string;
  base_url: string;
  protocol: MonitorProtocol;
  auth_header: MonitorAuthHeader;
  cred_id: string;
  cred_field: string;
  configVersion?: string;
  hasApiKey?: boolean;
  l1: { enabled: boolean; interval_sec: number; samples: number; timeout_ms: number };
  l2: { enabled: boolean; interval_sec: number; path: string; method: 'GET' | 'HEAD'; cold_warm: boolean; timeout_ms: number };
  l3: { enabled: boolean; interval_sec: number; model: string; max_tokens: number; prompt: string; cold_warm: boolean; timeout_ms: number };
  thresholds: {
    loss_crit_pct: number;
    tls_warn_ms: number;
    tls_crit_ms: number;
    warm_ttfb_warn_ms: number;
    warm_ttft_warn_ms: number;
    max_chunk_gap_warn_ms: number;
    baseline_multiplier: number;
  };
}

export interface LinkMonitorsConfig {
  enabled: boolean;
  max_concurrency: number;
  history_retention_days: number;
  daily_l3_budget: { max_calls_per_target: number; max_output_tokens_total: number };
  alerting: { consecutive_failures: number; cooldown_minutes: number };
  targets: LinkMonitorTarget[];
}

export interface RouteObservation {
  mode: string;
  verified: boolean;
  kind: string;
  note: string;
}

export interface TracedHttpSample {
  ok: boolean;
  statusCode: number;
  reusedSocket: boolean;
  remoteIp?: string | null;
  dnsMs: number;
  tcpMs: number;
  tlsMs: number;
  connectMs: number;
  uploadMs: number;
  httpTtfbMs?: number | null;
  serverTtfbMs: number | null;
  firstSseMs?: number | null;
  firstReasoningMs?: number | null;
  firstVisibleTokenMs?: number | null;
  ttftMs: number | null;
  reasoningMs: number;
  streamCompleteMs?: number | null;
  streamGenMs: number;
  totalMs: number;
  maxChunkGapMs: number;
  chunks: number;
  outTokens: number;
  outChars: number;
  reasoningChars?: number;
  tps: number | null;
  tpotMs: number | null;
  streamCompleted?: boolean;
  streamError?: string | null;
  answerVerified?: boolean;
  stageReached?: string;
  error: string | null;
}

export interface MonitorLayerState {
  layer: 'l1' | 'l2' | 'l3';
  level: 'ok' | 'warn' | 'crit' | 'unknown';
  code: string;
  label: string;
  summary: string;
  statusCode?: number | null;
  failedLeg?: string | null;
  updatedAt: string | null;
  updatedEpochMs?: number | null;
  consecFail: number;
  activeCode?: string | null;
  configVersion?: string;
}

export interface MonitorMetricComparison {
  layer: string;
  leg: string;
  current: { ts: string; ok: boolean; statusCode: number | null; valueMs: number | null };
  previous: { ts: string; ok: boolean; statusCode: number | null; valueMs: number | null } | null;
  configChangedSinceLast: boolean;
  deltaMs: number | null;
  deltaPct: number | null;
  recentValues: Array<{ ts: string; ok: boolean; statusCode: number | null; valueMs: number | null; sameConfig: boolean }>;
}

export interface MonitorBaselineStats {
  windowHours?: number;
  samples: number;
  availabilityPct: number | null;
  tlsP50ms: number | null;
  tlsP90ms: number | null;
  warmTtfbP50ms: number | null;
  warmTtftP50ms: number | null;
  warmTtftP90ms: number | null;
  coldTtftP50ms?: number | null;
  dimensions?: {
    l1: { samples: number; okCount: number; successRatePct: number | null; tlsP50ms: number | null; tlsP90ms: number | null };
    l2: { samples: number; okCount: number; successRatePct: number | null; coldTotalP50ms: number | null; warmTotalP50ms: number | null; warmTtfbP50ms: number | null; reuseSamples: number; reuseRatePct: number | null };
    l3: { samples: number; okCount: number; successRatePct: number | null; coldTtftP50ms: number | null; warmTtftP50ms: number | null; warmTtftP90ms: number | null; reuseSamples: number; reuseRatePct: number | null };
  };
}

export interface MonitorProbeSnapshot {
  ts: string;
  epochMs: number;
  durationMs: number;
  targetId: string;
  configVersion?: string;
  probeMode?: string | null;
  triggerSource?: string | null;
  layersRun: string[];
  l1UpdatedAt?: string | null;
  l2UpdatedAt?: string | null;
  l3UpdatedAt?: string | null;
  layerStates?: {
    l1?: MonitorLayerState;
    l2?: MonitorLayerState;
    l3?: MonitorLayerState;
  };
  l1: {
    ok: boolean;
    reachable: boolean;
    samples: number;
    succeeded: number;
    failed?: number;
    probeFailureRatePct?: number;
    lossPct: number;
    remoteIp: string;
    transparentProxyDetected: boolean;
    routeObservation?: RouteObservation;
    dnsP50ms: number | null;
    tcpP50ms: number | null;
    tlsP50ms: number | null;
    tlsP90ms: number | null;
    connectP50ms: number | null;
    jitterMs: number | null;
    error: string | null;
  } | null;
  l2: {
    ok: boolean;
    url: string;
    cold: TracedHttpSample;
    warm: TracedHttpSample | null;
    keepaliveReused: boolean | null;
    reuseValid?: boolean | null;
    keepaliveGainMs: number | null;
    routeObservation?: RouteObservation;
    error: string | null;
  } | null;
  l3: {
    skipped?: boolean;
    budgetExhausted?: boolean;
    configError?: boolean;
    ok: boolean;
    model?: string;
    protocol?: string;
    endpointUrl?: string;
    cold?: TracedHttpSample;
    warm?: TracedHttpSample | null;
    keepaliveReused?: boolean | null;
    reuseValid?: boolean | null;
    coldWarmTtftDeltaMs?: number | null;
    coldWarmTotalDeltaMs?: number | null;
    failedLeg?: string | null;
    error?: string | null;
  } | null;
  diagnosis: {
    level: 'ok' | 'warn' | 'crit' | 'unknown';
    code: string;
    label: string;
    summary: string;
    sourceLayer?: 'l1' | 'l2' | 'l3' | null;
    statusCode?: number;
    failedLeg?: string;
  };
  baseline?: MonitorBaselineStats | null;
  comparison?: {
    l1Tls: MonitorMetricComparison | null;
    l2Cold: MonitorMetricComparison | null;
    l2Warm: MonitorMetricComparison | null;
    l3ColdTtft: MonitorMetricComparison | null;
    l3WarmTtft: MonitorMetricComparison | null;
  };
}

export interface MonitorAlertItem {
  id: string;
  ts: string;
  epochMs: number;
  targetId: string;
  targetName: string;
  layer?: 'l1' | 'l2' | 'l3' | null;
  kind: 'triggered' | 'resolved';
  level: 'ok' | 'warn' | 'crit';
  code: string;
  consecutive?: number;
  durationSec?: number;
  summary: string;
}

export interface MonitorRunItemState {
  targetId: string;
  name: string;
  status: 'queued' | 'running' | 'done' | 'failed' | 'cancelled';
  startedAt: string | null;
  finishedAt: string | null;
  durationMs: number | null;
  diagnosis: MonitorProbeSnapshot['diagnosis'] | null;
  error: string | null;
}

export interface MonitorRunState {
  runId: string;
  status: 'running' | 'completed' | 'cancelled';
  mode: string;
  layers: string[] | null;
  funnel: boolean;
  triggerSource: string;
  createdAt: string;
  startedAt: string;
  finishedAt: string | null;
  durationMs: number;
  cancelled: boolean;
  totalTargets: number;
  completedTargets: number;
  failedTargets: number;
  items: MonitorRunItemState[];
}

export interface MonitorStorageHealth {
  ok: boolean;
  engine: string;
  dbPath: string;
  lastWriteError: string | null;
  lastWriteAt: string | null;
  migratedSamples: number;
  migratedAlerts: number;
  sampleCount: number;
  requestCount: number;
}

export interface MonitorStatusResponse {
  ok: boolean;
  enabled: boolean;
  autoSchedule: boolean;
  activeTasks: number;
  budgetDay: string;
  dailyL3Budget: {
    max_calls_per_target: number;
    max_output_tokens_total: number;
    totalOutputTokensUsed: number;
    callsByTarget: Record<string, number>;
    estimate?: {
      totalProjectedCalls: number;
      totalProjectedTokens: number;
      maxPerTarget: number;
      maxTokens: number;
      warnings: string[];
      perTarget: Record<string, { projectedCalls: number; maxCallsPerTarget: number; exceedsBudget: boolean }>;
    };
  };
  storage?: MonitorStorageHealth;
  counts: { total: number; enabled: number; ok: number; warn: number; crit: number; pending: number };
  activeRuns?: MonitorRunState[];
  items: Array<{
    target: LinkMonitorTarget;
    latest: MonitorProbeSnapshot | null;
    running: boolean;
    nextRunAt: { l1: string | null; l2: string | null; l3: string | null };
    l3BudgetUsedCalls: number;
    l3BudgetProjectedCalls?: number;
    l3FailStreak: number;
  }>;
  alerts: MonitorAlertItem[];
}

export interface MonitorHistoryResponse {
  ok: boolean;
  targetId: string;
  hours: number;
  fromMs: number;
  toMs: number;
  totalInWindow?: number;
  points: Array<{
    id?: number;
    ts: string;
    epochMs: number;
    triggerSource?: string;
    probeMode?: string;
    configVersion?: string;
    model?: string;
    layersRun?: string[];
    level: string;
    code: string;
    l1Ok?: boolean | null;
    l1LossPct: number | null;
    l1FailPct?: number | null;
    l1TlsP50ms: number | null;
    l2Ok?: boolean | null;
    l2ColdMs: number | null;
    l2WarmMs: number | null;
    l2ColdTlsMs: number | null;
    l2WarmTtfbMs: number | null;
    l2Reused?: boolean | null;
    l2Status?: number | null;
    l3Ok?: boolean | null;
    l3BudgetExhausted?: boolean;
    l3ColdTtftMs: number | null;
    l3WarmTtftMs: number | null;
    l3ColdTotalMs?: number | null;
    l3WarmTotalMs?: number | null;
    l3WarmTps: number | null;
    l3MaxGapMs: number | null;
    l3Reused?: boolean | null;
    l3ColdStatus?: number | null;
    l3WarmStatus?: number | null;
  }>;
  configChanges?: Array<{
    configVersion: string;
    firstSeenAt: string;
    lastSeenAt: string;
    meta: Record<string, string>;
  }>;
  baseline: MonitorBaselineStats | null;
  comparison?: MonitorProbeSnapshot['comparison'];
}

export interface MonitorRecordItem {
  id: number;
  sampleId: number;
  runId: string | null;
  triggerSource: string;
  probeMode: string;
  targetId: string;
  targetName: string;
  configVersion: string;
  model: string;
  routeMode: string;
  layer: 'l1' | 'l2' | 'l3';
  leg: 'summary' | 'cold' | 'warm';
  ts: string;
  epochMs: number;
  ok: boolean;
  statusCode: number | null;
  reusedSocket: boolean;
  dnsMs: number | null;
  tcpMs: number | null;
  tlsMs: number | null;
  httpTtfbMs: number | null;
  serverTtfbMs: number | null;
  firstSseMs: number | null;
  firstReasoningMs: number | null;
  firstVisibleMs: number | null;
  ttftMs: number | null;
  streamCompleteMs: number | null;
  totalMs: number | null;
  maxChunkGapMs: number | null;
  tps: number | null;
  stageReached: string | null;
  error: string | null;
  diagLevel: string;
  diagCode: string;
  primaryMetricMs: number | null;
  prevPrimaryMetricMs: number | null;
  deltaMs: number | null;
}

export interface MonitorRecordsResponse {
  ok: boolean;
  total: number;
  limit: number;
  offset: number;
  fromMs: number;
  toMs: number;
  records: MonitorRecordItem[];
}
