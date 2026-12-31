export type EngineType = 'mihomo' | 'concord';
export type TakeoverMode = 'tun' | 'system_proxy' | 'port_only';
export type ProfileMode = 'company_direct' | 'cn_anti_gfw';
export type RoutingMode = 'direct' | 'rule' | 'global';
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
  routing_mode: RoutingMode;
  global_proxy: string;
  global_strict?: boolean;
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
  routing_mode?: RoutingMode;
  global_proxy?: string;
  global_strict?: boolean;
  consistency?: TopologyConsistency;
  udpPolicy?: UdpPolicyMode;
  udpSupported?: boolean | null;
  udpReason?: string | null;
  exceptions?: TopologyExceptionItem[];
  dnsPolicy?: TopologyDnsPolicy;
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

/* ===== 端到端流量拓扑契约 ===== */
export type TopologyNodeKind =
  | 'entry'
  | 'router'
  | 'policy'
  | 'group'
  | 'node'
  | 'relay'
  | 'nic'
  | 'target';

export type TopologyNodeStatus = 'ok' | 'warn' | 'degraded' | 'down' | 'idle' | 'unknown' | 'mismatch';

export type TopologyEdgeState =
  | 'active_traffic'
  | 'selected_idle'
  | 'standby'
  | 'protected'
  | 'error'
  | 'mismatch'
  | 'unknown'
  | 'active'
  | 'blocked'
  | 'down';

export type TopologyEdgeKind = 'primary' | 'branch' | 'fallback' | 'chain' | 'bypass' | 'protected';

export type UdpPolicyMode = 'proxy' | 'reject_no_leak' | 'warn_may_leak';

export interface TopologyConsistency {
  ok: boolean;
  configured?: string | null;
  actual?: string | null;
  message?: string | null;
}

export interface TopologyExceptionItem {
  id?: string;
  category?: string;
  label: string;
  scope?: string;
  target?: string;
  detail?: string;
  reason?: string;
}

export interface TopologyDnsPolicy {
  mode?: string;
  domesticDns?: string[];
  overseasDns?: string[];
  officeDns?: string[];
  bootstrapDns?: string[];
}

export interface TopologyNodeMetrics {
  rttP50Ms: number | null;
  httpTotalP50Ms: number | null;
  httpTotalP90Ms: number | null;
  successRate: number | null;
  httpSuccessRate?: number | null;
  tcpSuccessRate?: number | null;
  availabilityRate?: number | null;
  recentWindowSec?: number | null;
  recentHttpSampleCount?: number;
  windowAvailabilityRate?: number | null;
  consecutiveFailures?: number;
  jitterMs: number | null;
  latencyVariationMs?: number | null;
  amplificationRatio: number | null;
  amplificationNote?: string | null;
  localProxyAckP50Ms?: number | null;
  lastProbeAt: string | null;
  stale?: boolean;
  exitIp?: string | null;
  exitLoc?: string | null;
}

export interface TopologyNode {
  id: string;
  label: string;
  subtitle?: string;
  layer: 0 | 1 | 2 | 3 | 4;
  kind: TopologyNodeKind;
  active: boolean;
  optional: boolean;
  status: TopologyNodeStatus;
  state?: TopologyEdgeState;
  configSelected?: boolean;
  trafficActive?: boolean;
  activeConnections?: number;
  uploadBps?: number;
  downloadBps?: number;
  metricsSource?: 'node' | 'target' | 'none' | string;
  physicalOrder?: number;
  probeTargetId?: string;
  meta?: Record<string, unknown>;
  metrics?: TopologyNodeMetrics | null;
}

export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  active: boolean;
  state: TopologyEdgeState;
  kind: TopologyEdgeKind;
  configSelected?: boolean;
  trafficActive?: boolean;
  activeConnections?: number;
  uploadBps?: number;
  downloadBps?: number;
  trafficHint?: { connections?: number; upRate?: number; downRate?: number };
}

export interface TopologySummary {
  routingMode: RoutingMode;
  globalProxyTarget: string | null;
  totalPaths: number;
  activePathCount: number;
  selectedPathCount?: number;
  liveTrafficPathCount?: number;
  activeConnections?: number;
  totalUploadBps?: number;
  totalDownloadBps?: number;
  forkCount: number;
  activeChainLabels: string[];
  consistency?: TopologyConsistency;
}

export interface TopologyResponse {
  ok: boolean;
  view?: 'logical' | 'physical';
  updatedAt: string;
  summary: TopologySummary;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  physicalChain?: Array<{ id?: string; label: string; subtitle?: string; kind?: string; status?: string }>;
  consistency?: TopologyConsistency;
  udpPolicy?: UdpPolicyMode;
  udpSupported?: boolean | null;
  udpReason?: string | null;
  exceptions?: TopologyExceptionItem[];
  dnsPolicy?: TopologyDnsPolicy;
}

/* ===== 历史监控与分阶段统计契约 ===== */
export type MonitorWindow = '1h' | '6h' | '24h' | '7d' | '30d' | '365d';
export type MonitorLayer = 'all' | 'tcp' | 'http' | 'local_proxy';
export type MonitorConnMode = 'all' | 'cold' | 'warm';
export type MonitorSampleStatus = 'all' | 'ok' | 'fail';

export interface MonitorTargetConfig {
  id: string;
  name: string;
  url: string;
  kind?: string;
  routeMode?: string;
  nodeName?: string;
  enabled: boolean;
  intervalSec?: number;
}

export interface MonitorConfig {
  enabled: boolean;
  lightIntervalSec: number;
  httpIntervalSec: number;
  retentionRawDays: number;
  retention5mDays: number;
  retention1hDays: number;
  apdexThresholdMs: number;
  targets: MonitorTargetConfig[];
}

export interface MonitorStatusResponse {
  ok: boolean;
  running?: boolean;
  enabled?: boolean;
  configPath?: string;
  dbPath?: string;
  dbSizeBytes?: number;
  rawCount?: number;
  bucket5mCount?: number;
  bucket1hCount?: number;
  totalSamples?: number;
  db?: {
    path?: string;
    sizeBytes?: number;
    rawCount?: number;
    bucket5mCount?: number;
    bucket1hCount?: number;
  };
  intervals?: {
    lightIntervalSec?: number;
    httpIntervalSec?: number;
  };
  lightIntervalSec?: number;
  httpIntervalSec?: number;
  lastLightAt?: string | null;
  lastHttpAt?: string | null;
  lastLightProbeAt?: string | null;
  lastHttpProbeAt?: string | null;
  lastProbeAt?: string | null;
  errorCount?: number;
  lastError?: string | null;
  targets?: Array<{
    id: string;
    name?: string;
    status?: string;
    lastProbeAt?: string | null;
    rttP50Ms?: number | null;
    httpTotalP50Ms?: number | null;
    httpTotalP90Ms?: number | null;
    successRate?: number | null;
  }>;
}

export interface MonitorStatsSummary {
  sampleCount: number;
  successCount: number;
  failCount: number;
  successRate: number | null;
  failRate: number | null;
  httpSuccessRate?: number | null;
  httpFailRate?: number | null;
  tcpSuccessRate?: number | null;
  tcpFailRate?: number | null;
  minMs: number | null;
  maxMs: number | null;
  avgMs: number | null;
  p50Ms: number | null;
  p55Ms: number | null;
  p75Ms: number | null;
  p90Ms: number | null;
  p95Ms: number | null;
  p99Ms: number | null;
  iqrMs: number | null;
  madMs: number | null;
  jitterMs: number | null;
  latencyVariationMs?: number | null;
  latencyVariationNote?: string | null;
  amplificationRatio: number | null;
  amplificationNote?: string | null;
  baseRttSource?: string | null;
  apdex: number | null;
  errorDistribution?: Record<string, number>;
}

export interface MonitorStabilityMetrics {
  availabilityRate: number | null;
  tcpAvailabilityRate?: number | null;
  httpSampleCount?: number;
  tcpSampleCount?: number;
  timeoutRate: number | null;
  consecutiveFailures: number;
  lastFailureAt: string | null;
  lastRecoveryAt: string | null;
  downtimeSec24h: number | null;
  maxOutageSec24h: number | null;
  outageCount7d: number | null;
  mttrSec: number | null;
  p90ToP50Ratio: number | null;
  slowRequestRate: number | null;
  slowThresholdMs?: number;
  probeCoverage: number | null;
  exitIpChangeCount: number | null;
  connectionReuseRate: number | null;
}

export interface MonitorPhaseMetric {
  p50: number | null;
  p90: number | null;
  avg: number | null;
}

export interface MonitorPhaseBreakdown {
  dnsMs: MonitorPhaseMetric;
  tcpMs: MonitorPhaseMetric;
  tlsMs: MonitorPhaseMetric;
  ttfbMs: MonitorPhaseMetric;
  totalMs: MonitorPhaseMetric;
  ttfbIsCumulative?: boolean;
  note?: string;
}

export interface MonitorComparison {
  tcpRttP50Ms: number | null;
  tcpRttSource?: string | null;
  localProxyAckP50Ms?: number | null;
  httpTotalP50Ms: number | null;
  httpTotalP90Ms: number | null;
  coldTotalP50Ms: number | null;
  warmTotalP50Ms: number | null;
  reuseGainMs: number | null;
  phaseScope?: 'cold' | 'all' | 'empty';
  coldSampleCount?: number;
  warmSampleCount?: number;
}

export interface MonitorSeriesPoint {
  ts: string | number;
  minMs: number | null;
  maxMs: number | null;
  p50Ms: number | null;
  p55Ms: number | null;
  p90Ms: number | null;
  p95Ms: number | null;
  p99Ms: number | null;
  jitterMs: number | null;
  tcpRttMs?: number | null;
  httpTotalMs?: number | null;
  amplificationRatio?: number | null;
  failRate: number | null;
  count?: number;
}

export interface MonitorRecentSummary {
  windowSec: number;
  sampleCount: number;
  httpSampleCount: number;
  httpSuccessCount: number;
  httpFailCount: number;
  httpSuccessRate: number | null;
  httpTotalP50Ms: number | null;
  httpTotalP90Ms: number | null;
  lastHttpOk: boolean | null;
  lastHttpAt: string | null;
  lastErrorClass: string | null;
  consecutiveFailures: number;
  status: TopologyNodeStatus;
}

export interface MonitorStatsResponse {
  ok: boolean;
  targetId: string;
  nodeName?: string;
  window: MonitorWindow;
  layer: MonitorLayer;
  connMode?: MonitorConnMode;
  bucketSizeSec?: number;
  recent?: MonitorRecentSummary;
  percentileSource?: 'exact_raw' | 'merged_histogram' | 'mixed' | 'legacy_bucket_approx' | string;
  bucketSampleCount?: number;
  rawSampleCount?: number;
  stats: MonitorStatsSummary;
  coldStats?: MonitorStatsSummary | null;
  warmStats?: MonitorStatsSummary | null;
  tcpStats?: MonitorStatsSummary | null;
  httpStats?: MonitorStatsSummary | null;
  stability?: MonitorStabilityMetrics | null;
  comparison?: MonitorComparison;
  phaseBreakdown?: MonitorPhaseBreakdown;
  series: MonitorSeriesPoint[];
}

export interface MonitorNodeSummary {
  nodeName: string;
  recentWindowSec?: number | null;
  recentHttpSampleCount?: number;
  recentHttpSuccessCount?: number;
  recentHttpFailCount?: number;
  recentHttpSuccessRate?: number | null;
  recentHttpTotalP50Ms?: number | null;
  recentHttpTotalP90Ms?: number | null;
  recentLastHttpOk?: boolean | null;
  recentLastHttpAt?: string | null;
  recentLastErrorClass?: string | null;
  recentConsecutiveFailures?: number;
  sampleCount: number;
  httpSampleCount: number;
  tcpSampleCount: number;
  localProxySampleCount?: number;
  vpsTcpRttP50Ms: number | null;
  rttP50Ms: number | null;
  localProxyAckP50Ms: number | null;
  httpColdP50Ms: number | null;
  httpWarmP50Ms: number | null;
  httpTotalP50Ms: number | null;
  httpTotalP90Ms: number | null;
  httpSuccessRate: number | null;
  tcpSuccessRate: number | null;
  availabilityRate: number | null;
  successRate: number | null;
  latencyVariationMs: number | null;
  jitterMs: number | null;
  amplificationRatio: number | null;
  amplificationNote?: string | null;
  baseRttSource?: string | null;
  consecutiveFailures: number;
  downtimeSec24h: number | null;
  maxOutageSec24h: number | null;
  outageCount7d: number | null;
  mttrSec: number | null;
  slowRequestRate: number | null;
  p90ToP50Ratio: number | null;
  lastFailureAt: string | null;
  lastRecoveryAt: string | null;
  exitIp: string | null;
  exitLoc: string | null;
  exitColo: string | null;
  httpProto?: string | null;
  lastProbeAt: string | null;
  lastOk?: boolean | null;
  lastErrorClass?: string | null;
  stale: boolean;
  status: TopologyNodeStatus;
}

export interface MonitorNodesResponse {
  ok: boolean;
  window: MonitorWindow;
  nodes: MonitorNodeSummary[];
  byNode?: Record<string, MonitorNodeSummary>;
}

export interface MonitorEventItem {
  id: number | string;
  epochMs?: number;
  ts: string;
  kind: string;
  severity?: 'info' | 'warn' | 'warning' | 'error' | 'ok' | string;
  targetId?: string | null;
  nodeName?: string | null;
  title: string;
  detail?: Record<string, unknown> | string | null;
}

export interface MonitorEventsResponse {
  ok: boolean;
  total?: number;
  items: MonitorEventItem[];
}

export interface RoutingVerifyCheck {
  target: string;
  label?: string;
  expectedOutbound: string;
  actualOutbound: string;
  matchedRule?: string;
  proxyChain?: string[];
  status: 'pass' | 'fail' | 'warn' | 'unknown' | string;
  reason?: string;
}

export interface RoutingVerifyResponse {
  ok: boolean;
  kernelReachable?: boolean;
  routing_mode?: RoutingMode;
  updatedAt?: string;
  checks: RoutingVerifyCheck[];
}

export interface MonitorSampleItem {
  id: number | string;
  ts: string | number;
  targetId: string;
  nodeName?: string | null;
  layer: 'tcp' | 'http' | string;
  probeKind?: string;
  ok: boolean;
  httpCode?: number | null;
  bytes?: number | null;
  reusedSocket?: boolean;
  dnsMs?: number | null;
  tcpMs?: number | null;
  tlsMs?: number | null;
  ttfbMs?: number | null;
  totalMs?: number | null;
  baseRttMs?: number | null;
  amplificationRatio?: number | null;
  errorClass?: string | null;
  errorMessage?: string | null;
  remoteIp?: string | null;
  triggerSource?: string | null;
}

export interface MonitorSamplesResponse {
  ok: boolean;
  targetId: string;
  total: number;
  items: MonitorSampleItem[];
}

export interface MonitorProbeResponse {
  ok: boolean;
  results?: MonitorSampleItem[];
  samples?: MonitorSampleItem[];
  cold?: MonitorSampleItem | null;
  warm?: MonitorSampleItem | null;
  tcp?: MonitorSampleItem | null;
  durationMs?: number;
  error?: string;
}

/* ===== 全局指定代理 / 路由模式契约 ===== */
export interface RoutingModeTarget {
  name: string;
  kind: 'node' | 'group' | string;
  type?: string;
  group?: string;
}

export interface RoutingModeProtection {
  loopbackProtected: boolean;
  lanProtected: boolean;
  controlPortProtected: boolean;
  proxyServersExcluded: boolean | string[];
  proxyServersExcludedCount?: number;
}

export interface RoutingModeResponse {
  ok: boolean;
  routing_mode: RoutingMode;
  global_proxy: string;
  global_strict?: boolean;
  globalNow?: string | null;
  globalProxyLocked?: boolean;
  globalProxyLockWarning?: string | null;
  consistency?: TopologyConsistency;
  udpPolicy?: UdpPolicyMode;
  udpSupported?: boolean | null;
  udpReason?: string | null;
  exceptions?: TopologyExceptionItem[];
  dnsPolicy?: TopologyDnsPolicy;
  availableTargets: RoutingModeTarget[];
  protection?: RoutingModeProtection;
  snapshotId?: string;
  message?: string;
}
