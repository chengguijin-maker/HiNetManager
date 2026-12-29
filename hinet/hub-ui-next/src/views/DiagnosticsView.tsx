import { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  History,
  Loader2,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Stethoscope,
  Trash2,
  Wifi,
  WifiOff,
  XCircle,
} from 'lucide-react';
import type {
  ConnectionItem,
  ConnectionsSummaryResponse,
  DoctorReport,
  EngineType,
  HinetConfig,
  LiveProbeResult,
  LogEntry,
  SimulateResult,
  SnapshotItem,
  VerifyResponse,
} from '../types/hinet';
import type { WsStatus } from '../hooks/useKernelStreams';
import { formatBytesTotal } from '../lib/validators';

interface DiagnosticsViewProps {
  config: HinetConfig;
  doctor: DoctorReport | null;
  snapshots: SnapshotItem[];
  logs: LogEntry[];
  logsPaused: boolean;
  wsStatus: WsStatus;
  onTogglePauseLogs: () => void;
  onClearLogs: () => void;
  onSimulate: (payload: { target: string; process?: string; inPort?: number | null }) => Promise<SimulateResult>;
  onProbe: (payload: { target: string; process?: string; inPort?: number | null; mode: string }) => Promise<{ offline: SimulateResult; live: LiveProbeResult }>;
  onVerifySuite: (live: boolean, category: string) => Promise<VerifyResponse>;
  onFetchConnections: (limit: number) => Promise<ConnectionsSummaryResponse>;
  onCloseConnection: (id: string) => Promise<void>;
  onQuickAddRule: (bucket: 'direct' | 'proxy' | 'office' | 'homeport', host: string) => void;
  onRefreshDoctor: () => Promise<void>;
  onUpdateRules: () => Promise<void>;
  onRollback: (id: string) => Promise<void>;
  onSwitchEngine: (engine: EngineType, dryRunOnly: boolean) => Promise<void>;
  onToast: (type: 'ok' | 'err' | 'info' | 'warn', title: string, detail?: string) => void;
}

const SIM_PRESETS = [
  { label: 'claude.ai', target: 'https://claude.ai/' },
  { label: 'hisense.feishu.cn', target: 'https://hisense.feishu.cn/' },
  { label: 'github.com', target: 'https://github.com/' },
  { label: 'baidu.com', target: 'https://www.baidu.com/' },
  { label: '10820 办公专口', target: 'https://hisense.feishu.cn/', inPort: 10820 },
  { label: '10830 住宅专口', target: 'https://claude.ai/', inPort: 10830 },
];

const VERIFY_CATEGORIES = [
  { value: '', label: '全部分类 (88+ 用例)' },
  { value: 'office_domain', label: '办公域 (office_domain)' },
  { value: 'office_ip', label: '办公 IP (office_ip)' },
  { value: 'feishu_domain', label: '飞书域 (feishu_domain)' },
  { value: 'app_listener', label: 'P2 专口 (app_listener)' },
  { value: 'process_rule', label: 'P3 进程 (process_rule)' },
  { value: 'loopback_lan', label: '回环与局域网 (loopback_lan)' },
  { value: 'ncsi', label: 'NCSI 探测 (ncsi)' },
  { value: 'cn_direct', label: '国内直连 (cn_direct)' },
  { value: 'overseas_ai_vps', label: '海外与 AI (overseas_ai_vps)' },
];

export function DiagnosticsView({
  config,
  doctor,
  snapshots,
  logs,
  logsPaused,
  wsStatus,
  onTogglePauseLogs,
  onClearLogs,
  onSimulate,
  onProbe,
  onVerifySuite,
  onFetchConnections,
  onCloseConnection,
  onQuickAddRule,
  onRefreshDoctor,
  onUpdateRules,
  onRollback,
  onSwitchEngine,
  onToast,
}: DiagnosticsViewProps) {
  // 双引擎受控切换状态
  const [targetEngine, setTargetEngine] = useState<EngineType>(config.engine);
  const [engineBusy, setEngineBusy] = useState(false);

  // 单目标诊断状态
  const [simTarget, setSimTarget] = useState('https://claude.ai/');
  const [simProcess, setSimProcess] = useState('');
  const [simInPort, setSimInPort] = useState('');
  const [probeMode, setProbeMode] = useState('tun');
  const [simAdvOpen, setSimAdvOpen] = useState(false);
  const [diagBusy, setDiagBusy] = useState(false);
  const [diagResult, setDiagResult] = useState<{ offline: SimulateResult; live?: LiveProbeResult } | null>(null);

  // 88 用例验收套件状态
  const [verifyCat, setVerifyCat] = useState('');
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [verifyRes, setVerifyRes] = useState<VerifyResponse | null>(null);

  // 活跃连接状态
  const [connLimit, setConnLimit] = useState(50);
  const [connSearch, setConnSearch] = useState('');
  const [connData, setConnData] = useState<ConnectionsSummaryResponse | null>(null);
  const [connBusy, setConnBusy] = useState(false);

  // 日志过滤与高度展开
  const [logLevel, setLogLevel] = useState('all');
  const [logKw, setLogKw] = useState('');
  const [logsExpanded, setLogsExpanded] = useState(false);

  // 回滚二次确认
  const [confirmRollbackId, setConfirmRollbackId] = useState<string | null>(null);
  const [rollingBack, setRollingBack] = useState(false);

  // 体检 / 规则更新
  const [doctorBusy, setDoctorBusy] = useState(false);
  const [rulesBusy, setRulesBusy] = useState(false);

  const filteredLogs = useMemo(() => {
    const kw = logKw.trim().toLowerCase();
    return logs
      .filter((l) => (logLevel === 'all' || l.type === logLevel) && (!kw || l.payload.toLowerCase().includes(kw)))
      .slice(-200);
  }, [logs, logLevel, logKw]);

  const filteredConns = useMemo(() => {
    const list = connData?.connections || [];
    const kw = connSearch.trim().toLowerCase();
    if (!kw) return list;
    return list.filter(
      (c) =>
        (c.host || '').toLowerCase().includes(kw) ||
        (c.process || '').toLowerCase().includes(kw) ||
        (c.chains || []).join(' ').toLowerCase().includes(kw)
    );
  }, [connData, connSearch]);

  const allFailures = useMemo(() => {
    if (!verifyRes) return [];
    if (Array.isArray(verifyRes.failures)) return verifyRes.failures;
    return [...(verifyRes.offline?.failures || []), ...(verifyRes.live?.failures || [])];
  }, [verifyRes]);

  const loadConns = async (lim = connLimit) => {
    setConnBusy(true);
    try {
      const res = await onFetchConnections(lim);
      setConnData(res);
    } catch (e) {
      onToast('err', '获取活跃连接失败', e instanceof Error ? e.message : String(e));
    } finally {
      setConnBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* 顶行极简标题 */}
      <h1 className="text-lg sm:text-xl font-semibold tracking-tight text-[var(--text-primary)]">
        诊断、验收与快照回滚
      </h1>

      {/* 1. 单行紧凑内核引擎卡 */}
      <div className="tonal-card p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="text-sm font-semibold flex items-center gap-2 text-[var(--text-primary)]">
            <Cpu className="h-4 w-4 text-[var(--primary)]" />
            内核引擎
            <span className="tonal-pill-active py-0.5 text-[11px] uppercase cursor-default">
              {config.engine}
            </span>
          </div>
          <p className="text-xs text-[var(--text-muted)]">
            受控切换自动预检与探活，异常自动回退原引擎。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={targetEngine}
            onChange={(e) => setTargetEngine(e.target.value as EngineType)}
            className="md-input font-medium"
          >
            <option value="mihomo">Mihomo v1.19（稳定回退）</option>
            <option value="concord">Concord v0.1.1（Rust 内核）</option>
          </select>
          <button
            type="button"
            disabled={engineBusy}
            onClick={async () => {
              setEngineBusy(true);
              try {
                await onSwitchEngine(targetEngine, true);
              } finally {
                setEngineBusy(false);
              }
            }}
            className="md-btn-tonal"
          >
            切换预检
          </button>
          <button
            type="button"
            disabled={engineBusy || targetEngine === config.engine}
            onClick={async () => {
              setEngineBusy(true);
              try {
                await onSwitchEngine(targetEngine, false);
              } finally {
                setEngineBusy(false);
              }
            }}
            className="md-btn-primary"
          >
            {engineBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            确认切换引擎
          </button>
        </div>
      </div>

      {/* 2. 中部 2 列高频诊断卡：左单目标探针 + 右全场景验收 */}
      <div className="grid lg:grid-cols-2 gap-4">
        {/* 单目标探针 */}
        <div className="tonal-card p-5 space-y-3.5">
          <div className="text-sm font-semibold flex items-center gap-2 text-[var(--text-primary)]">
            <Activity className="h-4 w-4 text-[var(--primary)]" />
            单目标探针
          </div>

          <div className="flex flex-wrap gap-1.5">
            {SIM_PRESETS.map((p) => (
              <button
                key={p.label}
                type="button"
                onClick={() => {
                  setSimTarget(p.target);
                  setSimInPort(p.inPort ? String(p.inPort) : '');
                }}
                className="tonal-pill py-0.5 text-[11px]"
              >
                {p.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
            <input
              value={simTarget}
              onChange={(e) => setSimTarget(e.target.value)}
              placeholder="URL / 域名 / IP"
              className="md-input flex-1 min-w-0 font-mono"
            />
            <button
              type="button"
              disabled={diagBusy}
              onClick={async () => {
                setDiagBusy(true);
                try {
                  const res = await onSimulate({
                    target: simTarget.trim(),
                    process: simProcess.trim(),
                    inPort: simInPort ? Number(simInPort) : null,
                  });
                  setDiagResult({ offline: res });
                } catch (e) {
                  onToast('err', '模拟失败', e instanceof Error ? e.message : String(e));
                } finally {
                  setDiagBusy(false);
                }
              }}
              className="md-btn-tonal shrink-0"
            >
              离线模拟
            </button>
            <button
              type="button"
              disabled={diagBusy}
              onClick={async () => {
                setDiagBusy(true);
                try {
                  const res = await onProbe({
                    target: simTarget.trim(),
                    process: simProcess.trim(),
                    inPort: simInPort ? Number(simInPort) : null,
                    mode: probeMode,
                  });
                  setDiagResult(res);
                } catch (e) {
                  onToast('err', '真机探针失败', e instanceof Error ? e.message : String(e));
                } finally {
                  setDiagBusy(false);
                }
              }}
              className="md-btn-primary shrink-0"
            >
              {diagBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              真机实测
            </button>
          </div>

          {/* 低频探针选项折叠 */}
          <div className="md-disclosure">
            <button
              type="button"
              onClick={() => setSimAdvOpen((v) => !v)}
              className="w-full px-3.5 py-2 flex items-center justify-between text-xs text-[var(--text-secondary)] hover:bg-[var(--surface-hover)] transition-colors cursor-pointer"
            >
              <span className="flex items-center gap-1.5">
                {simAdvOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                探针高级选项（进程 / 入站端口 / 模式）
              </span>
              <span className="text-[11px] font-mono text-[var(--text-muted)]">
                {probeMode}{simInPort ? ` · :${simInPort}` : ''}
              </span>
            </button>
            {simAdvOpen && (
              <div className="px-3.5 pb-3 pt-1 grid grid-cols-3 gap-2">
                <input
                  value={simProcess}
                  onChange={(e) => setSimProcess(e.target.value)}
                  placeholder="进程名"
                  className="md-input bg-[var(--surface-1)]"
                />
                <input
                  type="number"
                  value={simInPort}
                  onChange={(e) => setSimInPort(e.target.value)}
                  placeholder="入站端口"
                  className="md-input bg-[var(--surface-1)] font-mono tabular"
                />
                <select
                  value={probeMode}
                  onChange={(e) => setProbeMode(e.target.value)}
                  className="md-input bg-[var(--surface-1)]"
                >
                  <option value="tun">TUN</option>
                  <option value="proxy_17890">:17890</option>
                  <option value="proxy_10820">:10820</option>
                  <option value="dns_only">仅 DNS</option>
                </select>
              </div>
            )}
          </div>

          {diagResult && (
            <div className="grid sm:grid-cols-2 gap-2.5 text-xs">
              <div className="tonal-block p-3 sm:col-span-2">
                <div className="text-[11px] text-[var(--text-muted)]">命中层级 / 规则</div>
                <div className="font-semibold text-[var(--text-primary)] mt-0.5 break-all">
                  {diagResult.offline.layer} · {diagResult.offline.matchedRule}
                </div>
              </div>
              <div className="tonal-block p-3">
                <div className="text-[11px] text-[var(--text-muted)]">出口 / 物理网卡</div>
                <div className="font-semibold text-[var(--text-primary)] mt-0.5">
                  {diagResult.offline.outboundGroup} ({diagResult.offline.effectiveInterface})
                </div>
              </div>
              <div className="tonal-block p-3">
                <div className="text-[11px] text-[var(--text-muted)]">DNS 上游</div>
                <div className="font-mono text-[var(--text-primary)] mt-0.5 break-all">
                  {diagResult.offline.dnsUpstream || '-'}
                </div>
              </div>
              {diagResult.live && (
                <>
                  <div
                    className={`rounded-[14px] p-3 ${
                      diagResult.live.poisonedWarning ? 'bg-rose-500/12' : 'bg-emerald-500/12'
                    }`}
                  >
                    <div className="text-[11px] text-[var(--text-muted)]">实测 DNS / 远端 IP</div>
                    <div className="font-mono text-[var(--text-primary)] mt-0.5 break-all">
                      {(diagResult.live.dnsAnswers || []).join(', ') || '-'} | {diagResult.live.remoteIp || '-'}
                    </div>
                  </div>
                  <div className="tonal-block p-3">
                    <div className="text-[11px] text-[var(--text-muted)]">HTTP 状态 / 耗时</div>
                    <div className="font-mono tabular text-[var(--text-primary)] mt-0.5">
                      HTTP {diagResult.live.httpCode ?? '-'} · {diagResult.live.totalTimeSec ?? '-'}s
                    </div>
                  </div>
                  <div className="tonal-block p-3 sm:col-span-2">
                    <div className="text-[11px] text-[var(--text-muted)]">命中日志 / 错误</div>
                    <div className="font-mono text-[11px] text-[var(--text-secondary)] mt-0.5 break-all">
                      {diagResult.live.matchedLogLine || diagResult.live.errors?.join('; ') || '-'}
                    </div>
                  </div>
                </>
              )}
            </div>
          )}
        </div>

        {/* 88 用例验收套件 */}
        <div className="tonal-card p-5 space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">全场景验收（88 用例）</h2>
            {verifyRes && (
              <span
                className={`text-xs font-semibold tabular ${
                  verifyRes.ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-500'
                }`}
              >
                {verifyRes.ok ? '✓ 验收通过' : '✗ 存在失败用例'}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={verifyCat}
              onChange={(e) => setVerifyCat(e.target.value)}
              className="md-input flex-1 min-w-[160px]"
            >
              {VERIFY_CATEGORIES.map((c) => (
                <option key={c.value} value={c.value}>
                  {c.label}
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={verifyBusy}
              onClick={async () => {
                setVerifyBusy(true);
                try {
                  setVerifyRes(await onVerifySuite(false, verifyCat));
                } catch (e) {
                  onToast('err', '离线验收失败', e instanceof Error ? e.message : String(e));
                } finally {
                  setVerifyBusy(false);
                }
              }}
              className="md-btn-tonal"
            >
              离线验证
            </button>
            <button
              type="button"
              disabled={verifyBusy}
              onClick={async () => {
                setVerifyBusy(true);
                try {
                  setVerifyRes(await onVerifySuite(true, verifyCat));
                } catch (e) {
                  onToast('err', '真机验收失败', e instanceof Error ? e.message : String(e));
                } finally {
                  setVerifyBusy(false);
                }
              }}
              className="md-btn-primary"
            >
              {verifyBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              真机实测验收
            </button>
          </div>

          {!verifyRes ? (
            <div className="tonal-block p-5 text-center text-xs text-[var(--text-muted)]">
              选择分类后运行离线或真机验收，校验办公/飞书/直连/海外全量分流矩阵。
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-3 text-xs text-[var(--text-secondary)] tabular">
                <span>离线 {verifyRes.offline.passed}/{verifyRes.offline.total}</span>
                {verifyRes.live && <span>真机 {verifyRes.live.passed}/{verifyRes.live.total}</span>}
                {verifyRes.durationMs != null && (
                  <span className="text-[var(--text-muted)]">耗时 {verifyRes.durationMs}ms</span>
                )}
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {Object.entries(verifyRes.offline.byCategory || {}).map(([cat, st]) => {
                  const ok = st.passed === st.total;
                  return (
                    <div
                      key={cat}
                      className={`rounded-[14px] p-2.5 text-xs tabular ${
                        ok ? 'bg-emerald-500/10' : 'bg-rose-500/12'
                      }`}
                    >
                      <div className="text-[11px] text-[var(--text-muted)] truncate">{cat}</div>
                      <div className="font-semibold text-[var(--text-primary)] mt-0.5">
                        {st.passed} / {st.total}
                      </div>
                    </div>
                  );
                })}
              </div>

              {allFailures.length > 0 && (
                <div className="rounded-2xl bg-rose-500/10 p-3 space-y-2">
                  <div className="text-xs font-semibold text-rose-700 dark:text-rose-300">
                    失败用例明细 ({allFailures.length})
                  </div>
                  <div className="max-h-40 overflow-y-auto space-y-1.5 text-[11px] font-mono">
                    {allFailures.map((f, idx) => (
                      <div
                        key={`${f.id || f.name || 'fail'}-${idx}`}
                        className="rounded-xl bg-[var(--surface-1)]/80 px-2.5 py-2 text-[var(--text-primary)] break-all"
                      >
                        <span className="font-semibold text-rose-600 dark:text-rose-400">
                          {f.id || f.name || `#${idx + 1}`}
                        </span>
                        {f.target ? ` (${f.target})` : ''} · 期望: {f.expected || '-'} · 实际: {f.actual || '-'}
                        {f.error ? ` · 错误: ${f.error}` : ''}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* 3. 活跃连接审计（未刷新时单行紧凑，刷新后无外框清爽表格） */}
      <div className="tonal-card p-5 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">活跃连接审计</h2>
            {connData && (
              <span className="text-xs text-[var(--text-muted)] tabular">
                展示 {connData.displayedCount ?? connData.connections.length} / 总活跃 {connData.activeCount} 条 · ↑
                {formatBytesTotal(connData.uploadTotal)} ↓{formatBytesTotal(connData.downloadTotal)}
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {connData && (
              <>
                <div className="relative">
                  <Search className="h-3.5 w-3.5 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    value={connSearch}
                    onChange={(e) => setConnSearch(e.target.value)}
                    placeholder="筛选域名/进程/链路..."
                    className="md-input pl-8 w-44"
                  />
                </div>
                <select
                  value={connLimit}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    setConnLimit(v);
                    void loadConns(v);
                  }}
                  className="md-input tabular"
                >
                  {[20, 50, 100, 200].map((n) => (
                    <option key={n} value={n}>
                      前 {n} 条
                    </option>
                  ))}
                </select>
              </>
            )}
            <button
              type="button"
              disabled={connBusy}
              onClick={() => void loadConns(connLimit)}
              className="md-btn-primary"
            >
              {connBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
              刷新连接
            </button>
          </div>
        </div>

        {connData && (
          <div className="overflow-x-auto max-h-80">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-[var(--surface-1)] text-[11px] text-[var(--text-muted)] border-b md-divider">
                <tr>
                  <th className="px-2.5 py-2 font-medium">目标 Host / IP</th>
                  <th className="px-2.5 py-2 font-medium">进程</th>
                  <th className="px-2.5 py-2 font-medium">策略链</th>
                  <th className="px-2.5 py-2 font-medium">流量</th>
                  <th className="px-2.5 py-2 font-medium text-right">快捷操作</th>
                </tr>
              </thead>
              <tbody className="divide-y md-divider">
                {filteredConns.map((c: ConnectionItem) => {
                  const host = c.host && c.host !== '-' ? c.host : c.destinationIP || '-';
                  return (
                    <tr key={c.id} className="hover:bg-[var(--surface-2)]/60 transition-colors">
                      <td className="px-2.5 py-2 font-mono text-[var(--text-primary)] max-w-[220px] truncate" title={host}>
                        {host}
                      </td>
                      <td className="px-2.5 py-2 text-[var(--text-secondary)] max-w-[120px] truncate">
                        {c.process || '-'}
                      </td>
                      <td className="px-2.5 py-2 text-[var(--text-secondary)] max-w-[220px] truncate">
                        {(c.chains || []).join(' › ')}
                      </td>
                      <td className="px-2.5 py-2 font-mono text-[11px] tabular text-[var(--text-muted)]">
                        ↑{formatBytesTotal(c.upload)} ↓{formatBytesTotal(c.download)}
                      </td>
                      <td className="px-2.5 py-2">
                        <div className="flex items-center justify-end gap-1">
                          <button
                            type="button"
                            onClick={() => onQuickAddRule('direct', host)}
                            className="rounded-full bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 px-2 py-0.5 text-[10px] font-medium hover:bg-emerald-500/20 cursor-pointer"
                          >
                            +直连
                          </button>
                          <button
                            type="button"
                            onClick={() => onQuickAddRule('proxy', host)}
                            className="rounded-full bg-violet-500/12 text-violet-700 dark:text-violet-300 px-2 py-0.5 text-[10px] font-medium hover:bg-violet-500/20 cursor-pointer"
                          >
                            +代理
                          </button>
                          <button
                            type="button"
                            onClick={() => onQuickAddRule('office', host)}
                            className="rounded-full bg-blue-500/12 text-blue-700 dark:text-blue-300 px-2 py-0.5 text-[10px] font-medium hover:bg-blue-500/20 cursor-pointer"
                          >
                            +办公
                          </button>
                          <button
                            type="button"
                            onClick={() => onQuickAddRule('homeport', host)}
                            className="rounded-full bg-amber-500/12 text-amber-700 dark:text-amber-300 px-2 py-0.5 text-[10px] font-medium hover:bg-amber-500/20 cursor-pointer"
                          >
                            +住宅
                          </button>
                          <button
                            type="button"
                            title="关闭此连接"
                            onClick={async () => {
                              try {
                                await onCloseConnection(c.id);
                                setConnData((prev) =>
                                  prev
                                    ? {
                                        ...prev,
                                        connections: prev.connections.filter((x) => x.id !== c.id),
                                        activeCount: Math.max(0, prev.activeCount - 1),
                                      }
                                    : prev
                                );
                              } catch (e) {
                                onToast('err', '关闭连接失败', e instanceof Error ? e.message : String(e));
                              }
                            }}
                            className="md-btn-ghost p-1 hover:text-rose-500"
                          >
                            <XCircle className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 4. 实时内核日志流（紧凑无框终端块，可切换高度） */}
      <div className="tonal-card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
            <span>实时内核日志流</span>
            <span className="tonal-pill py-0.5 text-[11px] cursor-default">
              {wsStatus === 'connected' ? (
                <Wifi className="h-3 w-3 text-emerald-500" />
              ) : (
                <WifiOff className="h-3 w-3 text-amber-500" />
              )}
              {wsStatus === 'connected' ? '已连接' : wsStatus === 'reconnecting' ? '重连中' : wsStatus}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={logLevel}
              onChange={(e) => setLogLevel(e.target.value)}
              className="md-input py-1"
            >
              <option value="all">全部级别</option>
              <option value="info">info</option>
              <option value="warning">warning</option>
              <option value="error">error</option>
            </select>
            <input
              value={logKw}
              onChange={(e) => setLogKw(e.target.value)}
              placeholder="关键字过滤..."
              className="md-input py-1 w-36"
            />
            <button type="button" onClick={onTogglePauseLogs} className="md-btn-tonal py-1">
              {logsPaused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
              {logsPaused ? '继续' : '暂停'}
            </button>
            <button type="button" onClick={onClearLogs} className="md-btn-tonal py-1">
              <Trash2 className="h-3 w-3" />
              清空
            </button>
            <button
              type="button"
              onClick={() => setLogsExpanded((v) => !v)}
              className="md-btn-ghost p-1.5"
              title={logsExpanded ? '收起高度' : '展开高度'}
            >
              {logsExpanded ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
            </button>
          </div>
        </div>
        <div
          className={`tonal-block p-3 overflow-y-auto font-mono text-[11px] space-y-1 transition-all ${
            logsExpanded ? 'h-96' : 'h-48'
          }`}
        >
          {filteredLogs.length === 0 ? (
            <div className="text-[var(--text-muted)] text-center py-10">暂无匹配日志</div>
          ) : (
            filteredLogs.map((l) => (
              <div
                key={l.id}
                className={`break-all ${
                  l.type === 'error'
                    ? 'text-rose-600 dark:text-rose-400'
                    : l.type === 'warning'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-[var(--text-secondary)]'
                }`}
              >
                <span className="opacity-55 mr-2 tabular">{l.ts}</span>
                <span className="uppercase mr-1.5">[{l.type}]</span>
                <span>{l.payload}</span>
              </div>
            ))
          )}
        </div>
      </div>

      {/* 5. 底部 2 列：系统体检 & LKG 快照回滚 */}
      <div className="grid lg:grid-cols-2 gap-4">
        <div className="tonal-card p-5 space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold flex items-center gap-2 text-[var(--text-primary)]">
              <Stethoscope className="h-4 w-4 text-emerald-500" />
              系统体检与规则集
            </h2>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={rulesBusy}
                onClick={async () => {
                  setRulesBusy(true);
                  try {
                    await onUpdateRules();
                  } finally {
                    setRulesBusy(false);
                  }
                }}
                className="md-btn-tonal py-1"
              >
                {rulesBusy && <Loader2 className="h-3 w-3 animate-spin" />}
                更新规则集 (.mrs)
              </button>
              <button
                type="button"
                disabled={doctorBusy}
                onClick={async () => {
                  setDoctorBusy(true);
                  try {
                    await onRefreshDoctor();
                  } finally {
                    setDoctorBusy(false);
                  }
                }}
                className="md-btn-primary py-1"
              >
                {doctorBusy && <Loader2 className="h-3 w-3 animate-spin" />}
                重新体检
              </button>
            </div>
          </div>

          {!doctor ? (
            <div className="tonal-block p-6 text-center text-xs text-[var(--text-muted)]">体检数据加载中...</div>
          ) : (
            <div className="grid grid-cols-2 gap-2.5 text-xs">
              <div className={`rounded-[14px] p-3 ${doctor.ok ? 'bg-emerald-500/12' : 'bg-rose-500/12'}`}>
                <div className="text-[11px] text-[var(--text-muted)]">整体状态</div>
                <div className="font-semibold text-[var(--text-primary)] mt-0.5 flex items-center gap-1.5">
                  {doctor.ok ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5 text-rose-500" />
                  )}
                  {doctor.ok ? '全部正常' : `异常 ${doctor.issues?.length || 0} 项`}
                </div>
              </div>
              <div className="tonal-block p-3">
                <div className="text-[11px] text-[var(--text-muted)]">三网卡状态</div>
                <div className="font-mono text-[var(--text-primary)] mt-0.5">
                  {doctor.adapters?.adapters?.office || '-'} / {doctor.adapters?.adapters?.public || '-'} /{' '}
                  {doctor.adapters?.adapters?.metaTun || '-'}
                </div>
              </div>
              <div className="tonal-block p-3">
                <div className="text-[11px] text-[var(--text-muted)]">GeoIP 资产</div>
                <div className="font-medium text-[var(--text-primary)] mt-0.5">
                  {doctor.assets?.geoipMetadb === false ? '缺失 geoip.metadb' : '已纳管就绪'}
                </div>
              </div>
              <div className="tonal-block p-3">
                <div className="text-[11px] text-[var(--text-muted)]">监听进程</div>
                <div className="font-mono tabular text-[var(--text-primary)] mt-0.5">
                  内核={doctor.processCounts?.hinetManager ?? '-'} · 桌面={doctor.processCounts?.hinetDesktop ?? '-'}
                </div>
              </div>
              {doctor.weakHostSendWarning && (
                <div className="col-span-2 rounded-[14px] bg-amber-500/12 p-3 text-amber-800 dark:text-amber-300 flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  {doctor.weakHostSendWarning}
                </div>
              )}
              {doctor.issues && doctor.issues.length > 0 && (
                <div className="col-span-2 rounded-[14px] bg-rose-500/12 p-3 text-[11px] font-mono text-rose-700 dark:text-rose-300 break-all">
                  异常明细: {doctor.issues.join(' | ')}
                </div>
              )}
            </div>
          )}
        </div>

        <div className="tonal-card p-5 space-y-3.5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold flex items-center gap-2 text-[var(--text-primary)]">
              <History className="h-4 w-4 text-[var(--primary)]" />
              LKG 快照与回滚
            </h2>
            <span className="text-xs text-[var(--text-muted)] tabular">{snapshots.length} 份</span>
          </div>
          <div className="max-h-64 overflow-y-auto space-y-2">
            {snapshots.length === 0 ? (
              <div className="tonal-block p-6 text-center text-xs text-[var(--text-muted)]">暂无配置快照</div>
            ) : (
              snapshots.map((s) => (
                <div
                  key={s.id}
                  className="tonal-block px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-mono font-medium text-[var(--text-primary)] truncate">{s.id}</div>
                    <div className="text-[11px] text-[var(--text-muted)] truncate">{s.reason || '自动快照'}</div>
                  </div>
                  {confirmRollbackId === s.id ? (
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        disabled={rollingBack}
                        onClick={async () => {
                          setRollingBack(true);
                          try {
                            await onRollback(s.id);
                            setConfirmRollbackId(null);
                          } finally {
                            setRollingBack(false);
                          }
                        }}
                        className="rounded-full bg-rose-600 hover:bg-rose-700 text-white px-3 py-1 text-[11px] font-medium cursor-pointer"
                      >
                        {rollingBack ? '回滚中...' : '确认回滚'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmRollbackId(null)}
                        className="md-btn-ghost py-1 text-[11px]"
                      >
                        取消
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmRollbackId(s.id)}
                      className="md-btn-tonal bg-[var(--surface-1)] py-1 text-[11px] shrink-0"
                    >
                      <ShieldCheck className="h-3 w-3" />
                      回滚
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
