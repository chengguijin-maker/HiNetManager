import { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  History,
  Loader2,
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

  // 日志过滤
  const [logLevel, setLogLevel] = useState('all');
  const [logKw, setLogKw] = useState('');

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
      <div>
        <h1 className="text-lg font-semibold tracking-tight">诊断、验收与快照回滚</h1>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          双引擎受控切换 · 单目标全链路探针 · 88 用例验收失败明细 · 活跃连接断连与 LKG 安全回滚
        </p>
      </div>

      {/* 1. 双引擎受控切换卡（Mihomo ↔ Concord） */}
      <div className="surface-card rounded-2xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="text-sm font-semibold flex items-center gap-2">
            <Cpu className="h-4 w-4 text-indigo-500" />
            内核引擎受控切换（当前运行: <span className="uppercase text-blue-600 dark:text-blue-400">{config.engine}</span>）
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            切换引擎将执行：预检 <code>geoip.metadb</code> 与路径收敛 → 停核 → 适配配置 → 启核 → 探活（失败自动回退原引擎）。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={targetEngine}
            onChange={(e) => setTargetEngine(e.target.value as EngineType)}
            className="rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium"
          >
            <option value="mihomo">Mihomo v1.19（稳定回退底座）</option>
            <option value="concord">Concord v0.1.1（FlClash Rust 新内核）</option>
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
            className="rounded-xl border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
          >
            切换预检 (Dry-Run)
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
            className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white px-3.5 py-1.5 text-xs font-semibold disabled:opacity-40 cursor-pointer"
          >
            {engineBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            确认切换引擎
          </button>
        </div>
      </div>

      {/* 2. 单目标全链路诊断 */}
      <div className="surface-card rounded-2xl p-4 space-y-3">
        <div className="text-sm font-semibold flex items-center gap-2">
          <Activity className="h-4 w-4 text-blue-500" />
          单目标全链路模拟 & 真机探针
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
              className="rounded-full border border-slate-300 dark:border-slate-700 px-2.5 py-0.5 text-[11px] hover:border-blue-500 hover:text-blue-600 cursor-pointer"
            >
              {p.label}
            </button>
          ))}
        </div>

        <div className="grid sm:grid-cols-12 gap-2">
          <input
            value={simTarget}
            onChange={(e) => setSimTarget(e.target.value)}
            placeholder="URL / 域名 / IP"
            className="sm:col-span-4 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-mono"
          />
          <input
            value={simProcess}
            onChange={(e) => setSimProcess(e.target.value)}
            placeholder="进程名（可选）"
            className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
          />
          <input
            type="number"
            value={simInPort}
            onChange={(e) => setSimInPort(e.target.value)}
            placeholder="入站端口"
            className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs font-mono tabular"
          />
          <select
            value={probeMode}
            onChange={(e) => setProbeMode(e.target.value)}
            className="sm:col-span-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1.5 text-xs"
          >
            <option value="tun">TUN</option>
            <option value="proxy_17890">:17890</option>
            <option value="proxy_10820">:10820</option>
            <option value="dns_only">仅 DNS</option>
          </select>
          <div className="sm:col-span-3 flex gap-1.5">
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
              className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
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
              className="flex-1 rounded-lg bg-blue-600 hover:bg-blue-700 text-white px-2.5 py-1.5 text-xs font-medium cursor-pointer"
            >
              真机实测
            </button>
          </div>
        </div>

        {diagResult && (
          <div className="grid sm:grid-cols-3 gap-2.5 pt-1 text-xs">
            <div className="rounded-xl p-3 surface-muted">
              <div className="text-[10px] text-slate-400">命中层级 / 规则</div>
              <div className="font-semibold mt-0.5 break-all">
                {diagResult.offline.layer} · {diagResult.offline.matchedRule}
              </div>
            </div>
            <div className="rounded-xl p-3 surface-muted">
              <div className="text-[10px] text-slate-400">出口 / 物理网卡</div>
              <div className="font-semibold mt-0.5">
                {diagResult.offline.outboundGroup} ({diagResult.offline.effectiveInterface})
              </div>
            </div>
            <div className="rounded-xl p-3 surface-muted">
              <div className="text-[10px] text-slate-400">DNS 上游</div>
              <div className="font-mono mt-0.5 break-all">{diagResult.offline.dnsUpstream || '-'}</div>
            </div>
            {diagResult.live && (
              <>
                <div
                  className={`rounded-xl p-3 border ${
                    diagResult.live.poisonedWarning
                      ? 'border-rose-500/40 bg-rose-500/10'
                      : 'border-emerald-500/35 bg-emerald-500/10'
                  }`}
                >
                  <div className="text-[10px] text-slate-400">实测 DNS / 远端 IP</div>
                  <div className="font-mono mt-0.5 break-all">
                    {(diagResult.live.dnsAnswers || []).join(', ') || '-'} | {diagResult.live.remoteIp || '-'}
                  </div>
                </div>
                <div className="rounded-xl p-3 surface-muted">
                  <div className="text-[10px] text-slate-400">HTTP 状态 / 耗时</div>
                  <div className="font-mono tabular mt-0.5">
                    HTTP {diagResult.live.httpCode ?? '-'} · {diagResult.live.totalTimeSec ?? '-'}s
                  </div>
                </div>
                <div className="rounded-xl p-3 surface-muted">
                  <div className="text-[10px] text-slate-400">命中日志 / 错误</div>
                  <div className="font-mono text-[11px] mt-0.5 break-all">
                    {diagResult.live.matchedLogLine || diagResult.live.errors?.join('; ') || '-'}
                  </div>
                </div>
              </>
            )}
          </div>
        )}
      </div>

      {/* 3. 88 用例验收套件（修复 undefinedms + 展示失败明细） */}
      <div className="surface-card rounded-2xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold">全场景分流验收套件</div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={verifyCat}
              onChange={(e) => setVerifyCat(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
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
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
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
              className="inline-flex items-center gap-1 rounded-lg bg-blue-600 hover:bg-blue-700 text-white px-3 py-1.5 text-xs font-medium cursor-pointer"
            >
              {verifyBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              真机实测验收
            </button>
          </div>
        </div>

        {verifyRes && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-3 text-xs tabular">
              <span className={verifyRes.ok ? 'text-emerald-600 dark:text-emerald-400 font-semibold' : 'text-rose-500 font-semibold'}>
                {verifyRes.ok ? '✓ 验收通过' : '✗ 存在失败用例'}
              </span>
              <span>离线 {verifyRes.offline.passed}/{verifyRes.offline.total}</span>
              {verifyRes.live && <span>真机 {verifyRes.live.passed}/{verifyRes.live.total}</span>}
              {verifyRes.durationMs != null && <span className="text-slate-500">耗时 {verifyRes.durationMs}ms</span>}
            </div>

            <div className="grid sm:grid-cols-3 lg:grid-cols-5 gap-2">
              {Object.entries(verifyRes.offline.byCategory || {}).map(([cat, st]) => {
                const ok = st.passed === st.total;
                return (
                  <div
                    key={cat}
                    className={`rounded-xl border p-2.5 text-xs tabular ${
                      ok ? 'border-emerald-500/30 bg-emerald-500/8' : 'border-rose-500/40 bg-rose-500/10'
                    }`}
                  >
                    <div className="text-[11px] text-slate-500 truncate">{cat}</div>
                    <div className="font-semibold mt-0.5">
                      {st.passed} / {st.total}
                    </div>
                  </div>
                );
              })}
            </div>

            {allFailures.length > 0 && (
              <div className="rounded-xl border border-rose-500/40 bg-rose-500/8 p-3 space-y-1.5">
                <div className="text-xs font-semibold text-rose-700 dark:text-rose-300">
                  失败用例明细 ({allFailures.length})
                </div>
                <div className="max-h-48 overflow-y-auto space-y-1 text-[11px] font-mono">
                  {allFailures.map((f, idx) => (
                    <div key={`${f.id || f.name || 'fail'}-${idx}`} className="rounded bg-white/70 dark:bg-slate-900/70 p-2 break-all">
                      <span className="font-semibold text-rose-600">{f.id || f.name || `#${idx + 1}`}</span>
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

      {/* 4. 活跃连接审计（支持 limit、搜索、一键断连、快捷加规则） */}
      <div className="surface-card rounded-2xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold">活跃连接审计</h2>
            <p className="text-[11px] text-slate-500 tabular">
              {connData
                ? `展示 ${connData.displayedCount ?? connData.connections.length} / 总活跃 ${connData.activeCount} 条 · 累计 ↑${formatBytesTotal(connData.uploadTotal)} ↓${formatBytesTotal(connData.downloadTotal)}`
                : '点击刷新实时拉取活跃连接，支持单条断连与一键加白名单'}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="h-3 w-3 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={connSearch}
                onChange={(e) => setConnSearch(e.target.value)}
                placeholder="筛选域名/进程/链路..."
                className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 pl-7 pr-2.5 py-1 text-xs w-44"
              />
            </div>
            <select
              value={connLimit}
              onChange={(e) => {
                const v = Number(e.target.value);
                setConnLimit(v);
                void loadConns(v);
              }}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1 text-xs tabular"
            >
              {[20, 50, 100, 200].map((n) => (
                <option key={n} value={n}>
                  前 {n} 条
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={connBusy}
              onClick={() => void loadConns(connLimit)}
              className="inline-flex items-center gap-1 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 px-3 py-1.5 text-xs font-medium cursor-pointer"
            >
              {connBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
              刷新连接
            </button>
          </div>
        </div>

        {connData && (
          <div className="overflow-x-auto max-h-80 rounded-xl border border-slate-200 dark:border-slate-800">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 surface-muted text-[11px] text-slate-500">
                <tr>
                  <th className="px-3 py-2">目标 Host / IP</th>
                  <th className="px-3 py-2">进程</th>
                  <th className="px-3 py-2">策略链</th>
                  <th className="px-3 py-2">流量</th>
                  <th className="px-3 py-2 text-right">快捷操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800">
                {filteredConns.map((c: ConnectionItem) => {
                  const host = c.host && c.host !== '-' ? c.host : c.destinationIP || '-';
                  return (
                    <tr key={c.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="px-3 py-2 font-mono max-w-[220px] truncate" title={host}>
                        {host}
                      </td>
                      <td className="px-3 py-2 text-slate-500 max-w-[120px] truncate">{c.process || '-'}</td>
                      <td className="px-3 py-2 max-w-[220px] truncate">{(c.chains || []).join(' › ')}</td>
                      <td className="px-3 py-2 font-mono text-[11px] tabular text-slate-500">
                        ↑{formatBytesTotal(c.upload)} ↓{formatBytesTotal(c.download)}
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex items-center justify-end gap-1">
                          <button
                            type="button"
                            onClick={() => onQuickAddRule('direct', host)}
                            className="rounded border border-emerald-500/35 px-1.5 py-0.5 text-[10px] text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/10 cursor-pointer"
                          >
                            +直连
                          </button>
                          <button
                            type="button"
                            onClick={() => onQuickAddRule('proxy', host)}
                            className="rounded border border-violet-500/35 px-1.5 py-0.5 text-[10px] text-violet-700 dark:text-violet-300 hover:bg-violet-500/10 cursor-pointer"
                          >
                            +代理
                          </button>
                          <button
                            type="button"
                            onClick={() => onQuickAddRule('office', host)}
                            className="rounded border border-blue-500/35 px-1.5 py-0.5 text-[10px] text-blue-700 dark:text-blue-300 hover:bg-blue-500/10 cursor-pointer"
                          >
                            +办公
                          </button>
                          <button
                            type="button"
                            onClick={() => onQuickAddRule('homeport', host)}
                            className="rounded border border-amber-500/35 px-1.5 py-0.5 text-[10px] text-amber-700 dark:text-amber-300 hover:bg-amber-500/10 cursor-pointer"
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
                            className="rounded p-1 text-slate-400 hover:text-rose-500 cursor-pointer"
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

      {/* 5. 实时日志流（自动重连） */}
      <div className="surface-card rounded-2xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <span>实时内核日志流</span>
            <span className="inline-flex items-center gap-1 rounded-full surface-muted px-2 py-0.5 text-[11px] font-normal">
              {wsStatus === 'connected' ? <Wifi className="h-3 w-3 text-emerald-500" /> : <WifiOff className="h-3 w-3 text-amber-500" />}
              {wsStatus === 'connected' ? '已连接' : wsStatus === 'reconnecting' ? '指数退避重连中...' : wsStatus}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={logLevel}
              onChange={(e) => setLogLevel(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1 text-xs"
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
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-xs w-40"
            />
            <button
              type="button"
              onClick={onTogglePauseLogs}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs cursor-pointer"
            >
              {logsPaused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
              {logsPaused ? '继续' : '暂停'}
            </button>
            <button
              type="button"
              onClick={onClearLogs}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs cursor-pointer"
            >
              <Trash2 className="h-3 w-3" />
              清空
            </button>
          </div>
        </div>
        <div className="rounded-xl surface-muted p-3 h-60 overflow-y-auto font-mono text-[11px] space-y-1">
          {filteredLogs.length === 0 ? (
            <div className="text-slate-400 text-center py-12">暂无匹配日志</div>
          ) : (
            filteredLogs.map((l) => (
              <div
                key={l.id}
                className={`break-all ${
                  l.type === 'error'
                    ? 'text-rose-600 dark:text-rose-400'
                    : l.type === 'warning'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-slate-600 dark:text-slate-300'
                }`}
              >
                <span className="opacity-50 mr-2 tabular">{l.ts}</span>
                <span className="uppercase mr-1.5">[{l.type}]</span>
                <span>{l.payload}</span>
              </div>
            ))
          )}
        </div>
      </div>

      {/* 6. 异步系统体检 & LKG 配置快照回滚 */}
      <div className="grid lg:grid-cols-2 gap-4">
        <div className="surface-card rounded-2xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold flex items-center gap-1.5">
              <Stethoscope className="h-4 w-4 text-emerald-500" />
              异步系统体检与规则集维护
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
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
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
                className="inline-flex items-center gap-1 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 px-2.5 py-1 text-xs font-medium cursor-pointer"
              >
                {doctorBusy && <Loader2 className="h-3 w-3 animate-spin" />}
                重新体检
              </button>
            </div>
          </div>

          {!doctor ? (
            <div className="rounded-xl p-6 text-center text-xs text-slate-400 surface-muted">异步体检数据加载中...</div>
          ) : (
            <div className="grid grid-cols-2 gap-2.5 text-xs">
              <div className={`rounded-xl border p-3 ${doctor.ok ? 'border-emerald-500/35 bg-emerald-500/10' : 'border-rose-500/40 bg-rose-500/10'}`}>
                <div className="text-[10px] text-slate-500">整体状态</div>
                <div className="font-semibold mt-0.5 flex items-center gap-1">
                  {doctor.ok ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" /> : <ShieldAlert className="h-3.5 w-3.5 text-rose-500" />}
                  {doctor.ok ? '全部正常' : `异常 ${doctor.issues?.length || 0} 项`}
                </div>
              </div>
              <div className="rounded-xl p-3 surface-muted">
                <div className="text-[10px] text-slate-500">三网卡状态</div>
                <div className="font-mono mt-0.5">
                  {doctor.adapters?.adapters?.office || '-'} / {doctor.adapters?.adapters?.public || '-'} / {doctor.adapters?.adapters?.metaTun || '-'}
                </div>
              </div>
              <div className="rounded-xl p-3 surface-muted">
                <div className="text-[10px] text-slate-500">GeoIP 资产（geoip.metadb）</div>
                <div className="font-medium mt-0.5">
                  {doctor.assets?.geoipMetadb === false ? '缺失（Concord 必需）' : '已纳管就绪'}
                </div>
              </div>
              <div className="rounded-xl p-3 surface-muted">
                <div className="text-[10px] text-slate-500">监听端口 / 进程</div>
                <div className="font-mono tabular mt-0.5">
                  内核={doctor.processCounts?.hinetManager ?? '-'} · 桌面={doctor.processCounts?.hinetDesktop ?? '-'}
                </div>
              </div>
              {doctor.weakHostSendWarning && (
                <div className="col-span-2 rounded-xl border border-amber-500/40 bg-amber-500/10 p-2.5 text-amber-800 dark:text-amber-300 flex items-center gap-1.5">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  {doctor.weakHostSendWarning}
                </div>
              )}
              {doctor.issues && doctor.issues.length > 0 && (
                <div className="col-span-2 rounded-xl border border-rose-500/40 bg-rose-500/10 p-2.5 text-[11px] font-mono text-rose-700 dark:text-rose-300 break-all">
                  异常明细: {doctor.issues.join(' | ')}
                </div>
              )}
            </div>
          )}
        </div>

        <div className="surface-card rounded-2xl p-4 space-y-3">
          <h2 className="text-sm font-semibold flex items-center gap-1.5">
            <History className="h-4 w-4 text-blue-500" />
            LKG 配置快照与安全回滚（{snapshots.length}）
          </h2>
          <div className="max-h-64 overflow-y-auto space-y-1.5">
            {snapshots.length === 0 ? (
              <div className="rounded-xl p-6 text-center text-xs text-slate-400 surface-muted">暂无配置快照</div>
            ) : (
              snapshots.map((s) => (
                <div
                  key={s.id}
                  className="flex items-center justify-between gap-2 rounded-xl p-2.5 surface-muted text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-mono font-medium truncate">{s.id}</div>
                    <div className="text-[11px] text-slate-500 truncate">{s.reason || '自动快照'}</div>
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
                        className="rounded-lg bg-rose-600 hover:bg-rose-700 text-white px-2.5 py-1 text-[11px] font-medium cursor-pointer"
                      >
                        {rollingBack ? '回滚中...' : '确认回滚'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmRollbackId(null)}
                        className="rounded-lg border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] cursor-pointer"
                      >
                        取消
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmRollbackId(s.id)}
                      className="rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-[11px] hover:border-blue-500 hover:text-blue-600 cursor-pointer shrink-0"
                    >
                      <ShieldCheck className="h-3 w-3 inline mr-1" />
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
