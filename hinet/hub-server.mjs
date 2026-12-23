import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import YAML from 'yaml';
import { HINET_SCHEMA } from './schema.mjs';
import { applyPortOffset, loadNetworkFacts, loadRulesFile, parseGenArgs, resolveRulesFile, simulateTraffic } from './core/config.mjs';
import {
  atomicWriteFileSync, cmdDoctor, cmdRollback, getRuntimePaths, listSnapshots, readSinglePidFile,
  resolveBinaryPath, runDryRun, safeApplyAndReload, withConfigLock,
} from './core/lifecycle.mjs';
import { evaluateOfflineCases, loadRoutingCases, probeSingleTarget, runLiveProbes } from './verify-routing-cases.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HUB_UI_DIR = path.join(__dirname, 'hub-ui');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8' };

const sendJson = (res, status, obj) => {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
};

async function readBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

async function fetchKernel(ctlAddr, secret, apiPath, method = 'GET', bodyObj = null, timeoutMs = 1500) {
  const headers = secret ? { Authorization: `Bearer ${secret}` } : {};
  const init = { method, headers, signal: AbortSignal.timeout(timeoutMs) };
  if (bodyObj !== null) { headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(bodyObj); }
  const r = await fetch(`http://${ctlAddr}${apiPath}`, init);
  if (r.status === 204) return {};
  const text = await r.text();
  let data = null;
  try { data = text ? JSON.parse(text) : {}; } catch { data = text; }
  if (!r.ok) throw new Error(`Kernel ${method} ${apiPath} HTTP ${r.status}: ${typeof data === 'string' ? data : JSON.stringify(data)}`);
  return data;
}

const cleanList = (arr) => [...new Set((arr || []).map((s) => String(s || '').trim()).filter(Boolean))];

function sanitizeRulesForClient(cfg) {
  const safe = structuredClone(cfg);
  safe.subscriptions = (safe.subscriptions || []).map((s) => ({
    id: s.id, name: s.name, enabled: s.enabled,
    sourceType: s.cred_id ? 'cred' : 'url',
    cred_id: s.cred_id || '', field: s.field || 'secret',
    hasUrl: Boolean(s.url), urlMasked: s.url ? `${s.url.slice(0, 20)}...***` : (s.cred_id ? `cred:${s.cred_id}` : ''),
    interval: s.interval || 3600, prefix: s.prefix || '',
    filter: s.filter || '', exclude_filter: s.exclude_filter || '',
  }));
  return safe;
}

export function mergeEditableRules(existingRaw, patch) {
  const next = structuredClone(existingRaw || {});
  for (const k of ['takeover_mode', 'profile_mode', 'block_quic_on_proxy', 'allow_lan', 'listen_host', 'share_links', 'bypass_processes', 'office_processes', 'office_domains', 'feishu_domains', 'app_listeners']) {
    if (patch[k] !== undefined) next[k] = patch[k];
  }
  for (const k of ['custom', 'dns', 'sniffer', 'tun']) {
    if (patch[k] !== undefined) {
      if (patch[k] && typeof patch[k] === 'object' && !Array.isArray(patch[k])) {
        const prevObj = existingRaw?.[k] && typeof existingRaw[k] === 'object' && !Array.isArray(existingRaw[k]) ? existingRaw[k] : {};
        next[k] = { ...prevObj, ...patch[k] };
      } else {
        next[k] = patch[k];
      }
    }
  }
  for (const k of ['office_domains', 'feishu_domains', 'bypass_processes', 'office_processes', 'share_links']) {
    if (Array.isArray(next[k])) next[k] = cleanList(next[k]);
  }
  if (next.custom && typeof next.custom === 'object') {
    for (const b of ['direct', 'proxy', 'office']) if (Array.isArray(next.custom[b])) next.custom[b] = cleanList(next.custom[b]);
  }
  if (next.dns && typeof next.dns === 'object') {
    if (next.dns.public_nameservers !== undefined) {
      next.dns.public_nameservers = cleanList(next.dns.public_nameservers);
      if (next.dns.public_nameservers.length === 0) throw new Error('dns.public_nameservers 至少保留 1 项非空 DNS');
    }
    if (next.dns.proxy_nameservers !== undefined) {
      next.dns.proxy_nameservers = cleanList(next.dns.proxy_nameservers);
      if (next.dns.proxy_nameservers.length === 0) throw new Error('dns.proxy_nameservers 至少保留 1 项非空 DoH/DNS');
    }
  }
  if (next.tun && typeof next.tun === 'object') {
    if (next.tun.mtu !== undefined) {
      const mtu = Number(next.tun.mtu);
      if (!Number.isInteger(mtu) || mtu < 1200 || mtu > 1500) throw new Error(`tun.mtu 必须为 1200..1500 的整数（当前: ${next.tun.mtu}）`);
      next.tun.mtu = mtu;
    }
    next.tun.disable_icmp_forwarding = next.tun.disable_icmp_forwarding === undefined
      ? (existingRaw?.tun?.disable_icmp_forwarding !== false)
      : Boolean(next.tun.disable_icmp_forwarding);
    if (Array.isArray(next.tun.dns_hijack)) next.tun.dns_hijack = cleanList(next.tun.dns_hijack);
    if (Array.isArray(next.tun.route_exclude_address)) next.tun.route_exclude_address = cleanList(next.tun.route_exclude_address);
  }
  if (next.sniffer && typeof next.sniffer === 'object' && Array.isArray(next.sniffer.skip_domains)) next.sniffer.skip_domains = cleanList(next.sniffer.skip_domains);
  if (Array.isArray(next.app_listeners)) {
    const seenPorts = new Set();
    next.app_listeners = next.app_listeners.map((x, idx) => {
      const name = String(x?.name || '').trim();
      const target = String(x?.target || '').trim();
      const port = Number(x?.port);
      if (!name) throw new Error(`app_listeners[${idx}] name 不能为空`);
      if (!target) throw new Error(`app_listeners[${idx}] target 不能为空`);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`app_listeners[${idx}] port 必须为 1..65535 的整数（当前: ${x?.port}）`);
      if (seenPorts.has(port)) throw new Error(`app_listeners 端口重复: ${port}`);
      seenPorts.add(port);
      return { name, port, protocol: String(x?.protocol || 'mixed'), target, lock_target: x?.lock_target !== false, remark: String(x?.remark || '') };
    });
  }
  if (Array.isArray(patch.subscriptions)) {
    const oldMap = new Map((Array.isArray(existingRaw?.subscriptions) ? existingRaw.subscriptions : []).map((s) => [s.id, s]));
    next.subscriptions = patch.subscriptions.map((s) => {
      const prev = oldMap.get(s.id) || {};
      const rawInt = (s.interval === undefined || s.interval === null || s.interval === '') ? 3600 : Number(s.interval);
      if (!Number.isInteger(rawInt) || rawInt < 60) throw new Error(`订阅 ${s.id || ''} interval 必须为 >= 60 的整数（当前: ${s.interval}）`);
      const newUrl = s.url !== undefined ? String(s.url).trim() : '';
      const newCredId = s.cred_id !== undefined ? String(s.cred_id).trim() : '';
      const useCred = s.sourceType === 'cred' || (!s.sourceType && Boolean(newCredId) && !newUrl) || (!s.sourceType && s.cred_id === undefined && !newUrl && Boolean(prev.cred_id));
      const useUrl = s.sourceType === 'url' || (!s.sourceType && Boolean(newUrl));
      const base = {
        id: String(s.id || 'sub-1'), name: String(s.name || s.id || '订阅').trim() || String(s.id || '订阅'), enabled: s.enabled !== false,
        interval: rawInt,
        ...(s.prefix !== undefined ? (String(s.prefix).trim() ? { prefix: String(s.prefix) } : {}) : (prev.prefix ? { prefix: String(prev.prefix) } : {})),
        ...(s.filter !== undefined ? (String(s.filter).trim() ? { filter: String(s.filter).trim() } : {}) : (prev.filter ? { filter: String(prev.filter) } : {})),
        ...(s.exclude_filter !== undefined ? (String(s.exclude_filter).trim() ? { exclude_filter: String(s.exclude_filter).trim() } : {}) : (prev.exclude_filter ? { exclude_filter: String(prev.exclude_filter) } : {})),
      };
      if (useUrl) {
        const finalUrl = newUrl || String(prev.url || '').trim();
        if (!finalUrl) throw new Error(`订阅 ${base.id} 使用 URL 来源时必须填写订阅链接`);
        return { ...base, cred_id: '', field: 'secret', url: finalUrl };
      }
      if (useCred) {
        const finalCred = s.cred_id !== undefined ? newCredId : String(prev.cred_id || '').trim();
        if (!finalCred) throw new Error(`订阅 ${base.id} 使用凭据来源时必须填写凭据 ID`);
        return { ...base, cred_id: finalCred, field: String(s.field || prev.field || 'secret').trim() || 'secret' };
      }
      const fallbackUrl = String(prev.url || '').trim();
      if (!fallbackUrl) throw new Error(`订阅 ${base.id} 必须配置凭据 ID 或订阅 URL`);
      return { ...base, cred_id: '', field: 'secret', url: fallbackUrl };
    });
  }
  return next;
}

function runDoctorInWorker({ rt, portOffset = 0, skipSysProxy = false }) {
  return new Promise((resolve, reject) => {
    let done = false;
    let worker;
    let timer = null;
    const finish = (err, value) => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      try { worker?.terminate(); } catch {}
      if (err) reject(err); else resolve(value);
    };
    try {
      worker = new Worker(new URL('./core/doctor-worker.mjs', import.meta.url), {
        workerData: {
          sandbox: Boolean(rt?.sandbox),
          sandboxDir: rt?.sandboxDir || null,
          dataDir: rt?.dataDir || null,
          portOffset: Number(portOffset) || 0,
          skipSysProxy: Boolean(skipSysProxy),
        },
      });
    } catch (err) { return reject(err); }
    worker.once('message', (m) => (m?.ok ? finish(null, m.result) : finish(new Error(m?.error || 'doctor worker failed'))));
    worker.once('error', (err) => finish(err));
    worker.once('exit', (code) => { if (!done && code !== 0) finish(new Error(`doctor worker exited with code ${code}`)); });
    timer = setTimeout(() => finish(new Error('doctor worker timeout after 120s')), 120000);
    timer.unref?.();
  });
}

export function createDoctorCache(loader, ttlMs = 60000) {
  let cachedValue = null, cachedAt = 0, durationMs = 0, inFlight = null;
  async function get(fresh = false) {
    const now = Date.now();
    if (!fresh && cachedValue !== null && (now - cachedAt) < ttlMs) return cachedValue;
    if (!fresh && inFlight) return inFlight;
    const t0 = Date.now();
    const p = Promise.resolve().then(() => loader()).then((val) => {
      cachedValue = val; cachedAt = Date.now(); durationMs = cachedAt - t0; return val;
    }).finally(() => { if (inFlight === p) inFlight = null; });
    inFlight = p;
    return p;
  }
  const peek = () => ({ doctor: cachedValue, updatedAt: cachedAt || null, durationMs, pending: Boolean(inFlight), cached: Boolean(cachedValue) });
  const invalidate = () => { cachedValue = null; cachedAt = 0; durationMs = 0; };
  return { get, peek, invalidate };
}

export function readTailLines(filePath, maxLines = 40, maxBytes = 65536) {
  if (!filePath || !fs.existsSync(filePath)) return [];
  const fd = fs.openSync(filePath, 'r');
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.size) return [];
    const readSize = Math.min(stat.size, maxBytes);
    const startOffset = Math.max(0, stat.size - readSize);
    const buf = Buffer.allocUnsafe(readSize);
    const bytesRead = fs.readSync(fd, buf, 0, readSize, startOffset);
    let txt = buf.subarray(0, bytesRead).toString('utf8');
    if (startOffset > 0) {
      const nl = txt.indexOf('\n');
      if (nl >= 0) txt = txt.slice(nl + 1);
    }
    return txt.trim().split(/\r?\n/).filter(Boolean).slice(-maxLines).reverse();
  } finally {
    fs.closeSync(fd);
  }
}

function readRuntimeDnsSummary(configFile) {
  try {
    if (!configFile || !fs.existsSync(configFile)) return null;
    const parsed = YAML.parse(fs.readFileSync(configFile, 'utf8')) || {};
    const dns = parsed.dns || {};
    return {
      enhancedMode: dns['enhanced-mode'] || null, respectRules: Boolean(dns['respect-rules']),
      directNameserverPresent: Object.prototype.hasOwnProperty.call(dns, 'direct-nameserver'),
      directNameserverRemoved: !Object.prototype.hasOwnProperty.call(dns, 'direct-nameserver'),
      fallbackCount: Array.isArray(dns.fallback) ? dns.fallback.length : 0,
      listen: dns.listen || null,
    };
  } catch { return null; }
}

export async function startHubServer({ host = '127.0.0.1', port = 19091, rt = getRuntimePaths(), genOpts = parseGenArgs([]), rulesFile: explicitRulesFile = null, ctlAddr = '127.0.0.1:19090', secret = '' } = {}) {
  const rulesFile = explicitRulesFile || genOpts.rulesFile || rt.rulesFile;
  const offset = Number(genOpts.portOffset) || 0;
  const doctorCache = createDoctorCache(() => runDoctorInWorker({ rt, portOffset: offset, skipSysProxy: rt.sandbox }), 60000);
  const overviewCache = createDoctorCache(async () => {
    const [ver, proxies, pProv, rProv] = await Promise.all([
      fetchKernel(ctlAddr, secret, '/version', 'GET', null, 800).catch(() => null),
      fetchKernel(ctlAddr, secret, '/proxies', 'GET', null, 800).catch(() => null),
      fetchKernel(ctlAddr, secret, '/providers/proxies', 'GET', null, 800).catch(() => null),
      fetchKernel(ctlAddr, secret, '/providers/rules', 'GET', null, 800).catch(() => null),
    ]);
    return { ver, proxies, pProv, rProv, fetchedAt: Date.now() };
  }, 1500);
  const runApply = async (patch, reason) => withConfigLock(rt, async () => {
    const existedBefore = fs.existsSync(rulesFile);
    const readablePath = resolveRulesFile(rulesFile);
    const prevRawText = readablePath && fs.existsSync(readablePath) ? fs.readFileSync(readablePath, 'utf8') : '';
    const merged = mergeEditableRules(YAML.parse(prevRawText || '{}') || {}, patch);
    atomicWriteFileSync(rulesFile, YAML.stringify(merged, { lineWidth: 0 }));
    try {
      const res = await safeApplyAndReload({ ...genOpts, rulesFile }, null, reason, {
        rt,
        sandbox: !rt.sandbox,
        previousRulesContent: prevRawText,
      });
      doctorCache.invalidate();
      overviewCache.invalidate();
      return res;
    } catch (err) {
      if (err?.autoRolledBack === undefined) {
        if (existedBefore) atomicWriteFileSync(rulesFile, prevRawText);
        else if (fs.existsSync(rulesFile)) fs.rmSync(rulesFile, { force: true });
      }
      throw err;
    }
  }, { reason: `hub:${reason}` });

  const routes = {
    'GET /api/schema': async (_req, res) => sendJson(res, 200, { ok: true, schema: HINET_SCHEMA }),
    'GET /api/doctor': async (_req, res, u) => {
      const fresh = u.searchParams.get('fresh') === '1';
      const snapBefore = doctorCache.peek();
      const t0 = Date.now();
      const doctor = await doctorCache.get(fresh);
      const snap = doctorCache.peek();
      return sendJson(res, 200, { ok: true, doctor, cached: !fresh && snapBefore.cached && snapBefore.updatedAt === snap.updatedAt, updatedAt: snap.updatedAt, durationMs: snap.durationMs || (Date.now() - t0) });
    },
    'GET /api/status': async (_req, res) => {
      const rulesCfg = loadRulesFile(rulesFile);
      const pidState = readSinglePidFile(rt.pidFile);
      const ver = await fetchKernel(ctlAddr, secret, '/version', 'GET', null, 800).catch(() => null);
      const kernelReachable = Boolean(ver);
      const snap = doctorCache.peek();
      return sendJson(res, 200, {
        ok: true, sandbox: rt.sandbox, takeover_mode: rulesCfg.takeover_mode, profile_mode: rulesCfg.profile_mode,
        allow_lan: rulesCfg.allow_lan, block_quic_on_proxy: rulesCfg.block_quic_on_proxy,
        kernelReachable,
        doctorSummary: { ok: snap.doctor ? snap.doctor.ok : null, pending: snap.pending, updatedAt: snap.updatedAt, durationMs: snap.durationMs, issues: snap.doctor?.issues || [] },
        status: { running: Boolean(pidState?.alive || kernelReachable), pid: pidState?.alive ? pidState.pid : null, controller: ctlAddr, mixedPort: applyPortOffset(genOpts.portMixed, offset), officePort: applyPortOffset(genOpts.portOffice, offset), webuiUrl: `http://${ctlAddr}/ui/`, wsBaseUrl: `ws://${ctlAddr}` },
        kernel: { version: ver },
      });
    },
    'GET /api/overview': async (_req, res) => {
      const rulesCfg = loadRulesFile(rulesFile);
      const pidState = readSinglePidFile(rt.pidFile);
      const snapData = await overviewCache.get(false).catch(() => ({}));
      const { ver = null, proxies = null, pProv = null, rProv = null } = snapData || {};
      const snap = doctorCache.peek();
      return sendJson(res, 200, {
        ok: true, sandbox: rt.sandbox, takeover_mode: rulesCfg.takeover_mode, profile_mode: rulesCfg.profile_mode,
        tun_stack: rulesCfg.tun?.stack || 'mixed', allow_lan: rulesCfg.allow_lan, block_quic_on_proxy: rulesCfg.block_quic_on_proxy,
        runtimeDnsSummary: readRuntimeDnsSummary(rt.configFile),
        doctorSummary: { ok: snap.doctor ? snap.doctor.ok : null, pending: snap.pending, updatedAt: snap.updatedAt, durationMs: snap.durationMs, issues: snap.doctor?.issues || [] },
        doctor: snap.doctor,
        status: { running: Boolean(pidState?.alive || ver), pid: pidState?.alive ? pidState.pid : null, controller: ctlAddr, mixedPort: applyPortOffset(genOpts.portMixed, offset), officePort: applyPortOffset(genOpts.portOffice, offset), webuiUrl: `http://${ctlAddr}/ui/`, wsBaseUrl: `ws://${ctlAddr}` },
        kernel: { version: ver, overseasNow: proxies?.proxies?.['🚀 海外代理']?.now || null, officeNow: proxies?.proxies?.['🏢 办公出口']?.now || null, proxies: proxies?.proxies || {}, proxyProviders: pProv?.providers || {}, ruleProviders: rProv?.providers || {} },
      });
    },
    'GET /api/config': async (_req, res) => sendJson(res, 200, { ok: true, config: sanitizeRulesForClient(loadRulesFile(rulesFile)) }),
    'POST /api/config/dry-run': async (req, res) => {
      const body = await readBody(req);
      const patch = body.config && typeof body.config === 'object' ? body.config : body;
      const tmpRules = path.join(rt.tmpDir, `dryrun-rules-${process.pid}-${Date.now()}.yaml`);
      fs.mkdirSync(rt.tmpDir, { recursive: true });
      const readablePath = resolveRulesFile(rulesFile);
      const prev = readablePath && fs.existsSync(readablePath) ? YAML.parse(fs.readFileSync(readablePath, 'utf8')) || {} : {};
      atomicWriteFileSync(tmpRules, YAML.stringify(mergeEditableRules(prev, patch), { lineWidth: 0 }));
      try { return sendJson(res, 200, await runDryRun({ ...genOpts, rulesFile: tmpRules }, resolveBinaryPath(null), rt, { sandbox: !rt.sandbox })); }
      finally { if (fs.existsSync(tmpRules)) fs.rmSync(tmpRules, { force: true }); }
    },
    'POST /api/config/apply': async (req, res) => {
      const body = await readBody(req);
      return sendJson(res, 200, await runApply(body.config && typeof body.config === 'object' ? body.config : body, 'ui-apply'));
    },
    'POST /api/mode': async (req, res) => sendJson(res, 200, await runApply(await readBody(req), 'mode-switch')),
    'POST /api/simulate': async (req, res) => {
      const body = await readBody(req);
      const rulesCfg = loadRulesFile(rulesFile);
      const facts = loadNetworkFacts({ ...genOpts, platform: 'windows', skipAdapterProbe: true });
      return sendJson(res, 200, { ok: true, result: simulateTraffic(rulesCfg, facts, body) });
    },
    'POST /api/probe': async (req, res) => {
      const body = await readBody(req);
      const target = String(body.target || '').trim();
      if (!target) return sendJson(res, 400, { ok: false, error: 'target 不能为空' });
      const rulesCfg = loadRulesFile(rulesFile);
      const facts = loadNetworkFacts({ ...genOpts, platform: 'windows', skipAdapterProbe: true });
      return sendJson(res, 200, { ok: true, ...(await probeSingleTarget({ target, mode: body.mode || 'tun', inPort: body.inPort, process: body.process, ctlAddr, secret, mixedPort: applyPortOffset(genOpts.portMixed, offset), logFile: rt.logFile, rulesCfg, facts })) });
    },
    'POST /api/verify': async (req, res) => {
      const body = await readBody(req);
      const { cases } = loadRoutingCases();
      const rulesCfg = loadRulesFile(rulesFile);
      const facts = loadNetworkFacts({ ...genOpts, platform: 'windows', skipAdapterProbe: true });
      const offline = evaluateOfflineCases({ cases, rulesCfg, facts, category: body.category || '' });
      const sandboxSkippedLive = Boolean(body.live && rt.sandbox);
      const live = (body.live && !rt.sandbox) ? await runLiveProbes({ cases, category: body.category || '', ctlAddr, secret, mixedPort: applyPortOffset(genOpts.portMixed, offset), logFile: rt.logFile }) : null;
      const allLivePass = !live || live.ok;
      return sendJson(res, 200, { ok: offline.failed === 0 && allLivePass, offline, live, sandboxSkippedLive });
    },
    'GET /api/connections/summary': async (_req, res) => {
      const conn = await fetchKernel(ctlAddr, secret, '/connections', 'GET', null, 1500).catch(() => ({ connections: [], uploadTotal: 0, downloadTotal: 0 }));
      const active = (conn.connections || []).slice(0, 60).map((c) => ({ id: c.id, host: c.metadata?.host || c.metadata?.destinationIP || '', process: c.metadata?.process || '', network: c.metadata?.network || '', rule: c.rule || '', rulePayload: c.rulePayload || '', chains: c.chains || [], upload: c.upload || 0, download: c.download || 0 }));
      let recentLogs = [];
      if (rt.logFile && fs.existsSync(rt.logFile)) {
        recentLogs = readTailLines(rt.logFile, 40, 65536);
      }
      const warningLogs = recentLogs.filter((l) => /level=(warning|error)|ERR|WARN/i.test(l));
      return sendJson(res, 200, { ok: true, uploadTotal: conn.uploadTotal || 0, downloadTotal: conn.downloadTotal || 0, activeCount: (conn.connections || []).length, connections: active, active, recentLogs, warningLogs: warningLogs.slice(0, 20), warningLogsCount: warningLogs.length });
    },
    'GET /api/snapshots': async (_req, res) => sendJson(res, 200, { ok: true, snapshots: listSnapshots(rt) }),
    'POST /api/snapshots/rollback': async (req, res) => {
      const body = await readBody(req);
      const rel = await cmdRollback({
        rt,
        snapshotId: body.id || null,
        offline: Boolean(body.offline),
        explicitBin: null,
        genOpts: { ...genOpts, rulesFile },
        sandbox: !rt.sandbox,
      });
      doctorCache.invalidate();
      overviewCache.invalidate();
      return sendJson(res, 200, rel);
    },
    'POST /api/providers/refresh': async (req, res) => {
      const body = await readBody(req);
      const id = String(body.id || '').trim();
      const targetIds = id ? [id] : Object.keys((await fetchKernel(ctlAddr, secret, '/providers/proxies'))?.providers || {}).filter((k) => k !== 'default');
      const results = [];
      for (const pid of targetIds) {
        try { await fetchKernel(ctlAddr, secret, `/providers/proxies/${encodeURIComponent(pid)}`, 'PUT', {}, 8000); results.push({ id: pid, ok: true }); }
        catch (err) { results.push({ id: pid, ok: false, error: err?.message || String(err) }); }
      }
      doctorCache.invalidate();
      overviewCache.invalidate();
      return sendJson(res, 200, { ok: results.every((r) => r.ok), results });
    },
    'POST /api/proxies/delay': async (req, res) => {
      const body = await readBody(req);
      const url = encodeURIComponent(body.url || 'https://www.gstatic.com/generate_204');
      const timeout = Number(body.timeout) || 3500;
      if (body.name) {
        const data = await fetchKernel(ctlAddr, secret, `/proxies/${encodeURIComponent(body.name)}/delay?timeout=${timeout}&url=${url}`, 'GET', null, timeout + 1500);
        return sendJson(res, 200, { ok: true, delays: { [body.name]: data.delay ?? null } });
      }
      const group = body.group || '🚀 海外代理';
      const delays = await fetchKernel(ctlAddr, secret, `/group/${encodeURIComponent(group)}/delay?timeout=${timeout}&url=${url}`, 'GET', null, timeout + 3000);
      return sendJson(res, 200, { ok: true, delays });
    },
  };

  const server = http.createServer(async (req, res) => {
    try {
      const u = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const origin = String(req.headers.origin || '');
      const originHost = origin ? (() => { try { return new URL(origin).hostname; } catch { return 'invalid'; } })() : '';
      const isLocal = (h) => ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(h);
      if (req.method !== 'GET' && (!isLocal(u.hostname) || (originHost && !isLocal(originHost)))) {
        return sendJson(res, 403, { ok: false, error: '仅允许本机回环写操作' });
      }
      const key = `${req.method} ${u.pathname}`;
      if (routes[key]) return await routes[key](req, res, u);
      if (req.method === 'PUT' && u.pathname.startsWith('/api/proxies/')) {
        const group = decodeURIComponent(u.pathname.slice('/api/proxies/'.length));
        const body = await readBody(req);
        await fetchKernel(ctlAddr, secret, `/proxies/${encodeURIComponent(group)}`, 'PUT', { name: body.name });
        return sendJson(res, 200, { ok: true, group, name: body.name });
      }
      if (req.method === 'GET' && !u.pathname.startsWith('/api/')) {
        const rel = u.pathname === '/' ? 'index.html' : u.pathname.replace(/^\/+/, '');
        const filePath = path.resolve(HUB_UI_DIR, rel);
        if (!filePath.startsWith(HUB_UI_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
          res.writeHead(404); return res.end('Not Found');
        }
        res.writeHead(200, { 'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
        return fs.createReadStream(filePath).pipe(res);
      }
      return sendJson(res, 404, { ok: false, error: `Not Found: ${key}` });
    } catch (err) {
      return sendJson(res, Number.isInteger(err?.statusCode) ? err.statusCode : 500, {
        ok: false,
        error: err?.message || String(err),
        ...(err?.code ? { code: err.code } : {}),
        ...(err?.requiresKernelRestart ? { requiresKernelRestart: true } : {}),
        ...(err?.autoRolledBack !== undefined ? { autoRolledBack: Boolean(err.autoRolledBack) } : {}),
        ...(err?.rollbackSource ? { rollbackSource: err.rollbackSource } : {}),
        ...(err?.rollbackError ? { rollbackError: err.rollbackError } : {}),
        ...(Array.isArray(err?.steps) ? { steps: err.steps } : {}),
      });
    }
  });

  await new Promise((resolve, reject) => {
    const onError = (err) => {
      server.off('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      server.off('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, host);
  });
  const addr = server.address();
  console.log(`[hub] HiNet 全局中心 Web 控制台已监听 http://${host}:${addr.port}/`);
  return { server, port: addr.port, close: () => new Promise((r) => server.close(() => r())) };
}

export function parseHubCliArgs(argv = process.argv.slice(2)) {
  const out = { sandbox: false, sandboxDir: null, dataDir: null, port: 19091, ctlAddr: '127.0.0.1:19090', rulesFile: null, portOffset: 0, forceDisableTun: false, secret: '' };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--sandbox') out.sandbox = true;
    else if (a === '--sandbox-dir' && i + 1 < argv.length) { out.sandbox = true; out.sandboxDir = path.resolve(argv[++i]); }
    else if (a === '--data-dir' && i + 1 < argv.length) out.dataDir = path.resolve(argv[++i]);
    else if (a === '--port' && i + 1 < argv.length) out.port = Number(argv[++i]) || 19091;
    else if (a === '--ctl' && i + 1 < argv.length) out.ctlAddr = argv[++i];
    else if (a === '--rules' && i + 1 < argv.length) out.rulesFile = path.resolve(argv[++i]);
    else if (a === '--port-offset' && i + 1 < argv.length) out.portOffset = Number(argv[++i]) || 0;
    else if (a === '--force-disable-tun') out.forceDisableTun = true;
    else if (a === '--skip-sysproxy') { /* compat */ }
    else if (a === '--secret' && i + 1 < argv.length) out.secret = argv[++i];
  }
  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const cli = parseHubCliArgs();
  const rt = cli.sandbox
    ? getRuntimePaths(cli.sandboxDir || path.join(path.dirname(cli.rulesFile || ''), '.'), { dataDir: cli.dataDir })
    : getRuntimePaths(null, { dataDir: cli.dataDir });
  const genOpts = parseGenArgs([
    ...(cli.dataDir ? ['--data-dir', cli.dataDir] : []),
    ...(cli.rulesFile ? ['--rules', cli.rulesFile] : []),
    ...(cli.portOffset ? ['--port-offset', String(cli.portOffset)] : []),
    ...(cli.forceDisableTun ? ['--force-disable-tun'] : []),
    ...(cli.secret ? ['--secret', cli.secret] : []),
    ...(cli.sandbox ? ['--providers-dir', rt.providersDir] : []),
  ]);
  startHubServer({ host: '127.0.0.1', port: cli.port, rt, genOpts, rulesFile: cli.rulesFile, ctlAddr: cli.ctlAddr, secret: cli.secret }).catch((err) => {
    console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }));
    process.exit(1);
  });
}
