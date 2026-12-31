import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import YAML from 'yaml';
import { HINET_SCHEMA } from './schema.mjs';
import {
  applyPortOffset, buildRoutingPolicyDescriptor, collectExcludedProxyServers, collectHomeportDomains,
  collectLocalProviderMeta, FORBIDDEN_GLOBAL_TARGETS, generateConfig, getDefaultPaths, GLOBAL_PROXY_GROUP,
  HOMEPORT_JUMP_GROUP, HOMEPORT_PROXY_NAME, loadNetworkFacts, loadNetworkFactsAsync, loadRulesFile,
  normalizeChainedListeners, normalizeHomeportConfig, parseGenArgs, probeWindowsUpAdaptersAsync, resolveRulesFile,
  resolveUdpPolicy, simulateTraffic, VALID_ENGINES, VALID_ROUTING_MODES, validateGlobalProxyTarget, validateRustRegex,
} from './core/config.mjs';
import { createMonitorEngine } from './core/monitor-engine.mjs';
import { buildTopology, resolveProxyChain } from './core/topology.mjs';
import {
  atomicWriteFileSync, cmdDoctor, cmdRollback, cmdSwitchEngine, getRuntimePaths, listSnapshots,
  readSinglePidFile, resolveBinaryPath, runDryRun, safeApplyAndReload, withConfigLock,
} from './core/lifecycle.mjs';
import { execFileAsync } from './core/sys.mjs';
import { evaluateOfflineCases, loadRoutingCases, probeSingleTarget, runLiveProbes } from './verify-routing-cases.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HUB_UI_LEGACY_DIR = path.join(__dirname, 'hub-ui');
const HUB_UI_NEXT_DIR = path.join(__dirname, 'hub-ui-next', 'dist');
const HUB_STARTED_AT = new Date().toISOString();

function getUiBuildInfo() {
  const indexFile = path.join(HUB_UI_NEXT_DIR, 'index.html');
  try {
    const buf = fs.readFileSync(indexFile);
    const st = fs.statSync(indexFile);
    const hash = createHash('sha256').update(buf).digest('hex').slice(0, 12);
    return {
      uiMode: 'next',
      uiBuildHash: hash,
      uiBuiltAt: new Date(st.mtimeMs).toISOString(),
      hubStartedAt: HUB_STARTED_AT,
    };
  } catch {
    return {
      uiMode: 'legacy',
      uiBuildHash: 'legacy',
      uiBuiltAt: null,
      hubStartedAt: HUB_STARTED_AT,
    };
  }
}
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.map': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
};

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

export function sanitizeRulesForClient(cfg) {
  const safe = structuredClone(cfg);
  safe.subscriptions = (safe.subscriptions || []).map((s) => ({
    id: s.id, name: s.name, enabled: s.enabled,
    sourceType: s.cred_id ? 'cred' : 'url',
    cred_id: s.cred_id || '', field: s.field || 'secret',
    hasUrl: Boolean(s.url), urlMasked: s.url ? `${s.url.slice(0, 20)}...***` : (s.cred_id ? `cred:${s.cred_id}` : ''),
    interval: s.interval || 3600, prefix: s.prefix || '',
    filter: s.filter || '', exclude_filter: s.exclude_filter || '',
  }));
  if (safe.homeport && typeof safe.homeport === 'object') {
    const rawPwd = String(safe.homeport.password || '');
    const hasPassword = rawPwd.length > 0;
    delete safe.homeport.password;
    safe.homeport.hasPassword = hasPassword;
    safe.homeport.passwordMasked = hasPassword ? '••••••••' : '';
  }
  if (Array.isArray(safe.chained_listeners)) {
    safe.chained_listeners = safe.chained_listeners.map((item) => {
      if (!item || typeof item !== 'object' || !item.landing || typeof item.landing !== 'object') return item;
      const rawPwd = String(item.landing.password || '');
      const hasPassword = rawPwd.length > 0;
      const landing = { ...item.landing };
      delete landing.password;
      landing.hasPassword = hasPassword;
      landing.passwordMasked = hasPassword ? '••••••••' : '';
      return { ...item, landing };
    });
  }
  return safe;
}

export function mergeEditableRules(existingRaw, patch) {
  const next = structuredClone(existingRaw || {});
  if (patch.engine !== undefined) {
    const eng = String(patch.engine || '').trim().toLowerCase();
    if (!VALID_ENGINES.includes(eng)) throw new Error(`无效 engine: ${patch.engine}（仅支持 mihomo | concord）`);
    next.engine = eng;
  }
  if (patch.routing_mode !== undefined) {
    const rm = String(patch.routing_mode || '').trim().toLowerCase();
    if (!VALID_ROUTING_MODES.includes(rm)) {
      const err = new Error(`无效 routing_mode: ${patch.routing_mode}（仅支持 direct | rule | global）`);
      err.statusCode = 400;
      throw err;
    }
    next.routing_mode = rm;
  }
  if (patch.global_proxy !== undefined) {
    next.global_proxy = String(patch.global_proxy || '').trim();
  }
  if (patch.global_strict !== undefined) {
    next.global_strict = Boolean(patch.global_strict);
  }
  const effectiveRoutingMode = next.routing_mode || 'rule';
  if (effectiveRoutingMode === 'global') {
    next.global_proxy = validateGlobalProxyTarget(next.global_proxy, null);
  }
  for (const k of ['takeover_mode', 'profile_mode', 'office_if', 'public_if', 'block_quic_on_proxy', 'allow_lan', 'listen_host', 'share_links', 'bypass_processes', 'office_processes', 'office_domains', 'feishu_domains', 'app_listeners']) {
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
  if (patch.homeport !== undefined) {
    if (!patch.homeport || typeof patch.homeport !== 'object' || Array.isArray(patch.homeport)) {
      throw new Error('homeport 必须为对象');
    }
    const prevHp = existingRaw?.homeport && typeof existingRaw.homeport === 'object' ? existingRaw.homeport : {};
    const mergedHp = { ...prevHp, ...patch.homeport };
    // 密码留空（空串 / undefined / null）不覆盖已有密码
    if (patch.homeport.password === '' || patch.homeport.password === undefined || patch.homeport.password === null) {
      mergedHp.password = String(prevHp.password || '');
    } else {
      mergedHp.password = String(patch.homeport.password);
    }
    delete mergedHp.hasPassword;
    delete mergedHp.passwordMasked;
    next.homeport = normalizeHomeportConfig(mergedHp);
  }
  if (patch.chained_listeners !== undefined) {
    if (!Array.isArray(patch.chained_listeners)) throw new Error('chained_listeners 必须为数组');
    const prevMap = new Map(
      (Array.isArray(existingRaw?.chained_listeners) ? existingRaw.chained_listeners : []).map((c) => [c?.id, c]),
    );
    const mergedList = patch.chained_listeners.map((item) => {
      const prev = prevMap.get(item?.id) || {};
      const landing = item?.landing && typeof item.landing === 'object' ? { ...(prev.landing || {}), ...item.landing } : { ...(prev.landing || {}) };
      if (item?.landing?.password === '' || item?.landing?.password === undefined || item?.landing?.password === null) {
        landing.password = String(prev?.landing?.password || '');
      } else {
        landing.password = String(item.landing.password);
      }
      delete landing.hasPassword;
      delete landing.passwordMasked;
      return { ...prev, ...item, landing };
    });
    next.chained_listeners = normalizeChainedListeners(mergedList);
  }
  for (const k of ['office_domains', 'feishu_domains', 'bypass_processes', 'office_processes', 'share_links']) {
    if (Array.isArray(next[k])) next[k] = cleanList(next[k]);
  }
  if (next.custom && typeof next.custom === 'object') {
    for (const b of ['direct', 'proxy', 'office']) if (Array.isArray(next.custom[b])) next.custom[b] = cleanList(next.custom[b]);
  }
  if (next.dns && typeof next.dns === 'object') {
    // 锁定 dns.enhanced_mode 为 redir-host，杜绝 fake-ip 写入
    next.dns.enhanced_mode = 'redir-host';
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
      return { name, port, protocol: String(x?.protocol || 'mixed'), target, ...(x?.listen_host ? { listen_host: String(x.listen_host).trim() } : {}), lock_target: x?.lock_target !== false, remark: String(x?.remark || '') };
    });
  }
  if (Array.isArray(patch.subscriptions)) {
    const oldMap = new Map((Array.isArray(existingRaw?.subscriptions) ? existingRaw.subscriptions : []).map((s) => [s.id, s]));
    next.subscriptions = patch.subscriptions.map((s) => {
      const prev = oldMap.get(s.id) || {};
      const rawInt = (s.interval === undefined || s.interval === null || s.interval === '') ? 3600 : Number(s.interval);
      if (!Number.isInteger(rawInt) || rawInt < 60) throw new Error(`订阅 ${s.id || ''} interval 必须为 >= 60 的整数（当前: ${s.interval}）`);
      const filterVal = s.filter !== undefined ? String(s.filter).trim() : String(prev.filter || '').trim();
      const excludeVal = s.exclude_filter !== undefined ? String(s.exclude_filter).trim() : String(prev.exclude_filter || '').trim();
      if (filterVal) validateRustRegex(filterVal, `subscriptions[${s.id || 'sub'}].filter`);
      if (excludeVal) validateRustRegex(excludeVal, `subscriptions[${s.id || 'sub'}].exclude_filter`);
      const newUrl = s.url !== undefined ? String(s.url).trim() : '';
      const newCredId = s.cred_id !== undefined ? String(s.cred_id).trim() : '';
      const useCred = s.sourceType === 'cred' || (!s.sourceType && Boolean(newCredId) && !newUrl) || (!s.sourceType && s.cred_id === undefined && !newUrl && Boolean(prev.cred_id));
      const useUrl = s.sourceType === 'url' || (!s.sourceType && Boolean(newUrl));
      const base = {
        id: String(s.id || 'sub-1'), name: String(s.name || s.id || '订阅').trim() || String(s.id || '订阅'), enabled: s.enabled !== false,
        interval: rawInt,
        ...(s.prefix !== undefined ? (String(s.prefix).trim() ? { prefix: String(s.prefix) } : {}) : (prev.prefix ? { prefix: String(prev.prefix) } : {})),
        ...(filterVal ? { filter: filterVal } : {}),
        ...(excludeVal ? { exclude_filter: excludeVal } : {}),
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
  let cachedValue = null, cachedAt = 0, durationMs = 0, inFlight = null, generation = 0;
  function refresh() {
    if (inFlight) return inFlight;
    const gen = generation;
    const t0 = Date.now();
    const p = Promise.resolve().then(() => loader()).then((val) => {
      if (gen === generation) {
        cachedValue = val; cachedAt = Date.now(); durationMs = cachedAt - t0;
      }
      return val;
    }).finally(() => { if (inFlight === p) inFlight = null; });
    inFlight = p;
    return p;
  }
  async function get(fresh = false) {
    const now = Date.now();
    if (!fresh && cachedValue !== null && (now - cachedAt) < ttlMs) return cachedValue;
    // 已过期但已有旧值：立即返回旧值并在后台刷新（stale-while-revalidate），不阻塞面板请求。
    if (!fresh && cachedValue !== null) {
      if (!inFlight) refresh().catch(() => {});
      return cachedValue;
    }
    if (inFlight) return inFlight;
    return refresh();
  }
  const peek = () => ({ doctor: cachedValue, updatedAt: cachedAt || null, durationMs, pending: Boolean(inFlight), cached: Boolean(cachedValue) });
  const invalidate = () => { cachedValue = null; cachedAt = 0; durationMs = 0; generation += 1; inFlight = null; };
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
    const policy = dns['nameserver-policy'];
    const policyCount = policy && typeof policy === 'object' && !Array.isArray(policy) ? Object.keys(policy).length : 0;
    return {
      enhancedMode: dns['enhanced-mode'] || null, respectRules: Boolean(dns['respect-rules']),
      directNameserverPresent: Object.prototype.hasOwnProperty.call(dns, 'direct-nameserver'),
      directNameserverRemoved: !Object.prototype.hasOwnProperty.call(dns, 'direct-nameserver'),
      fallbackCount: Array.isArray(dns.fallback) ? dns.fallback.length : 0,
      policyCount,
      listen: dns.listen || null,
    };
  } catch { return null; }
}

function computeConfigDiff(prevObj = {}, nextObj = {}) {
  const diff = [];
  const keys = ['engine', 'routing_mode', 'global_proxy', 'global_strict', 'takeover_mode', 'profile_mode', 'allow_lan', 'block_quic_on_proxy', 'listen_host', 'tun', 'dns', 'sniffer', 'homeport', 'chained_listeners', 'subscriptions', 'share_links', 'app_listeners', 'custom', 'office_domains', 'feishu_domains', 'office_processes', 'bypass_processes'];
  for (const k of keys) {
    const a = JSON.stringify(prevObj?.[k] ?? null);
    const b = JSON.stringify(nextObj?.[k] ?? null);
    if (a !== b) diff.push({ field: k, changed: true });
  }
  return diff;
}

function readLinuxProcAdapters(facts) {
  if (process.platform !== 'linux' || !fs.existsSync('/proc/net/dev')) return null;
  try {
    const raw = fs.readFileSync('/proc/net/dev', 'utf8');
    const out = [];
    for (const line of raw.split(/\r?\n/).slice(2)) {
      const idx = line.indexOf(':');
      if (idx <= 0) continue;
      const name = line.slice(0, idx).trim();
      if (!name) continue;
      let status = 'Up';
      try {
        const op = fs.readFileSync(`/sys/class/net/${name}/operstate`, 'utf8').trim().toLowerCase();
        if (op === 'down') status = 'Down';
        else if (op === 'up' || op === 'unknown') status = 'Up';
        else status = op || 'Unknown';
      } catch {}
      const low = name.toLowerCase();
      const role = low === String(facts.officeIf || '').toLowerCase()
        ? 'office'
        : (low === String(facts.publicIf || '').toLowerCase() ? 'public' : (/meta|wintun|^tun\d*$|^utun\d*$/i.test(name) ? 'tun' : 'other'));
      out.push({ name, status, role });
    }
    return out;
  } catch {
    return null;
  }
}

async function listNetworkAdaptersInfo(genOpts) {
  const probeWin = process.platform === 'win32' || genOpts?.platform === 'windows';
  const facts = await loadNetworkFactsAsync({ ...genOpts, skipAdapterProbe: !probeWin });
  const adapters = [];
  if (probeWin) {
    const up = await probeWindowsUpAdaptersAsync();
    for (const name of up || []) {
      const role = name.toLowerCase() === String(facts.officeIf || '').toLowerCase()
        ? 'office'
        : (name.toLowerCase() === String(facts.publicIf || '').toLowerCase() ? 'public' : (/meta|wintun|^tun\d*$|^utun\d*$/i.test(name) ? 'tun' : 'other'));
      adapters.push({ name, status: 'Up', role });
    }
  }
  if (adapters.length === 0) {
    const procAdapters = readLinuxProcAdapters(facts);
    if (procAdapters && procAdapters.length > 0) {
      adapters.push(...procAdapters);
    } else {
      const ifaces = os.networkInterfaces() || {};
      for (const [name, list] of Object.entries(ifaces)) {
        const ipv4 = (list || []).find((x) => x.family === 'IPv4' && !x.internal)?.address || (list || []).find((x) => x.family === 'IPv4')?.address || '';
        const role = name.toLowerCase() === String(facts.officeIf || '').toLowerCase()
          ? 'office'
          : (name.toLowerCase() === String(facts.publicIf || '').toLowerCase() ? 'public' : (/meta|wintun|^tun\d*$|^utun\d*$/i.test(name) ? 'tun' : 'other'));
        adapters.push({ name, status: 'Up', ...(ipv4 ? { ipv4 } : {}), role });
      }
    }
  }
  return {
    ok: true,
    adapters,
    officeIf: facts.officeIf,
    publicIf: facts.publicIf,
    degradedSingleNic: Boolean(facts.degradedSingleNic),
    officeDns: facts.officeDns || [],
  };
}

let deviceCtxCredCache = { at: 0, rows: null };

async function listCredentialsMetadata(rulesCfg, dataDir = null) {
  const byId = new Map();
  const upsert = (id, meta = {}) => {
    const cleanId = String(id || '').trim();
    if (!cleanId) return;
    const prev = byId.get(cleanId) || { id: cleanId, label: cleanId, category: 'credential', fields: [], maskedHint: '' };
    const fields = [...new Set([...(prev.fields || []), ...(Array.isArray(meta.fields) ? meta.fields : [])])];
    // 严格白名单字段，绝不透传 secret/password/token/value/url
    byId.set(cleanId, {
      id: cleanId,
      label: String(meta.label || prev.label || cleanId),
      category: String(meta.category || prev.category || 'credential'),
      fields,
      maskedHint: String(meta.maskedHint || prev.maskedHint || `cred:${cleanId}`),
    });
  };
  for (const sub of rulesCfg?.subscriptions || []) {
    if (sub?.cred_id) upsert(sub.cred_id, { label: sub.name || sub.cred_id, category: 'subscription', fields: [sub.field || 'secret'] });
  }
  if (rulesCfg?.homeport?.cred_id) {
    upsert(rulesCfg.homeport.cred_id, { label: `Homeport (${rulesCfg.homeport.cred_id})`, category: 'homeport', fields: ['username', 'password'] });
  }
  // 可选只读枚举 device-ctx 元数据列表（绝不读取明文 secret）；子进程开销约 400ms，结果缓存 60s。
  const defaults = getDefaultPaths(dataDir);
  if (defaults.agentsRoot) {
    const bin = path.join(defaults.agentsRoot, 'skills', 'common', 'hi-runtime', 'bin', 'device-ctx.mjs');
    if (fs.existsSync(bin)) {
      const nowMs = Date.now();
      if (!deviceCtxCredCache.rows || (nowMs - deviceCtxCredCache.at) > 60000) {
        const res = await execFileAsync(process.execPath, [bin, 'cred-list', '--json'], { timeout: 3000 });
        let rows = [];
        if (res.ok && res.stdout.trim()) {
          try {
            const parsed = JSON.parse(res.stdout.trim());
            rows = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.credentials) ? parsed.credentials : (Array.isArray(parsed?.items) ? parsed.items : []));
          } catch {}
        }
        deviceCtxCredCache = { at: nowMs, rows };
      }
      for (const item of deviceCtxCredCache.rows || []) {
        if (!item || typeof item !== 'object') continue;
        const cid = item.id || item.cred_id || item.name;
        if (!cid) continue;
        const fieldNames = Array.isArray(item.fields) ? item.fields.map(String) : [];
        upsert(cid, {
          label: item.label || item.description || cid,
          category: item.category || item.type || 'device-ctx',
          fields: fieldNames,
          maskedHint: `device-ctx:${cid}`,
        });
      }
    }
  }
  return [...byId.values()];
}

function readLocalProvidersInfo(rulesCfg, genOpts, rt) {
  const providersDir = genOpts?.providersDir || rt?.providersDir || '';
  const providersMap = Object.fromEntries(
    (rulesCfg?.subscriptions || [])
      .filter((s) => s && s.enabled)
      .map((s) => [s.id, { path: path.join(providersDir, `${s.id}.yaml`) }]),
  );
  const meta = collectLocalProviderMeta(providersMap, rt?.dataDir || '.');
  const nodeMetaByName = {};
  for (const pp of Object.values(providersMap)) {
    try {
      if (!pp.path || !fs.existsSync(pp.path)) continue;
      if (pp.path.endsWith('.yaml') || pp.path.endsWith('.yml')) {
        const parsed = YAML.parse(fs.readFileSync(pp.path, 'utf8'));
        const list = Array.isArray(parsed?.proxies) ? parsed.proxies : [];
        for (const p of list.slice(0, 500)) {
          if (p?.name && p?.server) {
            nodeMetaByName[String(p.name)] = { server: String(p.server), port: Number(p.port) || 443 };
          }
        }
      }
    } catch {}
  }
  return { ...meta, nodeMetaByName };
}

function computeConfigVersion(rulesFilePath) {
  try {
    const p = resolveRulesFile(rulesFilePath);
    if (!p || !fs.existsSync(p)) return 'unknown';
    return createHash('sha256').update(fs.readFileSync(p)).digest('hex').slice(0, 12);
  } catch {
    return 'unknown';
  }
}

function computeConsistencyInfo(rulesCfg, proxiesObj, kernelReachable) {
  const routingMode = rulesCfg?.routing_mode || 'rule';
  if (routingMode === 'global') {
    const configured = String(rulesCfg?.global_proxy || '').trim() || null;
    if (!kernelReachable) {
      return { ok: false, configured, actual: null, message: '内核控制接口不可达，无法核验实际选中出口' };
    }
    const actual = proxiesObj?.[GLOBAL_PROXY_GROUP]?.now || null;
    if (!configured || actual !== configured) {
      return {
        ok: false,
        configured,
        actual,
        message: `全局出口不一致：配置为 "${configured || '(空)'}"，内核实际选中 "${actual || '(未知)'}"`,
      };
    }
    return { ok: true, configured, actual, message: `全局出口已锁定并核验一致: ${actual}` };
  }
  return {
    ok: true,
    configured: routingMode,
    actual: kernelReachable ? routingMode : null,
    message: kernelReachable ? `当前处于 ${routingMode === 'direct' ? '全局直连' : '规则分流'} 模式` : '内核控制接口不可达（离线推演）',
  };
}

function collectAvailableRoutingTargets(rulesCfg, kernelProxies = {}, providerNames = []) {
  const byName = new Map();
  const skip = new Set(['DIRECT', 'REJECT', 'COMPATIBLE', 'PASS', 'GLOBAL', '🔁 本机回环', GLOBAL_PROXY_GROUP]);
  const add = (name, info = {}) => {
    const clean = String(name || '').trim();
    if (!clean || skip.has(clean) || FORBIDDEN_GLOBAL_TARGETS.has(clean)) return;
    if (!byName.has(clean)) {
      byName.set(clean, {
        name: clean,
        kind: info.kind || 'node',
        ...(info.type ? { type: info.type } : {}),
        ...(info.group ? { group: info.group } : {}),
      });
    }
  };
  const groupTypes = new Set(['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay']);
  const kEntries = Object.entries(kernelProxies || {});
  const fromKernel = kEntries.length > 0;
  for (const [name, p] of kEntries) {
    const type = String(p?.type || '');
    if (['Direct', 'Reject', 'Compatible', 'Pass'].includes(type) && name !== '🌐 互联网直连') continue;
    add(name, { kind: groupTypes.has(type) ? 'group' : 'node', type: type || undefined });
  }
  // 补充本地配置的代理组与独立节点（确保离线或内核未重启时也能枚举）
  add('🚀 海外代理', { kind: 'group', type: 'Selector' });
  add('⚡ 自动测速', { kind: 'group', type: 'URLTest' });
  add('🛡️ 故障转移', { kind: 'group', type: 'Fallback' });
  add('🌐 互联网直连', { kind: 'node', type: 'Direct' });
  if (rulesCfg?.homeport?.enabled) {
    add(rulesCfg.homeport.dialer_proxy || HOMEPORT_JUMP_GROUP, { kind: 'group', type: 'Selector' });
    add(HOMEPORT_PROXY_NAME, { kind: 'node', type: rulesCfg.homeport.protocol || 'socks5' });
  }
  for (const ch of rulesCfg?.chained_listeners || []) {
    if (ch?.enabled && ch.proxy_name) add(ch.proxy_name, { kind: 'node', type: ch.landing?.type || 'ss' });
  }
  for (const pName of providerNames || []) {
    add(pName, { kind: 'node', group: 'provider' });
  }
  return {
    list: [...byName.values()],
    names: new Set(byName.keys()),
    fromKernel,
  };
}

export async function startHubServer({
  host = '127.0.0.1',
  port = 19091,
  rt = getRuntimePaths(),
  genOpts = parseGenArgs([]),
  rulesFile: explicitRulesFile = null,
  ctlAddr = '127.0.0.1:19090',
  secret = '',
  monitorAutoStart = undefined,
  monitorDbPath = null,
  monitorConfigPath = null,
  monitorRejectUnauthorized = true,
} = {}) {
  const rulesFile = explicitRulesFile || genOpts.rulesFile || rt.rulesFile;
  const offset = Number(genOpts.portOffset) || 0;
  const effectiveMixedPort = applyPortOffset(genOpts.portMixed, offset);
  const effectiveOfficePort = applyPortOffset(genOpts.portOffice, offset);
  const shouldAutoStartMonitor = monitorAutoStart !== undefined
    ? Boolean(monitorAutoStart)
    : (!rt.sandbox && port !== 0);
  const prevConnSnapshots = new Map();
  const annotateConnectionRates = (rawConns = []) => {
    const now = Date.now();
    const aliveIds = new Set();
    const out = (rawConns || []).map((c) => {
      const id = String(c?.id || '');
      const upload = Number(c?.upload || 0);
      const download = Number(c?.download || 0);
      let uploadBps = Number(c?.uploadBps || 0);
      let downloadBps = Number(c?.downloadBps || 0);
      if (id) {
        aliveIds.add(id);
        const prev = prevConnSnapshots.get(id);
        if (prev) {
          const dtSec = (now - prev.at) / 1000;
          if (dtSec > 0.05 && dtSec < 60) {
            uploadBps = Math.max(0, Math.round((upload - prev.upload) / dtSec));
            downloadBps = Math.max(0, Math.round((download - prev.download) / dtSec));
          }
        }
        prevConnSnapshots.set(id, { upload, download, at: now });
      }
      return { ...c, uploadBps, downloadBps, upRate: uploadBps, downRate: downloadBps };
    });
    for (const k of prevConnSnapshots.keys()) {
      if (!aliveIds.has(k)) prevConnSnapshots.delete(k);
    }
    return out;
  };

  const kernelApiFetcher = (apiPath, { method = 'GET', timeoutMs = 5000 } = {}) =>
    fetchKernel(ctlAddr, secret, apiPath, method, null, timeoutMs);

  const getMonitorContext = () => {
    try {
      const rulesCfg = loadRulesFile(rulesFile);
      const facts = loadNetworkFacts({ ...genOpts, platform: genOpts.platform || 'windows', skipAdapterProbe: true });
      const provInfo = readLocalProvidersInfo(rulesCfg, genOpts, rt);
      return {
        routingMode: rulesCfg.routing_mode || 'rule',
        configVersion: computeConfigVersion(rulesFile),
        entryKind: rulesCfg.takeover_mode || 'tun',
        exitNic: facts.publicIf || 'NET',
        policyGroup: rulesCfg.routing_mode === 'global' ? GLOBAL_PROXY_GROUP : '🚀 海外代理',
        nodeMetaByName: provInfo.nodeMetaByName,
      };
    } catch {
      return { routingMode: 'rule', configVersion: 'unknown', entryKind: 'tun', exitNic: 'NET', policyGroup: '🚀 海外代理', nodeMetaByName: {} };
    }
  };

  const monitorEngine = createMonitorEngine({
    rt,
    mixedPort: effectiveMixedPort,
    autoStart: shouldAutoStartMonitor,
    dbPath: monitorDbPath,
    configPath: monitorConfigPath,
    rejectUnauthorized: monitorRejectUnauthorized,
    kernelApiFetcher,
    getContext: getMonitorContext,
  });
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
  const runApply = async (patch, reason, extraGenOpts = {}) => withConfigLock(rt, async () => {
    const existedBefore = fs.existsSync(rulesFile);
    const readablePath = resolveRulesFile(rulesFile);
    const prevRawText = readablePath && fs.existsSync(readablePath) ? fs.readFileSync(readablePath, 'utf8') : '';
    const merged = mergeEditableRules(YAML.parse(prevRawText || '{}') || {}, patch);
    atomicWriteFileSync(rulesFile, YAML.stringify(merged, { lineWidth: 0 }));
    try {
      const res = await safeApplyAndReload({ ...genOpts, ...extraGenOpts, rulesFile }, null, reason, {
        rt,
        sandbox: !rt.sandbox,
        previousRulesContent: prevRawText,
      });
      if (merged.routing_mode === 'global' && merged.global_proxy) {
        let lockedActual = null;
        let lockErrMsg = null;
        try {
          await fetchKernel(ctlAddr, secret, `/proxies/${encodeURIComponent(GLOBAL_PROXY_GROUP)}`, 'PUT', { name: merged.global_proxy }, 3000);
          const verifyRes = await fetchKernel(ctlAddr, secret, `/proxies/${encodeURIComponent(GLOBAL_PROXY_GROUP)}`, 'GET', null, 3000);
          lockedActual = verifyRes?.now ?? null;
          if (lockedActual !== merged.global_proxy) {
            lockErrMsg = `回读核验失败：预期 "${merged.global_proxy}"，内核实际 "${lockedActual || '(空)'}"`;
          }
        } catch (lockErr) {
          lockErrMsg = lockErr?.message || String(lockErr);
        }
        if (lockErrMsg) {
          // 锁定或回读核验失败 -> 立即自动回滚磁盘规则并重新重载旧配置，禁止只记 warning 当成功！
          let autoRolledBack = false;
          let rollbackError = null;
          try {
            if (existedBefore) atomicWriteFileSync(rulesFile, prevRawText);
            else if (fs.existsSync(rulesFile)) fs.rmSync(rulesFile, { force: true });
            await safeApplyAndReload({ ...genOpts, rulesFile }, null, `rollback-global-lock:${reason}`, {
              rt,
              skipDryRun: true,
              sandbox: !rt.sandbox,
              previousRulesContent: prevRawText,
            });
            autoRolledBack = true;
          } catch (rbErr) {
            rollbackError = rbErr?.message || String(rbErr);
          }
          try {
            monitorEngine.recordEvent({
              kind: 'global_lock_rollback',
              severity: 'error',
              nodeName: merged.global_proxy,
              title: `全局出口锁定失败并${autoRolledBack ? '已自动回滚' : '回滚异常'}`,
              detail: { target: merged.global_proxy, actual: lockedActual, reason: lockErrMsg, autoRolledBack, rollbackError },
            });
          } catch {}
          const err = new Error(`全局出口锁定核验失败：${lockErrMsg}${autoRolledBack ? '（已自动回滚至原模式）' : '（自动回滚未完成，请人工核查）'}`);
          err.statusCode = 502;
          err.code = 'GLOBAL_LOCK_FAILED';
          err.autoRolledBack = autoRolledBack;
          err.rollbackError = rollbackError;
          throw err;
        }
        res.globalProxyLocked = lockedActual;
        res.consistency = { ok: true, configured: merged.global_proxy, actual: lockedActual, message: `全局出口已锁定并核验一致: ${lockedActual}` };
      }
      try {
        monitorEngine.recordEvent({
          kind: reason.startsWith('routing-mode:') ? 'routing_mode_change' : 'config_reload',
          severity: 'info',
          nodeName: merged.routing_mode === 'global' ? merged.global_proxy : null,
          title: reason.startsWith('routing-mode:')
            ? `路由模式切换为 ${merged.routing_mode}${merged.routing_mode === 'global' ? ` (${merged.global_proxy})` : ''}`
            : `配置已热重载 (${reason})`,
          detail: { routingMode: merged.routing_mode || 'rule', globalProxy: merged.global_proxy || null, configVersion: computeConfigVersion(rulesFile) },
        });
      } catch {}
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
      const hasBin = (eng) => { try { return Boolean(resolveBinaryPath(null, eng)); } catch { return false; } };
      const availableEngines = { mihomo: hasBin('mihomo'), concord: hasBin('concord') };
      return sendJson(res, 200, {
        ok: true, sandbox: rt.sandbox, engine: rulesCfg.engine, availableEngines, takeover_mode: rulesCfg.takeover_mode, profile_mode: rulesCfg.profile_mode,
        allow_lan: rulesCfg.allow_lan, block_quic_on_proxy: rulesCfg.block_quic_on_proxy,
        homeportEnabled: Boolean(rulesCfg.homeport?.enabled),
        kernelReachable,
        doctorSummary: { ok: snap.doctor ? snap.doctor.ok : null, pending: snap.pending, updatedAt: snap.updatedAt, durationMs: snap.durationMs, issues: snap.doctor?.issues || [] },
        status: { running: Boolean(pidState?.alive || kernelReachable), pid: pidState?.alive ? pidState.pid : null, engine: rulesCfg.engine, controller: ctlAddr, mixedPort: applyPortOffset(genOpts.portMixed, offset), officePort: applyPortOffset(genOpts.portOffice, offset), webuiUrl: `http://${ctlAddr}/ui/`, wsBaseUrl: `ws://${ctlAddr}`, ...(secret ? { secret } : {}) },
        kernel: { version: ver },
      });
    },
    'GET /api/overview': async (_req, res) => {
      const rulesCfg = loadRulesFile(rulesFile);
      const pidState = readSinglePidFile(rt.pidFile);
      const snapData = await overviewCache.get(false).catch(() => ({}));
      const { ver = null, proxies = null, pProv = null, rProv = null } = snapData || {};
      const snap = doctorCache.peek();
      const hasBin = (eng) => { try { return Boolean(resolveBinaryPath(null, eng)); } catch { return false; } };
      const availableEngines = { mihomo: hasBin('mihomo'), concord: hasBin('concord') };
      const facts = loadNetworkFacts({ ...genOpts, platform: genOpts.platform || 'windows', skipAdapterProbe: true });
      const provInfo = readLocalProvidersInfo(rulesCfg, genOpts, rt);
      const excluded = collectExcludedProxyServers(rulesCfg, provInfo.servers);
      const proxiesObj = proxies?.proxies || {};
      const kernelReachable = Boolean(ver || Object.keys(proxiesObj).length > 0);
      const consistency = computeConsistencyInfo(rulesCfg, proxiesObj, kernelReachable);
      const policyDesc = buildRoutingPolicyDescriptor(rulesCfg, facts, excluded, proxiesObj);
      return sendJson(res, 200, {
        ok: true, sandbox: rt.sandbox, engine: rulesCfg.engine, availableEngines,
        routing_mode: rulesCfg.routing_mode || 'rule',
        global_proxy: rulesCfg.global_proxy || '',
        global_strict: rulesCfg.global_strict !== false,
        consistency,
        udpPolicy: policyDesc.udpPolicy,
        udpSupported: policyDesc.udpSupported,
        exceptions: policyDesc.exceptions,
        dnsPolicy: policyDesc.dnsPolicy,
        takeover_mode: rulesCfg.takeover_mode, profile_mode: rulesCfg.profile_mode,
        tun_stack: rulesCfg.tun?.stack || 'mixed', allow_lan: rulesCfg.allow_lan, block_quic_on_proxy: rulesCfg.block_quic_on_proxy,
        homeportEnabled: Boolean(rulesCfg.homeport?.enabled),
        runtimeDnsSummary: readRuntimeDnsSummary(rt.configFile),
        doctorSummary: { ok: snap.doctor ? snap.doctor.ok : null, pending: snap.pending, updatedAt: snap.updatedAt, durationMs: snap.durationMs, issues: snap.doctor?.issues || [] },
        doctor: snap.doctor,
        status: { running: Boolean(pidState?.alive || ver), pid: pidState?.alive ? pidState.pid : null, engine: rulesCfg.engine, controller: ctlAddr, mixedPort: effectiveMixedPort, officePort: effectiveOfficePort, webuiUrl: `http://${ctlAddr}/ui/`, wsBaseUrl: `ws://${ctlAddr}`, ...(secret ? { secret } : {}) },
        kernel: { version: ver, overseasNow: proxiesObj?.['🚀 海外代理']?.now || null, officeNow: proxiesObj?.['🏢 办公出口']?.now || null, globalNow: proxiesObj?.[GLOBAL_PROXY_GROUP]?.now || null, homeportNow: proxiesObj?.[HOMEPORT_JUMP_GROUP]?.now || null, proxies: proxiesObj, proxyProviders: pProv?.providers || {}, ruleProviders: rProv?.providers || {} },
        monitorSummary: monitorEngine.getLatestSummaryByTarget(6 * 3600 * 1000),
        nodeMonitorSummary: monitorEngine.getLatestSummaryByNode(24 * 3600 * 1000),
      });
    },
    'GET /api/network/adapters': async (_req, res) => sendJson(res, 200, await listNetworkAdaptersInfo(genOpts)),
    'GET /api/credentials/list': async (_req, res) => {
      const rulesCfg = loadRulesFile(rulesFile);
      const credentials = await listCredentialsMetadata(rulesCfg, rt.dataDir);
      return sendJson(res, 200, { ok: true, credentials });
    },
    'GET /api/config': async (_req, res) => sendJson(res, 200, { ok: true, config: sanitizeRulesForClient(loadRulesFile(rulesFile)) }),
    'POST /api/config/dry-run': async (req, res) => {
      const body = await readBody(req);
      const patch = body.config && typeof body.config === 'object' ? body.config : body;
      const tmpRules = path.join(rt.tmpDir, `dryrun-rules-${process.pid}-${Date.now()}.yaml`);
      fs.mkdirSync(rt.tmpDir, { recursive: true });
      const readablePath = resolveRulesFile(rulesFile);
      const prev = readablePath && fs.existsSync(readablePath) ? YAML.parse(fs.readFileSync(readablePath, 'utf8')) || {} : {};
      const merged = mergeEditableRules(prev, patch);
      const diff = computeConfigDiff(prev, merged);
      const targetEngine = merged.engine || 'mihomo';
      atomicWriteFileSync(tmpRules, YAML.stringify(merged, { lineWidth: 0 }));
      try {
        const dryRes = await runDryRun({ ...genOpts, rulesFile: tmpRules }, resolveBinaryPath(null, targetEngine), rt, { sandbox: !rt.sandbox });
        return sendJson(res, 200, { ...dryRes, engine: dryRes.engine || targetEngine, warnings: dryRes.warnings || [], diff });
      } finally {
        if (fs.existsSync(tmpRules)) fs.rmSync(tmpRules, { force: true });
      }
    },
    'POST /api/config/apply': async (req, res) => {
      const body = await readBody(req);
      return sendJson(res, 200, await runApply(body.config && typeof body.config === 'object' ? body.config : body, 'ui-apply'));
    },
    'POST /api/engine': async (req, res) => {
      const body = await readBody(req);
      const result = await cmdSwitchEngine({
        rt,
        genOpts,
        targetEngine: body.engine,
        dryRunOnly: Boolean(body.dryRunOnly),
        rulesFile,
        ctlAddr,
        secret,
      });
      if (!body.dryRunOnly && result.ok) {
        doctorCache.invalidate();
        overviewCache.invalidate();
      }
      return sendJson(res, Number.isInteger(result.statusCode) ? result.statusCode : 200, result);
    },
    'POST /api/homeport/verify': async (req, res) => {
      const t0 = Date.now();
      const body = await readBody(req);
      const offlineOnly = Boolean(body.offlineOnly);
      const rulesCfg = loadRulesFile(rulesFile);
      const hp = rulesCfg.homeport || {};
      if (!hp.enabled) {
        return sendJson(res, 200, {
          ok: true,
          enabled: false,
          durationMs: Math.max(0, Date.now() - t0),
          checks: [{ id: 'homeport_enabled', name: 'Homeport 启用状态', ok: true, status: 'pass', detail: 'Homeport 当前未启用' }],
          summary: 'Homeport 当前未启用',
        });
      }
      const facts = loadNetworkFacts({ ...genOpts, platform: 'windows', skipAdapterProbe: true });
      const checks = [];

      // 1) 配置完整性核验
      const c1Start = Date.now();
      const domains = collectHomeportDomains(hp);
      const cfgProblems = [];
      if (!hp.server && !hp.cred_id) cfgProblems.push('未配置 server 或 cred_id');
      if ((!hp.port || hp.port < 1) && !hp.cred_id) cfgProblems.push('未配置有效 port');
      if (domains.length === 0) cfgProblems.push('未选择任何住宅分组或自定义域名');
      checks.push({
        id: 'config_integrity',
        name: 'Homeport 配置完整性',
        ok: cfgProblems.length === 0,
        status: cfgProblems.length === 0 ? 'pass' : 'fail',
        detail: cfgProblems.length === 0 ? `协议=${hp.protocol}, 跳板=${hp.dialer_proxy}, 覆盖域名=${domains.length} 个` : cfgProblems.join('; '),
        ms: Date.now() - c1Start,
      });

      // 2) 四路防串流离线推演核验
      const c2Start = Date.now();
      const probeDomain = domains[0] || 'claude.ai';
      const rHomeport = simulateTraffic(rulesCfg, facts, { target: probeDomain });
      const rOffice = simulateTraffic(rulesCfg, facts, { target: 'tvjira.hisense.com' });
      const rFeishu = simulateTraffic(rulesCfg, facts, { target: 'open.feishu.cn' });
      const rCn = simulateTraffic(rulesCfg, facts, { target: 'www.baidu.com' });
      const isoErrors = [];
      if (rHomeport.outboundGroup !== HOMEPORT_PROXY_NAME) isoErrors.push(`${probeDomain} -> ${rHomeport.outboundGroup} (期望 ${HOMEPORT_PROXY_NAME})`);
      if (rOffice.outboundGroup !== '🏢 办公内网') isoErrors.push(`hisense.com -> ${rOffice.outboundGroup}`);
      if (rFeishu.outboundGroup !== '🏢 办公内网') isoErrors.push(`feishu.cn -> ${rFeishu.outboundGroup}`);
      if (rCn.outboundGroup !== '🌐 互联网直连') isoErrors.push(`baidu.com -> ${rCn.outboundGroup}`);
      if (hp.local_port) {
        const rPort = simulateTraffic(rulesCfg, facts, { target: 'api.ipify.org', inPort: hp.local_port });
        if (rPort.layer !== 'P2' || rPort.outboundGroup !== HOMEPORT_PROXY_NAME) {
          isoErrors.push(`:${hp.local_port} -> ${rPort.layer}/${rPort.outboundGroup}`);
        }
      }
      checks.push({
        id: 'routing_isolation',
        name: '四路分流与办公隔离核验',
        ok: isoErrors.length === 0,
        status: isoErrors.length === 0 ? 'pass' : 'fail',
        detail: isoErrors.length === 0 ? `${probeDomain}→住宅 / hisense&feishu→办公 / baidu→直连` : isoErrors.join('; '),
        expected: HOMEPORT_PROXY_NAME,
        actual: rHomeport.outboundGroup,
        ms: Date.now() - c2Start,
      });

      // 3) DNS 防泄漏 (force_doh) 核验
      const c3Start = Date.now();
      checks.push({
        id: 'dns_doh_guard',
        name: 'DNS DoH 防地区错位',
        ok: Boolean(hp.force_doh),
        status: hp.force_doh ? 'pass' : 'warn',
        detail: hp.force_doh ? 'force_doh 已开启，住宅域名强制走无污染 DoH' : 'force_doh 未开启，建议开启以防 DNS 与住宅 IP 地区错位',
        ms: Date.now() - c3Start,
      });

      // 4) 内核链式节点状态核验
      const c4Start = Date.now();
      const proxiesRes = await fetchKernel(ctlAddr, secret, '/proxies', 'GET', null, 1500).catch(() => null);
      const jumpEntry = proxiesRes?.proxies?.[hp.dialer_proxy || HOMEPORT_JUMP_GROUP];
      const resEntry = proxiesRes?.proxies?.[HOMEPORT_PROXY_NAME];
      if (!proxiesRes) {
        checks.push({
          id: 'kernel_chain_probe',
          name: '内核链式代理注册状态',
          ok: offlineOnly,
          status: offlineOnly ? 'warn' : 'fail',
          detail: offlineOnly ? '离线核验模式：内核未连接，跳过实时延迟探测' : '内核控制接口不可达，无法核验运行态代理链',
          ms: Date.now() - c4Start,
        });
      } else {
        const chainOk = Boolean(jumpEntry && resEntry);
        let liveProbeOk = true;
        let delayDetail = offlineOnly ? '（离线核验，未做实测延迟）' : '';
        if (chainOk && !offlineOnly) {
          const delayRes = await fetchKernel(ctlAddr, secret, `/proxies/${encodeURIComponent(HOMEPORT_PROXY_NAME)}/delay?timeout=5000&url=${encodeURIComponent('https://www.gstatic.com/generate_204')}`, 'GET', null, 6500).catch((e) => ({ _err: e?.message || String(e) }));
          if (delayRes && !delayRes._err && Number(delayRes.delay) > 0) {
            delayDetail = `, 实测延迟=${delayRes.delay}ms`;
          } else {
            liveProbeOk = false;
            delayDetail = `, 住宅出口实测不可达: ${delayRes?._err || '无延迟响应'}`;
          }
        }
        const finalOk = chainOk && liveProbeOk;
        checks.push({
          id: 'kernel_chain_probe',
          name: '内核链式代理注册与连通状态',
          ok: finalOk,
          status: finalOk ? 'pass' : 'fail',
          detail: chainOk
            ? `跳板当前=${jumpEntry.now || '已就绪'}, 住宅节点已注册${delayDetail}`
            : '内核尚未加载 🪜 住宅前置跳板 或 🏠 静态住宅出口（请先应用配置）',
          ms: Date.now() - c4Start,
        });
      }

      const allOk = checks.every((c) => c.ok);
      return sendJson(res, 200, {
        ok: allOk,
        enabled: true,
        durationMs: Math.max(0, Date.now() - t0),
        checks,
        summary: allOk ? 'Homeport 链式住宅核验全部通过' : 'Homeport 核验存在未通过项，请展开明细排查',
      });
    },
    'POST /api/mode': async (req, res) => sendJson(res, 200, await runApply(await readBody(req), 'mode-switch')),
    'POST /api/simulate': async (req, res) => {
      const body = await readBody(req);
      const rulesCfg = loadRulesFile(rulesFile);
      const facts = loadNetworkFacts({ ...genOpts, platform: 'windows', skipAdapterProbe: true });
      const provInfo = readLocalProvidersInfo(rulesCfg, genOpts, rt);
      const proxiesRes = await fetchKernel(ctlAddr, secret, '/proxies', 'GET', null, 800).catch(() => null);
      return sendJson(res, 200, {
        ok: true,
        result: simulateTraffic(rulesCfg, facts, {
          ...body,
          providerServers: provInfo.servers,
          kernelProxies: proxiesRes?.proxies || {},
        }),
      });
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
      const t0 = Date.now();
      const body = await readBody(req);
      const { cases } = loadRoutingCases();
      const rulesCfg = loadRulesFile(rulesFile);
      const facts = loadNetworkFacts({ ...genOpts, platform: 'windows', skipAdapterProbe: true });
      const offline = evaluateOfflineCases({ cases, rulesCfg, facts, category: body.category || '' });
      const sandboxSkippedLive = Boolean(body.live && rt.sandbox);
      const live = (body.live && !rt.sandbox) ? await runLiveProbes({ cases, category: body.category || '', ctlAddr, secret, mixedPort: applyPortOffset(genOpts.portMixed, offset), logFile: rt.logFile }) : null;
      const offlineFailures = (offline.details || []).filter((d) => !d.ok).map((d) => ({
        source: 'offline',
        id: d.id,
        category: d.category,
        target: d.normalizedTarget,
        actual: d.actual ? `${d.actual.layer}/${d.actual.outboundGroup}` : '',
        error: Array.isArray(d.mismatches) ? d.mismatches.join('; ') : 'offline mismatch',
        mismatches: d.mismatches || [],
      }));
      const liveFailures = (live?.details || []).filter((d) => !d.ok && !d.skipped).map((d) => ({
        source: 'live',
        id: d.id,
        category: d.category,
        target: d.target || '',
        error: Array.isArray(d.errors) ? d.errors.join('; ') : 'live probe failed',
        errors: d.errors || [],
      }));
      const failures = [...offlineFailures, ...liveFailures];
      const allLivePass = !live || live.ok;
      const durationMs = Math.max(0, Date.now() - t0);
      return sendJson(res, 200, {
        ok: offline.failed === 0 && allLivePass,
        durationMs,
        failures,
        offline: { ...offline, failures: offlineFailures },
        live: live ? { ...live, failures: liveFailures } : null,
        sandboxSkippedLive,
      });
    },
    'GET /api/connections/summary': async (_req, res, u) => {
      const rawLimit = Number(u.searchParams.get('limit'));
      const limit = Number.isInteger(rawLimit) && rawLimit > 0 ? Math.min(rawLimit, 500) : 60;
      const conn = await fetchKernel(ctlAddr, secret, '/connections', 'GET', null, 1500).catch(() => ({ connections: [], uploadTotal: 0, downloadTotal: 0 }));
      const allConns = Array.isArray(conn.connections) ? conn.connections : [];
      const active = allConns.slice(0, limit).map((c) => ({ id: c.id, host: c.metadata?.host || c.metadata?.destinationIP || '', destinationIP: c.metadata?.destinationIP || '', process: c.metadata?.process || '', network: c.metadata?.network || '', rule: c.rule || '', rulePayload: c.rulePayload || '', chains: c.chains || [], upload: c.upload || 0, download: c.download || 0 }));
      let recentLogs = [];
      if (rt.logFile && fs.existsSync(rt.logFile)) {
        recentLogs = readTailLines(rt.logFile, 40, 65536);
      }
      const warningLogs = recentLogs.filter((l) => /level=(warning|error)|ERR|WARN/i.test(l));
      return sendJson(res, 200, { ok: true, uploadTotal: conn.uploadTotal || 0, downloadTotal: conn.downloadTotal || 0, activeCount: allConns.length, displayedCount: active.length, limit, connections: active, active, recentLogs, warningLogs: warningLogs.slice(0, 20), warningLogsCount: warningLogs.length });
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
      const type = String(body.type || 'proxies').trim().toLowerCase();
      if (!['proxies', 'rules', 'all'].includes(type)) {
        return sendJson(res, 400, { ok: false, error: `无效刷新类型 type: ${body.type}（仅支持 proxies | rules | all）` });
      }
      const id = String(body.id || '').trim();
      const results = [];
      const refreshBucket = async (bucket) => {
        const apiBase = bucket === 'rules' ? '/providers/rules' : '/providers/proxies';
        const targetIds = id
          ? [id]
          : Object.keys((await fetchKernel(ctlAddr, secret, apiBase))?.providers || {}).filter((k) => bucket === 'rules' || k !== 'default');
        for (const pid of targetIds) {
          try {
            await fetchKernel(ctlAddr, secret, `${apiBase}/${encodeURIComponent(pid)}`, 'PUT', {}, 8000);
            results.push({ id: pid, type: bucket, ok: true });
          } catch (err) {
            results.push({ id: pid, type: bucket, ok: false, error: err?.message || String(err) });
          }
        }
      };
      if (type === 'rules') await refreshBucket('rules');
      else if (type === 'proxies') await refreshBucket('proxies');
      else {
        await refreshBucket('proxies');
        await refreshBucket('rules');
      }
      doctorCache.invalidate();
      overviewCache.invalidate();
      return sendJson(res, 200, { ok: results.every((r) => r.ok), type, results });
    },
    'POST /api/proxies/delay': async (req, res) => {
      // 路由 '/api/proxies/delay'：适配 Concord 10 并发大分组测速，提供 >= 30000ms 超时预算
      const body = await readBody(req);
      const url = encodeURIComponent(body.url || 'https://www.gstatic.com/generate_204');
      const timeout = Number(body.timeout) || 3500;
      if (body.name) {
        const singleBudget = Math.max(timeout + 5000, 10000);
        const data = await fetchKernel(ctlAddr, secret, `/proxies/${encodeURIComponent(body.name)}/delay?timeout=${timeout}&url=${url}`, 'GET', null, singleBudget);
        return sendJson(res, 200, { ok: true, delays: { [body.name]: data.delay ?? null } });
      }
      const group = body.group || '🚀 海外代理';
      const groupBudget = Math.max(timeout + 25000, 30000);
      const delays = await fetchKernel(ctlAddr, secret, `/group/${encodeURIComponent(group)}/delay?timeout=${timeout}&url=${url}`, 'GET', null, groupBudget);
      return sendJson(res, 200, { ok: true, delays });
    },
    'GET /api/version': async (_req, res) => {
      return sendJson(res, 200, { ok: true, ...getUiBuildInfo() });
    },
    'GET /api/topology': async (_req, res, u) => {
      const view = u.searchParams.get('view') === 'physical' ? 'physical' : 'logical';
      const rulesCfg = loadRulesFile(rulesFile);
      const facts = loadNetworkFacts({ ...genOpts, platform: genOpts.platform || 'windows', skipAdapterProbe: true });
      const provInfo = readLocalProvidersInfo(rulesCfg, genOpts, rt);
      const excludedServers = collectExcludedProxyServers(rulesCfg, provInfo.servers);
      const [proxiesRes, connRes] = await Promise.all([
        fetchKernel(ctlAddr, secret, '/proxies', 'GET', null, 1000).catch(() => null),
        fetchKernel(ctlAddr, secret, '/connections', 'GET', null, 1000).catch(() => null),
      ]);
      const kernelReachable = Boolean(proxiesRes);
      const rawConns = Array.isArray(connRes?.connections) ? connRes.connections : [];
      const annotatedConns = annotateConnectionRates(rawConns);
      const nodeMonitorSummary = monitorEngine.getLatestSummaryByNode(24 * 3600 * 1000);
      const topo = buildTopology({
        rulesCfg,
        facts,
        kernelProxies: proxiesRes?.proxies || {},
        kernelConnections: annotatedConns,
        nodeMonitorSummary,
        excludedServers,
        kernelReachable,
        view,
        mixedPort: effectiveMixedPort,
        officePort: effectiveOfficePort,
      });
      return sendJson(res, 200, topo);
    },
    'GET /api/routing-mode': async (_req, res) => {
      const rulesCfg = loadRulesFile(rulesFile);
      const facts = loadNetworkFacts({ ...genOpts, platform: genOpts.platform || 'windows', skipAdapterProbe: true });
      const proxiesRes = await fetchKernel(ctlAddr, secret, '/proxies', 'GET', null, 1000).catch(() => null);
      const proxiesObj = proxiesRes?.proxies || {};
      const kernelReachable = Boolean(proxiesRes);
      const provInfo = readLocalProvidersInfo(rulesCfg, genOpts, rt);
      const available = collectAvailableRoutingTargets(rulesCfg, proxiesObj, provInfo.names);
      const excluded = collectExcludedProxyServers(rulesCfg, provInfo.servers);
      const consistency = computeConsistencyInfo(rulesCfg, proxiesObj, kernelReachable);
      const policyDesc = buildRoutingPolicyDescriptor(rulesCfg, facts, excluded, proxiesObj);
      return sendJson(res, 200, {
        ok: true,
        routing_mode: rulesCfg.routing_mode || 'rule',
        global_proxy: rulesCfg.global_proxy || '',
        global_strict: rulesCfg.global_strict !== false,
        globalNow: proxiesObj?.[GLOBAL_PROXY_GROUP]?.now || null,
        consistency,
        udpPolicy: policyDesc.udpPolicy,
        udpSupported: policyDesc.udpSupported,
        udpReason: policyDesc.udpReason,
        exceptions: policyDesc.exceptions,
        dnsPolicy: policyDesc.dnsPolicy,
        availableTargets: available.list,
        protection: {
          loopbackProtected: true,
          lanProtected: true,
          controlPortProtected: true,
          proxyServersExcluded: excluded.all,
          proxyServersExcludedCount: excluded.all.length,
        },
      });
    },
    'POST /api/routing-mode': async (req, res) => {
      const body = await readBody(req);
      const nextMode = String(body.routing_mode || '').trim().toLowerCase();
      if (!VALID_ROUTING_MODES.includes(nextMode)) {
        return sendJson(res, 400, { ok: false, error: `无效 routing_mode: ${body.routing_mode}（仅支持 direct | rule | global）` });
      }
      const curRules = loadRulesFile(rulesFile);
      const nextGlobalProxy = body.global_proxy !== undefined ? String(body.global_proxy || '').trim() : String(curRules.global_proxy || '').trim();
      const nextGlobalStrict = body.global_strict !== undefined ? Boolean(body.global_strict) : (curRules.global_strict !== false);
      let proxiesObj = {};
      if (nextMode === 'global') {
        const proxiesRes = await fetchKernel(ctlAddr, secret, '/proxies', 'GET', null, 1000).catch(() => null);
        proxiesObj = proxiesRes?.proxies || {};
        const provInfo = readLocalProvidersInfo(curRules, genOpts, rt);
        const available = collectAvailableRoutingTargets(curRules, proxiesObj, provInfo.names);
        validateGlobalProxyTarget(nextGlobalProxy, available.names);
      }
      const udpInfo = resolveUdpPolicy(
        { ...curRules, routing_mode: nextMode, global_proxy: nextGlobalProxy, global_strict: nextGlobalStrict },
        proxiesObj,
      );
      const patch = {
        routing_mode: nextMode,
        global_strict: nextGlobalStrict,
        ...(nextMode === 'global' || body.global_proxy !== undefined ? { global_proxy: nextGlobalProxy } : {}),
      };
      const applyRes = await runApply(patch, `routing-mode:${nextMode}`, {
        kernelProxies: proxiesObj,
        udpSupported: udpInfo.udpSupported,
      });
      return sendJson(res, 200, {
        ...applyRes,
        routing_mode: nextMode,
        global_proxy: nextMode === 'global' ? nextGlobalProxy : (patch.global_proxy ?? curRules.global_proxy ?? ''),
        global_strict: nextGlobalStrict,
        udpPolicy: udpInfo.udpPolicy,
        udpSupported: udpInfo.udpSupported,
      });
    },
    'GET /api/routing/verify': async (_req, res) => {
      const rulesCfg = loadRulesFile(rulesFile);
      const facts = loadNetworkFacts({ ...genOpts, platform: genOpts.platform || 'windows', skipAdapterProbe: true });
      const provInfo = readLocalProvidersInfo(rulesCfg, genOpts, rt);
      const excluded = collectExcludedProxyServers(rulesCfg, provInfo.servers);
      const [proxiesRes, connRes] = await Promise.all([
        fetchKernel(ctlAddr, secret, '/proxies', 'GET', null, 1000).catch(() => null),
        fetchKernel(ctlAddr, secret, '/connections', 'GET', null, 1000).catch(() => null),
      ]);
      const proxiesObj = proxiesRes?.proxies || {};
      const conns = Array.isArray(connRes?.connections) ? connRes.connections : [];
      const kernelReachable = Boolean(proxiesRes);
      const sampleTargets = [
        { target: '127.0.0.1', label: '本机回环' },
        { target: '192.168.1.1', label: '局域网私网' },
        { target: 'tvjira.hisense.com', label: '办公内网域名' },
        { target: 'www.msftconnecttest.com', label: 'Windows 网络探测' },
        { target: 'www.baidu.com', label: '国内网站' },
        { target: 'www.google.com', label: '海外网站' },
        ...(excluded.all[0] ? [{ target: excluded.all[0], label: '代理服务器引导排除' }] : []),
      ];
      const checks = sampleTargets.map((item) => {
        const sim = simulateTraffic(rulesCfg, facts, { target: item.target, providerServers: provInfo.servers, kernelProxies: proxiesObj });
        const matchedConn = conns.find((c) => {
          const h = String(c.metadata?.host || c.metadata?.destinationIP || '').toLowerCase();
          return h && (h === item.target.toLowerCase() || h.endsWith(`.${item.target.toLowerCase()}`));
        });
        let actualOutbound = null;
        let proxyChain = [];
        let matchedRule = sim.matchedRule;
        let status = 'unverified';
        let reason = '当前无对应活跃连接，按配置规则推演';
        if (matchedConn) {
          proxyChain = Array.isArray(matchedConn.chains) ? matchedConn.chains : [];
          actualOutbound = proxyChain[0] || proxyChain.at(-1) || null;
          matchedRule = matchedConn.rule ? `${matchedConn.rule}${matchedConn.rulePayload ? `,${matchedConn.rulePayload}` : ''}` : sim.matchedRule;
          const matchesExpected = proxyChain.some((x) => x === sim.outboundGroup || String(x).includes(sim.outboundGroup))
            || actualOutbound === sim.outboundGroup;
          status = matchesExpected ? 'pass' : 'mismatch';
          reason = matchesExpected ? '实时连接代理链与预期出口一致' : `实时连接走 ${actualOutbound}，与预期 ${sim.outboundGroup} 不一致`;
        } else if (kernelReachable && (sim.layer === 'GLOBAL' || sim.outboundGroup === '🚀 海外代理')) {
          const groupName = sim.layer === 'GLOBAL' ? GLOBAL_PROXY_GROUP : '🚀 海外代理';
          const resolved = resolveProxyChain(groupName, proxiesObj, 8);
          proxyChain = resolved.names;
          actualOutbound = resolved.names[1] || resolved.leaf || null;
          if (sim.layer === 'GLOBAL') {
            const ok = proxiesObj?.[GLOBAL_PROXY_GROUP]?.now === rulesCfg.global_proxy;
            status = ok ? 'pass' : 'mismatch';
            reason = ok ? `全局出口策略组已核验锁定为 ${rulesCfg.global_proxy}` : `配置全局出口为 ${rulesCfg.global_proxy}，内核实际选中 ${proxiesObj?.[GLOBAL_PROXY_GROUP]?.now || '(未知)'}`;
          } else {
            status = 'pass';
            reason = `策略组当前解析链: ${resolved.names.join(' → ')}`;
          }
        }
        return {
          target: item.target,
          label: item.label,
          expectedOutbound: sim.outboundGroup,
          actualOutbound,
          matchedRule,
          proxyChain,
          status,
          reason,
        };
      });
      return sendJson(res, 200, {
        ok: checks.every((c) => c.status !== 'mismatch'),
        kernelReachable,
        routing_mode: rulesCfg.routing_mode || 'rule',
        updatedAt: new Date().toISOString(),
        checks,
      });
    },
    'POST /api/routing/verify': async (req, res) => {
      const body = await readBody(req);
      const rulesCfg = loadRulesFile(rulesFile);
      const facts = loadNetworkFacts({ ...genOpts, platform: genOpts.platform || 'windows', skipAdapterProbe: true });
      const provInfo = readLocalProvidersInfo(rulesCfg, genOpts, rt);
      const excluded = collectExcludedProxyServers(rulesCfg, provInfo.servers);
      const [proxiesRes, connRes] = await Promise.all([
        fetchKernel(ctlAddr, secret, '/proxies', 'GET', null, 1000).catch(() => null),
        fetchKernel(ctlAddr, secret, '/connections', 'GET', null, 1000).catch(() => null),
      ]);
      const proxiesObj = proxiesRes?.proxies || {};
      const conns = Array.isArray(connRes?.connections) ? connRes.connections : [];
      const kernelReachable = Boolean(proxiesRes);
      const inputTargets = Array.isArray(body.targets) && body.targets.length > 0
        ? body.targets.map((t) => (typeof t === 'string' ? { target: t, label: t } : { target: String(t.target || ''), label: String(t.label || t.target || '') })).filter((x) => x.target)
        : [
            { target: '127.0.0.1', label: '本机回环' },
            { target: '192.168.1.1', label: '局域网私网' },
            { target: 'tvjira.hisense.com', label: '办公内网域名' },
            { target: 'www.msftconnecttest.com', label: 'Windows 网络探测' },
            { target: 'www.baidu.com', label: '国内网站' },
            { target: 'www.google.com', label: '海外网站' },
            ...(excluded.all[0] ? [{ target: excluded.all[0], label: '代理服务器引导排除' }] : []),
          ];
      let liveTrace = null;
      if (body.liveTrace) {
        try {
          liveTrace = await monitorEngine.triggerProbe({ targetId: 'proxy-cloudflare-trace', layer: 'http', includeWarm: false, triggerSource: 'routing_verify' });
        } catch (err) {
          liveTrace = { ok: false, error: err?.message || String(err) };
        }
      }
      const checks = inputTargets.map((item) => {
        const sim = simulateTraffic(rulesCfg, facts, { target: item.target, providerServers: provInfo.servers, kernelProxies: proxiesObj });
        const matchedConn = conns.find((c) => {
          const h = String(c.metadata?.host || c.metadata?.destinationIP || '').toLowerCase();
          return h && (h === item.target.toLowerCase() || h.endsWith(`.${item.target.toLowerCase()}`));
        });
        let actualOutbound = null;
        let proxyChain = [];
        let matchedRule = sim.matchedRule;
        let status = 'unverified';
        let reason = '当前无对应活跃连接，按配置规则推演';
        if (matchedConn) {
          proxyChain = Array.isArray(matchedConn.chains) ? matchedConn.chains : [];
          actualOutbound = proxyChain[0] || proxyChain.at(-1) || null;
          matchedRule = matchedConn.rule ? `${matchedConn.rule}${matchedConn.rulePayload ? `,${matchedConn.rulePayload}` : ''}` : sim.matchedRule;
          const matchesExpected = proxyChain.some((x) => x === sim.outboundGroup || String(x).includes(sim.outboundGroup))
            || actualOutbound === sim.outboundGroup;
          status = matchesExpected ? 'pass' : 'mismatch';
          reason = matchesExpected ? '实时连接代理链与预期出口一致' : `实时连接走 ${actualOutbound}，与预期 ${sim.outboundGroup} 不一致`;
        } else if (kernelReachable && (sim.layer === 'GLOBAL' || sim.outboundGroup === '🚀 海外代理')) {
          const groupName = sim.layer === 'GLOBAL' ? GLOBAL_PROXY_GROUP : '🚀 海外代理';
          const resolved = resolveProxyChain(groupName, proxiesObj, 8);
          proxyChain = resolved.names;
          actualOutbound = resolved.names[1] || resolved.leaf || null;
          if (sim.layer === 'GLOBAL') {
            const ok = proxiesObj?.[GLOBAL_PROXY_GROUP]?.now === rulesCfg.global_proxy;
            status = ok ? 'pass' : 'mismatch';
            reason = ok ? `全局出口策略组已核验锁定为 ${rulesCfg.global_proxy}` : `配置全局出口为 ${rulesCfg.global_proxy}，内核实际选中 ${proxiesObj?.[GLOBAL_PROXY_GROUP]?.now || '(未知)'}`;
          } else {
            status = 'pass';
            reason = `策略组当前解析链: ${resolved.names.join(' → ')}`;
          }
        }
        return {
          target: item.target,
          label: item.label,
          expectedOutbound: sim.outboundGroup,
          actualOutbound,
          matchedRule,
          proxyChain,
          status,
          reason,
        };
      });
      return sendJson(res, 200, {
        ok: checks.every((c) => c.status !== 'mismatch'),
        kernelReachable,
        routing_mode: rulesCfg.routing_mode || 'rule',
        updatedAt: new Date().toISOString(),
        checks,
        ...(liveTrace ? { liveTrace } : {}),
      });
    },
    'GET /api/monitor/status': async (_req, res) => {
      return sendJson(res, 200, monitorEngine.getStatus());
    },
    'GET /api/monitor/nodes': async (_req, res, u) => {
      const winParam = u.searchParams.get('window') || '24h';
      const windowMs = winParam === '1h' ? 3600 * 1000 : (winParam === '6h' ? 6 * 3600 * 1000 : (winParam === '7d' ? 7 * 86400 * 1000 : 24 * 3600 * 1000));
      const byNode = monitorEngine.getLatestSummaryByNode(windowMs);
      const rulesCfg = loadRulesFile(rulesFile);
      const provInfo = readLocalProvidersInfo(rulesCfg, genOpts, rt);
      const activeNames = new Set(provInfo.names || []);
      for (const ch of rulesCfg.chained_listeners || []) {
        if (ch?.enabled !== false && ch?.proxy_name) activeNames.add(String(ch.proxy_name));
      }
      if (rulesCfg.homeport?.enabled) activeNames.add(HOMEPORT_PROXY_NAME);
      const visibleNodes = Object.values(byNode).filter((n) => {
        const name = String(n?.nodeName || '').trim();
        if (!name) return false;
        if (['PASS-RULE', 'REJECT', 'DIRECT', 'COMPATIBLE', 'PASS', 'GLOBAL'].includes(name.toUpperCase())) return false;
        if (activeNames.size > 0 && !activeNames.has(name)) return false;
        return true;
      });
      return sendJson(res, 200, {
        ok: true,
        window: winParam,
        windowMs,
        recentWindowSec: 300,
        nodes: visibleNodes,
        byNode: Object.fromEntries(visibleNodes.map((n) => [n.nodeName, n])),
      });
    },
    'GET /api/monitor/events': async (_req, res, u) => {
      const win = u.searchParams.get('window') || '24h';
      const kind = u.searchParams.get('kind') || null;
      const nodeName = u.searchParams.get('nodeName') || null;
      const targetId = u.searchParams.get('targetId') || null;
      const limit = Number(u.searchParams.get('limit')) || 100;
      const offsetNum = Number(u.searchParams.get('offset')) || 0;
      return sendJson(res, 200, monitorEngine.getEvents({ window: win, kind, nodeName, targetId, limit, offset: offsetNum }));
    },
    'GET /api/monitor/config': async (_req, res) => {
      return sendJson(res, 200, { ok: true, config: monitorEngine.getConfig() });
    },
    'PUT /api/monitor/config': async (req, res) => {
      const body = await readBody(req);
      const patch = body.config && typeof body.config === 'object' ? body.config : body;
      const updated = monitorEngine.updateConfig(patch);
      return sendJson(res, 200, { ok: true, config: updated, reloadedKernel: false });
    },
    'POST /api/monitor/probe': async (req, res) => {
      const body = await readBody(req);
      if (body.allNodes) {
        const result = await monitorEngine.probeAllNodes({
          url: body.url || undefined,
          timeoutMs: body.timeoutMs ? Number(body.timeoutMs) : undefined,
          nodeNames: Array.isArray(body.nodeNames) ? body.nodeNames : undefined,
          triggerSource: 'manual',
        });
        return sendJson(res, 200, result);
      }
      if (body.nodeName && !body.targetId) {
        const hasTargetForNode = (monitorEngine.getConfig().targets || []).some((t) => t.nodeName === body.nodeName);
        if (!hasTargetForNode) {
          const result = await monitorEngine.probeNodeViaKernel({
            nodeName: String(body.nodeName),
            url: body.url || undefined,
            timeoutMs: body.timeoutMs ? Number(body.timeoutMs) : undefined,
            triggerSource: 'manual',
          });
          return sendJson(res, 200, { ok: true, ...result });
        }
      }
      const layer = ['all', 'tcp', 'http'].includes(body.layer) ? body.layer : 'all';
      const result = await monitorEngine.triggerProbe({
        targetId: body.targetId || null,
        nodeName: body.nodeName || null,
        layer,
        includeWarm: body.includeWarm !== false,
        triggerSource: 'manual',
      });
      return sendJson(res, 200, result);
    },
    'GET /api/monitor/stats': async (_req, res, u) => {
      const targetId = u.searchParams.get('targetId') || null;
      const nodeName = u.searchParams.get('nodeName') || null;
      const win = u.searchParams.get('window') || '24h';
      const layer = u.searchParams.get('layer') || 'all';
      const connMode = u.searchParams.get('connMode') || 'all';
      return sendJson(res, 200, monitorEngine.getStats({ targetId, nodeName, window: win, layer, connMode }));
    },
    'GET /api/monitor/samples': async (_req, res, u) => {
      const targetId = u.searchParams.get('targetId') || null;
      const nodeName = u.searchParams.get('nodeName') || null;
      const win = u.searchParams.get('window') || '24h';
      const layer = u.searchParams.get('layer') || 'all';
      const status = u.searchParams.get('status') || 'all';
      const limit = Number(u.searchParams.get('limit')) || 50;
      const offsetNum = Number(u.searchParams.get('offset')) || 0;
      return sendJson(res, 200, monitorEngine.getSamples({ targetId, nodeName, window: win, layer, status, limit, offset: offsetNum }));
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
        try {
          monitorEngine.recordEvent({
            kind: 'node_switch',
            severity: 'info',
            nodeName: String(body.name || ''),
            title: `策略组 ${group} 切换为 ${body.name}`,
            detail: { group, name: body.name },
          });
        } catch {}
        return sendJson(res, 200, { ok: true, group, name: body.name });
      }
      if (req.method === 'DELETE' && u.pathname.startsWith('/api/connections/')) {
        const connId = decodeURIComponent(u.pathname.slice('/api/connections/'.length));
        if (!connId) return sendJson(res, 400, { ok: false, error: 'connection id 不能为空' });
        await fetchKernel(ctlAddr, secret, `/connections/${encodeURIComponent(connId)}`, 'DELETE', null, 5000);
        return sendJson(res, 200, { ok: true, id: connId });
      }
      if (req.method === 'DELETE' && u.pathname === '/api/connections') {
        await fetchKernel(ctlAddr, secret, '/connections', 'DELETE', null, 5000);
        return sendJson(res, 200, { ok: true, cleared: true });
      }
      if (req.method === 'GET' && !u.pathname.startsWith('/api/')) {
        const wantLegacy = u.searchParams.get('ui') === 'legacy' || process.env.HINET_UI_MODE === 'legacy';
        const hasNextUi = fs.existsSync(path.join(HUB_UI_NEXT_DIR, 'index.html'));
        const useNext = !wantLegacy && hasNextUi;
        const uiRoot = useNext ? HUB_UI_NEXT_DIR : HUB_UI_LEGACY_DIR;
        const rel = u.pathname === '/' ? 'index.html' : u.pathname.replace(/^\/+/, '');
        let filePath = path.resolve(uiRoot, rel);
        const insideRoot = filePath === uiRoot || filePath.startsWith(`${uiRoot}${path.sep}`);
        if (!insideRoot) {
          res.writeHead(404); return res.end('Not Found');
        }
        if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
          // 现代 UI 支持无扩展名 SPA 路由回退到 index.html
          if (useNext && !path.extname(rel)) {
            filePath = path.join(uiRoot, 'index.html');
          } else {
            res.writeHead(404); return res.end('Not Found');
          }
        }
        const ext = path.extname(filePath).toLowerCase();
        const isImmutableAsset = useNext && rel.startsWith('assets/');
        res.writeHead(200, {
          'Content-Type': MIME[ext] || 'application/octet-stream',
          'Cache-Control': isImmutableAsset ? 'public, max-age=31536000, immutable' : 'no-store',
        });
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
  // 启动预热首屏热数据（网卡探测 / 内核 overview / doctor 体检），避免首个面板请求等待冷探测。
  const warmupTimer = setTimeout(() => {
    probeWindowsUpAdaptersAsync().catch(() => {});
    overviewCache.get(false).catch(() => {});
    doctorCache.get(false).catch(() => {});
  }, 50);
  warmupTimer.unref?.();
  return {
    server,
    port: addr.port,
    close: async () => {
      clearTimeout(warmupTimer);
      monitorEngine.stop();
      await new Promise((r) => server.close(() => r()));
    },
  };
}

export function parseHubCliArgs(argv = process.argv.slice(2)) {
  const out = { sandbox: false, sandboxDir: null, dataDir: null, platform: null, port: 19091, ctlAddr: '127.0.0.1:19090', rulesFile: null, portOffset: 0, forceDisableTun: false, secret: '' };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--sandbox') out.sandbox = true;
    else if (a === '--sandbox-dir' && i + 1 < argv.length) { out.sandbox = true; out.sandboxDir = path.resolve(argv[++i]); }
    else if (a === '--data-dir' && i + 1 < argv.length) out.dataDir = path.resolve(argv[++i]);
    else if (a === '--platform' && i + 1 < argv.length) out.platform = String(argv[++i]).trim().toLowerCase();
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
    ...(cli.platform ? ['--platform', cli.platform] : []),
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
