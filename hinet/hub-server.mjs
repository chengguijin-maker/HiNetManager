#!/usr/bin/env node
/**
 * HiNetManager v2.0 全局中心 Web 控制台服务端 (127.0.0.1:19091, GPL-3.0)
 *
 * 零外部 npm 依赖，仅监听本机回环；写操作强制校验 Host/Origin，
 * 所有配置变更必经两级离线 Dry-Run + 快照 + 5 秒死人开关；API 绝不泄露明文订阅 URL。
 */

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import {
  getDefaultPaths,
  loadNetworkFacts,
  loadRulesFile,
  parseGenArgs,
  simulateTraffic
} from './gen-config.mjs';
import {
  cmdDoctor,
  cmdStatus,
  cmdUpdateRules,
  getRuntimePaths,
  listSnapshots,
  resolveBinaryPath,
  restoreSnapshotFiles,
  runDryRun,
  safeApplyAndReload
} from './hinet-ctl.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const UI_ROOT = path.join(__dirname, 'hub-ui');

const MIME_MAP = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function isLocalOriginOrHost(req) {
  const host = String(req.headers.host || '').split(':')[0].toLowerCase();
  if (host && host !== '127.0.0.1' && host !== 'localhost') return false;
  const origin = req.headers.origin;
  if (origin) {
    try {
      const u = new URL(origin);
      const h = u.hostname.toLowerCase();
      if (h !== '127.0.0.1' && h !== 'localhost') return false;
    } catch {
      return false;
    }
  }
  return true;
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('请求体过大'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('无效 JSON 请求体'));
      }
    });
    req.on('error', reject);
  });
}

function sanitizeRulesForApi(rulesCfg) {
  return {
    ...rulesCfg,
    subscriptions: (rulesCfg.subscriptions || []).map((s) => ({
      id: s.id,
      name: s.name,
      enabled: s.enabled,
      cred_id: s.cred_id || '',
      field: s.field || 'secret',
      hasUrl: Boolean(s.url),
      interval: s.interval || 3600,
      prefix: s.prefix || ''
    }))
  };
}

function sanitizeProvidersForApi(rawProviders) {
  if (!rawProviders || typeof rawProviders !== 'object') return {};
  const out = {};
  for (const [k, v] of Object.entries(rawProviders)) {
    if (!v || typeof v !== 'object') continue;
    const copy = { ...v };
    delete copy.url;
    out[k] = copy;
  }
  return out;
}

async function fetchKernelJson(ctlAddr, secret, pathname) {
  try {
    const res = await fetch(`http://${ctlAddr}${pathname}`, {
      headers: secret ? { Authorization: `Bearer ${secret}` } : {},
      signal: AbortSignal.timeout(2000)
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

function mergeEditableRules(existingRaw, patch) {
  const next = structuredClone(existingRaw || {});
  const allowedTop = [
    'takeover_mode',
    'profile_mode',
    'block_quic_on_proxy',
    'allow_lan',
    'share_links',
    'bypass_processes',
    'office_processes',
    'office_domains',
    'feishu_domains',
    'custom',
    'app_listeners',
    'dns',
    'sniffer',
    'tun'
  ];
  for (const key of allowedTop) {
    if (patch[key] !== undefined) next[key] = patch[key];
  }
  if (Array.isArray(patch.subscriptions)) {
    const oldById = new Map((Array.isArray(existingRaw?.subscriptions) ? existingRaw.subscriptions : []).map((s) => [s.id, s]));
    next.subscriptions = patch.subscriptions.map((s) => {
      const prev = oldById.get(s.id) || {};
      return {
        id: String(s.id || 'sub-1'),
        name: String(s.name || s.id || '订阅'),
        enabled: s.enabled !== false,
        cred_id: s.cred_id !== undefined ? String(s.cred_id) : String(prev.cred_id || ''),
        field: s.field || prev.field || 'secret',
        ...(s.url ? { url: String(s.url) } : (prev.url ? { url: prev.url } : {})),
        interval: Number(s.interval) || 3600,
        ...(s.prefix ? { prefix: String(s.prefix) } : {})
      };
    });
  }
  return next;
}

export function createDoctorCache(loader, ttlMs = 15000) {
  let cachedValue = null;
  let cachedAt = 0;
  let inFlight = null;

  async function get(fresh = false) {
    const now = Date.now();
    if (!fresh && cachedValue !== null && (now - cachedAt) < ttlMs) {
      return cachedValue;
    }
    if (!fresh && inFlight) {
      return inFlight;
    }
    const p = Promise.resolve()
      .then(() => loader())
      .then((val) => {
        cachedValue = val;
        cachedAt = Date.now();
        return val;
      })
      .finally(() => {
        if (inFlight === p) inFlight = null;
      });
    inFlight = p;
    return p;
  }

  function invalidate() {
    cachedValue = null;
    cachedAt = 0;
  }

  return { get, invalidate };
}

export async function startHubServer({
  port = 19091,
  ctlAddr = '127.0.0.1:19090',
  secret = '',
  rulesFile = getDefaultPaths().rulesFile,
  sandboxDir = null,
  rt: explicitRt = null,
  skipSysProxy = false,
  forceDisableTun = false,
  portOffset = 0
} = {}) {
  const rt = explicitRt || getRuntimePaths(sandboxDir);
  const effectivePortOffset = Number(portOffset) || (rt.isSandbox ? 10000 : 0);
  const effectiveForceDisableTun = Boolean(forceDisableTun || rt.isSandbox);
  const effectiveSkipSysProxy = Boolean(skipSysProxy || rt.isSandbox);

  function buildHubGenOpts(targetRules) {
    const argv = ['--rules', targetRules];
    if (effectivePortOffset) {
      argv.push('--port-offset', String(effectivePortOffset));
    } else {
      argv.push('--port-ctl', ctlAddr);
    }
    if (effectiveForceDisableTun) argv.push('--force-disable-tun');
    if (secret) argv.push('--secret', secret);
    const opts = parseGenArgs(argv);
    if (rt.isSandbox) opts.providersDir = rt.providersDir;
    return opts;
  }

  const doctorCache = createDoctorCache(
    () => cmdDoctor(null, ['--rules', rulesFile], rt, { portOffset: effectivePortOffset, skipSysProxy: effectiveSkipSysProxy }),
    15000
  );

  const server = http.createServer(async (req, res) => {
    try {
      const u = new URL(req.url || '/', `http://127.0.0.1:${port}`);
      const pathname = u.pathname;

      if (['POST', 'PUT', 'DELETE'].includes(req.method || '') && !isLocalOriginOrHost(req)) {
        return sendJson(res, 403, { ok: false, error: '仅允许本机回环 (127.0.0.1/localhost) 发起写请求' });
      }

      if (pathname === '/api/overview' && req.method === 'GET') {
        const fresh = u.searchParams.get('fresh') === '1';
        const [status, doctor, kernelConfigs, kernelProxies, rawProviders, rawRuleProviders] = await Promise.all([
          cmdStatus([], ctlAddr, rt, port),
          doctorCache.get(fresh),
          fetchKernelJson(ctlAddr, secret, '/configs'),
          fetchKernelJson(ctlAddr, secret, '/proxies'),
          fetchKernelJson(ctlAddr, secret, '/providers/proxies'),
          fetchKernelJson(ctlAddr, secret, '/providers/rules')
        ]);
        const rulesCfg = loadRulesFile(rulesFile);
        return sendJson(res, 200, {
          ok: true,
          sandbox: rt.isSandbox,
          portOffset: effectivePortOffset,
          status,
          doctor,
          takeover_mode: rulesCfg.takeover_mode,
          profile_mode: rulesCfg.profile_mode,
          allow_lan: rulesCfg.allow_lan,
          block_quic_on_proxy: rulesCfg.block_quic_on_proxy,
          kernel: {
            configs: kernelConfigs,
            overseasNow: kernelProxies?.proxies?.['🚀 海外代理']?.now || null,
            officeNow: kernelProxies?.proxies?.['🏢 办公出口']?.now || null,
            proxyProviders: sanitizeProvidersForApi(rawProviders?.providers),
            ruleProviders: rawRuleProviders?.providers || {}
          }
        });
      }

      if (pathname === '/api/config' && req.method === 'GET') {
        const rulesCfg = loadRulesFile(rulesFile);
        return sendJson(res, 200, { ok: true, config: sanitizeRulesForApi(rulesCfg) });
      }

      if (pathname === '/api/config/dry-run' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const existingRaw = YAML.parse(fs.readFileSync(rulesFile, 'utf8')) || {};
        const merged = mergeEditableRules(existingRaw, body.config || body);
        const tmpRules = path.join(rt.tmpDir, `hub-dryrun-rules-${process.pid}.yaml`);
        fs.mkdirSync(rt.tmpDir, { recursive: true });
        fs.writeFileSync(tmpRules, YAML.stringify(merged, { lineWidth: 0 }), 'utf8');
        try {
          const genOpts = buildHubGenOpts(tmpRules);
          const binPath = resolveBinaryPath(null);
          const dryRes = await runDryRun(genOpts, binPath, rt, { sandbox: true });
          return sendJson(res, 200, {
            ok: true,
            stage1: dryRes.stage1,
            stage2: dryRes.stage2,
            sandboxApi: dryRes.sandboxApi,
            summary: dryRes.summary
          });
        } finally {
          if (fs.existsSync(tmpRules)) fs.rmSync(tmpRules, { force: true });
        }
      }

      if (pathname === '/api/config/apply' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const existingText = fs.readFileSync(rulesFile, 'utf8');
        const existingRaw = YAML.parse(existingText) || {};
        const merged = mergeEditableRules(existingRaw, body.config || body);
        fs.writeFileSync(rulesFile, YAML.stringify(merged, { lineWidth: 0 }), 'utf8');
        try {
          const genOpts = buildHubGenOpts(rulesFile);
          const applied = await safeApplyAndReload(genOpts, null, 'hub-apply', {
            beforeRulesText: existingText,
            rt,
            skipSysProxy: effectiveSkipSysProxy,
            forceDisableTun: effectiveForceDisableTun,
            portOffset: effectivePortOffset
          });
          doctorCache.invalidate();
          return sendJson(res, 200, applied);
        } catch (err) {
          fs.writeFileSync(rulesFile, existingText, 'utf8');
          throw err;
        }
      }

      if (pathname === '/api/mode' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const existingText = fs.readFileSync(rulesFile, 'utf8');
        const existingRaw = YAML.parse(existingText) || {};
        const merged = mergeEditableRules(existingRaw, body);
        fs.writeFileSync(rulesFile, YAML.stringify(merged, { lineWidth: 0 }), 'utf8');
        try {
          const genOpts = buildHubGenOpts(rulesFile);
          const applied = await safeApplyAndReload(genOpts, null, 'hub-mode', {
            beforeRulesText: existingText,
            rt,
            skipSysProxy: effectiveSkipSysProxy,
            forceDisableTun: effectiveForceDisableTun,
            portOffset: effectivePortOffset
          });
          doctorCache.invalidate();
          return sendJson(res, 200, applied);
        } catch (err) {
          fs.writeFileSync(rulesFile, existingText, 'utf8');
          throw err;
        }
      }

      if (pathname === '/api/providers/refresh' && req.method === 'POST') {
        const body = await readJsonBody(req);
        if (body.type === 'rules') {
          const out = await cmdUpdateRules(null, ['--rules', rulesFile]);
          doctorCache.invalidate();
          return sendJson(res, out.ok ? 200 : 500, out);
        }
        const id = String(body.id || 'sub-main');
        const r = await fetch(`http://${ctlAddr}/providers/proxies/${encodeURIComponent(id)}`, {
          method: 'PUT',
          headers: secret ? { Authorization: `Bearer ${secret}` } : {},
          signal: AbortSignal.timeout(15000)
        });
        doctorCache.invalidate();
        return sendJson(res, r.ok ? 200 : r.status, { ok: r.ok, id, status: r.status });
      }

      if (pathname === '/api/simulate' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const rulesCfg = loadRulesFile(rulesFile);
        const genOpts = parseGenArgs(['--rules', rulesFile]);
        const facts = loadNetworkFacts({ ...genOpts, skipAdapterProbe: true });
        const result = simulateTraffic(rulesCfg, facts, body);
        return sendJson(res, 200, { ok: true, query: body, result });
      }

      if (pathname === '/api/snapshots' && req.method === 'GET') {
        return sendJson(res, 200, { ok: true, snapshots: listSnapshots(rt) });
      }

      if (pathname === '/api/snapshots/rollback' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const list = listSnapshots(rt);
        if (list.length === 0) return sendJson(res, 404, { ok: false, error: '暂无可回滚快照' });
        const target = body.id ? list.find((s) => s.id === body.id) : list[0];
        if (!target) return sendJson(res, 404, { ok: false, error: `未找到快照: ${body.id}` });
        const beforeText = fs.existsSync(rulesFile) ? fs.readFileSync(rulesFile, 'utf8') : null;
        restoreSnapshotFiles(rt, target.id, rulesFile);
        const genOpts = buildHubGenOpts(rulesFile);
        const resReload = await safeApplyAndReload(genOpts, null, `hub-rollback:${target.id}`, {
          beforeRulesText: beforeText,
          rt,
          skipSysProxy: effectiveSkipSysProxy,
          forceDisableTun: effectiveForceDisableTun,
          portOffset: effectivePortOffset
        });
        doctorCache.invalidate();
        return sendJson(res, 200, resReload);
      }

      // 静态资源托管 (hinet/hub-ui/)
      if (req.method === 'GET') {
        const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const safePath = path.normalize(path.join(UI_ROOT, rel));
        if (!safePath.startsWith(UI_ROOT) || !fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
          return sendJson(res, 404, { ok: false, error: 'Not Found' });
        }
        const ext = path.extname(safePath).toLowerCase();
        res.writeHead(200, {
          'Content-Type': MIME_MAP[ext] || 'application/octet-stream',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff'
        });
        fs.createReadStream(safePath).pipe(res);
        return;
      }

      sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
    } catch (err) {
      sendJson(res, 500, { ok: false, error: err?.message || String(err) });
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });

  console.error(`[hub] HiNet 全局中心 Web 控制台已监听 http://127.0.0.1:${port}/`);
  return {
    port,
    server,
    close: () => new Promise((resolve) => server.close(() => resolve()))
  };
}

function parseHubCliArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--sandbox' && i + 1 < argv.length) opts.sandboxDir = argv[++i];
    else if (a === '--port' && i + 1 < argv.length) opts.port = Number(argv[++i]);
    else if (a === '--ctl' && i + 1 < argv.length) opts.ctlAddr = argv[++i];
    else if (a === '--rules' && i + 1 < argv.length) opts.rulesFile = argv[++i];
    else if (a === '--secret' && i + 1 < argv.length) opts.secret = argv[++i];
    else if (a === '--port-offset' && i + 1 < argv.length) opts.portOffset = Number(argv[++i]);
    else if (a === '--force-disable-tun') opts.forceDisableTun = true;
    else if (a === '--skip-sysproxy') opts.skipSysProxy = true;
  }
  return opts;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const cliOpts = parseHubCliArgs(process.argv.slice(2));
  startHubServer(cliOpts).catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
