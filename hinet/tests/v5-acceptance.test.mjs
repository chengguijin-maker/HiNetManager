import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import {
  generateConfig,
  loadRulesFile,
  parseGenArgs,
  simulateTraffic,
} from '../core/config.mjs';
import {
  cmdDoctor,
  cmdUpdateRules,
  getRuntimePaths,
  runDryRun,
} from '../core/lifecycle.mjs';
import { mergeEditableRules, startHubServer } from '../hub-server.mjs';
import { HINET_SCHEMA } from '../schema.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const HINET_DIR = path.join(REPO_ROOT, 'hinet');
const HINET_CTL = path.join(HINET_DIR, 'hinet-ctl.mjs');
const HUB_SERVER_PATH = path.join(HINET_DIR, 'hub-server.mjs');
const HUB_UI_LEGACY_INDEX = path.join(HINET_DIR, 'hub-ui', 'index.html');
const HUB_UI_NEXT_INDEX = path.join(HINET_DIR, 'hub-ui-next', 'dist', 'index.html');

const DEFAULT_FACTS = {
  officeIf: '办公',
  publicIf: 'NET',
  officeDns: ['172.16.41.200'],
  degradedSingleNic: false,
};

function makeTmpDir(prefix = 'hinet-v5-acc-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeYamlFile(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, YAML.stringify(obj, { lineWidth: 0 }), 'utf8');
  return filePath;
}

function createBaseRulesDoc(overrides = {}) {
  return {
    takeover_mode: 'port_only',
    profile_mode: 'company_direct',
    allow_lan: false,
    block_quic_on_proxy: false,
    subscriptions: [],
    share_links: [],
    dns: {
      enhanced_mode: 'redir-host',
      respect_rules: true,
      listen: '127.0.0.1:15353',
      public_nameservers: ['223.5.5.5', '119.29.29.29'],
      proxy_nameservers: ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'],
    },
    sniffer: {
      enable: true,
      force_dns_mapping: true,
      parse_pure_ip: true,
      skip_domains: ['Mijia Cloud', '+.hisense.com'],
    },
    tun: {
      stack: 'mixed',
      mtu: 1400,
      disable_icmp_forwarding: true,
    },
    office_domains: ['hisense.com', 'hisense.ad'],
    feishu_domains: ['feishu.cn', 'larkoffice.com'],
    custom: {
      direct: ['52oranges.com'],
      proxy: [],
      office: [],
    },
    app_listeners: [
      {
        name: 'office-feishu-10820',
        port: 10820,
        protocol: 'mixed',
        target: '🏢 办公内网',
        lock_target: true,
        remark: '飞书专道',
      },
    ],
    ...overrides,
  };
}

function seedDummyProvider(dir, name = 'sub-main.yaml') {
  fs.mkdirSync(dir, { recursive: true });
  const p = path.join(dir, name);
  fs.writeFileSync(
    p,
    YAML.stringify({
      proxies: [
        { name: 'HK-01', type: 'socks5', server: '198.51.100.10', port: 1080 },
        { name: 'JP-01', type: 'socks5', server: '198.51.100.11', port: 1080 },
      ],
    }),
    'utf8',
  );
  return p;
}

async function startMockKernel(handler) {
  const requests = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyText = Buffer.concat(chunks).toString('utf8');
    const u = new URL(req.url, 'http://127.0.0.1');
    const record = { method: req.method, pathname: u.pathname, search: u.search, bodyText };
    requests.push(record);
    try {
      const handled = await handler(req, res, u, record);
      if (handled !== false) return;
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: err?.message || String(err) }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: `mock 404: ${req.method} ${u.pathname}` }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    server,
    port,
    addr: `127.0.0.1:${port}`,
    requests,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

function createMockConcordBinary(binPath, logPath, { mode = 'warnings' } = {}) {
  fs.mkdirSync(path.dirname(binPath), { recursive: true });
  const script = `#!/usr/bin/env node
import fs from 'node:fs';
import http from 'node:http';

const argv = process.argv.slice(2);
const logPath = ${JSON.stringify(logPath)};
const mode = ${JSON.stringify(mode)};
fs.appendFileSync(logPath, JSON.stringify({ argv, pid: process.pid }) + '\\n', 'utf8');

if (argv.includes('-t')) {
  // 严格对齐实测官方 concord v0.1.1+3：-t 仅接受 -c <file> [--android] [--document]，传 -d/-f 必须报错退出 1
  if (argv.includes('-d') || argv.includes('--directory') || argv.includes('-f') || !argv.includes('-c')) {
    process.stderr.write('[ERROR] an argument -t does not take (-d/-f rejected; use -t -c <file>)\\n');
    process.exit(1);
  }
  if (mode === 'error') {
    process.stdout.write(JSON.stringify({ error: 'invalid rule syntax at line 42' }) + '\\n');
    process.exit(1);
  }
  process.stdout.write(JSON.stringify({
    warnings: [
      { level: 'info', code: 'not_applied', path: 'tun.gso', message: 'offload is used whenever the device supports it' },
      { level: 'warning', message: 'isolated bad proxy node-x' },
    ],
  }) + '\\n');
  process.exit(0);
}

if (argv[0] !== 'run') {
  process.stderr.write('concord requires "run" subcommand for daemon mode, got: ' + JSON.stringify(argv) + '\\n');
  process.exit(2);
}

const fIdx = argv.findIndex((a) => a === '-f' || a === '-c' || a === '--config');
const cfgPath = fIdx >= 0 ? argv[fIdx + 1] : '';
const cfgText = cfgPath && fs.existsSync(cfgPath) ? fs.readFileSync(cfgPath, 'utf8') : '';
const m = cfgText.match(/external-controller:\\s*['"]?([^'"\\r\\n]+)['"]?/);
const ctl = m ? m[1].trim() : '127.0.0.1:29090';
const idx = ctl.lastIndexOf(':');
const host = ctl.slice(0, idx);
const port = Number(ctl.slice(idx + 1));

const server = http.createServer((req, res) => {
  const url = (req.url || '/').split('?')[0];
  res.writeHead(200, { 'Content-Type': 'application/json' });
  if (url === '/version') return res.end(JSON.stringify({ version: 'concord-0.1.1-mock', meta: true }));
  if (url === '/proxies') return res.end(JSON.stringify({ proxies: { '🚀 海外代理': { type: 'Selector', now: '🌐 互联网直连', all: ['🌐 互联网直连'] } } }));
  if (url === '/providers/proxies') return res.end(JSON.stringify({ providers: {} }));
  if (url === '/providers/rules') return res.end(JSON.stringify({ providers: {} }));
  return res.end(JSON.stringify({ ok: true }));
});
server.listen(port, host);
process.on('SIGTERM', () => server.close(() => process.exit(0)));
process.on('SIGINT', () => server.close(() => process.exit(0)));
`;
  fs.writeFileSync(binPath, script, { encoding: 'utf8', mode: 0o755 });
  fs.chmodSync(binPath, 0o755);
  return binPath;
}

// ============================================================================
// 模块 1：配置字段向后兼容扩展（AC-1）
// ============================================================================

test('AC-1.1: loadRulesFile backward-compat fills default engine=mihomo and complete homeport schema', () => {
  const tmpDir = makeTmpDir();
  try {
    const rulesPath = writeYamlFile(path.join(tmpDir, 'legacy-rules.yaml'), createBaseRulesDoc());
    const cfg = loadRulesFile(rulesPath);

    assert.equal(cfg.engine, 'mihomo');
    assert.ok(cfg.homeport && typeof cfg.homeport === 'object', 'homeport default object must exist');
    assert.equal(cfg.homeport.enabled, false);
    assert.equal(cfg.homeport.protocol, 'socks5');
    assert.equal(cfg.homeport.server, '');
    assert.equal(cfg.homeport.port, 0);
    assert.equal(cfg.homeport.cred_id, '');
    assert.equal(cfg.homeport.username, '');
    assert.equal(cfg.homeport.password, '');
    assert.equal(cfg.homeport.dialer_proxy, '🪜 住宅前置跳板');
    assert.deepEqual(cfg.homeport.groups, ['claude', 'risk', 'captcha', 'pay', 'google', 'ipcheck']);
    assert.deepEqual(cfg.homeport.custom_domains, []);
    assert.equal(cfg.homeport.local_port, null);
    assert.equal(cfg.homeport.block_anthropic_ipv6, true);
    assert.equal(cfg.homeport.force_doh, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-1.2: loadRulesFile parses explicit engine=concord/homeport and rejects invalid engine or protocol', () => {
  const tmpDir = makeTmpDir();
  try {
    const validPath = writeYamlFile(
      path.join(tmpDir, 'concord-homeport.yaml'),
      createBaseRulesDoc({
        engine: 'concord',
        homeport: {
          enabled: true,
          protocol: 'http',
          server: 'res.example.com',
          port: 18080,
          username: 'alice',
          password: 'secret-value',
          dialer_proxy: '🪜 住宅前置跳板',
          groups: ['claude', 'google'],
          custom_domains: ['bank.example.com'],
          local_port: 10830,
          block_anthropic_ipv6: false,
          force_doh: true,
        },
      }),
    );
    const cfg = loadRulesFile(validPath);
    assert.equal(cfg.engine, 'concord');
    assert.equal(cfg.homeport.enabled, true);
    assert.equal(cfg.homeport.protocol, 'http');
    assert.equal(cfg.homeport.server, 'res.example.com');
    assert.equal(cfg.homeport.port, 18080);
    assert.equal(cfg.homeport.local_port, 10830);
    assert.equal(cfg.homeport.block_anthropic_ipv6, false);
    assert.deepEqual(cfg.homeport.groups, ['claude', 'google']);
    assert.deepEqual(cfg.homeport.custom_domains, ['bank.example.com']);

    const badEnginePath = writeYamlFile(
      path.join(tmpDir, 'bad-engine.yaml'),
      createBaseRulesDoc({ engine: 'sing-box-invalid' }),
    );
    assert.throws(() => loadRulesFile(badEnginePath), /engine/i);

    const badProtoPath = writeYamlFile(
      path.join(tmpDir, 'bad-proto.yaml'),
      createBaseRulesDoc({
        homeport: { enabled: true, protocol: 'ftp', server: 'res.example.com', port: 1080 },
      }),
    );
    assert.throws(() => loadRulesFile(badProtoPath), /protocol|socks5|http/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 模块 2：8 项现网 Bug & CLI 契约回归（AC-2）
// ============================================================================

test('AC-2.1: GET /api/overview returns real non-zero runtimeDnsSummary.policyCount matching runtime config', async () => {
  const tmpDir = makeTmpDir();
  const rt = getRuntimePaths(tmpDir);
  const rulesFile = writeYamlFile(rt.rulesFile, createBaseRulesDoc());
  const opts = parseGenArgs([
    '--platform', 'windows',
    '--rules', rulesFile,
    '--providers-dir', rt.providersDir,
    '--rules-dir', path.join(tmpDir, 'rules'),
    '--ui-dir', path.join(tmpDir, 'ui'),
    '--no-sub',
    '--skip-adapter-probe',
  ]);
  const { cfg } = await generateConfig({ ...opts, facts: DEFAULT_FACTS, out: rt.configFile });
  const expectedPolicyCount = Object.keys(cfg.dns['nameserver-policy'] || {}).length;
  assert.ok(expectedPolicyCount > 0, 'generated config should have non-empty nameserver-policy');

  const mockKernel = await startMockKernel((_req, res, u) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (u.pathname === '/version') return res.end(JSON.stringify({ version: 'mock-1.0', meta: true }));
    if (u.pathname === '/proxies') return res.end(JSON.stringify({ proxies: {} }));
    if (u.pathname === '/providers/proxies') return res.end(JSON.stringify({ providers: {} }));
    if (u.pathname === '/providers/rules') return res.end(JSON.stringify({ providers: {} }));
    return false;
  });
  const hub = await startHubServer({ port: 0, rt, genOpts: opts, rulesFile, ctlAddr: mockKernel.addr });
  try {
    const r = await fetch(`http://127.0.0.1:${hub.port}/api/overview`);
    assert.equal(r.status, 200);
    const data = await r.json();
    assert.equal(data.ok, true);
    assert.ok(data.runtimeDnsSummary, 'runtimeDnsSummary must be present');
    assert.equal(data.runtimeDnsSummary.policyCount, expectedPolicyCount);
    assert.ok(data.runtimeDnsSummary.policyCount > 0);
  } finally {
    await hub.close();
    await mockKernel.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-2.2: POST /api/providers/refresh routes type=rules to PUT /providers/rules/:name and never /providers/proxies', async () => {
  const tmpDir = makeTmpDir();
  const rt = getRuntimePaths(tmpDir);
  const rulesFile = writeYamlFile(rt.rulesFile, createBaseRulesDoc());
  const mockKernel = await startMockKernel((req, res, u) => {
    if (req.method === 'GET' && u.pathname === '/providers/rules') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ providers: { gfw: { name: 'gfw' }, 'cn-domain': { name: 'cn-domain' } } }));
    }
    if (req.method === 'GET' && u.pathname === '/providers/proxies') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ providers: { default: {}, 'sub-main': { name: 'sub-main' } } }));
    }
    if (req.method === 'PUT' && (u.pathname.startsWith('/providers/rules/') || u.pathname.startsWith('/providers/proxies/'))) {
      res.writeHead(204);
      return res.end();
    }
    return false;
  });
  const hub = await startHubServer({ port: 0, rt, rulesFile, ctlAddr: mockKernel.addr });
  try {
    // 1) type: 'rules' (all rule providers)
    const r1 = await fetch(`http://127.0.0.1:${hub.port}/api/providers/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'rules' }),
    });
    assert.equal(r1.status, 200);
    const d1 = await r1.json();
    assert.equal(d1.ok, true);
    const rulePuts = mockKernel.requests.filter((x) => x.method === 'PUT' && x.pathname.startsWith('/providers/rules/'));
    const proxyPutsAfterRules = mockKernel.requests.filter((x) => x.method === 'PUT' && x.pathname.startsWith('/providers/proxies/'));
    assert.ok(rulePuts.some((x) => x.pathname === '/providers/rules/gfw'), 'must PUT /providers/rules/gfw');
    assert.ok(rulePuts.some((x) => x.pathname === '/providers/rules/cn-domain'), 'must PUT /providers/rules/cn-domain');
    assert.equal(proxyPutsAfterRules.length, 0, 'type=rules must NEVER call PUT /providers/proxies/:name');

    // 2) type: 'rules' with explicit id
    mockKernel.requests.length = 0;
    const r2 = await fetch(`http://127.0.0.1:${hub.port}/api/providers/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'rules', id: 'gfw' }),
    });
    assert.equal(r2.status, 200);
    assert.deepEqual(
      mockKernel.requests.filter((x) => x.method === 'PUT').map((x) => x.pathname),
      ['/providers/rules/gfw'],
    );

    // 3) type: 'proxies' still refreshes proxy providers
    mockKernel.requests.length = 0;
    const r3 = await fetch(`http://127.0.0.1:${hub.port}/api/providers/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'proxies' }),
    });
    assert.equal(r3.status, 200);
    assert.deepEqual(
      mockKernel.requests.filter((x) => x.method === 'PUT').map((x) => x.pathname),
      ['/providers/proxies/sub-main'],
    );
  } finally {
    await hub.close();
    await mockKernel.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-2.3: POST /api/verify returns integer durationMs >= 0 and failures detail array', async () => {
  const tmpDir = makeTmpDir();
  const rt = getRuntimePaths(tmpDir);
  const rulesFile = writeYamlFile(rt.rulesFile, createBaseRulesDoc());
  const hub = await startHubServer({ port: 0, rt, rulesFile, ctlAddr: '127.0.0.1:1' });
  try {
    const r = await fetch(`http://127.0.0.1:${hub.port}/api/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ live: false }),
    });
    assert.equal(r.status, 200);
    const data = await r.json();
    assert.ok(Number.isInteger(data.durationMs) && data.durationMs >= 0, `expected integer durationMs >= 0, got ${data.durationMs}`);
    assert.ok(Array.isArray(data.failures), 'failures must be an array');

    // 破坏规则（将 tvjira.hisense.com 放入 custom.proxy 故意触发离线失败用例），验证 failures 明细非空
    writeYamlFile(
      rulesFile,
      createBaseRulesDoc({
        custom: { direct: [], proxy: ['tvjira.hisense.com'], office: [] },
      }),
    );
    const rFail = await fetch(`http://127.0.0.1:${hub.port}/api/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ live: false }),
    });
    assert.equal(rFail.status, 200);
    const failData = await rFail.json();
    assert.equal(failData.ok, false);
    assert.ok(Number.isInteger(failData.durationMs) && failData.durationMs >= 0);
    assert.ok(Array.isArray(failData.failures) && failData.failures.length > 0, 'failures must contain failing case details');
  } finally {
    await hub.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-2.4: GET /api/connections/summary?limit=10 honors limit/displayedCount and DELETE /api/connections/:id forwards close', async () => {
  const tmpDir = makeTmpDir();
  const rt = getRuntimePaths(tmpDir);
  const rulesFile = writeYamlFile(rt.rulesFile, createBaseRulesDoc());
  const mockConns = Array.from({ length: 25 }, (_, i) => ({
    id: `conn-${i + 1}`,
    metadata: { host: `host-${i + 1}.example.com`, network: 'tcp', process: 'node' },
    rule: 'MATCH',
    rulePayload: '',
    chains: ['🚀 海外代理'],
    upload: 100 * i,
    download: 200 * i,
  }));
  const mockKernel = await startMockKernel((req, res, u) => {
    if (req.method === 'GET' && u.pathname === '/connections') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ uploadTotal: 1234, downloadTotal: 5678, connections: mockConns }));
    }
    if (req.method === 'DELETE' && u.pathname.startsWith('/connections/')) {
      res.writeHead(204);
      return res.end();
    }
    return false;
  });
  const hub = await startHubServer({ port: 0, rt, rulesFile, ctlAddr: mockKernel.addr });
  try {
    const r = await fetch(`http://127.0.0.1:${hub.port}/api/connections/summary?limit=10`);
    assert.equal(r.status, 200);
    const data = await r.json();
    assert.equal(data.ok, true);
    assert.equal(data.activeCount, 25);
    assert.equal(data.displayedCount, 10);
    assert.equal(data.connections.length, 10);
    assert.equal(data.active.length, 10);

    const delRes = await fetch(`http://127.0.0.1:${hub.port}/api/connections/conn-7`, { method: 'DELETE' });
    assert.equal(delRes.status, 200);
    const delData = await delRes.json();
    assert.equal(delData.ok, true);
    assert.ok(
      mockKernel.requests.some((x) => x.method === 'DELETE' && x.pathname === '/connections/conn-7'),
      'Hub must forward DELETE /connections/conn-7 to kernel',
    );
  } finally {
    await hub.close();
    await mockKernel.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-2.5: POST /api/proxies/delay provides >= 30000ms group delay timeout budget (survives 4.8s slow group probe)', async () => {
  const tmpDir = makeTmpDir();
  const rt = getRuntimePaths(tmpDir);
  const rulesFile = writeYamlFile(rt.rulesFile, createBaseRulesDoc());
  const mockKernel = await startMockKernel(async (req, res, u) => {
    if (req.method === 'GET' && u.pathname.startsWith('/group/') && u.pathname.endsWith('/delay')) {
      // 旧实现 timeout(1500) + 3000 = 4500ms 会 AbortError 失败；>= 30000ms 预算下 4800ms 必须稳定通过
      await new Promise((resolve) => setTimeout(resolve, 4800));
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ 'HK-01': 65, 'JP-01': 88 }));
    }
    return false;
  });
  const hub = await startHubServer({ port: 0, rt, rulesFile, ctlAddr: mockKernel.addr });
  try {
    const r = await fetch(`http://127.0.0.1:${hub.port}/api/proxies/delay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ group: '🚀 海外代理', timeout: 1500 }),
    });
    assert.equal(r.status, 200, 'slow group delay response (4.8s) must not abort under >=30000ms budget');
    const data = await r.json();
    assert.equal(data.ok, true);
    assert.equal(data.delays['HK-01'], 65);

    // 静态二次校验：源码中 /api/proxies/delay 预算确实达到 >= 30000ms（防仅改为 5s 凑过）
    const hubSrc = fs.readFileSync(HUB_SERVER_PATH, 'utf8');
    const delayIdx = hubSrc.indexOf("'/api/proxies/delay'");
    assert.ok(delayIdx >= 0, 'hub-server.mjs must define /api/proxies/delay');
    const delayBlock = hubSrc.slice(delayIdx, delayIdx + 1200);
    const nums = [...delayBlock.matchAll(/\b(\d{5,})\b/g)].map((m) => Number(m[1]));
    assert.ok(nums.some((n) => n >= 30000), `expected >= 30000ms timeout budget in /api/proxies/delay, found literals: ${JSON.stringify(nums)}`);
  } finally {
    await hub.close();
    await mockKernel.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-2.6: schema.mjs and config.mjs lock dns.enhanced_mode to redir-host', async () => {
  const hint = HINET_SCHEMA.fieldHints?.['dns.enhanced_mode'];
  assert.ok(hint, 'HINET_SCHEMA.fieldHints["dns.enhanced_mode"] must exist');
  assert.equal(hint.recommended, 'redir-host');
  const hasReadonlyMarker = hint.readonly === true
    || hint.locked === true
    || hint.fixedValue === 'redir-host'
    || /只读|固定|锁定|必选|强制/.test(String(hint.hint || ''));
  assert.ok(hasReadonlyMarker, 'HINET_SCHEMA must explicitly mark dns.enhanced_mode as locked/readonly redir-host');

  const tmpDir = makeTmpDir();
  try {
    const rulesPath = writeYamlFile(
      path.join(tmpDir, 'fakeip-attempt.yaml'),
      createBaseRulesDoc({
        dns: {
          enhanced_mode: 'fake-ip',
          respect_rules: true,
          listen: '127.0.0.1:15353',
          public_nameservers: ['223.5.5.5'],
          proxy_nameservers: ['https://1.1.1.1/dns-query'],
        },
      }),
    );
    const loaded = loadRulesFile(rulesPath);
    assert.equal(loaded.dns.enhanced_mode, 'redir-host', 'loadRulesFile must normalize fake-ip to redir-host');

    const opts = parseGenArgs([
      '--platform', 'windows',
      '--rules', rulesPath,
      '--providers-dir', path.join(tmpDir, 'providers'),
      '--rules-dir', path.join(tmpDir, 'rules'),
      '--no-sub',
      '--skip-adapter-probe',
    ]);
    const { cfg } = await generateConfig({ ...opts, facts: DEFAULT_FACTS });
    assert.equal(cfg.dns['enhanced-mode'], 'redir-host');

    // mergeEditableRules 不允许将 fake-ip 写入
    let merged = null;
    let threw = false;
    try {
      merged = mergeEditableRules(createBaseRulesDoc(), { dns: { enhanced_mode: 'fake-ip' } });
    } catch {
      threw = true;
    }
    assert.ok(threw || merged?.dns?.enhanced_mode === 'redir-host', 'mergeEditableRules must reject or normalize fake-ip to redir-host');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-2.7: hinet-ctl.mjs supports set-mode, set-profile, and simulate --domain ... --json', () => {
  const tmpDir = makeTmpDir();
  try {
    const rulesFile = writeYamlFile(path.join(tmpDir, 'rules.yaml'), createBaseRulesDoc());

    const helpRes = spawnSync(process.execPath, [HINET_CTL, '--help'], { encoding: 'utf8', timeout: 10000 });
    assert.equal(helpRes.status, 0);
    assert.match(helpRes.stdout, /set-mode/);
    assert.match(helpRes.stdout, /set-profile/);
    assert.match(helpRes.stdout, /simulate/);

    const simRes = spawnSync(
      process.execPath,
      [HINET_CTL, 'simulate', '--domain', 'tvjira.hisense.com', '--rules', rulesFile, '--data-dir', tmpDir, '--json'],
      { encoding: 'utf8', timeout: 10000 },
    );
    assert.equal(simRes.status, 0, `simulate failed: ${simRes.stderr}`);
    const simJson = JSON.parse(simRes.stdout);
    const simResult = simJson.result || simJson;
    assert.equal(simResult.outboundGroup, '🏢 办公内网');
    assert.equal(simResult.layer, 'P5');

    // 验证 set-mode / set-profile 已被识别（非法参数返回业务校验错，而非 未知子命令）
    const badModeRes = spawnSync(
      process.execPath,
      [HINET_CTL, 'set-mode', 'not-a-mode', '--rules', rulesFile, '--data-dir', tmpDir],
      { encoding: 'utf8', timeout: 10000 },
    );
    assert.notEqual(badModeRes.status, 0);
    assert.doesNotMatch(badModeRes.stderr + badModeRes.stdout, /未知子命令/);

    const badProfileRes = spawnSync(
      process.execPath,
      [HINET_CTL, 'set-profile', 'not-a-profile', '--rules', rulesFile, '--data-dir', tmpDir],
      { encoding: 'utf8', timeout: 10000 },
    );
    assert.notEqual(badProfileRes.status, 0);
    assert.doesNotMatch(badProfileRes.stderr + badProfileRes.stdout, /未知子命令/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 模块 3：Homeport 链式住宅代理验收（AC-3）
// ============================================================================

test('AC-3.1: generateConfig builds Homeport dialer-proxy chain without interface-name, and zero-injects when disabled', async () => {
  const tmpDir = makeTmpDir();
  try {
    const providersDir = path.join(tmpDir, 'providers');
    seedDummyProvider(providersDir, 'sub-main.yaml');

    // 1) Disabled: 零注入
    const disabledRules = writeYamlFile(
      path.join(tmpDir, 'disabled.yaml'),
      createBaseRulesDoc({
        subscriptions: [{ id: 'sub-main', enabled: true }],
        homeport: { enabled: false, server: 'res.example.com', port: 12321 },
      }),
    );
    const disabledOpts = parseGenArgs([
      '--platform', 'windows',
      '--rules', disabledRules,
      '--providers-dir', providersDir,
      '--rules-dir', path.join(tmpDir, 'rules'),
      '--skip-adapter-probe',
    ]);
    const { cfg: offCfg } = await generateConfig({ ...disabledOpts, facts: DEFAULT_FACTS });
    assert.equal(offCfg.proxies.some((p) => p.name === '🏠 静态住宅出口'), false);
    assert.equal(offCfg['proxy-groups'].some((g) => g.name === '🪜 住宅前置跳板'), false);

    // 2) Enabled (socks5 & http)
    for (const proto of ['socks5', 'http']) {
      const enabledRules = writeYamlFile(
        path.join(tmpDir, `enabled-${proto}.yaml`),
        createBaseRulesDoc({
          subscriptions: [{ id: 'sub-main', enabled: true }],
          homeport: {
            enabled: true,
            protocol: proto,
            server: 'res.example.com',
            port: 12321,
            username: 'res-user',
            password: 'res-password',
            dialer_proxy: '🪜 住宅前置跳板',
            groups: ['claude', 'google'],
            custom_domains: ['my-bank.example'],
            local_port: null,
            block_anthropic_ipv6: true,
            force_doh: true,
          },
        }),
      );
      const enabledOpts = parseGenArgs([
        '--platform', 'windows',
        '--rules', enabledRules,
        '--providers-dir', providersDir,
        '--rules-dir', path.join(tmpDir, 'rules'),
        '--skip-adapter-probe',
      ]);
      const { cfg } = await generateConfig({ ...enabledOpts, facts: DEFAULT_FACTS });

      const jumpGroup = cfg['proxy-groups'].find((g) => g.name === '🪜 住宅前置跳板');
      assert.ok(jumpGroup, 'must generate proxy-group 🪜 住宅前置跳板');
      assert.equal(jumpGroup.type, 'select');
      assert.equal(jumpGroup.proxies[0], '⚡ 自动测速', 'jump group default first item must be ⚡ 自动测速');
      assert.equal(jumpGroup.proxies.includes('🌐 互联网直连'), false, 'jump group must NOT include 🌐 互联网直连');
      assert.equal(jumpGroup.proxies.includes('🏠 静态住宅出口'), false, 'jump group must NOT include 🏠 静态住宅出口');

      const resProxy = cfg.proxies.find((p) => p.name === '🏠 静态住宅出口');
      assert.ok(resProxy, 'must generate proxy 🏠 静态住宅出口');
      assert.equal(resProxy.type, proto);
      assert.equal(resProxy.server, 'res.example.com');
      assert.equal(resProxy.port, 12321);
      assert.equal(resProxy.username, 'res-user');
      assert.equal(resProxy.password, 'res-password');
      assert.equal(resProxy['dialer-proxy'], '🪜 住宅前置跳板');
      assert.equal(resProxy['interface-name'], undefined, 'dialer-proxy node must NOT also set interface-name');
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-3.2: Homeport rules sit after P5 office/feishu and before gfw/cn-domain, emit zero IP-ASN, and build P2 :10830 listener', async () => {
  const tmpDir = makeTmpDir();
  try {
    const providersDir = path.join(tmpDir, 'providers');
    seedDummyProvider(providersDir, 'sub-main.yaml');
    const rulesFile = writeYamlFile(
      path.join(tmpDir, 'homeport-rules.yaml'),
      createBaseRulesDoc({
        profile_mode: 'cn_anti_gfw',
        subscriptions: [{ id: 'sub-main', enabled: true }],
        custom: { direct: ['escape.claude.ai'], proxy: [], office: [] },
        homeport: {
          enabled: true,
          protocol: 'socks5',
          server: 'res.example.com',
          port: 12321,
          username: 'u',
          password: 'p',
          dialer_proxy: '🪜 住宅前置跳板',
          groups: ['claude', 'risk', 'captcha', 'pay', 'google', 'ipcheck'],
          custom_domains: ['custom-res.example'],
          local_port: 10830,
          block_anthropic_ipv6: true,
          force_doh: true,
        },
      }),
    );
    const opts = parseGenArgs([
      '--platform', 'windows',
      '--rules', rulesFile,
      '--providers-dir', providersDir,
      '--rules-dir', path.join(tmpDir, 'rules'),
      '--port-offset', '10000',
      '--skip-adapter-probe',
    ]);
    const { cfg } = await generateConfig({ ...opts, facts: DEFAULT_FACTS });
    const rules = cfg.rules;

    const customDirectIdx = rules.findIndex((r) => r === 'DOMAIN-SUFFIX,escape.claude.ai,🌐 互联网直连');
    const lastOfficeIdx = Math.max(
      rules.findIndex((r) => r === 'DOMAIN-SUFFIX,hisense.com,🏢 办公内网'),
      rules.findIndex((r) => r === 'DOMAIN-SUFFIX,feishu.cn,🏢 办公内网'),
    );
    const firstHomeportIdx = rules.findIndex((r) => r.endsWith(',🏠 静态住宅出口'));
    const lastHomeportIdx = rules.findLastIndex((r) => r.endsWith(',🏠 静态住宅出口'));
    const gfwIdx = rules.findIndex((r) => r.startsWith('RULE-SET,gfw,'));
    const cnDomainIdx = rules.findIndex((r) => r.startsWith('RULE-SET,cn-domain,'));

    assert.ok(customDirectIdx >= 0, 'custom.direct rule must exist');
    assert.ok(lastOfficeIdx >= 0, 'office/feishu rules must exist');
    assert.ok(firstHomeportIdx > lastOfficeIdx, `homeport rules (${firstHomeportIdx}) must appear AFTER P5 office/feishu (${lastOfficeIdx})`);
    assert.ok(customDirectIdx < firstHomeportIdx, 'custom.direct escape must appear BEFORE homeport rules');
    assert.ok(lastHomeportIdx < gfwIdx, `homeport rules (${lastHomeportIdx}) must appear BEFORE gfw (${gfwIdx})`);
    assert.ok(lastHomeportIdx < cnDomainIdx, `homeport rules (${lastHomeportIdx}) must appear BEFORE cn-domain (${cnDomainIdx})`);
    assert.ok(rules.some((r) => /claude\.ai,🏠 静态住宅出口/.test(r)), 'claude.ai must route to 🏠 静态住宅出口');
    assert.ok(rules.some((r) => /custom-res\.example,🏠 静态住宅出口/.test(r)), 'custom_domains must route to 🏠 静态住宅出口');
    assert.equal(rules.some((r) => /^IP-ASN,/i.test(r)), false, 'must NOT emit IP-ASN rules (prevents Mihomo crash without ASN.mmdb)');

    // P2 专口 homeport-10830（含 portOffset=10000 → 20830）
    const hpListener = cfg.listeners.find((l) => l.name === 'homeport-10830');
    assert.ok(hpListener, 'must auto-generate P2 listener homeport-10830');
    assert.equal(hpListener.port, 20830);
    const hpSubRule = cfg['sub-rules'][hpListener.rule];
    assert.ok(Array.isArray(hpSubRule), 'homeport-10830 sub-rule must exist');
    assert.ok(hpSubRule.includes('MATCH,🏠 静态住宅出口'), 'homeport-10830 sub-rule must lock MATCH,🏠 静态住宅出口');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-3.3: homeport.force_doh=true adds selected homeport domains to dns.nameserver-policy even in company_direct mode', async () => {
  const tmpDir = makeTmpDir();
  try {
    const providersDir = path.join(tmpDir, 'providers');
    seedDummyProvider(providersDir, 'sub-main.yaml');
    const rulesFile = writeYamlFile(
      path.join(tmpDir, 'force-doh.yaml'),
      createBaseRulesDoc({
        profile_mode: 'company_direct',
        subscriptions: [{ id: 'sub-main', enabled: true }],
        homeport: {
          enabled: true,
          protocol: 'socks5',
          server: 'res.example.com',
          port: 12321,
          dialer_proxy: '🪜 住宅前置跳板',
          groups: ['claude'],
          custom_domains: ['my-fintech.example'],
          force_doh: true,
        },
      }),
    );
    const opts = parseGenArgs([
      '--platform', 'windows',
      '--rules', rulesFile,
      '--providers-dir', providersDir,
      '--rules-dir', path.join(tmpDir, 'rules'),
      '--skip-adapter-probe',
    ]);
    const { cfg } = await generateConfig({ ...opts, facts: DEFAULT_FACTS });
    const policy = cfg.dns['nameserver-policy'];

    const claudeDns = policy['+.claude.ai'] || policy['claude.ai'];
    const customDns = policy['+.my-fintech.example'] || policy['my-fintech.example'];
    assert.ok(Array.isArray(claudeDns) && claudeDns.some((u) => String(u).startsWith('https://')), 'claude.ai must use DoH in nameserver-policy under force_doh=true');
    assert.ok(Array.isArray(customDns) && customDns.some((u) => String(u).startsWith('https://')), 'custom_domains must use DoH in nameserver-policy under force_doh=true');
    assert.deepEqual(policy['+.hisense.com'], ['172.16.41.200#办公'], 'office DNS isolation must remain untouched');
    assert.deepEqual(policy['+.feishu.cn'], ['172.16.41.200#办公'], 'feishu DNS isolation must remain untouched');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-3.4: simulateTraffic resolves claude.ai, feishu.cn, :10830, and custom.direct escape accurately', () => {
  const tmpDir = makeTmpDir();
  try {
    const rulesFile = writeYamlFile(
      path.join(tmpDir, 'sim-homeport.yaml'),
      createBaseRulesDoc({
        custom: { direct: ['docs.claude.ai'], proxy: [], office: [] },
        homeport: {
          enabled: true,
          protocol: 'socks5',
          server: 'res.example.com',
          port: 12321,
          dialer_proxy: '🪜 住宅前置跳板',
          groups: ['claude', 'google'],
          custom_domains: ['bank-portal.example'],
          local_port: 10830,
          force_doh: true,
        },
      }),
    );
    const rulesCfg = loadRulesFile(rulesFile);

    const rClaude = simulateTraffic(rulesCfg, DEFAULT_FACTS, { target: 'claude.ai' });
    assert.equal(rClaude.outboundGroup, '🏠 静态住宅出口');

    const rCustomRes = simulateTraffic(rulesCfg, DEFAULT_FACTS, { target: 'app.bank-portal.example' });
    assert.equal(rCustomRes.outboundGroup, '🏠 静态住宅出口');

    const rFeishu = simulateTraffic(rulesCfg, DEFAULT_FACTS, { target: 'open.feishu.cn' });
    assert.equal(rFeishu.outboundGroup, '🏢 办公内网');

    const rHisense = simulateTraffic(rulesCfg, DEFAULT_FACTS, { target: 'tvjira.hisense.com' });
    assert.equal(rHisense.outboundGroup, '🏢 办公内网');

    const rPort = simulateTraffic(rulesCfg, DEFAULT_FACTS, { target: 'api.ipify.org', inPort: 10830 });
    assert.equal(rPort.layer, 'P2');
    assert.equal(rPort.outboundGroup, '🏠 静态住宅出口');

    const rEscape = simulateTraffic(rulesCfg, DEFAULT_FACTS, { target: 'docs.claude.ai' });
    assert.equal(rEscape.layer, 'P4');
    assert.equal(rEscape.outboundGroup, '🌐 互联网直连');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-3.5: GET /api/config masks homeport.password and mergeEditableRules preserves password when blank', async () => {
  const tmpDir = makeTmpDir();
  const rt = getRuntimePaths(tmpDir);
  const plainPwd = 'SuperSecretResPwd!2026';
  const existingDoc = createBaseRulesDoc({
    homeport: {
      enabled: true,
      protocol: 'socks5',
      server: 'res.example.com',
      port: 12321,
      username: 'res-user',
      password: plainPwd,
      dialer_proxy: '🪜 住宅前置跳板',
      groups: ['claude'],
      custom_domains: [],
      local_port: 10830,
      block_anthropic_ipv6: true,
      force_doh: true,
    },
  });
  const rulesFile = writeYamlFile(rt.rulesFile, existingDoc);

  // 1) mergeEditableRules 留空密码不覆盖旧密码
  const kept = mergeEditableRules(existingDoc, {
    homeport: { server: 'res2.example.com', password: '' },
  });
  assert.equal(kept.homeport.server, 'res2.example.com');
  assert.equal(kept.homeport.password, plainPwd, 'blank password patch must preserve existing password');

  // 传入新密码时正确更新
  const updated = mergeEditableRules(existingDoc, {
    homeport: { password: 'NewSecretPwd!999' },
  });
  assert.equal(updated.homeport.password, 'NewSecretPwd!999');

  // 2) GET /api/config 脱敏
  const hub = await startHubServer({ port: 0, rt, rulesFile, ctlAddr: '127.0.0.1:1' });
  try {
    const r = await fetch(`http://127.0.0.1:${hub.port}/api/config`);
    assert.equal(r.status, 200);
    const data = await r.json();
    const rawJson = JSON.stringify(data);
    assert.equal(rawJson.includes(plainPwd), false, 'GET /api/config must NEVER leak plaintext homeport.password');
    assert.equal(data.config.homeport.hasPassword, true);
    assert.ok(typeof data.config.homeport.passwordMasked === 'string' && data.config.homeport.passwordMasked.length > 0);
    assert.equal(data.config.homeport.passwordMasked.includes(plainPwd), false);
  } finally {
    await hub.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-3.6: POST /api/homeport/verify returns { ok, enabled, durationMs, checks } contract', async () => {
  const tmpDir = makeTmpDir();
  const rt = getRuntimePaths(tmpDir);
  const rulesFile = writeYamlFile(rt.rulesFile, createBaseRulesDoc({ homeport: { enabled: false } }));
  const mockKernel = await startMockKernel((_req, res, u) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (u.pathname === '/version') return res.end(JSON.stringify({ version: 'mock', meta: true }));
    if (u.pathname === '/proxies') {
      return res.end(JSON.stringify({
        proxies: {
          '🪜 住宅前置跳板': { type: 'Selector', now: '⚡ 自动测速', all: ['⚡ 自动测速', 'HK-01'] },
          '🏠 静态住宅出口': { type: 'Socks5', now: '' },
          '🚀 海外代理': { type: 'Selector', now: '⚡ 自动测速', all: ['⚡ 自动测速'] },
        },
      }));
    }
    if (u.pathname.endsWith('/delay')) return res.end(JSON.stringify({ delay: 120 }));
    return res.end(JSON.stringify({}));
  });
  const hub = await startHubServer({ port: 0, rt, rulesFile, ctlAddr: mockKernel.addr });
  try {
    // 1) 未启用状态
    const rOff = await fetch(`http://127.0.0.1:${hub.port}/api/homeport/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(rOff.status, 200);
    const dOff = await rOff.json();
    assert.equal(dOff.enabled, false);
    assert.equal(typeof dOff.ok, 'boolean');
    assert.ok(Number.isInteger(dOff.durationMs) && dOff.durationMs >= 0);
    assert.ok(Array.isArray(dOff.checks));

    // 2) 已启用状态
    writeYamlFile(
      rulesFile,
      createBaseRulesDoc({
        homeport: {
          enabled: true,
          protocol: 'socks5',
          server: '127.0.0.1',
          port: 1,
          dialer_proxy: '🪜 住宅前置跳板',
          groups: ['claude'],
          local_port: 10830,
          force_doh: true,
        },
      }),
    );
    const rOn = await fetch(`http://127.0.0.1:${hub.port}/api/homeport/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ offlineOnly: true }),
    });
    assert.equal(rOn.status, 200);
    const dOn = await rOn.json();
    assert.equal(dOn.enabled, true);
    assert.equal(typeof dOn.ok, 'boolean');
    assert.ok(Number.isInteger(dOn.durationMs) && dOn.durationMs >= 0);
    assert.ok(Array.isArray(dOn.checks) && dOn.checks.length > 0, 'enabled homeport verify must return non-empty checks');

    // 3) 在线模式下延迟探测成功返回 ok=true，延迟探测失败绝不假绿
    const rLiveOk = await fetch(`http://127.0.0.1:${hub.port}/api/homeport/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ offlineOnly: false }),
    });
    assert.equal(rLiveOk.status, 200);
    const dLiveOk = await rLiveOk.json();
    assert.equal(dLiveOk.ok, true);
    assert.equal(dLiveOk.checks.find((c) => c.id === 'kernel_chain_probe')?.status, 'pass');
  } finally {
    await hub.close();
    await mockKernel.close();
  }

  // 延迟失败时必须标红（防假绿）
  const failKernel = await startMockKernel((_req, res, u) => {
    if (u.pathname === '/proxies') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        proxies: {
          '🪜 住宅前置跳板': { type: 'Selector', now: 'HK-01', all: ['HK-01'] },
          '🏠 静态住宅出口': { type: 'Socks5', now: '' },
        },
      }));
    }
    res.writeHead(504, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ message: 'timeout' }));
  });
  const failHub = await startHubServer({ port: 0, rt, rulesFile, ctlAddr: failKernel.addr });
  try {
    const rFail = await fetch(`http://127.0.0.1:${failHub.port}/api/homeport/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ offlineOnly: false }),
    });
    assert.equal(rFail.status, 200);
    const dFail = await rFail.json();
    assert.equal(dFail.ok, false, 'live homeport verify must NOT report false-green when delay probe fails');
    assert.equal(dFail.checks.find((c) => c.id === 'kernel_chain_probe')?.status, 'fail');
  } finally {
    await failHub.close();
    await failKernel.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 模块 4：Concord 新内核适配 & 安全护栏验收（AC-4）
// ============================================================================

test('AC-4.1: engine=concord keeps all generated provider/rule/ui paths confined inside dataDir without traversal', async () => {
  const tmpDir = makeTmpDir();
  try {
    const dataDir = path.join(tmpDir, 'data');
    const providersDir = path.join(dataDir, 'providers');
    const rulesDir = path.join(dataDir, 'rules');
    const uiDir = path.join(dataDir, 'ui');
    fs.mkdirSync(rulesDir, { recursive: true });
    fs.mkdirSync(uiDir, { recursive: true });
    seedDummyProvider(providersDir, 'sub-main.yaml');

    const rulesFile = writeYamlFile(
      path.join(dataDir, 'hinet-rules.yaml'),
      createBaseRulesDoc({
        engine: 'concord',
        subscriptions: [{ id: 'sub-main', enabled: true }],
      }),
    );
    const opts = parseGenArgs([
      '--platform', 'windows',
      '--data-dir', dataDir,
      '--rules', rulesFile,
      '--providers-dir', providersDir,
      '--rules-dir', rulesDir,
      '--ui-dir', uiDir,
      '--skip-adapter-probe',
    ]);
    const { cfg, summary } = await generateConfig({ ...opts, facts: DEFAULT_FACTS });
    assert.equal(summary.engine, 'concord');

    const checkConfined = (label, p) => {
      assert.ok(typeof p === 'string', `${label} must be string`);
      if (!p) return;
      assert.equal(p.includes('..'), false, `${label} must not contain "..": ${p}`);
      const resolved = path.resolve(dataDir, p);
      const rel = path.relative(dataDir, resolved);
      assert.equal(rel.startsWith('..') || path.isAbsolute(rel), false, `${label} escapes dataDir: ${p}`);
    };

    checkConfined('external-ui', cfg['external-ui']);
    for (const [id, rp] of Object.entries(cfg['rule-providers'] || {})) {
      checkConfined(`rule-providers.${id}.path`, rp.path);
    }
    for (const [id, pp] of Object.entries(cfg['proxy-providers'] || {})) {
      checkConfined(`proxy-providers.${id}.path`, pp.path);
    }

    // 若传入 dataDir 之外的越界路径，concord 模式必须收敛或报错拦截（绝不输出越界路径）
    const outsideDir = path.join(tmpDir, 'outside-rules');
    fs.mkdirSync(outsideDir, { recursive: true });
    const escapeOpts = parseGenArgs([
      '--platform', 'windows',
      '--data-dir', dataDir,
      '--rules', rulesFile,
      '--providers-dir', providersDir,
      '--rules-dir', outsideDir,
      '--ui-dir', uiDir,
      '--skip-adapter-probe',
    ]);
    let escapeCfg = null;
    let rejected = false;
    try {
      const res = await generateConfig({ ...escapeOpts, facts: DEFAULT_FACTS });
      escapeCfg = res.cfg;
    } catch {
      rejected = true;
    }
    if (!rejected) {
      for (const [id, rp] of Object.entries(escapeCfg['rule-providers'] || {})) {
        checkConfined(`concord-escaped rule-providers.${id}.path`, rp.path);
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-4.2: geoip.metadb is managed by cmdUpdateRules and audited as issue by cmdDoctor under engine=concord', async () => {
  const tmpDir = makeTmpDir();
  try {
    const dataDir = path.join(tmpDir, 'data');
    const rt = getRuntimePaths(null, { dataDir });
    fs.mkdirSync(rt.rulesDir, { recursive: true });
    fs.mkdirSync(rt.tmpDir, { recursive: true });
    const rulesFile = writeYamlFile(rt.rulesFile, createBaseRulesDoc({ engine: 'concord' }));

    // 1) cmdUpdateRules 必须包含 geoip.metadb
    const fetchedTargets = [];
    const updRes = await cmdUpdateRules(
      null,
      ['--data-dir', dataDir, '--rules', rulesFile, '--port-offset', '25000', '--no-sub'],
      rt,
      {
        execFileFn: async (_cmd, args) => {
          const outIdx = args.indexOf('-o');
          const dest = outIdx >= 0 ? args[outIdx + 1] : '';
          fetchedTargets.push({ args, dest });
          if (dest) fs.writeFileSync(dest, 'mock-asset-bytes', 'utf8');
          return { ok: true, code: 0, stdout: '', stderr: '' };
        },
      },
    );
    assert.equal(updRes.ok, true);
    assert.ok(
      updRes.results.some((r) => r.name === 'geoip.metadb' && r.ok),
      'cmdUpdateRules must manage geoip.metadb',
    );
    assert.equal(fs.existsSync(rt.geoipMetadbFile), true);

    // 2) engine=concord 下删除 geoip.metadb 后，cmdDoctor 必须在 issues 中告警；补回后告警消失
    fs.rmSync(rt.geoipMetadbFile, { force: true });
    const docMissing = await cmdDoctor(null, ['--data-dir', dataDir, '--rules', rulesFile, '--skip-adapter-probe'], rt, {
      portOffset: 25000,
      skipSysProxy: true,
    });
    assert.ok(docMissing.rules['geoip.metadb'], 'doctor must expose rules["geoip.metadb"]');
    assert.equal(docMissing.rules['geoip.metadb'].exists, false);
    assert.ok(
      docMissing.issues.some((i) => /geoip[._-]?metadb/i.test(i)),
      `engine=concord missing geoip.metadb must be reported in doctor.issues, got: ${JSON.stringify(docMissing.issues)}`,
    );

    fs.writeFileSync(rt.geoipMetadbFile, 'mock-metadb', 'utf8');
    const docPresent = await cmdDoctor(null, ['--data-dir', dataDir, '--rules', rulesFile, '--skip-adapter-probe'], rt, {
      portOffset: 25000,
      skipSysProxy: true,
    });
    assert.equal(docPresent.rules['geoip.metadb'].exists, true);
    assert.equal(docPresent.issues.some((i) => /geoip[._-]?metadb/i.test(i)), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-4.3: Concord CLI adapter runs "concord -t -c <cfg>" parsing JSON warnings/errors and boots Stage 2 via "concord run"', async () => {
  const tmpDir = makeTmpDir();
  try {
    const rt = getRuntimePaths(path.join(tmpDir, 'sandbox'));
    fs.mkdirSync(rt.providersDir, { recursive: true });
    fs.mkdirSync(rt.rulesDir, { recursive: true });
    const rulesFile = writeYamlFile(rt.rulesFile, createBaseRulesDoc({ engine: 'concord' }));
    const genOpts = parseGenArgs([
      '--platform', 'wsl',
      '--rules', rulesFile,
      '--providers-dir', rt.providersDir,
      '--rules-dir', rt.rulesDir,
      '--port-offset', '21000',
      '--force-disable-tun',
      '--skip-adapter-probe',
      '--no-sub',
    ]);

    // 1) warnings 隔离数组透传 + Stage 2 使用 concord run
    const logWarn = path.join(tmpDir, 'concord-warn.log');
    const mockWarnBin = createMockConcordBinary(path.join(tmpDir, 'bin', 'concord'), logWarn, { mode: 'warnings' });
    const dryRes = await runDryRun(genOpts, mockWarnBin, rt, { sandbox: true });
    assert.equal(dryRes.ok, true);
    assert.equal(dryRes.stage1, 'passed');
    assert.equal(dryRes.stage2, 'passed');
    assert.ok(Array.isArray(dryRes.warnings) && dryRes.warnings.length >= 2, 'Concord -t JSON warnings must be surfaced as warnings[] without failing Dry-Run');
    assert.match(JSON.stringify(dryRes.warnings), /isolated bad proxy node-x/);

    const calls = fs.readFileSync(logWarn, 'utf8').trim().split('\n').map((l) => JSON.parse(l).argv);
    assert.ok(
      calls.some((a) => a.includes('-t') && a.includes('-c') && !a.includes('-d') && !a.includes('-f')),
      `expected "concord -t -c <cfg>" without -d/-f, got ${JSON.stringify(calls)}`,
    );
    assert.ok(
      calls.some((a) => a[0] === 'run' && (a.includes('-d') || a.includes('--directory')) && (a.includes('-c') || a.includes('-f') || a.includes('--config'))),
      `expected "concord run -d <dir> -c/-f <cfg>" in stage2, got ${JSON.stringify(calls)}`,
    );

    // 2) error exit code 1 必须拦截并包含 JSON error
    const logErr = path.join(tmpDir, 'concord-err.log');
    const mockErrBin = createMockConcordBinary(path.join(tmpDir, 'bin-err', 'concord'), logErr, { mode: 'error' });
    await assert.rejects(
      () => runDryRun(genOpts, mockErrBin, rt, { sandbox: false }),
      /invalid rule syntax at line 42/,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-4.4: Guardrail rejects proxy/group names colliding with physical network adapters (NET / 办公)', async () => {
  const tmpDir = makeTmpDir();
  try {
    const providersDir = path.join(tmpDir, 'providers');
    seedDummyProvider(providersDir, 'sub-main.yaml');

    for (const collidingName of ['NET', '办公']) {
      const rulesFile = writeYamlFile(
        path.join(tmpDir, `collide-${collidingName}.yaml`),
        createBaseRulesDoc({
          engine: 'concord',
          subscriptions: [{ id: 'sub-main', enabled: true }],
          homeport: {
            enabled: true,
            protocol: 'socks5',
            server: 'res.example.com',
            port: 12321,
            dialer_proxy: collidingName,
            groups: ['claude'],
          },
        }),
      );
      const opts = parseGenArgs([
        '--platform', 'windows',
        '--rules', rulesFile,
        '--providers-dir', providersDir,
        '--rules-dir', path.join(tmpDir, 'rules'),
        '--skip-adapter-probe',
      ]);
      await assert.rejects(
        () => generateConfig({ ...opts, facts: DEFAULT_FACTS }),
        /重名|网卡|interface|adapter|冲突/i,
        `colliding dialer_proxy "${collidingName}" must be rejected`,
      );
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-4.5: Subscription filter/exclude_filter rejects Rust-incompatible regex syntax (e.g. (?n), lookaround) and allows valid regex', async () => {
  const tmpDir = makeTmpDir();
  try {
    const base = createBaseRulesDoc({ engine: 'concord' });

    const assertRegexRejected = async (patchSub, label) => {
      let rejected = false;
      try {
        const merged = mergeEditableRules(base, { subscriptions: [patchSub] });
        const rulesFile = writeYamlFile(path.join(tmpDir, `bad-re-${label}.yaml`), merged);
        const opts = parseGenArgs([
          '--platform', 'windows',
          '--rules', rulesFile,
          '--providers-dir', path.join(tmpDir, 'providers'),
          '--rules-dir', path.join(tmpDir, 'rules'),
          '--skip-adapter-probe',
        ]);
        await generateConfig({ ...opts, facts: DEFAULT_FACTS });
      } catch (err) {
        rejected = /regex|正则|不支持|不兼容|\(\?n\)|环视|lookaround/i.test(err?.message || String(err));
      }
      assert.equal(rejected, true, `expected Rust-incompatible regex (${label}) to be rejected`);
    };

    await assertRegexRejected({ id: 'sub-1', url: 'https://example.com/sub', filter: '(?n)HK|JP' }, 'dotnet-flag');
    await assertRegexRejected({ id: 'sub-2', url: 'https://example.com/sub', exclude_filter: '(?!剩余)测试' }, 'lookahead');

    // 合法 Rust 正则必须通过
    const okMerged = mergeEditableRules(base, {
      subscriptions: [{ id: 'sub-ok', url: 'https://example.com/sub', filter: '(?i)香港|日本|新加坡', exclude_filter: '剩余|到期|官网' }],
    });
    assert.equal(okMerged.subscriptions[0].filter, '(?i)香港|日本|新加坡');
    assert.equal(okMerged.subscriptions[0].exclude_filter, '剩余|到期|官网');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 模块 5：新 Hub API 与现代 UI 托管验收（AC-5）
// ============================================================================

test('AC-5.1: GET /api/network/adapters and GET /api/credentials/list return structured data with zero plaintext secret leakage', async () => {
  const tmpDir = makeTmpDir();
  const rt = getRuntimePaths(tmpDir);
  const rulesFile = writeYamlFile(rt.rulesFile, createBaseRulesDoc());
  const hub = await startHubServer({ port: 0, rt, rulesFile, ctlAddr: '127.0.0.1:1' });
  try {
    const rAdapters = await fetch(`http://127.0.0.1:${hub.port}/api/network/adapters`);
    assert.equal(rAdapters.status, 200);
    const dAdapters = await rAdapters.json();
    assert.equal(dAdapters.ok, true);
    assert.ok(Array.isArray(dAdapters.adapters), 'adapters must be an array');

    const rCreds = await fetch(`http://127.0.0.1:${hub.port}/api/credentials/list`);
    assert.equal(rCreds.status, 200);
    const dCreds = await rCreds.json();
    assert.equal(dCreds.ok, true);
    assert.ok(Array.isArray(dCreds.credentials), 'credentials must be an array');
    for (const item of dCreds.credentials) {
      assert.equal(item.secret, undefined, 'credentials/list must never expose secret');
      assert.equal(item.password, undefined, 'credentials/list must never expose password');
      assert.equal(item.token, undefined, 'credentials/list must never expose token');
      assert.equal(item.value, undefined, 'credentials/list must never expose raw value');
    }
  } finally {
    await hub.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-5.2: POST /api/engine validates engine and executes dryRunOnly without mutating hinet-rules.yaml', async () => {
  const tmpDir = makeTmpDir();
  const rt = getRuntimePaths(tmpDir);
  const rulesFile = writeYamlFile(rt.rulesFile, createBaseRulesDoc({ engine: 'mihomo' }));
  const origContent = fs.readFileSync(rulesFile, 'utf8');
  const genOpts = parseGenArgs([
    '--platform', 'wsl',
    '--rules', rulesFile,
    '--providers-dir', rt.providersDir,
    '--rules-dir', rt.rulesDir,
    '--port-offset', '22000',
    '--force-disable-tun',
    '--skip-adapter-probe',
    '--no-sub',
  ]);
  const hub = await startHubServer({ port: 0, rt, genOpts, rulesFile, ctlAddr: '127.0.0.1:1' });
  try {
    // 1) 非法引擎返回 400
    const rBad = await fetch(`http://127.0.0.1:${hub.port}/api/engine`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ engine: 'bad-engine', dryRunOnly: true }),
    });
    assert.equal(rBad.status, 400);
    const dBad = await rBad.json();
    assert.equal(dBad.ok, false);

    // 2) dryRunOnly 校验 mihomo（不修改磁盘规则）
    const rMihomo = await fetch(`http://127.0.0.1:${hub.port}/api/engine`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ engine: 'mihomo', dryRunOnly: true }),
    });
    assert.equal(rMihomo.status, 200);
    const dMihomo = await rMihomo.json();
    assert.equal(dMihomo.ok, true);
    assert.equal(dMihomo.engine, 'mihomo');
    assert.equal(dMihomo.dryRunOnly, true);
    assert.equal(fs.readFileSync(rulesFile, 'utf8'), origContent, 'dryRunOnly must never mutate hinet-rules.yaml');

    // 3) dryRunOnly 校验 concord（路由存在、返回结构化结果且绝不修改磁盘规则）
    const rConcord = await fetch(`http://127.0.0.1:${hub.port}/api/engine`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ engine: 'concord', dryRunOnly: true }),
    });
    assert.notEqual(rConcord.status, 404, 'POST /api/engine must exist');
    const dConcord = await rConcord.json();
    assert.equal(dConcord.engine, 'concord');
    assert.equal(dConcord.dryRunOnly, true);
    assert.equal(fs.readFileSync(rulesFile, 'utf8'), origContent, 'dryRunOnly(concord) must never mutate hinet-rules.yaml');
  } finally {
    await hub.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-5.3: GET / serves hub-ui-next/dist/index.html by default and GET /?ui=legacy falls back to hub-ui/index.html', async () => {
  const tmpDir = makeTmpDir();
  const rt = getRuntimePaths(tmpDir);
  const rulesFile = writeYamlFile(rt.rulesFile, createBaseRulesDoc());
  const hub = await startHubServer({ port: 0, rt, rulesFile, ctlAddr: '127.0.0.1:1' });
  try {
    const legacyHtml = fs.readFileSync(HUB_UI_LEGACY_INDEX, 'utf8');

    const rLegacy = await fetch(`http://127.0.0.1:${hub.port}/?ui=legacy`);
    assert.equal(rLegacy.status, 200);
    const bodyLegacy = await rLegacy.text();
    assert.equal(bodyLegacy, legacyHtml, 'GET /?ui=legacy must serve legacy hub-ui/index.html');

    assert.equal(
      fs.existsSync(HUB_UI_NEXT_INDEX),
      true,
      `modern UI build artifact missing: ${HUB_UI_NEXT_INDEX}`,
    );
    const nextHtml = fs.readFileSync(HUB_UI_NEXT_INDEX, 'utf8');
    const rNext = await fetch(`http://127.0.0.1:${hub.port}/`);
    assert.equal(rNext.status, 200);
    const bodyNext = await rNext.text();
    assert.equal(bodyNext, nextHtml, 'GET / must prioritize hub-ui-next/dist/index.html');
    assert.notEqual(bodyNext, legacyHtml, 'modern UI index.html should differ from legacy UI');
  } finally {
    await hub.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('AC-4.6: Concord tun0 adapter detection & Windows Strong Host (WeakHostSend=Disabled) anti-loopback guard', async () => {
  const { isExpectedWinTunAdapter, probeWinTunAdapterFromInterfaces } = await import('../core/lifecycle.mjs');
  assert.equal(isExpectedWinTunAdapter({ Name: 'tun0', InterfaceDescription: 'Wintun Userspace Tunnel' }), true);
  assert.equal(isExpectedWinTunAdapter({ Name: 'tun0', InterfaceDescription: 'Generic Tunnel' }), true);
  assert.equal(isExpectedWinTunAdapter({ Name: 'Meta', InterfaceDescription: 'Wintun Userspace Tunnel' }), true);
  assert.equal(isExpectedWinTunAdapter({ Name: 'utun3', InterfaceDescription: 'utun' }), true);
  assert.equal(isExpectedWinTunAdapter({ Name: '办公', InterfaceDescription: 'Realtek PCIe GBE Family Controller #2' }), false);
  assert.equal(isExpectedWinTunAdapter({ Name: 'NET', InterfaceDescription: 'Realtek PCIe GBE Family Controller' }), false);

  const tunByName = probeWinTunAdapterFromInterfaces({
    NET: [{ address: '192.168.3.4', family: 'IPv4', internal: false }],
    tun0: [{ address: '198.18.0.1', family: 'IPv4', internal: false }],
  });
  assert.equal(tunByName.up, true);
  assert.equal(tunByName.name, 'tun0');

  const tunByCidr = probeWinTunAdapterFromInterfaces({
    NET: [{ address: '192.168.3.4', family: 'IPv4', internal: false }],
    CustomTunnel: [{ address: '198.18.0.1', family: 'IPv4', internal: false }],
  });
  assert.equal(tunByCidr.up, true);
  assert.equal(tunByCidr.name, 'CustomTunnel');

  const noTun = probeWinTunAdapterFromInterfaces({
    NET: [{ address: '192.168.3.4', family: 'IPv4', internal: false }],
    '办公': [{ address: '10.11.92.49', family: 'IPv4', internal: false }],
  });
  assert.equal(noTun.up, false);

  // 严禁把非 TUN 物理网卡的 WeakHostSend 误设为 Enabled（否则导致 Windows 忽略 interface-name，触发 TUN 回环风暴与办公超时）
  for (const rel of ['hinet/core/lifecycle.mjs', 'hinet/core/sys.mjs', 'hinet/rescue.cmd']) {
    const text = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
    assert.equal(/WeakHostSend\s+Enabled/i.test(text), false, `${rel} must NEVER set WeakHostSend Enabled on physical NICs`);
  }

  // 支持将 Concord 主二进制直接命名为 HiNetManager.exe（配合 .engine 侧边标记）并将 Mihomo 放为 mihomo.exe 备用
  const { probeBinaryEngine, resolveBinaryPath } = await import('../core/lifecycle.mjs');
  const tmpBin = makeTmpDir('hinet-bin-name-');
  try {
    const mainExe = path.join(tmpBin, 'HiNetManager.exe');
    const fallbackExe = path.join(tmpBin, 'mihomo.exe');
    fs.writeFileSync(mainExe, 'dummy-concord');
    fs.writeFileSync(`${mainExe}.engine`, 'concord\n');
    fs.writeFileSync(fallbackExe, 'dummy-mihomo');
    assert.equal(probeBinaryEngine(mainExe), 'concord');
    assert.equal(probeBinaryEngine(fallbackExe), 'mihomo');
    assert.equal(resolveBinaryPath(null, 'concord', { binDir: tmpBin, platform: 'win32' }), mainExe);
    assert.equal(resolveBinaryPath(null, 'mihomo', { binDir: tmpBin, platform: 'win32' }), fallbackExe);
  } finally {
    fs.rmSync(tmpBin, { recursive: true, force: true });
  }
});
