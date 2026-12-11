import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import {
  applyPortOffset,
  extractSimulateTarget,
  generateConfig,
  loadRulesFile,
  parseGenArgs,
  simulateTraffic
} from '../gen-config.mjs';
import {
  cmdDesktop,
  countExtraNonSandboxHinetProcs,
  createSnapshot,
  decideKernelStartAction,
  filterOrphanPids,
  getDesktopSpawnOptions,
  getRuntimePaths,
  listSnapshots,
  restoreSnapshotFiles
} from '../hinet-ctl.mjs';
import { createDoctorCache, mergeEditableRules, startHubServer } from '../hub-server.mjs';
import { DEFAULT_BYPASS_LIST, splitHostPort } from '../sysproxy.mjs';
import {
  evaluateOfflineCases,
  loadRoutingCases,
  matchesLogDestinationHost,
  parseCurlWriteout,
  validateCurlMetrics
} from '../verify-routing-cases.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');

test('loadRulesFile backward compatibility with v1.x fields', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-test-'));
  const oldRulesPath = path.join(tmpDir, 'old-rules.yaml');
  fs.writeFileSync(oldRulesPath, `
overseas_default: direct
subscription:
  enabled: true
  cred_id: sublink-52oranges
  field: secret
extra_office_listeners:
  - name: office-feishu-10820
    port: 10820
    direct_only: true
office_domains:
  - hisense.com
feishu_domains:
  - feishu.cn
`, 'utf8');

  try {
    const cfg = loadRulesFile(oldRulesPath);
    assert.equal(cfg.profile_mode, 'company_direct');
    assert.equal(cfg.takeover_mode, 'tun');
    assert.equal(cfg.subscriptions.length, 1);
    assert.equal(cfg.subscriptions[0].cred_id, 'sublink-52oranges');
    assert.equal(cfg.app_listeners.length, 1);
    assert.equal(cfg.app_listeners[0].port, 10820);
    assert.equal(cfg.app_listeners[0].target, '🏢 办公内网');
    assert.ok(cfg.tun.route_exclude_address.includes('100.64.0.0/10'));
    assert.ok(cfg.tun.route_exclude_address.includes('224.0.0.0/4'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('generateConfig produces valid YAML with NCSI, 4 rule-providers, and app_listeners', async () => {
  const opts = parseGenArgs([
    '--no-sub',
    '--skip-adapter-probe',
    '--platform', 'windows',
    '--ui-dir', './ui',
    '--rules-dir', './rules'
  ]);
  const { yamlText, summary } = await generateConfig(opts);
  const parsed = YAML.parse(yamlText);

  assert.equal(summary.ok, true);
  assert.equal(parsed['unified-delay'], true);
  assert.equal(parsed['tcp-concurrent'], true);
  assert.equal(parsed['global-client-fingerprint'], undefined);
  assert.equal(parsed.dns['enhanced-mode'], 'redir-host');
  assert.ok(parsed.sniffer['skip-domain'].includes('+.msftconnecttest.com'));
  assert.ok(parsed.dns['nameserver-policy']['+.msftncsi.com']);
  assert.equal(Object.keys(parsed['rule-providers']).length, 4);
  assert.ok(parsed['rule-providers'].gfw);
  assert.ok(parsed['rule-providers']['private-domain']);
  assert.ok(parsed.listeners.some((l) => l.port === 10820 && l.rule === 'app-office-feishu-10820'));
});

test('simulateTraffic evaluates P1 through P6 priorities accurately', () => {
  const rulesCfg = loadRulesFile(path.join(REPO_ROOT, 'hinet', 'hinet-rules.yaml'));
  rulesCfg.profile_mode = 'cn_anti_gfw';
  rulesCfg.block_quic_on_proxy = true;
  rulesCfg.bypass_processes = ['Code.exe'];
  rulesCfg.custom.proxy = ['example-proxy.com'];
  const facts = { officeIf: '办公', publicIf: 'NET', officeDns: ['172.16.41.200'] };

  // P1: TUN exclude
  const p1 = simulateTraffic(rulesCfg, facts, { target: '100.64.1.5' });
  assert.equal(p1.layer, 'P1');

  // P2: 10820 app listener
  const p2 = simulateTraffic(rulesCfg, facts, { target: 'www.google.com', inPort: 10820 });
  assert.equal(p2.layer, 'P2');
  assert.equal(p2.outboundGroup, '🏢 办公内网');

  // P3: bypass_processes vs office_processes
  const p3Bypass = simulateTraffic(rulesCfg, facts, { target: 'www.google.com', process: 'Code.exe' });
  assert.equal(p3Bypass.layer, 'P3');
  assert.equal(p3Bypass.outboundGroup, '🌐 互联网直连');

  const p3Office = simulateTraffic(rulesCfg, facts, { target: 'www.baidu.com', process: 'Feishu.exe' });
  assert.equal(p3Office.layer, 'P3');
  assert.equal(p3Office.outboundGroup, '🏢 办公内网');

  // P4: NCSI & custom
  const p4Ncsi = simulateTraffic(rulesCfg, facts, { target: 'www.msftconnecttest.com' });
  assert.equal(p4Ncsi.layer, 'P4');
  assert.equal(p4Ncsi.sniffSkipped, true);

  const p4Custom = simulateTraffic(rulesCfg, facts, { target: 'api.example-proxy.com' });
  assert.equal(p4Custom.layer, 'P4');
  assert.equal(p4Custom.outboundGroup, '🚀 海外代理');

  // P5: QUIC block, office domain, cn-domain, gfw
  const p5Quic = simulateTraffic(rulesCfg, facts, { target: 'youtube.com', protocol: 'udp', dstPort: 443 });
  assert.equal(p5Quic.layer, 'P5');
  assert.equal(p5Quic.outboundGroup, 'REJECT');

  const p5Office = simulateTraffic(rulesCfg, facts, { target: 'tvjira.hisense.com' });
  assert.equal(p5Office.layer, 'P5');
  assert.equal(p5Office.outboundGroup, '🏢 办公内网');

  const p5Cn = simulateTraffic(rulesCfg, facts, { target: 'www.baidu.com' });
  assert.equal(p5Cn.layer, 'P5');
  assert.equal(p5Cn.outboundGroup, '🌐 互联网直连');

  const p5Gfw = simulateTraffic(rulesCfg, facts, { target: 'www.google.com' });
  assert.equal(p5Gfw.layer, 'P5');
  assert.equal(p5Gfw.outboundGroup, '🚀 海外代理');
  assert.ok(p5Gfw.dnsUpstream.includes('#⚡ 自动测速'));
});

test('hub-server enforces local-only writes and never leaks subscription URLs', async () => {
  const handle = await startHubServer({ port: 0, ctlAddr: '127.0.0.1:19090' });
  const port = handle.server.address().port;
  try {
    const cfgRes = await fetch(`http://127.0.0.1:${port}/api/config`);
    assert.equal(cfgRes.status, 200);
    const cfgJson = await cfgRes.json();
    assert.equal(cfgJson.ok, true);
    assert.equal(cfgJson.config.subscriptions[0].url, undefined);

    const badOriginRes = await fetch(`http://127.0.0.1:${port}/api/simulate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://evil.example.com'
      },
      body: JSON.stringify({ target: 'www.baidu.com' })
    });
    assert.equal(badOriginRes.status, 403);
  } finally {
    await handle.close();
  }
});

test('sysproxy splitHostPort parses host/port and bypass list includes local ranges', () => {
  assert.deepEqual(splitHostPort('127.0.0.1:17890'), { host: '127.0.0.1', port: '17890' });
  assert.deepEqual(splitHostPort('192.168.1.2:8080'), { host: '192.168.1.2', port: '8080' });
  assert.deepEqual(splitHostPort(''), { host: '127.0.0.1', port: '17890' });
  assert.ok(DEFAULT_BYPASS_LIST.includes('*.hisense.com'));
  assert.ok(DEFAULT_BYPASS_LIST.includes('<local>'));
});

test('createSnapshot and restoreSnapshotFiles restore hinet-rules.yaml and clean share-links.txt', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-snap-'));
  try {
    const rt = {
      snapshotsDir: path.join(tmpDir, 'snapshots'),
      providersDir: path.join(tmpDir, 'providers'),
      configFile: path.join(tmpDir, 'runtime-config.yaml')
    };
    fs.mkdirSync(rt.providersDir, { recursive: true });
    const rulesFile = path.join(tmpDir, 'hinet-rules.yaml');
    const origRules = 'takeover_mode: tun\nshare_links: []\n';
    fs.writeFileSync(rulesFile, origRules, 'utf8');
    fs.writeFileSync(rt.configFile, 'mixed-port: 17890\n', 'utf8');

    // 保存变更前快照（无 share-links.txt）
    const snap = createSnapshot(rt, rulesFile, 'test-apply', origRules);

    // 模拟修改了 rulesFile 并生成了 share-links.txt
    fs.writeFileSync(rulesFile, 'takeover_mode: tun\nshare_links:\n  - ss://mock\n', 'utf8');
    const shareFile = path.join(rt.providersDir, 'share-links.txt');
    fs.writeFileSync(shareFile, 'ss://mock\n', 'utf8');

    // 回滚快照
    restoreSnapshotFiles(rt, snap.id, rulesFile);
    assert.equal(fs.readFileSync(rulesFile, 'utf8'), origRules);
    assert.equal(fs.existsSync(shareFile), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('dev-sandbox portOffset (+10000) and forceDisableTun guardrail in generateConfig', async () => {
  assert.equal(applyPortOffset(17890, 10000), 27890);
  assert.equal(applyPortOffset('127.0.0.1:19090', 10000), '127.0.0.1:29090');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-sbx-cfg-'));
  try {
    const rulesFile = path.join(tmpDir, 'rules.yaml');
    fs.writeFileSync(rulesFile, `
takeover_mode: tun
profile_mode: company_direct
app_listeners:
  - name: gemini-cli
    port: 10820
    protocol: mixed
    target: "🚀 海外代理"
dns:
  listen: 127.0.0.1:15353
`, 'utf8');

    const opts = parseGenArgs([
      '--platform', 'wsl',
      '--rules', rulesFile,
      '--port-offset', '10000',
      '--force-disable-tun',
      '--skip-adapter-probe',
      '--no-sub'
    ]);
    opts.providersDir = path.join(tmpDir, 'providers');
    const { cfg, summary } = await generateConfig(opts);

    assert.equal(cfg['external-controller'], '127.0.0.1:29090');
    assert.equal(cfg['mixed-port'], 27890);
    assert.equal(cfg.listeners.find((l) => l.name === 'office-mixed')?.port, 27820);
    assert.equal(cfg.listeners.find((l) => l.name === 'gemini-cli')?.port, 20820);
    assert.equal(cfg.dns.listen, '127.0.0.1:25353');
    assert.equal(cfg.tun.enable, false);
    assert.equal(summary.tunEnabled, false);
    assert.equal(summary.controller, '127.0.0.1:29090');
    assert.equal(summary.mixedPort, 27890);
    assert.equal(summary.officePort, 27820);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('getRuntimePaths(sandboxDir) isolates all mutable paths and snapshots from live paths', () => {
  const liveRt = getRuntimePaths();
  const sbxDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-sbx-rt-'));
  try {
    const sbxRt = getRuntimePaths(sbxDir);
    assert.equal(sbxRt.isSandbox, true);
    assert.equal(liveRt.isSandbox, false);
    assert.notEqual(sbxRt.pidFile, liveRt.pidFile);
    assert.notEqual(sbxRt.hubPidFile, liveRt.hubPidFile);
    assert.notEqual(sbxRt.snapshotsDir, liveRt.snapshotsDir);
    assert.notEqual(sbxRt.providersDir, liveRt.providersDir);
    assert.notEqual(sbxRt.rulesFile, liveRt.rulesFile);
    assert.equal(sbxRt.uiDir, liveRt.uiDir);

    fs.mkdirSync(sbxRt.providersDir, { recursive: true });
    fs.writeFileSync(sbxRt.rulesFile, 'takeover_mode: port_only\n', 'utf8');
    fs.writeFileSync(sbxRt.configFile, 'mixed-port: 27890\n', 'utf8');

    const snap = createSnapshot(sbxRt, sbxRt.rulesFile, 'sandbox-test');
    const snaps = listSnapshots(sbxRt);
    assert.equal(snaps.length, 1);
    assert.equal(snaps[0].id, snap.id);

    fs.writeFileSync(sbxRt.rulesFile, 'takeover_mode: tun\n', 'utf8');
    restoreSnapshotFiles(sbxRt, snap.id, sbxRt.rulesFile);
    assert.equal(fs.readFileSync(sbxRt.rulesFile, 'utf8'), 'takeover_mode: port_only\n');
  } finally {
    fs.rmSync(sbxDir, { recursive: true, force: true });
  }
});

test('cmdDesktop --status --sandbox and hub-ui v3.0 assets are wired properly', async () => {
  const st = await cmdDesktop(['--status', '--sandbox']);
  assert.equal(st.ok, true);
  assert.equal(st.action, 'desktop:status');
  assert.equal(st.sandbox, true);
  assert.equal(st.hubUrl, 'http://127.0.0.1:29091/');

  const html = fs.readFileSync(path.join(REPO_ROOT, 'hinet', 'hub-ui', 'index.html'), 'utf8');
  assert.ok(html.includes('id="sandboxBadge"'));
  assert.ok(html.includes('id="zashboardFrame"'));
  assert.ok(html.includes('id="btnAddSub"'));
  assert.ok(html.includes('id="simSamples"'));
});

test('decideKernelStartAction and getDesktopSpawnOptions handle adopt, stale cleanup, and window visibility', () => {
  assert.deepEqual(
    decideKernelStartAction({ apiOk: true, winPid: 12345, pidFileState: null, platform: 'win32' }),
    { mode: 'adopt', realPid: 12345, stalePid: null }
  );
  assert.deepEqual(
    decideKernelStartAction({ apiOk: false, winPid: 12345, pidFileState: null, platform: 'win32' }),
    { mode: 'cleanup_stale', realPid: null, stalePid: 12345 }
  );
  assert.deepEqual(
    decideKernelStartAction({ apiOk: false, winPid: null, pidFileState: null, platform: 'win32' }),
    { mode: 'fresh_start', realPid: null, stalePid: null }
  );
  assert.deepEqual(
    decideKernelStartAction({ apiOk: true, winPid: null, pidFileState: { alive: true, pid: 999 }, platform: 'linux' }),
    { mode: 'adopt', realPid: 999, stalePid: null }
  );

  assert.equal(getDesktopSpawnOptions(false).windowsHide, false);
  assert.equal(getDesktopSpawnOptions(true).windowsHide, true);
});

test('createDoctorCache caches within TTL, coalesces concurrent loads, and supports fresh/invalidate', async () => {
  let calls = 0;
  const cache = createDoctorCache(async () => {
    calls += 1;
    await new Promise((r) => setTimeout(r, 20));
    return { ok: true, seq: calls };
  }, 15000);

  // 并发请求合并为同一次 loader 调用
  const [r1, r2] = await Promise.all([cache.get(false), cache.get(false)]);
  assert.equal(calls, 1);
  assert.deepEqual(r1, { ok: true, seq: 1 });
  assert.deepEqual(r2, { ok: true, seq: 1 });

  // TTL 内命中缓存
  const r3 = await cache.get(false);
  assert.equal(calls, 1);
  assert.deepEqual(r3, { ok: true, seq: 1 });

  // fresh=true 强制刷新
  const r4 = await cache.get(true);
  assert.equal(calls, 2);
  assert.deepEqual(r4, { ok: true, seq: 2 });

  // invalidate 后下一次 get 触发重新加载
  cache.invalidate();
  const r5 = await cache.get(false);
  assert.equal(calls, 3);
  assert.deepEqual(r5, { ok: true, seq: 3 });
});

test('filterOrphanPids and countExtraNonSandboxHinetProcs protect live and sandbox listeners', () => {
  const procs = [
    { pid: 42080, listeningPorts: [19090, 17890] },
    { pid: 1001, listeningPorts: [] },
    { pid: 1002, listeningPorts: [] },
    { pid: 2909, listeningPorts: [29090, 27890] }
  ];

  assert.deepEqual(filterOrphanPids(procs, [42080]), [1001, 1002]);
  assert.deepEqual(filterOrphanPids(procs, []), [1001, 1002, 42080]);
  assert.equal(countExtraNonSandboxHinetProcs(procs), 2);
  assert.equal(countExtraNonSandboxHinetProcs([procs[0], procs[3]]), 0);
  assert.equal(countExtraNonSandboxHinetProcs([procs[0]]), 0);
  assert.equal(countExtraNonSandboxHinetProcs([]), 0);
});

test('v3.0.3 regression: direct-nameserver-follow-policy, localhost.sso360.cn loopback, HiChat3.0/feelgood, and URL simulateTarget', async () => {
  const repoRulesPath = path.join(REPO_ROOT, 'hinet', 'hinet-rules.yaml');
  const rulesCfg = loadRulesFile(repoRulesPath);
  assert.ok(rulesCfg.office_processes.includes('HiChat3.0.exe'));
  assert.ok(rulesCfg.feishu_domains.includes('feelgood.cn'));

  const opts = parseGenArgs([
    '--platform', 'windows',
    '--rules', repoRulesPath,
    '--skip-adapter-probe',
    '--no-sub'
  ]);
  const { cfg } = await generateConfig(opts);

  assert.equal(cfg.dns['direct-nameserver'], undefined);
  assert.equal(cfg.dns['direct-nameserver-follow-policy'], undefined);
  assert.ok(Array.isArray(cfg.dns.fallback) && cfg.dns.fallback.length >= 2);
  assert.ok(cfg.dns['nameserver-policy']['+.feishu.cn']);
  assert.ok(cfg.dns['nameserver-policy']['+.hisense.com']);

  const loopbackRule = 'DOMAIN-SUFFIX,localhost.sso360.cn,🔁 本机回环';
  const idxLoopback = cfg.rules.indexOf(loopbackRule);
  const idxSso = cfg.rules.indexOf('DOMAIN-SUFFIX,sso360.cn,🏢 办公内网');
  assert.ok(idxLoopback >= 0, 'main rules should contain localhost.sso360.cn loopback');
  assert.ok(idxSso > idxLoopback, 'localhost.sso360.cn loopback must precede sso360.cn office rule');

  assert.ok(cfg['sub-rules']['office-subrule'].includes(loopbackRule));
  assert.ok(cfg['sub-rules']['app-office-feishu-10820'].includes(loopbackRule));
  assert.ok(cfg.rules.includes('PROCESS-NAME,HiChat3.0.exe,🏢 办公内网'));
  assert.ok(cfg.rules.includes('DOMAIN-SUFFIX,feelgood.cn,🏢 办公内网'));
  assert.equal(cfg.rules.includes('DOMAIN-SUFFIX,doubao.com,🏢 办公内网'), false);
  assert.ok(cfg.rules.includes('DOMAIN-SUFFIX,52oranges.com,🌐 互联网直连'));

  assert.equal(extractSimulateTarget('https://hisense.feishu.cn/sheets/Y0oXsFrSlhaFP8tgT4Ec0vq3ned'), 'hisense.feishu.cn');
  assert.equal(extractSimulateTarget('hisense.feishu.cn:443/sheets/abc?x=1'), 'hisense.feishu.cn');

  const sim = simulateTraffic(
    rulesCfg,
    { officeIf: '办公', publicIf: 'NET', officeDns: ['10.10.2.1'] },
    { target: 'https://hisense.feishu.cn/sheets/Y0oXsFrSlhaFP8tgT4Ec0vq3ned' }
  );
  assert.equal(sim.layer, 'P5');
  assert.equal(sim.outboundGroup, '🏢 办公内网');
  assert.equal(sim.normalizedTarget, 'hisense.feishu.cn');
  assert.equal(sim.matchedRule, 'DOMAIN-SUFFIX,feishu.cn,🏢 办公内网');
});

test('P2 :10820 and P5 loopback alignment plus full 76-case routing-cases.yaml offline suite', () => {
  const repoRulesPath = path.join(REPO_ROOT, 'hinet', 'hinet-rules.yaml');
  const rulesCfg = loadRulesFile(repoRulesPath);
  const facts = { officeIf: '办公', publicIf: 'NET', officeDns: ['10.10.2.1'] };

  for (const target of ['http://127.0.0.1:19091/', 'http://localhost:8765/mcp', 'https://cb.localhost.sso360.cn:8443/']) {
    const r = simulateTraffic(rulesCfg, facts, { target, inPort: 10820 });
    assert.equal(r.layer, 'P2');
    assert.equal(r.outboundGroup, '🔁 本机回环');
    assert.equal(r.effectiveInterface, 'lo');
  }

  const p5Loop = simulateTraffic(rulesCfg, facts, { target: 'https://cb.localhost.sso360.cn/callback' });
  assert.equal(p5Loop.layer, 'P5');
  assert.equal(p5Loop.outboundGroup, '🔁 本机回环');
  assert.equal(p5Loop.effectiveInterface, 'lo');

  const doc = loadRoutingCases(path.join(REPO_ROOT, 'hinet', 'tests', 'routing-cases.yaml'));
  const report = evaluateOfflineCases({ cases: doc.cases, rulesCfg, facts });
  assert.ok(report.total >= 60, `expected >= 60 cases, got ${report.total}`);
  assert.equal(report.failed, 0);
  assert.equal(report.ok, true);
});

test('cn_anti_gfw vs company_direct presets, takeover modes, and block_quic_on_proxy toggle', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-modes-'));
  try {
    const makeCfg = async (overrides) => {
      const rf = path.join(tmpDir, 'rules.yaml');
      fs.writeFileSync(rf, YAML.stringify({
        takeover_mode: 'tun',
        profile_mode: 'company_direct',
        block_quic_on_proxy: false,
        ...overrides
      }), 'utf8');
      const opts = parseGenArgs(['--platform', 'windows', '--rules', rf, '--skip-adapter-probe', '--no-sub']);
      opts.providersDir = path.join(tmpDir, 'providers');
      return await generateConfig(opts);
    };

    const companyDirect = await makeCfg({ profile_mode: 'company_direct', takeover_mode: 'tun', block_quic_on_proxy: false });
    const antiGfw = await makeCfg({ profile_mode: 'cn_anti_gfw', takeover_mode: 'system_proxy', block_quic_on_proxy: true });
    const portOnly = await makeCfg({ takeover_mode: 'port_only' });

    assert.equal(companyDirect.cfg.tun.enable, true);
    assert.equal(antiGfw.cfg.tun.enable, false);
    assert.equal(portOnly.cfg.tun.enable, false);
    assert.ok(antiGfw.cfg.rules.includes('RULE-SET,gfw,🚀 海外代理'));
    assert.equal(companyDirect.cfg.rules.includes('RULE-SET,gfw,🚀 海外代理'), false);
    assert.ok(antiGfw.cfg.rules.includes('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'));
    assert.equal(companyDirect.cfg.rules.includes('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'), false);
    assert.equal(companyDirect.cfg.dns['direct-nameserver'], undefined);
    assert.ok(antiGfw.cfg.dns.fallback.length >= 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('mergeEditableRules validation and hub-server v3.1 APIs integration test', async () => {
  assert.throws(
    () => mergeEditableRules({ dns: { public_nameservers: ['223.5.5.5'] } }, { dns: { public_nameservers: [] } }),
    /public_nameservers/
  );
  assert.throws(
    () => mergeEditableRules({ tun: { mtu: 1400 } }, { tun: { mtu: 900 } }),
    /mtu/
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-hub-int-'));
  const rulesFile = path.join(tmpDir, 'rules.yaml');
  fs.copyFileSync(path.join(REPO_ROOT, 'hinet', 'hinet-rules.yaml'), rulesFile);
  const configFile = path.join(tmpDir, 'runtime-config.yaml');
  fs.writeFileSync(configFile, YAML.stringify({
    dns: {
      'enhanced-mode': 'redir-host',
      'respect-rules': true,
      listen: '127.0.0.1:15353',
      fallback: ['https://1.1.1.1/dns-query#🚀 海外代理'],
      'nameserver-policy': { '+.feishu.cn': ['10.10.2.1#办公'] }
    }
  }), 'utf8');

  const rt = {
    ...getRuntimePaths(tmpDir),
    rulesFile,
    configFile,
    isSandbox: true
  };
  const handle = await startHubServer({
    port: 0,
    ctlAddr: '127.0.0.1:59998',
    rulesFile,
    rt,
    skipSysProxy: true,
    forceDisableTun: true
  });
  const addr = handle.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const ov = await (await fetch(`${baseUrl}/api/overview`)).json();
    assert.equal(ov.ok, true);
    assert.equal(ov.runtimeDnsSummary.directNameserverRemoved, true);
    assert.equal(ov.runtimeDnsSummary.fallbackCount, 1);

    const cfgRes = await (await fetch(`${baseUrl}/api/config`)).json();
    assert.equal(cfgRes.ok, true);

    const badMtu = await fetch(`${baseUrl}/api/config/dry-run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ config: { tun: { mtu: 1000 } } })
    });
    assert.equal(badMtu.ok, false);

    const simRes = await (await fetch(`${baseUrl}/api/simulate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: 'https://linux.do/' })
    })).json();
    assert.equal(simRes.ok, true);
    assert.equal(simRes.result.layer, 'P6');

    const verifyRes = await (await fetch(`${baseUrl}/api/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ live: true, category: 'ncsi' })
    })).json();
    assert.equal(verifyRes.ok, true);
    assert.equal(verifyRes.sandboxSkippedLive, true);
    assert.equal(verifyRes.offline.passed, 2);

    const connRes = await (await fetch(`${baseUrl}/api/connections/summary`)).json();
    assert.equal(connRes.ok, true);
    assert.ok(Array.isArray(connRes.connections));

    const badOrigin = await fetch(`${baseUrl}/api/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example.com' },
      body: JSON.stringify({ live: false })
    });
    assert.equal(badOrigin.status, 403);
  } finally {
    await handle.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('verify-routing-cases parseCurlWriteout and validateCurlMetrics enforce anti-poisoning and latency guards', () => {
  const m = parseCurlWriteout('code=403 ip=104.244.46.57 tls=0.000 total=6.012');
  assert.equal(m.httpCode, 403);
  assert.equal(m.remoteIp, '104.244.46.57');
  assert.equal(m.totalTimeSec, 6.012);

  const errs = validateCurlMetrics(m, {
    expectHttpCodes: [200, 403],
    forbidRemoteIpPattern: '104\\.244\\.46\\.57',
    maxTotalSec: 4
  });
  assert.equal(errs.length, 2);
  assert.ok(errs.some((e) => e.includes('forbidden pattern')));
  assert.ok(errs.some((e) => e.includes('maxTotalSec')));

  const good = parseCurlWriteout('code=200 ip=172.66.166.61 tls=0.250 total=0.410');
  assert.deepEqual(validateCurlMetrics(good, {
    expectHttpCodes: [200, 403],
    forbidRemoteIpPattern: '104\\.244\\.46\\.57',
    maxTotalSec: 4
  }), []);
});

test('matchesLogDestinationHost only matches destination host after -->', () => {
  const feishuSrc127 = 'time="2026-12-11T21:08:54+08:00" level=info msg="[TCP] 127.0.0.1:61918 --> api100-eeft-mixed-quic-v6-lf.feishu.cn:443 match Match using 🏢 办公内网"';
  assert.equal(matchesLogDestinationHost(feishuSrc127, '127.0.0.1'), false);

  const dest127 = 'time="2026-12-11T21:08:54+08:00" level=info msg="[TCP] 198.18.0.1:50000 --> 127.0.0.1:19091 match Match using 🔁 本机回环"';
  assert.equal(matchesLogDestinationHost(dest127, '127.0.0.1'), true);

  const destLinuxdo = 'time="2026-12-11T21:08:54+08:00" level=info msg="[TCP] 198.18.0.1:49611(curl.exe) --> linux.do:443 match Match using 🚀 海外代理"';
  assert.equal(matchesLogDestinationHost(destLinuxdo, 'linux.do'), true);

  const destSub = 'time="2026-12-11T21:08:54+08:00" level=info msg="[TCP] 198.18.0.1:50001 --> 127.0.0.1.example.com:443 match Match using 🚀 海外代理"';
  assert.equal(matchesLogDestinationHost(destSub, '127.0.0.1'), false);
});
