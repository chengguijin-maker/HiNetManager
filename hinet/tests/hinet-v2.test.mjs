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
  buildSafePaths,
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
import { checkPidAliveWith } from '../core/sys.mjs';
import { buildSysProxyCliArgs, DEFAULT_BYPASS_LIST, splitHostPort } from '../sysproxy.mjs';
import {
  evaluateOfflineCases,
  loadRoutingCases,
  matchesLogDestinationHost,
  parseCurlWriteout,
  runLiveProbes,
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
  rulesCfg.office_processes = ['Feishu.exe'];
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
  assert.ok(html.includes('id="view-overview"'));
  assert.ok(html.includes('id="btnAddSub"'));
  assert.ok(html.includes('id="stepsBar"'));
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

test('v3.0.3 regression: direct-nameserver-follow-policy, localhost.sso360.cn loopback, on-demand find-process-mode, and URL simulateTarget', async () => {
  const repoRulesPath = path.join(REPO_ROOT, 'hinet', 'hinet-rules.yaml');
  const rulesCfg = loadRulesFile(repoRulesPath);
  assert.deepEqual(rulesCfg.office_processes, []);
  assert.equal(rulesCfg.tun.disable_icmp_forwarding, true);
  assert.ok(rulesCfg.feishu_domains.includes('feelgood.cn'));

  const opts = parseGenArgs([
    '--platform', 'windows',
    '--rules', repoRulesPath,
    '--skip-adapter-probe',
    '--no-sub'
  ]);
  const { cfg } = await generateConfig(opts);

  assert.equal(cfg['find-process-mode'], 'off');
  assert.equal(cfg.tun['disable-icmp-forwarding'], true);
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
  assert.equal(cfg.rules.some((r) => r.startsWith('PROCESS-NAME,')), false);
  assert.ok(cfg.rules.includes('DOMAIN-SUFFIX,feelgood.cn,🏢 办公内网'));
  assert.equal(cfg.rules.includes('DOMAIN-SUFFIX,doubao.com,🏢 办公内网'), false);
  assert.ok(cfg.rules.includes('DOMAIN-SUFFIX,52oranges.com,🌐 互联网直连'));

  // 显式配置了进程规则时，自动开启 find-process-mode: strict
  const tmpProcDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-proc-on-'));
  try {
    const procRulesPath = path.join(tmpProcDir, 'rules.yaml');
    fs.writeFileSync(procRulesPath, 'office_processes:\n  - HiChat3.0.exe\ntun:\n  disable_icmp_forwarding: false\n', 'utf8');
    const procGen = await generateConfig(parseGenArgs(['--platform', 'windows', '--rules', procRulesPath, '--skip-adapter-probe', '--no-sub']));
    assert.equal(procGen.cfg['find-process-mode'], 'strict');
    assert.equal(procGen.cfg.tun['disable-icmp-forwarding'], false);
    assert.ok(procGen.cfg.rules.includes('PROCESS-NAME,HiChat3.0.exe,🏢 办公内网'));
  } finally {
    fs.rmSync(tmpProcDir, { recursive: true, force: true });
  }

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

test('v4.0: /api/schema, non-blocking /api/overview (<100ms), /api/doctor, PUT /api/proxies/:group', async () => {
  const http = await import('node:http');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-v4-'));
  const rt = getRuntimePaths(tmpDir);
  fs.copyFileSync(path.join(REPO_ROOT, 'hinet', 'hinet-rules.yaml'), rt.rulesFile);

  let switched = null;
  const mockKernel = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && u.pathname === '/version') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ meta: true, version: 'mock' }));
    }
    if (req.method === 'GET' && u.pathname === '/proxies') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ proxies: { '🚀 海外代理': { now: '⚡ 自动测速', all: ['🌐 互联网直连', '⚡ 自动测速'] } } }));
    }
    if (req.method === 'PUT' && u.pathname.startsWith('/proxies/')) {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      switched = { group: decodeURIComponent(u.pathname.slice('/proxies/'.length)), body: JSON.parse(Buffer.concat(chunks).toString('utf8')) };
      res.writeHead(204);
      return res.end();
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ providers: {} }));
  });
  await new Promise((r) => mockKernel.listen(0, '127.0.0.1', r));
  const kPort = mockKernel.address().port;

  const hub = await startHubServer({
    host: '127.0.0.1',
    port: 0,
    rt,
    genOpts: parseGenArgs(['--no-sub', '--skip-adapter-probe', '--rules', rt.rulesFile]),
    ctlAddr: `127.0.0.1:${kPort}`,
  });

  try {
    const base = `http://127.0.0.1:${hub.port}`;
    const schemaRes = await (await fetch(`${base}/api/schema`)).json();
    assert.equal(schemaRes.ok, true);
    assert.equal(schemaRes.schema.takeoverModes.length, 3);
    assert.equal(schemaRes.schema.tunStacks.length, 3);
    assert.equal(schemaRes.schema.ruleLayers.length, 6);

    const st = await (await fetch(`${base}/api/status`)).json();
    assert.equal(st.ok, true);
    assert.equal(st.kernelReachable, true);
    assert.equal(st.status.webuiUrl, `http://127.0.0.1:${kPort}/ui/`);
    assert.equal(st.kernel.proxies, undefined, '/api/status must stay lightweight without proxies payload');

    const t0 = Date.now();
    const ov = await (await fetch(`${base}/api/overview`)).json();
    const elapsed = Date.now() - t0;
    assert.equal(ov.ok, true);
    assert.ok(elapsed < 100, `/api/overview took ${elapsed}ms (>=100ms)`);
    assert.equal(ov.status.wsBaseUrl, `ws://127.0.0.1:${kPort}`);
    assert.ok(ov.doctorSummary);
    assert.equal(ov.kernel.overseasNow, '⚡ 自动测速');
    assert.ok(ov.kernel.proxies['🚀 海外代理']);

    const docRes = await (await fetch(`${base}/api/doctor`)).json();
    assert.equal(docRes.ok, true);
    assert.equal(docRes.doctor.action, 'doctor');

    const putRes = await (await fetch(`${base}/api/proxies/${encodeURIComponent('🚀 海外代理')}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: '🌐 互联网直连' }),
    })).json();
    assert.equal(putRes.ok, true);
    assert.equal(switched.group, '🚀 海外代理');
    assert.equal(switched.body.name, '🌐 互联网直连');
  } finally {
    await hub.close();
    await new Promise((r) => mockKernel.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v4.0: generateConfig supports tun.stack=mixed', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-mixed-'));
  const rulesPath = path.join(tmpDir, 'rules.yaml');
  fs.writeFileSync(rulesPath, 'takeover_mode: tun\ntun:\n  stack: mixed\n  mtu: 1400\n', 'utf8');
  try {
    const { cfg } = await generateConfig(parseGenArgs(['--no-sub', '--skip-adapter-probe', '--platform', 'windows', '--rules', rulesPath]));
    assert.equal(cfg.tun.enable, true);
    assert.equal(cfg.tun.stack, 'mixed');
    assert.equal(cfg.tun.mtu, 1400);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v4.0: buildSafePaths includes sandboxDir, providersDir, rulesDir, appCache, and uiDir', () => {
  const sb = getRuntimePaths('/tmp/hinet-sb-test');
  const sp = buildSafePaths(sb, { uiDir: '/tmp/custom-ui' });
  assert.ok(sp.includes(sb.sandboxDir));
  assert.ok(sp.includes(sb.providersDir));
  assert.ok(sp.includes(sb.rulesDir));
  assert.ok(sp.includes(sb.uiDir));
  assert.ok(sp.includes('/tmp/custom-ui'));
});

test('v4.0: buildSafePaths includes non-sandbox tmpDir and configFile dir for PUT /configs hot reload', () => {
  const rt = getRuntimePaths();
  const sp = buildSafePaths(rt, { out: '/tmp/custom-out/runtime-config.yaml' }).split(path.delimiter);
  assert.ok(sp.includes(rt.tmpDir), `SAFE_PATHS must include tmpDir: ${rt.tmpDir}`);
  assert.ok(sp.includes(path.dirname(rt.configFile)), `SAFE_PATHS must include configFile dir: ${path.dirname(rt.configFile)}`);
  assert.ok(sp.includes('/tmp/custom-out'), 'SAFE_PATHS must include explicit --out parent dir');
});

test('v4.0: buildSysProxyCliArgs uses getlantern sysproxy-cmd on/off format (never global/set)', () => {
  assert.deepEqual(buildSysProxyCliArgs('on', '127.0.0.1', '17890'), ['on', '127.0.0.1', '17890']);
  assert.deepEqual(buildSysProxyCliArgs('off', '127.0.0.1', '17890'), ['off', '127.0.0.1', '17890']);
  assert.throws(() => buildSysProxyCliArgs('global', '127.0.0.1', '17890'), /无效 sysproxy 动作/);
  assert.throws(() => buildSysProxyCliArgs('set', '127.0.0.1', '17890'), /无效 sysproxy 动作/);
});

test('v4.0: checkPidAliveWith treats EPERM as alive (elevated Windows process) and ESRCH as dead', () => {
  assert.equal(checkPidAliveWith(1234, () => {}), true);
  assert.equal(checkPidAliveWith(1234, () => { const e = new Error('EPERM'); e.code = 'EPERM'; throw e; }), true);
  assert.equal(checkPidAliveWith(1234, () => { const e = new Error('ESRCH'); e.code = 'ESRCH'; throw e; }), false);
  assert.equal(checkPidAliveWith(0, () => {}), false);
});

test('v4.0: runLiveProbes uses probeTarget, checks bypass_tun_ip leak, and validates expectOutboundLog/expectLogPattern', async () => {
  const http = await import('node:http');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-live-probe-'));
  const logFile = path.join(tmpDir, 'HiNetManager.log');
  fs.writeFileSync(logFile, '');

  const curlCommands = [];
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && u.pathname === '/dns/query') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ Answer: [{ data: '172.16.1.10' }] }));
      return;
    }
    if (req.method === 'POST' && u.pathname === '/mcp') {
      const chunks = [];
      for await (const ch of req) chunks.push(ch);
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const cmd = body?.params?.arguments?.command || '';
      curlCommands.push(cmd);
      if (cmd.includes('leaked.hisense.com')) {
        fs.appendFileSync(logFile, 'time="2026-12-12T12:20:00+08:00" level=info msg="[TCP] 198.18.0.1:1234 --> leaked.hisense.com:443 match Match using 🏢 办公内网"\n');
      } else if (cmd.includes('ok-out.example.com')) {
        fs.appendFileSync(logFile, 'time="2026-12-12T12:20:01+08:00" level=info msg="[TCP] 198.18.0.1:1235 --> ok-out.example.com:443 match Match using 🚀 海外代理"\n');
      } else if (cmd.includes('bad-out.example.com')) {
        fs.appendFileSync(logFile, 'time="2026-12-12T12:20:02+08:00" level=info msg="[TCP] 198.18.0.1:1236 --> bad-out.example.com:443 match Match using 🌐 互联网直连"\n');
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ result: { content: [{ text: 'code=302 ip=172.16.1.10 tls=0.100 total=0.200' }] } }));
      return;
    }
    res.writeHead(404).end();
  });

  try {
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    const ctlAddr = `127.0.0.1:${port}`;
    const mcpUrl = `http://127.0.0.1:${port}/mcp`;

    const cases = [
      {
        id: 'probe-target-bypass-ok',
        category: 'office_domain',
        target: 'https://mail.hisense.com/coremail/XT/index.jsp',
        liveProbe: { enabled: true, mode: 'bypass_tun_ip', probeTarget: 'https://mail.hisense.com/', expectDnsPattern: '^172\\.16\\.', expectHttpCodes: [200, 302] }
      },
      {
        id: 'bypass-leaked',
        category: 'office_domain',
        target: 'https://leaked.hisense.com/',
        liveProbe: { enabled: true, mode: 'bypass_tun_ip', expectHttpCodes: [200, 302] }
      },
      {
        id: 'outbound-log-ok',
        category: 'overseas_ai_vps',
        target: 'https://ok-out.example.com/',
        liveProbe: { enabled: true, mode: 'tun', expectHttpCodes: [302], expectOutboundLog: '🚀 海外代理', expectLogPattern: 'ok-out\\.example\\.com:443' }
      },
      {
        id: 'outbound-log-mismatch',
        category: 'overseas_ai_vps',
        target: 'https://bad-out.example.com/',
        liveProbe: { enabled: true, mode: 'tun', expectHttpCodes: [302], expectOutboundLog: '🚀 海外代理' }
      }
    ];

    const res = await runLiveProbes({ cases, logPath: logFile, ctlAddr, mcpUrl });
    assert.equal(res.total, 4);
    assert.equal(res.passed, 2);
    assert.equal(res.failed, 2);
    assert.equal(res.ok, false);
    assert.ok(curlCommands[0].includes('"https://mail.hisense.com/"'));
    assert.ok(!curlCommands[0].includes('coremail/XT/index.jsp'));

    const leaked = res.details.find((d) => d.id === 'bypass-leaked');
    assert.equal(leaked.ok, false);
    assert.ok(leaked.errors.some((e) => e.includes('bypass_tun_ip unexpectedly logged in kernel')));

    const outOk = res.details.find((d) => d.id === 'outbound-log-ok');
    assert.equal(outOk.ok, true);

    const outBad = res.details.find((d) => d.id === 'outbound-log-mismatch');
    assert.equal(outBad.ok, false);
    assert.ok(outBad.errors.some((e) => e.includes('日志出站未匹配 🚀 海外代理')));
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v4.0: subscriptions filter/exclude_filter emit to proxy-providers and mergeEditableRules validates subscriptions & app_listeners', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-sub-edit-'));
  const rulesPath = path.join(tmpDir, 'hinet-rules.yaml');
  try {
    const base = YAML.parse(fs.readFileSync(path.join(REPO_ROOT, 'hinet', 'hinet-rules.yaml'), 'utf8'));
    base.subscriptions = [
      { id: 'sub-a', name: '机场A', enabled: true, url: 'https://sub.example.com/secret-token-123', interval: 7200, prefix: '[A] ', filter: '香港|日本', exclude_filter: '剩余|到期' },
    ];
    fs.writeFileSync(rulesPath, YAML.stringify(base, { lineWidth: 0 }), 'utf8');

    const loaded = loadRulesFile(rulesPath);
    assert.equal(loaded.subscriptions[0].filter, '香港|日本');
    assert.equal(loaded.subscriptions[0].exclude_filter, '剩余|到期');

    const { cfg } = await generateConfig(parseGenArgs(['--skip-adapter-probe', '--platform', 'windows', '--rules', rulesPath, '--out', path.join(tmpDir, 'out.yaml')]));
    assert.equal(cfg['proxy-providers']['sub-a'].filter, '香港|日本');
    assert.equal(cfg['proxy-providers']['sub-a']['exclude-filter'], '剩余|到期');
    assert.equal(cfg['proxy-providers']['sub-a'].override['additional-prefix'], '[A] ');

    // 1. 改名称/间隔/前缀/过滤，留空 url 保留原 url，清空 exclude_filter
    const keptUrl = mergeEditableRules(base, {
      subscriptions: [{ id: 'sub-a', name: '机场A-改', enabled: true, sourceType: 'url', url: '', interval: 21600, prefix: '[B] ', filter: '新加坡', exclude_filter: '' }],
    });
    assert.equal(keptUrl.subscriptions[0].url, 'https://sub.example.com/secret-token-123');
    assert.equal(keptUrl.subscriptions[0].interval, 21600);
    assert.equal(keptUrl.subscriptions[0].prefix, '[B] ');
    assert.equal(keptUrl.subscriptions[0].filter, '新加坡');
    assert.equal(keptUrl.subscriptions[0].exclude_filter, undefined);

    // 2. url -> cred_id 互切清除旧 url
    const switchedToCred = mergeEditableRules(keptUrl, {
      subscriptions: [{ id: 'sub-a', name: '机场A-凭据', enabled: true, sourceType: 'cred', cred_id: 'my_sub_cred', field: 'url', interval: 3600 }],
    });
    assert.equal(switchedToCred.subscriptions[0].cred_id, 'my_sub_cred');
    assert.equal(switchedToCred.subscriptions[0].field, 'url');
    assert.equal(switchedToCred.subscriptions[0].url, undefined);

    // 3. cred_id -> url 互切清除旧 cred_id
    const switchedToUrl = mergeEditableRules(switchedToCred, {
      subscriptions: [{ id: 'sub-a', name: '机场A-新URL', enabled: true, sourceType: 'url', url: 'https://new.example.com/sub', interval: 3600 }],
    });
    assert.equal(switchedToUrl.subscriptions[0].cred_id, '');
    assert.equal(switchedToUrl.subscriptions[0].url, 'https://new.example.com/sub');

    // 4. 非法 interval 拦截
    assert.throws(() => mergeEditableRules(base, {
      subscriptions: [{ id: 'sub-a', name: 'x', sourceType: 'url', url: 'https://a.test', interval: 30 }],
    }), /interval 必须为 >= 60 的整数/);
    assert.throws(() => mergeEditableRules(base, {
      subscriptions: [{ id: 'sub-a', name: 'x', sourceType: 'url', url: 'https://a.test', interval: 120.5 }],
    }), /interval 必须为 >= 60 的整数/);

    // 5. app_listeners 端口重复与非法端口拦截
    assert.throws(() => mergeEditableRules(base, {
      app_listeners: [
        { name: '专道1', port: 10820, target: '🏢 办公内网' },
        { name: '专道2', port: 10820, target: '🚀 海外代理' },
      ],
    }), /app_listeners 端口重复: 10820/);
    assert.throws(() => mergeEditableRules(base, {
      app_listeners: [{ name: '专道1', port: 70000, target: '🏢 办公内网' }],
    }), /port 必须为 1\.\.65535 的整数/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('mergeEditableRules shallow-merges tun/dns/sniffer/custom and preserves tun.disable_icmp_forwarding', async () => {
  const existing = {
    tun: { enable: true, stack: 'mixed', mtu: 1400, disable_icmp_forwarding: true },
    dns: { enhanced_mode: 'redir-host', listen: '127.0.0.1:15353', public_nameservers: ['223.5.5.5'] },
    sniffer: { enable: true, skip_domains: ['Mijia Cloud'] },
    custom: { direct: ['52oranges.com'], proxy: [], office: [] },
  };

  // 1. patch.tun 省略 disable_icmp_forwarding 时保留原值 true；patch.dns 省略 listen 时保留 listen
  const merged1 = mergeEditableRules(existing, {
    tun: { mtu: 1450 },
    dns: { public_nameservers: ['119.29.29.29'] },
  });
  assert.equal(merged1.tun.mtu, 1450);
  assert.equal(merged1.tun.disable_icmp_forwarding, true);
  assert.equal(merged1.dns.listen, '127.0.0.1:15353');
  assert.deepEqual(merged1.dns.public_nameservers, ['119.29.29.29']);

  // 2. 显式传入 disable_icmp_forwarding: false 时允许关闭
  const merged2 = mergeEditableRules(existing, { tun: { disable_icmp_forwarding: false } });
  assert.equal(merged2.tun.disable_icmp_forwarding, false);

  // 3. 两侧均未提供 disable_icmp_forwarding 时默认保底 true
  const merged3 = mergeEditableRules({ tun: { mtu: 1400 } }, { tun: { stack: 'gvisor' } });
  assert.equal(merged3.tun.disable_icmp_forwarding, true);
  assert.equal(merged3.tun.mtu, 1400);

  // 4. Schema 与 WebUI 完整暴露 tun.disable_icmp_forwarding
  const { HINET_SCHEMA } = await import('../schema.mjs');
  assert.ok(HINET_SCHEMA.fieldHints['tun.disable_icmp_forwarding']);
  const html = fs.readFileSync(path.join(REPO_ROOT, 'hinet', 'hub-ui', 'index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(REPO_ROOT, 'hinet', 'hub-ui', 'app.js'), 'utf8');
  assert.match(html, /chkTunDisableIcmp/);
  assert.match(html, /disable_icmp_forwarding/);
  assert.match(appJs, /chkTunDisableIcmp/);
  assert.match(appJs, /disable_icmp_forwarding/);
});

test('cmdSpawnDetached spawns process, writes log, and removes spec file', async () => {
  const { cmdSpawnDetached } = await import('../core/lifecycle.mjs');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-spawn-'));
  try {
    const specPath = path.join(tmpDir, 'spec.json');
    const logFile = path.join(tmpDir, 'logs', 'child.log');
    fs.writeFileSync(specPath, JSON.stringify({
      binPath: process.execPath,
      args: ['-e', 'console.log("spawn-detached-ok")'],
      logFile,
      safePaths: tmpDir,
    }), 'utf8');
    const res = cmdSpawnDetached(specPath);
    assert.equal(res.ok, true);
    assert.ok(Number.isInteger(res.pid) && res.pid > 0);
    assert.equal(fs.existsSync(specPath), false);
    for (let i = 0; i < 20; i += 1) {
      if (fs.existsSync(logFile) && fs.readFileSync(logFile, 'utf8').includes('spawn-detached-ok')) break;
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.match(fs.readFileSync(logFile, 'utf8'), /spawn-detached-ok/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('elevated launch command avoids -Wait blocking Hub startup and ensureDesktopTrayRunning launches minimized tray', async () => {
  const mod = await import('../core/lifecycle.mjs');
  assert.equal(typeof mod.buildElevatedLaunchPsCmd, 'function');
  const psCmd = mod.buildElevatedLaunchPsCmd('C:\\node.exe', 'D:\\Apps\\HiNetManager\\hinet\\hinet-ctl.mjs', 'C:\\dev\\tmp\\spec.json');
  assert.match(psCmd, /-Verb RunAs/);
  assert.match(psCmd, /-WindowStyle Hidden/);
  assert.equal(/\s-Wait(\s|$)/.test(psCmd), false, 'elevated Start-Process must not use -Wait (blocks 15s before 19091 Hub starts)');

  assert.equal(typeof mod.ensureDesktopTrayRunning, 'function');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-tray-'));
  try {
    const fakeExe = path.join(tmpDir, 'HiNetDesktop.exe');
    fs.writeFileSync(fakeExe, 'stub');
    const spawned = [];
    const rt = { sandbox: false, tmpDir };
    const r1 = mod.ensureDesktopTrayRunning(rt, 19091, {
      platform: 'win32',
      desktopExe: fakeExe,
      findDesktopCount: () => 0,
      spawnFn: (exe, args, opts) => { spawned.push({ exe, args, opts }); return { pid: 54321, unref() {} }; },
    });
    assert.equal(r1.started, true);
    assert.equal(r1.pid, 54321);
    assert.equal(spawned.length, 1);
    assert.deepEqual(spawned[0].args, ['--hub-url', 'http://127.0.0.1:19091/', '--minimized']);

    const r2 = mod.ensureDesktopTrayRunning(rt, 19091, {
      platform: 'win32',
      desktopExe: fakeExe,
      findDesktopCount: () => 1,
      spawnFn: () => { throw new Error('should not spawn when already running'); },
    });
    assert.equal(r2.alreadyRunning, true);

    const r3 = mod.ensureDesktopTrayRunning({ sandbox: true, tmpDir }, 29091, {
      platform: 'win32',
      desktopExe: fakeExe,
      findDesktopCount: () => 0,
      spawnFn: () => { throw new Error('should not spawn in sandbox'); },
    });
    assert.equal(r3.skipped, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const desktopMain = fs.readFileSync(path.join(REPO_ROOT, 'desktop', 'main.go'), 'utf8');
  const desktopWin32 = fs.readFileSync(path.join(REPO_ROOT, 'desktop', 'win32_tray.go'), 'utf8');
  assert.match(desktopWin32, /RegisterWindowMessageW/, 'win32_tray.go must bind RegisterWindowMessageW');
  assert.match(desktopMain, /TaskbarCreated/, 'desktop/main.go must listen for TaskbarCreated to recover tray after explorer restart');
  assert.ok(desktopMain.includes('api/status'), 'desktop tray must poll lightweight /api/status instead of full /api/overview');
  assert.ok(desktopMain.includes('api/overview'), 'desktop tray must fall back to /api/overview for older hubs');
  assert.match(desktopMain, /if\s+!shellNotifyIcon\(nimModify,\s*&nid\)/, 'updateTrayVisual must fallback to nimAdd when nimModify fails');
});

test('degraded single-NIC is fail-closed: office DNS REFUSED and office egress REJECT', async () => {
  const rulesPath = path.join(REPO_ROOT, 'hinet', 'hinet-rules.yaml');
  const facts = { officeIf: '办公', publicIf: 'NET', officeDns: [], degradedSingleNic: true };
  const gen = await generateConfig({
    ...parseGenArgs(['--no-sub', '--platform', 'windows', '--skip-adapter-probe', '--rules', rulesPath]),
    facts,
  });
  const cfg = gen.cfg;
  assert.equal(gen.summary.officeFailClosed, true);
  assert.deepEqual(cfg.dns['nameserver-policy']['+.hisense.com'], ['rcode://refused']);
  assert.deepEqual(cfg.dns['nameserver-policy']['+.feishu.cn'], ['rcode://refused']);
  assert.notEqual(cfg.dns['nameserver-policy']['+.hisense.com'][0], `223.5.5.5#NET`);
  assert.equal(cfg.proxies.find((p) => p.name === '🏢 办公内网').type, 'reject');
  const officeExit = cfg['proxy-groups'].find((g) => g.name === '🏢 办公出口');
  assert.deepEqual(officeExit.proxies, ['🏢 办公内网']);

  const rulesCfg = loadRulesFile(rulesPath);
  const sim = simulateTraffic(rulesCfg, facts, { target: 'hisense.feishu.cn' });
  assert.equal(sim.outboundGroup, 'REJECT');
  assert.equal(sim.dnsUpstream, 'rcode://refused');
  assert.equal(sim.effectiveInterface, 'none');
  const lanSim = simulateTraffic(rulesCfg, facts, { target: 'www.google.com', inPort: 10820 });
  assert.equal(lanSim.outboundGroup, 'REJECT');
});

test('listen_host overrides allow_lan wildcard binding for proxy and listeners', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-listen-'));
  try {
    const rulesPath = path.join(tmpDir, 'rules.yaml');
    fs.writeFileSync(rulesPath, `
allow_lan: true
listen_host: 127.0.0.1
app_listeners:
  - name: test-hook
    port: 18888
    listen_host: 127.0.0.2
    target: "🏢 办公内网"
`, 'utf8');
    const gen = await generateConfig({
      ...parseGenArgs(['--no-sub', '--platform', 'windows', '--skip-adapter-probe', '--rules', rulesPath]),
      facts: { officeIf: '办公', publicIf: 'NET', officeDns: ['10.10.2.1'] },
    });
    assert.equal(gen.cfg['allow-lan'], true);
    assert.equal(gen.cfg['bind-address'], '127.0.0.1');
    assert.ok(gen.cfg.listeners.every((l) => l.name === 'test-hook' ? l.listen === '127.0.0.2' : l.listen === '127.0.0.1'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('rotateLogIfNeeded rotates oversized log and keeps N backups', async () => {
  const { rotateLogIfNeeded } = await import('../core/lifecycle.mjs');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-logrot-'));
  try {
    const logFile = path.join(tmpDir, 'kernel.log');
    fs.writeFileSync(logFile, 'x'.repeat(200));
    assert.equal(rotateLogIfNeeded(logFile, { maxBytes: 100, keep: 2 }), true);
    assert.equal(fs.existsSync(logFile), false);
    assert.equal(fs.existsSync(`${logFile}.1`), true);
    fs.writeFileSync(logFile, 'y'.repeat(50));
    assert.equal(rotateLogIfNeeded(logFile, { maxBytes: 100, keep: 2 }), false);
    fs.writeFileSync(logFile, 'z'.repeat(200));
    assert.equal(rotateLogIfNeeded(logFile, { maxBytes: 100, keep: 2 }), true);
    assert.equal(fs.existsSync(`${logFile}.1`), true);
    assert.equal(fs.existsSync(`${logFile}.2`), true);
    assert.equal(fs.existsSync(`${logFile}.3`), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
