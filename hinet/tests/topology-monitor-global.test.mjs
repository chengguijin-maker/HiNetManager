import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import YAML from 'yaml';
import {
  collectExcludedProxyServers,
  FORBIDDEN_GLOBAL_TARGETS,
  generateConfig,
  GLOBAL_PROXY_GROUP,
  loadRulesFile,
  parseGenArgs,
  simulateTraffic,
  validateGlobalProxyTarget,
} from '../core/config.mjs';
import {
  classifyError,
  computeAmplificationRatio,
  computeApdex,
  computeJitter,
  computeMad,
  computePhaseBreakdown,
  computeStatsSummary,
  percentile,
} from '../core/monitor-stats.mjs';
import { createMonitorStore } from '../core/monitor-store.mjs';
import {
  createMonitorEngine,
  probeHttpTarget,
  probeTcpTarget,
  validateMonitorConfig,
} from '../core/monitor-engine.mjs';
import { buildTopology } from '../core/topology.mjs';
import { getRuntimePaths } from '../core/lifecycle.mjs';
import { mergeEditableRules, startHubServer } from '../hub-server.mjs';

test('monitor-stats: exact nearest-rank percentiles, P55, jitter, MAD, IQR, Apdex, amplification ratio', () => {
  const vals = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
  assert.equal(percentile(vals, 0.5), 50);
  assert.equal(percentile(vals, 0.55), 60);
  assert.equal(percentile(vals, 0.75), 80);
  assert.equal(percentile(vals, 0.9), 90);
  assert.equal(percentile(vals, 0.95), 100);
  assert.equal(percentile(vals, 0.99), 100);
  assert.equal(percentile([], 0.5), null);

  assert.equal(computeJitter([]), null);
  assert.equal(computeJitter([10]), 0);
  assert.ok(computeJitter([10, 26, 10, 26]) > 0);

  assert.equal(computeMad([10, 20, 30, 40, 50], 30), 10);
  assert.equal(computeApdex([100, 200, 500, 2000], 1, 300), 0.5);
  assert.equal(computeAmplificationRatio(400, 100), 4);
  assert.equal(computeAmplificationRatio(400, 0.5), null);
  assert.equal(computeAmplificationRatio(null, 100), null);

  assert.equal(classifyError(null, 200), 'ok');
  assert.equal(classifyError(null, 502), 'http_status');
  assert.equal(classifyError(Object.assign(new Error('getaddrinfo ENOTFOUND x'), { code: 'ENOTFOUND' })), 'dns');
  assert.equal(classifyError(Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' })), 'tcp_refused');
  assert.equal(classifyError(Object.assign(new Error('TLS handshake failed'), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' })), 'tls');
  assert.equal(classifyError(Object.assign(new Error('proxy connect failed'), { code: 'PROXY_ERR' })), 'proxy_err');

  const samples = [
    ...vals.map((v, i) => ({
      layer: 'tcp',
      ok: true,
      totalMs: 25,
      reusedSocket: false,
      errorClass: 'ok',
      epochMs: 1000 + i * 1000,
    })),
    ...vals.map((v, i) => ({
      layer: 'http',
      ok: true,
      totalMs: v,
      dnsMs: 5,
      tcpMs: 20,
      tlsMs: 30,
      ttfbMs: v - 10,
      reusedSocket: false,
      errorClass: 'ok',
      epochMs: 1000 + i * 1000,
    })),
    { layer: 'http', ok: false, errorClass: 'timeout', totalMs: 5000, epochMs: 12000 },
  ];
  const summary = computeStatsSummary(samples);
  assert.equal(summary.sampleCount, 21);
  assert.equal(summary.successCount, 20);
  assert.equal(summary.failCount, 1);
  assert.equal(summary.errorDistribution.timeout, 1);
  assert.equal(summary.p50Ms, 25);
  assert.equal(summary.p55Ms, 25);
  assert.equal(summary.p90Ms, 80);
  assert.equal(summary.p95Ms, 90);
  assert.equal(summary.p99Ms, 100);
  assert.equal(summary.amplificationRatio, 2);

  const httpOnlySummary = computeStatsSummary(samples.filter((s) => s.layer === 'http'));
  assert.equal(httpOnlySummary.p50Ms, 50);
  assert.equal(httpOnlySummary.p55Ms, 60);
  assert.equal(httpOnlySummary.p90Ms, 90);

  const phases = computePhaseBreakdown(samples);
  assert.equal(phases.dnsMs.p50, 5);
  assert.equal(phases.tcpMs.p50, 20);
  assert.equal(phases.tlsMs.p50, 30);
  assert.equal(phases.totalMs.p50, 50);
  assert.equal(phases.totalMs.p90, 90);

  // Mixed cold + warm samples: phase breakdown prefers cold samples so DNS/TCP/TLS P50 stay realistic
  const mixedPhases = computePhaseBreakdown([
    { layer: 'http', ok: true, reusedSocket: false, dnsMs: 10, tcpMs: 52, tlsMs: 57, ttfbMs: 140, totalMs: 184 },
    { layer: 'http', ok: true, reusedSocket: true, dnsMs: 0, tcpMs: 0, tlsMs: 0, ttfbMs: 42, totalMs: 48 },
  ]);
  assert.equal(mixedPhases.dnsMs.p50, 10);
  assert.equal(mixedPhases.tcpMs.p50, 52);
  assert.equal(mixedPhases.tlsMs.p50, 57);
  assert.equal(mixedPhases.totalMs.p50, 184);

  // Fallback to warm samples when only warm samples exist
  const warmOnlyPhases = computePhaseBreakdown([
    { layer: 'http', ok: true, reusedSocket: true, dnsMs: 0, tcpMs: 0, tlsMs: 0, ttfbMs: 42, totalMs: 48 },
  ]);
  assert.equal(warmOnlyPhases.ttfbMs.p50, 42);
  assert.equal(warmOnlyPhases.totalMs.p50, 48);
});

test('monitor-store: SQLite WAL persistence, idempotent 5m/1h rollup, weighted fail rate, retention prune, window & pagination', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-mon-store-'));
  const dbPath = path.join(tmpDir, 'net-monitor.sqlite');
  const store = createMonitorStore(dbPath);
  try {
    const nowMs = Date.now();
    const recentBase = nowMs - 10 * 60 * 1000;
    const oldRawMs = nowMs - 10 * 86400 * 1000; // older than 7d raw retention

    const rows = [
      { epochMs: oldRawMs, targetId: 't1', layer: 'tcp', probeKind: 'tcp_connect', ok: true, totalMs: 20, errorClass: 'ok' },
      { epochMs: recentBase + 1000, targetId: 't1', layer: 'tcp', probeKind: 'tcp_connect', ok: true, totalMs: 30, errorClass: 'ok' },
      { epochMs: recentBase + 2000, targetId: 't1', layer: 'tcp', probeKind: 'tcp_connect', ok: true, totalMs: 50, errorClass: 'ok' },
      { epochMs: recentBase + 3000, targetId: 't1', layer: 'http', probeKind: 'http_cold', ok: true, reusedSocket: false, httpCode: 200, bytes: 128, dnsMs: 4, tcpMs: 30, tlsMs: 45, ttfbMs: 110, totalMs: 150, errorClass: 'ok' },
      { epochMs: recentBase + 4000, targetId: 't1', layer: 'http', probeKind: 'http_warm', ok: true, reusedSocket: true, httpCode: 200, bytes: 128, dnsMs: 0, tcpMs: 0, tlsMs: 0, ttfbMs: 35, totalMs: 45, errorClass: 'ok' },
      { epochMs: recentBase + 5000, targetId: 't1', layer: 'http', probeKind: 'http_cold', ok: false, reusedSocket: false, httpCode: 502, bytes: 0, dnsMs: 2, tcpMs: 30, tlsMs: 40, ttfbMs: 90, totalMs: 95, errorClass: 'http_status', errorMessage: 'HTTP 502' },
    ];
    store.insertSamples(rows);

    const r1 = store.rollupAndPrune({ nowMs, retentionRawDays: 7, retention5mDays: 30, retention1hDays: 365 });
    assert.ok(r1.buckets5m >= 1);
    assert.ok(r1.buckets1h >= 1);
    assert.equal(r1.prunedRaw, 1);

    // Idempotent second rollup uses incremental cursor (skips already-pruned old bucket)
    const r2 = store.rollupAndPrune({ nowMs, retentionRawDays: 7, retention5mDays: 30, retention1hDays: 365 });
    assert.ok(r2.buckets5m >= 1 && r2.buckets5m <= r1.buckets5m);
    assert.ok(r2.buckets1h >= 1 && r2.buckets1h <= r1.buckets1h);
    assert.equal(r2.prunedRaw, 0);

    const stats = store.getStats({ targetId: 't1', window: '1h', layer: 'http', nowMs });
    assert.equal(stats.ok, true);
    assert.equal(stats.stats.sampleCount, 3);
    assert.equal(stats.stats.successCount, 2);
    assert.equal(stats.stats.failCount, 1);
    assert.equal(stats.stats.errorDistribution.http_status, 1);
    assert.equal(stats.comparison.tcpRttP50Ms, 30);
    assert.equal(stats.comparison.coldTotalP50Ms, 150);
    assert.equal(stats.comparison.warmTotalP50Ms, 45);
    assert.equal(stats.comparison.reuseGainMs, 105);
    assert.equal(stats.stats.amplificationRatio, 5);
    assert.equal(stats.comparison.phaseScope, 'cold');
    assert.equal(stats.comparison.coldSampleCount, 1);
    assert.equal(stats.comparison.warmSampleCount, 1);
    assert.equal(stats.phaseBreakdown.dnsMs.p50, 4);
    assert.equal(stats.phaseBreakdown.tcpMs.p50, 30);
    assert.equal(stats.phaseBreakdown.tlsMs.p50, 45);
    assert.equal(stats.phaseBreakdown.totalMs.p50, 150);
    assert.equal(stats.phaseBreakdown.totalMs.p90, 150);
    assert.ok(stats.series.length >= 1);

    // Pagination + filter
    const page1 = store.getSamples({ targetId: 't1', window: '1h', layer: 'http', status: 'all', limit: 2, offset: 0, nowMs });
    assert.equal(page1.total, 3);
    assert.equal(page1.items.length, 2);
    const onlyFail = store.getSamples({ targetId: 't1', window: '1h', status: 'fail', nowMs });
    assert.equal(onlyFail.total, 1);
    assert.equal(onlyFail.items[0].errorClass, 'http_status');

    // 30d fallback from bucket_5m after deleting raw rows in test
    const info = store.getDbInfo();
    assert.equal(info.rawCount, 5);
    assert.ok(info.bucket5mCount >= 1);
    assert.ok(info.sizeBytes > 0);

    const latest = store.getLatestSummaryByTarget(3600 * 1000, nowMs);
    assert.equal(latest.t1.rttP50Ms, 30);
    assert.equal(latest.t1.httpTotalP90Ms, 150);
    assert.equal(latest.t1.amplificationRatio, 5);
  } finally {
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('monitor-engine: real HTTP cold/warm keepalive reuse + TCP connect + error classification against local mock server', async () => {
  const srv = http.createServer((req, res) => {
    if (req.url === '/err500') {
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end('boom');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain', Connection: 'keep-alive' });
    res.end('hello-hinet-probe');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;

  // Validate config bounds
  assert.throws(() => validateMonitorConfig({ lightIntervalSec: 3 }), /lightIntervalSec/);
  assert.throws(() => validateMonitorConfig({ httpIntervalSec: 10 }), /httpIntervalSec/);
  assert.throws(() => validateMonitorConfig({ targets: [{ id: 'bad', url: 'ftp://example.com' }] }), /仅支持/);

  try {
    const okTarget = { id: 'local-ok', name: 'Local OK', url: `http://127.0.0.1:${port}/ok`, kind: 'http', routeMode: 'direct', enabled: true };
    const tcp = await probeTcpTarget({ target: okTarget, triggerSource: 'manual' });
    assert.equal(tcp.ok, true);
    assert.equal(tcp.layer, 'tcp');
    assert.equal(tcp.probeKind, 'tcp_connect');
    assert.ok(tcp.totalMs >= 0);

    const { cold, warm } = await probeHttpTarget({ target: okTarget, includeWarm: true, baseRttMs: Math.max(tcp.totalMs, 1), triggerSource: 'manual' });
    assert.equal(cold.ok, true);
    assert.equal(cold.httpCode, 200);
    assert.equal(cold.bytes, Buffer.byteLength('hello-hinet-probe'));
    assert.equal(cold.reusedSocket, false);
    assert.ok(cold.ttfbMs >= 0 && cold.totalMs >= cold.ttfbMs);
    assert.ok(warm, 'warm request should run when includeWarm=true');
    assert.equal(warm.ok, true);
    assert.equal(warm.reusedSocket, true);
    assert.equal(warm.tcpMs, 0);

    const errTarget = { id: 'local-err', name: 'Local 500', url: `http://127.0.0.1:${port}/err500`, kind: 'http', routeMode: 'direct', enabled: true };
    const errRes = await probeHttpTarget({ target: errTarget, includeWarm: false });
    assert.equal(errRes.cold.ok, false);
    assert.equal(errRes.cold.httpCode, 500);
    assert.equal(errRes.cold.errorClass, 'http_status');
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('global proxy mode: keeps mode=rule, protects loopback/LAN/VPS servers, emits 🎯 全局出口, rejects invalid targets, passes concord -t', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-global-cfg-'));
  try {
    fs.mkdirSync(path.join(tmp, 'providers'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'rules'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'ui'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'ui', 'index.html'), '<html></html>');
    fs.writeFileSync(path.join(tmp, 'providers', 'sub-main.yaml'), YAML.stringify({
      proxies: [
        { name: 'jp-node-1', type: 'direct' },
        { name: 'us-node-2', type: 'direct' },
      ],
    }));

    // Forbidden targets rejected
    for (const bad of ['', ...FORBIDDEN_GLOBAL_TARGETS]) {
      assert.throws(() => validateGlobalProxyTarget(bad), (err) => err.statusCode === 400);
    }
    assert.throws(() => validateGlobalProxyTarget('ghost-node', new Set(['jp-node-1'])), /不存在/);

    const excluded = collectExcludedProxyServers({
      homeport: { server: '198.51.100.10' },
      chained_listeners: [{ landing: { server: '203.0.113.20' } }],
      share_links: [
        'vless://uuid@vps.example.com:443?security=tls#test',
        `vmess://${Buffer.from(JSON.stringify({ add: 'vmess-vps.example.net', port: 443 })).toString('base64')}`,
      ],
    });
    assert.ok(excluded.ips.includes('198.51.100.10'));
    assert.ok(excluded.ips.includes('203.0.113.20'));
    assert.ok(excluded.domains.includes('vps.example.com'));
    assert.ok(excluded.domains.includes('vmess-vps.example.net'));

    const rulesPath = path.join(tmp, 'hinet-rules.yaml');
    fs.writeFileSync(rulesPath, YAML.stringify({
      engine: 'concord',
      routing_mode: 'global',
      global_proxy: 'jp-node-1',
      takeover_mode: 'tun',
      profile_mode: 'company_direct',
      subscriptions: [{ id: 'sub-main', name: 'sub', enabled: true }],
      share_links: ['vless://uuid@vps.example.com:443?security=tls#test'],
      office_domains: ['hisense.com'],
      feishu_domains: ['feishu.cn'],
      homeport: { enabled: true, protocol: 'socks5', server: '198.51.100.10', port: 1080 },
      app_listeners: [{ name: 'office-feishu-10820', port: 10820, protocol: 'mixed', target: '🏢 办公内网', lock_target: true }],
    }));

    const outPath = path.join(tmp, 'runtime-config.yaml');
    const { cfg, summary } = await generateConfig({
      platform: 'windows',
      dataDir: tmp,
      workDir: tmp,
      portCtl: '127.0.0.1:19090',
      portMixed: 17890,
      portOffice: 17820,
      uiDir: path.join(tmp, 'ui'),
      rulesFile: rulesPath,
      rulesDir: path.join(tmp, 'rules'),
      providersDir: path.join(tmp, 'providers'),
      subCacheFile: path.join(tmp, 'sub-cache.yaml'),
      secret: '',
      skipAdapterProbe: true,
      officeIf: '办公',
      publicIf: 'NET',
      officeDns: ['172.16.41.200'],
      portOffset: 0,
      forceDisableTun: false,
      out: outPath,
    });

    // Core invariant: top-level mode stays 'rule'
    assert.equal(cfg.mode, 'rule');
    assert.equal(summary.routingMode, 'global');
    assert.equal(summary.globalProxy, 'jp-node-1');
    assert.ok(summary.excludedProxyServerCount >= 2);

    // Loopback, LAN, VPS server exclusions appear before MATCH,🎯 全局出口
    const matchIdx = cfg.rules.indexOf(`MATCH,${GLOBAL_PROXY_GROUP}`);
    assert.ok(matchIdx > 0);
    assert.ok(cfg.rules.indexOf('IP-CIDR,127.0.0.0/8,🔁 本机回环,no-resolve') < matchIdx);
    assert.ok(cfg.rules.indexOf('IP-CIDR,192.168.0.0/16,🏠 本地局域网,no-resolve') < matchIdx);
    assert.ok(cfg.rules.indexOf('IP-CIDR,198.51.100.10/32,🌐 互联网直连,no-resolve') < matchIdx);
    assert.ok(cfg.rules.indexOf('DOMAIN-SUFFIX,vps.example.com,🌐 互联网直连') < matchIdx);

    // Dedicated global group exists, excludes self and REJECT/loopback, includes provider
    const globalGroup = cfg['proxy-groups'].find((g) => g.name === GLOBAL_PROXY_GROUP);
    assert.ok(globalGroup);
    assert.equal(globalGroup.type, 'select');
    assert.ok(!globalGroup.proxies.includes(GLOBAL_PROXY_GROUP));
    assert.ok(!globalGroup.proxies.includes('🔁 本机回环'));
    assert.ok(!globalGroup.proxies.includes('REJECT'));
    assert.ok(globalGroup.use.includes('sub-main'));

    // DNS anti-loop: proxy server domain uses publicDns
    assert.ok(cfg.dns['nameserver-policy']['+.vps.example.com'].every((s) => s.includes('#NET')));
    assert.ok(cfg.dns['proxy-server-nameserver'].every((s) => s.includes('#NET')));

    // Locked app listener sub-rule remains isolated
    assert.equal(cfg['sub-rules']['app-office-feishu-10820'].at(-1), 'MATCH,🏢 办公内网');

    // simulateTraffic in global & direct modes
    const rulesCfg = loadRulesFile(rulesPath);
    const facts = { officeIf: '办公', publicIf: 'NET', officeDns: ['172.16.41.200'], degradedSingleNic: false };
    assert.equal(simulateTraffic(rulesCfg, facts, { target: '127.0.0.1' }).outboundGroup, '🔁 本机回环');
    assert.equal(simulateTraffic(rulesCfg, facts, { target: '198.51.100.10' }).outboundGroup, '🌐 互联网直连');
    assert.equal(simulateTraffic(rulesCfg, facts, { target: 'vps.example.com' }).outboundGroup, '🌐 互联网直连');
    assert.equal(simulateTraffic(rulesCfg, facts, { target: 'tvjira.hisense.com' }).outboundGroup, '🏢 办公内网');
    const gHit = simulateTraffic(rulesCfg, facts, { target: 'www.google.com' });
    assert.equal(gHit.layer, 'GLOBAL');
    assert.equal(gHit.outboundGroup, 'jp-node-1');
    assert.equal(gHit.globalProxyGroup, GLOBAL_PROXY_GROUP);

    const directRulesCfg = { ...rulesCfg, routing_mode: 'direct', global_proxy: '' };
    const dHit = simulateTraffic(directRulesCfg, facts, { target: 'www.google.com' });
    assert.equal(dHit.layer, 'DIRECT');
    assert.equal(dHit.outboundGroup, '🌐 互联网直连');

    // Verify mergeEditableRules rejects invalid global mode patches
    assert.throws(() => mergeEditableRules({}, { routing_mode: 'invalid' }), /routing_mode/);
    assert.throws(() => mergeEditableRules({}, { routing_mode: 'global', global_proxy: '' }), /global_proxy/);
    assert.throws(() => mergeEditableRules({}, { routing_mode: 'global', global_proxy: GLOBAL_PROXY_GROUP }), /非法/);

    // Validate with real Linux concord binary if present
    const concordBin = path.resolve(import.meta.dirname, '../../data/tmp/concord-wsl-test/concord');
    if (fs.existsSync(concordBin)) {
      const r = spawnSync(concordBin, ['-t', '-c', outPath], { cwd: tmp, encoding: 'utf8', timeout: 10000 });
      assert.equal(r.status, 0, `concord -t failed: ${r.stdout}\n${r.stderr}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('topology: builds 5-layer DAG accurately across direct, rule, and global modes', () => {
  const baseRules = loadRulesFile(path.resolve(import.meta.dirname, '../hinet-rules.yaml'));
  const facts = { officeIf: '办公', publicIf: 'NET', officeDns: ['172.16.41.200'], degradedSingleNic: false };
  const kernelProxies = {
    '🚀 海外代理': { type: 'Selector', now: 'jp-node-1', all: ['🌐 互联网直连', '⚡ 自动测速', 'jp-node-1', 'us-node-2'] },
    [GLOBAL_PROXY_GROUP]: { type: 'Selector', now: 'jp-node-1', all: ['🚀 海外代理', 'jp-node-1', 'us-node-2'] },
    'jp-node-1': { type: 'Shadowsocks' },
  };
  const nodeMonitorSummary = {
    'jp-node-1': {
      nodeName: 'jp-node-1',
      sampleCount: 5,
      httpSampleCount: 3,
      tcpSampleCount: 2,
      vpsTcpRttP50Ms: 42,
      httpTotalP50Ms: 168,
      httpTotalP90Ms: 210,
      httpSuccessRate: 1,
      availabilityRate: 1,
      successRate: 1,
      jitterMs: 8.5,
      amplificationRatio: 4,
      lastProbeAt: '2026-12-31T10:00:00.000Z',
      stale: false,
      status: 'ok',
    },
  };

  const tRule = buildTopology({ rulesCfg: { ...baseRules, routing_mode: 'rule' }, facts, kernelProxies, nodeMonitorSummary });
  assert.equal(tRule.ok, true);
  assert.equal(tRule.summary.routingMode, 'rule');
  assert.ok(tRule.nodes.some((n) => n.layer === 0 && n.kind === 'entry'));
  assert.ok(tRule.nodes.some((n) => n.layer === 1 && n.kind === 'router'));
  assert.ok(tRule.nodes.some((n) => n.layer === 2 && n.id === 'policy-cn-direct' && n.active));
  assert.ok(tRule.nodes.some((n) => n.layer === 2 && n.id === 'policy-overseas' && n.active));
  assert.ok(tRule.nodes.some((n) => n.layer === 4 && n.kind === 'target'));
  const overseasNode = tRule.nodes.find((n) => n.id === 'group-overseas');
  assert.equal(overseasNode.metrics.httpTotalP90Ms, 210);
  assert.equal(overseasNode.metrics.amplificationRatio, 4);

  const tDirect = buildTopology({ rulesCfg: { ...baseRules, routing_mode: 'direct' }, facts, kernelProxies, nodeMonitorSummary });
  assert.equal(tDirect.summary.routingMode, 'direct');
  assert.equal(tDirect.nodes.find((n) => n.id === 'policy-cn-direct').active, true);
  assert.equal(tDirect.nodes.find((n) => n.id === 'policy-overseas').active, false);
  assert.equal(tDirect.edges.find((e) => e.id === 'edge-router-overseas').state, 'standby');

  const tGlobal = buildTopology({
    rulesCfg: { ...baseRules, routing_mode: 'global', global_proxy: 'jp-node-1', homeport: { enabled: true, server: '198.51.100.10', port: 1080, protocol: 'socks5', groups: ['claude'] } },
    facts,
    kernelProxies,
    nodeMonitorSummary,
  });
  assert.equal(tGlobal.summary.routingMode, 'global');
  assert.equal(tGlobal.summary.globalProxyTarget, 'jp-node-1');
  assert.equal(tGlobal.nodes.find((n) => n.id === 'policy-global').active, true);
  assert.equal(tGlobal.nodes.find((n) => n.id === 'group-global').meta.isGlobalTarget, true);
  assert.equal(tGlobal.edges.find((e) => e.id === 'edge-router-cn-direct').state, 'standby');
  assert.ok(tGlobal.edges.some((e) => e.kind === 'protected' && e.target === 'policy-loopback'));
  assert.ok(tGlobal.edges.some((e) => e.kind === 'protected' && e.target === 'policy-vps-bypass'));
  // Every edge source & target must exist in nodes
  const nodeIds = new Set(tGlobal.nodes.map((n) => n.id));
  for (const e of tGlobal.edges) {
    assert.ok(nodeIds.has(e.source), `edge ${e.id} missing source ${e.source}`);
    assert.ok(nodeIds.has(e.target), `edge ${e.id} missing target ${e.target}`);
  }
});

test('hub-server integration: /api/topology, /api/routing-mode, /api/monitor/* end-to-end in isolated tmpdir', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-new-api-'));
  const rt = getRuntimePaths(tmpDir);
  fs.mkdirSync(rt.providersDir, { recursive: true });
  fs.copyFileSync(path.resolve(import.meta.dirname, '../hinet-rules.yaml'), rt.rulesFile);

  let reloadCount = 0;
  let globalLockedTo = null;
  const mockKernel = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && u.pathname === '/version') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ meta: true, version: 'mock' }));
    }
    if (req.method === 'GET' && u.pathname === '/configs') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ mode: 'rule', tun: { enable: false } }));
    }
    if (req.method === 'PUT' && u.pathname.startsWith('/configs')) {
      reloadCount += 1;
      res.writeHead(204);
      return res.end();
    }
    if (req.method === 'GET' && u.pathname === '/proxies') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        proxies: {
          '🚀 海外代理': { type: 'Selector', now: 'jp-node-1', all: ['🌐 互联网直连', 'jp-node-1', 'us-node-2'] },
          [GLOBAL_PROXY_GROUP]: { type: 'Selector', now: globalLockedTo || 'jp-node-1', all: ['🚀 海外代理', 'jp-node-1', 'us-node-2'] },
          'jp-node-1': { type: 'Shadowsocks' },
          'us-node-2': { type: 'VLESS' },
        },
      }));
    }
    if (req.method === 'GET' && u.pathname.startsWith('/proxies/')) {
      const group = decodeURIComponent(u.pathname.slice('/proxies/'.length));
      if (group === GLOBAL_PROXY_GROUP) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ name: GLOBAL_PROXY_GROUP, type: 'Selector', now: globalLockedTo || 'jp-node-1', all: ['🚀 海外代理', 'jp-node-1', 'us-node-2'] }));
      }
      res.writeHead(404);
      return res.end(JSON.stringify({ message: 'not found' }));
    }
    if (req.method === 'PUT' && u.pathname.startsWith('/proxies/')) {
      const group = decodeURIComponent(u.pathname.slice('/proxies/'.length));
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if (group === GLOBAL_PROXY_GROUP) globalLockedTo = body.name;
      res.writeHead(204);
      return res.end();
    }
    if (req.method === 'GET' && u.pathname === '/connections') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ connections: [] }));
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ providers: {} }));
  });
  await new Promise((r) => mockKernel.listen(0, '127.0.0.1', r));
  const kPort = mockKernel.address().port;

  // Local mock target HTTP server for probe testing
  const mockTarget = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain', Connection: 'keep-alive' });
    res.end('ok-from-mock-target');
  });
  await new Promise((r) => mockTarget.listen(0, '127.0.0.1', r));
  const tPort = mockTarget.address().port;

  const hub = await startHubServer({
    host: '127.0.0.1',
    port: 0,
    rt,
    genOpts: parseGenArgs(['--no-sub', '--skip-adapter-probe', '--rules', rt.rulesFile, '--port-ctl', `127.0.0.1:${kPort}`, '--port-mixed', String(kPort), '--port-office', String(kPort)]),
    ctlAddr: `127.0.0.1:${kPort}`,
    monitorAutoStart: false,
  });

  try {
    const base = `http://127.0.0.1:${hub.port}`;

    // 1) Monitor config PUT persists and does NOT reload kernel
    const putMonRes = await (await fetch(`${base}/api/monitor/config`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        lightIntervalSec: 20,
        httpIntervalSec: 60,
        targets: [
          { id: 'local-test', name: 'Mock Local Target', url: `http://127.0.0.1:${tPort}/ping`, kind: 'http', routeMode: 'direct', enabled: true, nodeName: 'jp-node-1' },
        ],
      }),
    })).json();
    assert.equal(putMonRes.ok, true);
    assert.equal(putMonRes.reloadedKernel, false);
    assert.equal(reloadCount, 0);

    // 2) Trigger manual probe (TCP + HTTP cold/warm) and inspect stats + samples
    const probeRes = await (await fetch(`${base}/api/monitor/probe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetId: 'local-test', layer: 'all', includeWarm: true }),
    })).json();
    assert.equal(probeRes.ok, true);
    assert.equal(probeRes.tcp.ok, true);
    assert.equal(probeRes.cold.ok, true);
    assert.equal(probeRes.cold.httpCode, 200);
    assert.equal(probeRes.warm.reusedSocket, true);

    const statsRes = await (await fetch(`${base}/api/monitor/stats?targetId=local-test&window=1h&layer=all`)).json();
    assert.equal(statsRes.ok, true);
    assert.equal(statsRes.stats.sampleCount, 3);
    assert.ok(statsRes.stats.p50Ms !== null);
    assert.ok(statsRes.stats.p55Ms !== null);
    assert.ok(statsRes.stats.p90Ms !== null);
    assert.ok(statsRes.stats.p95Ms !== null);
    assert.ok(statsRes.stats.p99Ms !== null);
    assert.ok(statsRes.stats.minMs !== null);
    assert.ok(statsRes.stats.maxMs !== null);
    assert.ok(statsRes.comparison.warmTotalP50Ms !== null);
    assert.ok(statsRes.phaseBreakdown.totalMs.p50 !== null);

    const samplesRes = await (await fetch(`${base}/api/monitor/samples?targetId=local-test&window=1h&limit=10`)).json();
    assert.equal(samplesRes.ok, true);
    assert.equal(samplesRes.total, 3);
    assert.equal(samplesRes.items.length, 3);

    const statusRes = await (await fetch(`${base}/api/monitor/status`)).json();
    assert.equal(statusRes.ok, true);
    assert.equal(statusRes.intervals.lightIntervalSec, 20);
    assert.equal(statusRes.db.rawCount, 3);

    // 3) GET /api/routing-mode lists targets & protections
    const rmGet = await (await fetch(`${base}/api/routing-mode`)).json();
    assert.equal(rmGet.ok, true);
    assert.equal(rmGet.routing_mode, 'rule');
    assert.equal(rmGet.protection.loopbackProtected, true);
    assert.ok(rmGet.availableTargets.some((t) => t.name === 'jp-node-1'));

    // 4) Reject invalid global target with 400
    const badGlobal = await fetch(`${base}/api/routing-mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ routing_mode: 'global', global_proxy: 'does-not-exist' }),
    });
    assert.equal(badGlobal.status, 400);
    const badSelfLoop = await fetch(`${base}/api/routing-mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ routing_mode: 'global', global_proxy: GLOBAL_PROXY_GROUP }),
    });
    assert.equal(badSelfLoop.status, 400);

    // 5) GET /api/topology returns 5-layer graph
    const topoRes = await (await fetch(`${base}/api/topology`)).json();
    assert.equal(topoRes.ok, true);
    assert.equal(topoRes.summary.routingMode, 'rule');
    assert.ok(topoRes.nodes.length >= 6);
    assert.ok(topoRes.edges.length >= 5);

    // 6) POST /api/routing-mode switches to global, persists to rulesFile, reloads kernel, and locks 🎯 全局出口
    // Ensure local rules use mihomo engine for Linux sandbox dry-run
    const switchGlobalRes = await (await fetch(`${base}/api/routing-mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ routing_mode: 'global', global_proxy: '🚀 海外代理' }),
    })).json();
    assert.equal(switchGlobalRes.ok, true, `switchGlobalRes failed: ${JSON.stringify(switchGlobalRes)}`);
    assert.equal(switchGlobalRes.routing_mode, 'global');
    assert.equal(switchGlobalRes.global_proxy, '🚀 海外代理');
    assert.equal(reloadCount, 1);
    assert.equal(globalLockedTo, '🚀 海外代理');
    const persistedAfterGlobal = loadRulesFile(rt.rulesFile);
    assert.equal(persistedAfterGlobal.routing_mode, 'global');
    assert.equal(persistedAfterGlobal.global_proxy, '🚀 海外代理');

    const topoGlobal = await (await fetch(`${base}/api/topology`)).json();
    assert.equal(topoGlobal.summary.routingMode, 'global');
    assert.equal(topoGlobal.summary.globalProxyTarget, '🚀 海外代理');

    // Switch to direct and verify persistence
    const switchDirectRes = await (await fetch(`${base}/api/routing-mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ routing_mode: 'direct' }),
    })).json();
    assert.equal(switchDirectRes.ok, true);
    assert.equal(switchDirectRes.routing_mode, 'direct');
    assert.equal(reloadCount, 2);
    assert.equal(loadRulesFile(rt.rulesFile).routing_mode, 'direct');

    // 7) Verify /api/overview exposes routing_mode, global_proxy, monitorSummary
    const ovRes = await (await fetch(`${base}/api/overview`)).json();
    assert.equal(ovRes.ok, true);
    assert.equal(ovRes.routing_mode, 'direct');
    assert.ok(ovRes.monitorSummary);
    assert.ok(ovRes.monitorSummary['local-test']);
  } finally {
    await hub.close();
    await new Promise((r) => mockTarget.close(r));
    await new Promise((r) => mockKernel.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
