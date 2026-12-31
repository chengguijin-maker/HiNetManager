import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import YAML from 'yaml';
import {
  buildRoutingPolicyDescriptor,
  generateConfig,
  GLOBAL_PROXY_GROUP,
  loadRulesFile,
  parseGenArgs,
  resolveUdpPolicy,
  simulateTraffic,
} from '../core/config.mjs';
import { buildTopology, resolveProxyChain } from '../core/topology.mjs';
import { getRuntimePaths } from '../core/lifecycle.mjs';
import { startHubServer } from '../hub-server.mjs';

test('audit remediation: UDP strict policy, direct DNS has no proxy fallback, global DNS routes to global group, simulator aligns with config', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-audit-cfg-'));
  try {
    fs.mkdirSync(path.join(tmp, 'providers'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'rules'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'ui'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'ui', 'index.html'), '<html></html>');
    fs.writeFileSync(path.join(tmp, 'providers', 'sub-main.yaml'), YAML.stringify({
      proxies: [{ name: 'jp-node-1', type: 'direct', server: '198.51.100.88', port: 443 }],
    }));

    const baseOpts = {
      platform: 'windows',
      dataDir: tmp,
      workDir: tmp,
      portCtl: '127.0.0.1:19090',
      portMixed: 17890,
      portOffice: 17820,
      uiDir: path.join(tmp, 'ui'),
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
    };

    // 1) direct mode: NO proxy fallback DNS
    const directRules = path.join(tmp, 'direct.yaml');
    fs.writeFileSync(directRules, YAML.stringify({
      routing_mode: 'direct',
      takeover_mode: 'tun',
      office_domains: ['hisense.com'],
      custom: { office: ['corp.example.com'], direct: ['mydir.example.com'] },
      app_listeners: [{ name: 'office-feishu-10820', port: 10820, protocol: 'mixed', target: '🏢 办公内网', lock_target: true }],
    }));
    const dGen = await generateConfig({ ...baseOpts, rulesFile: directRules });
    assert.equal(dGen.cfg.dns.fallback, undefined, 'direct mode must not configure proxy fallback DNS');
    assert.equal(dGen.cfg.dns['fallback-filter'], undefined);
    assert.ok(dGen.cfg.dns.nameserver.every((s) => s.includes('#NET')));

    // Simulator parity in direct mode
    const dCfg = loadRulesFile(directRules);
    const facts = { officeIf: '办公', publicIf: 'NET', officeDns: ['172.16.41.200'], degradedSingleNic: false };
    assert.equal(simulateTraffic(dCfg, facts, { target: 'www.baidu.com', inPort: 10820 }).outboundGroup, '🏢 办公内网');
    assert.equal(simulateTraffic(dCfg, facts, { target: 'corp.example.com' }).outboundGroup, '🏢 办公内网');
    assert.equal(simulateTraffic(dCfg, facts, { target: 'mydir.example.com' }).outboundGroup, '🌐 互联网直连');

    // 2) global mode strict UDP reject when target does not support UDP
    const globalRules = path.join(tmp, 'global.yaml');
    fs.writeFileSync(globalRules, YAML.stringify({
      routing_mode: 'global',
      global_proxy: 'jp-node-1',
      global_strict: true,
      takeover_mode: 'tun',
      subscriptions: [{ id: 'sub-main', name: 'sub', enabled: true }],
      office_domains: ['hisense.com'],
      custom: { office: ['corp.example.com'] },
    }));
    const gGenNoUdp = await generateConfig({
      ...baseOpts,
      rulesFile: globalRules,
      kernelProxies: { 'jp-node-1': { type: 'Shadowsocks', udp: false } },
    });
    assert.equal(gGenNoUdp.summary.udpPolicy, 'reject_no_leak');
    assert.equal(gGenNoUdp.summary.udpSupported, false);
    assert.ok(gGenNoUdp.cfg.rules.includes('NETWORK,UDP,REJECT'));
    assert.ok(gGenNoUdp.cfg.rules.includes('IP-CIDR,198.51.100.88/32,🌐 互联网直连,no-resolve'));
    assert.ok(gGenNoUdp.cfg.dns.nameserver.every((s) => s.includes(`#${GLOBAL_PROXY_GROUP}`)));
    assert.ok(gGenNoUdp.cfg.dns['proxy-server-nameserver'].every((s) => s.includes('#NET')));

    // Simulator aligns on UDP reject + provider server bypass + custom.office
    const gCfg = loadRulesFile(globalRules);
    const udpSim = simulateTraffic(gCfg, facts, { target: 'www.google.com', protocol: 'udp', dstPort: 53, kernelProxies: { 'jp-node-1': { udp: false } } });
    assert.equal(udpSim.outboundGroup, 'REJECT');
    assert.equal(simulateTraffic(gCfg, facts, { target: '198.51.100.88', providerServers: ['198.51.100.88'] }).outboundGroup, '🌐 互联网直连');
    assert.equal(simulateTraffic(gCfg, facts, { target: 'corp.example.com' }).outboundGroup, '🏢 办公内网');

    // When target supports UDP -> no NETWORK,UDP,REJECT
    const gGenWithUdp = await generateConfig({
      ...baseOpts,
      rulesFile: globalRules,
      kernelProxies: { 'jp-node-1': { type: 'Shadowsocks', udp: true } },
    });
    assert.equal(gGenWithUdp.summary.udpPolicy, 'proxy');
    assert.ok(!gGenWithUdp.cfg.rules.includes('NETWORK,UDP,REJECT'));

    // Descriptor contains structured exceptions + dnsPolicy
    const desc = buildRoutingPolicyDescriptor(gCfg, facts, { ips: ['198.51.100.88'], domains: [], all: ['198.51.100.88'] }, { 'jp-node-1': { udp: false } });
    assert.equal(desc.udpPolicy, 'reject_no_leak');
    assert.ok(desc.exceptions.some((e) => e.id === 'loopback'));
    assert.ok(desc.exceptions.some((e) => e.id === 'proxy_servers'));
    assert.ok(desc.exceptions.some((e) => e.id === 'app_listeners'));
    assert.ok(desc.dnsPolicy.overseasDns.some((d) => d.includes(`#${GLOBAL_PROXY_GROUP}`)));
    assert.equal(resolveUdpPolicy({ ...gCfg, global_strict: false }, { 'jp-node-1': { udp: false } }).udpPolicy, 'warn_may_leak');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('audit remediation: topology recursive resolution, zero-traffic selected_idle, mismatch alert, no shared fallback, DFS path count, physical view', () => {
  const baseRules = loadRulesFile(path.resolve(import.meta.dirname, '../hinet-rules.yaml'));
  const facts = { officeIf: '办公', publicIf: 'NET', officeDns: ['172.16.41.200'], degradedSingleNic: false };
  const kernelProxies = {
    [GLOBAL_PROXY_GROUP]: { type: 'Selector', now: 'us-node-B', all: ['🚀 海外代理', 'jp-node-A', 'us-node-B'] },
    '🚀 海外代理': { type: 'Selector', now: '⚡ 自动测速', all: ['⚡ 自动测速', 'jp-node-A', 'us-node-B', 'sg-node-C', 'hk-node-D', 'uk-node-E'] },
    '⚡ 自动测速': { type: 'URLTest', now: 'hk-node-D', all: ['jp-node-A', 'us-node-B', 'sg-node-C', 'hk-node-D', 'uk-node-E'] },
    'jp-node-A': { type: 'Shadowsocks', udp: true },
    'us-node-B': { type: 'VLESS', udp: false },
    'sg-node-C': { type: 'Trojan', udp: true },
    'hk-node-D': { type: 'Shadowsocks', udp: true },
    'uk-node-E': { type: 'VLESS', udp: true },
  };

  // Recursive resolution follows group chains down to leaf
  const resolved = resolveProxyChain('🚀 海外代理', kernelProxies);
  assert.deepEqual(resolved.names, ['🚀 海外代理', '⚡ 自动测速', 'hk-node-D']);
  assert.equal(resolved.leaf, 'hk-node-D');

  // Rule mode: no slice(0,3) truncation, no shared metrics fallback when nodeMonitorSummary is empty
  const tRuleIdle = buildTopology({
    rulesCfg: { ...baseRules, routing_mode: 'rule' },
    facts,
    kernelProxies,
    kernelConnections: [],
    nodeMonitorSummary: {},
    kernelReachable: true,
    view: 'logical',
  });
  assert.equal(tRuleIdle.summary.liveTrafficPathCount, 0);
  assert.equal(tRuleIdle.summary.activeConnections, 0);
  assert.ok(tRuleIdle.summary.forkCount >= 2);
  // Real DFS path count is distinct from edge count
  assert.notEqual(tRuleIdle.summary.totalPaths, tRuleIdle.edges.length);
  // All 4 standby nodes kept (jp-node-A, us-node-B, sg-node-C, uk-node-E) — NOT truncated to 3
  const standbyNodes = tRuleIdle.nodes.filter((n) => n.id.startsWith('node-standby-'));
  assert.ok(standbyNodes.length >= 4, `expected >= 4 standby nodes without truncation, got ${standbyNodes.length}`);
  const leafNode = tRuleIdle.nodes.find((n) => n.label === 'hk-node-D');
  assert.ok(leafNode);
  assert.equal(leafNode.metrics, null);
  assert.equal(leafNode.metricsSource, 'none');
  assert.equal(leafNode.status, 'unknown');
  assert.equal(leafNode.state, 'unknown');

  // Global mode mismatch: configured jp-node-A, kernel actual us-node-B
  const tMismatch = buildTopology({
    rulesCfg: { ...baseRules, routing_mode: 'global', global_proxy: 'jp-node-A' },
    facts,
    kernelProxies,
    kernelConnections: [],
    nodeMonitorSummary: {},
    kernelReachable: true,
  });
  assert.equal(tMismatch.consistency.ok, false);
  assert.equal(tMismatch.consistency.configured, 'jp-node-A');
  assert.equal(tMismatch.consistency.actual, 'us-node-B');
  assert.equal(tMismatch.nodes.find((n) => n.id === 'group-global').status, 'mismatch');
  assert.equal(tMismatch.nodes.find((n) => n.id === 'group-global').state, 'mismatch');
  assert.equal(tMismatch.summary.liveTrafficPathCount, 0);
  assert.equal(tMismatch.summary.activeConnections, 0);

  // Active traffic with real connection highlights active_traffic
  const tLive = buildTopology({
    rulesCfg: { ...baseRules, routing_mode: 'rule' },
    facts,
    kernelProxies,
    kernelConnections: [
      { id: 'c1', chains: ['hk-node-D', '⚡ 自动测速', '🚀 海外代理'], metadata: { host: 'github.com' }, uploadBps: 1024, downloadBps: 4096 },
    ],
    nodeMonitorSummary: {},
    kernelReachable: true,
  });
  assert.equal(tLive.summary.activeConnections, 1);
  assert.equal(tLive.summary.totalDownloadBps, 4096);
  assert.ok(tLive.nodes.find((n) => n.label === 'hk-node-D').trafficActive);
  assert.equal(tLive.nodes.find((n) => n.label === 'hk-node-D').state, 'active_traffic');

  // Physical view returns sequential chain
  const tPhys = buildTopology({
    rulesCfg: { ...baseRules, routing_mode: 'rule' },
    facts,
    kernelProxies,
    kernelConnections: [],
    kernelReachable: true,
    view: 'physical',
  });
  assert.equal(tPhys.view, 'physical');
  assert.ok(tPhys.nodes.length >= 6);
  for (let i = 1; i < tPhys.nodes.length; i += 1) {
    assert.ok(tPhys.nodes[i].physicalOrder >= tPhys.nodes[i - 1].physicalOrder);
  }
});

test('audit remediation: hub-server strong readback rollback on global lock mismatch + /api/monitor/{nodes,events} + /api/routing/verify', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-audit-hub-'));
  const rt = getRuntimePaths(tmpDir);
  fs.mkdirSync(rt.providersDir, { recursive: true });
  fs.copyFileSync(path.resolve(import.meta.dirname, '../hinet-rules.yaml'), rt.rulesFile);

  let forceMismatch = true;
  let actualGlobal = 'jp-node-1';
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
      res.writeHead(204);
      return res.end();
    }
    if (req.method === 'GET' && u.pathname === '/proxies') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        proxies: {
          '🚀 海外代理': { type: 'Selector', now: 'jp-node-1', all: ['🌐 互联网直连', 'jp-node-1', 'us-node-2'] },
          [GLOBAL_PROXY_GROUP]: { type: 'Selector', now: actualGlobal, all: ['🚀 海外代理', 'jp-node-1', 'us-node-2'] },
          'jp-node-1': { type: 'Shadowsocks', udp: false },
          'us-node-2': { type: 'VLESS', udp: true },
        },
      }));
    }
    if (req.method === 'GET' && u.pathname.startsWith('/proxies/')) {
      const group = decodeURIComponent(u.pathname.slice('/proxies/'.length));
      if (group === GLOBAL_PROXY_GROUP) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ name: GLOBAL_PROXY_GROUP, type: 'Selector', now: actualGlobal }));
      }
      res.writeHead(404);
      return res.end(JSON.stringify({ message: 'not found' }));
    }
    if (req.method === 'PUT' && u.pathname.startsWith('/proxies/')) {
      const group = decodeURIComponent(u.pathname.slice('/proxies/'.length));
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if (group === GLOBAL_PROXY_GROUP && !forceMismatch) {
        actualGlobal = body.name;
      }
      res.writeHead(204);
      return res.end();
    }
    if (req.method === 'GET' && u.pathname === '/connections') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        connections: [
          { id: 'conn-1', rule: 'DOMAIN-SUFFIX', rulePayload: 'hisense.com', chains: ['🏢 办公内网'], metadata: { host: 'tvjira.hisense.com' }, upload: 100, download: 500 },
        ],
      }));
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
    genOpts: parseGenArgs(['--no-sub', '--skip-adapter-probe', '--rules', rt.rulesFile, '--port-ctl', `127.0.0.1:${kPort}`, '--port-mixed', String(kPort), '--port-office', String(kPort)]),
    ctlAddr: `127.0.0.1:${kPort}`,
    monitorAutoStart: false,
  });

  try {
    const base = `http://127.0.0.1:${hub.port}`;

    // 1) When readback mismatches requested global_proxy -> HTTP 502 + autoRolledBack + original rules preserved
    const failRes = await fetch(`${base}/api/routing-mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ routing_mode: 'global', global_proxy: 'us-node-2', global_strict: true }),
    });
    assert.equal(failRes.status, 502);
    const failJson = await failRes.json();
    assert.equal(failJson.ok, false);
    assert.equal(failJson.code, 'GLOBAL_LOCK_FAILED');
    assert.equal(failJson.autoRolledBack, true);
    assert.equal(loadRulesFile(rt.rulesFile).routing_mode, 'rule');

    // 2) Events timeline captures global_lock_rollback
    const evRes = await (await fetch(`${base}/api/monitor/events?window=24h&limit=20`)).json();
    assert.equal(evRes.ok, true);
    assert.ok(evRes.items.some((e) => e.kind === 'global_lock_rollback'));

    // 3) When kernel honors PUT -> succeeds with consistency.ok=true and locked readback
    forceMismatch = false;
    const okRes = await (await fetch(`${base}/api/routing-mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ routing_mode: 'global', global_proxy: 'us-node-2', global_strict: true }),
    })).json();
    assert.equal(okRes.ok, true);
    assert.equal(okRes.globalProxyLocked, 'us-node-2');
    assert.equal(okRes.consistency.ok, true);
    assert.equal(okRes.udpPolicy, 'proxy');
    assert.equal(okRes.udpSupported, true);

    // 4) GET /api/routing-mode returns consistency, udpPolicy, exceptions, dnsPolicy
    const rm = await (await fetch(`${base}/api/routing-mode`)).json();
    assert.equal(rm.consistency.ok, true);
    assert.equal(rm.global_strict, true);
    assert.ok(Array.isArray(rm.exceptions) && rm.exceptions.length >= 4);
    assert.ok(rm.dnsPolicy.overseasDns.length >= 1);

    // 5) GET /api/monitor/nodes returns structured node array
    const nodesRes = await (await fetch(`${base}/api/monitor/nodes?window=24h`)).json();
    assert.equal(nodesRes.ok, true);
    assert.ok(Array.isArray(nodesRes.nodes));

    // 6) GET /api/routing/verify checks office live connection + global selection
    const verRes = await (await fetch(`${base}/api/routing/verify`)).json();
    assert.equal(verRes.ok, true);
    const officeCheck = verRes.checks.find((c) => c.target === 'tvjira.hisense.com');
    assert.equal(officeCheck.status, 'pass');
    assert.equal(officeCheck.actualOutbound, '🏢 办公内网');
    const googleCheck = verRes.checks.find((c) => c.target === 'www.google.com');
    assert.equal(googleCheck.status, 'pass');

    // 7) GET /api/topology?view=physical works
    const physRes = await (await fetch(`${base}/api/topology?view=physical`)).json();
    assert.equal(physRes.ok, true);
    assert.equal(physRes.view, 'physical');
  } finally {
    await hub.close();
    await new Promise((r) => mockKernel.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
