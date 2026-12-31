import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { normalizeLinkMonitorsConfig, runTargetProbe } from '../core/monitor-probe.mjs';
import { createMonitorStore } from '../core/monitor-store.mjs';
import { mergeEditableRules, sanitizeRulesForClient, startHubServer } from '../hub-server.mjs';
import { getRuntimePaths } from '../core/lifecycle.mjs';
import { parseGenArgs } from '../core/config.mjs';

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.keepAliveTimeout = 10000;
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        port,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

test('配置归一化、合法性校验与 api_key 脱敏保留', () => {
  const def = normalizeLinkMonitorsConfig(null);
  assert.equal(def.enabled, true);
  assert.ok(def.targets.some((t) => t.id === 'claude-cpa'));
  assert.ok(def.targets.some((t) => t.id === 'claude-kiro-rs'));
  assert.ok(def.targets.some((t) => t.id === 'pi-team-rt'));

  assert.throws(() => normalizeLinkMonitorsConfig({ targets: [{ id: 'bad', base_url: 'ftp://invalid' }] }), /base_url/);
  assert.throws(() => normalizeLinkMonitorsConfig({ targets: [{ id: 'bad', base_url: 'https://a.com', protocol: 'grpc' }] }), /protocol/);

  const merged = mergeEditableRules({}, {
    link_monitors: {
      targets: [{ id: 'custom-1', name: 'Test', base_url: 'https://example.com', protocol: 'anthropic-messages', api_key: 'sk-secret-123' }],
    },
  });
  const sanitized = sanitizeRulesForClient(merged);
  assert.equal(sanitized.link_monitors.targets[0].api_key, undefined);
  assert.equal(sanitized.link_monitors.targets[0].hasApiKey, true);

  // 空 api_key 提交不得覆盖已有密钥
  const merged2 = mergeEditableRules(merged, {
    link_monitors: {
      targets: [{ id: 'custom-1', name: 'Test-2', base_url: 'https://example.com', protocol: 'anthropic-messages', api_key: '' }],
    },
  });
  assert.equal(merged2.link_monitors.targets[0].api_key, 'sk-secret-123');
});

test('L1/L2/L3 完整流式冷/热复用探针与正常归因 OK', async () => {
  const mock = await startMockServer((req, res) => {
    if (req.url === '/v1/models') {
      res.writeHead(200, { 'content-type': 'application/json', connection: 'keep-alive' });
      return res.end(JSON.stringify({ data: [{ id: 'claude-opus-5-5' }] }));
    }
    if (req.url === '/v1/messages') {
      assert.equal(req.headers['x-api-key'], 'mock-key');
      res.writeHead(200, { 'content-type': 'text/event-stream', connection: 'keep-alive' });
      res.write(`data: ${JSON.stringify({ type: 'content_block_delta', delta: { type: 'text_delta', text: '1,2,3,' } })}\n\n`);
      setTimeout(() => {
        res.write(`data: ${JSON.stringify({ type: 'content_block_delta', delta: { type: 'text_delta', text: '4,5,6,7,8,9,10' } })}\n\n`);
        res.write(`data: ${JSON.stringify({ type: 'message_delta', usage: { output_tokens: 14 } })}\n\n`);
        res.end();
      }, 30);
      return;
    }
    res.writeHead(404); res.end();
  });

  try {
    const target = normalizeLinkMonitorsConfig({
      targets: [{
        id: 'mock-ok',
        name: 'Mock CPA',
        base_url: mock.url,
        route_mode: 'direct',
        protocol: 'anthropic-messages',
        auth_header: 'x-api-key',
        api_key: 'mock-key',
        l1: { enabled: true, samples: 2 },
        l2: { enabled: true, path: '/v1/models', cold_warm: true },
        l3: { enabled: true, model: 'claude-opus-5-5', cold_warm: true },
      }],
    }).targets[0];

    const res = await runTargetProbe(target, { layers: ['l1', 'l2', 'l3'], funnel: true });
    assert.equal(res.diagnosis.level, 'ok');
    assert.equal(res.diagnosis.code, 'OK');
    assert.equal(res.l1.succeeded, 2);
    assert.equal(res.l2.ok, true);
    assert.equal(res.l2.cold.reusedSocket, false);
    assert.equal(res.l2.warm.reusedSocket, true);
    assert.equal(res.l2.keepaliveReused, true);
    assert.equal(res.l3.ok, true);
    assert.equal(res.l3.cold.reusedSocket, false);
    assert.equal(res.l3.warm.reusedSocket, true);
    assert.ok(res.l3.warm.outTokens >= 10);
  } finally {
    await mock.close();
  }
});

test('L4 精准根因归因：L2=200 + L3=401 上游凭证枯竭、429 限流、Keep-Alive 断连、流式卡顿', async () => {
  let mode = 'cred_empty';
  const mock = await startMockServer((req, res) => {
    if (req.url === '/v1/models') {
      const conn = mode === 'no_keepalive' ? 'close' : 'keep-alive';
      res.writeHead(200, { 'content-type': 'application/json', connection: conn });
      return res.end('{"data":[]}');
    }
    if (req.url === '/v1/messages') {
      if (mode === 'cred_empty') {
        res.writeHead(401, { 'content-type': 'application/json' });
        return res.end('{"error":{"type":"authentication_error","message":"No available credentials for this request"}}');
      }
      if (mode === 'rate_limit') {
        res.writeHead(429, { 'content-type': 'application/json' });
        return res.end('{"error":{"message":"rate limit exceeded"}}');
      }
      if (mode === 'stall') {
        res.writeHead(200, { 'content-type': 'text/event-stream', connection: 'keep-alive' });
        res.write(`data: ${JSON.stringify({ type: 'content_block_delta', delta: { type: 'text_delta', text: 'first' } })}\n\n`);
        setTimeout(() => {
          res.write(`data: ${JSON.stringify({ type: 'content_block_delta', delta: { type: 'text_delta', text: 'second' } })}\n\n`);
          res.end();
        }, 220);
        return;
      }
    }
    res.writeHead(404); res.end();
  });

  try {
    const baseCfg = {
      id: 'mock-diag',
      name: 'Mock Diag',
      base_url: mock.url,
      route_mode: 'direct',
      protocol: 'anthropic-messages',
      api_key: 'k',
      l1: { enabled: true, samples: 1 },
      l2: { enabled: true, path: '/v1/models', cold_warm: true },
      l3: { enabled: true, model: 'claude-opus-5-5', cold_warm: true },
      thresholds: { max_chunk_gap_warn_ms: 150 },
    };
    const target = normalizeLinkMonitorsConfig({ targets: [baseCfg] }).targets[0];

    mode = 'cred_empty';
    const r1 = await runTargetProbe(target, { layers: ['l1', 'l2', 'l3'] });
    assert.equal(r1.l2.ok, true);
    assert.equal(r1.l3.ok, false);
    assert.equal(r1.diagnosis.code, 'AUTH_OR_CRED_EXHAUSTED');

    mode = 'rate_limit';
    const r2 = await runTargetProbe(target, { layers: ['l1', 'l2', 'l3'] });
    assert.equal(r2.diagnosis.code, 'UPSTREAM_RATE_LIMIT_429');

    mode = 'stall';
    const r3 = await runTargetProbe(target, { layers: ['l1', 'l2', 'l3'] });
    assert.equal(r3.diagnosis.code, 'STREAM_RETURN_STALL');

    mode = 'no_keepalive';
    const r4 = await runTargetProbe(target, { layers: ['l1', 'l2'] });
    assert.equal(r4.diagnosis.code, 'KEEPALIVE_BROKEN');
  } finally {
    await mock.close();
  }
});

test('时序存储、滑动基线、告警防抖与恢复事件，以及 hub-server REST API 闭环', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-mon-test-'));
  const mock = await startMockServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json', connection: 'keep-alive' });
    res.end('{"ok":true}');
  });

  // 1) Store 告警防抖与自动恢复
  const store = createMonitorStore(tmpDir, { retentionDays: 7 });
  const fakeTarget = { id: 't1', name: 'Target 1' };
  const failSample = { ts: new Date().toISOString(), epochMs: Date.now(), targetId: 't1', diagnosis: { level: 'crit', code: 'NET_LOSS_OR_TIMEOUT', summary: 'lost' } };
  const okSample = { ts: new Date().toISOString(), epochMs: Date.now() + 1000, targetId: 't1', l1: { tlsP50ms: 120 }, diagnosis: { level: 'ok', code: 'OK', summary: 'ok' } };
  assert.equal(store.evaluateAlert(fakeTarget, failSample, { consecutive_failures: 2, cooldown_minutes: 30 }), null);
  const trig = store.evaluateAlert(fakeTarget, failSample, { consecutive_failures: 2, cooldown_minutes: 30 });
  assert.equal(trig?.kind, 'triggered');
  assert.equal(trig?.code, 'NET_LOSS_OR_TIMEOUT');
  const resolved = store.evaluateAlert(fakeTarget, okSample, { consecutive_failures: 2, cooldown_minutes: 30 });
  assert.equal(resolved?.kind, 'resolved');

  // 2) Hub Server API 端到端闭环（沙箱模式不发公网定时请求）
  const rulesFile = path.join(tmpDir, 'hinet-rules.yaml');
  fs.writeFileSync(rulesFile, 'engine: mihomo\ntakeover_mode: port_only\nprofile_mode: company_direct\n', 'utf8');
  const rt = getRuntimePaths(tmpDir, { dataDir: tmpDir });
  const genOpts = parseGenArgs(['--data-dir', tmpDir, '--rules', rulesFile, '--no-sub', '--skip-adapter-probe']);
  const hub = await startHubServer({ host: '127.0.0.1', port: 0, rt, genOpts, rulesFile });
  const base = `http://127.0.0.1:${hub.port}`;

  try {
    const putRes = await fetch(`${base}/api/monitors/config`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        link_monitors: {
          enabled: true,
          targets: [{
            id: 'local-mock',
            name: 'Local Mock HTTP',
            base_url: mock.url,
            route_mode: 'direct',
            protocol: 'none',
            l1: { enabled: true, samples: 2 },
            l2: { enabled: true, path: '/health', cold_warm: true },
            l3: { enabled: false },
          }],
        },
      }),
    }).then((r) => r.json());
    assert.equal(putRes.ok, true);
    assert.equal(putRes.link_monitors.targets.length, 1);

    const runRes = await fetch(`${base}/api/monitors/run`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: 'local-mock', layers: ['l1', 'l2'] }),
    }).then((r) => r.json());
    assert.equal(runRes.ok, true);
    assert.equal(runRes.results.length, 1);
    assert.equal(runRes.results[0].diagnosis.code, 'OK');
    assert.equal(runRes.results[0].l2.keepaliveReused, true);

    const histRes = await fetch(`${base}/api/monitors/history?id=local-mock&hours=24`).then((r) => r.json());
    assert.equal(histRes.ok, true);
    assert.equal(histRes.points.length, 1);

    const stRes = await fetch(`${base}/api/monitors/status`).then((r) => r.json());
    assert.equal(stRes.ok, true);
    assert.equal(stRes.counts.ok, 1);
  } finally {
    await hub.close();
    await mock.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
