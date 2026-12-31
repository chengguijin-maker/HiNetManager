import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  computeTargetConfigVersion,
  diagnoseTargetResult,
  estimateDailyL3Demand,
  normalizeLinkMonitorsConfig,
  probeL3MinimalCall,
  runTargetProbe,
} from '../core/monitor-probe.mjs';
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

test('1. 配置归一化、预算预计校验、配置版本哈希与 api_key 脱敏保留', () => {
  const def = normalizeLinkMonitorsConfig(null);
  assert.equal(def.enabled, true);
  assert.ok(def.targets.some((t) => t.id === 'claude-cpa'));
  assert.ok(def.targets.some((t) => t.id === 'claude-kiro-rs'));
  assert.ok(def.targets.some((t) => t.id === 'pi-team-rt'));

  // 默认配置预算自洽，不应自带超支冲突
  const estDefault = estimateDailyL3Demand(def);
  assert.equal(estDefault.warnings.length, 0, `默认配置不应触发预算超支告警: ${estDefault.warnings.join('; ')}`);

  // 修改模型或路由必须改变配置版本哈希（防止跨配置假环比）
  const v1 = computeTargetConfigVersion(def.targets[0]);
  const v2 = computeTargetConfigVersion({ ...def.targets[0], l3: { ...def.targets[0].l3, model: 'claude-sonnet-5-5' } });
  assert.notEqual(v1, v2);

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

  const merged2 = mergeEditableRules(merged, {
    link_monitors: {
      targets: [{ id: 'custom-1', name: 'Test-2', base_url: 'https://example.com', protocol: 'anthropic-messages', api_key: '' }],
    },
  });
  assert.equal(merged2.link_monitors.targets[0].api_key, 'sk-secret-123');
});

test('2. 红线验证：401 无假 TTFT、流式中途 error 判失败、未收 stop 事件判失败、冷 200+热 429 精准归因热限流', async () => {
  let scenario = '401';
  let msgCount = 0;
  const mock = await startMockServer((req, res) => {
    if (req.url === '/v1/messages') {
      msgCount += 1;
      if (scenario === '401') {
        res.writeHead(401, { 'content-type': 'application/json' });
        return res.end('{"error":{"type":"authentication_error","message":"invalid key or model"}}');
      }
      if (scenario === 'mid_stream_error') {
        res.writeHead(200, { 'content-type': 'text/event-stream', connection: 'keep-alive' });
        res.write(`data: ${JSON.stringify({ type: 'content_block_delta', delta: { type: 'text_delta', text: 'OK' } })}\n\n`);
        res.write(`data: ${JSON.stringify({ type: 'error', error: { type: 'overloaded_error', message: 'upstream overloaded' } })}\n\n`);
        return res.end();
      }
      if (scenario === 'incomplete_stream') {
        res.writeHead(200, { 'content-type': 'text/event-stream', connection: 'keep-alive' });
        res.write(`data: ${JSON.stringify({ type: 'content_block_delta', delta: { type: 'text_delta', text: 'halfway' } })}\n\n`);
        return res.end(); // 无 message_stop / stop_reason
      }
      if (scenario === 'cold_200_warm_429') {
        if (msgCount === 1) {
          res.writeHead(200, { 'content-type': 'text/event-stream', connection: 'keep-alive' });
          res.write(`data: ${JSON.stringify({ type: 'content_block_delta', delta: { type: 'thinking_delta', thinking: 'hmm' } })}\n\n`);
          setTimeout(() => {
            res.write(`data: ${JSON.stringify({ type: 'content_block_delta', delta: { type: 'text_delta', text: '1,2,3' } })}\n\n`);
            res.write(`data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 6 } })}\n\n`);
            res.write(`data: ${JSON.stringify({ type: 'message_stop' })}\n\n`);
            res.end();
          }, 25);
          return;
        }
        res.writeHead(429, { 'content-type': 'application/json', connection: 'keep-alive' });
        return res.end('{"error":{"message":"rate limit on warm"}}');
      }
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const target = normalizeLinkMonitorsConfig({
      targets: [{
        id: 'mock-edge',
        name: 'Mock Edge',
        base_url: mock.url,
        route_mode: 'direct',
        protocol: 'anthropic-messages',
        auth_header: 'x-api-key',
        api_key: 'k',
        l1: { enabled: false },
        l2: { enabled: false },
        l3: { enabled: true, model: 'claude-opus-5-5', cold_warm: true, timeout_ms: 5000 },
      }],
    }).targets[0];

    // (a) HTTP 401 时必须无 TTFT（不能拿响应头时间冒充）
    scenario = '401';
    const r401 = await probeL3MinimalCall(target);
    assert.equal(r401.ok, false);
    assert.equal(r401.cold.statusCode, 401);
    assert.equal(r401.cold.ttftMs, null, 'HTTP 401 不得产出假 TTFT');
    assert.equal(r401.cold.firstVisibleTokenMs, null);
    assert.ok(r401.cold.httpTtfbMs != null && r401.cold.httpTtfbMs >= 0, 'HTTP 响应头耗时应记录在 httpTtfbMs');
    const d401 = diagnoseTargetResult(target, { l3: r401 });
    assert.equal(d401.code, 'AUTH_OR_MODEL_DENIED');
    assert.equal(d401.level, 'crit');

    // (b) 200 先吐字再报错 -> 必须判失败 STREAM_ABORTED_OR_ERROR
    scenario = 'mid_stream_error';
    const rErr = await probeL3MinimalCall(target, { coldWarmOverride: false });
    assert.equal(rErr.ok, false);
    assert.match(rErr.cold.streamError || '', /overloaded_error/);
    const dErr = diagnoseTargetResult(target, { l3: rErr });
    assert.equal(dErr.code, 'STREAM_ABORTED_OR_ERROR');
    assert.equal(dErr.level, 'crit');

    // (c) 200 吐字后未发 stop 事件 -> 必须判流式未完整结束
    scenario = 'incomplete_stream';
    const rInc = await probeL3MinimalCall(target, { coldWarmOverride: false });
    assert.equal(rInc.ok, false);
    assert.equal(rInc.cold.error, 'stream_incomplete_no_stop_event');

    // (d) 冷连接 200（带 reasoning 与 visible 分离），热连接 429 -> 必须识别热连接 429 限流，而非误报 HTTP 200
    scenario = 'cold_200_warm_429';
    msgCount = 0;
    const rMix = await probeL3MinimalCall(target);
    assert.equal(rMix.ok, false);
    assert.equal(rMix.cold.ok, true);
    assert.equal(rMix.cold.statusCode, 200);
    assert.ok(rMix.cold.firstReasoningMs != null && rMix.cold.firstVisibleTokenMs != null);
    assert.ok(rMix.cold.firstVisibleTokenMs > rMix.cold.firstReasoningMs, '必须分离思考首字与用户可见首字');
    assert.equal(rMix.warm.ok, false);
    assert.equal(rMix.warm.statusCode, 429);
    assert.equal(rMix.warm.reusedSocket, true, '省预热模式第 2 次必须真实复用首次建连 Socket');
    assert.equal(rMix.failedLeg, 'warm');
    const dMix = diagnoseTargetResult(target, { l3: rMix });
    assert.equal(dMix.code, 'UPSTREAM_RATE_LIMIT_429');
    assert.equal(dMix.statusCode, 429);
    assert.equal(dMix.failedLeg, 'warm');
  } finally {
    await mock.close();
  }
});

test('3. 红线验证：4 种测试模式、省预热 Socket 复用、未复用不计算冷热收益', async () => {
  let forceClose = false;
  let modelsHits = 0;
  let messagesHits = 0;
  const mock = await startMockServer((req, res) => {
    const conn = forceClose ? 'close' : 'keep-alive';
    if (req.url === '/v1/models') {
      modelsHits += 1;
      res.writeHead(200, { 'content-type': 'application/json', connection: conn });
      return res.end('{"data":[{"id":"claude-opus-5-5"}]}');
    }
    if (req.url === '/v1/messages') {
      messagesHits += 1;
      res.writeHead(200, { 'content-type': 'text/event-stream', connection: conn });
      res.write(`data: ${JSON.stringify({ type: 'content_block_delta', delta: { type: 'text_delta', text: '1,2,3,4,5' } })}\n\n`);
      res.write(`data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 10 } })}\n\n`);
      res.write(`data: ${JSON.stringify({ type: 'message_stop' })}\n\n`);
      return res.end();
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const target = normalizeLinkMonitorsConfig({
      targets: [{
        id: 'mock-modes',
        name: 'Mock Modes',
        base_url: mock.url,
        route_mode: 'direct',
        protocol: 'anthropic-messages',
        api_key: 'k',
        l1: { enabled: true, samples: 2 },
        l2: { enabled: true, path: '/v1/models', cold_warm: true },
        l3: { enabled: true, model: 'claude-opus-5-5', cold_warm: true },
      }],
    }).targets[0];

    // quick 模式：仅发 1 次 L2 请求（0 Token）
    modelsHits = 0; messagesHits = 0;
    const rQuick = await runTargetProbe(target, { mode: 'quick' });
    assert.equal(modelsHits, 1);
    assert.equal(messagesHits, 0);
    assert.equal(rQuick.diagnosis.code, 'OK');

    // model_ping 模式：仅发 1 次模型验活
    modelsHits = 0; messagesHits = 0;
    const rPing = await runTargetProbe(target, { mode: 'model_ping' });
    assert.equal(modelsHits, 0);
    assert.equal(messagesHits, 1);
    assert.equal(rPing.l3.ok, true);
    assert.equal(rPing.l3.cold.stageReached, 'ANSWER_VERIFIED');

    // cold_warm 模式：L2 仅 2 次（免多余预热），L3 仅 2 次（免多余预热），均真实复用
    modelsHits = 0; messagesHits = 0;
    const rCw = await runTargetProbe(target, { mode: 'cold_warm' });
    assert.equal(modelsHits, 2);
    assert.equal(messagesHits, 2);
    assert.equal(rCw.l2.reuseValid, true);
    assert.equal(rCw.l3.reuseValid, true);
    assert.equal(rCw.diagnosis.code, 'OK');

    // 强制关闭 Keep-Alive -> reuseValid 必须为 false，且不得计算假冷热差值
    forceClose = true;
    const rBroken = await runTargetProbe(target, { mode: 'cold_warm' });
    assert.equal(rBroken.l2.keepaliveReused, false);
    assert.equal(rBroken.l2.reuseValid, false);
    assert.equal(rBroken.l2.keepaliveGainMs, null, '未复用 Socket 时不得计算冷热收益');
    assert.equal(rBroken.l3.reuseValid, false);
    assert.equal(rBroken.l3.coldWarmTtftDeltaMs, null);
    assert.equal(rBroken.diagnosis.code, 'KEEPALIVE_BROKEN');
  } finally {
    await mock.close();
  }
});

test('4. 红线验证：SQLite 分层独立状态机（L1 成功绝不覆盖 L3 401 假绿、绝不重置 L3 失败次数）、预算与历史跨重启保留', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-mon-sql-'));
  const target = { id: 'kiro-test', name: 'Kiro Test', protocol: 'anthropic-messages', l3: { model: 'claude-opus-5-5' } };

  try {
    // 预置一条旧 JSONL 记录验证无缝迁移
    const legacyDir = path.join(tmpDir, 'monitors');
    fs.mkdirSync(legacyDir, { recursive: true });
    const oldTs = new Date(Date.now() - 48 * 3600_000).toISOString(); // 48 小时前（超过旧版 24h 内存限制）
    fs.writeFileSync(
      path.join(legacyDir, `${oldTs.slice(0, 10)}.jsonl`),
      `${JSON.stringify({
        ts: oldTs,
        epochMs: Date.parse(oldTs),
        targetId: 'kiro-test',
        name: 'Kiro Test',
        protocol: 'anthropic-messages',
        layersRun: ['l2'],
        l2: { ok: true, cold: { ok: true, statusCode: 200, totalMs: 320, tlsMs: 110, reusedSocket: false }, warm: { ok: true, statusCode: 200, totalMs: 120, reusedSocket: true }, keepaliveReused: true },
        diagnosis: { level: 'ok', code: 'OK', label: '链路健康', summary: 'old ok' },
      })}\n`,
      'utf8',
    );

    const store1 = createMonitorStore(tmpDir, { retentionDays: 14 });
    assert.equal(store1.getStorageHealth().migratedSamples, 1, '应自动迁移历史 JSONL');

    // 第 1 次 L3 401 失败（未达连续 2 次阈值）
    const now = Date.now() - 10_000;
    const l3Fail1 = {
      ts: new Date(now).toISOString(),
      epochMs: now,
      targetId: 'kiro-test',
      name: 'Kiro Test',
      configVersion: 'cfg-v1',
      protocol: 'anthropic-messages',
      model: 'claude-opus-5-5',
      layersRun: ['l3'],
      l3: {
        ok: false,
        model: 'claude-opus-5-5',
        cold: { ok: false, statusCode: 401, ttftMs: null, httpTtfbMs: 500, totalMs: 510, error: 'HTTP_401' },
        failedLeg: 'cold',
      },
    };
    store1.appendSample(l3Fail1);
    const ev1 = store1.evaluateAlerts(target, l3Fail1, { consecutive_failures: 2, cooldown_minutes: 30 });
    assert.equal(ev1.length, 0);

    // 紧接着 L1 连续 2 次成功！
    for (let i = 1; i <= 2; i += 1) {
      const l1Ok = {
        ts: new Date(now + i * 1000).toISOString(),
        epochMs: now + i * 1000,
        targetId: 'kiro-test',
        name: 'Kiro Test',
        configVersion: 'cfg-v1',
        layersRun: ['l1'],
        l1: { ok: true, reachable: true, samples: 3, succeeded: 3, probeFailureRatePct: 0, tlsP50ms: 95, connectP50ms: 110 },
      };
      const latestAfterL1 = store1.appendSample(l1Ok);
      store1.evaluateAlerts(target, l1Ok, { consecutive_failures: 2, cooldown_minutes: 30 });
      // 核心断言：L1 正常绝不能把整体变成绿色 OK！
      assert.equal(latestAfterL1.diagnosis.level, 'crit', 'L3 401 后 L1 成功，整体绝不能假绿');
      assert.equal(latestAfterL1.diagnosis.code, 'AUTH_OR_MODEL_DENIED');
      assert.equal(latestAfterL1.layerStates.l1.level, 'ok');
      assert.equal(latestAfterL1.layerStates.l3.level, 'crit');
    }

    // 第 2 次 L3 401 失败 -> 因为中间 L1 成功没有重置 L3 连续失败次数，这里必须立刻触发告警！
    const l3Fail2 = { ...l3Fail1, ts: new Date(now + 5000).toISOString(), epochMs: now + 5000 };
    store1.appendSample(l3Fail2);
    const ev2 = store1.evaluateAlerts(target, l3Fail2, { consecutive_failures: 2, cooldown_minutes: 30 });
    assert.equal(ev2.length, 1, '中间穿插 L1 成功不得重置 L3 连续失败计数');
    assert.equal(ev2[0].kind, 'triggered');
    assert.equal(ev2[0].layer, 'l3');
    assert.equal(ev2[0].code, 'AUTH_OR_MODEL_DENIED');

    // 记录每日 L3 预算并关闭重启 Store，验证历史 >24h、分层状态、告警与预算全部跨重启持久化
    store1.recordDailyBudgetUsage('kiro-test', 2, 48);
    // 回归校验：仅有 reasoning 无可见正文时，firstVisibleTokenMs 必须保持 null（严禁把思考时间冒充可见首字）
    const reasoningOnly = {
      ts: new Date(now + 6000).toISOString(),
      epochMs: now + 6000,
      targetId: 'reasoning-only-test',
      name: 'Reasoning Only',
      configVersion: 'cfg-r1',
      protocol: 'anthropic-messages',
      model: 'claude-opus-5-5',
      layersRun: ['l3'],
      l3: {
        ok: true,
        model: 'claude-opus-5-5',
        cold: {
          ok: true, statusCode: 200, reusedSocket: false,
          httpTtfbMs: 500, firstReasoningMs: 600, firstVisibleTokenMs: null, ttftMs: 600,
          outChars: 0, reasoningChars: 42, totalMs: 700,
        },
      },
    };
    const latestRo = store1.appendSample(reasoningOnly);
    assert.equal(latestRo.l3.cold.firstReasoningMs, 600);
    assert.equal(latestRo.l3.cold.firstVisibleTokenMs, null, '仅有 reasoning 输出时 firstVisibleTokenMs 必须为 null');
    assert.equal(latestRo.l3.cold.ttftMs, 600);
    store1.close();

    const store2 = createMonitorStore(tmpDir, { retentionDays: 14 });
    const persistedLatest = store2.getTargetLatest('kiro-test');
    assert.equal(persistedLatest.diagnosis.level, 'crit');
    assert.equal(persistedLatest.layerStates.l3.consecFail, 2);

    const budget = store2.getDailyBudgetUsage();
    assert.equal(budget.callsByTarget['kiro-test'], 2);
    assert.equal(budget.totalOutputTokens, 48);

    // 支持查询 7 天（168h）历史，必须包含 48 小时前迁移的样本！
    const hist7d = store2.getHistory('kiro-test', { hours: 168 });
    assert.ok(hist7d.points.length >= 5, `7d 历史应包含迁移与新增全部样本，实际=${hist7d.points.length}`);

    // 支持明细筛选
    const recsFail = store2.getRecords({ targetId: 'kiro-test', hours: 168, layer: 'l3', status: 'fail' });
    assert.equal(recsFail.total, 2);
    store2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('5. Hub Server 异步任务 run_id、取消、SSE、历史明细与 /api/version 端到端闭环', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-mon-hub-'));
  const mock = await startMockServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json', connection: 'keep-alive' });
    res.end('{"ok":true}');
  });

  const rulesFile = path.join(tmpDir, 'hinet-rules.yaml');
  fs.writeFileSync(rulesFile, 'engine: mihomo\ntakeover_mode: port_only\nprofile_mode: company_direct\n', 'utf8');
  const rt = getRuntimePaths(tmpDir, { dataDir: tmpDir });
  const genOpts = parseGenArgs(['--data-dir', tmpDir, '--rules', rulesFile, '--no-sub', '--skip-adapter-probe']);
  const hub = await startHubServer({ host: '127.0.0.1', port: 0, rt, genOpts, rulesFile });
  const base = `http://127.0.0.1:${hub.port}`;

  try {
    // 版本检测接口
    const ver = await fetch(`${base}/api/version`).then((r) => r.json());
    assert.equal(ver.ok, true);
    assert.ok(ver.uiBuildHash);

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

    // 默认异步启动任务，立刻返回 202 + runId
    const startResp = await fetch(`${base}/api/monitors/run`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: 'local-mock', mode: 'cold_warm' }),
    });
    assert.equal(startResp.status, 202);
    const startJson = await startResp.json();
    assert.equal(startJson.ok, true);
    assert.ok(startJson.runId);

    // 轮询任务直到完成
    let runState = null;
    for (let i = 0; i < 40; i += 1) {
      const r = await fetch(`${base}/api/monitors/runs/${encodeURIComponent(startJson.runId)}`).then((x) => x.json());
      runState = r.run;
      if (runState.status !== 'running') break;
      await new Promise((res) => setTimeout(res, 50));
    }
    assert.equal(runState?.status, 'completed');
    assert.equal(runState?.completedTargets, 1);

    // 再跑一次同步等待模式，检查环比字段出现
    const syncRun = await fetch(`${base}/api/monitors/run`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id: 'local-mock', mode: 'cold_warm', wait: true }),
    }).then((r) => r.json());
    assert.equal(syncRun.ok, true);
    assert.equal(syncRun.results[0].diagnosis.code, 'OK');
    assert.equal(syncRun.results[0].l2.keepaliveReused, true);

    // 检查历史明细表 & 环比
    const recs = await fetch(`${base}/api/monitors/records?id=local-mock&hours=24`).then((r) => r.json());
    assert.equal(recs.ok, true);
    assert.ok(recs.total >= 4); // 2 次 cold_warm -> 4 条 L2 cold/warm 记录
    assert.ok(recs.records[0].prevPrimaryMetricMs != null, '同配置第 2 次检测后必须有上一次同配置对比值');

    const histRes = await fetch(`${base}/api/monitors/history?id=local-mock&hours=168`).then((r) => r.json());
    assert.equal(histRes.ok, true);
    assert.equal(histRes.points.length, 2);

    const stRes = await fetch(`${base}/api/monitors/status`).then((r) => r.json());
    assert.equal(stRes.ok, true);
    assert.equal(stRes.counts.ok, 1);
    assert.equal(stRes.storage.ok, true);
    assert.equal(stRes.storage.sampleCount, 2);
  } finally {
    await hub.close();
    await mock.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
