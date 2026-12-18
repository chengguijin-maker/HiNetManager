import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import { parseGenArgs } from '../core/config.mjs';
import {
  atomicWriteFileSync,
  cmdHubRestart,
  cmdRollback,
  cmdStart,
  cmdStop,
  decideKernelStartAction,
  getRuntimePaths,
  inspectKernelPathMismatch,
  isSafePathsMismatchError,
  probeKernelControlWithRetry,
  readSinglePidFile,
  resolveBinaryPath,
  safeApplyAndReload,
  saveLastKnownGood,
  verifyKernelPostApply,
  withConfigLock,
} from '../core/lifecycle.mjs';
import { isPidAlive, probeTcpPort, sleep, stopPidGracefully } from '../core/sys.mjs';
import { deployWin, parseArgs as parseDeployArgs, safeReplaceBinary } from '../deploy-win.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const LINUX_BIN = path.join(REPO_ROOT, 'bin', 'HiNetManager');

function createIsolatedRules(filePath, overrides = {}) {
  const doc = {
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
      public_nameservers: ['223.5.5.5'],
      proxy_nameservers: ['https://1.1.1.1/dns-query'],
    },
    sniffer: {
      enable: true,
      force_dns_mapping: true,
      parse_pure_ip: true,
      skip_domains: ['Mijia Cloud'],
    },
    tun: {
      stack: 'gvisor',
      mtu: 1400,
      disable_icmp_forwarding: true,
    },
    office_domains: ['hisense.com'],
    feishu_domains: ['feishu.cn'],
    custom: {
      direct: [],
      proxy: [],
      office: [],
    },
    app_listeners: [],
    ...overrides,
  };
  atomicWriteFileSync(filePath, YAML.stringify(doc, { lineWidth: 0 }));
  return filePath;
}

function makeTestEnv(prefix, portOffset) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const rt = getRuntimePaths(tmpDir);
  fs.mkdirSync(rt.providersDir, { recursive: true });
  const emptyUiDir = path.join(tmpDir, 'ui-empty');
  fs.mkdirSync(emptyUiDir, { recursive: true });
  const rulesDir = path.join(tmpDir, 'rules-local');
  fs.mkdirSync(rulesDir, { recursive: true });
  // 只读拷贝本机已缓存的 .mrs 规则与 geoip 到临时隔离目录，避免真实核心热加载时联网拉取阻塞超时
  const legacyCache = path.join(process.env.DEV_CACHE?.trim() || path.join(os.homedir(), '.cache'), 'HiNetManager');
  const seedBases = [rt.dataDir, legacyCache].filter(Boolean);
  for (const base of seedBases) {
    const srcRulesDir = path.join(base, 'rules');
    if (fs.existsSync(srcRulesDir)) {
      for (const f of fs.readdirSync(srcRulesDir)) {
        const dst = path.join(rulesDir, f);
        if (f.endsWith('.mrs') && !fs.existsSync(dst)) {
          try { fs.copyFileSync(path.join(srcRulesDir, f), dst); } catch {}
        }
      }
    }
    for (const g of ['geoip.metadb', 'geoip.dat']) {
      const src = path.join(base, g);
      const dst = path.join(tmpDir, g);
      if (fs.existsSync(src) && !fs.existsSync(dst)) {
        try { fs.copyFileSync(src, dst); } catch {}
      }
    }
  }
  const rulesFile = createIsolatedRules(rt.rulesFile);

  const ctlPort = 19090 + portOffset;
  const hubPort = 19091 + portOffset;
  const mixedPort = 17890 + portOffset;
  const officePort = 17820 + portOffset;

  const passThrough = [
    '--platform', 'wsl',
    '--rules', rulesFile,
    '--providers-dir', rt.providersDir,
    '--rules-dir', rulesDir,
    '--ui-dir', emptyUiDir,
    '--port-offset', String(portOffset),
    '--force-disable-tun',
    '--skip-adapter-probe',
    '--no-sub',
  ];

  const cleanup = async () => {
    try {
      await cmdStop(rt, passThrough, hubPort);
    } catch {}
    for (const pf of [rt.pidFile, rt.hubPidFile]) {
      const st = readSinglePidFile(pf);
      if (st?.alive) {
        try { await stopPidGracefully(st.pid); } catch {}
      }
    }
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  };

  return {
    tmpDir,
    rt,
    rulesFile,
    rulesDir,
    emptyUiDir,
    portOffset,
    ctlAddr: `127.0.0.1:${ctlPort}`,
    ctlPort,
    hubPort,
    mixedPort,
    officePort,
    passThrough,
    cleanup,
  };
}

// ============================================================================
// 用例 1：幂等 start（真实 WSL HiNetManager）
// ============================================================================
test('Case 1: idempotent cmdStart adopts live WSL HiNetManager without reload or PID change', async () => {
  assert.ok(fs.existsSync(LINUX_BIN), `Linux binary missing: ${LINUX_BIN}`);
  const env = makeTestEnv('hinet-resil-c1-', 20000);
  try {
    const first = await cmdStart(false, true, LINUX_BIN, env.passThrough, env.rt, env.hubPort);
    assert.equal(first.ok, true);
    assert.equal(first.adopted, false);
    assert.equal(first.reloaded, false);
    assert.ok(Number.isInteger(first.pid) && first.pid > 0);
    assert.equal(isPidAlive(first.pid), true);

    // 验证首次启动已固化 last-known-good
    const lkgCfg = path.join(env.rt.lastKnownGoodDir, 'runtime-config.yaml');
    const lkgRules = path.join(env.rt.lastKnownGoodDir, 'hinet-rules.yaml');
    const lkgMeta = path.join(env.rt.lastKnownGoodDir, 'meta.json');
    assert.equal(fs.existsSync(lkgCfg), true);
    assert.equal(fs.existsSync(lkgRules), true);
    assert.equal(fs.existsSync(lkgMeta), true);

    const cfgBefore = fs.readFileSync(env.rt.configFile, 'utf8');
    const cfgMtimeBefore = fs.statSync(env.rt.configFile).mtimeMs;

    // 再次执行 cmdStart，必须幂等 adopt，不重载配置、不改 PID
    const second = await cmdStart(false, true, LINUX_BIN, env.passThrough, env.rt, env.hubPort);
    assert.equal(second.ok, true);
    assert.equal(second.adopted, true);
    assert.equal(second.reloaded, false);
    assert.equal(second.pid, first.pid);
    assert.equal(isPidAlive(first.pid), true);
    assert.equal(fs.readFileSync(env.rt.configFile, 'utf8'), cfgBefore);
    assert.equal(fs.statSync(env.rt.configFile).mtimeMs, cfgMtimeBefore);

    const verRes = await fetch(`http://${env.ctlAddr}/version`);
    assert.equal(verRes.status, 200);
  } finally {
    await env.cleanup();
  }
});

// ============================================================================
// 用例 2：宽容探活防误杀（abort_busy / cleanup_stale / --force）
// ============================================================================
test('Case 2: tolerant probe prevents killing busy kernel, cleans stale process, and honors --force', async () => {
  // 2a. 决策矩阵单元测试
  assert.deepEqual(
    decideKernelStartAction({
      apiOk: false,
      winPid: null,
      pidFileState: { pid: 12345, alive: true },
      platform: 'linux',
      proxyPortsListening: true,
      force: false,
    }),
    { mode: 'abort_busy', realPid: 12345, stalePid: null },
  );
  assert.deepEqual(
    decideKernelStartAction({
      apiOk: false,
      winPid: null,
      pidFileState: { pid: 12345, alive: true },
      platform: 'linux',
      proxyPortsListening: true,
      force: true,
    }),
    { mode: 'cleanup_stale', realPid: null, stalePid: 12345 },
  );
  assert.deepEqual(
    decideKernelStartAction({
      apiOk: false,
      winPid: null,
      pidFileState: { pid: 12345, alive: true },
      platform: 'linux',
      proxyPortsListening: false,
      force: false,
    }),
    { mode: 'cleanup_stale', realPid: null, stalePid: 12345 },
  );

  // 2b. probeKernelControlWithRetry 重试行为（前 2 次超时/500，第 3 次成功）
  let retryCalls = 0;
  const retryOk = await probeKernelControlWithRetry({
    ctlAddr: '127.0.0.1:39990',
    retries: 3,
    intervalMs: 1,
    sleepFn: async () => {},
    probeApiFn: async () => {
      retryCalls += 1;
      if (retryCalls === 1) throw new Error('timeout');
      if (retryCalls === 2) return { ok: false, status: 500 };
      return { ok: true, status: 200 };
    },
  });
  assert.equal(retryOk.ok, true);
  assert.equal(retryOk.attempts, 3);

  // 2c. 控制接口连续返回 500/超时但业务端口仍监听 -> 报错且绝不强杀现役进程
  const env = makeTestEnv('hinet-resil-c2-', 20100);
  let dummyProc = null;
  try {
    // 启一个真实睡眠子进程作为“现役核心”验证绝不被杀
    dummyProc = spawn(process.execPath, ['-e', 'setInterval(()=>{}, 60000)'], { stdio: 'ignore' });
    atomicWriteFileSync(env.rt.pidFile, `${dummyProc.pid}\n`);

    let killCalled = false;
    let probeCount = 0;
    await assert.rejects(
      () => cmdStart(false, true, LINUX_BIN, env.passThrough, env.rt, env.hubPort, {
        probeRetries: 3,
        probeIntervalMs: 5,
        sleepFn: async () => {},
        probeApiFn: async () => {
          probeCount += 1;
          return { ok: false, status: 500 };
        },
        probeTcpPortFn: async (port) => port === env.mixedPort,
        killPidFn: async () => { killCalled = true; },
      }),
      (err) => {
        assert.equal(err.code, 'KERNEL_API_UNREACHABLE_PORTS_BUSY');
        assert.match(err.message, /--force/);
        return true;
      },
    );
    assert.equal(probeCount, 3);
    assert.equal(killCalled, false);
    assert.equal(isPidAlive(dummyProc.pid), true, 'busy kernel process MUST remain alive');

    // 2d. 接口与业务端口均不可达但残留进程存在 -> cleanup_stale 并拉起真实核心
    const stalePid = dummyProc.pid;
    let killedStalePid = null;
    const recovered = await cmdStart(false, true, LINUX_BIN, env.passThrough, env.rt, env.hubPort, {
      probeRetries: 2,
      probeIntervalMs: 5,
      killPidFn: async (pid) => {
        killedStalePid = pid;
        await stopPidGracefully(pid);
      },
    });
    assert.equal(killedStalePid, stalePid);
    assert.equal(isPidAlive(stalePid), false);
    assert.equal(recovered.ok, true);
    assert.equal(recovered.adopted, false);
    assert.notEqual(recovered.pid, stalePid);
    assert.equal(isPidAlive(recovered.pid), true);

    // 2e. 模拟控制接口 500 但业务端口仍在监听，显式传入 --force -> 允许强杀残留并重新拉起
    const livePidBeforeForce = recovered.pid;
    let forceKilledPid = null;
    let forceProbeRound = 0;
    const forced = await cmdStart(false, true, LINUX_BIN, [...env.passThrough, '--force'], env.rt, env.hubPort, {
      probeRetries: 2,
      probeIntervalMs: 5,
      probeApiFn: async (ctlAddr, secret, apiPath, method, body, timeout) => {
        // 前 2 次模拟 start 探活连续 500，后续放行真实 fetch 给 verifyKernelPostApply
        if (apiPath === '/version' && forceProbeRound < 2) {
          forceProbeRound += 1;
          return { ok: false, status: 500 };
        }
        return fetch(`http://${ctlAddr}${apiPath}`, {
          method: method || 'GET',
          signal: AbortSignal.timeout(timeout || 2000),
        });
      },
      killPidFn: async (pid) => {
        forceKilledPid = pid;
        await stopPidGracefully(pid);
      },
    });
    assert.equal(forceKilledPid, livePidBeforeForce);
    assert.equal(isPidAlive(livePidBeforeForce), false);
    assert.equal(forced.ok, true);
    assert.notEqual(forced.pid, livePidBeforeForce);
    assert.equal(isPidAlive(forced.pid), true);
  } finally {
    if (dummyProc && isPidAlive(dummyProc.pid)) {
      try { await stopPidGracefully(dummyProc.pid); } catch {}
    }
    await env.cleanup();
  }
});

// ============================================================================
// 用例 3：跨进程写锁、同链重入、僵尸锁自愈与原子写
// ============================================================================
test('Case 3: withConfigLock serializes concurrent writes, re-enters safely, heals stale locks, and atomicWriteFileSync leaves no tmp residue', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-resil-c3-'));
  const rt = getRuntimePaths(tmpDir);
  const lockPath = path.join(rt.tmpDir, 'config.lock');
  const sharedFile = path.join(tmpDir, 'shared-rules.yaml');
  atomicWriteFileSync(sharedFile, 'counter: 0\n');

  try {
    // 3a. 并发写串行互斥（不互相覆盖）
    const timeline = [];
    const writeStep = (tag, delayMs) => withConfigLock(rt, async () => {
      timeline.push(`${tag}:enter`);
      const cur = YAML.parse(fs.readFileSync(sharedFile, 'utf8'));
      await sleep(delayMs);
      cur.counter += 1;
      cur[tag] = true;
      atomicWriteFileSync(sharedFile, YAML.stringify(cur));
      // 验证同调用链嵌套重入不死锁
      await withConfigLock(rt, async () => {
        timeline.push(`${tag}:reenter`);
      }, { reason: `${tag}-inner` });
      timeline.push(`${tag}:exit`);
    }, { reason: tag, retryIntervalMs: 15, timeoutMs: 5000 });

    await Promise.all([writeStep('w1', 80), writeStep('w2', 40)]);
    const finalDoc = YAML.parse(fs.readFileSync(sharedFile, 'utf8'));
    assert.equal(finalDoc.counter, 2, 'concurrent updates must not overwrite each other');
    assert.equal(finalDoc.w1, true);
    assert.equal(finalDoc.w2, true);
    // 确保一个完全退出后另一个才进入
    const idx1Enter = timeline.indexOf('w1:enter');
    const idx1Exit = timeline.indexOf('w1:exit');
    const idx2Enter = timeline.indexOf('w2:enter');
    const idx2Exit = timeline.indexOf('w2:exit');
    assert.ok(
      (idx1Exit < idx2Enter) || (idx2Exit < idx1Enter),
      `expected strict serialization, got timeline=${JSON.stringify(timeline)}`,
    );
    assert.equal(fs.existsSync(lockPath), false, 'lock file should be removed after release');

    // 3b. 僵尸锁（已退出 PID）自动清理并成功获取锁
    const deadChild = spawn(process.execPath, ['-e', 'process.exit(0)'], { stdio: 'ignore' });
    await new Promise((r) => deadChild.on('exit', r));
    assert.equal(isPidAlive(deadChild.pid), false);
    fs.writeFileSync(lockPath, JSON.stringify({
      pid: deadChild.pid,
      startedAt: new Date().toISOString(),
      reason: 'crashed-proc',
      token: 'stale-dead-token',
    }), 'utf8');

    let acquiredAfterDead = false;
    await withConfigLock(rt, async () => {
      acquiredAfterDead = true;
      const cur = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
      assert.equal(cur.pid, process.pid);
    }, { reason: 'heal-dead', retryIntervalMs: 10, timeoutMs: 2000 });
    assert.equal(acquiredAfterDead, true);
    assert.equal(fs.existsSync(lockPath), false);

    // 3c. 活跃进程但锁失去心跳超期（mtime 超过 staleMs）自动清理接管
    fs.writeFileSync(lockPath, JSON.stringify({
      pid: process.pid,
      startedAt: new Date(Date.now() - 120_000).toISOString(),
      reason: 'hung-holder',
      token: 'stale-timeout-token',
    }), 'utf8');
    const oldTime = new Date(Date.now() - 120_000);
    fs.utimesSync(lockPath, oldTime, oldTime);
    let acquiredAfterStale = false;
    await withConfigLock(rt, async () => {
      acquiredAfterStale = true;
    }, { reason: 'heal-stale', staleMs: 1000, retryIntervalMs: 10, timeoutMs: 2000 });
    assert.equal(acquiredAfterStale, true);

    // 3c-2. 活跃持有者执行时间超过 staleMs 时，依靠心跳续期绝不被抢锁（maxActive === 1）
    let active = 0;
    let maxActive = 0;
    const longHold = () => withConfigLock(rt, async () => {
      active += 1;
      maxActive = Math.max(maxActive, active);
      await sleep(110);
      active -= 1;
    }, { staleMs: 35, retryIntervalMs: 8, timeoutMs: 3000, reason: 'long-op' });
    await Promise.all([longHold(), longHold()]);
    assert.equal(maxActive, 1, 'active lock holder with heartbeat must never be preempted');

    // 3d. 活跃未超期锁 -> 超时抛 CONFIG_LOCK_TIMEOUT
    fs.writeFileSync(lockPath, JSON.stringify({
      pid: process.pid,
      startedAt: new Date().toISOString(),
      reason: 'active-other',
      token: 'other-active-token',
    }), 'utf8');
    await assert.rejects(
      () => withConfigLock(rt, async () => {}, { reason: 'contender', timeoutMs: 80, retryIntervalMs: 15 }),
      (err) => err.code === 'CONFIG_LOCK_TIMEOUT',
    );
    fs.rmSync(lockPath, { force: true });

    // 3e. atomicWriteFileSync 原子替换且无 .tmp-* 残留
    for (let i = 0; i < 10; i += 1) {
      atomicWriteFileSync(sharedFile, `iter: ${i}\n`);
    }
    assert.equal(fs.readFileSync(sharedFile, 'utf8'), 'iter: 9\n');
    const leftovers = fs.readdirSync(tmpDir).filter((f) => f.includes('.tmp-'));
    assert.deepEqual(leftovers, []);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 用例 4：本机校验含 TUN 真实状态 & 坏配置自动回退（mock TUN + 真实 WSL 核心）
// ============================================================================
test('Case 4: verifyKernelPostApply detects tun.enable=false and safeApplyAndReload auto-rolls back on mock and real WSL kernel', async () => {
  // 4a. 模拟 takeover_mode=tun 但内核返回 tun.enable=false -> 判定失败并触发自动回退到 last-known-good
  const mockTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-resil-c4a-'));
  const mockRt = getRuntimePaths(mockTmp);
  mockRt.sandbox = false;
  fs.mkdirSync(mockRt.providersDir, { recursive: true });
  const goodRulesText = YAML.stringify({
    takeover_mode: 'port_only',
    profile_mode: 'company_direct',
    office_domains: ['hisense.com'],
  });
  const goodConfigText = 'mixed-port: 37891\nexternal-controller: 127.0.0.1:39091\ntun:\n  enable: false\n';
  atomicWriteFileSync(mockRt.rulesFile, goodRulesText);
  atomicWriteFileSync(mockRt.configFile, goodConfigText);
  saveLastKnownGood(mockRt, { configFile: mockRt.configFile, rulesFile: mockRt.rulesFile, reason: 'seed' });

  // 确认 last-known-good 固化完整
  assert.equal(fs.readFileSync(path.join(mockRt.lastKnownGoodDir, 'runtime-config.yaml'), 'utf8'), goodConfigText);
  assert.equal(fs.readFileSync(path.join(mockRt.lastKnownGoodDir, 'hinet-rules.yaml'), 'utf8'), goodRulesText);

  const putPaths = [];
  const mockProbeApi = async (_ctl, _sec, apiPath, method, body) => {
    if (method === 'PUT' && apiPath === '/configs?force=true') {
      putPaths.push({ path: body?.path, content: fs.readFileSync(body.path, 'utf8') });
      return { ok: true, status: 204 };
    }
    if (apiPath === '/version') return { ok: true, status: 200, json: async () => ({ meta: true, version: 'mock' }) };
    if (apiPath === '/configs') return { ok: true, status: 200, json: async () => ({ tun: { enable: false } }) };
    return { ok: true, status: 200, json: async () => ({}) };
  };

  try {
    // 直接验证 verifyKernelPostApply 精确拦截 tun.enable=false
    await assert.rejects(
      () => verifyKernelPostApply({
        ctlAddr: '127.0.0.1:39091',
        mixedPort: 37891,
        officePort: 37821,
        expectTun: true,
        rt: mockRt,
        timeoutMs: 20,
        retryIntervalMs: 5,
        probeApiFn: mockProbeApi,
        probeTcpPortFn: async () => true,
        sleepFn: async () => {},
      }),
      (err) => {
        assert.equal(err.code, 'POST_APPLY_VERIFY_FAILED');
        assert.match(err.message, /tun\.enable=false/);
        return true;
      },
    );

    // 写入期望开启 TUN 的规则并调用 safeApplyAndReload -> 触发自动回退到 last-known-good
    atomicWriteFileSync(mockRt.rulesFile, YAML.stringify({
      takeover_mode: 'tun',
      profile_mode: 'company_direct',
      office_domains: ['hisense.com'],
    }));
    const genOpts = parseGenArgs([
      '--platform', 'windows',
      '--rules', mockRt.rulesFile,
      '--providers-dir', mockRt.providersDir,
      '--skip-adapter-probe',
      '--no-sub',
    ]);
    await assert.rejects(
      () => safeApplyAndReload(genOpts, null, 'enable-tun-test', {
        rt: mockRt,
        skipDryRun: true,
        expectTun: true,
        verifyTimeoutMs: 20,
        verifyRetryIntervalMs: 5,
        probeApiFn: mockProbeApi,
        probeTcpPortFn: async () => true,
        sleepFn: async () => {},
      }),
      (err) => {
        assert.equal(err.code, 'POST_APPLY_VERIFY_FAILED');
        assert.equal(err.autoRolledBack, true);
        assert.equal(err.rollbackSource, 'last-known-good');
        return true;
      },
    );

    // 验证触发了两次 PUT /configs?force=true（第 1 次新配置，第 2 次自动回退 lkg），且规则与配置已还原
    assert.equal(putPaths.length, 2);
    assert.equal(putPaths[1].content, goodConfigText);
    assert.equal(fs.readFileSync(mockRt.configFile, 'utf8'), goodConfigText);
    assert.equal(fs.readFileSync(mockRt.rulesFile, 'utf8'), goodRulesText);
  } finally {
    fs.rmSync(mockTmp, { recursive: true, force: true });
  }

  // 4b. 在真实 WSL 核心上推送合法配置 -> 固化 last-known-good -> 再推送非法配置/坏规则 -> 拦截或自动回退，核心依然存活
  const env = makeTestEnv('hinet-resil-c4b-', 20200);
  try {
    const started = await cmdStart(false, true, LINUX_BIN, env.passThrough, env.rt, env.hubPort);
    assert.equal(started.ok, true);
    const livePid = started.pid;

    // 正常热加载一次，验证 last-known-good 更新为最新合法规则
    createIsolatedRules(env.rulesFile, { office_domains: ['hisense.com', 'verified-good.example'] });
    const goodRulesAfterApply = fs.readFileSync(env.rulesFile, 'utf8');
    const okRel = await safeApplyAndReload(
      parseGenArgs(env.passThrough),
      LINUX_BIN,
      'good-apply',
      { rt: env.rt, sandbox: false },
    );
    assert.equal(okRel.ok, true);
    assert.equal(okRel.verified, true);
    assert.equal(fs.readFileSync(path.join(env.rt.lastKnownGoodDir, 'hinet-rules.yaml'), 'utf8'), goodRulesAfterApply);

    // 场景 i：写入非法 YAML 坏规则 -> dry-run / loadRulesFile 拦截，不触碰现役核心
    const brokenRulesYaml = 'takeover_mode: invalid_mode_xyz\nprofile_mode: company_direct\n';
    atomicWriteFileSync(env.rulesFile, brokenRulesYaml);
    await assert.rejects(
      () => safeApplyAndReload(parseGenArgs(env.passThrough), LINUX_BIN, 'bad-rules-dryrun', { rt: env.rt, sandbox: false }),
      /无效 takeover_mode/,
    );
    assert.equal(isPidAlive(livePid), true);
    assert.equal(await probeTcpPort(env.mixedPort), true);
    assert.equal(await probeTcpPort(env.officePort), true);

    // 场景 ii：恢复合法规则后，跳过 dry-run 并通过自定义无效端口/冲突配置或推送坏配置使 PUT/校验失败 -> 自动回退到 last-known-good
    // 构造一个把 mixedPort 改到非法监听或让内核拒绝/校验失败的配置：把 rulesFile 写为新规则，但 expectTun=true（WSL 无 TUN，核心加载后 tun.enable=false）
    createIsolatedRules(env.rulesFile, { office_domains: ['hisense.com', 'bad-tun-attempt.example'] });
    await assert.rejects(
      () => safeApplyAndReload(parseGenArgs(env.passThrough), LINUX_BIN, 'real-kernel-auto-rollback', {
        rt: env.rt,
        skipDryRun: true,
        expectTun: true,
        verifyTimeoutMs: 400,
        verifyRetryIntervalMs: 100,
      }),
      (err) => {
        assert.equal(err.code, 'POST_APPLY_VERIFY_FAILED');
        assert.equal(err.autoRolledBack, true);
        assert.equal(err.rollbackSource, 'last-known-good');
        return true;
      },
    );

    // 验证现役核心 PID 未变、/version 与代理端口全部存活可用，且旧规则已还原
    assert.equal(isPidAlive(livePid), true);
    assert.equal((await fetch(`http://${env.ctlAddr}/version`)).status, 200);
    assert.equal(await probeTcpPort(env.mixedPort), true);
    assert.equal(await probeTcpPort(env.officePort), true);
    assert.equal(fs.readFileSync(env.rulesFile, 'utf8'), goodRulesAfterApply);
  } finally {
    await env.cleanup();
  }
});

// ============================================================================
// 用例 5：核心已死离线回滚（真实 SIGKILL + 离线 cmdRollback）
// ============================================================================
test('Case 5: offline cmdRollback revives SIGKILLed WSL kernel from last-known-good without control API or generateConfig', async () => {
  const env = makeTestEnv('hinet-resil-c5-', 20300);
  try {
    const started = await cmdStart(false, true, LINUX_BIN, env.passThrough, env.rt, env.hubPort);
    const deadPid = started.pid;
    assert.equal(isPidAlive(deadPid), true);

    const lkgRules = fs.readFileSync(path.join(env.rt.lastKnownGoodDir, 'hinet-rules.yaml'), 'utf8');

    // 真实 SIGKILL 杀掉核心，并故意破坏当前 runtime-config.yaml 与 hinet-rules.yaml
    process.kill(deadPid, 'SIGKILL');
    const waitDead = Date.now() + 3000;
    while (Date.now() < waitDead && isPidAlive(deadPid)) await sleep(50);
    assert.equal(isPidAlive(deadPid), false, 'kernel should be dead after SIGKILL');
    assert.equal(await probeTcpPort(env.ctlPort), false);

    atomicWriteFileSync(env.rt.configFile, 'BROKEN: : : [yaml\n');
    atomicWriteFileSync(env.rulesFile, 'takeover_mode: broken_value\n');

    // 调用离线 cmdRollback：不依赖控制接口、不联网、不调用 generateConfig（即使当前 rulesFile 已损坏也能直接用 lkg 恢复！）
    const rb = await cmdRollback({
      rt: env.rt,
      offline: true,
      explicitBin: LINUX_BIN,
      passThrough: env.passThrough,
      hubPort: env.hubPort,
      noHub: true,
    });
    assert.equal(rb.ok, true);
    assert.equal(rb.mode, 'offline');
    assert.equal(rb.source, 'last-known-good');
    assert.ok(Number.isInteger(rb.pid) && rb.pid > 0 && rb.pid !== deadPid);
    assert.equal(isPidAlive(rb.pid), true);

    // 验证 /version 与代理端口恢复可用，且 hinet-rules.yaml 已还原
    const verRes = await fetch(`http://${env.ctlAddr}/version`);
    assert.equal(verRes.status, 200);
    assert.equal(await probeTcpPort(env.mixedPort), true);
    assert.equal(await probeTcpPort(env.officePort), true);
    assert.equal(fs.readFileSync(env.rulesFile, 'utf8'), lkgRules);
  } finally {
    await env.cleanup();
  }
});

// ============================================================================
// 用例 6：hub-restart 隔离性（真实 WSL 核心 + Hub）
// ============================================================================
test('Case 6: cmdHubRestart replaces Hub PID while keeping running WSL kernel PID completely untouched', async () => {
  const env = makeTestEnv('hinet-resil-c6-', 20400);
  try {
    const started = await cmdStart(false, false, LINUX_BIN, env.passThrough, env.rt, env.hubPort);
    assert.equal(started.ok, true);
    const kernelPid = started.pid;
    const hubPidBefore = readSinglePidFile(env.rt.hubPidFile)?.pid;
    assert.ok(kernelPid > 0 && isPidAlive(kernelPid));
    assert.ok(hubPidBefore > 0 && isPidAlive(hubPidBefore));

    const ovBefore = await fetch(`http://127.0.0.1:${env.hubPort}/api/overview`);
    assert.equal(ovBefore.status, 200);

    // 执行 cmdHubRestart：只重启 Hub，绝不动核心
    const hr = await cmdHubRestart(env.passThrough, env.rt, env.hubPort);
    assert.equal(hr.ok, true);
    assert.equal(hr.action, 'hub-restart');
    assert.equal(hr.kernelTouched, false);
    assert.equal(hr.oldPid, hubPidBefore);
    assert.ok(hr.pid > 0 && hr.pid !== hubPidBefore);
    assert.equal(isPidAlive(hr.pid), true);
    assert.equal(isPidAlive(hubPidBefore), false);

    // 验证核心 PID 与状态完全未变
    assert.equal(isPidAlive(kernelPid), true);
    assert.equal(readSinglePidFile(env.rt.pidFile)?.pid, kernelPid);
    assert.equal((await fetch(`http://${env.ctlAddr}/version`)).status, 200);
    assert.equal(await probeTcpPort(env.mixedPort), true);

    const ovAfter = await (await fetch(`http://127.0.0.1:${env.hubPort}/api/overview`)).json();
    assert.equal(ovAfter.ok, true);
    assert.equal(ovAfter.status.pid, kernelPid);
  } finally {
    await env.cleanup();
  }
});

// ============================================================================
// 用例 7：deploy-win.mjs 规则保护、二进制安全替换与异常注入测试
// ============================================================================
test('Case 7: deploy-win.mjs preserves user rules, backs up on --overwrite-rules, deploys rescue.cmd, and handles binary .prev & lock errors', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-resil-c7-'));
  const fakeRepo = path.join(tmpDir, 'repo');
  const fakeHinet = path.join(fakeRepo, 'hinet');
  const fakeSrcCache = path.join(tmpDir, 'src-cache');
  const fakeTarget = path.join(tmpDir, 'target');
  const fakeWinCache = path.join(tmpDir, 'win-cache');
  const fakeWintun = path.join(tmpDir, 'wintun.dll');

  try {
    // 准备隔离源资产
    fs.mkdirSync(path.join(fakeRepo, 'bin'), { recursive: true });
    fs.mkdirSync(path.join(fakeRepo, 'node_modules', 'yaml'), { recursive: true });
    fs.mkdirSync(path.join(fakeHinet, 'core'), { recursive: true });
    fs.mkdirSync(path.join(fakeHinet, 'hub-ui'), { recursive: true });
    fs.mkdirSync(path.join(fakeHinet, 'tests'), { recursive: true });
    fs.mkdirSync(path.join(fakeSrcCache, 'ui'), { recursive: true });
    fs.mkdirSync(path.join(fakeSrcCache, 'rules'), { recursive: true });

    fs.writeFileSync(path.join(fakeRepo, 'bin', 'HiNetManager.exe'), Buffer.from('CORE-BIN-V1'));
    fs.writeFileSync(path.join(fakeRepo, 'bin', 'sysproxy.exe'), Buffer.from('SYSPROXY-V1'));
    fs.writeFileSync(path.join(fakeRepo, 'bin', 'HiNetDesktop.exe'), Buffer.from('DESKTOP-V1'));
    fs.writeFileSync(fakeWintun, Buffer.from('WINTUN-V1'));
    fs.writeFileSync(path.join(fakeRepo, 'package.json'), '{"name":"hinet"}\n');
    fs.writeFileSync(path.join(fakeRepo, 'node_modules', 'yaml', 'index.js'), 'export default {};\n');

    fs.copyFileSync(path.join(REPO_ROOT, 'hinet', 'rescue.cmd'), path.join(fakeHinet, 'rescue.cmd'));
    fs.writeFileSync(path.join(fakeHinet, 'hinet-rules.yaml'), 'takeover_mode: tun\n# repo-template-v1\n');
    for (const f of ['hinet-ctl.mjs', 'gen-config.mjs', 'sysproxy.mjs', 'hub-server.mjs', 'schema.mjs', 'verify-routing-cases.mjs']) {
      fs.writeFileSync(path.join(fakeHinet, f), `// ${f} v1\n`);
    }
    fs.writeFileSync(path.join(fakeHinet, 'core', 'lifecycle.mjs'), '// lifecycle v1\n');
    fs.writeFileSync(path.join(fakeHinet, 'hub-ui', 'index.html'), '<html>v1</html>\n');
    fs.writeFileSync(path.join(fakeHinet, 'tests', 'routing-cases.yaml'), 'cases: []\n');
    fs.writeFileSync(path.join(fakeSrcCache, 'ui', 'index.html'), '<html>zashboard</html>\n');

    const baseOpts = {
      appsBase: tmpDir,
      target: fakeTarget,
      winCache: fakeWinCache,
      srcCache: fakeSrcCache,
      wintunSrc: fakeWintun,
      overwriteRules: false,
    };
    const deps = { repoRoot: fakeRepo, hinetDir: fakeHinet };

    // 7a. 首次部署：初始化用户规则、部署模板与 rescue.cmd
    const r1 = deployWin(baseOpts, deps);
    assert.equal(r1.ok, true);
    assert.equal(r1.rulesStatus, 'initialized');
    assert.equal(r1.rulesPreserved, false);
    assert.equal(fs.existsSync(path.join(fakeTarget, 'rescue.cmd')), true);
    assert.equal(fs.existsSync(path.join(fakeTarget, 'hinet', 'hinet-rules.template.yaml')), true);
    assert.equal(fs.existsSync(path.join(fakeTarget, 'hinet', 'hinet-rules.yaml')), false);
    assert.equal(fs.readFileSync(r1.userRulesPath, 'utf8'), 'takeover_mode: tun\n# repo-template-v1\n');

    // 7b. 修改线上用户规则后二次部署：默认绝不覆盖（rulesPreserved: true）
    const customUserRules = 'takeover_mode: system_proxy\n# user-custom-do-not-overwrite\n';
    fs.writeFileSync(r1.userRulesPath, customUserRules, 'utf8');
    fs.writeFileSync(path.join(fakeHinet, 'hub-server.mjs'), '// hub-server v2\n');
    const r2 = deployWin(baseOpts, deps);
    assert.equal(r2.ok, true);
    assert.equal(r2.rulesPreserved, true);
    assert.equal(r2.rulesStatus, 'preserved');
    assert.equal(fs.readFileSync(r1.userRulesPath, 'utf8'), customUserRules);
    assert.equal(r2.coreRestartRequired, false);
    assert.equal(r2.hubRestartRequired, true);
    assert.match(r2.hint || '', /hub-restart/);

    // 7c. 显式 --overwrite-rules：覆盖用户规则并保留 .bak 备份
    const r3 = deployWin({ ...baseOpts, overwriteRules: true }, deps);
    assert.equal(r3.ok, true);
    assert.equal(r3.rulesStatus, 'overwritten');
    assert.equal(r3.rulesPreserved, false);
    assert.equal(r3.rulesBackupPath, `${r1.userRulesPath}.bak`);
    assert.equal(fs.readFileSync(r3.rulesBackupPath, 'utf8'), customUserRules);
    assert.equal(fs.readFileSync(r1.userRulesPath, 'utf8'), 'takeover_mode: tun\n# repo-template-v1\n');

    // 7d. 核心二进制更新：保留 .prev 备份且无 .tmp-* 残留，并提示需要维护窗口重启核心
    fs.writeFileSync(path.join(fakeRepo, 'bin', 'HiNetManager.exe'), Buffer.from('CORE-BIN-V2'));
    const r4 = deployWin(baseOpts, deps);
    assert.equal(r4.ok, true);
    assert.equal(r4.coreRestartRequired, true);
    const prevExe = path.join(fakeTarget, 'bin', 'HiNetManager.exe.prev');
    assert.equal(fs.existsSync(prevExe), true);
    assert.equal(fs.readFileSync(prevExe, 'utf8'), 'CORE-BIN-V1');
    assert.equal(fs.readFileSync(path.join(fakeTarget, 'bin', 'HiNetManager.exe'), 'utf8'), 'CORE-BIN-V2');
    assert.deepEqual(
      fs.readdirSync(path.join(fakeTarget, 'bin')).filter((f) => f.includes('.tmp-')),
      [],
    );

    // 7e. 异常注入：0 字节源二进制被拦截
    const emptyBin = path.join(tmpDir, 'empty.exe');
    fs.writeFileSync(emptyBin, Buffer.alloc(0));
    assert.throws(
      () => safeReplaceBinary(emptyBin, path.join(fakeTarget, 'bin', 'HiNetManager.exe')),
      /为空或无效/,
    );

    // 7f. 异常注入：目标二进制被进程占用（EBUSY）时清理临时文件且保持原文件完整
    fs.writeFileSync(path.join(fakeRepo, 'bin', 'HiNetManager.exe'), Buffer.from('CORE-BIN-V3'));
    const targetCoreExe = path.join(fakeTarget, 'bin', 'HiNetManager.exe');
    const busyFsOps = {
      ...fs,
      renameSync(src, dst) {
        if (dst === targetCoreExe) {
          const e = new Error('resource busy');
          e.code = 'EBUSY';
          throw e;
        }
        return fs.renameSync(src, dst);
      },
    };
    const r5 = deployWin(baseOpts, { ...deps, fsOps: busyFsOps });
    assert.equal(r5.ok, false);
    assert.equal(r5.lockedBinaries.length, 1);
    assert.equal(r5.lockedBinaries[0].code, 'EBUSY');
    assert.equal(fs.readFileSync(targetCoreExe, 'utf8'), 'CORE-BIN-V2', 'locked binary must remain intact');
    assert.deepEqual(
      fs.readdirSync(path.join(fakeTarget, 'bin')).filter((f) => f.includes('.tmp-')),
      [],
      'temp file must be cleaned up on lock failure',
    );

    // 7g. --skip-core-bin 开关：跳过替换运行中的 HiNetManager.exe，仅更新桌面托盘与 JS/Hub
    assert.equal(parseDeployArgs(['--skip-core-bin']).skipCoreBin, true);
    fs.writeFileSync(path.join(fakeRepo, 'bin', 'HiNetManager.exe'), Buffer.from('CORE-BIN-V4-SHOULD-SKIP'));
    fs.writeFileSync(path.join(fakeRepo, 'bin', 'HiNetDesktop.exe'), Buffer.from('DESKTOP-V2'));
    fs.writeFileSync(path.join(fakeHinet, 'hub-server.mjs'), '// hub-server v3\n');
    const r6 = deployWin({ ...baseOpts, skipCoreBin: true }, deps);
    assert.equal(r6.ok, true);
    assert.equal(r6.skippedCoreBin, true);
    assert.equal(r6.coreRestartRequired, false);
    assert.equal(r6.hubRestartRequired, true);
    assert.equal(fs.readFileSync(targetCoreExe, 'utf8'), 'CORE-BIN-V2', '--skip-core-bin must not overwrite HiNetManager.exe');
    assert.equal(fs.readFileSync(path.join(fakeTarget, 'bin', 'HiNetDesktop.exe'), 'utf8'), 'DESKTOP-V2');
    assert.equal(fs.readFileSync(path.join(fakeTarget, 'bin', 'HiNetDesktop.exe.prev'), 'utf8'), 'DESKTOP-V1');

    // 7h. 便携式默认布局与 --pack 绿色打包：不传 --win-cache/--data-dir 时默认落入 <target>/data
    const packTarget = path.join(tmpDir, 'portable-pack');
    const parsedPack = parseDeployArgs(['--pack', packTarget, '--src-cache', fakeSrcCache, '--wintun', fakeWintun]);
    assert.equal(parsedPack.packMode, true);
    assert.equal(parsedPack.dataDir, path.join(packTarget, 'data'));
    assert.equal(parsedPack.skipCoreBin, false);
    const rPack = deployWin(parsedPack, deps);
    assert.equal(rPack.ok, true);
    assert.equal(rPack.portable, true);
    assert.equal(rPack.dataDir, path.join(packTarget, 'data'));
    assert.equal(fs.existsSync(path.join(packTarget, 'rescue.cmd')), true);
    assert.equal(fs.existsSync(path.join(packTarget, 'data', 'hinet-rules.yaml')), true);
    assert.equal(fs.existsSync(path.join(packTarget, 'data', 'ui', 'index.html')), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 用例 8：rescue.cmd 静态核查
// ============================================================================
test('Case 8: hinet/rescue.cmd uses strict CRLF, UTF-8 without BOM, --restore/--native/--diag, and guards sysproxy off', () => {
  const rescuePath = path.join(REPO_ROOT, 'hinet', 'rescue.cmd');
  assert.equal(fs.existsSync(rescuePath), true, 'hinet/rescue.cmd must exist');
  const rawBuf = fs.readFileSync(rescuePath);

  // 无 UTF-8 BOM
  assert.equal(
    rawBuf.length >= 3 && rawBuf[0] === 0xef && rawBuf[1] === 0xbb && rawBuf[2] === 0xbf,
    false,
    'rescue.cmd must not have UTF-8 BOM (breaks @echo off in cmd.exe)',
  );

  const text = rawBuf.toString('utf8');
  // 严格 CRLF（不允许裸 LF）
  assert.ok(text.includes('\r\n'), 'rescue.cmd must use CRLF line endings');
  const bareLf = text.replace(/\r\n/g, '').includes('\n');
  assert.equal(bareLf, false, 'rescue.cmd must not contain bare LF');

  // 关键指令与分支齐全
  assert.match(text, /chcp\s+65001/i);
  assert.ok(text.includes('--restore'), 'missing --restore branch');
  assert.ok(text.includes('--native'), 'missing --native branch');
  assert.ok(text.includes('--diag'), 'missing --diag branch');
  assert.ok(text.includes('last-known-good'), 'must reference last-known-good');

  // sysproxy.exe off 前必须有指向 127.0.0.1:17890 的守卫条件
  const nativeSectionIdx = text.indexOf('\r\n:DO_NATIVE\r\n');
  assert.ok(nativeSectionIdx >= 0, 'missing :DO_NATIVE label');
  const diagSectionIdx = text.indexOf('\r\n:DO_DIAG\r\n', nativeSectionIdx);
  assert.ok(diagSectionIdx > nativeSectionIdx, 'missing :DO_DIAG label');
  const nativeSection = text.slice(nativeSectionIdx, diagSectionIdx);
  const guardIdx = nativeSection.indexOf('127.0.0.1:17890');
  const offIdx = nativeSection.search(/sysproxy\.exe"\s+off\s+127\.0\.0\.1\s+17890/i);
  assert.ok(guardIdx >= 0, 'missing 127.0.0.1:17890 guard in :DO_NATIVE');
  assert.ok(offIdx > guardIdx, '127.0.0.1:17890 guard must precede sysproxy.exe off');

  // 便携式路径锚定：默认使用 %SCRIPT_DIR%\data，不依赖 DEV_CACHE / DEV_TMP / DEV_LOGS
  assert.ok(text.includes('%SCRIPT_DIR%\\data'), 'rescue.cmd must default DATA_DIR to %SCRIPT_DIR%\\data');
  assert.ok(text.includes('HINET_DATA_DIR'), 'rescue.cmd should allow optional HINET_DATA_DIR override');
  assert.equal(text.includes('DEV_CACHE'), false, 'rescue.cmd must not depend on DEV_CACHE');
  assert.equal(text.includes('DEV_TMP'), false, 'rescue.cmd must not depend on DEV_TMP');
  assert.equal(text.includes('DEV_LOGS'), false, 'rescue.cmd must not depend on DEV_LOGS');

  // 提权启动路径必须在提权后的进程环境内注入 SAFE_PATHS（避免 UAC 边界丢失）
  const launchSectionIdx = text.indexOf('\r\n:LAUNCH_KERNEL\r\n');
  assert.ok(launchSectionIdx >= 0, 'missing :LAUNCH_KERNEL label');
  const launchSection = text.slice(launchSectionIdx, text.indexOf('\r\n:DO_RESTORE\r\n', launchSectionIdx));
  assert.ok(launchSection.includes('-EncodedCommand'), ':LAUNCH_KERNEL should pass SAFE_PATHS inside elevated PowerShell via -EncodedCommand');
  assert.ok(launchSection.includes('$env:SAFE_PATHS='), ':LAUNCH_KERNEL should inject SAFE_PATHS inside elevated script');
});

// ============================================================================
// 用例 9：零环境变量便携式路径锚定与 --data-dir 单开关重定向
// ============================================================================
test('Case 9: portable paths anchor under APP_HOME/data without DEV_CACHE/DEV_TMP/DEV_LOGS and support HINET_DATA_DIR / --data-dir', async () => {
  const { getDefaultPaths, APP_HOME } = await import('../core/config.mjs');
  const savedEnv = {
    DEV_CACHE: process.env.DEV_CACHE,
    DEV_TMP: process.env.DEV_TMP,
    DEV_LOGS: process.env.DEV_LOGS,
    AGENTS_ROOT: process.env.AGENTS_ROOT,
    HINET_DATA_DIR: process.env.HINET_DATA_DIR,
  };
  try {
    delete process.env.DEV_CACHE;
    delete process.env.DEV_TMP;
    delete process.env.DEV_LOGS;
    delete process.env.AGENTS_ROOT;
    delete process.env.HINET_DATA_DIR;

    const d = getDefaultPaths();
    assert.equal(d.appHome, APP_HOME);
    assert.equal(d.dataDir, path.join(APP_HOME, 'data'));
    assert.equal(d.userRulesFile, path.join(APP_HOME, 'data', 'hinet-rules.yaml'));
    assert.equal(d.runtimeDir, path.join(APP_HOME, 'data', 'runtime'));
    assert.equal(d.logsDir, path.join(APP_HOME, 'data', 'logs'));
    assert.equal(d.sandboxBaseDir, path.join(APP_HOME, 'data', 'dev-sandbox'));

    const rt = getRuntimePaths();
    assert.equal(rt.workDir, path.join(APP_HOME, 'data'));
    assert.equal(rt.tmpDir, path.join(APP_HOME, 'data', 'runtime'));
    assert.equal(rt.logDir, path.join(APP_HOME, 'data', 'logs'));
    assert.equal(rt.lastKnownGoodDir, path.join(APP_HOME, 'data', 'last-known-good'));
    assert.equal(rt.configFile, path.join(APP_HOME, 'data', 'runtime', 'runtime-config.yaml'));

    // 单一 --data-dir 重定向全部可变状态
    const customDir = path.join(os.tmpdir(), `hinet-portable-custom-${process.pid}`);
    const parsed = parseGenArgs(['--data-dir', customDir]);
    assert.equal(parsed.dataDir, customDir);
    assert.equal(parsed.rulesFile, path.join(customDir, 'hinet-rules.yaml'));
    assert.equal(parsed.providersDir, path.join(customDir, 'providers'));
    const rtCustom = getRuntimePaths(null, { dataDir: customDir });
    assert.equal(rtCustom.workDir, customDir);
    assert.equal(rtCustom.tmpDir, path.join(customDir, 'runtime'));
    assert.equal(rtCustom.logDir, path.join(customDir, 'logs'));
    assert.equal(rtCustom.lastKnownGoodDir, path.join(customDir, 'last-known-good'));

    // HINET_DATA_DIR 环境变量覆盖
    process.env.HINET_DATA_DIR = customDir;
    assert.equal(getDefaultPaths().dataDir, customDir);
  } finally {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

// ============================================================================
// 用例 10：配置全相对路径 + 整目录改名搬迁后直接 -t 通过 + start.cmd 静态校验
// ============================================================================
test('Case 10: generated config uses relative paths under dataDir and survives moving the whole directory to a new path', async () => {
  const { generateConfig, toPortableConfigPath } = await import('../core/config.mjs');
  assert.equal(toPortableConfigPath('/a/b/data/ui', '/a/b/data'), 'ui');
  assert.equal(toPortableConfigPath('/a/b/data/rules/gfw.mrs', '/a/b/data', { prefixDot: true }), './rules/gfw.mrs');
  assert.equal(toPortableConfigPath('/outside/custom.yaml', '/a/b/data', { prefixDot: true }), '/outside/custom.yaml');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-relocate-'));
  const dirA = path.join(tmpRoot, 'original-app');
  const dataA = path.join(dirA, 'data');
  const dirB = path.join(tmpRoot, 'relocated-somewhere-else', 'HiNetManager');
  const dataB = path.join(dirB, 'data');
  try {
    fs.mkdirSync(path.join(dataA, 'ui'), { recursive: true });
    fs.mkdirSync(path.join(dataA, 'rules'), { recursive: true });
    fs.mkdirSync(path.join(dataA, 'providers'), { recursive: true });
    fs.mkdirSync(path.join(dataA, 'last-known-good'), { recursive: true });
    fs.writeFileSync(path.join(dataA, 'ui', 'index.html'), '<html>ok</html>\n');
    fs.writeFileSync(path.join(dataA, 'providers', 'sub-main.yaml'), 'proxies:\n  - { name: demo, type: http, server: 127.0.0.1, port: 18080 }\n');

    // 从只读种子拷贝 .mrs 与 geoip（供真实 HiNetManager -t 离线验证）
    const legacyCache = path.join(process.env.DEV_CACHE?.trim() || path.join(os.homedir(), '.cache'), 'HiNetManager');
    for (const f of ['gfw.mrs', 'cn-ip.mrs', 'cn-domain.mrs', 'private-domain.mrs']) {
      const s = path.join(legacyCache, 'rules', f);
      if (fs.existsSync(s)) fs.copyFileSync(s, path.join(dataA, 'rules', f));
    }
    for (const g of ['geoip.metadb', 'geoip.dat']) {
      const s = path.join(legacyCache, g);
      if (fs.existsSync(s)) fs.copyFileSync(s, path.join(dataA, g));
    }

    const rulesPath = path.join(dataA, 'hinet-rules.yaml');
    createIsolatedRules(rulesPath, {
      subscriptions: [{ id: 'sub-main', name: '本地缓存', enabled: true, url: '', cred_id: '' }],
    });
    const outCfgA = path.join(dataA, 'last-known-good', 'runtime-config.yaml');
    const genOpts = parseGenArgs([
      '--platform', 'wsl',
      '--data-dir', dataA,
      '--rules', rulesPath,
      '--port-offset', '29000',
      '--force-disable-tun',
      '--skip-adapter-probe',
      '--out', outCfgA,
    ]);
    const { cfg, yamlText } = await generateConfig(genOpts);

    // 验证配置内全部为相对路径，不含源绝对路径
    assert.equal(cfg['external-ui'], 'ui');
    assert.equal(cfg['rule-providers'].gfw.path, './rules/gfw.mrs');
    assert.equal(cfg['rule-providers']['cn-domain'].path, './rules/cn-domain.mrs');
    assert.equal(cfg['proxy-providers']['sub-main'].path, './providers/sub-main.yaml');
    assert.equal(yamlText.includes(dirA), false, 'generated portable config must not hardcode original app path');

    // 整目录搬迁至全新路径 B（原路径 A 不再存在）
    fs.mkdirSync(path.dirname(dirB), { recursive: true });
    fs.renameSync(dirA, dirB);
    assert.equal(fs.existsSync(dirA), false);
    assert.equal(fs.existsSync(dataB), true);

    // 直接使用搬迁后的目录 B 离线校验（不重新生成配置）
    const outCfgB = path.join(dataB, 'last-known-good', 'runtime-config.yaml');
    execFileSync(LINUX_BIN, ['-t', '-d', dataB, '-f', outCfgB], {
      encoding: 'utf8',
      env: { ...process.env, SAFE_PATHS: dataB },
      timeout: 15000,
    });

    // 验证 start.cmd 编码、CRLF、调用系统 node.exe 与无 Node 离线降级逻辑
    const startPath = path.join(REPO_ROOT, 'hinet', 'start.cmd');
    const buf = fs.readFileSync(startPath);
    assert.equal(buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf, false, 'start.cmd must not have BOM');
    const txt = buf.toString('utf8');
    assert.ok(txt.includes('\r\n'), 'start.cmd must use CRLF');
    assert.equal(txt.replace(/\r\n/g, '').includes('\n'), false, 'start.cmd must not contain bare LF');
    assert.ok(txt.includes('where node.exe'), 'start.cmd must locate system node.exe');
    assert.equal(txt.includes('%BIN_DIR%\\node.exe'), false, 'start.cmd must not require bundled bin\\node.exe');
    assert.ok(txt.includes('HiNetManager.exe'), 'start.cmd must check running HiNetManager.exe before offline fallback');
    assert.ok(txt.includes('--restore'), 'start.cmd must fall back to rescue.cmd --restore only when kernel is not running');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

// ============================================================================
// 用例 11：第二轮审查 5 大异常场景 + 3 项优化红绿回归
// ============================================================================
test('Case 11: dry-run isolation, bidirectional TUN check, verified auto-rollback, safe rollback, atomic rule update, and tail log reader', async () => {
  const { runDryRun, createSnapshot, cmdUpdateRules } = await import('../core/lifecycle.mjs');
  const { readTailLines } = await import('../hub-server.mjs');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-resil-c11-'));
  const rt = getRuntimePaths(null, { dataDir: tmpDir });
  const genOpts = parseGenArgs(['--data-dir', tmpDir, '--platform', 'wsl', '--skip-adapter-probe', '--no-sub']);

  try {
    fs.mkdirSync(rt.providersDir, { recursive: true });
    fs.mkdirSync(rt.rulesDir, { recursive: true });
    fs.mkdirSync(rt.tmpDir, { recursive: true });

    // 11a. dry-run 失败不得删除正式 share-links.txt
    createIsolatedRules(genOpts.rulesFile, { share_links: [] });
    const liveShare = path.join(rt.providersDir, 'share-links.txt');
    fs.writeFileSync(liveShare, 'ss://preserved-fixture\n', 'utf8');
    await assert.rejects(
      () => runDryRun(genOpts, '/usr/bin/false', rt, { sandbox: false }),
      /校验失败/,
    );
    assert.equal(fs.existsSync(liveShare), true, 'dry-run must never delete live share-links.txt');
    assert.equal(fs.readFileSync(liveShare, 'utf8'), 'ss://preserved-fixture\n');

    // 11b. TUN 双向校验：预期关闭(expectTun=false)但内核仍返回 tun.enable=true 必须判定失败
    const tunOnApi = async (_ctl, _sec, ep) => {
      if (ep === '/version') return { ok: true, status: 200, json: async () => ({ meta: true }) };
      if (ep === '/configs') return { ok: true, status: 200, json: async () => ({ tun: { enable: true } }) };
      return { ok: true, status: 204 };
    };
    await assert.rejects(
      () => verifyKernelPostApply({
        ctlAddr: '127.0.0.1:39099',
        mixedPort: 37899,
        officePort: 37829,
        expectTun: false,
        rt,
        timeoutMs: 30,
        retryIntervalMs: 10,
        probeApiFn: tunOnApi,
        probeTcpPortFn: async () => true,
        sleepFn: async () => {},
      }),
      /预期 TUN 关闭/,
    );

    // 11c. 自动回退后复验：PUT 返回 204 但回退后代理端口仍不可连 -> autoRolledBack 必须为 false
    atomicWriteFileSync(rt.configFile, 'mixed-port: 17890\ntun:\n  enable: false\n');
    saveLastKnownGood(rt, { configFile: rt.configFile, rulesFile: genOpts.rulesFile, reason: 'c11-seed' });
    assert.equal(fs.existsSync(path.join(rt.lastKnownGoodDir, 'share-links.txt')), true, 'saveLastKnownGood must preserve share-links.txt');

    let caughtRb = null;
    try {
      await safeApplyAndReload(genOpts, null, 'c11-fail-rb', {
        rt,
        skipDryRun: true,
        expectTun: false,
        probeApiFn: async (_ctl, _sec, ep) => ({ ok: true, status: 200, json: async () => ({ tun: { enable: false } }) }),
        probeTcpPortFn: async () => false, // 主应用与回退后端口都不可连
        verifyTimeoutMs: 25,
        verifyRetryIntervalMs: 10,
        sleepFn: async () => {},
      });
    } catch (e) {
      caughtRb = e;
    }
    assert.ok(caughtRb, 'expected safeApplyAndReload to fail');
    assert.equal(caughtRb.autoRolledBack, false, 'autoRolledBack must be false when post-rollback verification fails');
    assert.match(caughtRb.rollbackError || '', /TCP 不可连/);

    // 11d. 损坏快照在线回滚失败：原正式 hinet-rules.yaml 与 share-links.txt 完好无损
    const origRulesText = fs.readFileSync(genOpts.rulesFile, 'utf8');
    const badSnap = createSnapshot(rt, genOpts.rulesFile, 'corrupt-snap', 'bad: [\n');
    await assert.rejects(
      () => cmdRollback({
        rt,
        snapshotId: badSnap.id,
        genOpts,
        explicitBin: '/usr/bin/false',
        probeApiFn: async () => ({ ok: true, status: 200 }),
      }),
    );
    assert.equal(fs.readFileSync(genOpts.rulesFile, 'utf8'), origRulesText, 'failed rollback must preserve live rules');
    assert.equal(fs.readFileSync(liveShare, 'utf8'), 'ss://preserved-fixture\n');

    // 11e. 离线回滚先 -t 校验再停核心：坏配置时绝不杀现役进程
    const dummyProc = spawn(process.execPath, ['-e', 'setInterval(()=>{}, 10000)'], { stdio: 'ignore' });
    try {
      atomicWriteFileSync(rt.pidFile, `${dummyProc.pid}\n`);
      const badCfgSnap = createSnapshot(rt, genOpts.rulesFile, 'bad-offline-cfg');
      atomicWriteFileSync(path.join(rt.snapshotsDir, badCfgSnap.id, 'runtime-config.yaml'), 'not valid: [yaml\n');
      await assert.rejects(
        () => cmdRollback({
          rt,
          snapshotId: badCfgSnap.id,
          offline: true,
          genOpts,
          explicitBin: LINUX_BIN,
        }),
        /校验失败/,
      );
      assert.equal(isPidAlive(dummyProc.pid), true, 'offline rollback must NOT kill running kernel before -t passes');
    } finally {
      try { dummyProc.kill('SIGKILL'); } catch {}
    }

    // 11f. cmdUpdateRules 原子整组切换：部分下载失败时旧规则库全部保持不变且无 .tmp 残留
    const gfwFile = path.join(rt.rulesDir, 'gfw.mrs');
    const cnIpFile = rt.cnIpFile;
    fs.writeFileSync(gfwFile, 'OLD-GFW', 'utf8');
    fs.writeFileSync(cnIpFile, 'OLD-CNIP', 'utf8');
    const partialRes = await cmdUpdateRules(null, ['--data-dir', tmpDir], rt, {
      execFileFn: async (_cmd, args) => {
        const outIdx = args.indexOf('-o');
        const outPath = args[outIdx + 1];
        if (outPath.includes('cn-ip.mrs')) return { ok: false, code: 28, stderr: 'timeout' };
        fs.writeFileSync(outPath, 'NEW-PARTIAL', 'utf8');
        return { ok: true, code: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(partialRes.ok, false);
    assert.equal(fs.readFileSync(gfwFile, 'utf8'), 'OLD-GFW', 'partial failure must not overwrite any old rule file');
    assert.equal(fs.readFileSync(cnIpFile, 'utf8'), 'OLD-CNIP');
    assert.deepEqual(fs.readdirSync(rt.rulesDir).filter((f) => f.includes('.tmp-')), []);

    // 11g. readTailLines 只读尾部固定字节并正确返回最后 N 行
    const bigLog = path.join(tmpDir, 'big.log');
    const lines = Array.from({ length: 2500 }, (_, i) => `line-${String(i + 1).padStart(4, '0')} ${'x'.repeat(80)}`);
    fs.writeFileSync(bigLog, `${lines.join('\n')}\n`, 'utf8');
    const tail = readTailLines(bigLog, 40, 65536);
    assert.equal(tail.length, 40);
    assert.ok(tail[0].startsWith('line-2500 '), `unexpected newest line: ${tail[0]}`);
    assert.ok(tail[39].startsWith('line-2461 '), `unexpected 40th line: ${tail[39]}`);

    // 11h. rescue.cmd 静态检查：:DO_RESTORE 必须先执行 -t 校验再 call :STOP_HINET_KERNEL
    const rescueTxt = fs.readFileSync(path.join(REPO_ROOT, 'hinet', 'rescue.cmd'), 'utf8');
    const restoreIdx = rescueTxt.indexOf('\r\n:DO_RESTORE\r\n');
    const nativeIdx = rescueTxt.indexOf('\r\n:DO_NATIVE\r\n', restoreIdx);
    const restoreSec = rescueTxt.slice(restoreIdx, nativeIdx);
    const tCheckIdx = restoreSec.indexOf('-t -d');
    const stopIdx = restoreSec.indexOf('call :STOP_HINET_KERNEL');
    assert.ok(tCheckIdx > 0 && stopIdx > tCheckIdx, 'rescue.cmd must run -t config check BEFORE stopping kernel');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 用例 12：事故复盘回归（EADDRINUSE 锁释放、Hub 复用、SAFE_PATHS 误收编与精准提示）
// ============================================================================
test('Case 12: EADDRINUSE rejects cleanly releasing config.lock, launchKernel reuses live Hub, SAFE_PATHS mismatch skips futile rollback, and adopt detects path mismatch', async () => {
  const { startHubServer } = await import('../hub-server.mjs');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-resil-c12-'));
  const rt = getRuntimePaths(null, { dataDir: tmpDir });
  const genOpts = parseGenArgs(['--data-dir', tmpDir, '--platform', 'wsl', '--skip-adapter-probe', '--no-sub']);

  // 12a. startHubServer 撞端口必须正常 reject（绝不触发未捕获 error 跳过 withConfigLock finally）
  const blocker = net.createServer();
  await new Promise((resolve) => blocker.listen(0, '127.0.0.1', resolve));
  const busyPort = blocker.address().port;
  try {
    fs.mkdirSync(rt.tmpDir, { recursive: true });
    fs.mkdirSync(rt.providersDir, { recursive: true });
    createIsolatedRules(genOpts.rulesFile, {});
    const lockFile = path.join(rt.tmpDir, 'config.lock');
    await assert.rejects(
      () => withConfigLock(rt, async () => {
        await startHubServer({ host: '127.0.0.1', port: busyPort, rt, genOpts, ctlAddr: '127.0.0.1:39099' });
      }, { reason: 'c12-eaddrinuse' }),
      (err) => err?.code === 'EADDRINUSE',
    );
    assert.equal(fs.existsSync(lockFile), false, 'config.lock must be released when startHubServer rejects with EADDRINUSE');

    // 12b. isSafePathsMismatchError 与 safeApplyAndReload：遇 HTTP 400 SAFE_PATHS 拒绝时返回 KERNEL_SAFE_PATHS_MISMATCH 且不做二次 PUT
    assert.equal(isSafePathsMismatchError(400, '{"message":"path is not in SAFE_PATHS"}'), true);
    assert.equal(isSafePathsMismatchError(500, 'path is not in SAFE_PATHS'), false);
    assert.equal(isSafePathsMismatchError(400, '{"message":"invalid yaml"}'), false);

    const origRules = fs.readFileSync(genOpts.rulesFile, 'utf8');
    atomicWriteFileSync(rt.configFile, 'mixed-port: 17890\ntun:\n  enable: false\n');
    let putCount = 0;
    let safeErr = null;
    try {
      await safeApplyAndReload(genOpts, null, 'c12-safe-paths', {
        rt,
        skipDryRun: true,
        previousRulesContent: origRules,
        probeApiFn: async (_ctl, _sec, ep, method) => {
          if (method === 'PUT' && ep.startsWith('/configs')) {
            putCount += 1;
            return { ok: false, status: 400, text: async () => '{"message":"config path is not in SAFE_PATHS"}' };
          }
          return { ok: true, status: 200, json: async () => ({}) };
        },
        probeTcpPortFn: async () => true,
        sleepFn: async () => {},
      });
    } catch (e) {
      safeErr = e;
    }
    assert.ok(safeErr, 'expected safeApplyAndReload to reject on SAFE_PATHS mismatch');
    assert.equal(safeErr.code, 'KERNEL_SAFE_PATHS_MISMATCH');
    assert.equal(safeErr.statusCode, 409);
    assert.equal(safeErr.requiresKernelRestart, true);
    assert.equal(safeErr.autoRolledBack, true);
    assert.equal(putCount, 1, 'must NOT issue a futile second PUT /configs?force=true on SAFE_PATHS mismatch');
    assert.equal(fs.readFileSync(genOpts.rulesFile, 'utf8'), origRules);

    // 12c. inspectKernelPathMismatch 与 cmdStart adopt 路径不匹配检测：默认保留现役核心并告警
    assert.equal(inspectKernelPathMismatch(rt, 12345).mismatch, true);
    assert.equal(inspectKernelPathMismatch(rt, 12345).reason, 'missing_meta_file');

    atomicWriteFileSync(rt.metaFile, JSON.stringify({ pid: 99999, configPath: '/legacy/dev/tmp/runtime-config.yaml' }));
    const mismatchByCfg = inspectKernelPathMismatch(rt, 99999);
    assert.equal(mismatchByCfg.mismatch, true);
    assert.equal(mismatchByCfg.reason, 'config_path_mismatch');

    const mismatchByPid = inspectKernelPathMismatch(rt, 88888);
    assert.equal(mismatchByPid.mismatch, true);
    assert.equal(mismatchByPid.reason, 'pid_mismatch');

    atomicWriteFileSync(rt.metaFile, JSON.stringify({ pid: 99999, configPath: rt.configFile }));
    assert.equal(inspectKernelPathMismatch(rt, 99999).mismatch, false);

    // 模拟 adopt 场景：运行中的核心缺少当前目录 meta.json -> 默认不杀核心但返回 pathMismatch + warning
    fs.rmSync(rt.metaFile, { force: true });
    const dummyOld = spawn(process.execPath, ['-e', 'setInterval(()=>{}, 10000)'], { stdio: 'ignore' });
    try {
      atomicWriteFileSync(rt.pidFile, `${dummyOld.pid}\n`);
      const adoptRes = await cmdStart(false, true, LINUX_BIN, ['--data-dir', tmpDir, '--no-sub', '--skip-adapter-probe'], rt, busyPort, {
        probeApiFn: async () => ({ ok: true, status: 200, json: async () => ({ meta: true }) }),
        probeTcpPortFn: async () => true,
        probeRetries: 1,
        probeIntervalMs: 10,
      });
      assert.equal(adoptRes.ok, true);
      assert.equal(adoptRes.adopted, true);
      assert.equal(adoptRes.pathMismatch, true);
      assert.equal(adoptRes.pathMismatchReason, 'missing_meta_file');
      assert.match(adoptRes.warning || '', /SAFE_PATHS/);
      assert.equal(isPidAlive(dummyOld.pid), true, 'default adopt must preserve running kernel');
    } finally {
      try { dummyOld.kill('SIGKILL'); } catch {}
    }

    // 12d. cmdStart 启动新核心时若目标 hubPort 已有健康 Hub，复用现役 Hub 不崩溃也不留锁
    const env = makeTestEnv('hinet-resil-c12d-', 28100);
    let existingHub = null;
    try {
      existingHub = await startHubServer({
        host: '127.0.0.1',
        port: env.hubPort,
        rt: env.rt,
        genOpts: parseGenArgs(env.passThrough),
        ctlAddr: env.ctlAddr,
      });
      const startRes = await cmdStart(false, false, LINUX_BIN, env.passThrough, env.rt, env.hubPort);
      assert.equal(startRes.ok, true);
      assert.equal(startRes.adopted, false);
      assert.equal(startRes.hubReused, true);
      assert.equal(fs.existsSync(path.join(env.rt.tmpDir, 'config.lock')), false, 'config.lock must not linger after start with live Hub');
    } finally {
      if (existingHub) await existingHub.close().catch(() => {});
      await env.cleanup();
    }
  } finally {
    await new Promise((resolve) => blocker.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
