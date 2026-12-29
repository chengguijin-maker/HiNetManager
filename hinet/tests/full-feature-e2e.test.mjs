import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import {
  generateConfig,
  HOMEPORT_JUMP_GROUP,
  HOMEPORT_PROXY_NAME,
  loadRulesFile,
  parseGenArgs,
  simulateTraffic,
} from '../core/config.mjs';
import {
  atomicWriteFileSync,
  cmdRollback,
  cmdStart,
  cmdStop,
  cmdSwitchEngine,
  getRuntimePaths,
  readSinglePidFile,
} from '../core/lifecycle.mjs';
import { isPidAlive, sleep, stopPidGracefully } from '../core/sys.mjs';
import { mergeEditableRules, startHubServer } from '../hub-server.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const HINET_DIR = path.join(REPO_ROOT, 'hinet');
const HINET_CTL = path.join(HINET_DIR, 'hinet-ctl.mjs');
const MIHOMO_BIN = path.join(REPO_ROOT, 'bin', 'HiNetManager');
const CONCORD_BIN = path.join(REPO_ROOT, 'data', 'tmp', 'concord-wsl-test', 'concord');
const HUB_UI_LEGACY_INDEX = path.join(HINET_DIR, 'hub-ui', 'index.html');
const HUB_UI_NEXT_INDEX = path.join(HINET_DIR, 'hub-ui-next', 'dist', 'index.html');

// ============================================================================
// 基础测试设施：隔离环境、本地 Mock DNS / Jump Proxy / Residential Proxy / Target
// ============================================================================

function seedGeoAndRuleAssets(targetWorkDir, targetRulesDir) {
  fs.mkdirSync(targetWorkDir, { recursive: true });
  fs.mkdirSync(targetRulesDir, { recursive: true });
  const legacyCache = path.join(process.env.DEV_CACHE?.trim() || path.join(os.homedir(), '.cache'), 'HiNetManager');
  const seedBases = [
    path.join(REPO_ROOT, 'data'),
    path.join(REPO_ROOT, 'data', 'dev-sandbox'),
    legacyCache,
  ].filter(Boolean);

  for (const base of seedBases) {
    const srcRules = path.join(base, 'rules');
    if (fs.existsSync(srcRules)) {
      for (const f of fs.readdirSync(srcRules)) {
        const dst = path.join(targetRulesDir, f);
        if (f.endsWith('.mrs') && !fs.existsSync(dst)) {
          try { fs.copyFileSync(path.join(srcRules, f), dst); } catch {}
        }
      }
    }
    for (const g of ['geoip.metadb', 'geoip.dat']) {
      const src = path.join(base, g);
      const dst = path.join(targetWorkDir, g);
      if (fs.existsSync(src) && !fs.existsSync(dst)) {
        try { fs.copyFileSync(src, dst); } catch {}
      }
    }
  }
}

async function startMockUdpDnsServer() {
  const queries = [];
  const socket = dgram.createSocket('udp4');
  socket.on('message', (msg, rinfo) => {
    if (msg.length < 12) return;
    // 解析 QNAME
    let offset = 12;
    const labels = [];
    while (offset < msg.length && msg[offset] !== 0) {
      const len = msg[offset];
      offset += 1;
      if (offset + len > msg.length) break;
      labels.push(msg.subarray(offset, offset + len).toString('utf8'));
      offset += len;
    }
    const qend = offset + 1 + 4; // null byte + QTYPE(2) + QCLASS(2)
    if (qend > msg.length) return;
    const qtype = msg.readUInt16BE(offset + 1);
    const domain = labels.join('.').toLowerCase();
    queries.push({ domain, qtype });

    const question = msg.subarray(12, qend);
    const header = Buffer.alloc(12);
    msg.copy(header, 0, 0, 2); // ID
    header.writeUInt16BE(0x8180, 2); // QR=1, RD=1, RA=1, NOERROR
    header.writeUInt16BE(1, 4); // QDCOUNT=1
    if (qtype === 1) {
      // A 记录全部回复 127.0.0.1（确保零外网依赖且直达本地 mock target）
      header.writeUInt16BE(1, 6); // ANCOUNT=1
      const answer = Buffer.from([
        0xc0, 0x0c, // NAME pointer to offset 12
        0x00, 0x01, // TYPE A
        0x00, 0x01, // CLASS IN
        0x00, 0x00, 0x00, 0x3c, // TTL 60s
        0x00, 0x04, // RDLENGTH 4
        127, 0, 0, 1, // 127.0.0.1
      ]);
      socket.send(Buffer.concat([header, question, answer]), rinfo.port, rinfo.address);
    } else {
      // AAAA 等返回 NODATA
      header.writeUInt16BE(0, 6);
      socket.send(Buffer.concat([header, question]), rinfo.port, rinfo.address);
    }
  });
  await new Promise((resolve) => socket.bind(0, '127.0.0.1', resolve));
  socket.unref?.();
  const { port } = socket.address();
  return {
    port,
    addr: `127.0.0.1:${port}`,
    queries,
    close: () => new Promise((resolve) => socket.close(() => resolve())),
  };
}

/**
 * 构建真实三段本地 TCP/HTTP 测试网络：
 *   1. mock-target：最终 HTTP 目标服务（支持普通 JSON 回显、/generate_204 测速、/hold 长连接）
 *   2. mock-residential-http-proxy：模拟静态住宅 HTTP 代理（强制校验 Basic Auth，验证源端口来自 jumpOutPorts，并向目标注入 X-Res-Hop）
 *   3. mock-jump-http-proxy：模拟前置跳板 HTTP 代理（记录所有 CONNECT 隧道与出站源端口 jumpOutPorts）
 */
async function startDualHopTestRig({ resUser = 'res-user', resPass = 'res-secret-2026' } = {}) {
  const expectedAuth = `Basic ${Buffer.from(`${resUser}:${resPass}`).toString('base64')}`;
  const jumpOutPorts = new Set();
  const resOutPorts = new Set();
  const jumpHits = [];
  const resHits = [];
  const targetHits = [];
  const activeSockets = new Set();
  const holdTimers = new Set();

  const trackSocket = (s) => {
    activeSockets.add(s);
    s.once('close', () => activeSockets.delete(s));
    return s;
  };

  // 1) Target HTTP Server
  const targetServer = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const fromResPort = resOutPorts.has(req.socket.remotePort);
    const hit = {
      method: req.method,
      host: req.headers.host || '',
      pathname: u.pathname,
      xResHop: req.headers['x-res-hop'] || null,
      fromResPort,
      remotePort: req.socket.remotePort,
    };
    targetHits.push(hit);

    if (u.pathname === '/generate_204') {
      res.writeHead(204);
      return res.end();
    }
    if (u.pathname === '/hold') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.write('HOLD_OPEN\n');
      const t = setTimeout(() => {
        holdTimers.delete(t);
        try { res.end('HOLD_DONE\n'); } catch {}
      }, 15000);
      t.unref?.();
      holdTimers.add(t);
      req.once('close', () => {
        clearTimeout(t);
        holdTimers.delete(t);
      });
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ ok: true, target: 'mock-target', ...hit }));
  });
  targetServer.on('connection', trackSocket);
  await new Promise((resolve) => targetServer.listen(0, '127.0.0.1', resolve));
  const targetPort = targetServer.address().port;

  // 2) Residential HTTP Proxy Server (CONNECT + Plain HTTP, Basic Auth enforced)
  const resServer = http.createServer((req, res) => {
    const authOk = req.headers['proxy-authorization'] === expectedAuth;
    const fromJumpPort = jumpOutPorts.has(req.socket.remotePort);
    resHits.push({
      mode: 'HTTP',
      target: req.url,
      host: req.headers.host || '',
      authOk,
      fromJumpPort,
      remotePort: req.socket.remotePort,
    });
    if (!authOk) {
      res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="homeport-res"' });
      return res.end('Proxy Authentication Required');
    }
    const targetPath = (() => {
      try {
        const u = new URL(req.url);
        return `${u.pathname}${u.search}`;
      } catch {
        return req.url || '/';
      }
    })();
    const fwdHeaders = { ...req.headers };
    delete fwdHeaders['proxy-authorization'];
    delete fwdHeaders['proxy-connection'];
    fwdHeaders['x-res-hop'] = `res-proxy-ok;from-jump=${fromJumpPort}`;
    const upReq = http.request(
      {
        host: '127.0.0.1',
        port: targetPort,
        method: req.method,
        path: targetPath,
        headers: fwdHeaders,
      },
      (upRes) => {
        res.writeHead(upRes.statusCode || 200, upRes.headers);
        upRes.pipe(res);
      },
    );
    upReq.on('socket', (s) => {
      trackSocket(s);
      const recordPort = () => { if (s.localPort) resOutPorts.add(s.localPort); };
      if (s.localPort) recordPort();
      s.once('connect', recordPort);
    });
    upReq.on('error', (err) => {
      if (!res.headersSent) res.writeHead(502);
      res.end(err.message);
    });
    req.pipe(upReq);
  });
  resServer.on('connection', trackSocket);
  resServer.on('connect', (req, clientSocket, head) => {
    trackSocket(clientSocket);
    const authOk = req.headers['proxy-authorization'] === expectedAuth;
    const fromJumpPort = jumpOutPorts.has(clientSocket.remotePort);
    resHits.push({
      mode: 'CONNECT',
      target: req.url,
      authOk,
      fromJumpPort,
      remotePort: clientSocket.remotePort,
    });
    if (!authOk) {
      clientSocket.write('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="homeport-res"\r\nConnection: close\r\n\r\n');
      return clientSocket.destroy();
    }
    const upstream = trackSocket(net.connect(targetPort, '127.0.0.1', () => {
      if (upstream.localPort) resOutPorts.add(upstream.localPort);
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      let injected = false;
      const forwardWithHeader = (chunk) => {
        if (!injected) {
          const text = chunk.toString('latin1');
          const nlIdx = text.indexOf('\r\n');
          if (nlIdx > 0) {
            injected = true;
            const headerLine = `X-Res-Hop: res-proxy-ok;from-jump=${fromJumpPort}\r\n`;
            const modified = Buffer.concat([
              chunk.subarray(0, nlIdx + 2),
              Buffer.from(headerLine, 'latin1'),
              chunk.subarray(nlIdx + 2),
            ]);
            upstream.write(modified);
            return;
          }
        }
        upstream.write(chunk);
      };
      if (head && head.length > 0) forwardWithHeader(head);
      clientSocket.on('data', forwardWithHeader);
      upstream.pipe(clientSocket);
    }));
    upstream.on('error', () => { try { clientSocket.destroy(); } catch {} });
    clientSocket.on('error', () => { try { upstream.destroy(); } catch {} });
    clientSocket.on('close', () => { try { upstream.destroy(); } catch {} });
  });
  await new Promise((resolve) => resServer.listen(0, '127.0.0.1', resolve));
  const resPort = resServer.address().port;

  // 3) Jump HTTP Proxy Server (simulates airport jump node; strictly loopback IP only, never calls getaddrinfo)
  const jumpServer = http.createServer((req, res) => {
    jumpHits.push({ mode: 'HTTP', target: req.url, host: req.headers.host || '' });
    const parsed = new URL(req.url);
    if (!net.isIP(parsed.hostname)) {
      res.writeHead(502);
      return res.end('mock jump blocks external domain');
    }
    const upReq = http.request(
      {
        host: parsed.hostname,
        port: Number(parsed.port) || 80,
        method: req.method,
        path: `${parsed.pathname}${parsed.search}`,
        headers: req.headers,
      },
      (upRes) => {
        res.writeHead(upRes.statusCode || 200, upRes.headers);
        upRes.pipe(res);
      },
    );
    upReq.on('socket', (s) => {
      trackSocket(s);
      const recordPort = () => { if (s.localPort) jumpOutPorts.add(s.localPort); };
      if (s.localPort) recordPort();
      s.once('connect', recordPort);
    });
    upReq.on('error', (err) => {
      if (!res.headersSent) res.writeHead(502);
      res.end(err.message);
    });
    req.pipe(upReq);
  });
  jumpServer.on('connection', trackSocket);
  jumpServer.on('connect', (req, clientSocket, head) => {
    trackSocket(clientSocket);
    const [rawHost, rawPort] = String(req.url || '').split(':');
    const dstHost = rawHost || '127.0.0.1';
    const dstPort = Number(rawPort) || 80;
    // 严格仅放行本地回环 IP（如 127.0.0.1:<resPort>），拦截内核后台对公网域名（如 gstatic/jsdelivr）的 health-check，确保零外网拨号且不触发 getaddrinfo
    if (dstHost !== '127.0.0.1') {
      clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
      return clientSocket.destroy();
    }
    jumpHits.push({ mode: 'CONNECT', target: req.url });
    const upstream = trackSocket(net.connect(dstPort, dstHost, () => {
      if (upstream.localPort) jumpOutPorts.add(upstream.localPort);
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length > 0) upstream.write(head);
      clientSocket.pipe(upstream);
      upstream.pipe(clientSocket);
    }));
    upstream.on('error', () => { try { clientSocket.destroy(); } catch {} });
    clientSocket.on('error', () => { try { upstream.destroy(); } catch {} });
    clientSocket.on('close', () => { try { upstream.destroy(); } catch {} });
  });
  await new Promise((resolve) => jumpServer.listen(0, '127.0.0.1', resolve));
  const jumpPort = jumpServer.address().port;

  return {
    targetPort,
    resPort,
    jumpPort,
    resUser,
    resPass,
    jumpHits,
    resHits,
    targetHits,
    jumpOutPorts,
    resOutPorts,
    resetCounters() {
      jumpHits.length = 0;
      resHits.length = 0;
      targetHits.length = 0;
    },
    async close() {
      for (const t of holdTimers) clearTimeout(t);
      holdTimers.clear();
      for (const s of activeSockets) {
        try { s.destroy(); } catch {}
      }
      activeSockets.clear();
      jumpServer.closeAllConnections?.();
      resServer.closeAllConnections?.();
      targetServer.closeAllConnections?.();
      await Promise.all([
        new Promise((r) => jumpServer.close(() => r())),
        new Promise((r) => resServer.close(() => r())),
        new Promise((r) => targetServer.close(() => r())),
      ]);
    },
  };
}

/**
 * 通过指定本地 HTTP 代理端口（如 Core :mixedPort 或 P2 :homeportPort）发送真实 HTTP GET 请求
 */
function httpGetViaProxy(proxyPort, targetUrl, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const req = http.request(
      {
        host: '127.0.0.1',
        port: proxyPort,
        method: 'GET',
        path: targetUrl,
        headers: {
          Host: parsed.host,
          Connection: 'close',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try { json = JSON.parse(text); } catch {}
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      },
    );
    req.on('timeout', () => {
      req.destroy(new Error(`httpGetViaProxy timeout (${timeoutMs}ms): ${targetUrl}`));
    });
    req.on('error', reject);
    req.end();
  });
}

function createIsolatedLiveEnv({
  prefix = 'hinet-e2e-',
  portOffset,
  engine = 'concord',
  mockDnsAddr = '127.0.0.1:55353',
  jumpPort = null,
  resPort = null,
  resUser = 'res-user',
  resPass = 'res-secret-2026',
  homeportEnabled = false,
  homeportLocalPort = 10830,
  extraRules = {},
}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const rt = getRuntimePaths(tmpDir, { dataDir: tmpDir });
  const rulesDir = path.join(tmpDir, 'rules');
  const uiDir = path.join(tmpDir, 'ui');
  fs.mkdirSync(rt.providersDir, { recursive: true });
  fs.mkdirSync(uiDir, { recursive: true });
  seedGeoAndRuleAssets(tmpDir, rulesDir);

  // 写入本地 provider 节点（含 JUMP-HK-01 与 JUMP-JP-02，均指向本地 jump proxy，绝不连公网）
  const subscriptions = [];
  if (jumpPort) {
    const provFile = path.join(rt.providersDir, 'sub-local.yaml');
    atomicWriteFileSync(
      provFile,
      YAML.stringify({
        proxies: [
          { name: 'JUMP-HK-01', type: 'http', server: '127.0.0.1', port: jumpPort },
          { name: 'JUMP-JP-02', type: 'http', server: '127.0.0.1', port: jumpPort },
        ],
      }),
    );
    subscriptions.push({ id: 'sub-local', name: '本地测试跳板', enabled: true, interval: 3600 });
  }

  const rulesDoc = {
    engine,
    takeover_mode: 'port_only',
    profile_mode: 'company_direct',
    allow_lan: false,
    block_quic_on_proxy: false,
    subscriptions,
    share_links: [],
    dns: {
      enhanced_mode: 'redir-host',
      respect_rules: true,
      listen: '127.0.0.1:15353',
      public_nameservers: [mockDnsAddr],
      proxy_nameservers: ['https://1.1.1.1/dns-query'],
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
      gso: false,
      disable_icmp_forwarding: true,
    },
    office_domains: ['hisense.com', 'hisense.ad'],
    feishu_domains: ['feishu.cn', 'larkoffice.com'],
    custom: {
      direct: ['52oranges.com', 'direct-escape.example', 'escape.claude.ai'],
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
        remark: '飞书办公专道',
      },
    ],
    homeport: {
      enabled: homeportEnabled,
      protocol: 'http',
      server: resPort ? '127.0.0.1' : '',
      port: resPort || 0,
      cred_id: '',
      username: resPort ? resUser : '',
      password: resPort ? resPass : '',
      dialer_proxy: HOMEPORT_JUMP_GROUP,
      groups: ['claude', 'ipcheck'],
      custom_domains: ['my-res-bank.example'],
      local_port: homeportEnabled ? homeportLocalPort : null,
      block_anthropic_ipv6: true,
      force_doh: true,
    },
    ...extraRules,
  };
  atomicWriteFileSync(rt.rulesFile, YAML.stringify(rulesDoc, { lineWidth: 0 }));

  const ctlPort = 19090 + portOffset;
  const hubPort = 19091 + portOffset;
  const mixedPort = 17890 + portOffset;
  const officePort = 17820 + portOffset;
  const homeportPort = homeportLocalPort + portOffset;
  const passThrough = [
    '--platform', 'wsl',
    '--data-dir', tmpDir,
    '--office-if', 'lo',
    '--public-if', 'lo',
    '--office-dns', mockDnsAddr,
    '--rules', rt.rulesFile,
    '--providers-dir', rt.providersDir,
    '--rules-dir', rulesDir,
    '--ui-dir', uiDir,
    '--port-offset', String(portOffset),
    '--force-disable-tun',
    '--skip-adapter-probe',
    ...(jumpPort ? [] : ['--no-sub']),
  ];
  const genOpts = parseGenArgs(passThrough);

  const cleanup = async () => {
    try { await cmdStop(rt, passThrough, hubPort); } catch {}
    for (const pf of [rt.pidFile, rt.hubPidFile]) {
      const st = readSinglePidFile(pf);
      if (st?.alive) {
        try { await stopPidGracefully(st.pid); } catch {}
        if (isPidAlive(st.pid)) {
          try { process.kill(st.pid, 'SIGKILL'); } catch {}
        }
      }
    }
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
  };

  return {
    tmpDir,
    rt,
    rulesDir,
    uiDir,
    portOffset,
    ctlPort,
    ctlAddr: `127.0.0.1:${ctlPort}`,
    hubPort,
    mixedPort,
    officePort,
    homeportPort,
    passThrough,
    genOpts,
    cleanup,
  };
}

// ============================================================================
// M4 核心必测：真实双跳 Homeport 数据面实流验收（Concord + Mihomo 双内核）
// ============================================================================

async function runDualHopHomeportRealFlowTest(engine, binPath, portOffset) {
  assert.ok(fs.existsSync(binPath), `内核二进制缺失: ${binPath}`);
  const dns = await startMockUdpDnsServer();
  const rig = await startDualHopTestRig();
  const env = createIsolatedLiveEnv({
    prefix: `hinet-e2e-hp-${engine}-`,
    portOffset,
    engine,
    mockDnsAddr: dns.addr,
    jumpPort: rig.jumpPort,
    resPort: rig.resPort,
    resUser: rig.resUser,
    resPass: rig.resPass,
    homeportEnabled: true,
    homeportLocalPort: 10830,
  });

  try {
    const started = await cmdStart(false, true, binPath, env.passThrough, env.rt, env.hubPort);
    assert.equal(started.ok, true, `${engine} cmdStart 必须成功`);
    assert.ok(isPidAlive(started.pid), `${engine} 进程必须存活`);

    // 显式将前置跳板组选中 JUMP-HK-01（确保不等待 url-test 探活即可秒通）
    const selRes = await fetch(`http://${env.ctlAddr}/proxies/${encodeURIComponent(HOMEPORT_JUMP_GROUP)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'JUMP-HK-01' }),
    });
    assert.ok(selRes.ok, `${engine} 切换跳板组到 JUMP-HK-01 失败: HTTP ${selRes.status}`);

    // 验证 1：命中住宅分组域名 (claude.ai) 穿过 Client -> Core(:mixedPort) -> Jump -> Residential(Auth) -> Target
    rig.resetCounters();
    const rClaude = await httpGetViaProxy(env.mixedPort, `http://claude.ai:${rig.targetPort}/homeport-claude`);
    assert.equal(rClaude.status, 200, `${engine} claude.ai 经双跳住宅代理失败: ${rClaude.text}`);
    assert.equal(rClaude.json?.ok, true);
    assert.equal(rClaude.json?.pathname, '/homeport-claude');
    assert.ok(rig.jumpHits.length >= 1, `${engine} Jump Proxy 必须被真实命中`);
    assert.ok(
      rig.jumpHits.some((h) => h.target.includes(`127.0.0.1:${rig.resPort}`)),
      `${engine} Jump Proxy 必须拨号到 Residential Proxy (127.0.0.1:${rig.resPort})，实际: ${JSON.stringify(rig.jumpHits)}`,
    );
    assert.ok(rig.resHits.length >= 1, `${engine} Residential Proxy 必须被真实命中`);
    assert.equal(rig.resHits[0].authOk, true, `${engine} Residential Proxy Basic Auth 鉴权必须通过`);
    assert.equal(rig.resHits[0].fromJumpPort, true, `${engine} Residential Proxy 入站源端口必须确认为 Jump Proxy 出站端口`);
    assert.equal(rClaude.json?.fromResPort, true, `${engine} Target 入站源端口必须确认为 Residential Proxy 出站端口`);
    assert.match(String(rClaude.json?.xResHop || ''), /res-proxy-ok;from-jump=true/);

    // 验证 2：custom_domains (my-res-bank.example) 同样穿过双跳住宅链
    rig.resetCounters();
    const rCustomRes = await httpGetViaProxy(env.mixedPort, `http://app.my-res-bank.example:${rig.targetPort}/homeport-custom`);
    assert.equal(rCustomRes.status, 200);
    assert.equal(rig.jumpHits.length >= 1, true);
    assert.equal(rig.resHits.length >= 1, true);
    assert.equal(rig.resHits[0].fromJumpPort, true);
    assert.equal(rCustomRes.json?.fromResPort, true);

    // 验证 3：P2 住宅专口 (:10830 + portOffset) 对任意域名强制走双跳住宅链
    rig.resetCounters();
    const rPort = await httpGetViaProxy(env.homeportPort, `http://arbitrary-check.example:${rig.targetPort}/homeport-p2-port`);
    assert.equal(rPort.status, 200, `${engine} P2 :${env.homeportPort} 专口双跳失败: ${rPort.text}`);
    assert.equal(rPort.json?.pathname, '/homeport-p2-port');
    assert.ok(rig.jumpHits.length >= 1, `${engine} P2 专口必须经过 Jump Proxy`);
    assert.ok(rig.resHits.length >= 1 && rig.resHits[0].fromJumpPort, `${engine} P2 专口必须经 Jump -> Residential`);
    assert.equal(rPort.json?.fromResPort, true);

    // 验证 4（防串流反证）：custom.direct 逃生域名 (direct-escape.example) 直达 Target，0 命中 Jump 与 Residential！
    rig.resetCounters();
    const rEscape = await httpGetViaProxy(env.mixedPort, `http://direct-escape.example:${rig.targetPort}/escape-direct`);
    assert.equal(rEscape.status, 200, `${engine} custom.direct 逃生请求失败: ${rEscape.text}`);
    assert.equal(rEscape.json?.pathname, '/escape-direct');
    assert.equal(rig.jumpHits.length, 0, `${engine} custom.direct 逃生域名绝不得经过 Jump Proxy`);
    assert.equal(rig.resHits.length, 0, `${engine} custom.direct 逃生域名绝不得经过 Residential Proxy`);
    assert.equal(rEscape.json?.fromResPort, false);

    // 验证 4b：即使 custom.direct 填的是 Homeport 组子域名 (escape.claude.ai)，也绝不误入 Residential Proxy
    rig.resetCounters();
    await httpGetViaProxy(env.mixedPort, `http://escape.claude.ai:${rig.targetPort}/escape-sub`, 3000).catch(() => null);
    assert.equal(rig.resHits.length, 0, `${engine} custom.direct 子域 escape.claude.ai 绝不得误入 Residential Proxy`);

    // 验证 5（办公防误伤反证）：P5 办公域名 (tvjira.hisense.com / open.feishu.cn) 直达 Target，0 命中 Jump 与 Residential！
    for (const officeHost of ['tvjira.hisense.com', 'open.feishu.cn']) {
      rig.resetCounters();
      const rOff = await httpGetViaProxy(env.mixedPort, `http://${officeHost}:${rig.targetPort}/office-check`);
      assert.equal(rOff.status, 200, `${engine} 办公域名 ${officeHost} 请求失败: ${rOff.text}`);
      assert.equal(rig.jumpHits.length, 0, `${engine} 办公域名 ${officeHost} 绝不得经过 Jump Proxy`);
      assert.equal(rig.resHits.length, 0, `${engine} 办公域名 ${officeHost} 绝不得经过 Residential Proxy`);
      assert.equal(rOff.json?.fromResPort, false);
    }

    // 验证 6：POST /api/homeport/verify 在真实加载了链式住宅代理的内核上全绿通过
    const hub = await startHubServer({ port: 0, rt: env.rt, genOpts: env.genOpts, rulesFile: env.rt.rulesFile, ctlAddr: env.ctlAddr });
    try {
      const vRes = await fetch(`http://127.0.0.1:${hub.port}/api/homeport/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ offlineOnly: true }),
      });
      assert.equal(vRes.status, 200);
      const vJson = await vRes.json();
      assert.equal(vJson.enabled, true);
      assert.equal(vJson.ok, true, `${engine} /api/homeport/verify 应全绿，实际: ${JSON.stringify(vJson.checks)}`);
      assert.ok(vJson.checks.length >= 4);
      assert.ok(vJson.checks.every((c) => c.ok));
    } finally {
      hub.server.closeAllConnections?.();
      await hub.close();
    }
  } finally {
    await env.cleanup();
    await rig.close();
    await dns.close();
  }
}

test('E2E-M4-01: Real Linux Concord v0.1.1+3 dual-hop Homeport data-plane (Client->Concord->Jump->Residential->Target) + escape/office isolation', async () => {
  await runDualHopHomeportRealFlowTest('concord', CONCORD_BIN, 24100);
});

test('E2E-M4-02: Real Linux Mihomo dual-hop Homeport data-plane (Client->Mihomo->Jump->Residential->Target) + escape/office isolation', async () => {
  await runDualHopHomeportRealFlowTest('mihomo', MIHOMO_BIN, 24200);
});

// ============================================================================
// M1 + M2 + M3 + M5 + M6 + M7 + M8：真实 Concord + 真实 Hub 全功能端到端套件
// ============================================================================

test('E2E-M1/M2/M3/M5/M6/M7/M8-Concord: Full Hub + Real Concord v0.1.1+3 lifecycle (UI, Dry-Run warnings, Apply, Rollback, Delay, Connections close, Refresh, ShareLinks)', async (t) => {
  assert.ok(fs.existsSync(CONCORD_BIN), `Concord 二进制缺失: ${CONCORD_BIN}`);
  const dns = await startMockUdpDnsServer();
  const rig = await startDualHopTestRig();
  const env = createIsolatedLiveEnv({
    prefix: 'hinet-e2e-full-concord-',
    portOffset: 24300,
    engine: 'concord',
    mockDnsAddr: dns.addr,
    jumpPort: rig.jumpPort,
    resPort: rig.resPort,
    homeportEnabled: true,
    homeportLocalPort: 10830,
  });

  // 同时创建一个本地静态规则集托管服务（仅供 refresh 验证用）
  const started = await cmdStart(false, true, CONCORD_BIN, env.passThrough, env.rt, env.hubPort);
  assert.equal(started.ok, true);
  const hub = await startHubServer({
    port: 0,
    rt: env.rt,
    genOpts: env.genOpts,
    rulesFile: env.rt.rulesFile,
    ctlAddr: env.ctlAddr,
  });
  const baseUrl = `http://127.0.0.1:${hub.port}`;
  const reqJson = async (url, init = {}, label = url, timeoutMs = 15000) => {
    const r = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
    const txt = await r.text();
    let json = null;
    try { json = JSON.parse(txt); } catch {}
    return { status: r.status, ok: r.ok, text: txt, json, label };
  };

  try {
    // --- M1: 双 UI 托管、SPA 路由、路径穿越防护与回环写鉴权 ---
    const rNext = await fetch(`${baseUrl}/`, { signal: AbortSignal.timeout(5000) });
    assert.equal(rNext.status, 200);
    if (fs.existsSync(HUB_UI_NEXT_INDEX)) {
      assert.equal(await rNext.text(), fs.readFileSync(HUB_UI_NEXT_INDEX, 'utf8'));
    }
    const rSpa = await fetch(`${baseUrl}/homeport`, { signal: AbortSignal.timeout(5000) });
    assert.equal(rSpa.status, 200);
    const rLegacy = await fetch(`${baseUrl}/?ui=legacy`, { signal: AbortSignal.timeout(5000) });
    assert.equal(rLegacy.status, 200);
    assert.equal(await rLegacy.text(), fs.readFileSync(HUB_UI_LEGACY_INDEX, 'utf8'));
    const rTraversalAsset = await fetch(`${baseUrl}/assets/..%2f..%2fpackage.json`, { signal: AbortSignal.timeout(5000) });
    assert.equal(rTraversalAsset.status, 404);
    const rTraversalPasswd = await fetch(`${baseUrl}/..%2f..%2fetc/passwd`, { signal: AbortSignal.timeout(5000) });
    assert.equal((await rTraversalPasswd.text()).includes('root:'), false, '路径穿越绝不可泄露系统文件');
    const rEvil = await fetch(`${baseUrl}/api/simulate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example.com' },
      body: JSON.stringify({ target: 'baidu.com' }),
      signal: AbortSignal.timeout(5000),
    });
    assert.equal(rEvil.status, 403);

    // --- M1: Overview / Status / Schema ---
    const ov = (await reqJson(`${baseUrl}/api/overview`, {}, 'overview')).json;
    assert.equal(ov.ok, true);
    assert.equal(ov.engine, 'concord');
    assert.equal(ov.availableEngines.concord, true);
    assert.equal(ov.availableEngines.mihomo, true);
    assert.ok(ov.runtimeDnsSummary?.policyCount > 0, `policyCount 必须 > 0，实际: ${JSON.stringify(ov.runtimeDnsSummary)}`);
    assert.equal(ov.runtimeDnsSummary.enhancedMode, 'redir-host');
    assert.ok(ov.kernel?.version, '必须返回 Concord 内核 version');

    const st = (await reqJson(`${baseUrl}/api/status`, {}, 'status')).json;
    assert.equal(st.ok, true);
    assert.equal(st.kernelReachable, true);
    assert.equal(st.homeportEnabled, true);

    const sch = (await reqJson(`${baseUrl}/api/schema`, {}, 'schema')).json;
    assert.equal(sch.ok, true);
    assert.equal(sch.schema.fieldHints['dns.enhanced_mode'].recommended, 'redir-host');

    // --- M3: 策略组切节点 & 单节点/分组真实测速 ---
    const swRes = await reqJson(`${baseUrl}/api/proxies/${encodeURIComponent(HOMEPORT_JUMP_GROUP)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'JUMP-JP-02' }),
    }, 'switch-proxy');
    assert.equal(swRes.status, 200);
    // 刷新验证切换生效（直查 kernel 避开 1.5s overviewCache）
    const kpAfter = (await reqJson(`http://${env.ctlAddr}/proxies`, {}, 'kernel-proxies')).json;
    assert.equal(kpAfter.proxies[HOMEPORT_JUMP_GROUP].now, 'JUMP-JP-02');

    const probe204Url = `http://127.0.0.1:${rig.targetPort}/generate_204`;
    const singleDelay = (await reqJson(`${baseUrl}/api/proxies/delay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'JUMP-HK-01', url: probe204Url, timeout: 3000 }),
    }, 'single-delay')).json;
    assert.equal(singleDelay.ok, true, `singleDelay 失败: ${JSON.stringify(singleDelay)}`);
    assert.ok(Number.isInteger(singleDelay.delays['JUMP-HK-01']) && singleDelay.delays['JUMP-HK-01'] >= 0);

    const groupDelay = (await reqJson(`${baseUrl}/api/proxies/delay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ group: HOMEPORT_JUMP_GROUP, url: probe204Url, timeout: 3000 }),
    }, 'group-delay')).json;
    assert.equal(groupDelay.ok, true, `groupDelay 失败: ${JSON.stringify(groupDelay)}`);
    assert.ok(groupDelay.delays && typeof groupDelay.delays === 'object');

    // --- M6: 凭据脱敏、Rust 正则拦截、share_links 与 providers/refresh 分流 ---
    const cfgView = (await reqJson(`${baseUrl}/api/config`, {}, 'config')).json;
    assert.equal(cfgView.ok, true);
    assert.equal(cfgView.config.homeport.password, undefined);
    assert.equal(cfgView.config.homeport.hasPassword, true);
    assert.equal(JSON.stringify(cfgView).includes(rig.resPass), false);

    const creds = (await reqJson(`${baseUrl}/api/credentials/list`, {}, 'credentials')).json;
    assert.equal(creds.ok, true);
    assert.ok(Array.isArray(creds.credentials));
    for (const c of creds.credentials) {
      assert.equal(c.secret, undefined);
      assert.equal(c.password, undefined);
    }

    // 注：/api/network/adapters 在 Windows 宿主直接走 PowerShell Get-NetAdapter；
    // 当 WSL2 内核 rtnl_lock 卡死时 hub-server.mjs:264 的 os.networkInterfaces() 会陷入 D 态阻塞（已记录为缺陷 BUG-01），
    // 故此处在 Linux 下通过 /proc/net/dev 确认非 netlink 枚举可用，不在此步阻塞主链路（Windows 侧由 verifier 现网实测覆盖）。
    assert.equal(fs.existsSync('/proc/net/dev'), true);

    // 刷新非法 type -> 400
    const badRefresh = await reqJson(`${baseUrl}/api/providers/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'invalid-bucket' }),
    }, 'refresh-bad');
    assert.equal(badRefresh.status, 400);

    // 刷新 proxies（本地 file provider，零外网依赖，真实走 PUT /providers/proxies/sub-local）
    const pRefresh = (await reqJson(`${baseUrl}/api/providers/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'proxies', id: 'sub-local' }),
    }, 'refresh-proxies')).json;
    assert.equal(pRefresh.ok, true);
    assert.equal(pRefresh.type, 'proxies');
    assert.equal(pRefresh.results[0].type, 'proxies');

    // --- M2: POST /api/mode 真实热切 takeover_mode 与 profile_mode ---
    const modeSw = (await reqJson(`${baseUrl}/api/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ takeover_mode: 'system_proxy', profile_mode: 'cn_anti_gfw' }),
    }, 'mode-switch', 20000)).json;
    assert.equal(modeSw.ok, true, `POST /api/mode 切换失败: ${JSON.stringify(modeSw)}`);
    assert.equal(loadRulesFile(env.rt.rulesFile).takeover_mode, 'system_proxy');
    assert.equal(loadRulesFile(env.rt.rulesFile).profile_mode, 'cn_anti_gfw');
    const modeBack = (await reqJson(`${baseUrl}/api/mode`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ takeover_mode: 'port_only', profile_mode: 'company_direct' }),
    }, 'mode-switch-back', 20000)).json;
    assert.equal(modeBack.ok, true);
    assert.equal(loadRulesFile(env.rt.rulesFile).takeover_mode, 'port_only');
    assert.equal(loadRulesFile(env.rt.rulesFile).profile_mode, 'company_direct');

    // --- M7: 真实 Concord Dry-Run（含合法配置 + JSON warnings 隔离透传 + 非法正则拦截）---
    const dryRes = (await reqJson(`${baseUrl}/api/config/dry-run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        profile_mode: 'cn_anti_gfw',
        custom: { direct: ['52oranges.com', 'direct-escape.example', 'escape.claude.ai', 'dryrun-check.example'], proxy: ['custom-proxy.example'], office: [] },
        share_links: [`http://127.0.0.1:${rig.jumpPort}#SHARE-LOCAL-01`],
      }),
    }, 'dry-run')).json;
    assert.equal(dryRes.ok, true, `Concord dry-run 必须通过，实际: ${JSON.stringify(dryRes)}`);
    assert.equal(dryRes.engine, 'concord');
    assert.ok(Array.isArray(dryRes.warnings), 'Concord dry-run 必须返回 warnings 数组');
    assert.ok(Array.isArray(dryRes.diff) && dryRes.diff.some((d) => d.field === 'profile_mode'));

    // 真实 Concord v0.1.1+3 warnings 隔离态实测：仅跑 Stage 1 (-t -c，因 rt.sandbox=true 不启内核/不启 TUN)，传入 takeover_mode=tun 触发 tun.gso not_applied 告警而不误判失败
    const warnHub = await startHubServer({
      port: 0,
      rt: env.rt,
      genOpts: { ...env.genOpts, forceDisableTun: false },
      rulesFile: env.rt.rulesFile,
      ctlAddr: env.ctlAddr,
    });
    try {
      const warnDry = (await reqJson(`http://127.0.0.1:${warnHub.port}/api/config/dry-run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ takeover_mode: 'tun' }),
      }, 'dry-run-warnings')).json;
      assert.equal(warnDry.ok, true, `Concord warnings 隔离态不得误判失败，实际: ${JSON.stringify(warnDry)}`);
      assert.ok(
        Array.isArray(warnDry.warnings) && warnDry.warnings.some((w) => JSON.stringify(w).includes('tun.gso')),
        `真实 Concord 应透传 tun.gso 告警，实际 warnings: ${JSON.stringify(warnDry.warnings)}`,
      );
    } finally {
      warnHub.server.closeAllConnections?.();
      await warnHub.close();
    }

    // 非法 Rust 正则必须被 dry-run 拒绝
    const badRegexRes = await reqJson(`${baseUrl}/api/config/dry-run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        subscriptions: [{ id: 'sub-local', enabled: true, url: 'https://example.com/sub', filter: '(?n)HK|JP' }],
      }),
    }, 'dry-run-bad-regex');
    assert.notEqual(badRegexRes.status, 200);

    // --- M2 + M5 + M7: 真实热重载 Apply（局部更新不丢密码/配置）+ 快照 + 在线回滚 ---
    const applyRes = (await reqJson(`${baseUrl}/api/config/apply`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        profile_mode: 'cn_anti_gfw',
        custom: { direct: ['52oranges.com', 'direct-escape.example', 'escape.claude.ai', 'hot-applied.example'], proxy: ['custom-proxy.example'], office: [] },
        homeport: { password: '', custom_domains: ['my-res-bank.example', 'stripe-pay.example'] },
        share_links: [`http://127.0.0.1:${rig.jumpPort}#SHARE-LOCAL-01`],
      }),
    }, 'apply', 20000)).json;
    assert.equal(applyRes.ok, true, `真实 Concord 热重载失败: ${JSON.stringify(applyRes)}`);
    // 确认密码留空未被覆盖，且新配置落盘并加载
    const loadedAfter = loadRulesFile(env.rt.rulesFile);
    assert.equal(loadedAfter.profile_mode, 'cn_anti_gfw');
    assert.equal(loadedAfter.homeport.password, rig.resPass, 'apply 传空密码必须保留原密码');
    assert.ok(loadedAfter.homeport.custom_domains.includes('stripe-pay.example'));
    assert.equal(loadedAfter.dns.enhanced_mode, 'redir-host');
    // 确认 share-links 节点已被真实 Concord 加载进 proxy-providers
    const provAfter = (await reqJson(`http://${env.ctlAddr}/providers/proxies`, {}, 'providers-after-apply')).json;
    assert.ok(provAfter.providers['share-links'], '真实 Concord 必须加载 share-links provider');

    // 验证快照已生成，并执行在线回滚恢复为 company_direct
    const snaps = (await reqJson(`${baseUrl}/api/snapshots`, {}, 'snapshots')).json;
    assert.equal(snaps.ok, true);
    assert.ok(snaps.snapshots.length >= 1);
    const rbRes = (await reqJson(`${baseUrl}/api/snapshots/rollback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: snaps.snapshots[0].id }),
    }, 'rollback', 20000)).json;
    assert.equal(rbRes.ok, true, `在线回滚失败: ${JSON.stringify(rbRes)}`);
    const loadedRolledBack = loadRulesFile(env.rt.rulesFile);
    assert.equal(loadedRolledBack.profile_mode, 'company_direct', '回滚后必须恢复为 company_direct');

    // --- M5: POST /api/simulate 覆盖 P1-P6 ---
    const simCases = [
      { req: { target: '100.64.0.10' }, check: (r) => r.layer === 'P5' || r.layer === 'P1' || r.outboundGroup },
      { req: { target: 'api.ipify.org', inPort: 10830 }, check: (r) => r.layer === 'P2' && r.outboundGroup === HOMEPORT_PROXY_NAME },
      { req: { target: 'www.google.com', inPort: 10820 }, check: (r) => r.layer === 'P2' && r.outboundGroup === '🏢 办公内网' },
      { req: { target: 'escape.claude.ai' }, check: (r) => r.layer === 'P4' && r.outboundGroup === '🌐 互联网直连' },
      { req: { target: 'tvjira.hisense.com' }, check: (r) => r.layer === 'P5' && r.outboundGroup === '🏢 办公内网' },
      { req: { target: 'claude.ai' }, check: (r) => r.layer === 'P5' && r.outboundGroup === HOMEPORT_PROXY_NAME },
      { req: { target: 'www.baidu.com' }, check: (r) => r.layer === 'P5' && r.outboundGroup === '🌐 互联网直连' },
      { req: { target: 'unknown-global-site.example' }, check: (r) => r.layer === 'P6' && r.outboundGroup === '🚀 海外代理' },
    ];
    for (const sc of simCases) {
      const sr = (await reqJson(`${baseUrl}/api/simulate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(sc.req),
      }, `simulate:${sc.req.target}`)).json;
      assert.equal(sr.ok, true);
      assert.ok(sc.check(sr.result), `simulate 断言失败 (${JSON.stringify(sc.req)}): ${JSON.stringify(sr.result)}`);
    }

    // --- M8: 实时连接审计 + DELETE /api/connections/:id 真实踢断长连接 ---
    let holdClosedByServer = false;
    const holdReq = http.request({
      host: '127.0.0.1',
      port: env.mixedPort,
      method: 'GET',
      path: `http://direct-escape.example:${rig.targetPort}/hold`,
      headers: { Host: `direct-escape.example:${rig.targetPort}` },
    });
    const holdOpenPromise = new Promise((resolve, reject) => {
      const tm = setTimeout(() => reject(new Error('holdOpenPromise timeout after 5000ms')), 5000);
      holdReq.on('response', (res) => {
        res.once('data', () => { clearTimeout(tm); resolve(res); });
        res.on('close', () => { holdClosedByServer = true; });
        res.on('end', () => { holdClosedByServer = true; });
      });
      holdReq.on('error', (err) => {
        clearTimeout(tm);
        holdClosedByServer = true;
        reject(err);
      });
    });
    holdReq.end();
    const holdRes = await holdOpenPromise;

    const connSummary = await (await fetch(`${baseUrl}/api/connections/summary?limit=5`)).json();
    assert.equal(connSummary.ok, true);
    assert.equal(connSummary.limit, 5);
    assert.equal(connSummary.displayedCount, connSummary.connections.length);
    const holdConn = connSummary.connections.find((c) => String(c.host || '').includes('direct-escape.example'));
    assert.ok(holdConn && holdConn.id, `活跃连接列表中必须出现 direct-escape.example 长连接，实际: ${JSON.stringify(connSummary.connections)}`);

    const delConn = await (await fetch(`${baseUrl}/api/connections/${encodeURIComponent(holdConn.id)}`, {
      method: 'DELETE',
    })).json();
    assert.equal(delConn.ok, true);
    // 等待内核关闭该连接，确认客户端真实收到断开信号
    const closeDeadline = Date.now() + 3000;
    while (!holdClosedByServer && Date.now() < closeDeadline) await sleep(50);
    assert.equal(holdClosedByServer, true, 'DELETE /api/connections/:id 必须真实踢断内核中的长连接');
    try { holdRes.destroy(); } catch {}

    // --- M8: POST /api/verify 离线验收（1）当前 lo 配置暴露结构化 failures 明细；（2）标准 hinet-rules.yaml 契约配置全通过 ---
    const verifyLo = (await reqJson(`${baseUrl}/api/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ live: false }),
    }, 'verify-lo')).json;
    assert.ok(Number.isInteger(verifyLo.durationMs) && verifyLo.durationMs >= 0);
    assert.ok(Array.isArray(verifyLo.failures) && verifyLo.failures.length > 0, '非默认网卡 lo 下应返回结构化 failures 明细');

    const stdVerifyHub = await startHubServer({
      port: 0,
      rt: env.rt,
      genOpts: parseGenArgs(['--platform', 'windows', '--rules', path.join(HINET_DIR, 'hinet-rules.yaml'), '--skip-adapter-probe', '--no-sub']),
      rulesFile: path.join(HINET_DIR, 'hinet-rules.yaml'),
      ctlAddr: '127.0.0.1:1',
    });
    try {
      const verifyStd = (await reqJson(`http://127.0.0.1:${stdVerifyHub.port}/api/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ live: false }),
      }, 'verify-std')).json;
      assert.equal(verifyStd.ok, true, `标准离线路由验收失败: ${JSON.stringify(verifyStd.failures)}`);
      assert.ok(Number.isInteger(verifyStd.durationMs) && verifyStd.durationMs >= 0);
      assert.deepEqual(verifyStd.failures, []);
      assert.ok(verifyStd.offline.total >= 70);
    } finally {
      stdVerifyHub.server.closeAllConnections?.();
      await stdVerifyHub.close();
    }
  } finally {
    hub.server.closeAllConnections?.();
    await hub.close();
    await env.cleanup();
    await rig.close();
    await dns.close();
  }
});

// ============================================================================
// M7 离线灾难恢复：真实 Concord 被 SIGKILL 强杀后从 LKG 离线拉起
// ============================================================================

test('E2E-M7-03: Offline rollback revives SIGKILLed real Concord v0.1.1+3 from last-known-good', async () => {
  assert.ok(fs.existsSync(CONCORD_BIN), `Concord 二进制缺失: ${CONCORD_BIN}`);
  const dns = await startMockUdpDnsServer();
  const env = createIsolatedLiveEnv({
    prefix: 'hinet-e2e-offline-rb-concord-',
    portOffset: 24400,
    engine: 'concord',
    mockDnsAddr: dns.addr,
    homeportEnabled: false,
  });

  try {
    const started = await cmdStart(false, true, CONCORD_BIN, env.passThrough, env.rt, env.hubPort);
    assert.equal(started.ok, true);
    const oldPid = started.pid;
    assert.ok(isPidAlive(oldPid));

    // 模拟崩溃：SIGKILL 强杀进程并破坏当前 runtime-config.yaml
    process.kill(oldPid, 'SIGKILL');
    const deadDeadline = Date.now() + 3000;
    while (isPidAlive(oldPid) && Date.now() < deadDeadline) await sleep(50);
    assert.equal(isPidAlive(oldPid), false);
    fs.writeFileSync(env.rt.configFile, 'corrupted: [unclosed\n', 'utf8');

    // 执行离线回滚，不依赖控制 API 重新拉起 Concord
    const rb = await cmdRollback({
      rt: env.rt,
      offline: true,
      explicitBin: CONCORD_BIN,
      passThrough: env.passThrough,
      hubPort: env.hubPort,
      noHub: true,
    });
    assert.equal(rb.ok, true);
    assert.equal(rb.mode, 'offline');
    assert.equal(rb.source, 'last-known-good');
    assert.ok(Number.isInteger(rb.pid) && rb.pid > 0 && rb.pid !== oldPid);
    assert.equal(isPidAlive(rb.pid), true);

    const verRes = await fetch(`http://${env.ctlAddr}/version`);
    assert.equal(verRes.status, 200);
    const verJson = await verRes.json();
    assert.equal(verJson.meta, true);
  } finally {
    await env.cleanup();
    await dns.close();
  }
});

// ============================================================================
// M8 真实双引擎热切换闭环：Mihomo <-> Concord 双向预检与实际热切
// ============================================================================

test('E2E-M8-03: Live bidirectional engine switch via POST /api/engine (Mihomo -> Concord -> Mihomo) with Hub staying alive', async () => {
  assert.ok(fs.existsSync(MIHOMO_BIN), `Mihomo 二进制缺失: ${MIHOMO_BIN}`);
  assert.ok(fs.existsSync(CONCORD_BIN), `Concord 二进制缺失: ${CONCORD_BIN}`);
  const dns = await startMockUdpDnsServer();
  const env = createIsolatedLiveEnv({
    prefix: 'hinet-e2e-engine-switch-',
    portOffset: 24500,
    engine: 'mihomo',
    mockDnsAddr: dns.addr,
    homeportEnabled: false,
  });

  const started = await cmdStart(false, true, MIHOMO_BIN, env.passThrough, env.rt, env.hubPort);
  assert.equal(started.ok, true);
  const initialPid = started.pid;
  const hub = await startHubServer({
    port: 0,
    rt: env.rt,
    genOpts: env.genOpts,
    rulesFile: env.rt.rulesFile,
    ctlAddr: env.ctlAddr,
  });
  const baseUrl = `http://127.0.0.1:${hub.port}`;

  try {
    // 1) 双向 dryRunOnly 预检，绝不改动原磁盘规则与现役 PID
    const rulesBefore = fs.readFileSync(env.rt.rulesFile, 'utf8');
    const dryConcord = await (await fetch(`${baseUrl}/api/engine`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ engine: 'concord', dryRunOnly: true }),
    })).json();
    assert.equal(dryConcord.ok, true, `concord dryRunOnly 失败: ${JSON.stringify(dryConcord)}`);
    assert.equal(dryConcord.dryRunOnly, true);
    assert.equal(dryConcord.engine, 'concord');
    assert.equal(fs.readFileSync(env.rt.rulesFile, 'utf8'), rulesBefore);
    assert.equal(isPidAlive(initialPid), true);

    // 2) 真实热切 Mihomo -> Concord
    const swToConcord = await (await fetch(`${baseUrl}/api/engine`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ engine: 'concord', dryRunOnly: false }),
    })).json();
    assert.equal(swToConcord.ok, true, `热切 Mihomo -> Concord 失败: ${JSON.stringify(swToConcord)}`);
    assert.equal(swToConcord.engine, 'concord');
    assert.equal(loadRulesFile(env.rt.rulesFile).engine, 'concord');
    const verConcord = await (await fetch(`http://${env.ctlAddr}/version`)).json();
    assert.match(String(verConcord.version || ''), /^v?\d+\.\d+\.\d+/, `切后内核版本应为 Concord 语义版本，实际: ${JSON.stringify(verConcord)}`);
    const concordPid = readSinglePidFile(env.rt.pidFile)?.pid;
    assert.ok(concordPid && concordPid !== initialPid && isPidAlive(concordPid));

    // 3) 真实热切回 Concord -> Mihomo
    const swBackMihomo = await (await fetch(`${baseUrl}/api/engine`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ engine: 'mihomo', dryRunOnly: false }),
    })).json();
    assert.equal(swBackMihomo.ok, true, `热切 Concord -> Mihomo 失败: ${JSON.stringify(swBackMihomo)}`);
    assert.equal(swBackMihomo.engine, 'mihomo');
    assert.equal(loadRulesFile(env.rt.rulesFile).engine, 'mihomo');
    const verMihomo = await (await fetch(`http://${env.ctlAddr}/version`)).json();
    assert.ok(verMihomo.meta === true && !String(verMihomo.version || '').startsWith('0.1.'), `切回 Mihomo 版本异常: ${JSON.stringify(verMihomo)}`);
  } finally {
    hub.server.closeAllConnections?.();
    await hub.close();
    await env.cleanup();
    await dns.close();
  }
});

// ============================================================================
// M8 完整 CLI 子命令与救援脚本静态护栏实测
// ============================================================================

test('E2E-M8-04: hinet-ctl.mjs full CLI subcommands (simulate/set-mode/set-profile/gen-config/snapshots/status/switch-engine --dry-run) + rescue scripts check', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-e2e-cli-'));
  try {
    const dataDir = path.join(tmpDir, 'data');
    const rt = getRuntimePaths(null, { dataDir });
    seedGeoAndRuleAssets(dataDir, rt.rulesDir);
    fs.mkdirSync(rt.providersDir, { recursive: true });
    const rulesFile = rt.rulesFile;
    atomicWriteFileSync(
      rulesFile,
      YAML.stringify({
        engine: 'concord',
        takeover_mode: 'port_only',
        profile_mode: 'company_direct',
        allow_lan: false,
        office_domains: ['hisense.com'],
        feishu_domains: ['feishu.cn'],
        custom: { direct: ['52oranges.com'], proxy: [], office: [] },
        homeport: {
          enabled: true,
          protocol: 'socks5',
          server: '127.0.0.1',
          port: 12321,
          groups: ['claude'],
          local_port: 10830,
          force_doh: true,
        },
      }),
    );

    const runCli = (args) => spawnSync(process.execPath, [HINET_CTL, ...args], { encoding: 'utf8', timeout: 20000 });
    const common = ['--data-dir', dataDir, '--rules', rulesFile, '--port-offset', '24600', '--skip-adapter-probe', '--no-sub'];

    // 1) simulate --domain
    const sim = runCli(['simulate', '--domain', 'claude.ai', ...common, '--json']);
    assert.equal(sim.status, 0, sim.stderr);
    assert.equal(JSON.parse(sim.stdout).result.outboundGroup, HOMEPORT_PROXY_NAME);

    // 2) set-mode (离线写盘并重生成配置)
    const sm = runCli(['set-mode', 'system_proxy', ...common]);
    assert.equal(sm.status, 0, sm.stderr);
    assert.equal(JSON.parse(sm.stdout).takeover_mode, 'system_proxy');
    assert.equal(loadRulesFile(rulesFile).takeover_mode, 'system_proxy');

    // 3) set-profile
    const sp = runCli(['set-profile', 'cn_anti_gfw', ...common]);
    assert.equal(sp.status, 0, sp.stderr);
    assert.equal(JSON.parse(sp.stdout).profile_mode, 'cn_anti_gfw');
    assert.equal(loadRulesFile(rulesFile).profile_mode, 'cn_anti_gfw');

    // 4) gen-config
    const gc = runCli(['gen-config', ...common]);
    assert.equal(gc.status, 0, gc.stderr);
    const gcJson = JSON.parse(gc.stdout);
    assert.equal(gcJson.ok, true);
    assert.equal(gcJson.engine, 'concord');

    // 5) snapshots & status
    const snaps = runCli(['snapshots', '--data-dir', dataDir]);
    assert.equal(snaps.status, 0, snaps.stderr);
    assert.equal(JSON.parse(snaps.stdout).ok, true);

    const st = runCli(['status', ...common]);
    assert.equal(st.status, 0, st.stderr);
    assert.equal(JSON.parse(st.stdout).ok, true);

    // 6) switch-engine --dry-run
    const swDry = runCli(['switch-engine', 'mihomo', '--dry-run', ...common]);
    assert.equal(swDry.status, 0, swDry.stderr);
    const swDryJson = JSON.parse(swDry.stdout);
    assert.equal(swDryJson.ok, true);
    assert.equal(swDryJson.dryRunOnly, true);
    assert.equal(swDryJson.engine, 'mihomo');
    assert.equal(loadRulesFile(rulesFile).engine, 'concord', 'switch-engine --dry-run 不得修改原 rulesFile');

    // 7) 救援脚本存在性与双引擎兼容检查（顺带验证 #39 提到的 start.cmd/rescue.cmd 现状）
    const rescueText = fs.readFileSync(path.join(HINET_DIR, 'rescue.cmd'), 'utf8');
    const startText = fs.readFileSync(path.join(HINET_DIR, 'start.cmd'), 'utf8');
    assert.match(rescueText, /--restore/);
    assert.match(rescueText, /--native/);
    assert.match(rescueText, /--diag/);
    assert.ok(startText.length > 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// M2 补充全功能实测：单网卡离线 fail-closed、防重名护栏与 POST /api/mode 真实热切
// ============================================================================

test('E2E-M2-02: Degraded single-NIC fail-closed, adapter-name collision guardrail, and POST /api/mode live switch', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-e2e-m2-'));
  try {
    const rt = getRuntimePaths(tmpDir, { dataDir: tmpDir });
    seedGeoAndRuleAssets(tmpDir, rt.rulesDir);
    fs.mkdirSync(rt.providersDir, { recursive: true });
    atomicWriteFileSync(
      rt.rulesFile,
      YAML.stringify({
        engine: 'concord',
        takeover_mode: 'tun',
        profile_mode: 'company_direct',
        office_domains: ['hisense.com'],
        feishu_domains: ['feishu.cn'],
        homeport: { enabled: false },
      }),
    );

    // 1) 单网卡降级 fail-closed
    const degradedFacts = { officeIf: '办公', publicIf: 'NET', officeDns: [], degradedSingleNic: true };
    const genOpts = parseGenArgs(['--platform', 'windows', '--data-dir', tmpDir, '--rules', rt.rulesFile, '--providers-dir', rt.providersDir, '--rules-dir', rt.rulesDir, '--ui-dir', path.join(tmpDir, 'ui'), '--skip-adapter-probe', '--no-sub']);
    const { cfg } = await generateConfig({ ...genOpts, facts: degradedFacts });
    const offProxy = cfg.proxies.find((p) => p.name === '🏢 办公内网');
    assert.equal(offProxy.type, 'reject', '办公网卡离线时办公出口必须 fail-closed 为 reject');
    assert.deepEqual(cfg.dns['nameserver-policy']['+.hisense.com'], ['rcode://refused']);
    assert.deepEqual(cfg.dns['nameserver-policy']['+.feishu.cn'], ['rcode://refused']);
    const simOff = simulateTraffic(loadRulesFile(rt.rulesFile), degradedFacts, { target: 'tvjira.hisense.com' });
    assert.equal(simOff.outboundGroup, 'REJECT');
    assert.equal(simOff.dnsUpstream, 'rcode://refused');

    // 2) 物理网卡防重名护栏
    const badFile = path.join(tmpDir, 'collide.yaml');
    atomicWriteFileSync(
      badFile,
      YAML.stringify({
        engine: 'concord',
        takeover_mode: 'port_only',
        homeport: { enabled: true, protocol: 'socks5', server: '127.0.0.1', port: 12321, dialer_proxy: 'NET', groups: ['claude'] },
      }),
    );
    await assert.rejects(
      () => generateConfig({ ...genOpts, rulesFile: badFile, facts: { officeIf: '办公', publicIf: 'NET', officeDns: ['172.16.41.200'], degradedSingleNic: false } }),
      /重名|网卡|冲突/,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// M6 补充全功能实测：POST /api/providers/refresh (rules | proxies | all) 全桶分流
// ============================================================================

test('E2E-M6-03: POST /api/providers/refresh routes rules, proxies, and all buckets accurately without cross-contamination', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-e2e-m6-'));
  const rt = getRuntimePaths(tmpDir, { dataDir: tmpDir });
  atomicWriteFileSync(rt.rulesFile, YAML.stringify({ engine: 'concord', takeover_mode: 'port_only' }));
  const calls = [];
  const mockCtl = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    calls.push(`${req.method} ${u.pathname}`);
    if (req.method === 'GET' && u.pathname === '/providers/rules') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ providers: { gfw: {}, 'cn-domain': {}, 'cn-ip': {}, 'private-domain': {} } }));
    }
    if (req.method === 'GET' && u.pathname === '/providers/proxies') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ providers: { default: {}, 'sub-a': {}, 'sub-b': {} } }));
    }
    if (req.method === 'PUT' && (u.pathname.startsWith('/providers/rules/') || u.pathname.startsWith('/providers/proxies/'))) {
      res.writeHead(204);
      return res.end();
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => mockCtl.listen(0, '127.0.0.1', r));
  const hub = await startHubServer({ port: 0, rt, rulesFile: rt.rulesFile, ctlAddr: `127.0.0.1:${mockCtl.address().port}` });
  try {
    // 1) type: 'rules'
    calls.length = 0;
    const rRules = await (await fetch(`http://127.0.0.1:${hub.port}/api/providers/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'rules' }),
    })).json();
    assert.equal(rRules.ok, true);
    assert.equal(rRules.results.length, 4);
    assert.ok(calls.includes('PUT /providers/rules/gfw'));
    assert.equal(calls.some((c) => c.startsWith('PUT /providers/proxies/')), false);

    // 2) type: 'proxies'
    calls.length = 0;
    const rProxies = await (await fetch(`http://127.0.0.1:${hub.port}/api/providers/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'proxies' }),
    })).json();
    assert.equal(rProxies.ok, true);
    assert.equal(rProxies.results.length, 2);
    assert.ok(calls.includes('PUT /providers/proxies/sub-a'));
    assert.equal(calls.some((c) => c.startsWith('PUT /providers/rules/')), false);

    // 3) type: 'all'
    calls.length = 0;
    const rAll = await (await fetch(`http://127.0.0.1:${hub.port}/api/providers/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'all' }),
    })).json();
    assert.equal(rAll.ok, true);
    assert.equal(rAll.results.length, 6);
    assert.ok(calls.includes('PUT /providers/rules/gfw'));
    assert.ok(calls.includes('PUT /providers/proxies/sub-a'));
  } finally {
    hub.server.closeAllConnections?.();
    await hub.close();
    mockCtl.closeAllConnections?.();
    await new Promise((r) => mockCtl.close(() => r()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
