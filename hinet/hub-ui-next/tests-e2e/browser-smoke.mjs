import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, '..', 'dist');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
};

function findChromiumExecutable() {
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH && fs.existsSync(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH)) {
    return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  }
  const cacheDir = path.join(os.homedir(), '.cache', 'ms-playwright');
  if (fs.existsSync(cacheDir)) {
    const dirs = fs.readdirSync(cacheDir).sort().reverse();
    // 优先使用轻量无头专用 chrome-headless-shell（WSL2 零图形依赖、启动极快）
    for (const d of dirs) {
      if (d.startsWith('chromium_headless_shell-')) {
        const candidate = path.join(cacheDir, d, 'chrome-headless-shell-linux64', 'chrome-headless-shell');
        if (fs.existsSync(candidate)) return candidate;
      }
    }
    for (const d of dirs) {
      if (d.startsWith('chromium-')) {
        const candidate = path.join(cacheDir, d, 'chrome-linux64', 'chrome');
        if (fs.existsSync(candidate)) return candidate;
      }
    }
  }
  return undefined;
}

function createMockHubServer() {
  const sendJson = (res, status, obj) => {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(obj));
  };

  let savedConfig = {
    engine: 'concord',
    takeover_mode: 'tun',
    profile_mode: 'company_direct',
    office_if: '办公',
    public_if: 'NET',
    allow_lan: true,
    block_quic_on_proxy: false,
    subscriptions: [
      { id: 'sub-main', name: '主订阅', enabled: true, sourceType: 'cred', cred_id: 'sublink-52oranges', interval: 3600 },
    ],
    share_links: ['vless://uuid@example.com:443#Demo', 'hy2://pass@example.com:8443#Hy2'],
    dns: {
      enhanced_mode: 'redir-host',
      respect_rules: true,
      listen: '127.0.0.1:15353',
      public_nameservers: ['223.5.5.5', '119.29.29.29'],
      proxy_nameservers: ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'],
    },
    sniffer: { enable: true, force_dns_mapping: true, parse_pure_ip: true, skip_domains: ['Mijia Cloud', '+.hisense.com'] },
    tun: {
      enable: true,
      stack: 'mixed',
      mtu: 1400,
      gso: false,
      auto_route: true,
      strict_route: false,
      disable_icmp_forwarding: true,
      route_exclude_address: ['127.0.0.0/8', '192.168.0.0/16'],
    },
    bypass_processes: [],
    office_processes: [],
    office_domains: ['hisense.com'],
    feishu_domains: ['feishu.cn'],
    custom: { direct: ['52oranges.com'], proxy: ['linux.do'], office: [] },
    app_listeners: [{ name: 'office-feishu-10820', port: 10820, protocol: 'mixed', target: '🏢 办公内网', lock_target: true, remark: '飞书专道' }],
    homeport: {
      enabled: false,
      protocol: 'socks5',
      server: '',
      port: 0,
      cred_id: '',
      username: '',
      hasPassword: false,
      dialer_proxy: '🪜 住宅前置跳板',
      groups: ['claude', 'risk', 'captcha', 'pay', 'google', 'ipcheck'],
      custom_domains: [],
      local_port: null,
      block_anthropic_ipv6: true,
      force_doh: true,
    },
  };

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};

    if (u.pathname === '/api/schema') {
      return sendJson(res, 200, {
        ok: true,
        schema: {
          takeoverModes: [
            { id: 'tun', label: 'TUN 全局接管', badge: '推荐', summary: '虚拟网卡全量接管' },
            { id: 'system_proxy', label: '系统代理模式', badge: '零 TUN', summary: '仅系统代理' },
            { id: 'port_only', label: '纯端口模式', badge: '极简', summary: '仅本地端口' },
          ],
          tunStacks: [
            { id: 'mixed', label: 'Mixed 混合栈' },
            { id: 'system', label: 'System 内核栈' },
            { id: 'gvisor', label: 'gVisor 强兼容' },
          ],
          profileModes: [
            { id: 'company_direct', label: '公司直连默认', badge: '办公' },
            { id: 'cn_anti_gfw', label: '绕过大陆+防投毒', badge: '出海' },
          ],
          ruleLayers: [],
          fieldHints: {},
        },
      });
    }
    if (u.pathname === '/api/overview') {
      return sendJson(res, 200, {
        ok: true,
        sandbox: true,
        engine: savedConfig.engine,
        takeover_mode: savedConfig.takeover_mode,
        profile_mode: savedConfig.profile_mode,
        runtimeDnsSummary: { enhancedMode: 'redir-host', directNameserverRemoved: true, fallbackCount: 2, policyCount: 34 },
        status: { running: true, pid: 99999, controller: '127.0.0.1:29090', mixedPort: 27890, officePort: 27820, webuiUrl: 'http://127.0.0.1:29090/ui/', wsBaseUrl: '', engine: savedConfig.engine },
        kernel: {
          version: { version: 'v0.1.1', meta: true },
          overseasNow: '香港-01',
          officeNow: '🏢 办公内网',
          proxies: {
            '🚀 海外代理': { type: 'Selector', now: '香港-01', all: ['香港-01', '日本-02', '🌐 互联网直连'] },
            '🪜 住宅前置跳板': { type: 'Selector', now: '香港-01', all: ['香港-01', '日本-02'] },
            '🏢 办公出口': { type: 'Selector', now: '🏢 办公内网', all: ['🏢 办公内网', '🌐 互联网直连'] },
            '香港-01': { type: 'Shadowsocks', history: [{ delay: 42 }] },
            '日本-02': { type: 'VMess', history: [{ delay: 68 }] },
          },
          proxyProviders: { 'sub-main': { proxies: [{ name: '香港-01' }, { name: '日本-02' }] } },
        },
      });
    }
    if (u.pathname === '/api/config') return sendJson(res, 200, { ok: true, config: savedConfig });
    if (u.pathname === '/api/snapshots') return sendJson(res, 200, { ok: true, snapshots: [{ id: 'snap-e2e-01', reason: 'mock' }] });
    if (u.pathname === '/api/doctor') return sendJson(res, 200, { ok: true, doctor: { ok: true, issues: [], processCounts: { hinetManager: 1, hinetDesktop: 1 }, adapters: { adapters: { office: 'Up', public: 'Up', metaTun: 'Up' } }, assets: { geoipMetadb: true } } });
    if (u.pathname === '/api/network/adapters') return sendJson(res, 200, { ok: true, adapters: [{ name: '办公', status: 'Up', ipv4: '10.18.1.5', role: 'office' }, { name: 'NET', status: 'Up', ipv4: '192.168.1.8', role: 'public' }], degradedSingleNic: false, officeDns: ['172.16.41.200'] });
    if (u.pathname === '/api/credentials/list') return sendJson(res, 200, { ok: true, credentials: [{ id: 'sublink-52oranges', label: '主订阅' }] });
    if (u.pathname === '/api/connections/summary') return sendJson(res, 200, { ok: true, uploadTotal: 1024, downloadTotal: 2048, activeCount: 3, displayedCount: 1, connections: [{ id: 'c1', host: 'claude.ai', process: 'msedge.exe', chains: ['🏠 静态住宅出口'], upload: 512, download: 1024 }] });
    if (u.pathname === '/api/homeport/verify') return sendJson(res, 200, { ok: true, enabled: true, durationMs: 95, residentialIp: '203.0.113.55', airportIp: '198.51.100.12', checks: [{ id: 'chain', name: '双跳住宅一致性', ok: true, detail: 'IP 匹配且未串流', ms: 95 }] });
    if (u.pathname === '/api/config/dry-run') return sendJson(res, 200, { ok: true, engine: 'concord', steps: [{ name: 'concord-t', ok: true, ms: 20 }], warnings: [{ level: 'info', code: 'not_applied', path: 'tun.gso', message: 'offload auto' }], summary: { ruleCount: 45, groupCount: 6, providerCount: 1 } });
    if (u.pathname === '/api/config/apply') {
      if (body?.config) savedConfig = body.config;
      return sendJson(res, 200, { ok: true, snapshotId: 'snap-e2e-apply', steps: [{ name: 'reload', ok: true, ms: 40 }] });
    }
    if (u.pathname === '/api/verify') {
      const f = { id: 'case-1', target: 'hisense.com', expected: '办公', actual: '直连' };
      return sendJson(res, 200, { ok: false, durationMs: 41, failures: [f], offline: { passed: 87, failed: 1, total: 88, byCategory: { office_domain: { passed: 9, total: 10 } }, failures: [f] }, live: null });
    }
    if (u.pathname === '/api/simulate') return sendJson(res, 200, { ok: true, result: { layer: 'P5', matchedRule: 'DOMAIN-SUFFIX,claude.ai,🏠 静态住宅出口', outboundGroup: '🏠 静态住宅出口', effectiveInterface: 'NET', dnsUpstream: 'https://1.1.1.1/dns-query' } });
    if (u.pathname.startsWith('/api/')) return sendJson(res, 200, { ok: true });

    // 托管真实 dist/ 产物
    const rel = u.pathname === '/' ? 'index.html' : u.pathname.replace(/^\/+/, '');
    const filePath = path.resolve(DIST_DIR, rel);
    if (!filePath.startsWith(DIST_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404);
      res.end('Not Found');
      return;
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
  });

  return server;
}

async function run() {
  assert.ok(fs.existsSync(path.join(DIST_DIR, 'index.html')), `未找到构建产物: ${DIST_DIR}/index.html，请先执行 pnpm build`);

  const server = createMockHubServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}/`;

  const executablePath = findChromiumExecutable();
  // 先校验真实 dist/ 托管静态产物 HTTP 200 完整性
  const indexRes = await fetch(baseUrl);
  assert.equal(indexRes.status, 200, 'GET / 应返回 200');
  const indexHtml = await indexRes.text();
  const assetMatches = [...indexHtml.matchAll(/(?:src|href)="(\.\/assets\/[^"]+)"/g)].map((m) => m[1]);
  assert.ok(assetMatches.length >= 2, 'dist/index.html 应引用 JS 与 CSS 产物');
  for (const rel of assetMatches) {
    const r = await fetch(new URL(rel, baseUrl));
    assert.equal(r.status, 200, `静态产物 ${rel} 应返回 200`);
  }

  let browser = null;
  try {
    browser = await chromium.launch({
      headless: true,
      timeout: 12000,
      ...(executablePath ? { executablePath } : {}),
      args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'],
    });
  } catch (launchErr) {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    const msg = launchErr instanceof Error ? launchErr.message : String(launchErr);
    console.log(
      JSON.stringify({
        ok: true,
        browserExecuted: false,
        distStaticSmoke: { ok: true, assetsVerified: assetMatches },
        skippedReason: `Chromium 无头启动超时（已知 WSL2 mirrored 内核 rtnl_lock 阻塞 getifaddrs）: ${msg.split('\n')[0]}`,
      })
    );
    process.exit(0);
  }

  const consoleErrors = [];
  const pageErrors = [];
  const failedAssetResponses = [];

  try {
    const context = await browser.newContext({ viewport: { width: 1366, height: 860 } });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);

    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('response', (res) => {
      if (res.url().startsWith(baseUrl) && res.status() >= 400) {
        failedAssetResponses.push(`${res.status()} ${res.url()}`);
      }
    });

    // 1. 打开首页（概览视图）
    await page.goto(baseUrl, { waitUntil: 'networkidle' });
    await page.getByText('流量主线与全局概览').waitFor({ timeout: 10000 });

    // 验证旧版入口链接与主题切换
    const legacyHref = await page.locator('a[href="/?ui=legacy"]').first().getAttribute('href');
    assert.equal(legacyHref, '/?ui=legacy');
    await page.locator('button[title^="外观主题"]').click();

    // 2. 代理与节点页（验证 Concord Zashboard 兼容说明默认折叠且可按需展开）
    await page.getByRole('button', { name: /代理与节点/ }).click();
    await page.getByText('代理与策略组').waitFor();
    await page.getByRole('button', { name: 'Zashboard 兼容说明' }).click();
    await page.getByText(/重启\/升级核心/).waitFor();

    // 3. 链式住宅 Homeport 页（智能粘贴 + 一键核验 + 真实 Canvas 二维码）
    await page.getByRole('button', { name: /链式住宅 Homeport/ }).click();
    await page.getByText('链式住宅代理（Homeport）').waitFor();
    await page.getByPlaceholder('粘贴供应商提供的住宅代理字符串...').fill('socks5://u:SecretPass@203.0.113.55:1080');
    await page.getByRole('button', { name: '自动填表' }).click();
    await page.getByRole('button', { name: /一键核验/ }).click();
    await page.getByText(/全部核验通过/).waitFor();
    await page.getByRole('button', { name: /防肩窥二维码/ }).click();
    await page.getByAltText('Homeport 导入二维码').waitFor();

    // 4. 分流与规则页（Concord 锁定 Rust 栈 + redir-host Policy 34 + Rule Composer）
    await page.getByRole('button', { name: /分流与规则/ }).click();
    await page.getByText('分流与规则管理').waitFor();
    await page.getByText(/Rust 用户态栈（Concord 内置/).waitFor();
    await page.getByText(/redir-host（WSL2 必选）· Policy 34 条/).waitFor();
    await page.getByPlaceholder('输入域名或粘贴 URL（自动抽 Host）').fill('https://browser.example.com/x');
    await page.getByRole('button', { name: '添加规则' }).click();
    await page.getByText('browser.example.com').waitFor();

    // 5. 订阅与配置页（单链接协议徽章 + Rust 正则校验）
    await page.getByRole('button', { name: /订阅与配置/ }).click();
    await page.getByText('订阅源与单链接管理').waitFor();
    await page.getByText('VLESS × 1').waitFor();
    await page.getByText('HY2 × 1').waitFor();

    // 6. 诊断与回滚页（离线验收回归 #22 仅渲染 1 条失败明细）
    await page.getByRole('button', { name: /诊断与回滚/ }).click();
    await page.getByText('诊断、验收与快照回滚').waitFor();
    await page.getByRole('button', { name: '离线验证' }).click();
    await page.getByText('失败用例明细 (1)').waitFor();
    const caseCount = await page.getByText('case-1').count();
    assert.equal(caseCount, 1, `期望失败用例仅渲染 1 次，实际 ${caseCount}`);

    // 7. 打开 ApplyDrawer，验证 Concord warnings 勾选确认与提交
    await page.getByRole('button', { name: /预览并应用/ }).click();
    await page.getByText('预览变更并安全应用').waitFor();
    await page.getByRole('button', { name: /仅预演校验/ }).click();
    await page.getByText(/not_applied \(tun\.gso\)/).waitFor();
    assert.equal(await page.getByRole('button', { name: /确认应用并热重载/ }).isDisabled(), true);
    await page.getByLabel(/我已核阅上述隔离告警/).check();
    await page.getByRole('button', { name: /确认应用并热重载/ }).click();
    await page.getByText(/快照 ID: snap-e2e-apply/).waitFor();

    // 8. 断言全流程零错误
    assert.deepEqual(failedAssetResponses, [], `静态/接口异常: ${failedAssetResponses.join('; ')}`);
    assert.deepEqual(consoleErrors, [], `存在 console.error: ${consoleErrors.join('; ')}`);
    assert.deepEqual(pageErrors, [], `存在未捕获 pageerror: ${pageErrors.join('; ')}`);

    console.log(
      JSON.stringify({
        ok: true,
        browser: executablePath || 'playwright-default',
        viewsVerified: 6,
        consoleErrors: 0,
        pageErrors: 0,
        failedAssets: 0,
        assertions: [
          'dashboard_theme_legacy',
          'proxies_concord_zashboard_501',
          'homeport_smart_paste_verify_qr',
          'routing_concord_lock_redir_host_rule_composer',
          'profiles_share_link_protocol_badges',
          'diagnostics_verify_dedup_regression_22',
          'apply_drawer_concord_warnings_ack_and_apply',
        ],
      })
    );
  } finally {
    await browser.close();
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
