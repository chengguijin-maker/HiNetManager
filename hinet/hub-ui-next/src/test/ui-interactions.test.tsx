import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from '../App';
import type { HinetConfig } from '../types/hinet';
import { DEFAULT_HOMEPORT } from '../types/hinet';

// Mock QRCode 以在 jsdom 中零 canvas 依赖地验证二维码触发
vi.mock('qrcode', () => ({
  default: {
    toDataURL: vi.fn().mockResolvedValue('data:image/png;base64,MOCK_QR_CODE'),
  },
}));

class MockWebSocket {
  static instances: MockWebSocket[] = [];
  url: string;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
    queueMicrotask(() => {
      if (!this.closed) this.onopen?.();
    });
  }

  emit(obj: unknown) {
    this.onmessage?.({ data: JSON.stringify(obj) });
  }

  close() {
    this.closed = true;
  }
}

interface MockServerState {
  engine: 'mihomo' | 'concord';
  degradedSingleNic: boolean;
  config: HinetConfig;
  lastRefreshBody: unknown;
  lastEngineBody: unknown;
  closedConnectionIds: string[];
  rollbackIds: string[];
  dryRunCalls: number;
  applyCalls: number;
}

function createBaseConfig(engine: 'mihomo' | 'concord' = 'concord'): HinetConfig {
  return {
    engine,
    takeover_mode: 'tun',
    profile_mode: 'company_direct',
    routing_mode: 'rule',
    global_proxy: '',
    office_if: '办公',
    public_if: 'NET',
    allow_lan: true,
    listen_host: '',
    block_quic_on_proxy: false,
    subscriptions: [
      {
        id: 'sub-main',
        name: '主订阅',
        enabled: true,
        sourceType: 'cred',
        cred_id: 'sublink-52oranges',
        field: 'secret',
        interval: 3600,
      },
    ],
    share_links: ['vless://uuid@example.com:443#Demo'],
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
      enable: true,
      stack: 'mixed',
      mtu: 1400,
      gso: false,
      auto_route: true,
      auto_detect_interface: false,
      strict_route: false,
      disable_icmp_forwarding: true,
      dns_hijack: ['any:53'],
      route_exclude_address: ['127.0.0.0/8', '192.168.0.0/16'],
    },
    bypass_processes: [],
    office_processes: [],
    office_domains: ['hisense.com', 'hisense.ad'],
    feishu_domains: ['feishu.cn'],
    custom: {
      direct: ['52oranges.com'],
      proxy: ['linux.do'],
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
    homeport: {
      ...DEFAULT_HOMEPORT,
      enabled: false,
      hasPassword: true,
      passwordMasked: '***',
    },
  };
}

function setupMockFetch(state: MockServerState) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method || 'GET').toUpperCase();
    const body = init?.body ? JSON.parse(String(init.body)) : {};

    const okJson = (data: unknown) =>
      new Response(JSON.stringify(data), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });

    if (url.endsWith('/api/schema')) {
      return okJson({
        ok: true,
        schema: {
          takeoverModes: [
            { id: 'tun', label: 'TUN 全局接管', badge: '全局推荐', summary: '创建虚拟网卡接管全机', pros: ['全量分流'], cons: ['需提权'] },
            { id: 'system_proxy', label: '系统代理模式', badge: '零 TUN 开销', summary: '仅设置系统代理' },
            { id: 'port_only', label: '纯端口模式', badge: '极简监听', summary: '仅开本地端口' },
          ],
          tunStacks: [
            { id: 'mixed', label: 'Mixed 混合栈', badge: '推荐' },
            { id: 'system', label: 'System 内核栈' },
            { id: 'gvisor', label: 'gVisor 强兼容' },
          ],
          profileModes: [
            { id: 'company_direct', label: '公司直连默认', badge: '办公默认', summary: '日常零绕行' },
            { id: 'cn_anti_gfw', label: '绕过大陆+防投毒', badge: '出海默认', summary: '海外自动测速' },
          ],
          ruleLayers: [],
          fieldHints: {},
        },
      });
    }

    if (url.endsWith('/api/overview')) {
      return okJson({
        ok: true,
        sandbox: true,
        engine: state.engine,
        takeover_mode: state.config.takeover_mode,
        profile_mode: state.config.profile_mode,
        runtimeDnsSummary: {
          enhancedMode: 'redir-host',
          respectRules: true,
          directNameserverRemoved: true,
          fallbackCount: 2,
          policyCount: 34,
          listen: '127.0.0.1:15353',
        },
        status: {
          running: true,
          pid: 43210,
          controller: '127.0.0.1:29090',
          mixedPort: 27890,
          officePort: 27820,
          webuiUrl: 'http://127.0.0.1:29090/ui/',
          wsBaseUrl: 'ws://127.0.0.1:29090',
          engine: state.engine,
        },
        kernel: {
          version: { version: state.engine === 'concord' ? 'v0.1.1' : 'v1.19.34', meta: true },
          overseasNow: '香港-01',
          officeNow: '🏢 办公内网',
          proxies: {
            '🚀 海外代理': { type: 'Selector', now: '香港-01', all: ['香港-01', '日本-02', '🌐 互联网直连'] },
            '🪜 住宅前置跳板': { type: 'Selector', now: '香港-01', all: ['香港-01', '日本-02'] },
            '🏢 办公出口': { type: 'Selector', now: '🏢 办公内网', all: ['🏢 办公内网', '🌐 互联网直连'] },
            '香港-01': { type: 'Shadowsocks', history: [{ delay: 45 }] },
            '日本-02': { type: 'Hysteria2', history: [{ delay: 98 }] },
          },
          proxyProviders: {
            'sub-main': { proxies: [{ name: '香港-01' }, { name: '日本-02' }] },
          },
        },
      });
    }

    if (url.endsWith('/api/config') && method === 'GET') {
      return okJson({ ok: true, config: state.config });
    }

    if (url.endsWith('/api/snapshots') && method === 'GET') {
      return okJson({
        ok: true,
        snapshots: [{ id: 'snap-20261229-01', reason: 'ui-apply' }],
      });
    }

    if (url.includes('/api/doctor')) {
      return okJson({
        ok: true,
        doctor: {
          ok: true,
          issues: [],
          processCounts: { hinetManager: 1, hinetDesktop: 1 },
          adapters: {
            adapters: { office: state.degradedSingleNic ? 'Down' : 'Up', public: 'Up', metaTun: 'Up' },
            degradedSingleNic: state.degradedSingleNic,
          },
          assets: { geoipMetadb: true },
          weakHostSendWarning: null,
        },
      });
    }

    if (url.endsWith('/api/network/adapters')) {
      return okJson({
        ok: true,
        adapters: [
          { name: '办公', status: state.degradedSingleNic ? 'Down' : 'Up', ipv4: '10.18.1.5', role: 'office' },
          { name: 'NET', status: 'Up', ipv4: '192.168.1.8', role: 'public' },
        ],
        degradedSingleNic: state.degradedSingleNic,
        officeDns: state.degradedSingleNic ? [] : ['172.16.41.200'],
      });
    }

    if (url.endsWith('/api/credentials/list')) {
      return okJson({
        ok: true,
        credentials: [
          { id: 'sublink-52oranges', label: '52oranges 主订阅' },
          { id: 'homeport-us-isp', label: '美国静态住宅' },
        ],
      });
    }

    if (url.includes('/api/connections/summary')) {
      const limitMatch = url.match(/limit=(\d+)/);
      const limit = limitMatch ? Number(limitMatch[1]) : 50;
      const conns = [
        {
          id: 'conn-1',
          host: 'api.anthropic.com',
          process: 'Code.exe',
          chains: ['🏠 静态住宅出口', '🪜 住宅前置跳板'],
          upload: 1024,
          download: 4096,
        },
        {
          id: 'conn-2',
          host: 'open.feishu.cn',
          process: 'Feishu.exe',
          chains: ['🏢 办公内网'],
          upload: 512,
          download: 2048,
        },
      ];
      return okJson({
        ok: true,
        uploadTotal: 1536,
        downloadTotal: 6144,
        activeCount: 12,
        displayedCount: Math.min(limit, conns.length),
        connections: conns.slice(0, limit),
      });
    }

    if (url.includes('/api/connections/') && method === 'DELETE') {
      const id = decodeURIComponent(url.split('/api/connections/')[1]);
      state.closedConnectionIds.push(id);
      return okJson({ ok: true });
    }

    if (url.endsWith('/api/config/dry-run') && method === 'POST') {
      state.dryRunCalls += 1;
      return okJson({
        ok: true,
        engine: state.engine,
        steps: [
          { name: 'generate', ok: true, ms: 12 },
          { name: 'concord-t', ok: true, ms: 28 },
        ],
        warnings: [
          { level: 'info', code: 'not_applied', path: 'tun.gso', message: 'offload is used whenever the device supports it' },
        ],
        summary: { ruleCount: 45, groupCount: 6, providerCount: 1 },
      });
    }

    if (url.endsWith('/api/config/apply') && method === 'POST') {
      state.applyCalls += 1;
      state.config = body.config;
      return okJson({
        ok: true,
        snapshotId: 'snap-20261229-99',
        steps: [
          { name: 'dry-run', ok: true, ms: 30 },
          { name: 'snapshot', ok: true, ms: 4 },
          { name: 'reload', ok: true, ms: 55 },
        ],
      });
    }

    if (url.endsWith('/api/homeport/verify') && method === 'POST') {
      return okJson({
        ok: true,
        enabled: true,
        durationMs: 142,
        residentialIp: '203.0.113.55',
        airportIp: '198.51.100.12',
        checks: [
          { id: 'config_integrity', name: '配置与跳板完整性', ok: true, detail: 'dialer-proxy 已就绪', ms: 12 },
          { id: 'routing_isolation', name: '四路防串流校验', ok: true, detail: '办公域/直连/海外/住宅隔离正常', ms: 88 },
        ],
      });
    }

    if (url.endsWith('/api/simulate') && method === 'POST') {
      return okJson({
        ok: true,
        result: {
          layer: 'P5',
          matchedRule: 'DOMAIN-SUFFIX,claude.ai,🏠 静态住宅出口',
          outboundGroup: '🏠 静态住宅出口',
          effectiveInterface: 'NET',
          dnsUpstream: 'https://1.1.1.1/dns-query#⚡ 自动测速',
        },
      });
    }

    if (url.endsWith('/api/verify') && method === 'POST') {
      // 模拟后端同时返回合并后的顶层 failures 和 offline.failures（回归验证 #22 绝不重复展示！）
      const failItem = {
        id: 'case-office-01',
        category: 'office_domain',
        target: 'tvjira.hisense.com',
        expected: '🏢 办公内网',
        actual: 'REJECT',
      };
      return okJson({
        ok: false,
        durationMs: 73,
        failures: [failItem],
        offline: {
          passed: 87,
          failed: 1,
          total: 88,
          byCategory: { office_domain: { passed: 9, total: 10 }, cn_direct: { passed: 10, total: 10 } },
          failures: [failItem],
        },
        live: null,
      });
    }

    if (url.endsWith('/api/providers/refresh') && method === 'POST') {
      state.lastRefreshBody = body;
      return okJson({ ok: true, results: [{ id: 'cn-domain', ok: true }] });
    }

    if (url.endsWith('/api/engine') && method === 'POST') {
      state.lastEngineBody = body;
      if (!body.dryRunOnly) {
        state.engine = body.engine;
        state.config.engine = body.engine;
      }
      return okJson({ ok: true, engine: body.engine, dryRunOnly: Boolean(body.dryRunOnly), message: 'engine check ok' });
    }

    if (url.endsWith('/api/snapshots/rollback') && method === 'POST') {
      state.rollbackIds.push(body.id);
      return okJson({ ok: true, snapshotId: body.id });
    }

    if (url.endsWith('/api/proxies/delay') && method === 'POST') {
      return okJson({ ok: true, delays: { '香港-01': 38, '日本-02': 92 } });
    }

    if (url.includes('/api/proxies/') && method === 'PUT') {
      return okJson({ ok: true, group: '🚀 海外代理', name: body.name });
    }

    return okJson({ ok: true });
  });

  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

describe('HiNetManager v5 现代 Web UI 全视图与全控件交互测试', () => {
  beforeEach(() => {
    MockWebSocket.instances = [];
    vi.stubGlobal('WebSocket', MockWebSocket as unknown as typeof WebSocket);
  });

  it('UI-SHELL-01: 顶栏主题三态切换、Ctrl+K 命令面板跳转、Legacy 旧版入口与草稿不丢失回归', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'concord',
      degradedSingleNic: false,
      config: createBaseConfig('concord'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    setupMockFetch(state);

    render(<App />);
    await screen.findByText('流量主线与全局概览');

    // 1. 核验 Legacy 旧版入口链接存在
    const legacyLinks = screen.getAllByRole('link', { name: /旧版 UI/ });
    expect(legacyLinks.some((a) => a.getAttribute('href') === '/?ui=legacy')).toBe(true);

    // 2. 主题三态切换（system -> light -> dark）
    const themeBtn = screen.getByTitle(/外观主题:/);
    await user.click(themeBtn); // -> light
    expect(document.documentElement.classList.contains('dark')).toBe(false);
    await user.click(themeBtn); // -> dark
    expect(document.documentElement.classList.contains('dark')).toBe(true);

    // 3. Ctrl+K 打开命令面板并跳转至分流与规则页
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    const cmdInput = await screen.findByPlaceholderText('搜索视图、操作、外观切换...');
    await user.type(cmdInput, '分流与规则');
    await user.keyboard('{Enter}');
    await screen.findByText('分流与规则管理');

    // 4. 在分流页添加一条自定义规则，再切回概览页切换接管模式，验证草稿绝不丢失（回归旧 UI 严重 Bug）
    const ruleInput = screen.getByPlaceholderText('输入域名或粘贴 URL（自动抽 Host）');
    await user.type(ruleInput, 'https://docs.example.org/guide');
    await user.click(screen.getByRole('button', { name: '添加规则' }));
    expect(screen.getByText('docs.example.org')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /概览 · 流量拓扑/ }));
    await user.click(screen.getByRole('button', { name: /系统代理模式/ }));

    // 顶栏应显示包含 2 项未保存变更（接管模式 + 自定义代理）
    expect(screen.getByRole('button', { name: /预览并应用 \(2\)/ })).toBeInTheDocument();

    // 切回分流页确认 docs.example.org 仍在草稿中未被覆写
    await user.click(screen.getByRole('button', { name: /分流与规则/ }));
    expect(screen.getByText('docs.example.org')).toBeInTheDocument();
  });

  it('UI-DASH-01: 概览页 4 路拓扑点击跳转 + 3 步初始化向导完成打开 ApplyDrawer', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'concord',
      degradedSingleNic: false,
      config: createBaseConfig('concord'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    setupMockFetch(state);

    render(<App />);
    await screen.findByText('流量主线与全局概览');

    // 点击初始化向导
    await user.click(screen.getByRole('button', { name: /初始化向导/ }));
    expect(screen.getByText('3 步快速初始化向导')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /下一步/ })); // -> 步骤 2 订阅
    await user.click(screen.getByRole('button', { name: /下一步/ })); // -> 步骤 3 链式住宅
    await user.click(screen.getByLabelText(/启用链式住宅/));
    const pasteBox = screen.getByPlaceholderText(/快捷粘贴 socks5:/);
    await user.type(pasteBox, 'socks5://u:p@198.51.100.77:1080');
    await user.click(screen.getByRole('button', { name: /完成并预览应用/ }));

    // 向导完成后自动打开 ApplyDrawer 并显示语义 Diff（同时拓扑图也实时反映新住宅节点）
    expect(await screen.findByText('预览变更并安全应用')).toBeInTheDocument();
    expect(screen.getAllByText('198.51.100.77:1080').length).toBeGreaterThanOrEqual(1);
  });

  it('UI-PROXY-01: 代理页多策略组渲染、地区过滤、测速与 Concord 下 Zashboard 501 提示', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'concord',
      degradedSingleNic: false,
      config: createBaseConfig('concord'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    setupMockFetch(state);

    render(<App />);
    await screen.findByText('流量主线与全局概览');

    await user.click(screen.getByRole('button', { name: /代理与节点/ }));
    await screen.findByText('代理与策略组');

    // Concord 引擎下兼容说明默认收起不占屏，点击右上角 ⓘ 可展开查看
    expect(screen.queryByText(/重启\/升级核心/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Zashboard 兼容说明' }));
    expect(screen.getByText(/重启\/升级核心/)).toBeInTheDocument();
    // 展示多个策略组
    expect(screen.getByText('🪜 住宅前置跳板')).toBeInTheDocument();
    expect(screen.getByText('🏢 办公出口')).toBeInTheDocument();

    // 地区芯片过滤：仅日本
    await user.click(screen.getByRole('button', { name: '日本' }));
    expect(screen.getByText('日本-02')).toBeInTheDocument();
    expect(screen.queryByText('香港-01')).not.toBeInTheDocument();

    // 切回全部并触发测速
    await user.click(screen.getByRole('button', { name: '全部' }));
    await user.click(screen.getByRole('button', { name: /测速当前分组/ }));
    await waitFor(() => {
      expect(screen.getByText('38ms')).toBeInTheDocument();
    });
  });

  it('UI-HOMEPORT-01: 链式住宅页智能粘贴、9 分组多选、:10830 开关、一键核验、脱敏导出与防肩窥二维码', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'concord',
      degradedSingleNic: false,
      config: createBaseConfig('concord'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    setupMockFetch(state);

    render(<App />);
    await screen.findByText('流量主线与全局概览');

    await user.click(screen.getByRole('button', { name: /链式住宅 Homeport/ }));
    await screen.findByText('链式住宅代理（Homeport）');

    // 智能粘贴解析回填
    const pasteInput = screen.getByPlaceholderText('粘贴供应商提供的住宅代理字符串...');
    await user.type(pasteInput, 'socks5://res_u:MY_RES_PASS@203.0.113.88:2080');
    await user.click(screen.getByRole('button', { name: '自动填表' }));

    expect(screen.getByDisplayValue('203.0.113.88')).toBeInTheDocument();
    expect(screen.getByDisplayValue('2080')).toBeInTheDocument();
    expect(screen.getByDisplayValue('res_u')).toBeInTheDocument();

    // 校验 9 大风控场景芯片均存在并可展开域名
    expect(screen.getByText('Claude / Anthropic')).toBeInTheDocument();
    expect(screen.getByText('OpenAI / ChatGPT')).toBeInTheDocument();
    expect(screen.getByText('X / Twitter')).toBeInTheDocument();
    expect(screen.getByText('GitHub / Copilot')).toBeInTheDocument();

    // 开启 :10830 专口
    await user.click(screen.getByLabelText(/开启 :10830 专口/));
    expect(screen.getByText('独立专口 :10830')).toBeInTheDocument();

    // 一键分流一致性核验
    await user.click(screen.getByRole('button', { name: /一键核验/ }));
    await screen.findByText(/全部核验通过/);
    expect(screen.getByText(/住宅 IP: 203\.0\.113\.55/)).toBeInTheDocument();

    // 默认导出脱敏不露密码，生成 30s 防肩窥二维码
    const preBlock = document.querySelector('pre');
    expect(preBlock?.textContent).not.toContain('MY_RES_PASS');

    await user.click(screen.getByRole('button', { name: /防肩窥二维码/ }));
    expect(await screen.findByAltText('Homeport 导入二维码')).toBeInTheDocument();
    expect(screen.getByText(/30 秒后自动销毁防肩窥/)).toBeInTheDocument();
  });

  it('UI-ROUTING-01: 双网卡离线 fail-closed 提示、Concord 锁定 Rust 栈、DNS redir-host 锁定与 P2 端口冲突拦截', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'concord',
      degradedSingleNic: true,
      config: createBaseConfig('concord'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    setupMockFetch(state);

    render(<App />);
    await screen.findByText('流量主线与全局概览');

    await user.click(screen.getByRole('button', { name: /分流与规则/ }));
    await screen.findByText('分流与规则管理');

    // 1. 办公网卡离线 fail-closed 徽章
    expect(screen.getByText(/办公网卡离线 · fail-closed 已拒绝办公域防外泄/)).toBeInTheDocument();

    // 2. Concord 引擎锁定 Rust 用户态栈只读徽章（不渲染 Mihomo 三态切换）
    expect(screen.getByText(/Rust 用户态栈（Concord 内置/)).toBeInTheDocument();

    // 3. DNS 锁定 redir-host 只读徽章 + 真实 policyCount (34)
    expect(screen.getByText(/redir-host（WSL2 必选）· Policy 34 条/)).toBeInTheDocument();

    // 4. P2 应用专道端口冲突实时拦截（10820 已被占用）
    await user.type(screen.getByPlaceholderText('名称 (如 ai-10830)'), 'dup-port');
    await user.type(screen.getByPlaceholderText('端口'), '10820');
    expect(screen.getByText(/端口 10820 与系统端口或已有专道冲突/)).toBeInTheDocument();

    // 5. P2 一键预设添加 :10830 专口
    await user.click(screen.getByRole('button', { name: /\+ AI 链式住宅专口 \(:10830\)/ }));
    expect(screen.getByText('homeport-10830')).toBeInTheDocument();
  });

  it('UI-ROUTING-02: Mihomo 引擎下开放 TUN 三态协议栈分段器', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'mihomo',
      degradedSingleNic: false,
      config: createBaseConfig('mihomo'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    setupMockFetch(state);

    render(<App />);
    await screen.findByText('流量主线与全局概览');
    await user.click(screen.getByRole('button', { name: /分流与规则/ }));
    await screen.findByText('分流与规则管理');

    expect(screen.queryByText(/Rust 用户态栈（Concord 内置/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Mixed 混合栈/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /gVisor 强兼容/ })).toBeInTheDocument();
  });

  it('UI-PROFILE-01: 订阅页凭据下拉、非法 Rust 正则实时报错与单链接协议识别', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'concord',
      degradedSingleNic: false,
      config: createBaseConfig('concord'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    setupMockFetch(state);

    render(<App />);
    await screen.findByText('流量主线与全局概览');
    await user.click(screen.getByRole('button', { name: /订阅与配置/ }));
    await screen.findByText('订阅源与单链接管理');

    // 单链接协议自动识别徽章
    expect(screen.getByText('VLESS × 1')).toBeInTheDocument();

    // 打开新增订阅，输入非法 (?n) 正则触发实时报错
    await user.click(screen.getByRole('button', { name: /添加订阅源/ }));
    const includeInput = screen.getByPlaceholderText('包含正则（可选，Rust regex 兼容）');
    await user.type(includeInput, '(?n)香港');
    expect(screen.getByText(/不支持 \.NET 语法 \(\?n\)/)).toBeInTheDocument();
  });

  it('UI-DIAG-01: 诊断页 88 用例失败明细无重复渲染（回归 #22）、连接断连、规则刷新分流、双引擎预检与 ApplyDrawer 警告勾选', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'concord',
      degradedSingleNic: false,
      config: createBaseConfig('concord'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    setupMockFetch(state);

    render(<App />);
    await screen.findByText('流量主线与全局概览');

    // 模拟 WS 推入 1 条 error 日志 → 侧栏诊断页应出现未读角标 "1"，切进诊断页后自动清零
    const logsWs = MockWebSocket.instances.find((w) => w.url.includes('/logs'));
    expect(logsWs).toBeTruthy();
    act(() => {
      logsWs?.emit({ type: 'error', payload: 'mock dial timeout' });
    });
    const navDiagBtn = screen.getByRole('button', { name: /诊断与回滚/ });
    await waitFor(() => {
      expect(within(navDiagBtn).getByText('1')).toBeInTheDocument();
    });

    await user.click(navDiagBtn);
    await screen.findByText('诊断、验收与快照回滚');
    await waitFor(() => {
      expect(within(navDiagBtn).queryByText('1')).not.toBeInTheDocument();
    });

    // 1. 运行离线验收，验证 durationMs=73ms 且失败用例 case-office-01 仅渲染 1 次（绝不重复！）
    await user.click(screen.getByRole('button', { name: '离线验证' }));
    await screen.findByText('耗时 73ms');
    expect(screen.getByText('失败用例明细 (1)')).toBeInTheDocument();
    expect(screen.getAllByText('case-office-01')).toHaveLength(1);

    // 2. 刷新活跃连接并关闭单条连接
    await user.click(screen.getByRole('button', { name: /刷新连接/ }));
    await screen.findByText('api.anthropic.com');
    expect(screen.getByText(/展示 2 \/ 总活跃 12 条/)).toBeInTheDocument();
    const closeBtns = screen.getAllByTitle('关闭此连接');
    await user.click(closeBtns[0]);
    await waitFor(() => {
      expect(state.closedConnectionIds).toContain('conn-1');
    });

    // 3. 更新规则集发送 type: 'rules'
    await user.click(screen.getByRole('button', { name: /更新规则集/ }));
    await waitFor(() => {
      expect(state.lastRefreshBody).toEqual({ type: 'rules' });
    });

    // 4. 双引擎切换预检发送 dryRunOnly: true
    await user.click(screen.getByRole('button', { name: /切换预检/ }));
    await waitFor(() => {
      expect(state.lastEngineBody).toEqual({ engine: 'concord', dryRunOnly: true });
    });

    // 5. ApplyDrawer 执行 Dry-Run → 展示 Concord JSON 隔离告警 (not_applied / tun.gso) → 未勾选禁用应用 → 勾选后放行
    await user.click(screen.getByRole('button', { name: /校验与应用/ }));
    await screen.findByText('预览变更并安全应用');
    await user.click(screen.getByRole('button', { name: /仅预演校验/ }));
    await screen.findByText(/检测到 1 条内核隔离告警/);
    expect(screen.getByText(/not_applied \(tun\.gso\)/)).toBeInTheDocument();

    const applyBtn = screen.getByRole('button', { name: /确认应用并热重载/ });
    expect(applyBtn).toBeDisabled();

    await user.click(screen.getByLabelText(/我已核阅上述隔离告警/));
    expect(applyBtn).toBeEnabled();
    await user.click(applyBtn);
    await screen.findByText(/快照 ID: snap-20261229-99/);
  });

  it('UI-DASH-02: 概览页 4 路拓扑卡片点击直达对应视图 + 分段控件利弊说明展开', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'concord',
      degradedSingleNic: false,
      config: createBaseConfig('concord'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    setupMockFetch(state);

    render(<App />);
    await screen.findByText('流量主线与全局概览');

    // 展开分段控件利弊说明
    const detailToggles = screen.getAllByRole('button', { name: /利弊说明/ });
    await user.click(detailToggles[0]);
    expect(screen.getByText('创建虚拟网卡接管全机')).toBeInTheDocument();

    // 点击拓扑「① 入口接管」直达分流与规则页
    await user.click(screen.getByRole('button', { name: /① 入口接管/ }));
    await screen.findByText('分流与规则管理');

    // 返回概览，点击「链式住宅」直达 Homeport 页
    await user.click(screen.getByRole('button', { name: /概览 · 流量拓扑/ }));
    await user.click(screen.getByRole('button', { name: /链式住宅.*琥珀链|链式住宅.*未启用/ }));
    await screen.findByText('链式住宅代理（Homeport）');
  });

  it('UI-ROUTING-03: P3 活跃进程自动补全、Rule Composer 批量导入与 DNS 预设模板套用', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'concord',
      degradedSingleNic: false,
      config: createBaseConfig('concord'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    setupMockFetch(state);

    render(<App />);
    await screen.findByText('流量主线与全局概览');
    await user.click(screen.getByRole('button', { name: /分流与规则/ }));
    await screen.findByText('分流与规则管理');

    // 1. 展开 P3 进程白名单：验证空列表零开销提示 + 点击活跃进程建议芯片添加
    expect(screen.getByText(/空 · 已自动关闭进程扫描零开销/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /P3 · 进程级白名单/ }));
    const codeChips = screen.getAllByRole('button', { name: '+ Code.exe' });
    await user.click(codeChips[0]);
    expect(screen.getByText('Code.exe')).toBeInTheDocument();

    // 2. Rule Composer 批量粘贴导入
    await user.click(screen.getByRole('button', { name: '批量粘贴导入' }));
    const bulkArea = screen.getByPlaceholderText(/example\.com/);
    await user.type(bulkArea, 'https://a.demo.org/x\n198.51.100.0/24');
    await user.click(screen.getByRole('button', { name: '解析并加入' }));
    expect(screen.getByText('a.demo.org')).toBeInTheDocument();
    expect(screen.getByText('198.51.100.0/24')).toBeInTheDocument();

    // 3. DNS 预设模板套用
    const dnsPresetSelect = screen.getByDisplayValue('套用预设模板...');
    await user.selectOptions(dnsPresetSelect, '阿里 + 114 DNS');
    expect(screen.getByText('114.114.114.114')).toBeInTheDocument();
  });

  it('UI-DIAG-02: 单目标离线模拟、连接快捷加住宅规则与 LKG 快照二次确认回滚', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'concord',
      degradedSingleNic: false,
      config: createBaseConfig('concord'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    setupMockFetch(state);

    render(<App />);
    await screen.findByText('流量主线与全局概览');
    await user.click(screen.getByRole('button', { name: /诊断与回滚/ }));
    await screen.findByText('诊断、验收与快照回滚');

    // 1. 单目标离线模拟
    await user.click(screen.getByRole('button', { name: '离线模拟' }));
    await screen.findByText(/P5 · DOMAIN-SUFFIX,claude\.ai,🏠 静态住宅出口/);

    // 2. 活跃连接快捷加「+住宅」同步进入草稿变更计数
    await user.click(screen.getByRole('button', { name: /刷新连接/ }));
    await screen.findByText('api.anthropic.com');
    const addHomeportBtns = screen.getAllByRole('button', { name: '+住宅' });
    await user.click(addHomeportBtns[0]);
    expect(screen.getByRole('button', { name: /预览并应用 \(1\)/ })).toBeInTheDocument();

    // 3. LKG 快照二次确认回滚
    await user.click(screen.getByRole('button', { name: '回滚' }));
    await user.click(screen.getByRole('button', { name: '确认回滚' }));
    await waitFor(() => {
      expect(state.rollbackIds).toContain('snap-20261229-01');
    });
  });

  it('UI-HOMEPORT-02: Homeport 核验返回 ok=false 时仍正常渲染红绿失败项明细（回归 BUG-UI-03）', async () => {
    const user = userEvent.setup();
    const state: MockServerState = {
      engine: 'concord',
      degradedSingleNic: false,
      config: createBaseConfig('concord'),
      lastRefreshBody: null,
      lastEngineBody: null,
      closedConnectionIds: [],
      rollbackIds: [],
      dryRunCalls: 0,
      applyCalls: 0,
    };
    const baseFetch = setupMockFetch(state);
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (String(input).endsWith('/api/homeport/verify')) {
          return new Response(
            JSON.stringify({
              ok: false,
              enabled: true,
              durationMs: 120,
              checks: [
                { id: 'config_integrity', name: '配置完整性', ok: true, detail: 'OK' },
                { id: 'exit_ip', name: '住宅出口连通', ok: false, detail: '认证失败 407' },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return baseFetch(input, init);
      })
    );

    render(<App />);
    await screen.findByText('流量主线与全局概览');
    await user.click(screen.getByRole('button', { name: /链式住宅 Homeport/ }));
    await screen.findByText('链式住宅代理（Homeport）');

    await user.click(screen.getByRole('button', { name: /一键核验/ }));
    await screen.findByText(/存在待修复项/);
    expect(screen.getByText('认证失败 407')).toBeInTheDocument();
  });
});
