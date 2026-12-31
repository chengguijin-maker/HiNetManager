import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from '../App';
import {
  buildFallbackTopology,
  describeAmplificationRatio,
  formatMs,
  formatRatePercent,
  formatRatio,
} from '../lib/topology';
import { normalizeConfig } from '../lib/api';
import { DEFAULT_HOMEPORT } from '../types/hinet';
import type { TopologyResponse } from '../types/hinet';

vi.mock('qrcode', () => ({
  default: { toDataURL: vi.fn().mockResolvedValue('data:image/png;base64,MOCK_QR') },
}));

class MockWebSocket {
  url: string;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(url: string) {
    this.url = url;
    queueMicrotask(() => this.onopen?.());
  }
  close() {}
}

function makeTopology(mode: 'direct' | 'rule' | 'global' = 'rule', globalTarget: string | null = null): TopologyResponse {
  return {
    ok: true,
    updatedAt: '2026-12-31T10:00:00.000Z',
    summary: {
      routingMode: mode,
      globalProxyTarget: globalTarget,
      totalPaths: 4,
      activePathCount: mode === 'rule' ? 3 : 1,
      forkCount: 4,
      activeChainLabels:
        mode === 'global'
          ? ['本机入口', '全局指定代理', globalTarget || '香港-01', '互联网']
          : mode === 'direct'
            ? ['本机入口', '直连', 'NET', '互联网']
            : ['本机入口', '规则分流', '海外代理', '香港-01'],
    },
    nodes: [
      {
        id: 'entry-tun',
        label: 'TUN 虚拟网卡',
        subtitle: '127.0.0.1:17890',
        layer: 0,
        kind: 'entry',
        active: true,
        optional: false,
        status: 'ok',
      },
      {
        id: 'router-core',
        label: mode === 'global' ? '全局指定代理' : mode === 'direct' ? '直连模式' : '规则分流',
        subtitle: '内核 mode: rule（带防环回保护）',
        layer: 1,
        kind: 'router',
        active: true,
        optional: false,
        status: 'ok',
      },
      {
        id: 'policy-protected',
        label: '回环与私网保护',
        subtitle: '127.0.0.0/8 · LAN · VPS自身',
        layer: 2,
        kind: 'policy',
        active: true,
        optional: false,
        status: 'ok',
        meta: { isLoopbackProtected: true },
      },
      {
        id: 'policy-overseas',
        label: mode === 'global' ? '🎯 全局出口' : '海外代理策略',
        subtitle: mode === 'global' ? `收敛 → ${globalTarget}` : '境外与自定义域名',
        layer: 2,
        kind: 'policy',
        active: mode !== 'direct',
        optional: true,
        status: mode === 'direct' ? 'idle' : 'ok',
        probeTargetId: 'overseas-default',
      },
      {
        id: 'node-hk-01',
        label: '香港-01',
        subtitle: 'Shadowsocks · 443',
        layer: 3,
        kind: 'node',
        active: mode !== 'direct',
        optional: true,
        status: 'ok',
        probeTargetId: 'hk-01',
        meta: { isGlobalTarget: mode === 'global' && globalTarget === '香港-01' },
        metrics: {
          rttP50Ms: 42,
          httpTotalP50Ms: 186,
          httpTotalP90Ms: 265,
          successRate: 0.992,
          jitterMs: 6.4,
          amplificationRatio: 4.4,
          lastProbeAt: '2026-12-31T09:59:30.000Z',
        },
      },
      {
        id: 'target-web',
        label: '互联网目标',
        subtitle: '真实 HTTPS 访问落地',
        layer: 4,
        kind: 'target',
        active: true,
        optional: false,
        status: 'ok',
      },
    ],
    edges: [
      { id: 'e1', source: 'entry-tun', target: 'router-core', active: true, state: 'active', kind: 'primary' },
      { id: 'e2', source: 'router-core', target: 'policy-protected', label: '防环回', active: true, state: 'active', kind: 'protected' },
      {
        id: 'e3',
        source: 'router-core',
        target: 'policy-overseas',
        label: mode === 'global' ? '全部收敛' : '海外规则',
        active: mode !== 'direct',
        state: mode === 'direct' ? 'standby' : 'active',
        kind: 'primary',
      },
      {
        id: 'e4',
        source: 'policy-overseas',
        target: 'node-hk-01',
        active: mode !== 'direct',
        state: mode === 'direct' ? 'standby' : 'active',
        kind: 'primary',
      },
      {
        id: 'e5',
        source: 'node-hk-01',
        target: 'target-web',
        active: mode !== 'direct',
        state: mode === 'direct' ? 'standby' : 'active',
        kind: 'primary',
      },
    ],
  };
}

describe('topology.ts 纯函数与兜底图测试', () => {
  it('LIB-TOPO-01: 格式化与放大比解读准确', () => {
    expect(formatMs(186.4)).toBe('186 ms');
    expect(formatMs(0.6)).toBe('0.6 ms');
    expect(formatMs(null)).toBe('—');
    expect(formatRatePercent(0.992)).toBe('99.2%');
    expect(formatRatePercent(98.5)).toBe('98.5%');
    expect(formatRatio(4.26)).toBe('4.3×');
    expect(describeAmplificationRatio(4.1).tone).toBe('good');
    expect(describeAmplificationRatio(5.5).tone).toBe('warn');
    expect(describeAmplificationRatio(7.2).tone).toBe('bad');
    expect(describeAmplificationRatio(null).tone).toBe('muted');
  });

  it('LIB-TOPO-02: buildFallbackTopology 覆盖直连 / 规则 / 全局指定代理三态', () => {
    const baseCfg = normalizeConfig({
      routing_mode: 'global',
      global_proxy: '日本-02',
      homeport: { ...DEFAULT_HOMEPORT, enabled: true, server: '203.0.113.10', port: 1080 },
    });
    const topo = buildFallbackTopology(baseCfg, null, [], false);
    expect(topo.summary.routingMode).toBe('global');
    expect(topo.summary.globalProxyTarget).toBe('日本-02');
    expect(topo.nodes.some((n) => n.label === '日本-02')).toBe(true);
    expect(topo.edges.some((e) => e.kind === 'protected')).toBe(true);
  });
});

describe('拓扑图、历史详情抽屉、监控配置与全局指定代理交互', () => {
  beforeEach(() => {
    vi.stubGlobal('WebSocket', MockWebSocket as unknown as typeof WebSocket);
  });

  function setupApiMock() {
    const state = {
      routingMode: 'rule' as 'direct' | 'rule' | 'global',
      globalProxy: '',
      lastRoutingPost: null as unknown,
      lastMonitorPut: null as unknown,
      lastProbePost: null as unknown,
      lastStatsUrl: '',
    };

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method || 'GET').toUpperCase();
      const body = init?.body ? JSON.parse(String(init.body)) : {};

      const okJson = (data: unknown) =>
        new Response(JSON.stringify(data), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });

      if (url.endsWith('/api/schema')) {
        return okJson({ ok: true, schema: { takeoverModes: [], tunStacks: [], profileModes: [], ruleLayers: [], fieldHints: {} } });
      }
      if (url.endsWith('/api/overview')) {
        return okJson({
          ok: true,
          engine: 'mihomo',
          takeover_mode: 'tun',
          profile_mode: 'company_direct',
          routing_mode: state.routingMode,
          global_proxy: state.globalProxy,
          status: { running: true, pid: 12345, controller: '127.0.0.1:19090', mixedPort: 17890, officePort: 17820, webuiUrl: 'http://127.0.0.1:19090/ui/', wsBaseUrl: '' },
          kernel: {
            overseasNow: '香港-01',
            proxies: {
              '🚀 海外代理': { type: 'Selector', now: '香港-01', all: ['香港-01', '日本-02'] },
              '香港-01': { type: 'Shadowsocks', history: [{ delay: 42 }] },
              '日本-02': { type: 'VMess', history: [{ delay: 80 }] },
            },
          },
        });
      }
      if (url.endsWith('/api/config')) {
        return okJson({
          ok: true,
          config: {
            ...normalizeConfig({}),
            routing_mode: state.routingMode,
            global_proxy: state.globalProxy,
          },
        });
      }
      if (url.endsWith('/api/topology') || url.includes('/api/topology?')) {
        return okJson(makeTopology(state.routingMode, state.globalProxy || null));
      }
      if (url.endsWith('/api/routing-mode') && method === 'GET') {
        return okJson({
          ok: true,
          routing_mode: state.routingMode,
          global_proxy: state.globalProxy,
          availableTargets: [
            { name: '香港-01', kind: 'node', type: 'Shadowsocks' },
            { name: '日本-02', kind: 'node', type: 'VMess' },
            { name: '🚀 海外代理', kind: 'group', type: 'Selector' },
          ],
          protection: {
            loopbackProtected: true,
            lanProtected: true,
            controlPortProtected: true,
            proxyServersExcluded: true,
          },
        });
      }
      if (url.endsWith('/api/routing-mode') && method === 'POST') {
        state.lastRoutingPost = body;
        state.routingMode = body.routing_mode;
        state.globalProxy = body.global_proxy || '';
        return okJson({
          ok: true,
          routing_mode: state.routingMode,
          global_proxy: state.globalProxy,
          snapshotId: 'snap-global-01',
          availableTargets: [
            { name: '香港-01', kind: 'node', type: 'Shadowsocks' },
            { name: '日本-02', kind: 'node', type: 'VMess' },
          ],
        });
      }
      if (url.includes('/api/monitor/nodes')) {
        return okJson({
          ok: true,
          window: '24h',
          nodes: [
            {
              nodeName: '香港-01',
              sampleCount: 120,
              httpSampleCount: 100,
              tcpSampleCount: 20,
              vpsTcpRttP50Ms: 42,
              rttP50Ms: 42,
              localProxyAckP50Ms: 1,
              httpColdP50Ms: 198,
              httpWarmP50Ms: 92,
              httpTotalP50Ms: 186,
              httpTotalP90Ms: 265,
              httpSuccessRate: 0.983,
              tcpSuccessRate: 1,
              availabilityRate: 0.983,
              successRate: 0.983,
              latencyVariationMs: 6.4,
              jitterMs: 6.4,
              amplificationRatio: 4.4,
              consecutiveFailures: 0,
              downtimeSec24h: 0,
              maxOutageSec24h: 0,
              outageCount7d: 1,
              mttrSec: 30,
              slowRequestRate: 0.02,
              p90ToP50Ratio: 1.42,
              lastFailureAt: null,
              lastRecoveryAt: null,
              exitIp: '203.0.113.1',
              exitLoc: 'HK',
              exitColo: 'HKG',
              lastProbeAt: '2026-12-31T09:59:30Z',
              stale: false,
              status: 'ok',
            },
          ],
        });
      }
      if (url.includes('/api/routing/verify')) {
        return okJson({
          ok: true,
          updatedAt: '2026-12-31T09:59:30Z',
          checks: [
            {
              target: 'claude.ai',
              expectedOutbound: '🚀 海外代理',
              actualOutbound: '香港-01',
              matchedRule: 'DOMAIN-SUFFIX,claude.ai',
              proxyChain: ['🚀 海外代理', '香港-01'],
              status: 'pass',
              reason: '规则命中一致',
            },
          ],
        });
      }
      if (url.includes('/api/monitor/events')) {
        return okJson({
          ok: true,
          items: [
            {
              id: 1,
              ts: '2026-12-31T09:58:00Z',
              kind: 'mode_switch',
              severity: 'info',
              title: '切换为规则分流模式',
            },
          ],
        });
      }
      if (url.includes('/api/monitor/stats')) {
        state.lastStatsUrl = url;
        return okJson({
          ok: true,
          targetId: 'hk-01',
          window: url.includes('window=7d') ? '7d' : '24h',
          layer: 'http',
          percentileSource: 'exact_raw',
          bucketSizeSec: 300,
          stats: {
            sampleCount: 120,
            successCount: 118,
            failCount: 2,
            successRate: 0.983,
            failRate: 0.017,
            minMs: 38,
            maxMs: 410,
            avgMs: 192,
            p50Ms: 186,
            p55Ms: 195,
            p75Ms: 224,
            p90Ms: 265,
            p95Ms: 318,
            p99Ms: 392,
            iqrMs: 62,
            madMs: 24,
            jitterMs: 6.4,
            latencyVariationMs: 6.4,
            amplificationRatio: 4.4,
            apdex: 0.91,
            errorDistribution: { tls: 1, timeout: 1 },
          },
          stability: {
            availabilityRate: 0.983,
            timeoutRate: 0.008,
            consecutiveFailures: 0,
            lastFailureAt: '2026-12-31T07:00:00Z',
            lastRecoveryAt: '2026-12-31T07:01:00Z',
            downtimeSec24h: 60,
            maxOutageSec24h: 60,
            outageCount7d: 1,
            mttrSec: 60,
            p90ToP50Ratio: 1.42,
            slowRequestRate: 0.02,
            probeCoverage: 0.96,
            exitIpChangeCount: 1,
            connectionReuseRate: 0.45,
          },
          comparison: {
            tcpRttP50Ms: 42,
            httpTotalP50Ms: 186,
            httpTotalP90Ms: 265,
            coldTotalP50Ms: 198,
            warmTotalP50Ms: 92,
            reuseGainMs: 106,
          },
          phaseBreakdown: {
            dnsMs: { p50: 14, p90: 28, avg: 16 },
            tcpMs: { p50: 42, p90: 66, avg: 46 },
            tlsMs: { p50: 61, p90: 95, avg: 65 },
            ttfbMs: { p50: 69, p90: 110, avg: 72 },
            totalMs: { p50: 186, p90: 265, avg: 192 },
          },
          series: [
            { ts: '2026-12-31T08:00:00Z', minMs: 40, maxMs: 280, p50Ms: 170, p55Ms: 180, p90Ms: 240, p95Ms: 265, p99Ms: 278, jitterMs: 5.2, amplificationRatio: 4.0, failRate: 0 },
            { ts: '2026-12-31T09:00:00Z', minMs: 44, maxMs: 410, p50Ms: 202, p55Ms: 210, p90Ms: 290, p95Ms: 340, p99Ms: 392, jitterMs: 7.6, amplificationRatio: 4.8, failRate: 0.03 },
          ],
        });
      }
      if (url.includes('/api/monitor/samples')) {
        return okJson({
          ok: true,
          targetId: 'hk-01',
          total: 2,
          items: [
            {
              id: 1,
              ts: '2026-12-31T09:59:30Z',
              targetId: 'hk-01',
              layer: 'http',
              ok: true,
              httpCode: 200,
              bytes: 1240,
              reusedSocket: false,
              dnsMs: 12,
              tcpMs: 42,
              tlsMs: 58,
              ttfbMs: 68,
              totalMs: 180,
              amplificationRatio: 4.3,
              triggerSource: 'scheduled',
            },
            {
              id: 2,
              ts: '2026-12-31T09:59:00Z',
              targetId: 'hk-01',
              layer: 'tcp',
              ok: true,
              tcpMs: 41,
              totalMs: 41,
              triggerSource: 'manual',
            },
          ],
        });
      }
      if (url.endsWith('/api/monitor/config') && method === 'GET') {
        return okJson({
          ok: true,
          config: {
            enabled: true,
            lightIntervalSec: 30,
            httpIntervalSec: 120,
            retentionRawDays: 7,
            retention5mDays: 30,
            retention1hDays: 365,
            apdexThresholdMs: 300,
            targets: [{ id: 'hk-01', name: '香港-01', url: 'https://www.gstatic.com/generate_204', enabled: true, routeMode: 'proxy' }],
          },
        });
      }
      if (url.endsWith('/api/monitor/config') && method === 'PUT') {
        state.lastMonitorPut = body;
        return okJson({ ok: true, config: body });
      }
      if (url.endsWith('/api/monitor/status')) {
        return okJson({ ok: true, dbSizeBytes: 65536, rawCount: 120, lastProbeAt: '2026-12-31T09:59:30Z' });
      }
      if (url.endsWith('/api/monitor/probe') && method === 'POST') {
        state.lastProbePost = body;
        return okJson({ ok: true, durationMs: 215 });
      }
      if (url.endsWith('/api/snapshots')) return okJson({ ok: true, snapshots: [] });
      if (url.endsWith('/api/network/adapters')) return okJson({ ok: true, adapters: [], officeDns: [] });
      if (url.endsWith('/api/credentials/list')) return okJson({ ok: true, credentials: [] });
      if (url.includes('/api/connections/summary')) return okJson({ ok: true, connections: [], activeCount: 0, uploadTotal: 0, downloadTotal: 0 });
      if (url.includes('/api/doctor')) return okJson({ ok: true, doctor: { ok: true, issues: [] } });
      return okJson({ ok: true });
    });

    vi.stubGlobal('fetch', mockFetch);
    return state;
  }

  it('TOPO-01 & HIST-01: 渲染 5 层拓扑图并支持点击节点查看 P55/P90/分阶段耗时/趋势/明细', async () => {
    const user = userEvent.setup();
    const state = setupApiMock();

    render(<App />);
    await screen.findByText('流量去向');
    expect(screen.getAllByText(/186\s*ms/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/99\.2%/)).toBeInTheDocument();

    // 验证「全部 / 仅活跃」及「⋯」更多菜单（逻辑/物理视图、动态/静态、路径统计）
    await user.click(screen.getByRole('button', { name: '仅活跃' }));
    await user.click(screen.getByRole('button', { name: '全部' }));
    await user.click(screen.getByRole('button', { name: '更多拓扑选项' }));
    expect(screen.getByText(/路径/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /视图：逻辑策略/ }));
    await user.click(screen.getByRole('button', { name: '更多拓扑选项' }));
    await user.click(screen.getByRole('button', { name: /视图：物理链路/ }));
    await user.click(screen.getByRole('button', { name: '更多拓扑选项' }));
    await user.click(screen.getByRole('button', { name: /流向动画：开/ }));

    // 验证极简 3 个 Tab（节点排行 / 分流校验 / 事件记录）
    await screen.findByText('节点排行');
    await user.click(screen.getByRole('button', { name: '分流校验' }));
    await screen.findByText('claude.ai');
    await user.click(screen.getByRole('button', { name: '事件记录' }));
    await screen.findByText('切换为规则分流模式');

    // 点击拓扑画布中的「香港-01」节点打开精简历史详情抽屉
    const canvas = screen.getByLabelText('流量链路拓扑画布');
    await user.click(within(canvas).getByRole('button', { name: /香港-01/ }));
    const dialog = await screen.findByRole('dialog', { name: /香港-01 历史数据与稳定性详情/ });

    // 默认可见：4 大 KPI + percentileSource + 分阶段耗时 + TTFB 提示 + 明细
    expect(within(dialog).getByText('精确原始样本')).toBeInTheDocument();
    expect(within(dialog).getByText('近 5 分钟可用率')).toBeInTheDocument();
    expect(within(dialog).getByText(/TTFB 含前三阶段/)).toBeInTheDocument();
    expect(within(dialog).getAllByText('中位数 (P50)').length).toBeGreaterThanOrEqual(1);
    expect(within(dialog).getByText('265 ms')).toBeInTheDocument();
    expect(within(dialog).getByText('HTTPS 冷')).toBeInTheDocument();

    // 渐进式披露：默认折叠次要统计，点击展开后可见 P55 / min / max / P95 / P99 / 放大比 / 中断
    expect(within(dialog).queryByText('410 ms')).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: /更多统计指标/ }));
    expect(within(dialog).getByText('38 ms')).toBeInTheDocument();
    expect(within(dialog).getByText('195 ms')).toBeInTheDocument();
    expect(within(dialog).getByText('318 ms')).toBeInTheDocument();
    expect(within(dialog).getByText('392 ms')).toBeInTheDocument();
    expect(within(dialog).getByText('410 ms')).toBeInTheDocument();
    expect(within(dialog).getByText('4.4×')).toBeInTheDocument();
    expect(within(dialog).getByText('连续失败')).toBeInTheDocument();

    // 切换时间窗到 7d，验证默认仅统计真实 HTTPS 口径
    await user.click(within(dialog).getByRole('button', { name: '7d' }));
    await waitFor(() => {
      expect(state.lastStatsUrl).toContain('window=7d');
      expect(state.lastStatsUrl).toContain('layer=http');
    });

    // 切换趋势图指标到「放大比」
    await user.click(within(dialog).getByRole('button', { name: '放大比' }));
    expect(within(dialog).getByText('放大比 趋势')).toBeInTheDocument();

    // 抽屉内点击「实测」
    await user.click(within(dialog).getByRole('button', { name: '实测' }));
    await waitFor(() => {
      expect(state.lastProbePost).toMatchObject({ targetId: 'hk-01', layer: 'all', includeWarm: true });
    });
  });

  it('TOPO-02: 三态路由模式切换（全局指定代理 + 节点下拉）与策略详情渐进展开', async () => {
    const user = userEvent.setup();
    const state = setupApiMock();

    render(<App />);
    await screen.findByText('已保护');

    // 展开策略详情可见防泄露与例外清单
    await user.click(screen.getByRole('button', { name: '策略详情' }));
    expect(screen.getByText(/严格模式（防 UDP 泄露直连）/)).toBeInTheDocument();
    expect(screen.getByText(/独立例外清单/)).toBeInTheDocument();

    // 切换到全局指定代理并选择「日本-02」
    await user.click(screen.getByRole('radio', { name: '全局指定代理' }));
    const select = await screen.findByLabelText('指定出口');
    await user.selectOptions(select, '日本-02');
    await user.click(screen.getByRole('button', { name: '应用切换' }));

    await waitFor(() => {
      expect(state.lastRoutingPost).toEqual({
        routing_mode: 'global',
        global_proxy: '日本-02',
        global_strict: true,
      });
    });
    await screen.findByText(/全局指定代理 \(日本-02\)/);
  });

  it('TOPO-03: 全局模式配置与内核不一致时显示醒目红灯告警条，且无实时连接不播虚假光点', async () => {
    const user = userEvent.setup();
    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      const okJson = (data: unknown) =>
        new Response(JSON.stringify(data), { status: 200, headers: { 'Content-Type': 'application/json' } });

      if (url.includes('/api/topology')) {
        return okJson({
          ok: true,
          updatedAt: '2026-12-31T10:00:00Z',
          consistency: { ok: false, configured: 'JP-Tokyo-01', actual: 'HK-01', message: '内核切换未确认' },
          udpPolicy: 'reject_no_leak',
          udpSupported: false,
          summary: {
            routingMode: 'global',
            globalProxyTarget: 'JP-Tokyo-01',
            totalPaths: 2,
            activePathCount: 1,
            selectedPathCount: 1,
            liveTrafficPathCount: 0,
            activeConnections: 0,
            totalUploadBps: 0,
            totalDownloadBps: 0,
            forkCount: 1,
            activeChainLabels: ['入口', '全局出口'],
            consistency: { ok: false, configured: 'JP-Tokyo-01', actual: 'HK-01' },
          },
          nodes: [
            { id: 'entry', label: '本机入口', layer: 0, kind: 'entry', active: true, optional: false, status: 'ok', configSelected: true, trafficActive: false },
            { id: 'node-jp', label: 'JP-Tokyo-01', layer: 3, kind: 'node', active: true, optional: false, status: 'mismatch', configSelected: true, trafficActive: false, metricsSource: 'none' },
          ],
          edges: [
            { id: 'e-idle', source: 'entry', target: 'node-jp', active: true, state: 'selected_idle', kind: 'primary', configSelected: true, trafficActive: false },
          ],
        });
      }
      if (url.endsWith('/api/routing-mode')) {
        return okJson({
          ok: true,
          routing_mode: 'global',
          global_proxy: 'JP-Tokyo-01',
          global_strict: true,
          consistency: { ok: false, configured: 'JP-Tokyo-01', actual: 'HK-01', message: '内核切换未确认' },
          udpPolicy: 'reject_no_leak',
          udpSupported: false,
          availableTargets: [{ name: 'JP-Tokyo-01', kind: 'node' }],
          exceptions: [{ label: '本机回环', detail: '127.0.0.0/8' }],
          dnsPolicy: { mode: 'redir-host', bootstrapDns: ['223.5.5.5'] },
        });
      }
      if (url.endsWith('/api/overview')) {
        return okJson({
          ok: true,
          engine: 'mihomo',
          takeover_mode: 'tun',
          profile_mode: 'company_direct',
          routing_mode: 'global',
          global_proxy: 'JP-Tokyo-01',
          status: { running: true, pid: 1, controller: '127.0.0.1:19090', mixedPort: 17890, officePort: 17820, webuiUrl: '', wsBaseUrl: '' },
        });
      }
      if (url.endsWith('/api/config')) {
        return okJson({ ok: true, config: { ...normalizeConfig({}), routing_mode: 'global', global_proxy: 'JP-Tokyo-01', global_strict: true } });
      }
      if (url.endsWith('/api/schema')) {
        return okJson({ ok: true, schema: { takeoverModes: [], tunStacks: [], profileModes: [], ruleLayers: [], fieldHints: {} } });
      }
      if (url.endsWith('/api/snapshots')) return okJson({ ok: true, snapshots: [] });
      if (url.endsWith('/api/network/adapters')) return okJson({ ok: true, adapters: [], officeDns: [] });
      if (url.endsWith('/api/credentials/list')) return okJson({ ok: true, credentials: [] });
      if (url.includes('/api/monitor/nodes')) return okJson({ ok: true, window: '24h', nodes: [] });
      if (url.includes('/api/connections/summary')) return okJson({ ok: true, connections: [], activeCount: 0, uploadTotal: 0, downloadTotal: 0 });
      if (url.includes('/api/doctor')) return okJson({ ok: true, doctor: { ok: true, issues: [] } });
      return okJson({ ok: true });
    });
    vi.stubGlobal('fetch', mockFetch);

    render(<App />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('配置与内核出口不一致');
    expect(alert.textContent).toContain('JP-Tokyo-01');
    expect(alert.textContent).toContain('HK-01');
    expect(screen.getByRole('button', { name: '重新锁定' })).toBeInTheDocument();
    expect(document.querySelectorAll('animateMotion').length).toBe(0);
    // 展开策略详情确认 UDP 防泄露策略与例外清单完整可用
    await user.click(screen.getByRole('button', { name: '策略详情' }));
    expect(screen.getByText('已阻断 UDP 防直连泄露')).toBeInTheDocument();
    expect(screen.getAllByText(/本机回环/).length).toBeGreaterThanOrEqual(2);
  });

  it('HIST-02: 点击无 probeTargetId 的代理节点时只按 nodeName 查询，绝不将拓扑 id 当作 targetId 发送', async () => {
    const user = userEvent.setup();
    const requestedUrls: string[] = [];
    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      requestedUrls.push(url);
      const okJson = (data: unknown) =>
        new Response(JSON.stringify(data), { status: 200, headers: { 'Content-Type': 'application/json' } });

      if (url.includes('/api/topology')) {
        return okJson({
          ok: true,
          updatedAt: '2026-12-31T10:00:00Z',
          summary: {
            routingMode: 'rule',
            globalProxyTarget: null,
            totalPaths: 1,
            activePathCount: 1,
            forkCount: 0,
            activeChainLabels: ['入口', 'HK-VPS-03'],
          },
          nodes: [
            { id: 'entry', label: '本机入口', layer: 0, kind: 'entry', active: true, optional: false, status: 'ok' },
            {
              id: 'node-active-HK-VPS-03',
              label: 'HK-VPS-03',
              layer: 3,
              kind: 'node',
              active: true,
              optional: true,
              status: 'ok',
              metricsSource: 'node',
              metrics: { rttP50Ms: 32, httpTotalP50Ms: 82, httpTotalP90Ms: 120, httpSuccessRate: 0.969, successRate: 0.969, jitterMs: 4, amplificationRatio: 2.6, lastProbeAt: '2026-12-31T09:59:30Z' },
            },
          ],
          edges: [
            { id: 'e1', source: 'entry', target: 'node-active-HK-VPS-03', active: true, state: 'selected_idle', kind: 'primary' },
          ],
        });
      }
      if (url.includes('/api/monitor/stats')) {
        return okJson({
          ok: true,
          targetId: '',
          window: '24h',
          layer: 'http',
          stats: { sampleCount: 32, successCount: 31, failCount: 1, successRate: 0.969, failRate: 0.031, minMs: 50, maxMs: 140, avgMs: 84, p50Ms: 82, p55Ms: 85, p75Ms: 96, p90Ms: 120, p95Ms: 132, p99Ms: 138, iqrMs: 22, madMs: 10, jitterMs: 4, amplificationRatio: 2.6, apdex: 0.95 },
          series: [],
        });
      }
      if (url.includes('/api/monitor/samples')) {
        return okJson({ ok: true, targetId: '', total: 0, items: [] });
      }
      if (url.endsWith('/api/routing-mode')) return okJson({ ok: true, routing_mode: 'rule', global_proxy: '', availableTargets: [] });
      if (url.endsWith('/api/overview')) return okJson({ ok: true, engine: 'mihomo', takeover_mode: 'tun', profile_mode: 'company_direct', status: { running: true, pid: 1, controller: '127.0.0.1:19090', mixedPort: 17890, officePort: 17820, webuiUrl: '', wsBaseUrl: '' } });
      if (url.endsWith('/api/config')) return okJson({ ok: true, config: normalizeConfig({}) });
      if (url.endsWith('/api/schema')) return okJson({ ok: true, schema: { takeoverModes: [], tunStacks: [], profileModes: [], ruleLayers: [], fieldHints: {} } });
      if (url.endsWith('/api/snapshots')) return okJson({ ok: true, snapshots: [] });
      if (url.endsWith('/api/network/adapters')) return okJson({ ok: true, adapters: [], officeDns: [] });
      if (url.endsWith('/api/credentials/list')) return okJson({ ok: true, credentials: [] });
      if (url.includes('/api/monitor/nodes')) return okJson({ ok: true, window: '24h', nodes: [] });
      if (url.includes('/api/connections/summary')) return okJson({ ok: true, connections: [], activeCount: 0, uploadTotal: 0, downloadTotal: 0 });
      if (url.includes('/api/doctor')) return okJson({ ok: true, doctor: { ok: true, issues: [] } });
      return okJson({ ok: true });
    });
    vi.stubGlobal('fetch', mockFetch);

    render(<App />);
    const canvas = await screen.findByLabelText('流量链路拓扑画布');
    await user.click(within(canvas).getByRole('button', { name: /HK-VPS-03/ }));
    const dialog = await screen.findByRole('dialog', { name: /HK-VPS-03 历史数据与稳定性详情/ });

    expect(within(dialog).getByText('82 ms')).toBeInTheDocument();
    expect(within(dialog).getByText(/节点: HK-VPS-03/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/node-active-HK-VPS-03/)).not.toBeInTheDocument();

    const statsReq = requestedUrls.find((u) => u.includes('/api/monitor/stats'));
    const samplesReq = requestedUrls.find((u) => u.includes('/api/monitor/samples'));
    expect(statsReq).toContain('nodeName=HK-VPS-03');
    expect(statsReq).not.toContain('targetId=node-active-HK-VPS-03');
    expect(samplesReq).toContain('nodeName=HK-VPS-03');
    expect(samplesReq).not.toContain('targetId=node-active-HK-VPS-03');
  });

  it('MON-01: 打开监控配置弹窗修改双层频率并保存', async () => {
    const user = userEvent.setup();
    const state = setupApiMock();

    render(<App />);
    await screen.findByText('流量去向');
    await user.click(screen.getByRole('button', { name: '更多拓扑选项' }));
    await user.click(screen.getByRole('button', { name: '监控配置与频率' }));

    const dialog = await screen.findByRole('dialog', { name: '真实协议探测与监控配置' });
    expect(within(dialog).getByText(/为什么不能只看 ping \/ TCP RTT/)).toBeInTheDocument();

    await user.click(within(dialog).getByRole('button', { name: '60 秒' }));
    await user.click(within(dialog).getByRole('button', { name: '5 分钟' }));
    await user.click(within(dialog).getByRole('button', { name: '保存配置' }));

    await waitFor(() => {
      expect(state.lastMonitorPut).toMatchObject({ lightIntervalSec: 60, httpIntervalSec: 300 });
    });
  });
});
