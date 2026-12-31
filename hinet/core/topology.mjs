import {
  buildRoutingPolicyDescriptor,
  collectExcludedProxyServers,
  GLOBAL_PROXY_GROUP,
  HOMEPORT_JUMP_GROUP,
  HOMEPORT_PROXY_NAME,
} from './config.mjs';

const GROUP_TYPES = new Set(['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay']);
const SKIP_NODE_NAMES = new Set(['DIRECT', 'REJECT', 'COMPATIBLE', 'PASS', 'GLOBAL', GLOBAL_PROXY_GROUP, '🔁 本机回环']);

/**
 * 递归追踪多层策略组直到真实底层节点（防环、限深）
 */
export function resolveProxyChain(startName, kernelProxies = {}, maxDepth = 8) {
  const names = [];
  const visited = new Set();
  let cur = String(startName || '').trim();
  let truncated = false;
  while (cur && names.length < maxDepth) {
    if (visited.has(cur)) break;
    visited.add(cur);
    names.push(cur);
    const info = kernelProxies?.[cur];
    if (!info || !GROUP_TYPES.has(info.type) || !info.now) break;
    const next = String(info.now).trim();
    if (!next || next === cur) break;
    cur = next;
    if (names.length === maxDepth && kernelProxies?.[cur]?.now) truncated = true;
  }
  const leaf = names.length > 0 ? names[names.length - 1] : '';
  return { names, leaf, truncated };
}

function normalizeNodeMetrics(rawSummary) {
  if (!rawSummary || rawSummary.stale === true) {
    return { metrics: null, metricsSource: 'none', status: 'unknown' };
  }
  const httpCount = Number(rawSummary.httpSampleCount ?? 0);
  // 优先使用近 15 分钟窗口的当前指标，避免 24h 聚合把已发生的故障稀释成较高可用率
  const hasRecentHttp = Number(rawSummary.recentHttpSampleCount ?? 0) > 0;
  const avail = (hasRecentHttp ? rawSummary.recentHttpSuccessRate : null)
    ?? rawSummary.availabilityRate ?? rawSummary.httpSuccessRate ?? null;
  const vpsRtt = rawSummary.vpsTcpRttP50Ms ?? null;
  const httpP50 = (hasRecentHttp ? rawSummary.recentHttpTotalP50Ms : null)
    ?? rawSummary.httpTotalP50Ms ?? rawSummary.httpColdP50Ms ?? null;
  const httpP90 = (hasRecentHttp ? rawSummary.recentHttpTotalP90Ms : null)
    ?? rawSummary.httpTotalP90Ms ?? null;
  if (httpCount === 0 && vpsRtt === null && httpP50 === null) {
    return { metrics: null, metricsSource: 'none', status: 'unknown' };
  }
  const rawStatus = rawSummary.status === 'error' ? 'down' : rawSummary.status;
  const status = rawStatus && rawStatus !== 'ok'
    ? rawStatus
    : (avail === 0 ? 'down' : (avail !== null && avail < 0.99 ? 'degraded' : (avail !== null ? 'ok' : 'unknown')));
  return {
    metricsSource: 'node',
    status,
    metrics: {
      rttP50Ms: vpsRtt,
      vpsTcpRttP50Ms: vpsRtt,
      localProxyAckP50Ms: rawSummary.localProxyAckP50Ms ?? null,
      httpTotalP50Ms: httpP50,
      httpTotalP90Ms: httpP90,
      httpColdP50Ms: rawSummary.httpColdP50Ms ?? null,
      httpWarmP50Ms: rawSummary.httpWarmP50Ms ?? null,
      successRate: avail,
      availabilityRate: avail,
      httpSuccessRate: avail,
      tcpSuccessRate: rawSummary.tcpSuccessRate ?? null,
      recentWindowSec: hasRecentHttp ? Number(rawSummary.recentWindowSec || 300) : null,
      recentHttpSampleCount: Number(rawSummary.recentHttpSampleCount ?? 0),
      windowAvailabilityRate: rawSummary.availabilityRate ?? null,
      jitterMs: rawSummary.jitterMs ?? rawSummary.latencyVariationMs ?? null,
      amplificationRatio: rawSummary.amplificationRatio ?? null,
      consecutiveFailures: rawSummary.recentConsecutiveFailures ?? rawSummary.consecutiveFailures ?? 0,
      downtimeSec24h: rawSummary.downtimeSec24h ?? 0,
      exitIp: rawSummary.exitIp ?? null,
      exitLoc: rawSummary.exitLoc ?? null,
      exitColo: rawSummary.exitColo ?? null,
      lastProbeAt: rawSummary.lastProbeAt ?? null,
      stale: Boolean(rawSummary.stale),
    },
  };
}

function deriveTrafficForMatcher(connections, predicate) {
  let activeConnections = 0;
  let uploadBps = 0;
  let downloadBps = 0;
  for (const c of connections || []) {
    if (predicate(c)) {
      activeConnections += 1;
      uploadBps += Number(c.uploadBps || c.upRate || 0);
      downloadBps += Number(c.downloadBps || c.downRate || 0);
    }
  }
  return { activeConnections, uploadBps, downloadBps, trafficActive: activeConnections > 0 };
}

function computeState({ configSelected, trafficActive, protectedEdge = false, mismatch = false, down = false, unknown = false }) {
  if (mismatch) return 'mismatch';
  if (down) return 'error';
  if (trafficActive) return 'active_traffic';
  if (protectedEdge) return 'protected';
  if (unknown && configSelected) return 'unknown';
  if (configSelected) return 'selected_idle';
  return 'standby';
}

/**
 * 沿有向边 DFS 精确统计端到端路径数与真实分叉数（outDegree > 1）
 */
function countGraphStats(nodes, edges, filterEdge = () => true) {
  const adj = new Map();
  const inDeg = new Map();
  const outDeg = new Map();
  for (const n of nodes) {
    adj.set(n.id, []);
    inDeg.set(n.id, 0);
    outDeg.set(n.id, 0);
  }
  for (const e of edges) {
    if (!filterEdge(e)) continue;
    if (!adj.has(e.source) || !adj.has(e.target)) continue;
    adj.get(e.source).push(e.target);
    outDeg.set(e.source, (outDeg.get(e.source) || 0) + 1);
    inDeg.set(e.target, (inDeg.get(e.target) || 0) + 1);
  }
  const starts = nodes.filter((n) => (inDeg.get(n.id) || 0) === 0 && (outDeg.get(n.id) || 0) > 0).map((n) => n.id);
  const terminals = new Set(nodes.filter((n) => (outDeg.get(n.id) || 0) === 0 && (inDeg.get(n.id) || 0) > 0).map((n) => n.id));
  let pathCount = 0;
  const maxPaths = 5000;
  const dfs = (u, visited) => {
    if (pathCount >= maxPaths) return;
    if (terminals.has(u)) { pathCount += 1; return; }
    for (const v of adj.get(u) || []) {
      if (visited.has(v)) continue;
      visited.add(v);
      dfs(v, visited);
      visited.delete(v);
    }
  };
  for (const s of starts) {
    const visited = new Set([s]);
    dfs(s, visited);
  }
  const forkCount = [...outDeg.values()].filter((d) => d > 1).length;
  return { pathCount, forkCount };
}

function chainIncludes(c, needle) {
  if (!needle) return false;
  return Array.isArray(c?.chains) && c.chains.some((x) => x === needle || String(x).includes(needle));
}

function buildPhysicalView({ rulesCfg, facts, kernelProxies, kernelConnections, consistency, policyDesc, nodeMonitorSummary, kernelReachable, mixedPort, resolvedChain }) {
  const routingMode = rulesCfg?.routing_mode || 'rule';
  const isGlobal = routingMode === 'global';
  const isDirect = routingMode === 'direct';
  const leaf = resolvedChain?.leaf || null;
  const totalConn = deriveTrafficForMatcher(kernelConnections, () => true);
  const nodes = [];
  const edges = [];

  const mkNode = (id, label, subtitle, order, kind, selected, traffic, status = 'ok', extra = {}) => {
    const st = computeState({
      configSelected: selected,
      trafficActive: traffic.trafficActive,
      mismatch: status === 'mismatch',
      down: status === 'down',
      unknown: status === 'unknown',
    });
    nodes.push({
      id,
      label,
      subtitle,
      layer: Math.min(4, Math.floor((order / 7) * 5)),
      physicalOrder: order,
      kind,
      active: selected || traffic.trafficActive,
      configSelected: selected,
      trafficActive: traffic.trafficActive,
      activeConnections: traffic.activeConnections,
      uploadBps: traffic.uploadBps,
      downloadBps: traffic.downloadBps,
      optional: false,
      status,
      state: st,
      metricsSource: extra.metricsSource || 'none',
      metrics: extra.metrics ?? null,
      ...(extra.probeTargetId ? { probeTargetId: extra.probeTargetId } : {}),
      ...(extra.meta ? { meta: extra.meta } : {}),
    });
  };
  const mkEdge = (id, source, target, label, selected, traffic, kind = 'primary', extra = {}) => {
    const st = computeState({
      configSelected: selected,
      trafficActive: traffic.trafficActive,
      mismatch: Boolean(extra.mismatch),
      down: Boolean(extra.down),
      unknown: Boolean(extra.unknown),
    });
    edges.push({
      id,
      source,
      target,
      label,
      active: selected || traffic.trafficActive,
      configSelected: selected,
      trafficActive: traffic.trafficActive,
      activeConnections: traffic.activeConnections,
      uploadBps: traffic.uploadBps,
      downloadBps: traffic.downloadBps,
      state: st,
      kind,
      ...(traffic.trafficActive ? { trafficHint: { connections: traffic.activeConnections, upRate: traffic.uploadBps, downRate: traffic.downloadBps } } : {}),
    });
  };

  mkNode('phys-app', '本机应用', '浏览器 / 终端 / 客户端', 0, 'entry', true, totalConn, 'ok');
  mkNode('phys-ingress', rulesCfg?.takeover_mode === 'tun' ? 'TUN 虚拟网卡入口' : `本地代理入口 :${mixedPort}`, `模式: ${rulesCfg?.takeover_mode || 'tun'}`, 1, 'entry', true, totalConn, 'ok');
  mkNode('phys-decision', '核心分流决策', isGlobal ? `全局 → ${rulesCfg.global_proxy || GLOBAL_PROXY_GROUP}` : (isDirect ? '纯直连决策' : 'P1–P6 规则匹配'), 2, 'router', true, totalConn, consistency.ok ? 'ok' : (kernelReachable ? 'mismatch' : 'unknown'));
  mkNode('phys-nic', `本机物理网卡 (${facts?.publicIf || 'NET'})`, `办公网卡: ${facts?.officeIf || '办公'}${facts?.degradedSingleNic ? ' (离线)' : ''}`, 3, 'nic', true, totalConn, 'ok');
  mkNode('phys-isp', '网关 / 运营商', '公网接入跳点', 4, 'relay', true, totalConn, kernelReachable ? 'ok' : 'unknown');

  mkEdge('pe-0', 'phys-app', 'phys-ingress', '请求进入', true, totalConn, 'primary');
  mkEdge('pe-1', 'phys-ingress', 'phys-decision', '规则评估', true, totalConn, 'primary');
  mkEdge('pe-2', 'phys-decision', 'phys-nic', '物理发送', true, totalConn, 'primary');
  mkEdge('pe-3', 'phys-nic', 'phys-isp', '出站上行', true, totalConn, 'primary');

  let prevId = 'phys-isp';
  if (!isDirect && leaf && leaf !== '🌐 互联网直连') {
    const leafTraffic = deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, leaf));
    const leafNorm = normalizeNodeMetrics(nodeMonitorSummary?.[leaf]);
    const leafStatus = !consistency.ok && isGlobal ? 'mismatch' : (kernelReachable ? leafNorm.status : 'unknown');
    mkNode('phys-vps', leaf, (resolvedChain?.names || []).length > 1 ? `解析链: ${resolvedChain.names.join(' → ')}` : 'VPS / 代理中转节点', 5, 'node', true, leafTraffic, leafStatus, {
      metrics: leafNorm.metrics,
      metricsSource: leafNorm.metricsSource,
      meta: { type: kernelProxies?.[leaf]?.type || null, resolvedChain: resolvedChain?.names || [] },
    });
    mkEdge('pe-4', prevId, 'phys-vps', '加密隧道', true, leafTraffic, 'primary', { mismatch: !consistency.ok && isGlobal, unknown: !kernelReachable });
    prevId = 'phys-vps';
  }
  if (rulesCfg?.homeport?.enabled && routingMode === 'rule') {
    const hpTraffic = deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, HOMEPORT_PROXY_NAME));
    const hpNorm = normalizeNodeMetrics(nodeMonitorSummary?.[HOMEPORT_PROXY_NAME]);
    mkNode('phys-landing', HOMEPORT_PROXY_NAME, '静态住宅落地出口', 6, 'node', true, hpTraffic, hpNorm.status, { metrics: hpNorm.metrics, metricsSource: hpNorm.metricsSource });
    mkEdge('pe-hp', prevId, 'phys-landing', '链式跳转', true, hpTraffic, 'chain');
    prevId = 'phys-landing';
  }
  mkNode('phys-target', '互联网目标', isGlobal ? `出口: ${consistency.actual || rulesCfg.global_proxy || '未知'}` : (isDirect ? '本机公网直连' : '目标服务'), 7, 'target', true, totalConn, kernelReachable ? 'ok' : 'unknown');
  mkEdge('pe-end', prevId, 'phys-target', '抵达目标', true, totalConn, 'primary');

  return { nodes, edges };
}

export function buildTopology({
  rulesCfg,
  facts,
  kernelProxies = {},
  kernelConnections = [],
  nodeMonitorSummary = {},
  monitorSummary = {},
  excludedServers = null,
  kernelReachable = undefined,
  view = 'logical',
  mixedPort = 17890,
  officePort = 17820,
  updatedAt = new Date().toISOString(),
} = {}) {
  const effectiveKernelReachable = kernelReachable !== undefined ? Boolean(kernelReachable) : Object.keys(kernelProxies || {}).length > 0;
  const routingMode = rulesCfg?.routing_mode || 'rule';
  const globalProxyTarget = routingMode === 'global' ? (rulesCfg?.global_proxy || null) : null;
  const isDirect = routingMode === 'direct';
  const isRule = routingMode === 'rule';
  const isGlobal = routingMode === 'global';
  const officeDown = Boolean(facts?.degradedSingleNic);

  const effectiveExcluded = excludedServers || collectExcludedProxyServers(rulesCfg);
  const policyDesc = buildRoutingPolicyDescriptor(rulesCfg, facts, effectiveExcluded, kernelProxies);

  // 全局模式一致性核验（禁止配置 A、内核 B 还亮绿灯）
  const kernelGlobalNow = effectiveKernelReachable ? (kernelProxies?.[GLOBAL_PROXY_GROUP]?.now || null) : null;
  let consistency;
  if (isGlobal) {
    if (!effectiveKernelReachable) {
      consistency = { ok: false, configured: globalProxyTarget, actual: null, message: '内核控制接口不可达，无法核验实际选中出口' };
    } else if (!globalProxyTarget || kernelGlobalNow !== globalProxyTarget) {
      consistency = {
        ok: false,
        configured: globalProxyTarget,
        actual: kernelGlobalNow,
        message: `全局出口不一致：配置为 "${globalProxyTarget || '(空)'}"，但内核实际选中 "${kernelGlobalNow || '(未知)'}"`,
      };
    } else {
      consistency = { ok: true, configured: globalProxyTarget, actual: kernelGlobalNow, message: `全局出口已锁定并核验一致: ${kernelGlobalNow}` };
    }
  } else {
    consistency = { ok: true, configured: routingMode, actual: effectiveKernelReachable ? routingMode : null, message: effectiveKernelReachable ? `当前处于 ${routingMode === 'direct' ? '全局直连' : '规则分流'} 模式` : '内核控制接口不可达（离线推演）' };
  }

  // 解析多层策略组链（不截断）
  const overseasGroupObj = kernelProxies?.['🚀 海外代理'] || null;
  const overseasStart = overseasGroupObj?.now || (rulesCfg?.profile_mode === 'cn_anti_gfw' ? '⚡ 自动测速' : '🌐 互联网直连');
  const overseasChain = resolveProxyChain(overseasStart, kernelProxies, 8);
  const globalChain = isGlobal ? resolveProxyChain(kernelGlobalNow || globalProxyTarget || '', kernelProxies, 8) : { names: [], leaf: '', truncated: false };
  const activeChain = isGlobal ? globalChain : overseasChain;

  const totalTraffic = deriveTrafficForMatcher(kernelConnections, () => true);
  const physicalView = buildPhysicalView({
    rulesCfg, facts, kernelProxies, kernelConnections, consistency, policyDesc, nodeMonitorSummary, kernelReachable: effectiveKernelReachable, mixedPort, resolvedChain: activeChain,
  });
  const physicalChain = physicalView.nodes.map((n) => ({ id: n.id, label: n.label, physicalOrder: n.physicalOrder, state: n.state }));

  if (view === 'physical') {
    const pStatsAll = countGraphStats(physicalView.nodes, physicalView.edges);
    const pStatsSel = countGraphStats(physicalView.nodes, physicalView.edges, (e) => e.configSelected);
    const pStatsLive = countGraphStats(physicalView.nodes, physicalView.edges, (e) => e.trafficActive);
    return {
      ok: true,
      updatedAt,
      view: 'physical',
      kernelReachable: effectiveKernelReachable,
      consistency,
      udpPolicy: policyDesc.udpPolicy,
      udpSupported: policyDesc.udpSupported,
      udpReason: policyDesc.udpReason,
      exceptions: policyDesc.exceptions,
      dnsPolicy: policyDesc.dnsPolicy,
      physicalChain,
      summary: {
        routingMode,
        profileMode: rulesCfg?.profile_mode || 'company_direct',
        globalProxyTarget,
        globalStrict: rulesCfg?.global_strict !== false,
        udpPolicy: policyDesc.udpPolicy,
        udpSupported: policyDesc.udpSupported,
        totalPaths: pStatsAll.pathCount,
        selectedPathCount: pStatsSel.pathCount,
        liveTrafficPathCount: pStatsLive.pathCount,
        activePathCount: pStatsSel.pathCount,
        activeConnections: totalTraffic.activeConnections,
        totalUploadBps: totalTraffic.uploadBps,
        totalDownloadBps: totalTraffic.downloadBps,
        forkCount: pStatsAll.forkCount,
        activeChainLabels: physicalChain.map((x) => x.label),
        consistency,
      },
      nodes: physicalView.nodes,
      edges: physicalView.edges,
    };
  }

  // === Logical View ===
  const nodes = [];
  const edges = [];
  const addNode = (n) => { nodes.push(n); return n; };
  const addEdge = (e) => { edges.push(e); return e; };

  const mkMetricsObj = (nodeName) => {
    if (!nodeName) return { metrics: null, metricsSource: 'none', status: 'unknown' };
    return normalizeNodeMetrics(nodeMonitorSummary?.[nodeName]);
  };

  // Layer 0: 入口
  const takeoverLabel = rulesCfg?.takeover_mode === 'tun'
    ? '本机网络入口 (TUN 接管)'
    : (rulesCfg?.takeover_mode === 'system_proxy' ? '本机网络入口 (系统代理)' : '本机网络入口 (纯端口)');
  addNode({
    id: 'entry-main',
    label: takeoverLabel,
    subtitle: `混合代理 :${mixedPort}`,
    layer: 0,
    physicalOrder: 1,
    kind: 'entry',
    active: true,
    configSelected: true,
    trafficActive: totalTraffic.trafficActive,
    activeConnections: totalTraffic.activeConnections,
    uploadBps: totalTraffic.uploadBps,
    downloadBps: totalTraffic.downloadBps,
    optional: false,
    status: effectiveKernelReachable ? 'ok' : 'unknown',
    state: totalTraffic.trafficActive ? 'active_traffic' : (effectiveKernelReachable ? 'selected_idle' : 'unknown'),
    metricsSource: 'none',
    metrics: null,
    meta: { takeoverMode: rulesCfg?.takeover_mode || 'tun', mixedPort, officePort },
  });

  for (const lst of rulesCfg?.app_listeners || []) {
    if (!lst?.port) continue;
    const id = `entry-port-${lst.port}`;
    const destId = String(lst.target || '').includes('办公') ? 'policy-office' : 'group-overseas';
    const portTraffic = deriveTrafficForMatcher(kernelConnections, (c) => String(c.metadata?.inboundPort || '') === String(lst.port) || String(c.metadata?.inboundName || '') === lst.name);
    addNode({
      id,
      label: `专用入口 :${lst.port}`,
      subtitle: lst.remark || lst.name,
      layer: 0,
      physicalOrder: 1,
      kind: 'entry',
      active: true,
      configSelected: true,
      trafficActive: portTraffic.trafficActive,
      activeConnections: portTraffic.activeConnections,
      uploadBps: portTraffic.uploadBps,
      downloadBps: portTraffic.downloadBps,
      optional: true,
      status: effectiveKernelReachable ? 'ok' : 'unknown',
      state: portTraffic.trafficActive ? 'active_traffic' : 'protected',
      metricsSource: 'none',
      metrics: null,
      meta: { port: lst.port, target: lst.target, lockTarget: lst.lock_target !== false },
    });
    addEdge({
      id: `edge-${id}-${destId}`,
      source: id,
      target: destId,
      label: lst.lock_target !== false ? '专口锁定' : '专口转发',
      active: true,
      configSelected: true,
      trafficActive: portTraffic.trafficActive,
      activeConnections: portTraffic.activeConnections,
      uploadBps: portTraffic.uploadBps,
      downloadBps: portTraffic.downloadBps,
      state: portTraffic.trafficActive ? 'active_traffic' : 'protected',
      kind: 'protected',
    });
  }

  // Layer 1: 路由决策
  const routerLabel = isGlobal
    ? '全局指定代理'
    : (isDirect ? '全局直连模式' : (rulesCfg?.profile_mode === 'cn_anti_gfw' ? '规则分流 (绕过大陆)' : '规则分流 (公司直连)'));
  const routerSubtitle = isGlobal
    ? `除例外保护外 → ${globalProxyTarget || GLOBAL_PROXY_GROUP}`
    : (isDirect ? '公网流量直连，内网保持保护' : 'P1–P6 分层规则匹配');
  addNode({
    id: 'router-main',
    label: routerLabel,
    subtitle: routerSubtitle,
    layer: 1,
    physicalOrder: 2,
    kind: 'router',
    active: true,
    configSelected: true,
    trafficActive: totalTraffic.trafficActive,
    activeConnections: totalTraffic.activeConnections,
    uploadBps: totalTraffic.uploadBps,
    downloadBps: totalTraffic.downloadBps,
    optional: false,
    status: !consistency.ok ? (effectiveKernelReachable ? 'mismatch' : 'unknown') : (effectiveKernelReachable ? 'ok' : 'unknown'),
    state: !consistency.ok && effectiveKernelReachable ? 'mismatch' : (totalTraffic.trafficActive ? 'active_traffic' : (effectiveKernelReachable ? 'selected_idle' : 'unknown')),
    metricsSource: 'none',
    metrics: null,
    meta: {
      routingMode,
      profileMode: rulesCfg?.profile_mode || 'company_direct',
      globalProxyTarget,
      globalStrict: rulesCfg?.global_strict !== false,
      udpPolicy: policyDesc.udpPolicy,
      isLoopbackProtected: true,
      excludedProxyServerCount: effectiveExcluded.all.length,
    },
  });
  addEdge({
    id: 'edge-entry-router',
    source: 'entry-main',
    target: 'router-main',
    label: '流量进入',
    active: true,
    configSelected: true,
    trafficActive: totalTraffic.trafficActive,
    activeConnections: totalTraffic.activeConnections,
    uploadBps: totalTraffic.uploadBps,
    downloadBps: totalTraffic.downloadBps,
    state: totalTraffic.trafficActive ? 'active_traffic' : (effectiveKernelReachable ? 'selected_idle' : 'unknown'),
    kind: 'primary',
    ...(totalTraffic.trafficActive ? { trafficHint: { connections: totalTraffic.activeConnections, upRate: totalTraffic.uploadBps, downRate: totalTraffic.downloadBps } } : {}),
  });

  // Layer 2: 分叉策略与保护旁路
  const loopTraffic = deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, '本机回环'));
  addNode({
    id: 'policy-loopback',
    label: '本机回环保护',
    subtitle: 'localhost / 127.0.0.0/8 / ::1',
    layer: 2,
    physicalOrder: 2,
    kind: 'policy',
    active: true,
    configSelected: true,
    trafficActive: loopTraffic.trafficActive,
    activeConnections: loopTraffic.activeConnections,
    uploadBps: loopTraffic.uploadBps,
    downloadBps: loopTraffic.downloadBps,
    optional: false,
    status: 'ok',
    state: loopTraffic.trafficActive ? 'active_traffic' : 'protected',
    metricsSource: 'none',
    metrics: null,
    meta: { isLoopbackProtected: true },
  });
  addEdge({
    id: 'edge-router-loopback',
    source: 'router-main',
    target: 'policy-loopback',
    label: '防环回',
    active: true,
    configSelected: true,
    trafficActive: loopTraffic.trafficActive,
    activeConnections: loopTraffic.activeConnections,
    uploadBps: loopTraffic.uploadBps,
    downloadBps: loopTraffic.downloadBps,
    state: loopTraffic.trafficActive ? 'active_traffic' : 'protected',
    kind: 'protected',
  });

  const lanTraffic = deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, '本地局域网'));
  addNode({
    id: 'policy-lan',
    label: '局域网直连',
    subtitle: '192.168.0.0/16 · 100.64.0.0/10',
    layer: 2,
    physicalOrder: 2,
    kind: 'policy',
    active: true,
    configSelected: true,
    trafficActive: lanTraffic.trafficActive,
    activeConnections: lanTraffic.activeConnections,
    uploadBps: lanTraffic.uploadBps,
    downloadBps: lanTraffic.downloadBps,
    optional: false,
    status: 'ok',
    state: lanTraffic.trafficActive ? 'active_traffic' : 'protected',
    metricsSource: 'none',
    metrics: null,
    meta: { isLoopbackProtected: true },
  });
  addEdge({
    id: 'edge-router-lan',
    source: 'router-main',
    target: 'policy-lan',
    label: '私网保护',
    active: true,
    configSelected: true,
    trafficActive: lanTraffic.trafficActive,
    activeConnections: lanTraffic.activeConnections,
    uploadBps: lanTraffic.uploadBps,
    downloadBps: lanTraffic.downloadBps,
    state: lanTraffic.trafficActive ? 'active_traffic' : 'protected',
    kind: 'protected',
  });

  if (effectiveExcluded.all.length > 0 && isGlobal) {
    addNode({
      id: 'policy-vps-bypass',
      label: '代理节点自身直连',
      subtitle: `已排除 ${effectiveExcluded.all.length} 个 VPS 地址`,
      layer: 2,
      physicalOrder: 2,
      kind: 'policy',
      active: true,
      configSelected: true,
      trafficActive: false,
      activeConnections: 0,
      uploadBps: 0,
      downloadBps: 0,
      optional: false,
      status: 'ok',
      state: 'protected',
      metricsSource: 'none',
      metrics: null,
      meta: { excludedServers: effectiveExcluded.all, isLoopbackProtected: true },
    });
    addEdge({ id: 'edge-router-vps-bypass', source: 'router-main', target: 'policy-vps-bypass', label: '防死循环', active: true, configSelected: true, trafficActive: false, activeConnections: 0, uploadBps: 0, downloadBps: 0, state: 'protected', kind: 'protected' });
    addEdge({ id: 'edge-vps-bypass-public', source: 'policy-vps-bypass', target: 'nic-public', label: '直连 VPS', active: true, configSelected: true, trafficActive: false, activeConnections: 0, uploadBps: 0, downloadBps: 0, state: 'protected', kind: 'protected' });
  }

  const officeTraffic = deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, '办公'));
  addNode({
    id: 'policy-office',
    label: '办公内网与飞书',
    subtitle: 'hisense.com · feishu.cn · 10/8 · 172.16/12',
    layer: 2,
    physicalOrder: 2,
    kind: 'policy',
    active: !officeDown,
    configSelected: !officeDown,
    trafficActive: officeTraffic.trafficActive,
    activeConnections: officeTraffic.activeConnections,
    uploadBps: officeTraffic.uploadBps,
    downloadBps: officeTraffic.downloadBps,
    optional: false,
    status: officeDown ? 'down' : 'ok',
    state: officeDown ? 'error' : (officeTraffic.trafficActive ? 'active_traffic' : (isGlobal ? 'protected' : 'selected_idle')),
    metricsSource: 'none',
    metrics: null,
    meta: { officeIf: facts?.officeIf || '办公', degraded: officeDown },
  });
  addEdge({
    id: 'edge-router-office',
    source: 'router-main',
    target: 'policy-office',
    label: officeDown ? '办公离线拒绝' : (isGlobal ? '内网保护' : '企业分流'),
    active: true,
    configSelected: !officeDown,
    trafficActive: officeTraffic.trafficActive,
    activeConnections: officeTraffic.activeConnections,
    uploadBps: officeTraffic.uploadBps,
    downloadBps: officeTraffic.downloadBps,
    state: officeDown ? 'error' : (officeTraffic.trafficActive ? 'active_traffic' : (isGlobal ? 'protected' : 'selected_idle')),
    kind: isGlobal ? 'protected' : 'branch',
    ...(officeTraffic.trafficActive ? { trafficHint: { connections: officeTraffic.activeConnections, upRate: officeTraffic.uploadBps, downRate: officeTraffic.downloadBps } } : {}),
  });

  const directTraffic = deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, '互联网直连'));
  const directSel = isDirect || isRule;
  const directTargetMeta = normalizeNodeMetrics(nodeMonitorSummary?.['DIRECT'] || nodeMonitorSummary?.['🌐 互联网直连']);
  addNode({
    id: 'policy-cn-direct',
    label: '国内直连',
    subtitle: isDirect ? '全部公网直连' : (isGlobal ? '全局模式下备用' : 'cn-domain / cn-ip'),
    layer: 2,
    physicalOrder: 2,
    kind: 'policy',
    active: directSel || directTraffic.trafficActive,
    configSelected: directSel,
    trafficActive: directTraffic.trafficActive,
    activeConnections: directTraffic.activeConnections,
    uploadBps: directTraffic.uploadBps,
    downloadBps: directTraffic.downloadBps,
    optional: true,
    status: directSel ? directTargetMeta.status : 'unknown',
    state: computeState({ configSelected: directSel, trafficActive: directTraffic.trafficActive, unknown: directTargetMeta.status === 'unknown' }),
    metricsSource: directTargetMeta.metricsSource,
    metrics: directTargetMeta.metrics,
  });
  addEdge({
    id: 'edge-router-cn-direct',
    source: 'router-main',
    target: 'policy-cn-direct',
    label: isDirect ? '全部公网' : (isRule ? '国内规则' : '备用'),
    active: directSel || directTraffic.trafficActive,
    configSelected: directSel,
    trafficActive: directTraffic.trafficActive,
    activeConnections: directTraffic.activeConnections,
    uploadBps: directTraffic.uploadBps,
    downloadBps: directTraffic.downloadBps,
    state: computeState({ configSelected: directSel, trafficActive: directTraffic.trafficActive }),
    kind: isDirect ? 'primary' : 'branch',
    ...(directTraffic.trafficActive ? { trafficHint: { connections: directTraffic.activeConnections, upRate: directTraffic.uploadBps, downRate: directTraffic.downloadBps } } : {}),
  });

  const overseasTraffic = deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, '海外代理'));
  const overseasLeafMetrics = mkMetricsObj(overseasChain.leaf);
  addNode({
    id: 'policy-overseas',
    label: rulesCfg?.profile_mode === 'cn_anti_gfw' ? '海外规则分流' : '海外代理兜底',
    subtitle: isRule ? 'gfw / MATCH → 🚀 海外代理' : '当前模式未启用分流',
    layer: 2,
    physicalOrder: 2,
    kind: 'policy',
    active: isRule || overseasTraffic.trafficActive,
    configSelected: isRule,
    trafficActive: overseasTraffic.trafficActive,
    activeConnections: overseasTraffic.activeConnections,
    uploadBps: overseasTraffic.uploadBps,
    downloadBps: overseasTraffic.downloadBps,
    optional: true,
    status: isRule ? (effectiveKernelReachable ? overseasLeafMetrics.status : 'unknown') : 'unknown',
    state: computeState({ configSelected: isRule, trafficActive: overseasTraffic.trafficActive, unknown: !effectiveKernelReachable }),
    metricsSource: overseasLeafMetrics.metricsSource,
    metrics: overseasLeafMetrics.metrics,
  });
  addEdge({
    id: 'edge-router-overseas',
    source: 'router-main',
    target: 'policy-overseas',
    label: isRule ? '海外/兜底' : '备用',
    active: isRule || overseasTraffic.trafficActive,
    configSelected: isRule,
    trafficActive: overseasTraffic.trafficActive,
    activeConnections: overseasTraffic.activeConnections,
    uploadBps: overseasTraffic.uploadBps,
    downloadBps: overseasTraffic.downloadBps,
    state: computeState({ configSelected: isRule, trafficActive: overseasTraffic.trafficActive, unknown: isRule && !effectiveKernelReachable }),
    kind: 'branch',
    ...(overseasTraffic.trafficActive ? { trafficHint: { connections: overseasTraffic.activeConnections, upRate: overseasTraffic.uploadBps, downRate: overseasTraffic.downloadBps } } : {}),
  });

  const globalTraffic = isGlobal ? deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, GLOBAL_PROXY_GROUP) || (globalProxyTarget && chainIncludes(c, globalProxyTarget))) : { activeConnections: 0, uploadBps: 0, downloadBps: 0, trafficActive: false };
  if (isGlobal) {
    const globalLeafMetrics = mkMetricsObj(globalChain.leaf || globalProxyTarget);
    addNode({
      id: 'policy-global',
      label: '全局出口收敛',
      subtitle: `MATCH → ${GLOBAL_PROXY_GROUP}`,
      layer: 2,
      physicalOrder: 2,
      kind: 'policy',
      active: true,
      configSelected: true,
      trafficActive: globalTraffic.trafficActive,
      activeConnections: globalTraffic.activeConnections,
      uploadBps: globalTraffic.uploadBps,
      downloadBps: globalTraffic.downloadBps,
      optional: false,
      status: !consistency.ok ? (effectiveKernelReachable ? 'mismatch' : 'unknown') : globalLeafMetrics.status,
      state: computeState({
        configSelected: true,
        trafficActive: globalTraffic.trafficActive,
        mismatch: !consistency.ok && effectiveKernelReachable,
        unknown: !effectiveKernelReachable,
      }),
      metricsSource: globalLeafMetrics.metricsSource,
      metrics: globalLeafMetrics.metrics,
      meta: { isGlobalTarget: true, udpPolicy: policyDesc.udpPolicy },
    });
    addEdge({
      id: 'edge-router-global',
      source: 'router-main',
      target: 'policy-global',
      label: '全部公网流量',
      active: true,
      configSelected: true,
      trafficActive: globalTraffic.trafficActive,
      activeConnections: globalTraffic.activeConnections,
      uploadBps: globalTraffic.uploadBps,
      downloadBps: globalTraffic.downloadBps,
      state: computeState({ configSelected: true, trafficActive: globalTraffic.trafficActive, mismatch: !consistency.ok && effectiveKernelReachable, unknown: !effectiveKernelReachable }),
      kind: 'primary',
      ...(globalTraffic.trafficActive ? { trafficHint: { connections: globalTraffic.activeConnections, upRate: globalTraffic.uploadBps, downRate: globalTraffic.downloadBps } } : {}),
    });
  }

  // Homeport 链式住宅
  if (rulesCfg?.homeport?.enabled) {
    const hpActive = isRule;
    const hpTraffic = deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, HOMEPORT_PROXY_NAME));
    const hpNorm = mkMetricsObj(HOMEPORT_PROXY_NAME);
    addNode({
      id: 'policy-homeport',
      label: '静态住宅分流',
      subtitle: `${(rulesCfg.homeport.groups || []).length} 个分组`,
      layer: 2,
      physicalOrder: 2,
      kind: 'policy',
      active: hpActive || hpTraffic.trafficActive,
      configSelected: hpActive,
      trafficActive: hpTraffic.trafficActive,
      activeConnections: hpTraffic.activeConnections,
      uploadBps: hpTraffic.uploadBps,
      downloadBps: hpTraffic.downloadBps,
      optional: true,
      status: hpActive ? hpNorm.status : 'unknown',
      state: computeState({ configSelected: hpActive, trafficActive: hpTraffic.trafficActive, unknown: hpActive && hpNorm.status === 'unknown' }),
      metricsSource: hpNorm.metricsSource,
      metrics: hpNorm.metrics,
    });
    addEdge({ id: 'edge-router-homeport', source: 'router-main', target: 'policy-homeport', label: hpActive ? '风控域名' : '备用', active: hpActive || hpTraffic.trafficActive, configSelected: hpActive, trafficActive: hpTraffic.trafficActive, activeConnections: hpTraffic.activeConnections, uploadBps: hpTraffic.uploadBps, downloadBps: hpTraffic.downloadBps, state: computeState({ configSelected: hpActive, trafficActive: hpTraffic.trafficActive }), kind: 'branch' });
    addNode({ id: 'relay-homeport', label: rulesCfg.homeport.dialer_proxy || HOMEPORT_JUMP_GROUP, subtitle: '前置跳板组', layer: 3, physicalOrder: 5, kind: 'relay', active: hpActive, configSelected: hpActive, trafficActive: hpTraffic.trafficActive, activeConnections: hpTraffic.activeConnections, uploadBps: hpTraffic.uploadBps, downloadBps: hpTraffic.downloadBps, optional: true, status: effectiveKernelReachable ? 'ok' : 'unknown', state: computeState({ configSelected: hpActive, trafficActive: hpTraffic.trafficActive, unknown: hpActive && !effectiveKernelReachable }), metricsSource: 'none', metrics: null });
    addNode({ id: 'node-homeport', label: HOMEPORT_PROXY_NAME, subtitle: `${rulesCfg.homeport.protocol || 'socks5'}://${rulesCfg.homeport.server || 'cred'}:${rulesCfg.homeport.port || '-'}`, layer: 3, physicalOrder: 6, kind: 'node', active: hpActive, configSelected: hpActive, trafficActive: hpTraffic.trafficActive, activeConnections: hpTraffic.activeConnections, uploadBps: hpTraffic.uploadBps, downloadBps: hpTraffic.downloadBps, optional: true, status: hpNorm.status, state: computeState({ configSelected: hpActive, trafficActive: hpTraffic.trafficActive, unknown: hpNorm.status === 'unknown' }), metricsSource: hpNorm.metricsSource, metrics: hpNorm.metrics, meta: { protocol: rulesCfg.homeport.protocol, server: rulesCfg.homeport.server, port: rulesCfg.homeport.port } });
    addEdge({ id: 'edge-hp-relay', source: 'policy-homeport', target: 'relay-homeport', label: '前置中转', active: hpActive, configSelected: hpActive, trafficActive: hpTraffic.trafficActive, activeConnections: hpTraffic.activeConnections, uploadBps: hpTraffic.uploadBps, downloadBps: hpTraffic.downloadBps, state: computeState({ configSelected: hpActive, trafficActive: hpTraffic.trafficActive }), kind: 'chain' });
    addEdge({ id: 'edge-relay-hp', source: 'relay-homeport', target: 'node-homeport', label: '链式跳转', active: hpActive, configSelected: hpActive, trafficActive: hpTraffic.trafficActive, activeConnections: hpTraffic.activeConnections, uploadBps: hpTraffic.uploadBps, downloadBps: hpTraffic.downloadBps, state: computeState({ configSelected: hpActive, trafficActive: hpTraffic.trafficActive }), kind: 'chain' });
    addEdge({ id: 'edge-hp-public', source: 'node-homeport', target: 'nic-public', active: hpActive, configSelected: hpActive, trafficActive: hpTraffic.trafficActive, activeConnections: hpTraffic.activeConnections, uploadBps: hpTraffic.uploadBps, downloadBps: hpTraffic.downloadBps, state: computeState({ configSelected: hpActive, trafficActive: hpTraffic.trafficActive }), kind: 'chain' });
  }

  // 独立链式专口
  for (const ch of rulesCfg?.chained_listeners || []) {
    if (!ch?.enabled) continue;
    const eId = `entry-chain-${ch.id}`;
    const rId = `relay-chain-${ch.id}`;
    const nId = `node-chain-${ch.id}`;
    const chTraffic = deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, ch.proxy_name));
    const chNorm = mkMetricsObj(ch.proxy_name);
    addNode({ id: eId, label: `链式专口 :${ch.port}`, subtitle: ch.name, layer: 0, physicalOrder: 1, kind: 'entry', active: true, configSelected: true, trafficActive: chTraffic.trafficActive, activeConnections: chTraffic.activeConnections, uploadBps: chTraffic.uploadBps, downloadBps: chTraffic.downloadBps, optional: true, status: effectiveKernelReachable ? 'ok' : 'unknown', state: chTraffic.trafficActive ? 'active_traffic' : 'protected', metricsSource: 'none', metrics: null, meta: { port: ch.port, listenHost: ch.listen_host || '127.0.0.1' } });
    addNode({ id: rId, label: ch.transit_select_group, subtitle: '中转选择组', layer: 3, physicalOrder: 5, kind: 'relay', active: true, configSelected: true, trafficActive: chTraffic.trafficActive, activeConnections: chTraffic.activeConnections, uploadBps: chTraffic.uploadBps, downloadBps: chTraffic.downloadBps, optional: true, status: effectiveKernelReachable ? 'ok' : 'unknown', state: computeState({ configSelected: true, trafficActive: chTraffic.trafficActive, unknown: !effectiveKernelReachable }), metricsSource: 'none', metrics: null });
    addNode({ id: nId, label: ch.proxy_name, subtitle: `${ch.landing?.type || 'ss'}://${ch.landing?.server || '-'}:${ch.landing?.port || '-'}`, layer: 3, physicalOrder: 6, kind: 'node', active: true, configSelected: true, trafficActive: chTraffic.trafficActive, activeConnections: chTraffic.activeConnections, uploadBps: chTraffic.uploadBps, downloadBps: chTraffic.downloadBps, optional: true, status: chNorm.status, state: computeState({ configSelected: true, trafficActive: chTraffic.trafficActive, unknown: chNorm.status === 'unknown' }), metricsSource: chNorm.metricsSource, metrics: chNorm.metrics, meta: { protocol: ch.landing?.type, server: ch.landing?.server, port: ch.landing?.port } });
    addEdge({ id: `edge-${eId}-${rId}`, source: eId, target: rId, label: '独立专口', active: true, configSelected: true, trafficActive: chTraffic.trafficActive, activeConnections: chTraffic.activeConnections, uploadBps: chTraffic.uploadBps, downloadBps: chTraffic.downloadBps, state: computeState({ configSelected: true, trafficActive: chTraffic.trafficActive }), kind: 'chain' });
    addEdge({ id: `edge-${rId}-${nId}`, source: rId, target: nId, label: '链式出口', active: true, configSelected: true, trafficActive: chTraffic.trafficActive, activeConnections: chTraffic.activeConnections, uploadBps: chTraffic.uploadBps, downloadBps: chTraffic.downloadBps, state: computeState({ configSelected: true, trafficActive: chTraffic.trafficActive }), kind: 'chain' });
    addEdge({ id: `edge-${nId}-public`, source: nId, target: 'nic-public', active: true, configSelected: true, trafficActive: chTraffic.trafficActive, activeConnections: chTraffic.activeConnections, uploadBps: chTraffic.uploadBps, downloadBps: chTraffic.downloadBps, state: computeState({ configSelected: true, trafficActive: chTraffic.trafficActive }), kind: 'chain' });
  }

  // === Layer 3: 策略组、递归链路与完整候选节点（取消 .slice(0, 3) 截断） ===
  addNode({
    id: 'group-overseas',
    label: '🚀 海外代理',
    subtitle: overseasChain.names.length > 1 ? `当前链路: ${overseasChain.names.join(' → ')}` : `当前指向: ${overseasStart}`,
    layer: 3,
    physicalOrder: 5,
    kind: 'group',
    active: isRule || overseasTraffic.trafficActive,
    configSelected: isRule,
    trafficActive: overseasTraffic.trafficActive,
    activeConnections: overseasTraffic.activeConnections,
    uploadBps: overseasTraffic.uploadBps,
    downloadBps: overseasTraffic.downloadBps,
    optional: true,
    status: isRule ? (effectiveKernelReachable ? overseasLeafMetrics.status : 'unknown') : 'unknown',
    state: computeState({ configSelected: isRule, trafficActive: overseasTraffic.trafficActive, unknown: !effectiveKernelReachable }),
    metricsSource: overseasLeafMetrics.metricsSource,
    metrics: overseasLeafMetrics.metrics,
    meta: { now: overseasStart, resolvedChain: overseasChain.names, resolvedLeaf: overseasChain.leaf, candidateCount: Array.isArray(overseasGroupObj?.all) ? overseasGroupObj.all.length : 0 },
  });
  addEdge({
    id: 'edge-overseas-group',
    source: 'policy-overseas',
    target: 'group-overseas',
    label: isRule ? '选择组' : '备用',
    active: isRule || overseasTraffic.trafficActive,
    configSelected: isRule,
    trafficActive: overseasTraffic.trafficActive,
    activeConnections: overseasTraffic.activeConnections,
    uploadBps: overseasTraffic.uploadBps,
    downloadBps: overseasTraffic.downloadBps,
    state: computeState({ configSelected: isRule, trafficActive: overseasTraffic.trafficActive, unknown: isRule && !effectiveKernelReachable }),
    kind: 'branch',
  });

  if (isGlobal) {
    const effectiveGlobal = kernelGlobalNow || globalProxyTarget || '待选择';
    const globalLeafMetrics = mkMetricsObj(globalChain.leaf || effectiveGlobal);
    addNode({
      id: 'group-global',
      label: GLOBAL_PROXY_GROUP,
      subtitle: consistency.ok
        ? `锁定出口: ${effectiveGlobal}`
        : `不一致: 配置=${globalProxyTarget || '-'} / 实际=${kernelGlobalNow || '离线'}`,
      layer: 3,
      physicalOrder: 5,
      kind: 'group',
      active: true,
      configSelected: true,
      trafficActive: globalTraffic.trafficActive,
      activeConnections: globalTraffic.activeConnections,
      uploadBps: globalTraffic.uploadBps,
      downloadBps: globalTraffic.downloadBps,
      optional: false,
      status: !consistency.ok ? (effectiveKernelReachable ? 'mismatch' : 'unknown') : globalLeafMetrics.status,
      state: computeState({ configSelected: true, trafficActive: globalTraffic.trafficActive, mismatch: !consistency.ok && effectiveKernelReachable, unknown: !effectiveKernelReachable }),
      metricsSource: globalLeafMetrics.metricsSource,
      metrics: globalLeafMetrics.metrics,
      meta: { isGlobalTarget: true, now: effectiveGlobal, resolvedChain: globalChain.names, resolvedLeaf: globalChain.leaf, consistency },
    });
    addEdge({
      id: 'edge-policy-global-group',
      source: 'policy-global',
      target: 'group-global',
      label: '收敛',
      active: true,
      configSelected: true,
      trafficActive: globalTraffic.trafficActive,
      activeConnections: globalTraffic.activeConnections,
      uploadBps: globalTraffic.uploadBps,
      downloadBps: globalTraffic.downloadBps,
      state: computeState({ configSelected: true, trafficActive: globalTraffic.trafficActive, mismatch: !consistency.ok && effectiveKernelReachable, unknown: !effectiveKernelReachable }),
      kind: 'primary',
    });

    // 递归渲染多层链：例如 🎯 全局出口 → 🚀 海外代理 → ⚡ 自动测速 → 真实 VPS 节点
    const chainNames = globalChain.names.length > 0 ? globalChain.names : [effectiveGlobal];
    let prevSourceId = 'group-global';
    for (let i = 0; i < chainNames.length; i += 1) {
      const cName = chainNames[i];
      if (!cName || cName === GLOBAL_PROXY_GROUP) continue;
      const isLeaf = i === chainNames.length - 1;
      const pMeta = kernelProxies?.[cName] || {};
      const nodeId = cName === '🚀 海外代理' ? 'group-overseas' : `node-global-${encodeURIComponent(cName)}`;
      const cTraffic = deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, cName));
      const cNorm = isLeaf ? mkMetricsObj(cName) : { metrics: null, metricsSource: 'none', status: effectiveKernelReachable ? 'ok' : 'unknown' };
      if (!nodes.some((n) => n.id === nodeId)) {
        addNode({
          id: nodeId,
          label: cName,
          subtitle: isLeaf ? (pMeta.type ? `真实出口 (${pMeta.type})` : '全局指定出口节点') : `策略组 (${pMeta.type || 'Group'})`,
          layer: 3,
          physicalOrder: isLeaf ? 5 : 4,
          kind: GROUP_TYPES.has(pMeta.type) ? 'group' : 'node',
          active: true,
          configSelected: true,
          trafficActive: cTraffic.trafficActive,
          activeConnections: cTraffic.activeConnections,
          uploadBps: cTraffic.uploadBps,
          downloadBps: cTraffic.downloadBps,
          optional: false,
          status: !consistency.ok && isLeaf && effectiveKernelReachable ? 'mismatch' : cNorm.status,
          state: computeState({ configSelected: true, trafficActive: cTraffic.trafficActive, mismatch: !consistency.ok && isLeaf && effectiveKernelReachable, unknown: !effectiveKernelReachable || (isLeaf && cNorm.status === 'unknown') }),
          metricsSource: cNorm.metricsSource,
          metrics: cNorm.metrics,
          meta: { isGlobalTarget: isLeaf, isLeaf, type: pMeta.type || null, udp: typeof pMeta.udp === 'boolean' ? pMeta.udp : null },
        });
      }
      if (!edges.some((e) => e.source === prevSourceId && e.target === nodeId)) {
        addEdge({
          id: `edge-${prevSourceId}-${nodeId}`,
          source: prevSourceId,
          target: nodeId,
          label: isLeaf ? '锁定流量' : '下钻选择',
          active: true,
          configSelected: true,
          trafficActive: cTraffic.trafficActive,
          activeConnections: cTraffic.activeConnections,
          uploadBps: cTraffic.uploadBps,
          downloadBps: cTraffic.downloadBps,
          state: computeState({ configSelected: true, trafficActive: cTraffic.trafficActive, mismatch: !consistency.ok && effectiveKernelReachable, unknown: !effectiveKernelReachable }),
          kind: 'primary',
        });
      }
      prevSourceId = nodeId;
    }
    if (prevSourceId !== 'group-global') {
      addEdge({
        id: `edge-${prevSourceId}-public`,
        source: prevSourceId,
        target: 'nic-public',
        label: '加密出站',
        active: true,
        configSelected: true,
        trafficActive: globalTraffic.trafficActive,
        activeConnections: globalTraffic.activeConnections,
        uploadBps: globalTraffic.uploadBps,
        downloadBps: globalTraffic.downloadBps,
        state: computeState({ configSelected: true, trafficActive: globalTraffic.trafficActive, mismatch: !consistency.ok && effectiveKernelReachable, unknown: !effectiveKernelReachable }),
        kind: 'primary',
      });
    }
  } else {
    // 规则 / 直连模式下，沿递归解析链展开当前激活节点
    if (overseasStart === '🌐 互联网直连') {
      addEdge({
        id: 'edge-overseas-direct-public',
        source: 'group-overseas',
        target: 'nic-public',
        label: '直连回落',
        active: isRule,
        configSelected: isRule,
        trafficActive: overseasTraffic.trafficActive,
        activeConnections: overseasTraffic.activeConnections,
        uploadBps: overseasTraffic.uploadBps,
        downloadBps: overseasTraffic.downloadBps,
        state: computeState({ configSelected: isRule, trafficActive: overseasTraffic.trafficActive }),
        kind: 'bypass',
      });
    } else {
      let prevId = 'group-overseas';
      const chain = overseasChain.names.length > 0 ? overseasChain.names : [overseasStart];
      for (let i = 0; i < chain.length; i += 1) {
        const cName = chain[i];
        if (!cName || cName === '🚀 海外代理') continue;
        const isLeaf = i === chain.length - 1;
        const nodeId = `node-active-${encodeURIComponent(cName)}`;
        const pMeta = kernelProxies?.[cName] || {};
        const cTraffic = deriveTrafficForMatcher(kernelConnections, (c) => chainIncludes(c, cName));
        const cNorm = isLeaf ? mkMetricsObj(cName) : { metrics: null, metricsSource: 'none', status: effectiveKernelReachable ? 'ok' : 'unknown' };
        if (!nodes.some((n) => n.id === nodeId)) {
          addNode({
            id: nodeId,
            label: cName,
            subtitle: isLeaf ? (pMeta.type ? `真实出口 (${pMeta.type})` : '当前激活代理出口') : `策略组 (${pMeta.type || 'Group'})`,
            layer: 3,
            physicalOrder: isLeaf ? 5 : 4,
            kind: GROUP_TYPES.has(pMeta.type) ? 'group' : 'node',
            active: isRule || cTraffic.trafficActive,
            configSelected: isRule,
            trafficActive: cTraffic.trafficActive,
            activeConnections: cTraffic.activeConnections,
            uploadBps: cTraffic.uploadBps,
            downloadBps: cTraffic.downloadBps,
            optional: true,
            status: isRule ? cNorm.status : 'unknown',
            state: computeState({ configSelected: isRule, trafficActive: cTraffic.trafficActive, unknown: !effectiveKernelReachable || (isLeaf && cNorm.status === 'unknown') }),
            metricsSource: cNorm.metricsSource,
            metrics: cNorm.metrics,
            meta: { isLeaf, type: pMeta.type || null, udp: typeof pMeta.udp === 'boolean' ? pMeta.udp : null },
          });
        }
        if (!edges.some((e) => e.source === prevId && e.target === nodeId)) {
          addEdge({
            id: `edge-${prevId}-${nodeId}`,
            source: prevId,
            target: nodeId,
            label: isRule ? (isLeaf ? '当前选中' : '下钻') : '备用',
            active: isRule || cTraffic.trafficActive,
            configSelected: isRule,
            trafficActive: cTraffic.trafficActive,
            activeConnections: cTraffic.activeConnections,
            uploadBps: cTraffic.uploadBps,
            downloadBps: cTraffic.downloadBps,
            state: computeState({ configSelected: isRule, trafficActive: cTraffic.trafficActive, unknown: isRule && !effectiveKernelReachable }),
            kind: 'primary',
          });
        }
        prevId = nodeId;
      }
      if (prevId !== 'group-overseas') {
        addEdge({
          id: `edge-${prevId}-public`,
          source: prevId,
          target: 'nic-public',
          active: isRule,
          configSelected: isRule,
          trafficActive: overseasTraffic.trafficActive,
          activeConnections: overseasTraffic.activeConnections,
          uploadBps: overseasTraffic.uploadBps,
          downloadBps: overseasTraffic.downloadBps,
          state: computeState({ configSelected: isRule, trafficActive: overseasTraffic.trafficActive }),
          kind: 'branch',
        });
      }
    }

    // 取消 .slice(0, 3) 截断：完整返回策略组候选节点
    const chainSet = new Set(overseasChain.names);
    const candidates = (Array.isArray(overseasGroupObj?.all) ? overseasGroupObj.all : [])
      .filter((name) => name && !chainSet.has(name) && name !== '🌐 互联网直连' && !SKIP_NODE_NAMES.has(name));
    for (const cName of candidates) {
      const sId = `node-standby-${encodeURIComponent(cName)}`;
      if (nodes.some((n) => n.id === sId)) continue;
      const pMeta = kernelProxies?.[cName] || {};
      const sNorm = mkMetricsObj(cName);
      addNode({
        id: sId,
        label: cName,
        subtitle: pMeta.type ? `备用 (${pMeta.type})` : '备用候选节点',
        layer: 3,
        physicalOrder: 5,
        kind: GROUP_TYPES.has(pMeta.type) ? 'group' : 'node',
        active: false,
        configSelected: false,
        trafficActive: false,
        activeConnections: 0,
        uploadBps: 0,
        downloadBps: 0,
        optional: true,
        status: sNorm.status,
        state: 'standby',
        metricsSource: sNorm.metricsSource,
        metrics: sNorm.metrics,
        meta: { type: pMeta.type || null, udp: typeof pMeta.udp === 'boolean' ? pMeta.udp : null },
      });
      addEdge({ id: `edge-overseas-${sId}`, source: 'group-overseas', target: sId, label: '备用', active: false, configSelected: false, trafficActive: false, activeConnections: 0, uploadBps: 0, downloadBps: 0, state: 'standby', kind: 'fallback' });
      addEdge({ id: `edge-${sId}-public`, source: sId, target: 'nic-public', active: false, configSelected: false, trafficActive: false, activeConnections: 0, uploadBps: 0, downloadBps: 0, state: 'standby', kind: 'fallback' });
    }
  }

  // === Layer 4: 出口网卡与互联网目标 ===
  addNode({ id: 'nic-lo', label: '本机回环 (lo)', subtitle: '不出宿主机网卡', layer: 4, physicalOrder: 3, kind: 'nic', active: true, configSelected: true, trafficActive: loopTraffic.trafficActive, activeConnections: loopTraffic.activeConnections, uploadBps: loopTraffic.uploadBps, downloadBps: loopTraffic.downloadBps, optional: false, status: 'ok', state: loopTraffic.trafficActive ? 'active_traffic' : 'protected', metricsSource: 'none', metrics: null, meta: { iface: 'lo' } });
  addEdge({ id: 'edge-loopback-lo', source: 'policy-loopback', target: 'nic-lo', label: '本地直通', active: true, configSelected: true, trafficActive: loopTraffic.trafficActive, activeConnections: loopTraffic.activeConnections, uploadBps: loopTraffic.uploadBps, downloadBps: loopTraffic.downloadBps, state: loopTraffic.trafficActive ? 'active_traffic' : 'protected', kind: 'protected' });

  addNode({ id: 'nic-office', label: officeDown ? '办公网卡 (离线)' : `办公网卡 (${facts?.officeIf || '办公'})`, subtitle: officeDown ? 'Fail-Closed 拒绝防泄漏' : '企业内网与飞书', layer: 4, physicalOrder: 3, kind: 'nic', active: !officeDown, configSelected: !officeDown, trafficActive: officeTraffic.trafficActive, activeConnections: officeTraffic.activeConnections, uploadBps: officeTraffic.uploadBps, downloadBps: officeTraffic.downloadBps, optional: false, status: officeDown ? 'down' : 'ok', state: officeDown ? 'error' : (officeTraffic.trafficActive ? 'active_traffic' : (isGlobal ? 'protected' : 'selected_idle')), metricsSource: 'none', metrics: null, meta: { iface: facts?.officeIf || '办公', degraded: officeDown } });
  addEdge({ id: 'edge-office-nic', source: 'policy-office', target: 'nic-office', label: officeDown ? '已拦截' : '内网直出', active: !officeDown, configSelected: !officeDown, trafficActive: officeTraffic.trafficActive, activeConnections: officeTraffic.activeConnections, uploadBps: officeTraffic.uploadBps, downloadBps: officeTraffic.downloadBps, state: officeDown ? 'error' : (officeTraffic.trafficActive ? 'active_traffic' : (isGlobal ? 'protected' : 'selected_idle')), kind: isGlobal ? 'protected' : 'branch' });

  addNode({ id: 'nic-public', label: `公网网卡 (${facts?.publicIf || 'NET'})`, subtitle: isGlobal ? '代理加密出口与直连保护' : '直连 / 代理统一物理出口', layer: 4, physicalOrder: 3, kind: 'nic', active: true, configSelected: true, trafficActive: totalTraffic.trafficActive, activeConnections: totalTraffic.activeConnections, uploadBps: totalTraffic.uploadBps, downloadBps: totalTraffic.downloadBps, optional: false, status: 'ok', state: totalTraffic.trafficActive ? 'active_traffic' : 'selected_idle', metricsSource: 'none', metrics: null, meta: { iface: facts?.publicIf || 'NET' } });
  addEdge({ id: 'edge-lan-public', source: 'policy-lan', target: 'nic-public', label: '私网直通', active: true, configSelected: true, trafficActive: lanTraffic.trafficActive, activeConnections: lanTraffic.activeConnections, uploadBps: lanTraffic.uploadBps, downloadBps: lanTraffic.downloadBps, state: lanTraffic.trafficActive ? 'active_traffic' : 'protected', kind: 'protected' });
  addEdge({ id: 'edge-cn-direct-public', source: 'policy-cn-direct', target: 'nic-public', label: directSel ? '直连出站' : '备用', active: directSel || directTraffic.trafficActive, configSelected: directSel, trafficActive: directTraffic.trafficActive, activeConnections: directTraffic.activeConnections, uploadBps: directTraffic.uploadBps, downloadBps: directTraffic.downloadBps, state: computeState({ configSelected: directSel, trafficActive: directTraffic.trafficActive }), kind: isDirect ? 'primary' : 'bypass' });

  const targetMetrics = isGlobal ? mkMetricsObj(globalChain.leaf || globalProxyTarget) : (isDirect ? directTargetMeta : overseasLeafMetrics);
  addNode({ id: 'target-internet', label: '互联网目标', subtitle: isGlobal ? `出口: ${consistency.actual || globalProxyTarget || '待确认'}` : (isDirect ? '本地公网 IP 直连' : '按策略分流至国内/海外'), layer: 4, physicalOrder: 7, kind: 'target', active: true, configSelected: true, trafficActive: totalTraffic.trafficActive, activeConnections: totalTraffic.activeConnections, uploadBps: totalTraffic.uploadBps, downloadBps: totalTraffic.downloadBps, optional: false, status: !consistency.ok && effectiveKernelReachable ? 'mismatch' : targetMetrics.status, state: computeState({ configSelected: true, trafficActive: totalTraffic.trafficActive, mismatch: !consistency.ok && effectiveKernelReachable, unknown: !effectiveKernelReachable }), metricsSource: targetMetrics.metricsSource, metrics: targetMetrics.metrics });
  addEdge({ id: 'edge-nic-internet', source: 'nic-public', target: 'target-internet', label: '出站访问', active: true, configSelected: true, trafficActive: totalTraffic.trafficActive, activeConnections: totalTraffic.activeConnections, uploadBps: totalTraffic.uploadBps, downloadBps: totalTraffic.downloadBps, state: totalTraffic.trafficActive ? 'active_traffic' : (effectiveKernelReachable ? 'selected_idle' : 'unknown'), kind: 'primary' });

  // DFS 精确统计路径与真实分叉点
  const statsAll = countGraphStats(nodes, edges);
  const statsSel = countGraphStats(nodes, edges, (e) => e.configSelected);
  const statsLive = countGraphStats(nodes, edges, (e) => e.trafficActive);

  const activeChainLabels = isGlobal
    ? [takeoverLabel, routerLabel, GLOBAL_PROXY_GROUP, ...(globalChain.names.filter((x) => x !== GLOBAL_PROXY_GROUP)), `公网网卡 (${facts?.publicIf || 'NET'})`]
    : isDirect
      ? [takeoverLabel, routerLabel, '国内直连', `公网网卡 (${facts?.publicIf || 'NET'})`]
      : [takeoverLabel, routerLabel, '🚀 海外代理', ...(overseasChain.names.filter((x) => x !== '🚀 海外代理')), `公网网卡 (${facts?.publicIf || 'NET'})`];

  return {
    ok: true,
    updatedAt,
    view: 'logical',
    kernelReachable: effectiveKernelReachable,
    consistency,
    udpPolicy: policyDesc.udpPolicy,
    udpSupported: policyDesc.udpSupported,
    udpReason: policyDesc.udpReason,
    exceptions: policyDesc.exceptions,
    dnsPolicy: policyDesc.dnsPolicy,
    physicalChain,
    summary: {
      routingMode,
      profileMode: rulesCfg?.profile_mode || 'company_direct',
      globalProxyTarget,
      globalStrict: rulesCfg?.global_strict !== false,
      udpPolicy: policyDesc.udpPolicy,
      udpSupported: policyDesc.udpSupported,
      totalPaths: statsAll.pathCount,
      selectedPathCount: statsSel.pathCount,
      liveTrafficPathCount: statsLive.pathCount,
      activePathCount: statsSel.pathCount,
      activeConnections: totalTraffic.activeConnections,
      totalUploadBps: totalTraffic.uploadBps,
      totalDownloadBps: totalTraffic.downloadBps,
      forkCount: statsAll.forkCount,
      activeChainLabels,
      consistency,
    },
    nodes,
    edges,
  };
}
