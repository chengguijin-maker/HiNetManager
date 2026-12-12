const $ = (id) => document.getElementById(id);
let schema = null;
let currentConfig = null;
let savedConfig = null;
let overview = null;
let logsPaused = false;
let errorLogCount = 0;
const liveLogs = [];
const delaysMap = {};

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'className') node.className = v;
    else if (k === 'onclick') node.onclick = v;
    else if (k === 'onchange') node.onchange = v;
    else if (v !== undefined && v !== null) node.setAttribute(k, String(v));
  }
  for (const ch of Array.isArray(children) ? children : [children]) {
    if (ch === null || ch === undefined) continue;
    node.appendChild(typeof ch === 'string' || typeof ch === 'number' ? document.createTextNode(String(ch)) : ch);
  }
  return node;
}

function showToast(msg, type = 'info') {
  const t = $('toast');
  t.textContent = msg;
  t.className = `toast ${type}`;
  setTimeout(() => { t.className = 'toast hidden'; }, 5500);
}

function setDirty(flag) {
  $('dirtyBanner').classList.toggle('hidden', !flag);
}

async function api(url, opts = {}) {
  const res = await fetch(url, { headers: { 'Content-Type': 'application/json' }, ...opts });
  const data = await res.json();
  if (!res.ok || data.ok === false) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function kv(label, value, cls = '') {
  return el('div', { className: `kv ${cls}`.trim() }, [el('small', {}, label), el('strong', {}, value)]);
}
function switchView(viewId) {
  document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === viewId));
  document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${viewId}`));
  $('sidebar').classList.remove('open');
}

function formatRate(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B/s`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB/s`;
  return `${(n / 1048576).toFixed(2)} MB/s`;
}

function splitLines(txt) {
  return String(txt || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}

function renderStepsBar(steps) {
  const bar = $('stepsBar');
  bar.innerHTML = '';
  if (!Array.isArray(steps) || steps.length === 0) return bar.classList.add('hidden');
  bar.classList.remove('hidden');
  for (const s of steps) {
    bar.appendChild(el('span', { className: `step-pill ${s.ok ? 'ok' : 'err'}` }, `${s.ok ? '✓' : '✗'} ${s.name}${s.ms != null ? ` (${s.ms}ms)` : ''}`));
  }
}

function renderChoiceCards(containerId, items, activeId, onPick, detailed = false) {
  const box = $(containerId);
  box.innerHTML = '';
  for (const item of items || []) {
    const kids = [
      el('div', { className: 'card-head' }, [
        el('b', {}, item.label),
        item.badge ? el('span', { className: `badge ${item.recommended ? 'ok' : ''}` }, item.badge) : null
      ]),
      el('div', { className: 'meta' }, item.summary || '')
    ];
    if (detailed && (item.pros || item.cons)) {
      const ul = el('ul');
      for (const p of item.pros || []) ul.appendChild(el('li', {}, `+ ${p}`));
      for (const c of item.cons || []) ul.appendChild(el('li', {}, `- ${c}`));
      kids.push(ul);
    }
    box.appendChild(el('div', {
      className: `choice-card ${item.id === activeId ? 'active' : ''}`,
      onclick: () => onPick(item.id)
    }, kids));
  }
}

function renderPipeline() {
  const box = $('pipelineDiagram');
  box.innerHTML = '';
  if (!overview || !currentConfig) return;
  const tunText = currentConfig.takeover_mode === 'tun' ? `TUN (${currentConfig.tun?.stack || 'gvisor'})` : currentConfig.takeover_mode;
  const dnsSafe = overview.runtimeDnsSummary?.directNameserverRemoved;
  const nodes = [
    ['① 入口 · 接管与专道', `${tunText} · :${overview.status?.mixedPort || 17890} / :${overview.status?.officePort || 17820}`, 'ingress'],
    ['② 规则 & DNS · P1–P6', `${currentConfig.profile_mode} · ${dnsSafe ? 'DoH 防投毒正常' : '需重载防投毒'}`, 'rules'],
    ['③ 出口 · 节点与订阅', `海外: ${overview.kernel?.overseasNow || '-'} | 办公: ${overview.kernel?.officeNow || '-'}`, 'egress']
  ];
  for (const [title, desc, view] of nodes) {
    box.appendChild(el('div', { className: 'pipe-node', onclick: () => switchView(view) }, [
      el('b', {}, title),
      el('span', { className: 'meta' }, desc)
    ]));
  }
}

function renderRuleLayers() {
  const box = $('ruleLayersBox');
  box.innerHTML = '';
  if (!schema || !currentConfig) return;

  const editableMap = {
    office_processes: () => el('div', { className: 'grid-2 mt' }, [
      el('label', {}, ['直连进程白名单 (bypass_processes)', el('textarea', { id: 'txtBypassProcs', rows: 4 })]),
      el('label', {}, ['办公进程白名单 (office_processes)', el('textarea', { id: 'txtOfficeProcs', rows: 4 })])
    ]),
    custom: () => el('div', { className: 'grid-2 mt' }, [
      el('label', {}, ['自定义直连 (custom.direct)', el('textarea', { id: 'txtCustomDirect', rows: 3 })]),
      el('label', {}, ['自定义代理 (custom.proxy)', el('textarea', { id: 'txtCustomProxy', rows: 3 })]),
      el('label', {}, ['自定义办公 (custom.office)', el('textarea', { id: 'txtCustomOffice', rows: 3 })])
    ]),
    office_domains: () => el('div', { className: 'grid-2 mt' }, [
      el('label', {}, [`办公域名 (${(currentConfig.office_domains || []).length})`, el('textarea', { id: 'txtOfficeDomains', rows: 5 })]),
      el('label', {}, [`飞书核心域 (${(currentConfig.feishu_domains || []).length})`, el('textarea', { id: 'txtFeishuDomains', rows: 5 })])
    ])
  };

  for (const layer of schema.ruleLayers || []) {
    const kids = [
      el('div', { className: 'card-head' }, [
        el('b', {}, `${layer.id} · ${layer.title}`),
        el('span', { className: 'badge' }, layer.outboundDesc)
      ]),
      el('div', { className: 'meta' }, `${layer.matchDesc}${layer.note ? `（${layer.note}）` : ''}`)
    ];
    if (layer.editableField && editableMap[layer.editableField]) {
      kids.push(editableMap[layer.editableField]());
    }
    box.appendChild(el('div', { className: 'card' }, kids));
  }
}

function renderNodesAndEgress() {
  const sumBox = $('egressSummaryCards');
  sumBox.innerHTML = '';
  const k = overview?.kernel || {};
  sumBox.append(
    kv('🏢 办公出口', k.officeNow || '🏢 办公内网', 'ok'),
    kv('🌐 国内直连', '🌐 互联网直连 (NET)', 'ok'),
    kv('🚀 海外代理', k.overseasNow || '-', 'ok')
  );

  const grid = $('nodeGrid');
  grid.innerHTML = '';
  const group = k.proxies?.['🚀 海外代理'] || {};
  for (const name of group.all || []) {
    const info = k.proxies?.[name];
    const lastHist = Array.isArray(info?.history) && info.history.length ? info.history[info.history.length - 1].delay : null;
    const delay = delaysMap[name] !== undefined ? delaysMap[name] : lastHist;
    const delayCls = delay == null ? '' : (delay === 0 ? 'delay-bad' : (delay < 200 ? 'delay-fast' : (delay < 600 ? 'delay-mid' : 'delay-bad')));
    const delayTxt = delay == null ? '-' : (delay === 0 ? '超时' : `${delay}ms`);
    grid.appendChild(el('div', {
      className: `node-card ${name === k.overseasNow ? 'active' : ''}`,
      onclick: async () => {
        try {
          await api(`/api/proxies/${encodeURIComponent('🚀 海外代理')}`, { method: 'PUT', body: JSON.stringify({ name }) });
          showToast(`已切换海外节点: ${name}`, 'ok');
          loadAll(false);
        } catch (e) { showToast(`切节点失败: ${e.message}`, 'err'); }
      }
    }, [el('span', {}, name), el('b', { className: delayCls }, delayTxt)]));
  }
}

function renderListeners() {
  const list = $('appListenersList');
  list.innerHTML = '';
  for (const [idx, item] of (currentConfig.app_listeners || []).entries()) {
    list.appendChild(el('div', { className: 'list-item' }, [
      el('span', {}, [el('b', {}, item.name), ` :${item.port} → ${item.target} ${item.remark ? `(${item.remark})` : ''}`]),
      el('button', { className: 'btn small secondary', onclick: () => { currentConfig.app_listeners.splice(idx, 1); setDirty(true); renderListeners(); } }, '移除')
    ]));
  }
}

function renderSubs() {
  const list = $('subsList');
  list.innerHTML = '';
  const providersMap = overview?.kernel?.proxyProviders || {};
  for (const [idx, sub] of (currentConfig.subscriptions || []).entries()) {
    const srcText = sub.cred_id ? `凭据: ${sub.cred_id}` : (sub.hasUrl || sub.url ? '自定义 URL [已脱敏]' : '未配置');
    const count = providersMap[sub.id]?.proxies?.length ?? '-';
    const chk = el('input', { type: 'checkbox', onchange: (e) => { sub.enabled = e.target.checked; setDirty(true); } });
    chk.checked = sub.enabled !== false;
    list.appendChild(el('div', { className: 'list-item' }, [
      el('div', {}, [el('b', {}, `${sub.name || sub.id} (${sub.id})`), el('div', { className: 'meta' }, `${srcText} · 节点数: ${count}`)]),
      el('div', { className: 'inline-form' }, [
        el('label', { className: 'chk' }, [chk, '启用']),
        el('button', { className: 'btn small secondary', onclick: async () => {
          try {
            await api('/api/providers/refresh', { method: 'POST', body: JSON.stringify({ type: 'proxies', id: sub.id }) });
            showToast(`已刷新 ${sub.id}`, 'ok');
            loadAll(false);
          } catch (e) { showToast(`刷新失败: ${e.message}`, 'err'); }
        } }, '🔄'),
        el('button', { className: 'btn small danger', onclick: () => { currentConfig.subscriptions.splice(idx, 1); setDirty(true); renderSubs(); } }, '删除')
      ])
    ]));
  }
}

function renderDoctorCards(doctor) {
  const box = $('doctorCards');
  box.innerHTML = '';
  if (!doctor) return box.appendChild(kv('体检状态', '异步加载中...'));
  const procs = doctor.processCounts || {};
  const ports = doctor.ports || {};
  const allPorts = Object.values(ports).length > 0 && Object.values(ports).every(Boolean);
  const ad = doctor.adapters?.adapters || {};
  const cards = [
    ['整体体检', doctor.ok ? '全部正常' : `异常 ${doctor.issues?.length || 0} 项`, doctor.ok ? 'ok' : 'err'],
    ['进程计数', `内核=${procs.hinetManager ?? '-'} / 桌面=${procs.hinetDesktop ?? '-'}`, (procs.hinetManager ?? 1) <= 1 ? 'ok' : 'err'],
    ['监听端口', allPorts ? '全部在线' : '部分离线', allPorts ? 'ok' : 'err'],
    ['三网卡', `${ad.office || '-'} / ${ad.public || '-'} / ${ad.metaTun || '-'}`, ad.office === 'Up' && ad.public === 'Up' ? 'ok' : 'err']
  ];
  if (doctor.issues?.length) cards.push(['异常明细', doctor.issues.join(', '), 'err']);
  for (const [k, v, cls] of cards) box.appendChild(kv(k, v, cls));
}

function renderLogs() {
  const ovBox = $('overviewLogs');
  const fullBox = $('fullLogsBox');
  const lvl = $('logLevelFilter').value;
  const kw = $('logKeywordFilter').value.trim().toLowerCase();

  const makeLine = (entry) => el('div', {
    className: `log-line ${entry.type === 'error' ? 'err' : (entry.type === 'warning' ? 'warn' : '')}`
  }, `[${entry.type || 'info'}] ${entry.payload || ''}`);

  ovBox.innerHTML = '';
  for (const item of liveLogs.slice(-15)) ovBox.appendChild(makeLine(item));
  fullBox.innerHTML = '';
  for (const item of liveLogs.filter((x) => (lvl === 'all' || x.type === lvl) && (!kw || String(x.payload).toLowerCase().includes(kw))).slice(-150)) {
    fullBox.appendChild(makeLine(item));
  }
}

function fillUiFromConfig(cfg) {
  currentConfig = cfg;
  savedConfig = structuredClone(cfg);
  renderChoiceCards('overviewTakeoverCards', schema?.takeoverModes, cfg.takeover_mode, (id) => { currentConfig.takeover_mode = id; setDirty(true); fillUiFromConfig(currentConfig); });
  renderChoiceCards('ingressTakeoverCards', schema?.takeoverModes, cfg.takeover_mode, (id) => { currentConfig.takeover_mode = id; setDirty(true); fillUiFromConfig(currentConfig); }, true);
  renderChoiceCards('overviewProfileCards', schema?.profileModes, cfg.profile_mode, (id) => { currentConfig.profile_mode = id; setDirty(true); fillUiFromConfig(currentConfig); });
  renderChoiceCards('tunStackCards', schema?.tunStacks, cfg.tun?.stack || 'gvisor', (id) => { currentConfig.tun = { ...(currentConfig.tun || {}), stack: id }; setDirty(true); fillUiFromConfig(currentConfig); }, true);

  renderRuleLayers();
  $('inpTunMtu').value = cfg.tun?.mtu || 1400;
  $('chkAllowLan').checked = Boolean(cfg.allow_lan);
  $('chkBlockQuic').checked = Boolean(cfg.block_quic_on_proxy);
  $('chkTunAutoRoute').checked = cfg.tun?.auto_route !== false;
  $('chkTunStrictRoute').checked = Boolean(cfg.tun?.strict_route);
  $('chkTunGso').checked = Boolean(cfg.tun?.gso);
  $('txtTunRouteExclude').value = (cfg.tun?.route_exclude_address || []).join('\n');

  $('txtBypassProcs').value = (cfg.bypass_processes || []).join('\n');
  $('txtOfficeProcs').value = (cfg.office_processes || []).join('\n');
  $('txtCustomDirect').value = (cfg.custom?.direct || []).join('\n');
  $('txtCustomProxy').value = (cfg.custom?.proxy || []).join('\n');
  $('txtCustomOffice').value = (cfg.custom?.office || []).join('\n');
  $('txtOfficeDomains').value = (cfg.office_domains || []).join('\n');
  $('txtFeishuDomains').value = (cfg.feishu_domains || []).join('\n');

  $('txtPublicDns').value = (cfg.dns?.public_nameservers || []).join('\n');
  $('txtProxyDns').value = (cfg.dns?.proxy_nameservers || []).join('\n');
  $('selEnhancedMode').value = cfg.dns?.enhanced_mode || 'redir-host';
  $('inpDnsListen').value = cfg.dns?.listen || '127.0.0.1:15353';
  $('chkRespectRules').checked = cfg.dns?.respect_rules !== false;

  $('chkSnifferEnable').checked = cfg.sniffer?.enable !== false;
  $('chkSnifferForceDns').checked = cfg.sniffer?.force_dns_mapping !== false;
  $('chkSnifferParseIp').checked = cfg.sniffer?.parse_pure_ip !== false;
  $('txtSnifferSkip').value = (cfg.sniffer?.skip_domains || []).join('\n');
  $('txtShareLinks').value = (cfg.share_links || []).map((x) => (typeof x === 'string' ? x : x.uri || '')).filter(Boolean).join('\n');

  document.querySelectorAll('[data-hint]').forEach((h) => { h.textContent = schema?.fieldHints?.[h.dataset.hint]?.hint || ''; });
  ['txtBypassProcs', 'txtOfficeProcs', 'txtCustomDirect', 'txtCustomProxy', 'txtCustomOffice', 'txtOfficeDomains', 'txtFeishuDomains'].forEach((id) => {
    $(id)?.addEventListener('input', () => setDirty(true));
  });
  renderListeners();
  renderSubs();
  renderPipeline();
}

function collectConfigFromUi() {
  currentConfig.allow_lan = $('chkAllowLan').checked;
  currentConfig.block_quic_on_proxy = $('chkBlockQuic').checked;
  currentConfig.bypass_processes = splitLines($('txtBypassProcs').value);
  currentConfig.office_processes = splitLines($('txtOfficeProcs').value);
  currentConfig.office_domains = splitLines($('txtOfficeDomains').value);
  currentConfig.feishu_domains = splitLines($('txtFeishuDomains').value);
  currentConfig.custom = { direct: splitLines($('txtCustomDirect').value), proxy: splitLines($('txtCustomProxy').value), office: splitLines($('txtCustomOffice').value) };
  currentConfig.share_links = splitLines($('txtShareLinks').value);
  currentConfig.dns = { ...(currentConfig.dns || {}), public_nameservers: splitLines($('txtPublicDns').value), proxy_nameservers: splitLines($('txtProxyDns').value), enhanced_mode: $('selEnhancedMode').value, respect_rules: $('chkRespectRules').checked, listen: $('inpDnsListen').value.trim() || '127.0.0.1:15353' };
  currentConfig.tun = { ...(currentConfig.tun || {}), mtu: Number($('inpTunMtu').value) || 1400, auto_route: $('chkTunAutoRoute').checked, strict_route: $('chkTunStrictRoute').checked, gso: $('chkTunGso').checked, route_exclude_address: splitLines($('txtTunRouteExclude').value) };
  currentConfig.sniffer = { ...(currentConfig.sniffer || {}), enable: $('chkSnifferEnable').checked, force_dns_mapping: $('chkSnifferForceDns').checked, parse_pure_ip: $('chkSnifferParseIp').checked, skip_domains: splitLines($('txtSnifferSkip').value) };
  return currentConfig;
}

let wsStarted = false;
function initWebSockets(wsBaseUrl) {
  if (wsStarted || !wsBaseUrl) return;
  wsStarted = true;
  try {
    const wsT = new WebSocket(`${wsBaseUrl}/traffic`);
    wsT.onmessage = (ev) => {
      try { const d = JSON.parse(ev.data); $('trafficRate').textContent = `↑ ${formatRate(d.up)} · ↓ ${formatRate(d.down)}`; } catch {}
    };
    const wsL = new WebSocket(`${wsBaseUrl}/logs?level=info`);
    wsL.onopen = () => { $('wsLogStatus').textContent = 'WebSocket 实时流已连接'; };
    wsL.onmessage = (ev) => {
      if (logsPaused) return;
      try {
        const d = JSON.parse(ev.data);
        liveLogs.push(d);
        if (liveLogs.length > 300) liveLogs.shift();
        if (d.type === 'error' || d.type === 'warning') {
          errorLogCount += 1;
          $('errBadge').textContent = String(errorLogCount);
          $('errBadge').classList.remove('hidden');
        }
        renderLogs();
      } catch {}
    };
    wsL.onerror = () => { $('wsLogStatus').textContent = 'WebSocket 降级（使用刷新/连接审计）'; };
  } catch { $('wsLogStatus').textContent = 'WebSocket 不可用'; }
}

async function loadDoctorAsync(fresh = false) {
  try {
    const dRes = await api(fresh ? '/api/doctor?fresh=1' : '/api/doctor');
    renderDoctorCards(dRes.doctor);
  } catch {}
}

async function loadAll(fetchDoctor = true) {
  try {
    const [schRes, ovRes, cfgRes, snapRes] = await Promise.all([
      schema ? Promise.resolve({ schema }) : api('/api/schema'),
      api('/api/overview'),
      api('/api/config'),
      api('/api/snapshots')
    ]);
    schema = schRes.schema;
    overview = ovRes;
    const running = Boolean(ovRes.status?.running);
    $('dotLive').className = `dot-live ${running ? 'ok' : 'err'}`;
    $('statusBadge').textContent = running ? `运行中 PID ${ovRes.status.pid}` : '未运行';
    $('statusBadge').className = `badge ${running ? 'ok' : 'err'}`;
    $('sandboxBadge').classList.toggle('hidden', !ovRes.sandbox && location.port !== '29091');
    $('modeSummary').textContent = `${ovRes.takeover_mode} · ${ovRes.profile_mode} · ${ovRes.kernel?.overseasNow || '-'}`;
    $('btnOpenZashboard').href = ovRes.status?.webuiUrl || 'http://127.0.0.1:19090/ui/';

    const dnsBox = $('dnsStatusBox');
    dnsBox.innerHTML = '';
    const ds = ovRes.runtimeDnsSummary;
    dnsBox.append(
      kv('direct-nameserver', ds?.directNameserverRemoved ? '已移除 (复用 DoH)' : '未移除', ds?.directNameserverRemoved ? 'ok' : 'err'),
      kv('fallback DoH', `${ds?.fallbackCount ?? 0} 条 · policy ${ds?.policyCount ?? 0} 条`, 'ok')
    );

    fillUiFromConfig(cfgRes.config);
    setDirty(false);
    renderNodesAndEgress();

    const snapList = $('snapshotsList');
    snapList.innerHTML = '';
    for (const s of snapRes.snapshots || []) {
      snapList.appendChild(el('div', { className: 'list-item' }, [
        el('span', {}, [el('b', {}, s.id), ` ${s.reason || ''}`]),
        el('button', { className: 'btn small', onclick: async () => {
          try {
            await api('/api/snapshots/rollback', { method: 'POST', body: JSON.stringify({ id: s.id }) });
            showToast(`已回滚至 ${s.id}`, 'ok');
            loadAll(true);
          } catch (e) { showToast(`回滚失败: ${e.message}`, 'err'); }
        } }, '回滚')
      ]));
    }
    initWebSockets(ovRes.status?.wsBaseUrl || (ovRes.status?.controller ? `ws://${ovRes.status.controller}` : ''));
    if (fetchDoctor) loadDoctorAsync(false);
  } catch (e) { showToast(`加载失败: ${e.message}`, 'err'); }
}

document.querySelectorAll('.nav-item').forEach((b) => { b.onclick = () => switchView(b.dataset.view); });
$('btnToggleNav').onclick = () => $('sidebar').classList.toggle('open');
$('btnDiscardChanges').onclick = () => { if (savedConfig) { fillUiFromConfig(structuredClone(savedConfig)); setDirty(false); } };
$('btnPauseLogs').onclick = () => { logsPaused = !logsPaused; $('btnPauseLogs').textContent = logsPaused ? '继续' : '暂停'; };
$('btnClearLogs').onclick = () => { liveLogs.length = 0; errorLogCount = 0; $('errBadge').classList.add('hidden'); renderLogs(); };
$('logLevelFilter').onchange = renderLogs;
$('logKeywordFilter').oninput = renderLogs;

['inpTunMtu', 'chkAllowLan', 'chkBlockQuic', 'chkTunAutoRoute', 'chkTunStrictRoute', 'chkTunGso', 'txtTunRouteExclude', 'txtPublicDns', 'txtProxyDns', 'selEnhancedMode', 'inpDnsListen', 'chkRespectRules', 'chkSnifferEnable', 'chkSnifferForceDns', 'chkSnifferParseIp', 'txtSnifferSkip', 'txtShareLinks'].forEach((id) => {
  $(id)?.addEventListener('input', () => setDirty(true));
  $(id)?.addEventListener('change', () => setDirty(true));
});

$('btnAddListener').onclick = () => {
  const name = $('newListenerName').value.trim();
  const port = Number($('newListenerPort').value);
  const target = $('newListenerTarget').value || '🏢 办公内网';
  const remark = $('newListenerRemark').value.trim() || 'Web 控制台添加';
  if (!name || !Number.isInteger(port) || port < 1 || port > 65535) return showToast('请输入有效名称和端口', 'err');
  if ((currentConfig.app_listeners || []).some((l) => Number(l.port) === port)) return showToast(`端口 ${port} 已存在`, 'err');
  currentConfig.app_listeners.push({ name, port, protocol: 'mixed', target, lock_target: true, remark });
  $('newListenerName').value = ''; $('newListenerPort').value = ''; $('newListenerRemark').value = '';
  setDirty(true); renderListeners();
};

$('btnAddSub').onclick = () => {
  const type = $('newSubType').value;
  const id = $('newSubId').value.trim();
  const name = $('newSubName').value.trim() || id;
  const src = $('newSubSource').value.trim();
  const prefix = $('newSubPrefix').value.trim();
  if (!id || !/^[a-zA-Z0-9_-]+$/.test(id) || !src) return showToast('请填写有效订阅 ID 与源', 'err');
  if ((currentConfig.subscriptions || []).some((s) => s.id === id)) return showToast(`订阅 ${id} 已存在`, 'err');
  currentConfig.subscriptions = currentConfig.subscriptions || [];
  currentConfig.subscriptions.push({ id, name, enabled: true, interval: 3600, ...(prefix ? { prefix } : {}), ...(type === 'cred' ? { cred_id: src, field: 'secret' } : { url: src, hasUrl: true }) });
  $('newSubId').value = ''; $('newSubName').value = ''; $('newSubSource').value = ''; $('newSubPrefix').value = '';
  setDirty(true); renderSubs();
};

async function runAction(msg, fn, reloadMode = null) {
  try {
    if (msg) showToast(msg, 'info');
    await fn();
    if (reloadMode !== null) loadAll(reloadMode);
  } catch (e) { showToast(`操作失败: ${e.message}`, 'err'); }
}

$('btnDryRun').onclick = () => runAction('正在执行两级 Dry-Run 校验...', async () => {
  const res = await api('/api/config/dry-run', { method: 'POST', body: JSON.stringify({ config: collectConfigFromUi() }) });
  renderStepsBar(res.steps);
  showToast(`Dry-Run 通过 (${res.summary?.ruleCount || 0} 条规则)`, 'ok');
});

$('btnApply').onclick = () => runAction('正在 Dry-Run → 快照 → 热重载 → 死人开关...', async () => {
  const res = await api('/api/config/apply', { method: 'POST', body: JSON.stringify({ config: collectConfigFromUi() }) });
  renderStepsBar(res.steps);
  showToast(`已安全应用 (快照 ${res.snapshotId})`, 'ok');
}, true);

$('btnTestDelay').onclick = () => runAction('正在对海外节点并发测速...', async () => {
  const res = await api('/api/proxies/delay', { method: 'POST', body: JSON.stringify({ group: '🚀 海外代理' }) });
  Object.assign(delaysMap, res.delays || {});
  renderNodesAndEgress();
  showToast('测速完成', 'ok');
});

$('btnRefreshProviders').onclick = () => runAction(null, async () => {
  const ids = (currentConfig?.subscriptions || []).filter((s) => s.enabled !== false).map((s) => s.id);
  await Promise.all((ids.length ? ids : ['sub-main']).map((id) => api('/api/providers/refresh', { method: 'POST', body: JSON.stringify({ type: 'proxies', id }) })));
  showToast('订阅刷新完成', 'ok');
}, false);

document.querySelectorAll('#simSamples .chip').forEach((c) => {
  c.onclick = () => { $('simTarget').value = c.dataset.target || ''; $('simInPort').value = c.dataset.inport || ''; $('btnSimulate').click(); };
});

function renderDiagResult(off, live = null) {
  $('simResult').textContent = JSON.stringify(live ? { offline: off, live } : off, null, 2);
  const box = $('simVisualCard');
  box.classList.remove('hidden');
  box.innerHTML = '';
  box.append(
    kv('命中层级 / 规则', `${off.layer} · ${off.matchedRule}`),
    kv('出口 / 网卡', `${off.outboundGroup} (${off.effectiveInterface})`),
    kv('DNS 上游', off.dnsUpstream || '-')
  );
  if (live) {
    box.append(
      kv('实测 DNS / IP', `${(live.dnsAnswers || []).join(', ') || '-'} | ${live.remoteIp || '-'}`, live.poisonedWarning ? 'err' : 'ok'),
      kv('HTTP / 耗时', `${live.httpCode ?? '-'} · ${live.totalTimeSec ?? '-'}s`),
      kv('命中日志', live.matchedLogLine || (live.errors?.length ? live.errors.join('; ') : '-'))
    );
  }
}

$('btnSimulate').onclick = async () => {
  try {
    const res = await api('/api/simulate', { method: 'POST', body: JSON.stringify({ target: $('simTarget').value.trim(), process: $('simProcess').value.trim(), inPort: $('simInPort').value ? Number($('simInPort').value) : null }) });
    renderDiagResult(res.result);
  } catch (e) { showToast(`模拟失败: ${e.message}`, 'err'); }
};

$('btnProbeLive').onclick = async () => {
  try {
    showToast('正在执行真机探针...', 'info');
    const res = await api('/api/probe', { method: 'POST', body: JSON.stringify({ target: $('simTarget').value.trim(), process: $('simProcess').value.trim(), inPort: $('simInPort').value ? Number($('simInPort').value) : null, mode: $('probeMode').value }) });
    renderDiagResult(res.offline, res.live);
  } catch (e) { showToast(`探针失败: ${e.message}`, 'err'); }
};

async function runVerify(live) {
  try {
    showToast(live ? '正在运行真机验收套件...' : '正在运行离线验证...', 'info');
    const res = await api('/api/verify', { method: 'POST', body: JSON.stringify({ live, category: $('verifyCategory').value }) });
    const box = $('verifyReportBox');
    box.innerHTML = '';
    const tbl = el('table', { className: 'data-table' }, [el('thead', {}, el('tr', {}, [el('th', {}, '#'), el('th', {}, '分类'), el('th', {}, '通过/总计')]))]);
    const tb = el('tbody');
    let i = 1;
    for (const [cat, st] of Object.entries(res.offline.byCategory || {})) {
      tb.appendChild(el('tr', {}, [el('td', {}, i++), el('td', {}, cat), el('td', {}, `${st.passed}/${st.total}`)]));
    }
    tbl.appendChild(tb);
    box.append(el('div', { className: 'meta' }, `离线 ${res.offline.passed}/${res.offline.total}${res.live ? ` · 真机 ${res.live.passed}/${res.live.total}` : ''} · ${res.durationMs}ms`), tbl);
  } catch (e) { showToast(`验收失败: ${e.message}`, 'err'); }
}
$('btnRunVerifyOffline').onclick = () => runVerify(false);
$('btnRunVerifyLive').onclick = () => runVerify(true);

$('btnRefreshConns').onclick = async () => {
  try {
    const res = await api('/api/connections/summary');
    const box = $('connsSummaryBox');
    box.innerHTML = '';
    const tbl = el('table', { className: 'data-table' }, [el('thead', {}, el('tr', {}, [el('th', {}, '#'), el('th', {}, '目标'), el('th', {}, '进程'), el('th', {}, '策略链'), el('th', {}, '加白名单')]))]);
    const tb = el('tbody');
    res.connections.forEach((c, idx) => {
      const host = c.host && c.host !== '-' ? c.host : c.destinationIP;
      const addBtn = (label, bucket, elId) => el('button', { className: 'btn small secondary', onclick: () => {
        const lines = splitLines($(elId).value);
        if (host && !lines.includes(host)) { lines.push(host); $(elId).value = lines.join('\n'); setDirty(true); showToast(`已加入 custom.${bucket}`, 'info'); }
      } }, label);
      tb.appendChild(el('tr', {}, [el('td', {}, idx + 1), el('td', {}, host), el('td', {}, c.process), el('td', {}, (c.chains || []).join(' > ')), el('td', {}, el('div', { className: 'inline-form' }, [addBtn('+直连', 'direct', 'txtCustomDirect'), addBtn('+代理', 'proxy', 'txtCustomProxy'), addBtn('+办公', 'office', 'txtCustomOffice')]))]));
    });
    tbl.appendChild(tb);
    box.appendChild(tbl);
  } catch (e) { showToast(`获取连接失败: ${e.message}`, 'err'); }
};

$('btnUpdateRules').onclick = () => runAction(null, async () => {
  await api('/api/providers/refresh', { method: 'POST', body: JSON.stringify({ type: 'rules' }) });
  showToast('规则集已更新', 'ok');
}, true);
$('btnRefreshDoctor').onclick = () => loadDoctorAsync(true);

loadAll(true);
