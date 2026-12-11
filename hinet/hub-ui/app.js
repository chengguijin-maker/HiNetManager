const $ = (id) => document.getElementById(id);
let currentConfig = null;
let latestOverview = null;
let lastLoadedZashboardUrl = '';

function showToast(msg, type = 'info') {
  const el = $('toast');
  el.textContent = msg;
  el.className = `toast ${type}`;
  setTimeout(() => { el.className = 'toast hidden'; }, 6000);
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...opts
  });
  const data = await res.json();
  if (!res.ok || data.ok === false) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function makeCapsule(label, ok, detail = '') {
  const span = document.createElement('span');
  span.className = `capsule ${ok ? 'ok' : 'err'}`;
  const dot = document.createElement('span');
  dot.className = 'dot';
  span.appendChild(dot);
  span.appendChild(document.createTextNode(detail ? `${label}: ${detail}` : label));
  return span;
}

function renderStatusStrip(ov) {
  const isSandbox = Boolean(ov.sandbox) || location.port === '29091';
  const sbxBadge = $('sandboxBadge');
  if (isSandbox) {
    sbxBadge.classList.remove('hidden');
  } else {
    sbxBadge.classList.add('hidden');
  }

  const nicBox = $('nicCapsules');
  nicBox.innerHTML = '';
  const adapters = ov.doctor?.adapters?.adapters || {};
  const nicEntries = [
    ['办公', adapters.office],
    ['NET', adapters.public],
    ['Meta TUN', isSandbox ? 'Sandbox禁用' : adapters.metaTun]
  ];
  for (const [name, state] of nicEntries) {
    const ok = state === 'Up' || (isSandbox && name === 'Meta TUN');
    nicBox.appendChild(makeCapsule(name, ok, state || '未知'));
  }

  const portBox = $('portCapsules');
  portBox.innerHTML = '';
  const ports = ov.doctor?.ports || {};
  for (const [port, up] of Object.entries(ports)) {
    portBox.appendChild(makeCapsule(`:${port}`, Boolean(up), up ? '监听' : '离线'));
  }
}

function syncZashboardUrl(ov, forceLoad = false) {
  const url = ov?.status?.webuiUrl || 'http://127.0.0.1:19090/ui/';
  $('zashboardUrlText').textContent = url;
  $('btnOpenZashboard').href = url;

  const isZashboardTabActive = $('tab-zashboard').classList.contains('active');
  const frame = $('zashboardFrame');
  if ((isZashboardTabActive || forceLoad) && lastLoadedZashboardUrl !== url) {
    frame.src = url;
    lastLoadedZashboardUrl = url;
  }
}

function renderListeners() {
  const list = $('appListenersList');
  list.innerHTML = '';
  for (const [idx, item] of (currentConfig.app_listeners || []).entries()) {
    const div = document.createElement('div');
    div.className = 'list-item';
    const text = document.createElement('span');
    text.innerHTML = `<b>${item.name}</b> :${item.port} → ${item.target} <small>${item.remark ? `(${item.remark})` : ''}</small>`;
    const btn = document.createElement('button');
    btn.className = 'btn small secondary';
    btn.textContent = '移除';
    btn.onclick = () => {
      currentConfig.app_listeners.splice(idx, 1);
      renderListeners();
    };
    div.appendChild(text);
    div.appendChild(btn);
    list.appendChild(div);
  }
}

function renderSubs() {
  const list = $('subsList');
  list.innerHTML = '';
  const providersMap = latestOverview?.kernel?.proxyProviders || {};
  const subs = currentConfig.subscriptions || [];

  if (subs.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'hint';
    empty.textContent = '暂无订阅源，可在下方表单新增。';
    list.appendChild(empty);
    return;
  }

  for (const [idx, sub] of subs.entries()) {
    const card = document.createElement('div');
    card.className = 'sub-card';

    const srcText = sub.cred_id
      ? `凭据: ${sub.cred_id}`
      : (sub.hasUrl || sub.url ? '自定义 URL [已脱敏]' : '未配置源');
    const nodeCount = providersMap[sub.id]?.proxies?.length ?? '-';

    const top = document.createElement('div');
    top.className = 'sub-card-top';
    const title = document.createElement('span');
    title.innerHTML = `<b>${sub.name || sub.id}</b> <code>${sub.id}</code> · 节点数: <b>${nodeCount}</b>`;

    const actions = document.createElement('div');
    actions.className = 'sub-actions';

    const lblEnable = document.createElement('label');
    lblEnable.className = 'hint';
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.checked = sub.enabled !== false;
    chk.onchange = () => { sub.enabled = chk.checked; };
    lblEnable.appendChild(chk);
    lblEnable.appendChild(document.createTextNode('启用'));

    const btnRefresh = document.createElement('button');
    btnRefresh.className = 'btn small secondary';
    btnRefresh.textContent = '🔄 刷新';
    btnRefresh.onclick = async () => {
      try {
        await api('/api/providers/refresh', {
          method: 'POST',
          body: JSON.stringify({ type: 'proxies', id: sub.id })
        });
        showToast(`已刷新订阅源 ${sub.id}`, 'ok');
        loadOverviewAndConfig();
      } catch (e) {
        showToast(`刷新 ${sub.id} 失败: ${e.message}`, 'err');
      }
    };

    const btnDel = document.createElement('button');
    btnDel.className = 'btn small danger';
    btnDel.textContent = '删除';
    btnDel.onclick = () => {
      currentConfig.subscriptions.splice(idx, 1);
      renderSubs();
    };

    actions.append(lblEnable, btnRefresh, btnDel);
    top.append(title, actions);

    const meta = document.createElement('div');
    meta.className = 'sub-card-meta';
    meta.textContent = `${srcText} | 前缀: ${sub.prefix || '无'} | 间隔: ${sub.interval || 3600}s`;

    card.append(top, meta);
    list.appendChild(card);
  }
}

function collectConfigFromUi() {
  const splitLines = (txt) => txt.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  currentConfig.takeover_mode = $('takeoverMode').value;
  currentConfig.profile_mode = $('profileMode').value;
  currentConfig.allow_lan = $('chkAllowLan').checked;
  currentConfig.block_quic_on_proxy = $('chkBlockQuic').checked;
  currentConfig.bypass_processes = splitLines($('txtBypassProcs').value);
  currentConfig.office_processes = splitLines($('txtOfficeProcs').value);
  currentConfig.custom = {
    direct: splitLines($('txtCustomDirect').value),
    proxy: splitLines($('txtCustomProxy').value),
    office: splitLines($('txtCustomOffice').value)
  };
  currentConfig.share_links = splitLines($('txtShareLinks').value);
  return currentConfig;
}

function fillUiFromConfig(cfg) {
  currentConfig = cfg;
  $('takeoverMode').value = cfg.takeover_mode || 'tun';
  $('profileMode').value = cfg.profile_mode || 'company_direct';
  $('chkAllowLan').checked = Boolean(cfg.allow_lan);
  $('chkBlockQuic').checked = Boolean(cfg.block_quic_on_proxy);
  $('txtBypassProcs').value = (cfg.bypass_processes || []).join('\n');
  $('txtOfficeProcs').value = (cfg.office_processes || []).join('\n');
  $('txtCustomDirect').value = (cfg.custom?.direct || []).join('\n');
  $('txtCustomProxy').value = (cfg.custom?.proxy || []).join('\n');
  $('txtCustomOffice').value = (cfg.custom?.office || []).join('\n');
  $('txtShareLinks').value = (cfg.share_links || [])
    .map((x) => (typeof x === 'string' ? x : x.uri || ''))
    .filter(Boolean)
    .join('\n');
  renderListeners();
  renderSubs();
}

function renderSimulateResult(result) {
  $('simResult').textContent = JSON.stringify(result, null, 2);
  const card = $('simVisualCard');
  card.classList.remove('hidden');
  card.innerHTML = '';

  const header = document.createElement('div');
  header.innerHTML = `<b>命中层级 ${result.layer || '-'}</b> · ${result.explanation || ''}`;
  card.appendChild(header);

  const grid = document.createElement('div');
  grid.className = 'sim-grid';
  const items = [
    ['命中规则', result.matchedRule || '-'],
    ['出口策略组', result.outboundGroup || '-'],
    ['实际出站网卡', result.effectiveInterface || '-'],
    ['DNS 上游', result.dnsUpstream || '-'],
    ['Sniffer 状态', result.sniffSkipped ? '跳过嗅探 (skip-domain)' : '正常嗅探']
  ];
  for (const [k, v] of items) {
    const kv = document.createElement('div');
    kv.className = 'sim-kv';
    kv.innerHTML = `<small>${k}</small><strong></strong>`;
    kv.querySelector('strong').textContent = v;
    grid.appendChild(kv);
  }
  card.appendChild(grid);
}

async function loadOverviewAndConfig({ fresh = false } = {}) {
  try {
    const [ov, cfgRes, snapRes] = await Promise.all([
      api(fresh ? '/api/overview?fresh=1' : '/api/overview'),
      api('/api/config'),
      api('/api/snapshots')
    ]);
    latestOverview = ov;
    const badge = $('statusBadge');
    badge.textContent = ov.status?.running ? `运行中 (PID ${ov.status.pid})` : '未运行';
    badge.className = `badge ${ov.status?.running ? 'ok' : 'err'}`;
    $('metaSummary').textContent = `出口: ${ov.kernel?.overseasNow || '-'} | 办公: ${ov.kernel?.officeNow || '-'}`;
    $('doctorBox').textContent = JSON.stringify(ov.doctor, null, 2);
    renderStatusStrip(ov);
    syncZashboardUrl(ov);
    fillUiFromConfig(cfgRes.config);

    const snapList = $('snapshotsList');
    snapList.innerHTML = '';
    for (const s of snapRes.snapshots || []) {
      const div = document.createElement('div');
      div.className = 'list-item';
      div.innerHTML = `<span><b>${s.id}</b> <small>${s.reason || ''}</small></span>`;
      const btn = document.createElement('button');
      btn.className = 'btn small';
      btn.textContent = '回滚';
      btn.onclick = async () => {
        try {
          await api('/api/snapshots/rollback', { method: 'POST', body: JSON.stringify({ id: s.id }) });
          showToast(`已回滚至快照 ${s.id} 并热重载`, 'ok');
          loadOverviewAndConfig();
        } catch (e) {
          showToast(`回滚失败: ${e.message}`, 'err');
        }
      };
      div.appendChild(btn);
      snapList.appendChild(div);
    }
  } catch (err) {
    showToast(`加载失败: ${err.message}`, 'err');
  }
}

document.querySelectorAll('.tab').forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    $(`tab-${btn.dataset.tab}`).classList.add('active');
    if (btn.dataset.tab === 'zashboard' && latestOverview) {
      syncZashboardUrl(latestOverview, true);
    }
  };
});

$('btnAddListener').onclick = () => {
  const name = $('newListenerName').value.trim();
  const port = Number($('newListenerPort').value);
  const target = $('newListenerTarget').value || '🏢 办公内网';
  const remark = $('newListenerRemark').value.trim() || 'Web 控制台添加';
  if (!name || !Number.isInteger(port) || port < 1 || port > 65535) {
    return showToast('请输入有效的专道名称和端口 (1-65535)', 'err');
  }
  const dup = (currentConfig.app_listeners || []).some((l) => Number(l.port) === port);
  if (dup) {
    return showToast(`端口 ${port} 已存在，请使用其他端口`, 'err');
  }
  currentConfig.app_listeners.push({ name, port, protocol: 'mixed', target, lock_target: true, remark });
  $('newListenerName').value = '';
  $('newListenerPort').value = '';
  $('newListenerRemark').value = '';
  renderListeners();
};

$('btnAddSub').onclick = () => {
  const type = $('newSubType').value;
  const id = $('newSubId').value.trim();
  const name = $('newSubName').value.trim() || id;
  const source = $('newSubSource').value.trim();
  const prefix = $('newSubPrefix').value.trim();
  if (!id || !/^[a-zA-Z0-9_-]+$/.test(id)) {
    return showToast('请输入有效的订阅 ID（仅支持字母/数字/-/_）', 'err');
  }
  if ((currentConfig.subscriptions || []).some((s) => s.id === id)) {
    return showToast(`订阅 ID ${id} 已存在`, 'err');
  }
  if (!source) {
    return showToast('请输入凭据 ID 或订阅 URL', 'err');
  }
  const item = {
    id,
    name,
    enabled: true,
    interval: 3600,
    ...(prefix ? { prefix } : {}),
    ...(type === 'cred' ? { cred_id: source, field: 'secret' } : { url: source, hasUrl: true })
  };
  currentConfig.subscriptions = currentConfig.subscriptions || [];
  currentConfig.subscriptions.push(item);
  $('newSubId').value = '';
  $('newSubName').value = '';
  $('newSubSource').value = '';
  $('newSubPrefix').value = '';
  renderSubs();
};

document.querySelectorAll('#simSamples .chip').forEach((chip) => {
  chip.onclick = () => {
    $('simTarget').value = chip.dataset.target || '';
    $('simProcess').value = chip.dataset.process || '';
    $('simInPort').value = chip.dataset.inport || '';
    $('btnSimulate').click();
  };
});

$('btnDryRun').onclick = async () => {
  try {
    showToast('正在执行 Stage 1 (-t) + Stage 2 旁路沙箱校验...', 'info');
    const res = await api('/api/config/dry-run', {
      method: 'POST',
      body: JSON.stringify({ config: collectConfigFromUi() })
    });
    showToast(`两级 Dry-Run 全部通过！(${res.summary.providerCount} 个订阅源, ${res.summary.ruleCount} 条规则)`, 'ok');
  } catch (err) {
    showToast(`Dry-Run 拦截: ${err.message}`, 'err');
  }
};

$('btnApply').onclick = async () => {
  try {
    showToast('正在 Dry-Run 校验 → 快照 → 热重载 → 5 秒死人开关自检...', 'info');
    const res = await api('/api/config/apply', {
      method: 'POST',
      body: JSON.stringify({ config: collectConfigFromUi() })
    });
    showToast(`已安全应用并热重载 (快照 ${res.snapshotId}, PID ${res.pid})`, 'ok');
    loadOverviewAndConfig();
  } catch (err) {
    showToast(`安全应用失败: ${err.message}`, 'err');
  }
};

$('btnSimulate').onclick = async () => {
  try {
    const res = await api('/api/simulate', {
      method: 'POST',
      body: JSON.stringify({
        target: $('simTarget').value.trim(),
        process: $('simProcess').value.trim(),
        inPort: $('simInPort').value ? Number($('simInPort').value) : null
      })
    });
    renderSimulateResult(res.result);
  } catch (err) {
    showToast(`模拟失败: ${err.message}`, 'err');
  }
};

$('btnRefreshProviders').onclick = async () => {
  try {
    const ids = (currentConfig?.subscriptions || []).filter((s) => s.enabled !== false).map((s) => s.id);
    if (ids.length === 0) ids.push('sub-main');
    await Promise.all(ids.map((id) => api('/api/providers/refresh', { method: 'POST', body: JSON.stringify({ type: 'proxies', id }) })));
    showToast(`已触发 ${ids.length} 个订阅 Provider 刷新`, 'ok');
    loadOverviewAndConfig();
  } catch (err) {
    showToast(`刷新失败: ${err.message}`, 'err');
  }
};

$('btnUpdateRules').onclick = async () => {
  try {
    showToast('正在更新 4 个 .mrs 规则集与 GeoIP...', 'info');
    await api('/api/providers/refresh', { method: 'POST', body: JSON.stringify({ type: 'rules' }) });
    showToast('规则集更新并热重载完成', 'ok');
    loadOverviewAndConfig();
  } catch (err) {
    showToast(`更新规则集失败: ${err.message}`, 'err');
  }
};

$('btnRefreshDoctor').onclick = () => loadOverviewAndConfig({ fresh: true });

loadOverviewAndConfig();
