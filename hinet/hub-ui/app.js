const $ = (id) => document.getElementById(id);
let currentConfig = null;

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

function renderListeners() {
  const list = $('appListenersList');
  list.innerHTML = '';
  for (const [idx, item] of (currentConfig.app_listeners || []).entries()) {
    const div = document.createElement('div');
    div.className = 'list-item';
    div.innerHTML = `<span><b>${item.name}</b> :${item.port} → ${item.target} <small>(${item.remark || ''})</small></span>`;
    const btn = document.createElement('button');
    btn.className = 'btn small secondary';
    btn.textContent = '移除';
    btn.onclick = () => {
      currentConfig.app_listeners.splice(idx, 1);
      renderListeners();
    };
    div.appendChild(btn);
    list.appendChild(div);
  }
}

function renderSubs() {
  const list = $('subsList');
  list.innerHTML = '';
  for (const sub of currentConfig.subscriptions || []) {
    const div = document.createElement('div');
    div.className = 'list-item';
    const srcText = sub.cred_id ? `凭据: ${sub.cred_id}` : (sub.hasUrl ? '自定义 URL (已脱敏)' : '未配置源');
    div.innerHTML = `<span><b>${sub.name}</b> (${sub.id}) — ${srcText}</span>`;
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.checked = sub.enabled !== false;
    chk.onchange = () => { sub.enabled = chk.checked; };
    div.appendChild(chk);
    list.appendChild(div);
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

async function loadOverviewAndConfig() {
  try {
    const [ov, cfgRes, snapRes] = await Promise.all([
      api('/api/overview'),
      api('/api/config'),
      api('/api/snapshots')
    ]);
    const badge = $('statusBadge');
    badge.textContent = ov.status?.running ? `运行中 (PID ${ov.status.pid})` : '未运行';
    badge.className = `badge ${ov.status?.running ? 'ok' : 'err'}`;
    $('metaSummary').textContent = `出口: ${ov.kernel?.overseasNow || '-'} | 办公: ${ov.kernel?.officeNow || '-'}`;
    $('doctorBox').textContent = JSON.stringify(ov.doctor, null, 2);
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
  };
});

$('btnAddListener').onclick = () => {
  const name = $('newListenerName').value.trim();
  const port = Number($('newListenerPort').value);
  const target = $('newListenerTarget').value.trim() || '🏢 办公内网';
  if (!name || !Number.isInteger(port) || port < 1 || port > 65535) {
    return showToast('请输入有效的专道名称和端口 (1-65535)', 'err');
  }
  currentConfig.app_listeners.push({ name, port, protocol: 'mixed', target, lock_target: true, remark: 'Web 控制台添加' });
  $('newListenerName').value = '';
  $('newListenerPort').value = '';
  renderListeners();
};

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
    $('simResult').textContent = JSON.stringify(res.result, null, 2);
  } catch (err) {
    showToast(`模拟失败: ${err.message}`, 'err');
  }
};

$('btnRefreshProviders').onclick = async () => {
  try {
    await api('/api/providers/refresh', { method: 'POST', body: JSON.stringify({ type: 'proxies', id: 'sub-main' }) });
    showToast('已触发内核订阅 Provider 刷新', 'ok');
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

$('btnRefreshDoctor').onclick = loadOverviewAndConfig;

loadOverviewAndConfig();
