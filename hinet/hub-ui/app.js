const $ = (id) => document.getElementById(id);
let currentConfig = null;
let savedConfigSnapshot = null;
let latestOverview = null;
let lastLoadedZashboardUrl = '';
let isDirty = false;

function setDirty(flag) {
  isDirty = Boolean(flag);
  const banner = $('dirtyBanner');
  if (isDirty) banner.classList.remove('hidden');
  else banner.classList.add('hidden');
}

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

function makeKvCard(label, value, statusClass = '') {
  const kv = document.createElement('div');
  kv.className = `sim-kv ${statusClass}`.trim();
  const sm = document.createElement('small');
  sm.textContent = label;
  const st = document.createElement('strong');
  st.textContent = value;
  kv.append(sm, st);
  return kv;
}

function renderStatusStrip(ov) {
  const isSandbox = Boolean(ov.sandbox) || location.port === '29091';
  const sbxBadge = $('sandboxBadge');
  if (isSandbox) sbxBadge.classList.remove('hidden');
  else sbxBadge.classList.add('hidden');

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

function renderDnsStatusCard(summary) {
  const box = $('dnsStatusBox');
  box.innerHTML = '';
  if (!summary) {
    box.appendChild(makeKvCard('运行时 DNS 状态', '暂无 runtime-config.yaml', 'err'));
    return;
  }
  box.appendChild(makeKvCard(
    'direct-nameserver 移除状态',
    summary.directNameserverRemoved ? '已移除（安全）' : '仍存在（需重载）',
    summary.directNameserverRemoved ? 'ok' : 'err'
  ));
  box.appendChild(makeKvCard(
    'DirectHostResolver',
    summary.directNameserverRemoved ? '复用主 Resolver (含 DoH fallback)' : '独立 DirectResolver',
    summary.directNameserverRemoved ? 'ok' : 'err'
  ));
  box.appendChild(makeKvCard('生效 fallback DoH 数量', String(summary.fallbackCount), summary.fallbackCount > 0 ? 'ok' : 'err'));
  box.appendChild(makeKvCard('nameserver-policy 条数', String(summary.policyCount)));
}

function renderDoctorCards(doctor) {
  const box = $('doctorCards');
  box.innerHTML = '';
  if (!doctor) return;
  const procs = doctor.processCounts || {};
  const ports = doctor.ports || {};
  const allPortsUp = Object.values(ports).length > 0 && Object.values(ports).every(Boolean);
  const adapters = doctor.adapters?.adapters || {};

  box.appendChild(makeKvCard('整体体检', doctor.ok ? '全部正常' : `存在 ${doctor.issues?.length || 0} 项异常`, doctor.ok ? 'ok' : 'err'));
  box.appendChild(makeKvCard('内核 PID', doctor.pid ? String(doctor.pid) : '未运行', doctor.running ? 'ok' : 'err'));
  box.appendChild(makeKvCard('进程计数', `内核=${procs.hinetManager ?? '-'} / 桌面=${procs.hinetDesktop ?? '-'}`, (procs.hinetManager ?? 1) <= 1 ? 'ok' : 'err'));
  box.appendChild(makeKvCard('监听端口', allPortsUp ? '全部监听中' : '部分离线', allPortsUp ? 'ok' : 'err'));
  box.appendChild(makeKvCard('三网卡状态', `办公=${adapters.office || '-'} / NET=${adapters.public || '-'} / TUN=${adapters.metaTun || '-'}`, adapters.office === 'Up' && adapters.public === 'Up' ? 'ok' : 'err'));
  box.appendChild(makeKvCard('系统代理', doctor.sysproxy?.skipped ? '沙箱跳过' : (doctor.sysproxy?.enabled ? doctor.sysproxy.server : '未启用')));
  if (Array.isArray(doctor.issues) && doctor.issues.length > 0) {
    box.appendChild(makeKvCard('异常明细', doctor.issues.join(', '), 'err'));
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
    const b = document.createElement('b');
    b.textContent = item.name;
    const sm = document.createElement('small');
    sm.textContent = item.remark ? ` (${item.remark})` : '';
    text.append(b, document.createTextNode(` :${item.port} → ${item.target}`), sm);
    const btn = document.createElement('button');
    btn.className = 'btn small secondary';
    btn.textContent = '移除';
    btn.onclick = () => {
      currentConfig.app_listeners.splice(idx, 1);
      setDirty(true);
      renderListeners();
    };
    div.append(text, btn);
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
    const bName = document.createElement('b');
    bName.textContent = sub.name || sub.id;
    const codeId = document.createElement('code');
    codeId.textContent = sub.id;
    const bCount = document.createElement('b');
    bCount.textContent = String(nodeCount);
    title.append(bName, document.createTextNode(' '), codeId, document.createTextNode(' · 节点数: '), bCount);

    const actions = document.createElement('div');
    actions.className = 'sub-actions';

    const lblEnable = document.createElement('label');
    lblEnable.className = 'hint';
    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.checked = sub.enabled !== false;
    chk.onchange = () => {
      sub.enabled = chk.checked;
      setDirty(true);
    };
    lblEnable.append(chk, document.createTextNode('启用'));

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
      setDirty(true);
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

function splitLines(txt) {
  return String(txt || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}

function collectConfigFromUi() {
  currentConfig.takeover_mode = $('takeoverMode').value;
  currentConfig.profile_mode = $('profileMode').value;
  currentConfig.allow_lan = $('chkAllowLan').checked;
  currentConfig.block_quic_on_proxy = $('chkBlockQuic').checked;
  currentConfig.bypass_processes = splitLines($('txtBypassProcs').value);
  currentConfig.office_processes = splitLines($('txtOfficeProcs').value);
  currentConfig.office_domains = splitLines($('txtOfficeDomains').value);
  currentConfig.feishu_domains = splitLines($('txtFeishuDomains').value);
  currentConfig.custom = {
    direct: splitLines($('txtCustomDirect').value),
    proxy: splitLines($('txtCustomProxy').value),
    office: splitLines($('txtCustomOffice').value)
  };
  currentConfig.share_links = splitLines($('txtShareLinks').value);
  currentConfig.dns = {
    ...(currentConfig.dns || {}),
    public_nameservers: splitLines($('txtPublicDns').value),
    proxy_nameservers: splitLines($('txtProxyDns').value),
    enhanced_mode: $('selEnhancedMode').value,
    respect_rules: $('chkRespectRules').checked,
    listen: $('inpDnsListen').value.trim() || '127.0.0.1:15353'
  };
  currentConfig.tun = {
    ...(currentConfig.tun || {}),
    stack: $('selTunStack').value,
    mtu: Number($('inpTunMtu').value) || 1400,
    auto_route: $('chkTunAutoRoute').checked,
    strict_route: $('chkTunStrictRoute').checked,
    gso: $('chkTunGso').checked,
    dns_hijack: splitLines($('txtTunDnsHijack').value),
    route_exclude_address: splitLines($('txtTunRouteExclude').value)
  };
  currentConfig.sniffer = {
    ...(currentConfig.sniffer || {}),
    enable: $('chkSnifferEnable').checked,
    force_dns_mapping: $('chkSnifferForceDns').checked,
    parse_pure_ip: $('chkSnifferParseIp').checked,
    skip_domains: splitLines($('txtSnifferSkip').value)
  };
  return currentConfig;
}

function fillUiFromConfig(cfg) {
  currentConfig = cfg;
  savedConfigSnapshot = structuredClone(cfg);
  $('takeoverMode').value = cfg.takeover_mode || 'tun';
  $('profileMode').value = cfg.profile_mode || 'company_direct';
  $('chkAllowLan').checked = Boolean(cfg.allow_lan);
  $('chkBlockQuic').checked = Boolean(cfg.block_quic_on_proxy);
  $('txtBypassProcs').value = (cfg.bypass_processes || []).join('\n');
  $('txtOfficeProcs').value = (cfg.office_processes || []).join('\n');
  $('txtOfficeDomains').value = (cfg.office_domains || []).join('\n');
  $('txtFeishuDomains').value = (cfg.feishu_domains || []).join('\n');
  $('officeDomainCount').textContent = `办公 ${(cfg.office_domains || []).length}`;
  $('feishuDomainCount').textContent = `飞书 ${(cfg.feishu_domains || []).length}`;
  $('txtCustomDirect').value = (cfg.custom?.direct || []).join('\n');
  $('txtCustomProxy').value = (cfg.custom?.proxy || []).join('\n');
  $('txtCustomOffice').value = (cfg.custom?.office || []).join('\n');
  $('txtShareLinks').value = (cfg.share_links || [])
    .map((x) => (typeof x === 'string' ? x : x.uri || ''))
    .filter(Boolean)
    .join('\n');

  $('txtPublicDns').value = (cfg.dns?.public_nameservers || []).join('\n');
  $('txtProxyDns').value = (cfg.dns?.proxy_nameservers || []).join('\n');
  $('selEnhancedMode').value = cfg.dns?.enhanced_mode || 'redir-host';
  $('chkRespectRules').checked = cfg.dns?.respect_rules !== false;
  $('inpDnsListen').value = cfg.dns?.listen || '127.0.0.1:15353';

  $('selTunStack').value = cfg.tun?.stack || 'gvisor';
  $('inpTunMtu').value = cfg.tun?.mtu || 1400;
  $('chkTunAutoRoute').checked = cfg.tun?.auto_route !== false;
  $('chkTunStrictRoute').checked = Boolean(cfg.tun?.strict_route);
  $('chkTunGso').checked = Boolean(cfg.tun?.gso);
  $('txtTunDnsHijack').value = (cfg.tun?.dns_hijack || []).join('\n');
  $('txtTunRouteExclude').value = (cfg.tun?.route_exclude_address || []).join('\n');

  $('chkSnifferEnable').checked = cfg.sniffer?.enable !== false;
  $('chkSnifferForceDns').checked = cfg.sniffer?.force_dns_mapping !== false;
  $('chkSnifferParseIp').checked = cfg.sniffer?.parse_pure_ip !== false;
  $('txtSnifferSkip').value = (cfg.sniffer?.skip_domains || []).join('\n');

  setDirty(false);
  renderListeners();
  renderSubs();
}

function renderSimulateResult(result, live = null) {
  $('simResult').textContent = JSON.stringify(live ? { offline: result, live } : result, null, 2);
  const card = $('simVisualCard');
  card.classList.remove('hidden');
  card.innerHTML = '';

  const header = document.createElement('div');
  const b = document.createElement('b');
  b.textContent = `命中层级 ${result.layer || '-'}`;
  header.append(b, document.createTextNode(` · ${result.explanation || ''}`));
  card.appendChild(header);

  const grid = document.createElement('div');
  grid.className = 'sim-grid';
  grid.append(
    makeKvCard('归一化目标', result.normalizedTarget || '-'),
    makeKvCard('命中规则', result.matchedRule || '-'),
    makeKvCard('出口策略组', result.outboundGroup || '-'),
    makeKvCard('实际出站网卡', result.effectiveInterface || '-'),
    makeKvCard('DNS 上游', result.dnsUpstream || '-'),
    makeKvCard('Sniffer 状态', result.sniffSkipped ? '跳过嗅探 (skip-domain)' : '正常嗅探')
  );
  if (live) {
    grid.append(
      makeKvCard('实测 DNS IP', (live.dnsAnswers || []).join(', ') || '-', live.poisonedWarning ? 'err' : 'ok'),
      makeKvCard('实测 HTTP / IP', `${live.httpCode ?? '-'} / ${live.remoteIp ?? '-'}`, live.poisonedWarning ? 'err' : 'ok'),
      makeKvCard('TLS / 总耗时', `${live.tlsTimeSec ?? '-'}s / ${live.totalTimeSec ?? '-'}s`),
      makeKvCard('防投毒状态', live.poisonedWarning ? '⚠️ 命中黑洞 IP' : '正常', live.poisonedWarning ? 'err' : 'ok'),
      makeKvCard('内核命中日志', live.matchedLogLine || (live.errors?.length ? live.errors.join('; ') : '无日志记录'))
    );
  }
  card.appendChild(grid);
}

function renderVerifyReport(res) {
  const box = $('verifyReportBox');
  box.innerHTML = '';

  const summary = document.createElement('div');
  summary.className = 'sim-grid mb-12';
  summary.append(
    makeKvCard('离线全量', `${res.offline.passed}/${res.offline.total} 通过`, res.offline.failed === 0 ? 'ok' : 'err'),
    makeKvCard('依赖 .mrs 用例', String(res.offline.mrsDependentCount || 0)),
    makeKvCard('耗时', `${res.durationMs ?? '-'} ms`)
  );
  if (res.live) {
    summary.appendChild(makeKvCard('真机 --live 实测', `${res.live.passed}/${res.live.total} 通过 (跳过 ${res.live.skipped || 0})`, res.live.failed === 0 ? 'ok' : 'err'));
  } else if (res.sandboxSkippedLive) {
    summary.appendChild(makeKvCard('真机实测', '沙箱模式自动跳过 --live', 'ok'));
  }
  box.appendChild(summary);

  const table = document.createElement('table');
  table.className = 'data-table';
  const thead = document.createElement('thead');
  thead.innerHTML = '<tr><th>#</th><th>分类</th><th>通过</th><th>总计</th><th>失败</th></tr>';
  table.appendChild(thead);
  const tbody = document.createElement('tbody');
  let idx = 1;
  for (const [cat, st] of Object.entries(res.offline.byCategory || {})) {
    const tr = document.createElement('tr');
    for (const val of [idx++, cat, st.passed, st.total, st.failed]) {
      const td = document.createElement('td');
      td.textContent = String(val);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  box.appendChild(table);

  const failures = [
    ...(res.offline.details || []).filter((d) => !d.ok).map((d) => `[离线] ${d.id}: ${(d.mismatches || []).join('; ')}`),
    ...((res.live?.details || []).filter((d) => !d.ok).map((d) => `[真机] ${d.id}: ${(d.errors || []).join('; ')}`))
  ];
  if (failures.length > 0) {
    const pre = document.createElement('pre');
    pre.className = 'codebox mt-8';
    pre.textContent = failures.join('\n');
    box.appendChild(pre);
  }
}

function renderConnectionsSummary(data) {
  const box = $('connsSummaryBox');
  box.innerHTML = '';

  const info = document.createElement('div');
  info.className = 'hint mb-12';
  info.textContent = `当前活跃连接总数: ${data.totalConnections}（展示前 ${data.connections.length} 条）| 异常告警日志: ${data.warningLogs.length} 条`;
  box.appendChild(info);

  const table = document.createElement('table');
  table.className = 'data-table';
  table.innerHTML = '<thead><tr><th>#</th><th>目标主机</th><th>进程</th><th>命中规则</th><th>策略链</th><th>快捷加白名单</th></tr></thead>';
  const tbody = document.createElement('tbody');

  data.connections.forEach((c, i) => {
    const tr = document.createElement('tr');
    const hostVal = c.host && c.host !== '-' ? c.host : c.destinationIP;
    for (const txt of [String(i + 1), hostVal, c.process, `${c.rule}${c.rulePayload ? `(${c.rulePayload})` : ''}`, (c.chains || []).join(' > ')]) {
      const td = document.createElement('td');
      td.textContent = txt;
      tr.appendChild(td);
    }
    const tdAct = document.createElement('td');
    const actBox = document.createElement('div');
    actBox.className = 'sub-actions';
    for (const [label, bucket, elId] of [['+直连', 'direct', 'txtCustomDirect'], ['+代理', 'proxy', 'txtCustomProxy'], ['+办公', 'office', 'txtCustomOffice']]) {
      const b = document.createElement('button');
      b.className = 'btn small secondary';
      b.textContent = label;
      b.onclick = () => {
        if (!hostVal || hostVal === '-') return;
        const lines = splitLines($(elId).value);
        if (!lines.includes(hostVal)) {
          lines.push(hostVal);
          $(elId).value = lines.join('\n');
          currentConfig.custom = currentConfig.custom || {};
          currentConfig.custom[bucket] = lines;
          setDirty(true);
          showToast(`已将 ${hostVal} 加入 custom.${bucket}（未保存）`, 'info');
        }
      };
      actBox.appendChild(b);
    }
    tdAct.appendChild(actBox);
    tr.appendChild(tdAct);
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  box.appendChild(table);

  if (data.warningLogs.length > 0 || data.recentLogs.length > 0) {
    const details = document.createElement('details');
    details.className = 'raw-details';
    const sum = document.createElement('summary');
    sum.textContent = `查看异常告警 (${data.warningLogs.length}) 与最近日志 (${data.recentLogs.length})`;
    const pre = document.createElement('pre');
    pre.className = 'codebox';
    pre.textContent = [...data.warningLogs, '--- 最近日志 ---', ...data.recentLogs].join('\n');
    details.append(sum, pre);
    box.appendChild(details);
  }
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
    renderDnsStatusCard(ov.runtimeDnsSummary);
    renderDoctorCards(ov.doctor);
    syncZashboardUrl(ov);
    fillUiFromConfig(cfgRes.config);

    const snapList = $('snapshotsList');
    snapList.innerHTML = '';
    for (const s of snapRes.snapshots || []) {
      const div = document.createElement('div');
      div.className = 'list-item';
      const sp = document.createElement('span');
      const b = document.createElement('b');
      b.textContent = s.id;
      const sm = document.createElement('small');
      sm.textContent = ` ${s.reason || ''}`;
      sp.append(b, sm);
      const btn = document.createElement('button');
      btn.className = 'btn small';
      btn.textContent = '回滚';
      btn.onclick = async () => {
        try {
          await api('/api/snapshots/rollback', { method: 'POST', body: JSON.stringify({ id: s.id }) });
          showToast(`已回滚至快照 ${s.id} 并热重载`, 'ok');
          loadOverviewAndConfig({ fresh: true });
        } catch (e) {
          showToast(`回滚失败: ${e.message}`, 'err');
        }
      };
      div.append(sp, btn);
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

[
  'takeoverMode', 'profileMode', 'chkAllowLan', 'chkBlockQuic',
  'txtBypassProcs', 'txtOfficeProcs', 'txtOfficeDomains', 'txtFeishuDomains',
  'txtCustomDirect', 'txtCustomProxy', 'txtCustomOffice', 'txtShareLinks',
  'txtPublicDns', 'txtProxyDns', 'selEnhancedMode', 'chkRespectRules', 'inpDnsListen',
  'selTunStack', 'inpTunMtu', 'chkTunAutoRoute', 'chkTunStrictRoute', 'chkTunGso',
  'txtTunDnsHijack', 'txtTunRouteExclude',
  'chkSnifferEnable', 'chkSnifferForceDns', 'chkSnifferParseIp', 'txtSnifferSkip'
].forEach((id) => {
  const el = $(id);
  if (el) el.addEventListener('input', () => setDirty(true));
  if (el && (el.tagName === 'SELECT' || el.type === 'checkbox')) {
    el.addEventListener('change', () => setDirty(true));
  }
});

$('btnDiscardChanges').onclick = () => {
  if (savedConfigSnapshot) {
    fillUiFromConfig(structuredClone(savedConfigSnapshot));
    showToast('已放弃未保存修改', 'info');
  }
};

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
  setDirty(true);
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
  setDirty(true);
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
    loadOverviewAndConfig({ fresh: true });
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

$('btnProbeLive').onclick = async () => {
  try {
    showToast('正在执行真机 DNS 查询与实际连通探针...', 'info');
    const res = await api('/api/probe', {
      method: 'POST',
      body: JSON.stringify({
        target: $('simTarget').value.trim(),
        process: $('simProcess').value.trim(),
        inPort: $('simInPort').value ? Number($('simInPort').value) : null,
        mode: $('probeMode').value
      })
    });
    renderSimulateResult(res.offline, res.live);
    showToast(res.live?.poisonedWarning ? '⚠️ 检测到 DNS 投毒风险' : '真机探针实测完成', res.live?.poisonedWarning ? 'err' : 'ok');
  } catch (err) {
    showToast(`真机探针失败: ${err.message}`, 'err');
  }
};

async function runVerifySuite(live) {
  try {
    showToast(live ? '正在运行全场景真机实测验收（可能需要 15-30s）...' : '正在运行离线全量验证...', 'info');
    const res = await api('/api/verify', {
      method: 'POST',
      body: JSON.stringify({ live, category: $('verifyCategory').value })
    });
    renderVerifyReport(res);
    showToast(res.ok ? '全场景验收套件全部通过！' : '验收套件存在失败项，请查看明细', res.ok ? 'ok' : 'err');
  } catch (err) {
    showToast(`验收运行失败: ${err.message}`, 'err');
  }
}

$('btnRunVerifyOffline').onclick = () => runVerifySuite(false);
$('btnRunVerifyLive').onclick = () => runVerifySuite(true);

$('btnRefreshConns').onclick = async () => {
  try {
    const res = await api('/api/connections/summary');
    renderConnectionsSummary(res);
  } catch (err) {
    showToast(`获取连接摘要失败: ${err.message}`, 'err');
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
    loadOverviewAndConfig({ fresh: true });
  } catch (err) {
    showToast(`更新规则集失败: ${err.message}`, 'err');
  }
};

$('btnRefreshDoctor').onclick = () => loadOverviewAndConfig({ fresh: true });

loadOverviewAndConfig();
