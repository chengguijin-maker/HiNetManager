#!/usr/bin/env node
/**
 * HiNetManager 配置生成器 v2.0 (GPL-3.0)
 *
 * - 使用标准 `yaml` 库读写 hinet-rules.yaml 与输出 runtime-config.yaml
 * - 原生 `proxy-providers` + `share_links` (ConvertsV2Ray) + HTTP `rule-providers` (.mrs)
 * - 防 GFW 黄金参数、微软 NCSI 白名单、双场景 DNS 自洽、P1–P6 规则与流量模拟器
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const RULE_PROVIDER_DEFS = [
  {
    id: 'gfw',
    behavior: 'domain',
    url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/gfw.mrs'
  },
  {
    id: 'cn-domain',
    behavior: 'domain',
    url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs'
  },
  {
    id: 'cn-ip',
    behavior: 'ipcidr',
    url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs'
  },
  {
    id: 'private-domain',
    behavior: 'domain',
    url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs'
  }
];

const NCSI_DOMAINS = ['msftconnecttest.com', 'msftncsi.com'];

export function getDefaultPaths() {
  const devCache = process.env.DEV_CACHE?.trim() || path.join(os.homedir(), '.cache');
  const devTmp = process.env.DEV_TMP?.trim() || os.tmpdir();
  const agentsRoot = process.env.AGENTS_ROOT?.trim() || '';
  const appCache = path.join(devCache, 'HiNetManager');

  return {
    devCache,
    devTmp,
    agentsRoot,
    appCache,
    rulesFile: path.join(__dirname, 'hinet-rules.yaml'),
    uiDir: path.join(appCache, 'ui'),
    rulesDir: path.join(appCache, 'rules'),
    providersDir: path.join(appCache, 'providers'),
    cnIpFile: path.join(appCache, 'rules', 'cn-ip.mrs'),
    cnDomainFile: path.join(appCache, 'rules', 'cn-domain.mrs'),
    subCacheFile: path.join(appCache, 'sub-cache.yaml')
  };
}

function printHelp() {
  const defaults = getDefaultPaths();
  console.log(`用法: node hinet/gen-config.mjs [选项]

选项:
  --platform <wsl|windows>  目标运行平台（Windows 默认 windows，Linux 默认 wsl）
  --port-ctl <host:port>    External Controller 地址（默认: 127.0.0.1:19090）
  --port-mixed <port>       Mixed 通用代理端口（默认: 17890）
  --port-office <port>      Office 专用混合端口（默认: 17820）
  --ui-dir <path>           WebUI 静态资源目录（默认: ${defaults.uiDir}）
  --rules <path>            外部规则 YAML 路径（默认: ${defaults.rulesFile}）
  --rules-dir <path>        规则集(.mrs)缓存目录（默认: ${defaults.rulesDir}）
  --providers-dir <path>    订阅 Provider 缓存目录（默认: ${defaults.providersDir}）
  --cn-ip <path>            兼容参数：大陆 IP 规则集(.mrs)路径
  --cn-domain <path>        兼容参数：大陆域名规则集(.mrs)路径
  --secret <str>            Controller API 密钥（默认: 空）
  --sub-cred <cred-id>      覆盖凭据 ID（默认读取 hinet-rules.yaml）
  --cred-field <field>      凭据字段名（默认: secret）
  --sub-file <path>         兼容参数：从本地 YAML 文件导入单一 provider
  --no-sub                  禁用订阅拉取（用于生成无敏感示例配置）
  --net-config <path>       指定 hi-duo-net config.json 路径
  --office-if <name>        显式覆盖办公网接口名
  --public-if <name>        显式覆盖公网接口名
  --office-dns <ip,ip>      显式覆盖办公 DNS（逗号分隔）
  --skip-adapter-probe      跳过 Windows 在线网卡探测
  --out <path>              输出 YAML 文件路径（不传则输出到 stdout）
  --json                    以 JSON 格式输出配置摘要
  --help, -h                显示帮助信息`);
}

function parsePort(raw, label) {
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`无效 ${label} 端口: ${raw}`);
  }
  return port;
}

function normalizeControllerAddr(raw) {
  const val = String(raw || '').trim();
  if (!val) throw new Error('--port-ctl 不能为空');
  if (/^\d+$/.test(val)) {
    return `127.0.0.1:${parsePort(val, 'port-ctl')}`;
  }
  const idx = val.lastIndexOf(':');
  if (idx <= 0) {
    throw new Error(`无效 --port-ctl 格式（应为 host:port 或 port）: ${val}`);
  }
  const host = val.slice(0, idx);
  const port = parsePort(val.slice(idx + 1), 'port-ctl');
  return `${host}:${port}`;
}

export function applyPortOffset(addr, offset) {
  const delta = Number(offset) || 0;
  if (!delta) return addr;
  if (typeof addr === 'number') {
    const p = addr + delta;
    if (p < 1 || p > 65535) throw new Error(`端口偏移越界: ${addr} + ${delta}`);
    return p;
  }
  const val = String(addr || '').trim();
  if (/^\d+$/.test(val)) {
    const p = Number(val) + delta;
    if (p < 1 || p > 65535) throw new Error(`端口偏移越界: ${val} + ${delta}`);
    return p;
  }
  const idx = val.lastIndexOf(':');
  if (idx <= 0) return addr;
  const host = val.slice(0, idx);
  const basePort = Number(val.slice(idx + 1));
  if (!Number.isInteger(basePort)) return addr;
  const nextPort = basePort + delta;
  if (nextPort < 1 || nextPort > 65535) throw new Error(`端口偏移越界: ${val} + ${delta}`);
  return `${host}:${nextPort}`;
}

export function parseGenArgs(argv) {
  const defaults = getDefaultPaths();
  const opts = {
    platform: process.platform === 'win32' ? 'windows' : 'wsl',
    portCtl: '127.0.0.1:19090',
    portMixed: 17890,
    portOffice: 17820,
    uiDir: defaults.uiDir,
    rulesFile: defaults.rulesFile,
    rulesDir: defaults.rulesDir,
    providersDir: defaults.providersDir,
    cnIpFile: null,
    cnDomainFile: null,
    subCacheFile: defaults.subCacheFile,
    secret: '',
    subCred: null,
    credField: null,
    subFile: null,
    noSub: false,
    netConfig: process.env.HI_NET_CONFIG_PATH?.trim() || null,
    officeIf: null,
    publicIf: null,
    officeDns: null,
    skipAdapterProbe: false,
    portOffset: 0,
    forceDisableTun: false,
    json: false,
    out: null,
    help: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`参数 ${arg} 缺少值`);
      return argv[++i];
    };

    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--platform') {
      const p = next().toLowerCase();
      if (p !== 'wsl' && p !== 'windows') throw new Error(`不支持的平台: ${p}（仅支持 wsl|windows）`);
      opts.platform = p;
    } else if (arg === '--port-ctl') opts.portCtl = normalizeControllerAddr(next());
    else if (arg === '--port-mixed') opts.portMixed = parsePort(next(), 'port-mixed');
    else if (arg === '--port-office') opts.portOffice = parsePort(next(), 'port-office');
    else if (arg === '--ui-dir') opts.uiDir = next().trim();
    else if (arg === '--rules') opts.rulesFile = path.resolve(next());
    else if (arg === '--rules-dir') opts.rulesDir = next().trim();
    else if (arg === '--providers-dir') opts.providersDir = next().trim();
    else if (arg === '--cn-ip') opts.cnIpFile = next().trim();
    else if (arg === '--cn-domain') opts.cnDomainFile = next().trim();
    else if (arg === '--secret') opts.secret = next();
    else if (arg === '--sub-cred') opts.subCred = next();
    else if (arg === '--cred-field') opts.credField = next();
    else if (arg === '--sub-file') opts.subFile = path.resolve(next());
    else if (arg === '--no-sub') opts.noSub = true;
    else if (arg === '--net-config') opts.netConfig = path.resolve(next());
    else if (arg === '--office-if') opts.officeIf = next();
    else if (arg === '--public-if') opts.publicIf = next();
    else if (arg === '--office-dns') opts.officeDns = next().split(',').map((s) => s.trim()).filter(Boolean);
    else if (arg === '--skip-adapter-probe') opts.skipAdapterProbe = true;
    else if (arg === '--port-offset') opts.portOffset = Number(next()) || 0;
    else if (arg === '--force-disable-tun') opts.forceDisableTun = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--out') opts.out = path.resolve(next());
    else throw new Error(`未知参数: ${arg}`);
  }
  return opts;
}

/**
 * 使用标准 `yaml` 库解析并规范化外部 hinet-rules.yaml（完全兼容旧字段）。
 */
export function loadRulesFile(rulesPath) {
  if (!fs.existsSync(rulesPath)) {
    throw new Error(`未找到外部规则文件: ${rulesPath}`);
  }
  const parsed = YAML.parse(fs.readFileSync(rulesPath, 'utf8')) || {};

  // 兼容旧 overseas_default -> profile_mode
  let profileMode = parsed.profile_mode;
  if (!profileMode) {
    profileMode = String(parsed.overseas_default || 'direct').toLowerCase() === 'direct'
      ? 'company_direct'
      : 'cn_anti_gfw';
  }
  if (!['company_direct', 'cn_anti_gfw'].includes(profileMode)) {
    throw new Error(`无效 profile_mode: ${profileMode}（仅支持 company_direct | cn_anti_gfw）`);
  }

  let takeoverMode = parsed.takeover_mode;
  if (!takeoverMode) {
    takeoverMode = parsed.tun?.enable === false ? 'port_only' : 'tun';
  }
  if (!['tun', 'system_proxy', 'port_only'].includes(takeoverMode)) {
    throw new Error(`无效 takeover_mode: ${takeoverMode}（仅支持 tun | system_proxy | port_only）`);
  }

  // 兼容旧 subscription -> subscriptions[]
  let subscriptions = [];
  if (Array.isArray(parsed.subscriptions)) {
    subscriptions = parsed.subscriptions.map((s, idx) => ({
      id: String(s?.id || `sub-${idx + 1}`),
      name: String(s?.name || s?.id || `订阅 ${idx + 1}`),
      enabled: s?.enabled !== false,
      cred_id: s?.cred_id ? String(s.cred_id) : '',
      field: String(s?.field || 'secret'),
      url: s?.url ? String(s.url) : '',
      interval: Number(s?.interval) || 3600,
      prefix: s?.prefix ? String(s.prefix) : ''
    }));
  } else if (parsed.subscription && typeof parsed.subscription === 'object') {
    subscriptions = [{
      id: 'sub-main',
      name: '主订阅',
      enabled: parsed.subscription.enabled !== false,
      cred_id: String(parsed.subscription.cred_id || ''),
      field: String(parsed.subscription.field || 'secret'),
      url: parsed.subscription.url ? String(parsed.subscription.url) : '',
      interval: 3600,
      prefix: ''
    }];
  }

  // 兼容旧 extra_office_listeners -> app_listeners[]
  let appListeners = [];
  if (Array.isArray(parsed.app_listeners)) {
    appListeners = parsed.app_listeners.map((item) => ({
      name: String(item?.name || ''),
      port: Number(item?.port),
      protocol: String(item?.protocol || 'mixed'),
      target: String(item?.target || '🏢 办公内网'),
      lock_target: item?.lock_target !== false,
      remark: String(item?.remark || '')
    }));
  } else if (Array.isArray(parsed.extra_office_listeners)) {
    appListeners = parsed.extra_office_listeners.map((item) => ({
      name: String(item?.name || ''),
      port: Number(item?.port),
      protocol: 'mixed',
      target: item?.direct_only ? '🏢 办公内网' : '🏢 办公出口',
      lock_target: Boolean(item?.direct_only),
      remark: '飞书 / lark-cli 纯办公内网专道'
    }));
  }

  const defaultExcludes = [
    '127.0.0.0/8',
    '192.168.0.0/16',
    '10.0.0.0/8',
    '172.16.0.0/12',
    '100.64.0.0/10',
    '224.0.0.0/4',
    '255.255.255.255/32'
  ];
  const rawExcludes = Array.isArray(parsed.tun?.route_exclude_address)
    ? parsed.tun.route_exclude_address
    : defaultExcludes;

  return {
    takeover_mode: takeoverMode,
    profile_mode: profileMode,
    block_quic_on_proxy: Boolean(parsed.block_quic_on_proxy),
    allow_lan: parsed.allow_lan !== undefined ? Boolean(parsed.allow_lan) : true,
    subscriptions,
    share_links: Array.isArray(parsed.share_links) ? parsed.share_links : [],
    dns: {
      enhanced_mode: String(parsed.dns?.enhanced_mode || 'redir-host'),
      respect_rules: parsed.dns?.respect_rules !== false,
      listen: String(parsed.dns?.listen || '127.0.0.1:15353'),
      public_nameservers: Array.isArray(parsed.dns?.public_nameservers) && parsed.dns.public_nameservers.length > 0
        ? parsed.dns.public_nameservers.map(String)
        : ['223.5.5.5', '119.29.29.29'],
      proxy_nameservers: Array.isArray(parsed.dns?.proxy_nameservers) && parsed.dns.proxy_nameservers.length > 0
        ? parsed.dns.proxy_nameservers.map(String)
        : ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query']
    },
    sniffer: {
      enable: parsed.sniffer?.enable !== false,
      force_dns_mapping: parsed.sniffer?.force_dns_mapping !== false,
      parse_pure_ip: parsed.sniffer?.parse_pure_ip !== false,
      skip_domains: Array.isArray(parsed.sniffer?.skip_domains)
        ? parsed.sniffer.skip_domains.map(String)
        : ['Mijia Cloud', '+.hisense.com', '+.hisense.ad']
    },
    tun: {
      enable: takeoverMode === 'tun',
      stack: String(parsed.tun?.stack || 'gvisor'),
      mtu: Number(parsed.tun?.mtu) || 1400,
      gso: Boolean(parsed.tun?.gso),
      auto_route: parsed.tun?.auto_route !== false,
      auto_detect_interface: Boolean(parsed.tun?.auto_detect_interface),
      strict_route: Boolean(parsed.tun?.strict_route),
      dns_hijack: Array.isArray(parsed.tun?.dns_hijack) ? parsed.tun.dns_hijack.map(String) : ['any:53'],
      route_exclude_address: [...new Set([...rawExcludes.map(String), '224.0.0.0/4', '255.255.255.255/32'])]
    },
    bypass_processes: Array.isArray(parsed.bypass_processes) ? parsed.bypass_processes.map(String) : [],
    office_processes: Array.isArray(parsed.office_processes) ? parsed.office_processes.map(String) : [],
    office_domains: Array.isArray(parsed.office_domains) ? parsed.office_domains.map(String) : [],
    feishu_domains: Array.isArray(parsed.feishu_domains) ? parsed.feishu_domains.map(String) : [],
    custom: {
      direct: Array.isArray(parsed.custom?.direct) ? parsed.custom.direct.map(String) : [],
      proxy: Array.isArray(parsed.custom?.proxy) ? parsed.custom.proxy.map(String) : [],
      office: Array.isArray(parsed.custom?.office) ? parsed.custom.office.map(String) : []
    },
    app_listeners: appListeners
  };
}

function resolveOptionalNetConfig(opts, defaults) {
  const candidates = [];
  if (opts.netConfig) candidates.push(opts.netConfig);
  candidates.push(path.join(defaults.devTmp, 'hi-duo-net', 'config.json'));
  if (defaults.agentsRoot) {
    candidates.push(path.join(defaults.agentsRoot, 'skills', 'hi-duo-net', 'config', 'config.json'));
  }
  for (const p of candidates) {
    if (p && fs.existsSync(p)) return p;
  }
  return null;
}

function probeWindowsUpAdapters() {
  const psExe = process.platform === 'win32'
    ? 'powershell'
    : '/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe';
  if (process.platform !== 'win32' && !fs.existsSync(psExe)) {
    return null;
  }
  const res = spawnSync(
    psExe,
    ['-NoProfile', '-Command', "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty Name"],
    { encoding: 'utf8', windowsHide: true, timeout: 6000 }
  );
  if (res.status !== 0) return null;
  const names = (res.stdout || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  return names.length > 0 ? names : null;
}

export function loadNetworkFacts(opts, defaults = getDefaultPaths()) {
  const netConfigPath = resolveOptionalNetConfig(opts, defaults);
  const cfg = netConfigPath ? JSON.parse(fs.readFileSync(netConfigPath, 'utf8')) : {};

  const winOfficeIf = cfg.office_adapter_alias || cfg.office?.alias_hint || '办公';
  const winPublicIf = cfg.public_adapter_alias || cfg.public?.alias_hint || 'NET';

  const defaultOfficeIf = opts.platform === 'wsl' ? 'eth0' : winOfficeIf;
  const defaultPublicIf = opts.platform === 'wsl' ? 'eth1' : winPublicIf;

  const officeIf = opts.officeIf || defaultOfficeIf;
  const publicIf = opts.publicIf || defaultPublicIf;

  let officeDns = [];
  if (Array.isArray(opts.officeDns) && opts.officeDns.length > 0) {
    officeDns = opts.officeDns;
  } else {
    const rawOfficeDns = Array.isArray(cfg.office_dns) && cfg.office_dns.length > 0
      ? cfg.office_dns
      : (Array.isArray(cfg.office_dns_fallback) ? cfg.office_dns_fallback : []);
    const preferred172 = rawOfficeDns.filter((ip) => typeof ip === 'string' && ip.startsWith('172.16.'));
    officeDns = (preferred172.length > 0 ? preferred172 : rawOfficeDns)
      .filter((ip) => typeof ip === 'string' && ip.trim())
      .slice(0, 3);
  }

  let degradedSingleNic = false;
  if (opts.platform === 'windows' && !opts.skipAdapterProbe) {
    const upAdapters = probeWindowsUpAdapters();
    if (upAdapters && !upAdapters.some((a) => a.toLowerCase() === officeIf.toLowerCase())) {
      degradedSingleNic = true;
      officeDns = [];
      console.error(`[warn] 未检测到在线办公网卡 "${officeIf}"（当前在线: ${upAdapters.join(', ')}），已自动降级为单网卡模式`);
    }
  }

  return {
    netConfigPath,
    officeIf,
    publicIf,
    officeDns,
    degradedSingleNic
  };
}

function readSubscriptionUrlFromCred(credId, fieldName, defaults) {
  if (!defaults.agentsRoot) {
    throw new Error('未设置 AGENTS_ROOT 环境变量，无法定位 device-ctx.mjs 读取凭据');
  }
  const deviceCtxBin = path.join(defaults.agentsRoot, 'skills', 'common', 'hi-runtime', 'bin', 'device-ctx.mjs');
  if (!fs.existsSync(deviceCtxBin)) {
    throw new Error(`未找到 device-ctx 工具: ${deviceCtxBin}`);
  }
  const res = spawnSync(process.execPath, [deviceCtxBin, 'cred-get', credId, '--field', fieldName], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 15000
  });
  if (res.status !== 0) {
    throw new Error(`读取凭据 ${credId} 失败 (exit=${res.status})`);
  }
  const url = (res.stdout || '').trim();
  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    throw new Error(`凭据 ${credId}.${fieldName} 不是有效 HTTP(S) URL`);
  }
  return url;
}

function formatCustomRule(entry, targetGroup) {
  const val = String(entry || '').trim();
  if (!val) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(val)) {
    return `IP-CIDR,${val},${targetGroup},no-resolve`;
  }
  if (val.includes(':') && val.includes('/')) {
    return `IP-CIDR6,${val},${targetGroup},no-resolve`;
  }
  const domain = val.replace(/^\+?\.?/, '');
  return domain ? `DOMAIN-SUFFIX,${domain},${targetGroup}` : null;
}

function resolveProviders(opts, facts, rulesCfg, defaults) {
  const proxyProviders = {};
  const providerErrors = [];

  if (opts.noSub) {
    return { proxyProviders, providerErrors };
  }

  if (opts.subFile) {
    if (!fs.existsSync(opts.subFile)) throw new Error(`未找到订阅文件: ${opts.subFile}`);
    proxyProviders['sub-file'] = {
      type: 'file',
      path: opts.subFile,
      'health-check': { enable: true, url: 'https://www.gstatic.com/generate_204', interval: 300, lazy: true },
      override: { 'interface-name': facts.publicIf, udp: true, 'client-fingerprint': 'chrome' }
    };
    return { proxyProviders, providerErrors };
  }

  const subs = opts.subCred
    ? [{ id: 'sub-main', enabled: true, cred_id: opts.subCred, field: opts.credField || 'secret', interval: 3600 }]
    : rulesCfg.subscriptions;

  for (const sub of subs) {
    if (!sub.enabled) continue;
    const id = sub.id.replace(/[^a-zA-Z0-9_-]/g, '-');
    const providerPath = path.join(opts.providersDir, `${id}.yaml`);

    // 若存在旧 sub-cache.yaml 且新 provider 缓存未初始化，自动迁移为初始本地缓存确保离线 -t 秒过
    if (opts.subCacheFile && fs.existsSync(opts.subCacheFile) && !fs.existsSync(providerPath)) {
      fs.mkdirSync(path.dirname(providerPath), { recursive: true });
      fs.copyFileSync(opts.subCacheFile, providerPath);
    }

    let url = sub.url;
    if (!url && sub.cred_id) {
      try {
        url = readSubscriptionUrlFromCred(sub.cred_id, sub.field || 'secret', defaults);
      } catch (err) {
        providerErrors.push(`${id}: ${err?.message || err}`);
        if (fs.existsSync(providerPath)) {
          proxyProviders[id] = {
            type: 'file',
            path: providerPath,
            'health-check': { enable: true, url: 'https://www.gstatic.com/generate_204', interval: 300, lazy: true },
            override: {
              'interface-name': facts.publicIf,
              udp: true,
              'client-fingerprint': 'chrome',
              ...(sub.prefix ? { 'additional-prefix': sub.prefix } : {})
            }
          };
        }
        continue;
      }
    }

    if (url) {
      proxyProviders[id] = {
        type: 'http',
        url,
        path: providerPath,
        interval: Number(sub.interval) || 3600,
        'health-check': { enable: true, url: 'https://www.gstatic.com/generate_204', interval: 300, lazy: true },
        override: {
          'interface-name': facts.publicIf,
          udp: true,
          'client-fingerprint': 'chrome',
          ...(sub.prefix ? { 'additional-prefix': sub.prefix } : {})
        }
      };
    } else if (fs.existsSync(providerPath)) {
      proxyProviders[id] = {
        type: 'file',
        path: providerPath,
        'health-check': { enable: true, url: 'https://www.gstatic.com/generate_204', interval: 300, lazy: true },
        override: { 'interface-name': facts.publicIf, udp: true, 'client-fingerprint': 'chrome' }
      };
    }
  }

  // 单链接导入 (ConvertsV2Ray)
  const activeLinks = (rulesCfg.share_links || [])
    .filter((item) => item && (typeof item === 'string' || item.enabled !== false))
    .map((item) => (typeof item === 'string' ? item.trim() : String(item.uri || '').trim()))
    .filter(Boolean);

  const shareLinksFile = path.join(opts.providersDir, 'share-links.txt');
  if (activeLinks.length > 0) {
    fs.mkdirSync(path.dirname(shareLinksFile), { recursive: true });
    fs.writeFileSync(shareLinksFile, `${activeLinks.join('\n')}\n`, 'utf8');
    proxyProviders['share-links'] = {
      type: 'file',
      path: shareLinksFile,
      'health-check': { enable: true, url: 'https://www.gstatic.com/generate_204', interval: 300, lazy: true },
      override: { 'interface-name': facts.publicIf, udp: true, 'client-fingerprint': 'chrome' }
    };
  } else if (fs.existsSync(shareLinksFile)) {
    fs.rmSync(shareLinksFile, { force: true });
  }

  return { proxyProviders, providerErrors };
}

function buildConfig(opts, facts, rulesCfg, proxyProviders) {
  const baseProxies = [
    { name: '🔁 本机回环', type: 'direct' },
    { name: '🏠 本地局域网', type: 'direct', 'interface-name': facts.publicIf },
    facts.degradedSingleNic
      ? { name: '🏢 办公内网', type: 'direct' }
      : { name: '🏢 办公内网', type: 'direct', 'interface-name': facts.officeIf },
    { name: '🌐 互联网直连', type: 'direct', 'interface-name': facts.publicIf }
  ];

  const providerIds = Object.keys(proxyProviders);
  const hasProviders = providerIds.length > 0;
  const isAntiGfw = rulesCfg.profile_mode === 'cn_anti_gfw';

  const proxyGroups = [];
  if (hasProviders) {
    proxyGroups.push({
      name: '🚀 海外代理',
      type: 'select',
      proxies: isAntiGfw
        ? ['⚡ 自动测速', '🛡️ 故障转移', '🌐 互联网直连']
        : ['🌐 互联网直连', '⚡ 自动测速', '🛡️ 故障转移'],
      use: providerIds
    });
    proxyGroups.push({
      name: '⚡ 自动测速',
      type: 'url-test',
      use: providerIds,
      url: 'https://www.gstatic.com/generate_204',
      interval: 300,
      tolerance: 50
    });
    proxyGroups.push({
      name: '🛡️ 故障转移',
      type: 'fallback',
      use: providerIds,
      url: 'https://www.gstatic.com/generate_204',
      interval: 300
    });
  } else {
    proxyGroups.push({
      name: '🚀 海外代理',
      type: 'select',
      proxies: ['🌐 互联网直连']
    });
  }

  proxyGroups.push({
    name: '🏢 办公出口',
    type: 'select',
    proxies: ['🏢 办公内网', '🌐 互联网直连']
  });

  const allOfficeDomains = [...rulesCfg.office_domains, ...rulesCfg.feishu_domains]
    .map((d) => String(d || '').trim().replace(/^\+?\.?/, ''))
    .filter(Boolean);

  const publicDnsEntries = rulesCfg.dns.public_nameservers.map((ip) => `${ip}#${facts.publicIf}`);
  const officeDnsEntries = facts.officeDns.map((ip) => `${ip}#${facts.officeIf}`);
  const dnsProxyTarget = (isAntiGfw && hasProviders) ? '⚡ 自动测速' : '🚀 海外代理';
  const proxyDnsEntries = rulesCfg.dns.proxy_nameservers.map((u) => `${u}#${dnsProxyTarget}`);

  const nameserverPolicy = {};
  const policyDns = officeDnsEntries.length > 0 ? officeDnsEntries : publicDnsEntries;
  for (const d of allOfficeDomains) {
    nameserverPolicy[`+.${d}`] = [...policyDns];
  }
  for (const d of NCSI_DOMAINS) {
    nameserverPolicy[`+.${d}`] = [...publicDnsEntries];
  }
  nameserverPolicy['rule-set:cn-domain'] = [...publicDnsEntries];
  nameserverPolicy['rule-set:private-domain'] = [...publicDnsEntries];
  if (isAntiGfw && hasProviders) {
    nameserverPolicy['rule-set:gfw'] = [...proxyDnsEntries];
  }

  // 原生 HTTP rule-providers (4 个标准 .mrs)
  const ruleProviders = {};
  for (const def of RULE_PROVIDER_DEFS) {
    let localPath = path.join(opts.rulesDir, `${def.id}.mrs`);
    if (def.id === 'cn-ip' && opts.cnIpFile) localPath = opts.cnIpFile;
    if (def.id === 'cn-domain' && opts.cnDomainFile) localPath = opts.cnDomainFile;
    ruleProviders[def.id] = {
      type: 'http',
      behavior: def.behavior,
      format: 'mrs',
      url: def.url,
      path: localPath,
      interval: 86400
    };
  }

  // P3–P6 规则序列
  const p3Processes = [
    ...rulesCfg.bypass_processes.map((p) => `PROCESS-NAME,${p},🌐 互联网直连`),
    ...rulesCfg.office_processes.map((p) => `PROCESS-NAME,${p},🏢 办公内网`)
  ];

  const p4NcsiAndCustom = [
    ...NCSI_DOMAINS.map((d) => `DOMAIN-SUFFIX,${d},🌐 互联网直连`),
    ...rulesCfg.custom.office.map((e) => formatCustomRule(e, '🏢 办公内网')),
    ...rulesCfg.custom.direct.map((e) => formatCustomRule(e, '🌐 互联网直连')),
    ...rulesCfg.custom.proxy.map((e) => formatCustomRule(e, '🚀 海外代理'))
  ].filter(Boolean);

  const p5DomainAndRuleSets = [
    'DOMAIN,localhost,🔁 本机回环',
    'DOMAIN-SUFFIX,localhost,🔁 本机回环',
    'DOMAIN-SUFFIX,localhost.sso360.cn,🔁 本机回环',
    'IP-CIDR,127.0.0.0/8,🔁 本机回环,no-resolve',
    'IP-CIDR6,::1/128,🔁 本机回环,no-resolve',
    'IP-CIDR,192.168.0.0/16,🏠 本地局域网,no-resolve',
    'IP-CIDR,10.0.0.0/8,🏢 办公内网,no-resolve',
    'IP-CIDR,172.16.0.0/12,🏢 办公内网,no-resolve',
    ...allOfficeDomains.map((d) => `DOMAIN-SUFFIX,${d},🏢 办公内网`),
    'RULE-SET,private-domain,🏠 本地局域网',
    ...(rulesCfg.block_quic_on_proxy ? ['AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'] : []),
    ...(isAntiGfw ? ['RULE-SET,gfw,🚀 海外代理'] : []),
    'RULE-SET,cn-domain,🌐 互联网直连',
    'RULE-SET,cn-ip,🌐 互联网直连,no-resolve'
  ];

  const allowLan = Boolean(rulesCfg.allow_lan);
  const listenerHost = allowLan ? '0.0.0.0' : '127.0.0.1';
  const offset = Number(opts.portOffset) || 0;
  const effectiveOfficePort = applyPortOffset(opts.portOffice, offset);
  const effectiveMixedPort = applyPortOffset(opts.portMixed, offset);
  const effectiveCtlAddr = applyPortOffset(opts.portCtl, offset);
  const effectiveDnsListen = applyPortOffset(rulesCfg.dns.listen, offset);
  const effectiveTunEnable = opts.forceDisableTun ? false : (rulesCfg.takeover_mode === 'tun');

  const listeners = [
    {
      name: 'office-mixed',
      type: 'mixed',
      port: effectiveOfficePort,
      listen: listenerHost,
      rule: 'office-subrule'
    }
  ];

  const subRules = {
    'office-subrule': [
      'DOMAIN,localhost,🔁 本机回环',
      'DOMAIN-SUFFIX,localhost,🔁 本机回环',
      'DOMAIN-SUFFIX,localhost.sso360.cn,🔁 本机回环',
      'IP-CIDR,127.0.0.0/8,🔁 本机回环,no-resolve',
      'IP-CIDR6,::1/128,🔁 本机回环,no-resolve',
      'MATCH,🏢 办公出口'
    ]
  };

  for (const item of rulesCfg.app_listeners || []) {
    if (!item || !item.name) continue;
    const basePort = Number(item.port);
    if (!Number.isInteger(basePort) || basePort < 1 || basePort > 65535) continue;
    const p = applyPortOffset(basePort, offset);
    if (p === effectiveOfficePort) continue;
    const subName = `app-${String(item.name).replace(/[^a-zA-Z0-9_-]/g, '-')}`;
    const target = item.target || '🏢 办公内网';
    listeners.push({
      name: String(item.name),
      type: item.protocol || 'mixed',
      port: p,
      listen: listenerHost,
      rule: subName
    });
    subRules[subName] = [
      'DOMAIN,localhost,🔁 本机回环',
      'DOMAIN-SUFFIX,localhost,🔁 本机回环',
      'DOMAIN-SUFFIX,localhost.sso360.cn,🔁 本机回环',
      'IP-CIDR,127.0.0.0/8,🔁 本机回环,no-resolve',
      'IP-CIDR6,::1/128,🔁 本机回环,no-resolve',
      `MATCH,${target}`
    ];
  }

  const skipDomains = [...new Set([
    ...(rulesCfg.sniffer?.skip_domains || []),
    'Mijia Cloud',
    ...NCSI_DOMAINS.map((d) => `+.${d}`)
  ])];

  const cfg = {
    'mixed-port': effectiveMixedPort,
    'allow-lan': allowLan,
    'bind-address': allowLan ? '*' : '127.0.0.1',
    mode: 'rule',
    'log-level': 'info',
    ipv6: false,
    'unified-delay': true,
    'tcp-concurrent': true,
    'external-controller': effectiveCtlAddr,
    'external-ui': opts.uiDir,
    secret: opts.secret,
    'geodata-mode': true,
    'find-process-mode': 'strict',
    sniffer: {
      enable: rulesCfg.sniffer?.enable !== false,
      'force-dns-mapping': rulesCfg.sniffer?.force_dns_mapping !== false,
      'parse-pure-ip': rulesCfg.sniffer?.parse_pure_ip !== false,
      'override-destination': true,
      sniff: {
        HTTP: { ports: [80, '8080-8880'], 'override-destination': true },
        TLS: { ports: [443, 8443] },
        QUIC: { ports: [443, 8443] }
      },
      'skip-domain': skipDomains
    },
    tun: {
      enable: effectiveTunEnable,
      stack: rulesCfg.tun.stack,
      mtu: rulesCfg.tun.mtu,
      gso: rulesCfg.tun.gso,
      'auto-route': rulesCfg.tun.auto_route,
      'auto-detect-interface': rulesCfg.tun.auto_detect_interface,
      'strict-route': rulesCfg.tun.strict_route,
      'dns-hijack': rulesCfg.tun.dns_hijack,
      'route-exclude-address': rulesCfg.tun.route_exclude_address
    },
    listeners,
    'sub-rules': subRules,
    dns: {
      enable: true,
      ipv6: false,
      'enhanced-mode': 'redir-host',
      'respect-rules': rulesCfg.dns.respect_rules,
      listen: effectiveDnsListen,
      'default-nameserver': publicDnsEntries,
      'proxy-server-nameserver': publicDnsEntries,
      // 不显式配置 direct-nameserver：mihomo hub/executor/executor.go 会将 DirectHostResolver 自动复用为主 Resolver（含 nameserver-policy 与 fallback DoH，防 type: direct 出站查海外域被污染），且 fallback 与 proxy-server-nameserver 仍用 publicDnsEntries/literal IP 不会环路
      nameserver: publicDnsEntries,
      fallback: proxyDnsEntries,
      'fallback-filter': {
        geoip: true,
        'geoip-code': 'CN',
        ipcidr: ['240.0.0.0/4', '0.0.0.0/32']
      },
      'nameserver-policy': nameserverPolicy
    },
    ...(hasProviders ? { 'proxy-providers': proxyProviders } : {}),
    'rule-providers': ruleProviders,
    proxies: baseProxies,
    'proxy-groups': proxyGroups,
    rules: [
      ...p3Processes,
      ...p4NcsiAndCustom,
      ...p5DomainAndRuleSets,
      'MATCH,🚀 海外代理'
    ]
  };

  return { cfg };
}

function ipToInt(ip) {
  return ip.split('.').reduce((acc, oct) => ((acc << 8) | (Number(oct) & 255)) >>> 0, 0);
}

function matchIpv4Cidr(ip, cidr) {
  if (!net.isIPv4(ip)) return false;
  const [netIp, prefixStr] = cidr.split('/');
  if (!net.isIPv4(netIp)) return false;
  const prefix = Number(prefixStr);
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipToInt(ip) & mask) === (ipToInt(netIp) & mask);
}

function matchDomainSuffix(host, suffix) {
  const h = host.toLowerCase();
  const s = suffix.toLowerCase().replace(/^\+?\.?/, '');
  return h === s || h.endsWith(`.${s}`);
}

function isLoopbackTarget(target, isDomain, isIp) {
  if (isDomain && (matchDomainSuffix(target, 'localhost') || matchDomainSuffix(target, 'localhost.sso360.cn'))) {
    return true;
  }
  if (isIp && (matchIpv4Cidr(target, '127.0.0.0/8') || target === '::1')) {
    return true;
  }
  return false;
}

export function extractSimulateTarget(raw) {
  const text = String(raw || '').trim();
  if (!text) return '';
  if (text.includes('://')) {
    try {
      const u = new URL(text);
      return u.hostname.replace(/^\[|\]$/g, '');
    } catch {
      // fall through
    }
  }
  if (!/\s/.test(text) && net.isIP(text) === 0) {
    let hostPart = text.split(/[/?#]/)[0];
    if (hostPart.startsWith('[')) {
      const endBracket = hostPart.indexOf(']');
      if (endBracket > 0) hostPart = hostPart.slice(1, endBracket);
    } else if (/^[^:]+:\d+$/.test(hostPart)) {
      hostPart = hostPart.slice(0, hostPart.lastIndexOf(':'));
    }
    return hostPart;
  }
  return text;
}

/**
 * 6 层优先级规则与 DNS 模拟器 (P1 -> P6)。
 */
export function simulateTraffic(rulesCfg, facts, query = {}) {
  const target = extractSimulateTarget(query.target || query.domain || query.ip || '');
  const processName = String(query.process || '').trim();
  const inPort = query.inPort ? Number(query.inPort) : null;
  const protocol = String(query.protocol || 'tcp').toLowerCase();
  const dstPort = query.dstPort ? Number(query.dstPort) : 443;

  const isIp = net.isIP(target) !== 0;
  const isDomain = Boolean(target && !isIp);
  const officeDomains = [...(rulesCfg.office_domains || []), ...(rulesCfg.feishu_domains || [])]
    .map((d) => d.replace(/^\+?\.?/, ''));
  const officeDns = facts.officeDns?.length > 0 ? `${facts.officeDns[0]}#${facts.officeIf}` : `${rulesCfg.dns.public_nameservers[0]}#${facts.publicIf}`;
  const publicDns = `${rulesCfg.dns.public_nameservers[0]}#${facts.publicIf}`;
  const proxyDnsTarget = rulesCfg.profile_mode === 'cn_anti_gfw' ? '⚡ 自动测速' : '🚀 海外代理';
  const proxyDns = `${rulesCfg.dns.proxy_nameservers[0]}#${proxyDnsTarget}`;

  const sniffSkipped = isDomain && (rulesCfg.sniffer?.skip_domains || []).some((d) => matchDomainSuffix(target, d))
    || (isDomain && NCSI_DOMAINS.some((d) => matchDomainSuffix(target, d)));

  const evaluate = () => {
    // P1: TUN 路由排除段（仅无指定入站端口时走 TUN）
  if (!inPort && rulesCfg.takeover_mode === 'tun' && isIp) {
    for (const cidr of rulesCfg.tun?.route_exclude_address || []) {
      if (matchIpv4Cidr(target, cidr)) {
        return {
          layer: 'P1',
          matchedRule: `TUN-EXCLUDE,${cidr}`,
          outboundGroup: cidr.startsWith('10.') || cidr.startsWith('172.16.') ? '🏢 办公内网' : '🏠 本地局域网',
          effectiveInterface: cidr.startsWith('10.') || cidr.startsWith('172.16.') ? facts.officeIf : facts.publicIf,
          dnsUpstream: publicDns,
          sniffSkipped,
          explanation: `命中 P1 TUN route-exclude-address (${cidr})，操作系统直接绕过虚拟网卡直连。`
        };
      }
    }
  }

  // P2: 入口应用专道
  if (inPort) {
    const app = inPort === 17820 ? null : (rulesCfg.app_listeners || []).find((a) => Number(a.port) === inPort);
    if (inPort === 17820 || app) {
      if (isLoopbackTarget(target, isDomain, isIp)) {
        return {
          layer: 'P2',
          matchedRule: 'SUB-RULE,LOCALHOST/127.0.0.0/8,🔁 本机回环',
          outboundGroup: '🔁 本机回环',
          effectiveInterface: 'lo',
          dnsUpstream: publicDns,
          sniffSkipped,
          explanation: `命中 P2 入口专道 :${inPort} sub-rule 本机回环规则。`
        };
      }
      if (inPort === 17820) {
        return {
          layer: 'P2',
          matchedRule: `LISTENER,office-mixed:${inPort}`,
          outboundGroup: '🏢 办公出口',
          effectiveInterface: facts.officeIf,
          dnsUpstream: officeDns,
          sniffSkipped,
          explanation: `命中 P2 入口专道 :${inPort} (office-mixed)，经 sub-rule 路由至 🏢 办公出口。`
        };
      }
      return {
        layer: 'P2',
        matchedRule: `LISTENER,${app.name}:${inPort}`,
        outboundGroup: app.target,
        effectiveInterface: app.target.includes('办公') ? facts.officeIf : facts.publicIf,
        dnsUpstream: app.target.includes('办公') ? officeDns : publicDns,
        sniffSkipped,
        explanation: `命中 P2 入口专道 :${inPort} (${app.name})，锁定出口 ${app.target}（不受 WebUI 切组影响）。`
      };
    }
  }

  // P3: 进程白名单
  if (processName) {
    if ((rulesCfg.bypass_processes || []).some((p) => p.toLowerCase() === processName.toLowerCase())) {
      return {
        layer: 'P3',
        matchedRule: `PROCESS-NAME,${processName},🌐 互联网直连`,
        outboundGroup: '🌐 互联网直连',
        effectiveInterface: facts.publicIf,
        dnsUpstream: publicDns,
        sniffSkipped,
        explanation: `命中 P3 直连进程白名单 ${processName}，强制走公网直连。`
      };
    }
    if ((rulesCfg.office_processes || []).some((p) => p.toLowerCase() === processName.toLowerCase())) {
      return {
        layer: 'P3',
        matchedRule: `PROCESS-NAME,${processName},🏢 办公内网`,
        outboundGroup: '🏢 办公内网',
        effectiveInterface: facts.officeIf,
        dnsUpstream: officeDns,
        sniffSkipped,
        explanation: `命中 P3 办公进程规则 ${processName}，强制走办公内网接口。`
      };
    }
  }

  // P4: NCSI 白名单 & custom 特调
  if (isDomain && NCSI_DOMAINS.some((d) => matchDomainSuffix(target, d))) {
    return {
      layer: 'P4',
      matchedRule: `DOMAIN-SUFFIX,${target},🌐 互联网直连`,
      outboundGroup: '🌐 互联网直连',
      effectiveInterface: facts.publicIf,
      dnsUpstream: publicDns,
      sniffSkipped: true,
      explanation: '命中 P4 微软 NCSI 网络状态探测白名单，直连避免误报无网络。'
    };
  }
  for (const [bucket, group, iface, dnsUp] of [
    ['office', '🏢 办公内网', facts.officeIf, officeDns],
    ['direct', '🌐 互联网直连', facts.publicIf, publicDns],
    ['proxy', '🚀 海外代理', facts.publicIf, proxyDns]
  ]) {
    for (const entry of rulesCfg.custom?.[bucket] || []) {
      const hit = isIp ? matchIpv4Cidr(target, entry) : matchDomainSuffix(target, entry);
      if (hit) {
        return {
          layer: 'P4',
          matchedRule: `${isIp ? 'IP-CIDR' : 'DOMAIN-SUFFIX'},${entry},${group}`,
          outboundGroup: group,
          effectiveInterface: iface,
          dnsUpstream: dnsUp,
          sniffSkipped,
          explanation: `命中 P4 自定义特调 custom.${bucket} (${entry})。`
        };
      }
    }
  }

  // P5: 内网域 / 办公与飞书域 / QUIC / GFW / CN
  if (isLoopbackTarget(target, isDomain, isIp)) {
    return {
      layer: 'P5',
      matchedRule: 'LOCALHOST/127.0.0.0/8,🔁 本机回环',
      outboundGroup: '🔁 本机回环',
      effectiveInterface: 'lo',
      dnsUpstream: publicDns,
      sniffSkipped,
      explanation: '命中 P5 本机回环规则。'
    };
  }
  if (isIp && matchIpv4Cidr(target, '192.168.0.0/16')) {
    return {
      layer: 'P5',
      matchedRule: 'IP-CIDR,192.168.0.0/16,🏠 本地局域网,no-resolve',
      outboundGroup: '🏠 本地局域网',
      effectiveInterface: facts.publicIf,
      dnsUpstream: publicDns,
      sniffSkipped,
      explanation: '命中 P5 本地局域网段。'
    };
  }
  if (isIp && (matchIpv4Cidr(target, '10.0.0.0/8') || matchIpv4Cidr(target, '172.16.0.0/12'))) {
    return {
      layer: 'P5',
      matchedRule: 'IP-CIDR,10.0.0.0/8|172.16.0.0/12,🏢 办公内网,no-resolve',
      outboundGroup: '🏢 办公内网',
      effectiveInterface: facts.officeIf,
      dnsUpstream: officeDns,
      sniffSkipped,
      explanation: '命中 P5 企业办公私网段。'
    };
  }
  const matchedOfficeDomain = isDomain ? officeDomains.find((d) => matchDomainSuffix(target, d)) : null;
  if (matchedOfficeDomain) {
    return {
      layer: 'P5',
      matchedRule: `DOMAIN-SUFFIX,${matchedOfficeDomain},🏢 办公内网`,
      outboundGroup: '🏢 办公内网',
      effectiveInterface: facts.officeIf,
      dnsUpstream: officeDns,
      sniffSkipped,
      explanation: '命中 P5 海信/飞书企业域，DNS 走办公内网，流量直出办公网卡。'
    };
  }
  if (rulesCfg.block_quic_on_proxy && protocol === 'udp' && dstPort === 443) {
    return {
      layer: 'P5',
      matchedRule: 'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT',
      outboundGroup: 'REJECT',
      effectiveInterface: 'none',
      dnsUpstream: publicDns,
      sniffSkipped,
      explanation: '命中 P5 block_quic_on_proxy，拦截 UDP 443 强制回落 TCP TLS。'
    };
  }
  if (isDomain && (target.endsWith('.cn') || ['baidu.com', 'qq.com', 'taobao.com', 'aliyun.com', '163.com'].some((d) => matchDomainSuffix(target, d)))) {
    return {
      layer: 'P5',
      matchedRule: 'RULE-SET,cn-domain,🌐 互联网直连',
      outboundGroup: '🌐 互联网直连',
      effectiveInterface: facts.publicIf,
      dnsUpstream: publicDns,
      sniffSkipped,
      explanation: '命中 P5 国内域名规则集 (cn-domain.mrs)，国内 DNS 解析并公网直连。'
    };
  }
  if (rulesCfg.profile_mode === 'cn_anti_gfw' && isDomain && ['google.com', 'github.com', 'youtube.com', 'openai.com', 'googleapis.com'].some((d) => matchDomainSuffix(target, d))) {
    return {
      layer: 'P5',
      matchedRule: 'RULE-SET,gfw,🚀 海外代理',
      outboundGroup: '🚀 海外代理',
      effectiveInterface: facts.publicIf,
      dnsUpstream: proxyDns,
      sniffSkipped,
      explanation: '命中 P5 海外 GFW 规则集 (gfw.mrs)，DoH 经代理防污染解析并走海外代理。'
    };
  }

  // P6: 最终兜底
  return {
    layer: 'P6',
    matchedRule: 'MATCH,🚀 海外代理',
    outboundGroup: '🚀 海外代理',
    effectiveInterface: facts.publicIf,
    dnsUpstream: rulesCfg.profile_mode === 'cn_anti_gfw' ? proxyDns : publicDns,
    sniffSkipped,
    explanation: `未命中前 5 层，进入 P6 兜底策略组 🚀 海外代理（当前场景: ${rulesCfg.profile_mode}）。`
  };
  };

  return {
    ...evaluate(),
    normalizedTarget: target
  };
}

export async function generateConfig(opts) {
  const defaults = getDefaultPaths();
  const rulesCfg = loadRulesFile(opts.rulesFile);
  const facts = loadNetworkFacts(opts, defaults);

  const { proxyProviders, providerErrors } = resolveProviders(opts, facts, rulesCfg, defaults);
  const { cfg } = buildConfig(opts, facts, rulesCfg, proxyProviders);

  const header = [
    '# HiNetManager v2.0 (GPL-3.0) - 原生 Providers + 6 层分流 + 防 DNS 泄漏配置',
    `# platform=${opts.platform} takeover_mode=${rulesCfg.takeover_mode} profile_mode=${rulesCfg.profile_mode} office_if=${facts.officeIf} public_if=${facts.publicIf} degradedSingleNic=${facts.degradedSingleNic}`,
    ''
  ].join('\n');

  const yamlText = `${header}${YAML.stringify(cfg, { lineWidth: 0 })}`;

  const summary = {
    ok: true,
    out: opts.out || null,
    platform: opts.platform,
    takeoverMode: rulesCfg.takeover_mode,
    profileMode: rulesCfg.profile_mode,
    officeIf: facts.officeIf,
    publicIf: facts.publicIf,
    degradedSingleNic: Boolean(facts.degradedSingleNic),
    controller: cfg['external-controller'],
    mixedPort: cfg['mixed-port'],
    officePort: cfg.listeners?.[0]?.port || opts.portOffice,
    portOffset: Number(opts.portOffset) || 0,
    forceDisableTun: Boolean(opts.forceDisableTun),
    uiDir: opts.uiDir,
    tunEnabled: Boolean(cfg.tun?.enable),
    providerCount: Object.keys(proxyProviders).length,
    providerIds: Object.keys(proxyProviders),
    providerErrors,
    ruleProviderCount: Object.keys(cfg['rule-providers'] || {}).length,
    proxyCount: cfg.proxies.length,
    groupCount: cfg['proxy-groups'].length,
    ruleCount: cfg.rules.length,
    policyCount: Object.keys(cfg.dns['nameserver-policy'] || {}).length
  };

  if (opts.out) {
    fs.mkdirSync(path.dirname(opts.out), { recursive: true });
    const tmpOut = `${opts.out}.tmp-${process.pid}`;
    fs.writeFileSync(tmpOut, yamlText, 'utf8');
    fs.renameSync(tmpOut, opts.out);
  }

  return { yamlText, summary, cfg };
}

async function main() {
  const opts = parseGenArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }
  const { yamlText, summary } = await generateConfig(opts);
  if (opts.out || opts.json) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    process.stdout.write(yamlText);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main().catch((err) => {
    console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }, null, 2));
    process.exit(1);
  });
}
