import { execFile, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import { atomicWriteFileSync } from './sys.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HINET_DIR = path.resolve(__dirname, '..');
export const APP_HOME = path.resolve(HINET_DIR, '..');

const RULE_PROVIDER_DEFS = [
  { id: 'gfw', behavior: 'domain', url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/gfw.mrs' },
  { id: 'cn-domain', behavior: 'domain', url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs' },
  { id: 'cn-ip', behavior: 'ipcidr', url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs' },
  { id: 'private-domain', behavior: 'domain', url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs' },
];
const NCSI_DOMAINS = ['msftconnecttest.com', 'msftncsi.com'];
const DEFAULT_EXCLUDES = ['127.0.0.0/8', '192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12', '100.64.0.0/10', '224.0.0.0/4', '255.255.255.255/32'];
const LOOPBACK_RULES = ['DOMAIN,localhost,🔁 本机回环', 'DOMAIN-SUFFIX,localhost,🔁 本机回环', 'DOMAIN-SUFFIX,localhost.sso360.cn,🔁 本机回环', 'IP-CIDR,127.0.0.0/8,🔁 本机回环,no-resolve', 'IP-CIDR6,::1/128,🔁 本机回环,no-resolve'];

export function getDefaultPaths(explicitDataDir = null) {
  const envDataDir = process.env.HINET_DATA_DIR?.trim() || '';
  const dataDir = path.resolve(explicitDataDir || envDataDir || path.join(APP_HOME, 'data'));
  const runtimeDir = path.join(dataDir, 'runtime');
  const logsDir = path.join(dataDir, 'logs');
  const sandboxBaseDir = path.join(dataDir, 'dev-sandbox');
  const devCache = process.env.DEV_CACHE?.trim() || dataDir;
  const devTmp = process.env.DEV_TMP?.trim() || runtimeDir;
  const rulesTemplateFile = path.join(HINET_DIR, 'hinet-rules.yaml');
  const userRulesFile = path.join(dataDir, 'hinet-rules.yaml');
  return {
    appHome: APP_HOME,
    dataDir,
    runtimeDir,
    logsDir,
    sandboxBaseDir,
    netFactsFile: path.join(dataDir, 'net-facts.json'),
    devCache,
    devTmp,
    agentsRoot: process.env.AGENTS_ROOT?.trim() || '',
    appCache: dataDir,
    rulesTemplateFile,
    userRulesFile,
    rulesFile: userRulesFile,
    uiDir: path.join(dataDir, 'ui'),
    rulesDir: path.join(dataDir, 'rules'),
    providersDir: path.join(dataDir, 'providers'),
    cnIpFile: path.join(dataDir, 'rules', 'cn-ip.mrs'),
    cnDomainFile: path.join(dataDir, 'rules', 'cn-domain.mrs'),
    subCacheFile: path.join(dataDir, 'sub-cache.yaml'),
  };
}

export function resolveRulesFile(rulesPath = null, defaults = getDefaultPaths()) {
  const deployedTemplate = path.join(HINET_DIR, 'hinet-rules.template.yaml');
  const templateFallback = fs.existsSync(defaults.rulesTemplateFile)
    ? defaults.rulesTemplateFile
    : (fs.existsSync(deployedTemplate) ? deployedTemplate : defaults.rulesTemplateFile);
  if (!rulesPath) {
    return fs.existsSync(defaults.userRulesFile) ? defaults.userRulesFile : templateFallback;
  }
  const resolved = path.resolve(rulesPath);
  if (resolved === path.resolve(defaults.userRulesFile)) {
    return fs.existsSync(resolved) ? resolved : templateFallback;
  }
  return resolved;
}

function parsePort(raw, label) {
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`无效 ${label} 端口: ${raw}`);
  return port;
}

function normalizeControllerAddr(raw) {
  const val = String(raw || '').trim();
  if (!val) throw new Error('--port-ctl 不能为空');
  if (/^\d+$/.test(val)) return `127.0.0.1:${parsePort(val, 'port-ctl')}`;
  const idx = val.lastIndexOf(':');
  if (idx <= 0) throw new Error(`无效 --port-ctl 格式（应为 host:port 或 port）: ${val}`);
  return `${val.slice(0, idx)}:${parsePort(val.slice(idx + 1), 'port-ctl')}`;
}

export function applyPortOffset(addr, offset) {
  const delta = Number(offset) || 0;
  if (!delta) return addr;
  if (typeof addr === 'number' || /^\d+$/.test(String(addr || '').trim())) {
    const p = Number(addr) + delta;
    if (p < 1 || p > 65535) throw new Error(`端口偏移越界: ${addr} + ${delta}`);
    return p;
  }
  const val = String(addr || '').trim();
  const idx = val.lastIndexOf(':');
  if (idx <= 0) return addr;
  const basePort = Number(val.slice(idx + 1));
  if (!Number.isInteger(basePort)) return addr;
  const nextPort = basePort + delta;
  if (nextPort < 1 || nextPort > 65535) throw new Error(`端口偏移越界: ${val} + ${delta}`);
  return `${val.slice(0, idx)}:${nextPort}`;
}

export function parseGenArgs(argv) {
  let explicitDataDir = null;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--data-dir' && i + 1 < argv.length) explicitDataDir = path.resolve(argv[++i]);
  }
  const d = getDefaultPaths(explicitDataDir);
  const opts = {
    platform: process.platform === 'win32' ? 'windows' : 'wsl',
    dataDir: d.dataDir,
    portCtl: '127.0.0.1:19090', portMixed: 17890, portOffice: 17820,
    uiDir: d.uiDir, rulesFile: d.rulesFile, rulesDir: d.rulesDir, providersDir: d.providersDir,
    cnIpFile: null, cnDomainFile: null, subCacheFile: d.subCacheFile,
    secret: '', subCred: null, credField: null, subFile: null, noSub: false,
    netConfig: process.env.HI_NET_CONFIG_PATH?.trim() || null,
    officeIf: null, publicIf: null, officeDns: null, skipAdapterProbe: false,
    portOffset: 0, forceDisableTun: false, json: false, out: null, help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => { if (i + 1 >= argv.length) throw new Error(`参数 ${arg} 缺少值`); return argv[++i]; };
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--data-dir') opts.dataDir = path.resolve(next());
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

export function loadRulesFile(rulesPath) {
  const effectivePath = resolveRulesFile(rulesPath);
  if (!fs.existsSync(effectivePath)) throw new Error(`未找到外部规则文件: ${effectivePath}`);
  const parsed = YAML.parse(fs.readFileSync(effectivePath, 'utf8')) || {};
  const profileMode = parsed.profile_mode || (String(parsed.overseas_default || 'direct').toLowerCase() === 'direct' ? 'company_direct' : 'cn_anti_gfw');
  if (!['company_direct', 'cn_anti_gfw'].includes(profileMode)) throw new Error(`无效 profile_mode: ${profileMode}`);
  const takeoverMode = parsed.takeover_mode || (parsed.tun?.enable === false ? 'port_only' : 'tun');
  if (!['tun', 'system_proxy', 'port_only'].includes(takeoverMode)) throw new Error(`无效 takeover_mode: ${takeoverMode}`);

  let subscriptions = [];
  if (Array.isArray(parsed.subscriptions)) {
    subscriptions = parsed.subscriptions.map((s, idx) => ({
      id: String(s?.id || `sub-${idx + 1}`), name: String(s?.name || s?.id || `订阅 ${idx + 1}`),
      enabled: s?.enabled !== false, cred_id: s?.cred_id ? String(s.cred_id) : '',
      field: String(s?.field || 'secret'), url: s?.url ? String(s.url) : '',
      interval: Number(s?.interval) || 3600, prefix: s?.prefix ? String(s.prefix) : '',
      filter: s?.filter ? String(s.filter) : '', exclude_filter: s?.exclude_filter ? String(s.exclude_filter) : '',
    }));
  } else if (parsed.subscription && typeof parsed.subscription === 'object') {
    subscriptions = [{ id: 'sub-main', name: '主订阅', enabled: parsed.subscription.enabled !== false, cred_id: String(parsed.subscription.cred_id || ''), field: String(parsed.subscription.field || 'secret'), url: parsed.subscription.url ? String(parsed.subscription.url) : '', interval: 3600, prefix: '', filter: '', exclude_filter: '' }];
  }

  let appListeners = [];
  if (Array.isArray(parsed.app_listeners)) {
    appListeners = parsed.app_listeners.map((x) => ({ name: String(x?.name || ''), port: Number(x?.port), protocol: String(x?.protocol || 'mixed'), target: String(x?.target || '🏢 办公内网'), listen_host: x?.listen_host ? String(x.listen_host).trim() : '', lock_target: x?.lock_target !== false, remark: String(x?.remark || '') }));
  } else if (Array.isArray(parsed.extra_office_listeners)) {
    appListeners = parsed.extra_office_listeners.map((x) => ({ name: String(x?.name || ''), port: Number(x?.port), protocol: 'mixed', target: x?.direct_only ? '🏢 办公内网' : '🏢 办公出口', listen_host: x?.listen_host ? String(x.listen_host).trim() : '', lock_target: Boolean(x?.direct_only), remark: '飞书 / lark-cli 纯办公内网专道' }));
  }

  const rawExcludes = Array.isArray(parsed.tun?.route_exclude_address) ? parsed.tun.route_exclude_address : DEFAULT_EXCLUDES;
  return {
    takeover_mode: takeoverMode, profile_mode: profileMode,
    block_quic_on_proxy: Boolean(parsed.block_quic_on_proxy),
    allow_lan: parsed.allow_lan !== undefined ? Boolean(parsed.allow_lan) : true,
    // 可选：显式限定代理/专道监听地址（默认沿用 allow_lan → 0.0.0.0 / false → 127.0.0.1）
    listen_host: parsed.listen_host ? String(parsed.listen_host).trim() : '',
    subscriptions, share_links: Array.isArray(parsed.share_links) ? parsed.share_links : [],
    dns: {
      enhanced_mode: String(parsed.dns?.enhanced_mode || 'redir-host'),
      respect_rules: parsed.dns?.respect_rules !== false,
      listen: String(parsed.dns?.listen || '127.0.0.1:15353'),
      public_nameservers: parsed.dns?.public_nameservers?.length ? parsed.dns.public_nameservers.map(String) : ['223.5.5.5', '119.29.29.29'],
      proxy_nameservers: parsed.dns?.proxy_nameservers?.length ? parsed.dns.proxy_nameservers.map(String) : ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'],
    },
    sniffer: {
      enable: parsed.sniffer?.enable !== false, force_dns_mapping: parsed.sniffer?.force_dns_mapping !== false, parse_pure_ip: parsed.sniffer?.parse_pure_ip !== false,
      skip_domains: Array.isArray(parsed.sniffer?.skip_domains) ? parsed.sniffer.skip_domains.map(String) : ['Mijia Cloud', '+.hisense.com', '+.hisense.ad'],
    },
    tun: {
      enable: takeoverMode === 'tun', stack: String(parsed.tun?.stack || 'gvisor'), mtu: Number(parsed.tun?.mtu) || 1400, gso: Boolean(parsed.tun?.gso),
      auto_route: parsed.tun?.auto_route !== false, auto_detect_interface: Boolean(parsed.tun?.auto_detect_interface), strict_route: Boolean(parsed.tun?.strict_route),
      disable_icmp_forwarding: parsed.tun?.disable_icmp_forwarding !== false,
      dns_hijack: Array.isArray(parsed.tun?.dns_hijack) ? parsed.tun.dns_hijack.map(String) : ['any:53'],
      route_exclude_address: [...new Set([...rawExcludes.map(String), '224.0.0.0/4', '255.255.255.255/32'])],
    },
    bypass_processes: Array.isArray(parsed.bypass_processes) ? parsed.bypass_processes.map(String) : [],
    office_processes: Array.isArray(parsed.office_processes) ? parsed.office_processes.map(String) : [],
    office_domains: Array.isArray(parsed.office_domains) ? parsed.office_domains.map(String) : [],
    feishu_domains: Array.isArray(parsed.feishu_domains) ? parsed.feishu_domains.map(String) : [],
    custom: {
      direct: Array.isArray(parsed.custom?.direct) ? parsed.custom.direct.map(String) : [],
      proxy: Array.isArray(parsed.custom?.proxy) ? parsed.custom.proxy.map(String) : [],
      office: Array.isArray(parsed.custom?.office) ? parsed.custom.office.map(String) : [],
    },
    app_listeners: appListeners,
  };
}

const UP_ADAPTER_PS = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Get-NetAdapter -EA SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty Name";
const ADAPTER_PROBE_TTL_MS = 10000;
let adapterProbeCache = { at: 0, value: null };

function getWindowsPowershellExe() {
  const psExe = process.platform === 'win32' ? 'powershell' : '/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe';
  if (process.platform !== 'win32' && !fs.existsSync(psExe)) return null;
  return psExe;
}

function parseUpAdapters(stdout, status) {
  if (status !== 0) return null;
  const names = String(stdout || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  return names.length > 0 ? names : null;
}

function probeWindowsUpAdapters() {
  const psExe = getWindowsPowershellExe();
  if (!psExe) return null;
  const res = spawnSync(psExe, ['-NoProfile', '-InputFormat', 'None', '-Command', UP_ADAPTER_PS], { encoding: 'utf8', windowsHide: true, timeout: 6000 });
  return parseUpAdapters(res.stdout, res.status);
}

// 异步探测并缓存 Windows 在线网卡，避免 Hub 请求处理路径同步阻塞 powershell（最长 6 秒）。
export async function probeWindowsUpAdaptersAsync() {
  const now = Date.now();
  if (now - adapterProbeCache.at < ADAPTER_PROBE_TTL_MS) return adapterProbeCache.value;
  const psExe = getWindowsPowershellExe();
  if (!psExe) return null;
  const value = await new Promise((resolve) => {
    let finished = false;
    const done = (v) => { if (!finished) { finished = true; resolve(v); } };
    try {
      const child = execFile(psExe, ['-NoProfile', '-InputFormat', 'None', '-Command', UP_ADAPTER_PS], { encoding: 'utf8', windowsHide: true, timeout: 6000 }, (err, stdout) => {
        done(err ? null : parseUpAdapters(stdout, 0));
      });
      child.on('error', () => done(null));
    } catch { done(null); }
    setTimeout(() => done(null), 6500).unref?.();
  });
  adapterProbeCache = { at: Date.now(), value };
  return value;
}

export function loadNetworkFacts(opts, defaults = getDefaultPaths(opts?.dataDir || null)) {
  return buildNetworkFacts(opts, defaults, opts.platform === 'windows' && !opts.skipAdapterProbe ? probeWindowsUpAdapters() : undefined);
}

export async function loadNetworkFactsAsync(opts, defaults = getDefaultPaths(opts?.dataDir || null)) {
  const up = opts.platform === 'windows' && !opts.skipAdapterProbe ? await probeWindowsUpAdaptersAsync() : undefined;
  return buildNetworkFacts(opts, defaults, up);
}

function buildNetworkFacts(opts, defaults = getDefaultPaths(opts?.dataDir || null), upAdapters = undefined) {
  const legacyTmp = process.env.DEV_TMP?.trim() || '';
  const candidates = [
    opts.netConfig,
    defaults.netFactsFile,
    legacyTmp && path.join(legacyTmp, 'hi-duo-net', 'config.json'),
    defaults.agentsRoot && path.join(defaults.agentsRoot, 'skills', 'hi-duo-net', 'config', 'config.json'),
  ].filter(Boolean);
  const netConfigPath = candidates.find((p) => fs.existsSync(p)) || null;
  const cfg = netConfigPath ? JSON.parse(fs.readFileSync(netConfigPath, 'utf8')) : {};
  const officeIf = opts.officeIf || (opts.platform === 'wsl' ? 'eth0' : (cfg.office_adapter_alias || cfg.office?.alias_hint || '办公'));
  const publicIf = opts.publicIf || (opts.platform === 'wsl' ? 'eth1' : (cfg.public_adapter_alias || cfg.public?.alias_hint || 'NET'));

  let officeDns = [];
  if (opts.officeDns?.length) officeDns = opts.officeDns;
  else {
    const raw = cfg.office_dns?.length ? cfg.office_dns : (cfg.office_dns_fallback || []);
    const pref172 = raw.filter((ip) => typeof ip === 'string' && ip.startsWith('172.16.'));
    officeDns = (pref172.length ? pref172 : raw).filter((ip) => typeof ip === 'string' && ip.trim()).slice(0, 3);
  }

  let degradedSingleNic = false;
  if (opts.platform === 'windows' && !opts.skipAdapterProbe) {
    const up = upAdapters === undefined ? probeWindowsUpAdapters() : upAdapters;
    if (up && !up.some((a) => a.toLowerCase() === officeIf.toLowerCase())) {
      degradedSingleNic = true;
      officeDns = [];
      console.error(`[warn] 未检测到在线办公网卡 "${officeIf}"（当前在线: ${up.join(', ')}），已自动降级为单网卡模式`);
    }
  }
  return { netConfigPath, officeIf, publicIf, officeDns, degradedSingleNic };
}

function readSubscriptionUrlFromCred(credId, fieldName, defaults) {
  if (!defaults.agentsRoot) throw new Error('便携模式未配置 AGENTS_ROOT，跳过外部凭据读取（优先降级使用本地 providers 缓存或订阅 URL）');
  const bin = path.join(defaults.agentsRoot, 'skills', 'common', 'hi-runtime', 'bin', 'device-ctx.mjs');
  if (!fs.existsSync(bin)) throw new Error(`未找到 device-ctx 工具: ${bin}`);
  const res = spawnSync(process.execPath, [bin, 'cred-get', credId, '--field', fieldName], { encoding: 'utf8', windowsHide: true, timeout: 15000 });
  if (res.status !== 0) throw new Error(`读取凭据 ${credId} 失败 (exit=${res.status})`);
  const url = (res.stdout || '').trim();
  if (!url.startsWith('http://') && !url.startsWith('https://')) throw new Error(`凭据 ${credId}.${fieldName} 不是有效 URL`);
  return url;
}

const makeProviderBase = (publicIf, extraOverride = {}) => ({
  'health-check': { enable: true, url: 'https://www.gstatic.com/generate_204', interval: 300, lazy: true },
  override: { 'interface-name': publicIf, udp: true, 'client-fingerprint': 'chrome', ...extraOverride },
});

export function toPortableConfigPath(targetPath, baseDir, { prefixDot = false } = {}) {
  const raw = String(targetPath || '').trim();
  if (!raw) return raw;
  if (!baseDir) return raw;
  const resolvedTarget = path.resolve(raw);
  const resolvedBase = path.resolve(baseDir);
  const rel = path.relative(resolvedBase, resolvedTarget);
  if (!rel || rel === '.') return prefixDot ? '.' : '.';
  if (rel.startsWith('..') || path.isAbsolute(rel)) return raw;
  const posixRel = rel.split(path.sep).join('/');
  return prefixDot ? `./${posixRel}` : posixRel;
}

function resolveProviders(opts, facts, rulesCfg, defaults, configBaseDir) {
  const proxyProviders = {};
  const providerErrors = [];
  if (opts.noSub) return { proxyProviders, providerErrors };
  if (opts.subFile) {
    if (!fs.existsSync(opts.subFile)) throw new Error(`未找到订阅文件: ${opts.subFile}`);
    proxyProviders['sub-file'] = { type: 'file', path: toPortableConfigPath(opts.subFile, configBaseDir, { prefixDot: true }), ...makeProviderBase(facts.publicIf) };
    return { proxyProviders, providerErrors };
  }
  const subs = opts.subCred ? [{ id: 'sub-main', enabled: true, cred_id: opts.subCred, field: opts.credField || 'secret', interval: 3600 }] : rulesCfg.subscriptions;
  for (const sub of subs) {
    if (!sub.enabled) continue;
    const id = sub.id.replace(/[^a-zA-Z0-9_-]/g, '-');
    const providerPath = path.join(opts.providersDir, `${id}.yaml`);
    const cfgProviderPath = toPortableConfigPath(providerPath, configBaseDir, { prefixDot: true });
    if (opts.subCacheFile && fs.existsSync(opts.subCacheFile) && !fs.existsSync(providerPath)) {
      fs.mkdirSync(path.dirname(providerPath), { recursive: true });
      fs.copyFileSync(opts.subCacheFile, providerPath);
    }
    const extra = sub.prefix ? { 'additional-prefix': sub.prefix } : {};
    const filterFields = {
      ...(sub.filter ? { filter: sub.filter } : {}),
      ...(sub.exclude_filter ? { 'exclude-filter': sub.exclude_filter } : {}),
    };
    let url = sub.url;
    if (!url && sub.cred_id) {
      try { url = readSubscriptionUrlFromCred(sub.cred_id, sub.field || 'secret', defaults); }
      catch (err) {
        providerErrors.push(`${id}: ${err?.message || err}`);
        if (fs.existsSync(providerPath)) proxyProviders[id] = { type: 'file', path: cfgProviderPath, ...filterFields, ...makeProviderBase(facts.publicIf, extra) };
        continue;
      }
    }
    if (url) proxyProviders[id] = { type: 'http', url, path: cfgProviderPath, interval: Number(sub.interval) || 3600, ...filterFields, ...makeProviderBase(facts.publicIf, extra) };
    else if (fs.existsSync(providerPath)) proxyProviders[id] = { type: 'file', path: cfgProviderPath, ...filterFields, ...makeProviderBase(facts.publicIf, extra) };
  }
  const activeLinks = (rulesCfg.share_links || []).filter((x) => x && (typeof x === 'string' || x.enabled !== false)).map((x) => (typeof x === 'string' ? x.trim() : String(x.uri || '').trim())).filter(Boolean);
  const shareFile = path.join(opts.providersDir, 'share-links.txt');
  if (activeLinks.length > 0) {
    atomicWriteFileSync(shareFile, `${activeLinks.join('\n')}\n`);
    proxyProviders['share-links'] = { type: 'file', path: toPortableConfigPath(shareFile, configBaseDir, { prefixDot: true }), ...makeProviderBase(facts.publicIf) };
  } else if (fs.existsSync(shareFile)) fs.rmSync(shareFile, { force: true });
  return { proxyProviders, providerErrors };
}

function formatCustomRule(entry, targetGroup) {
  const val = String(entry || '').trim();
  if (!val) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(val)) return `IP-CIDR,${val},${targetGroup},no-resolve`;
  if (val.includes(':') && val.includes('/')) return `IP-CIDR6,${val},${targetGroup},no-resolve`;
  const domain = val.replace(/^\+?\.?/, '');
  return domain ? `DOMAIN-SUFFIX,${domain},${targetGroup}` : null;
}

function buildIngressSection(opts, rulesCfg) {
  const allowLan = Boolean(rulesCfg.allow_lan);
  const listenHost = rulesCfg.listen_host || (allowLan ? '0.0.0.0' : '127.0.0.1');
  const offset = Number(opts.portOffset) || 0;
  const effectiveOfficePort = applyPortOffset(opts.portOffice, offset);
  const listeners = [{ name: 'office-mixed', type: 'mixed', port: effectiveOfficePort, listen: listenHost, rule: 'office-subrule' }];
  const subRules = { 'office-subrule': [...LOOPBACK_RULES, 'MATCH,🏢 办公出口'] };

  for (const item of rulesCfg.app_listeners || []) {
    const basePort = Number(item?.port);
    if (!item?.name || !Number.isInteger(basePort) || basePort < 1 || basePort > 65535) continue;
    const p = applyPortOffset(basePort, offset);
    if (p === effectiveOfficePort) continue;
    const subName = `app-${String(item.name).replace(/[^a-zA-Z0-9_-]/g, '-')}`;
    listeners.push({ name: String(item.name), type: item.protocol || 'mixed', port: p, listen: item.listen_host ? String(item.listen_host).trim() : listenHost, rule: subName });
    subRules[subName] = [...LOOPBACK_RULES, `MATCH,${item.target || '🏢 办公内网'}`];
  }
  return {
    allowLan,
    mixedPort: applyPortOffset(opts.portMixed, offset),
    ctlAddr: applyPortOffset(opts.portCtl, offset),
    dnsListen: applyPortOffset(rulesCfg.dns.listen, offset),
    tun: {
      enable: opts.forceDisableTun ? false : (rulesCfg.takeover_mode === 'tun'),
      stack: rulesCfg.tun.stack, mtu: rulesCfg.tun.mtu, gso: rulesCfg.tun.gso,
      'auto-route': rulesCfg.tun.auto_route, 'auto-detect-interface': rulesCfg.tun.auto_detect_interface,
      'strict-route': rulesCfg.tun.strict_route,
      'disable-icmp-forwarding': rulesCfg.tun.disable_icmp_forwarding,
      'dns-hijack': rulesCfg.tun.dns_hijack,
      'route-exclude-address': rulesCfg.tun.route_exclude_address,
    },
    listeners, subRules,
  };
}

function buildRulesAndDnsSection(opts, facts, rulesCfg, hasProviders, dnsListen, configBaseDir) {
  const isAntiGfw = rulesCfg.profile_mode === 'cn_anti_gfw';
  const allOfficeDomains = [...rulesCfg.office_domains, ...rulesCfg.feishu_domains].map((d) => String(d || '').trim().replace(/^\+?\.?/, '')).filter(Boolean);
  const publicDns = rulesCfg.dns.public_nameservers.map((ip) => `${ip}#${facts.publicIf}`);
  const officeDns = facts.degradedSingleNic ? [] : facts.officeDns.map((ip) => `${ip}#${facts.officeIf}`);
  // 办公 DNS 不可用时 fail-closed：办公/飞书域名直接返回 REFUSED，绝不回退公共 DNS 造成内网域名外泄
  const policyDns = officeDns.length > 0 ? officeDns : ['rcode://refused'];
  const proxyDns = rulesCfg.dns.proxy_nameservers.map((u) => `${u}#${(isAntiGfw && hasProviders) ? '⚡ 自动测速' : '🚀 海外代理'}`);

  const nameserverPolicy = {};
  for (const d of allOfficeDomains) nameserverPolicy[`+.${d}`] = [...policyDns];
  for (const d of NCSI_DOMAINS) nameserverPolicy[`+.${d}`] = [...publicDns];
  nameserverPolicy['rule-set:cn-domain'] = [...publicDns];
  nameserverPolicy['rule-set:private-domain'] = [...publicDns];
  if (isAntiGfw && hasProviders) nameserverPolicy['rule-set:gfw'] = [...proxyDns];

  const ruleProviders = {};
  for (const def of RULE_PROVIDER_DEFS) {
    let p = path.join(opts.rulesDir, `${def.id}.mrs`);
    if (def.id === 'cn-ip' && opts.cnIpFile) p = opts.cnIpFile;
    if (def.id === 'cn-domain' && opts.cnDomainFile) p = opts.cnDomainFile;
    const cfgRulePath = toPortableConfigPath(p, configBaseDir, { prefixDot: true });
    ruleProviders[def.id] = { type: 'http', behavior: def.behavior, format: 'mrs', url: def.url, path: cfgRulePath, interval: 86400 };
  }

  const rules = [
    ...rulesCfg.bypass_processes.map((p) => `PROCESS-NAME,${p},🌐 互联网直连`),
    ...rulesCfg.office_processes.map((p) => `PROCESS-NAME,${p},🏢 办公内网`),
    ...NCSI_DOMAINS.map((d) => `DOMAIN-SUFFIX,${d},🌐 互联网直连`),
    ...rulesCfg.custom.office.map((e) => formatCustomRule(e, '🏢 办公内网')).filter(Boolean),
    ...rulesCfg.custom.direct.map((e) => formatCustomRule(e, '🌐 互联网直连')).filter(Boolean),
    ...rulesCfg.custom.proxy.map((e) => formatCustomRule(e, '🚀 海外代理')).filter(Boolean),
    ...LOOPBACK_RULES,
    'IP-CIDR,192.168.0.0/16,🏠 本地局域网,no-resolve',
    'IP-CIDR,10.0.0.0/8,🏢 办公内网,no-resolve',
    'IP-CIDR,172.16.0.0/12,🏢 办公内网,no-resolve',
    ...allOfficeDomains.map((d) => `DOMAIN-SUFFIX,${d},🏢 办公内网`),
    'RULE-SET,private-domain,🏠 本地局域网',
    ...(rulesCfg.block_quic_on_proxy ? ['AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'] : []),
    ...(isAntiGfw ? ['RULE-SET,gfw,🚀 海外代理'] : []),
    'RULE-SET,cn-domain,🌐 互联网直连',
    'RULE-SET,cn-ip,🌐 互联网直连,no-resolve',
    'MATCH,🚀 海外代理',
  ];

  const sniffer = {
    enable: rulesCfg.sniffer?.enable !== false,
    'force-dns-mapping': rulesCfg.sniffer?.force_dns_mapping !== false,
    'parse-pure-ip': rulesCfg.sniffer?.parse_pure_ip !== false,
    'override-destination': true,
    sniff: { HTTP: { ports: [80, '8080-8880'], 'override-destination': true }, TLS: { ports: [443, 8443] }, QUIC: { ports: [443, 8443] } },
    'skip-domain': [...new Set([...(rulesCfg.sniffer?.skip_domains || []), 'Mijia Cloud', ...NCSI_DOMAINS.map((d) => `+.${d}`)])],
  };

  // 不配置 direct-nameserver，由 mihomo 自动复用主 Resolver（含 nameserver-policy 与 fallback DoH）
  const dns = {
    enable: true, ipv6: false, 'enhanced-mode': 'redir-host', 'respect-rules': rulesCfg.dns.respect_rules, listen: dnsListen,
    'default-nameserver': publicDns, 'proxy-server-nameserver': publicDns, nameserver: publicDns, fallback: proxyDns,
    'fallback-filter': { geoip: true, 'geoip-code': 'CN', ipcidr: ['240.0.0.0/4', '0.0.0.0/32'] },
    'nameserver-policy': nameserverPolicy,
  };
  return { dns, sniffer, ruleProviders, rules };
}

function buildEgressSection(facts, rulesCfg, proxyProviders) {
  const proxies = [
    { name: '🔁 本机回环', type: 'direct' },
    { name: '🏠 本地局域网', type: 'direct', 'interface-name': facts.publicIf },
    facts.degradedSingleNic ? { name: '🏢 办公内网', type: 'reject' } : { name: '🏢 办公内网', type: 'direct', 'interface-name': facts.officeIf },
    { name: '🌐 互联网直连', type: 'direct', 'interface-name': facts.publicIf },
  ];
  const providerIds = Object.keys(proxyProviders);
  const hasProviders = providerIds.length > 0;
  const isAntiGfw = rulesCfg.profile_mode === 'cn_anti_gfw';
  const proxyGroups = hasProviders
    ? [
        { name: '🚀 海外代理', type: 'select', proxies: isAntiGfw ? ['⚡ 自动测速', '🛡️ 故障转移', '🌐 互联网直连'] : ['🌐 互联网直连', '⚡ 自动测速', '🛡️ 故障转移'], use: providerIds },
        { name: '⚡ 自动测速', type: 'url-test', use: providerIds, url: 'https://www.gstatic.com/generate_204', interval: 300, tolerance: 50 },
        { name: '🛡️ 故障转移', type: 'fallback', use: providerIds, url: 'https://www.gstatic.com/generate_204', interval: 300 },
      ]
    : [{ name: '🚀 海外代理', type: 'select', proxies: ['🌐 互联网直连'] }];
  // 办公网卡离线时办公出口只指向故障拒绝节点，避免办公/飞书流量静默滑落到 NET 公网出口
  proxyGroups.push({ name: '🏢 办公出口', type: 'select', proxies: facts.degradedSingleNic ? ['🏢 办公内网'] : ['🏢 办公内网', '🌐 互联网直连'] });
  return { proxies, proxyGroups };
}

function matchIpv4Cidr(ip, cidr) {
  if (!net.isIPv4(ip)) return false;
  const [netIp, prefixStr] = cidr.split('/');
  if (!net.isIPv4(netIp)) return false;
  const toInt = (s) => s.split('.').reduce((a, o) => ((a << 8) | (Number(o) & 255)) >>> 0, 0);
  const prefix = Number(prefixStr);
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (toInt(ip) & mask) === (toInt(netIp) & mask);
}

function matchDomainSuffix(host, suffix) {
  const h = host.toLowerCase();
  const s = suffix.toLowerCase().replace(/^\+?\.?/, '');
  return h === s || h.endsWith(`.${s}`);
}

function isLoopbackTarget(target, isDomain, isIp) {
  return (isDomain && (matchDomainSuffix(target, 'localhost') || matchDomainSuffix(target, 'localhost.sso360.cn')))
    || (isIp && (matchIpv4Cidr(target, '127.0.0.0/8') || target === '::1'));
}

export function extractSimulateTarget(raw) {
  const text = String(raw || '').trim();
  if (!text) return '';
  if (text.includes('://')) {
    try { return new URL(text).hostname.replace(/^\[|\]$/g, ''); } catch {}
  }
  if (!/\s/.test(text) && net.isIP(text) === 0) {
    let h = text.split(/[/?#]/)[0];
    if (h.startsWith('[')) { const i = h.indexOf(']'); if (i > 0) h = h.slice(1, i); }
    else if (/^[^:]+:\d+$/.test(h)) h = h.slice(0, h.lastIndexOf(':'));
    return h;
  }
  return text;
}

export function simulateTraffic(rulesCfg, facts, query = {}) {
  const target = extractSimulateTarget(query.target || query.domain || query.ip || '');
  const processName = String(query.process || '').trim();
  const inPort = query.inPort ? Number(query.inPort) : null;
  const protocol = String(query.protocol || 'tcp').toLowerCase();
  const dstPort = query.dstPort ? Number(query.dstPort) : 443;
  const isIp = net.isIP(target) !== 0;
  const isDomain = Boolean(target && !isIp);
  const officeDomains = [...(rulesCfg.office_domains || []), ...(rulesCfg.feishu_domains || [])].map((d) => d.replace(/^\+?\.?/, ''));
  const publicDns = `${rulesCfg.dns.public_nameservers[0]}#${facts.publicIf}`;
  const officeDegraded = Boolean(facts.degradedSingleNic);
  const officeDns = (!officeDegraded && facts.officeDns?.length > 0) ? `${facts.officeDns[0]}#${facts.officeIf}` : 'rcode://refused';
  const proxyDns = `${rulesCfg.dns.proxy_nameservers[0]}#${rulesCfg.profile_mode === 'cn_anti_gfw' ? '⚡ 自动测速' : '🚀 海外代理'}`;
  const sniffSkipped = isDomain && ([...(rulesCfg.sniffer?.skip_domains || []), ...NCSI_DOMAINS].some((d) => matchDomainSuffix(target, d)));
  const hit = (layer, matchedRule, outboundGroup, effectiveInterface, dnsUpstream, explanation, skip = sniffSkipped) => ({ layer, matchedRule, outboundGroup, effectiveInterface, dnsUpstream, sniffSkipped: skip, explanation, normalizedTarget: target, officeDegraded });
  const officeHit = (layer, matchedRule, group, explanation) => (officeDegraded
    ? hit(layer, matchedRule, 'REJECT', 'none', 'rcode://refused', `${explanation} 办公网卡离线，已 fail-closed 拒绝。`)
    : hit(layer, matchedRule, group, facts.officeIf, officeDns, explanation));

  if (!inPort && rulesCfg.takeover_mode === 'tun' && isIp) {
    const cidr = (rulesCfg.tun?.route_exclude_address || []).find((c) => matchIpv4Cidr(target, c));
    if (cidr) {
      const isOff = cidr.startsWith('10.') || cidr.startsWith('172.16.');
      if (isOff) {
        if (officeDegraded) return hit('P1', `TUN-EXCLUDE,${cidr}`, 'REJECT', 'none', 'rcode://refused', `命中 P1 TUN route-exclude-address (${cidr})；办公网卡离线，已 fail-closed 拒绝。`);
        return hit('P1', `TUN-EXCLUDE,${cidr}`, '🏢 办公内网', facts.officeIf, publicDns, `命中 P1 TUN route-exclude-address (${cidr})。`);
      }
      return hit('P1', `TUN-EXCLUDE,${cidr}`, '🏠 本地局域网', facts.publicIf, publicDns, `命中 P1 TUN route-exclude-address (${cidr})。`);
    }
  }
  if (inPort) {
    const app = inPort === 17820 ? null : (rulesCfg.app_listeners || []).find((a) => Number(a.port) === inPort);
    if (inPort === 17820 || app) {
      if (isLoopbackTarget(target, isDomain, isIp)) return hit('P2', 'SUB-RULE,LOCALHOST/127.0.0.0/8,🔁 本机回环', '🔁 本机回环', 'lo', publicDns, `命中 P2 入口专道 :${inPort} 回环规则。`);
      if (inPort === 17820) return officeHit('P2', `LISTENER,office-mixed:${inPort}`, '🏢 办公出口', `命中 P2 入口专道 :${inPort} (office-mixed)。`);
      const isOff = app.target.includes('办公');
      if (isOff) return officeHit('P2', `LISTENER,${app.name}:${inPort}`, app.target, `命中 P2 入口专道 :${inPort} (${app.name})。`);
      return hit('P2', `LISTENER,${app.name}:${inPort}`, app.target, facts.publicIf, publicDns, `命中 P2 入口专道 :${inPort} (${app.name})。`);
    }
  }
  if (processName) {
    if ((rulesCfg.bypass_processes || []).some((p) => p.toLowerCase() === processName.toLowerCase())) return hit('P3', `PROCESS-NAME,${processName},🌐 互联网直连`, '🌐 互联网直连', facts.publicIf, publicDns, `命中 P3 直连进程白名单 ${processName}。`);
    if ((rulesCfg.office_processes || []).some((p) => p.toLowerCase() === processName.toLowerCase())) return officeHit('P3', `PROCESS-NAME,${processName},🏢 办公内网`, '🏢 办公内网', `命中 P3 办公进程规则 ${processName}。`);
  }
  if (isDomain && NCSI_DOMAINS.some((d) => matchDomainSuffix(target, d))) return hit('P4', `DOMAIN-SUFFIX,${target},🌐 互联网直连`, '🌐 互联网直连', facts.publicIf, publicDns, '命中 P4 微软 NCSI 探测白名单。', true);
  for (const [bucket, group, iface, dnsUp] of [['office', '🏢 办公内网', facts.officeIf, officeDns], ['direct', '🌐 互联网直连', facts.publicIf, publicDns], ['proxy', '🚀 海外代理', facts.publicIf, proxyDns]]) {
    const entry = (rulesCfg.custom?.[bucket] || []).find((e) => (isIp ? matchIpv4Cidr(target, e) : matchDomainSuffix(target, e)));
    if (entry) {
      if (bucket === 'office') return officeHit('P4', `${isIp ? 'IP-CIDR' : 'DOMAIN-SUFFIX'},${entry},${group}`, group, `命中 P4 自定义特调 custom.${bucket} (${entry})。`);
      return hit('P4', `${isIp ? 'IP-CIDR' : 'DOMAIN-SUFFIX'},${entry},${group}`, group, iface, dnsUp, `命中 P4 自定义特调 custom.${bucket} (${entry})。`);
    }
  }
  if (isLoopbackTarget(target, isDomain, isIp)) return hit('P5', 'LOCALHOST/127.0.0.0/8,🔁 本机回环', '🔁 本机回环', 'lo', publicDns, '命中 P5 本机回环规则。');
  if (isIp && matchIpv4Cidr(target, '192.168.0.0/16')) return hit('P5', 'IP-CIDR,192.168.0.0/16,🏠 本地局域网,no-resolve', '🏠 本地局域网', facts.publicIf, publicDns, '命中 P5 本地局域网段。');
  if (isIp && (matchIpv4Cidr(target, '10.0.0.0/8') || matchIpv4Cidr(target, '172.16.0.0/12'))) return officeHit('P5', 'IP-CIDR,10.0.0.0/8|172.16.0.0/12,🏢 办公内网,no-resolve', '🏢 办公内网', '命中 P5 企业办公私网段。');
  const offDom = isDomain ? officeDomains.find((d) => matchDomainSuffix(target, d)) : null;
  if (offDom) return officeHit('P5', `DOMAIN-SUFFIX,${offDom},🏢 办公内网`, '🏢 办公内网', '命中 P5 海信/飞书企业域。');
  if (rulesCfg.block_quic_on_proxy && protocol === 'udp' && dstPort === 443) return hit('P5', 'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT', 'REJECT', 'none', publicDns, '命中 P5 block_quic_on_proxy 拦截 UDP 443。');
  if (isDomain && (target.endsWith('.cn') || ['baidu.com', 'qq.com', 'taobao.com', 'aliyun.com', '163.com'].some((d) => matchDomainSuffix(target, d)))) return hit('P5', 'RULE-SET,cn-domain,🌐 互联网直连', '🌐 互联网直连', facts.publicIf, publicDns, '命中 P5 国内域名规则集 (cn-domain.mrs)。');
  if (rulesCfg.profile_mode === 'cn_anti_gfw' && isDomain && ['google.com', 'github.com', 'youtube.com', 'openai.com', 'googleapis.com'].some((d) => matchDomainSuffix(target, d))) return hit('P5', 'RULE-SET,gfw,🚀 海外代理', '🚀 海外代理', facts.publicIf, proxyDns, '命中 P5 海外 GFW 规则集 (gfw.mrs)。');
  return hit('P6', 'MATCH,🚀 海外代理', '🚀 海外代理', facts.publicIf, rulesCfg.profile_mode === 'cn_anti_gfw' ? proxyDns : publicDns, `未命中前 5 层，进入 P6 兜底策略组 🚀 海外代理（${rulesCfg.profile_mode}）。`);
}

export async function generateConfig(opts) {
  const defaults = getDefaultPaths(opts.dataDir || null);
  const configBaseDir = opts.workDir || opts.dataDir || defaults.dataDir;
  const rulesCfg = loadRulesFile(opts.rulesFile);
  const facts = opts.facts || await loadNetworkFactsAsync(opts, defaults);
  const { proxyProviders, providerErrors } = resolveProviders(opts, facts, rulesCfg, defaults, configBaseDir);
  const hasProviders = Object.keys(proxyProviders).length > 0;
  const ing = buildIngressSection(opts, rulesCfg);
  const rd = buildRulesAndDnsSection(opts, facts, rulesCfg, hasProviders, ing.dnsListen, configBaseDir);
  const eg = buildEgressSection(facts, rulesCfg, proxyProviders);

  const hasProcessRules = (rulesCfg.bypass_processes?.length || 0) > 0 || (rulesCfg.office_processes?.length || 0) > 0;
  const effectiveUiDir = toPortableConfigPath(opts.uiDir, configBaseDir, { prefixDot: false });
  const cfg = {
    'mixed-port': ing.mixedPort, 'allow-lan': ing.allowLan, 'bind-address': rulesCfg.listen_host || (ing.allowLan ? '*' : '127.0.0.1'),
    mode: 'rule', 'log-level': 'info', ipv6: false, 'unified-delay': true, 'tcp-concurrent': true,
    'external-controller': ing.ctlAddr, 'external-ui': effectiveUiDir, secret: opts.secret,
    'geodata-mode': true, 'find-process-mode': hasProcessRules ? 'strict' : 'off',
    sniffer: rd.sniffer, tun: ing.tun, listeners: ing.listeners, 'sub-rules': ing.subRules, dns: rd.dns,
    ...(hasProviders ? { 'proxy-providers': proxyProviders } : {}),
    'rule-providers': rd.ruleProviders, proxies: eg.proxies, 'proxy-groups': eg.proxyGroups, rules: rd.rules,
  };
  const header = `# HiNetManager v4.0 (GPL-3.0) - 原生 Providers + P1–P6 分流 + 防 DNS 泄漏\n# platform=${opts.platform} takeover_mode=${rulesCfg.takeover_mode} profile_mode=${rulesCfg.profile_mode} office_if=${facts.officeIf} public_if=${facts.publicIf} degradedSingleNic=${facts.degradedSingleNic}\n`;
  const yamlText = `${header}${YAML.stringify(cfg, { lineWidth: 0 })}`;
  const summary = {
    ok: true, out: opts.out || null, platform: opts.platform, takeoverMode: rulesCfg.takeover_mode, profileMode: rulesCfg.profile_mode,
    officeIf: facts.officeIf, publicIf: facts.publicIf, degradedSingleNic: Boolean(facts.degradedSingleNic), officeFailClosed: Boolean(facts.degradedSingleNic),
    controller: cfg['external-controller'], mixedPort: cfg['mixed-port'], officePort: cfg.listeners?.[0]?.port || opts.portOffice,
    portOffset: Number(opts.portOffset) || 0, forceDisableTun: Boolean(opts.forceDisableTun), uiDir: opts.uiDir, tunEnabled: Boolean(cfg.tun?.enable),
    providerCount: Object.keys(proxyProviders).length, providerIds: Object.keys(proxyProviders), providerErrors,
    ruleProviderCount: Object.keys(cfg['rule-providers'] || {}).length, proxyCount: cfg.proxies.length, groupCount: cfg['proxy-groups'].length,
    ruleCount: cfg.rules.length, policyCount: Object.keys(cfg.dns['nameserver-policy'] || {}).length,
  };
  if (opts.out) {
    atomicWriteFileSync(opts.out, yamlText);
  }
  return { yamlText, summary, cfg };
}
