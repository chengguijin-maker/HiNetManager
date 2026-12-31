import { spawnSync } from 'node:child_process';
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

export const VALID_ENGINES = ['mihomo', 'concord'];
export const VALID_ROUTING_MODES = ['direct', 'rule', 'global'];
export const GLOBAL_PROXY_GROUP = '🎯 全局出口';
export const FORBIDDEN_GLOBAL_TARGETS = new Set([
  'REJECT',
  'COMPATIBLE',
  'PASS',
  '🔁 本机回环',
  GLOBAL_PROXY_GROUP,
]);
export const VALID_HOMEPORT_PROTOCOLS = ['socks5', 'http'];
export const VALID_CHAINED_PROTOCOLS = ['mixed', 'socks', 'http'];
export const VALID_CHAINED_LANDING_TYPES = ['ss', 'socks5', 'http'];
export const HOMEPORT_PROXY_NAME = '🏠 静态住宅出口';
export const HOMEPORT_JUMP_GROUP = '🪜 住宅前置跳板';
export const DEFAULT_HOMEPORT_GROUPS = ['claude', 'risk', 'captcha', 'pay', 'google', 'ipcheck'];
export const HOMEPORT_GROUP_DOMAINS = {
  claude: ['claude.ai', 'anthropic.com', 'claude.com', 'claudeusercontent.com', 'statsigapi.net', 'intercom.io'],
  risk: ['arkoselabs.com', 'funcaptcha.com', 'datadome.co', 'perimeterx.net', 'px-cdn.net', 'fingerprintjs.com', 'fpjs.io', 'sift.com', 'forter.com'],
  captcha: ['challenges.cloudflare.com', 'hcaptcha.com', 'recaptcha.net', 'geetest.com', 'turnstile.cloudflare.com'],
  pay: ['stripe.com', 'stripe.network', 'paypal.com', 'paypalobjects.com', 'paddle.com', 'lemonsqueezy.com', 'adyen.com', 'braintreegateway.com', 'wise.com'],
  google: ['google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'accounts.google.com', 'gemini.google.com', 'aistudio.google.com', 'labs.google'],
  ipcheck: ['ipinfo.io', 'ipapi.co', 'ip-api.com', 'ip.sb', 'ifconfig.me', 'ipify.org', 'whoer.net', 'browserleaks.com', 'scamalytics.com', 'ipleak.net', 'ping0.cc'],
  openai: ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'auth0.openai.com'],
  x: ['x.com', 'twitter.com', 'twimg.com', 't.co'],
  github: ['github.com', 'githubusercontent.com', 'githubassets.com', 'github.io', 'ghcr.io'],
};

const RUST_REGEX_ALLOWED_FLAGS = new Set(['i', 'm', 's', 'U', 'u', 'x', 'R', '-']);

export function validateRustRegex(pattern, label = 'regex') {
  const raw = String(pattern || '').trim();
  if (!raw) return;
  // 1) Rust regex 引擎不支持环视 (lookahead/lookbehind) 与反向引用
  if (/(?<!\\)\(\?[=!<]/.test(raw)) {
    throw new Error(`${label} 包含 Rust regex 不兼容的环视语法 (lookaround): ${raw}`);
  }
  if (/(?<!\\)\\[1-9]\d*/.test(raw) || /(?<!\\)\\k</.test(raw)) {
    throw new Error(`${label} 包含 Rust regex 不兼容的反向引用语法: ${raw}`);
  }
  // 2) 检查内联标志 (?flags) / (?flags:...)，拒绝 (?n) 等 .NET/PCRE 专属标志
  const inlineFlagRe = /(?<!\\)\(\?([a-zA-Z-]+)(?=[:)])/g;
  let m;
  while ((m = inlineFlagRe.exec(raw)) !== null) {
    const flags = m[1];
    for (const ch of flags) {
      if (!RUST_REGEX_ALLOWED_FLAGS.has(ch)) {
        throw new Error(`${label} 包含 Rust regex 不兼容的内联标志 "(?${flags})": ${raw}`);
      }
    }
  }
  // 3) 剥离合法 Rust 内联标志后校验基础正则语法（括号匹配等）
  const stripped = raw
    .replace(/(?<!\\)\(\?[a-zA-Z-]+:/g, '(?:')
    .replace(/(?<!\\)\(\?[a-zA-Z-]+\)/g, '');
  try {
    // eslint-disable-next-line no-new
    new RegExp(stripped);
  } catch (err) {
    throw new Error(`${label} 正则语法无效 (${err?.message || err}): ${raw}`);
  }
}

export function collectHomeportDomains(homeportCfg = {}) {
  const out = [];
  const seen = new Set();
  const add = (d) => {
    const clean = String(d || '').trim().replace(/^\+?\.?/, '').toLowerCase();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  };
  for (const g of Array.isArray(homeportCfg.groups) ? homeportCfg.groups : []) {
    const list = HOMEPORT_GROUP_DOMAINS[String(g || '').trim().toLowerCase()];
    if (Array.isArray(list)) list.forEach(add);
  }
  for (const d of Array.isArray(homeportCfg.custom_domains) ? homeportCfg.custom_domains : []) {
    add(d);
  }
  return out;
}

export function normalizeHomeportConfig(raw) {
  const hp = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const enabled = Boolean(hp.enabled);
  const protocol = String(hp.protocol ?? 'socks5').trim().toLowerCase() || 'socks5';
  if (!VALID_HOMEPORT_PROTOCOLS.includes(protocol)) {
    throw new Error(`无效 homeport.protocol: ${hp.protocol}（仅支持 socks5 | http）`);
  }
  const server = String(hp.server ?? '').trim();
  const rawPort = hp.port === undefined || hp.port === null || hp.port === '' ? 0 : Number(hp.port);
  if (!Number.isInteger(rawPort) || rawPort < 0 || rawPort > 65535) {
    throw new Error(`无效 homeport.port: ${hp.port}（应为 0..65535 整数）`);
  }
  let localPort = null;
  if (hp.local_port !== undefined && hp.local_port !== null && hp.local_port !== '') {
    const lp = Number(hp.local_port);
    if (!Number.isInteger(lp) || lp < 1 || lp > 65535) {
      throw new Error(`无效 homeport.local_port: ${hp.local_port}（应为 1..65535 整数或 null）`);
    }
    localPort = lp;
  }
  const dialerProxy = String(hp.dialer_proxy ?? HOMEPORT_JUMP_GROUP).trim() || HOMEPORT_JUMP_GROUP;
  const groups = Array.isArray(hp.groups)
    ? [...new Set(hp.groups.map((g) => String(g || '').trim().toLowerCase()).filter(Boolean))]
    : [...DEFAULT_HOMEPORT_GROUPS];
  const customDomains = Array.isArray(hp.custom_domains)
    ? [...new Set(hp.custom_domains.map((d) => String(d || '').trim()).filter(Boolean))]
    : [];
  return {
    enabled,
    protocol,
    server,
    port: rawPort,
    cred_id: String(hp.cred_id ?? '').trim(),
    username: String(hp.username ?? ''),
    password: String(hp.password ?? ''),
    dialer_proxy: dialerProxy,
    groups,
    custom_domains: customDomains,
    local_port: localPort,
    block_anthropic_ipv6: hp.block_anthropic_ipv6 !== undefined ? Boolean(hp.block_anthropic_ipv6) : true,
    force_doh: hp.force_doh !== undefined ? Boolean(hp.force_doh) : true,
  };
}

export function normalizeChainedListeners(rawList) {
  if (!Array.isArray(rawList) || rawList.length === 0) return [];
  return rawList.map((raw, idx) => {
    const item = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    const id = String(item.id || `chain-${idx + 1}`).trim() || `chain-${idx + 1}`;
    const enabled = item.enabled !== false;
    const name = String(item.name || `${id}-${item.port || idx + 1}`).trim();
    const port = Number(item.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`chained_listeners[${id}] 无效 port: ${item.port}`);
    }
    const protocol = String(item.protocol || 'mixed').trim().toLowerCase() || 'mixed';
    if (!VALID_CHAINED_PROTOCOLS.includes(protocol)) {
      throw new Error(`chained_listeners[${id}] 无效 protocol: ${item.protocol}（仅支持 mixed | socks | http）`);
    }
    // 安全默认：链式专口默认严格绑定本机回环 127.0.0.1，绝不随 allow_lan 暴露到 0.0.0.0
    const listenHost = String(item.listen_host || '127.0.0.1').trim() || '127.0.0.1';
    const proxyName = String(item.proxy_name || '').trim();
    if (!proxyName) throw new Error(`chained_listeners[${id}] 缺少 proxy_name`);
    const transitSelectGroup = String(item.transit_select_group || `🪜 住宅中转-${id}`).trim();
    const transitFallbackGroup = String(item.transit_fallback_group || `🛡️ 中转故障转移-${id}`).trim();
    const transits = Array.isArray(item.transits)
      ? item.transits.map((t, tidx) => {
          const obj = t && typeof t === 'object' ? t : {};
          const tName = String(obj.name || `🪜 中转-${id}-${tidx + 1}`).trim();
          const tFilter = String(obj.filter || '').trim();
          const tExclude = String(obj.exclude_filter || '').trim();
          if (tFilter) validateRustRegex(tFilter, `chained_listeners[${id}].transits[${tidx}].filter`);
          if (tExclude) validateRustRegex(tExclude, `chained_listeners[${id}].transits[${tidx}].exclude_filter`);
          return {
            name: tName,
            type: String(obj.type || 'fallback').trim().toLowerCase() || 'fallback',
            filter: tFilter,
            exclude_filter: tExclude,
          };
        })
      : [];
    const rawLanding = item.landing && typeof item.landing === 'object' && !Array.isArray(item.landing) ? item.landing : {};
    const lType = String(rawLanding.type || 'ss').trim().toLowerCase();
    if (!VALID_CHAINED_LANDING_TYPES.includes(lType)) {
      throw new Error(`chained_listeners[${id}] 无效 landing.type: ${rawLanding.type}（仅支持 ss | socks5 | http）`);
    }
    const lPort = Number(rawLanding.port);
    if (enabled && (!Number.isInteger(lPort) || lPort < 1 || lPort > 65535)) {
      throw new Error(`chained_listeners[${id}] 无效 landing.port: ${rawLanding.port}`);
    }
    const blockDomains = Array.isArray(item.block_domains)
      ? [...new Set(item.block_domains.map((d) => String(d || '').trim().replace(/^\+?\.?/, '').toLowerCase()).filter(Boolean))]
      : [];
    return {
      id,
      enabled,
      name,
      port,
      protocol,
      listen_host: listenHost,
      proxy_name: proxyName,
      transit_select_group: transitSelectGroup,
      transit_fallback_group: transitFallbackGroup,
      transits,
      landing: {
        type: lType,
        server: String(rawLanding.server || '').trim(),
        port: Number.isInteger(lPort) ? lPort : 0,
        cipher: String(rawLanding.cipher || '').trim(),
        cred_id: String(rawLanding.cred_id || '').trim(),
        field: String(rawLanding.field || 'password').trim() || 'password',
        password_file: String(rawLanding.password_file || '').trim(),
        username: String(rawLanding.username || ''),
        password: String(rawLanding.password || ''),
        udp: rawLanding.udp !== false,
      },
      block_domains: blockDomains,
      remark: String(item.remark || ''),
    };
  });
}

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

function extractHostFromShareLink(rawLink) {
  const link = String(rawLink || '').trim();
  if (!link) return null;
  if (/^vmess:\/\//i.test(link)) {
    try {
      const b64 = link.slice('vmess://'.length).trim();
      const decoded = Buffer.from(b64, 'base64').toString('utf8');
      const obj = JSON.parse(decoded);
      if (obj?.add) return String(obj.add).trim().replace(/^\[|\]$/g, '');
    } catch {}
    return null;
  }
  try {
    const u = new URL(link);
    if (u.hostname) return u.hostname.replace(/^\[|\]$/g, '');
  } catch {}
  return null;
}

export function collectExcludedProxyServers(rulesCfg = {}, extraServers = []) {
  const ipSet = new Set();
  const domainSet = new Set();
  const add = (raw) => {
    const s = String(raw || '').trim().replace(/^\[|\]$/g, '');
    if (!s || s === '127.0.0.1' || s === '::1' || s.toLowerCase() === 'localhost') return;
    if (net.isIP(s) !== 0) ipSet.add(s);
    else domainSet.add(s.toLowerCase().replace(/^\+?\.?/, ''));
  };
  if (rulesCfg?.homeport?.server) add(rulesCfg.homeport.server);
  for (const ch of Array.isArray(rulesCfg?.chained_listeners) ? rulesCfg.chained_listeners : []) {
    if (ch?.landing?.server) add(ch.landing.server);
  }
  for (const item of Array.isArray(rulesCfg?.share_links) ? rulesCfg.share_links : []) {
    const uri = typeof item === 'string' ? item : (item?.enabled !== false ? item?.uri : '');
    const h = extractHostFromShareLink(uri);
    if (h) add(h);
  }
  for (const srv of Array.isArray(extraServers) ? extraServers : []) add(srv);
  const ips = [...ipSet].sort();
  const domains = [...domainSet].sort();
  return { ips, domains, all: [...ips, ...domains] };
}

export function collectLocalProviderMeta(proxyProviders = {}, configBaseDir = '') {
  const servers = [];
  const names = [];
  for (const pp of Object.values(proxyProviders || {})) {
    if (!pp?.path) continue;
    try {
      const fullPath = path.resolve(configBaseDir || '.', pp.path);
      if (!fs.existsSync(fullPath)) continue;
      if (fullPath.endsWith('.yaml') || fullPath.endsWith('.yml')) {
        const parsed = YAML.parse(fs.readFileSync(fullPath, 'utf8'));
        const list = Array.isArray(parsed?.proxies) ? parsed.proxies : [];
        for (const p of list.slice(0, 500)) {
          if (p?.name) names.push(String(p.name));
          if (p?.server) servers.push(String(p.server));
        }
      }
    } catch {}
  }
  return { servers: [...new Set(servers)], names: [...new Set(names)] };
}

export function validateGlobalProxyTarget(globalProxy, availableNames = null) {
  const target = String(globalProxy || '').trim();
  if (!target) {
    const err = new Error('全局指定代理模式下必须指定 global_proxy 目标节点或策略组');
    err.statusCode = 400;
    throw err;
  }
  if (FORBIDDEN_GLOBAL_TARGETS.has(target)) {
    const err = new Error(`全局指定代理目标非法（禁止选择 ${target}，防止断网或自环）`);
    err.statusCode = 400;
    throw err;
  }
  if (availableNames && availableNames.size > 0 && !availableNames.has(target)) {
    const err = new Error(`全局指定代理目标不存在: "${target}"（请从可用节点或策略组列表中选择）`);
    err.statusCode = 400;
    throw err;
  }
  return target;
}

export function buildGlobalProtectionRules(rulesCfg, excluded) {
  const rules = [
    ...LOOPBACK_RULES,
    'IP-CIDR,192.168.0.0/16,🏠 本地局域网,no-resolve',
    'IP-CIDR,100.64.0.0/10,🏠 本地局域网,no-resolve',
    'IP-CIDR,10.0.0.0/8,🏢 办公内网,no-resolve',
    'IP-CIDR,172.16.0.0/12,🏢 办公内网,no-resolve',
    'RULE-SET,private-domain,🏠 本地局域网',
    ...NCSI_DOMAINS.map((d) => `DOMAIN-SUFFIX,${d},🌐 互联网直连`),
  ];
  for (const ip of excluded?.ips || []) {
    if (net.isIPv6(ip)) rules.push(`IP-CIDR6,${ip}/128,🌐 互联网直连,no-resolve`);
    else rules.push(`IP-CIDR,${ip}/32,🌐 互联网直连,no-resolve`);
  }
  for (const d of excluded?.domains || []) {
    rules.push(`DOMAIN-SUFFIX,${d},🌐 互联网直连`);
  }
  return rules;
}

export function resolveUdpPolicy(rulesCfg, kernelProxies = {}, explicitUdpSupported = undefined) {
  const routingMode = rulesCfg?.routing_mode || 'rule';
  if (routingMode !== 'global') {
    return {
      udpPolicy: 'proxy',
      udpSupported: null,
      reason: '非全局指定代理模式按常规分流规则处理 UDP',
    };
  }
  const targetName = String(rulesCfg?.global_proxy || '').trim();
  const proxyInfo = targetName && kernelProxies && typeof kernelProxies === 'object' ? kernelProxies[targetName] : null;
  let udpSupported = explicitUdpSupported !== undefined ? explicitUdpSupported : null;
  if (udpSupported === null && proxyInfo && typeof proxyInfo.udp === 'boolean') {
    udpSupported = proxyInfo.udp;
  }
  const strict = rulesCfg?.global_strict !== false;
  if (udpSupported === true) {
    return {
      udpPolicy: 'proxy',
      udpSupported: true,
      reason: `目标 "${targetName}" 明确支持 UDP 转发，UDP 流量随全局出口出站`,
    };
  }
  if (strict) {
    return {
      udpPolicy: 'reject_no_leak',
      udpSupported,
      reason: udpSupported === false
        ? `目标 "${targetName}" 不支持 UDP，严格模式下已拦截 UDP 防止静默回落直连`
        : `暂无法确认目标 "${targetName || '(未指定)'}" 的 UDP 转发能力，严格模式下已拦截 UDP 防止静默回落直连`,
    };
  }
  return {
    udpPolicy: 'warn_may_leak',
    udpSupported,
    reason: udpSupported === false
      ? `目标 "${targetName}" 不支持 UDP 且严格模式已关闭，UDP 流量可能回落直连泄露`
      : `暂无法确认目标 "${targetName || '(未指定)'}" 的 UDP 转发能力且严格模式已关闭，UDP 存在泄露风险`,
  };
}

export function buildRoutingPolicyDescriptor(rulesCfg, facts, excludedServers = { ips: [], domains: [], all: [] }, kernelProxies = {}, explicitUdpSupported = undefined) {
  const routingMode = rulesCfg?.routing_mode || 'rule';
  const officeDomains = [...(rulesCfg?.office_domains || []), ...(rulesCfg?.feishu_domains || [])].map((d) => String(d || '').trim().replace(/^\+?\.?/, '')).filter(Boolean);
  const publicDns = (rulesCfg?.dns?.public_nameservers || ['223.5.5.5', '119.29.29.29']).map((ip) => `${ip}#${facts?.publicIf || 'NET'}`);
  const officeDns = facts?.degradedSingleNic
    ? ['rcode://refused']
    : ((facts?.officeDns || []).length > 0
      ? facts.officeDns.map((ip) => `${ip}#${facts?.officeIf || '办公'}`)
      : ['rcode://refused']);
  const proxyDnsGroup = routingMode === 'global'
    ? GLOBAL_PROXY_GROUP
    : (rulesCfg?.profile_mode === 'cn_anti_gfw' ? '⚡ 自动测速' : '🚀 海外代理');
  const overseasDns = routingMode === 'direct'
    ? []
    : (rulesCfg?.dns?.proxy_nameservers || ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query']).map((u) => `${u}#${proxyDnsGroup}`);
  const udpInfo = resolveUdpPolicy(rulesCfg, kernelProxies, explicitUdpSupported);

  const exceptions = [
    {
      id: 'loopback',
      category: 'loopback',
      label: '本机与管理面',
      scope: ['localhost', '127.0.0.0/8', '::1', '控制面板端口'],
      outbound: '🔁 本机回环',
      reason: '防止代理劫持本地服务与管理面造成死循环',
    },
    {
      id: 'lan',
      category: 'lan',
      label: '局域网与私网',
      scope: ['192.168.0.0/16', '100.64.0.0/10', 'rule-set:private-domain'],
      outbound: '🏠 本地局域网',
      reason: '保障局域网设备与虚拟专网直连互通',
    },
    {
      id: 'office',
      category: 'office',
      label: '办公内网与企业域名',
      scope: ['10.0.0.0/8', '172.16.0.0/12', ...officeDomains.slice(0, 6), ...(officeDomains.length > 6 ? [`等共 ${officeDomains.length} 个域名`] : [])],
      outbound: facts?.degradedSingleNic ? 'REJECT' : '🏢 办公内网',
      reason: facts?.degradedSingleNic ? '办公网卡离线，按 Fail-Closed 拒绝防企业域名外泄' : '企业内网与飞书协同流量强制走办公网卡',
    },
    {
      id: 'ncsi',
      category: 'ncsi',
      label: 'Windows 网络状态探测',
      scope: [...NCSI_DOMAINS],
      outbound: '🌐 互联网直连',
      reason: '避免系统误报无网络',
    },
  ];
  if (routingMode !== 'direct') {
    exceptions.push({
      id: 'proxy_servers',
      category: 'proxy_server',
      label: '代理服务器引导直连',
      scope: excludedServers?.all?.length ? [...excludedServers.all] : ['当前无显式外置节点 IP/域名'],
      outbound: '🌐 互联网直连',
      reason: '代理服务器自身连接与解析直连出站，防止自环死循环',
    });
  }
  const lockedListeners = [
    { name: 'office-mixed', port: 17820, target: '🏢 办公出口', lock: true },
    ...(rulesCfg?.app_listeners || []).filter((a) => a && a.lock_target !== false).map((a) => ({ name: a.name, port: a.port, target: a.target, lock: true })),
    ...(rulesCfg?.chained_listeners || []).filter((c) => c?.enabled).map((c) => ({ name: c.name, port: c.port, target: c.proxy_name, lock: true })),
  ];
  if (lockedListeners.length > 0) {
    exceptions.push({
      id: 'app_listeners',
      category: 'listener',
      label: '独立专用端口',
      scope: lockedListeners.map((l) => `:${l.port} (${l.name} → ${l.target})`),
      outbound: '按专口独立 sub-rules 锁定',
      reason: '专用监听口保持与主策略隔离',
    });
  }
  if (rulesCfg?.takeover_mode === 'tun' && Array.isArray(rulesCfg?.tun?.route_exclude_address) && rulesCfg.tun.route_exclude_address.length > 0) {
    exceptions.push({
      id: 'tun_exclude',
      category: 'tun_exclude',
      label: 'TUN 排除网段',
      scope: [...rulesCfg.tun.route_exclude_address],
      outbound: '绕过虚拟网卡直接路由',
      reason: '私网、组播与回环网段不进入 TUN',
    });
  }

  return {
    udpPolicy: udpInfo.udpPolicy,
    udpSupported: udpInfo.udpSupported,
    udpReason: udpInfo.reason,
    exceptions,
    dnsPolicy: {
      mode: routingMode,
      domesticDns: publicDns,
      overseasDns,
      officeDns,
      bootstrapDns: publicDns,
    },
  };
}

export function loadRulesFile(rulesPath) {
  const effectivePath = resolveRulesFile(rulesPath);
  if (!fs.existsSync(effectivePath)) throw new Error(`未找到外部规则文件: ${effectivePath}`);
  const parsed = YAML.parse(fs.readFileSync(effectivePath, 'utf8')) || {};
  const engine = String(parsed.engine ?? 'mihomo').trim().toLowerCase() || 'mihomo';
  if (!VALID_ENGINES.includes(engine)) throw new Error(`无效 engine: ${parsed.engine}（仅支持 mihomo | concord）`);
  const routingMode = String(parsed.routing_mode ?? 'rule').trim().toLowerCase() || 'rule';
  if (!VALID_ROUTING_MODES.includes(routingMode)) throw new Error(`无效 routing_mode: ${parsed.routing_mode}（仅支持 direct | rule | global）`);
  const globalProxy = String(parsed.global_proxy ?? '').trim();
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

  const homeport = normalizeHomeportConfig(parsed.homeport);
  const chainedListeners = normalizeChainedListeners(parsed.chained_listeners);
  const rawExcludes = Array.isArray(parsed.tun?.route_exclude_address) ? parsed.tun.route_exclude_address : DEFAULT_EXCLUDES;
  return {
    engine,
    routing_mode: routingMode,
    global_proxy: globalProxy,
    global_strict: parsed.global_strict !== undefined ? Boolean(parsed.global_strict) : true,
    takeover_mode: takeoverMode, profile_mode: profileMode,
    block_quic_on_proxy: Boolean(parsed.block_quic_on_proxy),
    allow_lan: parsed.allow_lan !== undefined ? Boolean(parsed.allow_lan) : true,
    // 可选：显式限定代理/专道监听地址（默认沿用 allow_lan → 0.0.0.0 / false → 127.0.0.1）
    listen_host: parsed.listen_host ? String(parsed.listen_host).trim() : '',
    subscriptions, share_links: Array.isArray(parsed.share_links) ? parsed.share_links : [],
    dns: {
      // 强制锁定 redir-host，杜绝 fake-ip 静默透传
      enhanced_mode: 'redir-host',
      respect_rules: parsed.dns?.respect_rules !== false,
      listen: String(parsed.dns?.listen || '127.0.0.1:15353'),
      public_nameservers: parsed.dns?.public_nameservers?.length ? parsed.dns.public_nameservers.map(String) : ['223.5.5.5', '119.29.29.29'],
      proxy_nameservers: parsed.dns?.proxy_nameservers?.length ? parsed.dns.proxy_nameservers.map(String) : ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'],
    },
    sniffer: {
      enable: parsed.sniffer?.enable !== false, force_dns_mapping: parsed.sniffer?.force_dns_mapping !== false, parse_pure_ip: parsed.sniffer?.parse_pure_ip !== false,
      skip_domains: Array.isArray(parsed.sniffer?.skip_domains) ? parsed.sniffer.skip_domains.map(String) : ['Mijia Cloud', '+.hisense.com', '+.hisense.ad', '+.hmct.com'],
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
    homeport,
    ...(chainedListeners.length > 0 ? { chained_listeners: chainedListeners } : {}),
  };
}

const NET_ADAPTER_KEY = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}';
const ADAPTER_PROBE_TTL_MS = 60000;
let adapterProbeCache = { at: 0, value: null, inFlight: null };

// reg.exe 输出按控制台代码页编码（中文 Windows 为 GBK），先严格按 UTF-8 解码，失败再按 GBK 解码。
export function decodeWinCliBuffer(buf) {
  if (!buf || !buf.length) return '';
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf), 'utf8');
  if (typeof TextDecoder === 'function') {
    try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch {}
    try { return new TextDecoder('gbk').decode(bytes); } catch {}
  }
  return bytes.toString('latin1');
}

// 解析 reg query <Network\\{4D36E972-...}> /s /v Name 输出里的网卡别名（Connection\\Name）。
export function parseAdapterAliasesFromRegistryOutput(raw) {
  const out = [];
  for (const line of String(raw || '').split(/\r?\n/)) {
    const m = line.match(/^\s*Name\s+REG_SZ\s+(.+?)\s*$/);
    if (m && m[1]) out.push(m[1]);
  }
  return out;
}

// 读注册表拿网卡别名全集（无 PowerShell），与 os.networkInterfaces() 的活跃接口名取交集得到在线网卡。
function probeWindowsUpAdaptersSyncRaw() {
  if (process.platform !== 'win32') return null;
  const active = Object.entries(os.networkInterfaces() || {})
    .filter(([, addrs]) => (addrs || []).some((a) => !a.internal))
    .map(([name]) => name);
  let aliases = [];
  try {
    const res = spawnSync('reg.exe', ['query', NET_ADAPTER_KEY, '/s', '/v', 'Name'], { encoding: 'buffer', windowsHide: true, timeout: 3000 });
    if (res.status === 0 && res.stdout) aliases = parseAdapterAliasesFromRegistryOutput(decodeWinCliBuffer(res.stdout));
  } catch {}
  if (aliases.length && active.length) {
    const activeLower = new Set(active.map((n) => n.toLowerCase()));
    const matched = aliases.filter((n) => activeLower.has(n.toLowerCase()));
    if (matched.length) return matched;
  }
  return active.length ? active : null;
}

export function probeWindowsUpAdapters() {
  const now = Date.now();
  if (adapterProbeCache.value && (now - adapterProbeCache.at) < ADAPTER_PROBE_TTL_MS) return adapterProbeCache.value;
  const value = probeWindowsUpAdaptersSyncRaw();
  adapterProbeCache = { at: Date.now(), value: value ?? adapterProbeCache.value, inFlight: null };
  return adapterProbeCache.value;
}

// 异步探测在线网卡：命中缓存直接返回；过期时若已有旧值则立即返回旧值并后台刷新（stale-while-revalidate），绝不让请求等外部进程。
export async function probeWindowsUpAdaptersAsync() {
  const now = Date.now();
  const cached = adapterProbeCache.value;
  if (cached && (now - adapterProbeCache.at) < ADAPTER_PROBE_TTL_MS) return cached;
  if (adapterProbeCache.inFlight) return cached ?? adapterProbeCache.inFlight;
  const p = (async () => {
    await new Promise((r) => setImmediate(r));
    let value = null;
    try { value = probeWindowsUpAdaptersSyncRaw(); } catch {}
    const next = value ?? cached;
    adapterProbeCache = { at: Date.now(), value: next, inFlight: null };
    return next;
  })();
  adapterProbeCache.inFlight = p;
  if (cached) { p.catch(() => {}); return cached; }
  return p;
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

function resolveHomeportWithCred(homeportCfg, defaults) {
  if (!homeportCfg?.enabled || !homeportCfg.cred_id) return homeportCfg;
  if (!defaults.agentsRoot) return homeportCfg;
  const bin = path.join(defaults.agentsRoot, 'skills', 'common', 'hi-runtime', 'bin', 'device-ctx.mjs');
  if (!fs.existsSync(bin)) return homeportCfg;
  const resolved = { ...homeportCfg };
  const readField = (field) => {
    const res = spawnSync(process.execPath, [bin, 'cred-get', homeportCfg.cred_id, '--field', field], { encoding: 'utf8', windowsHide: true, timeout: 8000 });
    return res.status === 0 ? String(res.stdout || '').trim() : '';
  };
  if (!resolved.password) {
    const rawSecret = readField('password') || readField('secret');
    if (rawSecret) {
      // 支持整串 URI (socks5://user:pass@host:port) 或 host:port:user:pass 或纯密码
      if (/^(socks5|http):\/\//i.test(rawSecret)) {
        try {
          const u = new URL(rawSecret);
          if (!resolved.server && u.hostname) resolved.server = u.hostname;
          if (!resolved.port && u.port) resolved.port = Number(u.port);
          if (!resolved.username && u.username) resolved.username = decodeURIComponent(u.username);
          if (!resolved.password && u.password) resolved.password = decodeURIComponent(u.password);
          const proto = u.protocol.replace(/:$/, '').toLowerCase();
          if (VALID_HOMEPORT_PROTOCOLS.includes(proto)) resolved.protocol = proto;
        } catch {
          resolved.password = rawSecret;
        }
      } else {
        resolved.password = rawSecret;
      }
    }
  }
  if (!resolved.username) {
    const u = readField('username');
    if (u) resolved.username = u;
  }
  if (!resolved.server) {
    const s = readField('server') || readField('host');
    if (s) resolved.server = s;
  }
  if (!resolved.port) {
    const p = Number(readField('port'));
    if (Number.isInteger(p) && p >= 1 && p <= 65535) resolved.port = p;
  }
  return resolved;
}

function resolveChainedListenersSecrets(chainedList, defaults, configBaseDir) {
  if (!Array.isArray(chainedList) || chainedList.length === 0) return [];
  const bin = defaults.agentsRoot
    ? path.join(defaults.agentsRoot, 'skills', 'common', 'hi-runtime', 'bin', 'device-ctx.mjs')
    : '';
  const hasCredBin = Boolean(bin && fs.existsSync(bin));
  return chainedList.map((item) => {
    if (!item?.enabled) return item;
    const landing = { ...item.landing };
    if (!landing.password && landing.cred_id && hasCredBin) {
      const res = spawnSync(
        process.execPath,
        [bin, 'cred-get', landing.cred_id, '--field', landing.field || 'password'],
        { encoding: 'utf8', windowsHide: true, timeout: 8000 },
      );
      if (res.status === 0 && String(res.stdout || '').trim()) {
        landing.password = String(res.stdout || '').trim();
      }
    }
    if (!landing.password && landing.password_file) {
      const candidates = path.isAbsolute(landing.password_file)
        ? [landing.password_file]
        : [
            path.resolve(defaults.dataDir, landing.password_file),
            ...(configBaseDir ? [path.resolve(configBaseDir, landing.password_file)] : []),
          ];
      const hit = candidates.find((p) => fs.existsSync(p));
      if (hit) {
        landing.password = fs.readFileSync(hit, 'utf8').trim();
      }
    }
    return { ...item, landing };
  });
}

export function assertConcordPathConfined(rawPath, baseDir, label) {
  const val = String(rawPath || '').trim();
  if (!val) return;
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(resolvedBase, val);
  const rel = path.relative(resolvedBase, resolvedTarget);
  if (val.includes('..') || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`engine=concord 要求所有运行期路径收敛在工作目录 (${resolvedBase}) 内，拒绝越界路径 ${label}: ${val}`);
  }
  // 防符号链接逃逸（若目标或其父目录已存在，则核验 realpath 仍位于 baseDir 真实路径内）
  try {
    const realBase = fs.existsSync(resolvedBase) ? fs.realpathSync(resolvedBase) : resolvedBase;
    const probeTarget = fs.existsSync(resolvedTarget)
      ? resolvedTarget
      : (fs.existsSync(path.dirname(resolvedTarget)) ? path.dirname(resolvedTarget) : null);
    if (probeTarget) {
      const realTarget = fs.realpathSync(probeTarget);
      const realRel = path.relative(realBase, realTarget);
      if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
        throw new Error(`engine=concord 拒绝符号链接越界路径 ${label}: ${val} -> ${realTarget}`);
      }
    }
  } catch (err) {
    if (/engine=concord/.test(err?.message || '')) throw err;
  }
}

export function validateNoAdapterNameCollision(cfg, facts, rulesCfg = null) {
  const adapters = [facts?.officeIf, facts?.publicIf].map((s) => String(s || '').trim()).filter(Boolean);
  if (adapters.length === 0) return;
  const adapterMap = new Map(adapters.map((a) => [a.toLowerCase(), a]));
  const check = (name, source) => {
    const n = String(name || '').trim();
    if (!n) return;
    const hit = adapterMap.get(n.toLowerCase());
    if (hit) {
      throw new Error(`${source} 名称 "${n}" 与物理网卡名 "${hit}" 重名冲突（会导致 Concord DNS 路由劫持）`);
    }
  };
  if (rulesCfg?.homeport?.enabled) {
    check(rulesCfg.homeport.dialer_proxy, 'homeport.dialer_proxy');
  }
  for (const p of cfg?.proxies || []) check(p?.name, 'proxy');
  for (const g of cfg?.['proxy-groups'] || []) check(g?.name, 'proxy-group');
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
    if (sub.filter) validateRustRegex(sub.filter, `subscriptions[${sub.id}].filter`);
    if (sub.exclude_filter) validateRustRegex(sub.exclude_filter, `subscriptions[${sub.id}].exclude_filter`);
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

  const usedPorts = new Set([effectiveOfficePort]);
  for (const item of rulesCfg.app_listeners || []) {
    const basePort = Number(item?.port);
    if (!item?.name || !Number.isInteger(basePort) || basePort < 1 || basePort > 65535) continue;
    const p = applyPortOffset(basePort, offset);
    if (usedPorts.has(p)) continue;
    usedPorts.add(p);
    const subName = `app-${String(item.name).replace(/[^a-zA-Z0-9_-]/g, '-')}`;
    listeners.push({ name: String(item.name), type: item.protocol || 'mixed', port: p, listen: item.listen_host ? String(item.listen_host).trim() : listenHost, rule: subName });
    subRules[subName] = [...LOOPBACK_RULES, `MATCH,${item.target || '🏢 办公内网'}`];
  }
  // Homeport 可选 P2 专口（如 local_port: 10830 -> homeport-10830，受 portOffset 联动）
  const hp = rulesCfg.homeport;
  if (hp?.enabled && Number.isInteger(hp.local_port) && hp.local_port >= 1 && hp.local_port <= 65535) {
    const hpPort = applyPortOffset(hp.local_port, offset);
    if (!usedPorts.has(hpPort)) {
      usedPorts.add(hpPort);
      const hpName = `homeport-${hp.local_port}`;
      const hpSubName = `app-${hpName}`;
      listeners.push({ name: hpName, type: 'mixed', port: hpPort, listen: listenHost, rule: hpSubName });
      subRules[hpSubName] = [...LOOPBACK_RULES, `MATCH,${HOMEPORT_PROXY_NAME}`];
    }
  }
  // 独立链式住宅/专用出口监听口（默认严格绑定 127.0.0.1，带专属拦截 sub-rules，绝不进入全局/TUN 规则）
  for (const item of rulesCfg.chained_listeners || []) {
    if (!item?.enabled) continue;
    const p = applyPortOffset(item.port, offset);
    if (usedPorts.has(p)) continue;
    usedPorts.add(p);
    const subName = `app-${String(item.name).replace(/[^a-zA-Z0-9_-]/g, '-')}`;
    listeners.push({
      name: item.name,
      type: item.protocol || 'mixed',
      port: p,
      listen: item.listen_host || '127.0.0.1',
      rule: subName,
    });
    const blockRules = (item.block_domains || []).map((d) => `DOMAIN-SUFFIX,${d},REJECT`);
    subRules[subName] = [...LOOPBACK_RULES, ...blockRules, `MATCH,${item.proxy_name}`];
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

function buildRulesAndDnsSection(opts, facts, rulesCfg, hasProviders, dnsListen, configBaseDir, excludedServers = { ips: [], domains: [], all: [] }, udpInfo = { udpPolicy: 'proxy' }) {
  const routingMode = rulesCfg.routing_mode || 'rule';
  const isGlobal = routingMode === 'global';
  const isDirect = routingMode === 'direct';
  const isAntiGfw = rulesCfg.profile_mode === 'cn_anti_gfw';
  const allOfficeDomains = [...rulesCfg.office_domains, ...rulesCfg.feishu_domains].map((d) => String(d || '').trim().replace(/^\+?\.?/, '')).filter(Boolean);
  const officeDomainSet = new Set(allOfficeDomains.map((d) => d.toLowerCase()));
  const hp = rulesCfg.homeport;
  const homeportDomains = hp?.enabled
    ? collectHomeportDomains(hp).filter((d) => !officeDomainSet.has(d) && !allOfficeDomains.some((od) => matchDomainSuffix(d, od)))
    : [];

  const publicDns = rulesCfg.dns.public_nameservers.map((ip) => `${ip}#${facts.publicIf}`);
  const officeDns = facts.degradedSingleNic ? [] : facts.officeDns.map((ip) => `${ip}#${facts.officeIf}`);
  // 办公 DNS 不可用时 fail-closed：办公/飞书域名直接返回 REFUSED，绝不回退公共 DNS 造成内网域名外泄
  const policyDns = officeDns.length > 0 ? officeDns : ['rcode://refused'];
  const proxyDnsGroup = isGlobal ? GLOBAL_PROXY_GROUP : ((isAntiGfw && hasProviders) ? '⚡ 自动测速' : '🚀 海外代理');
  const proxyDns = rulesCfg.dns.proxy_nameservers.map((u) => `${u}#${proxyDnsGroup}`);
  const homeportDohDns = rulesCfg.dns.proxy_nameservers.map((u) => `${u}#${hasProviders ? (hp?.dialer_proxy || HOMEPORT_JUMP_GROUP) : '🚀 海外代理'}`);

  const nameserverPolicy = {};
  for (const d of allOfficeDomains) nameserverPolicy[`+.${d}`] = [...policyDns];
  for (const d of NCSI_DOMAINS) nameserverPolicy[`+.${d}`] = [...publicDns];
  if (isGlobal) {
    // 代理服务器自身域名强制走公网直连引导 DNS，避免 DNS 死循环
    for (const d of excludedServers.domains || []) {
      nameserverPolicy[`+.${d}`] = [...publicDns];
    }
  }
  // Homeport force_doh：即使在 company_direct 模式下也将住宅域名注入无污染 DoH，且绝不覆盖办公/飞书域
  if (!isDirect && !isGlobal && hp?.enabled && hp.force_doh) {
    for (const d of homeportDomains) {
      const key = `+.${d}`;
      if (!nameserverPolicy[key]) nameserverPolicy[key] = [...homeportDohDns];
    }
    // P4 custom.direct 逃生域名覆盖回 publicDns，保证逃生子域（如 escape.claude.ai）DNS 与数据面一致
    for (const entry of rulesCfg.custom?.direct || []) {
      const val = String(entry || '').trim();
      if (!val || val.includes('/') || net.isIP(val) !== 0) continue;
      const d = val.replace(/^\+?\.?/, '').toLowerCase();
      if (!d || officeDomainSet.has(d) || allOfficeDomains.some((od) => matchDomainSuffix(d, od))) continue;
      nameserverPolicy[`+.${d}`] = [...publicDns];
    }
  }
  nameserverPolicy['rule-set:cn-domain'] = [...publicDns];
  nameserverPolicy['rule-set:private-domain'] = [...publicDns];
  if (!isDirect && !isGlobal && isAntiGfw && hasProviders) nameserverPolicy['rule-set:gfw'] = [...proxyDns];

  const ruleProviders = {};
  for (const def of RULE_PROVIDER_DEFS) {
    let p = path.join(opts.rulesDir, `${def.id}.mrs`);
    if (def.id === 'cn-ip' && opts.cnIpFile) p = opts.cnIpFile;
    if (def.id === 'cn-domain' && opts.cnDomainFile) p = opts.cnDomainFile;
    const cfgRulePath = toPortableConfigPath(p, configBaseDir, { prefixDot: true });
    ruleProviders[def.id] = { type: 'http', behavior: def.behavior, format: 'mrs', url: def.url, path: cfgRulePath, interval: 86400 };
  }

  let rules;
  if (isGlobal) {
    rules = [
      ...buildGlobalProtectionRules(rulesCfg, excludedServers),
      ...rulesCfg.custom.office.map((e) => formatCustomRule(e, '🏢 办公内网')).filter(Boolean),
      ...allOfficeDomains.map((d) => `DOMAIN-SUFFIX,${d},🏢 办公内网`),
      ...(rulesCfg.block_quic_on_proxy ? ['AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'] : []),
      ...(udpInfo?.udpPolicy === 'reject_no_leak' ? ['NETWORK,UDP,REJECT'] : []),
      `MATCH,${GLOBAL_PROXY_GROUP}`,
    ];
  } else if (isDirect) {
    rules = [
      ...LOOPBACK_RULES,
      'IP-CIDR,192.168.0.0/16,🏠 本地局域网,no-resolve',
      'IP-CIDR,100.64.0.0/10,🏠 本地局域网,no-resolve',
      'IP-CIDR,10.0.0.0/8,🏢 办公内网,no-resolve',
      'IP-CIDR,172.16.0.0/12,🏢 办公内网,no-resolve',
      ...NCSI_DOMAINS.map((d) => `DOMAIN-SUFFIX,${d},🌐 互联网直连`),
      ...rulesCfg.custom.office.map((e) => formatCustomRule(e, '🏢 办公内网')).filter(Boolean),
      ...rulesCfg.custom.direct.map((e) => formatCustomRule(e, '🌐 互联网直连')).filter(Boolean),
      ...allOfficeDomains.map((d) => `DOMAIN-SUFFIX,${d},🏢 办公内网`),
      'RULE-SET,private-domain,🏠 本地局域网',
      'MATCH,🌐 互联网直连',
    ];
  } else {
    rules = [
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
      // P5 Homeport 链式住宅分层：紧随办公/飞书域之后、gfw/cn-domain 之前，不含 IP-ASN
      ...homeportDomains.map((d) => `DOMAIN-SUFFIX,${d},${HOMEPORT_PROXY_NAME}`),
      'RULE-SET,private-domain,🏠 本地局域网',
      ...(rulesCfg.block_quic_on_proxy ? ['AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'] : []),
      ...(isAntiGfw ? ['RULE-SET,gfw,🚀 海外代理'] : []),
      'RULE-SET,cn-domain,🌐 互联网直连',
      'RULE-SET,cn-ip,🌐 互联网直连,no-resolve',
      'MATCH,🚀 海外代理',
    ];
  }

  const sniffer = {
    enable: rulesCfg.sniffer?.enable !== false,
    'force-dns-mapping': rulesCfg.sniffer?.force_dns_mapping !== false,
    'parse-pure-ip': rulesCfg.sniffer?.parse_pure_ip !== false,
    'override-destination': true,
    sniff: { HTTP: { ports: [80, '8080-8880'], 'override-destination': true }, TLS: { ports: [443, 8443] }, QUIC: { ports: [443, 8443] } },
    'skip-domain': [...new Set([...(rulesCfg.sniffer?.skip_domains || []), 'Mijia Cloud', ...NCSI_DOMAINS.map((d) => `+.${d}`)])],
  };

  // direct 模式移除 fallback: proxyDns，确保纯直连不偷跑代理 DNS；
  // global 模式将非办公/非引导公网域名直接导向 proxyDns（proxy-server-nameserver 保持 publicDns 引导解析）。
  const dns = isDirect
    ? {
        enable: true, ipv6: false, 'enhanced-mode': 'redir-host', 'respect-rules': rulesCfg.dns.respect_rules, listen: dnsListen,
        'default-nameserver': publicDns, 'proxy-server-nameserver': publicDns, nameserver: publicDns,
        'nameserver-policy': nameserverPolicy,
      }
    : (isGlobal
      ? {
          enable: true, ipv6: false, 'enhanced-mode': 'redir-host', 'respect-rules': rulesCfg.dns.respect_rules, listen: dnsListen,
          'default-nameserver': publicDns, 'proxy-server-nameserver': publicDns, nameserver: proxyDns, fallback: proxyDns,
          'fallback-filter': { geoip: true, 'geoip-code': 'CN', ipcidr: ['240.0.0.0/4', '0.0.0.0/32'] },
          'nameserver-policy': nameserverPolicy,
        }
      : {
          enable: true, ipv6: false, 'enhanced-mode': 'redir-host', 'respect-rules': rulesCfg.dns.respect_rules, listen: dnsListen,
          'default-nameserver': publicDns, 'proxy-server-nameserver': publicDns, nameserver: publicDns, fallback: proxyDns,
          'fallback-filter': { geoip: true, 'geoip-code': 'CN', ipcidr: ['240.0.0.0/4', '0.0.0.0/32'] },
          'nameserver-policy': nameserverPolicy,
        });
  return { dns, sniffer, ruleProviders, rules, homeportDomainCount: homeportDomains.length };
}

function buildEgressSection(facts, rulesCfg, proxyProviders, resolvedHomeport = null, resolvedChained = []) {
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

  const hp = resolvedHomeport || rulesCfg.homeport;
  if (hp?.enabled) {
    // 前置跳板策略组：仅代理链节点，严禁包含 🌐 互联网直连 与 🏠 静态住宅出口
    proxyGroups.push(
      hasProviders
        ? { name: HOMEPORT_JUMP_GROUP, type: 'select', proxies: ['⚡ 自动测速', '🛡️ 故障转移'], use: providerIds }
        : { name: HOMEPORT_JUMP_GROUP, type: 'select', proxies: ['🚀 海外代理'] },
    );
    // 静态住宅出口节点：使用 dialer-proxy，绝不叠加 interface-name
    const hpNode = {
      name: HOMEPORT_PROXY_NAME,
      type: hp.protocol,
      server: hp.server,
      port: Number(hp.port),
      ...(hp.username ? { username: hp.username } : {}),
      ...(hp.password ? { password: hp.password } : {}),
      ...(hp.protocol === 'socks5' ? { udp: true } : {}),
      'dialer-proxy': hp.dialer_proxy || HOMEPORT_JUMP_GROUP,
    };
    proxies.push(hpNode);
  }

  for (const item of resolvedChained || []) {
    if (!item?.enabled) continue;
    let dialerProxy = '🚀 海外代理';
    if (hasProviders && Array.isArray(item.transits) && item.transits.length > 0) {
      const transitNames = [];
      for (const t of item.transits) {
        transitNames.push(t.name);
        proxyGroups.push({
          name: t.name,
          type: t.type || 'fallback',
          use: providerIds,
          ...(t.filter ? { filter: t.filter } : {}),
          ...(t.exclude_filter ? { 'exclude-filter': t.exclude_filter } : {}),
          url: 'https://www.gstatic.com/generate_204',
          interval: 300,
        });
      }
      proxyGroups.push({
        name: item.transit_fallback_group,
        type: 'fallback',
        proxies: transitNames,
        url: 'https://www.gstatic.com/generate_204',
        interval: 300,
      });
      proxyGroups.push({
        name: item.transit_select_group,
        type: 'select',
        proxies: [item.transit_fallback_group, ...transitNames],
      });
      dialerProxy = item.transit_select_group;
    }
    const l = item.landing;
    const node = {
      name: item.proxy_name,
      type: l.type,
      server: l.server,
      port: Number(l.port),
      ...(l.type === 'ss' && l.cipher ? { cipher: l.cipher } : {}),
      ...(l.type !== 'ss' && l.username ? { username: l.username } : {}),
      ...(l.password ? { password: l.password } : {}),
      ...(l.type === 'ss' || l.type === 'socks5' ? { udp: l.udp !== false } : {}),
      'dialer-proxy': dialerProxy,
    };
    proxies.push(node);
  }

  // 办公网卡离线时办公出口只指向故障拒绝节点，避免办公/飞书流量静默滑落到 NET 公网出口
  proxyGroups.push({ name: '🏢 办公出口', type: 'select', proxies: facts.degradedSingleNic ? ['🏢 办公内网'] : ['🏢 办公内网', '🌐 互联网直连'] });

  // 全局指定代理专用策略组（避免直接 MATCH,<provider节点> 导致 -t 校验报错）
  if (rulesCfg.routing_mode === 'global') {
    const localProxyNames = proxies
      .map((p) => p.name)
      .filter((n) => n && !FORBIDDEN_GLOBAL_TARGETS.has(n));
    const localGroupNames = proxyGroups
      .map((g) => g.name)
      .filter((n) => n && !FORBIDDEN_GLOBAL_TARGETS.has(n));
    const baseCandidates = [...new Set([
      ...localGroupNames,
      ...localProxyNames,
    ])];
    const requested = String(rulesCfg.global_proxy || '').trim();
    const orderedCandidates = requested && baseCandidates.includes(requested)
      ? [requested, ...baseCandidates.filter((n) => n !== requested)]
      : baseCandidates;
    const globalGroup = {
      name: GLOBAL_PROXY_GROUP,
      type: 'select',
      proxies: orderedCandidates,
      ...(hasProviders ? { use: providerIds } : {}),
    };
    proxyGroups.unshift(globalGroup);
  }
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

function matchSharedListenerRule({ rulesCfg, inPort, target, isDomain, isIp, publicDns, proxyDns, homeportDns, hit, officeHit, includeHomeport = true }) {
  if (!inPort) return null;
  const hp = rulesCfg.homeport;
  const isHpPort = Boolean(includeHomeport && hp?.enabled && hp.local_port && Number(hp.local_port) === inPort);
  const chained = (rulesCfg.chained_listeners || []).find((c) => c?.enabled && Number(c.port) === inPort);
  const app = inPort === 17820 ? null : (rulesCfg.app_listeners || []).find((a) => Number(a.port) === inPort);
  if (!(inPort === 17820 || app || isHpPort || chained)) return null;
  if (isLoopbackTarget(target, isDomain, isIp)) return hit('P2', 'SUB-RULE,LOCALHOST/127.0.0.0/8,🔁 本机回环', '🔁 本机回环', 'lo', publicDns, `命中 P2 入口专道 :${inPort} 回环规则。`);
  if (chained) {
    const blk = isDomain ? (chained.block_domains || []).find((d) => matchDomainSuffix(target, d)) : null;
    if (blk) return hit('P2', `SUB-RULE,DOMAIN-SUFFIX,${blk},REJECT`, 'REJECT', 'none', publicDns, `命中 P2 链式专口 :${inPort} (${chained.name}) 更新流量拦截规则。`);
    return hit('P2', `LISTENER,${chained.name}:${inPort}`, chained.proxy_name, undefined, proxyDns, `命中 P2 链式专口 :${inPort} (${chained.name})。`);
  }
  if (inPort === 17820) return officeHit('P2', `LISTENER,office-mixed:${inPort}`, '🏢 办公出口', `命中 P2 入口专道 :${inPort} (office-mixed)。`);
  if (app && app.lock_target !== false) {
    const isOff = app.target.includes('办公');
    if (isOff) return officeHit('P2', `LISTENER,${app.name}:${inPort}`, app.target, `命中 P2 入口专道 :${inPort} (${app.name})。`);
    return hit('P2', `LISTENER,${app.name}:${inPort}`, app.target, undefined, publicDns, `命中 P2 入口专道 :${inPort} (${app.name})。`);
  }
  if (isHpPort) return hit('P2', `LISTENER,homeport-${inPort}:${inPort}`, HOMEPORT_PROXY_NAME, undefined, homeportDns, `命中 P2 Homeport 住宅专口 :${inPort}。`);
  return null;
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
  const hp = rulesCfg.homeport;
  const homeportDns = hp?.force_doh
    ? `${rulesCfg.dns.proxy_nameservers[0]}#${hp.dialer_proxy || HOMEPORT_JUMP_GROUP}`
    : proxyDns;
  const homeportDomains = hp?.enabled
    ? collectHomeportDomains(hp).filter((d) => !officeDomains.some((od) => matchDomainSuffix(d, od)))
    : [];
  const sniffSkipped = isDomain && ([...(rulesCfg.sniffer?.skip_domains || []), ...NCSI_DOMAINS].some((d) => matchDomainSuffix(target, d)));
  const hit = (layer, matchedRule, outboundGroup, effectiveInterface = facts.publicIf, dnsUpstream = publicDns, explanation = '', skip = sniffSkipped) => ({ layer, matchedRule, outboundGroup, effectiveInterface, dnsUpstream, sniffSkipped: skip, explanation, normalizedTarget: target, officeDegraded });
  const officeHit = (layer, matchedRule, group, explanation) => (officeDegraded
    ? hit(layer, matchedRule, 'REJECT', 'none', 'rcode://refused', `${explanation} 办公网卡离线，已 fail-closed 拒绝。`)
    : hit(layer, matchedRule, group, facts.officeIf, officeDns, explanation));

  const sharedListenerHit = matchSharedListenerRule({
    rulesCfg, inPort, target, isDomain, isIp, publicDns, proxyDns, homeportDns, hit, officeHit,
    includeHomeport: rulesCfg.routing_mode !== 'direct' && rulesCfg.routing_mode !== 'global',
  });
  if (sharedListenerHit) return sharedListenerHit;

  if (rulesCfg.routing_mode === 'global') {
    const excluded = collectExcludedProxyServers(rulesCfg, query.providerServers || rulesCfg._providerServers || []);
    const globalDns = `${rulesCfg.dns.proxy_nameservers[0]}#${GLOBAL_PROXY_GROUP}`;
    if (isLoopbackTarget(target, isDomain, isIp)) return hit('PROTECT', 'LOCALHOST/127.0.0.0/8,🔁 本机回环', '🔁 本机回环', 'lo', publicDns, '全局模式防环回：本机回环直通。');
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
    if (isIp && (matchIpv4Cidr(target, '192.168.0.0/16') || matchIpv4Cidr(target, '100.64.0.0/10'))) return hit('PROTECT', 'IP-CIDR,LAN/CGNAT,🏠 本地局域网,no-resolve', '🏠 本地局域网', facts.publicIf, publicDns, '全局模式保护：私网/CGNAT 直通。');
    if (isIp && (matchIpv4Cidr(target, '10.0.0.0/8') || matchIpv4Cidr(target, '172.16.0.0/12'))) return officeHit('PROTECT', 'IP-CIDR,10.0.0.0/8|172.16.0.0/12,🏢 办公内网,no-resolve', '🏢 办公内网', '全局模式保护：办公私网直通。');
    if (isDomain && NCSI_DOMAINS.some((d) => matchDomainSuffix(target, d))) return hit('PROTECT', `DOMAIN-SUFFIX,${target},🌐 互联网直连`, '🌐 互联网直连', facts.publicIf, publicDns, '全局模式保护：NCSI 网络探测直连。', true);
    if ((isIp && excluded.ips.includes(target)) || (isDomain && excluded.domains.some((d) => matchDomainSuffix(target, d)))) {
      return hit('PROTECT', `PROXY-SERVER-BYPASS,${target},🌐 互联网直连`, '🌐 互联网直连', facts.publicIf, publicDns, '全局模式防环回：代理服务器自身地址直连排除。');
    }
    const customOffGlobal = (rulesCfg.custom?.office || []).find((e) => (isIp ? matchIpv4Cidr(target, e) : matchDomainSuffix(target, e)));
    if (customOffGlobal) return officeHit('PROTECT', `${isIp ? 'IP-CIDR' : 'DOMAIN-SUFFIX'},${customOffGlobal},🏢 办公内网`, '🏢 办公内网', `全局模式保护：命中 custom.office (${customOffGlobal})。`);
    const offDomGlobal = isDomain ? officeDomains.find((d) => matchDomainSuffix(target, d)) : null;
    if (offDomGlobal) return officeHit('PROTECT', `DOMAIN-SUFFIX,${offDomGlobal},🏢 办公内网`, '🏢 办公内网', '全局模式保护：海信/飞书企业域。');
    if (rulesCfg.block_quic_on_proxy && protocol === 'udp' && dstPort === 443) return hit('PROTECT', 'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT', 'REJECT', 'none', globalDns, '全局模式拦截 QUIC (UDP 443)。');
    const udpInfo = resolveUdpPolicy(rulesCfg, query.kernelProxies || {}, query.udpSupported);
    if (protocol === 'udp' && udpInfo.udpPolicy === 'reject_no_leak') {
      return { ...hit('PROTECT', 'NETWORK,UDP,REJECT', 'REJECT', 'none', globalDns, udpInfo.reason), udpPolicy: udpInfo.udpPolicy };
    }
    const selectedGlobal = rulesCfg.global_proxy || GLOBAL_PROXY_GROUP;
    return { ...hit('GLOBAL', `MATCH,${GLOBAL_PROXY_GROUP}`, selectedGlobal, facts.publicIf, globalDns, `全局指定代理模式：全部公网流量收敛至 ${selectedGlobal}。`), globalProxyGroup: GLOBAL_PROXY_GROUP, udpPolicy: udpInfo.udpPolicy };
  }

  if (rulesCfg.routing_mode === 'direct') {
    if (isLoopbackTarget(target, isDomain, isIp)) return hit('P1', 'LOCALHOST/127.0.0.0/8,🔁 本机回环', '🔁 本机回环', 'lo', publicDns, '直连模式：本机回环直通。');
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
    if (isIp && (matchIpv4Cidr(target, '192.168.0.0/16') || matchIpv4Cidr(target, '100.64.0.0/10'))) return hit('P1', 'IP-CIDR,LAN/CGNAT,🏠 本地局域网,no-resolve', '🏠 本地局域网', facts.publicIf, publicDns, '直连模式：私网/CGNAT 直通。');
    if (isIp && (matchIpv4Cidr(target, '10.0.0.0/8') || matchIpv4Cidr(target, '172.16.0.0/12'))) return officeHit('P5', 'IP-CIDR,10.0.0.0/8|172.16.0.0/12,🏢 办公内网,no-resolve', '🏢 办公内网', '直连模式：企业办公私网直通。');
    if (isDomain && NCSI_DOMAINS.some((d) => matchDomainSuffix(target, d))) return hit('P4', `DOMAIN-SUFFIX,${target},🌐 互联网直连`, '🌐 互联网直连', facts.publicIf, publicDns, '直连模式：微软 NCSI 探测白名单。', true);
    const customOffDir = (rulesCfg.custom?.office || []).find((e) => (isIp ? matchIpv4Cidr(target, e) : matchDomainSuffix(target, e)));
    if (customOffDir) return officeHit('P4', `${isIp ? 'IP-CIDR' : 'DOMAIN-SUFFIX'},${customOffDir},🏢 办公内网`, '🏢 办公内网', `直连模式：命中 custom.office (${customOffDir})。`);
    const customDir = (rulesCfg.custom?.direct || []).find((e) => (isIp ? matchIpv4Cidr(target, e) : matchDomainSuffix(target, e)));
    if (customDir) return hit('P4', `${isIp ? 'IP-CIDR' : 'DOMAIN-SUFFIX'},${customDir},🌐 互联网直连`, '🌐 互联网直连', facts.publicIf, publicDns, `直连模式：命中 custom.direct (${customDir})。`);
    const offDomDir = isDomain ? officeDomains.find((d) => matchDomainSuffix(target, d)) : null;
    if (offDomDir) return officeHit('P5', `DOMAIN-SUFFIX,${offDomDir},🏢 办公内网`, '🏢 办公内网', '直连模式：海信/飞书企业域走办公内网。');
    return hit('DIRECT', 'MATCH,🌐 互联网直连', '🌐 互联网直连', facts.publicIf, publicDns, '直连模式：全部公网流量直接出站，不经过代理。');
  }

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
  const hpDom = (hp?.enabled && isDomain) ? homeportDomains.find((d) => matchDomainSuffix(target, d)) : null;
  if (hpDom) return hit('P5', `DOMAIN-SUFFIX,${hpDom},${HOMEPORT_PROXY_NAME}`, HOMEPORT_PROXY_NAME, facts.publicIf, homeportDns, `命中 P5 Homeport 链式住宅风控域 (${hpDom})。`);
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
  // 校验所有订阅正则（即使被 --no-sub 跳过也校验配置合法性）
  for (const sub of rulesCfg.subscriptions || []) {
    if (sub.filter) validateRustRegex(sub.filter, `subscriptions[${sub.id}].filter`);
    if (sub.exclude_filter) validateRustRegex(sub.exclude_filter, `subscriptions[${sub.id}].exclude_filter`);
  }
  const { proxyProviders, providerErrors } = resolveProviders(opts, facts, rulesCfg, defaults, configBaseDir);
  const hasProviders = Object.keys(proxyProviders).length > 0;
  const providerMeta = collectLocalProviderMeta(proxyProviders, configBaseDir);
  const resolvedHomeport = resolveHomeportWithCred(rulesCfg.homeport, defaults);
  const resolvedChained = resolveChainedListenersSecrets(rulesCfg.chained_listeners, defaults, configBaseDir);
  const effectiveRulesForExclude = { ...rulesCfg, homeport: resolvedHomeport, chained_listeners: resolvedChained };
  const excludedServers = collectExcludedProxyServers(effectiveRulesForExclude, [...(opts.providerServers || []), ...providerMeta.servers]);

  if (rulesCfg.routing_mode === 'global') {
    validateGlobalProxyTarget(rulesCfg.global_proxy, null);
  }

  const udpInfo = resolveUdpPolicy(rulesCfg, opts.kernelProxies || {}, opts.udpSupported);
  const ing = buildIngressSection(opts, rulesCfg);
  const rd = buildRulesAndDnsSection(opts, facts, rulesCfg, hasProviders, ing.dnsListen, configBaseDir, excludedServers, udpInfo);
  const eg = buildEgressSection(facts, rulesCfg, proxyProviders, resolvedHomeport, resolvedChained);

  const hasProcessRules = rulesCfg.routing_mode === 'rule' && ((rulesCfg.bypass_processes?.length || 0) > 0 || (rulesCfg.office_processes?.length || 0) > 0);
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

  // 安全护栏 1：代理/策略组名不得与物理网卡重名
  validateNoAdapterNameCollision(cfg, facts, rulesCfg);

  // 安全护栏 2：engine === 'concord' 时所有运行期路径必须收敛在 configBaseDir 内且无越界/符号链接逃逸
  if (rulesCfg.engine === 'concord') {
    assertConcordPathConfined(cfg['external-ui'], configBaseDir, 'external-ui');
    for (const [id, rp] of Object.entries(cfg['rule-providers'] || {})) {
      assertConcordPathConfined(rp?.path, configBaseDir, `rule-providers.${id}.path`);
    }
    for (const [id, pp] of Object.entries(cfg['proxy-providers'] || {})) {
      assertConcordPathConfined(pp?.path, configBaseDir, `proxy-providers.${id}.path`);
    }
  }

  const header = `# HiNetManager v5.0 (GPL-3.0) - 双引擎(${rulesCfg.engine}) + 原生 Providers + P1–P6 分流 + Homeport + 防 DNS 泄漏\n# engine=${rulesCfg.engine} platform=${opts.platform} takeover_mode=${rulesCfg.takeover_mode} profile_mode=${rulesCfg.profile_mode} office_if=${facts.officeIf} public_if=${facts.publicIf} degradedSingleNic=${facts.degradedSingleNic}\n`;
  const yamlText = `${header}${YAML.stringify(cfg, { lineWidth: 0 })}`;
  const summary = {
    ok: true, out: opts.out || null, engine: rulesCfg.engine, platform: opts.platform,
    routingMode: rulesCfg.routing_mode || 'rule',
    globalProxy: rulesCfg.routing_mode === 'global' ? (rulesCfg.global_proxy || '') : null,
    globalStrict: rulesCfg.global_strict !== false,
    udpPolicy: udpInfo.udpPolicy,
    udpSupported: udpInfo.udpSupported,
    excludedProxyServerCount: excludedServers.all.length,
    takeoverMode: rulesCfg.takeover_mode, profileMode: rulesCfg.profile_mode,
    officeIf: facts.officeIf, publicIf: facts.publicIf, degradedSingleNic: Boolean(facts.degradedSingleNic), officeFailClosed: Boolean(facts.degradedSingleNic),
    controller: cfg['external-controller'], mixedPort: cfg['mixed-port'], officePort: cfg.listeners?.[0]?.port || opts.portOffice,
    portOffset: Number(opts.portOffset) || 0, forceDisableTun: Boolean(opts.forceDisableTun), uiDir: opts.uiDir, tunEnabled: Boolean(cfg.tun?.enable),
    providerCount: Object.keys(proxyProviders).length, providerIds: Object.keys(proxyProviders), providerErrors,
    ruleProviderCount: Object.keys(cfg['rule-providers'] || {}).length, proxyCount: cfg.proxies.length, groupCount: cfg['proxy-groups'].length,
    ruleCount: cfg.rules.length, policyCount: Object.keys(cfg.dns['nameserver-policy'] || {}).length,
    homeportEnabled: Boolean(rulesCfg.homeport?.enabled), homeportDomainCount: rd.homeportDomainCount || 0,
    chainedListenerCount: (rulesCfg.chained_listeners || []).filter((c) => c?.enabled).length,
  };
  if (opts.out) {
    atomicWriteFileSync(opts.out, yamlText);
  }
  return { yamlText, summary, cfg };
}
