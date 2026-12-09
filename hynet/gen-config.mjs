#!/usr/bin/env node
/**
 * HyNet Manager 配置生成器 v1.1 (GPL-3.0)
 *
 * 零硬编码域名、零硬编码绝对路径，支持 4 桶极简分流模型：
 * 1. 本机与局域网
 * 2. 办公与飞书（读取外部 hynet-rules.yaml）
 * 3. 自定义特调（custom.direct / custom.proxy / custom.office）
 * 4. 绕过大陆 IP（cn-ip.mrs）+ 海外代理兜底
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export function getDefaultPaths() {
  const devCache = process.env.DEV_CACHE?.trim() || path.join(os.homedir(), '.cache');
  const devTmp = process.env.DEV_TMP?.trim() || os.tmpdir();
  const agentsRoot = process.env.AGENTS_ROOT?.trim() || '';

  return {
    devCache,
    devTmp,
    agentsRoot,
    rulesFile: path.join(__dirname, 'hynet-rules.yaml'),
    uiDir: path.join(devCache, 'hynet-manager', 'ui'),
    cnIpFile: path.join(devCache, 'hynet-manager', 'rules', 'cn-ip.mrs')
  };
}

function printHelp() {
  const defaults = getDefaultPaths();
  console.log(`用法: node hynet/gen-config.mjs [选项]

选项:
  --platform <wsl|windows>  目标运行平台（默认: wsl）
  --port-ctl <host:port>    External Controller 地址（默认: 127.0.0.1:19090）
  --port-mixed <port>       Mixed 通用代理端口（默认: 17890）
  --port-office <port>      Office 专用混合端口（默认: 17820）
  --ui-dir <path>           WebUI 静态资源目录（默认: ${defaults.uiDir}）
  --rules <path>            外部规则 YAML 路径（默认: ${defaults.rulesFile}）
  --cn-ip <path>            大陆 IP 规则集(.mrs)路径（默认: ${defaults.cnIpFile}）
  --secret <str>            Controller API 密钥（默认: 空）
  --sub-cred <cred-id>      可选：经 device-ctx cred-get 读取私有订阅（仅取 proxies）
  --cred-field <field>      凭据字段名（默认: secret）
  --sub-file <path>         可选：从本地 YAML 文件读取订阅（仅取 proxies）
  --net-config <path>       指定 hi-duo-net config.json 路径（缺失时使用默认参数）
  --office-if <name>        显式覆盖办公网接口名
  --public-if <name>        显式覆盖公网接口名
  --office-dns <ip,ip>      显式覆盖办公 DNS（逗号分隔）
  --out <path>              输出 YAML 文件路径（不传则输出到 stdout）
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

export function parseGenArgs(argv) {
  const defaults = getDefaultPaths();
  const opts = {
    platform: process.platform === 'win32' ? 'windows' : 'wsl',
    portCtl: '127.0.0.1:19090',
    portMixed: 17890,
    portOffice: 17820,
    uiDir: defaults.uiDir,
    rulesFile: defaults.rulesFile,
    cnIpFile: defaults.cnIpFile,
    secret: '',
    subCred: null,
    credField: 'secret',
    subFile: null,
    netConfig: process.env.HI_NET_CONFIG_PATH?.trim() || null,
    officeIf: null,
    publicIf: null,
    officeDns: null,
    out: null,
    help: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`参数 ${arg} 缺少值`);
      return argv[++i];
    };

    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--platform') {
      const p = next().toLowerCase();
      if (p !== 'wsl' && p !== 'windows') throw new Error(`不支持的平台: ${p}（仅支持 wsl|windows）`);
      opts.platform = p;
    } else if (arg === '--port-ctl') {
      opts.portCtl = normalizeControllerAddr(next());
    } else if (arg === '--port-mixed') {
      opts.portMixed = parsePort(next(), 'port-mixed');
    } else if (arg === '--port-office') {
      opts.portOffice = parsePort(next(), 'port-office');
    } else if (arg === '--ui-dir') {
      opts.uiDir = next().trim();
    } else if (arg === '--rules') {
      opts.rulesFile = path.resolve(next());
    } else if (arg === '--cn-ip') {
      opts.cnIpFile = next().trim();
    } else if (arg === '--secret') {
      opts.secret = next();
    } else if (arg === '--sub-cred') {
      opts.subCred = next();
    } else if (arg === '--cred-field') {
      opts.credField = next();
    } else if (arg === '--sub-file') {
      opts.subFile = path.resolve(next());
    } else if (arg === '--net-config') {
      opts.netConfig = path.resolve(next());
    } else if (arg === '--office-if') {
      opts.officeIf = next();
    } else if (arg === '--public-if') {
      opts.publicIf = next();
    } else if (arg === '--office-dns') {
      opts.officeDns = next().split(',').map((s) => s.trim()).filter(Boolean);
    } else if (arg === '--out') {
      opts.out = path.resolve(next());
    } else {
      throw new Error(`未知参数: ${arg}`);
    }
  }
  return opts;
}

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i).trimEnd();
      }
    }
  }
  return line;
}

function parseSimpleScalar(val) {
  const s = val.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  return s;
}

function parseInlineArray(raw) {
  const inner = raw.trim().slice(1, -1).trim();
  if (!inner) return [];
  return inner.split(',').map((item) => String(parseSimpleScalar(item)).trim()).filter(Boolean);
}

/**
 * 解析外部 hynet-rules.yaml（零依赖轻量 YAML 解析器）。
 */
function loadRulesFile(rulesPath) {
  if (!fs.existsSync(rulesPath)) {
    throw new Error(`未找到外部规则文件: ${rulesPath}`);
  }
  const rawLines = fs.readFileSync(rulesPath, 'utf8').replace(/\r\n/g, '\n').split('\n');

  const result = {
    dns: {
      enhanced_mode: 'redir-host',
      listen: '127.0.0.1:15353',
      public_nameservers: ['223.5.5.5', '119.29.29.29']
    },
    office_domains: [],
    feishu_domains: [],
    custom: {
      direct: [],
      proxy: [],
      office: []
    },
    extra_office_listeners: []
  };

  let topSection = null;
  let subKey = null;
  let currentListenerItem = null;
  let clearedDefaults = { public_nameservers: false };

  for (const rawLine of rawLines) {
    const clean = stripInlineComment(rawLine);
    if (!clean.trim()) continue;

    const indent = clean.match(/^(\s*)/)[1].length;
    const trimmed = clean.trim();

    if (indent === 0) {
      const m = trimmed.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
      if (!m) continue;
      topSection = m[1];
      subKey = null;
      if (m[2] && m[2].startsWith('[') && m[2].endsWith(']')) {
        if (topSection === 'office_domains' || topSection === 'feishu_domains') {
          result[topSection] = parseInlineArray(m[2]);
        } else if (topSection === 'extra_office_listeners') {
          result.extra_office_listeners = [];
        }
      }
      currentListenerItem = null;
      continue;
    }

    if (topSection === 'office_domains' || topSection === 'feishu_domains') {
      if (trimmed.startsWith('- ')) {
        result[topSection].push(String(parseSimpleScalar(trimmed.slice(2))).trim());
      }
      continue;
    }

    if (topSection === 'dns') {
      if (indent === 2 && !trimmed.startsWith('- ')) {
        const m = trimmed.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
        if (!m) continue;
        subKey = m[1];
        const val = m[2].trim();
        if (subKey === 'enhanced_mode' && val) result.dns.enhanced_mode = String(parseSimpleScalar(val));
        else if (subKey === 'listen' && val) result.dns.listen = String(parseSimpleScalar(val));
        else if (subKey === 'public_nameservers' && val.startsWith('[') && val.endsWith(']')) {
          result.dns.public_nameservers = parseInlineArray(val);
          clearedDefaults.public_nameservers = true;
        }
      } else if (subKey === 'public_nameservers' && trimmed.startsWith('- ')) {
        if (!clearedDefaults.public_nameservers) {
          result.dns.public_nameservers = [];
          clearedDefaults.public_nameservers = true;
        }
        result.dns.public_nameservers.push(String(parseSimpleScalar(trimmed.slice(2))).trim());
      }
      continue;
    }

    if (topSection === 'extra_office_listeners') {
      if (trimmed.startsWith('- ')) {
        currentListenerItem = {};
        result.extra_office_listeners.push(currentListenerItem);
        const body = trimmed.slice(2).trim();
        const kv = body.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
        if (kv) currentListenerItem[kv[1]] = parseSimpleScalar(kv[2]);
      } else if (currentListenerItem) {
        const kv = trimmed.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
        if (kv) currentListenerItem[kv[1]] = parseSimpleScalar(kv[2]);
      }
      continue;
    }

    if (topSection === 'custom') {
      if (indent === 2 && !trimmed.startsWith('- ')) {
        const m = trimmed.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
        if (!m) continue;
        subKey = m[1];
        if (!['direct', 'proxy', 'office'].includes(subKey)) continue;
        const val = m[2].trim();
        if (val.startsWith('[') && val.endsWith(']')) {
          result.custom[subKey] = parseInlineArray(val);
        }
      } else if (subKey && ['direct', 'proxy', 'office'].includes(subKey) && trimmed.startsWith('- ')) {
        result.custom[subKey].push(String(parseSimpleScalar(trimmed.slice(2))).trim());
      }
    }
  }

  return result;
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

function loadNetworkFacts(opts, defaults) {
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

  return {
    netConfigPath,
    officeIf,
    publicIf,
    officeDns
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

async function fetchUpstreamText(url) {
  const res = await fetch(url, {
    headers: { 'User-Agent': 'clash.meta' },
    signal: AbortSignal.timeout(20000)
  });
  if (!res.ok) {
    throw new Error(`拉取上游订阅失败: HTTP ${res.status}`);
  }
  const text = await res.text();
  if (!text || !text.trim()) {
    throw new Error('拉取到的上游订阅为空');
  }
  return text;
}

function parseFlowMap(raw) {
  const inner = raw.trim().replace(/^\{/, '').replace(/\}$/, '').trim();
  if (!inner) return null;
  const obj = {};
  let i = 0;
  const len = inner.length;

  const skipWs = () => { while (i < len && /\s/.test(inner[i])) i += 1; };
  const readToken = (stopChars) => {
    skipWs();
    if (i >= len) return '';
    const quote = inner[i];
    if (quote === '"' || quote === "'") {
      i += 1;
      let val = '';
      while (i < len && inner[i] !== quote) {
        if (inner[i] === '\\' && i + 1 < len) i += 1;
        val += inner[i];
        i += 1;
      }
      if (inner[i] === quote) i += 1;
      return val;
    }
    let val = '';
    let depth = 0;
    while (i < len) {
      const ch = inner[i];
      if (ch === '[' || ch === '{') depth += 1;
      else if ((ch === ']' || ch === '}') && depth > 0) depth -= 1;
      else if (depth === 0 && stopChars.includes(ch)) break;
      val += ch;
      i += 1;
    }
    return val.trim();
  };

  while (i < len) {
    skipWs();
    if (inner[i] === ',') { i += 1; continue; }
    const key = readToken([':']);
    if (!key) break;
    if (inner[i] === ':') i += 1;
    const rawVal = readToken([',']);
    if (rawVal === 'true') obj[key] = true;
    else if (rawVal === 'false') obj[key] = false;
    else if (/^-?\d+(\.\d+)?$/.test(rawVal)) obj[key] = Number(rawVal);
    else obj[key] = rawVal;
  }
  return Object.keys(obj).length > 0 ? obj : null;
}

/**
 * 订阅仅提取 proxies 列表，丢弃上游复杂 proxy-groups 与 rules。
 */
function extractUpstreamProxiesOnly(yamlText) {
  const lines = yamlText.replace(/\r\n/g, '\n').split('\n');
  const proxies = [];
  let inProxies = false;
  let currentBlockProxy = null;

  const flushProxy = () => {
    if (currentBlockProxy && currentBlockProxy.name) {
      proxies.push(currentBlockProxy);
    }
    currentBlockProxy = null;
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (/^[a-zA-Z0-9_-]+:\s*$/.test(rawLine)) {
      flushProxy();
      inProxies = trimmed === 'proxies:';
      continue;
    }
    if (/^[a-zA-Z0-9_-]+:\s*\S/.test(rawLine)) {
      flushProxy();
      inProxies = false;
      continue;
    }

    if (!inProxies) continue;

    const itemMatch = rawLine.match(/^\s*-\s+(.*)$/);
    if (itemMatch) {
      flushProxy();
      const body = itemMatch[1].trim();
      if (body.startsWith('{') && body.endsWith('}')) {
        const parsed = parseFlowMap(body);
        if (parsed && parsed.name) proxies.push(parsed);
      } else {
        const kv = body.match(/^([^:]+):\s*(.*)$/);
        currentBlockProxy = {};
        if (kv) currentBlockProxy[kv[1].trim()] = parseSimpleScalar(kv[2]);
      }
    } else if (currentBlockProxy) {
      const kv = trimmed.match(/^([^:]+):\s*(.*)$/);
      if (kv) currentBlockProxy[kv[1].trim()] = parseSimpleScalar(kv[2]);
    }
  }
  flushProxy();
  return proxies;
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

function formatYamlScalar(val) {
  if (val === null || val === undefined) return '""';
  if (typeof val === 'boolean' || typeof val === 'number') return String(val);
  const str = String(val);
  if (str === '') return '""';
  if (/[:#{}[\],&*!|>'"%@`?\s]|^(true|false|null|yes|no|on|off|\d+(\.\d+)?)$/i.test(str) || str.startsWith('+')) {
    return JSON.stringify(str);
  }
  return str;
}

function toYaml(value, indent = 0) {
  const pad = ' '.repeat(indent);
  if (Array.isArray(value)) {
    if (value.length === 0) return `${pad}[]`;
    return value.map((item) => {
      if (item !== null && typeof item === 'object') {
        if (Array.isArray(item)) return `${pad}-\n${toYaml(item, indent + 2)}`;
        const entries = Object.entries(item);
        if (entries.length === 0) return `${pad}- {}`;
        const [firstK, firstV] = entries[0];
        const firstLine = (firstV !== null && typeof firstV === 'object')
          ? `${pad}- ${formatYamlScalar(firstK)}:\n${toYaml(firstV, indent + 4)}`
          : `${pad}- ${formatYamlScalar(firstK)}: ${formatYamlScalar(firstV)}`;
        const restLines = entries.slice(1).map(([k, v]) => {
          if (v !== null && typeof v === 'object') {
            return `${pad}  ${formatYamlScalar(k)}:\n${toYaml(v, indent + 4)}`;
          }
          return `${pad}  ${formatYamlScalar(k)}: ${formatYamlScalar(v)}`;
        });
        return [firstLine, ...restLines].join('\n');
      }
      return `${pad}- ${formatYamlScalar(item)}`;
    }).join('\n');
  }

  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value);
    if (entries.length === 0) return `${pad}{}`;
    return entries.map(([k, v]) => {
      if (v !== null && typeof v === 'object') {
        if ((Array.isArray(v) && v.length === 0) || (!Array.isArray(v) && Object.keys(v).length === 0)) {
          return `${pad}${formatYamlScalar(k)}: ${Array.isArray(v) ? '[]' : '{}'}`;
        }
        return `${pad}${formatYamlScalar(k)}:\n${toYaml(v, indent + 2)}`;
      }
      return `${pad}${formatYamlScalar(k)}: ${formatYamlScalar(v)}`;
    }).join('\n');
  }

  return `${pad}${formatYamlScalar(value)}`;
}

function buildConfig(opts, facts, rulesCfg, subProxies) {
  const baseProxies = [
    { name: '🏢 办公直连', type: 'direct', 'interface-name': facts.officeIf },
    { name: '🌐 国内直连', type: 'direct', 'interface-name': facts.publicIf },
    { name: '🔁 本机回环', type: 'direct' }
  ];
  const baseNames = new Set(baseProxies.map((p) => p.name));

  // 为所有远端订阅节点统一绑定公网出口网卡，避免走办公网卡
  const boundSubProxies = subProxies
    .filter((p) => p && p.name && !baseNames.has(p.name))
    .map((p) => ({ ...p, 'interface-name': facts.publicIf }));
  const subProxyNames = boundSubProxies.map((p) => p.name);

  const proxyGroups = [];
  if (subProxyNames.length > 0) {
    proxyGroups.push({
      name: '🚀 海外代理',
      type: 'select',
      proxies: ['⚡ 自动测速', ...subProxyNames, '🌐 国内直连']
    });
    proxyGroups.push({
      name: '⚡ 自动测速',
      type: 'url-test',
      proxies: subProxyNames,
      url: 'https://www.gstatic.com/generate_204',
      interval: 300,
      tolerance: 50
    });
  } else {
    proxyGroups.push({
      name: '🚀 海外代理',
      type: 'select',
      proxies: ['🌐 国内直连']
    });
  }

  proxyGroups.push({
    name: '🏢 办公出口',
    type: 'select',
    proxies: ['🏢 办公直连', '🌐 国内直连']
  });

  const publicDnsEntries = rulesCfg.dns.public_nameservers.map((ip) => `${ip}#${facts.publicIf}`);
  const officeDnsEntries = facts.officeDns.map((ip) => `${ip}#${facts.officeIf}`);

  const nameserverPolicy = {};
  const policyDns = officeDnsEntries.length > 0 ? officeDnsEntries : publicDnsEntries;
  for (const d of [...rulesCfg.office_domains, ...rulesCfg.feishu_domains]) {
    const clean = String(d || '').trim().replace(/^\+?\.?/, '');
    if (clean) nameserverPolicy[`+.${clean}`] = [...policyDns];
  }

  const hasCnIpFile = Boolean(opts.cnIpFile && fs.existsSync(opts.cnIpFile));

  // 4 桶极简规则
  const bucket1Local = [
    'DOMAIN,localhost,🔁 本机回环',
    'DOMAIN-SUFFIX,localhost,🔁 本机回环',
    'IP-CIDR,127.0.0.0/8,🔁 本机回环,no-resolve',
    'IP-CIDR6,::1/128,🔁 本机回环,no-resolve',
    'IP-CIDR,10.0.0.0/8,🏢 办公直连,no-resolve',
    'IP-CIDR,172.16.0.0/12,🏢 办公直连,no-resolve',
    'IP-CIDR,192.168.0.0/16,🌐 国内直连,no-resolve'
  ];

  const bucket2Office = [...rulesCfg.office_domains, ...rulesCfg.feishu_domains]
    .map((d) => String(d || '').trim().replace(/^\+?\.?/, ''))
    .filter(Boolean)
    .map((d) => `DOMAIN-SUFFIX,${d},🏢 办公出口`);

  const bucket3Custom = [
    ...rulesCfg.custom.direct.map((e) => formatCustomRule(e, '🌐 国内直连')),
    ...rulesCfg.custom.proxy.map((e) => formatCustomRule(e, '🚀 海外代理')),
    ...rulesCfg.custom.office.map((e) => formatCustomRule(e, '🏢 办公出口'))
  ].filter(Boolean);

  const bucket4BypassAndFallback = [
    ...(hasCnIpFile ? ['RULE-SET,cn-ip,🌐 国内直连,no-resolve'] : []),
    'MATCH,🚀 海外代理'
  ];

  const listeners = [
    {
      name: 'office-mixed',
      type: 'mixed',
      port: opts.portOffice,
      listen: '127.0.0.1',
      rule: 'office-subrule'
    }
  ];

  const subRules = {
    'office-subrule': [
      'DOMAIN,localhost,🔁 本机回环',
      'DOMAIN-SUFFIX,localhost,🔁 本机回环',
      'IP-CIDR,127.0.0.0/8,🔁 本机回环,no-resolve',
      'IP-CIDR6,::1/128,🔁 本机回环,no-resolve',
      'MATCH,🏢 办公出口'
    ]
  };

  let needDirectOnlySubRule = false;
  for (const item of rulesCfg.extra_office_listeners || []) {
    if (!item || !item.name) continue;
    const p = Number(item.port);
    if (!Number.isInteger(p) || p < 1 || p > 65535 || p === opts.portOffice) continue;
    const directOnly = Boolean(item.direct_only);
    if (directOnly) needDirectOnlySubRule = true;
    listeners.push({
      name: String(item.name),
      type: 'mixed',
      port: p,
      listen: '127.0.0.1',
      rule: directOnly ? 'office-direct-only' : 'office-subrule'
    });
  }

  if (needDirectOnlySubRule) {
    subRules['office-direct-only'] = [
      'DOMAIN,localhost,🔁 本机回环',
      'DOMAIN-SUFFIX,localhost,🔁 本机回环',
      'IP-CIDR,127.0.0.0/8,🔁 本机回环,no-resolve',
      'IP-CIDR6,::1/128,🔁 本机回环,no-resolve',
      'MATCH,🏢 办公直连'
    ];
  }

  const cfg = {
    'mixed-port': opts.portMixed,
    'allow-lan': false,
    'bind-address': '127.0.0.1',
    mode: 'rule',
    'log-level': 'info',
    ipv6: false,
    'external-controller': opts.portCtl,
    'external-ui': opts.uiDir,
    secret: opts.secret,
    'geodata-mode': true,
    'find-process-mode': 'strict',
    tun: { enable: false },
    listeners,
    'sub-rules': subRules,
    dns: {
      enable: true,
      ipv6: false,
      'enhanced-mode': rulesCfg.dns.enhanced_mode,
      listen: rulesCfg.dns.listen,
      'default-nameserver': [
        ...(officeDnsEntries.length > 0 ? [officeDnsEntries[0]] : []),
        ...publicDnsEntries
      ],
      nameserver: publicDnsEntries,
      ...(Object.keys(nameserverPolicy).length > 0 ? { 'nameserver-policy': nameserverPolicy } : {})
    },
    ...(hasCnIpFile ? {
      'rule-providers': {
        'cn-ip': {
          type: 'file',
          behavior: 'ipcidr',
          format: 'mrs',
          path: opts.cnIpFile
        }
      }
    } : {}),
    proxies: [...baseProxies, ...boundSubProxies],
    'proxy-groups': proxyGroups,
    rules: [
      ...bucket1Local,
      ...bucket2Office,
      ...bucket3Custom,
      ...bucket4BypassAndFallback
    ]
  };

  return { cfg, hasCnIpFile };
}

export async function generateConfig(opts) {
  const defaults = getDefaultPaths();
  const rulesCfg = loadRulesFile(opts.rulesFile);
  const facts = loadNetworkFacts(opts, defaults);

  let subProxies = [];
  if (opts.subFile) {
    if (!fs.existsSync(opts.subFile)) throw new Error(`未找到订阅文件: ${opts.subFile}`);
    subProxies = extractUpstreamProxiesOnly(fs.readFileSync(opts.subFile, 'utf8'));
  } else if (opts.subCred) {
    const subUrl = readSubscriptionUrlFromCred(opts.subCred, opts.credField, defaults);
    const rawYaml = await fetchUpstreamText(subUrl);
    subProxies = extractUpstreamProxiesOnly(rawYaml);
  }

  const { cfg, hasCnIpFile } = buildConfig(opts, facts, rulesCfg, subProxies);
  const header = [
    '# HyNet Manager (GPL-3.0) - 极简 4 桶双网卡分流配置',
    `# platform=${opts.platform} office_if=${facts.officeIf} public_if=${facts.publicIf}`,
    ''
  ].join('\n');
  const yamlText = `${header}${toYaml(cfg)}\n`;

  const summary = {
    ok: true,
    out: opts.out || null,
    platform: opts.platform,
    officeIf: facts.officeIf,
    publicIf: facts.publicIf,
    controller: opts.portCtl,
    mixedPort: opts.portMixed,
    officePort: opts.portOffice,
    uiDir: opts.uiDir,
    cnIpEnabled: hasCnIpFile,
    cnIpFile: hasCnIpFile ? opts.cnIpFile : null,
    proxyCount: cfg.proxies.length,
    subProxyCount: subProxies.length,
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

  return { yamlText, summary };
}

async function main() {
  const opts = parseGenArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }
  const { yamlText, summary } = await generateConfig(opts);
  if (opts.out) {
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
