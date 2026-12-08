#!/usr/bin/env node
/**
 * HyNet Manager 配置生成器 (GPL-3.0)
 *
 * 读取 hi-duo-net/config/config.json，按平台自动映射双网卡接口名
 * （WSL2: eth0/eth1；Windows: 办公/NET），生成包含双网卡直连、飞书与海信
 * 企业域分流、office-mixed 专用办公口、dns.nameserver-policy 及 WebUI
 * 控制器的完整 mihomo/HyNet YAML 配置。
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_NET_CONFIG = '/mnt/c/Users/jinchenggui.HISENSE/.agents/skills/hi-duo-net/config/config.json';
const DEFAULT_UI_DIR = '/home/jinchenggui/_rt/cache/hynet-manager/ui';
const DEVICE_CTX_BIN = '/mnt/c/Users/jinchenggui.HISENSE/.agents/skills/common/hi-runtime/bin/device-ctx.mjs';

const HISENSE_DOMAINS = [
  'hisense.com',
  'hisense.ad',
  'hmct.com',
  'sso360.cn'
];

const FEISHU_DOMAINS = [
  'feishu.cn',
  'feishucdn.com',
  'larkoffice.com',
  'larksuite.com',
  'bytednsdoc.com',
  'byteimg.com',
  'bytescm.com',
  'bytedance.com',
  'zijieapi.com',
  'doubao.com',
  'volccdn.com',
  'volces.com',
  'snssdk.com',
  'pstatp.com',
  'bytetos.com',
  'bytegoofy.com',
  'ibytedapm.com'
];

function printHelp() {
  console.log(`用法: node gen-config.mjs [选项]

选项:
  --platform <wsl|windows>  目标运行平台（默认: wsl）
  --port-ctl <host:port>    External Controller 地址（默认: 127.0.0.1:19090）
  --port-mixed <port>       Mixed 通用代理端口（默认: 17890）
  --port-office <port>      Office 专用混合端口（默认: 17820）
  --ui-dir <path>           WebUI 静态资源目录（默认: ${DEFAULT_UI_DIR}）
  --secret <str>            Controller API 密钥（默认: 空，不设密钥）
  --sub-cred <cred-id>      可选：经 device-ctx cred-get 读取私有订阅并合并节点（绝不落盘凭据）
  --cred-field <field>      凭据字段名（默认: secret）
  --net-config <path>       指定 hi-duo-net config.json 路径
  --office-if <name>        显式覆盖办公网接口名
  --public-if <name>        显式覆盖公网接口名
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

function parseArgs(argv) {
  const opts = {
    platform: 'wsl',
    portCtl: '127.0.0.1:19090',
    portMixed: 17890,
    portOffice: 17820,
    uiDir: DEFAULT_UI_DIR,
    secret: '',
    subCred: null,
    credField: 'secret',
    netConfig: process.env.HI_NET_CONFIG_PATH?.trim() || DEFAULT_NET_CONFIG,
    officeIf: null,
    publicIf: null,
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
      opts.uiDir = next();
    } else if (arg === '--secret') {
      opts.secret = next();
    } else if (arg === '--sub-cred') {
      opts.subCred = next();
    } else if (arg === '--cred-field') {
      opts.credField = next();
    } else if (arg === '--net-config') {
      opts.netConfig = next();
    } else if (arg === '--office-if') {
      opts.officeIf = next();
    } else if (arg === '--public-if') {
      opts.publicIf = next();
    } else if (arg === '--out') {
      opts.out = path.resolve(next());
    } else {
      throw new Error(`未知参数: ${arg}`);
    }
  }
  return opts;
}

function loadNetworkFacts(opts) {
  if (!fs.existsSync(opts.netConfig)) {
    throw new Error(`未找到网络配置文件: ${opts.netConfig}`);
  }
  const cfg = JSON.parse(fs.readFileSync(opts.netConfig, 'utf8'));

  const winOfficeIf = cfg.office_adapter_alias || cfg.office?.alias_hint || '办公';
  const winPublicIf = cfg.public_adapter_alias || cfg.public?.alias_hint || 'NET';

  // WSL2 默认采用内核网卡名 eth0(办公) / eth1(公网)，Windows 采用适配器别名
  const defaultOfficeIf = opts.platform === 'wsl' ? 'eth0' : winOfficeIf;
  const defaultPublicIf = opts.platform === 'wsl' ? 'eth1' : winPublicIf;

  const officeIf = opts.officeIf || defaultOfficeIf;
  const publicIf = opts.publicIf || defaultPublicIf;

  const rawOfficeDns = Array.isArray(cfg.office_dns) && cfg.office_dns.length > 0
    ? cfg.office_dns
    : (Array.isArray(cfg.office_dns_fallback) ? cfg.office_dns_fallback : []);
  const preferred172 = rawOfficeDns.filter((ip) => typeof ip === 'string' && ip.startsWith('172.16.'));
  const selectedOfficeDns = (preferred172.length > 0 ? preferred172 : rawOfficeDns)
    .filter((ip) => typeof ip === 'string' && ip.trim())
    .slice(0, 3);
  if (selectedOfficeDns.length === 0) {
    throw new Error(`配置缺少有效 office_dns: ${opts.netConfig}`);
  }

  const rawPublicDns = Array.isArray(cfg.public_dns) && cfg.public_dns.length > 0
    ? cfg.public_dns
    : ['223.5.5.5', '8.8.4.4'];

  const extraSuffixes = Array.isArray(cfg.office_dns_suffixes) ? cfg.office_dns_suffixes : [];
  const hisenseList = [...new Set([
    ...extraSuffixes.map((s) => String(s || '').trim().replace(/^\+?\.?/, '')).filter(Boolean),
    ...HISENSE_DOMAINS
  ])];

  return {
    officeIf,
    publicIf,
    officeDns: selectedOfficeDns,
    publicDns: rawPublicDns,
    hisenseDomains: hisenseList,
    feishuDomains: FEISHU_DOMAINS
  };
}

function readSubscriptionUrlFromCred(credId, fieldName) {
  if (!fs.existsSync(DEVICE_CTX_BIN)) {
    throw new Error(`未找到 device-ctx 工具: ${DEVICE_CTX_BIN}`);
  }
  const res = spawnSync(process.execPath, [DEVICE_CTX_BIN, 'cred-get', credId, '--field', fieldName], {
    encoding: 'utf8',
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

/**
 * 轻量级提取上游 Clash YAML 中的 proxies / proxy-groups / rules。
 * 避免引入外部依赖，同时兼容 flow-style ({...}) 与 block-style 写法。
 */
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
        if (inner[i] === '\\' && i + 1 < len) {
          i += 1;
        }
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

function extractUpstreamSections(yamlText) {
  const lines = yamlText.replace(/\r\n/g, '\n').split('\n');
  const proxies = [];
  const rules = [];
  let section = null;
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
      section = trimmed.slice(0, -1);
      continue;
    }
    if (/^[a-zA-Z0-9_-]+:\s*\S/.test(rawLine)) {
      flushProxy();
      section = null;
      continue;
    }

    if (section === 'proxies') {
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
          if (kv) {
            currentBlockProxy[kv[1].trim()] = parseSimpleScalar(kv[2]);
          }
        }
      } else if (currentBlockProxy) {
        const kv = trimmed.match(/^([^:]+):\s*(.*)$/);
        if (kv) {
          currentBlockProxy[kv[1].trim()] = parseSimpleScalar(kv[2]);
        }
      }
    } else if (section === 'rules') {
      const ruleMatch = rawLine.match(/^\s*-\s+(.+)$/);
      if (ruleMatch) {
        rules.push(parseSimpleScalar(ruleMatch[1]));
      }
    }
  }
  flushProxy();
  return { proxies, rules };
}

function formatYamlScalar(val) {
  if (val === null || val === undefined) return '""';
  if (typeof val === 'boolean' || typeof val === 'number') return String(val);
  const str = String(val);
  if (str === '') return '""';
  // 包含特殊字符或易被误判为数字/布尔值时统一加双引号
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
        if (Array.isArray(item)) {
          return `${pad}-\n${toYaml(item, indent + 2)}`;
        }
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

function buildConfig(opts, facts, upstream = null) {
  const baseProxies = [
    { name: '🏢 办公直连', type: 'direct', 'interface-name': facts.officeIf },
    { name: '🌐 外网直连', type: 'direct', 'interface-name': facts.publicIf },
    { name: '🔁 本机回环', type: 'direct' }
  ];
  const baseNames = new Set(baseProxies.map((p) => p.name));
  const extraProxies = (upstream?.proxies || []).filter((p) => p && p.name && !baseNames.has(p.name));
  const extraProxyNames = extraProxies.map((p) => p.name);

  const officeGroup = {
    name: '🏢 办公出口',
    type: 'select',
    proxies: ['🏢 办公直连', '🌐 外网直连', ...(extraProxyNames.length > 0 ? ['🚀 节点选择'] : [])]
  };
  const selectGroup = {
    name: '🚀 节点选择',
    type: 'select',
    proxies: ['🌐 外网直连', '🏢 办公直连', ...extraProxyNames]
  };
  const feishuGroup = {
    name: '💬 飞书与办公协同',
    type: 'select',
    proxies: ['🌐 外网直连', '🏢 办公直连', ...(extraProxyNames.length > 0 ? ['🚀 节点选择'] : [])]
  };

  const officeDnsEntries = facts.officeDns.map((ip) => `${ip}#${facts.officeIf}`);
  const publicDnsEntries = facts.publicDns.map((ip) => `${ip}#${facts.publicIf}`);

  const nameserverPolicy = {};
  for (const d of facts.hisenseDomains) {
    nameserverPolicy[`+.${d}`] = [...officeDnsEntries];
  }
  for (const d of facts.feishuDomains) {
    nameserverPolicy[`+.${d}`] = [...officeDnsEntries];
  }

  const rules = [
    'DOMAIN,localhost,🔁 本机回环',
    'DOMAIN-SUFFIX,localhost,🔁 本机回环',
    'DOMAIN-SUFFIX,localhost.sso360.cn,🔁 本机回环',
    'IP-CIDR,127.0.0.0/8,🔁 本机回环,no-resolve',
    'IP-CIDR6,::1/128,🔁 本机回环,no-resolve',
    'IP-CIDR,10.0.0.0/8,🏢 办公直连,no-resolve',
    'IP-CIDR,172.16.0.0/12,🏢 办公直连,no-resolve',
    ...facts.hisenseDomains.map((d) => `DOMAIN-SUFFIX,${d},🏢 办公直连`),
    ...facts.feishuDomains.map((d) => `DOMAIN-SUFFIX,${d},💬 飞书与办公协同`),
    'IP-CIDR,192.168.0.0/16,🌐 外网直连,no-resolve',
    'MATCH,🚀 节点选择'
  ];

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
    tun: {
      enable: false
    },
    listeners: [
      {
        name: 'office-mixed',
        type: 'mixed',
        port: opts.portOffice,
        listen: '127.0.0.1',
        rule: 'office-subrule'
      }
    ],
    'sub-rules': {
      'office-subrule': [
        'DOMAIN,localhost,🔁 本机回环',
        'DOMAIN-SUFFIX,localhost,🔁 本机回环',
        'DOMAIN-SUFFIX,localhost.sso360.cn,🔁 本机回环',
        'IP-CIDR,127.0.0.0/8,🔁 本机回环',
        'IP-CIDR6,::1/128,🔁 本机回环',
        'MATCH,🏢 办公出口'
      ]
    },
    dns: {
      enable: true,
      ipv6: false,
      'enhanced-mode': 'redir-host',
      listen: '127.0.0.1:15353',
      'default-nameserver': [
        officeDnsEntries[0],
        `223.5.5.5#${facts.publicIf}`,
        `119.29.29.29#${facts.publicIf}`
      ],
      nameserver: publicDnsEntries,
      'nameserver-policy': nameserverPolicy
    },
    proxies: [...baseProxies, ...extraProxies],
    'proxy-groups': [officeGroup, selectGroup, feishuGroup],
    rules
  };

  return cfg;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }

  const facts = loadNetworkFacts(opts);
  let upstream = null;
  if (opts.subCred) {
    const subUrl = readSubscriptionUrlFromCred(opts.subCred, opts.credField);
    const rawYaml = await fetchUpstreamText(subUrl);
    upstream = extractUpstreamSections(rawYaml);
  }

  const cfg = buildConfig(opts, facts, upstream);
  const header = [
    '# HyNet Manager (GPL-3.0) - hi-duo-net 双网卡与飞书/海信企业域分流配置',
    `# platform=${opts.platform} office_if=${facts.officeIf} public_if=${facts.publicIf}`,
    ''
  ].join('\n');
  const yamlText = `${header}${toYaml(cfg)}\n`;

  if (opts.out) {
    fs.mkdirSync(path.dirname(opts.out), { recursive: true });
    fs.writeFileSync(opts.out, yamlText, 'utf8');
    console.log(JSON.stringify({
      ok: true,
      out: opts.out,
      platform: opts.platform,
      officeIf: facts.officeIf,
      publicIf: facts.publicIf,
      controller: opts.portCtl,
      mixedPort: opts.portMixed,
      officePort: opts.portOffice,
      uiDir: opts.uiDir,
      proxyCount: cfg.proxies.length,
      groupCount: cfg['proxy-groups'].length,
      ruleCount: cfg.rules.length,
      policyCount: Object.keys(cfg.dns['nameserver-policy']).length,
      subscriptionMerged: Boolean(opts.subCred)
    }, null, 2));
  } else {
    process.stdout.write(yamlText);
  }
}

main().catch((err) => {
  console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }, null, 2));
  process.exit(1);
});
