#!/usr/bin/env node
/**
 * HiNetManager 配置生成器 (GPL-3.0)
 *
 * 零硬编码域名、零硬编码个人绝对路径，生成：
 * - 4 类清晰出口：🔁 本机回环 / 🏠 本地局域网 / 🏢 办公内网 / 🌐 互联网直连 (+ 🚀 海外代理)
 * - 3 层清晰规则：不出互联网 -> custom 自定义特调 -> 上互联网 (cn-domain/cn-ip + MATCH)
 * - 防 DNS 泄漏：fake-ip + respect-rules + fake-ip-filter + nameserver-policy + DoH#🚀 海外代理
 * - Windows TUN + 10820 飞书纯内网直连口 + 订阅仅取 proxies 断网缓存回退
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
  const appCache = path.join(devCache, 'HiNetManager');

  return {
    devCache,
    devTmp,
    agentsRoot,
    rulesFile: path.join(__dirname, 'hinet-rules.yaml'),
    uiDir: path.join(appCache, 'ui'),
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
  --cn-ip <path>            大陆 IP 规则集(.mrs)路径（默认: ${defaults.cnIpFile}）
  --cn-domain <path>        大陆域名规则集(.mrs)路径（默认: ${defaults.cnDomainFile}）
  --secret <str>            Controller API 密钥（默认: 空）
  --sub-cred <cred-id>      覆盖凭据 ID（默认读取 hinet-rules.yaml 的 subscription）
  --cred-field <field>      凭据字段名（默认: secret）
  --sub-file <path>         从本地 YAML 文件读取订阅（仅取 proxies）
  --no-sub                  禁用订阅拉取（用于生成无敏感示例配置）
  --net-config <path>       指定 hi-duo-net config.json 路径
  --office-if <name>        显式覆盖办公网接口名
  --public-if <name>        显式覆盖公网接口名
  --office-dns <ip,ip>      显式覆盖办公 DNS（逗号分隔）
  --skip-adapter-probe      跳过 Windows 在线网卡探测（默认自动探测并在缺办公网卡时降级）
  --out <path>              输出 YAML 文件路径（不传则输出到 stdout）
  --json                    以 JSON 格式输出配置摘要（不写文件时可只返回摘要）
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
    cnDomainFile: defaults.cnDomainFile,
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
    } else if (arg === '--cn-domain') {
      opts.cnDomainFile = next().trim();
    } else if (arg === '--secret') {
      opts.secret = next();
    } else if (arg === '--sub-cred') {
      opts.subCred = next();
    } else if (arg === '--cred-field') {
      opts.credField = next();
    } else if (arg === '--sub-file') {
      opts.subFile = path.resolve(next());
    } else if (arg === '--no-sub') {
      opts.noSub = true;
    } else if (arg === '--net-config') {
      opts.netConfig = path.resolve(next());
    } else if (arg === '--office-if') {
      opts.officeIf = next();
    } else if (arg === '--public-if') {
      opts.publicIf = next();
    } else if (arg === '--office-dns') {
      opts.officeDns = next().split(',').map((s) => s.trim()).filter(Boolean);
    } else if (arg === '--skip-adapter-probe') {
      opts.skipAdapterProbe = true;
    } else if (arg === '--json') {
      opts.json = true;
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
 * 解析外部 hinet-rules.yaml（零依赖轻量 YAML 解析器）。
 */
function loadRulesFile(rulesPath) {
  if (!fs.existsSync(rulesPath)) {
    throw new Error(`未找到外部规则文件: ${rulesPath}`);
  }
  const rawLines = fs.readFileSync(rulesPath, 'utf8').replace(/\r\n/g, '\n').split('\n');

  const result = {
    allow_lan: false,
    overseas_default: 'direct',
    subscription: {
      enabled: false,
      cred_id: '',
      field: 'secret'
    },
    dns: {
      enhanced_mode: 'redir-host',
      respect_rules: true,
      listen: '127.0.0.1:15353',
      public_nameservers: ['223.5.5.5', '119.29.29.29'],
      proxy_nameservers: ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query']
    },
    sniffer: {
      enable: true,
      force_dns_mapping: true,
      parse_pure_ip: true,
      skip_domains: ['Mijia Cloud', '+.hisense.com', '+.hisense.ad']
    },
    tun: {
      enable: false,
      stack: 'gvisor',
      mtu: 1400,
      gso: false,
      auto_route: true,
      auto_detect_interface: false,
      strict_route: false,
      dns_hijack: ['any:53'],
      route_exclude_address: ['127.0.0.0/8', '192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12', '100.64.0.0/10']
    },
    office_processes: [],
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
  const clearedDefaults = {
    public_nameservers: false,
    proxy_nameservers: false,
    skip_domains: false,
    dns_hijack: false,
    route_exclude_address: false
  };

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
      currentListenerItem = null;
      if (topSection === 'allow_lan') {
        result.allow_lan = Boolean(parseSimpleScalar(m[2]));
        continue;
      }
      if (topSection === 'overseas_default') {
        result.overseas_default = String(parseSimpleScalar(m[2]) || 'direct').toLowerCase();
        continue;
      }
      if (m[2] && m[2].startsWith('[') && m[2].endsWith(']')) {
        if (['office_processes', 'office_domains', 'feishu_domains'].includes(topSection)) {
          result[topSection] = parseInlineArray(m[2]);
        } else if (topSection === 'extra_office_listeners') {
          result.extra_office_listeners = [];
        }
      }
      continue;
    }

    if (['office_processes', 'office_domains', 'feishu_domains'].includes(topSection)) {
      if (trimmed.startsWith('- ')) {
        result[topSection].push(String(parseSimpleScalar(trimmed.slice(2))).trim());
      }
      continue;
    }

    if (topSection === 'subscription') {
      const kv = trimmed.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
      if (kv) result.subscription[kv[1]] = parseSimpleScalar(kv[2]);
      continue;
    }

    if (topSection === 'dns') {
      if (indent === 2 && !trimmed.startsWith('- ')) {
        const m = trimmed.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
        if (!m) continue;
        subKey = m[1];
        const val = m[2].trim();
        if (['public_nameservers', 'proxy_nameservers'].includes(subKey) && val.startsWith('[') && val.endsWith(']')) {
          result.dns[subKey] = parseInlineArray(val);
          clearedDefaults[subKey] = true;
        } else if (val) {
          result.dns[subKey] = parseSimpleScalar(val);
        }
      } else if (['public_nameservers', 'proxy_nameservers'].includes(subKey) && trimmed.startsWith('- ')) {
        if (!clearedDefaults[subKey]) {
          result.dns[subKey] = [];
          clearedDefaults[subKey] = true;
        }
        result.dns[subKey].push(String(parseSimpleScalar(trimmed.slice(2))).trim());
      }
      continue;
    }

    if (topSection === 'sniffer') {
      if (indent === 2 && !trimmed.startsWith('- ')) {
        const m = trimmed.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
        if (!m) continue;
        subKey = m[1];
        const val = m[2].trim();
        if (subKey === 'skip_domains' && val.startsWith('[') && val.endsWith(']')) {
          result.sniffer.skip_domains = parseInlineArray(val);
          clearedDefaults.skip_domains = true;
        } else if (val) {
          result.sniffer[subKey] = parseSimpleScalar(val);
        }
      } else if (subKey === 'skip_domains' && trimmed.startsWith('- ')) {
        if (!clearedDefaults.skip_domains) {
          result.sniffer.skip_domains = [];
          clearedDefaults.skip_domains = true;
        }
        result.sniffer.skip_domains.push(String(parseSimpleScalar(trimmed.slice(2))).trim());
      }
      continue;
    }

    if (topSection === 'tun') {
      if (indent === 2 && !trimmed.startsWith('- ')) {
        const m = trimmed.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
        if (!m) continue;
        subKey = m[1];
        const val = m[2].trim();
        if (['dns_hijack', 'route_exclude_address'].includes(subKey) && val.startsWith('[') && val.endsWith(']')) {
          result.tun[subKey] = parseInlineArray(val);
          clearedDefaults[subKey] = true;
        } else if (val) {
          result.tun[subKey] = parseSimpleScalar(val);
        }
      } else if (['dns_hijack', 'route_exclude_address'].includes(subKey) && trimmed.startsWith('- ')) {
        if (!clearedDefaults[subKey]) {
          result.tun[subKey] = [];
          clearedDefaults[subKey] = true;
        }
        result.tun[subKey].push(String(parseSimpleScalar(trimmed.slice(2))).trim());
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

async function fetchUpstreamText(url) {
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': 'clash.meta' },
      signal: AbortSignal.timeout(10000)
    });
    if (res.ok) {
      const text = await res.text();
      if (text && text.trim()) return text;
    }
  } catch {
    // Node fetch 在部分环境因 IPv6 优先触发超时，回退到 curl -4
  }

  const curlRes = spawnSync('curl', ['-4', '-fSL', '--connect-timeout', '10', '--max-time', '25', '-A', 'clash.meta', url], {
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 16 * 1024 * 1024
  });
  if (curlRes.status !== 0) {
    throw new Error(`拉取上游订阅失败 (curl exit=${curlRes.status}): ${(curlRes.stderr || '').trim().slice(0, 200)}`);
  }
  const text = curlRes.stdout || '';
  if (!text.trim()) {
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
    if (rawVal.startsWith('{') && rawVal.endsWith('}')) {
      obj[key] = parseFlowMap(rawVal) || {};
    } else if (rawVal.startsWith('[') && rawVal.endsWith(']')) {
      obj[key] = parseInlineArray(rawVal);
    } else if (rawVal === 'true') obj[key] = true;
    else if (rawVal === 'false') obj[key] = false;
    else if (/^-?\d+(\.\d+)?$/.test(rawVal)) obj[key] = Number(rawVal);
    else obj[key] = rawVal;
  }
  return Object.keys(obj).length > 0 ? obj : null;
}

/**
 * 订阅仅提取 proxies 列表，丢弃上游复杂 proxy-groups 与 rules。
 * 兼容 flow-style ({...}) 与多层嵌套 block-style 写法。
 */
function extractUpstreamProxiesOnly(yamlText) {
  const lines = yamlText.replace(/\r\n/g, '\n').split('\n');
  const proxies = [];
  let inProxies = false;
  let currentProxy = null;
  let itemBaseIndent = 0;
  let subStack = []; // [{ indent, obj, key }]

  const flushProxy = () => {
    if (currentProxy && currentProxy.name) {
      proxies.push(currentProxy);
    }
    currentProxy = null;
    subStack = [];
  };

  for (const rawLine of lines) {
    const clean = stripInlineComment(rawLine);
    const trimmed = clean.trim();
    if (!trimmed) continue;

    const indent = clean.match(/^(\s*)/)[1].length;
    if (indent === 0) {
      if (/^[a-zA-Z0-9_-]+:\s*$/.test(trimmed)) {
        flushProxy();
        inProxies = trimmed === 'proxies:';
        continue;
      }
      if (/^[a-zA-Z0-9_-]+:\s*\S/.test(trimmed)) {
        flushProxy();
        inProxies = false;
        continue;
      }
    }

    if (!inProxies) continue;

    const itemMatch = clean.match(/^(\s*)-\s+(.*)$/);
    if (itemMatch && (!currentProxy || itemMatch[1].length <= itemBaseIndent)) {
      flushProxy();
      itemBaseIndent = itemMatch[1].length;
      const body = itemMatch[2].trim();
      if (body.startsWith('{') && body.endsWith('}')) {
        const parsed = parseFlowMap(body);
        if (parsed && parsed.name) proxies.push(parsed);
      } else {
        currentProxy = {};
        subStack = [{ indent: itemBaseIndent, obj: currentProxy }];
        const kv = body.match(/^([^:]+):\s*(.*)$/);
        if (kv) {
          const k = kv[1].trim();
          const vRaw = kv[2].trim();
          currentProxy[k] = vRaw ? parseSimpleScalar(vRaw) : {};
          if (!vRaw) subStack.push({ indent: itemBaseIndent + 2, obj: currentProxy[k] });
        }
      }
      continue;
    }

    if (!currentProxy) continue;

    while (subStack.length > 1 && indent <= subStack[subStack.length - 1].indent) {
      subStack.pop();
    }
    const targetObj = subStack[subStack.length - 1].obj;

    if (trimmed.startsWith('- ')) {
      const parent = subStack[subStack.length - 1];
      if (parent.parentObj && parent.key) {
        if (!Array.isArray(parent.parentObj[parent.key])) {
          parent.parentObj[parent.key] = [];
        }
        parent.parentObj[parent.key].push(parseSimpleScalar(trimmed.slice(2)));
      }
      continue;
    }

    const kv = trimmed.match(/^([^:]+):\s*(.*)$/);
    if (!kv) continue;
    const k = kv[1].trim();
    const vRaw = kv[2].trim();

    if (!vRaw) {
      const child = {};
      targetObj[k] = child;
      subStack.push({ indent, obj: child, parentObj: targetObj, key: k });
    } else if (vRaw.startsWith('{') && vRaw.endsWith('}')) {
      targetObj[k] = parseFlowMap(vRaw) || {};
    } else if (vRaw.startsWith('[') && vRaw.endsWith(']')) {
      targetObj[k] = parseInlineArray(vRaw);
    } else {
      targetObj[k] = parseSimpleScalar(vRaw);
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
  if (/[:#{}[\],&*!|>'"%@`?\s]|^(true|false|null|yes|no|on|off|\d+(\.\d+)?)$/i.test(str) || str.startsWith('+') || str.startsWith('*')) {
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
  // 4 类清晰出口节点（单网卡降级时 🏢 办公内网不绑定不存在网卡）
  const baseProxies = [
    { name: '🔁 本机回环', type: 'direct' },
    { name: '🏠 本地局域网', type: 'direct', 'interface-name': facts.publicIf },
    facts.degradedSingleNic
      ? { name: '🏢 办公内网', type: 'direct' }
      : { name: '🏢 办公内网', type: 'direct', 'interface-name': facts.officeIf },
    { name: '🌐 互联网直连', type: 'direct', 'interface-name': facts.publicIf }
  ];
  const baseNames = new Set(baseProxies.map((p) => p.name));

  // 为所有远端订阅节点统一绑定公网出口网卡，避免走办公网卡
  const boundSubProxies = subProxies
    .filter((p) => p && p.name && !baseNames.has(p.name))
    .map((p) => ({ ...p, 'interface-name': facts.publicIf }));
  const subProxyNames = boundSubProxies.map((p) => p.name);

  const proxyGroups = [];
  if (subProxyNames.length > 0) {
    const isDirectDefault = String(rulesCfg.overseas_default || 'direct').toLowerCase() === 'direct';
    proxyGroups.push({
      name: '🚀 海外代理',
      type: 'select',
      proxies: isDirectDefault
        ? ['🌐 互联网直连', '⚡ 自动测速', ...subProxyNames]
        : ['⚡ 自动测速', ...subProxyNames, '🌐 互联网直连']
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
  const proxyDnsEntries = (rulesCfg.dns.proxy_nameservers || []).map((u) => `${u}#🚀 海外代理`);

  const nameserverPolicy = {};
  const policyDns = officeDnsEntries.length > 0 ? officeDnsEntries : publicDnsEntries;
  for (const d of allOfficeDomains) {
    nameserverPolicy[`+.${d}`] = [...policyDns];
  }

  const fakeIpFilter = [
    '*.lan',
    '*.local',
    'localhost.*',
    ...allOfficeDomains.map((d) => `+.${d}`)
  ];

  const hasCnIpFile = Boolean(opts.cnIpFile && fs.existsSync(opts.cnIpFile));
  const hasCnDomainFile = Boolean(opts.cnDomainFile && fs.existsSync(opts.cnDomainFile));
  if (hasCnDomainFile) {
    nameserverPolicy['rule-set:cn-domain'] = [...publicDnsEntries];
  }
  const ruleProviders = {};
  if (hasCnDomainFile) {
    ruleProviders['cn-domain'] = {
      type: 'file',
      behavior: 'domain',
      format: 'mrs',
      path: opts.cnDomainFile
    };
  }
  if (hasCnIpFile) {
    ruleProviders['cn-ip'] = {
      type: 'file',
      behavior: 'ipcidr',
      format: 'mrs',
      path: opts.cnIpFile
    };
  }

  // 第 1 层：不出互联网（回环 -> 局域网 -> 办公内网进程与域名）
  const layer1Intranet = [
    'DOMAIN,localhost,🔁 本机回环',
    'DOMAIN-SUFFIX,localhost,🔁 本机回环',
    'IP-CIDR,127.0.0.0/8,🔁 本机回环,no-resolve',
    'IP-CIDR6,::1/128,🔁 本机回环,no-resolve',
    'IP-CIDR,192.168.0.0/16,🏠 本地局域网,no-resolve',
    'IP-CIDR,10.0.0.0/8,🏢 办公内网,no-resolve',
    'IP-CIDR,172.16.0.0/12,🏢 办公内网,no-resolve',
    ...(rulesCfg.office_processes || [])
      .map((p) => String(p || '').trim())
      .filter(Boolean)
      .map((p) => `PROCESS-NAME,${p},🏢 办公内网`),
    ...allOfficeDomains.map((d) => `DOMAIN-SUFFIX,${d},🏢 办公内网`)
  ];

  // 第 2 层：custom 自定义特调
  const layer2Custom = [
    ...rulesCfg.custom.direct.map((e) => formatCustomRule(e, '🌐 互联网直连')),
    ...rulesCfg.custom.proxy.map((e) => formatCustomRule(e, '🚀 海外代理')),
    ...rulesCfg.custom.office.map((e) => formatCustomRule(e, '🏢 办公内网'))
  ].filter(Boolean);

  // 第 3 层：上互联网（国内规则直连绕过 + 海外代理兜底）
  const layer3Internet = [
    ...(hasCnDomainFile ? ['RULE-SET,cn-domain,🌐 互联网直连'] : []),
    ...(hasCnIpFile ? ['RULE-SET,cn-ip,🌐 互联网直连,no-resolve'] : []),
    'MATCH,🚀 海外代理'
  ];

  const allowLan = Boolean(rulesCfg.allow_lan);
  const listenerHost = allowLan ? '0.0.0.0' : '127.0.0.1';

  const listeners = [
    {
      name: 'office-mixed',
      type: 'mixed',
      port: opts.portOffice,
      listen: listenerHost,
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
      listen: listenerHost,
      rule: directOnly ? 'office-direct-only' : 'office-subrule'
    });
  }

  if (needDirectOnlySubRule) {
    subRules['office-direct-only'] = [
      'DOMAIN,localhost,🔁 本机回环',
      'DOMAIN-SUFFIX,localhost,🔁 本机回环',
      'IP-CIDR,127.0.0.0/8,🔁 本机回环,no-resolve',
      'IP-CIDR6,::1/128,🔁 本机回环,no-resolve',
      'MATCH,🏢 办公内网'
    ];
  }

  const tunCfg = {
    enable: Boolean(rulesCfg.tun?.enable),
    stack: rulesCfg.tun?.stack || 'gvisor',
    mtu: Number(rulesCfg.tun?.mtu) || 1400,
    gso: Boolean(rulesCfg.tun?.gso),
    'auto-route': rulesCfg.tun?.auto_route !== false,
    'auto-detect-interface': Boolean(rulesCfg.tun?.auto_detect_interface),
    'strict-route': Boolean(rulesCfg.tun?.strict_route),
    'dns-hijack': Array.isArray(rulesCfg.tun?.dns_hijack) ? rulesCfg.tun.dns_hijack : ['any:53'],
    'route-exclude-address': Array.isArray(rulesCfg.tun?.route_exclude_address)
      ? rulesCfg.tun.route_exclude_address
      : ['127.0.0.0/8', '192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12', '100.64.0.0/10']
  };

  const enhancedMode = rulesCfg.dns.enhanced_mode || 'redir-host';
  const cfg = {
    'mixed-port': opts.portMixed,
    'allow-lan': allowLan,
    'bind-address': allowLan ? '*' : '127.0.0.1',
    mode: 'rule',
    'log-level': 'info',
    ipv6: false,
    'external-controller': opts.portCtl,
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
      'skip-domain': Array.isArray(rulesCfg.sniffer?.skip_domains)
        ? rulesCfg.sniffer.skip_domains
        : ['Mijia Cloud']
    },
    tun: tunCfg,
    listeners,
    'sub-rules': subRules,
    dns: {
      enable: true,
      ipv6: false,
      'enhanced-mode': enhancedMode,
      ...(enhancedMode === 'fake-ip'
        ? {
          'fake-ip-range': rulesCfg.dns.fake_ip_range || '198.18.0.1/16',
          'fake-ip-filter': fakeIpFilter
        }
        : {}),
      'respect-rules': rulesCfg.dns.respect_rules !== false,
      listen: rulesCfg.dns.listen || '127.0.0.1:15353',
      'default-nameserver': publicDnsEntries,
      'proxy-server-nameserver': publicDnsEntries,
      'direct-nameserver': publicDnsEntries,
      nameserver: publicDnsEntries,
      ...(proxyDnsEntries.length > 0 ? {
        fallback: proxyDnsEntries,
        'fallback-filter': {
          geoip: true,
          'geoip-code': 'CN',
          ipcidr: ['240.0.0.0/4', '0.0.0.0/32']
        }
      } : {}),
      ...(Object.keys(nameserverPolicy).length > 0 ? { 'nameserver-policy': nameserverPolicy } : {})
    },
    ...(Object.keys(ruleProviders).length > 0 ? { 'rule-providers': ruleProviders } : {}),
    proxies: [...baseProxies, ...boundSubProxies],
    'proxy-groups': proxyGroups,
    rules: [
      ...layer1Intranet,
      ...layer2Custom,
      ...layer3Internet
    ]
  };

  return { cfg, hasCnIpFile, hasCnDomainFile };
}

async function resolveSubscriptionProxies(opts, rulesCfg, defaults) {
  if (opts.noSub) return { proxies: [], source: 'disabled' };
  if (opts.subFile) {
    if (!fs.existsSync(opts.subFile)) throw new Error(`未找到订阅文件: ${opts.subFile}`);
    return { proxies: extractUpstreamProxiesOnly(fs.readFileSync(opts.subFile, 'utf8')), source: 'sub-file' };
  }

  const credId = opts.subCred || (rulesCfg.subscription?.enabled ? rulesCfg.subscription.cred_id : null);
  const credField = opts.credField || rulesCfg.subscription?.field || 'secret';
  if (!credId) return { proxies: [], source: 'none' };

  try {
    const subUrl = readSubscriptionUrlFromCred(credId, credField, defaults);
    const rawYaml = await fetchUpstreamText(subUrl);
    const proxies = extractUpstreamProxiesOnly(rawYaml);
    if (proxies.length > 0) {
      fs.mkdirSync(path.dirname(opts.subCacheFile), { recursive: true });
      fs.writeFileSync(opts.subCacheFile, `${toYaml({ proxies })}\n`, 'utf8');
    }
    return { proxies, source: 'cred-live' };
  } catch (err) {
    if (opts.subCacheFile && fs.existsSync(opts.subCacheFile)) {
      console.error(`[warn] 订阅在线拉取失败 (${err?.message || err})，已回退本地缓存: ${opts.subCacheFile}`);
      const cached = extractUpstreamProxiesOnly(fs.readFileSync(opts.subCacheFile, 'utf8'));
      return { proxies: cached, source: 'sub-cache-fallback' };
    }
    throw err;
  }
}

export async function generateConfig(opts) {
  const defaults = getDefaultPaths();
  const rulesCfg = loadRulesFile(opts.rulesFile);
  const facts = loadNetworkFacts(opts, defaults);

  const subRes = await resolveSubscriptionProxies(opts, rulesCfg, defaults);
  const subProxies = subRes.proxies;

  const { cfg, hasCnIpFile, hasCnDomainFile } = buildConfig(opts, facts, rulesCfg, subProxies);
  const header = [
    '# HiNetManager (GPL-3.0) - 4 类出口 + 3 层极简规则 + 防 DNS 泄漏配置',
    `# platform=${opts.platform} office_if=${facts.officeIf} public_if=${facts.publicIf} degradedSingleNic=${facts.degradedSingleNic}`,
    ''
  ].join('\n');
  const yamlText = `${header}${toYaml(cfg)}\n`;

  const summary = {
    ok: true,
    out: opts.out || null,
    platform: opts.platform,
    officeIf: facts.officeIf,
    publicIf: facts.publicIf,
    degradedSingleNic: Boolean(facts.degradedSingleNic),
    controller: opts.portCtl,
    mixedPort: opts.portMixed,
    officePort: opts.portOffice,
    uiDir: opts.uiDir,
    tunEnabled: Boolean(cfg.tun?.enable),
    cnIpEnabled: hasCnIpFile,
    cnDomainEnabled: hasCnDomainFile,
    subscriptionSource: subRes.source,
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
