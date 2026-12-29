import type { HomeportConfig, HomeportGroupId, HomeportProtocol } from '../types/hinet';

export interface HomeportGroupMeta {
  id: HomeportGroupId;
  label: string;
  desc: string;
  domains: string[];
}

export const HOMEPORT_GROUPS: HomeportGroupMeta[] = [
  {
    id: 'claude',
    label: 'Claude / Anthropic',
    desc: 'Claude 网页、API、控制台与登录鉴权域',
    domains: ['claude.ai', 'anthropic.com', 'claude.com', 'claudeusercontent.com', 'statsigapi.net'],
  },
  {
    id: 'openai',
    label: 'OpenAI / ChatGPT',
    desc: 'ChatGPT 网页、API、静态资源与登录域',
    domains: ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'sora.com'],
  },
  {
    id: 'risk',
    label: 'AI / 高风控平台',
    desc: 'Cursor、Perplexity、Midjourney 等敏感 AI 服务',
    domains: ['cursor.sh', 'cursor.com', 'perplexity.ai', 'midjourney.com', 'poe.com'],
  },
  {
    id: 'captcha',
    label: '人机验证 / 反爬',
    desc: 'Cloudflare Turnstile、Arkose Labs、hCaptcha 验证源',
    domains: ['challenges.cloudflare.com', 'arkoselabs.com', 'hcaptcha.com', 'recaptcha.net'],
  },
  {
    id: 'pay',
    label: 'Stripe / 支付账单',
    desc: 'Stripe、PayPal、Adyen 绑卡与防欺诈风控接口',
    domains: ['stripe.com', 'stripe.network', 'paypal.com', 'paypalobjects.com'],
  },
  {
    id: 'google',
    label: 'Google / Gemini',
    desc: 'Google 账号、Gemini、AI Studio、Play 支付与搜索',
    domains: ['gemini.google.com', 'aistudio.google.com', 'generativelanguage.googleapis.com', 'accounts.google.com', 'google.com'],
  },
  {
    id: 'x',
    label: 'X / Twitter',
    desc: 'X / Twitter 主站、API 与登录风控域',
    domains: ['x.com', 'twitter.com', 'twimg.com', 't.co'],
  },
  {
    id: 'github',
    label: 'GitHub / Copilot',
    desc: 'GitHub Copilot 与敏感账号安全域',
    domains: ['github.com', 'githubcopilot.com', 'copilot.github.com', 'api.github.com'],
  },
  {
    id: 'ipcheck',
    label: 'IP 纯净度检测',
    desc: 'IPinfo、Scamalytics、Ping0 等出口校验与核验站点',
    domains: ['ipinfo.io', 'api.ipify.org', 'ip-api.com', 'scamalytics.com', 'ping0.cc'],
  },
];

export interface ParsedProxyString {
  protocol?: HomeportProtocol;
  server: string;
  port: number;
  username?: string;
  password?: string;
}

/**
 * 解析供应商常见住宅代理字符串：
 * - socks5://user:pass@host:port
 * - http://user:pass@host:port
 * - host:port:user:pass
 * - user:pass@host:port
 * - host:port
 */
export function parseResidentialProxyString(raw: string): ParsedProxyString | null {
  const text = raw.trim();
  if (!text) return null;

  // URL 形态
  if (/^(socks5h?|https?):\/\//i.test(text)) {
    try {
      const normalized = text.replace(/^socks5h:\/\//i, 'socks5://');
      const u = new URL(normalized);
      const port = Number(u.port);
      if (!u.hostname || !Number.isInteger(port) || port < 1 || port > 65535) return null;
      return {
        protocol: u.protocol.startsWith('http') ? 'http' : 'socks5',
        server: u.hostname,
        port,
        username: decodeURIComponent(u.username || ''),
        password: decodeURIComponent(u.password || ''),
      };
    } catch {
      return null;
    }
  }

  // user:pass@host:port（仅当最后一个 @ 后严格匹配 host:port 时识别，避免密码含 @ 误判 host:port:user:pass）
  const lastAt = text.lastIndexOf('@');
  if (lastAt > 0) {
    const authPart = text.slice(0, lastAt);
    const hostPart = text.slice(lastAt + 1);
    const hostMatch = hostPart.match(/^([^:@\s]+):(\d{1,5})$/);
    if (hostMatch) {
      const host = hostMatch[1].trim();
      const port = Number(hostMatch[2]);
      if (host && Number.isInteger(port) && port >= 1 && port <= 65535) {
        const colonIdx = authPart.indexOf(':');
        const username = colonIdx >= 0 ? authPart.slice(0, colonIdx) : authPart;
        const password = colonIdx >= 0 ? authPart.slice(colonIdx + 1) : '';
        return { server: host, port, username: username.trim(), password: password.trim() };
      }
    }
  }

  // host:port:user:pass 或 host:port
  const parts = text.split(':');
  if (parts.length === 2 || parts.length >= 4) {
    const server = parts[0].trim();
    const port = Number(parts[1]);
    if (!server || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    const username = parts.length >= 4 ? parts[2].trim() : '';
    const password = parts.length >= 4 ? parts.slice(3).join(':').trim() : '';
    return { server, port, username, password };
  }

  return null;
}

export type ExportTargetClient = 'flclash' | 'clash-verge' | 'shadowrocket' | 'surge' | 'yaml';

export function collectSelectedDomains(hp: HomeportConfig): string[] {
  const out = new Set<string>();
  for (const gid of hp.groups || []) {
    const meta = HOMEPORT_GROUPS.find((g) => g.id === gid);
    if (meta) {
      for (const d of meta.domains) out.add(d);
    }
  }
  for (const d of hp.custom_domains || []) {
    const c = d.trim().replace(/^\+?\.?/, '');
    if (c) out.add(c);
  }
  return [...out];
}

export function generateHomeportExport(
  hp: HomeportConfig,
  client: ExportTargetClient,
  includeSecret: boolean
): { filename: string; content: string; note: string; qrPayload?: string } {
  const server = hp.server || 'res-exit.example.com';
  const port = hp.port || 1080;
  const username = hp.username || (hp.cred_id ? `<cred:${hp.cred_id}:username>` : 'your_user');
  const password = includeSecret
    ? hp.password || (hp.cred_id ? `<请从 device-ctx ${hp.cred_id} 填充>` : '<未输入明文密码>')
    : '******';
  const domains = collectSelectedDomains(hp);
  const rulesLines = domains.map((d) => `DOMAIN-SUFFIX,${d},🏠 静态住宅出口`);
  const dialer = hp.dialer_proxy || '🪜 住宅前置跳板';

  if (client === 'yaml') {
    const content = [
      '# HiNetManager Homeport 链式住宅代理片段（兼容 Concord v0.1.1 & Mihomo）',
      'proxies:',
      '  - name: "🏠 静态住宅出口"',
      `    type: ${hp.protocol}`,
      `    server: ${server}`,
      `    port: ${port}`,
      `    username: "${username}"`,
      `    password: "${password}"`,
      ...(hp.protocol === 'socks5' ? ['    udp: true'] : []),
      `    dialer-proxy: "${dialer}"`,
      '',
      'proxy-groups:',
      `  - name: "${dialer}"`,
      '    type: select',
      '    proxies:',
      '      - "⚡ 自动测速"',
      '    # 请附加你的机场节点或 use: [sub-main]',
      '',
      'rules:',
      ...rulesLines.map((r) => `  - ${r}`),
    ].join('\n');
    return {
      filename: 'homeport-concord-mihomo.yaml',
      content,
      note: '纯本地生成，兼容 Concord v0.1.1 与 Mihomo；办公域与私网段应保持在此片段之前。',
    };
  }

  if (client === 'flclash') {
    const content = [
      '// HiNetManager Homeport 覆写脚本（对齐 FlClash v0.9.7 / Concord 兼容）',
      '// 用法：FlClash 桌面/移动端 → 工具/配置 → 脚本覆写，粘贴本脚本并勾选生效',
      'function main(config) {',
      '  config.proxies = config.proxies || [];',
      '  config["proxy-groups"] = config["proxy-groups"] || [];',
      '  config.rules = config.rules || [];',
      '',
      '  const relayGroupName = ' + JSON.stringify(dialer) + ';',
      '  const exitProxyName = "🏠 静态住宅出口";',
      '  const baseNodes = config.proxies',
      '    .map((p) => p && p.name)',
      '    .filter((n) => n && n !== exitProxyName);',
      '',
      '  config.proxies = config.proxies.filter((p) => p && p.name !== exitProxyName);',
      '  config.proxies.push({',
      '    name: exitProxyName,',
      `    type: ${JSON.stringify(hp.protocol)},`,
      `    server: ${JSON.stringify(server)},`,
      `    port: ${port},`,
      `    username: ${JSON.stringify(username)},`,
      `    password: ${JSON.stringify(password)},`,
      ...(hp.protocol === 'socks5' ? ['    udp: true,'] : []),
      '    "dialer-proxy": relayGroupName,',
      '  });',
      '',
      '  if (!config["proxy-groups"].some((g) => g && g.name === relayGroupName)) {',
      '    config["proxy-groups"].unshift({',
      '      name: relayGroupName,',
      '      type: "select",',
      '      proxies: baseNodes.length ? baseNodes : ["DIRECT"],',
      '    });',
      '  }',
      '',
      `  const homeportRules = ${JSON.stringify(rulesLines, null, 4)};`,
      '  config.rules = [...homeportRules, ...config.rules];',
      '  return config;',
      '}',
    ].join('\n');
    return {
      filename: 'homeport-flclash.js',
      content,
      note: '注意：FlClash v0.9.7 已切换 Concord Rust 内核，请确认所用客户端版本支持 JS Script 覆写；若使用纯 YAML Profile，请切换「Mihomo/Concord YAML」标签。',
    };
  }

  if (client === 'clash-verge') {
    const content = [
      '// Clash Verge Rev / Clash Party 全局扩展脚本（JS Override）',
      'function main(config) {',
      '  const relayGroup = ' + JSON.stringify(dialer) + ';',
      '  const exitName = "🏠 静态住宅出口";',
      '  config.proxies = (config.proxies || []).filter((p) => p.name !== exitName);',
      '  config.proxies.push({',
      '    name: exitName,',
      `    type: ${JSON.stringify(hp.protocol)},`,
      `    server: ${JSON.stringify(server)},`,
      `    port: ${port},`,
      `    username: ${JSON.stringify(username)},`,
      `    password: ${JSON.stringify(password)},`,
      ...(hp.protocol === 'socks5' ? ['    udp: true,'] : []),
      '    "dialer-proxy": relayGroup,',
      '  });',
      '  const allNodes = config.proxies.filter((p) => p.name !== exitName).map((p) => p.name);',
      '  config["proxy-groups"] = (config["proxy-groups"] || []).filter((g) => g.name !== relayGroup);',
      '  config["proxy-groups"].unshift({ name: relayGroup, type: "select", proxies: allNodes });',
      `  const injectRules = ${JSON.stringify(rulesLines, null, 2)};`,
      '  config.rules = [...injectRules, ...(config.rules || [])];',
      '  return config;',
      '}',
    ].join('\n');
    return {
      filename: 'homeport-clash-verge.js',
      content,
      note: '适用于 Clash Verge Rev 与 Clash Party 覆写脚本。',
    };
  }

  if (client === 'shadowrocket') {
    const authB64 = btoa(unescape(encodeURIComponent(`${username}:${password}@${server}:${port}`)));
    const scheme = hp.protocol === 'http' ? 'http' : 'socks';
    const nodeUri = `${scheme}://${authB64}#${encodeURIComponent('🏠 静态住宅出口')}`;
    const content = [
      '#!name=HiNet Homeport 住宅分流模块',
      '#!desc=Claude / AI / 支付风控静态住宅链式分流（安装后请在小火箭节点详情中绑定「前置代理/代理通过」到你的高速机场节点）',
      '',
      '[Rule]',
      ...rulesLines,
      '',
      `# 静态住宅节点导入链接（扫码或剪贴板导入后，点击节点右侧 ⓘ → 代理通过 → 选择机场跳板）：`,
      `# ${nodeUri}`,
    ].join('\n');
    return {
      filename: 'homeport-shadowrocket.sgmodule',
      content,
      note: '导入节点后在 Shadowrocket 节点 ⓘ 中设置「代理通过」为高速机场节点，全局路由保持「配置」。',
      qrPayload: nodeUri,
    };
  }

  // Surge
  const surgeProto = hp.protocol === 'http' ? 'http' : 'socks5';
  const content = [
    '#!name=HiNet Homeport 静态住宅链式代理',
    '#!desc=基于 underlying-proxy 的 Surge 静态住宅分流模块',
    '',
    '[Proxy]',
    `🏠 静态住宅出口 = ${surgeProto}, ${server}, ${port}, ${username}, ${password}, underlying-proxy=${dialer}`,
    '',
    '[Rule]',
    ...rulesLines,
  ].join('\n');
  return {
    filename: 'homeport-surge.sgmodule',
    content,
    note: '请确认 Surge 配置中已存在对应名称的前置跳板策略组。',
  };
}
