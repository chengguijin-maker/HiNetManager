import { describe, expect, it } from 'vitest';
import {
  checkAdapterNameCollision,
  extractHost,
  formatBytesRate,
  formatBytesTotal,
  isIncompatibleDialerProtocol,
  isValidCidr,
  isValidDomain,
  validateRustRegex,
} from '../lib/validators';
import { computeConfigDiff } from '../lib/diff';
import {
  collectSelectedDomains,
  generateHomeportExport,
  HOMEPORT_GROUPS,
  parseResidentialProxyString,
} from '../lib/homeport';
import { normalizeConfig } from '../lib/api';
import { DEFAULT_HOMEPORT } from '../types/hinet';

describe('validators.ts 纯逻辑校验', () => {
  it('UI-LIB-01: extractHost 自动抽提 URL Host 并保留合法 IP-CIDR', () => {
    expect(extractHost('https://sub.example.com/a/b?x=1')).toBe('sub.example.com');
    expect(extractHost('http://[2001:db8::1]:8080/test')).toBe('2001:db8::1');
    expect(extractHost('198.51.100.0/24')).toBe('198.51.100.0/24');
    expect(extractHost('hisense.feishu.cn/sheets/abc')).toBe('hisense.feishu.cn');
  });

  it('UI-LIB-02: 域名与 CIDR 校验边界准确', () => {
    expect(isValidDomain('claude.ai')).toBe(true);
    expect(isValidDomain('+.hisense.com')).toBe(true);
    expect(isValidDomain('bad domain.com')).toBe(false);
    expect(isValidDomain('198.51.100.0/24')).toBe(false);

    expect(isValidCidr('10.0.0.0/8')).toBe(true);
    expect(isValidCidr('255.255.255.255/32')).toBe(true);
    expect(isValidCidr('999.0.0.1/24')).toBe(false);
    expect(isValidCidr('fe80::/10')).toBe(true);
  });

  it('UI-LIB-03: Concord Rust 正则兼容校验精准拦截 (?n)、环视、反向引用与 $1x', () => {
    expect(validateRustRegex('香港|日本|新加坡')).toBeNull();
    expect(validateRustRegex('(?i)hk|jp')).toBeNull();
    expect(validateRustRegex('(?n)香港|日本')).toContain('(?n)');
    expect(validateRustRegex('(?=香港)节点')).toContain('环视');
    expect(validateRustRegex('(?!过期)节点')).toContain('环视');
    expect(validateRustRegex('(a)\\1')).toContain('反向引用');
    expect(validateRustRegex('$1x')).toContain('${1}x');
    expect(validateRustRegex('[unclosed')).toContain('语法错误');
  });

  it('UI-LIB-04: 物理网卡防重名护栏与不兼容跳板协议检测', () => {
    expect(checkAdapterNameCollision('NET', ['办公', 'NET'])).toContain('重名');
    expect(checkAdapterNameCollision('办公', ['办公', 'NET'])).toContain('重名');
    expect(checkAdapterNameCollision('🪜 住宅前置跳板', ['办公', 'NET'])).toBeNull();

    expect(isIncompatibleDialerProtocol('Hysteria2')).toBe(true);
    expect(isIncompatibleDialerProtocol('TUIC')).toBe(true);
    expect(isIncompatibleDialerProtocol('WireGuard')).toBe(true);
    expect(isIncompatibleDialerProtocol('Shadowsocks')).toBe(false);
    expect(isIncompatibleDialerProtocol('VMess')).toBe(false);
  });

  it('UI-LIB-05: 速率与流量格式化', () => {
    expect(formatBytesRate(512)).toBe('512 B/s');
    expect(formatBytesRate(2048)).toBe('2.0 KB/s');
    expect(formatBytesRate(2 * 1048576)).toBe('2.00 MB/s');
    expect(formatBytesTotal(2 * 1073741824)).toBe('2.00 GB');
  });
});

describe('homeport.ts 智能粘贴解析与纯本地 5 端脱敏导出', () => {
  it('UI-LIB-06: parseResidentialProxyString 支持 5 种常见供应商格式并拒绝非法串', () => {
    expect(parseResidentialProxyString('socks5://alice:s3cr3t@1.2.3.4:1080')).toEqual({
      protocol: 'socks5',
      server: '1.2.3.4',
      port: 1080,
      username: 'alice',
      password: 's3cr3t',
    });
    expect(parseResidentialProxyString('socks5h://u%401:p%3A2@res.isp.net:2080')).toEqual({
      protocol: 'socks5',
      server: 'res.isp.net',
      port: 2080,
      username: 'u@1',
      password: 'p:2',
    });
    expect(parseResidentialProxyString('http://bob:pass@5.6.7.8:8080')).toEqual({
      protocol: 'http',
      server: '5.6.7.8',
      port: 8080,
      username: 'bob',
      password: 'pass',
    });
    expect(parseResidentialProxyString('9.8.7.6:1080:user1:p@ss:extra')).toEqual({
      server: '9.8.7.6',
      port: 1080,
      username: 'user1',
      password: 'p@ss:extra',
    });
    expect(parseResidentialProxyString('u2:p2@isp.example.com:3128')).toEqual({
      server: 'isp.example.com',
      port: 3128,
      username: 'u2',
      password: 'p2',
    });
    expect(parseResidentialProxyString('invalid-no-port')).toBeNull();
    expect(parseResidentialProxyString('1.2.3.4:99999')).toBeNull();
  });

  it('UI-LIB-07: 完整覆盖 9 大风控场景分组与自定义域名汇总', () => {
    expect(HOMEPORT_GROUPS.map((g) => g.id)).toEqual([
      'claude',
      'openai',
      'risk',
      'captcha',
      'pay',
      'google',
      'x',
      'github',
      'ipcheck',
    ]);
    const domains = collectSelectedDomains({
      ...DEFAULT_HOMEPORT,
      groups: ['claude', 'openai'],
      custom_domains: ['+.mybank.com', 'claude.ai'],
    });
    expect(domains).toContain('claude.ai');
    expect(domains).toContain('openai.com');
    expect(domains).toContain('mybank.com');
  });

  it('UI-LIB-08: 5 客户端纯本地导出默认严格脱敏，勾选后才拼入真实密码', () => {
    const hp = {
      ...DEFAULT_HOMEPORT,
      enabled: true,
      protocol: 'socks5' as const,
      server: '203.0.113.55',
      port: 1080,
      username: 'res_user',
      password: 'TOP_SECRET_PASSWORD',
      groups: ['claude' as const, 'pay' as const],
    };

    const clients = ['flclash', 'clash-verge', 'shadowrocket', 'surge', 'yaml'] as const;
    for (const c of clients) {
      const masked = generateHomeportExport(hp, c, false);
      expect(masked.content).not.toContain('TOP_SECRET_PASSWORD');
      expect(masked.content).toContain('claude.ai');
      expect(masked.content).toContain('stripe.com');

      const revealed = generateHomeportExport(hp, c, true);
      if (c === 'shadowrocket') {
        expect(revealed.qrPayload).toMatch(/^socks:\/\//);
      } else {
        expect(revealed.content).toContain('TOP_SECRET_PASSWORD');
      }
    }
  });
});

describe('diff.ts 与 api.ts normalizeConfig', () => {
  it('UI-LIB-09: normalizeConfig 强制锁定 dns.enhanced_mode = redir-host 并补全默认字段', () => {
    const cfg = normalizeConfig({
      dns: {
        enhanced_mode: 'fake-ip',
        respect_rules: true,
        listen: '127.0.0.1:15353',
        public_nameservers: ['223.5.5.5'],
        proxy_nameservers: ['https://1.1.1.1/dns-query'],
      },
      homeport: {
        ...DEFAULT_HOMEPORT,
        local_port: 0,
      },
    });
    expect(cfg.dns.enhanced_mode).toBe('redir-host');
    expect(cfg.engine).toBe('mihomo');
    expect(cfg.homeport.local_port).toBeNull();
  });

  it('UI-LIB-10: computeConfigDiff 精准识别草稿变更且绝不泄露密码明文', () => {
    const base = normalizeConfig({
      takeover_mode: 'tun',
      homeport: { ...DEFAULT_HOMEPORT, hasPassword: true, passwordMasked: '***' },
    });
    const draft = structuredClone(base);
    draft.takeover_mode = 'system_proxy';
    draft.custom.proxy.push('linux.do');
    draft.homeport.enabled = true;
    draft.homeport.password = 'NEW_PLAIN_SECRET';

    const diffs = computeConfigDiff(base, draft);
    expect(diffs.some((d) => d.label === '接管模式' && d.before === 'tun' && d.after === 'system_proxy')).toBe(true);
    expect(diffs.some((d) => d.label === '自定义代理' && d.after.includes('linux.do'))).toBe(true);
    const pwdDiff = diffs.find((d) => d.label === '住宅密码');
    expect(pwdDiff).toBeTruthy();
    expect(pwdDiff?.after).not.toContain('NEW_PLAIN_SECRET');
    expect(pwdDiff?.after).toContain('脱敏');
  });
});
