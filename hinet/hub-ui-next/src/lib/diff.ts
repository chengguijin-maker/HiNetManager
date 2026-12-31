import type { HinetConfig } from '../types/hinet';

export interface ConfigDiffItem {
  section: string;
  label: string;
  before: string;
  after: string;
}

function arrSummary(arr: unknown[]): string {
  if (!arr.length) return '空 (0 项)';
  const str = arr.map((x) => (typeof x === 'string' ? x : JSON.stringify(x)));
  if (str.length <= 3) return str.join(', ');
  return `${str.slice(0, 2).join(', ')} 等 ${str.length} 项`;
}

export function computeConfigDiff(saved: HinetConfig | null, draft: HinetConfig | null): ConfigDiffItem[] {
  if (!saved || !draft) return [];
  const diffs: ConfigDiffItem[] = [];

  const cmp = (section: string, label: string, a: unknown, b: unknown, fmt?: (v: unknown) => string) => {
    const ja = JSON.stringify(a ?? null);
    const jb = JSON.stringify(b ?? null);
    if (ja !== jb) {
      diffs.push({
        section,
        label,
        before: fmt ? fmt(a) : String(a ?? '-'),
        after: fmt ? fmt(b) : String(b ?? '-'),
      });
    }
  };

  cmp('核心模式', '内核引擎', saved.engine, draft.engine);
  cmp('核心模式', '接管模式', saved.takeover_mode, draft.takeover_mode);
  cmp('核心模式', '分流场景', saved.profile_mode, draft.profile_mode);
  cmp('核心模式', '路由模式', saved.routing_mode, draft.routing_mode, (v) =>
    v === 'direct' ? '直连' : v === 'global' ? '全局指定代理' : '规则分流'
  );
  cmp('核心模式', '全局指定出口', saved.global_proxy || '未指定', draft.global_proxy || '未指定');
  cmp('核心模式', '全局严格防泄露 (UDP)', saved.global_strict !== false, draft.global_strict !== false, (v) =>
    v ? '开启' : '关闭'
  );
  cmp('双网卡', '办公网卡绑定', saved.office_if || '自动探测', draft.office_if || '自动探测');
  cmp('双网卡', '公网网卡绑定', saved.public_if || '自动探测', draft.public_if || '自动探测');
  cmp('入口性能', '局域网共享 (allow-lan)', saved.allow_lan, draft.allow_lan, (v) => (v ? '开启' : '关闭'));
  cmp('入口性能', '拦截代理 QUIC', saved.block_quic_on_proxy, draft.block_quic_on_proxy, (v) => (v ? '开启' : '关闭'));
  cmp('入口性能', 'TUN 协议栈', saved.tun.stack, draft.tun.stack);
  cmp('入口性能', 'TUN MTU', saved.tun.mtu, draft.tun.mtu);
  cmp('入口性能', 'TUN auto_route', saved.tun.auto_route, draft.tun.auto_route, (v) => (v ? '开启' : '关闭'));
  cmp('入口性能', 'TUN strict_route', saved.tun.strict_route, draft.tun.strict_route, (v) => (v ? '开启' : '关闭'));
  cmp('入口性能', 'TUN GSO', saved.tun.gso, draft.tun.gso, (v) => (v ? '开启' : '关闭'));
  cmp('入口性能', '防 ICMP 自环转发', saved.tun.disable_icmp_forwarding, draft.tun.disable_icmp_forwarding, (v) => (v ? '开启' : '关闭'));
  cmp('入口性能', 'TUN 排除网段', saved.tun.route_exclude_address, draft.tun.route_exclude_address, (v) => arrSummary(v as unknown[]));

  cmp('P2 专道', '应用专属入口', saved.app_listeners, draft.app_listeners, (v) =>
    `${(v as HinetConfig['app_listeners']).length} 条专道`
  );
  cmp('P3 进程', '直连进程白名单', saved.bypass_processes, draft.bypass_processes, (v) => arrSummary(v as unknown[]));
  cmp('P3 进程', '办公进程白名单', saved.office_processes, draft.office_processes, (v) => arrSummary(v as unknown[]));
  cmp('P4 规则', '自定义直连', saved.custom.direct, draft.custom.direct, (v) => arrSummary(v as unknown[]));
  cmp('P4 规则', '自定义代理', saved.custom.proxy, draft.custom.proxy, (v) => arrSummary(v as unknown[]));
  cmp('P4 规则', '自定义办公', saved.custom.office, draft.custom.office, (v) => arrSummary(v as unknown[]));
  cmp('P5 企业域', '办公内网域名', saved.office_domains, draft.office_domains, (v) => arrSummary(v as unknown[]));
  cmp('P5 企业域', '飞书协同域名', saved.feishu_domains, draft.feishu_domains, (v) => arrSummary(v as unknown[]));

  cmp('DNS', '国内公网 DNS', saved.dns.public_nameservers, draft.dns.public_nameservers, (v) => arrSummary(v as unknown[]));
  cmp('DNS', '海外防污染 DoH', saved.dns.proxy_nameservers, draft.dns.proxy_nameservers, (v) => arrSummary(v as unknown[]));
  cmp('DNS', 'DNS 遵循分流', saved.dns.respect_rules, draft.dns.respect_rules, (v) => (v ? '开启' : '关闭'));
  cmp('DNS', 'DNS 监听地址', saved.dns.listen, draft.dns.listen);

  cmp('Sniffer', '启用 Sniffer', saved.sniffer.enable, draft.sniffer.enable, (v) => (v ? '开启' : '关闭'));
  cmp('Sniffer', 'force_dns_mapping', saved.sniffer.force_dns_mapping, draft.sniffer.force_dns_mapping, (v) => (v ? '开启' : '关闭'));
  cmp('Sniffer', 'parse_pure_ip', saved.sniffer.parse_pure_ip, draft.sniffer.parse_pure_ip, (v) => (v ? '开启' : '关闭'));
  cmp('Sniffer', '跳过嗅探域名', saved.sniffer.skip_domains, draft.sniffer.skip_domains, (v) => arrSummary(v as unknown[]));

  cmp('订阅源', '订阅配置列表', saved.subscriptions, draft.subscriptions, (v) =>
    `${(v as HinetConfig['subscriptions']).length} 个订阅`
  );
  cmp('订阅源', '单链接导入', saved.share_links, draft.share_links, (v) =>
    `${(v as unknown[]).length} 条链接`
  );

  // Homeport 链式住宅代理
  cmp('链式住宅', '启用状态', saved.homeport.enabled, draft.homeport.enabled, (v) => (v ? '已启用' : '已停用'));
  cmp('链式住宅', '住宅协议', saved.homeport.protocol, draft.homeport.protocol);
  cmp('链式住宅', '住宅服务器', `${saved.homeport.server}:${saved.homeport.port}`, `${draft.homeport.server}:${draft.homeport.port}`);
  cmp('链式住宅', '住宅凭据 ID', saved.homeport.cred_id || '本地配置', draft.homeport.cred_id || '本地配置');
  cmp('链式住宅', '住宅用户名', saved.homeport.username || '-', draft.homeport.username || '-');
  if (draft.homeport.password && draft.homeport.password !== saved.homeport.password) {
    diffs.push({ section: '链式住宅', label: '住宅密码', before: saved.homeport.hasPassword ? '已配置 [脱敏]' : '未配置', after: '已更新 [脱敏]' });
  }
  cmp('链式住宅', '前置跳板组', saved.homeport.dialer_proxy, draft.homeport.dialer_proxy);
  cmp('链式住宅', '风控场景分组', saved.homeport.groups, draft.homeport.groups, (v) => arrSummary(v as unknown[]));
  cmp('链式住宅', '自定义住宅域名', saved.homeport.custom_domains, draft.homeport.custom_domains, (v) => arrSummary(v as unknown[]));
  cmp('链式住宅', '独立 P2 住宅专口', saved.homeport.local_port ?? '关闭', draft.homeport.local_port ?? '关闭');
  cmp('链式住宅', '拦截 Anthropic IPv6', saved.homeport.block_anthropic_ipv6, draft.homeport.block_anthropic_ipv6, (v) => (v ? '开启' : '关闭'));
  cmp('链式住宅', '敏感域强制 DoH', saved.homeport.force_doh, draft.homeport.force_doh, (v) => (v ? '开启' : '关闭'));

  return diffs;
}
