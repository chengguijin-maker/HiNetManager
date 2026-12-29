export function extractHost(raw: string): string {
  const text = raw.trim();
  if (!text) return '';
  if (text.includes('://')) {
    try {
      return new URL(text).hostname.replace(/^\[|\]$/g, '');
    } catch {
      return text;
    }
  }
  if (!/\s/.test(text) && text.includes('/')) {
    // 区分 IP-CIDR 与带路径的域名
    if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(text) || (text.includes(':') && text.includes('/'))) {
      return text;
    }
    return text.split(/[/?#]/)[0];
  }
  return text;
}

export function isValidCidr(val: string): boolean {
  const v = val.trim();
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}\/(\d|[1-2]\d|3[0-2])$/;
  if (ipv4.test(v)) {
    const octets = v.split('/')[0].split('.').map(Number);
    return octets.every((n) => n >= 0 && n <= 255);
  }
  // 简化 IPv6 CIDR 校验
  return /^[0-9a-fA-F:]+\/(\d|[1-9]\d|1[01]\d|12[0-8])$/.test(v) && v.includes(':');
}

export function isValidDomain(val: string): boolean {
  const cleaned = val.trim().replace(/^\+?\.?/, '');
  if (!cleaned || cleaned.includes(' ') || cleaned.includes('/')) return false;
  return /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$/.test(cleaned);
}

/**
 * 校验正则表达式是否与 Concord Rust `regex` 引擎兼容（禁止 .NET `(?n)`、反向环视、`$1x` 等）
 */
export function validateRustRegex(pattern: string): string | null {
  const p = pattern.trim();
  if (!p) return null;
  if (/\(\?[a-zA-Z-]*n[a-zA-Z-]*[:)]/.test(p)) {
    return 'Concord Rust 正则不支持 .NET 语法 (?n)，请移除该标志';
  }
  if (/\(\?[=!<]/.test(p)) {
    return 'Concord Rust 正则不支持前后瞻环视 (?= / (?! / (?<= / (?<!)';
  }
  if (/\\[1-9]/.test(p)) {
    return 'Concord Rust 正则不支持反向引用 \\1，请改写为非回溯正则';
  }
  if (/\$[1-9][a-zA-Z0-9_]/.test(p)) {
    return '替换反向引用后紧跟字母/数字时请使用 ${1}x 格式而非 $1x';
  }
  // Rust regex 支持 (?i) / (?m) / (?s) / (?x) / (?U) / (?-i) 及 (?i:...) 内联标志，JS RegExp 不原生支持，校验前归一化
  const jsCompatible = p
    .replace(/\(\?[imsxU-]+\)/g, '')
    .replace(/\(\?[imsxU-]+:/g, '(?:');
  try {
    new RegExp(jsCompatible);
  } catch (err) {
    return `正则表达式语法错误: ${err instanceof Error ? err.message : String(err)}`;
  }
  return null;
}

/**
 * 检查名称是否与物理网卡重名（避免 Concord DNS #fragment 解析被 dialer.knows() 抢先匹配）
 */
export function checkAdapterNameCollision(name: string, adapterNames: string[]): string | null {
  const trimmed = name.trim().toLowerCase();
  if (!trimmed) return null;
  const hit = adapterNames.find((a) => a.trim().toLowerCase() === trimmed);
  if (hit) {
    return `名称不能与物理网卡「${hit}」重名，否则 Concord DNS 会优先匹配策略组/节点而破坏网卡绑定`;
  }
  return null;
}

export function formatBytesRate(bytes: number): string {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B/s`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB/s`;
  return `${(n / 1048576).toFixed(2)} MB/s`;
}

export function formatBytesTotal(bytes: number): string {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
  return `${(n / 1073741824).toFixed(2)} GB`;
}

export function isIncompatibleDialerProtocol(type?: string): boolean {
  if (!type) return false;
  const t = type.toLowerCase();
  return ['hysteria', 'hysteria2', 'hy2', 'tuic', 'wireguard', 'wg'].includes(t);
}
