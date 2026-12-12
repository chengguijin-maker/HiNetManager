#!/usr/bin/env node
/**
 * Windows 系统代理（WinINet / getlantern sysproxy-cmd）原生切换封装 (GPL-3.0)
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const REG_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';

export const DEFAULT_BYPASS_LIST = [
  'localhost', '127.*', '10.*', '172.16.*', '172.17.*', '172.18.*', '172.19.*',
  '172.20.*', '172.21.*', '172.22.*', '172.23.*', '172.24.*', '172.25.*', '172.26.*',
  '172.27.*', '172.28.*', '172.29.*', '172.30.*', '172.31.*', '192.168.*',
  '*.hisense.com', '*.hisense.ad', '*.hmct.com', '*.sso360.cn', '<local>',
];

export function splitHostPort(hostPort, fallbackHost = '127.0.0.1', fallbackPort = '17890') {
  const raw = String(hostPort || '').trim();
  if (!raw) return { host: fallbackHost, port: fallbackPort };
  const idx = raw.lastIndexOf(':');
  if (idx <= 0) return { host: raw, port: fallbackPort };
  return { host: raw.slice(0, idx), port: raw.slice(idx + 1) };
}

export function buildSysProxyCliArgs(action, host, port) {
  if (action !== 'on' && action !== 'off') throw new Error(`无效 sysproxy 动作: ${action}`);
  return [action, String(host || '127.0.0.1'), String(port || '17890')];
}

export function resolveSysProxyExe(explicitPath = null) {
  const candidates = [explicitPath, process.env.HINET_SYSPROXY_BIN?.trim(), path.join(REPO_ROOT, 'bin', 'sysproxy.exe')].filter(Boolean);
  for (const p of candidates) if (fs.existsSync(p)) return path.resolve(p);
  return null;
}

export function querySysProxy() {
  if (process.platform !== 'win32') return { supported: false, enabled: false, server: '', override: '' };
  const res = spawnSync('reg.exe', ['query', REG_KEY], { encoding: 'utf8', windowsHide: true, timeout: 4000 });
  if (res.status !== 0) return { supported: true, enabled: false, server: '', override: '', error: res.stderr || '' };
  const text = res.stdout || '';
  return {
    supported: true,
    enabled: /ProxyEnable\s+REG_DWORD\s+0x1/i.test(text),
    server: text.match(/ProxyServer\s+REG_SZ\s+([^\r\n]+)/i)?.[1]?.trim() || '',
    override: text.match(/ProxyOverride\s+REG_SZ\s+([^\r\n]+)/i)?.[1]?.trim() || '',
  };
}

function runSysProxyCmd(args, explicitExe) {
  if (process.platform !== 'win32') return { ok: true, skipped: true, reason: 'non-win32' };
  const exe = resolveSysProxyExe(explicitExe);
  if (!exe) throw new Error('未找到 bin/sysproxy.exe');
  const res = spawnSync(exe, args, { encoding: 'utf8', windowsHide: true, timeout: 6000 });
  if (res.status !== 0) throw new Error(`sysproxy ${args.join(' ')} 失败 (exit=${res.status}): ${(res.stderr || res.stdout || '').trim()}`);
  return { ok: true, exe };
}

export function enableSysProxy(hostPort, bypassList = DEFAULT_BYPASS_LIST, explicitExe = null) {
  if (process.platform !== 'win32') return { ok: true, skipped: true, reason: 'non-win32' };
  const { host, port } = splitHostPort(hostPort);
  const bypassStr = Array.isArray(bypassList) ? bypassList.join(';') : String(bypassList || '');
  if (bypassStr) {
    spawnSync('reg.exe', ['add', REG_KEY, '/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', bypassStr, '/f'], { encoding: 'utf8', windowsHide: true, timeout: 4000 });
  }
  const r = runSysProxyCmd(buildSysProxyCliArgs('on', host, port), explicitExe);
  return { ...r, ...querySysProxy() };
}

export function disableSysProxy(hostPort = null, explicitExe = null) {
  if (process.platform !== 'win32') return { ok: true, skipped: true, reason: 'non-win32' };
  const cur = querySysProxy();
  if (cur.enabled && hostPort && cur.server && !cur.server.includes(hostPort)) {
    return { ok: true, skipped: true, reason: `保留外部系统代理 (${cur.server})` };
  }
  const { host, port } = splitHostPort(hostPort || cur.server || '127.0.0.1:17890');
  const r = runSysProxyCmd(buildSysProxyCliArgs('off', host, port), explicitExe);
  return { ...r, ...querySysProxy() };
}
