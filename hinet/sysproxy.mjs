#!/usr/bin/env node
/**
 * Windows 系统代理控制器 (GPL-3.0)
 *
 * 封装开源 getlantern/sysproxy-cmd (bin/sysproxy.exe: on/off <host> <port>)
 * 与 Windows Internet Settings 注册表查询，用于 system_proxy 启停与清理。
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const REG_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
export const DEFAULT_BYPASS_LIST = [
  'localhost',
  '127.*',
  '10.*',
  '172.16.*',
  '172.17.*',
  '172.18.*',
  '172.19.*',
  '172.20.*',
  '172.21.*',
  '172.22.*',
  '172.23.*',
  '172.24.*',
  '172.25.*',
  '172.26.*',
  '172.27.*',
  '172.28.*',
  '172.29.*',
  '172.30.*',
  '172.31.*',
  '192.168.*',
  '*.hisense.com',
  '*.hisense.ad',
  '<local>'
];

export function splitHostPort(hostPort, fallbackHost = '127.0.0.1', fallbackPort = '17890') {
  const raw = String(hostPort || '').trim();
  if (!raw) return { host: fallbackHost, port: fallbackPort };
  const idx = raw.lastIndexOf(':');
  if (idx <= 0) return { host: raw, port: fallbackPort };
  return {
    host: raw.slice(0, idx),
    port: raw.slice(idx + 1) || fallbackPort
  };
}

export function resolveSysProxyExe(explicitPath = null) {
  const candidates = [
    explicitPath,
    process.env.HINET_SYSPROXY_BIN?.trim(),
    path.join(REPO_ROOT, 'bin', 'sysproxy.exe'),
    path.join(REPO_ROOT, 'sysproxy.exe')
  ].filter(Boolean);
  for (const p of candidates) {
    if (fs.existsSync(p)) return path.resolve(p);
  }
  return null;
}

export function querySysProxy() {
  if (process.platform !== 'win32') {
    return { supported: false, enabled: false, server: '', bypass: '' };
  }
  const res = spawnSync('reg.exe', ['query', REG_KEY], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 4000
  });
  if (res.status !== 0) {
    return { supported: true, enabled: false, server: '', bypass: '', error: (res.stderr || '').trim() };
  }
  const out = res.stdout || '';
  const enableMatch = out.match(/ProxyEnable\s+REG_DWORD\s+0x([0-9a-fA-F]+)/i);
  const serverMatch = out.match(/ProxyServer\s+REG_SZ\s+(.+)/i);
  const bypassMatch = out.match(/ProxyOverride\s+REG_SZ\s+(.+)/i);

  return {
    supported: true,
    enabled: enableMatch ? parseInt(enableMatch[1], 16) === 1 : false,
    server: serverMatch ? serverMatch[1].trim() : '',
    bypass: bypassMatch ? bypassMatch[1].trim() : ''
  };
}

export function enableSysProxy(hostPort, bypassList = DEFAULT_BYPASS_LIST, explicitExe = null) {
  if (process.platform !== 'win32') {
    return { ok: false, skipped: true, reason: 'non-win32' };
  }
  const exe = resolveSysProxyExe(explicitExe);
  if (!exe) {
    throw new Error('未找到 bin/sysproxy.exe');
  }
  const { host, port } = splitHostPort(hostPort);
  const bypassStr = Array.isArray(bypassList) ? bypassList.join(';') : String(bypassList || '');
  if (bypassStr) {
    spawnSync('reg.exe', ['add', REG_KEY, '/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', bypassStr, '/f'], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 4000
    });
  }

  const res = spawnSync(exe, ['on', host, port], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 6000
  });
  if (res.status !== 0) {
    throw new Error(`sysproxy on ${host} ${port} 失败 (exit=${res.status}): ${(res.stderr || res.stdout || '').trim()}`);
  }
  return { ok: true, exe, ...querySysProxy() };
}

export function disableSysProxy(hostPort = null, explicitExe = null) {
  if (process.platform !== 'win32') {
    return { ok: false, skipped: true, reason: 'non-win32' };
  }
  const exe = resolveSysProxyExe(explicitExe);
  if (!exe) {
    throw new Error('未找到 bin/sysproxy.exe');
  }
  const cur = querySysProxy();
  const { host, port } = splitHostPort(hostPort || cur.server || '127.0.0.1:17890');
  const res = spawnSync(exe, ['off', host, port], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 6000
  });
  if (res.status !== 0) {
    throw new Error(`sysproxy off ${host} ${port} 失败 (exit=${res.status}): ${(res.stderr || res.stdout || '').trim()}`);
  }
  return { ok: true, exe, ...querySysProxy() };
}
