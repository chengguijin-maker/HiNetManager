#!/usr/bin/env node
/**
 * HiNetManager Windows 部署脚本 (GPL-3.0)
 *
 * 将 Windows 可执行文件、wintun.dll 与纯 Node 服务脚本部署到 D:\Apps\HiNetManager，
 * 并将 WebUI 静态资源、wintun.dll、规则集与订阅缓存同步到 C:\dev\cache\HiNetManager。
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function parseArgs(argv) {
  const isWin = process.platform === 'win32';
  const defaultAppsBase = process.env.WIN_APPS_ROOT?.trim() || (isWin ? 'D:\\Apps' : '/mnt/d/Apps');
  const defaultWinCacheBase = process.env.WIN_DEV_CACHE?.trim() || (isWin ? 'C:\\dev\\cache' : '/mnt/c/dev/cache');
  const devCache = process.env.DEV_CACHE?.trim() || path.join(os.homedir(), '.cache');

  const opts = {
    appsBase: defaultAppsBase,
    target: path.join(defaultAppsBase, 'HiNetManager'),
    winCache: path.join(defaultWinCacheBase, 'HiNetManager'),
    srcCache: path.join(devCache, 'HiNetManager'),
    wintunSrc: null,
    help: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--target' && i + 1 < argv.length) opts.target = path.resolve(argv[++i]);
    else if (arg === '--win-cache' && i + 1 < argv.length) opts.winCache = path.resolve(argv[++i]);
    else if (arg === '--src-cache' && i + 1 < argv.length) opts.srcCache = path.resolve(argv[++i]);
    else if (arg === '--wintun' && i + 1 < argv.length) opts.wintunSrc = path.resolve(argv[++i]);
    else throw new Error(`未知参数: ${arg}`);
  }
  return opts;
}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function copyFileEnsure(src, dst) {
  if (!fs.existsSync(src)) {
    throw new Error(`源文件不存在: ${src}`);
  }
  if (fs.existsSync(dst) && sha256File(src) === sha256File(dst)) {
    return 'unchanged';
  }
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
  return 'copied';
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    console.log('用法: node hinet/deploy-win.mjs [--target <dir>] [--win-cache <dir>] [--src-cache <dir>] [--wintun <path>]');
    return;
  }

  const exeSrc = path.join(REPO_ROOT, 'bin', 'HiNetManager.exe');
  const exeDst = path.join(opts.target, 'bin', 'HiNetManager.exe');
  copyFileEnsure(exeSrc, exeDst);

  const wintunSrc = opts.wintunSrc || path.join(opts.appsBase, 'v2rayN', 'bin', 'wintun.dll');
  const wintunBinDst = path.join(opts.target, 'bin', 'wintun.dll');
  const wintunCacheDst = path.join(opts.winCache, 'wintun.dll');
  copyFileEnsure(wintunSrc, wintunBinDst);
  copyFileEnsure(wintunSrc, wintunCacheDst);

  const hinetFiles = ['hinet-ctl.mjs', 'gen-config.mjs', 'hinet-rules.yaml'];
  for (const name of hinetFiles) {
    copyFileEnsure(path.join(__dirname, name), path.join(opts.target, 'hinet', name));
  }

  const uiSrc = path.join(opts.srcCache, 'ui');
  const uiDst = path.join(opts.winCache, 'ui');
  if (!fs.existsSync(path.join(uiSrc, 'index.html'))) {
    throw new Error(`WebUI 静态资源不完整: ${uiSrc}`);
  }
  fs.mkdirSync(opts.winCache, { recursive: true });
  fs.cpSync(uiSrc, uiDst, { recursive: true, force: true });

  const deployedRules = [];
  for (const ruleName of ['cn-ip.mrs', 'cn-domain.mrs']) {
    const src = path.join(opts.srcCache, 'rules', ruleName);
    const dst = path.join(opts.winCache, 'rules', ruleName);
    copyFileEnsure(src, dst);
    deployedRules.push(dst);
  }

  const subCacheSrc = path.join(opts.srcCache, 'sub-cache.yaml');
  const subCacheDst = path.join(opts.winCache, 'sub-cache.yaml');
  if (fs.existsSync(subCacheSrc)) {
    copyFileEnsure(subCacheSrc, subCacheDst);
  }

  const deployedGeo = [];
  for (const geoName of ['geoip.metadb', 'geoip.dat']) {
    const src = path.join(opts.srcCache, geoName);
    const dst = path.join(opts.winCache, geoName);
    if (fs.existsSync(src)) {
      copyFileEnsure(src, dst);
      deployedGeo.push(dst);
    }
  }

  console.log(JSON.stringify({
    ok: true,
    target: opts.target,
    winCache: opts.winCache,
    deployedFiles: [
      exeDst,
      wintunBinDst,
      wintunCacheDst,
      ...hinetFiles.map((n) => path.join(opts.target, 'hinet', n)),
      uiDst,
      ...deployedRules,
      ...deployedGeo,
      ...(fs.existsSync(subCacheDst) ? [subCacheDst] : [])
    ]
  }, null, 2));
}

main();
