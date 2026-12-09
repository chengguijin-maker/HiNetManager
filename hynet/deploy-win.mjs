#!/usr/bin/env node
/**
 * HyNet Manager Windows 部署脚本 (GPL-3.0)
 *
 * 将 Windows 可执行文件与纯 Node 服务脚本部署到 Windows 应用目录（默认 D:\Apps\hynet-manager），
 * 并将 WebUI 静态资源与大陆 IP 规则集同步到 Windows 缓存目录（默认 C:\dev\cache\hynet-manager）。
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
    target: path.join(defaultAppsBase, 'hynet-manager'),
    winCache: path.join(defaultWinCacheBase, 'hynet-manager'),
    srcCache: path.join(devCache, 'hynet-manager'),
    help: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--target' && i + 1 < argv.length) opts.target = path.resolve(argv[++i]);
    else if (arg === '--win-cache' && i + 1 < argv.length) opts.winCache = path.resolve(argv[++i]);
    else if (arg === '--src-cache' && i + 1 < argv.length) opts.srcCache = path.resolve(argv[++i]);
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
    console.log('用法: node hynet/deploy-win.mjs [--target <dir>] [--win-cache <dir>] [--src-cache <dir>]');
    return;
  }

  const exeSrc = path.join(REPO_ROOT, 'bin', 'hynet-manager.exe');
  const exeDst = path.join(opts.target, 'bin', 'hynet-manager.exe');
  copyFileEnsure(exeSrc, exeDst);

  const hynetFiles = ['hynet-ctl.mjs', 'gen-config.mjs', 'hynet-rules.yaml'];
  for (const name of hynetFiles) {
    copyFileEnsure(path.join(__dirname, name), path.join(opts.target, 'hynet', name));
  }

  const uiSrc = path.join(opts.srcCache, 'ui');
  const uiDst = path.join(opts.winCache, 'ui');
  if (!fs.existsSync(path.join(uiSrc, 'index.html'))) {
    throw new Error(`WebUI 静态资源不完整: ${uiSrc}`);
  }
  fs.mkdirSync(opts.winCache, { recursive: true });
  fs.cpSync(uiSrc, uiDst, { recursive: true, force: true });

  const cnIpSrc = path.join(opts.srcCache, 'rules', 'cn-ip.mrs');
  const cnIpDst = path.join(opts.winCache, 'rules', 'cn-ip.mrs');
  copyFileEnsure(cnIpSrc, cnIpDst);

  console.log(JSON.stringify({
    ok: true,
    target: opts.target,
    winCache: opts.winCache,
    deployedFiles: [
      exeDst,
      ...hynetFiles.map((n) => path.join(opts.target, 'hynet', n)),
      uiDst,
      cnIpDst
    ]
  }, null, 2));
}

main();
