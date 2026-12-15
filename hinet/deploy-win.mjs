#!/usr/bin/env node
/**
 * HiNetManager Windows 部署脚本 v4.0 (GPL-3.0)
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function parseArgs(argv) {
  const isWin = process.platform === 'win32';
  const appsBase = process.env.WIN_APPS_ROOT?.trim() || (isWin ? 'D:\\Apps' : '/mnt/d/Apps');
  const winCacheBase = process.env.WIN_DEV_CACHE?.trim() || (isWin ? 'C:\\dev\\cache' : '/mnt/c/dev/cache');
  const devCache = process.env.DEV_CACHE?.trim() || path.join(os.homedir(), '.cache');
  const opts = { appsBase, target: path.join(appsBase, 'HiNetManager'), winCache: path.join(winCacheBase, 'HiNetManager'), srcCache: path.join(devCache, 'HiNetManager'), wintunSrc: null, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--target' && i + 1 < argv.length) opts.target = path.resolve(argv[++i]);
    else if (a === '--win-cache' && i + 1 < argv.length) opts.winCache = path.resolve(argv[++i]);
    else if (a === '--src-cache' && i + 1 < argv.length) opts.srcCache = path.resolve(argv[++i]);
    else if (a === '--wintun' && i + 1 < argv.length) opts.wintunSrc = path.resolve(argv[++i]);
    else throw new Error(`未知参数: ${a}`);
  }
  return opts;
}

const sha256File = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

function copyFileEnsure(src, dst) {
  if (!fs.existsSync(src)) throw new Error(`源文件不存在: ${src}`);
  if (fs.existsSync(dst) && sha256File(src) === sha256File(dst)) return 'unchanged';
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
  return 'copied';
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) { console.log('用法: node hinet/deploy-win.mjs [--target <dir>] [--win-cache <dir>] [--src-cache <dir>] [--wintun <path>]'); return; }

  const deployedFiles = [];
  const changedJsOrHubFiles = [];
  const cp = (src, dst, optional = false, trackRestart = false) => {
    if (optional && !fs.existsSync(src)) return;
    const status = copyFileEnsure(src, dst);
    deployedFiles.push(dst);
    if (trackRestart && status === 'copied') changedJsOrHubFiles.push(dst);
  };
  const syncDirTracked = (srcDir, dstDir) => {
    for (const ent of fs.readdirSync(srcDir, { withFileTypes: true })) {
      const s = path.join(srcDir, ent.name);
      const d = path.join(dstDir, ent.name);
      if (ent.isDirectory()) syncDirTracked(s, d);
      else if (copyFileEnsure(s, d) === 'copied') changedJsOrHubFiles.push(d);
    }
    deployedFiles.push(dstDir);
  };

  cp(path.join(REPO_ROOT, 'bin', 'HiNetManager.exe'), path.join(opts.target, 'bin', 'HiNetManager.exe'));
  cp(path.join(REPO_ROOT, 'bin', 'sysproxy.exe'), path.join(opts.target, 'bin', 'sysproxy.exe'));
  cp(path.join(REPO_ROOT, 'bin', 'HiNetDesktop.exe'), path.join(opts.target, 'bin', 'HiNetDesktop.exe'), true);

  const wintunSrc = opts.wintunSrc || path.join(opts.appsBase, 'v2rayN', 'bin', 'wintun.dll');
  cp(wintunSrc, path.join(opts.target, 'bin', 'wintun.dll'));
  cp(wintunSrc, path.join(opts.winCache, 'wintun.dll'));

  cp(path.join(REPO_ROOT, 'package.json'), path.join(opts.target, 'package.json'));
  const nmSrc = path.join(REPO_ROOT, 'node_modules');
  if (!fs.existsSync(nmSrc)) throw new Error(`未找到 node_modules: ${nmSrc}`);
  fs.cpSync(nmSrc, path.join(opts.target, 'node_modules'), { recursive: true, force: true });
  deployedFiles.push(path.join(opts.target, 'node_modules'));

  for (const name of ['hinet-ctl.mjs', 'gen-config.mjs', 'hinet-rules.yaml', 'sysproxy.mjs', 'hub-server.mjs', 'schema.mjs', 'verify-routing-cases.mjs']) {
    cp(path.join(__dirname, name), path.join(opts.target, 'hinet', name), false, name.endsWith('.mjs'));
  }
  cp(path.join(__dirname, 'tests', 'routing-cases.yaml'), path.join(opts.target, 'hinet', 'tests', 'routing-cases.yaml'));

  for (const dirName of ['core', 'hub-ui']) {
    syncDirTracked(path.join(__dirname, dirName), path.join(opts.target, 'hinet', dirName));
  }

  const uiSrc = path.join(opts.srcCache, 'ui');
  if (!fs.existsSync(path.join(uiSrc, 'index.html'))) throw new Error(`WebUI 静态资源不完整: ${uiSrc}`);
  fs.mkdirSync(opts.winCache, { recursive: true });
  fs.cpSync(uiSrc, path.join(opts.winCache, 'ui'), { recursive: true, force: true });
  deployedFiles.push(path.join(opts.winCache, 'ui'));

  for (const r of ['gfw.mrs', 'cn-ip.mrs', 'cn-domain.mrs', 'private-domain.mrs']) {
    cp(path.join(opts.srcCache, 'rules', r), path.join(opts.winCache, 'rules', r), true);
  }
  for (const g of ['geoip.metadb', 'geoip.dat', 'sub-cache.yaml']) {
    cp(path.join(opts.srcCache, g), path.join(opts.winCache, g), true);
  }

  const restartRequired = changedJsOrHubFiles.length > 0;
  console.log(JSON.stringify({
    ok: true,
    target: opts.target,
    winCache: opts.winCache,
    restartRequired,
    ...(restartRequired ? { hint: 'JS/Hub 文件已更新，请执行 hinet-service.mjs restart（仅 reload 不会刷新常驻 19091 Hub 进程）' } : {}),
    changedJsOrHubFiles,
    deployedFiles,
  }, null, 2));
}

main();
