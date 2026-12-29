#!/usr/bin/env node
/**
 * HiNetManager Windows 部署脚本 v5.0 (GPL-3.0)
 * 默认保护线上用户规则、原子安全替换二进制并同步零依赖应急脚本。
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const BINARY_LOCK_CODES = new Set(['EBUSY', 'EPERM', 'EACCES', 'ETXTBSY']);
const CORE_BINARY_NAMES = new Set(['HiNetManager.exe', 'mihomo.exe', 'concord.exe', 'wintun.dll']);

export function parseArgs(argv) {
  const isWin = process.platform === 'win32';
  const appsBase = process.env.WIN_APPS_ROOT?.trim() || (isWin ? 'D:\\Apps' : '/mnt/d/Apps');
  const devCache = process.env.DEV_CACHE?.trim() || path.join(os.homedir(), '.cache');
  const opts = {
    appsBase,
    target: path.join(appsBase, 'HiNetManager'),
    dataDir: null,
    winCache: null,
    srcCache: null,
    wintunSrc: null,
    overwriteRules: false,
    skipCoreBin: false,
    packMode: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--target' && i + 1 < argv.length) opts.target = path.resolve(argv[++i]);
    else if (a === '--pack' && i + 1 < argv.length) { opts.target = path.resolve(argv[++i]); opts.packMode = true; opts.skipCoreBin = false; }
    else if ((a === '--data-dir' || a === '--win-cache') && i + 1 < argv.length) opts.dataDir = path.resolve(argv[++i]);
    else if (a === '--src-cache' && i + 1 < argv.length) opts.srcCache = path.resolve(argv[++i]);
    else if (a === '--wintun' && i + 1 < argv.length) opts.wintunSrc = path.resolve(argv[++i]);
    else if (a === '--overwrite-rules') opts.overwriteRules = true;
    else if (a === '--skip-core-bin') opts.skipCoreBin = true;
    else throw new Error(`未知参数: ${a}`);
  }
  if (!opts.dataDir) opts.dataDir = path.join(opts.target, 'data');
  opts.winCache = opts.dataDir;
  if (!opts.srcCache) {
    const srcCandidates = [
      path.join(REPO_ROOT, 'data'),
      opts.dataDir,
      path.join(devCache, 'HiNetManager'),
    ];
    opts.srcCache = srcCandidates.find((d) => fs.existsSync(path.join(d, 'ui', 'index.html'))) || path.join(devCache, 'HiNetManager');
  }
  return opts;
}

export function sha256File(p, fsOps = fs) {
  return crypto.createHash('sha256').update(fsOps.readFileSync(p)).digest('hex');
}

export function copyFileEnsure(src, dst, fsOps = fs) {
  if (!fsOps.existsSync(src)) throw new Error(`源文件不存在: ${src}`);
  if (fsOps.existsSync(dst) && sha256File(src, fsOps) === sha256File(dst, fsOps)) return 'unchanged';
  fsOps.mkdirSync(path.dirname(dst), { recursive: true });
  fsOps.copyFileSync(src, dst);
  return 'copied';
}

export function safeReplaceBinary(src, dst, fsOps = fs) {
  if (!fsOps.existsSync(src)) throw new Error(`二进制源文件不存在: ${src}`);
  const st = fsOps.statSync(src);
  if (!st.isFile() || st.size <= 0) throw new Error(`二进制源文件为空或无效: ${src}`);

  const srcHash = sha256File(src, fsOps);
  const dstExists = fsOps.existsSync(dst);
  if (dstExists && sha256File(dst, fsOps) === srcHash) {
    return { status: 'unchanged', dst, backupPath: null };
  }

  fsOps.mkdirSync(path.dirname(dst), { recursive: true });
  let backupPath = null;
  if (dstExists) {
    backupPath = `${dst}.prev`;
    fsOps.copyFileSync(dst, backupPath);
  }

  const tmpPath = `${dst}.tmp-${process.pid}`;
  try {
    fsOps.copyFileSync(src, tmpPath);
    fsOps.renameSync(tmpPath, dst);
    return { status: 'copied', dst, backupPath };
  } catch (err) {
    try {
      if (fsOps.existsSync(tmpPath)) fsOps.rmSync(tmpPath, { force: true });
    } catch {}
    if (BINARY_LOCK_CODES.has(err?.code)) {
      const lockErr = new Error(
        `二进制文件正被进程占用，无法替换: ${dst} (${err.code})。已清理临时文件且原文件保持完整；请在维护窗口先停止对应进程后再重新部署。`,
      );
      lockErr.code = err.code;
      lockErr.isBinaryLocked = true;
      lockErr.targetFile = dst;
      throw lockErr;
    }
    throw err;
  }
}

export function deployUserRules(srcRulesPath, userRulesPath, { overwriteRules = false } = {}, fsOps = fs) {
  if (!fsOps.existsSync(srcRulesPath)) throw new Error(`规则模板源文件不存在: ${srcRulesPath}`);
  fsOps.mkdirSync(path.dirname(userRulesPath), { recursive: true });

  const exists = fsOps.existsSync(userRulesPath);
  if (exists && !overwriteRules) {
    return { status: 'preserved', rulesPreserved: true, userRulesPath, backupPath: null };
  }

  let backupPath = null;
  if (exists && overwriteRules) {
    backupPath = `${userRulesPath}.bak`;
    fsOps.copyFileSync(userRulesPath, backupPath);
  }

  const tmpPath = `${userRulesPath}.tmp-${process.pid}`;
  try {
    fsOps.copyFileSync(srcRulesPath, tmpPath);
    fsOps.renameSync(tmpPath, userRulesPath);
  } catch (err) {
    try {
      if (fsOps.existsSync(tmpPath)) fsOps.rmSync(tmpPath, { force: true });
    } catch {}
    throw err;
  }

  return {
    status: exists ? 'overwritten' : 'initialized',
    rulesPreserved: false,
    userRulesPath,
    backupPath,
  };
}

export function buildDeployHint({ changedBinaryFiles = [], changedJsOrHubFiles = [], lockedBinaries = [] } = {}) {
  const coreBinaries = changedBinaryFiles.filter((p) => CORE_BINARY_NAMES.has(path.basename(p)));
  const coreRestartRequired = coreBinaries.length > 0;
  const hubRestartRequired = changedJsOrHubFiles.length > 0;
  const restartRequired = coreRestartRequired || hubRestartRequired;

  let hint;
  if (lockedBinaries.length > 0) {
    const names = lockedBinaries.map((x) => path.basename(x.file)).join(', ');
    hint = `存在被进程占用的二进制文件（${names}），已清理临时文件并保持原文件完整；请在维护窗口先停止对应进程后再重新部署。`;
  } else if (coreRestartRequired) {
    const names = coreBinaries.map((p) => path.basename(p)).join(', ');
    hint = `核心二进制文件已更新（${names}），请在维护窗口重启 HiNetManager 核心（如 hinet-service.mjs restart），勿在业务时段直接中断网络。`;
  } else if (changedBinaryFiles.length > 0 && hubRestartRequired) {
    hint = '辅助二进制与 JS/Hub 文件已更新，请执行 node hinet/hinet-ctl.mjs hub-restart 刷新 19091 管理界面并按需重启桌面托盘（无需重启网络核心）。';
  } else if (changedBinaryFiles.length > 0) {
    const names = changedBinaryFiles.map((p) => path.basename(p)).join(', ');
    hint = `辅助二进制文件已更新（${names}），按需重启桌面托盘即可（无需重启网络核心）。`;
  } else if (hubRestartRequired) {
    hint = '仅 JS/Hub 文件已更新，请执行 node hinet/hinet-ctl.mjs hub-restart 刷新 19091 管理界面（不动网络核心，不断网）。';
  }

  return { restartRequired, coreRestartRequired, hubRestartRequired, hint };
}

export function deployWin(opts, deps = {}) {
  const fsOps = deps.fsOps || fs;
  const repoRoot = deps.repoRoot || REPO_ROOT;
  const hinetDir = deps.hinetDir || __dirname;

  const deployedFiles = [];
  const changedBinaryFiles = [];
  const changedJsOrHubFiles = [];
  const binaryBackups = [];
  const lockedBinaries = [];

  const cp = (src, dst, optional = false, trackJsOrHub = false) => {
    if (optional && !fsOps.existsSync(src)) return 'skipped';
    const status = copyFileEnsure(src, dst, fsOps);
    deployedFiles.push(dst);
    if (trackJsOrHub && status === 'copied') changedJsOrHubFiles.push(dst);
    return status;
  };

  const cpBin = (src, dst, optional = false) => {
    if (optional && !fsOps.existsSync(src)) return { status: 'skipped' };
    try {
      const res = safeReplaceBinary(src, dst, fsOps);
      deployedFiles.push(dst);
      if (res.status === 'copied') changedBinaryFiles.push(dst);
      if (res.backupPath) binaryBackups.push(res.backupPath);
      return res;
    } catch (err) {
      if (err?.isBinaryLocked) {
        lockedBinaries.push({ file: dst, code: err.code, message: err.message });
        return { status: 'locked', dst, code: err.code };
      }
      throw err;
    }
  };

  const syncDirTracked = (srcDir, dstDir) => {
    for (const ent of fsOps.readdirSync(srcDir, { withFileTypes: true })) {
      const s = path.join(srcDir, ent.name);
      const d = path.join(dstDir, ent.name);
      if (ent.isDirectory()) syncDirTracked(s, d);
      else if (copyFileEnsure(s, d, fsOps) === 'copied') changedJsOrHubFiles.push(d);
    }
    deployedFiles.push(dstDir);
  };

  const skippedCoreBin = Boolean(opts.skipCoreBin);
  if (!skippedCoreBin) {
    cpBin(path.join(repoRoot, 'bin', 'HiNetManager.exe'), path.join(opts.target, 'bin', 'HiNetManager.exe'));
    const engMarker = path.join(repoRoot, 'bin', 'HiNetManager.exe.engine');
    if (fsOps.existsSync(engMarker)) cp(engMarker, path.join(opts.target, 'bin', 'HiNetManager.exe.engine'));
  }
  cpBin(path.join(repoRoot, 'bin', 'mihomo.exe'), path.join(opts.target, 'bin', 'mihomo.exe'), true);
  cpBin(path.join(repoRoot, 'bin', 'concord.exe'), path.join(opts.target, 'bin', 'concord.exe'), true);
  cpBin(path.join(repoRoot, 'bin', 'sysproxy.exe'), path.join(opts.target, 'bin', 'sysproxy.exe'));
  cpBin(path.join(repoRoot, 'bin', 'HiNetDesktop.exe'), path.join(opts.target, 'bin', 'HiNetDesktop.exe'), true);

  const dataDir = opts.dataDir || opts.winCache || path.join(opts.target, 'data');
  const wintunCandidates = [
    opts.wintunSrc,
    path.join(repoRoot, 'bin', 'wintun.dll'),
    path.join(opts.target, 'bin', 'wintun.dll'),
    path.join(dataDir, 'wintun.dll'),
    opts.appsBase ? path.join(opts.appsBase, 'v2rayN', 'bin', 'wintun.dll') : null,
  ].filter(Boolean);
  const wintunSrc = wintunCandidates.find((p) => fsOps.existsSync(p)) || wintunCandidates[0];
  if (!skippedCoreBin || !fsOps.existsSync(path.join(opts.target, 'bin', 'wintun.dll'))) {
    cpBin(wintunSrc, path.join(opts.target, 'bin', 'wintun.dll'));
  }
  if (!skippedCoreBin || !fsOps.existsSync(path.join(dataDir, 'wintun.dll'))) {
    cpBin(wintunSrc, path.join(dataDir, 'wintun.dll'));
  }

  cp(path.join(repoRoot, 'package.json'), path.join(opts.target, 'package.json'));
  const nmSrc = path.join(repoRoot, 'node_modules');
  if (!fsOps.existsSync(nmSrc)) throw new Error(`未找到 node_modules: ${nmSrc}`);
  fsOps.cpSync(nmSrc, path.join(opts.target, 'node_modules'), { recursive: true, force: true });
  deployedFiles.push(path.join(opts.target, 'node_modules'));

  const rescueScriptPath = path.join(opts.target, 'rescue.cmd');
  cp(path.join(hinetDir, 'rescue.cmd'), rescueScriptPath);
  const startScriptPath = path.join(opts.target, 'start.cmd');
  cp(path.join(hinetDir, 'start.cmd'), startScriptPath, true);

  const repoRulesPath = path.join(hinetDir, 'hinet-rules.yaml');
  const rulesTemplatePath = path.join(opts.target, 'hinet', 'hinet-rules.template.yaml');
  cp(repoRulesPath, rulesTemplatePath);

  const userRulesResult = deployUserRules(
    repoRulesPath,
    path.join(dataDir, 'hinet-rules.yaml'),
    { overwriteRules: Boolean(opts.overwriteRules) },
    fsOps,
  );
  if (userRulesResult.status !== 'preserved') deployedFiles.push(userRulesResult.userRulesPath);

  for (const name of ['hinet-ctl.mjs', 'gen-config.mjs', 'sysproxy.mjs', 'hub-server.mjs', 'schema.mjs', 'verify-routing-cases.mjs']) {
    cp(path.join(hinetDir, name), path.join(opts.target, 'hinet', name), false, name.endsWith('.mjs'));
  }
  cp(path.join(hinetDir, 'tests', 'routing-cases.yaml'), path.join(opts.target, 'hinet', 'tests', 'routing-cases.yaml'));

  for (const dirName of ['core', 'hub-ui']) {
    syncDirTracked(path.join(hinetDir, dirName), path.join(opts.target, 'hinet', dirName));
  }
  const nextUiDistSrc = path.join(hinetDir, 'hub-ui-next', 'dist');
  if (fsOps.existsSync(path.join(nextUiDistSrc, 'index.html'))) {
    syncDirTracked(nextUiDistSrc, path.join(opts.target, 'hinet', 'hub-ui-next', 'dist'));
  }

  const uiSrc = path.join(opts.srcCache, 'ui');
  if (!fsOps.existsSync(path.join(uiSrc, 'index.html'))) throw new Error(`WebUI 静态资源不完整: ${uiSrc}`);
  fsOps.mkdirSync(dataDir, { recursive: true });
  const uiDst = path.join(dataDir, 'ui');
  if (path.resolve(uiSrc) !== path.resolve(uiDst)) {
    fsOps.cpSync(uiSrc, uiDst, { recursive: true, force: true });
  }
  deployedFiles.push(uiDst);

  for (const r of ['gfw.mrs', 'cn-ip.mrs', 'cn-domain.mrs', 'private-domain.mrs']) {
    cp(path.join(opts.srcCache, 'rules', r), path.join(dataDir, 'rules', r), true);
  }
  for (const g of ['geoip.metadb', 'geoip.dat', 'sub-cache.yaml']) {
    cp(path.join(opts.srcCache, g), path.join(dataDir, g), true);
  }
  const geoipMetadbPresent = fsOps.existsSync(path.join(dataDir, 'geoip.metadb'));

  const hintInfo = buildDeployHint({ changedBinaryFiles, changedJsOrHubFiles, lockedBinaries });
  return {
    ok: lockedBinaries.length === 0,
    portable: path.resolve(dataDir) === path.resolve(path.join(opts.target, 'data')),
    target: opts.target,
    dataDir,
    winCache: dataDir,
    userRulesPath: userRulesResult.userRulesPath,
    rulesTemplatePath,
    rulesStatus: userRulesResult.status,
    rulesPreserved: userRulesResult.rulesPreserved,
    ...(userRulesResult.backupPath ? { rulesBackupPath: userRulesResult.backupPath } : {}),
    rescueScriptPath,
    startScriptPath,
    skippedCoreBin,
    geoipMetadbPresent,
    restartRequired: hintInfo.restartRequired,
    coreRestartRequired: hintInfo.coreRestartRequired,
    hubRestartRequired: hintInfo.hubRestartRequired,
    ...(hintInfo.hint ? { hint: hintInfo.hint } : {}),
    changedBinaryFiles,
    changedJsOrHubFiles,
    ...(binaryBackups.length > 0 ? { binaryBackups } : {}),
    ...(lockedBinaries.length > 0 ? { lockedBinaries } : {}),
    deployedFiles,
  };
}

export function main(argv = process.argv.slice(2)) {
  const opts = parseArgs(argv);
  if (opts.help) {
    console.log(
      '用法: node hinet/deploy-win.mjs [--target <dir>] [--pack <dir>] [--data-dir <dir>] [--src-cache <dir>] [--wintun <path>] [--overwrite-rules] [--skip-core-bin]',
    );
    return null;
  }
  const result = deployWin(opts);
  console.log(JSON.stringify(result, null, 2));
  if (!result.ok) process.exitCode = 1;
  return result;
}

const isDirectRun = (() => {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
  }
})();

if (isDirectRun) {
  main();
}
