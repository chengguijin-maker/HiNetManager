#!/usr/bin/env node
/**
 * HyNet Manager 纯 Node 服务控制器 (GPL-3.0)
 *
 * 子命令: start | stop | restart | status | reload | gen-config
 * 零外部 npm 依赖，零硬编码个人绝对路径。
 */

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateConfig, getDefaultPaths, parseGenArgs } from './gen-config.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function getRuntimePaths() {
  const defaults = getDefaultPaths();
  const devLogs = process.env.DEV_LOGS?.trim() || path.join(defaults.devTmp, 'logs');
  const tmpDir = path.join(defaults.devTmp, 'hynet-manager');
  const logDir = path.join(devLogs, 'hynet-manager');
  const workDir = path.join(defaults.devCache, 'hynet-manager');

  return {
    ...defaults,
    tmpDir,
    logDir,
    workDir,
    pidFile: path.join(tmpDir, 'hynet-manager.pid'),
    metaFile: path.join(tmpDir, 'hynet-manager.meta.json'),
    configFile: path.join(tmpDir, 'runtime-config.yaml'),
    logFile: path.join(logDir, 'hynet-manager.log')
  };
}

function resolveBinaryPath(explicitBin) {
  const exeName = process.platform === 'win32' ? 'hynet-manager.exe' : 'hynet-manager';
  const candidates = [
    explicitBin,
    process.env.HYNET_BIN?.trim(),
    path.join(REPO_ROOT, 'bin', exeName),
    path.join(REPO_ROOT, exeName),
    path.join(REPO_ROOT, 'bin', 'hynet-manager')
  ].filter(Boolean);

  for (const p of candidates) {
    if (fs.existsSync(p)) return path.resolve(p);
  }
  throw new Error(`未找到 hynet-manager 可执行文件，已检查: ${candidates.join(', ')}`);
}

function printHelp() {
  console.log(`用法: node hynet/hynet-ctl.mjs <子命令> [选项]

子命令:
  start       生成并校验配置，启动 hynet-manager（默认后台运行，--foreground 前台托管）
  stop        停止后台运行的 hynet-manager 并清理 PID 文件
  restart     重启 hynet-manager（stop + start）
  status      检查进程存活、Controller API 与 WebUI 状态
  reload      重新生成并离线校验配置，通过后原子替换并热重载（保持原 PID）
  gen-config  仅生成并执行 -t 离线校验，不启动服务

常用选项:
  --foreground              前台运行（仅 start 有效，供 hi-runtime 托管）
  --bin <path>              指定 hynet-manager 二进制路径
  --platform <wsl|windows>  目标平台（默认: wsl）
  --port-ctl <host:port>    Controller/WebUI 地址（默认: 127.0.0.1:19090）
  --port-mixed <port>       Mixed 代理端口（默认: 17890）
  --port-office <port>      Office 专用口（默认: 17820）
  --secret <str>            Controller API 密钥
  --rules <path>            外部规则 YAML 路径
  --sub-cred <cred-id>      经 device-ctx cred-get 合并私有订阅节点
  --sub-file <path>         从本地 YAML 文件合并订阅节点
  --out <path>              指定输出配置文件路径`);
}

function splitCtlArgs(argv) {
  let foreground = false;
  let binPath = null;
  const passThrough = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--foreground') {
      foreground = true;
    } else if (arg === '--bin' && i + 1 < argv.length) {
      binPath = argv[++i];
    } else {
      passThrough.push(arg);
    }
  }
  return { foreground, binPath, passThrough };
}

function buildSafeEnv(genOpts, configPath = null) {
  const safeList = [
    genOpts.uiDir,
    genOpts.cnIpFile ? path.dirname(genOpts.cnIpFile) : null,
    configPath ? path.dirname(path.resolve(configPath)) : null,
    process.env.SAFE_PATHS
  ].filter(Boolean);
  return {
    ...process.env,
    SAFE_PATHS: [...new Set(safeList)].join(path.delimiter)
  };
}

function verifyConfigWithKernel(binPath, workDir, configPath, env) {
  fs.mkdirSync(workDir, { recursive: true });
  const res = spawnSync(binPath, ['-t', '-d', workDir, '-f', configPath], {
    encoding: 'utf8',
    env,
    windowsHide: true,
    timeout: 20000
  });
  const combined = `${res.stdout || ''}\n${res.stderr || ''}`.trim();
  if (res.status !== 0 || !combined.includes('test is successful')) {
    throw new Error(`hynet-manager -t 校验失败 (exit=${res.status}): ${combined}`);
  }
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function readPidState(rt) {
  if (!fs.existsSync(rt.pidFile)) return null;
  const raw = fs.readFileSync(rt.pidFile, 'utf8').trim();
  const pid = Number(raw);
  if (!Number.isInteger(pid) || pid <= 0) return null;
  return { pid, alive: isPidAlive(pid) };
}

function readMeta(rt) {
  if (!fs.existsSync(rt.metaFile)) return {};
  try {
    return JSON.parse(fs.readFileSync(rt.metaFile, 'utf8'));
  } catch {
    return {};
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function probeApi(ctlAddr, secret, pathname) {
  const headers = secret ? { Authorization: `Bearer ${secret}` } : {};
  const res = await fetch(`http://${ctlAddr}${pathname}`, {
    headers,
    signal: AbortSignal.timeout(2000)
  });
  return res;
}

async function waitForReady(ctlAddr, secret, pid, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = '';
  while (Date.now() < deadline) {
    if (!isPidAlive(pid)) {
      throw new Error(`hynet-manager 进程 (pid=${pid}) 已提前退出，请检查日志`);
    }
    try {
      const verRes = await probeApi(ctlAddr, secret, '/version');
      const uiRes = await probeApi(ctlAddr, secret, '/ui/');
      if (verRes.ok && uiRes.ok) {
        return await verRes.json();
      }
      lastErr = `HTTP version=${verRes.status}, ui=${uiRes.status}`;
    } catch (err) {
      lastErr = err?.message || String(err);
    }
    await sleep(250);
  }
  throw new Error(`等待 Controller/WebUI 就绪超时 (${timeoutMs}ms): ${lastErr}`);
}

async function cmdGenConfig(passThrough, explicitBin) {
  const rt = getRuntimePaths();
  const genOpts = parseGenArgs(passThrough);
  const targetOut = genOpts.out || rt.configFile;
  genOpts.out = targetOut;

  const binPath = resolveBinaryPath(explicitBin);
  const { summary } = await generateConfig(genOpts);
  verifyConfigWithKernel(binPath, rt.workDir, targetOut, buildSafeEnv(genOpts, targetOut));

  return { ...summary, configTest: 'passed', binPath };
}

async function cmdStart(foreground, explicitBin, passThrough) {
  const rt = getRuntimePaths();
  const existing = readPidState(rt);
  if (existing?.alive) {
    throw new Error(`hynet-manager 已在运行中 (pid=${existing.pid})，请先 stop 或使用 restart/reload`);
  }
  if (existing && !existing.alive && fs.existsSync(rt.pidFile)) {
    fs.rmSync(rt.pidFile, { force: true });
  }

  const genOpts = parseGenArgs(passThrough);
  const targetConfig = genOpts.out || rt.configFile;
  const tmpCheckFile = path.join(rt.tmpDir, `runtime-config.check-${process.pid}.yaml`);
  const binPath = resolveBinaryPath(explicitBin);
  const safeEnv = buildSafeEnv(genOpts, targetConfig);

  fs.mkdirSync(rt.tmpDir, { recursive: true });
  fs.mkdirSync(rt.logDir, { recursive: true });
  fs.mkdirSync(rt.workDir, { recursive: true });

  const { summary } = await generateConfig({ ...genOpts, out: tmpCheckFile });
  try {
    verifyConfigWithKernel(binPath, rt.workDir, tmpCheckFile, safeEnv);
    fs.mkdirSync(path.dirname(targetConfig), { recursive: true });
    fs.renameSync(tmpCheckFile, targetConfig);
  } finally {
    if (fs.existsSync(tmpCheckFile)) fs.rmSync(tmpCheckFile, { force: true });
  }

  const meta = {
    binPath,
    configPath: targetConfig,
    controller: genOpts.portCtl,
    mixedPort: genOpts.portMixed,
    officePort: genOpts.portOffice,
    uiDir: genOpts.uiDir,
    secretSet: Boolean(genOpts.secret),
    platform: genOpts.platform
  };

  if (foreground) {
    const child = spawn(binPath, ['-d', rt.workDir, '-f', targetConfig], {
      stdio: 'inherit',
      windowsHide: true,
      env: safeEnv
    });
    fs.writeFileSync(rt.pidFile, `${child.pid}\n`, 'utf8');
    fs.writeFileSync(rt.metaFile, JSON.stringify(meta, null, 2), 'utf8');

    const forwardSignal = (sig) => {
      if (child.pid && isPidAlive(child.pid)) {
        if (process.platform === 'win32') {
          spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true });
        } else {
          child.kill(sig);
        }
      }
    };
    process.on('SIGINT', () => forwardSignal('SIGINT'));
    process.on('SIGTERM', () => forwardSignal('SIGTERM'));

    const exitCode = await new Promise((resolve) => {
      child.on('exit', (code) => resolve(code ?? 0));
    });
    fs.rmSync(rt.pidFile, { force: true });
    process.exit(exitCode);
  }

  const logFd = fs.openSync(rt.logFile, 'a');
  const child = spawn(binPath, ['-d', rt.workDir, '-f', targetConfig], {
    detached: true,
    stdio: ['ignore', logFd, logFd],
    windowsHide: true,
    env: safeEnv
  });
  fs.closeSync(logFd);
  child.unref();

  fs.writeFileSync(rt.pidFile, `${child.pid}\n`, 'utf8');
  fs.writeFileSync(rt.metaFile, JSON.stringify(meta, null, 2), 'utf8');

  const versionInfo = await waitForReady(genOpts.portCtl, genOpts.secret, child.pid);

  return {
    ok: true,
    action: 'start',
    pid: child.pid,
    version: versionInfo,
    webuiUrl: `http://${genOpts.portCtl}/ui/`,
    controller: genOpts.portCtl,
    mixedPort: genOpts.portMixed,
    officePort: genOpts.portOffice,
    configPath: targetConfig,
    logPath: rt.logFile,
    summary
  };
}

async function cmdStop() {
  const rt = getRuntimePaths();
  const state = readPidState(rt);
  if (!state) {
    return { ok: true, action: 'stop', stopped: false, reason: 'pid 文件不存在' };
  }
  if (!state.alive) {
    fs.rmSync(rt.pidFile, { force: true });
    return { ok: true, action: 'stop', stopped: false, pid: state.pid, reason: '进程已不在运行，已清理陈旧 pid 文件' };
  }

  if (process.platform === 'win32') {
    spawnSync('taskkill', ['/PID', String(state.pid), '/T', '/F'], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 5000
    });
    await sleep(200);
  } else {
    process.kill(state.pid, 'SIGTERM');
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline && isPidAlive(state.pid)) {
      await sleep(150);
    }
    if (isPidAlive(state.pid)) {
      process.kill(state.pid, 'SIGKILL');
      await sleep(200);
    }
  }
  fs.rmSync(rt.pidFile, { force: true });

  return { ok: true, action: 'stop', stopped: true, pid: state.pid };
}

async function cmdStatus(passThrough) {
  const rt = getRuntimePaths();
  const opts = parseGenArgs(passThrough);
  const meta = readMeta(rt);
  const ctlAddr = passThrough.includes('--port-ctl') ? opts.portCtl : (meta.controller || opts.portCtl);
  const state = readPidState(rt);

  let apiOk = false;
  let uiOk = false;
  let version = null;

  if (state?.alive) {
    try {
      const verRes = await probeApi(ctlAddr, opts.secret, '/version');
      if (verRes.ok) {
        apiOk = true;
        version = await verRes.json();
      }
      const uiRes = await probeApi(ctlAddr, opts.secret, '/ui/');
      uiOk = uiRes.ok;
    } catch {
      apiOk = false;
    }
  }

  return {
    ok: true,
    action: 'status',
    running: Boolean(state?.alive),
    pid: state?.pid || null,
    apiReachable: apiOk,
    webuiReachable: uiOk,
    version,
    webuiUrl: `http://${ctlAddr}/ui/`,
    controller: ctlAddr,
    mixedPort: meta.mixedPort || opts.portMixed,
    officePort: meta.officePort || opts.portOffice,
    configPath: meta.configPath || rt.configFile,
    logPath: rt.logFile
  };
}

async function cmdReload(explicitBin, passThrough) {
  const rt = getRuntimePaths();
  const state = readPidState(rt);
  if (!state?.alive) {
    throw new Error('hynet-manager 当前未运行，无法执行热重载');
  }

  const meta = readMeta(rt);
  const genOpts = parseGenArgs(passThrough);
  const ctlAddr = passThrough.includes('--port-ctl') ? genOpts.portCtl : (meta.controller || genOpts.portCtl);
  const targetConfig = genOpts.out || meta.configPath || rt.configFile;
  const tmpReloadFile = path.join(rt.tmpDir, `runtime-config.reload-${process.pid}.yaml`);
  const binPath = resolveBinaryPath(explicitBin || meta.binPath);
  const safeEnv = buildSafeEnv(genOpts, targetConfig);

  // 先生成临时配置并离线校验，失败绝不覆盖运行配置
  const { summary } = await generateConfig({ ...genOpts, portCtl: ctlAddr, out: tmpReloadFile });
  try {
    verifyConfigWithKernel(binPath, rt.workDir, tmpReloadFile, safeEnv);
    fs.mkdirSync(path.dirname(targetConfig), { recursive: true });
    fs.renameSync(tmpReloadFile, targetConfig);
  } finally {
    if (fs.existsSync(tmpReloadFile)) fs.rmSync(tmpReloadFile, { force: true });
  }

  const headers = { 'Content-Type': 'application/json' };
  if (genOpts.secret) headers.Authorization = `Bearer ${genOpts.secret}`;

  const res = await fetch(`http://${ctlAddr}/configs?force=true`, {
    method: 'PUT',
    headers,
    body: JSON.stringify({ path: targetConfig }),
    signal: AbortSignal.timeout(8000)
  });

  if (!res.ok) {
    const errBody = await res.text().catch(() => '');
    throw new Error(`Controller 热重载失败: HTTP ${res.status} ${errBody}`);
  }

  const afterState = readPidState(rt);
  return {
    ok: true,
    action: 'reload',
    reloaded: true,
    pid: afterState?.pid || state.pid,
    pidUnchanged: afterState?.pid === state.pid,
    configPath: targetConfig,
    summary
  };
}

async function main() {
  const [subcmd, ...rest] = process.argv.slice(2);
  if (!subcmd || subcmd === '--help' || subcmd === '-h') {
    printHelp();
    return;
  }

  const { foreground, binPath, passThrough } = splitCtlArgs(rest);

  let out;
  if (subcmd === 'gen-config') {
    out = await cmdGenConfig(passThrough, binPath);
  } else if (subcmd === 'start') {
    out = await cmdStart(foreground, binPath, passThrough);
  } else if (subcmd === 'stop') {
    out = await cmdStop();
  } else if (subcmd === 'restart') {
    await cmdStop();
    out = await cmdStart(foreground, binPath, passThrough);
  } else if (subcmd === 'status') {
    out = await cmdStatus(passThrough);
  } else if (subcmd === 'reload') {
    out = await cmdReload(binPath, passThrough);
  } else {
    throw new Error(`未知子命令: ${subcmd}（可用: start, stop, restart, status, reload, gen-config）`);
  }

  console.log(JSON.stringify(out, null, 2));
}

main().catch((err) => {
  console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }, null, 2));
  process.exit(1);
});
