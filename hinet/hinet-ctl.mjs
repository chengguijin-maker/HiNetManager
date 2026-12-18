#!/usr/bin/env node
/**
 * HiNetManager 服务控制器薄入口 (GPL-3.0)
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateConfig, parseGenArgs } from './core/config.mjs';
import {
  atomicWriteFileSync, buildSafePaths, cleanupOrphanWinHiNetProcesses, cmdDesktop, cmdDevSandbox,
  cmdDoctor, cmdHubRestart, cmdRollback, cmdSpawnDetached, cmdStart, cmdStatus, cmdStop,
  cmdUpdateRules, countExtraNonSandboxHinetProcs, createSnapshot, decideKernelStartAction,
  DEFAULT_HUB_PORT, filterOrphanPids, getDesktopSpawnOptions, getRuntimePaths, listSnapshots,
  listWinHiNetProcesses, probeKernelControlWithRetry, resolveBinaryPath, restoreSnapshotFiles,
  runDryRun, safeApplyAndReload, saveLastKnownGood, verifyKernelPostApply, withConfigLock,
} from './core/lifecycle.mjs';

export {
  atomicWriteFileSync, buildSafePaths, cleanupOrphanWinHiNetProcesses, cmdDesktop, cmdDevSandbox,
  cmdDoctor, cmdHubRestart, cmdRollback, cmdSpawnDetached, cmdStart, cmdStatus, cmdStop,
  cmdUpdateRules, countExtraNonSandboxHinetProcs, createSnapshot, decideKernelStartAction,
  DEFAULT_HUB_PORT, filterOrphanPids, getDesktopSpawnOptions, getRuntimePaths, listSnapshots,
  listWinHiNetProcesses, probeKernelControlWithRetry, resolveBinaryPath, restoreSnapshotFiles,
  runDryRun, safeApplyAndReload, saveLastKnownGood, verifyKernelPostApply, withConfigLock,
};

async function main() {
  const args = process.argv.slice(2);
  const sub = args[0];
  if (!sub || sub === '--help' || sub === '-h') {
    console.log('用法: node hinet/hinet-ctl.mjs <start|stop|restart|hub-restart|status|reload|dry-run|doctor|update-rules|snapshots|rollback|dev-sandbox|desktop|gen-config> [选项]');
    return;
  }
  let foreground = false, noHub = false, force = false, offline = false;
  let explicitBin = null, snapshotId = null, hubPort = null, dataDir = null;
  const pass = [];
  for (let i = 1; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--foreground') foreground = true;
    else if (a === '--no-hub') noHub = true;
    else if (a === '--force') force = true;
    else if (a === '--offline') offline = true;
    else if (a === '--bin' && i + 1 < args.length) explicitBin = args[++i];
    else if (a === '--id' && i + 1 < args.length) snapshotId = args[++i];
    else if (a === '--hub-port' && i + 1 < args.length) hubPort = Number(args[++i]) || null;
    else if (a === '--data-dir' && i + 1 < args.length) {
      dataDir = path.resolve(args[++i]);
      pass.push('--data-dir', dataDir);
    } else pass.push(a);
  }

  let out;
  const rt = getRuntimePaths(null, { dataDir });
  const effectiveHubPort = hubPort || DEFAULT_HUB_PORT;
  if (sub === 'start') out = await cmdStart(foreground, noHub, explicitBin, pass, rt, effectiveHubPort, { force });
  else if (sub === 'stop') out = await cmdStop(rt, pass, effectiveHubPort);
  else if (sub === 'restart') { await cmdStop(rt, pass, effectiveHubPort); out = await cmdStart(foreground, noHub, explicitBin, pass, rt, effectiveHubPort, { force }); }
  else if (sub === 'hub-restart') out = await cmdHubRestart(pass, null, hubPort);
  else if (sub === 'status') out = await cmdStatus(pass, null, rt, effectiveHubPort);
  else if (sub === 'reload') out = await safeApplyAndReload(parseGenArgs(pass), explicitBin, 'cli-reload', { rt });
  else if (sub === 'dry-run') out = await runDryRun(parseGenArgs(pass), resolveBinaryPath(explicitBin), rt);
  else if (sub === 'doctor') out = await cmdDoctor(explicitBin, pass, rt);
  else if (sub === 'update-rules') out = await cmdUpdateRules(explicitBin, pass, rt);
  else if (sub === 'snapshots') out = { ok: true, snapshots: listSnapshots(rt) };
  else if (sub === 'rollback') {
    out = await cmdRollback({
      rt,
      snapshotId,
      offline,
      explicitBin,
      passThrough: pass,
      hubPort: effectiveHubPort,
      noHub: offline ? true : noHub,
    });
  } else if (sub === 'dev-sandbox') {
    const act = pass[0] && !pass[0].startsWith('-') ? pass.shift() : 'status';
    out = await cmdDevSandbox(act, explicitBin, pass);
  } else if (sub === 'desktop') out = await cmdDesktop(pass);
  else if (sub === '__spawn-detached') out = cmdSpawnDetached(pass[0]);
  else if (sub === 'gen-config') {
    const genOpts = parseGenArgs(pass);
    const { summary } = await generateConfig({ ...genOpts, out: genOpts.out || rt.configFile });
    out = { ok: true, ...summary };
  } else throw new Error(`未知子命令: ${sub}`);

  if (out) console.log(JSON.stringify(out, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(JSON.stringify({
      ok: false,
      error: err?.message || String(err),
      ...(err?.code ? { code: err.code } : {}),
      ...(err?.autoRolledBack !== undefined ? { autoRolledBack: Boolean(err.autoRolledBack) } : {}),
      ...(err?.rollbackSource ? { rollbackSource: err.rollbackSource } : {}),
      ...(err?.rollbackError ? { rollbackError: err.rollbackError } : {}),
    }, null, 2));
    process.exit(1);
  });
}
