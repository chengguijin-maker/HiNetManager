#!/usr/bin/env node
/**
 * HiNetManager 服务控制器薄入口 (GPL-3.0)
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateConfig, parseGenArgs } from './core/config.mjs';
import {
  buildSafePaths, cleanupOrphanWinHiNetProcesses, cmdDesktop, cmdDevSandbox, cmdDoctor, cmdSpawnDetached, cmdStatus,
  cmdStop, cmdStart, cmdUpdateRules, countExtraNonSandboxHinetProcs, createSnapshot,
  decideKernelStartAction, filterOrphanPids, getDesktopSpawnOptions, getRuntimePaths,
  listSnapshots, listWinHiNetProcesses, resolveBinaryPath, restoreSnapshotFiles,
  runDryRun, safeApplyAndReload,
} from './core/lifecycle.mjs';

export {
  buildSafePaths, cleanupOrphanWinHiNetProcesses, cmdDesktop, cmdDevSandbox, cmdDoctor, cmdSpawnDetached, cmdStatus,
  cmdUpdateRules, countExtraNonSandboxHinetProcs, createSnapshot, decideKernelStartAction,
  filterOrphanPids, getDesktopSpawnOptions, getRuntimePaths, listSnapshots,
  listWinHiNetProcesses, resolveBinaryPath, restoreSnapshotFiles, runDryRun, safeApplyAndReload,
};

async function main() {
  const args = process.argv.slice(2);
  const sub = args[0];
  if (!sub || sub === '--help' || sub === '-h') {
    console.log('用法: node hinet/hinet-ctl.mjs <start|stop|restart|status|reload|dry-run|doctor|update-rules|snapshots|rollback|dev-sandbox|desktop|gen-config> [选项]');
    return;
  }
  let foreground = false, noHub = false, explicitBin = null, snapshotId = null;
  const pass = [];
  for (let i = 1; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--foreground') foreground = true;
    else if (a === '--no-hub') noHub = true;
    else if (a === '--bin' && i + 1 < args.length) explicitBin = args[++i];
    else if (a === '--id' && i + 1 < args.length) snapshotId = args[++i];
    else pass.push(a);
  }

  let out;
  const rt = getRuntimePaths();
  if (sub === 'start') out = await cmdStart(foreground, noHub, explicitBin, pass);
  else if (sub === 'stop') out = await cmdStop(rt, pass);
  else if (sub === 'restart') { await cmdStop(rt, pass); out = await cmdStart(foreground, noHub, explicitBin, pass); }
  else if (sub === 'status') out = await cmdStatus(pass);
  else if (sub === 'reload') out = await safeApplyAndReload(parseGenArgs(pass), explicitBin, 'cli-reload');
  else if (sub === 'dry-run') out = await runDryRun(parseGenArgs(pass), resolveBinaryPath(explicitBin), rt);
  else if (sub === 'doctor') out = await cmdDoctor(explicitBin, pass);
  else if (sub === 'update-rules') out = await cmdUpdateRules(explicitBin, pass);
  else if (sub === 'snapshots') out = { ok: true, snapshots: listSnapshots(rt) };
  else if (sub === 'rollback') {
    const genOpts = parseGenArgs(pass);
    const r = restoreSnapshotFiles(rt, snapshotId, genOpts.rulesFile || rt.rulesFile);
    const rel = await safeApplyAndReload(genOpts, explicitBin, 'rollback', { rt });
    out = { ok: true, ...r, ...rel };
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
    console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }, null, 2));
    process.exit(1);
  });
}
