#!/usr/bin/env node
/**
 * HiNetManager 服务控制器薄入口 (GPL-3.0)
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import { generateConfig, loadNetworkFacts, loadRulesFile, parseGenArgs, resolveRulesFile, simulateTraffic } from './core/config.mjs';
import { runTargetProbe } from './core/monitor-probe.mjs';
import { createMonitorStore } from './core/monitor-store.mjs';
import {
  atomicWriteFileSync, buildSafePaths, cleanupOrphanWinHiNetProcesses, cmdDesktop, cmdDevSandbox,
  cmdDoctor, cmdEngineHandover, cmdHubRestart, cmdRollback, cmdSpawnDetached, cmdStart, cmdStatus,
  cmdStop, cmdSwitchEngine, cmdUpdateRules, countExtraNonSandboxHinetProcs, createSnapshot,
  decideKernelStartAction, DEFAULT_HUB_PORT, filterOrphanPids, getDesktopSpawnOptions,
  getRuntimePaths, listSnapshots, listWinHiNetProcesses, probeKernelControlWithRetry,
  resolveBinaryPath, restoreSnapshotFiles, runDryRun, safeApplyAndReload, saveLastKnownGood,
  verifyKernelPostApply, withConfigLock,
} from './core/lifecycle.mjs';

export {
  atomicWriteFileSync, buildSafePaths, cleanupOrphanWinHiNetProcesses, cmdDesktop, cmdDevSandbox,
  cmdDoctor, cmdEngineHandover, cmdHubRestart, cmdRollback, cmdSpawnDetached, cmdStart, cmdStatus,
  cmdStop, cmdSwitchEngine, cmdUpdateRules, countExtraNonSandboxHinetProcs, createSnapshot,
  decideKernelStartAction, DEFAULT_HUB_PORT, filterOrphanPids, getDesktopSpawnOptions,
  getRuntimePaths, listSnapshots, listWinHiNetProcesses, probeKernelControlWithRetry,
  resolveBinaryPath, restoreSnapshotFiles, runDryRun, safeApplyAndReload, saveLastKnownGood,
  verifyKernelPostApply, withConfigLock,
};

async function main() {
  const args = process.argv.slice(2);
  const sub = args[0];
  if (!sub || sub === '--help' || sub === '-h') {
    console.log('用法: node hinet/hinet-ctl.mjs <start|stop|restart|hub-restart|status|reload|dry-run|doctor|update-rules|snapshots|rollback|dev-sandbox|desktop|gen-config|set-mode|set-profile|simulate|monitor> [选项]');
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
  else if (sub === '__engine-handover') {
    out = await cmdEngineHandover(pass[0]);
    console.log(JSON.stringify(out, null, 2));
    process.exit(out?.ok ? 0 : 1);
  }
  else if (sub === 'switch-engine') {
    let targetEng = '';
    let dryOnly = false;
    const genPass = [];
    for (let i = 0; i < pass.length; i += 1) {
      const a = pass[i];
      if (a === '--dry-run' || a === '--dry-run-only') dryOnly = true;
      else if (a === '--engine' && i + 1 < pass.length) targetEng = String(pass[++i]).trim();
      else if (!a.startsWith('-') && !targetEng) targetEng = String(a).trim();
      else genPass.push(a);
    }
    const genOpts = parseGenArgs(genPass);
    out = await cmdSwitchEngine({ rt, genOpts, targetEngine: targetEng, dryRunOnly: dryOnly });
  } else if (sub === 'gen-config') {
    const genOpts = parseGenArgs(pass);
    const { summary } = await generateConfig({ ...genOpts, out: genOpts.out || rt.configFile });
    out = { ok: true, ...summary };
  } else if (sub === 'set-mode' || sub === 'set-profile') {
    const isMode = sub === 'set-mode';
    const validValues = isMode ? ['tun', 'system_proxy', 'port_only'] : ['company_direct', 'cn_anti_gfw'];
    const fieldName = isMode ? 'takeover_mode' : 'profile_mode';
    let targetVal = '';
    const genPass = [];
    for (let i = 0; i < pass.length; i += 1) {
      const a = pass[i];
      if ((a === '--mode' || a === '--profile') && i + 1 < pass.length) targetVal = String(pass[++i]).trim();
      else if (!a.startsWith('-') && !targetVal) targetVal = String(a).trim();
      else genPass.push(a);
    }
    if (!validValues.includes(targetVal)) {
      throw new Error(`无效 ${fieldName}: ${targetVal || '(空)'}（仅支持 ${validValues.join(' | ')}）`);
    }
    const genOpts = parseGenArgs(genPass);
    const rulesFile = genOpts.rulesFile || rt.rulesFile;
    out = await withConfigLock(rt, async () => {
      const readablePath = resolveRulesFile(rulesFile);
      const prevText = readablePath && fs.existsSync(readablePath) ? fs.readFileSync(readablePath, 'utf8') : '';
      const parsed = YAML.parse(prevText || '{}') || {};
      parsed[fieldName] = targetVal;
      atomicWriteFileSync(rulesFile, YAML.stringify(parsed, { lineWidth: 0 }));
      try {
        const st = await cmdStatus(genPass, null, rt, effectiveHubPort);
        if (st.apiReachable) {
          const rel = await safeApplyAndReload({ ...genOpts, rulesFile }, explicitBin, `cli-${sub}`, { rt, previousRulesContent: prevText });
          return { ok: true, action: sub, [fieldName]: targetVal, ...rel };
        }
        const { summary } = await generateConfig({ ...genOpts, rulesFile, out: genOpts.out || rt.configFile });
        return { ok: true, action: sub, [fieldName]: targetVal, reloaded: false, summary };
      } catch (err) {
        if (err?.autoRolledBack === undefined && prevText) atomicWriteFileSync(rulesFile, prevText);
        throw err;
      }
    }, { reason: `cli:${sub}` });
  } else if (sub === 'simulate') {
    let target = '';
    let procName = '';
    let inPort = null;
    let protocol = 'tcp';
    let dstPort = 443;
    const genPass = [];
    for (let i = 0; i < pass.length; i += 1) {
      const a = pass[i];
      if ((a === '--domain' || a === '--target' || a === '--ip') && i + 1 < pass.length) target = String(pass[++i]).trim();
      else if (a === '--process' && i + 1 < pass.length) procName = String(pass[++i]).trim();
      else if ((a === '--in-port' || a === '--port') && i + 1 < pass.length) inPort = Number(pass[++i]) || null;
      else if (a === '--protocol' && i + 1 < pass.length) protocol = String(pass[++i]).trim();
      else if (a === '--dst-port' && i + 1 < pass.length) dstPort = Number(pass[++i]) || 443;
      else if (!a.startsWith('-') && !target) target = String(a).trim();
      else genPass.push(a);
    }
    if (!target) throw new Error('simulate 需要指定 --domain / --target / --ip');
    const genOpts = parseGenArgs(genPass);
    const rulesCfg = loadRulesFile(genOpts.rulesFile || rt.rulesFile);
    const facts = loadNetworkFacts({ ...genOpts, platform: 'windows', skipAdapterProbe: true });
    const result = simulateTraffic(rulesCfg, facts, { target, process: procName, inPort, protocol, dstPort });
    out = { ok: true, action: 'simulate', result };
  } else if (sub === 'monitor') {
    const act = pass[0] && !pass[0].startsWith('-') ? pass.shift() : 'status';
    let targetId = '';
    let mode = '';
    let layers = null;
    let funnel = true;
    let hours = 24;
    let limit = 50;
    let layer = '';
    const genPass = [];
    for (let i = 0; i < pass.length; i += 1) {
      const a = pass[i];
      if (a === '--target' && i + 1 < pass.length) targetId = String(pass[++i]).trim();
      else if (a === '--mode' && i + 1 < pass.length) mode = String(pass[++i]).trim().toLowerCase();
      else if (a === '--layers' && i + 1 < pass.length) layers = String(pass[++i]).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      else if (a === '--layer' && i + 1 < pass.length) layer = String(pass[++i]).trim().toLowerCase();
      else if (a === '--no-funnel') funnel = false;
      else if (a === '--hours' && i + 1 < pass.length) hours = Number(pass[++i]) || 24;
      else if (a === '--limit' && i + 1 < pass.length) limit = Number(pass[++i]) || 50;
      else genPass.push(a);
    }
    if (snapshotId && !targetId) targetId = snapshotId;
    const genOpts = parseGenArgs(genPass);
    const rulesCfg = loadRulesFile(genOpts.rulesFile || rt.rulesFile);
    const lm = rulesCfg.link_monitors;
    const store = createMonitorStore(rt.dataDir, { retentionDays: lm.history_retention_days });
    try {
      if (act === 'status') {
        const latestMap = store.getLatestMap();
        out = {
          ok: true,
          action: 'monitor:status',
          enabled: lm.enabled,
          storage: store.getStorageHealth(),
          targets: lm.targets.map((t) => ({ id: t.id, name: t.name, enabled: t.enabled, group: t.group, route_mode: t.route_mode, base_url: t.base_url, protocol: t.protocol, latest: latestMap[t.id] || null })),
          alerts: store.getAlerts(10),
        };
      } else if (act === 'history') {
        if (!targetId) throw new Error('monitor history 需要指定 --id <targetId>');
        out = { ok: true, action: 'monitor:history', ...store.getHistory(targetId, hours) };
      } else if (act === 'records') {
        out = { ok: true, action: 'monitor:records', ...store.getRecords({ targetId, hours, layer, limit }) };
      } else if (act === 'alerts') {
        out = { ok: true, action: 'monitor:alerts', alerts: store.getAlerts(limit, targetId) };
      } else if (act === 'run') {
        const list = targetId ? lm.targets.filter((t) => t.id === targetId) : lm.targets.filter((t) => t.enabled);
        if (targetId && list.length === 0) throw new Error(`未找到监测目标: ${targetId}`);
        const secretCache = new Map();
        const results = [];
        for (const t of list) {
          const res = await runTargetProbe(t, {
            mode: mode || null,
            layers: layers || (mode ? null : ['l1', 'l2', 'l3']),
            funnel,
            baseline: store.computeBaseline(t.id),
            mixedPort: genOpts.portMixed,
            secretCache,
            triggerSource: 'manual',
          });
          store.appendSample(res);
          store.evaluateAlerts(t, res, lm.alerting);
          results.push(res);
        }
        out = { ok: true, action: 'monitor:run', mode: mode || 'custom', layers, funnel, results };
      } else throw new Error(`未知 monitor 子动作: ${act}（支持 status | run | history | records | alerts）`);
    } finally {
      store.close();
    }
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
