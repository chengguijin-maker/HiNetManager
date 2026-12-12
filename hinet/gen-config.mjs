#!/usr/bin/env node
/**
 * HiNetManager 配置生成器薄入口 (GPL-3.0)
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  applyPortOffset,
  extractSimulateTarget,
  generateConfig,
  getDefaultPaths,
  loadNetworkFacts,
  loadRulesFile,
  parseGenArgs,
  simulateTraffic,
} from './core/config.mjs';

export {
  applyPortOffset,
  extractSimulateTarget,
  generateConfig,
  getDefaultPaths,
  loadNetworkFacts,
  loadRulesFile,
  parseGenArgs,
  simulateTraffic,
};

async function main() {
  const opts = parseGenArgs(process.argv.slice(2));
  if (opts.help) {
    console.log('用法: node hinet/gen-config.mjs [--platform wsl|windows] [--port-ctl host:port] [--port-mixed port] [--port-office port] [--rules path] [--no-sub] [--skip-adapter-probe] [--port-offset n] [--force-disable-tun] [--out path] [--json]');
    return;
  }
  const { yamlText, summary } = await generateConfig(opts);
  if (opts.out || opts.json) console.log(JSON.stringify(summary, null, 2));
  else process.stdout.write(yamlText);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }, null, 2));
    process.exit(1);
  });
}
