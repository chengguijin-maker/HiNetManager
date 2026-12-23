import { parentPort, workerData } from 'node:worker_threads';
import { getRuntimePaths, cmdDoctor } from './lifecycle.mjs';

(async () => {
  try {
    const rt = getRuntimePaths(workerData.sandbox ? workerData.sandboxDir : null, { dataDir: workerData.dataDir });
    const result = await cmdDoctor(null, [], rt, {
      portOffset: Number(workerData.portOffset) || 0,
      skipSysProxy: Boolean(workerData.skipSysProxy),
    });
    parentPort.postMessage({ ok: true, result });
  } catch (err) {
    parentPort.postMessage({ ok: false, error: err?.message || String(err) });
  }
})();
