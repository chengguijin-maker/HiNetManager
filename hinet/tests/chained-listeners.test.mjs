import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import YAML from 'yaml';
import { generateConfig, loadRulesFile, simulateTraffic } from '../core/config.mjs';
import { mergeEditableRules } from '../hub-server.mjs';

test('chained_listeners: generates isolated 127.0.0.1 SS-2022 chain, passes concord -t, and preserves global/office isolation', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hinet-chain-test-'));
  try {
    fs.mkdirSync(path.join(tmp, 'providers'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'rules'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'ui'), { recursive: true });
    fs.mkdirSync(path.join(tmp, '.secrets'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'ui', 'index.html'), '<html></html>');
    const dummyPsk = Buffer.alloc(16, 42).toString('base64');
    fs.writeFileSync(path.join(tmp, '.secrets', 'aethercloud.key'), `${dummyPsk}\n`, { mode: 0o600 });
    fs.writeFileSync(path.join(tmp, 'providers', 'sub-main.yaml'), YAML.stringify({
      proxies: [
        { name: 'dmit-REALITY', type: 'direct' },
        { name: 'bwh-REALITY', type: 'direct' },
        { name: 'green-REALITY', type: 'direct' },
        { name: 'light-REALITY', type: 'direct' },
      ],
    }));

    const rulesPath = path.join(tmp, 'hinet-rules.yaml');
    fs.writeFileSync(rulesPath, YAML.stringify({
      engine: 'concord',
      takeover_mode: 'tun',
      profile_mode: 'company_direct',
      allow_lan: true,
      subscriptions: [{ id: 'sub-main', name: 'sub', enabled: true }],
      office_domains: ['hisense.com'],
      feishu_domains: ['feishu.cn'],
      chained_listeners: [
        {
          id: 'aethercloud',
          enabled: true,
          name: 'aethercloud-10831',
          port: 10831,
          protocol: 'mixed',
          listen_host: '127.0.0.1',
          proxy_name: '🏠 住宅-美西-aethercloud',
          transit_select_group: '🪜 住宅中转-aethercloud',
          transit_fallback_group: '🛡️ 中转故障转移-aethercloud',
          transits: [
            { name: '🪜 中转-dmit', filter: '(?i)^dmit-' },
            { name: '🪜 中转-bwh', filter: '(?i)^bwh-' },
            { name: '🪜 中转-green', filter: '(?i)^green-' },
          ],
          landing: {
            type: 'ss',
            server: '23.246.166.206',
            port: 28443,
            cipher: '2022-blake3-aes-128-gcm',
            udp: true,
            password_file: './.secrets/aethercloud.key',
          },
          block_domains: ['windowsupdate.com', 'swcdn.apple.com'],
        },
      ],
    }));

    const outPath = path.join(tmp, 'runtime-config.yaml');
    const { cfg, summary } = await generateConfig({
      platform: 'windows',
      dataDir: tmp,
      workDir: tmp,
      portCtl: '127.0.0.1:19090',
      portMixed: 17890,
      portOffice: 17820,
      uiDir: path.join(tmp, 'ui'),
      rulesFile: rulesPath,
      rulesDir: path.join(tmp, 'rules'),
      providersDir: path.join(tmp, 'providers'),
      subCacheFile: path.join(tmp, 'sub-cache.yaml'),
      secret: '',
      skipAdapterProbe: true,
      officeIf: '办公',
      publicIf: 'NET',
      officeDns: ['172.16.41.200'],
      portOffset: 0,
      forceDisableTun: false,
      out: outPath,
    });

    assert.equal(summary.chainedListenerCount, 1);
    const lst = cfg.listeners.find((l) => l.name === 'aethercloud-10831');
    assert.ok(lst, 'aethercloud-10831 listener should exist');
    assert.equal(lst.listen, '127.0.0.1', 'must bind loopback only even when allow_lan=true');
    assert.equal(lst.port, 10831);

    const sub = cfg['sub-rules'][lst.rule];
    assert.ok(sub.includes('DOMAIN-SUFFIX,windowsupdate.com,REJECT'));
    assert.ok(sub.includes('DOMAIN-SUFFIX,swcdn.apple.com,REJECT'));
    assert.equal(sub[sub.length - 1], 'MATCH,🏠 住宅-美西-aethercloud');

    const landing = cfg.proxies.find((p) => p.name === '🏠 住宅-美西-aethercloud');
    assert.ok(landing);
    assert.equal(landing.type, 'ss');
    assert.equal(landing.cipher, '2022-blake3-aes-128-gcm');
    assert.equal(landing.password, dummyPsk);
    assert.equal(landing['dialer-proxy'], '🪜 住宅中转-aethercloud');
    assert.equal(landing['interface-name'], undefined);

    // Must NOT pollute global groups or global rules
    const overseas = cfg['proxy-groups'].find((g) => g.name === '🚀 海外代理');
    assert.ok(!overseas.proxies.includes('🏠 住宅-美西-aethercloud'));
    assert.ok(!cfg.rules.some((r) => r.includes('🏠 住宅-美西-aethercloud')));

    // Verify simulateTraffic on 10831 and office isolation
    const rulesCfg = loadRulesFile(rulesPath);
    const facts = { officeIf: '办公', publicIf: 'NET', officeDns: ['172.16.41.200'], degradedSingleNic: false };
    assert.equal(simulateTraffic(rulesCfg, facts, { target: 'api.ipify.org', inPort: 10831 }).outboundGroup, '🏠 住宅-美西-aethercloud');
    assert.equal(simulateTraffic(rulesCfg, facts, { target: 'fe.windowsupdate.com', inPort: 10831 }).outboundGroup, 'REJECT');
    assert.equal(simulateTraffic(rulesCfg, facts, { target: 'tvjira.hisense.com' }).outboundGroup, '🏢 办公内网');
    assert.equal(simulateTraffic(rulesCfg, facts, { target: 'open.feishu.cn' }).outboundGroup, '🏢 办公内网');

    // Verify mergeEditableRules preserves password when blanked
    const merged = mergeEditableRules({
      chained_listeners: [{ id: 'aethercloud', name: 'aethercloud-10831', port: 10831, proxy_name: '🏠 住宅-美西-aethercloud', landing: { type: 'ss', server: '23.246.166.206', port: 28443, cipher: '2022-blake3-aes-128-gcm', password: 'keep-me' } }],
    }, {
      chained_listeners: [{ id: 'aethercloud', name: 'aethercloud-10831', port: 10831, proxy_name: '🏠 住宅-美西-aethercloud', landing: { type: 'ss', server: '23.246.166.206', port: 28443, cipher: '2022-blake3-aes-128-gcm', password: '' } }],
    });
    assert.equal(merged.chained_listeners[0].landing.password, 'keep-me');

    // Validate with real Linux concord binary if present
    const concordBin = path.resolve(import.meta.dirname, '../../data/tmp/concord-wsl-test/concord');
    if (fs.existsSync(concordBin)) {
      const r = spawnSync(concordBin, ['-t', '-c', outPath], { cwd: tmp, encoding: 'utf8', timeout: 10000 });
      assert.equal(r.status, 0, `concord -t failed: ${r.stdout}\n${r.stderr}`);
      const parsed = JSON.parse(r.stdout.trim());
      const nonInfoWarnings = (parsed.warnings || []).filter((w) => w?.level !== 'info');
      assert.deepEqual(nonInfoWarnings, []);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
