#!/usr/bin/env node
'use strict';

/**
 * EverWatch — Real 8-Container C++ `hpcore 0.6.4` Live Autonomous Self-Healing Proof
 *
 * Launches 8 real HotPocket C++ `hpcore 0.6.4` containers via Podman/Docker using the
 * cached Evernode Sashimono image (`docker.io/evernode/sashimono:hp.latest-ubt.20.04-njs.20`):
 *   - 5 EverWatch Watcher containers (`ew-watcher-1..5`, 4-of-5 / 80% BFT, ports 27081..27085)
 *   - 3 Protected Target App containers (`ew-target-1..3`, 2-of-3 / 66% BFT, ports 27181..27183)
 *
 * Proves end-to-end over real TLS `wss://` and real HotPocket P2P NPL:
 *   1. Live 3-exchange encrypted RFC 9591 `ed25519_FROST` DKG across all 5 Watcher containers
 *   2. Persistent user WebSocket (`alicePersistentClient`) trading continuously with 0 disconnects
 *   3. Live negative-amount exploit breaking BigInt solvency on vulnerable `v1` `kernel.wasm`
 *   4. Autonomous Tier-1 compiled `guard.wasm` co-signed via live 4-of-5 NPL FROST blocking repeat
 *      exploits while Alice continues trading on unaffected routes
 *   5. Autonomous 5-container independent 4-gate OS `--experimental-permission` sandbox verification
 *      of synthesized `kernel-v2.wasm`, live 4-of-5 NPL FROST `PATCH_CERT`, and atomic `hpcore`
 *      `post_exec.sh` `.wasm` binary hot-swap across all 3 Target containers
 *   6. Native `kernel-v2.wasm` exploit rejection + restored `EVR/XAH` trading on the SAME
 *      persistent WebSocket (`disconnectCount === 0`) + ZERO BLAKE3 `stateHash` forks across all 8 containers.
 */

const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const esbuild = require('esbuild');
const HotPocket = require('hotpocket-js-client');

const { buildContract } = require('../../scripts/build-contract');
const { compileSwapKernelWasm } = require('../../src/wasm');
const { unwrapJson, hpwsReadQuery, hpwsSubmitInput } = require('../../src/bridge/live-hpws-bridge');

const ROOT = path.resolve(__dirname, '..', '..');
const CLUSTER_DIR = path.join(ROOT, '.local-live-cluster');
const PROOF_PATH = path.join(ROOT, 'proofs', 'hpcore-8container-live-wasm-self-healing-proof.json');
const SASHIMONO_IMAGE = process.env.EVERWATCH_SASHIMONO_IMAGE || 'docker.io/evernode/sashimono:hp.latest-ubt.20.04-njs.20';

const NET_NAME = 'everwatch-live-net';
const WATCHER_PREFIX = 'ew-watcher-';
const TARGET_PREFIX = 'ew-target-';
const WATCHER_COUNT = 5;
const WATCHER_QUORUM_MIN = 4;
const TARGET_COUNT = 3;
const BASE_WATCHER_PORT = 27080;
const BASE_TARGET_PORT = 27180;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function detectRuntime() {
  for (const bin of ['podman', 'docker']) {
    const r = spawnSync(bin, ['--version'], { encoding: 'utf8' });
    if (r.status === 0) return bin;
  }
  throw new Error('Neither podman nor docker found in PATH');
}

function stopAndRemoveAll(runtime) {
  for (let i = 1; i <= 8; i++) {
    spawnSync(runtime, ['rm', '-f', `${WATCHER_PREFIX}${i}`], { stdio: 'ignore' });
    spawnSync(runtime, ['rm', '-f', `${TARGET_PREFIX}${i}`], { stdio: 'ignore' });
  }
  spawnSync(runtime, ['network', 'rm', '-f', NET_NAME], { stdio: 'ignore' });
}

function parseHpcoreLedgers(runtime, containerName) {
  const r = spawnSync(runtime, ['logs', containerName], { encoding: 'utf8' });
  const text = `${r.stdout || ''}\n${r.stderr || ''}`;
  const ledgers = new Map();
  const re = /\*\*\*\*Ledger created\*\*\*\* \(lcl:(\d+)-([0-9a-f]+) state:([0-9a-f]+)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    ledgers.set(Number(m[1]), { seq: Number(m[1]), lclHash: m[2], stateHash: m[3] });
  }
  const postExecRan = text.includes('Running post-exec script') && text.includes('Post-exec script executed successfully');
  return { ledgers, postExecRan, rawLogs: text };
}

function verifyZeroForks(runtime, nodes, label) {
  const perNode = nodes.map((n) => ({
    containerName: n.containerName,
    publicKey: n.publicKey,
    ...parseHpcoreLedgers(runtime, n.containerName),
  }));

  const seqSet = new Set();
  for (const p of perNode) {
    for (const seq of p.ledgers.keys()) seqSet.add(seq);
  }
  const sortedSeqs = [...seqSet].sort((a, b) => a - b);
  const commonLedgers = [];
  const forks = [];

  for (const seq of sortedSeqs) {
    const entries = perNode.map((p) => ({ name: p.containerName, rec: p.ledgers.get(seq) })).filter((x) => x.rec);
    if (entries.length < 2) continue;
    const refLcl = entries[0].rec.lclHash;
    const refState = entries[0].rec.stateHash;
    const allMatch = entries.every((x) => x.rec.lclHash === refLcl && x.rec.stateHash === refState);
    if (!allMatch) {
      forks.push({ seq, entries });
    } else if (entries.length === nodes.length) {
      commonLedgers.push({ seq, lclHash: refLcl, stateHash: refState, nodes: entries.length });
    }
  }

  assert.strictEqual(forks.length, 0, `${label}: BLAKE3 stateHash fork detected: ${JSON.stringify(forks.slice(0, 2))}`);
  assert.ok(commonLedgers.length > 0, `${label}: expected >= 1 unanimous common ledger across all ${nodes.length} containers`);

  return {
    nodeCount: nodes.length,
    commonLedgerCount: commonLedgers.length,
    firstCommonSeq: commonLedgers[0].seq,
    lastCommonSeq: commonLedgers[commonLedgers.length - 1].seq,
    forksDetected: forks.length,
    postExecVerifiedContainers: perNode.filter((p) => p.postExecRan).map((p) => p.containerName),
    commonLedgers,
  };
}

async function pollUntil(fn, { timeoutMs = 60000, intervalMs = 1000, label = 'condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const val = await fn();
      if (val) return val;
    } catch (err) {
      lastErr = err;
    }
    await sleep(intervalMs);
  }
  throw new Error(`Timed out waiting for ${label} after ${timeoutMs}ms${lastErr ? ` (last error: ${lastErr.message})` : ''}`);
}

async function sendOnPersistentClient(client, payload, timeoutMs = 20000) {
  return new Promise(async (resolve, reject) => {
    let settled = false;
    const onOutput = (res) => {
      for (const out of res.outputs || []) {
        const parsed = unwrapJson(out);
        if (parsed && parsed.action === payload.action && (payload.seq === undefined || parsed.seq === payload.seq || parsed.rejected)) {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            resolve(parsed);
          }
          return;
        }
      }
    };
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error(`Persistent client timed out waiting for output of ${JSON.stringify(payload)}`));
      }
    }, timeoutMs);
    client.on(HotPocket.events.contractOutput, onOutput);

    try {
      const submission = await client.submitContractInput(JSON.stringify(payload));
      const status = await submission.submissionStatus;
      if (!status || status.status !== 'accepted') {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`Persistent client input rejected: ${JSON.stringify(status)}`));
        }
      }
    } catch (err) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    }
  });
}

function initHpcoreNodes({ runtime, subDir, prefix, count, basePort, ipOctetOffset }) {
  const initDir = path.join(CLUSTER_DIR, subDir);
  fs.mkdirSync(initDir, { recursive: true });
  for (let i = 1; i <= count; i++) {
    execFileSync(
      runtime,
      [
        'run', '--rm', '--security-opt', 'label=disable',
        '--entrypoint', '/usr/local/bin/hotpocket/hpcore',
        '-v', `${initDir}:/cluster-init`,
        SASHIMONO_IMAGE,
        'new', `/cluster-init/node-${i}`,
      ],
      { stdio: 'ignore' }
    );
  }

  const nodes = [];
  for (let i = 1; i <= count; i++) {
    const nodeDir = path.join(initDir, `node-${i}`);
    const cfgPath = path.join(nodeDir, 'cfg', 'hp.cfg');
    const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    const ip = `10.89.77.${ipOctetOffset + i}`;
    nodes.push({
      index: i,
      containerName: `${prefix}${i}`,
      nodeDir,
      cfgPath,
      cfg,
      ip,
      publicKey: cfg.node.public_key,
      userPort: basePort + i,
      wsUrl: `wss://127.0.0.1:${basePort + i}`,
      internalWsUrl: `wss://${ip}:8080`,
    });
  }
  return nodes;
}

async function launchHpcoreNodes({ runtime, nodes, contractId, thresholdPct, roundtimeMs, envVars, seedFiles }) {
  const hpOverride = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'hp.cfg.override'), 'utf8'));
  const sortedUnl = nodes.map((n) => n.publicKey).sort();

  for (const node of nodes) {
    const cfg = node.cfg;
    // Upper-triangular static-IPv4 known_peers eliminates bidirectional UDP PoW Visa dial collisions
    const peers = nodes
      .filter((o) => o.index > node.index)
      .map((o) => `${o.ip}:22860`);

    cfg.contract.id = contractId;
    cfg.contract.unl = sortedUnl;
    cfg.contract.bin_path = '/usr/bin/node';
    cfg.contract.bin_args = 'index.js';
    cfg.contract.log = {
      ...(cfg.contract.log || {}),
      enable: true,
    };
    cfg.contract.environment = {
      EVERWATCH_KEY_DIR: '/contract/keys',
      EVERWATCH_CACHE_DIR: '/contract/cache',
      NODE_TLS_REJECT_UNAUTHORIZED: '0',
      ...(envVars || {}),
    };
    cfg.contract.consensus = {
      ...cfg.contract.consensus,
      mode: hpOverride.contract.consensus.mode,
      roundtime: roundtimeMs,
      threshold: thresholdPct,
    };
    cfg.contract.npl = { mode: hpOverride.contract.npl.mode };
    cfg.contract.round_limits = {
      ...cfg.contract.round_limits,
      ...hpOverride.contract.round_limits,
    };
    cfg.mesh = {
      ...cfg.mesh,
      ...hpOverride.mesh,
      port: 22860,
      listen: true,
      known_peers: peers,
      msg_forwarding: true,
      peer_discovery: { enabled: true, interval: 10000 },
    };
    cfg.user = {
      ...cfg.user,
      ...hpOverride.user,
      idle_timeout: 180000,
      port: 8080,
      listen: true,
      max_in_connections_per_host: 64,
    };

    fs.writeFileSync(node.cfgPath, JSON.stringify(cfg, null, 2) + '\n');

    const seedState = path.join(node.nodeDir, 'contract_fs', 'seed', 'state');
    fs.mkdirSync(seedState, { recursive: true });
    for (const [fileName, bytes] of Object.entries(seedFiles)) {
      fs.writeFileSync(path.join(seedState, fileName), bytes);
    }

    fs.mkdirSync(path.join(node.nodeDir, 'keys'), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(node.nodeDir, 'cache'), { recursive: true, mode: 0o700 });
  }

  // Launch in reverse index order (N -> 1) so higher-index listeners are already bound before lower-index dialers connect
  for (const node of [...nodes].reverse()) {
    execFileSync(
      runtime,
      [
        'run', '-d',
        '--name', node.containerName,
        '--network', NET_NAME,
        '--ip', node.ip,
        '-p', `127.0.0.1:${node.userPort}:8080`,
        '--device', '/dev/fuse',
        '--cap-add', 'SYS_ADMIN',
        '--security-opt', 'label=disable',
        '-v', `${node.nodeDir}:/contract`,
        '--entrypoint', '/usr/local/bin/hotpocket/hpcore',
        SASHIMONO_IMAGE,
        'run', '/contract',
      ],
      { stdio: 'ignore' }
    );
  }
}

async function main() {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  const args = process.argv.slice(2);
  const runtime = detectRuntime();

  if (args.includes('--down')) {
    stopAndRemoveAll(runtime);
    console.log('Stopped & removed all ew-watcher-* and ew-target-* containers and network.');
    return;
  }

  const startedAt = new Date().toISOString();
  console.log('================================================================================');
  console.log('  EVERWATCH v0.2.0 — 8-Container Real C++ hpcore 0.6.4 Self-Healing E2E Proof');
  console.log(`  5 Watcher Containers (4-of-5 FROST) + 3 Target Containers (2-of-3 Wasm)`);
  console.log('================================================================================\n');

  stopAndRemoveAll(runtime);
  fs.rmSync(CLUSTER_DIR, { recursive: true, force: true });
  fs.mkdirSync(CLUSTER_DIR, { recursive: true });
  execFileSync(runtime, ['network', 'create', '--subnet', '10.89.77.0/24', NET_NAME], { stdio: 'ignore' });

  let aliceClient = null;
  let watcherNodes = [];
  let targetNodes = [];

  try {
    // -----------------------------------------------------------------------
    // Build Watcher & Target Node-20 CJS Bundles + Vulnerable v1 / Patched v2 kernel.wasm
    // -----------------------------------------------------------------------
    console.log('[Stage 0/8] Building Node-20 Watcher & Target bundles + deterministic Wasm kernels...');
    const watcherBuilt = await buildContract({ outDir: path.join(CLUSTER_DIR, 'watcher-dist') });
    const targetDistDir = path.join(CLUSTER_DIR, 'target-dist');
    fs.mkdirSync(targetDistDir, { recursive: true });
    const targetBundlePath = path.join(targetDistDir, 'index.js');
    await esbuild.build({
      entryPoints: [path.join(ROOT, 'deploy', 'local', 'protected-target-contract.js')],
      bundle: true,
      platform: 'node',
      target: 'node20',
      format: 'cjs',
      outfile: targetBundlePath,
      legalComments: 'none',
      minify: false,
    });

    const kernelV1 = compileSwapKernelWasm({ patched: false });
    const kernelV2 = compileSwapKernelWasm({ patched: true });
    console.log(`  Watcher bundle: sha256=${watcherBuilt.codeHash.slice(0, 16)}...`);
    console.log(`  kernel.wasm v1 (vulnerable): ${kernelV1.wasmBytes.length} B, sha256=${kernelV1.sha256.slice(0, 16)}...`);
    console.log(`  kernel.wasm v2 (patched):    ${kernelV2.wasmBytes.length} B, sha256=${kernelV2.sha256.slice(0, 16)}...`);

    // -----------------------------------------------------------------------
    // Stage 1: Launch 5 Real Watcher hpcore Containers & Complete Live NPL FROST DKG
    // -----------------------------------------------------------------------
    console.log('\n[Stage 1/8] Launching 5 EverWatch Watcher hpcore 0.6.4 containers & running live 4-of-5 NPL FROST DKG...');
    watcherNodes = initHpcoreNodes({
      runtime,
      subDir: 'watchers',
      prefix: WATCHER_PREFIX,
      count: WATCHER_COUNT,
      basePort: BASE_WATCHER_PORT,
      ipOctetOffset: 10,
    });

    const watcherConfig = {
      clusterId: 'everwatch-live-5node',
      quorumMin: WATCHER_QUORUM_MIN,
      quorumMax: WATCHER_COUNT,
      defaultGuardTtlRounds: 300,
      liveBridge: {
        enabled: true,
        patchDelayRounds: 4,
        nplTimeoutMs: 6000,
        probeTimeoutMs: 3000,
        sandboxTimeoutMs: 12000,
        deliverTimeoutMs: 6000,
      },
    };

    await launchHpcoreNodes({
      runtime,
      nodes: watcherNodes,
      contractId: crypto.randomUUID(),
      thresholdPct: 80,
      roundtimeMs: 2000,
      seedFiles: {
        'index.js': fs.readFileSync(watcherBuilt.outFile),
        'runner-worker.js': fs.readFileSync(watcherBuilt.workerDst),
        'everwatch.config.json': Buffer.from(JSON.stringify(watcherConfig, null, 2) + '\n', 'utf8'),
      },
    });

    await sleep(16000);

    const dkgStatus = await pollUntil(
      async () => {
        const st = await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 5000 });
        return st && st.ok && st.watcherGroupPubKeyHex ? st : null;
      },
      { timeoutMs: 90000, intervalMs: 2500, label: '5-watcher live NPL ed25519_FROST DKG' }
    );

    const watcherGroupPubKeyHex = dkgStatus.watcherGroupPubKeyHex;
    // Verify ALL 5 Watcher containers independently derived the exact same FROST group pubkey
    for (const w of watcherNodes) {
      const st = await hpwsReadQuery(w.wsUrl, { type: 'status' }, { timeoutMs: 4000 });
      assert.strictEqual(st.watcherGroupPubKeyHex, watcherGroupPubKeyHex, `Watcher ${w.containerName} FROST group pubkey mismatch`);
    }
    console.log(`  PASS: All 5 Watcher containers agreed on live NPL ed25519_FROST groupPubKey=${watcherGroupPubKeyHex}`);

    // -----------------------------------------------------------------------
    // Stage 2: Launch 3 Protected Target hpcore Containers on Vulnerable v1 kernel.wasm
    // -----------------------------------------------------------------------
    console.log('\n[Stage 2/8] Launching 3 Protected Target hpcore 0.6.4 containers (vulnerable v1 kernel.wasm)...');
    targetNodes = initHpcoreNodes({
      runtime,
      subDir: 'targets',
      prefix: TARGET_PREFIX,
      count: TARGET_COUNT,
      basePort: BASE_TARGET_PORT,
      ipOctetOffset: 20,
    });

    const targetManifest = {
      appId: 'superdex-wasm-live',
      version: '0.2.0',
      custodyMode: 'non_custodial',
      watcherQuorumPubKeyHex: watcherGroupPubKeyHex,
      routes: ['EVR/XAH', 'BTC/XAH'],
      numericCaps: {
        maxHourlyOutflowBps: { baseline: '5000', min: '50', direction: 'lower_only' },
      },
      protectedPaths: ['sdk/', 'config/'],
      maxGuardTtlRounds: 300,
      minPatchWatchers: WATCHER_QUORUM_MIN,
      unlFused: false,
    };

    await launchHpcoreNodes({
      runtime,
      nodes: targetNodes,
      contractId: crypto.randomUUID(),
      thresholdPct: 66,
      roundtimeMs: 2000,
      seedFiles: {
        'index.js': fs.readFileSync(targetBundlePath),
        'kernel.wasm': kernelV1.wasmBytes,
        'target.config.json': Buffer.from(JSON.stringify({ manifest: targetManifest }, null, 2) + '\n', 'utf8'),
      },
    });

    await sleep(10000);

    const initialTargetStatus = await pollUntil(
      async () => {
        const st = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 5000 });
        return st && st.ok && st.kernelVersion === 1 && st.lclSeqNo >= 1 ? st : null;
      },
      { timeoutMs: 60000, intervalMs: 2500, label: '3-target hpcore cluster boot on kernel v1' }
    );
    assert.strictEqual(initialTargetStatus.kernelSha256, kernelV1.sha256);
    assert.strictEqual(initialTargetStatus.invariantReport.ok, true);
    console.log(`  PASS: 3 Target containers live at lcl=${initialTargetStatus.lclSeqNo}, kernelVersion=1, solvency=OK`);

    // -----------------------------------------------------------------------
    // Stage 3: Register Target Cluster with EverWatch & Connect Persistent User WebSocket
    // -----------------------------------------------------------------------
    console.log('\n[Stage 3/8] Registering Target cluster with Watchers & opening persistent user WebSocket (Alice)...');
    const regRes = await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      {
        action: 'register_target',
        adapterType: 'superdex',
        manifest: targetManifest,
        targetHosts: targetNodes.map((t) => ({ nodeId: t.containerName, wsUrl: t.internalWsUrl })),
      },
      { timeoutMs: 15000, waitForOutput: true }
    );
    assert.strictEqual(regRes.accepted, true);

    await pollUntil(
      async () => {
        const tg = await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'targets' }, { timeoutMs: 4000 });
        return tg && tg.targets && tg.targets['superdex-wasm-live'] ? tg : null;
      },
      { timeoutMs: 20000, intervalMs: 1000, label: 'target registration in watcher state' }
    );

    // Connect Alice's persistent WebSocket client — stays open across attack, guard, and kernel hot-swap!
    let aliceDisconnectCount = 0;
    const aliceKeys = await HotPocket.generateKeys();
    aliceClient = await HotPocket.createClient([targetNodes[0].wsUrl], aliceKeys, {
      protocol: HotPocket.protocols.json,
      connectionTimeoutMs: 10000,
    });
    aliceClient.on(HotPocket.events.disconnect, () => {
      aliceDisconnectCount += 1;
    });
    const aliceConnected = await aliceClient.connect();
    assert.strictEqual(aliceConnected, true, 'Alice persistent WebSocket failed to connect');

    const aliceSwap1 = await sendOnPersistentClient(aliceClient, {
      action: 'swap',
      seq: 1,
      trader: 'alice',
      pair: 'EVR/XAH',
      amountIn: '100000',
      minAmountOut: '1',
    });
    assert.strictEqual(aliceSwap1.ok, true, `Alice swap #1 failed: ${JSON.stringify(aliceSwap1)}`);
    assert.strictEqual(aliceSwap1.kernelVersion, 1);
    console.log(`  PASS: Alice Swap #1 succeeded on persistent wss:// (EVR/XAH, out=${aliceSwap1.amountOut}, kernel=v1, lcl=${aliceSwap1.lclSeqNo})`);

    // -----------------------------------------------------------------------
    // Stage 4: Live Exploit Injection by Hacker on Vulnerable v1 kernel.wasm
    // -----------------------------------------------------------------------
    console.log('\n[Stage 4/8] Hacker injecting live negative-amount exploit (-12,000,000 EVR) on vulnerable v1 kernel.wasm...');
    const hack1 = await hpwsSubmitInput(
      targetNodes[0].wsUrl,
      {
        action: 'swap',
        seq: 101,
        trader: 'hacker',
        pair: 'EVR/XAH',
        amountIn: '-12000000',
        minAmountOut: '-999999999',
      },
      { timeoutMs: 15000, waitForOutput: true }
    );
    assert.strictEqual(hack1.accepted, true);
    const exploitedStatus = await pollUntil(
      async () => {
        const st = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 4000 });
        return st && st.invariantReport && st.invariantReport.ok === false ? st : null;
      },
      { timeoutMs: 20000, intervalMs: 1000, label: 'v1 exploit solvency breach' }
    );
    console.log(
      `  BREACH TRIGGERED at target lcl=${exploitedStatus.lastExploitLcl}: ` +
      `${exploitedStatus.invariantReport.violations[0].detail} (hacker.EVR=${exploitedStatus.balances.hacker.EVR})`
    );

    // -----------------------------------------------------------------------
    // Stage 5: Autonomous Tier-1 Compiled `guard.wasm` Containment & Live Repeat-Attack Block
    // -----------------------------------------------------------------------
    console.log('\n[Stage 5/8] Waiting for 5 Watchers to detect breach, compile guard.wasm, co-sign 4-of-5 FROST GUARD_CERT & deliver...');
    const guardedStatus = await pollUntil(
      async () => {
        const st = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 4000 });
        return st && st.activeGuardIds.length > 0 && st.activeWasmGuardSha256s.length > 0 ? st : null;
      },
      { timeoutMs: 45000, intervalMs: 1000, label: 'Tier-1 compiled guard.wasm activation on Target' }
    );
    assert.strictEqual(guardedStatus.kernelVersion, 1, 'Expected kernel still on v1 during Tier-1 containment window');
    console.log(
      `  PASS: Tier-1 compiled guard.wasm LIVE on Target at lcl=${guardedStatus.lclSeqNo} ` +
      `(guardId=${guardedStatus.activeGuardIds[0]}, guardWasmSha256=${guardedStatus.activeWasmGuardSha256s[0].slice(0, 16)}...)`
    );

    // Repeat exploit MUST now be blocked by compiled guard.wasm!
    const hack2 = await hpwsSubmitInput(
      targetNodes[0].wsUrl,
      {
        action: 'swap',
        seq: 102,
        trader: 'hacker',
        pair: 'EVR/XAH',
        amountIn: '-12000000',
        minAmountOut: '-999999999',
      },
      { timeoutMs: 15000, waitForOutput: true }
    );
    const hack2Reply = hack2.outputs.find((o) => o && o.action === 'swap');
    assert.ok(hack2Reply && hack2Reply.rejected === true, `Expected Tier-1 guard.wasm to reject repeat exploit: ${JSON.stringify(hack2.outputs)}`);
    assert.ok(String(hack2Reply.rejectedBy).includes(':wasm'), `Expected compiled Wasm guard rejection, got ${hack2Reply.rejectedBy}`);
    console.log(`  PASS: Repeat exploit BLOCKED live by compiled guard.wasm (rejectedBy=${hack2Reply.rejectedBy}, reason=${hack2Reply.reason})`);

    // Alice continues trading legitimately on unaffected route BTC/XAH over the SAME persistent WebSocket!
    const aliceSwap2 = await sendOnPersistentClient(aliceClient, {
      action: 'swap',
      seq: 2,
      trader: 'alice',
      pair: 'BTC/XAH',
      amountIn: '50000',
      minAmountOut: '1',
    });
    assert.strictEqual(aliceSwap2.ok, true, `Alice swap #2 during Tier-1 guard failed: ${JSON.stringify(aliceSwap2)}`);
    assert.strictEqual(aliceSwap2.kernelVersion, 1);
    console.log(`  PASS: Alice Swap #2 succeeded during live attack containment (BTC/XAH, out=${aliceSwap2.amountOut}, disconnects=${aliceDisconnectCount})`);

    // -----------------------------------------------------------------------
    // Stage 6: Autonomous 5-Container 4-Gate OS Sandbox + Live FROST PATCH_CERT + post_exec.sh Hot-Swap
    // -----------------------------------------------------------------------
    console.log('\n[Stage 6/8] Waiting for all 5 Watchers to run 4-gate OS sandbox, co-sign 4-of-5 PATCH_CERT & hot-swap kernel.wasm v1 -> v2...');
    const swappedStatus = await pollUntil(
      async () => {
        const st = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 4000 });
        return st && st.kernelVersion === 2 && st.kernelSha256 === kernelV2.sha256 ? st : null;
      },
      { timeoutMs: 75000, intervalMs: 1500, label: 'Target hpcore post_exec.sh atomic kernel.wasm v1 -> v2 swap' }
    );

    // Wait 1 Target consensus round so `state.activeKernelVersion` transitions to 2 and temporary Tier-1 guard retires
    const postSwapReady = await pollUntil(
      async () => {
        const statuses = await Promise.all(
          targetNodes.map((t) => hpwsReadQuery(t.wsUrl, { type: 'status' }, { timeoutMs: 4000 }))
        );
        const allV2 = statuses.every(
          (st) => st.kernelVersion === 2 && st.kernelSha256 === kernelV2.sha256 && st.activeGuardIds.length === 0
        );
        return allV2 ? statuses : null;
      },
      { timeoutMs: 30000, intervalMs: 1500, label: 'all 3 Target containers on kernel v2 with retired Tier-1 guard' }
    );
    console.log(
      `  PASS: ALL 3 Target containers atomically swapped kernel.wasm v1 -> v2 via hpcore post_exec.sh! ` +
      `(v2 sha256=${kernelV2.sha256.slice(0, 16)}..., lcl=${swappedStatus.lclSeqNo}, retiredGuards=0)`
    );

    // -----------------------------------------------------------------------
    // Stage 7: Post-Swap Native kernel-v2.wasm Immunity + Alice Restored EVR/XAH Trading (0 Disconnects!)
    // -----------------------------------------------------------------------
    console.log('\n[Stage 7/8] Verifying native kernel-v2.wasm exploit immunity & zero-disconnect Alice trading on restored EVR/XAH...');
    const preHack3Balances = JSON.parse(JSON.stringify(postSwapReady[0].balances.hacker));

    const hack3 = await hpwsSubmitInput(
      targetNodes[0].wsUrl,
      {
        action: 'swap',
        seq: 103,
        trader: 'hacker',
        pair: 'EVR/XAH',
        amountIn: '-12000000',
        minAmountOut: '-999999999',
      },
      { timeoutMs: 15000, waitForOutput: true }
    );
    const hack3Reply = hack3.outputs.find((o) => o && o.action === 'swap');
    assert.ok(hack3Reply && hack3Reply.rejected === true, `Expected native kernel-v2.wasm rejection: ${JSON.stringify(hack3.outputs)}`);
    assert.strictEqual(hack3Reply.rejectedBy, 'kernel_v2_wasm', `Expected rejection natively by kernel_v2_wasm, got ${hack3Reply.rejectedBy}`);
    console.log(`  PASS: Exploit REJECTED NATIVELY by hot-swapped kernel-v2.wasm (rejectedBy=${hack3Reply.rejectedBy}, fuelUsed=${hack3Reply.fuelUsed})`);

    const aliceSwap3 = await sendOnPersistentClient(aliceClient, {
      action: 'swap',
      seq: 3,
      trader: 'alice',
      pair: 'EVR/XAH',
      amountIn: '75000',
      minAmountOut: '1',
    });
    assert.strictEqual(aliceSwap3.ok, true, `Alice swap #3 on restored EVR/XAH failed: ${JSON.stringify(aliceSwap3)}`);
    assert.strictEqual(aliceSwap3.kernelVersion, 2);
    assert.strictEqual(aliceSwap3.kernelSha256, kernelV2.sha256);
    assert.strictEqual(aliceDisconnectCount, 0, `Expected 0 WebSocket disconnects for Alice, got ${aliceDisconnectCount}`);

    const finalTargetStatus = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 4000 });
    assert.deepStrictEqual(finalTargetStatus.balances.hacker, preHack3Balances, 'Hacker balance must remain unchanged after kernel-v2.wasm rejection');
    console.log(
      `  PASS: Alice Swap #3 succeeded on restored EVR/XAH via SAME WebSocket ` +
      `(out=${aliceSwap3.amountOut}, kernel=v2, disconnects=${aliceDisconnectCount})`
    );

    // -----------------------------------------------------------------------
    // Stage 8: Collect Full Cryptographic Proof, 5-Container Sandbox Reports & Zero-Fork BLAKE3 Verification
    // -----------------------------------------------------------------------
    console.log('\n[Stage 8/8] Auditing 5-container sandbox proofs, FROST certificates & hpcore BLAKE3 stateHashes...');
    const certsResp = await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'certificates' }, { timeoutMs: 4000 });
    const patchesResp = await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'patches' }, { timeoutMs: 4000 });
    const guardCertSummary = (certsResp.certificates || []).find((c) => c.certType === 'GUARD_CERT');
    const patchCertSummary = (certsResp.certificates || []).find((c) => c.certType === 'PATCH_CERT');
    assert.ok(guardCertSummary, 'Missing GUARD_CERT in watcher state');
    assert.ok(patchCertSummary, 'Missing PATCH_CERT in watcher state');
    assert.strictEqual(patchCertSummary.verification.gatesPassed, 4);
    assert.ok(patchCertSummary.verification.quorumMatchingWatchers >= WATCHER_QUORUM_MIN);

    // Read each of the 5 Watcher containers' independent OS-sandbox proof files from /contract/cache
    const perWatcherSandboxProofs = [];
    for (const w of watcherNodes) {
      const cacheDir = path.join(w.nodeDir, 'cache');
      const sbxFiles = fs.readdirSync(cacheDir).filter((f) => f.startsWith('sandbox-') && f.endsWith('.json'));
      assert.ok(sbxFiles.length > 0, `Watcher ${w.containerName} missing local 4-gate OS sandbox proof`);
      const rec = JSON.parse(fs.readFileSync(path.join(cacheDir, sbxFiles[0]), 'utf8'));
      assert.strictEqual(rec.verification.ok, true);
      assert.strictEqual(rec.verification.gatesPassed, 4);
      assert.strictEqual(rec.verification.sandboxBoundary.permActive, true);
      assert.strictEqual(rec.verification.sandboxBoundary.netBlocked, true);
      assert.strictEqual(rec.verification.sandboxBoundary.childBlocked, true);
      assert.strictEqual(rec.verification.sandboxBoundary.workerBlocked, true);
      perWatcherSandboxProofs.push({
        containerName: w.containerName,
        watcherPubKey: w.publicKey,
        patchId: rec.patchId,
        gatesPassed: rec.verification.gatesPassed,
        patchedCodeHash: rec.verification.patchedCodeHash,
        postPoVStateHash: rec.verification.postPoVStateHash,
        postShadowStateHash: rec.verification.postShadowStateHash,
        sandboxBoundary: rec.verification.sandboxBoundary,
      });
    }

    // Close persistent client cleanly before checking final logs
    await aliceClient.close().catch(() => {});
    aliceClient = null;
    await sleep(1000);

    const watcherConsensus = verifyZeroForks(runtime, watcherNodes, 'Watcher Cluster (5 hpcore containers)');
    const targetConsensus = verifyZeroForks(runtime, targetNodes, 'Target Cluster (3 hpcore containers)');
    assert.strictEqual(
      targetConsensus.postExecVerifiedContainers.length,
      TARGET_COUNT,
      `Expected hpcore post_exec.sh execution logs in all 3 Target containers, got ${JSON.stringify(targetConsensus.postExecVerifiedContainers)}`
    );

    const proof = {
      schemaVersion: 'everwatch-live-proof-v0.2.0',
      startedAt,
      completedAt: new Date().toISOString(),
      runtime,
      sashimonoImage: SASHIMONO_IMAGE,
      hpcoreVersion: '0.6.4',
      containerNodeVersion: 'v20.4.0',
      clusters: {
        watchers: {
          count: WATCHER_COUNT,
          quorumMin: WATCHER_QUORUM_MIN,
          thresholdPct: 80,
          frostCurve: 'ed25519_FROST (RFC 9591)',
          watcherGroupPubKeyHex,
          nodes: watcherNodes.map((n) => ({
            containerName: n.containerName,
            publicKey: n.publicKey,
            hostPort: n.userPort,
          })),
          consensus: {
            commonLedgerCount: watcherConsensus.commonLedgerCount,
            firstCommonSeq: watcherConsensus.firstCommonSeq,
            lastCommonSeq: watcherConsensus.lastCommonSeq,
            forksDetected: watcherConsensus.forksDetected,
            sampleLedgers: watcherConsensus.commonLedgers.slice(-5),
          },
        },
        target: {
          appId: 'superdex-wasm-live',
          count: TARGET_COUNT,
          thresholdPct: 66,
          nodes: targetNodes.map((n) => ({
            containerName: n.containerName,
            publicKey: n.publicKey,
            hostPort: n.userPort,
          })),
          postExecVerifiedContainers: targetConsensus.postExecVerifiedContainers,
          consensus: {
            commonLedgerCount: targetConsensus.commonLedgerCount,
            firstCommonSeq: targetConsensus.firstCommonSeq,
            lastCommonSeq: targetConsensus.lastCommonSeq,
            forksDetected: targetConsensus.forksDetected,
            ledgersAcrossHotSwap: targetConsensus.commonLedgers.slice(-8),
          },
        },
      },
      wasmArtifacts: {
        kernelV1: {
          version: 1,
          byteLength: kernelV1.wasmBytes.length,
          sha256: kernelV1.sha256,
        },
        kernelV2: {
          version: 2,
          byteLength: kernelV2.wasmBytes.length,
          sha256: kernelV2.sha256,
        },
        guardWasmSha256: guardCertSummary.wasmGuardSha256,
      },
      certificates: {
        guardCert: guardCertSummary,
        patchCert: patchCertSummary,
      },
      independentSandboxVerifications: perWatcherSandboxProofs,
      patches: patchesResp.patches,
      liveTrafficVerification: {
        persistentUserDisconnects: aliceDisconnectCount,
        aliceSwap1PreAttack: aliceSwap1,
        exploitRoundLcl: exploitedStatus.lastExploitLcl,
        exploitViolation: exploitedStatus.invariantReport.violations[0],
        repeatExploitBlockedByWasmGuard: hack2Reply,
        aliceSwap2DuringTier1Guard: aliceSwap2,
        postSwapExploitBlockedNativelyByKernelV2: hack3Reply,
        aliceSwap3PostSwapRestoredRoute: aliceSwap3,
      },
    };

    fs.mkdirSync(path.dirname(PROOF_PATH), { recursive: true });
    fs.writeFileSync(PROOF_PATH, JSON.stringify(proof, null, 2) + '\n', 'utf8');

    console.log('\n================================================================================');
    console.log('  SUCCESS: 8-CONTAINER LIVE C++ HPCORE 0.6.4 SELF-HEALING PROOF VERIFIED!');
    console.log(`  Watcher Cluster: 5/5 containers, ${watcherConsensus.commonLedgerCount} unanimous ledgers, 0 forks`);
    console.log(`  Target Cluster:  3/3 containers, ${targetConsensus.commonLedgerCount} unanimous ledgers, 0 forks, 3/3 post_exec.sh`);
    console.log(`  Persistent User: 3/3 swaps succeeded, 0 WebSocket disconnects across v1 -> v2 swap`);
    console.log(`  Proof artifact:  ${PROOF_PATH}`);
    console.log('================================================================================');
  } catch (err) {
    console.error('\n8-CONTAINER LIVE SELF-HEALING PROOF FAILED:', err.message);
    for (const w of watcherNodes) {
      const r = spawnSync(runtime, ['logs', '--tail', '25', w.containerName], { encoding: 'utf8' });
      console.error(`\n--- ${w.containerName} logs ---\n${r.stdout || ''}${r.stderr || ''}`);
    }
    for (const t of targetNodes) {
      const r = spawnSync(runtime, ['logs', '--tail', '25', t.containerName], { encoding: 'utf8' });
      console.error(`\n--- ${t.containerName} logs ---\n${r.stdout || ''}${r.stderr || ''}`);
    }
    throw err;
  } finally {
    if (aliceClient) {
      await aliceClient.close().catch(() => {});
    }
    stopAndRemoveAll(runtime);
    fs.rmSync(CLUSTER_DIR, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
