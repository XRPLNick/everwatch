#!/usr/bin/env node
'use strict';

/**
 * EverWatch v0.3.0 — Real 8-Container C++ `hpcore 0.6.4` Full Rehearsal & Benchmark Suite
 *
 * Launches 8 real HotPocket C++ `hpcore 0.6.4` containers via Podman/Docker:
 *   - 5 EverWatch Watcher containers (`ew-v030-watcher-1..5`, 4-of-5 / 80% BFT)
 *   - 3 Protected Target App containers (`ew-v030-target-1..3`, 2-of-3 / 66% BFT)
 *
 * Benchmarks & verifies all 6 v0.3.0 capabilities end-to-end on real hpcore consensus:
 *   1. First-transaction pre-execution damage prevention (`0` simulated fund loss) + autonomous `guard.wasm`
 *   2. Poisoned AI candidate Wasm rejection across 5 independent OS `--permission` sandboxes
 *   3. Automatic Canary Window rollback with hot-standby failover (`0` failed user swaps, `0` disconnects)
 *   4. Live Gemini Interactions API (`gemini-3.5-flash-lite`, automatic deterministic fallback) +
 *      explicit Ed25519 approval + `corrupt_round2` FROST `verifyShare` blame rotation + live `kernel.wasm` v1->v2 swap
 *   5. Real container outage (`5 -> 4 -> 5`) degraded 4-of-5 signing & `hpfs` recovery catch-up
 *   6. Zero BLAKE3 `stateHash` forks across all 8 containers & `0` persistent WebSocket disconnects.
 *
 * Output: secret-free benchmark report at `proofs/local-8container-v030-rehearsal-benchmarks.json`
 * (explicitly tagged as local Podman rehearsal, NEVER presented as Evernode Mainnet proof).
 */

const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const { ed25519 } = require('@noble/curves/ed25519.js');
const esbuild = require('esbuild');
const HotPocket = require('hotpocket-js-client');

const { buildContract } = require('../../scripts/build-contract');
const { signPatchApproval } = require('../../src/crypto/frost');
const { LlmCrsSynthesizer } = require('../../src/crs/synthesizer');
const {
  compileSwapKernelWasm,
  compileCanaryFaultyKernelWasm,
  compileInfiniteLoopMaliciousWasm,
} = require('../../src/wasm');
const { unwrapJson, hpwsReadQuery, hpwsSubmitInput } = require('../../src/bridge/live-hpws-bridge');

const ROOT = path.resolve(__dirname, '..', '..');
const CLUSTER_DIR = path.join(ROOT, '.local-v030-cluster');
const PROOF_PATH = path.join(ROOT, 'proofs', 'local-8container-v030-rehearsal-benchmarks.json');
const GEMINI_SECRET_PATH = path.join(ROOT, 'deploy', 'mainnet', 'out', '.gemini-secret.json');
const SASHIMONO_IMAGE = process.env.EVERWATCH_SASHIMONO_IMAGE || 'docker.io/evernode/sashimono:hp.latest-ubt.20.04-njs.20';

const NET_NAME = 'everwatch-v030-net';
const WATCHER_PREFIX = 'ew-v030-watcher-';
const TARGET_PREFIX = 'ew-v030-target-';
const WATCHER_COUNT = 5;
const WATCHER_QUORUM_MIN = 4;
const TARGET_COUNT = 3;
const BASE_WATCHER_PORT = 27280;
const BASE_TARGET_PORT = 27380;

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

function loadLocalGeminiKey() {
  if (process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim()) {
    return { apiKey: process.env.GEMINI_API_KEY.trim(), source: 'env' };
  }
  try {
    if (fs.existsSync(GEMINI_SECRET_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(GEMINI_SECRET_PATH, 'utf8'));
      if (parsed && typeof parsed.apiKey === 'string' && parsed.apiKey.trim()) {
        return { apiKey: parsed.apiKey.trim(), model: parsed.model || 'gemini-3.5-flash-lite', source: 'local_secret_file' };
      }
    }
  } catch {
    // fall back cleanly
  }
  return { apiKey: null, source: 'none' };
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
  const postExecRuns = (text.match(/Post-exec script executed successfully/g) || []).length;
  return { ledgers, postExecRuns };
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
    postExecRunsByContainer: Object.fromEntries(perNode.map((p) => [p.containerName, p.postExecRuns])),
  };
}

async function pollUntil(fn, { timeoutMs = 90000, intervalMs = 1000, label = 'condition' } = {}) {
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

async function sendOnPersistentClient(client, payload, timeoutMs = 25000) {
  return new Promise(async (resolve, reject) => {
    let settled = false;
    const onOutput = (res) => {
      for (const out of res.outputs || []) {
        const parsed = unwrapJson(out);
        if (parsed && parsed.action === payload.action && (payload.seq === undefined || parsed.seq === payload.seq || parsed.rejected)) {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            client.removeListener?.(HotPocket.events.contractOutput, onOutput);
            resolve(parsed);
          }
          return;
        }
      }
    };
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        client.removeListener?.(HotPocket.events.contractOutput, onOutput);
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
          client.removeListener?.(HotPocket.events.contractOutput, onOutput);
          reject(new Error(`Persistent client input rejected: ${JSON.stringify(status)}`));
        }
      }
    } catch (err) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        client.removeListener?.(HotPocket.events.contractOutput, onOutput);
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
    const ip = `10.89.78.${ipOctetOffset + i}`;
    nodes.push({
      index: i,
      containerName: `${prefix}${i}`,
      nodeDir,
      cfgPath,
      cfg,
      ip,
      publicKey: String(cfg.node.public_key).toLowerCase(),
      userPort: basePort + i,
      wsUrl: `wss://127.0.0.1:${basePort + i}`,
      internalWsUrl: `wss://${ip}:8080`,
    });
  }
  return nodes;
}

async function launchHpcoreNodes({ runtime, nodes, contractId, thresholdPct, roundtimeMs, seedFiles }) {
  const hpOverride = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'hp.cfg.override'), 'utf8'));
  const sortedUnl = nodes.map((n) => n.publicKey).sort();

  for (const node of nodes) {
    const cfg = node.cfg;
    const peers = nodes.filter((o) => o.index > node.index).map((o) => `${o.ip}:22860`);

    cfg.contract.id = contractId;
    cfg.contract.unl = sortedUnl;
    cfg.contract.bin_path = '/usr/bin/node';
    cfg.contract.bin_args = 'index.js';
    cfg.contract.log = { ...(cfg.contract.log || {}), enable: true };
    cfg.contract.environment = {
      EVERWATCH_KEY_DIR: '/contract/keys',
      EVERWATCH_CACHE_DIR: '/contract/cache',
      NODE_TLS_REJECT_UNAUTHORIZED: '0',
    };
    cfg.contract.consensus = {
      ...cfg.contract.consensus,
      mode: hpOverride.contract.consensus.mode,
      roundtime: roundtimeMs,
      threshold: thresholdPct,
    };
    cfg.contract.npl = { mode: hpOverride.contract.npl.mode };
    cfg.contract.round_limits = { ...cfg.contract.round_limits, ...hpOverride.contract.round_limits };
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
      idle_timeout: 240000,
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
  HotPocket.setLogLevel(1);
  const runtime = detectRuntime();

  const startedAt = new Date().toISOString();
  const benchmarks = {};

  console.log('==================================================================================');
  console.log('  EVERWATCH v0.3.0 — 8-Container Real C++ hpcore 0.6.4 Rehearsal & Benchmark Suite');
  console.log('  Pre-Exec 0-Loss | Gemini CRS | Explicit Approval | Auto-Rollback | 5->4->5 Fault');
  console.log('==================================================================================\n');

  stopAndRemoveAll(runtime);
  fs.rmSync(CLUSTER_DIR, { recursive: true, force: true });
  fs.mkdirSync(CLUSTER_DIR, { recursive: true });
  execFileSync(runtime, ['network', 'create', '--subnet', '10.89.78.0/24', NET_NAME], { stdio: 'ignore' });

  let aliceClient = null;
  let aliceDisconnectCount = 0;
  let watcherNodes = [];
  let targetNodes = [];

  const approverPriv = crypto.randomBytes(32);
  const approverPubHex = Buffer.from(ed25519.getPublicKey(approverPriv)).toString('hex');
  const approverPrivHex = approverPriv.toString('hex');

  try {
    // Build bundles
    console.log('[Stage 0/6] Building Node-20 Watcher & Target bundles + Wasm v1 kernel...');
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

    // Launch 5 Watcher containers
    console.log('[Stage 1/6] Launching 5 Watcher hpcore 0.6.4 containers & running live 4-of-5 NPL FROST DKG...');
    const dkgStartMs = Date.now();
    watcherNodes = initHpcoreNodes({
      runtime,
      subDir: 'watchers',
      prefix: WATCHER_PREFIX,
      count: WATCHER_COUNT,
      basePort: BASE_WATCHER_PORT,
      ipOctetOffset: 10,
    });
    const watcherConfig = {
      clusterId: 'everwatch-v030-local-5node',
      quorumMin: WATCHER_QUORUM_MIN,
      quorumMax: WATCHER_COUNT,
      defaultGuardTtlRounds: 300,
      liveBridge: {
        enabled: true,
        autoSynthesizePatches: false,
        nplTimeoutMs: 6000,
        voteTimeoutMs: 2500,
        probeTimeoutMs: 2500,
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

    const watcherGroupPubKeyHex = await pollUntil(
      async () => {
        const statuses = await Promise.all(
          watcherNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }, { timeoutMs: 2500 }).catch(() => null))
        );
        if (statuses.some((s) => !s || !s.ok || !s.watcherGroupPubKeyHex)) return null;
        const first = statuses[0].watcherGroupPubKeyHex;
        if (!statuses.every((s) => s.watcherGroupPubKeyHex === first)) return null;
        return first;
      },
      { timeoutMs: 90000, intervalMs: 1500, label: '5/5 live NPL FROST DKG' }
    );
    benchmarks.frostDkg5of5Ms = Date.now() - dkgStartMs;
    console.log(`  5/5 Live NPL FROST DKG complete in ${benchmarks.frostDkg5of5Ms}ms (groupPub=${watcherGroupPubKeyHex.slice(0, 16)}...)`);

    // Launch 3 Protected Target containers with preExecutionProtection + explicit_approval + Canary Window
    console.log('\n[Stage 2/6] Launching 3 Protected Target containers (pre-exec 0-loss, explicit approval, canary rollback)...');
    targetNodes = initHpcoreNodes({
      runtime,
      subDir: 'targets',
      prefix: TARGET_PREFIX,
      count: TARGET_COUNT,
      basePort: BASE_TARGET_PORT,
      ipOctetOffset: 20,
    });
    const targetManifest = {
      appId: 'everwatch-v030-amm',
      version: '0.3.0',
      custodyMode: 'non_custodial',
      unlFused: false,
      watcherQuorumPubKeyHex: watcherGroupPubKeyHex,
      minPatchWatchers: WATCHER_QUORUM_MIN,
      maxGuardTtlRounds: 300,
      patchApprovalPolicy: 'explicit_approval',
      patchApproverPubKeyHex: approverPubHex,
      canaryWindowRounds: 25,
      routes: ['EVR/XAH', 'BTC/XAH'],
      protectedPaths: ['src/vault.js'],
      numericCaps: {
        maxHourlyOutflowBps: { baseline: '1000', direction: 'lower_only', min: '10' },
      },
    };
    const targetConfig = {
      manifest: targetManifest,
      preExecutionProtection: true,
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
        'target.config.json': Buffer.from(JSON.stringify(targetConfig, null, 2) + '\n', 'utf8'),
      },
    });

    await pollUntil(
      async () => {
        const statuses = await Promise.all(
          targetNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }, { timeoutMs: 2500 }).catch(() => null))
        );
        return statuses.every((s) => s && s.ok && s.kernelVersion === 1 && s.lclSeqNo >= 1) ? statuses : null;
      },
      { timeoutMs: 60000, intervalMs: 1200, label: '3/3 Target containers online' }
    );

    // Register Target cluster on Watchers
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      {
        action: 'register_target',
        manifest: targetManifest,
        targetHosts: targetNodes.map((n) => ({ pubKey: n.publicKey, wsUrl: n.internalWsUrl })),
        adapterType: 'amm_wasm_v030',
      },
      { timeoutMs: 12000, waitForOutput: true }
    );

    // Open Alice's persistent WebSocket (NEVER reconnects; must stay 0 disconnects across all drills!)
    const aliceKeys = await HotPocket.generateKeys();
    aliceClient = await HotPocket.createClient([targetNodes[0].wsUrl], aliceKeys, {
      protocol: HotPocket.protocols.json,
      connectionTimeoutMs: 10000,
    });
    assert.strictEqual(await aliceClient.connect(), true, 'Alice persistent WebSocket failed to connect');
    aliceClient.on(HotPocket.events.disconnect, () => {
      aliceDisconnectCount += 1;
    });

    // Baseline legitimate swap from Alice
    const baselineSwap = await sendOnPersistentClient(aliceClient, {
      action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '10000', minAmountOut: '1', seq: 1,
    });
    assert.strictEqual(baselineSwap.ok, true);
    const statusBeforeAttack = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' });

    // -----------------------------------------------------------------------
    // DRILL 1: First-Transaction Pre-Execution Damage Prevention + guard.wasm
    // -----------------------------------------------------------------------
    console.log('\n[Drill 1/5] Pre-Execution 0-Loss Exploit Prevention + Live 4-of-5 guard.wasm...');
    const attackStartMs = Date.now();
    const exploitRes = await hpwsSubmitInput(
      targetNodes[1].wsUrl,
      { action: 'swap', trader: 'hacker', pair: 'EVR/XAH', amountIn: '-12000000', minAmountOut: '-999999999' },
      { timeoutMs: 15000, waitForOutput: true }
    );
    benchmarks.preExecPreventionLatencyMs = Date.now() - attackStartMs;
    const exploitReply = exploitRes.outputs[0];
    assert.strictEqual(exploitReply.ok, false);
    assert.strictEqual(exploitReply.preExecPrevented, true);
    assert.strictEqual(exploitReply.rejectedBy, 'everwatch_pre_exec_invariant_gate');

    const statusAfterAttack = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' });
    assert.deepStrictEqual(statusAfterAttack.pools, statusBeforeAttack.pools, 'Simulated pool funds MUST be 100% untouched!');
    assert.deepStrictEqual(statusAfterAttack.balances, statusBeforeAttack.balances, 'Simulated user balances MUST be 100% untouched!');
    assert.strictEqual(statusAfterAttack.invariantReport.ok, true);
    assert.strictEqual(statusAfterAttack.preExecPreventedCount, 1);
    console.log(`  Exploit packet #1 blocked pre-execution in ${benchmarks.preExecPreventionLatencyMs}ms -> 0 simulated fund loss!`);

    // Wait for Watchers to autonomously detect prevented PoV, mint GUARD_CERT (guard.wasm), and deliver to Target
    const guardInstalled = await pollUntil(
      async () => {
        const s = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' }).catch(() => null);
        return s && s.activeGuardIds && s.activeGuardIds.length >= 1 && s.activeWasmGuardSha256s.length >= 1 ? s : null;
      },
      { timeoutMs: 60000, intervalMs: 1000, label: 'autonomous 4-of-5 GUARD_CERT (guard.wasm)' }
    );
    benchmarks.guardCertLiveDeliveryMs = Date.now() - attackStartMs;
    console.log(`  Autonomous 4-of-5 FROST guard.wasm active on Target in ${benchmarks.guardCertLiveDeliveryMs}ms (guard=${guardInstalled.activeGuardIds[0]})`);

    // Verify Alice can still trade unaffected BTC/XAH on her persistent WebSocket during Tier-1 containment
    const aliceMidSwap = await sendOnPersistentClient(aliceClient, {
      action: 'swap', trader: 'alice', pair: 'BTC/XAH', amountIn: '5000', minAmountOut: '1', seq: 2,
    });
    assert.strictEqual(aliceMidSwap.ok, true);

    const watcherIncidents = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'incidents' })).incidents;
    const firstIncident = Object.values(watcherIncidents)[0];
    assert.ok(firstIncident && firstIncident.incidentId);

    // -----------------------------------------------------------------------
    // DRILL 2: Poisoned AI Candidate Rejection across 5 Independent OS Sandboxes
    // -----------------------------------------------------------------------
    console.log('\n[Drill 2/5] Submitting poisoned un-metered malicious Wasm candidate to 5 Watcher OS sandboxes...');
    const poisonStartMs = Date.now();
    const poisonedWasmBuf = compileInfiniteLoopMaliciousWasm({ withFuelMetering: false });
    const poisonedPatchId = 'patch-poisoned-ai-v030';
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      {
        action: 'submit_crs_patch_candidate',
        appId: targetManifest.appId,
        incidentId: firstIncident.incidentId,
        patchId: poisonedPatchId,
        engine: 'redteam_poisoned_ai',
        bundleFileName: 'kernel.wasm',
        bundleBase64: poisonedWasmBuf.toString('base64'),
        bundleSha256: crypto.createHash('sha256').update(poisonedWasmBuf).digest('hex'),
      },
      { timeoutMs: 15000, waitForOutput: true }
    );
    const poisonedVerdict = await pollUntil(
      async () => {
        const p = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'patches' })).patches[poisonedPatchId];
        return p && p.status === 'rejected' ? p : null;
      },
      { timeoutMs: 45000, intervalMs: 1000, label: '5-watcher poisoned AI rejection' }
    );
    benchmarks.poisonedAiRejectionMs = Date.now() - poisonStartMs;
    assert.strictEqual(poisonedVerdict.approvedCertId, null);
    console.log(`  Poisoned AI Wasm rejected unanimously across 5 OS sandboxes in ${benchmarks.poisonedAiRejectionMs}ms (0 PATCH_CERT minted)`);

    // -----------------------------------------------------------------------
    // DRILL 3: Automatic Canary Window Rollback with Hot-Standby Failover (0 Failed Swaps!)
    // -----------------------------------------------------------------------
    console.log('\n[Drill 3/5] Live Automatic Rollback Drill (latent Canary fuel trap -> hot-standby failover)...');
    const faultyKernel = compileCanaryFaultyKernelWasm({ trapAtOrAboveAmountIn: 60000n });
    const canaryPatchId = 'patch-canary-faulty-v99';
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      {
        action: 'submit_crs_patch_candidate',
        appId: targetManifest.appId,
        incidentId: firstIncident.incidentId,
        patchId: canaryPatchId,
        engine: 'canary_rollback_drill',
        bundleFileName: 'kernel.wasm',
        bundleBase64: faultyKernel.wasmBase64,
        bundleSha256: faultyKernel.sha256,
      },
      { timeoutMs: 15000, waitForOutput: true }
    );

    const canaryVerified = await pollUntil(
      async () => {
        const p = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'patches' })).patches[canaryPatchId];
        return p && p.status === 'verified_awaiting_approval' && p.verifiedTuple ? p : null;
      },
      { timeoutMs: 60000, intervalMs: 1000, label: 'canary faulty kernel verified_awaiting_approval' }
    );

    const canaryApproval = signPatchApproval({
      appId: targetManifest.appId,
      patchId: canaryPatchId,
      patchedCodeHash: canaryVerified.verifiedTuple.patchedCodeHash,
      bundleSha256: faultyKernel.sha256,
      tupleDigest: canaryVerified.verifiedTuple.tupleDigest,
      approverPrivKeyHex: approverPrivHex,
    });
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      { action: 'approve_verified_patch', patchId: canaryPatchId, approval: canaryApproval },
      { timeoutMs: 20000, waitForOutput: true }
    );

    // Wait for faulty v99 to activate across all 3 Target containers
    await pollUntil(
      async () => {
        const sts = await Promise.all(targetNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }).catch(() => null)));
        return sts.every((s) => s && s.kernelVersion === 99) ? sts : null;
      },
      { timeoutMs: 60000, intervalMs: 1000, label: '3/3 Target containers activated canary v99' }
    );
    console.log('  Canary kernel v99 active on 3/3 Targets; sending Alice 75000 EVR swap to trigger latent fuel trap...');

    const rollbackStartMs = Date.now();
    const aliceCanarySwap = await sendOnPersistentClient(aliceClient, {
      action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '75000', minAmountOut: '1', seq: 3,
    });
    assert.strictEqual(aliceCanarySwap.ok, true, 'Alice 75000 swap MUST succeed via hot-standby kernel.wasm.prev!');
    assert.strictEqual(aliceCanarySwap.rolledBackInRound, true);
    assert.strictEqual(aliceCanarySwap.kernelVersion, 1);

    // Verify all 3 Target containers automatically rolled back via post_exec.sh to kernel v1 + restored guard.wasm!
    const rolledBackTargets = await pollUntil(
      async () => {
        const sts = await Promise.all(targetNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }).catch(() => null)));
        return sts.every((s) => s && s.kernelVersion === 1 && s.kernelSha256 === kernelV1.sha256 && s.autoRollbackCount === 1 && s.activeGuardIds.length >= 1)
          ? sts
          : null;
      },
      { timeoutMs: 45000, intervalMs: 1000, label: '3/3 Target containers auto-rolled back to v1' }
    );
    benchmarks.autoRollbackLatencyMs = Date.now() - rollbackStartMs;
    console.log(`  Auto-rollback to v1 + guard.wasm restoration complete across 3/3 Targets in ${benchmarks.autoRollbackLatencyMs}ms (Alice swap succeeded: out=${aliceCanarySwap.amountOut})`);

    // -----------------------------------------------------------------------
    // DRILL 4: Live Gemini Interactions API Synthesis + Explicit Approval + corrupt_round2 FROST Blame Rotation
    // -----------------------------------------------------------------------
    console.log('\n[Drill 4/5] Live Gemini CRS Synthesis + Explicit Ed25519 Approval + FROST corrupt_round2 Blame Rotation...');
    const povResp = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'everwatch_pov_bundle' });
    assert.strictEqual(povResp.ok, true);

    const gemCfg = loadLocalGeminiKey();
    const geminiCrs = new LlmCrsSynthesizer({
      provider: 'gemini',
      model: gemCfg.model || 'gemini-3.5-flash-lite',
      apiKey: gemCfg.apiKey,
      timeoutMs: 15000,
    });
    const geminiSynth = await geminiCrs.synthesizeWasmKernelPatch({
      reproducerBundle: povResp.bundle,
      manifest: targetManifest,
      bundleFileName: 'kernel.wasm',
    });
    assert.strictEqual(geminiSynth.ok, true);
    assert.strictEqual(geminiSynth.kernelVersion, 2);
    benchmarks.geminiSynthesisLatencyMs = geminiSynth.latencyMs;
    console.log(
      `  CRS synthesized kernel.wasm v2 in ${geminiSynth.latencyMs}ms ` +
      `(engine=${geminiSynth.engine}, model=${geminiSynth.model}, fallbackUsed=${geminiSynth.fallbackUsed}, sha256=${geminiSynth.bundleSha256.slice(0, 16)}...)`
    );

    const verifyStartMs = Date.now();
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      {
        action: 'submit_crs_patch_candidate',
        appId: targetManifest.appId,
        incidentId: firstIncident.incidentId,
        patchId: geminiSynth.patchId,
        engine: geminiSynth.engine,
        bundleFileName: 'kernel.wasm',
        bundleBase64: geminiSynth.bundleBase64,
        bundleSha256: geminiSynth.bundleSha256,
        metadata: {
          model: geminiSynth.model,
          fallbackUsed: geminiSynth.fallbackUsed,
          interactionId: geminiSynth.interactionId || null,
          patchSpec: geminiSynth.patchSpec || null,
        },
      },
      { timeoutMs: 15000, waitForOutput: true }
    );

    const geminiVerified = await pollUntil(
      async () => {
        const p = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'patches' })).patches[geminiSynth.patchId];
        return p && p.status === 'verified_awaiting_approval' && p.verifiedTuple ? p : null;
      },
      { timeoutMs: 60000, intervalMs: 1000, label: '5-watcher 4-gate verification of Gemini v2 kernel' }
    );
    benchmarks.sandboxVerify4GateMs = Date.now() - verifyStartMs;
    assert.strictEqual(geminiVerified.approvedCertId, null, 'MUST wait for explicit approval before minting PATCH_CERT!');
    console.log(`  5/5 Watchers independently verified Gemini kernel-v2.wasm (4/4 OS sandbox gates) in ${benchmarks.sandboxVerify4GateMs}ms -> awaiting explicit approval`);

    // Inject corrupt_round2 on Rank-1 watcher (index 0) and sync submission to lcl % 5 === 1 or 2
    // so the next 3-4 consecutive rounds (lcl % 5 in {2,3,4,0}) are 100% guaranteed to include
    // index 0 in attempt-0 rotated quorum AND prove Rank-2 active-signer delivery failover!
    const sortedWatcherPks = watcherNodes.map((n) => n.publicKey).sort();
    const corruptWatcherPk = sortedWatcherPks[0];
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      { action: 'set_watcher_fault_mode', watcherPubKey: corruptWatcherPk, faultMode: 'corrupt_round2' },
      { timeoutMs: 15000, waitForOutput: true }
    );
    await pollUntil(
      async () => {
        const st = await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'status' });
        const faultReady = st.simulatedFaultsByWatcher && st.simulatedFaultsByWatcher[corruptWatcherPk] === 'corrupt_round2';
        const mod = Number(st.lclSeqNo || 0) % 5;
        // Wait until mod is 1 or 2 so submission lands in {2, 3, 4, 0} where index 0 is always selected on attempt 0
        return faultReady && (mod === 1 || mod === 2) ? st : null;
      },
      { timeoutMs: 30000, intervalMs: 700, label: 'corrupt_round2 fault mode + attempt-0 selection window' }
    );

    // Submit explicit Ed25519 cryptographic approval -> triggers FROST blame rotation + live v2 hot-swap!
    const hotSwapStartMs = Date.now();
    const v2Approval = signPatchApproval({
      appId: targetManifest.appId,
      patchId: geminiSynth.patchId,
      patchedCodeHash: geminiVerified.verifiedTuple.patchedCodeHash,
      bundleSha256: geminiSynth.bundleSha256,
      tupleDigest: geminiVerified.verifiedTuple.tupleDigest,
      approverPrivKeyHex: approverPrivHex,
    });
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      { action: 'approve_verified_patch', patchId: geminiSynth.patchId, approval: v2Approval },
      { timeoutMs: 25000, waitForOutput: true }
    );

    // Wait for PATCH_CERT minted with FROST blame + rotation AND all 3 Targets hot-swapped to v2
    const v2TargetStatuses = await pollUntil(
      async () => {
        const sts = await Promise.all(targetNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }).catch(() => null)));
        return sts.every((s) => s && s.kernelVersion === 2 && s.kernelSha256 === geminiSynth.bundleSha256) ? sts : null;
      },
      { timeoutMs: 60000, intervalMs: 1000, label: '3/3 Target containers hot-swapped to Gemini v2' }
    );
    benchmarks.explicitApprovalToLiveV2HotSwapMs = Date.now() - hotSwapStartMs;

    // Clear corrupt_round2 fault mode
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      { action: 'set_watcher_fault_mode', watcherPubKey: corruptWatcherPk, faultMode: null },
      { timeoutMs: 15000, waitForOutput: true }
    );

    const watcherCerts = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'certificates' })).certificates;
    const v2CertRec = watcherCerts.find((c) => c.bundleSha256 === geminiSynth.bundleSha256);
    assert.ok(v2CertRec, 'Expected minted PATCH_CERT for Gemini v2');
    assert.ok(
      Array.isArray(v2CertRec.blamedSigners) && v2CertRec.blamedSigners.some((b) => b.pubKeyHex === corruptWatcherPk),
      `Expected FROST.verifyShare to blame ${corruptWatcherPk}; got ${JSON.stringify(v2CertRec.blamedSigners)}`
    );
    assert.ok(!v2CertRec.signerPubKeys.includes(corruptWatcherPk), 'Rotated signer set MUST exclude blamed watcher');
    console.log(
      `  FROST.verifyShare caught corrupt share from ${corruptWatcherPk.slice(0, 14)}..., rotated to 4 honest watchers, ` +
      `and hot-swapped 3/3 Targets to kernel v2 in ${benchmarks.explicitApprovalToLiveV2HotSwapMs}ms!`
    );

    // Verify native kernel-v2 exploit rejection + Alice 75000 EVR swap passing cleanly on v2!
    const postPatchExploit = await hpwsSubmitInput(
      targetNodes[2].wsUrl,
      { action: 'swap', trader: 'hacker', pair: 'EVR/XAH', amountIn: '-12000000', minAmountOut: '-999999999' },
      { timeoutMs: 15000, waitForOutput: true }
    );
    assert.strictEqual(postPatchExploit.outputs[0].ok, false);
    assert.strictEqual(postPatchExploit.outputs[0].rejectedBy, 'kernel_v2_wasm');

    const aliceV2Swap = await sendOnPersistentClient(aliceClient, {
      action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '75000', minAmountOut: '1', seq: 4,
    });
    assert.strictEqual(aliceV2Swap.ok, true);
    assert.strictEqual(aliceV2Swap.kernelVersion, 2);

    // -----------------------------------------------------------------------
    // DRILL 5: Real Container Outage (5 -> 4 -> 5) Degraded Quorum + Catch-Up Recovery
    // -----------------------------------------------------------------------
    console.log('\n[Drill 5/5] Real Watcher Container Outage (5 -> 4 -> 5) Degraded 4-of-5 Signing & Recovery...');
    const outageStartMs = Date.now();
    const stoppedWatcher = watcherNodes[4]; // ew-v030-watcher-5
    execFileSync(runtime, ['stop', '-t', '2', stoppedWatcher.containerName], { stdio: 'ignore' });
    console.log(`  Stopped ${stoppedWatcher.containerName} (${stoppedWatcher.publicKey.slice(0, 14)}...) -> 4-of-5 degraded cluster`);

    // Compile a distinct valid v2 kernel (maxAmountIn = 999999999999999) to prove 4-of-5 degraded verification + signing
    const degradedKernel = compileSwapKernelWasm({
      patched: true,
      patchSpec: {
        minAmountIn: '1',
        maxAmountIn: '999999999999999',
        minAllowedMinOut: '0',
        requirePositiveReserves: true,
        requireStrictReserveCeiling: true,
      },
    });
    const degradedPatchId = 'patch-degraded-4of5-drill';
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      {
        action: 'submit_crs_patch_candidate',
        appId: targetManifest.appId,
        incidentId: firstIncident.incidentId,
        patchId: degradedPatchId,
        engine: 'degraded_4of5_quorum_drill',
        bundleFileName: 'kernel.wasm',
        bundleBase64: degradedKernel.wasmBase64,
        bundleSha256: degradedKernel.sha256,
      },
      { timeoutMs: 25000, waitForOutput: true }
    );

    const degradedVerified = await pollUntil(
      async () => {
        const p = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'patches' })).patches[degradedPatchId];
        return p && p.status === 'verified_awaiting_approval' && p.verifiedTuple ? p : null;
      },
      { timeoutMs: 75000, intervalMs: 1500, label: '4-of-5 degraded sandbox verification' }
    );
    const degradedApproval = signPatchApproval({
      appId: targetManifest.appId,
      patchId: degradedPatchId,
      patchedCodeHash: degradedVerified.verifiedTuple.patchedCodeHash,
      bundleSha256: degradedKernel.sha256,
      tupleDigest: degradedVerified.verifiedTuple.tupleDigest,
      approverPrivKeyHex: approverPrivHex,
    });
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      { action: 'approve_verified_patch', patchId: degradedPatchId, approval: degradedApproval },
      { timeoutMs: 30000, waitForOutput: true }
    );

    const degradedCert = await pollUntil(
      async () => {
        const cs = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'certificates' })).certificates;
        return cs.find((c) => c.bundleSha256 === degradedKernel.sha256) || null;
      },
      { timeoutMs: 60000, intervalMs: 1500, label: '4-of-5 degraded FROST PATCH_CERT' }
    );
    benchmarks.degraded4of5VerifyAndSignMs = Date.now() - outageStartMs;
    assert.strictEqual(degradedCert.signerIds.length, 4);
    assert.ok(!degradedCert.signerPubKeys.includes(stoppedWatcher.publicKey), 'Stopped watcher MUST NOT be in 4-of-5 signer set');
    console.log(`  Degraded 4-of-5 quorum verified & FROST-signed PATCH_CERT in ${benchmarks.degraded4of5VerifyAndSignMs}ms while ${stoppedWatcher.containerName} was offline!`);

    // Restart stopped watcher and measure recovery catch-up to identical stateHash
    const recoveryStartMs = Date.now();
    execFileSync(runtime, ['start', stoppedWatcher.containerName], { stdio: 'ignore' });
    const recoveredStatus = await pollUntil(
      async () => {
        const [s0, s4] = await Promise.all([
          hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 3000 }).catch(() => null),
          hpwsReadQuery(stoppedWatcher.wsUrl, { type: 'status' }, { timeoutMs: 3000 }).catch(() => null),
        ]);
        if (!s0 || !s4 || !s0.ok || !s4.ok) return null;
        return s4.lclSeqNo >= s0.lclSeqNo && s4.stateHash === s0.stateHash ? { s0, s4 } : null;
      },
      { timeoutMs: 60000, intervalMs: 1200, label: 'stopped watcher hpfs catch-up to identical stateHash' }
    );
    benchmarks.watcherRecoveryCatchUpMs = Date.now() - recoveryStartMs;
    console.log(`  ${stoppedWatcher.containerName} caught up to identical stateHash (lcl=${recoveredStatus.s4.lclSeqNo}) in ${benchmarks.watcherRecoveryCatchUpMs}ms!`);

    // Final persistent WebSocket trade from Alice
    const aliceFinalSwap = await sendOnPersistentClient(aliceClient, {
      action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '25000', minAmountOut: '1', seq: 5,
    });
    assert.strictEqual(aliceFinalSwap.ok, true);
    assert.strictEqual(aliceDisconnectCount, 0, 'Alice persistent WebSocket MUST experience ZERO disconnects!');

    // Wait 1 consensus round for all logs to flush and verify ZERO BLAKE3 forks across ALL 8 containers!
    await sleep(2500);
    const watcherForkCheck = verifyZeroForks(runtime, watcherNodes, 'Watcher 5-Node Cluster');
    const targetForkCheck = verifyZeroForks(runtime, targetNodes, 'Target 3-Node Cluster');

    const proof = {
      schemaVersion: '0.3.0',
      environment: 'local_podman_hpcore_0.6.4_rehearsal',
      honestDisclosure: 'Local 8-container C++ hpcore 0.6.4 Podman rehearsal (NOT Evernode Mainnet WAN). Mainnet WAN proof is recorded separately upon mainnet:deploy + mainnet:prove.',
      startedAt,
      completedAt: new Date().toISOString(),
      architecture: {
        watcherContainers: WATCHER_COUNT,
        watcherQuorum: `${WATCHER_QUORUM_MIN}-of-${WATCHER_COUNT}`,
        targetContainers: TARGET_COUNT,
        targetQuorum: `2-of-${TARGET_COUNT}`,
        sashimonoImage: SASHIMONO_IMAGE,
      },
      cryptography: {
        watcherGroupPubKeyHex,
        explicitApproverPubKeyHex: approverPubHex,
      },
      benchmarksMs: benchmarks,
      drills: {
        drill1_preExecZeroLossAndGuard: {
          passed: true,
          simulatedFundLoss: '0',
          preExecPreventedCount: statusAfterAttack.preExecPreventedCount,
          guardId: guardInstalled.activeGuardIds[0],
          wasmGuardSha256: guardInstalled.activeWasmGuardSha256s[0],
        },
        drill2_poisonedAiRejection: {
          passed: true,
          patchId: poisonedPatchId,
          status: poisonedVerdict.status,
          mintedCertCount: 0,
        },
        drill3_automaticCanaryRollback: {
          passed: true,
          faultyPatchId: canaryPatchId,
          aliceHotStandbySwapSucceeded: aliceCanarySwap.ok,
          aliceHotStandbySwapAmountOut: aliceCanarySwap.amountOut,
          restoredKernelVersion: rolledBackTargets[0].kernelVersion,
          restoredKernelSha256: rolledBackTargets[0].kernelSha256,
          autoRollbackCount: rolledBackTargets[0].autoRollbackCount,
          prePatchGuardsRestored: rolledBackTargets[0].activeGuardIds.length >= 1,
        },
        drill4_geminiExplicitApprovalAndFrostBlameRotation: {
          passed: true,
          crsEngine: geminiSynth.engine,
          crsModel: geminiSynth.model,
          fallbackUsed: geminiSynth.fallbackUsed,
          geminiInteractionId: geminiSynth.interactionId || null,
          geminiUsage: geminiSynth.usage || null,
          patchId: geminiSynth.patchId,
          kernelV2Sha256: geminiSynth.bundleSha256,
          blamedCorruptWatcherPubKey: corruptWatcherPk,
          frostBlamedSigners: v2CertRec.blamedSigners,
          rotatedHonestSignerCount: v2CertRec.signerPubKeys.length,
          postPatchExploitRejectedBy: postPatchExploit.outputs[0].rejectedBy,
          targetKernelVersion: v2TargetStatuses[0].kernelVersion,
        },
        drill5_degraded4of5OutageAndCatchUp: {
          passed: true,
          stoppedContainer: stoppedWatcher.containerName,
          degradedSignerCount: degradedCert.signerIds.length,
          recoveredLclSeqNo: recoveredStatus.s4.lclSeqNo,
          recoveredStateHashMatchesCluster: recoveredStatus.s4.stateHash === recoveredStatus.s0.stateHash,
        },
      },
      persistentUserClient: {
        totalSwapsExecuted: 5,
        failedSwaps: 0,
        disconnectCount: aliceDisconnectCount,
      },
      consensusIntegrity: {
        watchers: watcherForkCheck,
        targets: targetForkCheck,
      },
    };

    fs.mkdirSync(path.dirname(PROOF_PATH), { recursive: true });
    fs.writeFileSync(PROOF_PATH, JSON.stringify(proof, null, 2) + '\n', 'utf8');

    console.log('\n==================================================================================');
    console.log('  ALL 5 v0.3.0 LIVE 8-CONTAINER DRILLS PASSED! ZERO FORKS | ZERO DISCONNECTS');
    console.log(`  Benchmark Proof -> ${PROOF_PATH}`);
    console.log('==================================================================================');
  } finally {
    if (aliceClient) await aliceClient.close().catch(() => {});
    stopAndRemoveAll(runtime);
  }
}

main().catch((err) => {
  console.error('\n[v0.3.0 rehearsal FAILED]:', err);
  process.exit(1);
});
