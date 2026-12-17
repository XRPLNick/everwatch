'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  compileGuardSpecToWasm,
  compileSwapKernelWasm,
  compileInfiniteLoopMaliciousWasm,
  compileFloatNondeterministicWasm,
  compileHostImportMaliciousWasm,
  compileUnboundedMemoryMaliciousWasm,
  auditCandidateWasmBinary,
  instantiateDeterministicWasm,
  hashActorIdI32,
  computeRouteBit,
} = require('../src/wasm');
const { verifyCandidatePatchInSandbox } = require('../src/sandbox/verifier');
const { runWatcherFrostDkg, signWatcherCertificate, CERT_TYPES } = require('../src/crypto/frost');
const { defineEverWatchManifest } = require('../sdk/manifest');
const { EverWatchTargetAgent } = require('../sdk/agent');
const { canonicalStringify, sha256Hex } = require('../src/core/canonical');
const {
  TARGET_SANDBOX_HARNESS_SOURCE,
  createInitialTargetState,
  buildRegressionVectors,
} = require('../deploy/local/protected-target-contract');

function makeTestManifest(watcherQuorumPubKeyHex) {
  return defineEverWatchManifest({
    appId: 'wasm-test-dex',
    version: '0.2.0',
    custodyMode: 'non_custodial',
    watcherQuorumPubKeyHex,
    routes: ['EVR/XAH', 'BTC/XAH'],
    numericCaps: {
      maxHourlyOutflowBps: { baseline: '5000', min: '50', direction: 'lower_only' },
    },
    protectedPaths: ['sdk/', 'config/'],
    maxGuardTtlRounds: 300,
    minPatchWatchers: 4,
    unlFused: false,
  });
}

test('compileGuardSpecToWasm produces deterministic fuel-metered guard.wasm enforcing bounds, paused routes, and actor quarantine', () => {
  const manifest = makeTestManifest('a'.repeat(64));
  const guardSpec = {
    guardId: 'guard-wasm-unit-1',
    activateAtLcl: 10,
    expiresAtLcl: 110,
    maxOps: 500,
    condition: {
      op: 'or',
      args: [
        { op: 'lte_bigint', field: 'input.amountIn', value: '0' },
        { op: 'lt_bigint', field: 'input.minAmountOut', value: '0' },
        { op: 'gt_bigint', field: 'input.amountIn', value: '1000000000000000' },
      ],
    },
    effects: [
      { kind: 'REJECT_INPUT', reason: 'invalid_amount' },
      { kind: 'PAUSE_ROUTE', route: 'EVR/XAH' },
      { kind: 'QUARANTINE_ACTOR', actorId: 'mallory' },
      { kind: 'TIGHTEN_CAP', capName: 'maxHourlyOutflowBps', newValue: '100' },
    ],
  };

  const c1 = compileGuardSpecToWasm(guardSpec, manifest);
  const c2 = compileGuardSpecToWasm(guardSpec, manifest);
  assert.strictEqual(c1.sha256, c2.sha256, 'Compilation must be byte-deterministic');
  assert.strictEqual(c1.outflowCapBps, 100);

  const handle = instantiateDeterministicWasm(c1.wasmBytes, { fuelLimit: 500, audit: true });
  assert.strictEqual(handle.auditReport.ok, true);
  assert.strictEqual(handle.callExport('get_outflow_cap_bps').result, 100);

  const okRouteBit = computeRouteBit('BTC/XAH', manifest);
  const pausedRouteBit = computeRouteBit('EVR/XAH', manifest);
  const aliceHash = hashActorIdI32('alice');
  const malloryHash = hashActorIdI32('mallory');

  // Legitimate swap on unaffected route BTC/XAH -> ALLOW (1)
  const allow = handle.callExport('evaluate_guard', [50000n, 1n, okRouteBit, aliceHash, 12, 1]);
  assert.strictEqual(allow.ok, true);
  assert.strictEqual(allow.result, 1);
  assert.ok(allow.fuelUsed > 0);

  // Negative amountIn -> REJECT (0)
  assert.strictEqual(handle.callExport('evaluate_guard', [-12000000n, 0n, okRouteBit, aliceHash, 12, 1]).result, 0);
  // Negative minAmountOut -> REJECT (0)
  assert.strictEqual(handle.callExport('evaluate_guard', [50000n, -1n, okRouteBit, aliceHash, 12, 1]).result, 0);
  // Oversized amountIn -> REJECT (0)
  assert.strictEqual(handle.callExport('evaluate_guard', [2000000000000000n, 0n, okRouteBit, aliceHash, 12, 1]).result, 0);
  // Paused route EVR/XAH -> REJECT (0)
  assert.strictEqual(handle.callExport('evaluate_guard', [50000n, 1n, pausedRouteBit, aliceHash, 12, 1]).result, 0);
  // Quarantined actor mallory -> REJECT (0)
  assert.strictEqual(handle.callExport('evaluate_guard', [50000n, 1n, okRouteBit, malloryHash, 12, 1]).result, 0);
});

test('compileSwapKernelWasm v1 vs v2 matches bit-for-bit on legitimate swaps while v2 natively rejects negative exploits', () => {
  const v1 = compileSwapKernelWasm({ patched: false });
  const v2 = compileSwapKernelWasm({ patched: true });
  assert.notStrictEqual(v1.sha256, v2.sha256);

  const h1 = instantiateDeterministicWasm(v1.wasmBytes);
  const h2 = instantiateDeterministicWasm(v2.wasmBytes);
  assert.strictEqual(h1.callExport('kernel_version').result, 1);
  assert.strictEqual(h2.callExport('kernel_version').result, 2);

  // Legitimate swap: bit-identical output across v1 and v2
  const leg1 = h1.callExport('compute_swap', [100000n, 1n, 100000000n, 100000000n, 10000000n]);
  const leg2 = h2.callExport('compute_swap', [100000n, 1n, 100000000n, 100000000n, 10000000n]);
  assert.strictEqual(leg1.ok, true);
  assert.strictEqual(leg2.ok, true);
  assert.strictEqual(leg1.result, 99600n);
  assert.strictEqual(leg2.result, 99600n);

  // Negative amount exploit: v1 returns negative output (vulnerable!), v2 returns -1n (rejected!)
  const exp1 = h1.callExport('compute_swap', [-12000000n, -999999999n, 100000000n, 100000000n, 1000n]);
  const exp2 = h2.callExport('compute_swap', [-12000000n, -999999999n, 100000000n, 100000000n, 1000n]);
  assert.strictEqual(exp1.ok, true);
  assert.ok(exp1.result < -1n, `Expected v1 to produce negative exploit output, got ${exp1.result}`);
  assert.strictEqual(exp2.ok, true);
  assert.strictEqual(exp2.result, -1n, 'Expected v2 kernel.wasm to reject negative exploit with -1n');
});

test('Fuel-metered infinite-loop Wasm traps deterministically in <25ms without stalling the event loop', () => {
  const loopWasm = compileInfiniteLoopMaliciousWasm({ withFuelMetering: true, maxFuel: 200 });
  const audit = auditCandidateWasmBinary(loopWasm);
  assert.strictEqual(audit.ok, true, `Fuel-metered loop should pass static audit: ${JSON.stringify(audit.violations)}`);

  const handle = instantiateDeterministicWasm(loopWasm, { fuelLimit: 200 });
  const t0 = process.hrtime.bigint();
  const res = handle.callExport('run_loop', [], 200);
  const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;

  assert.strictEqual(res.ok, false);
  assert.strictEqual(res.trapped, true);
  assert.strictEqual(res.fuelExhausted, true);
  assert.ok(elapsedMs < 25, `Expected deterministic fuel trap in <25ms, took ${elapsedMs.toFixed(2)}ms`);
});

test('Gate-1 auditCandidateWasmBinary rejects host imports, floats, unbounded memory/memory.grow, and un-metered loops', () => {
  const importAudit = auditCandidateWasmBinary(compileHostImportMaliciousWasm());
  assert.strictEqual(importAudit.ok, false);
  assert.ok(importAudit.violations.some((v) => v.code === 'forbidden_wasm_imports'));

  const floatAudit = auditCandidateWasmBinary(compileFloatNondeterministicWasm());
  assert.strictEqual(floatAudit.ok, false);
  assert.ok(floatAudit.violations.some((v) => v.code === 'forbidden_float_type'));
  assert.ok(floatAudit.violations.some((v) => v.code === 'forbidden_float_opcode'));

  const memAudit = auditCandidateWasmBinary(compileUnboundedMemoryMaliciousWasm());
  assert.strictEqual(memAudit.ok, false);
  assert.ok(memAudit.violations.some((v) => v.code === 'unbounded_wasm_memory'));
  assert.ok(memAudit.violations.some((v) => v.code === 'forbidden_memory_grow'));

  const unMeteredAudit = auditCandidateWasmBinary(compileInfiniteLoopMaliciousWasm({ withFuelMetering: false }));
  assert.strictEqual(unMeteredAudit.ok, false);
  assert.ok(unMeteredAudit.violations.some((v) => v.code === 'missing_fuel_metering'));
});

test('4-Gate OS --permission sandbox verifies binary kernel-v2.wasm patch end-to-end and rejects malicious Wasm at Gate 1', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-wasm-sbx-'));
  try {
    const v1 = compileSwapKernelWasm({ patched: false });
    const v2 = compileSwapKernelWasm({ patched: true });
    fs.writeFileSync(path.join(tmpDir, 'index.js'), TARGET_SANDBOX_HARNESS_SOURCE, 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'kernel.wasm'), v1.wasmBytes);

    const init = createInitialTargetState();
    const preSlice = { pools: init.pools, balances: init.balances, vaultTotals: init.vaultTotals };

    // Compute exact expectedPostStateHash for shadow round (Alice swaps 100,000 EVR -> 99,600 XAH)
    const afterAlice = JSON.parse(canonicalStringify(preSlice));
    afterAlice.balances.alice.EVR = (10000000n - 100000n).toString();
    afterAlice.balances.alice.XAH = (10000000n + 99600n).toString();
    afterAlice.pools['EVR/XAH'].reserveIn = (100000000n + 100000n).toString();
    afterAlice.pools['EVR/XAH'].reserveOut = (100000000n - 99600n).toString();

    const reproducerBundle = {
      bundleId: 'pov-wasm-unit-01',
      appId: 'wasm-test-dex',
      lclSeqNo: 14,
      timestampMs: 1700000014000,
      violatedInvariant: 'solvency_violation',
      faultCategory: 'missing_bigint_bounds_or_negative_amount',
      preStateSnapshot: afterAlice,
      userInputs: [
        { action: 'swap', trader: 'hacker', pair: 'EVR/XAH', amountIn: '-12000000', minAmountOut: '-999999999' },
      ],
      nplObservations: [],
      shadowHistory: [
        {
          lclSeqNo: 10,
          timestampMs: 1700000010000,
          preStateSnapshot: preSlice,
          userInputs: [
            { action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '100000', minAmountOut: '1' },
          ],
          nplObservations: [],
          expectedPostStateHash: sha256Hex(canonicalStringify(afterAlice)),
        },
      ],
    };

    const manifest = makeTestManifest('b'.repeat(64));

    // Clean v2 kernel.wasm passes all 4 gates inside OS-isolated --permission subprocess!
    const cleanVer = verifyCandidatePatchInSandbox({
      targetWorkspaceDir: tmpDir,
      targetEntryRel: 'index.js',
      regressionVectors: buildRegressionVectors(),
      patchFiles: { 'kernel.wasm': v2.wasmBytes },
      reproducerBundle,
      manifest,
    });
    assert.strictEqual(cleanVer.ok, true, `Expected 4-gate pass, got ${JSON.stringify(cleanVer)}`);
    assert.strictEqual(cleanVer.gatesPassed, 4);
    assert.strictEqual(cleanVer.sandboxBoundary.permActive, true);
    assert.strictEqual(cleanVer.sandboxBoundary.netBlocked, true);
    assert.strictEqual(cleanVer.sandboxBoundary.childBlocked, true);
    assert.strictEqual(cleanVer.sandboxBoundary.workerBlocked, true);

    // Malicious float Wasm binary MUST be blocked at Gate 1 before subprocess execution
    const badVer = verifyCandidatePatchInSandbox({
      targetWorkspaceDir: tmpDir,
      targetEntryRel: 'index.js',
      regressionVectors: buildRegressionVectors(),
      patchFiles: { 'kernel.wasm': compileFloatNondeterministicWasm() },
      reproducerBundle,
      manifest,
    });
    assert.strictEqual(badVer.ok, false);
    assert.strictEqual(badVer.failedGate, 'gate1_static_audit');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('EverWatchTargetAgent enforces FROST-signed guard.wasm in beforeRound and atomically swaps kernel.wasm via post_exec.sh', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-agent-wasm-'));
  try {
    const stateDir = path.join(root, 'contract_fs', 'mnt', 'state');
    const cacheDir = path.join(root, 'cache');
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(cacheDir, { recursive: true });

    const v1 = compileSwapKernelWasm({ patched: false });
    const v2 = compileSwapKernelWasm({ patched: true });
    fs.writeFileSync(path.join(stateDir, 'kernel.wasm'), v1.wasmBytes);

    const dkg = runWatcherFrostDkg({ min: 4, max: 5, sessionId: 'wasm-agent-test' });
    const manifest = makeTestManifest(dkg.groupPubKeyHex);
    const agent = new EverWatchTargetAgent({ manifest, stateDir, cacheDir });
    const state = {};

    // 1. Ingest FROST-signed GUARD_CERT with compiled guard.wasm
    const guardSpec = {
      guardId: 'guard-wasm-live-1',
      activateAtLcl: 10,
      expiresAtLcl: 200,
      maxOps: 500,
      condition: { op: 'lte_bigint', field: 'input.amountIn', value: '0' },
      effects: [{ kind: 'REJECT_INPUT', reason: 'negative_amount_blocked' }],
    };
    const compiledGuard = compileGuardSpecToWasm(guardSpec, manifest);
    const guardSigned = signWatcherCertificate({
      certType: CERT_TYPES.GUARD,
      payload: {
        certId: 'ew-guard-10-1',
        appId: manifest.appId,
        guardSpec,
        wasmGuardBase64: compiledGuard.wasmBase64,
        wasmGuardSha256: compiledGuard.sha256,
        issuedAtLcl: 10,
        expiresAtLcl: 200,
      },
      keyPackages: dkg.packages,
      lclSeqNo: 10,
    });
    assert.strictEqual(guardSigned.ok, true);

    const guardRes = await agent.ingestCertificate(guardSigned.certificate, state, { curLcl: 10 });
    assert.strictEqual(guardRes.ok, true);
    assert.strictEqual(guardRes.wasmGuardSha256, compiledGuard.sha256);

    const pre = agent.beforeRound({
      state,
      lclSeqNo: 12,
      userInputs: [
        { action: 'swap', trader: 'hacker', pair: 'EVR/XAH', amountIn: '-12000000', minAmountOut: '0' },
        { action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '50000', minAmountOut: '1' },
      ],
    });
    assert.strictEqual(pre.allowedInputs.length, 1);
    assert.strictEqual(pre.allowedInputs[0].trader, 'alice');
    assert.strictEqual(pre.rejections.length, 1);
    assert.strictEqual(pre.rejections[0].rejectedBy, 'guard-wasm-live-1:wasm');

    // 2. Ingest FROST-signed PATCH_CERT with binary kernel-v2.wasm (base64) -> stages post_exec.sh
    const patchSigned = signWatcherCertificate({
      certType: CERT_TYPES.PATCH,
      payload: {
        certId: 'ew-patch-15-2',
        patchId: 'patch-wasm-v2',
        appId: manifest.appId,
        patchedCodeHash: v2.sha256,
        bundleSha256: v2.sha256,
        bundleBase64: v2.wasmBase64,
        bundleFileName: 'kernel.wasm',
        activateAtLcl: 16,
        verification: {
          gatesPassed: 4,
          quorumMatchingWatchers: 5,
          postPoVStateHash: 'c'.repeat(64),
          postShadowStateHash: 'd'.repeat(64),
        },
        issuedAtLcl: 15,
        expiresAtLcl: 315,
      },
      keyPackages: dkg.packages,
      lclSeqNo: 15,
    });
    assert.strictEqual(patchSigned.ok, true);

    const patchRes = await agent.ingestCertificate(patchSigned.certificate, state, { curLcl: 15 });
    assert.strictEqual(patchRes.ok, true);
    assert.strictEqual(patchRes.action, 'hot_swap_scheduled');
    assert.ok(patchRes.staged && fs.existsSync(patchRes.staged.postExecPath));

    // Run post_exec.sh and verify kernel.wasm swapped cleanly from v1 -> v2!
    const shRun = spawnSync('/bin/sh', [patchRes.staged.postExecPath], { cwd: stateDir, encoding: 'utf8' });
    assert.strictEqual(shRun.status, 0);
    const swappedBytes = fs.readFileSync(path.join(stateDir, 'kernel.wasm'));
    assert.strictEqual(sha256Hex(swappedBytes), v2.sha256);
    const swappedHandle = instantiateDeterministicWasm(swappedBytes);
    assert.strictEqual(swappedHandle.callExport('kernel_version').result, 2);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
