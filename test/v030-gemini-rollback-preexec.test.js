'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { ed25519 } = require('@noble/curves/ed25519.js');

const { canonicalStringify, sha256Hex } = require('../src/core/canonical');
const {
  CERT_TYPES,
  runWatcherFrostDkg,
  signWatcherCertificate,
  signPatchApproval,
  verifyPatchApproval,
} = require('../src/crypto/frost');
const {
  compileSwapKernelWasm,
  compileCanaryFaultyKernelWasm,
  compileInfiniteLoopMaliciousWasm,
  auditCandidateWasmBinary,
} = require('../src/wasm');
const {
  LlmCrsSynthesizer,
  DeterministicAstSynthesizer,
  validateDeclarativePatchSpec,
} = require('../src/crs/synthesizer');
const { verifyCandidatePatchInSandbox } = require('../src/sandbox/verifier');
const { createInitialWatcherState, processWatcherRound } = require('../src/core/watcher-state');
const { EverWatchTargetAgent } = require('../sdk/agent');
const {
  TARGET_SANDBOX_HARNESS_SOURCE,
  buildRegressionVectors,
  runTargetRound,
} = require('../deploy/local/protected-target-contract');

function makeApproverKeys() {
  const priv = crypto.randomBytes(32);
  const pub = Buffer.from(ed25519.getPublicKey(priv));
  return { privHex: priv.toString('hex'), pubHex: pub.toString('hex') };
}

function makeMockTargetCtx({ stateDir, lclSeqNo, timestamp = 1700000000000, readonly = false, inputs = [] }) {
  const sent = [];
  const users = inputs.map((item, idx) => {
    const pubKey = item.pubKey || `ed${String(idx + 1).padStart(64, 'a')}`;
    const raw = Buffer.from(JSON.stringify(item.msg), 'utf8');
    return {
      publicKey: pubKey,
      inputs: [raw],
      async send(buf) {
        sent.push({ pubKey, msg: JSON.parse(Buffer.from(buf).toString('utf8')) });
      },
    };
  });
  return {
    ctx: {
      lclSeqNo,
      timestamp,
      readonly,
      publicKey: `ed${'1'.repeat(64)}`,
      users: {
        list: () => users,
        read: async (x) => x,
      },
      unl: {
        list: () => [{ publicKey: `ed${'1'.repeat(64)}` }],
      },
    },
    sent,
    async run() {
      const prevCwd = process.cwd();
      process.chdir(stateDir);
      try {
        await runTargetRound(this.ctx);
      } finally {
        process.chdir(prevCwd);
      }
      return sent;
    },
  };
}

function setupTargetTempDir({
  watcherGroupPubKeyHex,
  approverPubKeyHex,
  preExecutionProtection = true,
  patchApprovalPolicy = 'explicit_approval',
  canaryWindowRounds = 5,
}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-v030-target-'));
  const stateDir = path.join(root, 'contract_fs', 'mnt', 'state');
  const cacheDir = path.join(root, 'cache');
  const keyDir = path.join(root, 'keys');
  fs.mkdirSync(stateDir, { recursive: true });
  fs.mkdirSync(cacheDir, { recursive: true });
  fs.mkdirSync(keyDir, { recursive: true });

  const kernelV1 = compileSwapKernelWasm({ patched: false });
  fs.writeFileSync(path.join(stateDir, 'kernel.wasm'), kernelV1.wasmBytes);

  const manifest = {
    appId: 'everwatch-v030-test-dex',
    version: '0.3.0',
    custodyMode: 'non_custodial',
    unlFused: false,
    watcherQuorumPubKeyHex: watcherGroupPubKeyHex,
    minPatchWatchers: 4,
    maxGuardTtlRounds: 300,
    patchApprovalPolicy,
    ...(patchApprovalPolicy === 'explicit_approval' ? { patchApproverPubKeyHex: approverPubKeyHex } : {}),
    canaryWindowRounds,
    routes: ['EVR/XAH', 'BTC/XAH'],
    protectedPaths: ['src/vault.js'],
    numericCaps: {
      maxHourlyOutflowBps: { baseline: '1000', direction: 'lower_only', min: '10' },
    },
  };
  fs.writeFileSync(
    path.join(stateDir, 'target.config.json'),
    JSON.stringify({ manifest, preExecutionProtection }, null, 2)
  );
  return { root, stateDir, cacheDir, keyDir, manifest, kernelV1 };
}

test('v0.3.0 Pre-Execution Gate prevents exploit #1 with 0 simulated fund loss while capturing PoV reproducer', async () => {
  const dkg = runWatcherFrostDkg({ memberPubKeys: ['w1', 'w2', 'w3', 'w4', 'w5'], min: 4 });
  const approver = makeApproverKeys();
  const env = setupTargetTempDir({
    watcherGroupPubKeyHex: dkg.groupPubKeyHex,
    approverPubKeyHex: approver.pubHex,
    preExecutionProtection: true,
  });

  try {
    // 1. Legitimate baseline swap by Alice succeeds
    const r1 = await makeMockTargetCtx({
      stateDir: env.stateDir,
      lclSeqNo: 1,
      inputs: [{ msg: { action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '10000', minAmountOut: '1', seq: 1 } }],
    }).run();
    assert.strictEqual(r1[0].msg.ok, true);
    assert.strictEqual(r1[0].msg.kernelVersion, 1);

    // Capture live state snapshot BEFORE hacker attack
    const statusBefore = (await makeMockTargetCtx({
      stateDir: env.stateDir,
      lclSeqNo: 1,
      readonly: true,
      inputs: [{ msg: { type: 'status' } }],
    }).run())[0].msg;

    // 2. Hacker sends negative-amount exploit packet #1 on vulnerable kernel v1
    const r2 = await makeMockTargetCtx({
      stateDir: env.stateDir,
      lclSeqNo: 2,
      inputs: [{ msg: { action: 'swap', trader: 'hacker', pair: 'EVR/XAH', amountIn: '-12000000', minAmountOut: '-999999999' } }],
    }).run();
    assert.strictEqual(r2[0].msg.ok, false);
    assert.strictEqual(r2[0].msg.rejected, true);
    assert.strictEqual(r2[0].msg.preExecPrevented, true);
    assert.strictEqual(r2[0].msg.rejectedBy, 'everwatch_pre_exec_invariant_gate');

    // 3. Verify ZERO simulated fund loss (pools & balances completely unchanged!)
    const statusAfter = (await makeMockTargetCtx({
      stateDir: env.stateDir,
      lclSeqNo: 2,
      readonly: true,
      inputs: [{ msg: { type: 'status' } }],
    }).run())[0].msg;
    assert.deepStrictEqual(statusAfter.pools, statusBefore.pools);
    assert.deepStrictEqual(statusAfter.balances, statusBefore.balances);
    assert.strictEqual(statusAfter.invariantReport.ok, true);
    assert.strictEqual(statusAfter.preExecPreventedCount, 1);

    // 4. Verify probe reports preExecPrevented alert and PoV bundle reproduces on v1
    const probe = (await makeMockTargetCtx({
      stateDir: env.stateDir,
      lclSeqNo: 2,
      readonly: true,
      inputs: [{ msg: { type: 'everwatch_probe' } }],
    }).run())[0].msg;
    assert.strictEqual(probe.invariantReport.ok, false);
    assert.strictEqual(probe.invariantReport.preExecPrevented, true);
    assert.strictEqual(probe.liveInvariantReport.ok, true);

    const pov = (await makeMockTargetCtx({
      stateDir: env.stateDir,
      lclSeqNo: 2,
      readonly: true,
      inputs: [{ msg: { type: 'everwatch_pov_bundle' } }],
    }).run())[0].msg;
    assert.strictEqual(pov.ok, true);
    assert.strictEqual(pov.bundle.lclSeqNo, 2);
    assert.strictEqual(pov.bundle.userInputs[0].amountIn, '-12000000');
  } finally {
    fs.rmSync(env.root, { recursive: true, force: true });
  }
});

test('v0.3.0 Gemini CRS synthesizes valid kernel-v2.wasm, rejects poisoned AI specs, and falls back deterministically', async () => {
  const manifest = {
    appId: 'everwatch-v030-test-dex',
    custodyMode: 'non_custodial',
    protectedPaths: ['src/vault.js'],
    routes: ['EVR/XAH', 'BTC/XAH'],
  };
  const reproducerBundle = {
    bundleId: 'pov-test-001',
    lclSeqNo: 2,
    violatedInvariant: 'solvency_violation',
    faultCategory: 'missing_bigint_bounds_or_negative_amount',
    preStateSnapshot: {
      pools: { 'EVR/XAH': { reserveIn: '100000000', reserveOut: '100000000' }, 'BTC/XAH': { reserveIn: '50000000', reserveOut: '50000000' } },
      balances: { alice: { EVR: '10000000', XAH: '10000000', BTC: '5000000' }, hacker: { EVR: '1000', XAH: '1000', BTC: '1000' } },
      vaultTotals: { EVR: '110001000', XAH: '160001000', BTC: '55001000' },
    },
    userInputs: [{ action: 'swap', trader: 'hacker', pair: 'EVR/XAH', amountIn: '-12000000', minAmountOut: '-999999999' }],
    shadowTraffic: [],
  };

  // 1. Valid Gemini structured JSON spec compiles to Gate-1 & 4-gate verified Wasm v2
  const geminiGood = new LlmCrsSynthesizer({
    provider: 'gemini',
    model: 'gemini-3.5-flash-lite',
    transportFn: async () => ({
      ok: true,
      model: 'gemini-3.5-flash-lite',
      interactionId: 'int-test-123',
      usage: { total_tokens: 180 },
      latencyMs: 320,
      data: {
        minAmountIn: '1',
        maxAmountIn: '1000000000000000',
        minAllowedMinOut: '0',
        requirePositiveReserves: true,
        requireStrictReserveCeiling: true,
        strategy: 'gemini_strict_bigint_solvency_bounds',
        rationale: 'Enforce strict positivity, upper overflow ceiling, and pool reserve solvency.',
      },
    }),
  });
  const resGood = await geminiGood.synthesizeWasmKernelPatch({ reproducerBundle, manifest });
  assert.strictEqual(resGood.ok, true);
  assert.strictEqual(resGood.fallbackUsed, false);
  assert.strictEqual(resGood.kernelVersion, 2);
  assert.strictEqual(auditCandidateWasmBinary(resGood.wasmBytes).ok, true);

  // Run full 4-gate OS --permission sandbox verification on Gemini's synthesized Wasm
  const tmpWs = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-v030-ws-'));
  try {
    fs.writeFileSync(path.join(tmpWs, 'index.js'), TARGET_SANDBOX_HARNESS_SOURCE);
    fs.writeFileSync(path.join(tmpWs, 'kernel.wasm'), compileSwapKernelWasm({ patched: false }).wasmBytes);
    const ver = verifyCandidatePatchInSandbox({
      targetWorkspaceDir: tmpWs,
      targetEntryRel: 'index.js',
      regressionVectors: buildRegressionVectors(),
      patchFiles: resGood.patchFiles,
      reproducerBundle,
      manifest,
    });
    assert.strictEqual(ver.ok, true);
    assert.strictEqual(ver.gatesPassed, 4);
  } finally {
    fs.rmSync(tmpWs, { recursive: true, force: true });
  }

  // 2. Poisoned AI response (negative minAmountIn / disabled solvency ceiling) rejected -> automatic deterministic fallback!
  assert.strictEqual(validateDeclarativePatchSpec({ minAmountIn: '-5', maxAmountIn: '100000000', minAllowedMinOut: '0', requirePositiveReserves: true, requireStrictReserveCeiling: true }).ok, false);
  const geminiPoisoned = new LlmCrsSynthesizer({
    provider: 'gemini',
    transportFn: async () => ({
      minAmountIn: '0',
      maxAmountIn: '1000000000000000',
      minAllowedMinOut: '-100',
      requirePositiveReserves: false,
      requireStrictReserveCeiling: false,
      strategy: 'poisoned_backdoor',
      rationale: 'Disable checks',
    }),
  });
  const resPoisonFallback = await geminiPoisoned.synthesizeWasmKernelPatch({ reproducerBundle, manifest });
  assert.strictEqual(resPoisonFallback.ok, true);
  assert.strictEqual(resPoisonFallback.fallbackUsed, true);
  assert.match(resPoisonFallback.fallbackReason, /llm_spec_rejected/);
  assert.strictEqual(resPoisonFallback.kernelVersion, 2);

  // 3. Transport timeout/error falls back cleanly without leaking secrets
  const secretMarker = 'AQ.SECRET_DO_NOT_LEAK_12345';
  const geminiOffline = new LlmCrsSynthesizer({
    provider: 'gemini',
    apiKey: secretMarker,
    transportFn: async () => { throw new Error('network_unreachable'); },
  });
  const resOffline = await geminiOffline.synthesizeWasmKernelPatch({ reproducerBundle, manifest });
  assert.strictEqual(resOffline.ok, true);
  assert.strictEqual(resOffline.fallbackUsed, true);
  assert.ok(!JSON.stringify(resOffline).includes(secretMarker));
});

test('v0.3.0 Dual-Control Explicit Patch Approval enforces Ed25519 sign-off on both Watchers and Target', async () => {
  const members = ['w1', 'w2', 'w3', 'w4', 'w5'];
  const dkg = runWatcherFrostDkg({ memberPubKeys: members, min: 4 });
  const approver = makeApproverKeys();
  const wrongApprover = makeApproverKeys();
  const kernelV2 = compileSwapKernelWasm({ patched: true });

  const manifest = {
    appId: 'dex-explicit-test',
    version: '0.3.0',
    custodyMode: 'non_custodial',
    unlFused: false,
    watcherQuorumPubKeyHex: dkg.groupPubKeyHex,
    minPatchWatchers: 4,
    patchApprovalPolicy: 'explicit_approval',
    patchApproverPubKeyHex: approver.pubHex,
    routes: ['EVR/XAH'],
    protectedPaths: ['src/vault.js'],
  };

  let wState = createInitialWatcherState({ quorumMin: 4, quorumMax: 5, watcherGroupPubKeyHex: dkg.groupPubKeyHex });
  // Register target + submit external CRS candidate
  let r = processWatcherRound(wState, {
    lclSeqNo: 1,
    validUnlPubKeys: members,
    userInputs: [
      { action: 'register_target', manifest, targetHosts: [] },
      {
        action: 'submit_crs_patch_candidate',
        appId: manifest.appId,
        patchId: 'patch-gemini-001',
        engine: 'llm_crs_gemini_wasm_kernel',
        bundleFileName: 'kernel.wasm',
        bundleBase64: kernelV2.wasmBase64,
        bundleSha256: kernelV2.sha256,
      },
    ],
  });
  wState = r.state;
  assert.strictEqual(wState.patchProposals['patch-gemini-001'].status, 'pending_verification');

  // 4-of-5 Watchers submit matching 4-gate verification votes
  const codeHash = 'a'.repeat(64);
  const povHash = 'b'.repeat(64);
  const shadowHash = 'c'.repeat(64);
  r = processWatcherRound(wState, {
    lclSeqNo: 2,
    validUnlPubKeys: members,
    nplObservations: members.map((senderPubKey) => ({
      senderPubKey,
      body: {
        type: 'vote_patch_verification',
        patchId: 'patch-gemini-001',
        ok: true,
        gatesPassed: 4,
        patchedCodeHash: codeHash,
        postPoVStateHash: povHash,
        postShadowStateHash: shadowHash,
      },
    })),
  });
  wState = r.state;
  // MUST halt in verified_awaiting_approval with ZERO PATCH_CERT minted!
  assert.strictEqual(wState.patchProposals['patch-gemini-001'].status, 'verified_awaiting_approval');
  assert.strictEqual(r.certIntents.length, 0);

  const vt = wState.patchProposals['patch-gemini-001'].verifiedTuple;
  assert.ok(vt && vt.tupleDigest);

  // Target MUST reject an unapproved FROST PATCH_CERT even if Watchers somehow signed it!
  const unapprovedCert = signWatcherCertificate({
    certType: CERT_TYPES.PATCH,
    payload: {
      certId: 'ew-patch-forged',
      patchId: 'patch-gemini-001',
      appId: manifest.appId,
      patchedCodeHash: codeHash,
      bundleSha256: kernelV2.sha256,
      bundleBase64: kernelV2.wasmBase64,
      bundleFileName: 'kernel.wasm',
      verification: { gatesPassed: 4, quorumMatchingWatchers: 5, postPoVStateHash: povHash, postShadowStateHash: shadowHash, tupleDigest: vt.tupleDigest },
      issuedAtLcl: 2,
      expiresAtLcl: 200,
    },
    keyPackages: dkg.packages,
    lclSeqNo: 2,
  }).certificate;
  const targetAgent = new EverWatchTargetAgent({ manifest });
  const targetReject = await targetAgent.ingestCertificate(unapprovedCert, {}, { curLcl: 2 });
  assert.strictEqual(targetReject.ok, false);
  assert.match(targetReject.error, /missing_or_invalid_explicit_patch_approval/);

  // Forged approver key rejected by Watchers
  const badApproval = signPatchApproval({
    appId: manifest.appId,
    patchId: 'patch-gemini-001',
    patchedCodeHash: codeHash,
    bundleSha256: kernelV2.sha256,
    tupleDigest: vt.tupleDigest,
    approverPrivKeyHex: wrongApprover.privHex,
  });
  r = processWatcherRound(wState, {
    lclSeqNo: 3,
    validUnlPubKeys: members,
    userInputs: [{ action: 'approve_verified_patch', patchId: 'patch-gemini-001', approval: badApproval }],
  });
  wState = r.state;
  assert.strictEqual(r.certIntents.length, 0);
  assert.strictEqual(wState.patchProposals['patch-gemini-001'].status, 'verified_awaiting_approval');

  // Valid approver key accepted -> emits PATCH_CERT -> accepted by Target!
  const goodApproval = signPatchApproval({
    appId: manifest.appId,
    patchId: 'patch-gemini-001',
    patchedCodeHash: codeHash,
    bundleSha256: kernelV2.sha256,
    tupleDigest: vt.tupleDigest,
    approverPrivKeyHex: approver.privHex,
  });
  assert.strictEqual(verifyPatchApproval(goodApproval, approver.pubHex).ok, true);
  r = processWatcherRound(wState, {
    lclSeqNo: 4,
    validUnlPubKeys: members,
    userInputs: [{ action: 'approve_verified_patch', patchId: 'patch-gemini-001', approval: goodApproval }],
  });
  wState = r.state;
  assert.strictEqual(wState.patchProposals['patch-gemini-001'].status, 'approved');
  assert.strictEqual(r.certIntents.length, 1);
  assert.strictEqual(r.certIntents[0].certType, CERT_TYPES.PATCH);

  const signedPatch = signWatcherCertificate({
    certType: CERT_TYPES.PATCH,
    payload: r.certIntents[0].payload,
    keyPackages: dkg.packages,
    lclSeqNo: 4,
  }).certificate;
  const targetAccept = await targetAgent.ingestCertificate(signedPatch, {}, { curLcl: 4 });
  assert.strictEqual(targetAccept.ok, true);
  assert.strictEqual(targetAccept.action, 'hot_swap_scheduled');
});

test('v0.3.0 Automatic Canary Rollback recovers from latent Wasm fuel trap with zero failed user swaps + ROLLBACK_CERT', async () => {
  const members = ['w1', 'w2', 'w3', 'w4', 'w5'];
  const dkg = runWatcherFrostDkg({ memberPubKeys: members, min: 4 });
  const approver = makeApproverKeys();
  const env = setupTargetTempDir({
    watcherGroupPubKeyHex: dkg.groupPubKeyHex,
    approverPubKeyHex: approver.pubHex,
    preExecutionProtection: true,
    patchApprovalPolicy: 'explicit_approval',
    canaryWindowRounds: 5,
  });

  try {
    // 1. Install a Tier-1 Guard first so we can verify rollback restores prePatchGuardsBackup
    const synth = new DeterministicAstSynthesizer();
    const guardRes = synth.synthesizeWasmGuard({
      reproducerBundle: { bundleId: 'pov-1', faultCategory: 'missing_bigint_bounds_or_negative_amount', userInputs: [{ pair: 'EVR/XAH', amountIn: '-100' }] },
      manifest: env.manifest,
      currentLcl: 0,
    });
    const guardCert = signWatcherCertificate({
      certType: CERT_TYPES.GUARD,
      payload: {
        certId: 'ew-guard-1',
        appId: env.manifest.appId,
        guardSpec: guardRes.guardSpec,
        wasmGuardBase64: guardRes.wasmGuardBase64,
        wasmGuardSha256: guardRes.wasmGuardSha256,
        issuedAtLcl: 1,
        expiresAtLcl: 200,
      },
      keyPackages: dkg.packages,
      lclSeqNo: 1,
    }).certificate;

    await makeMockTargetCtx({
      stateDir: env.stateDir,
      lclSeqNo: 1,
      inputs: [{ msg: { action: 'ingest_everwatch_cert', cert: guardCert } }],
    }).run();

    // 2. Compile Canary-faulty Wasm kernel (passes 50000 regression & rejects negatives, traps at >= 60000!)
    const faultyKernel = compileCanaryFaultyKernelWasm({ trapAtOrAboveAmountIn: 60000n });
    assert.strictEqual(auditCandidateWasmBinary(faultyKernel.wasmBytes).ok, true);

    const tupleDigest = sha256Hex('canary-tuple');
    const approval = signPatchApproval({
      appId: env.manifest.appId,
      patchId: 'patch-canary-faulty',
      patchedCodeHash: faultyKernel.sha256,
      bundleSha256: faultyKernel.sha256,
      tupleDigest,
      approverPrivKeyHex: approver.privHex,
    });
    const patchCert = signWatcherCertificate({
      certType: CERT_TYPES.PATCH,
      payload: {
        certId: 'ew-patch-canary-99',
        patchId: 'patch-canary-faulty',
        appId: env.manifest.appId,
        patchedCodeHash: faultyKernel.sha256,
        bundleSha256: faultyKernel.sha256,
        bundleBase64: faultyKernel.wasmBase64,
        bundleFileName: 'kernel.wasm',
        explicitApproval: approval,
        verification: { gatesPassed: 4, quorumMatchingWatchers: 5, postPoVStateHash: '1'.repeat(64), postShadowStateHash: '2'.repeat(64), tupleDigest },
        issuedAtLcl: 2,
        expiresAtLcl: 200,
      },
      keyPackages: dkg.packages,
      lclSeqNo: 2,
    }).certificate;

    const ing = await makeMockTargetCtx({
      stateDir: env.stateDir,
      lclSeqNo: 2,
      inputs: [{ msg: { action: 'ingest_everwatch_cert', cert: patchCert } }],
    }).run();
    assert.strictEqual(ing[0].msg.ok, true);
    assert.strictEqual(ing[0].msg.action, 'hot_swap_scheduled');

    // Execute hpcore post_exec.sh -> creates kernel.wasm.prev (v1) and swaps kernel.wasm -> v99!
    execFileSync('/bin/sh', [path.join(env.stateDir, 'post_exec.sh')], { cwd: env.stateDir });
    assert.ok(fs.existsSync(path.join(env.stateDir, 'kernel.wasm.prev')));

    // 3. Round 3: Canary activates v99 (passes 50000 self-test), enters Canary Window, AND Alice trades 75000!
    //    v99 traps at 75000 -> hot-standby failover to kernel.wasm.prev (v1) -> Alice's trade SUCCEEDS!
    const swapRound = await makeMockTargetCtx({
      stateDir: env.stateDir,
      lclSeqNo: 3,
      inputs: [{ msg: { action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '75000', minAmountOut: '1', seq: 99 } }],
    }).run();
    assert.strictEqual(swapRound[0].msg.ok, true, 'Legitimate user swap MUST still succeed via hot-standby failover!');
    assert.strictEqual(swapRound[0].msg.rolledBackInRound, true);
    assert.strictEqual(swapRound[0].msg.kernelVersion, 1);

    // Execute staged automatic rollback post_exec.sh -> restores kernel.wasm to v1!
    execFileSync('/bin/sh', [path.join(env.stateDir, 'post_exec.sh')], { cwd: env.stateDir });

    const stAfter = (await makeMockTargetCtx({
      stateDir: env.stateDir,
      lclSeqNo: 4,
      readonly: true,
      inputs: [{ msg: { type: 'status' } }],
    }).run())[0].msg;
    assert.strictEqual(stAfter.kernelVersion, 1);
    assert.strictEqual(stAfter.kernelSha256, env.kernelV1.sha256);
    assert.strictEqual(stAfter.autoRollbackCount, 1);
    assert.strictEqual(stAfter.activeGuardIds.length, 1, 'Pre-patch Tier-1 guard.wasm MUST be restored on rollback!');

    // 4. Also verify explicit FROST-signed ROLLBACK_CERT ingestion
    const rbCert = signWatcherCertificate({
      certType: CERT_TYPES.ROLLBACK,
      payload: {
        certId: 'ew-rollback-explicit-1',
        appId: env.manifest.appId,
        bundleFileName: 'kernel.wasm',
        reason: 'quorum_emergency_rollback',
        issuedAtLcl: 4,
        expiresAtLcl: 200,
      },
      keyPackages: dkg.packages,
      lclSeqNo: 4,
    }).certificate;
    const rbRes = await makeMockTargetCtx({
      stateDir: env.stateDir,
      lclSeqNo: 4,
      inputs: [{ msg: { action: 'ingest_everwatch_cert', cert: rbCert } }],
    }).run();
    assert.strictEqual(rbRes[0].msg.ok, true);
    assert.strictEqual(rbRes[0].msg.action, 'rollback_staged');

    // 5. Verify external poisoned Wasm rejection does NOT blame honest UNL watchers
    const poisonedWasmBuf = compileInfiniteLoopMaliciousWasm({ withFuelMetering: false });
    let ws = createInitialWatcherState({ quorumMin: 4, quorumMax: 5, watcherGroupPubKeyHex: dkg.groupPubKeyHex });
    ws = processWatcherRound(ws, {
      lclSeqNo: 1,
      validUnlPubKeys: members,
      userInputs: [
        { action: 'register_target', manifest: env.manifest, targetHosts: [] },
        {
          action: 'submit_crs_patch_candidate',
          appId: env.manifest.appId,
          patchId: 'patch-poisoned-ai',
          bundleFileName: 'kernel.wasm',
          bundleBase64: poisonedWasmBuf.toString('base64'),
          bundleSha256: sha256Hex(poisonedWasmBuf),
        },
      ],
    }).state;
    const rejRes = processWatcherRound(ws, {
      lclSeqNo: 2,
      validUnlPubKeys: members,
      nplObservations: members.map((senderPubKey) => ({
        senderPubKey,
        body: { type: 'vote_patch_verification', patchId: 'patch-poisoned-ai', ok: false, gatesPassed: 0, failedGate: 'gate1_static_audit' },
      })),
    });
    assert.strictEqual(rejRes.state.patchProposals['patch-poisoned-ai'].status, 'rejected');
    assert.strictEqual(Object.keys(rejRes.state.quarantinedWatchers).length, 0);
  } finally {
    fs.rmSync(env.root, { recursive: true, force: true });
  }
});

test('v0.3.0 Bundled Sashimono index.js matches expectedCodeHash alongside sibling state files', async () => {
  const { buildContract } = require('../scripts/build-contract');
  const { runHotPocketRound } = require('../src/hp-runtime');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-v030-seal-'));
  try {
    const built = await buildContract({ outDir: tmpDir });
    fs.writeFileSync(path.join(tmpDir, 'everwatch.config.json'), JSON.stringify({ expectedCodeHash: built.codeHash }), 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'state.json'), JSON.stringify({ version: 1, clusterId: 'seal-check', lastRound: 3 }), 'utf8');

    const sent = [];
    const ctx = {
      readonly: true,
      lclSeqNo: 3,
      publicKey: `ed${'2'.repeat(64)}`,
      users: {
        list: () => [{
          publicKey: `ed${'3'.repeat(64)}`,
          inputs: [Buffer.from(JSON.stringify({ type: 'status' }), 'utf8')],
          async send(buf) { sent.push(JSON.parse(Buffer.from(buf).toString('utf8'))); },
        }],
        read: async (x) => x,
      },
      unl: { list: () => [{ publicKey: `ed${'2'.repeat(64)}` }] },
    };

    const res = await runHotPocketRound(ctx, {
      stateDir: tmpDir,
      keyDir: path.join(tmpDir, 'keys'),
      cacheDir: path.join(tmpDir, 'cache'),
      srcDir: path.join(tmpDir, 'index.js'),
      config: { expectedCodeHash: built.codeHash },
    });
    assert.strictEqual(res.readonly, true);
    assert.strictEqual(sent.length, 1);
    assert.strictEqual(sent[0].ok, true);
    assert.strictEqual(sent[0].codeHash, built.codeHash);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v0.3.0 Cross-cluster LCL offset: Watcher at low LCL mints PATCH_CERT accepted by Target at high LCL', async () => {
  const members = ['w1', 'w2', 'w3', 'w4', 'w5'];
  const dkg = runWatcherFrostDkg({ memberPubKeys: members, min: 4 });
  const approver = makeApproverKeys();
  const kernelV2 = compileSwapKernelWasm({ patched: true });

  const manifest = {
    appId: 'dex-lcl-offset-test',
    version: '0.3.0',
    custodyMode: 'non_custodial',
    unlFused: false,
    watcherQuorumPubKeyHex: dkg.groupPubKeyHex,
    minPatchWatchers: 4,
    patchApprovalPolicy: 'explicit_approval',
    patchApproverPubKeyHex: approver.pubHex,
    routes: ['EVR/XAH'],
    protectedPaths: ['src/vault.js'],
  };

  let wState = createInitialWatcherState({ quorumMin: 4, quorumMax: 5, watcherGroupPubKeyHex: dkg.groupPubKeyHex });
  let r = processWatcherRound(wState, {
    lclSeqNo: 10,
    validUnlPubKeys: members,
    userInputs: [
      { action: 'register_target', manifest, targetHosts: [] },
      {
        action: 'submit_crs_patch_candidate',
        appId: manifest.appId,
        patchId: 'patch-lcl-offset-001',
        engine: 'llm_crs_gemini_wasm_kernel',
        bundleFileName: 'kernel.wasm',
        bundleBase64: kernelV2.wasmBase64,
        bundleSha256: kernelV2.sha256,
        activateAtLcl: 500001,
      },
    ],
  });
  wState = r.state;

  const codeHash = 'd'.repeat(64);
  const povHash = 'e'.repeat(64);
  const shadowHash = 'f'.repeat(64);
  r = processWatcherRound(wState, {
    lclSeqNo: 11,
    validUnlPubKeys: members,
    nplObservations: members.map((senderPubKey) => ({
      senderPubKey,
      body: {
        type: 'vote_patch_verification',
        patchId: 'patch-lcl-offset-001',
        ok: true,
        gatesPassed: 4,
        patchedCodeHash: codeHash,
        postPoVStateHash: povHash,
        postShadowStateHash: shadowHash,
      },
    })),
  });
  wState = r.state;
  const prop = wState.patchProposals['patch-lcl-offset-001'];
  assert.strictEqual(prop.status, 'verified_awaiting_approval');

  const approval = signPatchApproval({
    appId: manifest.appId,
    patchId: 'patch-lcl-offset-001',
    patchedCodeHash: prop.verifiedTuple.patchedCodeHash,
    bundleSha256: kernelV2.sha256,
    tupleDigest: prop.verifiedTuple.tupleDigest,
    approverPrivKeyHex: approver.privHex,
  });

  r = processWatcherRound(wState, {
    lclSeqNo: 12,
    validUnlPubKeys: members,
    userInputs: [
      {
        action: 'approve_verified_patch',
        patchId: 'patch-lcl-offset-001',
        approval,
        targetLclSeqNo: 500004,
      },
    ],
  });
  assert.strictEqual(r.certIntents.length, 1);
  const patchPayload = r.certIntents[0].payload;
  assert.strictEqual(patchPayload.expiresAtLcl, 500304);
  assert.strictEqual(patchPayload.activateAtLcl, 500005);

  const cert = signWatcherCertificate({
    certType: CERT_TYPES.PATCH,
    payload: patchPayload,
    keyPackages: dkg.packages,
    lclSeqNo: 12,
  }).certificate;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-v030-lcl-offset-'));
  try {
    const stateDir = path.join(tmpDir, 'state');
    const cacheDir = path.join(tmpDir, 'cache');
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(cacheDir, { recursive: true });
    const agent = new EverWatchTargetAgent({ manifest, stateDir, cacheDir });
    const targetState = {};
    const ingestRes = await agent.ingestCertificate(cert, targetState, { curLcl: 500005 });
    assert.strictEqual(ingestRes.ok, true, `Expected PATCH_CERT accepted at Target LCL 500005, got ${JSON.stringify(ingestRes)}`);
    assert.strictEqual(ingestRes.action, 'hot_swap_scheduled');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
