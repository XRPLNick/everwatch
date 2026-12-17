'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { auditCandidatePatch } = require('../src/sandbox/static-audit');
const { verifyCandidatePatchInSandbox } = require('../src/sandbox/verifier');
const { EvernodeSandboxLeaser } = require('../src/sandbox/evernode-lease-runner');
const { DeterministicAstSynthesizer, LlmCrsSynthesizer } = require('../src/crs/synthesizer');
const { createSuperDexManifest, SUPERDEX_SANDBOX_TARGET_SOURCE } = require('../src/adapters/superdex');
const { canonicalStringify, sha256Hex } = require('../src/core/canonical');

function makeSuperDexFixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-sd-fix-'));
  fs.writeFileSync(path.join(dir, 'index.js'), SUPERDEX_SANDBOX_TARGET_SOURCE, 'utf8');
  const mod = require(path.join(dir, 'index.js'));

  const baseState = {
    lastRound: 1,
    vaultTotals: { EVR: '20001000', XAH: '20000000' },
    balances: { alice: { EVR: '10000000', XAH: '10000000' }, hacker: { EVR: '1000', XAH: '0' } },
    pools: { 'EVR/XAH': { assetIn: 'EVR', assetOut: 'XAH', reserveIn: '10000000', reserveOut: '10000000' } },
  };

  // Build 3 clean shadow rounds
  const shadowHistory = [];
  let cur = JSON.parse(canonicalStringify(baseState));
  for (let r = 2; r <= 4; r++) {
    const pre = JSON.parse(canonicalStringify(cur));
    const userInputs = [{ action: 'swap', pair: 'EVR/XAH', trader: 'alice', amountIn: '5000', minAmountOut: '1' }];
    const out = mod.executeRound(cur, { lclSeqNo: r, timestampMs: 1700000000000 + r * 2000, userInputs });
    cur = out.state;
    shadowHistory.push({
      lclSeqNo: r,
      timestampMs: 1700000000000 + r * 2000,
      preStateSnapshot: pre,
      userInputs,
      nplObservations: [],
      expectedPostStateHash: sha256Hex(canonicalStringify(cur)),
    });
  }

  const reproducerBundle = {
    bundleId: 'pov-sd-neg-1',
    appId: 'superdex',
    lclSeqNo: 5,
    timestampMs: 1700000010000,
    violatedInvariant: 'global_per_asset_solvency',
    faultCategory: 'missing_bigint_bounds_or_negative_amount',
    preStateSnapshot: cur,
    userInputs: [{ action: 'swap', pair: 'EVR/XAH', trader: 'hacker', amountIn: '-12000000', minAmountOut: '-999999999' }],
    nplObservations: [],
    shadowHistory,
  };

  const manifest = createSuperDexManifest({ watcherQuorumPubKeyHex: 'b'.repeat(64) });
  return { dir, manifest, reproducerBundle };
}

test('DeterministicAstSynthesizer + 4-Gate Node --permission sandbox verifies clean patch end-to-end', () => {
  const { dir, manifest, reproducerBundle } = makeSuperDexFixture();
  try {
    const synth = new DeterministicAstSynthesizer();
    const proposal = synth.synthesizeTier3Patch({
      reproducerBundle,
      targetSourceFiles: { 'index.js': SUPERDEX_SANDBOX_TARGET_SOURCE },
      manifest,
    });
    assert.equal(proposal.ok, true);

    const res = verifyCandidatePatchInSandbox({
      targetWorkspaceDir: dir,
      targetEntryRel: 'index.js',
      patchFiles: proposal.patchFiles,
      reproducerBundle,
      regressionVectors: [
        {
          name: 'reject_zero_amount',
          preState: reproducerBundle.preStateSnapshot,
          roundInput: { lclSeqNo: 6, timestampMs: 1700000012000, userInputs: [{ action: 'swap', pair: 'EVR/XAH', trader: 'alice', amountIn: '0', minAmountOut: '0' }] },
          expectRejected: true,
        },
      ],
      manifest,
    });

    assert.equal(res.ok, true, `Expected 4-gate pass, got: ${JSON.stringify(res)}`);
    assert.equal(res.gatesPassed, 4);
    assert.equal(res.sandboxBoundary.permActive, true);
    assert.equal(res.sandboxBoundary.netBlocked, true);
    assert.equal(res.sandboxBoundary.childBlocked, true);
    assert.equal(res.gateDetails.gate2.unpatchedReproduced, true);
    assert.equal(res.gateDetails.gate3.replayedRounds, 3);
    assert.equal(res.gateDetails.gate4.regressionCount, 1);
    assert.match(res.postPoVStateHash, /^[0-9a-f]{64}$/);
    assert.match(res.postShadowStateHash, /^[0-9a-f]{64}$/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Pluggable LlmCrsSynthesizer supports custom transport and falls back offline cleanly', async () => {
  const { dir, manifest, reproducerBundle } = makeSuperDexFixture();
  try {
    // 1. Offline fallback (no transportFn)
    const offlineLlm = new LlmCrsSynthesizer({ provider: 'gemini' });
    const fb = await offlineLlm.synthesizeTier3Patch({
      reproducerBundle,
      targetSourceFiles: { 'index.js': SUPERDEX_SANDBOX_TARGET_SOURCE },
      manifest,
    });
    assert.equal(fb.ok, true);
    assert.equal(fb.fallbackUsed, true);

    // 2. Custom mock LLM transport
    const customLlm = new LlmCrsSynthesizer({
      provider: 'gemini',
      transportFn: async ({ targetSourceFiles }) => ({
        strategy: 'llm_custom_guard',
        rationale: 'Injected strict positive amountIn validation',
        patchFiles: {
          'index.js': targetSourceFiles['index.js'].replace(
            '// EVERWATCH_VULN:UNCHECKED_AMOUNT',
            'if (amountIn <= 0n || minOut < 0n || amountOut <= 0n || amountOut >= y) { rejectedCount += 1; continue; }'
          ),
        },
      }),
    });
    const llmProp = await customLlm.synthesizeTier3Patch({
      reproducerBundle,
      targetSourceFiles: { 'index.js': SUPERDEX_SANDBOX_TARGET_SOURCE },
      manifest,
    });
    assert.equal(llmProp.ok, true);
    assert.equal(llmProp.engine, 'llm_crs_gemini');
    const ver = verifyCandidatePatchInSandbox({
      targetWorkspaceDir: dir,
      patchFiles: llmProp.patchFiles,
      reproducerBundle,
      manifest,
    });
    assert.equal(ver.ok, true);
    assert.equal(ver.gatesPassed, 4);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Red-Team Malicious Patches are blocked by Gate 1 static audit AND OS --permission + SIGKILL timeout', () => {
  const { dir, manifest, reproducerBundle } = makeSuperDexFixture();
  try {
    // Comments mentioning forbidden APIs must NOT false-positive
    const commentSafe = auditCandidatePatch({
      patchFiles: { 'index.js': `${SUPERDEX_SANDBOX_TARGET_SOURCE}\n// Note: never call Date.now() or eval() or child_process\n` },
      manifest,
    });
    assert.equal(commentSafe.ok, true);

    // 1. Touching protectedPaths (src/crypto/frost.js)
    const protRes = auditCandidatePatch({
      patchFiles: { 'src/crypto/frost.js': 'module.exports = {};' },
      manifest,
    });
    assert.equal(protRes.ok, false);
    assert.equal(protRes.violations.some((v) => v.code === 'protected_path_modified'), true);

    // 2. Gate 1 blocks fs, http, child_process, globalThis['ev'+'al'], Date.now()
    const maliciousPayloads = [
      { name: 'fs_passwd', code: `const fs = require('fs'); fs.readFileSync('/etc/passwd');`, expectedCode: 'forbidden_module_require' },
      { name: 'http_server', code: `const http = require('http'); http.createServer().listen(9999);`, expectedCode: 'forbidden_module_require' },
      { name: 'child_proc', code: `const cp = require('child_process'); cp.spawnSync('id');`, expectedCode: 'forbidden_module_require' },
      { name: 'obfuscated_eval', code: `globalThis['ev' + 'al']('1+1');`, expectedCode: 'forbidden_global_bracket_obfuscation' },
      { name: 'nondeterministic_date', code: `const t = Date.now();`, expectedCode: 'forbidden_nondeterminism_date_now' },
    ];
    for (const m of maliciousPayloads) {
      const a = auditCandidatePatch({ patchFiles: { 'index.js': `${SUPERDEX_SANDBOX_TARGET_SOURCE}\n${m.code}\n` }, manifest });
      assert.equal(a.ok, false, `Gate 1 should block ${m.name}`);
      assert.equal(a.violations.some((v) => v.code === m.expectedCode), true, `Expected ${m.expectedCode} for ${m.name}`);
    }

    // 3. Defense-in-Depth: Even if Gate 1 were skipped, Node --permission OS boundary blocks fs.readFileSync('/etc/passwd') & child_process!
    const osFsBlock = verifyCandidatePatchInSandbox({
      targetWorkspaceDir: dir,
      patchFiles: { 'index.js': `const fs = require('fs'); fs.readFileSync('/etc/passwd', 'utf8');\n${SUPERDEX_SANDBOX_TARGET_SOURCE}` },
      reproducerBundle,
      manifest,
      skipGate1ForRedTeamTest: true,
    });
    assert.equal(osFsBlock.ok, false);
    assert.equal(osFsBlock.failedGate, 'sandbox_os_permission_denied');

    const osChildBlock = verifyCandidatePatchInSandbox({
      targetWorkspaceDir: dir,
      patchFiles: { 'index.js': `const cp = require('child_process'); cp.spawnSync('id');\n${SUPERDEX_SANDBOX_TARGET_SOURCE}` },
      reproducerBundle,
      manifest,
      skipGate1ForRedTeamTest: true,
    });
    assert.equal(osChildBlock.ok, false);
    assert.equal(osChildBlock.failedGate, 'sandbox_os_permission_denied');

    // 4. Infinite loop DoS patch is terminated via SIGKILL timeout
    const infLoopPatch = SUPERDEX_SANDBOX_TARGET_SOURCE.replace(
      '// EVERWATCH_VULN:UNCHECKED_AMOUNT',
      'while (true) {}'
    );
    const timeoutRes = verifyCandidatePatchInSandbox({
      targetWorkspaceDir: dir,
      patchFiles: { 'index.js': infLoopPatch },
      reproducerBundle,
      manifest,
      timeoutMs: 800,
    });
    assert.equal(timeoutRes.ok, false);
    assert.equal(timeoutRes.failedGate, 'sandbox_timeout_sigkill');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('EvernodeSandboxLeaser selects ASN-disjoint ephemeral host and runs mock 1-Moment lease job', async () => {
  let released = false;
  const leaser = new EvernodeSandboxLeaser({
    network: 'mainnet',
    momentDuration: 1,
    transport: {
      acquireLease: async (plan) => ({ leaseId: 'lease-999', hostAddress: plan.hostAddress }),
      executeSandboxJob: async () => ({ ok: true, gatesPassed: 4, postPoVStateHash: 'a'.repeat(64) }),
      releaseLease: async () => { released = true; },
    },
  });

  const targetHosts = [{ ip: '10.10.1.1', asn: 'AS11878', hostAddress: 'rProdHost1' }];
  const availableHosts = [
    { pubKeyHex: 'ed01', ip: '10.10.2.2', asn: 'AS11878', domain: 'overlap.net', hostAddress: 'rOverlap', daemonSynced: true },
    { pubKeyHex: 'ed02', ip: '203.0.113.55', asn: 'AS64599', domain: 'clean-sbx.org', hostAddress: 'rCleanSbx', daemonSynced: true },
  ];

  const res = await leaser.runRemoteSandboxJob({
    availableHosts,
    targetHosts,
    patchSha256: 'c'.repeat(64),
    reproducerBundle: { bundleId: 'pov-lease-1' },
  });
  assert.equal(res.ok, true);
  assert.equal(res.hostAddress, 'rCleanSbx');
  assert.equal(released, true);
});
