'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { canonicalStringify, sha256Hex } = require('../src/core/canonical');
const { runHotPocketRound, resolveRuntimeDirs } = require('../src/hp-runtime');
const { stageAtomicPostExecSwap } = require('../sdk/agent');
const { packageSashimonoBundle } = require('../deploy/sashimono-bundle');

function makeMockHpCtx({ readonly = false, mode = 'consensus', lclSeqNo = 1, timestamp = 1700000000000, ownerPub = 'ed' + 'aa'.repeat(32), inputs = [], unl = [] }) {
  const sent = [];
  const updatedPeers = [];
  const priv = crypto.randomBytes(32);
  const pub = `ed${Buffer.from(ed25519.getPublicKey(priv)).toString('hex')}`;
  const buffers = inputs.map((m) => Buffer.from(JSON.stringify(m), 'utf8'));
  const userObj = {
    publicKey: ownerPub,
    inputs: buffers.map((b, i) => [i, b.length]),
    send: async (msg) => {
      sent.push(JSON.parse(Buffer.isBuffer(msg) ? msg.toString('utf8') : String(msg)));
    },
  };
  return {
    sent,
    updatedPeers,
    ctx: {
      readonly,
      mode,
      lclSeqNo,
      timestamp,
      publicKey: pub,
      privateKey: priv.toString('hex'),
      users: {
        list: () => (inputs.length > 0 ? [userObj] : []),
        read: async ([idx]) => buffers[idx],
      },
      unl: {
        list: () => unl.map((k) => ({ publicKey: k })),
        onMessage: () => {},
        send: async () => {},
      },
      updatePeers: async (add, rem) => {
        updatedPeers.push({ add, rem });
      },
    },
  };
}

test('hp-runtime enforces out-of-contract_fs dirs, readonly queries, consensus_fallback, and 3-step Genesis UNL ladder', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-hp-rt-'));
  try {
    const stateDir = path.join(root, 'contract_fs', 'mnt');
    fs.mkdirSync(stateDir, { recursive: true });

    const dirs = resolveRuntimeDirs(stateDir);
    assert.equal(dirs.keyDir.includes('contract_fs'), false);
    assert.equal(dirs.cacheDir.includes('contract_fs'), false);

    const ownerPriv = crypto.randomBytes(32);
    const ownerPub = `ed${Buffer.from(ed25519.getPublicKey(ownerPriv)).toString('hex')}`;
    const targetUnl = [1, 2, 3, 4, 5].map((n) => `ed${String(n).repeat(64)}`);

    const config = {
      clusterId: 'ew-hp-test',
      quorumMin: 4,
      quorumMax: 5,
      genesisBootstrap: {
        ownerPubKeyHex: ownerPub,
        targetUnl,
        roundtimeMs: 2000,
        finalThresholdPct: 80,
        midAfterLedgers: 2,
        finalizeAfterLedgers: 4,
      },
    };

    // 1. Readonly status query
    const ro = makeMockHpCtx({ readonly: true, ownerPub, inputs: [{ type: 'status' }], unl: targetUnl });
    await runHotPocketRound(ro.ctx, { stateDir, config });
    assert.equal(ro.sent[0].ok, true);
    assert.equal(ro.sent[0].clusterId, 'ew-hp-test');
    assert.equal(fs.existsSync(path.join(stateDir, 'state.json')), false);

    // 2. consensus_fallback does not mutate state.json
    const fb = makeMockHpCtx({ mode: 'consensus_fallback', lclSeqNo: 1, ownerPub, unl: targetUnl });
    const fbRes = await runHotPocketRound(fb.ctx, { stateDir, config });
    assert.equal(fbRes.fallback, true);
    assert.equal(fs.existsSync(path.join(stateDir, 'state.json')), false);

    // 3. 3-step Genesis UNL ladder (20% -> 60% -> 80% private + permanent lock)
    const payload = { activate: true };
    const sigHex = Buffer.from(ed25519.sign(Buffer.from(canonicalStringify(payload), 'utf8'), ownerPriv)).toString('hex');
    const step1 = makeMockHpCtx({
      lclSeqNo: 10,
      ownerPub,
      unl: targetUnl,
      inputs: [{ action: 'activate_cluster_unl', payload, signatureHex: sigHex }],
    });
    await runHotPocketRound(step1.ctx, { stateDir, config });
    assert.equal(step1.sent[0].ok, true);
    const patchPath = path.resolve(stateDir, '..', 'patch.cfg');
    assert.equal(JSON.parse(fs.readFileSync(patchPath, 'utf8')).consensus.threshold, 20);

    // Round 12 -> 60%
    const step2 = makeMockHpCtx({ lclSeqNo: 12, ownerPub, unl: targetUnl });
    await runHotPocketRound(step2.ctx, { stateDir, config });
    assert.equal(JSON.parse(fs.readFileSync(patchPath, 'utf8')).consensus.threshold, 60);

    // Round 14 -> 80% private + clusterLocked = true
    const step3 = makeMockHpCtx({ lclSeqNo: 14, ownerPub, unl: targetUnl });
    await runHotPocketRound(step3.ctx, { stateDir, config });
    const finalPatch = JSON.parse(fs.readFileSync(patchPath, 'utf8'));
    assert.equal(finalPatch.consensus.threshold, 80);
    assert.equal(finalPatch.consensus.mode, 'private');
    const persistedState = JSON.parse(fs.readFileSync(path.join(stateDir, 'state.json'), 'utf8'));
    assert.equal(persistedState.clusterLocked, true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('post_exec.sh atomic handoff swaps staged bundle cleanly and removes itself', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-postexec-'));
  try {
    const stateDir = path.join(root, 'contract_fs', 'mnt');
    const stagingDir = path.join(root, 'cache', 'patch-staging');
    fs.mkdirSync(stateDir, { recursive: true });
    fs.writeFileSync(path.join(stateDir, 'index.js'), 'module.exports = { version: 1 };', 'utf8');

    const v2Bytes = Buffer.from('module.exports = { version: 2 };', 'utf8');
    const staged = stageAtomicPostExecSwap({
      stateDir,
      stagingDir,
      bundleFileName: 'index.js',
      bundleBytes: v2Bytes,
      expectedCodeHash: sha256Hex(v2Bytes),
      activateAtLcl: 42,
    });

    const run = spawnSync('/bin/sh', [staged.postExecPath], { encoding: 'utf8' });
    assert.equal(run.status, 0);
    assert.equal(fs.readFileSync(path.join(stateDir, 'index.js'), 'utf8'), 'module.exports = { version: 2 };');
    assert.equal(fs.existsSync(staged.postExecPath), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Sashimono bundle packager produces byte-deterministic ZIP and passes extraction verification', async () => {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-bundle-test-'));
  try {
    const res1 = await packageSashimonoBundle({ outDir, verifyUnzip: true });
    const res2 = await packageSashimonoBundle({ outDir, verifyUnzip: true });
    assert.equal(res1.deterministicVerified, true);
    assert.equal(res1.unzipVerified, true);
    assert.equal(res1.zipSha256, res2.zipSha256);
    assert.equal(res1.codeHash, res2.codeHash);
    assert.ok(res1.zipBytes > 10000);
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
