'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');
const { runWatcherFrostDkg, signWatcherCertificate, CERT_TYPES } = require('../src/crypto/frost');
const { EverWatchTargetAgent } = require('../sdk/agent');
const { createSuperDexManifest, checkSuperDexGlobalSolvency } = require('../src/adapters/superdex');
const { createSovereignMeshManifest, evaluateSovereignMeshProbes } = require('../src/adapters/sovereign-mesh');
const { createEverlinkManifest, evaluateEverlinkProbes } = require('../src/adapters/everlink');

const SCRATCH_ROOT = path.resolve(__dirname, '..', '..');

test('Read-only in-memory compatibility with live SuperDEX engine (zero mutations to ../superdex)', async () => {
  const superdexCorePath = path.join(SCRATCH_ROOT, 'superdex', 'src', 'core', 'superdex.js');
  if (!fs.existsSync(superdexCorePath)) {
    return; // Skip gracefully if sibling repo not present
  }

  const sdCore = require(superdexCorePath);
  const dkg = runWatcherFrostDkg({ min: 5, max: 7, sessionId: 'compat-sd' });
  const manifest = createSuperDexManifest({ watcherQuorumPubKeyHex: dkg.groupPubKeyHex });
  const agent = new EverWatchTargetAgent({ manifest });

  const realState = sdCore.createInitialState({ clusterId: 'superdex-compat-01' });
  // Verify EverWatch global solvency checker passes on real SuperDEX state
  const solvency = checkSuperDexGlobalSolvency(realState);
  assert.equal(solvency.ok, true);

  // Issue real FROST Tier-1 Guard pausing EVR/XAH while keeping BTC/RLUSD live
  const signed = signWatcherCertificate({
    certType: CERT_TYPES.GUARD,
    payload: {
      certId: 'compat-guard-1',
      appId: manifest.appId,
      expiresAtLcl: 200,
      guardSpec: {
        guardId: 'g-compat-pause-evr-xah',
        activateAtLcl: 1,
        expiresAtLcl: 200,
        effects: [
          { kind: 'PAUSE_ROUTE', route: 'EVR/XAH' },
          { kind: 'TIGHTEN_CAP', capName: 'maxHourlyOutflowBps', newValue: '250' },
        ],
      },
    },
    keyPackages: dkg.packages,
    lclSeqNo: 1,
  });
  assert.equal(signed.ok, true);

  const ingest = await agent.ingestCertificate(signed.certificate, realState, { curLcl: 1 });
  assert.equal(ingest.ok, true);

  const pre = agent.beforeRound({
    state: realState,
    userInputs: [
      { action: 'swap', pair: 'EVR/XAH', trader: 'alice', amountIn: '1000' },
      { action: 'swap', pair: 'BTC/RLUSD', trader: 'alice', amountIn: '1000' },
    ],
    lclSeqNo: 2,
  });
  assert.equal(pre.allowedInputs.length, 1);
  assert.equal(pre.allowedInputs[0].pair, 'BTC/RLUSD');
  assert.equal(pre.effectiveCaps.maxHourlyOutflowBps, '250');

  const probe = agent.handleProbe(realState, { lclSeqNo: 2, invariantReport: solvency });
  assert.equal(probe.ok, true);
  assert.equal(probe.appId, 'superdex');
});

test('Read-only in-memory compatibility with live Sovereign Mesh cgroup-telemetry.mjs (zero mutations to ../evernode-sovereign-mesh)', async () => {
  const cgPath = path.join(SCRATCH_ROOT, 'evernode-sovereign-mesh', 'container', 'cgroup-telemetry.mjs');
  if (!fs.existsSync(cgPath)) {
    return;
  }

  const { readCgroupMetrics } = await import(pathToFileURL(cgPath).href);
  const metrics = readCgroupMetrics();
  assert.equal(typeof metrics.memoryUsedMb, 'number');

  const dkg = runWatcherFrostDkg({ min: 5, max: 7, sessionId: 'compat-sm' });
  const manifest = createSovereignMeshManifest({ watcherQuorumPubKeyHex: dkg.groupPubKeyHex });
  assert.equal(manifest.appId, 'sovereign-mesh');

  const evalRes = evaluateSovereignMeshProbes([
    {
      nodePublicKey: `ed${'11'.repeat(32)}`,
      cgroupMetrics: { ...metrics, memoryUsedMb: 1024, memoryLimitMb: 5120 },
      chainTips: { bitcoin: { height: 970000, blockHash: '0xabc', reorgDepth: 0 } },
    },
  ]);
  assert.equal(evalRes.healthy, true);
});

test('Read-only in-memory compatibility with live Everlink connector module (zero mutations to ../everlink)', () => {
  const everlinkConnPath = path.join(SCRATCH_ROOT, 'everlink', 'contract', 'src', 'core', 'connector.js');
  if (!fs.existsSync(everlinkConnPath)) {
    return;
  }

  const elCore = require(everlinkConnPath);
  assert.equal(typeof elCore, 'object');

  const dkg = runWatcherFrostDkg({ min: 5, max: 7, sessionId: 'compat-el' });
  const manifest = createEverlinkManifest({ watcherQuorumPubKeyHex: dkg.groupPubKeyHex });
  assert.equal(manifest.custodyMode, 'zero_admin_vault');
  assert.equal(manifest.unlFused, true);

  const probeEval = evaluateEverlinkProbes([
    {
      nodePublicKey: `ed${'22'.repeat(32)}`,
      lclHash: 'abc123',
      everlinkMetrics: {
        cumulativeSignedClaimsDrops: '100000',
        onLedgerChannelCapacityDrops: '1000000',
        ilpRejectBurstCount: 2,
        openOutChannels: 1,
        fxJumpBps: 15,
        evrRunwayHours: 168,
      },
    },
  ]);
  assert.equal(probeEval.healthy, true);
});
