'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EverWatchClusterSim } = require('../sim/cluster-sim');
const { createUniversalAdapter } = require('../src/adapters/universal');
const { EverWatchTargetAgent } = require('../sdk/agent');

test('5-of-7 HotPocket BFT Watcher Cluster defends Sovereign Mesh, Everlink, and SuperDEX across all 4 drills', async () => {
  const sim = new EverWatchClusterSim({ min: 5, max: 7 });
  const summary = await sim.runFullTrilogyDrills();

  assert.equal(summary.quorumTrusted, true);

  // Drill 1: Sovereign Mesh compromised Host #4 isolation
  assert.equal(summary.drills.sovereignMeshIsolation.peerSevered, true);
  assert.equal(summary.drills.sovereignMeshIsolation.unlEvicted, true);
  assert.equal(summary.drills.sovereignMeshIsolation.nomadReplacementQueued, true);

  // Drill 2: Sovereign Mesh zero-day SMESH1 Tier-1 + 7x sandbox Tier-3 live post_exec.sh hot-swap
  assert.equal(summary.drills.sovereignMeshZeroDayPatch.tier1GuardBlockedExploit, true);
  assert.equal(summary.drills.sovereignMeshZeroDayPatch.sandboxWatchersPassed, 7);
  assert.equal(summary.drills.sovereignMeshZeroDayPatch.hotSwapAction, 'hot_swap_scheduled');
  assert.equal(summary.drills.sovereignMeshZeroDayPatch.postExecScriptExists, true);

  // Drill 3: Everlink ILP/STREAM griefing + FX pause + Node #6 Nomad eviction
  assert.equal(summary.drills.everlinkDefense.griefingPeerQuarantined, true);
  assert.equal(summary.drills.everlinkDefense.volatileFxPaused, true);
  assert.equal(summary.drills.everlinkDefense.honestXrpToXahAllowed, true);
  assert.equal(summary.drills.everlinkDefense.tightenedMaxPackets, '10');
  assert.equal(summary.drills.everlinkDefense.stallingNodeIsolated, true);

  // Drill 4: SuperDEX solvency exploit + Rogue Watcher #7 backdoor trapped + Verified 7-day Canary Heir
  assert.equal(summary.drills.superDexDefense.surgicalRoutePaused, true);
  assert.equal(summary.drills.superDexDefense.healthyBtcRlusdStillTrading, true);
  assert.equal(summary.drills.superDexDefense.tightenedHourlyOutflowBps, '100');
  assert.equal(summary.drills.superDexDefense.rogueBackdoorRejected, true);
  assert.equal(summary.drills.superDexDefense.rogueWatcherQuarantined, true);
  assert.equal(summary.drills.superDexDefense.honestSandboxWatchersPassed, 6);
  assert.equal(summary.drills.superDexDefense.custodyRespectedAction, 'canary_heir_proposed');
  assert.equal(summary.drills.superDexDefense.heirNoticeDays, 7);
});

test('Zero Unilateral Control: single rogue watcher false alarm is ignored and universal custom app integrates seamlessly', async () => {
  const sim = new EverWatchClusterSim({ min: 5, max: 7 });

  const customAdapter = createUniversalAdapter({
    appId: 'custom-lending-app',
    version: '1.0.0',
    custodyMode: 'non_custodial',
    watcherQuorumPubKeyHex: sim.frost.groupPubKeyHex,
    unlFused: false,
    protectedPaths: ['keys/'],
    numericCaps: { maxLoanAtomic: { baseline: '1000000', direction: 'lower_only', min: '1000' } },
    routes: ['LEND_POOL_A', 'LEND_POOL_B'],
    invariants: [{ id: 'collateral_ratio', description: 'collateral >= debt', severity: 'critical' }],
    customInvariants: [
      { id: 'collateral_ratio', kind: 'bigint_gte_field', leftPath: 'metrics.collateralAtomic', rightPath: 'metrics.debtAtomic' },
      { id: 'latency_cap', kind: 'numeric_lte', fieldPath: 'metrics.roundMs', max: 500 },
    ],
    maxGuardTtlRounds: 400,
    minPatchWatchers: 5,
  });

  sim.stepRound({
    userInputs: [{ action: 'register_target', manifest: customAdapter.manifest, adapterType: 'universal' }],
  });

  // 1 rogue watcher tries to trigger a false emergency pause -> MUST be ignored!
  const fakeAlarm = sim.broadcastFromWatchers([sim.watchers[0]], () => ({
    type: 'watcher_probe_observation',
    appId: 'custom-lending-app',
    anomalyKind: 'class_a_exploit',
    incidentKey: 'fake-panic-1',
    invariantId: 'collateral_ratio',
    guardSpec: {
      guardId: 'g-fake',
      activateAtLcl: 105,
      expiresAtLcl: 205,
      effects: [{ kind: 'PAUSE_ROUTE', route: 'LEND_POOL_A' }],
    },
  }));
  const rogueRound = sim.stepRound({ nplEnvelopes: fakeAlarm });
  assert.equal(rogueRound.signedCerts.length, 0);
  assert.equal(rogueRound.outputs.some((o) => o.type === 'observation_below_quorum' && o.votes === 1), true);

  // Genuine universal invariant breach across target nodes -> 5-of-7 quorum mints GUARD_CERT
  const probes = [1, 2, 3].map((n) => ({
    nodePublicKey: `ed${String(n).repeat(64)}`,
    stateHash: 'SAME_HASH',
    metrics: { collateralAtomic: '500000', debtAtomic: '800000', roundMs: 120 },
  }));
  const evalRes = customAdapter.evaluateProbes(probes);
  assert.equal(evalRes.healthy, false);
  assert.equal(evalRes.systemicAnomalies[0].invariantId, 'collateral_ratio');

  const realAlarm = sim.broadcastFromWatchers(sim.watchers.slice(0, 5), () => ({
    type: 'watcher_probe_observation',
    appId: 'custom-lending-app',
    anomalyKind: 'class_a_exploit',
    incidentKey: 'real-undercollateralized-1',
    invariantId: 'collateral_ratio',
    guardSpec: {
      guardId: 'g-pause-pool-a',
      activateAtLcl: 105,
      expiresAtLcl: 250,
      effects: [
        { kind: 'PAUSE_ROUTE', route: 'LEND_POOL_A' },
        { kind: 'TIGHTEN_CAP', capName: 'maxLoanAtomic', newValue: '50000' },
      ],
    },
  }));
  const quorumRound = sim.stepRound({ nplEnvelopes: realAlarm });
  assert.equal(quorumRound.signedCerts.length, 1);

  const targetAgent = new EverWatchTargetAgent({ manifest: customAdapter.manifest });
  const targetState = {};
  const ingest = await targetAgent.ingestCertificate(quorumRound.signedCerts[0], targetState, { curLcl: 105 });
  assert.equal(ingest.ok, true);

  // Replay of exact same certificate must be rejected
  const replay = await targetAgent.ingestCertificate(quorumRound.signedCerts[0], targetState, { curLcl: 106 });
  assert.equal(replay.ok, false);
  assert.equal(replay.error, 'certificate_replay_rejected');

  const check = targetAgent.beforeRound({
    state: targetState,
    userInputs: [
      { action: 'borrow', route: 'LEND_POOL_A', amount: '1000' },
      { action: 'borrow', route: 'LEND_POOL_B', amount: '1000' },
    ],
    lclSeqNo: 106,
  });
  assert.equal(check.allowedInputs.length, 1);
  assert.equal(check.allowedInputs[0].route, 'LEND_POOL_B');
  assert.equal(check.effectiveCaps.maxLoanAtomic, '50000');
});
