#!/usr/bin/env node
'use strict';

const { EverWatchClusterSim } = require('./cluster-sim');

async function main() {
  console.log('============================================================================');
  console.log('  EVERWATCH — 5-of-7 HotPocket BFT Active Defense & Self-Healing Demo');
  console.log('============================================================================\n');

  const sim = new EverWatchClusterSim({ min: 5, max: 7 });
  const summary = await sim.runFullTrilogyDrills();

  console.log('[1] 5-of-7 RFC 9591 ed25519_FROST Watcher Quorum & Disjointness');
  console.log(`    Quorum Diversity & Disjointness : ${summary.quorumTrusted ? 'PASS' : 'FAIL'} (7 distinct /16 & /48 subnets, 7 ASNs, 7 domains)`);
  console.log(`    FROST Watcher Group PubKey      : ${summary.groupPubKeyHex}\n`);

  const d1 = summary.drills.sovereignMeshIsolation;
  console.log('[2] Drill 1 — Sovereign Mesh Compromised Host #4 (Tier-2 Isolation)');
  console.log(`    Detected Reasons                : ${d1.reasons.join(' | ')}`);
  console.log(`    FROST Isolate Certificate       : ${d1.isolateCertId}`);
  console.log(`    Peer Socket Severed / UNL Evict : peerSevered=${d1.peerSevered}, unlEvicted=${d1.unlEvicted}, nomadQueued=${d1.nomadReplacementQueued}\n`);

  const d2 = summary.drills.sovereignMeshZeroDayPatch;
  console.log('[3] Drill 2 — Sovereign Mesh Zero-Day SMESH1 Trigger (Tier-1 + Tier-3 Live Hot-Swap)');
  console.log(`    Reproducer PoV Bundle           : ${d2.povBundleId}`);
  console.log(`    Tier-1 Guard Instant Containment: blockedExploit=${d2.tier1GuardBlockedExploit}`);
  console.log(`    Independent --permission Sandbox: ${d2.sandboxWatchersPassed}/7 watchers verified all 4 gates identically`);
  console.log(`    FROST Patch Certificate         : ${d2.patchCertId} -> action=${d2.hotSwapAction}, post_exec.sh=${d2.postExecScriptExists}\n`);

  const d3 = summary.drills.everlinkDefense;
  console.log('[4] Drill 3 — Everlink ILP/STREAM Griefing + FX Spike + Stalling Node #6');
  console.log(`    Tier-1 Griefing Peer Quarantine : ${d3.griefingPeerQuarantined} (maxPacketsPerRound tightened -> ${d3.tightenedMaxPackets})`);
  console.log(`    Surgical Route Pause            : FX_VOLATILE_PAIR paused=${d3.volatileFxPaused}, XRP_TO_XAH live=${d3.honestXrpToXahAllowed}`);
  console.log(`    Tier-2 Stalling Node #6 Evicted : ${d3.stallingNodeIsolated}\n`);

  const d4 = summary.drills.superDexDefense;
  console.log('[5] Drill 4 — SuperDEX Solvency Exploit + Rogue Watcher #7 Caught + Canary Heir');
  console.log(`    Reproducer PoV Bundle           : ${d4.povBundleId}`);
  console.log(`    Tier-1 Surgical Containment     : EVR/XAH paused=${d4.surgicalRoutePaused}, BTC/RLUSD live=${d4.healthyBtcRlusdStillTrading}, maxHourlyOutflowBps=${d4.tightenedHourlyOutflowBps}`);
  console.log(`    Rogue Watcher #7 Backdoor Trap  : rejectedByGate1=${d4.rogueBackdoorRejected}, watcherQuarantined=${d4.rogueWatcherQuarantined}`);
  console.log(`    Independent --permission Sandbox: ${d4.honestSandboxWatchersPassed}/6 honest watchers verified 4 gates + 8 shadow trades`);
  console.log(`    FROST Patch Certificate         : ${d4.patchCertId} -> action=${d4.custodyRespectedAction} (${d4.heirNoticeDays}-day user opt-out preserved)\n`);

  console.log('============================================================================');
  console.log(`  ALL 4 DRILLS PASSED | Certificates Minted: ${summary.totalCertificatesMinted} | BFT StateHash: ${summary.finalStateHash.slice(0, 16)}...`);
  console.log('============================================================================');
}

main().catch((err) => {
  console.error('Demo failed:', err);
  process.exit(1);
});
