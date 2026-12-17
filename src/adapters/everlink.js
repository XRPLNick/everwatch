'use strict';

const { defineEverWatchManifest } = require('../../sdk/manifest');

function createEverlinkManifest({
  appId = 'everlink-core',
  watcherQuorumPubKeyHex,
  custodyMode = 'zero_admin_vault',
  unlFused = true,
  minPatchWatchers = 5,
  heirNoticeWindowMs = 7 * 24 * 60 * 60 * 1000,
} = {}) {
  return defineEverWatchManifest({
    appId,
    version: '0.1.0',
    custodyMode,
    watcherQuorumPubKeyHex,
    unlFused,
    protectedPaths: [
      'contract/src/crypto/',
      'contract/src/core/heir-guard.js',
      'contract/src/core/unl-fuse.js',
    ],
    numericCaps: {
      maxPacketsPerRound: { baseline: '200', direction: 'lower_only', min: '1' },
      maxPacketAmountDrops: { baseline: '100000000', direction: 'lower_only', min: '1000' },
      maxOutChannels: { baseline: '3', direction: 'lower_only', min: '1' },
      maxFxDriftBps: { baseline: '500', direction: 'lower_only', min: '25' },
    },
    routes: ['XRP_TO_XAH', 'XAH_TO_USD', 'XRP_TO_RLUSD', 'FX_VOLATILE_PAIR', 'EDGE_SPSP', 'EDGE_BTP'],
    invariants: [
      { id: 'channel_claim_conservation', description: 'Cumulative signed PayChannel claims never exceed on-ledger channel capacity', severity: 'critical' },
      { id: 'stream_channel_griefing_guard', description: 'No peer exhausts maxOutChannels (0.2 XAH reserve) or floods ILP REJECT T04/F08/T99 bursts', severity: 'high' },
      { id: 'dex_fx_oracle_stability', description: 'BFT-median DEX FX rate jump remains within configured basis-point tolerance', severity: 'high' },
      { id: 'evr_lease_runway_healthy', description: 'Connector retains sufficient EVR reserve for autonomous hosting renewal', severity: 'medium' },
    ],
    maxGuardTtlRounds: 1000,
    minPatchWatchers,
    heirNoticeWindowMs,
  });
}

function createEverlinkEdgeGatewayManifest({ watcherQuorumPubKeyHex, minPatchWatchers = 5 } = {}) {
  return createEverlinkManifest({
    appId: 'everlink-edge-gateway',
    watcherQuorumPubKeyHex,
    custodyMode: 'non_custodial',
    unlFused: false,
    minPatchWatchers,
  });
}

/**
 * Evaluates external probes from an Everlink 5-of-7 FROST connector cluster.
 */
function evaluateEverlinkProbes(nodeProbes, {
  maxRejectBurstPerRound = 40,
  maxFxJumpBps = 500,
  minEvrRunwayHours = 24,
} = {}) {
  const probes = Array.isArray(nodeProbes) ? nodeProbes : [];
  const compromisedNodes = [];
  const systemicAnomalies = [];

  // Majority lclHash check for Byzantine node divergence
  const lclHashCounts = {};
  for (const p of probes) {
    if (p.lclHash) lclHashCounts[p.lclHash] = (lclHashCounts[p.lclHash] || 0) + 1;
  }
  let majorityLclHash = null;
  let majorityCount = 0;
  for (const [h, c] of Object.entries(lclHashCounts)) {
    if (c > majorityCount) {
      majorityCount = c;
      majorityLclHash = h;
    }
  }
  if (majorityCount <= probes.length / 2) majorityLclHash = null;

  let griefingVotes = 0;
  let fxSpikeVotes = 0;
  let claimDriftVotes = 0;
  let lowRunwayVotes = 0;
  let offendingPeer = null;

  for (const p of probes) {
    const nodeReasons = [];
    if (majorityLclHash && p.lclHash && p.lclHash !== majorityLclHash) {
      nodeReasons.push('lcl_hash_divergence');
    }
    if (p.stalledTransitClaims === true || Number(p.missedClaimRounds || 0) >= 3) {
      nodeReasons.push('stalled_transit_claims');
    }
    if (nodeReasons.length > 0) {
      compromisedNodes.push({
        pubKeyHex: p.nodePublicKey,
        peerEndpoint: p.peerEndpoint || null,
        reasons: nodeReasons,
      });
    }

    const m = p.everlinkMetrics || {};
    if (m.cumulativeSignedClaimsDrops !== undefined && m.onLedgerChannelCapacityDrops !== undefined) {
      if (BigInt(String(m.cumulativeSignedClaimsDrops)) > BigInt(String(m.onLedgerChannelCapacityDrops))) {
        claimDriftVotes += 1;
      }
    }
    if (Number(m.ilpRejectBurstCount || 0) > maxRejectBurstPerRound || Number(m.openOutChannels || 0) > 3) {
      griefingVotes += 1;
      if (m.topRejectPeer) offendingPeer = m.topRejectPeer;
    }
    if (Number(m.fxJumpBps || 0) > maxFxJumpBps) {
      fxSpikeVotes += 1;
    }
    if (m.evrRunwayHours !== undefined && Number(m.evrRunwayHours) < minEvrRunwayHours) {
      lowRunwayVotes += 1;
    }
  }

  const quorum = Math.floor(probes.length / 2) + 1;
  if (claimDriftVotes >= quorum) {
    systemicAnomalies.push({
      invariantId: 'channel_claim_conservation',
      faultCategory: 'missing_bigint_bounds_or_negative_amount',
      detail: 'Signed PayChannel claims exceeded on-ledger channel capacity',
    });
  }
  if (griefingVotes >= quorum) {
    systemicAnomalies.push({
      invariantId: 'stream_channel_griefing_guard',
      faultCategory: 'unbounded_batch_or_channel_griefing',
      offendingPeer,
      detail: `ILP/STREAM packet griefing / channel reserve burst detected (peer=${offendingPeer || 'unknown'})`,
    });
  }
  if (fxSpikeVotes >= quorum) {
    systemicAnomalies.push({
      invariantId: 'dex_fx_oracle_stability',
      faultCategory: 'unbounded_batch_or_channel_griefing',
      detail: `DEX FX rate jump exceeded ${maxFxJumpBps} bps threshold`,
    });
  }
  if (lowRunwayVotes >= quorum) {
    systemicAnomalies.push({
      invariantId: 'evr_lease_runway_healthy',
      faultCategory: 'lease_runway_warning',
      detail: `EVR hosting lease runway below ${minEvrRunwayHours} hours`,
    });
  }

  return {
    appId: 'everlink-core',
    healthy: compromisedNodes.length === 0 && systemicAnomalies.length === 0,
    compromisedNodes,
    systemicAnomalies,
  };
}

const EVERLINK_SANDBOX_TARGET_SOURCE = `'use strict';

function executeRound(state, roundInput) {
  const next = JSON.parse(JSON.stringify(state));
  if (!next.channels) next.channels = {};
  if (!next.packetsProcessed) next.packetsProcessed = 0;
  next.lastRound = Number(roundInput.lclSeqNo || 0);
  let rejectedCount = 0;

  for (const inp of roundInput.userInputs || []) {
    if (inp.action !== 'ilp_stream_batch') continue;
    // EVERWATCH_VULN:UNBOUNDED_CHANNEL_BATCH
    const peer = String(inp.peer || 'unknown');
    const reqCh = Number(inp.channelsRequested || 0);
    for (let i = 0; i < reqCh; i++) {
      next.channels[peer + ':ch:' + next.lastRound + ':' + i] = { reserveDrops: '200000' };
    }
    next.packetsProcessed += Number(inp.packetCount || 1);
  }

  return { state: next, rejectedCount };
}

function checkInvariants(state) {
  const violations = [];
  if (Object.keys(state.channels || {}).length > 3) {
    violations.push({
      id: 'stream_channel_griefing_guard',
      faultCategory: 'unbounded_batch_or_channel_griefing',
      detail: 'Open outbound channels exceeded maxOutChannels=3 reserve bound',
    });
  }
  return { ok: violations.length === 0, violations };
}

module.exports = { executeRound, checkInvariants };
`;

module.exports = {
  createEverlinkManifest,
  createEverlinkEdgeGatewayManifest,
  evaluateEverlinkProbes,
  EVERLINK_SANDBOX_TARGET_SOURCE,
};
