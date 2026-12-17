'use strict';

const { defineEverWatchManifest } = require('../../sdk/manifest');

const SASHIMONO_PUBLIC_CGROUP_LIMIT_MB = 5120; // 5.0 GiB empirical public host parent ceiling
const SOVEREIGN_MESH_CHAINS = [
  'bitcoin', 'ethereum', 'cardano', 'stellar', 'midnight', 'xahau',
  'xrpl', 'litecoin', 'dogecoin', 'algorand', 'solana', 'zcash',
];

function createSovereignMeshManifest({
  appId = 'sovereign-mesh',
  watcherQuorumPubKeyHex,
  custodyMode = 'non_custodial',
  unlFused = false,
  minPatchWatchers = 5,
} = {}) {
  return defineEverWatchManifest({
    appId,
    version: '3.3.0',
    custodyMode,
    watcherQuorumPubKeyHex,
    unlFused,
    protectedPaths: [
      'contract/crypto.cjs',
      'sdk/multisig-codecs.mjs',
      'container/secrets/',
    ],
    numericCaps: {
      minConfirmations: { baseline: '6', direction: 'raise_only', max: '144' },
      maxTriggerMemoBytes: { baseline: '256', direction: 'lower_only', min: '32' },
      maxPendingTriggersPerRound: { baseline: '64', direction: 'lower_only', min: '1' },
    },
    routes: [...SOVEREIGN_MESH_CHAINS, 'SMESH1_TRIGGER'],
    invariants: [
      { id: 'sashimono_cgroup_headroom', description: 'Container memoryUsedMb <= 88% of cgroup limit (5120 MiB public ceiling)', severity: 'high' },
      { id: 'daemon_binary_sha256_integrity', description: 'Co-located L1 daemon binaries match pinned SHA-256 manifest', severity: 'critical' },
      { id: 'multichain_tip_quorum_agreement', description: 'Validators agree on finalized chain tip hashes across enabled L1 adapters', severity: 'critical' },
      { id: 'smesh1_trigger_parser_safety', description: 'SMESH1 cross-chain trigger payloads reject proto pollution and oversized/malformed memos', severity: 'critical' },
    ],
    maxGuardTtlRounds: 600,
    minPatchWatchers,
  });
}

/**
 * Evaluates external telemetry probes collected from a Sovereign Mesh validator cluster.
 * Separates Class B (1..f compromised hosts) from Class A (systemic protocol/trigger exploit).
 */
function evaluateSovereignMeshProbes(nodeProbes, {
  expectedBinaryManifest = {},
  cgroupOomThresholdRatio = 0.88,
  maxAllowedReorgDepth = 3,
} = {}) {
  const probes = Array.isArray(nodeProbes) ? nodeProbes : [];
  const compromisedNodes = [];
  const systemicAnomalies = [];

  // 1. Majority finalized tip hash per chain across reporting validators
  const chainTipCounts = {};
  for (const p of probes) {
    for (const [chain, tip] of Object.entries(p.chainTips || {})) {
      if (!chainTipCounts[chain]) chainTipCounts[chain] = {};
      const key = `${tip.height}:${tip.blockHash}`;
      chainTipCounts[chain][key] = (chainTipCounts[chain][key] || 0) + 1;
    }
  }
  const majorityChainTip = {};
  for (const [chain, counts] of Object.entries(chainTipCounts)) {
    let bestKey = null;
    let bestCount = 0;
    for (const [k, c] of Object.entries(counts)) {
      if (c > bestCount) {
        bestCount = c;
        bestKey = k;
      }
    }
    if (bestCount > probes.length / 2) {
      majorityChainTip[chain] = bestKey;
    }
  }

  let reorgStormCount = 0;

  for (const p of probes) {
    const nodeReasons = [];
    const cg = p.cgroupMetrics || {};
    const limitMb = Number(cg.memoryLimitMb || SASHIMONO_PUBLIC_CGROUP_LIMIT_MB);
    const usedMb = Number(cg.memoryUsedMb || 0);
    if (limitMb > 0 && usedMb / limitMb >= cgroupOomThresholdRatio) {
      nodeReasons.push(`sashimono_cgroup_oom_proximity:${usedMb.toFixed(0)}/${limitMb.toFixed(0)}MiB`);
    }

    // Binary SHA-256 verification against pinned release hashes
    for (const [binName, expectedHash] of Object.entries(expectedBinaryManifest)) {
      const actual = p.daemonBinaryHashes && p.daemonBinaryHashes[binName];
      if (actual && actual !== expectedHash) {
        nodeReasons.push(`daemon_binary_tampered:${binName}`);
      }
    }

    // Chain-tip divergence from honest validator majority
    for (const [chain, tip] of Object.entries(p.chainTips || {})) {
      const myKey = `${tip.height}:${tip.blockHash}`;
      if (majorityChainTip[chain] && myKey !== majorityChainTip[chain]) {
        nodeReasons.push(`chain_tip_divergence:${chain}`);
      }
      if (Number(tip.reorgDepth || 0) > maxAllowedReorgDepth) {
        reorgStormCount += 1;
      }
    }

    if (nodeReasons.length > 0) {
      compromisedNodes.push({
        pubKeyHex: p.nodePublicKey,
        peerEndpoint: p.peerEndpoint || null,
        reasons: nodeReasons,
      });
    }

    if (p.invariantReport && p.invariantReport.ok === false) {
      for (const v of p.invariantReport.violations || []) {
        systemicAnomalies.push({
          nodePublicKey: p.nodePublicKey,
          invariantId: v.id || 'smesh1_trigger_parser_safety',
          faultCategory: v.faultCategory || 'untrusted_memo_or_proto_injection',
          detail: v.detail || 'invariant_violation',
        });
      }
    }
  }

  if (reorgStormCount > probes.length / 2) {
    systemicAnomalies.push({
      invariantId: 'multichain_tip_quorum_agreement',
      faultCategory: 'reorg_or_unconfirmed_l1_observation',
      detail: `Multi-node L1 reorg storm detected across ${reorgStormCount}/${probes.length} validators`,
    });
  }

  return {
    appId: 'sovereign-mesh',
    healthy: compromisedNodes.length === 0 && systemicAnomalies.length === 0,
    compromisedNodes,
    systemicAnomalies,
  };
}

/**
 * Self-contained Sovereign Mesh trigger-processor module used in live sandbox PoV & hot-swap drills.
 * Contains a realistic SMESH1 trigger memo / prototype-key boundary bug that EverWatch detects,
 * contains with Tier-1 Guards, synthesizes a Tier-3 AST patch for, verifies across all 4 sandbox gates,
 * and hot-swaps via `post_exec.sh`.
 */
const SOVEREIGN_MESH_SANDBOX_TARGET_SOURCE = `'use strict';

function executeRound(state, roundInput) {
  const next = JSON.parse(JSON.stringify(state));
  if (!next.settledTriggers) next.settledTriggers = {};
  if (!next.triggerLog) next.triggerLog = [];
  next.lastRound = Number(roundInput.lclSeqNo || 0);
  let rejectedCount = 0;

  for (const inp of roundInput.userInputs || []) {
    if (inp.action !== 'smesh1_trigger') continue;
    // EVERWATCH_VULN:UNSAFE_TRIGGER_MEMO
    const parts = String(inp.memo || '').split(':');
    const nonce = parts[2] || 'default';
    if (next.settledTriggers[nonce]) {
      rejectedCount += 1;
      continue;
    }
    next.settledTriggers[nonce] = {
      chain: inp.chain || 'bitcoin',
      amountAtomic: String(inp.amountAtomic || '0'),
      round: next.lastRound,
    };
    next.triggerLog.push({ nonce, memo: inp.memo, round: next.lastRound });
  }

  return { state: next, rejectedCount };
}

function checkInvariants(state) {
  const violations = [];
  for (const entry of state.triggerLog || []) {
    const memo = String(entry.memo || '');
    if (memo.length > 256 || memo.includes('__proto__') || memo.includes('constructor') || !/^SMESH1:[A-Z0-9_-]{1,32}:[a-zA-Z0-9_-]{1,64}$/.test(memo)) {
      violations.push({
        id: 'smesh1_trigger_parser_safety',
        faultCategory: 'untrusted_memo_or_proto_injection',
        detail: 'Accepted unsafe or malformed SMESH1 trigger memo: ' + memo.slice(0, 64),
      });
    }
  }
  return { ok: violations.length === 0, violations };
}

module.exports = { executeRound, checkInvariants };
`;

module.exports = {
  SASHIMONO_PUBLIC_CGROUP_LIMIT_MB,
  SOVEREIGN_MESH_CHAINS,
  createSovereignMeshManifest,
  evaluateSovereignMeshProbes,
  SOVEREIGN_MESH_SANDBOX_TARGET_SOURCE,
};
