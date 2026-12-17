'use strict';

const { defineEverWatchManifest } = require('../../sdk/manifest');

const SUPERDEX_ASSETS = [
  'BTC', 'LTC', 'SOL', 'ALGO', 'NEAR', 'ADA', 'XRP', 'XAH', 'XLM',
  'RLUSD', 'EVR', 'USDC_SOL', 'EURC_SOL', 'USDC_XLM', 'USDC_ALGO',
];

function createSuperDexManifest({
  appId = 'superdex',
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
      'src/crypto/frost.js',
      'src/crypto/enclave.js',
      'src/chains/bitcoin-taproot.js',
      'src/chains/tx-codecs.js',
      'src/bridge/mesh-bridge.js',
    ],
    numericCaps: {
      maxHourlyOutflowBps: { baseline: '2000', direction: 'lower_only', min: '0' },
      maxOrderAmountAtomic: { baseline: '1000000000000', direction: 'lower_only', min: '1000' },
      maxHops: { baseline: '4', direction: 'lower_only', min: '1' },
      minBtcConfirmations: { baseline: '6', direction: 'raise_only', max: '144' },
    },
    routes: [
      ...SUPERDEX_ASSETS,
      'EVR/XAH', 'EVR/BTC', 'BTC/RLUSD', 'ADA/XRP', 'XRP/RLUSD', 'SOL/USDC_SOL', 'NEAR/RLUSD',
    ],
    invariants: [
      { id: 'global_per_asset_solvency', description: 'For every asset A: vaultTotals[A] >= userAvailable[A] + userLocked[A] + poolReserves[A] + pendingPayouts[A]', severity: 'critical' },
      { id: 'multihop_amount_and_slip_conservation', description: 'Every swap requires amountIn > 0, minAmountOut >= 0, and output strictly below pool reserve', severity: 'critical' },
      { id: 'hourly_outflow_velocity_bound', description: 'Sliding hourly vault outflow remains below maxHourlyOutflowBps', severity: 'high' },
      { id: 'frost_signer_honesty', description: 'No validator accumulates repeat FROST.verifyShare identifiable-abort blame strikes', severity: 'high' },
    ],
    maxGuardTtlRounds: 1000,
    minPatchWatchers,
    heirNoticeWindowMs,
  });
}

/**
 * Pure BigInt Global Per-Asset Solvency Audit across a SuperDEX state snapshot:
 *   vaultTotals[A] >= sum(balances[*][A]) + sum(lockedBalances[*][A]) + sum(poolReserves[*][A]) + sum(pendingPayouts[*][A])
 */
function checkSuperDexGlobalSolvency(state) {
  const liabilities = {};
  const addLiability = (asset, rawVal) => {
    const val = BigInt(String(rawVal || '0'));
    liabilities[asset] = (liabilities[asset] || 0n) + val;
  };

  for (const acct of Object.values(state.balances || {})) {
    for (const [asset, amt] of Object.entries(acct || {})) addLiability(asset, amt);
  }
  for (const acct of Object.values(state.lockedBalances || {})) {
    for (const [asset, amt] of Object.entries(acct || {})) addLiability(asset, amt);
  }
  for (const pool of Object.values(state.pools || {})) {
    if (!pool || typeof pool !== 'object') continue;
    if (pool.assetA && pool.reserveA !== undefined) addLiability(pool.assetA, pool.reserveA);
    if (pool.assetB && pool.reserveB !== undefined) addLiability(pool.assetB, pool.reserveB);
    if (pool.assetIn && pool.reserveIn !== undefined) addLiability(pool.assetIn, pool.reserveIn);
    if (pool.assetOut && pool.reserveOut !== undefined) addLiability(pool.assetOut, pool.reserveOut);
  }
  for (const payout of state.pendingPayouts || []) {
    if (payout && payout.asset && payout.amountAtomic !== undefined) {
      addLiability(payout.asset, payout.amountAtomic);
    }
  }

  const violations = [];
  const allAssets = new Set([
    ...Object.keys(state.vaultTotals || {}),
    ...Object.keys(liabilities),
  ]);

  for (const asset of [...allAssets].sort()) {
    const vault = BigInt(String((state.vaultTotals && state.vaultTotals[asset]) || '0'));
    const liab = liabilities[asset] || 0n;
    if (vault < liab) {
      violations.push({
        id: 'global_per_asset_solvency',
        faultCategory: 'missing_bigint_bounds_or_negative_amount',
        asset,
        vaultAtomic: vault.toString(),
        liabilitiesAtomic: liab.toString(),
        deficitAtomic: (liab - vault).toString(),
        detail: `Insolvent vault for ${asset}: vault=${vault} < liabilities=${liab}`,
      });
    }
  }

  return {
    ok: violations.length === 0,
    violations,
    liabilities: Object.fromEntries(Object.entries(liabilities).map(([k, v]) => [k, v.toString()])),
  };
}

/**
 * Evaluates external probes from a SuperDEX HotPocket validator cluster.
 */
function evaluateSuperDexProbes(nodeProbes, {
  frostBlameEscalationStrikes = 2,
  maxOutflowBpsAlert = 1800,
} = {}) {
  const probes = Array.isArray(nodeProbes) ? nodeProbes : [];
  const compromisedNodes = [];
  const systemicAnomalies = [];

  const stateHashCounts = {};
  for (const p of probes) {
    if (p.stateHash) stateHashCounts[p.stateHash] = (stateHashCounts[p.stateHash] || 0) + 1;
  }
  let majorityStateHash = null;
  let maxCount = 0;
  for (const [h, c] of Object.entries(stateHashCounts)) {
    if (c > maxCount) {
      maxCount = c;
      majorityStateHash = h;
    }
  }
  if (maxCount <= probes.length / 2) majorityStateHash = null;

  let solvencyBreachVotes = 0;
  let velocitySurgeVotes = 0;
  let lastSolvencyDetail = null;

  for (const p of probes) {
    const nodeReasons = [];
    if (majorityStateHash && p.stateHash && p.stateHash !== majorityStateHash) {
      nodeReasons.push('state_hash_divergence');
    }
    if (Number(p.frostBlameStrikes || 0) >= frostBlameEscalationStrikes) {
      nodeReasons.push(`repeat_frost_verify_share_blame:${p.frostBlameStrikes}`);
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
        if (v.id === 'global_per_asset_solvency' || v.id === 'multihop_amount_and_slip_conservation') {
          solvencyBreachVotes += 1;
          lastSolvencyDetail = v;
        }
      }
    }
    if (Number(p.hourlyOutflowBps || 0) >= maxOutflowBpsAlert) {
      velocitySurgeVotes += 1;
    }
  }

  const quorum = Math.floor(probes.length / 2) + 1;
  if (solvencyBreachVotes >= quorum) {
    systemicAnomalies.push({
      invariantId: lastSolvencyDetail?.id || 'global_per_asset_solvency',
      faultCategory: lastSolvencyDetail?.faultCategory || 'missing_bigint_bounds_or_negative_amount',
      asset: lastSolvencyDetail?.asset || null,
      detail: lastSolvencyDetail?.detail || 'SuperDEX global solvency invariant violated',
    });
  }
  if (velocitySurgeVotes >= quorum) {
    systemicAnomalies.push({
      invariantId: 'hourly_outflow_velocity_bound',
      faultCategory: 'missing_bigint_bounds_or_negative_amount',
      detail: `SuperDEX hourly vault outflow approached circuit breaker (>= ${maxOutflowBpsAlert} bps)`,
    });
  }

  return {
    appId: 'superdex',
    healthy: compromisedNodes.length === 0 && systemicAnomalies.length === 0,
    compromisedNodes,
    systemicAnomalies,
  };
}

/**
 * Self-contained SuperDEX swap/solvency module used in live sandbox PoV & Canary-Heir drills.
 * Contains a realistic unchecked negative/overflow swap input bug that violates BigInt solvency
 * until neutralized by EverWatch's Tier-1 Guard + 4-gate verified Tier-3 patch.
 */
const SUPERDEX_SANDBOX_TARGET_SOURCE = `'use strict';

function executeRound(state, roundInput) {
  const next = JSON.parse(JSON.stringify(state));
  next.lastRound = Number(roundInput.lclSeqNo || 0);
  let rejectedCount = 0;

  for (const inp of roundInput.userInputs || []) {
    if (inp.action !== 'swap') continue;
    const pair = inp.pair;
    const pool = next.pools && next.pools[pair];
    if (!pool) {
      rejectedCount += 1;
      continue;
    }
    const trader = String(inp.trader || 'anonymous');
    const amountIn = BigInt(String(inp.amountIn || '0'));
    const minOut = BigInt(String(inp.minAmountOut || '0'));
    const x = BigInt(pool.reserveIn);
    const y = BigInt(pool.reserveOut);
    // Slip-based AMM formula: y_out = (amountIn * y) / (x + amountIn)
    const denom = x + amountIn;
    if (denom === 0n) {
      rejectedCount += 1;
      continue;
    }
    const amountOut = (amountIn * y) / denom;
    // EVERWATCH_VULN:UNCHECKED_AMOUNT
    if (amountOut < minOut) {
      rejectedCount += 1;
      continue;
    }
    const bal = next.balances[trader] || (next.balances[trader] = {});
    const curIn = BigInt(bal[pool.assetIn] || '0');
    if (curIn < amountIn) {
      rejectedCount += 1;
      continue;
    }
    bal[pool.assetIn] = (curIn - amountIn).toString();
    bal[pool.assetOut] = (BigInt(bal[pool.assetOut] || '0') + amountOut).toString();
    pool.reserveIn = (x + amountIn).toString();
    pool.reserveOut = (y - amountOut).toString();
  }

  return { state: next, rejectedCount };
}

function checkInvariants(state) {
  const liabilities = {};
  const add = (asset, v) => {
    liabilities[asset] = (liabilities[asset] || 0n) + BigInt(String(v || '0'));
  };
  for (const acct of Object.values(state.balances || {})) {
    for (const [asset, amt] of Object.entries(acct || {})) {
      if (BigInt(String(amt)) < 0n) {
        return {
          ok: false,
          violations: [{ id: 'global_per_asset_solvency', faultCategory: 'missing_bigint_bounds_or_negative_amount', detail: 'Negative balance for ' + asset }],
        };
      }
      add(asset, amt);
    }
  }
  for (const pool of Object.values(state.pools || {})) {
    if (BigInt(pool.reserveIn) <= 0n || BigInt(pool.reserveOut) <= 0n) {
      return {
        ok: false,
        violations: [{ id: 'multihop_amount_and_slip_conservation', faultCategory: 'missing_bigint_bounds_or_negative_amount', detail: 'Pool reserve drained or negative' }],
      };
    }
    add(pool.assetIn, pool.reserveIn);
    add(pool.assetOut, pool.reserveOut);
  }
  const violations = [];
  for (const [asset, liab] of Object.entries(liabilities)) {
    const vault = BigInt(String((state.vaultTotals && state.vaultTotals[asset]) || '0'));
    if (vault < liab) {
      violations.push({
        id: 'global_per_asset_solvency',
        faultCategory: 'missing_bigint_bounds_or_negative_amount',
        asset,
        detail: 'Insolvent vault for ' + asset + ': vault=' + vault + ' < liabilities=' + liab,
      });
    }
  }
  return { ok: violations.length === 0, violations };
}

module.exports = { executeRound, checkInvariants };
`;

module.exports = {
  SUPERDEX_ASSETS,
  createSuperDexManifest,
  checkSuperDexGlobalSolvency,
  evaluateSuperDexProbes,
  SUPERDEX_SANDBOX_TARGET_SOURCE,
};
