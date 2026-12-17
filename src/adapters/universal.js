'use strict';

const { defineEverWatchManifest } = require('../../sdk/manifest');

function resolvePath(obj, dotPath) {
  const parts = String(dotPath || '').split('.').filter(Boolean);
  let cur = obj;
  for (const p of parts) {
    if (!cur || typeof cur !== 'object' || !Object.prototype.hasOwnProperty.call(cur, p)) return undefined;
    cur = cur[p];
  }
  return cur;
}

/**
 * Universal schema-driven adapter so ANY third-party HotPocket contract or external
 * HTTP/WS application can integrate EverWatch via `everwatch.manifest.json` without
 * modifying EverWatch core code.
 *
 * Supported declarative `customInvariants` kinds:
 *   - `bigint_gte_field`: `BigInt(leftPath) >= BigInt(rightPath)` (conservation / reserve checks)
 *   - `numeric_lte`: `Number(fieldPath) <= max` (rate / latency / memory limits)
 *   - `field_equals`: `resolvePath(probe, fieldPath) === expected` (sealed codeHash / mode checks)
 */
function createUniversalAdapter(manifestSpec) {
  const manifest = defineEverWatchManifest(manifestSpec);

  function evaluateCustomInvariants(stateOrProbe) {
    const violations = [];
    for (const rule of manifest.customInvariants || []) {
      if (rule.kind === 'bigint_gte_field') {
        const leftRaw = resolvePath(stateOrProbe, rule.leftPath);
        const rightRaw = resolvePath(stateOrProbe, rule.rightPath);
        if (leftRaw !== undefined && rightRaw !== undefined) {
          const l = BigInt(String(leftRaw));
          const r = BigInt(String(rightRaw));
          if (l < r) {
            violations.push({
              id: rule.id,
              faultCategory: rule.faultCategory || 'missing_bigint_bounds_or_negative_amount',
              detail: `${rule.leftPath} (${l}) < ${rule.rightPath} (${r})`,
            });
          }
        }
      } else if (rule.kind === 'numeric_lte') {
        const v = resolvePath(stateOrProbe, rule.fieldPath);
        if (v !== undefined && Number(v) > Number(rule.max)) {
          violations.push({
            id: rule.id,
            faultCategory: rule.faultCategory || 'unbounded_batch_or_channel_griefing',
            detail: `${rule.fieldPath} (${v}) > max (${rule.max})`,
          });
        }
      } else if (rule.kind === 'field_equals') {
        const v = resolvePath(stateOrProbe, rule.fieldPath);
        if (v !== rule.expected) {
          violations.push({
            id: rule.id,
            faultCategory: rule.faultCategory || 'config_or_code_tamper',
            detail: `${rule.fieldPath} (${v}) !== expected (${rule.expected})`,
          });
        }
      }
    }
    return { ok: violations.length === 0, violations };
  }

  function evaluateProbes(nodeProbes) {
    const probes = Array.isArray(nodeProbes) ? nodeProbes : [];
    const compromisedNodes = [];
    const systemicAnomalies = [];

    const stateHashCounts = {};
    for (const p of probes) {
      if (p.stateHash) stateHashCounts[p.stateHash] = (stateHashCounts[p.stateHash] || 0) + 1;
    }
    let majHash = null;
    let maxC = 0;
    for (const [h, c] of Object.entries(stateHashCounts)) {
      if (c > maxC) {
        maxC = c;
        majHash = h;
      }
    }
    if (maxC <= probes.length / 2) majHash = null;

    const violationVotes = {};
    for (const p of probes) {
      if (majHash && p.stateHash && p.stateHash !== majHash) {
        compromisedNodes.push({
          pubKeyHex: p.nodePublicKey,
          peerEndpoint: p.peerEndpoint || null,
          reasons: ['state_hash_divergence'],
        });
      }
      const customRes = evaluateCustomInvariants(p);
      const combined = [
        ...(customRes.violations || []),
        ...((p.invariantReport && p.invariantReport.violations) || []),
      ];
      for (const v of combined) {
        const key = `${v.id}:${v.faultCategory || 'generic'}`;
        if (!violationVotes[key]) violationVotes[key] = { count: 0, sample: v };
        violationVotes[key].count += 1;
      }
    }

    const quorum = Math.floor(probes.length / 2) + 1;
    for (const entry of Object.values(violationVotes)) {
      if (entry.count >= quorum) {
        systemicAnomalies.push({
          invariantId: entry.sample.id,
          faultCategory: entry.sample.faultCategory || 'generic_exploit',
          detail: entry.sample.detail || 'Universal invariant violated across quorum',
        });
      }
    }

    return {
      appId: manifest.appId,
      healthy: compromisedNodes.length === 0 && systemicAnomalies.length === 0,
      compromisedNodes,
      systemicAnomalies,
    };
  }

  return {
    manifest,
    evaluateCustomInvariants,
    evaluateProbes,
  };
}

module.exports = {
  createUniversalAdapter,
};
