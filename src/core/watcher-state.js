'use strict';

const { canonicalStringify, sha256Hex } = require('./canonical');
const { CERT_TYPES, verifyPatchApproval } = require('../crypto/frost');
const { validateManifest } = require('../../sdk/manifest');
const { validateGuardSpec } = require('../../sdk/guard-vm');

function createInitialWatcherState(config = {}) {
  return {
    version: 1,
    clusterId: config.clusterId || 'everwatch-cluster-01',
    quorumMin: Number(config.quorumMin || 5),
    quorumMax: Number(config.quorumMax || 7),
    watcherGroupPubKeyHex: config.watcherGroupPubKeyHex || null,
    clusterLocked: Boolean(config.clusterLocked || false),
    pendingClusterLock: null,
    lastRound: 0,
    lastTimestampMs: 0,
    certNonce: 0,
    registeredTargets: {},
    incidents: {},
    confirmedObservationDigests: {},
    patchProposals: {},
    mintedCertificates: [],
    watcherBlameStrikes: {},
    quarantinedWatchers: {},
    simulatedFaultsByWatcher: {},
  };
}

function nextCertId(state, lclSeqNo, prefix) {
  state.certNonce = Number(state.certNonce || 0) + 1;
  return `${prefix}-${lclSeqNo}-${state.certNonce}`;
}

function applyBlameStrike(state, watcherPubKey, reason, lclSeqNo, config, outputs) {
  const pk = String(watcherPubKey || '').trim().toLowerCase();
  if (!pk) return;
  const threshold = Number(config.blameStrikeQuarantineThreshold ?? 2);
  const quarantineRounds = Number(config.watcherQuarantineRounds ?? 50);
  const weight = reason === 'malicious_patch_rejected_gate1' || reason === 'sandbox_os_permission_denied' ? threshold : 1;
  state.watcherBlameStrikes[pk] = Number(state.watcherBlameStrikes[pk] || 0) + weight;
  outputs.push({
    type: 'watcher_blamed',
    watcherPubKey: pk,
    reason,
    strikes: state.watcherBlameStrikes[pk],
  });
  if (state.watcherBlameStrikes[pk] >= threshold) {
    const untilRound = Number(lclSeqNo) + quarantineRounds;
    state.quarantinedWatchers[pk] = untilRound;
    outputs.push({
      type: 'watcher_quarantined',
      watcherPubKey: pk,
      reason,
      untilRound,
    });
  }
}

/**
 * Pure deterministic HotPocket BFT state transition for the EverWatch Watcher Cluster.
 *
 * Guarantees:
 *   - ZERO unilateral watcher control: every incident confirmation, Guard, Isolation,
 *     and Patch approval requires `>= quorumMin` (`5-of-7`) independent non-quarantined UNL watchers.
 *   - ZERO wall-clock `Date.now()` or `Math.random()`: driven solely by consensus `lclSeqNo` and `timestampMs`.
 *   - Deterministic rogue-watcher blame & quarantine on forged FROST shares, malicious
 *     patches rejected by Gate 1 / OS sandbox, or dishonest verification votes.
 */
function processWatcherRound(prevState, {
  lclSeqNo = 0,
  timestampMs = 0,
  userInputs = [],
  nplObservations = [],
  validUnlPubKeys = [],
  frostBlamedWatchers = [],
  config = {},
} = {}) {
  const state = JSON.parse(canonicalStringify(prevState));
  state.lastRound = Number(lclSeqNo);
  state.lastTimestampMs = Number(timestampMs);

  const outputs = [];
  const certIntents = [];

  const validUnlSet = new Set(
    (validUnlPubKeys || []).map((k) => String(k || '').trim().toLowerCase()).filter(Boolean)
  );
  const quorumMin = Number(state.quorumMin || config.quorumMin || 5);

  // 1. Expire finished watcher quarantines deterministically
  for (const [pk, untilRound] of Object.entries({ ...state.quarantinedWatchers })) {
    if (Number(lclSeqNo) >= Number(untilRound)) {
      delete state.quarantinedWatchers[pk];
      outputs.push({ type: 'watcher_quarantine_expired', watcherPubKey: pk, lclSeqNo });
    }
  }

  // 2. Record any FROST.verifyShare identifiable-abort blame strikes
  for (const b of frostBlamedWatchers || []) {
    const pk = typeof b === 'string' ? b : b.pubKeyHex;
    applyBlameStrike(state, pk, (b && b.reason) || 'frost_invalid_share', lclSeqNo, config, outputs);
  }

  // 3. Process ordered user/governance inputs (target registration, certificate recording)
  for (const inp of userInputs || []) {
    if (!inp || typeof inp !== 'object') continue;
    if (inp.action === 'register_target') {
      try {
        const manifest = validateManifest(inp.manifest);
        state.registeredTargets[manifest.appId] = {
          manifest,
          targetHosts: Array.isArray(inp.targetHosts) ? inp.targetHosts : [],
          adapterType: inp.adapterType || 'universal',
          registeredAtLcl: Number(lclSeqNo),
        };
        outputs.push({ ok: true, type: 'target_registered', appId: manifest.appId, custodyMode: manifest.custodyMode });
      } catch (err) {
        outputs.push({ ok: false, type: 'target_register_rejected', error: err.message });
      }
    } else if (inp.action === 'set_watcher_group_pubkey' && !state.watcherGroupPubKeyHex) {
      const pk = String(inp.groupPubKeyHex || '').trim().toLowerCase();
      if (/^[0-9a-f]{64}$/.test(pk)) {
        state.watcherGroupPubKeyHex = pk;
        outputs.push({ ok: true, type: 'watcher_group_pubkey_set', groupPubKeyHex: pk });
      }
    } else if (inp.action === 'set_watcher_fault_mode') {
      const pk = String(inp.watcherPubKey || '').trim().toLowerCase();
      const mode = inp.faultMode === null || inp.faultMode === undefined ? null : String(inp.faultMode);
      const validModes = new Set([null, 'offline', 'corrupt_round2', 'drop_round2']);
      if (!state.simulatedFaultsByWatcher || typeof state.simulatedFaultsByWatcher !== 'object') {
        state.simulatedFaultsByWatcher = {};
      }
      if (!pk || !validModes.has(mode)) {
        outputs.push({ ok: false, type: 'watcher_fault_mode_rejected', error: 'invalid_watcher_or_fault_mode' });
      } else {
        if (mode === null) {
          delete state.simulatedFaultsByWatcher[pk];
        } else {
          state.simulatedFaultsByWatcher[pk] = mode;
        }
        outputs.push({ ok: true, type: 'watcher_fault_mode_updated', watcherPubKey: pk, faultMode: mode });
      }
    } else if (inp.action === 'submit_crs_patch_candidate') {
      const target = state.registeredTargets[inp.appId];
      const patchId = String(inp.patchId || '').trim();
      if (!target) {
        outputs.push({ ok: false, type: 'crs_patch_candidate_rejected', error: 'unknown_app_id' });
      } else if (!patchId || state.patchProposals[patchId]) {
        outputs.push({ ok: false, type: 'crs_patch_candidate_rejected', error: 'missing_or_duplicate_patch_id', patchId });
      } else if (!inp.bundleBase64 || typeof inp.bundleBase64 !== 'string') {
        outputs.push({ ok: false, type: 'crs_patch_candidate_rejected', error: 'missing_bundle_base64', patchId });
      } else {
        state.patchProposals[patchId] = {
          patchId,
          appId: inp.appId,
          incidentId: inp.incidentId || null,
          proposerPubKey: 'external_crs',
          source: 'external_crs',
          engine: inp.engine || 'llm_crs_gemini_wasm_kernel',
          patchedCodeHash: inp.patchedCodeHash ? String(inp.patchedCodeHash).toLowerCase() : null,
          bundleSha256: inp.bundleSha256 ? String(inp.bundleSha256).toLowerCase() : null,
          bundleBase64: String(inp.bundleBase64),
          bundleFileName: inp.bundleFileName || 'kernel.wasm',
          activateAtLcl: Number(inp.activateAtLcl ?? Number(lclSeqNo) + 2),
          canaryClusterId: inp.canaryClusterId || null,
          canaryVaultAddresses: inp.canaryVaultAddresses || {},
          crsMetadata: inp.metadata && typeof inp.metadata === 'object' ? inp.metadata : null,
          proposedAtLcl: Number(lclSeqNo),
          status: 'pending_verification',
          votesByWatcher: {},
          verifiedTuple: null,
          explicitApproval: null,
          approvedCertId: null,
        };
        if (inp.incidentId && state.incidents[inp.incidentId] && !state.incidents[inp.incidentId].patchIds.includes(patchId)) {
          state.incidents[inp.incidentId].patchIds.push(patchId);
        }
        outputs.push({
          ok: true,
          type: 'crs_patch_candidate_submitted',
          patchId,
          appId: inp.appId,
          engine: state.patchProposals[patchId].engine,
        });
      }
    } else if (inp.action === 'approve_verified_patch') {
      const patchId = String(inp.patchId || '').trim();
      const prop = state.patchProposals[patchId];
      if (!prop || prop.status !== 'verified_awaiting_approval' || !prop.verifiedTuple) {
        outputs.push({
          ok: false,
          type: 'patch_explicit_approval_rejected',
          patchId,
          error: !prop ? 'unknown_patch_id' : `invalid_patch_status:${prop.status}`,
        });
      } else {
        const target = state.registeredTargets[prop.appId];
        const expectedApprover = target?.manifest?.patchApproverPubKeyHex;
        const check = verifyPatchApproval(inp.approval, expectedApprover, {
          appId: prop.appId,
          patchId: prop.patchId,
          patchedCodeHash: prop.verifiedTuple.patchedCodeHash,
          bundleSha256: prop.bundleSha256,
          tupleDigest: prop.verifiedTuple.tupleDigest,
        });
        if (!check.ok) {
          outputs.push({
            ok: false,
            type: 'patch_explicit_approval_rejected',
            patchId,
            error: check.error,
          });
        } else {
          const certId = nextCertId(state, lclSeqNo, 'ew-patch');
          prop.status = 'approved';
          prop.approvedCertId = certId;
          prop.approvedAtLcl = Number(lclSeqNo);
          prop.explicitApproval = inp.approval;
          const anchorLcl = Math.max(
            Number(prop.activateAtLcl || 0),
            Number(inp.targetLclSeqNo || 0),
            Number(lclSeqNo)
          );
          const patchPayload = {
            certId,
            patchId: prop.patchId,
            appId: prop.appId,
            incidentId: prop.incidentId,
            patchedCodeHash: prop.verifiedTuple.patchedCodeHash,
            bundleSha256: prop.bundleSha256,
            ...(prop.bundleBase64 ? { bundleBase64: prop.bundleBase64 } : {}),
            bundleFileName: prop.bundleFileName,
            activateAtLcl: Math.max(
              Number(prop.activateAtLcl || 0),
              Number(inp.targetLclSeqNo || 0) + 1,
              Number(lclSeqNo) + 1
            ),
            canaryClusterId: prop.canaryClusterId,
            canaryVaultAddresses: prop.canaryVaultAddresses,
            explicitApproval: inp.approval,
            verification: {
              gatesPassed: prop.verifiedTuple.gatesPassed,
              quorumMatchingWatchers: prop.verifiedTuple.quorumMatchingWatchers,
              postPoVStateHash: prop.verifiedTuple.postPoVStateHash,
              postShadowStateHash: prop.verifiedTuple.postShadowStateHash,
              tupleDigest: prop.verifiedTuple.tupleDigest,
            },
            issuedAtLcl: Number(lclSeqNo),
            expiresAtLcl: anchorLcl + Number(config.defaultGuardTtlRounds || 300),
          };
          certIntents.push({ certType: CERT_TYPES.PATCH, payload: patchPayload });
          if (prop.incidentId && state.incidents[prop.incidentId]) {
            state.incidents[prop.incidentId].status = 'patch_approved';
          }
          outputs.push({
            ok: true,
            type: 'patch_explicitly_approved',
            patchId: prop.patchId,
            appId: prop.appId,
            certId,
            approverPubKeyHex: check.approverPubKeyHex,
            approvalDigestHex: check.digestHex,
          });
        }
      }
    }
  }

  // Filter NPL observations to non-quarantined UNL members only
  const eligibleObs = [];
  for (const raw of nplObservations || []) {
    const sender = String(raw.senderPubKey || '').trim().toLowerCase();
    const body = raw.body || raw;
    if (!sender) continue;
    if (validUnlSet.size > 0 && !validUnlSet.has(sender)) continue;
    if (state.quarantinedWatchers[sender]) continue;
    eligibleObs.push({ sender, body });
  }

  // 4. Aggregate Tier-1 / Tier-2 Incident Observations (require >= quorumMin identical digests)
  const obsBuckets = new Map();
  for (const { sender, body } of eligibleObs) {
    if (body.type !== 'watcher_probe_observation') continue;
    const target = state.registeredTargets[body.appId];
    if (!target) continue;

    const canonicalObs = {
      appId: body.appId,
      anomalyKind: body.anomalyKind, // 'class_a_exploit' | 'class_b_host_compromise'
      incidentKey: body.incidentKey,
      compromisedPubKeyHex: body.compromisedPubKeyHex || null,
      peerEndpoint: body.peerEndpoint || null,
      reason: body.reason || null,
      invariantId: body.invariantId || null,
      faultCategory: body.faultCategory || null,
      guardSpec: body.guardSpec || null,
      ...(body.wasmGuardSha256 ? { wasmGuardSha256: String(body.wasmGuardSha256).toLowerCase() } : {}),
      ...(body.wasmGuardBase64 ? { wasmGuardBase64: String(body.wasmGuardBase64) } : {}),
    };
    const digest = sha256Hex(canonicalStringify(canonicalObs));
    if (state.confirmedObservationDigests[digest]) continue;

    if (!obsBuckets.has(digest)) {
      obsBuckets.set(digest, { canonicalObs, voters: new Set() });
    }
    obsBuckets.get(digest).voters.add(sender);
  }

  for (const [digest, bucket] of [...obsBuckets.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    if (bucket.voters.size < quorumMin) {
      outputs.push({
        type: 'observation_below_quorum',
        appId: bucket.canonicalObs.appId,
        incidentKey: bucket.canonicalObs.incidentKey,
        votes: bucket.voters.size,
        required: quorumMin,
      });
      continue;
    }

    // Quorum confirmed!
    state.confirmedObservationDigests[digest] = Number(lclSeqNo);
    const obs = bucket.canonicalObs;
    const target = state.registeredTargets[obs.appId];
    const incidentId = `inc-${digest.slice(0, 12)}`;
    const defaultTtl = Number(config.defaultGuardTtlRounds || 300);

    const incident = {
      incidentId,
      appId: obs.appId,
      kind: obs.anomalyKind,
      incidentKey: obs.incidentKey,
      invariantId: obs.invariantId,
      faultCategory: obs.faultCategory,
      reason: obs.reason,
      confirmedAtLcl: Number(lclSeqNo),
      confirmingWatchers: [...bucket.voters].sort(),
      status: 'confirmed',
      guardCertId: null,
      isolateCertId: null,
      patchIds: [],
    };

    if (obs.anomalyKind === 'class_b_host_compromise') {
      const certId = nextCertId(state, lclSeqNo, 'ew-isolate');
      incident.isolateCertId = certId;
      incident.compromisedPubKeyHex = obs.compromisedPubKeyHex;
      const isolatePayload = {
        certId,
        appId: obs.appId,
        incidentId,
        compromisedPubKeyHex: obs.compromisedPubKeyHex,
        peerEndpoint: obs.peerEndpoint,
        reason: obs.reason || 'byzantine_host_divergence',
        quarantineUntilLcl: Number(lclSeqNo) + 500,
        evictFromUnl: !target.manifest.unlFused,
        triggerFrostRekey: true,
        issuedAtLcl: Number(lclSeqNo),
        expiresAtLcl: Number(lclSeqNo) + defaultTtl,
      };
      certIntents.push({ certType: CERT_TYPES.ISOLATE, payload: isolatePayload });
      outputs.push({
        type: 'incident_confirmed_class_b_isolate',
        incidentId,
        appId: obs.appId,
        compromisedPubKeyHex: obs.compromisedPubKeyHex,
        certId,
        confirmingCount: bucket.voters.size,
      });
    } else if (obs.anomalyKind === 'class_a_exploit') {
      if (obs.guardSpec) {
        try {
          validateGuardSpec(obs.guardSpec, target.manifest);
          const certId = nextCertId(state, lclSeqNo, 'ew-guard');
          incident.guardCertId = certId;
          const guardPayload = {
            certId,
            appId: obs.appId,
            incidentId,
            guardSpec: obs.guardSpec,
            ...(obs.wasmGuardSha256 ? { wasmGuardSha256: obs.wasmGuardSha256 } : {}),
            ...(obs.wasmGuardBase64 ? { wasmGuardBase64: obs.wasmGuardBase64 } : {}),
            issuedAtLcl: Number(lclSeqNo),
            expiresAtLcl: Number(obs.guardSpec.expiresAtLcl),
          };
          certIntents.push({ certType: CERT_TYPES.GUARD, payload: guardPayload });
        } catch (err) {
          outputs.push({
            type: 'guard_spec_rejected_monotonic',
            incidentId,
            error: err.message,
          });
        }
      }
      outputs.push({
        type: 'incident_confirmed_class_a_exploit',
        incidentId,
        appId: obs.appId,
        invariantId: obs.invariantId,
        guardCertId: incident.guardCertId,
        confirmingCount: bucket.voters.size,
      });
    }

    state.incidents[incidentId] = incident;
  }

  // 5. Ingest Tier-3 Candidate Patch Proposals (asymmetric off-consensus generation -> proposal only!)
  for (const { sender, body } of eligibleObs) {
    if (body.type !== 'propose_patch') continue;
    const target = state.registeredTargets[body.appId];
    if (!target) continue;
    const patchId = String(body.patchId || '').trim();
    if (!patchId || state.patchProposals[patchId]) continue;

    state.patchProposals[patchId] = {
      patchId,
      appId: body.appId,
      incidentId: body.incidentId || null,
      proposerPubKey: sender,
      engine: body.engine || 'unknown',
      patchedCodeHash: String(body.patchedCodeHash || '').toLowerCase(),
      bundleSha256: body.bundleSha256 ? String(body.bundleSha256).toLowerCase() : null,
      ...(body.bundleBase64 ? { bundleBase64: String(body.bundleBase64) } : {}),
      bundleFileName: body.bundleFileName || 'index.js',
      activateAtLcl: Number(body.activateAtLcl ?? Number(lclSeqNo) + 2),
      canaryClusterId: body.canaryClusterId || null,
      canaryVaultAddresses: body.canaryVaultAddresses || {},
      proposedAtLcl: Number(lclSeqNo),
      status: 'pending_verification',
      votesByWatcher: {},
      approvedCertId: null,
    };
    if (body.incidentId && state.incidents[body.incidentId]) {
      state.incidents[body.incidentId].patchIds.push(patchId);
    }
    outputs.push({
      type: 'patch_proposed',
      patchId,
      appId: body.appId,
      proposerPubKey: sender,
    });
  }

  // 6. Aggregate Symmetric Independent 4-Gate Sandbox Verification Votes
  for (const { sender, body } of eligibleObs) {
    if (body.type !== 'vote_patch_verification') continue;
    const proposal = state.patchProposals[body.patchId];
    if (!proposal || proposal.status !== 'pending_verification') continue;
    if (proposal.votesByWatcher[sender]) continue; // one vote per watcher per patch

    const ok = Boolean(body.ok && Number(body.gatesPassed) === 4);
    const tupleDigest = ok
      ? sha256Hex(
          canonicalStringify({
            patchedCodeHash: String(body.patchedCodeHash || '').toLowerCase(),
            postPoVStateHash: String(body.postPoVStateHash || '').toLowerCase(),
            postShadowStateHash: String(body.postShadowStateHash || '').toLowerCase(),
          })
        )
      : null;

    proposal.votesByWatcher[sender] = {
      ok,
      gatesPassed: Number(body.gatesPassed || 0),
      failedGate: body.failedGate || null,
      patchedCodeHash: body.patchedCodeHash ? String(body.patchedCodeHash).toLowerCase() : null,
      postPoVStateHash: body.postPoVStateHash ? String(body.postPoVStateHash).toLowerCase() : null,
      postShadowStateHash: body.postShadowStateHash ? String(body.postShadowStateHash).toLowerCase() : null,
      tupleDigest,
      votedAtLcl: Number(lclSeqNo),
    };
  }

  // Evaluate patch proposals that reached quorum
  for (const patchId of Object.keys(state.patchProposals).sort()) {
    const prop = state.patchProposals[patchId];
    if (prop.status !== 'pending_verification') continue;

    const target = state.registeredTargets[prop.appId];
    const reqQuorum = Math.max(quorumMin, Number(target?.manifest?.minPatchWatchers || quorumMin));

    const passByDigest = new Map();
    const failVoters = [];
    let maliciousGateFailCount = 0;

    for (const [watcherPk, v] of Object.entries(prop.votesByWatcher)) {
      if (v.ok && v.tupleDigest) {
        if (!passByDigest.has(v.tupleDigest)) passByDigest.set(v.tupleDigest, []);
        passByDigest.get(v.tupleDigest).push({ watcherPk, vote: v });
      } else {
        failVoters.push({ watcherPk, vote: v });
        if (v.failedGate === 'gate1_static_audit' || v.failedGate === 'sandbox_os_permission_denied') {
          maliciousGateFailCount += 1;
        }
      }
    }

    // Check if an identical 4-gate verification tuple reached supermajority quorum
    let winningDigest = null;
    let winningEntries = null;
    for (const [dig, list] of [...passByDigest.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      if (list.length >= reqQuorum) {
        winningDigest = dig;
        winningEntries = list;
        break;
      }
    }

    if (winningDigest && winningEntries) {
      const ref = winningEntries[0].vote;

      // Blame any watcher who submitted a contradictory ok:true tuple digest
      for (const [dig, list] of passByDigest.entries()) {
        if (dig === winningDigest) continue;
        for (const item of list) {
          applyBlameStrike(state, item.watcherPk, 'contradictory_patch_state_hash_vote', lclSeqNo, config, outputs);
        }
      }

      if (target?.manifest?.patchApprovalPolicy === 'explicit_approval') {
        prop.status = 'verified_awaiting_approval';
        prop.verifiedAtLcl = Number(lclSeqNo);
        prop.verifiedTuple = {
          gatesPassed: 4,
          quorumMatchingWatchers: winningEntries.length,
          patchedCodeHash: ref.patchedCodeHash,
          postPoVStateHash: ref.postPoVStateHash,
          postShadowStateHash: ref.postShadowStateHash,
          tupleDigest: winningDigest,
        };
        if (prop.incidentId && state.incidents[prop.incidentId]) {
          state.incidents[prop.incidentId].status = 'patch_verified_awaiting_approval';
        }
        outputs.push({
          type: 'patch_verified_awaiting_approval',
          patchId: prop.patchId,
          appId: prop.appId,
          matchingWatchers: winningEntries.length,
          patchedCodeHash: ref.patchedCodeHash,
          postPoVStateHash: ref.postPoVStateHash,
          postShadowStateHash: ref.postShadowStateHash,
          tupleDigest: winningDigest,
        });
      } else {
        const certId = nextCertId(state, lclSeqNo, 'ew-patch');
        prop.status = 'approved';
        prop.approvedCertId = certId;
        prop.approvedAtLcl = Number(lclSeqNo);

        const anchorLcl = Math.max(Number(prop.activateAtLcl || 0), Number(lclSeqNo));
        const patchPayload = {
          certId,
          patchId: prop.patchId,
          appId: prop.appId,
          incidentId: prop.incidentId,
          patchedCodeHash: ref.patchedCodeHash,
          bundleSha256: prop.bundleSha256,
          ...(prop.bundleBase64 ? { bundleBase64: prop.bundleBase64 } : {}),
          bundleFileName: prop.bundleFileName,
          activateAtLcl: Math.max(Number(prop.activateAtLcl || 0), Number(lclSeqNo) + 1),
          canaryClusterId: prop.canaryClusterId,
          canaryVaultAddresses: prop.canaryVaultAddresses,
          verification: {
            gatesPassed: 4,
            quorumMatchingWatchers: winningEntries.length,
            postPoVStateHash: ref.postPoVStateHash,
            postShadowStateHash: ref.postShadowStateHash,
            tupleDigest: winningDigest,
          },
          issuedAtLcl: Number(lclSeqNo),
          expiresAtLcl: anchorLcl + Number(config.defaultGuardTtlRounds || 300),
        };
        certIntents.push({ certType: CERT_TYPES.PATCH, payload: patchPayload });
        if (prop.incidentId && state.incidents[prop.incidentId]) {
          state.incidents[prop.incidentId].status = 'patch_approved';
        }
        outputs.push({
          type: 'patch_approved_quorum',
          patchId: prop.patchId,
          appId: prop.appId,
          certId,
          matchingWatchers: winningEntries.length,
          patchedCodeHash: ref.patchedCodeHash,
          postPoVStateHash: ref.postPoVStateHash,
          postShadowStateHash: ref.postShadowStateHash,
        });
      }
    } else if (failVoters.length >= reqQuorum) {
      prop.status = 'rejected';
      prop.rejectedAtLcl = Number(lclSeqNo);
      const isMalicious = maliciousGateFailCount >= Math.ceil(reqQuorum / 2);
      const blameReason = isMalicious ? 'malicious_patch_rejected_gate1' : 'invalid_patch_rejected';
      if (prop.source !== 'external_crs' && prop.proposerPubKey && (validUnlSet.size === 0 || validUnlSet.has(prop.proposerPubKey))) {
        applyBlameStrike(state, prop.proposerPubKey, blameReason, lclSeqNo, config, outputs);
      }
      outputs.push({
        type: 'patch_rejected_quorum',
        patchId: prop.patchId,
        appId: prop.appId,
        proposerPubKey: prop.proposerPubKey,
        rejectingWatchers: failVoters.length,
        maliciousSecurityViolation: isMalicious,
      });
    }
  }

  return {
    state,
    outputs,
    certIntents,
    stateHash: sha256Hex(canonicalStringify(state)),
  };
}

module.exports = {
  createInitialWatcherState,
  processWatcherRound,
};
