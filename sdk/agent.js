'use strict';

const fs = require('fs');
const path = require('path');
const { validateManifest } = require('./manifest');
const { validateGuardSpec, evaluateGuards, computeEffectiveConfig } = require('./guard-vm');
const { PoVRingBuffer } = require('./pov-ring-buffer');
const { CERT_TYPES, verifyWatcherCertificate, verifyPatchApproval } = require('../src/crypto/frost');
const { canonicalStringify, sha256Hex } = require('../src/core/canonical');
const { auditCandidateWasmBinary, instantiateDeterministicWasm, hashActorIdI32, computeRouteBit } = require('../src/wasm');

function writePatchCfgUnlEviction(stateDir, evictedPubKeyHex) {
  const patchPath = path.resolve(stateDir, '..', 'patch.cfg');
  if (!fs.existsSync(patchPath)) return { updated: false, reason: 'patch_cfg_not_found' };
  const existing = JSON.parse(fs.readFileSync(patchPath, 'utf8'));
  const normEvicted = String(evictedPubKeyHex || '').trim().toLowerCase();
  const prevUnl = Array.isArray(existing.unl) ? existing.unl : [];
  const nextUnl = prevUnl.filter((k) => String(k).trim().toLowerCase() !== normEvicted);
  if (nextUnl.length === prevUnl.length) {
    return { updated: false, reason: 'pubkey_not_in_unl' };
  }
  if (nextUnl.length === 0) {
    return { updated: false, reason: 'refuse_empty_unl' };
  }
  const updated = { ...existing, unl: nextUnl };
  const tmp = `${patchPath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(updated, null, 2) + '\n', { mode: 0o664 });
  fs.renameSync(tmp, patchPath);
  return { updated: true, prevUnlCount: prevUnl.length, nextUnlCount: nextUnl.length, patchPath };
}

function stageAtomicPostExecSwap({ stateDir, stagingDir, bundleFileName = 'index.js', bundleBytes, expectedCodeHash, activateAtLcl }) {
  fs.mkdirSync(stagingDir, { recursive: true, mode: 0o755 });
  const stagedBundlePath = path.join(stagingDir, `${bundleFileName}.next`);
  fs.writeFileSync(stagedBundlePath, bundleBytes, { mode: 0o644 });

  // HotPocket POST_EXEC_SCRIPT_NAME ("post_exec.sh") runs atomically right after the consensus round exits
  const postExecPath = path.join(stateDir, 'post_exec.sh');
  const targetBundlePath = path.join(stateDir, bundleFileName);
  const script = [
    '#!/bin/sh',
    'set -eu',
    `# EverWatch deterministic Tier-3 hot-swap scheduled for lcl=${activateAtLcl} sha256=${expectedCodeHash}`,
    `STAGED=${JSON.stringify(stagedBundlePath)}`,
    `TARGET=${JSON.stringify(targetBundlePath)}`,
    'if [ -f "$TARGET" ]; then',
    '  cp -f "$TARGET" "${TARGET}.prev"',
    'fi',
    'if [ -f "$STAGED" ]; then',
    '  cp -f "$STAGED" "$TARGET"',
    '  rm -f "$STAGED"',
    'fi',
    'if [ ! -f "../patch.cfg" ]; then',
    '  rm -f "$0"',
    'fi',
    '',
  ].join('\n');
  fs.writeFileSync(postExecPath, script, { mode: 0o755 });
  return { stagedBundlePath, postExecPath, targetBundlePath, prevBackupPath: `${targetBundlePath}.prev` };
}

function stageAtomicPostExecRollback({ stateDir, bundleFileName = 'kernel.wasm', reason = 'canary_trap', lclSeqNo = 0 }) {
  const postExecPath = path.join(stateDir, 'post_exec.sh');
  const targetBundlePath = path.join(stateDir, bundleFileName);
  const prevBackupPath = `${targetBundlePath}.prev`;
  const script = [
    '#!/bin/sh',
    'set -eu',
    `# EverWatch deterministic automatic rollback at lcl=${lclSeqNo} reason=${reason}`,
    `PREV=${JSON.stringify(prevBackupPath)}`,
    `TARGET=${JSON.stringify(targetBundlePath)}`,
    'if [ -f "$PREV" ]; then',
    '  cp -f "$PREV" "$TARGET"',
    'fi',
    'if [ ! -f "../patch.cfg" ]; then',
    '  rm -f "$0"',
    'fi',
    '',
  ].join('\n');
  fs.writeFileSync(postExecPath, script, { mode: 0o755 });
  return { postExecPath, targetBundlePath, prevBackupPath };
}

/**
 * Universal EverWatch target-application integration agent (`@everwatch/sdk`).
 *
 * Embeddable in ANY HotPocket contract or external application to provide:
 *   1. Deterministic telemetry & invariant probe (`handleProbe`)
 *   2. Out-of-contract_fs PoV reproducer ring-buffer (`recordRound`, `extractReproducerBundle`)
 *   3. FROST-verified Tier-1 Guard VM (`beforeRound`), Tier-2 Host Isolation,
 *      and Tier-3 atomic `post_exec.sh` hot-swap (non-custodial) or verified
 *      7-day Canary Heir succession (zero-admin vault).
 */
class EverWatchTargetAgent {
  constructor({ manifest, cacheDir = null, stateDir = null, hooks = {} }) {
    this.manifest = validateManifest(manifest);
    this.cacheDir = cacheDir ? path.resolve(cacheDir) : null;
    this.stateDir = stateDir ? path.resolve(stateDir) : null;
    this.hooks = hooks || {};
    this.ringBuffer = new PoVRingBuffer({
      appId: this.manifest.appId,
      cacheDir: this.cacheDir,
      capacity: hooks.ringCapacity || 128,
    });
    this._wasmGuardCache = new Map();
  }

  _getWasmGuardHandle(guardEntry) {
    if (!guardEntry || !guardEntry.wasmGuardBase64) return null;
    const key = guardEntry.wasmGuardSha256 || sha256Hex(Buffer.from(guardEntry.wasmGuardBase64, 'base64'));
    if (this._wasmGuardCache.has(key)) {
      return this._wasmGuardCache.get(key);
    }
    const bytes = Buffer.from(guardEntry.wasmGuardBase64, 'base64');
    const handle = instantiateDeterministicWasm(bytes, { fuelLimit: Number(guardEntry.maxOps || 2000), audit: true });
    this._wasmGuardCache.set(key, handle);
    return handle;
  }

  ensureStateBucket(state) {
    if (!state.everwatch || typeof state.everwatch !== 'object') {
      state.everwatch = {
        appId: this.manifest.appId,
        custodyMode: this.manifest.custodyMode,
        watcherQuorumPubKeyHex: this.manifest.watcherQuorumPubKeyHex,
        appliedCertIds: {},
        activeGuards: {},
        quarantinedNodes: {},
        pendingNomadReplacements: [],
        expectedCodeHash: null,
        pendingHotSwap: null,
        canaryHeirProposal: null,
        certAuditLog: [],
      };
    }
    return state.everwatch;
  }

  handleProbe(state, runtimeTelemetry = {}) {
    const ew = this.ensureStateBucket(state);
    const lclSeqNo = Number(runtimeTelemetry.lclSeqNo ?? state.lastRound ?? 0);
    const activeGuardsList = Object.values(ew.activeGuards || {}).filter(
      (g) => lclSeqNo < Number(g.expiresAtLcl)
    );
    const effective = computeEffectiveConfig(activeGuardsList, this.manifest, lclSeqNo);

    let invariantReport = runtimeTelemetry.invariantReport || null;
    if (!invariantReport && typeof this.hooks.evaluateInvariants === 'function') {
      invariantReport = this.hooks.evaluateInvariants(state, runtimeTelemetry);
    }

    return {
      ok: true,
      type: 'everwatch_probe',
      appId: this.manifest.appId,
      version: this.manifest.version,
      custodyMode: this.manifest.custodyMode,
      unlFused: this.manifest.unlFused,
      lclSeqNo,
      lclHash: runtimeTelemetry.lclHash || null,
      nodePublicKey: runtimeTelemetry.nodePublicKey || null,
      stateHash: runtimeTelemetry.stateHash || sha256Hex(canonicalStringify(state)),
      codeHash: runtimeTelemetry.codeHash || ew.expectedCodeHash || null,
      cgroupMetrics: runtimeTelemetry.cgroupMetrics || null,
      invariantReport: invariantReport || { ok: true, violations: [] },
      activeGuardIds: activeGuardsList.map((g) => g.guardId).sort(),
      effectiveCaps: effective.effectiveCaps,
      pausedRoutes: effective.pausedRoutes,
      quarantinedNodes: { ...ew.quarantinedNodes },
      pendingHotSwap: ew.pendingHotSwap ? { ...ew.pendingHotSwap } : null,
      canaryHeirProposal: ew.canaryHeirProposal ? { ...ew.canaryHeirProposal } : null,
    };
  }

  /**
   * Verifies and ingests a threshold-signed EverWatch FROST certificate.
   * Deterministic with respect to `(cert, state, curLcl, curTimestampMs)`.
   */
  async ingestCertificate(cert, state, { curLcl = 0, curTimestampMs = 0, runtimeCtx = null, patchBundleBytes = null } = {}) {
    const ew = this.ensureStateBucket(state);
    const ver = verifyWatcherCertificate(cert, this.manifest.watcherQuorumPubKeyHex, this.manifest.appId, {
      currentLcl: curLcl,
    });
    if (!ver.ok) {
      return { ok: false, error: ver.error };
    }

    const certId = cert.payload.certId;
    if (!certId || typeof certId !== 'string') {
      return { ok: false, error: 'missing_cert_id' };
    }
    if (ew.appliedCertIds[certId]) {
      return { ok: false, error: 'certificate_replay_rejected' };
    }

    let result;
    if (cert.certType === CERT_TYPES.GUARD) {
      const guardSpec = cert.payload.guardSpec;
      validateGuardSpec(guardSpec, this.manifest);

      let wasmGuardBase64 = null;
      let wasmGuardSha256 = null;
      if (cert.payload.wasmGuardBase64) {
        const wasmBytes = Buffer.from(String(cert.payload.wasmGuardBase64), 'base64');
        const actualWasmSha = sha256Hex(wasmBytes);
        if (cert.payload.wasmGuardSha256 && actualWasmSha !== String(cert.payload.wasmGuardSha256).toLowerCase()) {
          return { ok: false, error: 'wasm_guard_sha256_mismatch' };
        }
        const audit = auditCandidateWasmBinary(wasmBytes, { fileLabel: `${guardSpec.guardId}.wasm` });
        if (!audit.ok) {
          return {
            ok: false,
            error: `wasm_guard_audit_failed:${audit.violations.map((v) => v.code).join(',')}`,
          };
        }
        wasmGuardBase64 = String(cert.payload.wasmGuardBase64);
        wasmGuardSha256 = actualWasmSha;
      }

      ew.activeGuards[guardSpec.guardId] = {
        ...guardSpec,
        certId,
        digestHex: ver.digestHex,
        ...(wasmGuardBase64 ? { wasmGuardBase64, wasmGuardSha256 } : {}),
      };
      result = {
        ok: true,
        tier: 1,
        action: 'guard_installed',
        guardId: guardSpec.guardId,
        activateAtLcl: guardSpec.activateAtLcl,
        expiresAtLcl: guardSpec.expiresAtLcl,
        wasmGuardSha256,
      };
    } else if (cert.certType === CERT_TYPES.ISOLATE) {
      const targetPub = String(cert.payload.compromisedPubKeyHex || '').trim().toLowerCase();
      if (!targetPub) return { ok: false, error: 'missing_compromised_pubkey' };
      const untilRound = Number(cert.payload.quarantineUntilLcl ?? curLcl + 500);
      ew.quarantinedNodes[targetPub] = {
        untilRound,
        reason: cert.payload.reason || 'byzantine_divergence',
        certId,
        isolatedAtLcl: curLcl,
      };

      let peerSevered = false;
      if (cert.payload.peerEndpoint && runtimeCtx && typeof runtimeCtx.updatePeers === 'function') {
        await runtimeCtx.updatePeers([], [cert.payload.peerEndpoint]);
        peerSevered = true;
      }

      let unlPatchResult = { updated: false, reason: this.manifest.unlFused ? 'unl_fused' : 'no_state_dir' };
      if (!this.manifest.unlFused && this.stateDir && cert.payload.evictFromUnl !== false) {
        unlPatchResult = writePatchCfgUnlEviction(this.stateDir, targetPub);
      }

      const nomadIntent = {
        type: 'nomad_replace_host',
        certId,
        evictedPubKeyHex: targetPub,
        peerEndpoint: cert.payload.peerEndpoint || null,
        reason: cert.payload.reason || 'byzantine_divergence',
        triggerFrostRekey: Boolean(cert.payload.triggerFrostRekey ?? true),
        scheduledAtLcl: curLcl,
      };
      ew.pendingNomadReplacements.push(nomadIntent);
      if (typeof this.hooks.onIsolateNode === 'function') {
        await this.hooks.onIsolateNode(nomadIntent, state);
      }

      result = {
        ok: true,
        tier: 2,
        action: 'node_isolated',
        compromisedPubKeyHex: targetPub,
        untilRound,
        peerSevered,
        unlPatchResult,
        nomadIntent,
      };
    } else if (cert.certType === CERT_TYPES.PATCH) {
      const v = cert.payload.verification || {};
      if (Number(v.gatesPassed) !== 4) {
        return { ok: false, error: 'patch_missing_4gate_verification' };
      }
      if (Number(v.quorumMatchingWatchers) < this.manifest.minPatchWatchers) {
        return { ok: false, error: 'insufficient_patch_verification_quorum' };
      }
      const patchedCodeHash = String(cert.payload.patchedCodeHash || '').toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(patchedCodeHash)) {
        return { ok: false, error: 'invalid_patched_code_hash' };
      }

      if (this.manifest.patchApprovalPolicy === 'explicit_approval') {
        const apprCheck = verifyPatchApproval(
          cert.payload.explicitApproval,
          this.manifest.patchApproverPubKeyHex,
          {
            appId: this.manifest.appId,
            patchId: cert.payload.patchId,
            patchedCodeHash,
            bundleSha256: cert.payload.bundleSha256 || null,
            tupleDigest: v.tupleDigest || null,
          }
        );
        if (!apprCheck.ok) {
          return { ok: false, error: `missing_or_invalid_explicit_patch_approval:${apprCheck.error}` };
        }
      }

      if (this.manifest.custodyMode === 'non_custodial') {
        const activateAtLcl = Number(cert.payload.activateAtLcl ?? curLcl + 1);
        ew.prePatchGuardsBackup = JSON.parse(canonicalStringify(ew.activeGuards || {}));
        ew.pendingHotSwap = {
          certId,
          patchId: cert.payload.patchId,
          patchedCodeHash,
          activateAtLcl,
          postPoVStateHash: v.postPoVStateHash,
          postShadowStateHash: v.postShadowStateHash,
          ...(cert.payload.explicitApproval ? { explicitApprovalDigest: cert.payload.explicitApproval.digestHex } : {}),
          status: 'scheduled',
        };
        let staged = null;
        const bundleFileName = cert.payload.bundleFileName || 'index.js';
        const resolvedBundleBytes = patchBundleBytes
          ? Buffer.from(patchBundleBytes)
          : cert.payload.bundleBase64
            ? Buffer.from(String(cert.payload.bundleBase64), 'base64')
            : null;
        if (this.stateDir && resolvedBundleBytes) {
          const actualHash = sha256Hex(resolvedBundleBytes);
          if (cert.payload.bundleSha256 && actualHash !== String(cert.payload.bundleSha256).toLowerCase()) {
            return { ok: false, error: 'patch_bundle_sha256_mismatch' };
          }
          if (bundleFileName.endsWith('.wasm')) {
            const wasmAudit = auditCandidateWasmBinary(resolvedBundleBytes, { fileLabel: bundleFileName });
            if (!wasmAudit.ok) {
              return {
                ok: false,
                error: `patch_wasm_audit_failed:${wasmAudit.violations.map((x) => x.code).join(',')}`,
              };
            }
          }
          const stagingDir = this.cacheDir ? path.join(this.cacheDir, 'patch-staging') : path.resolve(this.stateDir, '..', 'patch-staging');
          staged = stageAtomicPostExecSwap({
            stateDir: this.stateDir,
            stagingDir,
            bundleFileName,
            bundleBytes: resolvedBundleBytes,
            expectedCodeHash: patchedCodeHash,
            activateAtLcl,
          });
        }
        ew.expectedCodeHash = patchedCodeHash;
        ew.pendingHotSwap.status = staged ? 'post_exec_staged' : 'approved_ready';
        if (typeof this.hooks.onHotSwapPatch === 'function') {
          await this.hooks.onHotSwapPatch(ew.pendingHotSwap, state);
        }
        result = {
          ok: true,
          tier: 3,
          action: 'hot_swap_scheduled',
          custodyMode: 'non_custodial',
          patchId: cert.payload.patchId,
          patchedCodeHash,
          activateAtLcl,
          staged,
        };
      } else {
        // zero_admin_vault: NEVER rewrite live vault binary directly; stage verified 7-day opt-out Canary Heir succession
        const noticeWindowMs = Number(this.manifest.heirNoticeWindowMs);
        const proposal = {
          certId,
          patchId: cert.payload.patchId,
          heirClusterId: cert.payload.canaryClusterId || `${this.manifest.appId}-canary-${cert.payload.patchId}`,
          heirVaultAddresses: cert.payload.canaryVaultAddresses || {},
          patchedCodeHash,
          verificationProof: {
            gatesPassed: v.gatesPassed,
            quorumMatchingWatchers: v.quorumMatchingWatchers,
            postPoVStateHash: v.postPoVStateHash,
            postShadowStateHash: v.postShadowStateHash,
          },
          proposedAtLcl: curLcl,
          proposedAtMs: Number(curTimestampMs),
          effectiveAtMs: Number(curTimestampMs) + noticeWindowMs,
          noticeWindowMs,
          status: 'notice_period',
        };
        ew.canaryHeirProposal = proposal;
        if (typeof this.hooks.onProposeVerifiedHeir === 'function') {
          await this.hooks.onProposeVerifiedHeir(proposal, state);
        }
        result = {
          ok: true,
          tier: 3,
          action: 'canary_heir_proposed',
          custodyMode: 'zero_admin_vault',
          proposal,
        };
      }
    } else if (cert.certType === CERT_TYPES.ROLLBACK) {
      const bundleFileName = cert.payload.bundleFileName || 'kernel.wasm';
      const reason = cert.payload.reason || 'quorum_rollback_cert';
      let stagedRollback = null;
      if (this.stateDir) {
        stagedRollback = stageAtomicPostExecRollback({
          stateDir: this.stateDir,
          bundleFileName,
          reason,
          lclSeqNo: curLcl,
        });
      }
      if (ew.prePatchGuardsBackup && typeof ew.prePatchGuardsBackup === 'object') {
        ew.activeGuards = JSON.parse(canonicalStringify(ew.prePatchGuardsBackup));
      }
      if (ew.pendingHotSwap) {
        ew.pendingHotSwap.status = 'rolled_back';
        ew.pendingHotSwap.rolledBackAtLcl = curLcl;
        ew.pendingHotSwap.rollbackReason = reason;
      }
      ew.lastRollback = {
        certId,
        reason,
        bundleFileName,
        rolledBackAtLcl: curLcl,
      };
      result = {
        ok: true,
        tier: 3,
        action: 'rollback_staged',
        bundleFileName,
        reason,
        stagedRollback,
      };
    } else {
      return { ok: false, error: `unhandled_cert_type:${cert.certType}` };
    }

    ew.appliedCertIds[certId] = {
      certType: cert.certType,
      appliedAtLcl: curLcl,
      digestHex: ver.digestHex,
    };
    ew.certAuditLog.push({
      certId,
      certType: cert.certType,
      appliedAtLcl: curLcl,
      action: result.action,
    });
    if (ew.certAuditLog.length > 200) ew.certAuditLog.shift();

    return result;
  }

  /**
   * Deterministic pre-round hook: prunes expired guards/quarantines, evaluates Tier-1 Guard VM
   * on all inputs, and returns allowed inputs + tightened monotonic configuration.
   */
  beforeRound({ state, userInputs = [], nplObservations = [], lclSeqNo = 0 }) {
    const ew = this.ensureStateBucket(state);

    // Expire completed guards deterministically by lclSeqNo
    for (const [gid, g] of Object.entries({ ...ew.activeGuards })) {
      if (Number(lclSeqNo) >= Number(g.expiresAtLcl)) {
        delete ew.activeGuards[gid];
      }
    }
    // Expire completed node quarantines deterministically
    for (const [pk, q] of Object.entries({ ...ew.quarantinedNodes })) {
      if (Number(lclSeqNo) >= Number(q.untilRound)) {
        delete ew.quarantinedNodes[pk];
      }
    }

    const activeGuards = Object.values(ew.activeGuards);
    const { effectiveCaps, pausedRoutes, quarantinedActors } = computeEffectiveConfig(
      activeGuards,
      this.manifest,
      Number(lclSeqNo)
    );

    const allowedInputs = [];
    const rejections = [];
    const stateSummary = {
      quarantinedNodeCount: Object.keys(ew.quarantinedNodes).length,
      activeGuardCount: activeGuards.length,
    };

    const sortedActiveGuards = [...activeGuards].sort((a, b) => (a.guardId < b.guardId ? -1 : a.guardId > b.guardId ? 1 : 0));

    for (const inp of userInputs) {
      // 1. Evaluate compiled deterministic WebAssembly Tier-1 Guards (fail-closed)
      let wasmRejection = null;
      for (const g of sortedActiveGuards) {
        if (!g.wasmGuardBase64) continue;
        if (Number(lclSeqNo) < Number(g.activateAtLcl) || Number(lclSeqNo) >= Number(g.expiresAtLcl)) continue;
        try {
          const handle = this._getWasmGuardHandle(g);
          const toI64 = (v, fallback) => {
            if (v === undefined || v === null) return fallback;
            try { return BigInt(String(v).trim()); } catch { return fallback; }
          };
          const toI32 = (v, fallback) => {
            if (v === undefined || v === null) return fallback;
            const n = Number(v);
            return Number.isFinite(n) ? (n | 0) : fallback;
          };
          const amountIn = toI64(inp && inp.amountIn, 1n);
          const minAmountOut = toI64(inp && inp.minAmountOut, 0n);
          const routeStr = inp && (inp.route || inp.pair || inp.chain);
          const routeBit = computeRouteBit(routeStr, this.manifest);
          const actorStr = inp && (inp.actor || inp.trader || inp.peer || inp.sender || inp.from);
          const actorHash = hashActorIdI32(actorStr);
          const confirmations = toI32(inp && inp.confirmations, 100);
          const packetCount = toI32(inp && (inp.packetCount ?? inp.channelsRequested), 1);

          const call = handle.callExport(
            'evaluate_guard',
            [amountIn, minAmountOut, routeBit, actorHash, confirmations, packetCount],
            Number(g.maxOps || 2000)
          );
          if (!call.ok || call.result === 0) {
            wasmRejection = {
              input: inp,
              rejectedBy: `${g.guardId}:wasm`,
              reason: call.ok ? 'everwatch_tier1_wasm_guard_rejected' : `everwatch_tier1_wasm_trap:${call.error}`,
              wasmGuardSha256: g.wasmGuardSha256,
              fuelUsed: call.fuelUsed,
            };
            break;
          }
        } catch (err) {
          wasmRejection = {
            input: inp,
            rejectedBy: `${g.guardId}:wasm`,
            reason: `everwatch_tier1_wasm_fail_closed:${err.message}`,
            wasmGuardSha256: g.wasmGuardSha256,
          };
          break;
        }
      }

      if (wasmRejection) {
        rejections.push(wasmRejection);
        continue;
      }

      // 2. Evaluate monotonic AST Guard VM
      const verdict = evaluateGuards({
        activeGuards,
        manifest: this.manifest,
        input: inp,
        stateSummary,
        lclSeqNo: Number(lclSeqNo),
      });
      if (verdict.allowed) {
        allowedInputs.push(inp);
      } else {
        rejections.push({
          input: inp,
          rejectedBy: verdict.rejectedBy,
          reason: verdict.rejectReason,
        });
      }
    }

    // Filter out NPL observations from quarantined nodes
    const filteredObservations = (nplObservations || []).filter((obs) => {
      const sender = obs && obs.senderPubKey ? String(obs.senderPubKey).trim().toLowerCase() : null;
      return !sender || !ew.quarantinedNodes[sender];
    });

    return {
      allowedInputs,
      filteredObservations,
      rejections,
      effectiveCaps,
      pausedRoutes,
      quarantinedActors,
      quarantinedNodes: Object.keys(ew.quarantinedNodes).sort(),
    };
  }

  recordRound(roundData) {
    return this.ringBuffer.recordRound(roundData);
  }

  extractReproducerBundle(lclSeqNo, violatedInvariant, opts) {
    return this.ringBuffer.extractReproducerBundle(lclSeqNo, violatedInvariant, opts);
  }
}

module.exports = {
  EverWatchTargetAgent,
  writePatchCfgUnlEviction,
  stageAtomicPostExecSwap,
  stageAtomicPostExecRollback,
};
