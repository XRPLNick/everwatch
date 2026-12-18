'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const HotPocket = require('hotpocket-js-client');
const { canonicalStringify, sha256Hex } = require('../core/canonical');
const { DeterministicAstSynthesizer } = require('../crs/synthesizer');
const { verifyCandidatePatchInSandbox } = require('../sandbox/verifier');
const {
  LiveNplElector,
  bftAgree,
  ensureLiveWatcherFrostKeys,
  signCertificateOverLiveNpl,
} = require('./live-npl-frost');

function unwrapJson(raw) {
  let val = raw;
  while (typeof val === 'string') {
    try {
      val = JSON.parse(val);
    } catch {
      break;
    }
  }
  return val;
}

async function hpwsReadQuery(wsUrl, payload, { timeoutMs = 4000 } = {}) {
  const keys = await HotPocket.generateKeys();
  const client = await HotPocket.createClient([wsUrl], keys, {
    protocol: HotPocket.protocols.json,
    connectionTimeoutMs: timeoutMs,
  });
  const ok = await client.connect();
  if (!ok) {
    await client.close().catch(() => {});
    throw new Error(`hpwsReadQuery: failed to connect to ${wsUrl}`);
  }
  try {
    let timer;
    const raw = await Promise.race([
      client.submitContractReadRequest(JSON.stringify(payload)),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`hpwsReadQuery timeout after ${timeoutMs}ms (${wsUrl})`)), timeoutMs);
        if (timer.unref) timer.unref();
      }),
    ]);
    clearTimeout(timer);
    return unwrapJson(raw);
  } finally {
    await client.close().catch(() => {});
  }
}

async function hpwsSubmitInput(wsUrl, payload, { timeoutMs = 5000, waitForOutput = false } = {}) {
  const keys = await HotPocket.generateKeys();
  const client = await HotPocket.createClient([wsUrl], keys, {
    protocol: HotPocket.protocols.json,
    connectionTimeoutMs: timeoutMs,
  });
  const ok = await client.connect();
  if (!ok) {
    await client.close().catch(() => {});
    throw new Error(`hpwsSubmitInput: failed to connect to ${wsUrl}`);
  }
  try {
    let outputPromise = null;
    if (waitForOutput) {
      outputPromise = new Promise((resolve) => {
        const received = [];
        const timer = setTimeout(() => resolve(received), timeoutMs);
        if (timer.unref) timer.unref();
        client.on(HotPocket.events.contractOutput, (res) => {
          for (const out of res.outputs || []) received.push(unwrapJson(out));
          if (received.length > 0) {
            clearTimeout(timer);
            resolve(received);
          }
        });
      });
    }

    const submission = await client.submitContractInput(JSON.stringify(payload));
    const status = await submission.submissionStatus;
    if (!status || status.status !== 'accepted') {
      throw new Error(`hpwsSubmitInput rejected (${wsUrl}): ${JSON.stringify(status)}`);
    }
    const outputs = waitForOutput ? await outputPromise : [];
    return { accepted: true, status, outputs };
  } finally {
    await client.close().catch(() => {});
  }
}

function materializeWorkspaceFiles(fileMap) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-tgt-ws-'));
  for (const [rel, content] of Object.entries(fileMap || {})) {
    const cleanRel = String(rel).replace(/\\/g, '/').replace(/^\/+/, '');
    if (!cleanRel || cleanRel.split('/').includes('..')) continue;
    const dest = path.resolve(dir, cleanRel);
    if (!dest.startsWith(dir + path.sep)) continue;
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    if (content && typeof content === 'object' && content.encoding === 'base64' && typeof content.data === 'string') {
      fs.writeFileSync(dest, Buffer.from(content.data, 'base64'));
    } else if (Buffer.isBuffer(content) || content instanceof Uint8Array) {
      fs.writeFileSync(dest, Buffer.from(content));
    } else {
      fs.writeFileSync(dest, String(content ?? ''), 'utf8');
    }
  }
  return dir;
}

function writeCacheJsonAtomic(cacheDir, relPath, obj) {
  if (!cacheDir) return null;
  const resolved = path.resolve(cacheDir);
  if (resolved.includes(`${path.sep}contract_fs${path.sep}`)) {
    throw new Error('Refusing to persist bridge cache inside contract_fs');
  }
  const full = path.join(resolved, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true, mode: 0o700 });
  const tmp = `${full}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, full);
  return full;
}

function readCacheJsonSafe(cacheDir, relPath) {
  if (!cacheDir) return null;
  try {
    const full = path.join(path.resolve(cacheDir), relPath);
    if (!fs.existsSync(full)) return null;
    return JSON.parse(fs.readFileSync(full, 'utf8'));
  } catch {
    return null;
  }
}

/**
 * Live HotPocket `wss://` + P2P NPL Watcher Bridge.
 *
 * Executed inside every live EverWatch Watcher `hpcore` container each consensus round:
 *   1. Runs/loads 3-exchange live NPL `ed25519_FROST` DKG (keys stored `0o600` outside `contract_fs`)
 *   2. Independently polls registered Target App clusters over live `wss://` (`everwatch_probe`)
 *   3. On Class-A invariant breach: fetches `everwatch_pov_bundle`, compiles deterministic
 *      `guard.wasm`, agrees via live NPL BFT barrier, co-signs `GUARD_CERT` over live NPL FROST,
 *      and delivers `GUARD_CERT` (+ `guard.wasm`) to Target cluster over `wss://`
 *   4. On confirmed incident awaiting patch: compiles deterministic `kernel-v2.wasm`, runs the
 *      full 4-gate OS `--experimental-permission`/`--permission` sandbox locally inside EVERY
 *      Watcher container, exchanges `(patchedCodeHash, postPoVStateHash, postShadowStateHash)`
 *      over live NPL, co-signs `PATCH_CERT` (+ `kernel-v2.wasm`) via live NPL FROST, and delivers
 *      `PATCH_CERT` over `wss://` so Target `hpcore` containers atomically hot-swap `kernel.wasm`
 *      via `post_exec.sh` with zero downtime!
 */
class EverWatchLiveHpwsBridge {
  constructor({
    keyDir,
    cacheDir,
    config = {},
    synthesizer = new DeterministicAstSynthesizer(),
    logger = () => {},
  }) {
    this.keyDir = keyDir;
    this.cacheDir = cacheDir;
    this.config = config || {};
    this.synthesizer = synthesizer;
    this.logger = logger;
    this._elector = null;
    this._keyPkg = null;
  }

  async _pollTargetHosts(targetHosts, timeoutMs) {
    const hosts = Array.isArray(targetHosts) ? targetHosts : [];
    const results = await Promise.all(
      hosts.map(async (h) => {
        const wsUrl = typeof h === 'string' ? h : h.wsUrl;
        if (!wsUrl) return null;
        try {
          const probe = await hpwsReadQuery(wsUrl, { type: 'everwatch_probe' }, { timeoutMs });
          return { host: h, wsUrl, ok: Boolean(probe && probe.ok), probe };
        } catch (err) {
          return { host: h, wsUrl, ok: false, error: err.message };
        }
      })
    );
    return results.filter(Boolean);
  }

  async _fetchPovBundle(targetHosts, lclSeqNo, timeoutMs) {
    for (const h of targetHosts || []) {
      const wsUrl = typeof h === 'string' ? h : h.wsUrl;
      if (!wsUrl) continue;
      try {
        const resp = await hpwsReadQuery(
          wsUrl,
          { type: 'everwatch_pov_bundle', lclSeqNo },
          { timeoutMs }
        );
        if (resp && resp.ok && resp.bundle) {
          return resp;
        }
      } catch {
        // try next target host
      }
    }
    return null;
  }

  async _deliverCertToTarget(targetHosts, cert, timeoutMs) {
    for (const h of targetHosts || []) {
      const wsUrl = typeof h === 'string' ? h : h.wsUrl;
      if (!wsUrl) continue;
      try {
        const res = await hpwsSubmitInput(
          wsUrl,
          { action: 'ingest_everwatch_cert', cert },
          { timeoutMs, waitForOutput: false }
        );
        if (res.accepted) {
          return { delivered: true, wsUrl };
        }
      } catch (err) {
        this.logger(`cert delivery failed on ${wsUrl}: ${err.message}`);
      }
    }
    return { delivered: false, wsUrl: null };
  }

  async prepareRound(ctx, broker, preState, config = {}) {
    const liveCfg = config.liveBridge || this.config.liveBridge || {};
    const nplTimeoutMs = Number(liveCfg.nplTimeoutMs || 6000);
    const voteTimeoutMs = Number(liveCfg.voteTimeoutMs || Math.min(nplTimeoutMs, 2500));
    const probeTimeoutMs = Number(liveCfg.probeTimeoutMs || 2500);
    const sandboxTimeoutMs = Number(liveCfg.sandboxTimeoutMs || 8000);
    const autoSynthesizePatches = liveCfg.autoSynthesizePatches !== false;
    const lclSeqNo = Number(ctx.lclSeqNo || 0);

    const elector = new LiveNplElector(ctx, { broker });
    this._elector = elector;
    this._keyPkg = null;

    if (elector.members.length < 2) {
      return { nplObservations: [], frostBlamedWatchers: [], agreedGroupPubKeyHex: null };
    }

    const myFaultMode = (preState.simulatedFaultsByWatcher && preState.simulatedFaultsByWatcher[elector.myPubKey]) || null;

    // 1. Ensure live 3-exchange RFC 9591 ed25519_FROST DKG is complete across all UNL Watchers
    const dkg = await ensureLiveWatcherFrostKeys({
      ctx,
      elector,
      keyDir: this.keyDir,
      threshold: preState.quorumMin,
      timeoutMs: nplTimeoutMs,
      statusTimeoutMs: Math.min(1500, voteTimeoutMs),
    });

    if (dkg.ready && dkg.keyPkg) {
      this._keyPkg = dkg.keyPkg;
      if (dkg.freshlyGenerated) {
        this.logger(`live FROST DKG complete lcl=${lclSeqNo} groupPub=${dkg.groupPubKeyHex.slice(0, 16)}...`);
      }
    }

    // BFT-agree on watcherGroupPubKeyHex only once DKG is ready so early sync rounds never stall
    let agreedGroupPubKeyHex = null;
    if (dkg.ready && !preState.watcherGroupPubKeyHex) {
      const pubVotes = await elector.vote(
        `ew-dkg-pub-${lclSeqNo}`,
        { groupPubKeyHex: dkg.groupPubKeyHex },
        { expected: elector.members.length, timeoutMs: nplTimeoutMs }
      );
      const agreedPub = bftAgree(pubVotes, preState.quorumMin);
      if (agreedPub.agreed && agreedPub.value && agreedPub.value.groupPubKeyHex) {
        agreedGroupPubKeyHex = agreedPub.value.groupPubKeyHex;
      }
    }

    const targetIds = Object.keys(preState.registeredTargets || {}).sort();
    if (!dkg.ready || targetIds.length === 0) {
      return { nplObservations: [], frostBlamedWatchers: [], agreedGroupPubKeyHex };
    }

    // 2. Independently probe each registered target and perform Tier-1 Guard or Tier-3 4-Gate Sandbox work
    const localGuardObs = [];
    const localPatchActions = [];
    const localExternalPatchVotes = [];

    if (myFaultMode !== 'offline') {
      // 2a. Independently verify any external CRS patch candidates awaiting 4-gate sandbox verification
      const pendingExternalProps = Object.values(preState.patchProposals || {})
        .filter(
          (p) =>
            p &&
            p.status === 'pending_verification' &&
            p.bundleBase64 &&
            !(p.votesByWatcher && p.votesByWatcher[elector.myPubKey])
        )
        .sort((a, b) => (a.patchId < b.patchId ? -1 : 1));

      for (const prop of pendingExternalProps) {
        const target = preState.registeredTargets[prop.appId];
        if (!target || !Array.isArray(target.targetHosts) || target.targetHosts.length === 0) continue;

        const incident = prop.incidentId && preState.incidents ? preState.incidents[prop.incidentId] : null;
        const povCacheKey = incident ? `pov-${prop.appId}-${incident.incidentKey}.json` : `pov-${prop.appId}-latest.json`;
        let povResp = readCacheJsonSafe(this.cacheDir, povCacheKey);
        if (!povResp) {
          povResp = await this._fetchPovBundle(target.targetHosts, null, probeTimeoutMs);
          if (povResp) writeCacheJsonAtomic(this.cacheDir, povCacheKey, povResp);
        }
        if (!povResp || !povResp.bundle || !povResp.targetWorkspaceFiles) continue;

        let tmpWsDir = null;
        try {
          tmpWsDir = materializeWorkspaceFiles(povResp.targetWorkspaceFiles);
          const candidateBytes = Buffer.from(String(prop.bundleBase64), 'base64');
          const ver = verifyCandidatePatchInSandbox({
            targetWorkspaceDir: tmpWsDir,
            targetEntryRel: 'index.js',
            regressionVectors: povResp.regressionVectors || [],
            patchFiles: { [prop.bundleFileName || 'kernel.wasm']: candidateBytes },
            reproducerBundle: povResp.bundle,
            manifest: target.manifest,
            timeoutMs: sandboxTimeoutMs,
          });

          this.logger(
            `4-gate external CRS sandbox app=${prop.appId} patch=${prop.patchId} ok=${ver.ok} gates=${ver.gatesPassed}` +
            (ver.ok ? ` codeHash=${ver.patchedCodeHash.slice(0, 12)}` : ` failed=${ver.failedGate}:${ver.reason}`)
          );

          writeCacheJsonAtomic(this.cacheDir, `sandbox-${prop.patchId}.json`, {
            lclSeqNo,
            watcherPubKey: elector.myPubKey,
            patchId: prop.patchId,
            bundleSha256: prop.bundleSha256 || sha256Hex(candidateBytes),
            verification: ver,
          });

          localExternalPatchVotes.push({
            patchId: prop.patchId,
            appId: prop.appId,
            ok: Boolean(ver.ok),
            gatesPassed: Number(ver.gatesPassed || 0),
            failedGate: ver.failedGate || null,
            patchedCodeHash: ver.patchedCodeHash || null,
            postPoVStateHash: ver.postPoVStateHash || null,
            postShadowStateHash: ver.postShadowStateHash || null,
          });
        } finally {
          if (tmpWsDir) {
            try { fs.rmSync(tmpWsDir, { recursive: true, force: true }); } catch {}
          }
        }
      }

      // 2b. Poll targets for Class-A exploits and (if autoSynthesizePatches enabled) synthesize deterministic Wasm patches
      for (const appId of targetIds) {
        const target = preState.registeredTargets[appId];
        const targetHosts = target.targetHosts || [];
        if (targetHosts.length === 0) continue;

        const incidentsForApp = Object.values(preState.incidents || {})
          .filter((inc) => inc.appId === appId)
          .sort((a, b) => (a.incidentId < b.incidentId ? -1 : 1));

        // Check if an already-confirmed incident is ready for autonomous deterministic Tier-3 Wasm patch + 4-gate verification
        const patchDelayRounds = Math.max(0, Number(liveCfg.patchDelayRounds || 0));
        const unpatchedIncident = autoSynthesizePatches
          ? incidentsForApp.find(
              (inc) =>
                inc.kind === 'class_a_exploit' &&
                inc.status === 'confirmed' &&
                (inc.patchIds || []).length === 0 &&
                lclSeqNo >= Number(inc.confirmedAtLcl || 0) + patchDelayRounds
            )
          : null;

        if (unpatchedIncident) {
          const povCacheKey = `pov-${appId}-${unpatchedIncident.incidentKey}.json`;
          let povResp = readCacheJsonSafe(this.cacheDir, povCacheKey);
          if (!povResp) {
            povResp = await this._fetchPovBundle(targetHosts, null, probeTimeoutMs);
            if (povResp) writeCacheJsonAtomic(this.cacheDir, povCacheKey, povResp);
          }

          if (povResp && povResp.bundle && povResp.targetWorkspaceFiles) {
            const synth = this.synthesizer.synthesizeWasmKernelPatch({
              reproducerBundle: povResp.bundle,
              bundleFileName: 'kernel.wasm',
            });

            let tmpWsDir = null;
            try {
              tmpWsDir = materializeWorkspaceFiles(povResp.targetWorkspaceFiles);
              const ver = verifyCandidatePatchInSandbox({
                targetWorkspaceDir: tmpWsDir,
                targetEntryRel: 'index.js',
                regressionVectors: povResp.regressionVectors || [],
                patchFiles: synth.patchFiles,
                reproducerBundle: povResp.bundle,
                manifest: target.manifest,
                timeoutMs: sandboxTimeoutMs,
              });

              this.logger(
                `4-gate wasm sandbox app=${appId} patch=${synth.patchId} ok=${ver.ok} gates=${ver.gatesPassed}` +
                (ver.ok ? ` codeHash=${ver.patchedCodeHash.slice(0, 12)}` : ` failed=${ver.failedGate}:${ver.reason}`)
              );

              writeCacheJsonAtomic(this.cacheDir, `sandbox-${synth.patchId}.json`, {
                lclSeqNo,
                watcherPubKey: elector.myPubKey,
                patchId: synth.patchId,
                bundleSha256: synth.bundleSha256,
                verification: ver,
              });

              localPatchActions.push({
                appId,
                incidentId: unpatchedIncident.incidentId,
                patchId: synth.patchId,
                engine: synth.engine,
                bundleFileName: synth.bundleFileName,
                bundleSha256: synth.bundleSha256,
                bundleBase64: synth.bundleBase64,
                patchedCodeHash: ver.patchedCodeHash,
                targetBaseLcl: Number(povResp.bundle.lclSeqNo || 0),
                ok: Boolean(ver.ok),
                gatesPassed: Number(ver.gatesPassed || 0),
                failedGate: ver.failedGate || null,
                postPoVStateHash: ver.postPoVStateHash || null,
                postShadowStateHash: ver.postShadowStateHash || null,
              });
            } finally {
              if (tmpWsDir) {
                try { fs.rmSync(tmpWsDir, { recursive: true, force: true }); } catch {}
              }
            }
          }
          continue;
        }

        // Otherwise poll live target hosts for new Class-A invariant violations (including pre-exec prevented attacks!)
        const pollResults = await this._pollTargetHosts(targetHosts, probeTimeoutMs);
        const violated = pollResults.find(
          (r) => r.ok && r.probe && r.probe.invariantReport && r.probe.invariantReport.ok === false
        );
        if (!violated) continue;

        const probe = violated.probe;
        const firstViol = (probe.invariantReport.violations || [])[0] || {};
        const invariantId = firstViol.id || 'solvency_violation';
        const povResp = await this._fetchPovBundle(targetHosts, probe.lclSeqNo, probeTimeoutMs);
        if (!povResp || !povResp.bundle) continue;

        const incidentKey = `live-${appId}-${invariantId}-${povResp.bundle.lclSeqNo}`;
        const alreadyExists = incidentsForApp.some((inc) => inc.incidentKey === incidentKey);
        if (alreadyExists) continue;

        writeCacheJsonAtomic(this.cacheDir, `pov-${appId}-${incidentKey}.json`, povResp);

        // Anchor guard activation to Target cluster's LCL so it takes effect immediately on ingest!
        const targetBaseLcl = Number(povResp.bundle.lclSeqNo ?? probe.lclSeqNo ?? 0);
        const wasmGuard = this.synthesizer.synthesizeWasmGuard({
          reproducerBundle: povResp.bundle,
          manifest: target.manifest,
          currentLcl: Math.max(0, targetBaseLcl - 1),
        });

        localGuardObs.push({
          type: 'watcher_probe_observation',
          appId,
          anomalyKind: 'class_a_exploit',
          incidentKey,
          invariantId,
          faultCategory: povResp.bundle.faultCategory || invariantId,
          reason: firstViol.detail || `Live invariant violation: ${invariantId}`,
          guardSpec: wasmGuard.guardSpec,
          wasmGuardBase64: wasmGuard.wasmGuardBase64,
          wasmGuardSha256: wasmGuard.wasmGuardSha256,
        });
      }
    }

    // 3. Exchange round findings over live NPL and BFT-agree on the exact canonical observation set
    //    so EVERY Watcher container computes the exact same state.json & hpcore BLAKE3 stateHash!
    const roundVotes = await elector.vote(
      `ew-round-obs-${lclSeqNo}`,
      myFaultMode === 'offline'
        ? undefined
        : {
            guardObs: localGuardObs,
            patchActions: localPatchActions,
            externalPatchVotes: localExternalPatchVotes,
          },
      { expected: elector.members.length, timeoutMs: voteTimeoutMs }
    );

    const agreedObservations = [];

    // 3a. Aggregate Guard observations via deterministic BFT supermajority
    const guardObsByDigest = new Map();
    for (const v of roundVotes) {
      for (const obs of (v.data && Array.isArray(v.data.guardObs) ? v.data.guardObs : [])) {
        const d = sha256Hex(canonicalStringify(obs));
        if (!guardObsByDigest.has(d)) guardObsByDigest.set(d, { obs, voters: new Set() });
        guardObsByDigest.get(d).voters.add(v.sender);
      }
    }
    const agreedGuardObs = [];
    for (const [d, entry] of [...guardObsByDigest.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      if (entry.voters.size >= preState.quorumMin) {
        agreedGuardObs.push({ digest: d, obs: entry.obs });
      }
    }

    // 3b. Aggregate autonomous 4-gate Patch proposals & verification votes via deterministic BFT supermajority
    const patchByDigest = new Map();
    for (const v of roundVotes) {
      for (const act of (v.data && Array.isArray(v.data.patchActions) ? v.data.patchActions : [])) {
        const d = sha256Hex(canonicalStringify(act));
        if (!patchByDigest.has(d)) patchByDigest.set(d, { act, voters: new Set() });
        patchByDigest.get(d).voters.add(v.sender);
      }
    }
    const agreedPatchActions = [];
    for (const [d, entry] of [...patchByDigest.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      if (entry.voters.size >= preState.quorumMin) {
        agreedPatchActions.push({ digest: d, act: entry.act });
      }
    }

    // 3c. Aggregate external CRS candidate 4-gate verification votes via deterministic BFT supermajority
    const extVoteByDigest = new Map();
    for (const v of roundVotes) {
      for (const ev of (v.data && Array.isArray(v.data.externalPatchVotes) ? v.data.externalPatchVotes : [])) {
        const d = sha256Hex(canonicalStringify(ev));
        if (!extVoteByDigest.has(d)) extVoteByDigest.set(d, { ev, voters: new Set() });
        extVoteByDigest.get(d).voters.add(v.sender);
      }
    }
    const agreedExternalPatchVotes = [];
    for (const [d, entry] of [...extVoteByDigest.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      if (entry.voters.size >= preState.quorumMin) {
        agreedExternalPatchVotes.push({ digest: d, ev: entry.ev });
      }
    }

    // Exchange 2 (Commit Barrier): every online Watcher votes on the exact agreed payload bundle
    // (deterministic member set derived purely from consensus preState + UNL so WAN jitter / 4-of-5
    // degraded quorum NEVER causes a stateHash split!).
    const deterministicMembers = elector.members
      .filter((pk) => !(preState.quarantinedWatchers && preState.quarantinedWatchers[pk]))
      .filter((pk) => !(preState.simulatedFaultsByWatcher && preState.simulatedFaultsByWatcher[pk] === 'offline'))
      .sort();

    const canonicalCommitCandidate = {
      guardObs: agreedGuardObs.map((x) => x.obs),
      patchActions: agreedPatchActions.map((x) => x.act),
      externalPatchVotes: agreedExternalPatchVotes.map((x) => x.ev),
      quorumMembers: deterministicMembers,
    };
    const commitVotes = await elector.vote(
      `ew-round-commit-${lclSeqNo}`,
      myFaultMode === 'offline' ? undefined : canonicalCommitCandidate,
      { expected: elector.members.length, timeoutMs: voteTimeoutMs }
    );
    const committed = bftAgree(commitVotes, preState.quorumMin);

    if (committed.agreed && committed.value) {
      const members = committed.value.quorumMembers || deterministicMembers;
      for (const obs of committed.value.guardObs || []) {
        for (const senderPubKey of members) {
          agreedObservations.push({ senderPubKey, body: obs });
        }
      }
      for (const act of committed.value.patchActions || []) {
        const proposerPubKey = members[0];
        agreedObservations.push({
          senderPubKey: proposerPubKey,
          body: {
            type: 'propose_patch',
            patchId: act.patchId,
            appId: act.appId,
            incidentId: act.incidentId,
            engine: act.engine,
            patchedCodeHash: act.patchedCodeHash,
            bundleSha256: act.bundleSha256,
            bundleBase64: act.bundleBase64,
            bundleFileName: act.bundleFileName,
            activateAtLcl: Math.max(lclSeqNo + 1, Number(act.targetBaseLcl || 0) + 1),
          },
        });
        for (const senderPubKey of members) {
          agreedObservations.push({
            senderPubKey,
            body: {
              type: 'vote_patch_verification',
              patchId: act.patchId,
              ok: act.ok,
              gatesPassed: act.gatesPassed,
              failedGate: act.failedGate,
              patchedCodeHash: act.patchedCodeHash,
              postPoVStateHash: act.postPoVStateHash,
              postShadowStateHash: act.postShadowStateHash,
            },
          });
        }
      }
      for (const ev of committed.value.externalPatchVotes || []) {
        for (const senderPubKey of members) {
          agreedObservations.push({
            senderPubKey,
            body: {
              type: 'vote_patch_verification',
              patchId: ev.patchId,
              ok: ev.ok,
              gatesPassed: ev.gatesPassed,
              failedGate: ev.failedGate,
              patchedCodeHash: ev.patchedCodeHash,
              postPoVStateHash: ev.postPoVStateHash,
              postShadowStateHash: ev.postShadowStateHash,
            },
          });
        }
      }
    }

    return {
      nplObservations: agreedObservations,
      frostBlamedWatchers: [],
      agreedGroupPubKeyHex,
    };
  }

  async signCertificates(ctx, broker, certIntents, nextState, config = {}) {
    if (!this._elector || !this._keyPkg || !Array.isArray(certIntents) || certIntents.length === 0) {
      return [];
    }
    const liveCfg = config.liveBridge || this.config.liveBridge || {};
    const nplTimeoutMs = Number(liveCfg.nplTimeoutMs || 6000);
    const voteTimeoutMs = Number(liveCfg.voteTimeoutMs || Math.min(nplTimeoutMs, 2500));
    const deliverTimeoutMs = Number(liveCfg.deliverTimeoutMs || 5000);
    const lclSeqNo = Number(ctx.lclSeqNo || 0);
    const myPubKey = this._elector.myPubKey;
    const myFaultMode = (nextState.simulatedFaultsByWatcher && nextState.simulatedFaultsByWatcher[myPubKey]) || null;

    // Derive quarantined FROST IDs deterministically from nextState.quarantinedWatchers
    const { ed25519_FROST } = require('@noble/curves/ed25519.js');
    const quarantinedIds = [];
    this._elector.members.forEach((pk, idx) => {
      if (nextState.quarantinedWatchers && nextState.quarantinedWatchers[pk]) {
        quarantinedIds.push(ed25519_FROST.Identifier.fromNumber(idx + 1));
      }
    });

    const signedList = [];
    for (const intent of certIntents) {
      const signed = await signCertificateOverLiveNpl({
        ctx,
        elector: this._elector,
        keyPkg: this._keyPkg,
        certType: intent.certType,
        payload: intent.payload,
        lclSeqNo,
        quarantinedIds,
        tag: intent.payload.certId,
        timeoutMs: voteTimeoutMs,
        faultMode: myFaultMode,
      });

      if (!signed.ok || !signed.certificate) {
        this.logger(`live FROST signing failed for ${intent.payload.certId}: ${signed.error}`);
        continue;
      }

      if (signed.blamedSigners && signed.blamedSigners.length > 0) {
        this.logger(
          `FROST verifyShare blamed ${signed.blamedSigners.map((b) => b.pubKeyHex.slice(0, 12)).join(',')} ` +
          `and rotated quorum for ${intent.payload.certId}`
        );
      }

      // Persist signed certificate outside contract_fs for audit/inspection
      writeCacheJsonAtomic(this.cacheDir, `certs/${intent.payload.certId}.json`, signed.certificate);

      // Lowest-ranked ACTIVE signer delivers the signed certificate to the Target cluster over live wss://
      // (automatically fails over from Rank 1 to Rank 2 if Rank 1 is offline or blamed!)
      let delivery = { delivered: false, skippedByRank: true };
      const target = nextState.registeredTargets && nextState.registeredTargets[intent.payload.appId];
      const activeDeliverer = Array.isArray(signed.certificate.signerPubKeys) && signed.certificate.signerPubKeys.length > 0
        ? signed.certificate.signerPubKeys.slice().sort()[0]
        : null;
      if (myPubKey && activeDeliverer === myPubKey && target && Array.isArray(target.targetHosts) && target.targetHosts.length > 0) {
        delivery = await this._deliverCertToTarget(target.targetHosts, signed.certificate, deliverTimeoutMs);
        this.logger(
          `delivered ${signed.certificate.certType} (${intent.payload.certId}) to ${intent.payload.appId}: ` +
          `ok=${delivery.delivered} ws=${delivery.wsUrl || 'none'}`
        );
      }

      signedList.push({ ...signed, delivery });
    }

    return signedList;
  }
}

module.exports = {
  unwrapJson,
  hpwsReadQuery,
  hpwsSubmitInput,
  EverWatchLiveHpwsBridge,
};
