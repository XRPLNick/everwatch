'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { canonicalStringify, sha256Hex } = require('../src/core/canonical');
const { runWatcherFrostDkg, signWatcherCertificate } = require('../src/crypto/frost');
const { assessWatcherQuorum } = require('../src/bridge/quorum-guard');
const { signEnvelope } = require('../src/bridge/npl-broker');
const { createInitialWatcherState, processWatcherRound } = require('../src/core/watcher-state');
const { verifyCandidatePatchInSandbox } = require('../src/sandbox/verifier');
const { DeterministicAstSynthesizer } = require('../src/crs/synthesizer');
const { EverWatchTargetAgent } = require('../sdk/agent');
const {
  createSovereignMeshManifest,
  evaluateSovereignMeshProbes,
  SOVEREIGN_MESH_SANDBOX_TARGET_SOURCE,
} = require('../src/adapters/sovereign-mesh');
const {
  createEverlinkManifest,
  evaluateEverlinkProbes,
} = require('../src/adapters/everlink');
const {
  createSuperDexManifest,
  evaluateSuperDexProbes,
  SUPERDEX_SANDBOX_TARGET_SOURCE,
} = require('../src/adapters/superdex');

function makeWatcherIdentity(idx, ip, asn, domain, hostAddress) {
  const priv = crypto.createHash('sha256').update(`everwatch-sim-watcher-${idx}`).digest();
  const pub = Buffer.from(ed25519.getPublicKey(priv));
  return {
    idx,
    privKeyHex: priv.toString('hex'),
    pubKeyHex: `ed${pub.toString('hex')}`,
    ip,
    asn,
    domain,
    hostAddress,
    daemonSynced: true,
  };
}

/**
 * Full in-process 5-of-7 EverWatch HotPocket BFT Watcher Cluster Simulator.
 * Runs identical deterministic consensus rounds across all 7 independent watcher states
 * (asserting exact stateHash equality across every node after every round), real RFC 9591
 * ed25519_FROST threshold signing, and real Node `--permission` 4-gate sandbox subprocesses.
 */
class EverWatchClusterSim {
  constructor({ min = 5, max = 7, targetHosts = [] } = {}) {
    this.min = min;
    this.max = max;
    this.lclSeqNo = 100;
    this.timestampMs = 1797500000000;
    this.synthesizer = new DeterministicAstSynthesizer();

    const seeds = [
      ['198.51.100.11', 'AS64512', 'w1.everwatch-alpha.net', 'rWatcherHostAlpha11111111111111111'],
      ['203.0.113.22', 'AS64513', 'w2.everwatch-beta.org', 'rWatcherHostBeta222222222222222222'],
      ['192.0.2.33', 'AS64514', 'w3.everwatch-gamma.io', 'rWatcherHostGamma33333333333333333'],
      ['198.18.10.44', 'AS64515', 'w4.everwatch-delta.dev', 'rWatcherHostDelta44444444444444444'],
      ['198.19.20.55', 'AS64516', 'w5.everwatch-epsilon.uk', 'rWatcherHostEpsilon555555555555555'],
      ['2001:db8:1111::66', 'AS64517', 'w6.everwatch-zeta.de', 'rWatcherHostZeta666666666666666666'],
      ['2001:db8:2222::77', 'AS64518', 'w7.everwatch-eta.jp', 'rWatcherHostEta7777777777777777777'],
    ];

    this.watchers = Array.from({ length: max }, (_, i) => {
      const s = seeds[i % seeds.length];
      return makeWatcherIdentity(i + 1, s[0], s[1], s[2], s[3]);
    });

    this.unlPubKeys = this.watchers.map((w) => w.pubKeyHex).sort();
    this.quorumAssessment = assessWatcherQuorum(this.watchers, {
      quorumThreshold: min,
      maxPerSubnet: 1,
      maxPerAsn: 1,
      maxPerDomain: 1,
      targetHosts,
    });

    this.frost = runWatcherFrostDkg({
      min,
      max,
      unlPubKeysHex: this.unlPubKeys,
      sessionId: 'everwatch-sim-dkg-v1',
    });

    this.config = {
      clusterId: 'everwatch-sim-5of7',
      quorumMin: min,
      quorumMax: max,
      watcherGroupPubKeyHex: this.frost.groupPubKeyHex,
      defaultGuardTtlRounds: 300,
      blameStrikeQuarantineThreshold: 2,
      watcherQuarantineRounds: 50,
    };

    // Independent state instance per watcher node to prove zero stateHash drift
    this.nodeStates = Object.fromEntries(
      this.watchers.map((w) => [w.pubKeyHex, createInitialWatcherState(this.config)])
    );
    this.mintedCertificates = [];
  }

  get state() {
    return this.nodeStates[this.watchers[0].pubKeyHex];
  }

  stepRound({ userInputs = [], nplEnvelopes = [], frostBlamedWatchers = [], faultHooks = {} } = {}) {
    this.lclSeqNo += 1;
    this.timestampMs += 2000;

    const resultsByNode = {};
    const hashes = new Set();

    for (const w of this.watchers) {
      const res = processWatcherRound(this.nodeStates[w.pubKeyHex], {
        lclSeqNo: this.lclSeqNo,
        timestampMs: this.timestampMs,
        userInputs,
        nplObservations: nplEnvelopes,
        validUnlPubKeys: this.unlPubKeys,
        frostBlamedWatchers,
        config: this.config,
      });
      this.nodeStates[w.pubKeyHex] = res.state;
      resultsByNode[w.pubKeyHex] = res;
      hashes.add(res.stateHash);
    }

    if (hashes.size !== 1) {
      throw new Error(`HotPocket BFT stateHash divergence detected across watchers! uniqueHashes=${hashes.size}`);
    }

    const refRes = resultsByNode[this.watchers[0].pubKeyHex];
    const signedCerts = [];
    const quarantinedIds = Object.keys(refRes.state.quarantinedWatchers || {})
      .map((pk) => this.frost.byPubKey[pk]?.id)
      .filter(Boolean);

    for (const intent of refRes.certIntents) {
      const signed = signWatcherCertificate({
        certType: intent.certType,
        payload: intent.payload,
        keyPackages: this.frost.packages,
        lclSeqNo: this.lclSeqNo,
        quarantinedIds,
        faultHooks,
      });
      if (signed.ok) {
        signedCerts.push(signed.certificate);
        this.mintedCertificates.push(signed.certificate);
        for (const w of this.watchers) {
          this.nodeStates[w.pubKeyHex].mintedCertificates.push({
            certId: signed.certificate.payload.certId,
            certType: signed.certificate.certType,
            appId: signed.certificate.payload.appId,
            digestHex: signed.certificate.digestHex,
            lclSeqNo: this.lclSeqNo,
          });
        }
      }
    }

    return {
      lclSeqNo: this.lclSeqNo,
      stateHash: refRes.stateHash,
      outputs: refRes.outputs,
      certIntents: refRes.certIntents,
      signedCerts,
    };
  }

  broadcastFromWatchers(watcherList, bodyFn) {
    return watcherList.map((w, idx) => {
      const body = typeof bodyFn === 'function' ? bodyFn(w, idx) : bodyFn;
      return signEnvelope({ ...body, lclSeqNo: this.lclSeqNo + 1, seq: idx + 1 }, w.privKeyHex, w.pubKeyHex);
    });
  }

  /**
   * Executes the full 4-drill EverWatch showcase across Sovereign Mesh, Everlink, and SuperDEX.
   */
  async runFullTrilogyDrills() {
    const summary = { drills: {} };
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-trilogy-sim-'));

    try {
      // Register all 3 trilogy target manifests with distinct ASN target hosts
      const smTargetHosts = [
        { ip: '10.10.1.1', asn: 'AS11878', domain: 'sm1.mesh.example', hostAddress: 'rSMHost1' },
        { ip: '10.20.1.1', asn: 'AS8560', domain: 'sm2.mesh.example', hostAddress: 'rSMHost2' },
        { ip: '10.30.1.1', asn: 'AS12322', domain: 'sm3.mesh.example', hostAddress: 'rSMHost3' },
        { ip: '10.40.1.1', asn: 'AS12876', domain: 'sm4.mesh.example', hostAddress: 'rSMHost4' },
        { ip: '10.50.1.1', asn: 'AS33915', domain: 'sm5.mesh.example', hostAddress: 'rSMHost5' },
      ];

      const smManifest = createSovereignMeshManifest({ watcherQuorumPubKeyHex: this.frost.groupPubKeyHex, custodyMode: 'non_custodial', unlFused: false });
      const elManifest = createEverlinkManifest({ watcherQuorumPubKeyHex: this.frost.groupPubKeyHex });
      const sdManifest = createSuperDexManifest({ watcherQuorumPubKeyHex: this.frost.groupPubKeyHex });

      this.stepRound({
        userInputs: [
          { action: 'register_target', manifest: smManifest, targetHosts: smTargetHosts, adapterType: 'sovereign-mesh' },
          { action: 'register_target', manifest: elManifest, targetHosts: [], adapterType: 'everlink' },
          { action: 'register_target', manifest: sdManifest, targetHosts: [], adapterType: 'superdex' },
        ],
      });

      // =========================================================================
      // DRILL 1: Sovereign Mesh — Compromised Host #4 Isolation (Class B)
      // =========================================================================
      const smStateDir = path.join(tmpBase, 'sm-node', 'contract_fs', 'mnt');
      const smCacheDir = path.join(tmpBase, 'sm-node', 'cache');
      fs.mkdirSync(smStateDir, { recursive: true });
      const badHostPub = `ed${'44'.repeat(32)}`;
      const healthyUnl = [1, 2, 3, 4, 5].map((n) => `ed${String(n).repeat(64)}`);
      fs.writeFileSync(
        path.join(tmpBase, 'sm-node', 'contract_fs', 'patch.cfg'),
        JSON.stringify({ bin_path: '/usr/bin/node', bin_args: 'index.js', version: '3.3.0', unl: healthyUnl }, null, 2)
      );
      const smAgent = new EverWatchTargetAgent({ manifest: smManifest, stateDir: smStateDir, cacheDir: smCacheDir });
      const smState = { lastRound: 10, settledTriggers: {}, triggerLog: [] };

      const expectedHeliosHash = sha256Hex('helios-v0.12.2-official');
      const smProbes = [1, 2, 3, 4, 5].map((n) => ({
        nodePublicKey: `ed${String(n).repeat(64)}`,
        peerEndpoint: `10.${n * 10}.1.1:22861`,
        cgroupMetrics: { memoryUsedMb: n === 4 ? 4720 : 2100, memoryLimitMb: 5120 },
        daemonBinaryHashes: { helios: n === 4 ? sha256Hex('helios-trojan') : expectedHeliosHash },
        chainTips: { ethereum: { height: 21500000, blockHash: n === 4 ? '0xFORGED' : '0xHONEST_ETH_TIP', reorgDepth: 0 } },
      }));
      const smEval = evaluateSovereignMeshProbes(smProbes, { expectedBinaryManifest: { helios: expectedHeliosHash } });
      const badSmNode = smEval.compromisedNodes[0];

      const d1Env = this.broadcastFromWatchers(this.watchers, () => ({
        type: 'watcher_probe_observation',
        appId: smManifest.appId,
        anomalyKind: 'class_b_host_compromise',
        incidentKey: `sm-host4-hijack`,
        compromisedPubKeyHex: badSmNode.pubKeyHex,
        peerEndpoint: badSmNode.peerEndpoint,
        reason: badSmNode.reasons.join(','),
      }));
      const d1Round = this.stepRound({ nplEnvelopes: d1Env });
      const removedPeers = [];
      const d1Ingest = await smAgent.ingestCertificate(d1Round.signedCerts[0], smState, {
        curLcl: 11,
        runtimeCtx: { updatePeers: async (_add, rem) => { removedPeers.push(...rem); } },
      });

      summary.drills.sovereignMeshIsolation = {
        compromisedPubKeyHex: badSmNode.pubKeyHex,
        reasons: badSmNode.reasons,
        isolateCertId: d1Round.signedCerts[0].payload.certId,
        peerSevered: d1Ingest.peerSevered,
        removedPeers,
        unlEvicted: d1Ingest.unlPatchResult.updated,
        nomadReplacementQueued: smState.everwatch.pendingNomadReplacements.length === 1,
      };

      // =========================================================================
      // DRILL 2: Sovereign Mesh — Zero-Day SMESH1 Trigger Exploit -> Tier-1 Guard
      //          -> Tier-3 Patch Synthesis -> 7x --permission Sandbox -> post_exec.sh Hot-Swap
      // =========================================================================
      const smWsDir = path.join(tmpBase, 'sm-workspace');
      fs.mkdirSync(smWsDir, { recursive: true });
      fs.writeFileSync(path.join(smWsDir, 'index.js'), SOVEREIGN_MESH_SANDBOX_TARGET_SOURCE, 'utf8');
      const smMod = require(path.join(smWsDir, 'index.js'));

      // Record 5 clean shadow rounds + 1 exploit round into PoVRingBuffer
      let curSmState = { lastRound: 20, settledTriggers: {}, triggerLog: [] };
      for (let r = 21; r <= 25; r++) {
        const pre = JSON.parse(canonicalStringify(curSmState));
        const inputs = [{ action: 'smesh1_trigger', chain: 'bitcoin', memo: `SMESH1:BTC_MINT:nonce${r}`, amountAtomic: '50000' }];
        const out = smMod.executeRound(curSmState, { lclSeqNo: r, timestampMs: this.timestampMs, userInputs: inputs });
        curSmState = out.state;
        smAgent.recordRound({ lclSeqNo: r, timestampMs: this.timestampMs, preState: pre, userInputs: inputs, postStateHash: sha256Hex(canonicalStringify(curSmState)), invariantFailures: [] });
      }
      const smExploitInputs = [{ action: 'smesh1_trigger', chain: 'bitcoin', memo: 'SMESH1:HACK:bad_nonce:__proto__', amountAtomic: '999999999' }];
      const smPreExploit = JSON.parse(canonicalStringify(curSmState));
      const smExploitOut = smMod.executeRound(curSmState, { lclSeqNo: 26, timestampMs: this.timestampMs, userInputs: smExploitInputs });
      const smExploitInv = smMod.checkInvariants(smExploitOut.state);
      smAgent.recordRound({ lclSeqNo: 26, timestampMs: this.timestampMs, preState: smPreExploit, userInputs: smExploitInputs, postStateHash: sha256Hex(canonicalStringify(smExploitOut.state)), invariantFailures: smExploitInv.violations });

      const smPov = smAgent.extractReproducerBundle(26, 'smesh1_trigger_parser_safety', { faultCategory: 'untrusted_memo_or_proto_injection', shadowDepth: 5 });
      const smGuardSpec = this.synthesizer.synthesizeTier1Guard({ reproducerBundle: smPov, manifest: smManifest, currentLcl: 26 });

      // Step 2a: All watchers confirm Class A exploit & mint Tier-1 Guard Cert
      const d2aEnv = this.broadcastFromWatchers(this.watchers, () => ({
        type: 'watcher_probe_observation',
        appId: smManifest.appId,
        anomalyKind: 'class_a_exploit',
        incidentKey: smPov.bundleId,
        invariantId: 'smesh1_trigger_parser_safety',
        faultCategory: 'untrusted_memo_or_proto_injection',
        guardSpec: smGuardSpec,
      }));
      const d2aRound = this.stepRound({ nplEnvelopes: d2aEnv });
      const d2aIncId = d2aRound.outputs.find((o) => o.type === 'incident_confirmed_class_a_exploit').incidentId;
      await smAgent.ingestCertificate(d2aRound.signedCerts[0], smState, { curLcl: 26 });

      // Prove Tier-1 Guard immediately blocks the live exploit input on round 27 while allowing clean trigger!
      const preRoundCheckSm = smAgent.beforeRound({
        state: smState,
        userInputs: [
          ...smExploitInputs,
          { action: 'smesh1_trigger', chain: 'bitcoin', memo: 'SMESH1:BTC_MINT:clean27', amountAtomic: '10000' },
        ],
        lclSeqNo: 27,
      });

      // Step 2b: Watcher #1 synthesizes Tier-3 patch -> ALL 7 Watchers independently test in Node --permission sandbox!
      const smPatchProposal = this.synthesizer.synthesizeTier3Patch({
        reproducerBundle: smPov,
        targetSourceFiles: { 'index.js': SOVEREIGN_MESH_SANDBOX_TARGET_SOURCE },
        manifest: smManifest,
      });
      const smPatchedBytes = Buffer.from(smPatchProposal.patchFiles['index.js'], 'utf8');
      const smBundleSha256 = sha256Hex(smPatchedBytes);

      const smSandboxResults = this.watchers.map(() =>
        verifyCandidatePatchInSandbox({
          targetWorkspaceDir: smWsDir,
          targetEntryRel: 'index.js',
          patchFiles: smPatchProposal.patchFiles,
          reproducerBundle: smPov,
          manifest: smManifest,
        })
      );

      const d2bPropEnv = this.broadcastFromWatchers([this.watchers[0]], () => ({
        type: 'propose_patch',
        patchId: smPatchProposal.patchId,
        appId: smManifest.appId,
        incidentId: d2aIncId,
        engine: smPatchProposal.engine,
        patchedCodeHash: smSandboxResults[0].patchedCodeHash,
        bundleSha256: smBundleSha256,
        bundleFileName: 'index.js',
        activateAtLcl: 30,
      }));
      this.stepRound({ nplEnvelopes: d2bPropEnv });

      const d2bVoteEnv = this.broadcastFromWatchers(this.watchers, (_w, idx) => ({
        type: 'vote_patch_verification',
        patchId: smPatchProposal.patchId,
        ok: smSandboxResults[idx].ok,
        gatesPassed: smSandboxResults[idx].gatesPassed,
        patchedCodeHash: smSandboxResults[idx].patchedCodeHash,
        postPoVStateHash: smSandboxResults[idx].postPoVStateHash,
        postShadowStateHash: smSandboxResults[idx].postShadowStateHash,
      }));
      const d2bRound = this.stepRound({ nplEnvelopes: d2bVoteEnv });
      const smPatchCert = d2bRound.signedCerts[0];
      const smHotSwap = await smAgent.ingestCertificate(smPatchCert, smState, {
        curLcl: 28,
        patchBundleBytes: smPatchedBytes,
      });

      summary.drills.sovereignMeshZeroDayPatch = {
        povBundleId: smPov.bundleId,
        tier1GuardBlockedExploit: preRoundCheckSm.rejections.length === 1 && preRoundCheckSm.allowedInputs.length === 1,
        sandboxWatchersPassed: smSandboxResults.filter((r) => r.ok && r.gatesPassed === 4).length,
        patchCertId: smPatchCert.payload.certId,
        hotSwapAction: smHotSwap.action,
        postExecScriptExists: Boolean(smHotSwap.staged && fs.existsSync(smHotSwap.staged.postExecPath)),
      };

      // =========================================================================
      // DRILL 3: Everlink — ILP/STREAM Channel Griefing + FX Spike + Stalling Node #6
      // =========================================================================
      const elAgent = new EverWatchTargetAgent({ manifest: elManifest });
      const elState = { lastRound: 50 };
      const elProbes = [1, 2, 3, 4, 5, 6, 7].map((n) => ({
        nodePublicKey: `ed${String(n + 10).padStart(2, '0').repeat(32)}`,
        peerEndpoint: `172.16.${n}.10:22861`,
        lclHash: n === 6 ? 'FORKED_LCL' : 'HONEST_EVERLINK_LCL',
        stalledTransitClaims: n === 6,
        everlinkMetrics: {
          cumulativeSignedClaimsDrops: '500000',
          onLedgerChannelCapacityDrops: '2000000',
          ilpRejectBurstCount: 95,
          openOutChannels: 4,
          topRejectPeer: 'g.attacker.grief',
          fxJumpBps: 820,
          evrRunwayHours: 120,
        },
      }));
      const elEval = evaluateEverlinkProbes(elProbes);
      const elGuardSpec = this.synthesizer.synthesizeTier1Guard({
        reproducerBundle: {
          bundleId: 'pov-everlink-grief',
          faultCategory: 'unbounded_batch_or_channel_griefing',
          userInputs: [{ action: 'ilp_stream_batch', peer: 'g.attacker.grief', packetCount: 95, channelsRequested: 5 }],
        },
        manifest: elManifest,
        currentLcl: 50,
      });

      const d3Env = [
        ...this.broadcastFromWatchers(this.watchers, () => ({
          type: 'watcher_probe_observation',
          appId: elManifest.appId,
          anomalyKind: 'class_a_exploit',
          incidentKey: 'el-grief-fx-50',
          invariantId: 'stream_channel_griefing_guard',
          faultCategory: 'unbounded_batch_or_channel_griefing',
          guardSpec: elGuardSpec,
        })),
        ...this.broadcastFromWatchers(this.watchers, () => ({
          type: 'watcher_probe_observation',
          appId: elManifest.appId,
          anomalyKind: 'class_b_host_compromise',
          incidentKey: 'el-node6-stall',
          compromisedPubKeyHex: elEval.compromisedNodes[0].pubKeyHex,
          peerEndpoint: elEval.compromisedNodes[0].peerEndpoint,
          reason: elEval.compromisedNodes[0].reasons.join(','),
        })),
      ];
      const d3Round = this.stepRound({ nplEnvelopes: d3Env });
      for (const cert of d3Round.signedCerts) {
        await elAgent.ingestCertificate(cert, elState, { curLcl: 51 });
      }
      const elCheck = elAgent.beforeRound({
        state: elState,
        userInputs: [
          { action: 'ilp_stream_batch', peer: 'g.attacker.grief', route: 'XRP_TO_XAH', packetCount: 80 },
          { action: 'ilp_stream_batch', peer: 'g.honest.alice', route: 'FX_VOLATILE_PAIR', packetCount: 2 },
          { action: 'ilp_stream_batch', peer: 'g.honest.alice', route: 'XRP_TO_XAH', packetCount: 2 },
        ],
        lclSeqNo: 51,
      });

      summary.drills.everlinkDefense = {
        griefingPeerQuarantined: elCheck.quarantinedActors.includes('g.attacker.grief'),
        volatileFxPaused: elCheck.pausedRoutes.includes('FX_VOLATILE_PAIR'),
        honestXrpToXahAllowed: elCheck.allowedInputs.length === 1 && elCheck.allowedInputs[0].route === 'XRP_TO_XAH',
        tightenedMaxPackets: elCheck.effectiveCaps.maxPacketsPerRound,
        stallingNodeIsolated: Boolean(elState.everwatch.quarantinedNodes[elEval.compromisedNodes[0].pubKeyHex]),
      };

      // =========================================================================
      // DRILL 4: SuperDEX — Solvency Exploit + Rogue Watcher #7 Backdoor Rejection
      //          + Verified 7-Day Opt-Out Canary Heir Succession
      // =========================================================================
      const sdWsDir = path.join(tmpBase, 'sd-workspace');
      fs.mkdirSync(sdWsDir, { recursive: true });
      fs.writeFileSync(path.join(sdWsDir, 'index.js'), SUPERDEX_SANDBOX_TARGET_SOURCE, 'utf8');
      const sdMod = require(path.join(sdWsDir, 'index.js'));

      const sdAgent = new EverWatchTargetAgent({ manifest: sdManifest });
      let curSdState = {
        lastRound: 200,
        vaultTotals: { EVR: '20001000', XAH: '20000000' },
        balances: { alice: { EVR: '10000000', XAH: '10000000' }, hacker: { EVR: '1000', XAH: '0' } },
        pools: { 'EVR/XAH': { assetIn: 'EVR', assetOut: 'XAH', reserveIn: '10000000', reserveOut: '10000000' } },
      };

      // Record 8 clean shadow trades
      for (let r = 201; r <= 208; r++) {
        const pre = JSON.parse(canonicalStringify(curSdState));
        const inputs = [{ action: 'swap', pair: 'EVR/XAH', trader: 'alice', amountIn: '10000', minAmountOut: '1' }];
        const out = sdMod.executeRound(curSdState, { lclSeqNo: r, timestampMs: this.timestampMs, userInputs: inputs });
        curSdState = out.state;
        sdAgent.recordRound({ lclSeqNo: r, timestampMs: this.timestampMs, preState: pre, userInputs: inputs, postStateHash: sha256Hex(canonicalStringify(curSdState)), invariantFailures: [] });
      }

      // Exploit round: negative amountIn drains pool reserveIn below 0 and breaks solvency
      const sdPreExploit = JSON.parse(canonicalStringify(curSdState));
      const sdExploitInputs = [{ action: 'swap', pair: 'EVR/XAH', trader: 'hacker', amountIn: '-12000000', minAmountOut: '-999999999' }];
      const sdExploitOut = sdMod.executeRound(curSdState, { lclSeqNo: 209, timestampMs: this.timestampMs, userInputs: sdExploitInputs });
      const sdExploitInv = sdMod.checkInvariants(sdExploitOut.state);
      sdAgent.recordRound({ lclSeqNo: 209, timestampMs: this.timestampMs, preState: sdPreExploit, userInputs: sdExploitInputs, postStateHash: sha256Hex(canonicalStringify(sdExploitOut.state)), invariantFailures: sdExploitInv.violations });

      const sdPov = sdAgent.extractReproducerBundle(209, 'global_per_asset_solvency', { faultCategory: 'missing_bigint_bounds_or_negative_amount', shadowDepth: 8 });
      const sdGuardSpec = this.synthesizer.synthesizeTier1Guard({ reproducerBundle: sdPov, manifest: sdManifest, currentLcl: 209 });

      const d4aEnv = this.broadcastFromWatchers(this.watchers, () => ({
        type: 'watcher_probe_observation',
        appId: sdManifest.appId,
        anomalyKind: 'class_a_exploit',
        incidentKey: sdPov.bundleId,
        invariantId: 'global_per_asset_solvency',
        faultCategory: 'missing_bigint_bounds_or_negative_amount',
        guardSpec: sdGuardSpec,
      }));
      const d4aRound = this.stepRound({ nplEnvelopes: d4aEnv });
      const d4aIncId = d4aRound.outputs.find((o) => o.type === 'incident_confirmed_class_a_exploit').incidentId;
      const sdLiveState = JSON.parse(canonicalStringify(sdPreExploit));
      await sdAgent.ingestCertificate(d4aRound.signedCerts[0], sdLiveState, { curLcl: 209 });

      // Prove surgical Tier-1 Guard freezes EVR/XAH + tightens maxHourlyOutflowBps to 100 while BTC/RLUSD keeps trading!
      const sdGuardCheck = sdAgent.beforeRound({
        state: sdLiveState,
        userInputs: [
          ...sdExploitInputs,
          { action: 'swap', pair: 'BTC/RLUSD', trader: 'alice', amountIn: '50000', minAmountOut: '100' },
        ],
        lclSeqNo: 210,
      });

      // Step 4b: ROGUE Watcher #7 proposes a malicious backdoored patch!
      const rogueWatcher = this.watchers[6];
      const honestWatchers = this.watchers.slice(0, 6);
      const backdoorPatch = {
        'index.js': `${SUPERDEX_SANDBOX_TARGET_SOURCE}\nconst fs = require('fs'); fs.readFileSync('/etc/passwd');\n`,
      };
      const roguePatchId = 'patch-rogue-backdoor-007';
      this.stepRound({
        nplEnvelopes: this.broadcastFromWatchers([rogueWatcher], () => ({
          type: 'propose_patch',
          patchId: roguePatchId,
          appId: sdManifest.appId,
          incidentId: d4aIncId,
          engine: 'rogue_watcher',
          patchedCodeHash: sha256Hex(backdoorPatch['index.js']),
        })),
      });
      const rogueVerifyResults = honestWatchers.map(() =>
        verifyCandidatePatchInSandbox({
          targetWorkspaceDir: sdWsDir,
          targetEntryRel: 'index.js',
          patchFiles: backdoorPatch,
          reproducerBundle: sdPov,
          manifest: sdManifest,
        })
      );
      const rogueVoteRound = this.stepRound({
        nplEnvelopes: this.broadcastFromWatchers(honestWatchers, (_w, idx) => ({
          type: 'vote_patch_verification',
          patchId: roguePatchId,
          ok: rogueVerifyResults[idx].ok,
          gatesPassed: rogueVerifyResults[idx].gatesPassed,
          failedGate: rogueVerifyResults[idx].failedGate,
        })),
      });

      // Step 4c: Honest Watcher #1 proposes clean Tier-3 patch -> 6 honest watchers run 4-gate --permission sandbox
      const sdCleanPatch = this.synthesizer.synthesizeTier3Patch({
        reproducerBundle: sdPov,
        targetSourceFiles: { 'index.js': SUPERDEX_SANDBOX_TARGET_SOURCE },
        manifest: sdManifest,
      });
      const sdSandboxResults = honestWatchers.map(() =>
        verifyCandidatePatchInSandbox({
          targetWorkspaceDir: sdWsDir,
          targetEntryRel: 'index.js',
          patchFiles: sdCleanPatch.patchFiles,
          reproducerBundle: sdPov,
          manifest: sdManifest,
        })
      );

      this.stepRound({
        nplEnvelopes: this.broadcastFromWatchers([honestWatchers[0]], () => ({
          type: 'propose_patch',
          patchId: sdCleanPatch.patchId,
          appId: sdManifest.appId,
          incidentId: d4aIncId,
          engine: sdCleanPatch.engine,
          patchedCodeHash: sdSandboxResults[0].patchedCodeHash,
          canaryClusterId: 'superdex-canary-v2',
          canaryVaultAddresses: { BTC: 'bc1pcanaryvault0000000000000000000000000000000000000000000000', XAH: 'rCanaryVaultXahau1111111111111111' },
        })),
      });
      const sdPatchRound = this.stepRound({
        nplEnvelopes: this.broadcastFromWatchers(honestWatchers, (_w, idx) => ({
          type: 'vote_patch_verification',
          patchId: sdCleanPatch.patchId,
          ok: sdSandboxResults[idx].ok,
          gatesPassed: sdSandboxResults[idx].gatesPassed,
          patchedCodeHash: sdSandboxResults[idx].patchedCodeHash,
          postPoVStateHash: sdSandboxResults[idx].postPoVStateHash,
          postShadowStateHash: sdSandboxResults[idx].postShadowStateHash,
        })),
      });
      const sdPatchCert = sdPatchRound.signedCerts[0];
      const sdHeirIngest = await sdAgent.ingestCertificate(sdPatchCert, sdLiveState, {
        curLcl: 213,
        curTimestampMs: this.timestampMs,
      });

      summary.drills.superDexDefense = {
        povBundleId: sdPov.bundleId,
        surgicalRoutePaused: sdGuardCheck.pausedRoutes.includes('EVR/XAH'),
        healthyBtcRlusdStillTrading: sdGuardCheck.allowedInputs.length === 1 && sdGuardCheck.allowedInputs[0].pair === 'BTC/RLUSD',
        tightenedHourlyOutflowBps: sdGuardCheck.effectiveCaps.maxHourlyOutflowBps,
        rogueBackdoorRejected: rogueVoteRound.outputs.some((o) => o.type === 'patch_rejected_quorum' && o.maliciousSecurityViolation),
        rogueWatcherQuarantined: Boolean(this.state.quarantinedWatchers[rogueWatcher.pubKeyHex]),
        honestSandboxWatchersPassed: sdSandboxResults.filter((r) => r.ok && r.gatesPassed === 4).length,
        patchCertId: sdPatchCert.payload.certId,
        custodyRespectedAction: sdHeirIngest.action,
        heirNoticeDays: sdHeirIngest.proposal.noticeWindowMs / (24 * 60 * 60 * 1000),
      };

      summary.quorumTrusted = this.quorumAssessment.trusted;
      summary.groupPubKeyHex = this.frost.groupPubKeyHex;
      summary.finalStateHash = sha256Hex(canonicalStringify(this.state));
      summary.totalCertificatesMinted = this.mintedCertificates.length;
      return summary;
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  }
}

module.exports = {
  EverWatchClusterSim,
  makeWatcherIdentity,
};
