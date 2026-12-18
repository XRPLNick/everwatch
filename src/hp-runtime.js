'use strict';

const fs = require('fs');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { canonicalStringify, computeCodeHash, sha256Hex } = require('./core/canonical');
const { createInitialWatcherState, processWatcherRound } = require('./core/watcher-state');
const { NplBroker } = require('./bridge/npl-broker');
const { EverWatchLiveHpwsBridge } = require('./bridge/live-hpws-bridge');

const ROUND_WATCHDOG_MS = 240_000;
const READ_QUERY_TYPES = new Set(['status', 'targets', 'incidents', 'patches', 'certificates', 'sync_peers']);

/**
 * Resolves per-node secret (`keyDir`) and asynchronous cache (`cacheDir`) strictly
 * OUTSIDE HotPocket's FUSE `contract_fs` mount so secrets and NPL jitter never
 * enter consensus `stateHash`.
 */
function resolveRuntimeDirs(stateDir, { isolatedVolumeDir = '/keys', preferIsolatedVolume = false } = {}) {
  const marker = `${path.sep}contract_fs${path.sep}`;
  const inContractFs = stateDir.includes(marker);
  const defaultRoot = inContractFs ? stateDir.split(marker)[0] : path.resolve(stateDir, '..');

  let resolvedKeyDir = process.env.EVERWATCH_KEY_DIR || null;
  if (!resolvedKeyDir && (inContractFs || preferIsolatedVolume) && isolatedVolumeDir) {
    try {
      if (fs.existsSync(isolatedVolumeDir)) {
        fs.accessSync(isolatedVolumeDir, fs.constants.W_OK);
        resolvedKeyDir = isolatedVolumeDir;
      }
    } catch {
      resolvedKeyDir = null;
    }
  }

  return {
    keyDir: resolvedKeyDir || path.join(defaultRoot, 'keys'),
    cacheDir: process.env.EVERWATCH_CACHE_DIR || path.join(defaultRoot, 'cache'),
  };
}

function readJsonSafe(filePath, fallback = null) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJsonAtomic(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, canonicalStringify(obj) + '\n', { mode: 0o644 });
  fs.renameSync(tmp, filePath);
}

function loadStateOrInit(stateFile, config) {
  const existing = readJsonSafe(stateFile, null);
  if (existing && typeof existing === 'object') return existing;
  return createInitialWatcherState(config);
}

function loadEverWatchConfig(baseDir = __dirname) {
  const candidates = [
    path.join(process.cwd(), 'everwatch.config.json'),
    path.join(baseDir, 'everwatch.config.json'),
    path.join(baseDir, '..', 'everwatch.config.json'),
    path.join(baseDir, '..', 'config', 'everwatch.config.example.json'),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      return { config: JSON.parse(fs.readFileSync(p, 'utf8')), configPath: p };
    }
  }
  return { config: {}, configPath: null };
}

function writePatchCfgOutsideStateDir(stateDir, { unl, roundtime, threshold, consensusMode = 'public', nplMode = 'public' }) {
  const patchPath = path.resolve(stateDir, '..', 'patch.cfg');
  const existing = readJsonSafe(patchPath, {}) || {};
  const sortedUnl = Array.from(
    new Set((unl || []).map((k) => String(k || '').trim().toLowerCase()).filter((k) => /^ed[0-9a-f]{64}$/.test(k)))
  ).sort();
  if (sortedUnl.length === 0) throw new Error('empty_valid_unl');

  const nextPatch = {
    bin_path: existing.bin_path || '/usr/bin/node',
    bin_args: existing.bin_args || 'index.js',
    ...(existing.environment && typeof existing.environment === 'object' ? { environment: existing.environment } : {}),
    version: existing.version || '0.1.0',
    max_input_ledger_offset: Number(existing.max_input_ledger_offset || 10),
    unl: sortedUnl,
    consensus: {
      mode: consensusMode,
      roundtime: Number(roundtime || existing.consensus?.roundtime || 2000),
      stage_slice: Number(existing.consensus?.stage_slice || 25),
      threshold: Number(threshold),
    },
    npl: { mode: nplMode },
    ...(existing.round_limits && typeof existing.round_limits === 'object' ? { round_limits: existing.round_limits } : {}),
  };
  const tmp = `${patchPath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(nextPatch, null, 2) + '\n', { mode: 0o664 });
  fs.renameSync(tmp, patchPath);
  return nextPatch;
}

function verifyHpOwnerSignature(payloadObj, signatureHex, ownerPubKeyHex) {
  try {
    if (!payloadObj || typeof payloadObj !== 'object' || typeof signatureHex !== 'string' || typeof ownerPubKeyHex !== 'string') {
      return false;
    }
    const cleanPub = ownerPubKeyHex.trim().toLowerCase();
    const rawPubHex = cleanPub.length === 66 && cleanPub.startsWith('ed') ? cleanPub.slice(2) : cleanPub;
    if (!/^[0-9a-f]{64}$/.test(rawPubHex)) return false;
    const cleanSig = signatureHex.trim().toLowerCase();
    if (!/^[0-9a-f]{128}$/.test(cleanSig)) return false;
    const msg = Buffer.from(canonicalStringify(payloadObj), 'utf8');
    return ed25519.verify(
      Uint8Array.from(Buffer.from(cleanSig, 'hex')),
      Uint8Array.from(msg),
      Uint8Array.from(Buffer.from(rawPubHex, 'hex'))
    );
  } catch {
    return false;
  }
}

async function ensureGenesisMeshPeers(ctx, config, keyDir, { force = false } = {}) {
  const nodesByPubKey = config?.genesisBootstrap?.nodesByPubKey;
  if (!nodesByPubKey || typeof nodesByPubKey !== 'object') {
    return { skipped: true, reason: 'no_genesis_bootstrap' };
  }
  const myPk = String(ctx?.publicKey || '').trim().toLowerCase();
  const rawPeers = nodesByPubKey[myPk]?.knownPeers;
  const knownPeers = Array.isArray(rawPeers)
    ? Array.from(new Set(rawPeers.map((p) => String(p || '').trim()).filter(Boolean))).sort()
    : [];
  if (knownPeers.length === 0) return { skipped: true, reason: 'no_known_peers_for_node', nodePublicKey: myPk };
  if (typeof ctx?.updatePeers !== 'function') return { skipped: true, reason: 'update_peers_unavailable', knownPeers };

  const syncFile = path.join(keyDir, 'peers-synced.json');
  if (!force) {
    const prev = readJsonSafe(syncFile, null);
    const prevPeers = Array.isArray(prev?.knownPeers) ? prev.knownPeers.slice().sort() : [];
    if (prev?.nodePublicKey === myPk && prevPeers.length === knownPeers.length && prevPeers.every((p, i) => p === knownPeers[i])) {
      return { updated: false, alreadySynced: true, knownPeers };
    }
  }
  await ctx.updatePeers(knownPeers, []);
  try {
    fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    const tmp = `${syncFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ nodePublicKey: myPk, knownPeers }, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, syncFile);
  } catch {
    // non-fatal
  }
  return { updated: true, knownPeers };
}

function handleReadRequest(state, req, codeHash = null, extra = {}) {
  const type = req.type || req.query;
  if (type === 'status') {
    return {
      ok: true,
      type: 'status',
      clusterId: state.clusterId,
      nodePublicKey: extra.nodePublicKey || null,
      lclSeqNo: extra.lclSeqNo ?? state.lastRound,
      unlSize: extra.unlSize ?? null,
      quorumMin: state.quorumMin,
      quorumMax: state.quorumMax,
      watcherGroupPubKeyHex: state.watcherGroupPubKeyHex,
      clusterLocked: Boolean(state.clusterLocked),
      pendingClusterLock: state.pendingClusterLock || null,
      targetCount: Object.keys(state.registeredTargets || {}).length,
      incidentCount: Object.keys(state.incidents || {}).length,
      patchCount: Object.keys(state.patchProposals || {}).length,
      quarantinedWatchers: state.quarantinedWatchers,
      simulatedFaultsByWatcher: state.simulatedFaultsByWatcher || {},
      stateHash: sha256Hex(canonicalStringify(state)),
      codeHash,
    };
  }
  if (type === 'targets') {
    return { ok: true, type: 'targets', targets: state.registeredTargets };
  }
  if (type === 'incidents') {
    return { ok: true, type: 'incidents', incidents: state.incidents };
  }
  if (type === 'patches') {
    return { ok: true, type: 'patches', patches: state.patchProposals };
  }
  if (type === 'certificates') {
    return { ok: true, type: 'certificates', certificates: state.mintedCertificates };
  }
  return { ok: false, error: `unsupported_read_query:${type}` };
}

function parseUserPayload(raw) {
  const text = Buffer.isBuffer(raw) || raw instanceof Uint8Array ? Buffer.from(raw).toString('utf8') : String(raw);
  const parsed = JSON.parse(text);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('invalid_json_object');
  }
  return parsed;
}

/**
 * Live HotPocket contract round handler for an EverWatch Watcher node.
 */
async function runHotPocketRound(ctx, {
  stateDir = process.cwd(),
  keyDir = null,
  cacheDir = null,
  srcDir = __dirname,
  config = {},
  bridge = null,
  logger = () => {},
} = {}) {
  const dirs = resolveRuntimeDirs(stateDir);
  const resolvedKeyDir = keyDir || dirs.keyDir;
  const resolvedCacheDir = cacheDir || dirs.cacheDir;
  const codeHash = fs.existsSync(srcDir) ? computeCodeHash(srcDir) : null;
  if (config.expectedCodeHash && codeHash && config.expectedCodeHash !== codeHash) {
    throw new Error(`Sealed code hash mismatch: expected=${config.expectedCodeHash} actual=${codeHash}`);
  }

  const stateFile = path.join(stateDir, 'state.json');
  await ensureGenesisMeshPeers(ctx, config, resolvedKeyDir).catch(() => {});

  const statusExtra = {
    nodePublicKey: ctx.publicKey ? String(ctx.publicKey).toLowerCase() : null,
    lclSeqNo: Number(ctx.lclSeqNo || 0),
    unlSize: ctx.unl && typeof ctx.unl.list === 'function' ? ctx.unl.list().length : null,
  };

  // hpcore consensus_fallback: heal mesh peers and return without mutating state.json
  if (ctx.mode === 'consensus_fallback') {
    const nonConsensusRounds = Number(ctx.nonConsensusRounds ?? ctx.non_consensus_rounds ?? 0);
    await ensureGenesisMeshPeers(ctx, config, resolvedKeyDir, { force: true }).catch(() => {});
    logger(`consensus_fallback lcl=${ctx.lclSeqNo} non_consensus_rounds=${nonConsensusRounds}`);
    return { fallback: true, nonConsensusRounds };
  }

  const users = (ctx.users ? ctx.users.list() : [])
    .slice()
    .sort((a, b) => (a.publicKey < b.publicKey ? -1 : a.publicKey > b.publicKey ? 1 : 0));

  const parsedByUser = [];
  for (const user of users) {
    for (const inp of user.inputs || []) {
      const raw = await ctx.users.read(inp);
      try {
        parsedByUser.push({ user, msg: parseUserPayload(raw) });
      } catch {
        await user.send(Buffer.from(JSON.stringify({ ok: false, error: 'invalid_json' }), 'utf8'));
      }
    }
  }

  // Readonly request: zero NPL traffic, zero state mutations
  if (ctx.readonly) {
    const state = loadStateOrInit(stateFile, config);
    const readonlyExtra = { ...statusExtra, lclSeqNo: statusExtra.lclSeqNo || Number(state.lastRound || 0) };
    for (const { user, msg } of parsedByUser) {
      const qType = msg.type || msg.query;
      if (qType === 'sync_peers') {
        const ps = await ensureGenesisMeshPeers(ctx, config, resolvedKeyDir, { force: true }).catch((err) => ({
          updated: false,
          error: err.message,
        }));
        await user.send(Buffer.from(JSON.stringify({ ok: !ps.error, type: 'sync_peers', ...ps }), 'utf8'));
        continue;
      }
      await user.send(Buffer.from(JSON.stringify(handleReadRequest(state, msg, codeHash, readonlyExtra)), 'utf8'));
    }
    return { readonly: true, state };
  }

  // Consensus round
  const broker = new NplBroker(ctx, { cacheDir: resolvedCacheDir });
  let preState = loadStateOrInit(stateFile, config);
  let preStateDirty = false;

  // 3-step Genesis UNL lock-in ladder (20% public -> 60% public -> 80% private + permanent lock)
  if (preState.pendingClusterLock) {
    const fin = preState.pendingClusterLock;
    const curLcl = Number(ctx.lclSeqNo || 0);
    if (fin.midThreshold && !fin.midApplied && curLcl >= Number(fin.midAtLcl || 0) && curLcl < Number(fin.activateAtLcl || 0)) {
      writePatchCfgOutsideStateDir(stateDir, {
        unl: fin.unl,
        roundtime: fin.roundtime,
        threshold: fin.midThreshold,
        consensusMode: 'public',
        nplMode: 'public',
      });
      fin.midApplied = true;
      preStateDirty = true;
    } else if (curLcl >= Number(fin.activateAtLcl || 0)) {
      writePatchCfgOutsideStateDir(stateDir, {
        unl: fin.unl,
        roundtime: fin.roundtime,
        threshold: fin.finalThreshold,
        consensusMode: fin.finalConsensusMode || 'private',
        nplMode: fin.finalNplMode || 'private',
      });
      delete preState.pendingClusterLock;
      preState.clusterLocked = true;
      preState.clusterLockedAtLcl = curLcl;
      preStateDirty = true;
    }
  }

  const readQueries = [];
  const userInputs = [];
  for (const item of parsedByUser) {
    if (item.msg.action === 'activate_cluster_unl') {
      const gb = config?.genesisBootstrap;
      if (!gb || !gb.ownerPubKeyHex || !Array.isArray(gb.targetUnl) || gb.targetUnl.length < 2) {
        await item.user.send(Buffer.from(JSON.stringify({ ok: false, error: 'genesis_bootstrap_not_configured' }), 'utf8'));
        continue;
      }
      if (preState.clusterLocked || preState.pendingClusterLock) {
        await item.user.send(Buffer.from(JSON.stringify({ ok: false, error: 'cluster_already_locked' }), 'utf8'));
        continue;
      }
      const expectedOwner = String(gb.ownerPubKeyHex).trim().toLowerCase();
      const senderPub = String(item.user.publicKey || '').trim().toLowerCase();
      if (senderPub !== expectedOwner || !verifyHpOwnerSignature(item.msg.payload, item.msg.signatureHex, expectedOwner)) {
        await item.user.send(Buffer.from(JSON.stringify({ ok: false, error: 'unauthorized_owner_signature' }), 'utf8'));
        continue;
      }
      const targetUnl = Array.from(
        new Set(gb.targetUnl.map((k) => String(k || '').trim().toLowerCase()).filter((k) => /^ed[0-9a-f]{64}$/.test(k)))
      ).sort();
      const baseLcl = Number(ctx.lclSeqNo || 0);
      const roundtime = Number(gb.roundtimeMs || 2000);
      const finalThreshold = Number(gb.finalThresholdPct || 80);
      const midThreshold = targetUnl.length >= 4 && finalThreshold > 60 ? 60 : 0;
      const midAfter = Number(gb.midAfterLedgers || 6);
      const finalizeAfter = Number(gb.finalizeAfterLedgers || 14);

      writePatchCfgOutsideStateDir(stateDir, {
        unl: targetUnl,
        roundtime,
        threshold: 20,
        consensusMode: 'public',
        nplMode: 'public',
      });
      preState.pendingClusterLock = {
        unl: targetUnl,
        roundtime,
        midThreshold,
        midApplied: false,
        midAtLcl: baseLcl + midAfter,
        finalThreshold,
        activateAtLcl: baseLcl + finalizeAfter,
        finalConsensusMode: gb.finalConsensusMode || 'private',
        finalNplMode: gb.finalNplMode || 'private',
      };
      preStateDirty = true;
      await item.user.send(Buffer.from(JSON.stringify({
        ok: true,
        action: 'activate_cluster_unl',
        unlSize: targetUnl.length,
        tempThreshold: 20,
        midThreshold: midThreshold || null,
        finalThreshold,
        finalizeAtLcl: baseLcl + finalizeAfter,
      }), 'utf8'));
      continue;
    }

    if (!item.msg.action && READ_QUERY_TYPES.has(item.msg.type || item.msg.query)) {
      readQueries.push(item);
    } else {
      userInputs.push({ ...item.msg, _userPubKey: item.user.publicKey });
    }
  }

  if (preStateDirty) {
    writeJsonAtomic(stateFile, preState);
  }

  // Off-consensus probe, CRS synthesis, sandbox verification & NPL exchange via optional bridge
  let nplObservations = [];
  let frostBlamedWatchers = [];
  if (bridge && typeof bridge.prepareRound === 'function') {
    const prep = await bridge.prepareRound(ctx, broker, preState, config);
    nplObservations = prep.nplObservations || broker.collectSorted();
    frostBlamedWatchers = prep.frostBlamedWatchers || [];
    if (prep.agreedGroupPubKeyHex && !preState.watcherGroupPubKeyHex) {
      preState.watcherGroupPubKeyHex = prep.agreedGroupPubKeyHex;
    }
  } else {
    nplObservations = broker.collectSorted();
  }

  // Persist async NPL buffer strictly outside contract_fs
  broker.persistBufferOutsideContractFs();

  const res = processWatcherRound(preState, {
    lclSeqNo: Number(ctx.lclSeqNo || 0),
    timestampMs: Number(ctx.timestamp || 0),
    userInputs: userInputs.map(({ _userPubKey, ...clean }) => clean),
    nplObservations,
    validUnlPubKeys: broker.members,
    frostBlamedWatchers,
    config,
  });

  // Co-sign any newly emitted certificate intents off-consensus via bridge
  let signedCertificates = [];
  if (bridge && typeof bridge.signCertificates === 'function' && res.certIntents.length > 0) {
    signedCertificates = await bridge.signCertificates(ctx, broker, res.certIntents, res.state, config);
    for (const c of signedCertificates) {
      if (c && c.certificate) {
        const p = c.certificate.payload || {};
        res.state.mintedCertificates.push({
          certId: p.certId,
          certType: c.certificate.certType,
          appId: p.appId,
          digestHex: c.certificate.digestHex,
          signatureHex: c.certificate.signatureHex,
          groupPubKeyHex: c.certificate.groupPubKeyHex,
          signerIds: c.certificate.signerIds,
          signerPubKeys: c.certificate.signerPubKeys || [],
          lclSeqNo: Number(ctx.lclSeqNo || 0),
          ...(Array.isArray(c.blamedSigners) && c.blamedSigners.length > 0 ? { blamedSigners: c.blamedSigners } : {}),
          ...(p.wasmGuardSha256 ? { wasmGuardSha256: p.wasmGuardSha256 } : {}),
          ...(p.bundleSha256 ? { bundleSha256: p.bundleSha256 } : {}),
          ...(p.patchedCodeHash ? { patchedCodeHash: p.patchedCodeHash } : {}),
          ...(p.verification ? { verification: p.verification } : {}),
        });
        if (Array.isArray(c.blamedSigners) && c.blamedSigners.length > 0) {
          for (const b of c.blamedSigners) {
            const pk = String(b.pubKeyHex || '').trim().toLowerCase();
            if (!pk) continue;
            res.state.watcherBlameStrikes[pk] = Number(res.state.watcherBlameStrikes[pk] || 0) + 1;
          }
        }
      }
    }
  }

  writeJsonAtomic(stateFile, res.state);

  for (const { user, msg } of readQueries) {
    await user.send(Buffer.from(JSON.stringify(handleReadRequest(res.state, msg, codeHash, statusExtra)), 'utf8'));
  }

  const usersByPub = new Map(users.map((u) => [u.publicKey, u]));
  const notified = new Set();
  for (const inp of userInputs) {
    if (notified.has(inp._userPubKey)) continue;
    notified.add(inp._userPubKey);
    const u = usersByPub.get(inp._userPubKey);
    if (!u) continue;
    await u.send(Buffer.from(JSON.stringify({
      ok: true,
      lclSeqNo: Number(ctx.lclSeqNo || 0),
      outputs: res.outputs,
      certIntentsCount: res.certIntents.length,
    }), 'utf8'));
  }

  logger(`round lcl=${ctx.lclSeqNo} outputs=${res.outputs.length} certIntents=${res.certIntents.length}`);
  return { ...res, signedCertificates };
}

async function startHotPocketContract() {
  const HotPocket = require('hotpocket-nodejs-contract');
  const { config } = loadEverWatchConfig(__dirname);
  const stateDir = process.cwd();
  const { keyDir, cacheDir } = resolveRuntimeDirs(stateDir);
  const logger = (msg) => console.log(`[everwatch] ${msg}`);

  const bridge = config && config.liveBridge && config.liveBridge.enabled
    ? new EverWatchLiveHpwsBridge({ keyDir, cacheDir, config, logger })
    : null;

  const sealedSrcPath = path.basename(__filename) === 'index.js' ? __filename : __dirname;

  const handler = async (ctx) => {
    const watchdog = setTimeout(() => {
      console.error('everwatch: round watchdog exceeded; terminating');
      process.kill(process.pid, 'SIGKILL');
    }, ROUND_WATCHDOG_MS);
    if (watchdog.unref) watchdog.unref();
    try {
      await runHotPocketRound(ctx, {
        stateDir,
        keyDir,
        cacheDir,
        srcDir: sealedSrcPath,
        config,
        bridge,
        logger,
      });
    } finally {
      clearTimeout(watchdog);
    }
  };

  const hpc = new HotPocket.Contract();
  await hpc.init(handler, HotPocket.clientProtocols.json, true);
}

module.exports = {
  resolveRuntimeDirs,
  loadEverWatchConfig,
  writePatchCfgOutsideStateDir,
  verifyHpOwnerSignature,
  ensureGenesisMeshPeers,
  handleReadRequest,
  runHotPocketRound,
  startHotPocketContract,
};
