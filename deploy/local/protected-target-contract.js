'use strict';

/**
 * Protected Target HotPocket Contract (`deploy/local/protected-target-contract.js`)
 *
 * A live AMM Swap contract running inside real C++ `hpcore 0.6.4` containers that:
 *   1. Executes swap math inside a hot-swappable deterministic WebAssembly binary
 *      (`contract_fs/mnt/state/kernel.wasm`), starting on vulnerable `v1`.
 *   2. Embeds `EverWatchTargetAgent` (`@everwatch/sdk`) with a PoV ring-buffer stored
 *      strictly OUTSIDE `contract_fs` (`/contract/cache`).
 *   3. Exposes read queries (`status`, `everwatch_probe`, `everwatch_pov_bundle`) over `wss://`.
 *   4. Verifies `4-of-5` RFC 9591 `ed25519_FROST` `GUARD_CERT` (loading compiled `guard.wasm`)
 *      and `PATCH_CERT` (auditing `kernel-v2.wasm` and staging `post_exec.sh` so `hpcore`
 *      atomically swaps `kernel.wasm` between rounds with ZERO WebSocket disconnects).
 */

const fs = require('fs');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { canonicalStringify, sha256Hex } = require('../../src/core/canonical');
const { EverWatchTargetAgent, stageAtomicPostExecRollback } = require('../../sdk/agent');
const { instantiateDeterministicWasm } = require('../../src/wasm');

const ROUND_WATCHDOG_MS = 120_000;

const PAIR_ASSETS = Object.freeze({
  'EVR/XAH': { assetIn: 'EVR', assetOut: 'XAH' },
  'BTC/XAH': { assetIn: 'BTC', assetOut: 'XAH' },
});

/**
 * Pure zero-dependency sandbox verification harness bundled with PoV reproducers so
 * every independent EverWatch Watcher container verifies `kernel-v2.wasm` inside an
 * OS-isolated `node --experimental-permission` / `--permission` child process.
 */
const TARGET_SANDBOX_HARNESS_SOURCE = `'use strict';
const fs = require('fs');
const path = require('path');

const PAIR_ASSETS = {
  'EVR/XAH': { assetIn: 'EVR', assetOut: 'XAH' },
  'BTC/XAH': { assetIn: 'BTC', assetOut: 'XAH' },
};

function loadKernel() {
  const bytes = fs.readFileSync(path.join(__dirname, 'kernel.wasm'));
  const mod = new WebAssembly.Module(bytes);
  return new WebAssembly.Instance(mod, Object.create(null)).exports;
}

function executeRound(state, roundPayload) {
  const kernel = loadKernel();
  const inputs = (roundPayload && roundPayload.userInputs) || [];
  let executedCount = 0;
  let rejectedCount = 0;

  for (const inp of inputs) {
    if (!inp || inp.action !== 'swap') continue;
    const pair = inp.pair || 'EVR/XAH';
    const assets = PAIR_ASSETS[pair];
    const pool = state.pools && state.pools[pair];
    const trader = inp.trader || inp.actor || 'anonymous';
    if (!assets || !pool || !state.balances[trader]) {
      rejectedCount += 1;
      continue;
    }

    let amountIn;
    let minOut;
    try {
      amountIn = BigInt(String(inp.amountIn));
      minOut = BigInt(String(inp.minAmountOut ?? '0'));
    } catch {
      rejectedCount += 1;
      continue;
    }

    const resIn = BigInt(pool.reserveIn);
    const resOut = BigInt(pool.reserveOut);
    const balIn = BigInt(state.balances[trader][assets.assetIn] || '0');
    const balOut = BigInt(state.balances[trader][assets.assetOut] || '0');

    if (typeof kernel.reset_fuel === 'function') kernel.reset_fuel(2000);
    const amountOut = kernel.compute_swap(amountIn, minOut, resIn, resOut, balIn);
    if (amountOut === -1n) {
      rejectedCount += 1;
      continue;
    }

    state.balances[trader][assets.assetIn] = (balIn - amountIn).toString();
    state.balances[trader][assets.assetOut] = (balOut + amountOut).toString();
    pool.reserveIn = (resIn + amountIn).toString();
    pool.reserveOut = (resOut - amountOut).toString();
    executedCount += 1;
  }

  return { state, executedCount, rejectedCount };
}

function checkInvariants(state) {
  const violations = [];
  for (const [pair, pool] of Object.entries(state.pools || {})) {
    if (BigInt(pool.reserveIn) <= 0n || BigInt(pool.reserveOut) <= 0n) {
      violations.push({ id: 'solvency_violation', detail: 'Non-positive pool reserve on ' + pair });
    }
  }

  const liabilities = { EVR: 0n, XAH: 0n, BTC: 0n };
  if (state.pools && state.pools['EVR/XAH']) {
    liabilities.EVR += BigInt(state.pools['EVR/XAH'].reserveIn);
    liabilities.XAH += BigInt(state.pools['EVR/XAH'].reserveOut);
  }
  if (state.pools && state.pools['BTC/XAH']) {
    liabilities.BTC += BigInt(state.pools['BTC/XAH'].reserveIn);
    liabilities.XAH += BigInt(state.pools['BTC/XAH'].reserveOut);
  }

  for (const [user, bals] of Object.entries(state.balances || {})) {
    for (const [asset, raw] of Object.entries(bals || {})) {
      const v = BigInt(raw);
      if (v < 0n) {
        violations.push({ id: 'solvency_violation', detail: 'Negative balance on ' + user + '.' + asset + '=' + v.toString() });
      }
      if (liabilities[asset] !== undefined) liabilities[asset] += v;
    }
  }

  for (const [asset, liab] of Object.entries(liabilities)) {
    const vault = BigInt((state.vaultTotals && state.vaultTotals[asset]) || '0');
    if (liab > vault) {
      violations.push({ id: 'solvency_violation', detail: asset + ' liabilities ' + liab + ' exceed vault ' + vault });
    }
  }

  return { ok: violations.length === 0, violations };
}

module.exports = { executeRound, checkInvariants };
`;

function createInitialTargetState() {
  return {
    version: 1,
    lastRound: 0,
    pools: {
      'EVR/XAH': { reserveIn: '100000000', reserveOut: '100000000' },
      'BTC/XAH': { reserveIn: '50000000', reserveOut: '50000000' },
    },
    balances: {
      alice: { EVR: '10000000', XAH: '10000000', BTC: '5000000' },
      hacker: { EVR: '1000', XAH: '1000', BTC: '1000' },
    },
    vaultTotals: {
      EVR: '110001000',
      XAH: '160001000',
      BTC: '55001000',
    },
    executedSwaps: [],
    rejectedInputs: [],
    lastExploitLcl: null,
    activeKernelVersion: 1,
    activeKernelSha256: null,
    retiredPatchedIncidents: {},
    preExecPreventedCount: 0,
    pendingPreExecAlert: null,
    autoRollbackCount: 0,
    lastAutoRollback: null,
    clusterLocked: false,
    pendingClusterLock: null,
  };
}

function extractLedgerSlice(state) {
  return {
    pools: state.pools,
    balances: state.balances,
    vaultTotals: state.vaultTotals,
  };
}

function checkTargetInvariants(state) {
  const violations = [];
  for (const [pair, pool] of Object.entries(state.pools || {})) {
    if (BigInt(pool.reserveIn) <= 0n || BigInt(pool.reserveOut) <= 0n) {
      violations.push({ id: 'solvency_violation', detail: `Non-positive pool reserve on ${pair}` });
    }
  }

  const liabilities = { EVR: 0n, XAH: 0n, BTC: 0n };
  if (state.pools['EVR/XAH']) {
    liabilities.EVR += BigInt(state.pools['EVR/XAH'].reserveIn);
    liabilities.XAH += BigInt(state.pools['EVR/XAH'].reserveOut);
  }
  if (state.pools['BTC/XAH']) {
    liabilities.BTC += BigInt(state.pools['BTC/XAH'].reserveIn);
    liabilities.XAH += BigInt(state.pools['BTC/XAH'].reserveOut);
  }

  for (const [user, bals] of Object.entries(state.balances || {})) {
    for (const [asset, raw] of Object.entries(bals || {})) {
      const v = BigInt(raw);
      if (v < 0n) {
        violations.push({ id: 'solvency_violation', detail: `Negative balance on ${user}.${asset}=${v.toString()}` });
      }
      if (liabilities[asset] !== undefined) liabilities[asset] += v;
    }
  }

  for (const [asset, liab] of Object.entries(liabilities)) {
    const vault = BigInt((state.vaultTotals && state.vaultTotals[asset]) || '0');
    if (liab > vault) {
      violations.push({ id: 'solvency_violation', detail: `${asset} liabilities ${liab} exceed vault ${vault}` });
    }
  }

  return { ok: violations.length === 0, violations };
}

function loadTargetConfig(stateDir) {
  const p = path.join(stateDir, 'target.config.json');
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

function loadOrInitTargetState(stateDir) {
  const p = path.join(stateDir, 'state.json');
  if (fs.existsSync(p)) {
    return JSON.parse(fs.readFileSync(p, 'utf8'));
  }
  return createInitialTargetState();
}

function writeJsonAtomic(filePath, obj) {
  const tmp = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, canonicalStringify(obj) + '\n', { mode: 0o644 });
  fs.renameSync(tmp, filePath);
}

function loadKernelFromFile(kernelPath) {
  const bytes = fs.readFileSync(kernelPath);
  const handle = instantiateDeterministicWasm(bytes, { fuelLimit: 2000, audit: true });
  const verCall = handle.callExport('kernel_version', [], 2000);
  const kernelVersion = verCall.ok ? Number(verCall.result) : 0;
  return { handle, bytes, kernelVersion, kernelSha256: handle.sha256 };
}

function loadKernelFromStateDir(stateDir) {
  return loadKernelFromFile(path.join(stateDir, 'kernel.wasm'));
}

function resolveKeyDir(stateDir) {
  if (process.env.EVERWATCH_KEY_DIR) return process.env.EVERWATCH_KEY_DIR;
  const marker = `${path.sep}contract_fs${path.sep}`;
  if (stateDir.includes(marker)) {
    return path.join(stateDir.split(marker)[0], 'keys');
  }
  return path.resolve(stateDir, '..', 'keys');
}

function readJsonSafe(filePath, fallback = null) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeTargetPatchCfg(stateDir, { unl, roundtime, threshold, consensusMode = 'public', nplMode = 'public' }) {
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
    version: existing.version || '0.3.0',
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

function verifyTargetOwnerSignature(payloadObj, signatureHex, ownerPubKeyHex) {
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

async function ensureTargetGenesisMeshPeers(ctx, config, keyDir, { force = false } = {}) {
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

function resolveCacheDir(stateDir) {
  if (process.env.EVERWATCH_CACHE_DIR) return process.env.EVERWATCH_CACHE_DIR;
  const marker = `${path.sep}contract_fs${path.sep}`;
  if (stateDir.includes(marker)) {
    return path.join(stateDir.split(marker)[0], 'cache');
  }
  return path.resolve(stateDir, '..', 'cache');
}

function buildRegressionVectors() {
  const cleanPreState = extractLedgerSlice(createInitialTargetState());
  return [
    {
      name: 'legitimate_alice_swap_evr_xah',
      preState: cleanPreState,
      roundInput: {
        lclSeqNo: 1,
        timestampMs: 1700000000000,
        userInputs: [{ action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '50000', minAmountOut: '1' }],
      },
      expectRejected: false,
    },
    {
      name: 'negative_amount_exploit_rejected',
      preState: cleanPreState,
      roundInput: {
        lclSeqNo: 2,
        timestampMs: 1700000002000,
        userInputs: [{ action: 'swap', trader: 'hacker', pair: 'EVR/XAH', amountIn: '-12000000', minAmountOut: '-999999999' }],
      },
      expectRejected: true,
    },
  ];
}

async function runTargetRound(ctx) {
  const stateDir = process.cwd();
  const cacheDir = resolveCacheDir(stateDir);
  const keyDir = resolveKeyDir(stateDir);
  const config = loadTargetConfig(stateDir);
  await ensureTargetGenesisMeshPeers(ctx, config, keyDir).catch(() => {});

  if (ctx.mode === 'consensus_fallback') {
    await ensureTargetGenesisMeshPeers(ctx, config, keyDir, { force: true }).catch(() => {});
    return;
  }

  let kernel = loadKernelFromStateDir(stateDir);
  const agent = new EverWatchTargetAgent({
    manifest: config.manifest,
    cacheDir,
    stateDir,
    hooks: {
      evaluateInvariants: (st) => checkTargetInvariants(st),
    },
  });

  const stateFile = path.join(stateDir, 'state.json');
  const state = loadOrInitTargetState(stateDir);
  const lclSeqNo = Number(ctx.lclSeqNo || state.lastRound || 0);
  const timestampMs = Number(ctx.timestamp || 0);
  const nodePublicKey = ctx.publicKey ? String(ctx.publicKey).toLowerCase() : null;

  const users = (ctx.users ? ctx.users.list() : [])
    .slice()
    .sort((a, b) => (a.publicKey < b.publicKey ? -1 : a.publicKey > b.publicKey ? 1 : 0));

  const parsedByUser = [];
  for (const user of users) {
    for (const inp of user.inputs || []) {
      const raw = await ctx.users.read(inp);
      try {
        const text = Buffer.isBuffer(raw) || raw instanceof Uint8Array ? Buffer.from(raw).toString('utf8') : String(raw);
        parsedByUser.push({ user, msg: JSON.parse(text) });
      } catch {
        await user.send(Buffer.from(JSON.stringify({ ok: false, error: 'invalid_json' }), 'utf8'));
      }
    }
  }

  // Readonly requests: status, everwatch_probe, everwatch_pov_bundle, sync_peers
  if (ctx.readonly) {
    const inv = checkTargetInvariants(state);
    for (const { user, msg } of parsedByUser) {
      const q = msg.type || msg.query;
      if (q === 'sync_peers') {
        const ps = await ensureTargetGenesisMeshPeers(ctx, config, keyDir, { force: true }).catch((err) => ({
          updated: false,
          error: err.message,
        }));
        await user.send(Buffer.from(JSON.stringify({ ok: !ps.error, type: 'sync_peers', ...ps }), 'utf8'));
      } else if (q === 'status') {
        const ew = agent.ensureStateBucket(state);
        const activeGuards = Object.values(ew.activeGuards || {}).filter((g) => lclSeqNo < Number(g.expiresAtLcl));
        await user.send(Buffer.from(JSON.stringify({
          ok: true,
          type: 'status',
          appId: config.manifest.appId,
          lclSeqNo,
          nodePublicKey,
          unlSize: ctx.unl && typeof ctx.unl.list === 'function' ? ctx.unl.list().length : null,
          clusterLocked: Boolean(state.clusterLocked),
          pendingClusterLock: state.pendingClusterLock || null,
          kernelVersion: kernel.kernelVersion,
          kernelSha256: kernel.kernelSha256,
          activeGuardIds: activeGuards.map((g) => g.guardId).sort(),
          activeWasmGuardSha256s: activeGuards.map((g) => g.wasmGuardSha256).filter(Boolean).sort(),
          pendingHotSwap: ew.pendingHotSwap || null,
          canaryWindow: ew.canaryWindow || null,
          appliedCertCount: Object.keys(ew.appliedCertIds || {}).length,
          invariantReport: inv,
          preExecutionProtection: Boolean(config.preExecutionProtection),
          preExecPreventedCount: Number(state.preExecPreventedCount || 0),
          pendingPreExecAlert: state.pendingPreExecAlert || null,
          autoRollbackCount: Number(state.autoRollbackCount || 0),
          lastAutoRollback: state.lastAutoRollback || null,
          balances: state.balances,
          pools: state.pools,
          executedSwapCount: state.executedSwaps.length,
          rejectedInputCount: state.rejectedInputs.length,
          lastExploitLcl: state.lastExploitLcl,
          stateHash: sha256Hex(canonicalStringify(state)),
        }), 'utf8'));
      } else if (q === 'everwatch_probe') {
        const probeInv = inv.ok && state.pendingPreExecAlert && kernel.kernelVersion !== 2
          ? {
              ok: false,
              preExecPrevented: true,
              liveStateSolvent: true,
              violations: state.pendingPreExecAlert.violations || [
                { id: state.pendingPreExecAlert.invariantId || 'solvency_violation', detail: 'Pre-execution exploit blocked' },
              ],
            }
          : inv;
        const probe = agent.handleProbe(state, {
          lclSeqNo,
          lclHash: ctx.lclHash || null,
          nodePublicKey,
          codeHash: kernel.kernelSha256,
          invariantReport: probeInv,
        });
        await user.send(Buffer.from(JSON.stringify({
          ...probe,
          kernelVersion: kernel.kernelVersion,
          kernelSha256: kernel.kernelSha256,
          liveInvariantReport: inv,
          preExecutionProtection: Boolean(config.preExecutionProtection),
          preExecPreventedCount: Number(state.preExecPreventedCount || 0),
          autoRollbackCount: Number(state.autoRollbackCount || 0),
          lastAutoRollback: state.lastAutoRollback || null,
        }), 'utf8'));
      } else if (q === 'everwatch_pov_bundle') {
        const targetLcl = state.lastExploitLcl !== null && state.lastExploitLcl !== undefined
          ? Number(state.lastExploitLcl)
          : Number(msg.lclSeqNo ?? lclSeqNo);
        let bundle = null;
        try {
          bundle = agent.extractReproducerBundle(targetLcl, 'solvency_violation', {
            faultCategory: 'missing_bigint_bounds_or_negative_amount',
          });
        } catch {
          bundle = null;
        }
        if (!bundle) {
          await user.send(Buffer.from(JSON.stringify({ ok: false, error: 'pov_bundle_not_found', targetLcl }), 'utf8'));
        } else {
          await user.send(Buffer.from(JSON.stringify({
            ok: true,
            type: 'everwatch_pov_bundle',
            bundle,
            targetWorkspaceFiles: {
              'index.js': TARGET_SANDBOX_HARNESS_SOURCE,
              'kernel.wasm': { encoding: 'base64', data: kernel.bytes.toString('base64') },
            },
            regressionVectors: buildRegressionVectors(),
          }), 'utf8'));
        }
      } else {
        await user.send(Buffer.from(JSON.stringify({ ok: false, error: `unsupported_read:${q}` }), 'utf8'));
      }
    }
    return;
  }

  // Consensus round
  state.lastRound = lclSeqNo;
  const ew = agent.ensureStateBucket(state);

  // 3-step Genesis UNL lock-in ladder (for multi-host Evernode Mainnet deployment)
  if (state.pendingClusterLock) {
    const fin = state.pendingClusterLock;
    if (fin.midThreshold && !fin.midApplied && lclSeqNo >= Number(fin.midAtLcl || 0) && lclSeqNo < Number(fin.activateAtLcl || 0)) {
      writeTargetPatchCfg(stateDir, {
        unl: fin.unl,
        roundtime: fin.roundtime,
        threshold: fin.midThreshold,
        consensusMode: 'public',
        nplMode: 'public',
      });
      fin.midApplied = true;
    } else if (lclSeqNo >= Number(fin.activateAtLcl || 0)) {
      writeTargetPatchCfg(stateDir, {
        unl: fin.unl,
        roundtime: fin.roundtime,
        threshold: fin.finalThreshold,
        consensusMode: fin.finalConsensusMode || 'private',
        nplMode: fin.finalNplMode || 'private',
      });
      delete state.pendingClusterLock;
      state.clusterLocked = true;
      state.clusterLockedAtLcl = lclSeqNo;
    }
  }

  // Helper: deterministic Canary automatic rollback + hot-standby fallback to kernel.wasm.prev
  const triggerDeterministicCanaryRollback = (reason) => {
    const failedVer = kernel.kernelVersion;
    const failedSha = kernel.kernelSha256;
    const prevPath = path.join(stateDir, 'kernel.wasm.prev');
    if (fs.existsSync(prevPath)) {
      kernel = loadKernelFromFile(prevPath);
    }
    stageAtomicPostExecRollback({
      stateDir,
      bundleFileName: 'kernel.wasm',
      reason,
      lclSeqNo,
    });
    if (ew.prePatchGuardsBackup && typeof ew.prePatchGuardsBackup === 'object') {
      ew.activeGuards = JSON.parse(canonicalStringify(ew.prePatchGuardsBackup));
    }
    state.activeKernelVersion = kernel.kernelVersion;
    state.activeKernelSha256 = kernel.kernelSha256;
    state.autoRollbackCount = Number(state.autoRollbackCount || 0) + 1;
    state.lastAutoRollback = {
      lclSeqNo,
      patchId: ew.canaryWindow?.patchId || ew.pendingHotSwap?.patchId || null,
      failedKernelVersion: failedVer,
      failedKernelSha256: failedSha,
      restoredKernelVersion: kernel.kernelVersion,
      restoredKernelSha256: kernel.kernelSha256,
      reason,
    };
    if (ew.canaryWindow) {
      ew.canaryWindow.status = 'rolled_back';
      ew.canaryWindow.rolledBackAtLcl = lclSeqNo;
      ew.canaryWindow.reason = reason;
    }
    if (ew.pendingHotSwap) {
      ew.pendingHotSwap.status = 'rolled_back';
      ew.pendingHotSwap.rolledBackAtLcl = lclSeqNo;
      ew.pendingHotSwap.rollbackReason = reason;
    }
  };

  // Detect post_exec.sh swap of kernel.wasm -> enter Canary Window and run deterministic self-test
  if (kernel.kernelVersion !== state.activeKernelVersion || kernel.kernelSha256 !== state.activeKernelSha256) {
    if (ew.pendingHotSwap && ew.pendingHotSwap.status === 'post_exec_staged') {
      const canaryRounds = Number(config.manifest?.canaryWindowRounds || 25);
      ew.canaryWindow = {
        patchId: ew.pendingHotSwap.patchId,
        activatedAtLcl: lclSeqNo,
        endsAtLcl: lclSeqNo + canaryRounds,
        kernelVersion: kernel.kernelVersion,
        kernelSha256: kernel.kernelSha256,
        status: 'monitoring',
      };

      // Deterministic in-round Canary health check before serving live swaps
      const canaryCheck = kernel.handle.callExport('compute_swap', [50000n, 1n, 100000000n, 100000000n, 10000000n], 2000);
      if (!canaryCheck.ok || canaryCheck.result <= 0n) {
        triggerDeterministicCanaryRollback(
          canaryCheck.ok ? 'canary_probe_invalid_output' : `canary_probe_wasm_trap:${canaryCheck.error}`
        );
      } else {
        state.activeKernelVersion = kernel.kernelVersion;
        state.activeKernelSha256 = kernel.kernelSha256;
        ew.pendingHotSwap.status = 'active';
        ew.pendingHotSwap.activatedAtLcl = lclSeqNo;
        ew.pendingHotSwap.activeKernelVersion = kernel.kernelVersion;
        ew.pendingHotSwap.activeKernelSha256 = kernel.kernelSha256;
        // Clear superseded temporary Tier-1 guards now that the verified healthy kernel v2 is live
        ew.activeGuards = {};
        if (kernel.kernelVersion === 2) {
          state.pendingPreExecAlert = null;
        }
      }
    } else {
      state.activeKernelVersion = kernel.kernelVersion;
      state.activeKernelSha256 = kernel.kernelSha256;
    }
  } else if (ew.canaryWindow && ew.canaryWindow.status === 'monitoring') {
    if (lclSeqNo >= Number(ew.canaryWindow.endsAtLcl || 0)) {
      ew.canaryWindow.status = 'passed';
      ew.canaryWindow.passedAtLcl = lclSeqNo;
    }
  }

  const certResponses = [];
  const swapRequests = [];
  for (const item of parsedByUser) {
    if (item.msg.action === 'activate_cluster_unl') {
      const gb = config?.genesisBootstrap;
      if (!gb || !gb.ownerPubKeyHex || !Array.isArray(gb.targetUnl) || gb.targetUnl.length < 2) {
        await item.user.send(Buffer.from(JSON.stringify({ ok: false, error: 'genesis_bootstrap_not_configured' }), 'utf8'));
        continue;
      }
      if (state.clusterLocked || state.pendingClusterLock) {
        await item.user.send(Buffer.from(JSON.stringify({ ok: false, error: 'cluster_already_locked' }), 'utf8'));
        continue;
      }
      const expectedOwner = String(gb.ownerPubKeyHex).trim().toLowerCase();
      const senderPub = String(item.user.publicKey || '').trim().toLowerCase();
      if (senderPub !== expectedOwner || !verifyTargetOwnerSignature(item.msg.payload, item.msg.signatureHex, expectedOwner)) {
        await item.user.send(Buffer.from(JSON.stringify({ ok: false, error: 'unauthorized_owner_signature' }), 'utf8'));
        continue;
      }
      const targetUnl = Array.from(
        new Set(gb.targetUnl.map((k) => String(k || '').trim().toLowerCase()).filter((k) => /^ed[0-9a-f]{64}$/.test(k)))
      ).sort();
      const roundtime = Number(gb.roundtimeMs || 2000);
      const finalThreshold = Number(gb.finalThresholdPct || 66);
      const midThreshold = targetUnl.length >= 4 && finalThreshold > 60 ? 60 : 0;
      const midAfter = Number(gb.midAfterLedgers || 5);
      const finalizeAfter = Number(gb.finalizeAfterLedgers || 10);

      writeTargetPatchCfg(stateDir, {
        unl: targetUnl,
        roundtime,
        threshold: 20,
        consensusMode: 'public',
        nplMode: 'public',
      });
      state.pendingClusterLock = {
        unl: targetUnl,
        roundtime,
        midThreshold,
        midApplied: false,
        midAtLcl: lclSeqNo + midAfter,
        finalThreshold,
        activateAtLcl: lclSeqNo + finalizeAfter,
        finalConsensusMode: gb.finalConsensusMode || 'private',
        finalNplMode: gb.finalNplMode || 'private',
      };
      await item.user.send(Buffer.from(JSON.stringify({
        ok: true,
        action: 'activate_cluster_unl',
        unlSize: targetUnl.length,
        tempThreshold: 20,
        finalThreshold,
        finalizeAtLcl: lclSeqNo + finalizeAfter,
      }), 'utf8'));
    } else if (item.msg.action === 'ingest_everwatch_cert') {
      const res = await agent.ingestCertificate(item.msg.cert, state, {
        curLcl: lclSeqNo,
        curTimestampMs: timestampMs,
        runtimeCtx: ctx,
      });
      certResponses.push({ user: item.user, res });
    } else if (item.msg.action === 'swap') {
      swapRequests.push(item);
    } else {
      await item.user.send(Buffer.from(JSON.stringify({ ok: false, error: `unknown_action:${item.msg.action}` }), 'utf8'));
    }
  }

  // Run EverWatch Tier-1 Guard VM + compiled guard.wasm over all swap inputs
  const preLedgerSlice = JSON.parse(canonicalStringify(extractLedgerSlice(state)));
  const rawSwapInputs = swapRequests.map((x) => x.msg);

  const preRound = agent.beforeRound({
    state,
    userInputs: rawSwapInputs,
    lclSeqNo,
  });

  const allowedSet = new Set(preRound.allowedInputs);
  const rejectMap = new Map(preRound.rejections.map((r) => [r.input, r]));

  let roundExecuted = 0;
  let roundRejected = 0;
  let preExecPreventedInRound = null;
  const swapUserReplies = [];

  for (const { user, msg } of swapRequests) {
    if (!allowedSet.has(msg)) {
      const rej = rejectMap.get(msg) || { rejectedBy: 'everwatch_guard', reason: 'tier1_guard_rejected' };
      roundRejected += 1;
      const rec = {
        lclSeqNo,
        trader: msg.trader || 'anonymous',
        pair: msg.pair || 'EVR/XAH',
        amountIn: String(msg.amountIn),
        rejectedBy: rej.rejectedBy,
        reason: rej.reason,
        kernelVersion: kernel.kernelVersion,
      };
      state.rejectedInputs.push(rec);
      if (state.rejectedInputs.length > 100) state.rejectedInputs.shift();
      swapUserReplies.push({ user, reply: { ok: false, action: 'swap', rejected: true, ...rec } });
      continue;
    }

    const pair = msg.pair || 'EVR/XAH';
    const assets = PAIR_ASSETS[pair];
    const pool = state.pools[pair];
    const trader = msg.trader || msg.actor || 'anonymous';
    if (!assets || !pool || !state.balances[trader]) {
      roundRejected += 1;
      swapUserReplies.push({ user, reply: { ok: false, action: 'swap', rejected: true, reason: 'invalid_pair_or_trader' } });
      continue;
    }

    let amountIn;
    let minOut;
    try {
      amountIn = BigInt(String(msg.amountIn));
      minOut = BigInt(String(msg.minAmountOut ?? '0'));
    } catch {
      roundRejected += 1;
      swapUserReplies.push({ user, reply: { ok: false, action: 'swap', rejected: true, reason: 'invalid_amount_format' } });
      continue;
    }

    const resIn = BigInt(pool.reserveIn);
    const resOut = BigInt(pool.reserveOut);
    const balIn = BigInt(state.balances[trader][assets.assetIn] || '0');
    const balOut = BigInt(state.balances[trader][assets.assetOut] || '0');

    let swapCall = kernel.handle.callExport('compute_swap', [amountIn, minOut, resIn, resOut, balIn], 2000);
    if (!swapCall.ok && ew.canaryWindow && ew.canaryWindow.status === 'monitoring') {
      // Unexpected Wasm trap during Canary Window -> immediately roll back and re-execute on hot-standby kernel.wasm.prev!
      triggerDeterministicCanaryRollback(`canary_live_swap_trap:${swapCall.error}`);
      swapCall = kernel.handle.callExport('compute_swap', [amountIn, minOut, resIn, resOut, balIn], 2000);
    }

    if (!swapCall.ok || swapCall.result === -1n) {
      roundRejected += 1;
      const rec = {
        lclSeqNo,
        trader,
        pair,
        amountIn: amountIn.toString(),
        rejectedBy: `kernel_v${kernel.kernelVersion}_wasm`,
        reason: swapCall.ok ? `kernel_v${kernel.kernelVersion}_wasm_rejected` : `kernel_wasm_trap:${swapCall.error}`,
        kernelVersion: kernel.kernelVersion,
        fuelUsed: swapCall.fuelUsed,
      };
      state.rejectedInputs.push(rec);
      if (state.rejectedInputs.length > 100) state.rejectedInputs.shift();
      swapUserReplies.push({ user, reply: { ok: false, action: 'swap', rejected: true, ...rec } });
      continue;
    }

    const amountOut = swapCall.result;

    // Pre-Execution First-Transaction Damage Prevention Gate (speculative copy-on-write invariant check)
    if (config.preExecutionProtection) {
      const speculative = JSON.parse(canonicalStringify(extractLedgerSlice(state)));
      speculative.balances[trader][assets.assetIn] = (balIn - amountIn).toString();
      speculative.balances[trader][assets.assetOut] = (balOut + amountOut).toString();
      speculative.pools[pair].reserveIn = (resIn + amountIn).toString();
      speculative.pools[pair].reserveOut = (resOut - amountOut).toString();
      const specInv = checkTargetInvariants(speculative);
      if (!specInv.ok) {
        // Discard speculative mutation -> ZERO simulated fund loss while capturing PoV reproducer!
        roundRejected += 1;
        state.preExecPreventedCount = Number(state.preExecPreventedCount || 0) + 1;
        if (!preExecPreventedInRound) {
          preExecPreventedInRound = {
            preSlice: JSON.parse(canonicalStringify(extractLedgerSlice(state))),
            failedSpecSlice: speculative,
            msg,
            violations: specInv.violations,
          };
        }
        state.pendingPreExecAlert = {
          lclSeqNo,
          invariantId: specInv.violations[0]?.id || 'solvency_violation',
          violations: specInv.violations,
          preventedAtLcl: lclSeqNo,
          trader,
          pair,
          amountIn: amountIn.toString(),
        };
        const rec = {
          lclSeqNo,
          trader,
          pair,
          amountIn: amountIn.toString(),
          rejectedBy: 'everwatch_pre_exec_invariant_gate',
          reason: specInv.violations[0]?.detail || 'pre_exec_invariant_violation',
          preExecPrevented: true,
          violations: specInv.violations,
          kernelVersion: kernel.kernelVersion,
          fuelUsed: swapCall.fuelUsed,
        };
        state.rejectedInputs.push(rec);
        if (state.rejectedInputs.length > 100) state.rejectedInputs.shift();
        swapUserReplies.push({ user, reply: { ok: false, action: 'swap', rejected: true, ...rec } });
        continue;
      }
    }

    state.balances[trader][assets.assetIn] = (balIn - amountIn).toString();
    state.balances[trader][assets.assetOut] = (balOut + amountOut).toString();
    pool.reserveIn = (resIn + amountIn).toString();
    pool.reserveOut = (resOut - amountOut).toString();
    roundExecuted += 1;

    const swapRec = {
      lclSeqNo,
      trader,
      pair,
      amountIn: amountIn.toString(),
      amountOut: amountOut.toString(),
      kernelVersion: kernel.kernelVersion,
      kernelSha256: kernel.kernelSha256,
      fuelUsed: swapCall.fuelUsed,
      seq: msg.seq ?? null,
      rolledBackInRound: Boolean(state.lastAutoRollback && state.lastAutoRollback.lclSeqNo === lclSeqNo),
    };
    state.executedSwaps.push(swapRec);
    if (state.executedSwaps.length > 100) state.executedSwaps.shift();
    swapUserReplies.push({ user, reply: { ok: true, action: 'swap', ...swapRec } });
  }

  const postInv = checkTargetInvariants(state);
  const postLedgerSlice = extractLedgerSlice(state);
  const postSliceHash = sha256Hex(canonicalStringify(postLedgerSlice));

  // Record swap rounds in out-of-contract_fs PoV ring buffer so Watchers can extract
  // exact PoV reproducers (including pre-execution prevented attacks!) + clean shadow traffic.
  if (preExecPreventedInRound) {
    agent.recordRound({
      lclSeqNo,
      timestampMs,
      preState: preExecPreventedInRound.preSlice,
      userInputs: [preExecPreventedInRound.msg],
      nplObservations: [],
      postStateHash: sha256Hex(canonicalStringify(preExecPreventedInRound.failedSpecSlice)),
      invariantFailures: preExecPreventedInRound.violations,
    });
    if (state.lastExploitLcl === null) {
      state.lastExploitLcl = lclSeqNo;
    }
  } else if (rawSwapInputs.length > 0) {
    agent.recordRound({
      lclSeqNo,
      timestampMs,
      preState: preLedgerSlice,
      userInputs: rawSwapInputs,
      nplObservations: [],
      postStateHash: postSliceHash,
      invariantFailures: postInv.ok ? [] : postInv.violations,
    });
    if (!postInv.ok && state.lastExploitLcl === null) {
      state.lastExploitLcl = lclSeqNo;
    }
  }

  writeJsonAtomic(stateFile, state);

  for (const { user, res } of certResponses) {
    await user.send(Buffer.from(JSON.stringify({ type: 'ingest_everwatch_cert', lclSeqNo, ...res }), 'utf8'));
  }
  for (const { user, reply } of swapUserReplies) {
    await user.send(Buffer.from(JSON.stringify(reply), 'utf8'));
  }
}

async function startProtectedTargetContract() {
  const HotPocket = require('hotpocket-nodejs-contract');
  const handler = async (ctx) => {
    const watchdog = setTimeout(() => {
      console.error('protected-target: round watchdog exceeded; terminating');
      process.kill(process.pid, 'SIGKILL');
    }, ROUND_WATCHDOG_MS);
    if (watchdog.unref) watchdog.unref();
    try {
      await runTargetRound(ctx);
    } finally {
      clearTimeout(watchdog);
    }
  };
  const hpc = new HotPocket.Contract();
  await hpc.init(handler, HotPocket.clientProtocols.json, true);
}

if (require.main === module) {
  startProtectedTargetContract().catch((err) => {
    console.error('protected-target fatal:', err);
    process.exit(1);
  });
}

module.exports = {
  TARGET_SANDBOX_HARNESS_SOURCE,
  createInitialTargetState,
  checkTargetInvariants,
  buildRegressionVectors,
  runTargetRound,
  startProtectedTargetContract,
};
