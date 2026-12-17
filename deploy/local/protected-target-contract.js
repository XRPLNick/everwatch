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
const { canonicalStringify, sha256Hex } = require('../../src/core/canonical');
const { EverWatchTargetAgent } = require('../../sdk/agent');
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

function loadKernelFromStateDir(stateDir) {
  const kernelPath = path.join(stateDir, 'kernel.wasm');
  const bytes = fs.readFileSync(kernelPath);
  const handle = instantiateDeterministicWasm(bytes, { fuelLimit: 2000, audit: true });
  const verCall = handle.callExport('kernel_version', [], 2000);
  const kernelVersion = verCall.ok ? Number(verCall.result) : 0;
  return { handle, bytes, kernelVersion, kernelSha256: handle.sha256 };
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
  const config = loadTargetConfig(stateDir);
  const kernel = loadKernelFromStateDir(stateDir);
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

  // Readonly requests: status, everwatch_probe, everwatch_pov_bundle
  if (ctx.readonly) {
    const inv = checkTargetInvariants(state);
    for (const { user, msg } of parsedByUser) {
      const q = msg.type || msg.query;
      if (q === 'status') {
        const ew = agent.ensureStateBucket(state);
        const activeGuards = Object.values(ew.activeGuards || {}).filter((g) => lclSeqNo < Number(g.expiresAtLcl));
        await user.send(Buffer.from(JSON.stringify({
          ok: true,
          type: 'status',
          appId: config.manifest.appId,
          lclSeqNo,
          nodePublicKey,
          kernelVersion: kernel.kernelVersion,
          kernelSha256: kernel.kernelSha256,
          activeGuardIds: activeGuards.map((g) => g.guardId).sort(),
          activeWasmGuardSha256s: activeGuards.map((g) => g.wasmGuardSha256).filter(Boolean).sort(),
          pendingHotSwap: ew.pendingHotSwap || null,
          appliedCertCount: Object.keys(ew.appliedCertIds || {}).length,
          invariantReport: inv,
          balances: state.balances,
          pools: state.pools,
          executedSwapCount: state.executedSwaps.length,
          rejectedInputCount: state.rejectedInputs.length,
          lastExploitLcl: state.lastExploitLcl,
          stateHash: sha256Hex(canonicalStringify(state)),
        }), 'utf8'));
      } else if (q === 'everwatch_probe') {
        const probe = agent.handleProbe(state, {
          lclSeqNo,
          lclHash: ctx.lclHash || null,
          nodePublicKey,
          codeHash: kernel.kernelSha256,
          invariantReport: inv,
        });
        await user.send(Buffer.from(JSON.stringify({
          ...probe,
          kernelVersion: kernel.kernelVersion,
          kernelSha256: kernel.kernelSha256,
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

  // If post_exec.sh swapped kernel.wasm to v2, mark hot-swap active and retire temporary Tier-1
  // guards tied to the patched incident so the permanently healed route resumes automatically!
  if (kernel.kernelVersion !== state.activeKernelVersion || kernel.kernelSha256 !== state.activeKernelSha256) {
    state.activeKernelVersion = kernel.kernelVersion;
    state.activeKernelSha256 = kernel.kernelSha256;
    if (ew.pendingHotSwap && ew.pendingHotSwap.status === 'post_exec_staged') {
      ew.pendingHotSwap.status = 'active';
      ew.pendingHotSwap.activatedAtLcl = lclSeqNo;
      ew.pendingHotSwap.activeKernelVersion = kernel.kernelVersion;
      ew.pendingHotSwap.activeKernelSha256 = kernel.kernelSha256;
      // Clear superseded temporary Tier-1 guards now that the permanent Wasm kernel v2 is live
      ew.activeGuards = {};
    }
  }

  const certResponses = [];
  const swapRequests = [];
  for (const item of parsedByUser) {
    if (item.msg.action === 'ingest_everwatch_cert') {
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

    const swapCall = kernel.handle.callExport('compute_swap', [amountIn, minOut, resIn, resOut, balIn], 2000);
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
    };
    state.executedSwaps.push(swapRec);
    if (state.executedSwaps.length > 100) state.executedSwaps.shift();
    swapUserReplies.push({ user, reply: { ok: true, action: 'swap', ...swapRec } });
  }

  const postInv = checkTargetInvariants(state);
  const postLedgerSlice = extractLedgerSlice(state);
  const postSliceHash = sha256Hex(canonicalStringify(postLedgerSlice));

  // Record swap rounds in out-of-contract_fs PoV ring buffer so Watchers can extract
  // exact PoV reproducers + clean historical shadow traffic!
  if (rawSwapInputs.length > 0) {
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
