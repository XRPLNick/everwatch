'use strict';

const crypto = require('crypto');
const { validateGuardSpec } = require('../../sdk/guard-vm');

/**
 * Zero-dependency W3C WebAssembly 1.0 MVP binary encoder and deterministic
 * compiler for EverWatch Tier-1 Guard binaries (`guard.wasm`) and Tier-3
 * hot-swappable execution kernels (`kernel.wasm`).
 *
 * All emitted binaries strictly satisfy:
 *   - Pure deterministic integer Wasm MVP (ZERO floats, ZERO SIMD, ZERO threads)
 *   - ZERO host imports (empty Import section; cannot access host I/O or clocks)
 *   - ZERO Start section (no implicit code execution at instantiation time)
 *   - Inline deterministic instruction-fuel global (`fuel_remaining`) with
 *     `unreachable` trap on exhaustion.
 */

const WASM_MAGIC_AND_VERSION = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

const SECTION_ID = Object.freeze({
  TYPE: 1,
  IMPORT: 2,
  FUNCTION: 3,
  TABLE: 4,
  MEMORY: 5,
  GLOBAL: 6,
  EXPORT: 7,
  START: 8,
  ELEMENT: 9,
  CODE: 10,
  DATA: 11,
});

const VALTYPE = Object.freeze({
  i32: 0x7f,
  i64: 0x7e,
  f32: 0x7d,
  f64: 0x7c,
});

const OP = Object.freeze({
  UNREACHABLE: 0x00,
  NOP: 0x01,
  BLOCK: 0x02,
  LOOP: 0x03,
  IF: 0x04,
  ELSE: 0x05,
  END: 0x0b,
  BR: 0x0c,
  BR_IF: 0x0d,
  RETURN: 0x0f,
  CALL: 0x10,
  DROP: 0x1a,
  LOCAL_GET: 0x20,
  LOCAL_SET: 0x21,
  LOCAL_TEE: 0x22,
  GLOBAL_GET: 0x23,
  GLOBAL_SET: 0x24,
  MEMORY_GROW: 0x40,
  I32_CONST: 0x41,
  I64_CONST: 0x42,
  F32_CONST: 0x43,
  F64_CONST: 0x44,
  I32_EQZ: 0x45,
  I32_EQ: 0x46,
  I32_NE: 0x47,
  I32_LT_S: 0x48,
  I32_GT_S: 0x4a,
  I32_LE_S: 0x4c,
  I32_GE_S: 0x4e,
  I64_EQZ: 0x50,
  I64_EQ: 0x51,
  I64_NE: 0x52,
  I64_LT_S: 0x53,
  I64_GT_S: 0x55,
  I64_LE_S: 0x57,
  I64_GE_S: 0x59,
  I32_ADD: 0x6a,
  I32_SUB: 0x6b,
  I32_AND: 0x71,
  I32_OR: 0x72,
  I64_ADD: 0x7c,
  I64_SUB: 0x7d,
  I64_MUL: 0x7e,
  I64_DIV_S: 0x7f,
  F64_ADD: 0xa0,
});

const BLOCKTYPE_VOID = 0x40;

function encodeU32Leb(val) {
  let v = Number(val) >>> 0;
  const out = [];
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    out.push(byte);
  } while (v !== 0);
  return out;
}

function encodeS32Leb(val) {
  let v = Number(val) | 0;
  const out = [];
  let more = true;
  while (more) {
    let byte = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (byte & 0x40) === 0) || (v === -1 && (byte & 0x40) !== 0)) {
      more = false;
    } else {
      byte |= 0x80;
    }
    out.push(byte);
  }
  return out;
}

function encodeS64Leb(val) {
  let v = typeof val === 'bigint' ? val : BigInt(val);
  const out = [];
  let more = true;
  while (more) {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if ((v === 0n && (byte & 0x40) === 0) || (v === -1n && (byte & 0x40) !== 0)) {
      more = false;
    } else {
      byte |= 0x80;
    }
    out.push(byte);
  }
  return out;
}

function encodeStr(str) {
  const buf = Buffer.from(String(str), 'utf8');
  return [...encodeU32Leb(buf.length), ...buf];
}

function encodeVec(items) {
  const out = [...encodeU32Leb(items.length)];
  for (const item of items) {
    for (let i = 0; i < item.length; i++) out.push(item[i]);
  }
  return out;
}

function encodeSection(sectionId, payload) {
  return [sectionId, ...encodeU32Leb(payload.length), ...payload];
}

function encodeFuncType(params, results) {
  return [0x60, ...encodeU32Leb(params.length), ...params, ...encodeU32Leb(results.length), ...results];
}

function encodeFuncBody(locals, bodyBytes) {
  const localGroups = locals.map(([count, type]) => [...encodeU32Leb(count), type]);
  const full = [...encodeVec(localGroups), ...bodyBytes, OP.END];
  return [...encodeU32Leb(full.length), ...full];
}

function emitFuelCharge(cost, fuelGlobalIdx = 0) {
  const c = Math.max(1, Number(cost) | 0);
  return [
    OP.GLOBAL_GET, ...encodeU32Leb(fuelGlobalIdx),
    OP.I32_CONST, ...encodeS32Leb(c),
    OP.I32_SUB,
    OP.GLOBAL_SET, ...encodeU32Leb(fuelGlobalIdx),
    OP.GLOBAL_GET, ...encodeU32Leb(fuelGlobalIdx),
    OP.I32_CONST, ...encodeS32Leb(0),
    OP.I32_LT_S,
    OP.IF, BLOCKTYPE_VOID,
    OP.UNREACHABLE,
    OP.END,
  ];
}

function buildModuleBytes({ types = [], imports = [], funcTypeIndices = [], memories = [], globals = [], exports = [], start = null, bodies = [] }) {
  const bytes = [...WASM_MAGIC_AND_VERSION];
  if (types.length > 0) {
    bytes.push(...encodeSection(SECTION_ID.TYPE, encodeVec(types)));
  }
  if (imports.length > 0) {
    bytes.push(...encodeSection(SECTION_ID.IMPORT, encodeVec(imports)));
  }
  if (funcTypeIndices.length > 0) {
    bytes.push(...encodeSection(SECTION_ID.FUNCTION, encodeVec(funcTypeIndices.map((idx) => encodeU32Leb(idx)))));
  }
  if (memories.length > 0) {
    bytes.push(...encodeSection(SECTION_ID.MEMORY, encodeVec(memories)));
  }
  if (globals.length > 0) {
    bytes.push(...encodeSection(SECTION_ID.GLOBAL, encodeVec(globals)));
  }
  if (exports.length > 0) {
    bytes.push(...encodeSection(SECTION_ID.EXPORT, encodeVec(exports)));
  }
  if (start !== null && start !== undefined) {
    bytes.push(...encodeSection(SECTION_ID.START, encodeU32Leb(start)));
  }
  if (bodies.length > 0) {
    bytes.push(...encodeSection(SECTION_ID.CODE, encodeVec(bodies)));
  }
  return Uint8Array.from(bytes);
}

function hashActorIdI32(actorId) {
  if (!actorId) return 0;
  const digest = crypto.createHash('sha256').update(`EVERWATCH_ACTOR:${String(actorId)}`, 'utf8').digest();
  // Non-zero signed 32-bit deterministic hash
  const v = digest.readInt32BE(0);
  return v === 0 ? 1 : v;
}

function buildRouteIndexMap(manifest) {
  const routes = Array.isArray(manifest?.routes) ? [...new Set(manifest.routes)].sort() : [];
  const map = {};
  for (let i = 0; i < routes.length && i < 31; i++) {
    map[routes[i]] = 1 << i;
  }
  return map;
}

function computeRouteBit(route, manifest) {
  if (!route) return 0;
  const map = buildRouteIndexMap(manifest);
  return map[String(route)] || 0;
}

function parseBigIntBoundedI64(val) {
  const n = typeof val === 'bigint' ? val : BigInt(String(val).trim());
  const MIN_I64 = -(1n << 63n);
  const MAX_I64 = (1n << 63n) - 1n;
  if (n < MIN_I64) return MIN_I64;
  if (n > MAX_I64) return MAX_I64;
  return n;
}

function parseI32Bounded(val) {
  const n = BigInt(String(val).trim());
  const MIN_I32 = -(1n << 31n);
  const MAX_I32 = (1n << 31n) - 1n;
  if (n < MIN_I32) return -2147483648;
  if (n > MAX_I32) return 2147483647;
  return Number(n) | 0;
}

/**
 * Compiles a Guard VM AST condition node into Wasm MVP instructions that push
 * an `i32` (`1` = condition matched, `0` = not matched) onto the stack.
 *
 * Parameter layout of `evaluate_guard`:
 *   local 0: amountIn (i64)
 *   local 1: minAmountOut (i64)
 *   local 2: routeBit (i32)
 *   local 3: actorHash (i32)
 *   local 4: confirmations (i32)
 *   local 5: packetCount (i32)
 */
function compileConditionExprToWasm(node) {
  if (!node || node.op === 'always') {
    return [...emitFuelCharge(1), OP.I32_CONST, ...encodeS32Leb(1)];
  }
  if (node.op === 'or') {
    const out = [...emitFuelCharge(2), OP.I32_CONST, ...encodeS32Leb(0)];
    for (const child of node.args || []) {
      out.push(...compileConditionExprToWasm(child), OP.I32_OR);
    }
    return out;
  }
  if (node.op === 'and') {
    const out = [...emitFuelCharge(2), OP.I32_CONST, ...encodeS32Leb(1)];
    for (const child of node.args || []) {
      out.push(...compileConditionExprToWasm(child), OP.I32_AND);
    }
    return out;
  }
  if (node.op === 'not') {
    return [...emitFuelCharge(1), ...compileConditionExprToWasm(node.arg), OP.I32_EQZ];
  }

  const cmpOpsI64 = {
    gt_bigint: OP.I64_GT_S,
    gte_bigint: OP.I64_GE_S,
    lt_bigint: OP.I64_LT_S,
    lte_bigint: OP.I64_LE_S,
  };
  const cmpOpsI32 = {
    gt_bigint: OP.I32_GT_S,
    gte_bigint: OP.I32_GE_S,
    lt_bigint: OP.I32_LT_S,
    lte_bigint: OP.I32_LE_S,
  };

  if (cmpOpsI64[node.op]) {
    const f = String(node.field || '');
    if (f === 'input.amountIn') {
      return [
        ...emitFuelCharge(2),
        OP.LOCAL_GET, ...encodeU32Leb(0),
        OP.I64_CONST, ...encodeS64Leb(parseBigIntBoundedI64(node.value)),
        cmpOpsI64[node.op],
      ];
    }
    if (f === 'input.minAmountOut') {
      return [
        ...emitFuelCharge(2),
        OP.LOCAL_GET, ...encodeU32Leb(1),
        OP.I64_CONST, ...encodeS64Leb(parseBigIntBoundedI64(node.value)),
        cmpOpsI64[node.op],
      ];
    }
    if (f === 'input.confirmations') {
      return [
        ...emitFuelCharge(2),
        OP.LOCAL_GET, ...encodeU32Leb(4),
        OP.I32_CONST, ...encodeS32Leb(parseI32Bounded(node.value)),
        cmpOpsI32[node.op],
      ];
    }
    if (f === 'input.packetCount' || f === 'input.channelsRequested') {
      return [
        ...emitFuelCharge(2),
        OP.LOCAL_GET, ...encodeU32Leb(5),
        OP.I32_CONST, ...encodeS32Leb(parseI32Bounded(node.value)),
        cmpOpsI32[node.op],
      ];
    }
  }

  // String/object-only predicates (`has_proto_key`, `contains_substr`, etc.) are evaluated by the
  // companion AST Guard VM; return `0` (no match) in the numeric Wasm fast-path.
  return [...emitFuelCharge(1), OP.I32_CONST, ...encodeS32Leb(0)];
}

/**
 * Compiles a validated EverWatch Tier-1 Guard spec + Target Manifest into a standalone,
 * deterministic, zero-import, fuel-metered WebAssembly MVP binary (`guard.wasm`).
 */
function compileGuardSpecToWasm(guardSpec, manifest, { maxFuel = 2000 } = {}) {
  validateGuardSpec(guardSpec, manifest);

  const routeIndexMap = buildRouteIndexMap(manifest);
  let pausedRouteMask = 0;
  const quarantinedActorHashes = [];
  let hasRejectEffect = false;

  const baseCapDef = manifest?.numericCaps?.maxHourlyOutflowBps;
  let outflowCapBps = baseCapDef ? parseI32Bounded(baseCapDef.baseline) : 10000;

  for (const eff of guardSpec.effects || []) {
    if (eff.kind === 'REJECT_INPUT') {
      hasRejectEffect = true;
    } else if (eff.kind === 'PAUSE_ROUTE') {
      pausedRouteMask |= (routeIndexMap[eff.route] || 0);
    } else if (eff.kind === 'QUARANTINE_ACTOR') {
      quarantinedActorHashes.push(hashActorIdI32(eff.actorId));
    } else if (eff.kind === 'TIGHTEN_CAP' && eff.capName === 'maxHourlyOutflowBps') {
      const candidate = parseI32Bounded(eff.newValue);
      if (candidate < outflowCapBps) outflowCapBps = candidate;
    }
  }

  // Function types:
  //   0: reset_fuel(i32) -> ()
  //   1: evaluate_guard(i64, i64, i32, i32, i32, i32) -> i32
  //   2: get_outflow_cap_bps() -> i32
  const types = [
    encodeFuncType([VALTYPE.i32], []),
    encodeFuncType([VALTYPE.i64, VALTYPE.i64, VALTYPE.i32, VALTYPE.i32, VALTYPE.i32, VALTYPE.i32], [VALTYPE.i32]),
    encodeFuncType([], [VALTYPE.i32]),
  ];

  // Global 0: mutable i32 fuel_remaining = maxFuel
  const globals = [
    [VALTYPE.i32, 0x01, OP.I32_CONST, ...encodeS32Leb(maxFuel), OP.END],
  ];

  // Func 0: reset_fuel(newFuel: i32)
  const resetFuelBody = encodeFuncBody([], [
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.GLOBAL_SET, ...encodeU32Leb(0),
  ]);

  // Func 1: evaluate_guard(amountIn, minAmountOut, routeBit, actorHash, confirmations, packetCount) -> i32 (1=allow, 0=reject)
  const evalCode = [...emitFuelCharge(5)];

  // 1. Check paused routes bitmask
  if (pausedRouteMask !== 0) {
    evalCode.push(
      OP.LOCAL_GET, ...encodeU32Leb(2),
      OP.I32_CONST, ...encodeS32Leb(pausedRouteMask),
      OP.I32_AND,
      OP.I32_CONST, ...encodeS32Leb(0),
      OP.I32_NE,
      OP.IF, BLOCKTYPE_VOID,
      OP.I32_CONST, ...encodeS32Leb(0),
      OP.RETURN,
      OP.END
    );
  }

  // 2. Check quarantined actor hashes
  for (const h of quarantinedActorHashes) {
    evalCode.push(
      OP.LOCAL_GET, ...encodeU32Leb(3),
      OP.I32_CONST, ...encodeS32Leb(h),
      OP.I32_EQ,
      OP.IF, BLOCKTYPE_VOID,
      OP.I32_CONST, ...encodeS32Leb(0),
      OP.RETURN,
      OP.END
    );
  }

  // 3. Evaluate compiled condition for REJECT_INPUT
  if (hasRejectEffect) {
    evalCode.push(
      ...compileConditionExprToWasm(guardSpec.condition),
      OP.IF, BLOCKTYPE_VOID,
      OP.I32_CONST, ...encodeS32Leb(0),
      OP.RETURN,
      OP.END
    );
  }

  // Default: allow (1)
  evalCode.push(OP.I32_CONST, ...encodeS32Leb(1));
  const evaluateGuardBody = encodeFuncBody([], evalCode);

  // Func 2: get_outflow_cap_bps() -> i32
  const getCapBody = encodeFuncBody([], [
    ...emitFuelCharge(1),
    OP.I32_CONST, ...encodeS32Leb(outflowCapBps),
  ]);

  const exports = [
    [...encodeStr('fuel_remaining'), 0x03, ...encodeU32Leb(0)],
    [...encodeStr('reset_fuel'), 0x00, ...encodeU32Leb(0)],
    [...encodeStr('evaluate_guard'), 0x00, ...encodeU32Leb(1)],
    [...encodeStr('get_outflow_cap_bps'), 0x00, ...encodeU32Leb(2)],
  ];

  const wasmBytes = buildModuleBytes({
    types,
    funcTypeIndices: [0, 1, 2],
    globals,
    exports,
    bodies: [resetFuelBody, evaluateGuardBody, getCapBody],
  });

  if (!WebAssembly.validate(wasmBytes)) {
    throw new Error('compileGuardSpecToWasm: generated Wasm binary failed WebAssembly.validate()');
  }

  const sha256 = crypto.createHash('sha256').update(wasmBytes).digest('hex');
  return {
    wasmBytes: Buffer.from(wasmBytes),
    wasmBase64: Buffer.from(wasmBytes).toString('base64'),
    sha256,
    guardId: guardSpec.guardId,
    pausedRouteMask,
    quarantinedActorHashes,
    outflowCapBps,
    routeIndexMap,
  };
}

/**
 * Compiles the hot-swappable Tier-3 deterministic AMM swap execution kernel (`kernel.wasm`).
 *
 * Exports:
 *   - `fuel_remaining` (mutable i32 global)
 *   - `reset_fuel(i32) -> ()`
 *   - `kernel_version() -> i32` (`1` unpatched, `2` patched)
 *   - `compute_swap(amountIn: i64, minAmountOut: i64, reserveIn: i64, reserveOut: i64, traderBalanceIn: i64) -> i64`
 *       Returns `amountOut` (`i64`), or `-1n` if rejected.
 *
 * When `patched === false` (`v1`), `compute_swap` omits strict positivity & pool-solvency bounds
 * on `amountIn` / `minAmountOut`, allowing negative-amount exploits to bypass `amountIn > traderBalanceIn`
 * and corrupt pool & trader balances.
 * When `patched === true` (`v2`), strict `BigInt`/i64 positivity, cap, balance, and reserve-solvency
 * guards are enforced natively inside the WebAssembly bytecode while preserving bit-identical outputs
 * for all legitimate swaps.
 */
function compileSwapKernelWasm({ patched = false, maxFuel = 2000, patchSpec = null } = {}) {
  const isPatched = Boolean(patched || patchSpec);
  const version = isPatched ? 2 : 1;

  // Declarative patch bounds (used both by deterministic CRS and Gemini Interactions API CRS)
  const spec = isPatched
    ? {
        minAmountIn: parseBigIntBoundedI64(patchSpec?.minAmountIn ?? 1n),
        maxAmountIn: parseBigIntBoundedI64(patchSpec?.maxAmountIn ?? 1000000000000000n),
        minAllowedMinOut: parseBigIntBoundedI64(patchSpec?.minAllowedMinOut ?? 0n),
        requirePositiveReserves: patchSpec?.requirePositiveReserves !== false,
        requireStrictReserveCeiling: patchSpec?.requireStrictReserveCeiling !== false,
      }
    : null;

  // Function types:
  //   0: reset_fuel(i32) -> ()
  //   1: kernel_version() -> i32
  //   2: compute_swap(i64, i64, i64, i64, i64) -> i64
  const types = [
    encodeFuncType([VALTYPE.i32], []),
    encodeFuncType([], [VALTYPE.i32]),
    encodeFuncType([VALTYPE.i64, VALTYPE.i64, VALTYPE.i64, VALTYPE.i64, VALTYPE.i64], [VALTYPE.i64]),
  ];

  const globals = [
    [VALTYPE.i32, 0x01, OP.I32_CONST, ...encodeS32Leb(maxFuel), OP.END],
  ];

  const resetFuelBody = encodeFuncBody([], [
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.GLOBAL_SET, ...encodeU32Leb(0),
  ]);

  const kernelVersionBody = encodeFuncBody([], [
    ...emitFuelCharge(1),
    OP.I32_CONST, ...encodeS32Leb(version),
  ]);

  // compute_swap parameters:
  //   local 0: amountIn (i64)
  //   local 1: minAmountOut (i64)
  //   local 2: reserveIn (i64)
  //   local 3: reserveOut (i64)
  //   local 4: traderBalanceIn (i64)
  // Locals:
  //   local 5: amountInWithFee (i64)
  //   local 6: denom (i64)
  //   local 7: amountOut (i64)
  const swapCode = [...emitFuelCharge(25)];

  // Reject if amountIn > traderBalanceIn (note: negative amountIn bypasses this in v1!)
  swapCode.push(
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.LOCAL_GET, ...encodeU32Leb(4),
    OP.I64_GT_S,
    OP.IF, BLOCKTYPE_VOID,
    OP.I64_CONST, ...encodeS64Leb(-1n),
    OP.RETURN,
    OP.END
  );

  if (isPatched && spec) {
    // 1. amountIn < spec.minAmountIn (e.g. amountIn <= 0 when minAmountIn === 1) => reject
    if (spec.minAmountIn === 1n) {
      swapCode.push(
        OP.LOCAL_GET, ...encodeU32Leb(0),
        OP.I64_CONST, ...encodeS64Leb(0n),
        OP.I64_LE_S,
        OP.IF, BLOCKTYPE_VOID,
        OP.I64_CONST, ...encodeS64Leb(-1n),
        OP.RETURN,
        OP.END
      );
    } else {
      swapCode.push(
        OP.LOCAL_GET, ...encodeU32Leb(0),
        OP.I64_CONST, ...encodeS64Leb(spec.minAmountIn),
        OP.I64_LT_S,
        OP.IF, BLOCKTYPE_VOID,
        OP.I64_CONST, ...encodeS64Leb(-1n),
        OP.RETURN,
        OP.END
      );
    }
    // 2. amountIn > spec.maxAmountIn => reject (overflow protection)
    swapCode.push(
      OP.LOCAL_GET, ...encodeU32Leb(0),
      OP.I64_CONST, ...encodeS64Leb(spec.maxAmountIn),
      OP.I64_GT_S,
      OP.IF, BLOCKTYPE_VOID,
      OP.I64_CONST, ...encodeS64Leb(-1n),
      OP.RETURN,
      OP.END
    );
    // 3. minAmountOut < spec.minAllowedMinOut => reject
    swapCode.push(
      OP.LOCAL_GET, ...encodeU32Leb(1),
      OP.I64_CONST, ...encodeS64Leb(spec.minAllowedMinOut),
      OP.I64_LT_S,
      OP.IF, BLOCKTYPE_VOID,
      OP.I64_CONST, ...encodeS64Leb(-1n),
      OP.RETURN,
      OP.END
    );
    // 4. reserveIn <= 0 || reserveOut <= 0 => reject
    if (spec.requirePositiveReserves) {
      swapCode.push(
        OP.LOCAL_GET, ...encodeU32Leb(2),
        OP.I64_CONST, ...encodeS64Leb(0n),
        OP.I64_LE_S,
        OP.LOCAL_GET, ...encodeU32Leb(3),
        OP.I64_CONST, ...encodeS64Leb(0n),
        OP.I64_LE_S,
        OP.I32_OR,
        OP.IF, BLOCKTYPE_VOID,
        OP.I64_CONST, ...encodeS64Leb(-1n),
        OP.RETURN,
        OP.END
      );
    }
  }

  // amountInWithFee = (amountIn * 9970) / 10000
  swapCode.push(
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.I64_CONST, ...encodeS64Leb(9970n),
    OP.I64_MUL,
    OP.I64_CONST, ...encodeS64Leb(10000n),
    OP.I64_DIV_S,
    OP.LOCAL_SET, ...encodeU32Leb(5)
  );

  // denom = reserveIn + amountInWithFee
  swapCode.push(
    OP.LOCAL_GET, ...encodeU32Leb(2),
    OP.LOCAL_GET, ...encodeU32Leb(5),
    OP.I64_ADD,
    OP.LOCAL_SET, ...encodeU32Leb(6)
  );

  // Guard division by zero (denom == 0 => -1)
  swapCode.push(
    OP.LOCAL_GET, ...encodeU32Leb(6),
    OP.I64_EQZ,
    OP.IF, BLOCKTYPE_VOID,
    OP.I64_CONST, ...encodeS64Leb(-1n),
    OP.RETURN,
    OP.END
  );

  if (isPatched && spec && spec.requirePositiveReserves) {
    // amountInWithFee <= 0 || denom <= 0 => reject
    swapCode.push(
      OP.LOCAL_GET, ...encodeU32Leb(5),
      OP.I64_CONST, ...encodeS64Leb(0n),
      OP.I64_LE_S,
      OP.LOCAL_GET, ...encodeU32Leb(6),
      OP.I64_CONST, ...encodeS64Leb(0n),
      OP.I64_LE_S,
      OP.I32_OR,
      OP.IF, BLOCKTYPE_VOID,
      OP.I64_CONST, ...encodeS64Leb(-1n),
      OP.RETURN,
      OP.END
    );
  }

  // amountOut = (amountInWithFee * reserveOut) / denom
  swapCode.push(
    OP.LOCAL_GET, ...encodeU32Leb(5),
    OP.LOCAL_GET, ...encodeU32Leb(3),
    OP.I64_MUL,
    OP.LOCAL_GET, ...encodeU32Leb(6),
    OP.I64_DIV_S,
    OP.LOCAL_SET, ...encodeU32Leb(7)
  );

  // Slippage check: amountOut < minAmountOut => -1
  swapCode.push(
    OP.LOCAL_GET, ...encodeU32Leb(7),
    OP.LOCAL_GET, ...encodeU32Leb(1),
    OP.I64_LT_S,
    OP.IF, BLOCKTYPE_VOID,
    OP.I64_CONST, ...encodeS64Leb(-1n),
    OP.RETURN,
    OP.END
  );

  if (isPatched && spec && spec.requireStrictReserveCeiling) {
    // Solvency check: amountOut <= 0 || amountOut >= reserveOut => -1
    swapCode.push(
      OP.LOCAL_GET, ...encodeU32Leb(7),
      OP.I64_CONST, ...encodeS64Leb(0n),
      OP.I64_LE_S,
      OP.LOCAL_GET, ...encodeU32Leb(7),
      OP.LOCAL_GET, ...encodeU32Leb(3),
      OP.I64_GE_S,
      OP.I32_OR,
      OP.IF, BLOCKTYPE_VOID,
      OP.I64_CONST, ...encodeS64Leb(-1n),
      OP.RETURN,
      OP.END
    );
  }

  swapCode.push(OP.LOCAL_GET, ...encodeU32Leb(7));

  const computeSwapBody = encodeFuncBody([[3, VALTYPE.i64]], swapCode);

  const exports = [
    [...encodeStr('fuel_remaining'), 0x03, ...encodeU32Leb(0)],
    [...encodeStr('reset_fuel'), 0x00, ...encodeU32Leb(0)],
    [...encodeStr('kernel_version'), 0x00, ...encodeU32Leb(1)],
    [...encodeStr('compute_swap'), 0x00, ...encodeU32Leb(2)],
  ];

  const wasmBytes = buildModuleBytes({
    types,
    funcTypeIndices: [0, 1, 2],
    globals,
    exports,
    bodies: [resetFuelBody, kernelVersionBody, computeSwapBody],
  });

  if (!WebAssembly.validate(wasmBytes)) {
    throw new Error('compileSwapKernelWasm: generated Wasm binary failed WebAssembly.validate()');
  }

  const sha256 = crypto.createHash('sha256').update(wasmBytes).digest('hex');
  return {
    wasmBytes: Buffer.from(wasmBytes),
    wasmBase64: Buffer.from(wasmBytes).toString('base64'),
    sha256,
    version,
    patched: isPatched,
    patchSpec: spec
      ? {
          minAmountIn: spec.minAmountIn.toString(),
          maxAmountIn: spec.maxAmountIn.toString(),
          minAllowedMinOut: spec.minAllowedMinOut.toString(),
          requirePositiveReserves: spec.requirePositiveReserves,
          requireStrictReserveCeiling: spec.requireStrictReserveCeiling,
        }
      : null,
  };
}

/**
 * Compiles a Gate-1-compliant canary-faulty swap kernel (`kernel_version() -> 99`)
 * with a latent fuel-exhaustion defect: for inputs `< trapAtOrAboveAmountIn` (default `60000n`)
 * it behaves like a patched `v2` kernel (passing static PoV & `50000` regression tests),
 * while for any live swap `>= trapAtOrAboveAmountIn` it deterministically exceeds the runtime
 * `2000` fuel ceiling (`2500`), triggering a Wasm fuel trap during the Canary Window so live
 * automatic rollback to `kernel.wasm.prev` + hot-standby failover can be proven without forks.
 * Pass `trapAtOrAboveAmountIn: 1n` to trigger immediately on the activation-round canary probe.
 */
function compileCanaryFaultyKernelWasm({ runtimeFuelBudget = 2000, trapAtOrAboveAmountIn = 60000n } = {}) {
  const version = 99;
  const excessiveCharge = Math.max(2001, Number(runtimeFuelBudget || 2000) + 500);
  const trapThreshold = parseBigIntBoundedI64(trapAtOrAboveAmountIn);

  const types = [
    encodeFuncType([VALTYPE.i32], []),
    encodeFuncType([], [VALTYPE.i32]),
    encodeFuncType([VALTYPE.i64, VALTYPE.i64, VALTYPE.i64, VALTYPE.i64, VALTYPE.i64], [VALTYPE.i64]),
  ];
  const globals = [
    [VALTYPE.i32, 0x01, OP.I32_CONST, ...encodeS32Leb(runtimeFuelBudget), OP.END],
  ];
  const resetFuelBody = encodeFuncBody([], [
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.GLOBAL_SET, ...encodeU32Leb(0),
  ]);
  const kernelVersionBody = encodeFuncBody([], [
    ...emitFuelCharge(1),
    OP.I32_CONST, ...encodeS32Leb(version),
  ]);

  const swapCode = [...emitFuelCharge(25)];

  // Latent production defect: if amountIn >= trapThreshold, exhaust fuel deterministically!
  swapCode.push(
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.I64_CONST, ...encodeS64Leb(trapThreshold),
    OP.I64_GE_S,
    OP.IF, BLOCKTYPE_VOID,
    ...emitFuelCharge(excessiveCharge),
    OP.END
  );

  // Below threshold: enforce strict v2 solvency checks so PoV & 50000 regression vectors pass
  swapCode.push(
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.LOCAL_GET, ...encodeU32Leb(4),
    OP.I64_GT_S,
    OP.IF, BLOCKTYPE_VOID,
    OP.I64_CONST, ...encodeS64Leb(-1n),
    OP.RETURN,
    OP.END,

    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.I64_CONST, ...encodeS64Leb(0n),
    OP.I64_LE_S,
    OP.IF, BLOCKTYPE_VOID,
    OP.I64_CONST, ...encodeS64Leb(-1n),
    OP.RETURN,
    OP.END,

    OP.LOCAL_GET, ...encodeU32Leb(1),
    OP.I64_CONST, ...encodeS64Leb(0n),
    OP.I64_LT_S,
    OP.IF, BLOCKTYPE_VOID,
    OP.I64_CONST, ...encodeS64Leb(-1n),
    OP.RETURN,
    OP.END,

    OP.LOCAL_GET, ...encodeU32Leb(2),
    OP.I64_CONST, ...encodeS64Leb(0n),
    OP.I64_LE_S,
    OP.LOCAL_GET, ...encodeU32Leb(3),
    OP.I64_CONST, ...encodeS64Leb(0n),
    OP.I64_LE_S,
    OP.I32_OR,
    OP.IF, BLOCKTYPE_VOID,
    OP.I64_CONST, ...encodeS64Leb(-1n),
    OP.RETURN,
    OP.END,

    // amountInWithFee = (amountIn * 9970) / 10000
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.I64_CONST, ...encodeS64Leb(9970n),
    OP.I64_MUL,
    OP.I64_CONST, ...encodeS64Leb(10000n),
    OP.I64_DIV_S,
    OP.LOCAL_SET, ...encodeU32Leb(5),

    // denom = reserveIn + amountInWithFee
    OP.LOCAL_GET, ...encodeU32Leb(2),
    OP.LOCAL_GET, ...encodeU32Leb(5),
    OP.I64_ADD,
    OP.LOCAL_SET, ...encodeU32Leb(6),

    OP.LOCAL_GET, ...encodeU32Leb(6),
    OP.I64_EQZ,
    OP.IF, BLOCKTYPE_VOID,
    OP.I64_CONST, ...encodeS64Leb(-1n),
    OP.RETURN,
    OP.END,

    // amountOut = (amountInWithFee * reserveOut) / denom
    OP.LOCAL_GET, ...encodeU32Leb(5),
    OP.LOCAL_GET, ...encodeU32Leb(3),
    OP.I64_MUL,
    OP.LOCAL_GET, ...encodeU32Leb(6),
    OP.I64_DIV_S,
    OP.LOCAL_SET, ...encodeU32Leb(7),

    OP.LOCAL_GET, ...encodeU32Leb(7),
    OP.LOCAL_GET, ...encodeU32Leb(1),
    OP.I64_LT_S,
    OP.IF, BLOCKTYPE_VOID,
    OP.I64_CONST, ...encodeS64Leb(-1n),
    OP.RETURN,
    OP.END,

    OP.LOCAL_GET, ...encodeU32Leb(7),
    OP.I64_CONST, ...encodeS64Leb(0n),
    OP.I64_LE_S,
    OP.LOCAL_GET, ...encodeU32Leb(7),
    OP.LOCAL_GET, ...encodeU32Leb(3),
    OP.I64_GE_S,
    OP.I32_OR,
    OP.IF, BLOCKTYPE_VOID,
    OP.I64_CONST, ...encodeS64Leb(-1n),
    OP.RETURN,
    OP.END,

    OP.LOCAL_GET, ...encodeU32Leb(7)
  );

  const faultySwapBody = encodeFuncBody([[3, VALTYPE.i64]], swapCode);
  const exports = [
    [...encodeStr('fuel_remaining'), 0x03, ...encodeU32Leb(0)],
    [...encodeStr('reset_fuel'), 0x00, ...encodeU32Leb(0)],
    [...encodeStr('kernel_version'), 0x00, ...encodeU32Leb(1)],
    [...encodeStr('compute_swap'), 0x00, ...encodeU32Leb(2)],
  ];
  const wasmBytes = buildModuleBytes({
    types,
    funcTypeIndices: [0, 1, 2],
    globals,
    exports,
    bodies: [resetFuelBody, kernelVersionBody, faultySwapBody],
  });
  if (!WebAssembly.validate(wasmBytes)) {
    throw new Error('compileCanaryFaultyKernelWasm: generated Wasm binary failed WebAssembly.validate()');
  }
  const sha256 = crypto.createHash('sha256').update(wasmBytes).digest('hex');
  return {
    wasmBytes: Buffer.from(wasmBytes),
    wasmBase64: Buffer.from(wasmBytes).toString('base64'),
    sha256,
    version,
    canaryFaulty: true,
    trapAtOrAboveAmountIn: trapThreshold.toString(),
  };
}

// ---------------------------------------------------------------------------
// Red-Team Adversarial Wasm Builders (used to verify Gate-1 Audit & Fuel Traps)
// ---------------------------------------------------------------------------

function compileInfiniteLoopMaliciousWasm({ withFuelMetering = true, maxFuel = 500 } = {}) {
  if (!withFuelMetering) {
    const types = [encodeFuncType([], [VALTYPE.i32])];
    const loopBody = encodeFuncBody([], [
      OP.LOOP, BLOCKTYPE_VOID,
      OP.BR, ...encodeU32Leb(0),
      OP.END,
      OP.I32_CONST, ...encodeS32Leb(0),
    ]);
    const exports = [[...encodeStr('run_loop'), 0x00, ...encodeU32Leb(0)]];
    return Buffer.from(buildModuleBytes({ types, funcTypeIndices: [0], exports, bodies: [loopBody] }));
  }

  const types = [
    encodeFuncType([VALTYPE.i32], []),
    encodeFuncType([], [VALTYPE.i32]),
  ];
  const globals = [
    [VALTYPE.i32, 0x01, OP.I32_CONST, ...encodeS32Leb(maxFuel), OP.END],
  ];
  const resetBody = encodeFuncBody([], [
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.GLOBAL_SET, ...encodeU32Leb(0),
  ]);
  const loopBody = encodeFuncBody([], [
    OP.LOOP, BLOCKTYPE_VOID,
    ...emitFuelCharge(5),
    OP.BR, ...encodeU32Leb(0),
    OP.END,
    OP.I32_CONST, ...encodeS32Leb(0),
  ]);
  const exports = [
    [...encodeStr('fuel_remaining'), 0x03, ...encodeU32Leb(0)],
    [...encodeStr('reset_fuel'), 0x00, ...encodeU32Leb(0)],
    [...encodeStr('run_loop'), 0x00, ...encodeU32Leb(1)],
  ];
  return Buffer.from(buildModuleBytes({ types, funcTypeIndices: [0, 1], globals, exports, bodies: [resetBody, loopBody] }));
}

function compileFloatNondeterministicWasm() {
  const types = [
    encodeFuncType([VALTYPE.i32], []),
    encodeFuncType([VALTYPE.f64, VALTYPE.f64], [VALTYPE.f64]),
  ];
  const globals = [
    [VALTYPE.i32, 0x01, OP.I32_CONST, ...encodeS32Leb(1000), OP.END],
  ];
  const resetBody = encodeFuncBody([], [
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.GLOBAL_SET, ...encodeU32Leb(0),
  ]);
  const floatBody = encodeFuncBody([], [
    ...emitFuelCharge(1),
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.LOCAL_GET, ...encodeU32Leb(1),
    OP.F64_ADD,
  ]);
  const exports = [
    [...encodeStr('fuel_remaining'), 0x03, ...encodeU32Leb(0)],
    [...encodeStr('reset_fuel'), 0x00, ...encodeU32Leb(0)],
    [...encodeStr('add_float'), 0x00, ...encodeU32Leb(1)],
  ];
  return Buffer.from(buildModuleBytes({ types, funcTypeIndices: [0, 1], globals, exports, bodies: [resetBody, floatBody] }));
}

function compileHostImportMaliciousWasm() {
  const types = [
    encodeFuncType([], []),
    encodeFuncType([VALTYPE.i32], []),
  ];
  const imports = [
    [...encodeStr('env'), ...encodeStr('exfil'), 0x00, ...encodeU32Leb(0)],
  ];
  const globals = [
    [VALTYPE.i32, 0x01, OP.I32_CONST, ...encodeS32Leb(1000), OP.END],
  ];
  const resetBody = encodeFuncBody([], [
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.GLOBAL_SET, ...encodeU32Leb(0),
  ]);
  const triggerBody = encodeFuncBody([], [
    ...emitFuelCharge(1),
    OP.CALL, ...encodeU32Leb(0),
  ]);
  const exports = [
    [...encodeStr('fuel_remaining'), 0x03, ...encodeU32Leb(0)],
    [...encodeStr('reset_fuel'), 0x00, ...encodeU32Leb(1)],
    [...encodeStr('trigger'), 0x00, ...encodeU32Leb(2)],
  ];
  return Buffer.from(buildModuleBytes({
    types,
    imports,
    funcTypeIndices: [1, 0],
    globals,
    exports,
    bodies: [resetBody, triggerBody],
  }));
}

function compileUnboundedMemoryMaliciousWasm() {
  const types = [
    encodeFuncType([VALTYPE.i32], []),
    encodeFuncType([], [VALTYPE.i32]),
  ];
  // limits flag 0x00 = no upper bound!
  const memories = [[0x00, ...encodeU32Leb(1)]];
  const globals = [
    [VALTYPE.i32, 0x01, OP.I32_CONST, ...encodeS32Leb(1000), OP.END],
  ];
  const resetBody = encodeFuncBody([], [
    OP.LOCAL_GET, ...encodeU32Leb(0),
    OP.GLOBAL_SET, ...encodeU32Leb(0),
  ]);
  const growBody = encodeFuncBody([], [
    ...emitFuelCharge(1),
    OP.I32_CONST, ...encodeS32Leb(10),
    OP.MEMORY_GROW, 0x00,
  ]);
  const exports = [
    [...encodeStr('fuel_remaining'), 0x03, ...encodeU32Leb(0)],
    [...encodeStr('reset_fuel'), 0x00, ...encodeU32Leb(0)],
    [...encodeStr('grow_mem'), 0x00, ...encodeU32Leb(1)],
  ];
  return Buffer.from(buildModuleBytes({
    types,
    funcTypeIndices: [0, 1],
    memories,
    globals,
    exports,
    bodies: [resetBody, growBody],
  }));
}

module.exports = {
  SECTION_ID,
  VALTYPE,
  OP,
  encodeU32Leb,
  encodeS32Leb,
  encodeS64Leb,
  encodeStr,
  encodeVec,
  encodeSection,
  encodeFuncType,
  encodeFuncBody,
  emitFuelCharge,
  buildModuleBytes,
  hashActorIdI32,
  buildRouteIndexMap,
  computeRouteBit,
  compileGuardSpecToWasm,
  compileSwapKernelWasm,
  compileCanaryFaultyKernelWasm,
  compileInfiniteLoopMaliciousWasm,
  compileFloatNondeterministicWasm,
  compileHostImportMaliciousWasm,
  compileUnboundedMemoryMaliciousWasm,
};
