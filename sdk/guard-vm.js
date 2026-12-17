'use strict';

/**
 * Tier-1 Capability-Bounded Monotonic Guard VM (`sdk/guard-vm.js`).
 *
 * Strictly deterministic, zero I/O, zero `eval`/`Function`/`vm`, bounded instruction fuel (`maxOps`).
 * Enforces **Monotonic Safety**: guards may ONLY tighten safety bounds, pause routes, quarantine actors,
 * or reject matching inputs. Guards are structurally incapable of minting funds, accessing keys,
 * loosening caps, or mutating balances.
 */

const MAX_CONDITION_DEPTH = 12;
const MAX_CONDITION_NODES = 64;
const MAX_ALLOWED_OPS = 2000;

const ALLOWED_EFFECT_KINDS = new Set([
  'REJECT_INPUT',
  'PAUSE_ROUTE',
  'TIGHTEN_CAP',
  'QUARANTINE_ACTOR',
]);

const ALLOWED_OPS = new Set([
  'always',
  'and',
  'or',
  'not',
  'eq',
  'neq',
  'gt_bigint',
  'gte_bigint',
  'lt_bigint',
  'lte_bigint',
  'in_set',
  'has_prefix',
  'contains_substr',
  'field_exists',
  'field_len_gt',
  'has_proto_key',
]);

const PROTO_POISON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

class MonotonicSafetyViolationError extends Error {
  constructor(message, code = 'monotonic_safety_violation') {
    super(message);
    this.name = 'MonotonicSafetyViolationError';
    this.code = code;
  }
}

class GuardFuelExhaustedError extends Error {
  constructor(message = 'guard_fuel_exhausted') {
    super(message);
    this.name = 'GuardFuelExhaustedError';
    this.code = 'guard_fuel_exhausted';
  }
}

function toBigIntStrict(val, label) {
  if (typeof val === 'bigint') return val;
  if (typeof val === 'number') {
    if (!Number.isSafeInteger(val)) throw new MonotonicSafetyViolationError(`${label}: unsafe integer ${val}`);
    return BigInt(val);
  }
  if (typeof val === 'string' && /^-?\d+$/.test(val.trim())) {
    return BigInt(val.trim());
  }
  throw new MonotonicSafetyViolationError(`${label}: non-integer value "${val}"`);
}

function validateConditionNode(node, state, depth) {
  if (!node || typeof node !== 'object' || Array.isArray(node)) {
    throw new MonotonicSafetyViolationError('Condition node must be an object', 'invalid_condition_node');
  }
  if (depth > MAX_CONDITION_DEPTH) {
    throw new MonotonicSafetyViolationError(`Condition depth exceeds ${MAX_CONDITION_DEPTH}`, 'condition_too_deep');
  }
  state.count += 1;
  if (state.count > MAX_CONDITION_NODES) {
    throw new MonotonicSafetyViolationError(`Condition node count exceeds ${MAX_CONDITION_NODES}`, 'condition_too_large');
  }
  if (!ALLOWED_OPS.has(node.op)) {
    throw new MonotonicSafetyViolationError(`Unsupported guard opcode: ${node.op}`, 'forbidden_opcode');
  }

  if (node.op === 'and' || node.op === 'or') {
    if (!Array.isArray(node.args) || node.args.length === 0) {
      throw new MonotonicSafetyViolationError(`Opcode ${node.op} requires non-empty args array`, 'invalid_args');
    }
    for (const child of node.args) validateConditionNode(child, state, depth + 1);
  } else if (node.op === 'not') {
    validateConditionNode(node.arg, state, depth + 1);
  } else if (node.op === 'always') {
    // no args required
  } else if (node.op === 'has_proto_key') {
    if (node.field !== undefined && typeof node.field !== 'string') {
      throw new MonotonicSafetyViolationError('has_proto_key.field must be a string', 'invalid_field');
    }
  } else {
    if (typeof node.field !== 'string' || !node.field.trim()) {
      throw new MonotonicSafetyViolationError(`Opcode ${node.op} requires string field path`, 'invalid_field');
    }
    if (node.op === 'in_set' && (!Array.isArray(node.values) || node.values.length > 256)) {
      throw new MonotonicSafetyViolationError('in_set requires values array (<= 256 items)', 'invalid_values');
    }
    if (['gt_bigint', 'gte_bigint', 'lt_bigint', 'lte_bigint'].includes(node.op)) {
      toBigIntStrict(node.value, `${node.op}.value`);
    }
    if (node.op === 'field_len_gt' && (!Number.isInteger(node.value) || node.value < 0)) {
      throw new MonotonicSafetyViolationError('field_len_gt.value must be a non-negative integer', 'invalid_value');
    }
  }
}

/**
 * Validates that a Tier-1 Guard specification is syntactically bounded and
 * strictly monotonic relative to the target application's manifest.
 */
function validateGuardSpec(guardSpec, manifest) {
  if (!guardSpec || typeof guardSpec !== 'object' || Array.isArray(guardSpec)) {
    throw new MonotonicSafetyViolationError('guardSpec must be an object', 'invalid_guard_spec');
  }
  if (typeof guardSpec.guardId !== 'string' || !guardSpec.guardId.trim()) {
    throw new MonotonicSafetyViolationError('guardSpec.guardId must be a non-empty string', 'missing_guard_id');
  }

  const activateAtLcl = Number(guardSpec.activateAtLcl);
  const expiresAtLcl = Number(guardSpec.expiresAtLcl);
  if (!Number.isInteger(activateAtLcl) || activateAtLcl < 0) {
    throw new MonotonicSafetyViolationError('guardSpec.activateAtLcl must be a non-negative integer', 'invalid_activate_lcl');
  }
  if (!Number.isInteger(expiresAtLcl) || expiresAtLcl <= activateAtLcl) {
    throw new MonotonicSafetyViolationError('guardSpec.expiresAtLcl must be strictly greater than activateAtLcl', 'invalid_expiry_lcl');
  }
  const ttl = expiresAtLcl - activateAtLcl;
  if (manifest && manifest.maxGuardTtlRounds && ttl > manifest.maxGuardTtlRounds) {
    throw new MonotonicSafetyViolationError(
      `Guard TTL (${ttl} rounds) exceeds manifest.maxGuardTtlRounds (${manifest.maxGuardTtlRounds})`,
      'ttl_exceeds_manifest'
    );
  }

  const maxOps = Number(guardSpec.maxOps ?? 500);
  if (!Number.isInteger(maxOps) || maxOps < 1 || maxOps > MAX_ALLOWED_OPS) {
    throw new MonotonicSafetyViolationError(`guardSpec.maxOps must be in [1, ${MAX_ALLOWED_OPS}]`, 'invalid_max_ops');
  }

  if (guardSpec.condition !== undefined && guardSpec.condition !== null) {
    validateConditionNode(guardSpec.condition, { count: 0 }, 0);
  }

  if (!Array.isArray(guardSpec.effects) || guardSpec.effects.length === 0) {
    throw new MonotonicSafetyViolationError('guardSpec.effects must be a non-empty array', 'empty_effects');
  }

  const allowedRoutes = new Set(manifest?.routes || []);
  const caps = manifest?.numericCaps || {};

  for (const eff of guardSpec.effects) {
    if (!eff || typeof eff !== 'object' || !ALLOWED_EFFECT_KINDS.has(eff.kind)) {
      throw new MonotonicSafetyViolationError(
        `Forbidden guard effect kind: ${eff && eff.kind} (only monotonic restrictions permitted)`,
        'forbidden_effect_kind'
      );
    }

    if (eff.kind === 'REJECT_INPUT') {
      if (typeof eff.reason !== 'string' || !eff.reason.trim()) {
        throw new MonotonicSafetyViolationError('REJECT_INPUT requires non-empty reason', 'invalid_reject_reason');
      }
    } else if (eff.kind === 'PAUSE_ROUTE') {
      if (typeof eff.route !== 'string' || !eff.route.trim()) {
        throw new MonotonicSafetyViolationError('PAUSE_ROUTE requires non-empty route', 'invalid_route');
      }
      if (allowedRoutes.size > 0 && !allowedRoutes.has('*') && !allowedRoutes.has(eff.route)) {
        throw new MonotonicSafetyViolationError(`Route "${eff.route}" is not declared in manifest.routes`, 'undeclared_route');
      }
    } else if (eff.kind === 'TIGHTEN_CAP') {
      if (typeof eff.capName !== 'string' || !caps[eff.capName]) {
        throw new MonotonicSafetyViolationError(`Cap "${eff.capName}" is not declared in manifest.numericCaps`, 'undeclared_cap');
      }
      const def = caps[eff.capName];
      const baseline = toBigIntStrict(def.baseline, `manifest.numericCaps.${eff.capName}.baseline`);
      const nextVal = toBigIntStrict(eff.newValue, `TIGHTEN_CAP.${eff.capName}.newValue`);
      if (def.direction === 'lower_only') {
        if (nextVal >= baseline) {
          throw new MonotonicSafetyViolationError(
            `Cannot loosen lower_only cap "${eff.capName}" from baseline ${baseline} to ${nextVal}`,
            'non_monotonic_cap_loosen'
          );
        }
        if (def.min !== undefined && nextVal < toBigIntStrict(def.min, 'min')) {
          throw new MonotonicSafetyViolationError(
            `Cap "${eff.capName}" value ${nextVal} below manifest min ${def.min}`,
            'cap_below_min'
          );
        }
      } else if (def.direction === 'raise_only') {
        if (nextVal <= baseline) {
          throw new MonotonicSafetyViolationError(
            `Cannot loosen raise_only cap "${eff.capName}" from baseline ${baseline} to ${nextVal}`,
            'non_monotonic_cap_loosen'
          );
        }
        if (def.max !== undefined && nextVal > toBigIntStrict(def.max, 'max')) {
          throw new MonotonicSafetyViolationError(
            `Cap "${eff.capName}" value ${nextVal} above manifest max ${def.max}`,
            'cap_above_max'
          );
        }
      }
    } else if (eff.kind === 'QUARANTINE_ACTOR') {
      if (typeof eff.actorId !== 'string' || !eff.actorId.trim()) {
        throw new MonotonicSafetyViolationError('QUARANTINE_ACTOR requires non-empty actorId', 'invalid_actor_id');
      }
    }
  }

  return true;
}

function resolveFieldPath(rootObj, fieldPath) {
  if (!rootObj || typeof rootObj !== 'object') return undefined;
  const parts = String(fieldPath).split('.');
  let cur = rootObj;
  for (const part of parts) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = cur[part];
  }
  return cur;
}

function containsProtoPoisonKey(obj, budget, depth = 0) {
  budget.ops += 1;
  if (budget.ops > budget.maxOps) throw new GuardFuelExhaustedError();
  if (!obj || typeof obj !== 'object' || depth > 10) return false;
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i++) {
      if (containsProtoPoisonKey(obj[i], budget, depth + 1)) return true;
    }
    return false;
  }
  for (const key of Object.keys(obj)) {
    budget.ops += 1;
    if (budget.ops > budget.maxOps) throw new GuardFuelExhaustedError();
    if (PROTO_POISON_KEYS.has(key)) return true;
    if (containsProtoPoisonKey(obj[key], budget, depth + 1)) return true;
  }
  return false;
}

function evalCondition(node, scope, budget) {
  budget.ops += 1;
  if (budget.ops > budget.maxOps) {
    throw new GuardFuelExhaustedError();
  }
  if (!node || node.op === 'always') return true;

  if (node.op === 'and') {
    for (const child of node.args) {
      if (!evalCondition(child, scope, budget)) return false;
    }
    return true;
  }
  if (node.op === 'or') {
    for (const child of node.args) {
      if (evalCondition(child, scope, budget)) return true;
    }
    return false;
  }
  if (node.op === 'not') {
    return !evalCondition(node.arg, scope, budget);
  }
  if (node.op === 'has_proto_key') {
    const target = node.field ? resolveFieldPath(scope, node.field) : scope.input;
    return containsProtoPoisonKey(target, budget, 0);
  }

  const val = resolveFieldPath(scope, node.field);

  switch (node.op) {
    case 'field_exists':
      return val !== undefined && val !== null;
    case 'eq':
      return val === node.value;
    case 'neq':
      return val !== node.value;
    case 'in_set':
      return Array.isArray(node.values) && node.values.includes(val);
    case 'has_prefix':
      return typeof val === 'string' && typeof node.value === 'string' && val.startsWith(node.value);
    case 'contains_substr':
      return typeof val === 'string' && typeof node.value === 'string' && val.includes(node.value);
    case 'field_len_gt':
      if (typeof val === 'string' || Array.isArray(val)) return val.length > node.value;
      return false;
    case 'gt_bigint':
    case 'gte_bigint':
    case 'lt_bigint':
    case 'lte_bigint': {
      if (val === undefined || val === null) return false;
      let left;
      let right;
      try {
        left = toBigIntStrict(val, 'left');
        right = toBigIntStrict(node.value, 'right');
      } catch {
        return false;
      }
      if (node.op === 'gt_bigint') return left > right;
      if (node.op === 'gte_bigint') return left >= right;
      if (node.op === 'lt_bigint') return left < right;
      return left <= right;
    }
    default:
      throw new MonotonicSafetyViolationError(`Unknown opcode: ${node.op}`);
  }
}

/**
 * Computes effective monotonically merged caps, paused routes, and quarantined actors
 * from all currently active unconditional/matched guards at `lclSeqNo`.
 */
function computeEffectiveConfig(activeGuards, manifest, lclSeqNo) {
  const caps = {};
  for (const [name, def] of Object.entries(manifest?.numericCaps || {})) {
    caps[name] = String(def.baseline);
  }
  const pausedRoutes = new Set();
  const quarantinedActors = new Set();

  const sorted = [...(activeGuards || [])].sort((a, b) => (a.guardId < b.guardId ? -1 : a.guardId > b.guardId ? 1 : 0));

  for (const g of sorted) {
    if (lclSeqNo < g.activateAtLcl || lclSeqNo >= g.expiresAtLcl) continue;
    for (const eff of g.effects || []) {
      if (eff.kind === 'PAUSE_ROUTE') {
        pausedRoutes.add(eff.route);
      } else if (eff.kind === 'QUARANTINE_ACTOR') {
        quarantinedActors.add(eff.actorId);
      } else if (eff.kind === 'TIGHTEN_CAP') {
        const def = manifest?.numericCaps?.[eff.capName];
        if (!def) continue;
        const cur = BigInt(caps[eff.capName]);
        const cand = BigInt(String(eff.newValue));
        if (def.direction === 'lower_only' && cand < cur) {
          caps[eff.capName] = cand.toString();
        } else if (def.direction === 'raise_only' && cand > cur) {
          caps[eff.capName] = cand.toString();
        }
      }
    }
  }

  return {
    effectiveCaps: caps,
    pausedRoutes: [...pausedRoutes].sort(),
    quarantinedActors: [...quarantinedActors].sort(),
  };
}

/**
 * Evaluates all active Tier-1 Guards against a single round input deterministically.
 */
function evaluateGuards({ activeGuards, manifest, input, stateSummary = {}, lclSeqNo = 0 }) {
  const { effectiveCaps, pausedRoutes, quarantinedActors } = computeEffectiveConfig(activeGuards, manifest, lclSeqNo);
  const pausedSet = new Set(pausedRoutes);
  const quarantinedSet = new Set(quarantinedActors);

  // Quick structural checks for paused routes or quarantined actors
  const actor = input && (input.actor || input.trader || input.peer || input.sender || input.from);
  if (actor && quarantinedSet.has(String(actor))) {
    return {
      allowed: false,
      rejectedBy: 'quarantine_actor_guard',
      rejectReason: `actor_quarantined:${actor}`,
      effectiveCaps,
      pausedRoutes,
      quarantinedActors,
      opsUsed: 1,
    };
  }

  const inputRoutes = [];
  if (input && typeof input.route === 'string') inputRoutes.push(input.route);
  if (input && typeof input.chain === 'string') inputRoutes.push(input.chain);
  if (input && typeof input.pair === 'string') inputRoutes.push(input.pair);
  if (input && typeof input.assetIn === 'string') inputRoutes.push(input.assetIn);
  if (input && typeof input.assetOut === 'string') inputRoutes.push(input.assetOut);
  if (input && Array.isArray(input.hops)) {
    for (const h of input.hops) {
      if (typeof h === 'string') inputRoutes.push(h);
      else if (h && typeof h.pair === 'string') inputRoutes.push(h.pair);
      else if (h && typeof h.chain === 'string') inputRoutes.push(h.chain);
    }
  }

  for (const r of inputRoutes) {
    if (pausedSet.has(r)) {
      return {
        allowed: false,
        rejectedBy: 'pause_route_guard',
        rejectReason: `route_paused:${r}`,
        effectiveCaps,
        pausedRoutes,
        quarantinedActors,
        opsUsed: 1,
      };
    }
  }

  const sorted = [...(activeGuards || [])].sort((a, b) => (a.guardId < b.guardId ? -1 : a.guardId > b.guardId ? 1 : 0));
  const scope = { input: input || {}, state: stateSummary || {}, lclSeqNo };
  let totalOps = 0;

  for (const g of sorted) {
    if (lclSeqNo < g.activateAtLcl || lclSeqNo >= g.expiresAtLcl) continue;
    const rejectEffects = (g.effects || []).filter((e) => e.kind === 'REJECT_INPUT');
    if (rejectEffects.length === 0) continue;

    const budget = { ops: 0, maxOps: Math.min(Number(g.maxOps ?? 500), MAX_ALLOWED_OPS) };
    try {
      const matched = evalCondition(g.condition || { op: 'always' }, scope, budget);
      totalOps += budget.ops;
      if (matched) {
        return {
          allowed: false,
          rejectedBy: g.guardId,
          rejectReason: rejectEffects[0].reason,
          effectiveCaps,
          pausedRoutes,
          quarantinedActors,
          opsUsed: totalOps,
        };
      }
    } catch (err) {
      totalOps += budget.ops;
      if (err instanceof GuardFuelExhaustedError) {
        // Fail-closed on fuel exhaustion
        return {
          allowed: false,
          rejectedBy: g.guardId,
          rejectReason: 'guard_fuel_exhausted',
          effectiveCaps,
          pausedRoutes,
          quarantinedActors,
          opsUsed: totalOps,
        };
      }
      throw err;
    }
  }

  return {
    allowed: true,
    rejectedBy: null,
    rejectReason: null,
    effectiveCaps,
    pausedRoutes,
    quarantinedActors,
    opsUsed: totalOps,
  };
}

module.exports = {
  MAX_CONDITION_DEPTH,
  MAX_CONDITION_NODES,
  MAX_ALLOWED_OPS,
  ALLOWED_EFFECT_KINDS,
  ALLOWED_OPS,
  MonotonicSafetyViolationError,
  GuardFuelExhaustedError,
  validateGuardSpec,
  computeEffectiveConfig,
  evaluateGuards,
};
