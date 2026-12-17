'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { defineEverWatchManifest } = require('../sdk/manifest');
const {
  MonotonicSafetyViolationError,
  validateGuardSpec,
  evaluateGuards,
  computeEffectiveConfig,
} = require('../sdk/guard-vm');

const SAMPLE_MANIFEST = defineEverWatchManifest({
  appId: 'superdex-test',
  version: '0.1.0',
  custodyMode: 'zero_admin_vault',
  watcherQuorumPubKeyHex: 'a'.repeat(64),
  unlFused: true,
  protectedPaths: ['src/crypto/frost.js'],
  numericCaps: {
    maxHourlyOutflowBps: { baseline: '2000', direction: 'lower_only', min: '0' },
    minConfirmations: { baseline: '6', direction: 'raise_only', max: '144' },
  },
  routes: ['EVR/XAH', 'BTC/RLUSD', 'ADA'],
  invariants: [{ id: 'solvency', description: 'vault >= liab', severity: 'critical' }],
  maxGuardTtlRounds: 500,
  minPatchWatchers: 5,
});

test('Guard VM accepts strictly monotonic tightening guards and blocks matching exploit inputs', () => {
  const guard = {
    guardId: 'g-tighten-1',
    activateAtLcl: 10,
    expiresAtLcl: 110,
    maxOps: 300,
    condition: {
      op: 'or',
      args: [
        { op: 'lte_bigint', field: 'input.amountIn', value: '0' },
        { op: 'has_proto_key' },
      ],
    },
    effects: [
      { kind: 'REJECT_INPUT', reason: 'negative_or_proto_blocked' },
      { kind: 'PAUSE_ROUTE', route: 'ADA' },
      { kind: 'TIGHTEN_CAP', capName: 'maxHourlyOutflowBps', newValue: '100' },
      { kind: 'TIGHTEN_CAP', capName: 'minConfirmations', newValue: '12' },
      { kind: 'QUARANTINE_ACTOR', actorId: 'bad-actor' },
    ],
  };

  assert.equal(validateGuardSpec(guard, SAMPLE_MANIFEST), true);

  // Active at round 15: blocks negative input, proto payload, paused ADA route, and quarantined actor
  const negRes = evaluateGuards({ activeGuards: [guard], manifest: SAMPLE_MANIFEST, input: { amountIn: '-5', pair: 'BTC/RLUSD' }, lclSeqNo: 15 });
  assert.equal(negRes.allowed, false);
  assert.equal(negRes.rejectReason, 'negative_or_proto_blocked');
  assert.equal(negRes.effectiveCaps.maxHourlyOutflowBps, '100');
  assert.equal(negRes.effectiveCaps.minConfirmations, '12');

  const protoInput = JSON.parse('{"amountIn":"100","meta":{"__proto__":{"admin":true}}}');
  const protoRes = evaluateGuards({ activeGuards: [guard], manifest: SAMPLE_MANIFEST, input: protoInput, lclSeqNo: 15 });
  assert.equal(protoRes.allowed, false);

  const adaRes = evaluateGuards({ activeGuards: [guard], manifest: SAMPLE_MANIFEST, input: { amountIn: '100', chain: 'ADA' }, lclSeqNo: 15 });
  assert.equal(adaRes.allowed, false);
  assert.equal(adaRes.rejectReason, 'route_paused:ADA');

  const actorRes = evaluateGuards({ activeGuards: [guard], manifest: SAMPLE_MANIFEST, input: { amountIn: '100', trader: 'bad-actor' }, lclSeqNo: 15 });
  assert.equal(actorRes.allowed, false);
  assert.equal(actorRes.rejectReason, 'actor_quarantined:bad-actor');

  // Healthy BTC/RLUSD trade passes cleanly
  const cleanRes = evaluateGuards({ activeGuards: [guard], manifest: SAMPLE_MANIFEST, input: { amountIn: '500', pair: 'BTC/RLUSD', trader: 'alice' }, lclSeqNo: 15 });
  assert.equal(cleanRes.allowed, true);

  // Automatic expiry at lclSeqNo === 110 restores baseline caps and unpauses ADA
  const expiredCfg = computeEffectiveConfig([guard], SAMPLE_MANIFEST, 110);
  assert.equal(expiredCfg.effectiveCaps.maxHourlyOutflowBps, '2000');
  assert.equal(expiredCfg.effectiveCaps.minConfirmations, '6');
  assert.deepEqual(expiredCfg.pausedRoutes, []);
});

test('Guard VM rejects non-monotonic cap loosening, forbidden effects, undeclared routes, and excessive TTL', () => {
  // Attempt to raise lower_only outflow cap (3000 > baseline 2000)
  assert.throws(
    () => validateGuardSpec({
      guardId: 'g-loosen-outflow',
      activateAtLcl: 10,
      expiresAtLcl: 50,
      effects: [{ kind: 'TIGHTEN_CAP', capName: 'maxHourlyOutflowBps', newValue: '3000' }],
    }, SAMPLE_MANIFEST),
    MonotonicSafetyViolationError
  );

  // Attempt to lower raise_only minConfirmations (2 < baseline 6)
  assert.throws(
    () => validateGuardSpec({
      guardId: 'g-loosen-conf',
      activateAtLcl: 10,
      expiresAtLcl: 50,
      effects: [{ kind: 'TIGHTEN_CAP', capName: 'minConfirmations', newValue: '2' }],
    }, SAMPLE_MANIFEST),
    MonotonicSafetyViolationError
  );

  // Attempt forbidden mutation effect
  assert.throws(
    () => validateGuardSpec({
      guardId: 'g-mint',
      activateAtLcl: 10,
      expiresAtLcl: 50,
      effects: [{ kind: 'MUTATE_BALANCE', trader: 'hacker', delta: '999999' }],
    }, SAMPLE_MANIFEST),
    MonotonicSafetyViolationError
  );

  // Attempt undeclared route
  assert.throws(
    () => validateGuardSpec({
      guardId: 'g-bad-route',
      activateAtLcl: 10,
      expiresAtLcl: 50,
      effects: [{ kind: 'PAUSE_ROUTE', route: 'UNDECLARED_CHAIN' }],
    }, SAMPLE_MANIFEST),
    MonotonicSafetyViolationError
  );

  // Attempt TTL > maxGuardTtlRounds (500)
  assert.throws(
    () => validateGuardSpec({
      guardId: 'g-forever',
      activateAtLcl: 10,
      expiresAtLcl: 99999,
      effects: [{ kind: 'PAUSE_ROUTE', route: 'ADA' }],
    }, SAMPLE_MANIFEST),
    MonotonicSafetyViolationError
  );
});

test('Guard VM fails closed when instruction fuel (maxOps) is exhausted', () => {
  const lowFuelGuard = {
    guardId: 'g-low-fuel',
    activateAtLcl: 1,
    expiresAtLcl: 100,
    maxOps: 3,
    condition: {
      op: 'and',
      args: [
        { op: 'eq', field: 'input.a', value: 1 },
        { op: 'eq', field: 'input.b', value: 2 },
        { op: 'eq', field: 'input.c', value: 3 },
        { op: 'eq', field: 'input.d', value: 4 },
      ],
    },
    effects: [{ kind: 'REJECT_INPUT', reason: 'matched' }],
  };
  assert.equal(validateGuardSpec(lowFuelGuard, SAMPLE_MANIFEST), true);
  const res = evaluateGuards({
    activeGuards: [lowFuelGuard],
    manifest: SAMPLE_MANIFEST,
    input: { a: 1, b: 2, c: 3, d: 4 },
    lclSeqNo: 10,
  });
  assert.equal(res.allowed, false);
  assert.equal(res.rejectReason, 'guard_fuel_exhausted');
});
