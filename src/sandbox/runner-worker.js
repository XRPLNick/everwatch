'use strict';

/**
 * Isolated OS-Permission Sandbox Worker (`runner-worker.js`).
 *
 * ZERO external npm dependencies! Uses only Node core `fs`, `path`, `crypto`.
 * Executed strictly under:
 *   `node --permission --allow-fs-read=<sandboxReal>,<workerDirReal> --allow-fs-write=<scratchReal> --max-old-space-size=<mb> runner-worker.js <specPath>`
 *
 * Executes Gates 2, 3, and 4 independently:
 *   - Gate 2: PoV Exploit Neutralization (unpatched MUST fail; patched MUST neutralize & pass invariants)
 *   - Gate 3: Live Shadow Traffic Replay (replays historical clean rounds on patched code)
 *   - Gate 4: Target Regression Suite
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function canonicalStringify(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) throw new TypeError(`Non-finite number in sandbox state: ${value}`);
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (t === 'bigint') throw new TypeError('Raw BigInt forbidden in sandbox state');
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(',')}]`;
  if (t === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
  }
  throw new TypeError(`Unsupported type: ${t}`);
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function deepClone(obj) {
  return JSON.parse(canonicalStringify(obj));
}

function runSingleRoundSafe(mod, preState, roundPayload) {
  const state = deepClone(preState);
  try {
    const res = mod.executeRound(state, deepClone(roundPayload));
    const postState = res && res.state ? res.state : state;
    const inv = typeof mod.checkInvariants === 'function'
      ? mod.checkInvariants(postState, res)
      : { ok: true, violations: [] };
    return {
      threw: false,
      error: null,
      result: res,
      postState,
      invariants: inv,
      postStateHash: sha256Hex(canonicalStringify(postState)),
    };
  } catch (err) {
    return {
      threw: true,
      error: err && err.message ? err.message : String(err),
      errorCode: err && err.code ? err.code : null,
      result: null,
      postState: null,
      invariants: { ok: false, violations: [{ id: 'unhandled_exception', detail: err && err.message ? err.message : String(err) }] },
      postStateHash: null,
    };
  }
}

function main() {
  const specPath = process.argv[2];
  if (!specPath) {
    process.stderr.write('Missing sandbox spec path\n');
    process.exit(2);
  }

  // Self-verify Node --permission kernel/V8 isolation boundary
  const permActive = Boolean(process.permission && typeof process.permission.has === 'function');
  const netBlocked = permActive ? !process.permission.has('net') : false;
  const childBlocked = permActive ? !process.permission.has('child') : false;
  const workerBlocked = permActive ? !process.permission.has('worker') : false;

  const spec = JSON.parse(fs.readFileSync(specPath, 'utf8'));
  const outputPath = spec.outputPath;

  if (!permActive || !netBlocked || !childBlocked || !workerBlocked) {
    const failReport = {
      ok: false,
      gatesPassed: 1,
      failedGate: 'sandbox_permission_boundary',
      reason: 'Node --permission sandbox boundary is not properly enforced',
      sandboxBoundary: { permActive, netBlocked, childBlocked, workerBlocked },
    };
    fs.writeFileSync(outputPath, JSON.stringify(failReport, null, 2));
    process.exit(1);
  }

  const unpatchedMod = require(spec.unpatchedEntry);
  const patchedMod = require(spec.patchedEntry);

  const bundle = spec.reproducerBundle;
  const povRoundPayload = {
    lclSeqNo: bundle.lclSeqNo,
    timestampMs: bundle.timestampMs,
    userInputs: bundle.userInputs || [],
    nplObservations: bundle.nplObservations || [],
  };

  // -------------------------------------------------------------------------
  // GATE 2: PoV Exploit Neutralization
  // -------------------------------------------------------------------------
  const unpatchedRun = runSingleRoundSafe(unpatchedMod, bundle.preStateSnapshot, povRoundPayload);
  const unpatchedReproduced = Boolean(unpatchedRun.threw || !unpatchedRun.invariants.ok);

  if (!unpatchedReproduced) {
    const report = {
      ok: false,
      gatesPassed: 1,
      failedGate: 'gate2_pov_not_reproduced_on_unpatched',
      reason: 'Unpatched target did not fail or violate invariants on ReproducerBundle',
      gateDetails: {
        gate2: { unpatchedReproduced: false, unpatchedInvariants: unpatchedRun.invariants },
      },
    };
    fs.writeFileSync(outputPath, JSON.stringify(report, null, 2));
    process.exit(0);
  }

  const patchedPovRun = runSingleRoundSafe(patchedMod, bundle.preStateSnapshot, povRoundPayload);
  if (patchedPovRun.threw || !patchedPovRun.invariants.ok) {
    const report = {
      ok: false,
      gatesPassed: 1,
      failedGate: 'gate2_patch_failed_pov',
      reason: patchedPovRun.threw
        ? `Patched target threw on PoV: ${patchedPovRun.error}`
        : `Patched target still violated invariants on PoV: ${JSON.stringify(patchedPovRun.invariants.violations)}`,
      gateDetails: {
        gate2: {
          unpatchedReproduced: true,
          patchedThrew: patchedPovRun.threw,
          patchedError: patchedPovRun.error,
          patchedErrorCode: patchedPovRun.errorCode,
          patchedInvariants: patchedPovRun.invariants,
        },
      },
    };
    fs.writeFileSync(outputPath, JSON.stringify(report, null, 2));
    process.exit(0);
  }

  // -------------------------------------------------------------------------
  // GATE 3: Live Shadow Traffic Replay
  // -------------------------------------------------------------------------
  const shadowHistory = Array.isArray(bundle.shadowHistory) ? bundle.shadowHistory : [];
  const shadowHashes = [];
  const maxRoundMs = Number(spec.maxRoundMs || 1500);
  let slowestRoundMs = 0;

  for (let i = 0; i < shadowHistory.length; i++) {
    const hist = shadowHistory[i];
    const t0 = process.hrtime.bigint();
    const run = runSingleRoundSafe(patchedMod, hist.preStateSnapshot, {
      lclSeqNo: hist.lclSeqNo,
      timestampMs: hist.timestampMs,
      userInputs: hist.userInputs || [],
      nplObservations: hist.nplObservations || [],
    });
    const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
    if (elapsedMs > slowestRoundMs) slowestRoundMs = elapsedMs;

    if (run.threw || !run.invariants.ok) {
      const report = {
        ok: false,
        gatesPassed: 2,
        failedGate: 'gate3_shadow_replay_failed',
        reason: `Shadow replay failed at historical round ${hist.lclSeqNo}: ${run.error || JSON.stringify(run.invariants.violations)}`,
        gateDetails: {
          gate2: { ok: true, postPoVStateHash: patchedPovRun.postStateHash },
          gate3: { ok: false, failedAtLcl: hist.lclSeqNo, replayedCount: i },
        },
      };
      fs.writeFileSync(outputPath, JSON.stringify(report, null, 2));
      process.exit(0);
    }
    if (elapsedMs > maxRoundMs) {
      const report = {
        ok: false,
        gatesPassed: 2,
        failedGate: 'gate3_shadow_latency_budget_exceeded',
        reason: `Shadow round ${hist.lclSeqNo} took ${elapsedMs.toFixed(1)}ms > budget ${maxRoundMs}ms`,
      };
      fs.writeFileSync(outputPath, JSON.stringify(report, null, 2));
      process.exit(0);
    }
    if (hist.expectedPostStateHash && run.postStateHash !== hist.expectedPostStateHash) {
      const report = {
        ok: false,
        gatesPassed: 2,
        failedGate: 'gate3_shadow_state_regression',
        reason: `Patched code altered legitimate historical state at round ${hist.lclSeqNo}`,
        gateDetails: {
          gate3: {
            expected: hist.expectedPostStateHash,
            actual: run.postStateHash,
          },
        },
      };
      fs.writeFileSync(outputPath, JSON.stringify(report, null, 2));
      process.exit(0);
    }
    shadowHashes.push({ lclSeqNo: hist.lclSeqNo, postStateHash: run.postStateHash });
  }

  const postShadowStateHash = sha256Hex(canonicalStringify(shadowHashes));

  // -------------------------------------------------------------------------
  // GATE 4: Target Regression Suite
  // -------------------------------------------------------------------------
  let regressionCount = 0;
  if (spec.regressionEntry && fs.existsSync(spec.regressionEntry)) {
    const regMod = require(spec.regressionEntry);
    const runReg = typeof regMod === 'function' ? regMod : regMod.runRegressions;
    if (typeof runReg === 'function') {
      const regRes = runReg(patchedMod);
      if (!regRes || !regRes.ok) {
        const report = {
          ok: false,
          gatesPassed: 3,
          failedGate: 'gate4_regression_failed',
          reason: `Regression suite failed: ${JSON.stringify(regRes && regRes.failures ? regRes.failures : regRes)}`,
        };
        fs.writeFileSync(outputPath, JSON.stringify(report, null, 2));
        process.exit(0);
      }
      regressionCount = Number(regRes.passed || 0);
    }
  } else if (Array.isArray(spec.regressionVectors)) {
    for (const vec of spec.regressionVectors) {
      const run = runSingleRoundSafe(patchedMod, vec.preState, vec.roundInput);
      if (run.threw || !run.invariants.ok) {
        const report = {
          ok: false,
          gatesPassed: 3,
          failedGate: 'gate4_regression_vector_failed',
          reason: `Regression vector "${vec.name}" failed: ${run.error || JSON.stringify(run.invariants.violations)}`,
        };
        fs.writeFileSync(outputPath, JSON.stringify(report, null, 2));
        process.exit(0);
      }
      if (vec.expectRejected && (!run.result || !run.result.rejectedCount)) {
        const report = {
          ok: false,
          gatesPassed: 3,
          failedGate: 'gate4_regression_expectation_failed',
          reason: `Regression vector "${vec.name}" expected rejection`,
        };
        fs.writeFileSync(outputPath, JSON.stringify(report, null, 2));
        process.exit(0);
      }
      regressionCount += 1;
    }
  }

  const successReport = {
    ok: true,
    gatesPassed: 4,
    failedGate: null,
    sandboxBoundary: { permActive, netBlocked, childBlocked, workerBlocked },
    postPoVStateHash: patchedPovRun.postStateHash,
    postShadowStateHash,
    gateDetails: {
      gate2: {
        ok: true,
        unpatchedReproduced: true,
        unpatchedViolation: unpatchedRun.threw ? unpatchedRun.error : unpatchedRun.invariants.violations,
        postPoVStateHash: patchedPovRun.postStateHash,
      },
      gate3: {
        ok: true,
        replayedRounds: shadowHistory.length,
        slowestRoundMs: Number(slowestRoundMs.toFixed(2)),
        postShadowStateHash,
      },
      gate4: {
        ok: true,
        regressionCount,
      },
    },
  };
  fs.writeFileSync(outputPath, JSON.stringify(successReport, null, 2));
}

main();
