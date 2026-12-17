'use strict';

const crypto = require('crypto');
const { normalizeWasmBytes, auditCandidateWasmBinary } = require('./wasm-audit');

class WasmSecurityError extends Error {
  constructor(message, violations = []) {
    super(message);
    this.name = 'WasmSecurityError';
    this.code = 'wasm_security_violation';
    this.violations = violations;
  }
}

/**
 * Compiles and instantiates a verified deterministic WebAssembly binary inside
 * V8 with strictly ZERO host imports (`Object.create(null)`) and fuel-metered
 * export execution.
 */
function instantiateDeterministicWasm(wasmInput, { fuelLimit = 2000, audit = true, auditOptions = {} } = {}) {
  const bytes = normalizeWasmBytes(wasmInput);
  if (!bytes || bytes.length < 8) {
    throw new WasmSecurityError('Invalid or empty Wasm binary input');
  }

  let auditReport = null;
  if (audit !== false) {
    auditReport = auditCandidateWasmBinary(bytes, auditOptions);
    if (!auditReport.ok) {
      throw new WasmSecurityError(
        `Wasm Gate-1 binary audit failed: ${auditReport.violations.map((v) => `${v.code}:${v.detail}`).join('; ')}`,
        auditReport.violations
      );
    }
  }

  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
  const mod = new WebAssembly.Module(bytes);
  // Strictly empty import object: compiled binary has ZERO host capabilities!
  const instance = new WebAssembly.Instance(mod, Object.create(null));
  const exports = instance.exports;

  function getFuelRemaining() {
    if (exports.fuel_remaining && typeof exports.fuel_remaining.value === 'number') {
      return exports.fuel_remaining.value;
    }
    return null;
  }

  function resetFuel(limit = fuelLimit) {
    const cleanLimit = Math.max(1, Number(limit) | 0);
    if (typeof exports.reset_fuel === 'function') {
      exports.reset_fuel(cleanLimit);
    } else if (exports.fuel_remaining && typeof exports.fuel_remaining.value === 'number') {
      exports.fuel_remaining.value = cleanLimit;
    }
    return cleanLimit;
  }

  function callExport(fnName, args = [], fuel = fuelLimit) {
    const fn = exports[fnName];
    if (typeof fn !== 'function') {
      return {
        ok: false,
        trapped: false,
        fuelExhausted: false,
        error: `wasm_export_not_found:${fnName}`,
        result: null,
        fuelUsed: 0,
        fuelRemaining: getFuelRemaining(),
      };
    }

    const startFuel = resetFuel(fuel);
    try {
      const result = fn(...args);
      const afterFuel = getFuelRemaining();
      const fuelUsed = afterFuel !== null ? startFuel - afterFuel : 0;
      return {
        ok: true,
        trapped: false,
        fuelExhausted: false,
        error: null,
        result,
        fuelUsed,
        fuelRemaining: afterFuel,
      };
    } catch (err) {
      const afterFuel = getFuelRemaining();
      const fuelUsed = afterFuel !== null ? startFuel - afterFuel : startFuel;
      const fuelExhausted = afterFuel !== null && afterFuel <= 0;
      return {
        ok: false,
        trapped: true,
        fuelExhausted,
        error: err && err.message ? err.message : String(err),
        result: null,
        fuelUsed,
        fuelRemaining: afterFuel,
      };
    }
  }

  return {
    sha256,
    byteLength: bytes.length,
    auditReport,
    instance,
    exports,
    getFuelRemaining,
    resetFuel,
    callExport,
  };
}

module.exports = {
  WasmSecurityError,
  instantiateDeterministicWasm,
};
