'use strict';

const { sha256Hex, canonicalStringify } = require('../core/canonical');
const { compileGuardSpecToWasm, compileSwapKernelWasm } = require('../wasm');

/**
 * Produces a lightweight deterministic unified diff string for auditability.
 */
function buildUnifiedDiff(relPath, beforeText, afterText) {
  const beforeLines = String(beforeText || '').split(/\r?\n/);
  const afterLines = String(afterText || '').split(/\r?\n/);
  const out = [`--- a/${relPath}`, `+++ b/${relPath}`];
  const maxLen = Math.max(beforeLines.length, afterLines.length);
  for (let i = 0; i < maxLen; i++) {
    const b = beforeLines[i];
    const a = afterLines[i];
    if (b === a) continue;
    if (b !== undefined) out.push(`-L${i + 1}: ${b}`);
    if (a !== undefined) out.push(`+L${i + 1}: ${a}`);
  }
  return out.join('\n');
}

/**
 * Engine A — Deterministic Offline Rule & AST Patch Synthesizer (<50ms, zero external API keys).
 *
 * Inspects a captured `ReproducerBundle` + target source files + manifest and synthesizes:
 *   1. An immediate Tier-1 Guard Spec (monotonic containment within 1 consensus round)
 *   2. A Tier-3 Source Code Patch (`patchFiles` + `diff` + `patchId`) covering concrete
 *      exploit classes with Gate-1-compliant pure deterministic guards.
 */
class DeterministicAstSynthesizer {
  constructor() {
    this.engineName = 'deterministic_ast_v1';
  }

  synthesizeTier1Guard({ reproducerBundle, manifest, currentLcl = 0 }) {
    const ttl = Math.min(200, Number(manifest.maxGuardTtlRounds || 200));
    const activateAtLcl = Number(currentLcl) + 1;
    const expiresAtLcl = activateAtLcl + ttl;
    const cat = reproducerBundle.faultCategory || reproducerBundle.violatedInvariant || 'generic_exploit';
    const inputs = reproducerBundle.userInputs || [];
    const firstInput = inputs[0] || {};
    const guardId = `guard-${sha256Hex(canonicalStringify({ bundleId: reproducerBundle.bundleId, cat, activateAtLcl })).slice(0, 12)}`;

    if (cat === 'missing_bigint_bounds_or_negative_amount' || cat === 'solvency_violation') {
      const effects = [
        { kind: 'REJECT_INPUT', reason: 'everwatch_tier1_invalid_amount_or_slip_exploit' },
      ];
      const badRoute = firstInput.route || firstInput.pair || firstInput.chain || (firstInput.hops && firstInput.hops[0]);
      if (badRoute && manifest.routes.includes(badRoute)) {
        effects.push({ kind: 'PAUSE_ROUTE', route: badRoute });
      }
      if (manifest.numericCaps && manifest.numericCaps.maxHourlyOutflowBps) {
        const cap = manifest.numericCaps.maxHourlyOutflowBps;
        const tightened = BigInt(cap.baseline) > 100n ? '100' : (BigInt(cap.baseline) - 1n).toString();
        const minAllowed = cap.min !== undefined ? BigInt(cap.min) : 0n;
        const finalVal = BigInt(tightened) >= minAllowed ? tightened : minAllowed.toString();
        if (BigInt(finalVal) < BigInt(cap.baseline)) {
          effects.push({ kind: 'TIGHTEN_CAP', capName: 'maxHourlyOutflowBps', newValue: finalVal });
        }
      }
      return {
        guardId,
        activateAtLcl,
        expiresAtLcl,
        maxOps: 400,
        condition: {
          op: 'or',
          args: [
            { op: 'lte_bigint', field: 'input.amountIn', value: '0' },
            { op: 'lt_bigint', field: 'input.minAmountOut', value: '0' },
            { op: 'gt_bigint', field: 'input.amountIn', value: '1000000000000000' },
          ],
        },
        effects,
      };
    }

    if (cat === 'untrusted_memo_or_proto_injection' || cat === 'trigger_parser_exploit') {
      return {
        guardId,
        activateAtLcl,
        expiresAtLcl,
        maxOps: 400,
        condition: {
          op: 'or',
          args: [
            { op: 'has_proto_key' },
            { op: 'field_len_gt', field: 'input.memo', value: 256 },
            { op: 'contains_substr', field: 'input.memo', value: '__proto__' },
          ],
        },
        effects: [
          { kind: 'REJECT_INPUT', reason: 'everwatch_tier1_malformed_trigger_or_proto_payload' },
        ],
      };
    }

    if (cat === 'unbounded_batch_or_channel_griefing' || cat === 'stream_channel_griefing') {
      const effects = [
        { kind: 'REJECT_INPUT', reason: 'everwatch_tier1_channel_griefing_rate_cap' },
      ];
      if (firstInput.peer || firstInput.actor) {
        effects.push({ kind: 'QUARANTINE_ACTOR', actorId: String(firstInput.peer || firstInput.actor) });
      }
      if (manifest.numericCaps && manifest.numericCaps.maxPacketsPerRound) {
        const cap = manifest.numericCaps.maxPacketsPerRound;
        const base = BigInt(cap.baseline);
        const target = base > 10n ? '10' : (base - 1n).toString();
        if (BigInt(target) < base) {
          effects.push({ kind: 'TIGHTEN_CAP', capName: 'maxPacketsPerRound', newValue: target });
        }
      }
      if (manifest.routes.includes('FX_VOLATILE_PAIR')) {
        effects.push({ kind: 'PAUSE_ROUTE', route: 'FX_VOLATILE_PAIR' });
      }
      return {
        guardId,
        activateAtLcl,
        expiresAtLcl,
        maxOps: 400,
        condition: {
          op: 'or',
          args: [
            { op: 'gt_bigint', field: 'input.packetCount', value: '10' },
            { op: 'gt_bigint', field: 'input.channelsRequested', value: '3' },
          ],
        },
        effects,
      };
    }

    if (cat === 'reorg_or_unconfirmed_l1_observation') {
      const effects = [
        { kind: 'REJECT_INPUT', reason: 'everwatch_tier1_unconfirmed_l1_reorg_guard' },
      ];
      if (manifest.numericCaps && manifest.numericCaps.minConfirmations) {
        const cap = manifest.numericCaps.minConfirmations;
        const raised = (BigInt(cap.baseline) + 6n).toString();
        effects.push({ kind: 'TIGHTEN_CAP', capName: 'minConfirmations', newValue: raised });
      }
      return {
        guardId,
        activateAtLcl,
        expiresAtLcl,
        maxOps: 300,
        condition: { op: 'lt_bigint', field: 'input.confirmations', value: '6' },
        effects,
      };
    }

    return {
      guardId,
      activateAtLcl,
      expiresAtLcl,
      maxOps: 300,
      condition: firstInput.action
        ? { op: 'eq', field: 'input.action', value: firstInput.action }
        : { op: 'always' },
      effects: [{ kind: 'REJECT_INPUT', reason: `everwatch_tier1_blocked_${cat}` }],
    };
  }

  /**
   * Synthesizes a Gate-1-compliant Tier-3 source-code patch for known vulnerability
   * patterns by rewriting the vulnerable guard point in target source files.
   */
  synthesizeTier3Patch({ reproducerBundle, targetSourceFiles, manifest }) {
    const cat = reproducerBundle.faultCategory || reproducerBundle.violatedInvariant;
    const protectedSet = new Set(manifest?.protectedPaths || []);
    const patchFiles = {};
    const diffs = [];
    let strategy = null;

    for (const [relPath, originalSrc] of Object.entries(targetSourceFiles || {})) {
      if (protectedSet.has(relPath)) continue;
      let patchedSrc = originalSrc;

      if (
        (cat === 'missing_bigint_bounds_or_negative_amount' || cat === 'solvency_violation') &&
        originalSrc.includes('// EVERWATCH_VULN:UNCHECKED_AMOUNT')
      ) {
        strategy = 'inject_strict_bigint_positivity_and_solvency_guard';
        patchedSrc = originalSrc.replace(
          '// EVERWATCH_VULN:UNCHECKED_AMOUNT',
          [
            '// EVERWATCH_PATCH:STRICT_BIGINT_BOUNDS_AND_SOLVENCY',
            'if (amountIn <= 0n) { rejectedCount += 1; continue; }',
            'if (minOut < 0n) { rejectedCount += 1; continue; }',
            'const availablePoolOut = BigInt(state.pools[pair].reserveOut);',
            'if (amountOut <= 0n || amountOut >= availablePoolOut) { rejectedCount += 1; continue; }',
          ].join('\n    ')
        );
      } else if (
        (cat === 'untrusted_memo_or_proto_injection' || cat === 'trigger_parser_exploit') &&
        originalSrc.includes('// EVERWATCH_VULN:UNSAFE_TRIGGER_MEMO')
      ) {
        strategy = 'inject_proto_pollution_and_memo_bounds_sanitizer';
        patchedSrc = originalSrc.replace(
          '// EVERWATCH_VULN:UNSAFE_TRIGGER_MEMO',
          [
            '// EVERWATCH_PATCH:SAFE_TRIGGER_MEMO_SANITIZER',
            'if (typeof inp.memo !== "string" || inp.memo.length === 0 || inp.memo.length > 256) { rejectedCount += 1; continue; }',
            'if (inp.memo.includes("__proto__") || inp.memo.includes("constructor") || inp.memo.includes("prototype")) { rejectedCount += 1; continue; }',
            'if (!/^SMESH1:[A-Z0-9_-]{1,32}:[a-zA-Z0-9_-]{1,64}$/.test(inp.memo)) { rejectedCount += 1; continue; }',
          ].join('\n    ')
        );
      } else if (
        (cat === 'unbounded_batch_or_channel_griefing' || cat === 'stream_channel_griefing') &&
        originalSrc.includes('// EVERWATCH_VULN:UNBOUNDED_CHANNEL_BATCH')
      ) {
        strategy = 'inject_channel_reserve_and_packet_rate_cap';
        patchedSrc = originalSrc.replace(
          '// EVERWATCH_VULN:UNBOUNDED_CHANNEL_BATCH',
          [
            '// EVERWATCH_PATCH:BOUNDED_CHANNEL_RESERVE_AND_RATE',
            'const pktCount = Number(inp.packetCount || 1);',
            'if (!Number.isInteger(pktCount) || pktCount < 1 || pktCount > 10) { rejectedCount += 1; continue; }',
            'if (Number(inp.channelsRequested || 0) > 3 || Object.keys(state.channels).length >= 3) { rejectedCount += 1; continue; }',
          ].join('\n    ')
        );
      } else if (
        cat === 'reorg_or_unconfirmed_l1_observation' &&
        originalSrc.includes('// EVERWATCH_VULN:UNCONFIRMED_REORG')
      ) {
        strategy = 'inject_min_confirmations_and_parent_hash_check';
        patchedSrc = originalSrc.replace(
          '// EVERWATCH_VULN:UNCONFIRMED_REORG',
          [
            '// EVERWATCH_PATCH:MIN_CONFIRMATIONS_AND_REORG_GUARD',
            'if (Number(inp.confirmations || 0) < 6) { rejectedCount += 1; continue; }',
            'if (state.lastBlockHash && inp.prevHash && inp.prevHash !== state.lastBlockHash) { rejectedCount += 1; continue; }',
          ].join('\n    ')
        );
      }

      if (patchedSrc !== originalSrc) {
        patchFiles[relPath] = patchedSrc;
        diffs.push(buildUnifiedDiff(relPath, originalSrc, patchedSrc));
      }
    }

    if (Object.keys(patchFiles).length === 0) {
      return {
        ok: false,
        engine: this.engineName,
        error: `no_deterministic_repair_pattern_for:${cat}`,
      };
    }

    const patchId = `patch-${sha256Hex(canonicalStringify({ bundleId: reproducerBundle.bundleId, patchFiles })).slice(0, 12)}`;
    return {
      ok: true,
      engine: this.engineName,
      patchId,
      strategy,
      patchFiles,
      unifiedDiff: diffs.join('\n'),
      rationale: `Deterministic AST repair (${strategy}) addressing ${cat} from PoV ${reproducerBundle.bundleId}`,
    };
  }

  /**
   * Synthesizes a Tier-1 Guard spec AND compiles it into a deterministic, fuel-metered
   * WebAssembly binary (`guard.wasm`) ready for FROST co-signing inside `GUARD_CERT`.
   */
  synthesizeWasmGuard({ reproducerBundle, manifest, currentLcl = 0, maxFuel = 2000 }) {
    const guardSpec = this.synthesizeTier1Guard({ reproducerBundle, manifest, currentLcl });
    const compiled = compileGuardSpecToWasm(guardSpec, manifest, { maxFuel });
    return {
      ok: true,
      engine: `${this.engineName}_wasm`,
      guardSpec,
      wasmBytes: compiled.wasmBytes,
      wasmGuardBase64: compiled.wasmBase64,
      wasmGuardSha256: compiled.sha256,
      outflowCapBps: compiled.outflowCapBps,
      pausedRouteMask: compiled.pausedRouteMask,
    };
  }

  /**
   * Synthesizes a deterministic patched WebAssembly Tier-3 execution kernel (`kernel.wasm`)
   * addressing negative-amount / solvency vulnerabilities for zero-downtime `post_exec.sh` hot-swap.
   */
  synthesizeWasmKernelPatch({ reproducerBundle, bundleFileName = 'kernel.wasm', maxFuel = 2000 }) {
    const cat = reproducerBundle.faultCategory || reproducerBundle.violatedInvariant || 'solvency_violation';
    const compiled = compileSwapKernelWasm({ patched: true, maxFuel });
    const patchFiles = {
      [bundleFileName]: compiled.wasmBytes,
    };
    const patchId = `patch-wasm-${sha256Hex(canonicalStringify({
      bundleId: reproducerBundle.bundleId,
      bundleFileName,
      wasmSha256: compiled.sha256,
    })).slice(0, 12)}`;

    return {
      ok: true,
      engine: `${this.engineName}_wasm_kernel`,
      patchId,
      strategy: 'compile_deterministic_wasm_v2_solvency_kernel',
      bundleFileName,
      wasmBytes: compiled.wasmBytes,
      bundleBase64: compiled.wasmBase64,
      bundleSha256: compiled.sha256,
      kernelVersion: compiled.version,
      patchFiles,
      rationale: `Compiled deterministic Wasm v2 swap kernel (sha256=${compiled.sha256.slice(0, 16)}) addressing ${cat}`,
    };
  }
}

/**
 * Engine B — Pluggable AI / LLM Cyber Reasoning Engine (modeled on DARPA AIxCC Buttercup).
 *
 * Strictly executed OFF-CONSENSUS per Watcher node. Accepts a custom `transportFn` (for tests
 * or local models) or an HTTP endpoint + API key (`gemini` / `openai` / `custom`), validates
 * returned structured patch proposals, and automatically falls back to `DeterministicAstSynthesizer`
 * when offline or unconfigured.
 */
class LlmCrsSynthesizer {
  constructor({
    provider = 'gemini',
    model = 'gemini-2.5-pro',
    endpoint = null,
    apiKey = null,
    transportFn = null,
    fallback = new DeterministicAstSynthesizer(),
  } = {}) {
    this.provider = provider;
    this.model = model;
    this.endpoint = endpoint;
    this.apiKey = apiKey;
    this.transportFn = transportFn;
    this.fallback = fallback;
    this.engineName = `llm_crs_${provider}`;
  }

  buildCrsPrompt({ reproducerBundle, targetSourceFiles, manifest }) {
    return [
      'You are an autonomous EverWatch Cyber Reasoning System (CRS) patch synthesizer.',
      'Produce ONLY a minimal, deterministic, zero-I/O JavaScript patch as JSON: { "patchFiles": { "<relPath>": "<fullFileContent>" }, "rationale": "..." }.',
      `Target App: ${manifest.appId} (${manifest.custodyMode})`,
      `Protected Paths (NEVER TOUCH): ${JSON.stringify(manifest.protectedPaths)}`,
      `Violated Invariant: ${reproducerBundle.violatedInvariant} (${reproducerBundle.faultCategory})`,
      `PoV Inputs: ${canonicalStringify(reproducerBundle.userInputs)}`,
      `Files: ${JSON.stringify(Object.keys(targetSourceFiles || {}))}`,
    ].join('\n');
  }

  synthesizeTier1Guard(args) {
    return this.fallback.synthesizeTier1Guard(args);
  }

  async synthesizeTier3Patch({ reproducerBundle, targetSourceFiles, manifest }) {
    const prompt = this.buildCrsPrompt({ reproducerBundle, targetSourceFiles, manifest });

    if (typeof this.transportFn === 'function') {
      try {
        const raw = await this.transportFn({
          provider: this.provider,
          model: this.model,
          prompt,
          reproducerBundle,
          targetSourceFiles,
          manifest,
        });
        if (raw && raw.patchFiles && typeof raw.patchFiles === 'object' && Object.keys(raw.patchFiles).length > 0) {
          const diffs = Object.entries(raw.patchFiles).map(([rel, nextSrc]) =>
            buildUnifiedDiff(rel, (targetSourceFiles || {})[rel] || '', nextSrc)
          );
          const patchId = `patch-${sha256Hex(canonicalStringify({ bundleId: reproducerBundle.bundleId, patchFiles: raw.patchFiles })).slice(0, 12)}`;
          return {
            ok: true,
            engine: this.engineName,
            patchId,
            strategy: raw.strategy || 'llm_crs_synthesis',
            patchFiles: raw.patchFiles,
            unifiedDiff: diffs.join('\n'),
            rationale: raw.rationale || 'LLM CRS synthesized minimal patch',
          };
        }
      } catch {
        // Fall through to deterministic AST synthesizer
      }
    }

    // Offline / unconfigured fallback
    const fb = this.fallback.synthesizeTier3Patch({ reproducerBundle, targetSourceFiles, manifest });
    return {
      ...fb,
      fallbackUsed: true,
    };
  }
}

module.exports = {
  buildUnifiedDiff,
  DeterministicAstSynthesizer,
  LlmCrsSynthesizer,
};
