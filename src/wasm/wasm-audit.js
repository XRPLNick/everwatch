'use strict';

const crypto = require('crypto');

/**
 * Gate 1 — Deterministic WebAssembly Binary Security & Consensus-Determinism Auditor.
 *
 * Parses W3C WebAssembly 1.0 MVP binaries section-by-section and walks function
 * bytecode instructions with exact immediate decoding (zero regex heuristics!).
 *
 * Strictly enforces:
 *   1. Valid `\0asm` v1 header, `WebAssembly.validate(bytes)`, and bounded size
 *   2. ZERO host imports (Import section id=2 must be absent or empty)
 *   3. ZERO Start section (id=8 forbidden; no implicit code execution on load)
 *   4. Bounded Memory only (maxPages <= maxMemoryPages; no unbounded/shared memory)
 *   5. ZERO floating-point types (`f32`/`f64`), float opcodes, SIMD (`0xfd`),
 *      threads/atomics (`0xfe`), saturating/bulk extensions (`0xfc`), or `memory.grow` (`0x40`)
 *   6. Inline instruction-fuel metering (`fuel_remaining` mutable i32 global export,
 *      `reset_fuel` function export, and fuel-decrement + `unreachable` trap instructions)
 */

const FORBIDDEN_VALTYPES = new Set([0x7d, 0x7c, 0x7b]); // f32, f64, v128

const FORBIDDEN_FLOAT_OPCODES = new Set([
  0x2a, 0x2b, // f32.load, f64.load
  0x38, 0x39, // f32.store, f64.store
  0x43, 0x44, // f32.const, f64.const
  // f32 & f64 comparisons (0x5b..0x66)
  0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
  // f32 & f64 arithmetic (0x8b..0xa6)
  0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
  0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6,
  // float truncations & conversions (0xa8..0xaf, 0xb2..0xbf)
  0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
  0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
]);

function normalizeWasmBytes(input) {
  if (Buffer.isBuffer(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  if (input instanceof Uint8Array) return input;
  if (typeof input === 'string') {
    const buf = Buffer.from(input, 'base64');
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  if (input && typeof input === 'object' && input.encoding === 'base64' && typeof input.data === 'string') {
    const buf = Buffer.from(input.data, 'base64');
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  return null;
}

class BinaryReader {
  constructor(bytes, start = 0, end = bytes.length) {
    this.bytes = bytes;
    this.pos = start;
    this.end = end;
  }

  remaining() {
    return this.end - this.pos;
  }

  readByte() {
    if (this.pos >= this.end) throw new Error('unexpected_eof');
    return this.bytes[this.pos++];
  }

  readBytes(len) {
    if (len < 0 || this.pos + len > this.end) throw new Error('unexpected_eof');
    const slice = this.bytes.subarray(this.pos, this.pos + len);
    this.pos += len;
    return slice;
  }

  readU32Leb() {
    let result = 0;
    let shift = 0;
    for (let i = 0; i < 5; i++) {
      const byte = this.readByte();
      result |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) return result >>> 0;
      shift += 7;
    }
    throw new Error('u32_leb_overflow');
  }

  readS32Leb() {
    let result = 0;
    let shift = 0;
    let byte = 0;
    for (let i = 0; i < 5; i++) {
      byte = this.readByte();
      result |= (byte & 0x7f) << shift;
      shift += 7;
      if ((byte & 0x80) === 0) break;
      if (i === 4) throw new Error('s32_leb_overflow');
    }
    if (shift < 32 && (byte & 0x40) !== 0) {
      result |= (~0 << shift);
    }
    return result | 0;
  }

  readS64Leb() {
    let result = 0n;
    let shift = 0n;
    let byte = 0;
    for (let i = 0; i < 10; i++) {
      byte = this.readByte();
      result |= BigInt(byte & 0x7f) << shift;
      shift += 7n;
      if ((byte & 0x80) === 0) break;
      if (i === 9) throw new Error('s64_leb_overflow');
    }
    if (shift < 64n && (byte & 0x40) !== 0) {
      result |= (~0n << shift);
    }
    return result;
  }

  readStr() {
    const len = this.readU32Leb();
    return Buffer.from(this.readBytes(len)).toString('utf8');
  }
}

/**
 * Walks a Wasm instruction sequence up to its terminating `0x0b` (`end`) at depth 0,
 * checking every opcode against the determinism/security allowlist and tracking fuel usage.
 */
function walkExpression(reader, violations, fileLabel, tracker) {
  let depth = 0;
  while (reader.remaining() > 0) {
    const op = reader.readByte();

    if (op === 0x0b) {
      // end
      if (depth === 0) return;
      depth -= 1;
      continue;
    }

    if (op === 0x00) {
      tracker.hasUnreachable = true;
      continue;
    }

    if (op === 0x02 || op === 0x03 || op === 0x04) {
      // block, loop, if
      if (op === 0x03) tracker.hasLoop = true;
      depth += 1;
      const bt = reader.readByte();
      if (FORBIDDEN_VALTYPES.has(bt)) {
        violations.push({
          file: fileLabel,
          code: 'forbidden_float_blocktype',
          detail: `Forbidden floating-point/SIMD block type 0x${bt.toString(16)}`,
        });
      }
      continue;
    }

    if (op === 0x05) {
      // else
      continue;
    }

    if (FORBIDDEN_FLOAT_OPCODES.has(op)) {
      violations.push({
        file: fileLabel,
        code: 'forbidden_float_opcode',
        detail: `Forbidden non-deterministic float opcode 0x${op.toString(16)}`,
      });
      // Advance over known immediate bytes so parsing continues cleanly
      if (op === 0x43) reader.readBytes(4);
      else if (op === 0x44) reader.readBytes(8);
      else if (op === 0x2a || op === 0x2b || op === 0x38 || op === 0x39) {
        reader.readU32Leb();
        reader.readU32Leb();
      }
      continue;
    }

    if (op === 0x40) {
      // memory.grow
      reader.readByte();
      violations.push({
        file: fileLabel,
        code: 'forbidden_memory_grow',
        detail: 'Forbidden memory.grow opcode (0x40); dynamic memory allocation disallowed',
      });
      continue;
    }

    if (op === 0xfc || op === 0xfd || op === 0xfe) {
      const code = op === 0xfd ? 'forbidden_simd_opcode' : op === 0xfe ? 'forbidden_threads_opcode' : 'forbidden_extended_opcode';
      violations.push({
        file: fileLabel,
        code,
        detail: `Forbidden Wasm prefix opcode 0x${op.toString(16)}`,
      });
      // Stop walking this body since extended prefix immediate shapes vary
      return;
    }

    // Immediate decoding for remaining valid MVP integer & control opcodes
    if (op === 0x0c || op === 0x0d || op === 0x10 || op === 0x20 || op === 0x21 || op === 0x22 || op === 0x23) {
      reader.readU32Leb();
    } else if (op === 0x24) {
      const globalIdx = reader.readU32Leb();
      tracker.globalSetIndices.add(globalIdx);
    } else if (op === 0x0e) {
      // br_table
      const count = reader.readU32Leb();
      for (let i = 0; i < count; i++) reader.readU32Leb();
      reader.readU32Leb(); // default target
    } else if (op === 0x11) {
      // call_indirect
      reader.readU32Leb();
      reader.readByte();
    } else if (op >= 0x28 && op <= 0x3e) {
      // integer load/store (memarg: align, offset)
      reader.readU32Leb();
      reader.readU32Leb();
    } else if (op === 0x3f) {
      // memory.size
      reader.readByte();
    } else if (op === 0x41) {
      reader.readS32Leb();
    } else if (op === 0x42) {
      reader.readS64Leb();
    }
    // All other MVP integer arithmetic/comparison/control ops (0x01, 0x0f, 0x1a, 0x1b, 0x45..0x5a, 0x67..0x8a, 0xa7, 0xac..0xb1, 0xc0..0xc4) have zero immediates
  }
}

/**
 * Audits a candidate WebAssembly binary for Gate-1 security, zero-I/O isolation,
 * consensus determinism, and fuel metering compliance.
 */
function auditCandidateWasmBinary(
  wasmInput,
  { maxBytes = 65536, maxMemoryPages = 4, requireFuelMetering = true, fileLabel = 'module.wasm' } = {}
) {
  const violations = [];
  const bytes = normalizeWasmBytes(wasmInput);

  if (!bytes || bytes.length < 8) {
    return {
      ok: false,
      violations: [{ file: fileLabel, code: 'invalid_wasm_header', detail: 'Wasm binary missing or shorter than 8-byte header' }],
      stats: { byteLength: bytes ? bytes.length : 0, sha256: null, sectionCount: 0, functionCount: 0, exports: [], hasFuelMetering: false },
    };
  }

  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');

  if (bytes.length > maxBytes) {
    violations.push({
      file: fileLabel,
      code: 'wasm_size_exceeded',
      detail: `Wasm binary size ${bytes.length} bytes exceeds limit ${maxBytes}`,
    });
  }

  // Verify magic `\0asm` + version 1
  if (
    bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d ||
    bytes[4] !== 0x01 || bytes[5] !== 0x00 || bytes[6] !== 0x00 || bytes[7] !== 0x00
  ) {
    violations.push({
      file: fileLabel,
      code: 'invalid_wasm_magic_or_version',
      detail: 'Binary does not have valid Wasm v1 magic header (00 61 73 6d 01 00 00 00)',
    });
    return {
      ok: false,
      violations,
      stats: { byteLength: bytes.length, sha256, sectionCount: 0, functionCount: 0, exports: [], hasFuelMetering: false },
    };
  }

  if (!WebAssembly.validate(bytes)) {
    violations.push({
      file: fileLabel,
      code: 'invalid_wasm_binary',
      detail: 'WebAssembly.validate() rejected candidate binary',
    });
    return {
      ok: false,
      violations,
      stats: { byteLength: bytes.length, sha256, sectionCount: 0, functionCount: 0, exports: [], hasFuelMetering: false },
    };
  }

  const reader = new BinaryReader(bytes, 8, bytes.length);
  let sectionCount = 0;
  let functionCount = 0;
  const mutableI32Globals = new Set();
  const exportList = [];
  let fuelGlobalExportIdx = null;
  let hasResetFuelExport = false;
  let hasFuelGuardInBody = false;
  let unguardedLoopDetected = false;

  try {
    while (reader.remaining() > 0) {
      const sectionId = reader.readByte();
      const sectionLen = reader.readU32Leb();
      const sectionStart = reader.pos;
      const sectionEnd = sectionStart + sectionLen;
      if (sectionEnd > bytes.length) {
        violations.push({ file: fileLabel, code: 'malformed_wasm_section', detail: `Section ${sectionId} truncated` });
        break;
      }
      sectionCount += 1;
      const sec = new BinaryReader(bytes, sectionStart, sectionEnd);

      if (sectionId === 1) {
        // Type section
        const count = sec.readU32Leb();
        for (let i = 0; i < count; i++) {
          const form = sec.readByte();
          if (form !== 0x60) continue;
          const pCount = sec.readU32Leb();
          for (let p = 0; p < pCount; p++) {
            const vt = sec.readByte();
            if (FORBIDDEN_VALTYPES.has(vt)) {
              violations.push({
                file: fileLabel,
                code: 'forbidden_float_type',
                detail: `Forbidden param value type 0x${vt.toString(16)} in type #${i}`,
              });
            }
          }
          const rCount = sec.readU32Leb();
          for (let r = 0; r < rCount; r++) {
            const vt = sec.readByte();
            if (FORBIDDEN_VALTYPES.has(vt)) {
              violations.push({
                file: fileLabel,
                code: 'forbidden_float_type',
                detail: `Forbidden result value type 0x${vt.toString(16)} in type #${i}`,
              });
            }
          }
        }
      } else if (sectionId === 2) {
        // Import section
        const count = sec.readU32Leb();
        if (count > 0) {
          violations.push({
            file: fileLabel,
            code: 'forbidden_wasm_imports',
            detail: `Candidate Wasm module declares ${count} host import(s); zero imports required`,
          });
        }
      } else if (sectionId === 3) {
        // Function section
        functionCount = sec.readU32Leb();
      } else if (sectionId === 5) {
        // Memory section
        const count = sec.readU32Leb();
        for (let i = 0; i < count; i++) {
          const flags = sec.readByte();
          const initial = sec.readU32Leb();
          if (flags === 0x00) {
            violations.push({
              file: fileLabel,
              code: 'unbounded_wasm_memory',
              detail: `Wasm memory #${i} has no maximum page limit (initial=${initial})`,
            });
          } else if (flags === 0x01) {
            const max = sec.readU32Leb();
            if (max > maxMemoryPages || initial > maxMemoryPages) {
              violations.push({
                file: fileLabel,
                code: 'wasm_memory_limit_exceeded',
                detail: `Wasm memory #${i} max pages (${max}) exceeds limit (${maxMemoryPages})`,
              });
            }
          } else {
            // Shared memory (0x03) or unknown flags
            violations.push({
              file: fileLabel,
              code: 'forbidden_shared_memory',
              detail: `Wasm memory #${i} uses forbidden memory flags 0x${flags.toString(16)}`,
            });
          }
        }
      } else if (sectionId === 6) {
        // Global section
        const count = sec.readU32Leb();
        for (let i = 0; i < count; i++) {
          const vt = sec.readByte();
          const mut = sec.readByte();
          if (FORBIDDEN_VALTYPES.has(vt)) {
            violations.push({
              file: fileLabel,
              code: 'forbidden_float_global',
              detail: `Global #${i} uses forbidden type 0x${vt.toString(16)}`,
            });
          }
          if (vt === 0x7f && mut === 0x01) {
            mutableI32Globals.add(i);
          }
          walkExpression(sec, violations, fileLabel, { hasUnreachable: false, hasLoop: false, globalSetIndices: new Set() });
        }
      } else if (sectionId === 7) {
        // Export section
        const count = sec.readU32Leb();
        for (let i = 0; i < count; i++) {
          const name = sec.readStr();
          const kind = sec.readByte();
          const idx = sec.readU32Leb();
          exportList.push({ name, kind, idx });
          if (name === 'fuel_remaining' && kind === 0x03) {
            fuelGlobalExportIdx = idx;
          }
          if (name === 'reset_fuel' && kind === 0x00) {
            hasResetFuelExport = true;
          }
        }
      } else if (sectionId === 8) {
        // Start section
        violations.push({
          file: fileLabel,
          code: 'forbidden_wasm_start_section',
          detail: 'Start section (id=8) forbidden; module must not execute code at instantiation',
        });
      } else if (sectionId === 10) {
        // Code section
        const count = sec.readU32Leb();
        if (functionCount === 0) functionCount = count;
        for (let i = 0; i < count; i++) {
          const bodyLen = sec.readU32Leb();
          const bodyStart = sec.pos;
          const bodyEnd = bodyStart + bodyLen;
          const bodyReader = new BinaryReader(bytes, bodyStart, bodyEnd);

          const localDeclCount = bodyReader.readU32Leb();
          for (let l = 0; l < localDeclCount; l++) {
            bodyReader.readU32Leb(); // repeat count
            const vt = bodyReader.readByte();
            if (FORBIDDEN_VALTYPES.has(vt)) {
              violations.push({
                file: fileLabel,
                code: 'forbidden_float_local',
                detail: `Function #${i} declares forbidden local type 0x${vt.toString(16)}`,
              });
            }
          }

          const tracker = { hasUnreachable: false, hasLoop: false, globalSetIndices: new Set() };
          walkExpression(bodyReader, violations, fileLabel, tracker);

          const touchesFuel = fuelGlobalExportIdx !== null && tracker.globalSetIndices.has(fuelGlobalExportIdx);
          if (touchesFuel && tracker.hasUnreachable) {
            hasFuelGuardInBody = true;
          }
          if (tracker.hasLoop && !(touchesFuel && tracker.hasUnreachable)) {
            unguardedLoopDetected = true;
          }

          sec.pos = bodyEnd;
        }
      }

      reader.pos = sectionEnd;
    }
  } catch (err) {
    violations.push({
      file: fileLabel,
      code: 'wasm_parse_error',
      detail: `Failed parsing Wasm binary: ${err.message}`,
    });
  }

  const hasFuelGlobal = fuelGlobalExportIdx !== null && mutableI32Globals.has(fuelGlobalExportIdx);
  const hasFuelMetering = Boolean(hasFuelGlobal && hasResetFuelExport && hasFuelGuardInBody && !unguardedLoopDetected);

  if (requireFuelMetering && !hasFuelMetering) {
    violations.push({
      file: fileLabel,
      code: 'missing_fuel_metering',
      detail: unguardedLoopDetected
        ? 'Wasm loop detected without fuel-decrement + unreachable trap guard'
        : 'Wasm binary must export mutable i32 `fuel_remaining`, `reset_fuel`, and inline fuel trap checks',
    });
  }

  return {
    ok: violations.length === 0,
    violations,
    stats: {
      byteLength: bytes.length,
      sha256,
      sectionCount,
      functionCount,
      exports: exportList.map((e) => e.name),
      hasFuelMetering,
    },
  };
}

module.exports = {
  normalizeWasmBytes,
  auditCandidateWasmBinary,
};
