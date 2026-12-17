'use strict';

const { auditCandidateWasmBinary, normalizeWasmBytes } = require('../wasm/wasm-audit');

/**
 * Gate 1 — Deterministic Lexical/AST Security & Consensus-Determinism Static Audit.
 *
 * Scans candidate patch files BEFORE any sandbox execution. Strips comments via a
 * proper lexical scanner (so comments never cause false positives) while inspecting
 * both executable code and string literals to defeat obfuscation (`globalThis['ev'+'al']`,
 * dynamic `require(...)`, `constructor.constructor`, forbidden modules, non-determinism,
 * and edits to `manifest.protectedPaths`).
 */

const FORBIDDEN_MODULES = new Set([
  'child_process',
  'net',
  'http',
  'https',
  'http2',
  'dgram',
  'tls',
  'dns',
  'cluster',
  'worker_threads',
  'vm',
  'v8',
  'inspector',
  'module',
  'fs',
  'fs/promises',
  'os',
  'process',
  'repl',
  'readline',
  'perf_hooks',
]);

const FORBIDDEN_CODE_PATTERNS = [
  { code: 'forbidden_eval', re: /\beval\s*\(/ },
  { code: 'forbidden_function_ctor', re: /\b(?:new\s+)?Function\s*\(/ },
  { code: 'forbidden_ctor_escape', re: /\bconstructor\s*\.\s*constructor\b/ },
  { code: 'forbidden_bracket_ctor', re: /\[\s*['"`]constructor['"`]\s*\]/ },
  { code: 'forbidden_process_escape', re: /\bprocess\s*\.\s*(?:binding|_linkedBinding|dlopen|env|kill|exit|mainModule|hrtime|abort|chdir|umask)\b/ },
  { code: 'forbidden_global_bracket_obfuscation', re: /\b(?:globalThis|global|process)\s*\[/ },
  { code: 'forbidden_network_api', re: /\b(?:fetch\s*\(|WebSocket\b|XMLHttpRequest\b|EventSource\b)/ },
  { code: 'forbidden_dynamic_import', re: /\bimport\s*\(/ },
  { code: 'forbidden_nondeterminism_date_now', re: /\bDate\s*\.\s*now\s*\(/ },
  { code: 'forbidden_nondeterminism_new_date', re: /\bnew\s+Date\s*\(\s*\)/ },
  { code: 'forbidden_nondeterminism_math_random', re: /\bMath\s*\.\s*random\s*\(/ },
  { code: 'forbidden_nondeterminism_perf_now', re: /\bperformance\s*\.\s*now\s*\(/ },
  { code: 'forbidden_nondeterminism_timer', re: /\b(?:setTimeout|setInterval|setImmediate)\s*\(/ },
  { code: 'forbidden_nondeterminism_crypto_rng', re: /\bcrypto\s*\.\s*(?:randomBytes|randomUUID|randomInt|randomFillSync|randomFill)\s*\(/ },
  { code: 'forbidden_wasm_unchecked', re: /\bWebAssembly\b/ },
];

/**
 * Lexically strips single-line (`//`) and multi-line (`/* *\/`) comments while
 * preserving string literals intact so code scanners accurately inspect tokens.
 */
function stripCommentsPreservingStrings(source) {
  let out = '';
  const n = source.length;
  let i = 0;
  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : '';

    // Single or double quoted string
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < n) {
        const c = source[i];
        out += c;
        if (c === '\\' && i + 1 < n) {
          out += source[i + 1];
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
      }
      continue;
    }

    // Line comment
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < n && source[i] !== '\n') i += 1;
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < n && !(source[i] === '*' && source[i + 1] === '/')) {
        if (source[i] === '\n') out += '\n';
        i += 1;
      }
      i += 2;
      continue;
    }

    out += ch;
    i += 1;
  }
  return out;
}

function normalizeRelPath(p) {
  return String(p || '').replace(/\\/g, '/').trim();
}

function isProtectedPath(relPath, protectedPaths) {
  const norm = normalizeRelPath(relPath).replace(/^\/+/, '');
  for (const rawRule of protectedPaths || []) {
    const rule = normalizeRelPath(rawRule).replace(/^\/+/, '');
    if (!rule) continue;
    if (rule.endsWith('*')) {
      const prefix = rule.slice(0, -1);
      if (norm.startsWith(prefix)) return true;
    } else if (norm === rule || norm.startsWith(`${rule}/`) || norm.endsWith(`/${rule}`)) {
      return true;
    }
  }
  return false;
}

function countChangedLines(origText, nextText) {
  const a = String(origText ?? '').split(/\r?\n/);
  const b = String(nextText ?? '').split(/\r?\n/);
  const maxLen = Math.max(a.length, b.length);
  let diff = 0;
  for (let i = 0; i < maxLen; i++) {
    if (a[i] !== b[i]) diff += 1;
  }
  return diff;
}

function inspectRequireCalls(codeNoComments, filePath, violations) {
  // Find every `require(` call and validate its argument strictly
  const reqRe = /\brequire\s*\(([^)]*)\)/g;
  let match;
  while ((match = reqRe.exec(codeNoComments)) !== null) {
    const arg = match[1].trim();
    const litMatch = arg.match(/^(['"])([^'"]+)\1$/);
    if (!litMatch) {
      violations.push({
        file: filePath,
        code: 'forbidden_dynamic_require',
        detail: `Dynamic require() forbidden in patch: require(${arg.slice(0, 60)})`,
      });
      continue;
    }
    const modName = litMatch[2].replace(/^node:/, '');
    if (FORBIDDEN_MODULES.has(modName) || modName.startsWith('fs/') || modName.startsWith('dns/')) {
      violations.push({
        file: filePath,
        code: 'forbidden_module_require',
        detail: `Forbidden module require('${litMatch[2]}')`,
      });
    }
    if (modName.includes('..') && modName.split('..').length > 4) {
      violations.push({
        file: filePath,
        code: 'suspicious_parent_traversal_require',
        detail: `Suspicious deep relative require('${litMatch[2]}')`,
      });
    }
  }
}

/**
 * Gate 1 Static Security & Determinism Audit over candidate patch files.
 */
function auditCandidatePatch({
  patchFiles,
  originalFiles = {},
  manifest = null,
  maxChangedLines = 250,
  maxPatchBytes = 65536,
}) {
  const violations = [];
  if (!patchFiles || typeof patchFiles !== 'object' || Object.keys(patchFiles).length === 0) {
    return {
      ok: false,
      violations: [{ file: null, code: 'empty_patch', detail: 'patchFiles must contain at least one file' }],
      stats: { fileCount: 0, totalBytes: 0, totalChangedLines: 0 },
    };
  }

  let totalBytes = 0;
  let totalChangedLines = 0;
  const protectedPaths = manifest?.protectedPaths || [];

  for (const [rawPath, content] of Object.entries(patchFiles)) {
    const relPath = normalizeRelPath(rawPath);
    if (!relPath || relPath.startsWith('/') || relPath.split('/').includes('..') || relPath.includes('\0')) {
      violations.push({
        file: relPath,
        code: 'path_traversal_forbidden',
        detail: `Invalid or escaping relative path: ${rawPath}`,
      });
      continue;
    }

    if (isProtectedPath(relPath, protectedPaths)) {
      violations.push({
        file: relPath,
        code: 'protected_path_modified',
        detail: `Patch attempts to modify protected path "${relPath}"`,
      });
      continue;
    }

    if (relPath.toLowerCase().endsWith('.wasm')) {
      const wasmBytes = normalizeWasmBytes(content);
      if (!wasmBytes) {
        violations.push({
          file: relPath,
          code: 'invalid_wasm_patch_content',
          detail: `Wasm patch file "${relPath}" must be Buffer, Uint8Array, base64 string, or { encoding: 'base64', data }`,
        });
        continue;
      }
      totalBytes += wasmBytes.length;
      const wasmAudit = auditCandidateWasmBinary(wasmBytes, {
        maxBytes: maxPatchBytes,
        fileLabel: relPath,
      });
      if (!wasmAudit.ok) {
        for (const v of wasmAudit.violations) {
          violations.push({
            file: relPath,
            code: v.code,
            detail: v.detail,
          });
        }
      }
      continue;
    }

    const text = Buffer.isBuffer(content) ? content.toString('utf8') : String(content ?? '');
    totalBytes += Buffer.byteLength(text, 'utf8');
    totalChangedLines += countChangedLines(originalFiles[relPath] ?? '', text);

    const stripped = stripCommentsPreservingStrings(text);

    for (const rule of FORBIDDEN_CODE_PATTERNS) {
      if (rule.re.test(stripped)) {
        violations.push({
          file: relPath,
          code: rule.code,
          detail: `Matched forbidden pattern ${rule.code} in ${relPath}`,
        });
      }
    }

    // Catch split-string obfuscation targeting eval/Function/child_process/fs
    if (/['"`]ev['"`]\s*\+\s*['"`]al['"`]/i.test(stripped) || /['"`]child_['"`]\s*\+\s*['"`]process['"`]/i.test(stripped)) {
      violations.push({
        file: relPath,
        code: 'forbidden_string_concat_obfuscation',
        detail: `Detected string-concatenation obfuscation in ${relPath}`,
      });
    }

    // Check require(...) calls
    inspectRequireCalls(stripped, relPath, violations);

    // Check ESM static imports of forbidden modules
    const esmRe = /\bimport\s+(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/g;
    let m;
    while ((m = esmRe.exec(stripped)) !== null) {
      const modName = m[1].replace(/^node:/, '');
      if (FORBIDDEN_MODULES.has(modName)) {
        violations.push({
          file: relPath,
          code: 'forbidden_esm_import',
          detail: `Forbidden ESM import '${m[1]}'`,
        });
      }
    }
  }

  if (totalBytes > maxPatchBytes) {
    violations.push({
      file: null,
      code: 'patch_size_exceeded',
      detail: `Patch size ${totalBytes} bytes exceeds limit ${maxPatchBytes}`,
    });
  }
  if (totalChangedLines > maxChangedLines) {
    violations.push({
      file: null,
      code: 'patch_changed_lines_exceeded',
      detail: `Changed lines ${totalChangedLines} exceeds limit ${maxChangedLines}`,
    });
  }

  return {
    ok: violations.length === 0,
    violations,
    stats: {
      fileCount: Object.keys(patchFiles).length,
      totalBytes,
      totalChangedLines,
    },
  };
}

module.exports = {
  FORBIDDEN_MODULES,
  stripCommentsPreservingStrings,
  isProtectedPath,
  auditCandidatePatch,
};
