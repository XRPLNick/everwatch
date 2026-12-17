'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { auditCandidatePatch } = require('./static-audit');
const { computeCodeHash } = require('../core/canonical');

function copyDirRecursive(srcDir, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  for (const ent of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (ent.name === 'node_modules' || ent.name.startsWith('.')) continue;
    const src = path.join(srcDir, ent.name);
    const dst = path.join(destDir, ent.name);
    if (ent.isDirectory()) {
      copyDirRecursive(src, dst);
    } else if (ent.isFile()) {
      fs.copyFileSync(src, dst);
    }
  }
}

function readOriginalFilesMap(workspaceDir, patchFilePaths) {
  const out = {};
  for (const rel of patchFilePaths) {
    const clean = String(rel).replace(/\\/g, '/').replace(/^\/+/, '');
    const full = path.resolve(workspaceDir, clean);
    if (full.startsWith(path.resolve(workspaceDir)) && fs.existsSync(full) && fs.statSync(full).isFile()) {
      out[clean] = clean.toLowerCase().endsWith('.wasm')
        ? fs.readFileSync(full)
        : fs.readFileSync(full, 'utf8');
    }
  }
  return out;
}

function getNodePermissionFlag() {
  const major = Number(String(process.versions.node || '20').split('.')[0]);
  return major >= 22 ? '--permission' : '--experimental-permission';
}

function writePatchFileContent(dest, rel, content) {
  if (Buffer.isBuffer(content) || content instanceof Uint8Array) {
    fs.writeFileSync(dest, Buffer.from(content));
    return;
  }
  if (content && typeof content === 'object' && content.encoding === 'base64' && typeof content.data === 'string') {
    fs.writeFileSync(dest, Buffer.from(content.data, 'base64'));
    return;
  }
  if (String(rel).toLowerCase().endsWith('.wasm') && typeof content === 'string') {
    fs.writeFileSync(dest, Buffer.from(content, 'base64'));
    return;
  }
  fs.writeFileSync(dest, String(content ?? ''), 'utf8');
}

function resolveRunnerWorkerSourcePath() {
  const candidates = [
    path.join(__dirname, 'runner-worker.js'),
    path.join(__dirname, 'sandbox', 'runner-worker.js'),
    path.join(process.cwd(), 'runner-worker.js'),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  throw new Error(`runner-worker.js not found in ${candidates.join(', ')}`);
}

/**
 * Runs the complete 4-Gate Independent Verification Harness for a candidate patch:
 *   - Gate 1: Synchronous Static Security & Consensus-Determinism AST Audit
 *   - Gate 2: PoV Exploit Neutralization (inside Node `--permission` OS-isolated subprocess)
 *   - Gate 3: Historical Live Shadow Traffic Replay (inside `--permission` subprocess)
 *   - Gate 4: Target Regression Suite (inside `--permission` subprocess)
 */
function verifyCandidatePatchInSandbox({
  targetWorkspaceDir,
  targetEntryRel = 'index.js',
  regressionEntryRel = null,
  regressionVectors = [],
  patchFiles,
  reproducerBundle,
  manifest,
  timeoutMs = 5000,
  maxMemoryMb = 256,
  maxRoundMs = 1500,
  skipGate1ForRedTeamTest = false,
}) {
  const origFiles = targetWorkspaceDir
    ? readOriginalFilesMap(targetWorkspaceDir, Object.keys(patchFiles || {}))
    : {};

  // -------------------------------------------------------------------------
  // GATE 1: Static Lexical/AST Security Audit
  // -------------------------------------------------------------------------
  const gate1 = auditCandidatePatch({
    patchFiles,
    originalFiles: origFiles,
    manifest,
  });

  if (!skipGate1ForRedTeamTest && !gate1.ok) {
    return {
      ok: false,
      gatesPassed: 0,
      failedGate: 'gate1_static_audit',
      reason: gate1.violations.map((v) => `${v.code}:${v.detail}`).join('; '),
      gateDetails: { gate1 },
      patchedCodeHash: null,
      postPoVStateHash: null,
      postShadowStateHash: null,
    };
  }

  // Materialize isolated OS sandbox workspace
  const rawSandboxDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-sbx-'));
  const sandboxReal = fs.realpathSync(rawSandboxDir);
  const unpatchedDir = path.join(sandboxReal, 'unpatched');
  const patchedDir = path.join(sandboxReal, 'patched');
  const scratchDir = path.join(sandboxReal, 'scratch');

  try {
    fs.mkdirSync(unpatchedDir, { recursive: true });
    fs.mkdirSync(patchedDir, { recursive: true });
    fs.mkdirSync(scratchDir, { recursive: true });

    if (targetWorkspaceDir) {
      copyDirRecursive(targetWorkspaceDir, unpatchedDir);
      copyDirRecursive(targetWorkspaceDir, patchedDir);
    }

    // Apply candidate patch files cleanly into `patched/`
    for (const [rel, content] of Object.entries(patchFiles)) {
      const cleanRel = String(rel).replace(/\\/g, '/').replace(/^\/+/, '');
      const dest = path.resolve(patchedDir, cleanRel);
      if (!dest.startsWith(patchedDir + path.sep)) {
        return {
          ok: false,
          gatesPassed: 0,
          failedGate: 'gate1_path_escape',
          reason: `Patched file path escapes sandbox: ${rel}`,
          gateDetails: { gate1 },
        };
      }
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      writePatchFileContent(dest, cleanRel, content);
    }

    const patchedCodeHash = computeCodeHash(patchedDir);
    // Copy standalone zero-dep worker directly into sandboxReal so --allow-fs-read never
    // needs access to HotPocket's FUSE contract_fs/mnt directory!
    const workerScriptPath = path.join(sandboxReal, 'runner-worker.js');
    fs.copyFileSync(resolveRunnerWorkerSourcePath(), workerScriptPath);
    const scratchReal = fs.realpathSync(scratchDir);
    const outputPath = path.join(scratchReal, 'result.json');
    const specPath = path.join(sandboxReal, 'spec.json');

    const spec = {
      unpatchedEntry: path.join(unpatchedDir, targetEntryRel),
      patchedEntry: path.join(patchedDir, targetEntryRel),
      regressionEntry: regressionEntryRel ? path.join(patchedDir, regressionEntryRel) : null,
      regressionVectors,
      reproducerBundle,
      maxRoundMs,
      outputPath,
    };
    fs.writeFileSync(specPath, JSON.stringify(spec), 'utf8');

    const permissionFlag = getNodePermissionFlag();
    const childArgs = [
      permissionFlag,
      `--allow-fs-read=${sandboxReal}`,
      `--allow-fs-write=${scratchReal}`,
      `--max-old-space-size=${Math.max(64, Number(maxMemoryMb || 256))}`,
      workerScriptPath,
      specPath,
    ];

    const proc = spawnSync(process.execPath, childArgs, {
      cwd: scratchReal,
      timeout: Math.max(500, Number(timeoutMs || 5000)),
      killSignal: 'SIGKILL',
      encoding: 'utf8',
      env: {
        NODE_ENV: 'everwatch_sandbox',
        TZ: 'UTC',
      },
    });

    if (proc.error && proc.error.code === 'ETIMEDOUT') {
      return {
        ok: false,
        gatesPassed: 1,
        failedGate: 'sandbox_timeout_sigkill',
        reason: `Sandbox process exceeded ${timeoutMs}ms timeout and was killed with SIGKILL`,
        gateDetails: { gate1 },
        patchedCodeHash,
        postPoVStateHash: null,
        postShadowStateHash: null,
      };
    }

    if (fs.existsSync(outputPath)) {
      const workerReport = JSON.parse(fs.readFileSync(outputPath, 'utf8'));
      return {
        ...workerReport,
        patchedCodeHash,
        gateDetails: {
          gate1,
          ...(workerReport.gateDetails || {}),
        },
      };
    }

    // Worker crashed/terminated before writing output (e.g., OOM, SIGKILL, ERR_ACCESS_DENIED at require time)
    const stderr = String(proc.stderr || '').slice(0, 600);
    const isPermDenied = stderr.includes('ERR_ACCESS_DENIED') || stderr.includes('Access to this API has been restricted');
    return {
      ok: false,
      gatesPassed: 1,
      failedGate: isPermDenied ? 'sandbox_os_permission_denied' : 'sandbox_worker_crash',
      reason: isPermDenied
        ? `Node --permission OS boundary blocked unauthorized operation: ${stderr.trim()}`
        : `Sandbox worker exited abnormally (status=${proc.status}, signal=${proc.signal}): ${stderr.trim()}`,
      gateDetails: { gate1, status: proc.status, signal: proc.signal },
      patchedCodeHash,
      postPoVStateHash: null,
      postShadowStateHash: null,
    };
  } finally {
    try {
      fs.rmSync(sandboxReal, { recursive: true, force: true });
    } catch {
      // best-effort cleanup
    }
  }
}

module.exports = {
  verifyCandidatePatchInSandbox,
};
