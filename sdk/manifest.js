'use strict';

const VALID_CUSTODY_MODES = new Set(['non_custodial', 'zero_admin_vault']);
const VALID_CAP_DIRECTIONS = new Set(['lower_only', 'raise_only']);
const VALID_PATCH_APPROVAL_POLICIES = new Set(['autonomous_quorum', 'explicit_approval']);
const DEFAULT_HEIR_NOTICE_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

function isValidBigIntLike(v) {
  if (typeof v === 'number') return Number.isSafeInteger(v);
  if (typeof v === 'string') return /^-?\d+$/.test(v.trim());
  return false;
}

/**
 * Validates an `everwatch.manifest.json` specification.
 * Throws descriptive Errors if any security boundary is missing or malformed.
 */
function validateManifest(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('manifest must be a plain object');
  }
  if (typeof manifest.appId !== 'string' || !/^[a-z0-9][a-z0-9._-]{1,63}$/i.test(manifest.appId)) {
    throw new Error(`Invalid manifest.appId: ${manifest.appId}`);
  }
  if (typeof manifest.version !== 'string' || !manifest.version.trim()) {
    throw new Error('manifest.version must be a non-empty string');
  }
  if (!VALID_CUSTODY_MODES.has(manifest.custodyMode)) {
    throw new Error(`Invalid manifest.custodyMode: ${manifest.custodyMode} (expected non_custodial|zero_admin_vault)`);
  }

  const qPub = String(manifest.watcherQuorumPubKeyHex || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(qPub)) {
    throw new Error('manifest.watcherQuorumPubKeyHex must be a 64-char hex Ed25519 FROST group public key');
  }

  if (typeof manifest.unlFused !== 'boolean') {
    throw new Error('manifest.unlFused must be a boolean');
  }

  if (!Array.isArray(manifest.protectedPaths)) {
    throw new Error('manifest.protectedPaths must be an array of path prefixes');
  }
  for (const p of manifest.protectedPaths) {
    if (typeof p !== 'string' || !p.trim()) {
      throw new Error('manifest.protectedPaths entries must be non-empty strings');
    }
  }

  const numericCaps = manifest.numericCaps || {};
  if (typeof numericCaps !== 'object' || Array.isArray(numericCaps)) {
    throw new Error('manifest.numericCaps must be an object map');
  }
  for (const [capName, def] of Object.entries(numericCaps)) {
    if (!def || typeof def !== 'object') {
      throw new Error(`manifest.numericCaps.${capName} must be an object`);
    }
    if (!VALID_CAP_DIRECTIONS.has(def.direction)) {
      throw new Error(`manifest.numericCaps.${capName}.direction must be lower_only or raise_only`);
    }
    if (!isValidBigIntLike(def.baseline)) {
      throw new Error(`manifest.numericCaps.${capName}.baseline must be an integer or decimal BigInt string`);
    }
    if (def.min !== undefined && !isValidBigIntLike(def.min)) {
      throw new Error(`manifest.numericCaps.${capName}.min must be an integer or decimal BigInt string`);
    }
    if (def.max !== undefined && !isValidBigIntLike(def.max)) {
      throw new Error(`manifest.numericCaps.${capName}.max must be an integer or decimal BigInt string`);
    }
  }

  const routes = Array.isArray(manifest.routes) ? manifest.routes : [];
  for (const r of routes) {
    if (typeof r !== 'string' || !r.trim()) {
      throw new Error('manifest.routes entries must be non-empty strings');
    }
  }

  const invariants = Array.isArray(manifest.invariants) ? manifest.invariants : [];
  for (const inv of invariants) {
    if (!inv || typeof inv !== 'object' || typeof inv.id !== 'string' || !inv.id.trim()) {
      throw new Error('manifest.invariants entries must have a non-empty string id');
    }
  }

  const maxGuardTtlRounds = Number(manifest.maxGuardTtlRounds ?? 1000);
  if (!Number.isInteger(maxGuardTtlRounds) || maxGuardTtlRounds < 1 || maxGuardTtlRounds > 1000000) {
    throw new Error(`Invalid manifest.maxGuardTtlRounds: ${manifest.maxGuardTtlRounds}`);
  }

  const minPatchWatchers = Number(manifest.minPatchWatchers ?? 5);
  if (!Number.isInteger(minPatchWatchers) || minPatchWatchers < 2) {
    throw new Error(`Invalid manifest.minPatchWatchers: ${manifest.minPatchWatchers}`);
  }

  const heirNoticeWindowMs = Number(manifest.heirNoticeWindowMs ?? DEFAULT_HEIR_NOTICE_MS);
  if (manifest.custodyMode === 'zero_admin_vault' && (!Number.isFinite(heirNoticeWindowMs) || heirNoticeWindowMs < 60000)) {
    throw new Error('zero_admin_vault custodyMode requires heirNoticeWindowMs >= 60000');
  }

  const patchApprovalPolicy = manifest.patchApprovalPolicy || 'autonomous_quorum';
  if (!VALID_PATCH_APPROVAL_POLICIES.has(patchApprovalPolicy)) {
    throw new Error(`Invalid manifest.patchApprovalPolicy: ${patchApprovalPolicy}`);
  }
  const rawApprover = manifest.patchApproverPubKeyHex
    ? String(manifest.patchApproverPubKeyHex).trim().toLowerCase()
    : null;
  const cleanApprover = rawApprover && rawApprover.length === 66 && rawApprover.startsWith('ed')
    ? rawApprover.slice(2)
    : rawApprover;
  if (patchApprovalPolicy === 'explicit_approval' && (!cleanApprover || !/^[0-9a-f]{64}$/.test(cleanApprover))) {
    throw new Error('manifest.patchApproverPubKeyHex (64-hex Ed25519 pubkey) is required when patchApprovalPolicy="explicit_approval"');
  }
  if (cleanApprover && !/^[0-9a-f]{64}$/.test(cleanApprover)) {
    throw new Error('manifest.patchApproverPubKeyHex must be a 64-hex Ed25519 public key');
  }

  const canaryWindowRounds = manifest.canaryWindowRounds !== undefined
    ? Number(manifest.canaryWindowRounds)
    : undefined;
  if (canaryWindowRounds !== undefined && (!Number.isInteger(canaryWindowRounds) || canaryWindowRounds < 1 || canaryWindowRounds > 100)) {
    throw new Error(`Invalid manifest.canaryWindowRounds: ${manifest.canaryWindowRounds}`);
  }

  return {
    appId: manifest.appId,
    version: manifest.version,
    custodyMode: manifest.custodyMode,
    watcherQuorumPubKeyHex: qPub,
    unlFused: manifest.unlFused,
    protectedPaths: [...manifest.protectedPaths],
    numericCaps: Object.fromEntries(
      Object.entries(numericCaps).map(([k, v]) => [
        k,
        {
          baseline: String(v.baseline),
          direction: v.direction,
          ...(v.min !== undefined ? { min: String(v.min) } : {}),
          ...(v.max !== undefined ? { max: String(v.max) } : {}),
        },
      ])
    ),
    routes: [...routes],
    invariants: invariants.map((inv) => ({
      id: inv.id,
      description: inv.description || '',
      severity: inv.severity || 'critical',
    })),
    maxGuardTtlRounds,
    minPatchWatchers,
    heirNoticeWindowMs,
    ...(manifest.patchApprovalPolicy ? { patchApprovalPolicy } : {}),
    ...(cleanApprover ? { patchApproverPubKeyHex: cleanApprover } : {}),
    ...(canaryWindowRounds !== undefined ? { canaryWindowRounds } : {}),
    ...(manifest.customInvariants ? { customInvariants: manifest.customInvariants } : {}),
  };
}

function defineEverWatchManifest(spec) {
  return validateManifest(spec);
}

module.exports = {
  VALID_CUSTODY_MODES,
  VALID_CAP_DIRECTIONS,
  VALID_PATCH_APPROVAL_POLICIES,
  DEFAULT_HEIR_NOTICE_MS,
  validateManifest,
  defineEverWatchManifest,
};
