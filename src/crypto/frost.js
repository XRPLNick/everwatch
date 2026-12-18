'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { ed25519, ed25519_FROST, x25519 } = require('@noble/curves/ed25519.js');
const { domainHashBytes } = require('../core/canonical');

const CERT_TYPES = Object.freeze({
  GUARD: 'GUARD_CERT',
  ISOLATE: 'ISOLATE_CERT',
  PATCH: 'PATCH_CERT',
  ROLLBACK: 'ROLLBACK_CERT',
});

const VALID_CERT_TYPES = new Set(Object.values(CERT_TYPES));

function deriveMemberIds(unlPubKeysHex) {
  const sorted = [...new Set(unlPubKeysHex.map((k) => String(k).trim().toLowerCase()))].sort();
  return sorted.map((pubKeyHex, idx) => ({
    pubKeyHex,
    rank: idx + 1,
    id: ed25519_FROST.Identifier.fromNumber(idx + 1),
  }));
}

function generateEphemeralX25519KeyPair() {
  const secretKey = crypto.randomBytes(32);
  const publicKey = x25519.getPublicKey(secretKey);
  return {
    secretKey: new Uint8Array(secretKey),
    publicKey: new Uint8Array(publicKey),
  };
}

function encryptDkgShare({ senderId, receiverId, senderX25519Priv, receiverX25519Pub, shareBytes, sessionId }) {
  const sharedSecret = x25519.getSharedSecret(senderX25519Priv, receiverX25519Pub);
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from(`everwatch-dkg-r2:${sessionId}:${senderId}:${receiverId}`, 'utf8');
  const key = Buffer.from(crypto.hkdfSync('sha256', sharedSecret, salt, aad, 32));
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(shareBytes)), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    senderId,
    receiverId,
    saltHex: salt.toString('hex'),
    ivHex: iv.toString('hex'),
    ciphertextHex: ciphertext.toString('hex'),
    authTagHex: authTag.toString('hex'),
  };
}

function decryptDkgShare({ envelope, receiverX25519Priv, senderX25519Pub, sessionId }) {
  const sharedSecret = x25519.getSharedSecret(receiverX25519Priv, senderX25519Pub);
  const salt = Buffer.from(envelope.saltHex, 'hex');
  const iv = Buffer.from(envelope.ivHex, 'hex');
  const ciphertext = Buffer.from(envelope.ciphertextHex, 'hex');
  const authTag = Buffer.from(envelope.authTagHex, 'hex');
  const aad = Buffer.from(`everwatch-dkg-r2:${sessionId}:${envelope.senderId}:${envelope.receiverId}`, 'utf8');
  const key = Buffer.from(crypto.hkdfSync('sha256', sharedSecret, salt, aad, 32));
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return new Uint8Array(plaintext);
}

/**
 * Runs a full 3-round RFC 9591 ed25519_FROST DKG with X25519 + HKDF-SHA256 + AES-256-GCM
 * encrypted Round-2 share exchange across `max` watchers with signing threshold `min`.
 */
function runWatcherFrostDkg({ min = 5, max = 7, unlPubKeysHex = null, sessionId = 'everwatch-dkg-0' } = {}) {
  if (!Number.isInteger(min) || !Number.isInteger(max) || min < 2 || min > max) {
    throw new Error(`Invalid FROST threshold min=${min}, max=${max}`);
  }
  const members = unlPubKeysHex
    ? deriveMemberIds(unlPubKeysHex)
    : Array.from({ length: max }, (_, idx) => ({
        pubKeyHex: `ed${crypto.createHash('sha256').update(`watcher-${idx + 1}`).digest('hex')}`,
        rank: idx + 1,
        id: ed25519_FROST.Identifier.fromNumber(idx + 1),
      }));

  if (members.length !== max) {
    throw new Error(`Expected ${max} unique watcher UNL keys, got ${members.length}`);
  }

  const signers = { min, max };
  const ephKeys = members.map(() => generateEphemeralX25519KeyPair());

  // Round 1: commitments broadcast
  const r1 = members.map((m) => ed25519_FROST.DKG.round1(m.id, signers));

  // Round 2: pairwise encrypted secret shares
  const encryptedPackages = [];
  for (let i = 0; i < members.length; i++) {
    const othersR1 = r1.filter((_, j) => j !== i).map((x) => x.public);
    const r2Map = ed25519_FROST.DKG.round2(r1[i].secret, othersR1);
    const outForSender = {};
    for (let j = 0; j < members.length; j++) {
      if (j === i) continue;
      const receiverId = members[j].id;
      const shareObj = r2Map[receiverId];
      outForSender[receiverId] = encryptDkgShare({
        senderId: members[i].id,
        receiverId,
        senderX25519Priv: ephKeys[i].secretKey,
        receiverX25519Pub: ephKeys[j].publicKey,
        shareBytes: shareObj.signingShare,
        sessionId,
      });
    }
    encryptedPackages.push(outForSender);
  }

  // Round 3: decrypt shares & finalize key packages
  const packages = members.map((m, i) => {
    const othersR1 = r1.filter((_, j) => j !== i).map((x) => x.public);
    const decryptedForMe = [];
    for (let j = 0; j < members.length; j++) {
      if (j === i) continue;
      const env = encryptedPackages[j][m.id];
      const plainBytes = decryptDkgShare({
        envelope: env,
        receiverX25519Priv: ephKeys[i].secretKey,
        senderX25519Pub: ephKeys[j].publicKey,
        sessionId,
      });
      decryptedForMe.push({ identifier: members[j].id, signingShare: plainBytes });
    }
    const finalized = ed25519_FROST.DKG.round3(r1[i].secret, othersR1, decryptedForMe);
    const groupPubKey = Buffer.from(finalized.public.commitments[0]);
    return {
      curve: 'ed25519',
      pubKeyHex: m.pubKeyHex,
      rank: m.rank,
      id: m.id,
      secret: finalized.secret,
      public: finalized.public,
      groupPubKey,
      groupPubKeyHex: groupPubKey.toString('hex'),
    };
  });

  const groupPubKey = packages[0].groupPubKey;
  return {
    curve: 'ed25519',
    min,
    max,
    groupPubKey,
    groupPubKeyHex: groupPubKey.toString('hex'),
    packages,
    byId: Object.fromEntries(packages.map((p) => [p.id, p])),
    byPubKey: Object.fromEntries(packages.map((p) => [p.pubKeyHex, p])),
  };
}

function selectRotatedQuorum(committedIds, min, lclSeqNo = 0, attempt = 0, quarantinedSet = new Set()) {
  const eligible = [...new Set(committedIds)]
    .filter((id) => !quarantinedSet.has(id))
    .sort();
  if (eligible.length < min) return null;
  const start = Number((BigInt(lclSeqNo) + BigInt(attempt)) % BigInt(eligible.length));
  const picked = [];
  for (let i = 0; i < min; i++) {
    picked.push(eligible[(start + i) % eligible.length]);
  }
  return picked.sort();
}

/**
 * Signs a domain-separated EverWatch certificate (`GUARD_CERT`, `ISOLATE_CERT`, `PATCH_CERT`)
 * with RFC 9591 ed25519_FROST, performing per-share `verifyShare` identifiable-abort blame
 * detection and deterministic signer rotation if a Byzantine watcher corrupts or drops a share.
 */
function signWatcherCertificate({
  certType,
  payload,
  keyPackages,
  lclSeqNo = 0,
  quarantinedIds = [],
  faultHooks = {},
}) {
  if (!VALID_CERT_TYPES.has(certType)) {
    throw new Error(`Unsupported certificate type: ${certType}`);
  }
  if (!Array.isArray(keyPackages) || keyPackages.length === 0) {
    throw new Error('signWatcherCertificate: keyPackages must be a non-empty array');
  }

  const msgBytes = new Uint8Array(domainHashBytes(certType, payload));
  const digestHex = Buffer.from(msgBytes).toString('hex');
  const pkgById = new Map(keyPackages.map((p) => [p.secret.identifier, p]));
  const refPub = keyPackages[0].public;
  const min = refPub.signers.min;
  const groupPubKey = keyPackages[0].groupPubKey;
  const groupPubKeyHex = Buffer.from(groupPubKey).toString('hex');

  const localExcluded = new Set(quarantinedIds);
  const blamedSigners = [];
  const attempts = [];

  for (let attempt = 0; attempt < keyPackages.length; attempt++) {
    const noncesById = new Map();
    const commitById = new Map();

    for (const pkg of keyPackages) {
      const id = pkg.secret.identifier;
      if (localExcluded.has(id)) continue;
      if (faultHooks[id] === 'offline' || faultHooks[pkg.pubKeyHex] === 'offline') continue;
      const { nonces, commitments } = ed25519_FROST.commit(pkg.secret);
      noncesById.set(id, nonces);
      commitById.set(id, commitments);
    }

    const selectedIds = selectRotatedQuorum([...commitById.keys()], min, lclSeqNo, attempt, localExcluded);
    if (!selectedIds) {
      return {
        ok: false,
        error: 'insufficient_honest_watchers',
        certificate: null,
        blamedSigners,
        attempts,
      };
    }

    const commitmentList = selectedIds.map((id) => commitById.get(id));
    const validShares = {};
    const roundBlame = [];

    for (const id of selectedIds) {
      const pkg = pkgById.get(id);
      const fault = faultHooks[id] || faultHooks[pkg.pubKeyHex];
      if (fault === 'drop_round2') {
        roundBlame.push({ id, pubKeyHex: pkg.pubKeyHex, reason: 'missing_share', attempt });
        continue;
      }

      let sigShare = ed25519_FROST.signShare(pkg.secret, pkg.public, noncesById.get(id), commitmentList, msgBytes);
      if (fault === 'corrupt_round2') {
        const corrupted = new Uint8Array(sigShare);
        corrupted[0] ^= 0xff;
        sigShare = corrupted;
      }

      let shareOk = false;
      try {
        shareOk = ed25519_FROST.verifyShare(refPub, commitmentList, msgBytes, id, sigShare);
      } catch {
        shareOk = false;
      }
      if (!shareOk) {
        roundBlame.push({ id, pubKeyHex: pkg.pubKeyHex, reason: 'invalid_share', attempt });
        continue;
      }
      validShares[id] = sigShare;
    }

    attempts.push({ attempt, selectedIds, blamed: roundBlame });

    if (roundBlame.length > 0) {
      for (const b of roundBlame) {
        blamedSigners.push(b);
        localExcluded.add(b.id);
      }
      continue;
    }

    const signature = ed25519_FROST.aggregate(refPub, commitmentList, msgBytes, validShares);
    const verified = ed25519.verify(signature, msgBytes, new Uint8Array(groupPubKey));
    if (!verified) {
      return {
        ok: false,
        error: 'aggregate_verification_failed',
        certificate: null,
        blamedSigners,
        attempts,
      };
    }

    return {
      ok: true,
      certificate: {
        version: 1,
        certType,
        payload,
        digestHex,
        signatureHex: Buffer.from(signature).toString('hex'),
        groupPubKeyHex,
        signerIds: selectedIds,
        signerPubKeys: selectedIds.map((id) => pkgById.get(id).pubKeyHex),
        lclSeqNo,
      },
      blamedSigners,
      attempts,
    };
  }

  return {
    ok: false,
    error: 'max_attempts_exceeded',
    certificate: null,
    blamedSigners,
    attempts,
  };
}

/**
 * Pure deterministic verification of an EverWatch FROST certificate.
 */
function verifyWatcherCertificate(cert, expectedGroupPubKeyHex, expectedAppId = null, { currentLcl = null } = {}) {
  try {
    if (!cert || typeof cert !== 'object') return { ok: false, error: 'missing_certificate' };
    if (!VALID_CERT_TYPES.has(cert.certType)) return { ok: false, error: `invalid_cert_type:${cert.certType}` };
    if (!cert.payload || typeof cert.payload !== 'object') return { ok: false, error: 'missing_payload' };

    const normExpectedPub = String(expectedGroupPubKeyHex || '').trim().toLowerCase();
    const normCertPub = String(cert.groupPubKeyHex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(normExpectedPub)) {
      return { ok: false, error: 'invalid_expected_group_pubkey' };
    }
    if (normCertPub && normCertPub !== normExpectedPub) {
      return { ok: false, error: 'group_pubkey_mismatch' };
    }

    if (expectedAppId && cert.payload.appId !== expectedAppId) {
      return { ok: false, error: `app_id_mismatch:expected=${expectedAppId},got=${cert.payload.appId}` };
    }

    if (currentLcl !== null && cert.payload.expiresAtLcl !== undefined && cert.payload.expiresAtLcl !== null) {
      if (Number(currentLcl) > Number(cert.payload.expiresAtLcl)) {
        return { ok: false, error: 'certificate_expired' };
      }
    }

    const sigHex = String(cert.signatureHex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{128}$/.test(sigHex)) {
      return { ok: false, error: 'invalid_signature_hex' };
    }

    const msgBytes = new Uint8Array(domainHashBytes(cert.certType, cert.payload));
    const digestHex = Buffer.from(msgBytes).toString('hex');
    if (cert.digestHex && cert.digestHex.toLowerCase() !== digestHex) {
      return { ok: false, error: 'digest_mismatch' };
    }

    const valid = ed25519.verify(
      new Uint8Array(Buffer.from(sigHex, 'hex')),
      msgBytes,
      new Uint8Array(Buffer.from(normExpectedPub, 'hex'))
    );
    if (!valid) return { ok: false, error: 'invalid_frost_signature' };

    return { ok: true, digestHex };
  } catch (err) {
    return { ok: false, error: `verify_exception:${err.message}` };
  }
}

function serializeKeyPackage(pkg) {
  const hex = (u) => (u ? Buffer.from(u).toString('hex') : null);
  return {
    curve: pkg.curve,
    pubKeyHex: pkg.pubKeyHex,
    rank: pkg.rank,
    id: pkg.id,
    secret: {
      identifier: pkg.secret.identifier,
      signingShareHex: hex(pkg.secret.signingShare),
    },
    public: {
      signers: pkg.public.signers,
      commitmentsHex: pkg.public.commitments.map(hex),
      verifyingSharesHex: Object.fromEntries(
        Object.entries(pkg.public.verifyingShares).map(([k, v]) => [k, hex(v)])
      ),
    },
    groupPubKeyHex: hex(pkg.groupPubKey),
  };
}

function deserializeKeyPackage(raw) {
  const u8 = (h) => (h ? new Uint8Array(Buffer.from(h, 'hex')) : null);
  return {
    curve: raw.curve,
    pubKeyHex: raw.pubKeyHex,
    rank: raw.rank,
    id: raw.id,
    secret: {
      identifier: raw.secret.identifier,
      signingShare: u8(raw.secret.signingShareHex),
    },
    public: {
      signers: raw.public.signers,
      commitments: raw.public.commitmentsHex.map(u8),
      verifyingShares: Object.fromEntries(
        Object.entries(raw.public.verifyingSharesHex).map(([k, v]) => [k, u8(v)])
      ),
    },
    groupPubKey: Buffer.from(raw.groupPubKeyHex, 'hex'),
    groupPubKeyHex: raw.groupPubKeyHex,
  };
}

/**
 * Persists a per-watcher FROST key package atomically with 0o600 permissions,
 * strictly refusing to write inside HotPocket's FUSE `contract_fs/mnt`.
 */
function saveKeyPackageAtomic(keyDir, filename, pkg) {
  const resolved = path.resolve(keyDir);
  if (resolved.includes(`${path.sep}contract_fs${path.sep}`)) {
    throw new Error('Refusing to persist secret FROST key share inside contract_fs');
  }
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  const target = path.join(resolved, filename);
  const tmp = `${target}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(serializeKeyPackage(pkg), null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, target);
  return target;
}

function loadKeyPackage(keyDir, filename) {
  const target = path.join(path.resolve(keyDir), filename);
  if (!fs.existsSync(target)) return null;
  return deserializeKeyPackage(JSON.parse(fs.readFileSync(target, 'utf8')));
}

function normalizeEd25519Hex(hex) {
  const clean = String(hex || '').trim().toLowerCase();
  return clean.length === 66 && clean.startsWith('ed') ? clean.slice(2) : clean;
}

/**
 * Signs an explicit out-of-band cryptographic deployment approval for a verified
 * patch tuple (`appId`, `patchId`, `patchedCodeHash`, `bundleSha256`, `tupleDigest`).
 */
function signPatchApproval({
  appId,
  patchId,
  patchedCodeHash,
  bundleSha256 = null,
  tupleDigest = null,
  approverPrivKeyHex,
  approverPubKeyHex = null,
  approvedAtMs = 0,
}) {
  const rawPriv = normalizeEd25519Hex(approverPrivKeyHex);
  if (!/^[0-9a-f]{64}$/.test(rawPriv)) {
    throw new Error('signPatchApproval: approverPrivKeyHex must be a 32-byte hex Ed25519 private key');
  }
  const privBytes = new Uint8Array(Buffer.from(rawPriv, 'hex'));
  const derivedPubHex = Buffer.from(ed25519.getPublicKey(privBytes)).toString('hex');
  const normPub = approverPubKeyHex ? normalizeEd25519Hex(approverPubKeyHex) : derivedPubHex;
  if (normPub !== derivedPubHex) {
    throw new Error('signPatchApproval: approverPubKeyHex does not match approverPrivKeyHex');
  }

  const approvalBody = {
    appId: String(appId),
    patchId: String(patchId),
    patchedCodeHash: String(patchedCodeHash || '').toLowerCase(),
    bundleSha256: bundleSha256 ? String(bundleSha256).toLowerCase() : null,
    tupleDigest: tupleDigest ? String(tupleDigest).toLowerCase() : null,
    approverPubKeyHex: normPub,
    approvedAtMs: Number(approvedAtMs || 0),
  };
  const msgBytes = new Uint8Array(domainHashBytes('PATCH_APPROVAL', approvalBody));
  const sigBytes = ed25519.sign(msgBytes, privBytes);
  return {
    ...approvalBody,
    digestHex: Buffer.from(msgBytes).toString('hex'),
    signatureHex: Buffer.from(sigBytes).toString('hex'),
  };
}

/**
 * Deterministically verifies an explicit Ed25519 patch deployment approval against
 * the manifest's `patchApproverPubKeyHex` and the verified patch tuple.
 */
function verifyPatchApproval(approval, expectedApproverPubKeyHex, expectedFields = {}) {
  try {
    if (!approval || typeof approval !== 'object') {
      return { ok: false, error: 'missing_explicit_approval' };
    }
    const expPub = normalizeEd25519Hex(expectedApproverPubKeyHex);
    const gotPub = normalizeEd25519Hex(approval.approverPubKeyHex);
    if (!/^[0-9a-f]{64}$/.test(expPub)) return { ok: false, error: 'invalid_expected_approver_pubkey' };
    if (gotPub !== expPub) return { ok: false, error: 'approver_pubkey_mismatch' };

    const sigHex = String(approval.signatureHex || '').trim().toLowerCase();
    if (!/^[0-9a-f]{128}$/.test(sigHex)) return { ok: false, error: 'invalid_approval_signature_hex' };

    if (expectedFields.appId && approval.appId !== expectedFields.appId) {
      return { ok: false, error: 'approval_app_id_mismatch' };
    }
    if (expectedFields.patchId && approval.patchId !== expectedFields.patchId) {
      return { ok: false, error: 'approval_patch_id_mismatch' };
    }
    if (expectedFields.patchedCodeHash && String(approval.patchedCodeHash || '').toLowerCase() !== String(expectedFields.patchedCodeHash).toLowerCase()) {
      return { ok: false, error: 'approval_code_hash_mismatch' };
    }
    if (expectedFields.bundleSha256 && String(approval.bundleSha256 || '').toLowerCase() !== String(expectedFields.bundleSha256).toLowerCase()) {
      return { ok: false, error: 'approval_bundle_sha256_mismatch' };
    }
    if (expectedFields.tupleDigest && String(approval.tupleDigest || '').toLowerCase() !== String(expectedFields.tupleDigest).toLowerCase()) {
      return { ok: false, error: 'approval_tuple_digest_mismatch' };
    }

    const approvalBody = {
      appId: String(approval.appId),
      patchId: String(approval.patchId),
      patchedCodeHash: String(approval.patchedCodeHash || '').toLowerCase(),
      bundleSha256: approval.bundleSha256 ? String(approval.bundleSha256).toLowerCase() : null,
      tupleDigest: approval.tupleDigest ? String(approval.tupleDigest).toLowerCase() : null,
      approverPubKeyHex: gotPub,
      approvedAtMs: Number(approval.approvedAtMs || 0),
    };
    const msgBytes = new Uint8Array(domainHashBytes('PATCH_APPROVAL', approvalBody));
    const digestHex = Buffer.from(msgBytes).toString('hex');
    if (approval.digestHex && String(approval.digestHex).toLowerCase() !== digestHex) {
      return { ok: false, error: 'approval_digest_mismatch' };
    }

    const valid = ed25519.verify(
      new Uint8Array(Buffer.from(sigHex, 'hex')),
      msgBytes,
      new Uint8Array(Buffer.from(expPub, 'hex'))
    );
    if (!valid) return { ok: false, error: 'invalid_approval_signature' };
    return { ok: true, digestHex, approverPubKeyHex: expPub };
  } catch (err) {
    return { ok: false, error: `approval_verify_exception:${err.message}` };
  }
}

module.exports = {
  CERT_TYPES,
  deriveMemberIds,
  generateEphemeralX25519KeyPair,
  encryptDkgShare,
  decryptDkgShare,
  runWatcherFrostDkg,
  selectRotatedQuorum,
  signWatcherCertificate,
  verifyWatcherCertificate,
  signPatchApproval,
  verifyPatchApproval,
  serializeKeyPackage,
  deserializeKeyPackage,
  saveKeyPackageAtomic,
  loadKeyPackage,
};
