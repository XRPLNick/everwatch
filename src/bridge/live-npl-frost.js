'use strict';

const fs = require('fs');
const path = require('path');
const { ed25519, ed25519_FROST } = require('@noble/curves/ed25519.js');
const { canonicalStringify, domainHashBytes, sha256Hex } = require('../core/canonical');
const {
  CERT_TYPES,
  generateEphemeralX25519KeyPair,
  encryptDkgShare,
  decryptDkgShare,
  selectRotatedQuorum,
  saveKeyPackageAtomic,
  loadKeyPackage,
} = require('../crypto/frost');

const toHex = (u8) => Buffer.from(u8).toString('hex');
const toU8 = (h) => new Uint8Array(Buffer.from(h, 'hex'));

/**
 * Single-consumer named-election multiplexer over live HotPocket NPL (`ctx.unl`).
 * Attaches cleanly to an existing `NplBroker` (avoiding duplicate `ctx.unl.onMessage`
 * registrations) or directly to `ctx.unl.onMessage` when used standalone.
 *
 * Enforces strict UNL membership and first-vote-per-sender per named election.
 */
class LiveNplElector {
  constructor(ctx, { broker = null } = {}) {
    this.ctx = ctx;
    this.broker = broker;
    this.myPubKey = ctx && ctx.publicKey ? String(ctx.publicKey).trim().toLowerCase() : null;
    this.members = (ctx && ctx.unl && typeof ctx.unl.list === 'function' ? ctx.unl.list() : [])
      .map((n) => String(n.publicKey || '').trim().toLowerCase())
      .filter(Boolean)
      .sort();
    this.memberSet = new Set(this.members);
    this.elections = new Map();

    const onMsg = (senderPubKey, rawMsg) => {
      const sender = senderPubKey ? String(senderPubKey).trim().toLowerCase() : null;
      if (!sender || !this.memberSet.has(sender)) return;
      let parsed;
      try {
        const text = Buffer.isBuffer(rawMsg) || rawMsg instanceof Uint8Array
          ? Buffer.from(rawMsg).toString('utf8')
          : String(rawMsg);
        parsed = JSON.parse(text);
      } catch {
        return;
      }
      if (!parsed || typeof parsed.e !== 'string') return;
      const el = this._ensureElection(parsed.e);
      if (el.votesBySender.has(sender)) return; // first vote per sender wins
      el.votesBySender.set(sender, parsed.d);
      for (const w of el.waiters) w();
    };

    if (broker && typeof broker.addRawListener === 'function') {
      broker.addRawListener(onMsg);
    } else if (ctx && !ctx.readonly && ctx.unl && typeof ctx.unl.onMessage === 'function') {
      ctx.unl.onMessage((node, rawMsg) => {
        onMsg(node && node.publicKey ? node.publicKey : null, rawMsg);
      });
    }
  }

  _ensureElection(name) {
    if (!this.elections.has(name)) {
      this.elections.set(name, { votesBySender: new Map(), waiters: new Set() });
    }
    return this.elections.get(name);
  }

  async vote(name, data, { expected = this.members.length, timeoutMs = 4000 } = {}) {
    const el = this._ensureElection(name);
    if (data !== undefined && this.myPubKey && this.memberSet.has(this.myPubKey) && !el.votesBySender.has(this.myPubKey)) {
      // Idempotently record self locally so both real hpcore (which echoes self) and mock harnesses work identically
      el.votesBySender.set(this.myPubKey, data);
    }
    if (data !== undefined && this.ctx && this.ctx.unl && !this.ctx.readonly && typeof this.ctx.unl.send === 'function') {
      await this.ctx.unl.send(JSON.stringify({ e: name, d: data }));
    }

    await new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        el.waiters.delete(check);
        resolve();
      };
      const check = () => {
        if (el.votesBySender.size >= expected) done();
      };
      const timer = setTimeout(done, timeoutMs);
      if (timer.unref) timer.unref();
      el.waiters.add(check);
      check();
    });

    return [...el.votesBySender.entries()]
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([sender, d]) => ({ sender, data: d }));
  }
}

/**
 * Deterministic BFT supermajority agreement over NPL votes.
 * Ties broken strictly by canonical SHA-256 digest order so all honest watchers agree.
 */
function bftAgree(votes, threshold) {
  const tally = new Map();
  for (const v of votes || []) {
    if (!v || v.data === undefined || v.data === null) continue;
    const canon = canonicalStringify(v.data);
    const digest = sha256Hex(canon);
    if (!tally.has(digest)) {
      tally.set(digest, { count: 0, value: v.data, voters: [] });
    }
    const rec = tally.get(digest);
    rec.count += 1;
    rec.voters.push(v.sender);
  }
  const ranked = [...tally.entries()].sort((a, b) => b[1].count - a[1].count || (a[0] < b[0] ? -1 : 1));
  if (ranked.length > 0 && ranked[0][1].count >= threshold) {
    return {
      agreed: true,
      digest: ranked[0][0],
      value: ranked[0][1].value,
      count: ranked[0][1].count,
      voters: ranked[0][1].voters.slice().sort(),
    };
  }
  return {
    agreed: false,
    digest: null,
    value: null,
    count: ranked.length > 0 ? ranked[0][1].count : 0,
    voters: [],
  };
}

function membersDigest(members, threshold) {
  return sha256Hex(canonicalStringify({
    members: [...members].sort(),
    threshold: Number(threshold),
  }));
}

function saveMetaAtomic(keyDir, filename, metaObj) {
  const resolved = path.resolve(keyDir);
  if (resolved.includes(`${path.sep}contract_fs${path.sep}`)) {
    throw new Error('Refusing to persist watcher key metadata inside contract_fs');
  }
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  const target = path.join(resolved, filename);
  const tmp = `${target}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(metaObj, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, target);
  return target;
}

function loadMetaSafe(keyDir, filename) {
  try {
    const target = path.join(path.resolve(keyDir), filename);
    if (!fs.existsSync(target)) return null;
    return JSON.parse(fs.readFileSync(target, 'utf8'));
  } catch {
    return null;
  }
}

/**
 * Runs a full 3-exchange RFC 9591 `ed25519_FROST` DKG over live HotPocket NPL.
 * Pairwise Round-2 secret shares are encrypted end-to-end with ephemeral
 * X25519 + HKDF-SHA256 + AES-256-GCM.
 */
async function runLiveWatcherFrostDkgOverNpl({
  ctx,
  elector,
  threshold,
  sessionTag,
  timeoutMs = 6000,
}) {
  const members = elector.members;
  const n = members.length;
  const myPub = elector.myPubKey;
  const myIndex = members.indexOf(myPub);
  if (myIndex < 0) throw new Error('Current watcher node is not in active UNL');

  const idByMember = new Map(members.map((pub, idx) => [pub, ed25519_FROST.Identifier.fromNumber(idx + 1)]));
  const myId = idByMember.get(myPub);
  const r1 = ed25519_FROST.DKG.round1(myId, { min: threshold, max: n });
  const eph = generateEphemeralX25519KeyPair();
  const sessionId = `ew-ed25519-${sessionTag}`;

  try {
    // Exchange 1: DKG Round-1 commitments + PoK + ephemeral X25519 pubkey
    const v1 = await elector.vote(
      `ew-dkg1-${sessionId}`,
      {
        id: myId,
        commitmentHex: r1.public.commitment.map(toHex),
        pokHex: toHex(r1.public.proofOfKnowledge),
        x25519PubHex: toHex(eph.publicKey),
      },
      { expected: n, timeoutMs }
    );

    const r1ByMember = new Map();
    for (const v of v1) {
      const expectedId = idByMember.get(v.sender);
      if (!expectedId || !v.data || v.data.id !== expectedId) continue;
      if (!Array.isArray(v.data.commitmentHex) || !v.data.pokHex || !v.data.x25519PubHex) continue;
      r1ByMember.set(v.sender, {
        id: expectedId,
        x25519Pub: toU8(v.data.x25519PubHex),
        publicPkg: {
          identifier: expectedId,
          commitment: v.data.commitmentHex.map(toU8),
          proofOfKnowledge: toU8(v.data.pokHex),
        },
      });
    }
    if (r1ByMember.size !== n) {
      throw new Error(`Live FROST DKG Round 1 incomplete: ${r1ByMember.size}/${n}`);
    }

    const others = members.filter((m) => m !== myPub);
    const othersR1 = others.map((m) => r1ByMember.get(m).publicPkg);

    // Exchange 2: Pairwise encrypted Round-2 secret shares
    const r2Map = ed25519_FROST.DKG.round2(r1.secret, othersR1);
    const encryptedShares = {};
    for (const peer of others) {
      const peerInfo = r1ByMember.get(peer);
      encryptedShares[peerInfo.id] = encryptDkgShare({
        senderId: myId,
        receiverId: peerInfo.id,
        senderX25519Priv: eph.secretKey,
        receiverX25519Pub: peerInfo.x25519Pub,
        shareBytes: r2Map[peerInfo.id].signingShare,
        sessionId,
      });
    }

    const v2 = await elector.vote(
      `ew-dkg2-${sessionId}`,
      { id: myId, shares: encryptedShares },
      { expected: n, timeoutMs }
    );

    const receivedR2 = [];
    for (const peer of others) {
      const peerInfo = r1ByMember.get(peer);
      const msg = v2.find((x) => x.sender === peer && x.data?.id === peerInfo.id);
      const env = msg?.data?.shares?.[myId];
      if (!env) throw new Error(`Live FROST DKG Round 2 missing share from ${peer.slice(0, 12)}`);
      const plainBytes = decryptDkgShare({
        envelope: env,
        receiverX25519Priv: eph.secretKey,
        senderX25519Pub: peerInfo.x25519Pub,
        sessionId,
      });
      receivedR2.push({ identifier: peerInfo.id, signingShare: plainBytes });
    }

    // Round 3: Finalize shares and derive shared group Ed25519 public key
    const finalized = ed25519_FROST.DKG.round3(r1.secret, othersR1, receivedR2);
    const groupPubKey = Buffer.from(finalized.public.commitments[0]);
    const groupPubKeyHex = groupPubKey.toString('hex');

    // Exchange 3: Verify all N watchers derived the exact same group public key
    const v3 = await elector.vote(
      `ew-dkg3-${sessionId}`,
      { id: myId, groupPubKeyHex },
      { expected: n, timeoutMs }
    );
    if (v3.length !== n || v3.some((x) => x.data?.groupPubKeyHex !== groupPubKeyHex)) {
      throw new Error('Live FROST DKG Round 3 group public key mismatch across watchers');
    }

    return {
      curve: 'ed25519',
      pubKeyHex: myPub,
      rank: myIndex + 1,
      id: myId,
      secret: finalized.secret,
      public: finalized.public,
      groupPubKey,
      groupPubKeyHex,
    };
  } finally {
    try {
      if (ed25519_FROST.DKG.clean) ed25519_FROST.DKG.clean(r1.secret);
    } catch {
      // best-effort secret zeroing
    }
  }
}

/**
 * Ensures the live Watcher UNL cluster holds a shared `t-of-n` RFC 9591 `ed25519_FROST`
 * threshold signing key persisted strictly OUTSIDE `contract_fs` (`keyDir`, mode `0o600`).
 */
async function ensureLiveWatcherFrostKeys({
  ctx,
  elector,
  keyDir,
  threshold,
  timeoutMs = 6000,
  statusTimeoutMs = Math.min(1500, timeoutMs),
}) {
  const n = elector.members.length;
  const effectiveThreshold = Math.min(n, Math.max(2, Number(threshold || Math.ceil((2 * n) / 3))));
  const mHash = membersDigest(elector.members, effectiveThreshold);

  let keyPkg = loadKeyPackage(keyDir, 'watcher-frost.json');
  let meta = loadMetaSafe(keyDir, 'watcher-frost-meta.json');
  const localReady = Boolean(keyPkg && meta && meta.membersHash === mHash && keyPkg.groupPubKeyHex);

  const statusVotes = await elector.vote(
    `ew-frost-status-${ctx.lclSeqNo || 0}`,
    {
      ready: localReady,
      membersHash: mHash,
      groupPubKeyHex: localReady ? keyPkg.groupPubKeyHex : null,
    },
    { expected: n, timeoutMs: statusTimeoutMs }
  );

  const anyUnready = statusVotes.some((v) => v.data?.ready !== true);
  const matchingReady = statusVotes.filter(
    (v) => v.data?.ready === true && v.data?.membersHash === mHash && v.data?.groupPubKeyHex === keyPkg?.groupPubKeyHex
  ).length;

  if (localReady && !anyUnready && matchingReady >= effectiveThreshold) {
    return {
      ready: true,
      freshlyGenerated: false,
      threshold: effectiveThreshold,
      keyPkg,
      groupPubKeyHex: keyPkg.groupPubKeyHex,
    };
  }

  if (statusVotes.length < n) {
    return {
      ready: false,
      error: `waiting_for_all_watchers_for_dkg:${statusVotes.length}/${n}`,
      threshold: effectiveThreshold,
      keyPkg: null,
      groupPubKeyHex: null,
    };
  }

  const sessionTag = `${ctx.lclSeqNo || 0}-${mHash.slice(0, 8)}`;
  keyPkg = await runLiveWatcherFrostDkgOverNpl({
    ctx,
    elector,
    threshold: effectiveThreshold,
    sessionTag,
    timeoutMs,
  });

  saveKeyPackageAtomic(keyDir, 'watcher-frost.json', keyPkg);
  saveMetaAtomic(keyDir, 'watcher-frost-meta.json', {
    membersHash: mHash,
    threshold: effectiveThreshold,
    groupPubKeyHex: keyPkg.groupPubKeyHex,
    createdAtLcl: Number(ctx.lclSeqNo || 0),
  });

  return {
    ready: true,
    freshlyGenerated: true,
    threshold: effectiveThreshold,
    keyPkg,
    groupPubKeyHex: keyPkg.groupPubKeyHex,
  };
}

/**
 * Signs an EverWatch certificate (`GUARD_CERT`, `ISOLATE_CERT`, `PATCH_CERT`) over live
 * HotPocket NPL using 2-exchange RFC 9591 `ed25519_FROST` with per-share `verifyShare`
 * identifiable-abort blame detection and deterministic quorum rotation.
 */
async function signCertificateOverLiveNpl({
  ctx,
  elector,
  keyPkg,
  certType,
  payload,
  lclSeqNo = 0,
  quarantinedIds = [],
  tag,
  timeoutMs = 5000,
  faultMode = null,
}) {
  if (!Object.values(CERT_TYPES).includes(certType)) {
    throw new Error(`Unsupported certificate type: ${certType}`);
  }
  const msgBytes = new Uint8Array(domainHashBytes(certType, payload));
  const digestHex = Buffer.from(msgBytes).toString('hex');
  const members = elector.members;
  const n = members.length;
  const min = keyPkg.public.signers.min;
  const idByMember = new Map(members.map((pub, idx) => [pub, ed25519_FROST.Identifier.fromNumber(idx + 1)]));
  const memberById = new Map([...idByMember.entries()].map(([pub, id]) => [id, pub]));
  const myId = keyPkg.secret.identifier;

  const localExcluded = new Set(quarantinedIds);
  const blamedSigners = [];

  for (let attempt = 0; attempt < n; attempt++) {
    // Exchange 1: Fresh in-RAM nonces (NEVER persisted to disk)
    let myCommitObj = null;
    let payload1 = { id: myId, commit: null };
    if (!localExcluded.has(myId) && faultMode !== 'offline') {
      myCommitObj = ed25519_FROST.commit(keyPkg.secret);
      payload1 = {
        id: myId,
        commit: {
          identifier: myId,
          hidingHex: toHex(myCommitObj.commitments.hiding),
          bindingHex: toHex(myCommitObj.commitments.binding),
        },
      };
    }

    const v1 = await elector.vote(`ew-sign1-${tag}-${attempt}`, payload1, { expected: n, timeoutMs });
    const commitById = new Map();
    for (const v of v1) {
      const expectedId = idByMember.get(v.sender);
      if (!expectedId || localExcluded.has(expectedId)) continue;
      const c = v.data?.commit;
      if (!c || c.identifier !== expectedId || !c.hidingHex || !c.bindingHex) continue;
      commitById.set(expectedId, {
        identifier: expectedId,
        hiding: toU8(c.hidingHex),
        binding: toU8(c.bindingHex),
      });
    }

    const selectedIds = selectRotatedQuorum([...commitById.keys()], min, lclSeqNo, attempt, localExcluded);
    if (!selectedIds) {
      return { ok: false, error: 'insufficient_honest_watchers', certificate: null, blamedSigners };
    }

    const commitmentList = selectedIds.map((id) => commitById.get(id));

    // Exchange 2: Selected signers emit partial shares; others emit null to resolve fast
    let payload2 = { id: myId, shareHex: null };
    if (selectedIds.includes(myId) && myCommitObj) {
      if (faultMode === 'drop_round2') {
        payload2 = { id: myId, shareHex: null };
      } else {
        let sigShare = ed25519_FROST.signShare(keyPkg.secret, keyPkg.public, myCommitObj.nonces, commitmentList, msgBytes);
        if (faultMode === 'corrupt_round2') {
          const bad = new Uint8Array(sigShare);
          bad[0] ^= 0xff;
          sigShare = bad;
        }
        payload2 = { id: myId, shareHex: toHex(sigShare) };
      }
    }

    const v2 = await elector.vote(`ew-sign2-${tag}-${attempt}`, payload2, { expected: n, timeoutMs });
    const shareById = new Map();
    for (const v of v2) {
      const expectedId = idByMember.get(v.sender);
      if (expectedId && v.data?.id === expectedId && typeof v.data.shareHex === 'string') {
        shareById.set(expectedId, toU8(v.data.shareHex));
      }
    }

    // Identifiable-abort per-share verification
    const validShares = {};
    const roundBlame = [];
    for (const id of selectedIds) {
      const sh = shareById.get(id);
      if (!sh) {
        roundBlame.push({ id, pubKeyHex: memberById.get(id), reason: 'missing_share', attempt });
        continue;
      }
      let shareOk = false;
      try {
        shareOk = ed25519_FROST.verifyShare(keyPkg.public, commitmentList, msgBytes, id, sh);
      } catch {
        shareOk = false;
      }
      if (!shareOk) {
        roundBlame.push({ id, pubKeyHex: memberById.get(id), reason: 'invalid_share', attempt });
        continue;
      }
      validShares[id] = sh;
    }

    if (roundBlame.length > 0) {
      for (const b of roundBlame) {
        blamedSigners.push(b);
        localExcluded.add(b.id);
      }
      continue;
    }

    const signature = ed25519_FROST.aggregate(keyPkg.public, commitmentList, msgBytes, validShares);
    const verified = ed25519.verify(signature, msgBytes, new Uint8Array(keyPkg.groupPubKey));
    if (!verified) {
      return { ok: false, error: 'aggregate_verification_failed', certificate: null, blamedSigners };
    }

    return {
      ok: true,
      certificate: {
        version: 1,
        certType,
        payload,
        digestHex,
        signatureHex: Buffer.from(signature).toString('hex'),
        groupPubKeyHex: keyPkg.groupPubKeyHex,
        signerIds: selectedIds,
        signerPubKeys: selectedIds.map((id) => memberById.get(id)),
        lclSeqNo: Number(lclSeqNo),
      },
      blamedSigners,
    };
  }

  return { ok: false, error: 'max_attempts_exceeded', certificate: null, blamedSigners };
}

module.exports = {
  LiveNplElector,
  bftAgree,
  runLiveWatcherFrostDkgOverNpl,
  ensureLiveWatcherFrostKeys,
  signCertificateOverLiveNpl,
};
