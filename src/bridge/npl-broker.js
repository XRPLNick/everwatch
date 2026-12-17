'use strict';

const fs = require('fs');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { canonicalStringify, domainHashBytes } = require('../core/canonical');

function stripEdPrefix(hex) {
  const clean = String(hex || '').trim().toLowerCase();
  return clean.length === 66 && clean.startsWith('ed') ? clean.slice(2) : clean;
}

function signEnvelope(body, privKeyHex, senderPubKeyHex) {
  const rawPriv = stripEdPrefix(privKeyHex);
  const msg = new Uint8Array(domainHashBytes('NPL_ENVELOPE', body));
  const sig = ed25519.sign(msg, new Uint8Array(Buffer.from(rawPriv, 'hex')));
  return {
    senderPubKey: String(senderPubKeyHex).trim().toLowerCase(),
    body,
    signatureHex: Buffer.from(sig).toString('hex'),
  };
}

function verifyEnvelope(envelope) {
  try {
    if (!envelope || typeof envelope !== 'object' || !envelope.body || !envelope.senderPubKey || !envelope.signatureHex) {
      return false;
    }
    const rawPub = stripEdPrefix(envelope.senderPubKey);
    if (!/^[0-9a-f]{64}$/.test(rawPub)) return false;
    const sigHex = String(envelope.signatureHex).trim().toLowerCase();
    if (!/^[0-9a-f]{128}$/.test(sigHex)) return false;
    const msg = new Uint8Array(domainHashBytes('NPL_ENVELOPE', envelope.body));
    return ed25519.verify(
      new Uint8Array(Buffer.from(sigHex, 'hex')),
      msg,
      new Uint8Array(Buffer.from(rawPub, 'hex'))
    );
  } catch {
    return false;
  }
}

/**
 * HotPocket NPL (Node Party Line) broker for EverWatch watcher-to-watcher messaging.
 * Buffers asynchronous NPL packets strictly outside `contract_fs/mnt` so WAN jitter
 * never causes a stateHash fork across nodes.
 */
class NplBroker {
  constructor(ctx, { cacheDir = null } = {}) {
    this.ctx = ctx;
    this.cacheDir = cacheDir;
    this.myPubKey = ctx && ctx.publicKey ? String(ctx.publicKey).trim().toLowerCase() : null;
    this.myPrivKey = ctx && ctx.privateKey ? String(ctx.privateKey).trim().toLowerCase() : null;
    this.members = this._extractMembers(ctx);
    this.memberSet = new Set(this.members);
    this.received = new Map();
    this.rawListeners = new Set();
    this.seq = 0;

    if (ctx && !ctx.readonly && ctx.unl && typeof ctx.unl.onMessage === 'function') {
      ctx.unl.onMessage((node, rawMsg) => {
        const sender = node && node.publicKey ? String(node.publicKey).trim().toLowerCase() : null;
        this._handleIncoming(sender, rawMsg);
        for (const fn of this.rawListeners) {
          try {
            fn(sender, rawMsg);
          } catch {
            // isolate listener errors
          }
        }
      });
    }
  }

  addRawListener(fn) {
    if (typeof fn === 'function') this.rawListeners.add(fn);
    return () => this.rawListeners.delete(fn);
  }

  _extractMembers(ctx) {
    if (!ctx || !ctx.unl || typeof ctx.unl.list !== 'function') return [];
    return ctx.unl
      .list()
      .map((n) => String(n.publicKey || '').trim().toLowerCase())
      .filter(Boolean)
      .sort();
  }

  _handleIncoming(transportSenderPubKey, rawMsg) {
    try {
      const text = Buffer.isBuffer(rawMsg) || rawMsg instanceof Uint8Array
        ? Buffer.from(rawMsg).toString('utf8')
        : String(rawMsg);
      const envelope = JSON.parse(text);
      const sender = String(envelope.senderPubKey || '').trim().toLowerCase();
      if (!sender || !this.memberSet.has(sender)) return;
      if (transportSenderPubKey && transportSenderPubKey !== sender) return;
      if (!verifyEnvelope(envelope)) return;

      const dedupKey = `${sender}:${envelope.body.lclSeqNo ?? 0}:${envelope.body.seq ?? 0}:${envelope.body.type || ''}`;
      if (!this.received.has(dedupKey)) {
        this.received.set(dedupKey, envelope);
      }
    } catch {
      // Ignore malformed NPL messages silently
    }
  }

  async broadcast(body) {
    if (!this.ctx || this.ctx.readonly || !this.ctx.unl || typeof this.ctx.unl.send !== 'function') {
      return null;
    }
    const enriched = {
      ...body,
      lclSeqNo: body.lclSeqNo !== undefined ? body.lclSeqNo : Number(this.ctx.lclSeqNo || 0),
      seq: ++this.seq,
    };
    const envelope = signEnvelope(enriched, this.myPrivKey, this.myPubKey);
    const payload = Buffer.from(canonicalStringify(envelope), 'utf8');
    await this.ctx.unl.send(payload);
    // Record self-envelope locally too so deterministic collection includes self
    this._handleIncoming(this.myPubKey, payload);
    return envelope;
  }

  collectSorted(filterType = null) {
    const out = [];
    for (const env of this.received.values()) {
      if (filterType && env.body.type !== filterType) continue;
      out.push(env);
    }
    out.sort((a, b) => {
      if (a.senderPubKey !== b.senderPubKey) return a.senderPubKey < b.senderPubKey ? -1 : 1;
      const sa = Number(a.body.seq || 0);
      const sb = Number(b.body.seq || 0);
      if (sa !== sb) return sa - sb;
      const ta = String(a.body.type || '');
      const tb = String(b.body.type || '');
      return ta < tb ? -1 : ta > tb ? 1 : 0;
    });
    return out;
  }

  persistBufferOutsideContractFs(filename = 'npl-observations.json') {
    if (!this.cacheDir) return null;
    const resolved = path.resolve(this.cacheDir);
    if (resolved.includes(`${path.sep}contract_fs${path.sep}`)) {
      throw new Error('Refusing to persist async NPL buffer inside contract_fs');
    }
    fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
    const target = path.join(resolved, filename);
    const tmp = `${target}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.collectSorted(), null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, target);
    return target;
  }
}

module.exports = {
  signEnvelope,
  verifyEnvelope,
  NplBroker,
};
