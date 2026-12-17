'use strict';

const fs = require('fs');
const path = require('path');
const { canonicalStringify, sha256Hex } = require('../src/core/canonical');

/**
 * Rolling deterministic Proof-of-Vulnerability (PoV) & Shadow Traffic Ring Buffer.
 *
 * Persisted strictly OUTSIDE HotPocket's FUSE `contract_fs/mnt` (`cacheDir`) so
 * per-node cache hygiene never interferes with consensus state hashing.
 */
class PoVRingBuffer {
  constructor({ appId, cacheDir = null, capacity = 128 } = {}) {
    if (!appId) throw new Error('PoVRingBuffer requires appId');
    this.appId = appId;
    this.capacity = Math.max(4, Number(capacity || 128));
    this.filePath = null;
    if (cacheDir) {
      const resolved = path.resolve(cacheDir);
      if (resolved.includes(`${path.sep}contract_fs${path.sep}`)) {
        throw new Error('PoVRingBuffer cacheDir must be strictly outside contract_fs');
      }
      this.filePath = path.join(resolved, 'everwatch-pov-ring.json');
    }
    this.entries = [];
    if (this.filePath && fs.existsSync(this.filePath)) {
      try {
        const loaded = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
        if (Array.isArray(loaded.entries)) {
          this.entries = loaded.entries.slice(-this.capacity);
        }
      } catch {
        this.entries = [];
      }
    }
  }

  recordRound({
    lclSeqNo,
    timestampMs,
    preState,
    userInputs = [],
    nplObservations = [],
    postStateHash = null,
    invariantFailures = [],
  }) {
    const entry = {
      lclSeqNo: Number(lclSeqNo),
      timestampMs: Number(timestampMs),
      preStateSnapshot: JSON.parse(canonicalStringify(preState)),
      userInputs: JSON.parse(canonicalStringify(userInputs)),
      nplObservations: JSON.parse(canonicalStringify(nplObservations)),
      postStateHash,
      invariantFailures: JSON.parse(canonicalStringify(invariantFailures)),
    };
    this.entries.push(entry);
    if (this.entries.length > this.capacity) {
      this.entries.splice(0, this.entries.length - this.capacity);
    }
    this.saveAtomic();
    return entry;
  }

  saveAtomic() {
    if (!this.filePath) return;
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
    const tmp = `${this.filePath}.${process.pid}.tmp`;
    fs.writeFileSync(
      tmp,
      JSON.stringify({ appId: this.appId, entries: this.entries }, null, 2) + '\n',
      { mode: 0o600 }
    );
    fs.renameSync(tmp, this.filePath);
  }

  getRecentRounds(limit = 20) {
    return this.entries.slice(-Math.max(1, Number(limit)));
  }

  /**
   * Extracts a self-contained, deterministic ReproducerBundle for an anomalous round,
   * bundling preceding clean rounds (`shadowHistory`) for Gate-3 live shadow traffic replay.
   */
  extractReproducerBundle(lclSeqNo, violatedInvariant, { shadowDepth = 20, faultCategory = 'invariant_violation' } = {}) {
    const idx = this.entries.findIndex((e) => e.lclSeqNo === Number(lclSeqNo));
    if (idx === -1) {
      throw new Error(`Round lclSeqNo=${lclSeqNo} not found in PoVRingBuffer`);
    }
    const target = this.entries[idx];
    const cleanBefore = this.entries
      .slice(0, idx)
      .filter((e) => !e.invariantFailures || e.invariantFailures.length === 0)
      .slice(-Math.max(1, Number(shadowDepth)));

    const core = {
      appId: this.appId,
      lclSeqNo: target.lclSeqNo,
      timestampMs: target.timestampMs,
      violatedInvariant: String(violatedInvariant),
      faultCategory: String(faultCategory),
      preStateSnapshot: target.preStateSnapshot,
      userInputs: target.userInputs,
      nplObservations: target.nplObservations,
      shadowHistory: cleanBefore.map((r) => ({
        lclSeqNo: r.lclSeqNo,
        timestampMs: r.timestampMs,
        preStateSnapshot: r.preStateSnapshot,
        userInputs: r.userInputs,
        nplObservations: r.nplObservations,
        expectedPostStateHash: r.postStateHash,
      })),
    };
    const bundleId = `pov-${sha256Hex(canonicalStringify(core)).slice(0, 16)}`;
    return {
      bundleId,
      ...core,
    };
  }
}

module.exports = {
  PoVRingBuffer,
};
