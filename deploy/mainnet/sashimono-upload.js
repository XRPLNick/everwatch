#!/usr/bin/env node
'use strict';

/**
 * EverWatch Mainnet Sashimono Packager & BSON Bootstrap Uploader
 *
 * Packages either:
 *   - EverWatch 5-Node Watcher Cluster (`index.js`, `runner-worker.js`, `everwatch.config.json`, `hp.cfg.override`, `install.sh`)
 *   - EverWatch 3-Node Protected Target Cluster (`index.js`, `kernel.wasm` v1, `target.config.json`, `hp.cfg.override`, `install.sh`)
 * into byte-deterministic ZIP archives (STRICTLY excluding any API keys or wallet secrets)
 * and uploads them to Sashimono Node 1 via HotPocket BSON bootstrap protocol.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const esbuild = require('esbuild');
const HotPocket = require('hotpocket-js-client');

const { buildContract } = require('../../scripts/build-contract');
const { buildDeterministicZip } = require('../sashimono-bundle');
const { compileSwapKernelWasm } = require('../../src/wasm');

const ROOT = path.resolve(__dirname, '..', '..');

function encodeBsonUploadDocument(zipBuffer) {
  const parts = [];
  const typeVal = Buffer.from('upload\0', 'utf8');
  const typeLen = Buffer.alloc(4);
  typeLen.writeInt32LE(typeVal.length, 0);
  parts.push(Buffer.from([0x02]), Buffer.from('type\0', 'utf8'), typeLen, typeVal);

  const binLen = Buffer.alloc(4);
  binLen.writeInt32LE(zipBuffer.length, 0);
  parts.push(Buffer.from([0x05]), Buffer.from('content\0', 'utf8'), binLen, Buffer.from([0x00]), zipBuffer);

  const body = Buffer.concat(parts);
  const total = Buffer.alloc(4);
  total.writeInt32LE(4 + body.length + 1, 0);
  return Buffer.concat([total, body, Buffer.from([0x00])]);
}

function decodeFlatBsonDocument(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const docLen = b.readInt32LE(0);
  if (docLen !== b.length || b[b.length - 1] !== 0x00) {
    throw new Error(`Invalid BSON framing (declared=${docLen}, actual=${b.length})`);
  }
  const out = {};
  let off = 4;
  while (off < b.length - 1) {
    const type = b[off++];
    const nul = b.indexOf(0x00, off);
    if (nul === -1) throw new Error('Unterminated BSON key');
    const key = b.subarray(off, nul).toString('utf8');
    off = nul + 1;
    if (type === 0x02) {
      const len = b.readInt32LE(off);
      off += 4;
      out[key] = b.subarray(off, off + len - 1).toString('utf8');
      off += len;
    } else if (type === 0x05) {
      const len = b.readInt32LE(off);
      off += 4;
      off += 1;
      out[key] = Buffer.from(b.subarray(off, off + len));
      off += len;
    } else if (type === 0x08) {
      out[key] = b[off++] !== 0;
    } else if (type === 0x10) {
      out[key] = b.readInt32LE(off);
      off += 4;
    } else if (type === 0x12) {
      out[key] = b.readBigInt64LE(off);
      off += 8;
    } else if (type === 0x01) {
      out[key] = b.readDoubleLE(off);
      off += 8;
    } else if (type === 0x0a) {
      out[key] = null;
    } else if (type === 0x03 || type === 0x04) {
      const subLen = b.readInt32LE(off);
      out[key] = decodeFlatBsonDocument(b.subarray(off, off + subLen));
      off += subLen;
    } else {
      throw new Error(`Unsupported BSON type 0x${type.toString(16)}`);
    }
  }
  return out;
}

function createSashimonoInstallSh() {
  return [
    '#!/bin/sh',
    'set -eu',
    'mkdir -p -m 700 /contract/keys /contract/cache',
    'exit 0',
    '',
  ].join('\n');
}

function buildHpCfgOverride({ unl = null, roundtimeMs = 2500, thresholdPct = 80, consensusMode = 'public', nplMode = 'public' }) {
  const base = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'hp.cfg.override'), 'utf8'));
  base.contract = {
    ...base.contract,
    bin_path: '/usr/bin/node',
    bin_args: 'index.js',
    environment: {
      EVERWATCH_KEY_DIR: '/contract/keys',
      EVERWATCH_CACHE_DIR: '/contract/cache',
      NODE_TLS_REJECT_UNAUTHORIZED: '0',
    },
    consensus: {
      ...base.contract.consensus,
      mode: consensusMode,
      roundtime: Number(roundtimeMs),
      threshold: Number(thresholdPct),
    },
    npl: { mode: nplMode },
  };
  if (Array.isArray(unl) && unl.length > 0) {
    base.contract.unl = [...unl].sort();
  }
  base.mesh = {
    ...base.mesh,
    msg_forwarding: true,
    peer_discovery: { enabled: true, interval: 10000 },
  };
  base.user = {
    ...base.user,
    idle_timeout: 180000,
  };
  return base;
}

async function buildWatcherMainnetBundle({ outDir, watcherConfig, genesisUnl, roundtimeMs = 2500 }) {
  fs.mkdirSync(outDir, { recursive: true });
  const built = await buildContract({ outDir });
  const stampedConfig = {
    ...watcherConfig,
    expectedCodeHash: built.codeHash,
  };
  const hpOverride = buildHpCfgOverride({
    unl: genesisUnl,
    roundtimeMs,
    thresholdPct: 80,
    consensusMode: 'public',
    nplMode: 'public',
  });

  const zipBuffer = buildDeterministicZip([
    { name: 'index.js', data: fs.readFileSync(built.outFile), mode: 0o644 },
    { name: 'runner-worker.js', data: fs.readFileSync(built.workerDst), mode: 0o644 },
    { name: 'everwatch.config.json', data: Buffer.from(JSON.stringify(stampedConfig, null, 2) + '\n', 'utf8'), mode: 0o644 },
    { name: 'hp.cfg.override', data: Buffer.from(JSON.stringify(hpOverride, null, 2) + '\n', 'utf8'), mode: 0o644 },
    { name: 'install.sh', data: Buffer.from(createSashimonoInstallSh(), 'utf8'), mode: 0o755 },
  ]);

  const zipPath = path.join(outDir, 'everwatch-watchers-mainnet.zip');
  fs.writeFileSync(zipPath, zipBuffer);
  return {
    zipPath,
    zipBuffer,
    zipSha256: crypto.createHash('sha256').update(zipBuffer).digest('hex'),
    codeHash: built.codeHash,
  };
}

async function buildTargetMainnetBundle({ outDir, targetConfig, genesisUnl, roundtimeMs = 2500 }) {
  fs.mkdirSync(outDir, { recursive: true });
  const outFile = path.join(outDir, 'index.js');
  await esbuild.build({
    entryPoints: [path.join(ROOT, 'deploy', 'local', 'protected-target-contract.js')],
    bundle: true,
    platform: 'node',
    target: 'node20',
    format: 'cjs',
    outfile: outFile,
    legalComments: 'none',
    minify: false,
  });

  const kernelV1 = compileSwapKernelWasm({ patched: false });
  const hpOverride = buildHpCfgOverride({
    unl: genesisUnl,
    roundtimeMs,
    thresholdPct: 66,
    consensusMode: 'public',
    nplMode: 'public',
  });

  const zipBuffer = buildDeterministicZip([
    { name: 'index.js', data: fs.readFileSync(outFile), mode: 0o644 },
    { name: 'kernel.wasm', data: kernelV1.wasmBytes, mode: 0o644 },
    { name: 'target.config.json', data: Buffer.from(JSON.stringify(targetConfig, null, 2) + '\n', 'utf8'), mode: 0o644 },
    { name: 'hp.cfg.override', data: Buffer.from(JSON.stringify(hpOverride, null, 2) + '\n', 'utf8'), mode: 0o644 },
    { name: 'install.sh', data: Buffer.from(createSashimonoInstallSh(), 'utf8'), mode: 0o755 },
  ]);

  const zipPath = path.join(outDir, 'everwatch-target-mainnet.zip');
  fs.writeFileSync(zipPath, zipBuffer);
  return {
    zipPath,
    zipBuffer,
    zipSha256: crypto.createHash('sha256').update(zipBuffer).digest('hex'),
    kernelV1Sha256: kernelV1.sha256,
  };
}

async function uploadSashimonoBundle({
  wsUrl,
  ownerPrivateKeyHex,
  zipBuffer,
  contractId = null,
  nodePubKey = null,
  timeoutMs = 60000,
}) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  HotPocket.setLogLevel(1);
  const hpKeys = await HotPocket.generateKeys(ownerPrivateKeyHex);
  const client = await HotPocket.createClient([wsUrl], hpKeys, {
    protocol: HotPocket.protocols.bson,
    connectionTimeoutMs: 15000,
    ...(contractId ? { contractId } : {}),
    ...(nodePubKey ? { trustedServerKeys: [nodePubKey] } : {}),
  });
  const ok = await client.connect();
  if (!ok) throw new Error(`Failed to connect to Sashimono bootstrap contract at ${wsUrl}`);

  try {
    return await new Promise(async (resolve, reject) => {
      let settled = false;
      let accepted = false;
      let postAcceptTimer = null;
      const done = (err, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (postAcceptTimer) clearTimeout(postAcceptTimer);
        if (err) reject(err);
        else resolve(val);
      };
      const timer = setTimeout(() => done(new Error(`Upload timed out after ${timeoutMs}ms`)), timeoutMs);

      client.on(HotPocket.events.unlChange, () => {
        if (accepted) done(null, { type: 'uploadResult', status: 'ok', via: 'unlChange' });
      });

      client.on(HotPocket.events.contractOutput, (res) => {
        for (const out of res.outputs || []) {
          try {
            const parsed = Buffer.isBuffer(out) || out instanceof Uint8Array ? decodeFlatBsonDocument(out) : out;
            if (parsed && parsed.type === 'uploadResult') {
              if (parsed.status === 'ok') return done(null, parsed);
              return done(new Error(`Sashimono upload rejected: ${JSON.stringify(parsed)}`));
            }
          } catch {
            // ignore non-matching output
          }
        }
      });

      try {
        const bsonDoc = encodeBsonUploadDocument(zipBuffer);
        const sub = await client.submitContractInput(bsonDoc, null, 10, true);
        const st = await sub.submissionStatus;
        if (st?.status !== 'accepted') {
          return done(new Error(`Bootstrap input rejected: ${JSON.stringify(st)}`));
        }
        accepted = true;
        postAcceptTimer = setTimeout(
          () => done(null, { type: 'uploadResult', status: 'accepted_transitioning' }),
          20000
        );
      } catch (err) {
        done(err);
      }
    });
  } finally {
    await client.close().catch(() => {});
  }
}

module.exports = {
  encodeBsonUploadDocument,
  decodeFlatBsonDocument,
  buildWatcherMainnetBundle,
  buildTargetMainnetBundle,
  uploadSashimonoBundle,
};
