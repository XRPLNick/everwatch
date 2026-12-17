#!/usr/bin/env node
'use strict';

/**
 * EverWatch Zero-Dependency Deterministic Evernode Sashimono Bundle Packager.
 *
 * Packages sealed `dist/index.js`, `runner-worker.js`, stamped `everwatch.config.json`,
 * hardened `hp.cfg.override`, and `install.sh` (`0o755`) into a byte-deterministic
 * ZIP archive (`dist/everwatch-sashimono-bundle.zip`) verified across two builds.
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const { spawnSync } = require('child_process');
const { buildContract } = require('../scripts/build-contract');

const ROOT = path.resolve(__dirname, '..');

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function buildDeterministicZip(entries) {
  const sorted = (entries || [])
    .map((e) => ({
      name: String(e.name || '').replace(/^\/+/, '').replace(/\\/g, '/'),
      data: Buffer.isBuffer(e.data) ? e.data : Buffer.from(String(e.data ?? ''), 'utf8'),
      mode: Number(e.mode ?? 0o644),
    }))
    .filter((e) => e.name.length > 0)
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const localParts = [];
  const centralParts = [];
  let offset = 0;

  // Fixed DOS timestamp (2026-01-01 00:00:00) for byte-identical deterministic archives
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;

  for (const entry of sorted) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const uncompressed = entry.data;
    const compressed = zlib.deflateRawSync(uncompressed, { level: 6 });
    const useDeflate = compressed.length < uncompressed.length;
    const payload = useDeflate ? compressed : uncompressed;
    const method = useDeflate ? 8 : 0;
    const crc = crc32(uncompressed);

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0x0800, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(dosTime, 10);
    lfh.writeUInt16LE(dosDate, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(payload.length, 18);
    lfh.writeUInt32LE(uncompressed.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    localParts.push(lfh, nameBuf, payload);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE((3 << 8) | 20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0x0800, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(dosTime, 12);
    cdh.writeUInt16LE(dosDate, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(payload.length, 20);
    cdh.writeUInt32LE(uncompressed.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(((0o100000 | entry.mode) << 16) >>> 0, 38);
    cdh.writeUInt32LE(offset, 42);
    centralParts.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + payload.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

function createInstallScript() {
  return [
    '#!/bin/sh',
    'set -eu',
    'CONTRACT_DIR="$(pwd)"',
    'mkdir -p "${CONTRACT_DIR}/../keys" "${CONTRACT_DIR}/../cache"',
    'chmod 700 "${CONTRACT_DIR}/../keys" "${CONTRACT_DIR}/../cache"',
    'echo "[everwatch] Sashimono contract installed cleanly in ${CONTRACT_DIR}"',
    '',
  ].join('\n');
}

async function packageSashimonoBundle({
  configPath = path.join(ROOT, 'config', 'everwatch.config.example.json'),
  outDir = path.join(ROOT, 'dist'),
  verifyUnzip = false,
} = {}) {
  const { outFile, workerDst, codeHash } = await buildContract({ outDir });
  const baseConfig = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  const stampedConfig = {
    ...baseConfig,
    expectedCodeHash: codeHash,
  };
  const stampedConfigPath = path.join(outDir, 'everwatch.config.json');
  fs.writeFileSync(stampedConfigPath, JSON.stringify(stampedConfig, null, 2) + '\n', 'utf8');

  const hpOverrideBytes = fs.readFileSync(path.join(ROOT, 'config', 'hp.cfg.override'));
  const indexBytes = fs.readFileSync(outFile);
  const workerBytes = fs.readFileSync(workerDst);
  const configBytes = fs.readFileSync(stampedConfigPath);
  const installBytes = Buffer.from(createInstallScript(), 'utf8');

  const entries = [
    { name: 'index.js', data: indexBytes, mode: 0o644 },
    { name: 'runner-worker.js', data: workerBytes, mode: 0o644 },
    { name: 'everwatch.config.json', data: configBytes, mode: 0o644 },
    { name: 'hp.cfg.override', data: hpOverrideBytes, mode: 0o644 },
    { name: 'install.sh', data: installBytes, mode: 0o755 },
  ];

  const zipBuf1 = buildDeterministicZip(entries);
  const zipBuf2 = buildDeterministicZip(entries);
  const sha1 = crypto.createHash('sha256').update(zipBuf1).digest('hex');
  const sha2 = crypto.createHash('sha256').update(zipBuf2).digest('hex');
  if (sha1 !== sha2) {
    throw new Error(`Non-deterministic Sashimono ZIP build! sha1=${sha1} sha2=${sha2}`);
  }

  const zipPath = path.join(outDir, 'everwatch-sashimono-bundle.zip');
  fs.writeFileSync(zipPath, zipBuf1);

  let unzipVerified = false;
  if (verifyUnzip) {
    const tmpUnzip = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-unzip-check-'));
    try {
      const check = spawnSync('unzip', ['-o', zipPath, '-d', tmpUnzip], { encoding: 'utf8' });
      if (check.error && check.error.code === 'ENOENT') {
        // Fallback: verify with python3 zipfile if unzip binary is absent
        const py = spawnSync(
          'python3',
          ['-c', `import zipfile, sys; z=zipfile.ZipFile(sys.argv[1]); bad=z.testzip(); assert bad is None, bad; z.extractall(sys.argv[2]); print(len(z.namelist()))`, zipPath, tmpUnzip],
          { encoding: 'utf8' }
        );
        if (py.status !== 0) throw new Error(`ZIP verification failed: ${py.stderr}`);
      } else if (check.status !== 0) {
        throw new Error(`unzip verification failed: ${check.stderr}`);
      }
      for (const reqFile of ['index.js', 'runner-worker.js', 'everwatch.config.json', 'hp.cfg.override', 'install.sh']) {
        if (!fs.existsSync(path.join(tmpUnzip, reqFile))) {
          throw new Error(`Missing extracted bundle file: ${reqFile}`);
        }
      }
      unzipVerified = true;
    } finally {
      fs.rmSync(tmpUnzip, { recursive: true, force: true });
    }
  }

  return {
    zipPath,
    zipSha256: sha1,
    zipBytes: zipBuf1.length,
    codeHash,
    deterministicVerified: sha1 === sha2,
    unzipVerified,
  };
}

if (require.main === module) {
  const verifyUnzip = process.argv.includes('--verify-unzip');
  packageSashimonoBundle({ verifyUnzip })
    .then((res) => {
      console.log(`[sashimono-bundle] Built ${res.zipPath}`);
      console.log(`[sashimono-bundle] Size=${res.zipBytes} B | ZIP SHA-256=${res.zipSha256} | CodeSeal=${res.codeHash}`);
      console.log(`[sashimono-bundle] Deterministic=${res.deterministicVerified} | UnzipVerified=${res.unzipVerified}`);
    })
    .catch((err) => {
      console.error('[sashimono-bundle] Failed:', err);
      process.exit(1);
    });
}

module.exports = {
  buildDeterministicZip,
  packageSashimonoBundle,
};
