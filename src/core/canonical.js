'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

/**
 * Deterministic recursive key-sorted JSON serializer for HotPocket BFT consensus.
 * Rejects raw BigInt, NaN, Infinity, functions, symbols, and root undefined to
 * prevent cross-node stateHash divergence or silent precision loss.
 */
function canonicalStringify(value) {
  if (value === undefined) {
    throw new TypeError('canonicalStringify: root value cannot be undefined');
  }
  return serializeCanonical(value);
}

function serializeCanonical(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`canonicalStringify: non-finite number forbidden (${value})`);
    }
    // Normalize -0 to 0
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (t === 'bigint') {
    throw new TypeError('canonicalStringify: raw BigInt forbidden; serialize as decimal string');
  }
  if (t === 'function' || t === 'symbol' || t === 'undefined') {
    throw new TypeError(`canonicalStringify: unsupported type ${t}`);
  }
  if (Array.isArray(value)) {
    const parts = [];
    for (let i = 0; i < value.length; i++) {
      if (value[i] === undefined) {
        throw new TypeError(`canonicalStringify: undefined element at array index ${i}`);
      }
      parts.push(serializeCanonical(value[i]));
    }
    return `[${parts.join(',')}]`;
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return JSON.stringify(Buffer.from(value).toString('hex'));
  }
  if (t === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const k of keys) {
      parts.push(`${JSON.stringify(k)}:${serializeCanonical(value[k])}`);
    }
    return `{${parts.join(',')}}`;
  }
  throw new TypeError(`canonicalStringify: unsupported value`);
}

function sha256Bytes(data) {
  const hash = crypto.createHash('sha256');
  if (Buffer.isBuffer(data) || data instanceof Uint8Array) {
    hash.update(data);
  } else {
    hash.update(String(data), 'utf8');
  }
  return hash.digest();
}

function sha256Hex(data) {
  return sha256Bytes(data).toString('hex');
}

function domainHashBytes(domainTag, payloadObj) {
  if (typeof domainTag !== 'string' || !domainTag.trim()) {
    throw new TypeError('domainHashBytes: domainTag must be a non-empty string');
  }
  const canonical = canonicalStringify(payloadObj);
  const hash = crypto.createHash('sha256');
  hash.update(`EVERWATCH_V1:${domainTag}\0`, 'utf8');
  hash.update(canonical, 'utf8');
  return hash.digest();
}

function domainHash(domainTag, payloadObj) {
  return domainHashBytes(domainTag, payloadObj).toString('hex');
}

/**
 * Computes a deterministic SHA-256 seal over either:
 * - a single compiled bundle file, OR
 * - all `.js` / `.cjs` / `.mjs` / `.json` source files under a directory
 *   (excluding node_modules and hidden directories).
 */
function computeCodeHash(targetPath, { extensions = ['.js', '.cjs', '.mjs', '.wasm'] } = {}) {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) {
    const h = crypto.createHash('sha256');
    h.update(path.basename(targetPath), 'utf8');
    h.update('\0', 'utf8');
    h.update(fs.readFileSync(targetPath));
    h.update('\0', 'utf8');
    return h.digest('hex');
  }

  const extSet = new Set(extensions);
  const files = [];
  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b ? 1 : 0));
    for (const ent of entries) {
      if (ent.name === 'node_modules' || ent.name.startsWith('.')) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile() && extSet.has(path.extname(ent.name))) {
        files.push(full);
      }
    }
  }
  walk(targetPath);
  files.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const h = crypto.createHash('sha256');
  for (const file of files) {
    const rel = path.relative(targetPath, file).split(path.sep).join('/');
    h.update(rel, 'utf8');
    h.update('\0', 'utf8');
    h.update(fs.readFileSync(file));
    h.update('\0', 'utf8');
  }
  return h.digest('hex');
}

function computeFileMapHash(fileMap) {
  const keys = Object.keys(fileMap || {}).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const h = crypto.createHash('sha256');
  for (const rel of keys) {
    const normRel = rel.replace(/\\/g, '/').replace(/^\/+/, '');
    h.update(normRel, 'utf8');
    h.update('\0', 'utf8');
    const content = fileMap[rel];
    if (Buffer.isBuffer(content) || content instanceof Uint8Array) {
      h.update(content);
    } else {
      h.update(String(content), 'utf8');
    }
    h.update('\0', 'utf8');
  }
  return h.digest('hex');
}

module.exports = {
  canonicalStringify,
  sha256Bytes,
  sha256Hex,
  domainHashBytes,
  domainHash,
  computeCodeHash,
  computeFileMapHash,
};
