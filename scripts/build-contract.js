#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const esbuild = require('esbuild');
const { computeCodeHash } = require('../src/core/canonical');

const ROOT = path.resolve(__dirname, '..');

/**
 * Replaces the native/Wasm `blake3` package imported by `hotpocket-js-client`
 * with a pure-JS shim backed by `@noble/hashes/blake3.js` so the bundled
 * single-file Node-20 contract (`dist/index.js`) has zero native addon or
 * external `.wasm` path dependencies inside Sashimono containers.
 */
const nobleBlake3Plugin = {
  name: 'everwatch-noble-blake3-shim',
  setup(build) {
    build.onResolve({ filter: /^blake3$/ }, () => ({
      path: 'everwatch-noble-blake3-shim',
      namespace: 'blake3-shim',
    }));
    build.onLoad({ filter: /.*/, namespace: 'blake3-shim' }, () => ({
      resolveDir: ROOT,
      loader: 'js',
      contents: `
        'use strict';
        const { blake3 } = require('@noble/hashes/blake3.js');
        function toU8(input) {
          if (typeof input === 'string') return Buffer.from(input, 'utf8');
          if (Buffer.isBuffer(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
          if (input instanceof Uint8Array) return input;
          return new Uint8Array(input);
        }
        function formatOut(u8, encoding) {
          const buf = Buffer.from(u8);
          return encoding ? buf.toString(encoding) : buf;
        }
        module.exports = {
          hash(data, opts) {
            const out = blake3(toU8(data));
            return formatOut(out, typeof opts === 'string' ? opts : opts && opts.encoding);
          },
          createHash() {
            const h = blake3.create();
            return {
              update(data) {
                h.update(toU8(data));
                return this;
              },
              digest(encoding) {
                return formatOut(h.digest(), encoding);
              },
            };
          },
        };
      `,
    }));
  },
};

async function buildContract({ outDir = path.join(ROOT, 'dist') } = {}) {
  fs.mkdirSync(outDir, { recursive: true });
  const outFile = path.join(outDir, 'index.js');

  await esbuild.build({
    entryPoints: [path.join(ROOT, 'src', 'index.js')],
    bundle: true,
    platform: 'node',
    target: 'node20',
    format: 'cjs',
    outfile: outFile,
    legalComments: 'none',
    minify: false,
    plugins: [nobleBlake3Plugin],
  });

  // Also bundle standalone zero-dep sandbox worker alongside dist/index.js
  const workerDst = path.join(outDir, 'runner-worker.js');
  fs.copyFileSync(path.join(ROOT, 'src', 'sandbox', 'runner-worker.js'), workerDst);

  const codeHash = computeCodeHash(outFile);
  return { outFile, workerDst, codeHash };
}

if (require.main === module) {
  buildContract()
    .then(({ outFile, codeHash }) => {
      console.log(`[build-contract] Built ${outFile} (sha256=${codeHash})`);
    })
    .catch((err) => {
      console.error('[build-contract] Failed:', err);
      process.exit(1);
    });
}

module.exports = { buildContract };
