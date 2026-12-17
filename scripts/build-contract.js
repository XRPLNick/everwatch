#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const esbuild = require('esbuild');
const { computeCodeHash } = require('../src/core/canonical');

const ROOT = path.resolve(__dirname, '..');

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
