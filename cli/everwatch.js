#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { defineEverWatchManifest } = require('../sdk/manifest');
const { auditCandidatePatch } = require('../src/sandbox/static-audit');
const { verifyCandidatePatchInSandbox } = require('../src/sandbox/verifier');
const { EverWatchClusterSim } = require('../sim/cluster-sim');

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    }
  }
  return flags;
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const flags = parseFlags(rest);

  if (!cmd || cmd === '--help' || cmd === '-h') {
    console.log([
      'EverWatch CLI — Decentralized Real-Time Active Defense on Evernode',
      '',
      'Commands:',
      '  init-manifest  --app <id> --mode <non_custodial|zero_admin_vault> --pubkey <64hex> [--out everwatch.manifest.json]',
      '  audit-patch    --file <path> [--manifest <everwatch.manifest.json>]',
      '  verify-sandbox --workspace <dir> --patch <file> --rel <relPath> --bundle <pov.json> --manifest <manifest.json>',
      '  simulate       Run full 5-of-7 HotPocket BFT defense drills (Sovereign Mesh, Everlink, SuperDEX)',
    ].join('\n'));
    return;
  }

  if (cmd === 'init-manifest') {
    const appId = flags.app || 'my-evernode-app';
    const custodyMode = flags.mode || 'non_custodial';
    const pubkey = flags.pubkey || '0'.repeat(64);
    const manifest = defineEverWatchManifest({
      appId,
      version: '1.0.0',
      custodyMode,
      watcherQuorumPubKeyHex: pubkey,
      unlFused: custodyMode === 'zero_admin_vault',
      protectedPaths: ['src/crypto/', 'src/keys/'],
      numericCaps: {
        maxHourlyOutflowBps: { baseline: '2000', direction: 'lower_only', min: '0' },
        minConfirmations: { baseline: '6', direction: 'raise_only', max: '144' },
      },
      routes: ['DEFAULT_ROUTE'],
      invariants: [
        { id: 'state_solvency_or_safety', description: 'Core application safety invariant', severity: 'critical' },
      ],
      maxGuardTtlRounds: 600,
      minPatchWatchers: 5,
    });
    const outPath = flags.out ? path.resolve(flags.out) : null;
    if (outPath) {
      fs.writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
      console.log(`Wrote valid EverWatch manifest to ${outPath}`);
    } else {
      console.log(JSON.stringify(manifest, null, 2));
    }
    return;
  }

  if (cmd === 'audit-patch') {
    if (!flags.file) throw new Error('--file <path> is required');
    const filePath = path.resolve(flags.file);
    const rel = flags.rel || path.basename(filePath);
    const manifest = flags.manifest ? JSON.parse(fs.readFileSync(path.resolve(flags.manifest), 'utf8')) : null;
    const res = auditCandidatePatch({
      patchFiles: { [rel]: fs.readFileSync(filePath, 'utf8') },
      manifest,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
    return;
  }

  if (cmd === 'verify-sandbox') {
    if (!flags.workspace || !flags.patch || !flags.bundle || !flags.manifest) {
      throw new Error('--workspace, --patch, --bundle, and --manifest are required');
    }
    const rel = flags.rel || 'index.js';
    const patchContent = fs.readFileSync(path.resolve(flags.patch), 'utf8');
    const bundle = JSON.parse(fs.readFileSync(path.resolve(flags.bundle), 'utf8'));
    const manifest = JSON.parse(fs.readFileSync(path.resolve(flags.manifest), 'utf8'));
    const res = verifyCandidatePatchInSandbox({
      targetWorkspaceDir: path.resolve(flags.workspace),
      targetEntryRel: flags.entry || 'index.js',
      patchFiles: { [rel]: patchContent },
      reproducerBundle: bundle,
      manifest,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
    return;
  }

  if (cmd === 'simulate') {
    const sim = new EverWatchClusterSim({ min: 5, max: 7 });
    const summary = await sim.runFullTrilogyDrills();
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(`everwatch cli error: ${err.message}`);
  process.exit(1);
});
