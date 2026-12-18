#!/usr/bin/env node
'use strict';

/**
 * EverWatch v0.3.0 — Staged 8-Host Evernode Mainnet WAN Orchestrator
 *
 * Deploys and proves EverWatch's 8-container architecture across 8 genuinely
 * independent Evernode Mainnet hosts (8 distinct BGP ASNs, /16 subnets, and
 * root domains) using simulated application funds inside the protected AMM Target:
 *   - 5 EverWatch Watcher hosts (`4-of-5` / 80% private BFT + live WAN NPL FROST)
 *   - 3 Protected Target App hosts (`2-of-3` / 66% private BFT + pre-exec 0-loss + live Wasm hot-swap + auto-rollback)
 *
 * Stages:
 *   --stage init       Generate fresh dedicated 0o600 Xahau Mainnet wallet + approver keys,
 *                      persist local 0o600 Gemini API key (NEVER uploaded to hosts or committed),
 *                      and print ONLY the fresh public `r...` funding address.
 *   --stage preflight  Check live Xahau balance & EVR trustline (auto-set trustline if XAH funded),
 *                      verify local Gemini Interactions API readiness, and scan 8 ASN-disjoint
 *                      Evernode Mainnet candidate hosts (0 EVR spent on leases).
 *   --stage deploy     Acquire 8 inbound-verified ASN-disjoint Evernode Mainnet Sashimono leases,
 *                      extend leases, upload Watcher + Target bundles via BSON bootstrap, sync
 *                      K_5 & K_3 meshes, lock 80% / 66% private BFT, complete live 5/5 WAN FROST DKG.
 *   --stage prove      Run all live v0.3.0 cyber-defense, Gemini CRS, explicit approval, auto-rollback,
 *                      and fault-tolerance drills across the 8 Mainnet hosts; publish secret-free
 *                      `proofs/mainnet-8host-v030-proof.json`.
 *   --stage teardown   Terminate all active Mainnet URIToken leases to reclaim refundable XAH reserves.
 */

const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');
const HotPocket = require('hotpocket-js-client');

const { canonicalStringify } = require('../../src/core/canonical');
const { signPatchApproval } = require('../../src/crypto/frost');
const { assessWatcherQuorum } = require('../../src/bridge/quorum-guard');
const { LlmCrsSynthesizer, callGeminiInteractionsJson } = require('../../src/crs/synthesizer');
const {
  compileSwapKernelWasm,
  compileCanaryFaultyKernelWasm,
  compileInfiniteLoopMaliciousWasm,
} = require('../../src/wasm');
const { unwrapJson, hpwsReadQuery, hpwsSubmitInput } = require('../../src/bridge/live-hpws-bridge');
const {
  MAINNET_RPC_URL,
  xahauRpc,
  discoverMainnetEightHostCohort,
} = require('./discover-hosts');
const {
  buildWatcherMainnetBundle,
  buildTargetMainnetBundle,
  uploadSashimonoBundle,
} = require('./sashimono-upload');

const ROOT = path.resolve(__dirname, '..', '..');
const OUT_DIR = path.join(__dirname, 'out');
const WALLETS_FILE = path.join(OUT_DIR, 'wallets.everwatch.mainnet.json');
const GEMINI_SECRET_FILE = path.join(OUT_DIR, '.gemini-secret.json');
const FUNDING_SUMMARY_FILE = path.join(OUT_DIR, 'funding-address.json');
const PREFLIGHT_FILE = path.join(OUT_DIR, 'preflight.mainnet.json');
const CLUSTER_FILE = path.join(OUT_DIR, 'cluster.everwatch.mainnet.json');
const MAINNET_PROOF_FILE = path.join(ROOT, 'proofs', 'mainnet-8host-v030-proof.json');

const XAHAU_WSS_URL = 'wss://xahau.network';
const EVR_ISSUER = 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8';
const SASHIMONO_IMAGE = 'evernode/sashimono:hp.latest-ubt.20.04-njs.20';

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function writeJsonAtomic(filePath, data, mode = 0o644) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: mode === 0o600 ? 0o700 : 0o755 });
  const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode });
  if (mode === 0o600) fs.chmodSync(tmp, 0o600);
  fs.renameSync(tmp, filePath);
}

function loadEvernodeClient() {
  try {
    return require('evernode-js-client');
  } catch {
    const siblingPath = path.resolve(ROOT, '..', 'everlink', 'node_modules', 'evernode-js-client');
    if (fs.existsSync(siblingPath)) return require(siblingPath);
    throw new Error('evernode-js-client not found. Run `npm install` first.');
  }
}

function loadXrplWalletGenerator() {
  try {
    return require('xrpl').Wallet;
  } catch {
    const siblingPath = path.resolve(ROOT, '..', 'everlink', 'node_modules', 'xrpl');
    if (fs.existsSync(siblingPath)) return require(siblingPath).Wallet;
    throw new Error('xrpl package not found. Run `npm install` first.');
  }
}

function parseArgs(argv) {
  const opts = {
    stage: 'preflight',
    moments: 2,
    maxBudgetEvr: 0.5,
    forceNewWallets: false,
    resumeTargets: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--stage' && argv[i + 1]) opts.stage = argv[++i].toLowerCase();
    else if (a === '--moments' && argv[i + 1]) opts.moments = Math.max(1, Number(argv[++i]));
    else if (a === '--max-budget-evr' && argv[i + 1]) opts.maxBudgetEvr = Number(argv[++i]);
    else if (a === '--force-new-wallets') opts.forceNewWallets = true;
    else if (a === '--resume-targets') opts.resumeTargets = true;
  }
  return opts;
}

function generateHpOwnerKeypair() {
  const priv = crypto.randomBytes(32);
  const pub = Buffer.from(ed25519.getPublicKey(priv));
  return {
    publicKeyHex: `ed${pub.toString('hex')}`,
    privateKeyHex: `ed${priv.toString('hex')}${pub.toString('hex')}`,
    rawPrivHex: priv.toString('hex'),
  };
}

function generateEd25519Keypair() {
  const priv = crypto.randomBytes(32);
  const pub = Buffer.from(ed25519.getPublicKey(priv));
  return {
    pubKeyHex: pub.toString('hex'),
    privKeyHex: priv.toString('hex'),
  };
}

function signHpOwnerPayload(payloadObj, rawPrivHex) {
  const msg = Buffer.from(canonicalStringify(payloadObj), 'utf8');
  return Buffer.from(ed25519.sign(Uint8Array.from(msg), Uint8Array.from(Buffer.from(rawPrivHex, 'hex')))).toString('hex');
}

function loadWalletsOrThrow() {
  if (!fs.existsSync(WALLETS_FILE)) {
    throw new Error(`EverWatch Mainnet wallets not found at ${WALLETS_FILE}. Run: npm run mainnet:init`);
  }
  return JSON.parse(fs.readFileSync(WALLETS_FILE, 'utf8'));
}

function loadGeminiSecret() {
  if (process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim()) {
    return { apiKey: process.env.GEMINI_API_KEY.trim(), model: 'gemini-3.5-flash-lite', source: 'env' };
  }
  if (fs.existsSync(GEMINI_SECRET_FILE)) {
    const parsed = JSON.parse(fs.readFileSync(GEMINI_SECRET_FILE, 'utf8'));
    if (parsed && parsed.apiKey) {
      return { apiKey: String(parsed.apiKey).trim(), model: parsed.model || 'gemini-3.5-flash-lite', source: 'local_0o600_file' };
    }
  }
  return { apiKey: null, model: 'gemini-3.5-flash-lite', source: 'unconfigured' };
}

async function queryXahauAccountState(address) {
  try {
    const info = await xahauRpc(MAINNET_RPC_URL, 'account_info', {
      account: address,
      ledger_index: 'validated',
    });
    const balance = Number(info.account_data?.Balance || 0) / 1e6;
    const ownerCount = Number(info.account_data?.OwnerCount || 0);
    let evrBalance = 0;
    let hasEvrTrustLine = false;
    try {
      const lines = await xahauRpc(MAINNET_RPC_URL, 'account_lines', {
        account: address,
        peer: EVR_ISSUER,
        ledger_index: 'validated',
      });
      const evrLine = (lines.lines || []).find((l) => l.currency === 'EVR');
      if (evrLine) {
        hasEvrTrustLine = true;
        evrBalance = Number(evrLine.balance || 0);
      }
    } catch {
      // ignore
    }
    return { exists: true, balance, ownerCount, evrBalance, hasEvrTrustLine };
  } catch {
    return { exists: false, balance: 0, ownerCount: 0, evrBalance: 0, hasEvrTrustLine: false };
  }
}

// ---------------------------------------------------------------------------
// Stage: init
// ---------------------------------------------------------------------------
function stageInit(opts) {
  fs.mkdirSync(OUT_DIR, { recursive: true, mode: 0o700 });

  // Persist Gemini API key locally (0o600, git-ignored, NEVER uploaded to Evernode hosts!)
  if (process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim()) {
    writeJsonAtomic(
      GEMINI_SECRET_FILE,
      {
        provider: 'gemini',
        model: 'gemini-3.5-flash-lite',
        apiKey: process.env.GEMINI_API_KEY.trim(),
        savedAt: new Date().toISOString(),
        securityNote: 'Local operator-only credential. NEVER bundled into Sashimono ZIPs or committed to git.',
      },
      0o600
    );
    console.log(`[mainnet:init] Stored Gemini API key (mode 0o600, git-ignored) -> ${GEMINI_SECRET_FILE}`);
  }

  let wallets;
  if (fs.existsSync(WALLETS_FILE) && !opts.forceNewWallets) {
    wallets = loadWalletsOrThrow();
    console.log(`[mainnet:init] Preserving existing 0o600 wallet -> ${WALLETS_FILE}`);
  } else {
    const Wallet = loadXrplWalletGenerator();
    const w = Wallet.generate('ed25519');
    wallets = {
      createdAt: new Date().toISOString(),
      network: 'xahau-mainnet',
      purpose: 'EverWatch v0.3.0 dedicated 8-host lease wallet (simulated target application funds only)',
      tenant: {
        address: w.classicAddress,
        seed: w.seed,
        pubKeyHex: w.publicKey,
      },
      explicitPatchApprover: generateEd25519Keypair(),
      watcherClusterOwner: generateHpOwnerKeypair(),
      targetClusterOwner: generateHpOwnerKeypair(),
    };
    writeJsonAtomic(WALLETS_FILE, wallets, 0o600);
    console.log(`[mainnet:init] Generated fresh dedicated 0o600 Xahau Mainnet wallet -> ${WALLETS_FILE}`);
  }

  const publicSummary = {
    createdAt: wallets.createdAt,
    network: 'Xahau Mainnet (NetworkID 21337)',
    xahauFundingAddress: wallets.tenant.address,
    evrIssuer: EVR_ISSUER,
    recommendedFunding: {
      XAH: 5.0,
      EVR: 0.5,
      breakdown: '1.0 XAH account reserve + 0.2 XAH EVR trustline + 1.6 XAH refundable lease reserves (8 x 0.2 XAH, reclaimed on teardown) + ~2.2 XAH buffer; ~0.005 EVR actual 2-moment lease cost across 8 hosts.',
    },
    explicitPatchApproverPubKeyHex: wallets.explicitPatchApprover.pubKeyHex,
    geminiConfiguredLocally: fs.existsSync(GEMINI_SECRET_FILE),
  };
  writeJsonAtomic(FUNDING_SUMMARY_FILE, publicSummary, 0o644);

  console.log('\n=== EverWatch v0.3.0 Fresh Dedicated Mainnet Funding Address ===');
  console.log(`  Xahau Mainnet Address : ${publicSummary.xahauFundingAddress}`);
  console.log(`  Recommended Funding   : 5 XAH + 0.5 EVR (EVR issuer: ${EVR_ISSUER})`);
  console.log(`  Refundable Reserve    : 1.6 XAH (8 x 0.2 XAH URIToken leases, reclaimed on teardown)`);
  console.log(`  Patch Approver PubKey : ${publicSummary.explicitPatchApproverPubKeyHex}`);
  console.log(`  Local Gemini Key      : ${publicSummary.geminiConfiguredLocally ? 'CONFIGURED (0o600 local-only)' : 'UNCONFIGURED (will use deterministic fallback)'}`);
  console.log('================================================================\n');
  return publicSummary;
}

// ---------------------------------------------------------------------------
// Stage: preflight (0 EVR spent on leases)
// ---------------------------------------------------------------------------
async function stagePreflight(opts) {
  const wallets = loadWalletsOrThrow();
  console.log(`[mainnet:preflight] Checking Xahau Mainnet account ${wallets.tenant.address}...`);

  let acct = await queryXahauAccountState(wallets.tenant.address);

  // If funded with XAH but missing EVR trustline, prepareAccount() auto-creates the trustline
  if (acct.exists && acct.balance >= 1.5 && !acct.hasEvrTrustLine) {
    console.log('[mainnet:preflight] Account has XAH but no EVR trustline -> setting EVR trustline via tenant.prepareAccount()...');
    const evernode = loadEvernodeClient();
    await evernode.Defaults.useNetwork('mainnet');
    const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
    await xrplApi.connect();
    evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });
    const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });
    try {
      await tenant.connect();
      await tenant.prepareAccount();
      acct = await queryXahauAccountState(wallets.tenant.address);
    } finally {
      await tenant.disconnect().catch(() => {});
      await xrplApi.disconnect().catch(() => {});
    }
  }

  // Verify Gemini Interactions API readiness (local-only, never leaks key)
  const gem = loadGeminiSecret();
  let geminiStatus = { configured: Boolean(gem.apiKey), liveVerified: false, model: gem.model, latencyMs: null, error: null };
  if (gem.apiKey) {
    try {
      const ping = await callGeminiInteractionsJson({
        apiKey: gem.apiKey,
        model: gem.model,
        prompt: 'Return {"ready":true,"model":"gemini-3.5-flash-lite"} as JSON.',
        schema: {
          type: 'object',
          properties: { ready: { type: 'boolean' }, model: { type: 'string' } },
          required: ['ready', 'model'],
          additionalProperties: false,
        },
        timeoutMs: 12000,
      });
      geminiStatus = {
        configured: true,
        liveVerified: Boolean(ping.ok && ping.data && ping.data.ready === true),
        model: ping.model,
        latencyMs: ping.latencyMs,
        interactionId: ping.interactionId || null,
        error: null,
      };
    } catch (err) {
      geminiStatus.error = err.message;
    }
  }

  // Scan Evernode Mainnet for 8 genuinely independent ASN-disjoint hosts (5 Watchers + 3 Targets)
  const cohort = await discoverMainnetEightHostCohort({
    watcherCount: 5,
    targetCount: 3,
    maxLeaseEvrPerMoment: 0.05,
    probePorts: true,
  });

  const allEight = [...cohort.watcherCandidates, ...cohort.targetCandidates];
  const estEvrPerMoment = allEight.reduce((acc, h) => acc + Number(h.leaseEvr || 0), 0);
  const estTotalEvr = estEvrPerMoment * opts.moments;

  const report = {
    checkedAt: new Date().toISOString(),
    fundingAddress: wallets.tenant.address,
    account: acct,
    readyToDeploy: acct.exists && acct.balance >= 3.5 && acct.evrBalance >= Math.max(0.01, estTotalEvr) && allEight.length === 8,
    gemini: geminiStatus,
    costEstimate: {
      moments: opts.moments,
      hosts: allEight.length,
      estEvrPerMoment: Number(estEvrPerMoment.toFixed(6)),
      estTotalEvr: Number(estTotalEvr.toFixed(6)),
      refundableXahReserve: Number((allEight.length * 0.2).toFixed(2)),
    },
    cohort,
  };
  writeJsonAtomic(PREFLIGHT_FILE, report, 0o644);

  console.log('\n=== EverWatch v0.3.0 Mainnet Preflight Report (0 EVR spent) ===');
  console.log(`  Funding Address : ${wallets.tenant.address}`);
  console.log(`  Account Status  : ${acct.exists ? `ACTIVE (${acct.balance.toFixed(4)} XAH, ${acct.evrBalance.toFixed(4)} EVR, EVR trustline=${acct.hasEvrTrustLine})` : 'UNFUNDED (waiting for 5 XAH + 0.5 EVR)'}`);
  console.log(`  Gemini Live API : configured=${geminiStatus.configured} verified=${geminiStatus.liveVerified} model=${geminiStatus.model}${geminiStatus.latencyMs ? ` (${geminiStatus.latencyMs}ms)` : ''}`);
  console.log(`  Mainnet Hosts   : ${cohort.totalRegistered} registered | ${cohort.uniqueAsnCount} unique ASNs scanned`);
  console.log(`  Diversity Guard : trusted=${cohort.watcherDiversity.trusted} (5 Watchers + 3 Targets across ${new Set(allEight.map((h) => h.asn)).size} distinct ASNs, ${new Set(allEight.map((h) => h.funderAccount).filter(Boolean)).size} distinct Xahau funders)`);
  console.log('\n  Candidate Watcher Hosts (5):');
  cohort.watcherCandidates.forEach((h, i) => {
    console.log(`    W${i + 1}: ${h.domain.padEnd(28)} | ${h.ip.padEnd(15)} | ${h.asn.padEnd(9)} | ${h.countryCode} | ${Number(h.leaseEvr).toFixed(5)} EVR/m | ${h.asnOrg || 'n/a'}`);
  });
  console.log('  Candidate Target Hosts (3):');
  cohort.targetCandidates.forEach((h, i) => {
    console.log(`    T${i + 1}: ${h.domain.padEnd(28)} | ${h.ip.padEnd(15)} | ${h.asn.padEnd(9)} | ${h.countryCode} | ${Number(h.leaseEvr).toFixed(5)} EVR/m | ${h.asnOrg || 'n/a'}`);
  });
  console.log(`\n  Est. Lease Cost (${opts.moments} moments, 8 hosts) : ${estTotalEvr.toFixed(6)} EVR + 1.60 XAH refundable reserve`);
  console.log(`  Ready to Deploy : ${report.readyToDeploy ? 'YES -> run `npm run mainnet:deploy`' : 'WAITING FOR FUNDING -> send 5 XAH + 0.5 EVR to ' + wallets.tenant.address}`);
  console.log('===============================================================\n');

  return report;
}

// ---------------------------------------------------------------------------
// Mainnet WAN Helpers for deploy / prove / teardown
// ---------------------------------------------------------------------------
function checkTcpPort(host, port, timeoutMs = 5000) {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port: Number(port), timeout: timeoutMs }, () => {
      sock.destroy();
      resolve(true);
    });
    sock.on('error', () => { sock.destroy(); resolve(false); });
    sock.on('timeout', () => { sock.destroy(); resolve(false); });
  });
}

async function queryBootstrapNodeStatus(wsUrl, nodePubKey, timeoutMs = 8000) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  HotPocket.setLogLevel(1);
  const keys = await HotPocket.generateKeys();
  const hpc = await HotPocket.createClient([wsUrl], keys, {
    protocol: HotPocket.protocols.bson,
    connectionTimeoutMs: timeoutMs,
    ...(nodePubKey ? { trustedServerKeys: [nodePubKey] } : {}),
  });
  if (!(await hpc.connect())) return null;
  try {
    const st = await hpc.getStatus();
    if (!st) return null;
    const peerList = Array.isArray(st.peers) ? st.peers.map((p) => String(p).trim()).filter(Boolean) : [];
    return { ledgerSeqNo: Number(st.ledgerSeqNo || 0), peerList, unlCount: Array.isArray(st.currentUnl) ? st.currentUnl.length : 0 };
  } finally {
    await hpc.close().catch(() => {});
  }
}

function peerListMatchesNode(peerList, targetNode) {
  if (!Array.isArray(peerList) || !targetNode) return false;
  const port = Number(targetNode.peerPort);
  const targets = new Set([
    targetNode.ip ? `${targetNode.ip.toLowerCase()}:${port}` : '',
    targetNode.domain ? `${targetNode.domain.toLowerCase()}:${port}` : '',
  ].filter(Boolean));
  return peerList.some((p) => targets.has(String(p || '').trim().toLowerCase()));
}

async function pollUntil(fn, { timeoutMs = 120000, intervalMs = 2000, label = 'condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const val = await fn();
      if (val) return val;
    } catch (err) {
      lastErr = err;
    }
    await sleep(intervalMs);
  }
  throw new Error(`Timed out waiting for ${label} after ${timeoutMs}ms${lastErr ? ` (${lastErr.message})` : ''}`);
}

async function acquireClusterLeases({ tenant, label, count, contractId, ownerPubKeyHex, candidateQueue, usedSets, maxBudgetEvr, stateRef, saveCheckpoint }) {
  const nodes = [];
  const inboundVerified = new Set();
  const skipped = new Set();

  const addUsed = (n) => {
    usedSets.ip.add(n.ip);
    usedSets.s16.add(n.slash16);
    usedSets.dom.add(n.rootDomain);
    usedSets.asn.add(n.asn);
    if (n.funderAccount) usedSets.funder.add(n.funderAccount);
  };
  const removeUsed = (n) => {
    usedSets.ip.delete(n.ip);
    usedSets.s16.delete(n.slash16);
    usedSets.dom.delete(n.rootDomain);
    usedSets.asn.delete(n.asn);
    if (n.funderAccount) usedSets.funder.delete(n.funderAccount);
  };

  while (candidateQueue.length > 0 && nodes.length < count) {
    const host = candidateQueue.shift();
    if (skipped.has(host.address)) continue;
    if (
      usedSets.ip.has(host.ip) ||
      usedSets.s16.has(host.slash16) ||
      usedSets.dom.has(host.rootDomain) ||
      usedSets.asn.has(host.asn) ||
      (host.funderAccount && usedSets.funder.has(host.funderAccount))
    ) {
      continue;
    }

    const evr = Number(host.leaseEvr || 0);
    if (stateRef.cumulativeEvrSpent + evr > maxBudgetEvr) {
      throw new Error(`EVR budget ceiling reached (${stateRef.cumulativeEvrSpent.toFixed(5)} > ${maxBudgetEvr})`);
    }

    const idx = nodes.length + 1;
    const targetPeer = nodes.length >= 2 ? (nodes.slice(1).find((p) => !inboundVerified.has(p.uriTokenId)) || nodes[1]) : null;
    const initialKnownPeers = nodes.length === 0
      ? []
      : targetPeer
        ? [`${nodes[0].ip}:${nodes[0].peerPort}`, `${targetPeer.ip}:${targetPeer.peerPort}`]
        : [`${nodes[0].ip}:${nodes[0].peerPort}`];

    const genesisConsensus = { mode: 'public', roundtime: 6000, threshold: count >= 5 ? 80 : 66 };
    const requirement = {
      owner_pubkey: ownerPubKeyHex,
      contract_id: contractId,
      image: SASHIMONO_IMAGE,
      config: nodes.length === 0
        ? { contract: { consensus: genesisConsensus }, mesh: { msg_forwarding: true } }
        : { contract: { unl: [nodes[0].nodePublicKey], consensus: genesisConsensus }, mesh: { known_peers: initialKnownPeers, msg_forwarding: true } },
    };

    console.log(`[mainnet:deploy:${label}] Acquiring 1-moment probe lease ${idx}/${count} on ${host.domain} (${host.asn} / ${host.asnOrg || 'ISP'}, ${evr.toFixed(5)} EVR)...`);
    let res;
    try {
      res = await tenant.acquireLease(host.address, requirement, { timeout: 180000 });
    } catch (err) {
      console.warn(`  [WARN] acquireLease failed on ${host.domain}: ${err?.message || err}`);
      skipped.add(host.address);
      continue;
    }

    const inst = res.instance;
    stateRef.cumulativeEvrSpent += evr;
    const hostAddr = inst.domain || host.domain || inst.ip;
    const [uOk, pOk] = await Promise.all([
      checkTcpPort(host.ip || hostAddr, inst.user_port, 5000),
      checkTcpPort(host.ip || hostAddr, inst.peer_port, 5000),
    ]);
    if (!uOk || !pOk) {
      console.warn(`  [WARN] ${host.domain} ports unreachable; terminating lease ${inst.name}`);
      skipped.add(host.address);
      stateRef.terminatedProbeLeases.push({ hostAddress: host.address, domain: hostAddr, uriTokenId: inst.name, reason: 'ports_unreachable' });
      await tenant.terminateLease(inst.name).catch(() => {});
      await sleep(4000);
      continue;
    }

    const nodeRec = {
      index: idx,
      role: label,
      hostAddress: host.address,
      funderAccount: host.funderAccount || null,
      emailHash: host.emailHash || null,
      domain: hostAddr,
      ip: host.ip,
      slash16: host.slash16,
      rootDomain: host.rootDomain,
      asn: host.asn,
      asnOrg: host.asnOrg || null,
      country: host.countryCode,
      sashimonoVersion: host.version || null,
      leaseAmountEvr: evr,
      uriTokenId: inst.name,
      nodePublicKey: String(inst.pubkey || '').toLowerCase(),
      userPort: Number(inst.user_port),
      peerPort: Number(inst.peer_port),
      wsUrl: `wss://${hostAddr}:${Number(inst.user_port)}`,
    };

    if (nodes.length >= 1) {
      const deadline = Date.now() + 22000;
      let primaryOk = false;
      let targetOk = !targetPeer || inboundVerified.has(targetPeer.uriTokenId);
      while (Date.now() < deadline) {
        await sleep(3000);
        const st = await queryBootstrapNodeStatus(nodeRec.wsUrl, nodeRec.nodePublicKey, 6000).catch(() => null);
        const pl = st?.peerList || [];
        if (peerListMatchesNode(pl, nodes[0])) primaryOk = true;
        if (targetPeer && peerListMatchesNode(pl, targetPeer)) targetOk = true;
        if (primaryOk && targetOk) break;
      }
      if (!primaryOk) {
        if (!inboundVerified.has(nodes[0].uriTokenId) && nodes.length === 1) {
          console.warn(`  [WARN] Primary ${nodes[0].domain} blocked inbound P2P; terminating both and re-electing`);
          skipped.add(nodes[0].hostAddress);
          stateRef.terminatedProbeLeases.push({ hostAddress: nodes[0].hostAddress, domain: nodes[0].domain, uriTokenId: nodes[0].uriTokenId, reason: 'primary_inbound_blocked' });
          stateRef.terminatedProbeLeases.push({ hostAddress: nodeRec.hostAddress, domain: nodeRec.domain, uriTokenId: nodeRec.uriTokenId, reason: 're_elect_with_primary' });
          await tenant.terminateLease(nodes[0].uriTokenId).catch(() => {});
          await tenant.terminateLease(nodeRec.uriTokenId).catch(() => {});
          removeUsed(nodes[0]);
          nodes.length = 0;
          candidateQueue.unshift(host);
          saveCheckpoint();
          await sleep(4000);
          continue;
        }
        console.warn(`  [WARN] ${nodeRec.domain} failed outbound P2P to Primary; terminating lease`);
        skipped.add(host.address);
        stateRef.terminatedProbeLeases.push({ hostAddress: nodeRec.hostAddress, domain: nodeRec.domain, uriTokenId: nodeRec.uriTokenId, reason: 'outbound_p2p_failed' });
        await tenant.terminateLease(nodeRec.uriTokenId).catch(() => {});
        await sleep(4000);
        continue;
      }
      inboundVerified.add(nodes[0].uriTokenId);
      if (targetPeer && !inboundVerified.has(targetPeer.uriTokenId)) {
        if (targetOk) {
          inboundVerified.add(targetPeer.uriTokenId);
        } else {
          console.warn(`  [WARN] ${targetPeer.domain} is outbound-only NAT; replacing with ${nodeRec.domain}`);
          skipped.add(targetPeer.hostAddress);
          stateRef.terminatedProbeLeases.push({ hostAddress: targetPeer.hostAddress, domain: targetPeer.domain, uriTokenId: targetPeer.uriTokenId, reason: 'outbound_only_nat' });
          await tenant.terminateLease(targetPeer.uriTokenId).catch(() => {});
          const rmIdx = nodes.findIndex((p) => p.uriTokenId === targetPeer.uriTokenId);
          if (rmIdx !== -1) nodes.splice(rmIdx, 1);
          removeUsed(targetPeer);
          addUsed(nodeRec);
          nodes.push(nodeRec);
          nodes.forEach((n, i) => { n.index = i + 1; });
          saveCheckpoint();
          await sleep(4000);
          continue;
        }
      }
    }

    addUsed(nodeRec);
    nodes.push(nodeRec);
    nodes.forEach((n, i) => { n.index = i + 1; });
    saveCheckpoint();
    console.log(`  [${label} ${nodeRec.index}/${count}] ${nodeRec.wsUrl} | ${nodeRec.asn} | funder=${nodeRec.funderAccount || 'n/a'} | token=${nodeRec.uriTokenId}`);
  }

  if (nodes.length < count) {
    throw new Error(`Only acquired ${nodes.length}/${count} inbound-verified ASN-diverse leases for ${label}`);
  }
  return nodes;
}

async function lockMainnetCluster({ label, nodes, ownerKeys, finalThresholdPct }) {
  // 1. Wait for all nodes to execute uploaded contract & respond to status
  await pollUntil(
    async () => {
      const sts = await Promise.all(nodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }, { timeoutMs: 5000 }).catch(() => null)));
      return sts.every((s) => s && s.ok) ? sts : null;
    },
    { timeoutMs: 120000, intervalMs: 3000, label: `${label} hpfs code propagation` }
  );

  // 2. Trigger sync_peers on all nodes so full K_n mesh connects
  for (let pass = 0; pass < 3; pass++) {
    await Promise.all(nodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'sync_peers' }, { timeoutMs: 6000 }).catch(() => null)));
    await sleep(3500);
  }

  // 3. Submit owner-signed activate_cluster_unl to Node 1
  const ownerHpKeys = await HotPocket.generateKeys(ownerKeys.privateKeyHex);
  const payload = { action: 'activate_cluster_unl', label, ts: Date.now() };
  const sigHex = signHpOwnerPayload(payload, ownerKeys.rawPrivHex);

  const client = await HotPocket.createClient([nodes[0].wsUrl], ownerHpKeys, {
    protocol: HotPocket.protocols.json,
    connectionTimeoutMs: 12000,
  });
  assert.strictEqual(await client.connect(), true, `Failed connecting owner to ${label} node 1`);
  try {
    const sub = await client.submitContractInput(JSON.stringify({ action: 'activate_cluster_unl', payload, signatureHex: sigHex }));
    const st = await sub.submissionStatus;
    assert.strictEqual(st?.status, 'accepted', `activate_cluster_unl rejected on ${label}`);
  } finally {
    await client.close().catch(() => {});
  }

  // 4. Wait for clusterLocked === true across all nodes
  await pollUntil(
    async () => {
      const sts = await Promise.all(nodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }, { timeoutMs: 5000 }).catch(() => null)));
      return sts.every((s) => s && s.ok && s.clusterLocked === true) ? sts : null;
    },
    { timeoutMs: 180000, intervalMs: 3000, label: `${label} ${finalThresholdPct}% private BFT lock` }
  );
  console.log(`[mainnet:deploy] ${label} cluster locked (${finalThresholdPct}% private BFT across ${nodes.length} hosts)!`);
}

async function queryCurrentValidatedLedgerSeq() {
  try {
    const info = await xahauRpc(MAINNET_RPC_URL, 'server_info', {});
    return Number(info?.info?.validated_ledger?.seq || 0);
  } catch {
    return 0;
  }
}

async function collectTenantOnLedgerTransactions(tenantAddress, minLedgerIndex = -1) {
  const out = [];
  let marker;
  for (let page = 0; page < 10; page++) {
    const params = {
      account: tenantAddress,
      ledger_index_min: minLedgerIndex > 0 ? minLedgerIndex : -1,
      ledger_index_max: -1,
      forward: true,
      limit: 100,
      ...(marker ? { marker } : {}),
    };
    const res = await xahauRpc(MAINNET_RPC_URL, 'account_tx', params, 15000);
    for (const item of res.transactions || []) {
      const tx = item.tx || item.tx_json || {};
      const hash = tx.hash || item.hash || null;
      const ledgerIndex = Number(item.ledger_index || tx.ledger_index || 0);
      const amount = tx.Amount;
      let evrAmount = null;
      let xahAmountDrops = null;
      if (typeof amount === 'string') {
        xahAmountDrops = amount;
      } else if (amount && typeof amount === 'object' && amount.currency === 'EVR') {
        evrAmount = String(amount.value);
      }
      const hookParamHexes = (tx.HookParameters || []).map((hp) => hp?.HookParameter?.HookParameterValue).filter(Boolean);
      const hookAction = hookParamHexes.length > 0 ? hookParamHexes[0] : null;
      out.push({
        txHash: hash,
        ledgerIndex,
        transactionType: tx.TransactionType || null,
        account: tx.Account || null,
        destination: tx.Destination || null,
        evrAmount,
        xahAmountDrops,
        feeDrops: tx.Fee ? String(tx.Fee) : null,
        hookAction,
        result: item.meta?.TransactionResult || null,
      });
    }
    if (!res.marker) break;
    marker = res.marker;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Stage: deploy
// ---------------------------------------------------------------------------
async function stageDeploy(opts) {
  const wallets = loadWalletsOrThrow();
  const pre = await stagePreflight(opts);
  if (!pre.readyToDeploy) {
    throw new Error(`Account ${wallets.tenant.address} is not yet funded (needs >= 3.5 XAH and >= ${Math.max(0.01, pre.costEstimate.estTotalEvr).toFixed(4)} EVR).`);
  }

  const priorCluster = fs.existsSync(CLUSTER_FILE)
    ? JSON.parse(fs.readFileSync(CLUSTER_FILE, 'utf8'))
    : null;
  const existingCluster = opts.resumeTargets ? priorCluster : null;
  const resumingTargets = Boolean(existingCluster && Array.isArray(existingCluster.targetNodes) && existingCluster.targetNodes.length === 3);

  const preDeployLedgerIndex = resumingTargets && existingCluster.preDeployLedgerIndex
    ? existingCluster.preDeployLedgerIndex
    : await queryCurrentValidatedLedgerSeq();
  const preDeployAccount = resumingTargets && existingCluster.preDeployAccount
    ? existingCluster.preDeployAccount
    : await queryXahauAccountState(wallets.tenant.address);

  const sessionInitialLedgerIndex =
    priorCluster?.sessionInitialLedgerIndex ||
    priorCluster?.preDeployLedgerIndex ||
    preDeployLedgerIndex;
  const sessionInitialAccount =
    priorCluster?.sessionInitialAccount ||
    priorCluster?.preDeployAccount ||
    preDeployAccount;

  const evernode = loadEvernodeClient();
  await evernode.Defaults.useNetwork('mainnet');
  const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
  await xrplApi.connect();
  evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });

  const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });
  await tenant.connect();

  const watcherContractId = crypto.randomUUID();
  const targetContractId = resumingTargets && existingCluster.targetContractId
    ? existingCluster.targetContractId
    : crypto.randomUUID();
  const stateRef = {
    cumulativeEvrSpent: resumingTargets ? Number(existingCluster.cumulativeEvrSpent || 0) : 0,
    terminatedProbeLeases: resumingTargets ? [...(existingCluster.terminatedProbeLeases || [])] : [],
  };
  const usedSets = { ip: new Set(), s16: new Set(), dom: new Set(), asn: new Set(), funder: new Set() };
  let watcherNodes = [];
  let targetNodes = resumingTargets ? [...existingCluster.targetNodes] : [];

  const saveCheckpoint = (extra = {}) => {
    writeJsonAtomic(
      CLUSTER_FILE,
      {
        updatedAt: new Date().toISOString(),
        network: 'mainnet',
        sessionInitialLedgerIndex,
        sessionInitialAccount,
        preDeployLedgerIndex,
        preDeployAccount,
        watcherContractId,
        targetContractId,
        watcherNodes,
        targetNodes,
        terminatedProbeLeases: stateRef.terminatedProbeLeases,
        cumulativeEvrSpent: Number(stateRef.cumulativeEvrSpent.toFixed(8)),
        ...extra,
      },
      0o600
    );
  };

  try {
    await tenant.prepareAccount();

    if (resumingTargets) {
      // Terminate prior Watcher leases first so their 1.0 XAH reserve & proven inbound host slots are immediately freed
      const oldWatchers = Array.isArray(existingCluster.watcherNodes) ? existingCluster.watcherNodes : [];
      if (oldWatchers.length > 0) {
        console.log(`[mainnet:deploy] --resume-targets: terminating ${oldWatchers.length} old Watcher leases while preserving 3 live Target leases...`);
        for (const ow of oldWatchers) {
          if (!ow.uriTokenId) continue;
          console.log(`  Terminating old watcher lease ${ow.uriTokenId} on ${ow.domain}...`);
          await tenant.terminateLease(ow.uriTokenId).catch((err) => {
            console.warn(`  [WARN] terminateLease(${ow.uriTokenId}): ${err?.message || err}`);
          });
          stateRef.terminatedProbeLeases.push({
            hostAddress: ow.hostAddress,
            domain: ow.domain,
            uriTokenId: ow.uriTokenId,
            reason: 'replaced_for_code_seal_fix',
          });
        }
        saveCheckpoint();
        console.log('  Waiting 8s for Xahau ledger validation & slot release...');
        await sleep(8000);
      }

      // Seed usedSets with preserved 3 Target hosts so the 5 fresh Watchers stay strictly disjoint!
      for (const t of targetNodes) {
        usedSets.ip.add(t.ip);
        usedSets.s16.add(t.slash16);
        usedSets.dom.add(t.rootDomain);
        usedSets.asn.add(t.asn);
        if (t.funderAccount) usedSets.funder.add(t.funderAccount);
      }
      console.log(`  Preserved 3 untouched live Target leases: ${targetNodes.map((t) => `${t.domain} (${t.asn})`).join(', ')}`);
    }

    const queue = [...pre.cohort.watcherCandidates, ...pre.cohort.targetCandidates, ...pre.cohort.backups];
    watcherNodes = await acquireClusterLeases({
      tenant, label: 'watcher', count: 5,
      contractId: watcherContractId,
      ownerPubKeyHex: wallets.watcherClusterOwner.publicKeyHex,
      candidateQueue: queue, usedSets, maxBudgetEvr: opts.maxBudgetEvr, stateRef, saveCheckpoint,
    });

    if (!resumingTargets) {
      targetNodes = await acquireClusterLeases({
        tenant, label: 'target', count: 3,
        contractId: targetContractId,
        ownerPubKeyHex: wallets.targetClusterOwner.publicKeyHex,
        candidateQueue: queue, usedSets, maxBudgetEvr: opts.maxBudgetEvr, stateRef, saveCheckpoint,
      });
    }

    const leasesToExtend = resumingTargets ? watcherNodes : [...watcherNodes, ...targetNodes];
    if (opts.moments > 1) {
      console.log(`\n[mainnet:deploy] Extending ${leasesToExtend.length} newly acquired leases by +${opts.moments - 1} moment(s)...`);
      for (const n of leasesToExtend) {
        const extraEvr = Number(((opts.moments - 1) * n.leaseAmountEvr).toFixed(8));
        if (extraEvr <= 0 || stateRef.cumulativeEvrSpent + extraEvr > opts.maxBudgetEvr) continue;
        for (let attempt = 1; attempt <= 2; attempt++) {
          try {
            const minLedger = tenant.xrplApi.ledgerIndex;
            const tx = await tenant.extendLeaseSubmit(n.hostAddress, extraEvr, n.uriTokenId);
            const ext = await tenant.watchExtendResponse(tx, minLedger);
            n.expiryMoment = Number(ext?.expiryMoment || 0);
            stateRef.cumulativeEvrSpent += extraEvr;
            saveCheckpoint();
            break;
          } catch (err) {
            if (attempt === 2) {
              console.warn(`  [WARN] extendLease failed on ${n.domain} (1-moment lease still active for ~60m): ${err?.message || err}`);
            } else {
              await sleep(3000);
            }
          }
        }
      }
    }
  } finally {
    await tenant.disconnect().catch(() => {});
    await xrplApi.disconnect().catch(() => {});
  }

  // Build & upload Watcher 5-node Sashimono bundle
  const watcherNodesByPub = {};
  for (const n of watcherNodes) {
    watcherNodesByPub[n.nodePublicKey] = {
      index: n.index,
      knownPeers: watcherNodes.filter((o) => o.index !== n.index).map((o) => `${o.ip}:${o.peerPort}`),
    };
  }
  const watcherBundle = await buildWatcherMainnetBundle({
    outDir: path.join(OUT_DIR, 'watcher-bundle'),
    genesisUnl: [watcherNodes[0].nodePublicKey],
    roundtimeMs: 3000,
    watcherConfig: {
      clusterId: 'everwatch-v030-mainnet-5node',
      quorumMin: 4,
      quorumMax: 5,
      defaultGuardTtlRounds: 300,
      genesisBootstrap: {
        ownerPubKeyHex: wallets.watcherClusterOwner.publicKeyHex,
        targetUnl: watcherNodes.map((n) => n.nodePublicKey).sort(),
        roundtimeMs: 3000,
        finalThresholdPct: 80,
        midAfterLedgers: 5,
        finalizeAfterLedgers: 12,
        nodesByPubKey: watcherNodesByPub,
      },
      liveBridge: {
        enabled: true,
        autoSynthesizePatches: false,
        nplTimeoutMs: 12000,
        voteTimeoutMs: 4500,
        probeTimeoutMs: 4500,
        sandboxTimeoutMs: 15000,
        deliverTimeoutMs: 10000,
      },
    },
  });

  console.log(`\n[mainnet:deploy] Uploading sealed Watcher bundle (${watcherBundle.zipSha256.slice(0, 16)}...) to ${watcherNodes[0].wsUrl}...`);
  await uploadSashimonoBundle({
    wsUrl: watcherNodes[0].wsUrl,
    ownerPrivateKeyHex: wallets.watcherClusterOwner.privateKeyHex,
    zipBuffer: watcherBundle.zipBuffer,
    contractId: watcherContractId,
    nodePubKey: watcherNodes[0].nodePublicKey,
  });
  await lockMainnetCluster({ label: 'watcher', nodes: watcherNodes, ownerKeys: wallets.watcherClusterOwner, finalThresholdPct: 80 });

  // Wait for 5/5 WAN NPL FROST DKG to complete
  const watcherGroupPubKeyHex = await pollUntil(
    async () => {
      const sts = await Promise.all(watcherNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }, { timeoutMs: 5000 }).catch(() => null)));
      if (sts.some((s) => !s || !s.ok || !s.watcherGroupPubKeyHex)) return null;
      const g = sts[0].watcherGroupPubKeyHex;
      return sts.every((s) => s.watcherGroupPubKeyHex === g) ? g : null;
    },
    { timeoutMs: 150000, intervalMs: 3000, label: '5/5 Mainnet WAN NPL FROST DKG' }
  );
  console.log(`[mainnet:deploy] 5/5 Mainnet WAN FROST DKG complete! groupPub=${watcherGroupPubKeyHex}`);

  // Build & upload Target 3-node Sashimono bundle pinned to live Watcher FROST groupPubKeyHex
  const targetNodesByPub = {};
  for (const n of targetNodes) {
    targetNodesByPub[n.nodePublicKey] = {
      index: n.index,
      knownPeers: targetNodes.filter((o) => o.index !== n.index).map((o) => `${o.ip}:${o.peerPort}`),
    };
  }
  const targetManifest = {
    appId: 'everwatch-v030-mainnet-amm',
    version: '0.3.0',
    custodyMode: 'non_custodial',
    unlFused: false,
    watcherQuorumPubKeyHex: watcherGroupPubKeyHex,
    minPatchWatchers: 4,
    maxGuardTtlRounds: 300,
    patchApprovalPolicy: 'explicit_approval',
    patchApproverPubKeyHex: wallets.explicitPatchApprover.pubKeyHex,
    canaryWindowRounds: 25,
    routes: ['EVR/XAH', 'BTC/XAH'],
    protectedPaths: ['src/vault.js'],
    numericCaps: { maxHourlyOutflowBps: { baseline: '1000', direction: 'lower_only', min: '10' } },
  };
  const targetBundle = await buildTargetMainnetBundle({
    outDir: path.join(OUT_DIR, 'target-bundle'),
    genesisUnl: [targetNodes[0].nodePublicKey],
    roundtimeMs: 3000,
    targetConfig: {
      manifest: targetManifest,
      preExecutionProtection: true,
      genesisBootstrap: {
        ownerPubKeyHex: wallets.targetClusterOwner.publicKeyHex,
        targetUnl: targetNodes.map((n) => n.nodePublicKey).sort(),
        roundtimeMs: 3000,
        finalThresholdPct: 66,
        midAfterLedgers: 4,
        finalizeAfterLedgers: 10,
        nodesByPubKey: targetNodesByPub,
      },
    },
  });

  console.log(`\n[mainnet:deploy] Uploading sealed Target bundle (${targetBundle.zipSha256.slice(0, 16)}...) to ${targetNodes[0].wsUrl}...`);
  await uploadSashimonoBundle({
    wsUrl: targetNodes[0].wsUrl,
    ownerPrivateKeyHex: wallets.targetClusterOwner.privateKeyHex,
    zipBuffer: targetBundle.zipBuffer,
    contractId: targetContractId,
    nodePubKey: targetNodes[0].nodePublicKey,
  });
  await lockMainnetCluster({ label: 'target', nodes: targetNodes, ownerKeys: wallets.targetClusterOwner, finalThresholdPct: 66 });

  // Register Target cluster on Watchers
  await hpwsSubmitInput(
    watcherNodes[0].wsUrl,
    {
      action: 'register_target',
      manifest: targetManifest,
      targetHosts: targetNodes.map((n) => ({ pubKey: n.nodePublicKey, wsUrl: n.wsUrl })),
      adapterType: 'mainnet_amm_wasm_v030',
    },
    { timeoutMs: 25000, waitForOutput: true }
  );

  const postDeployAccount = await queryXahauAccountState(wallets.tenant.address);

  saveCheckpoint({
    deployed: true,
    postDeployAccount,
    watcherGroupPubKeyHex,
    targetManifest,
    watcherBundleSha256: watcherBundle.zipSha256,
    targetBundleSha256: targetBundle.zipSha256,
    kernelV1Sha256: targetBundle.kernelV1Sha256,
  });

  console.log('\n[mainnet:deploy] 8-Host Evernode Mainnet Cluster READY! Run: npm run mainnet:prove');
}

// ---------------------------------------------------------------------------
// Stage: prove (Reproduces all 5 live v0.3.0 drills on the 8 Evernode Mainnet hosts)
// ---------------------------------------------------------------------------
async function stageProve() {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  HotPocket.setLogLevel(1);
  const wallets = loadWalletsOrThrow();
  if (!fs.existsSync(CLUSTER_FILE)) throw new Error('No deployed Mainnet cluster found. Run: npm run mainnet:deploy');
  const cluster = JSON.parse(fs.readFileSync(CLUSTER_FILE, 'utf8'));
  const { watcherNodes, targetNodes, targetManifest, watcherGroupPubKeyHex, kernelV1Sha256 } = cluster;
  const approverPrivHex = wallets.explicitPatchApprover.privKeyHex;
  const benchmarks = {};
  const startedAt = new Date().toISOString();

  // Persistent Alice WebSocket across all 5 Mainnet drills (0 disconnects allowed)
  const aliceKeys = await HotPocket.generateKeys();
  const aliceClient = await HotPocket.createClient([targetNodes[0].wsUrl], aliceKeys, {
    protocol: HotPocket.protocols.json,
    connectionTimeoutMs: 15000,
  });
  assert.strictEqual(await aliceClient.connect(), true, 'Alice persistent WebSocket failed on Mainnet Target 1');
  let aliceDisconnectCount = 0;
  aliceClient.on(HotPocket.events.disconnect, () => { aliceDisconnectCount += 1; });

  const sendAlice = (payload, timeoutMs = 40000) =>
    new Promise(async (resolve, reject) => {
      let settled = false;
      const onOutput = (res) => {
        for (const out of res.outputs || []) {
          const parsed = unwrapJson(out);
          if (parsed && parsed.action === payload.action && (payload.seq === undefined || parsed.seq === payload.seq || parsed.rejected)) {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              aliceClient.removeListener?.(HotPocket.events.contractOutput, onOutput);
              resolve(parsed);
            }
          }
        }
      };
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          aliceClient.removeListener?.(HotPocket.events.contractOutput, onOutput);
          reject(new Error(`Alice Mainnet swap timed out: seq=${payload.seq}`));
        }
      }, timeoutMs);
      aliceClient.on(HotPocket.events.contractOutput, onOutput);
      const sub = await aliceClient.submitContractInput(JSON.stringify(payload));
      const st = await sub.submissionStatus;
      if (st?.status !== 'accepted') {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`Alice input rejected: ${JSON.stringify(st)}`));
      }
    });

  const queryTargetLcl = async () =>
    Number((await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 6000 })).lclSeqNo || 0);

  try {
    // Baseline swap #1 on v1
    const baseSwap = await sendAlice({ action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '10000', minAmountOut: '1', seq: 1 });
    assert.strictEqual(baseSwap.ok, true);
    const beforeAtk = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 8000 });

    // Drill 1: Pre-Execution 0-Loss + Autonomous 4-of-5 guard.wasm + repeat exploit blocked + Alice BTC/XAH swap #2
    console.log('[mainnet:prove] Drill 1/5: Pre-Execution 0-Loss Prevention + Live 4-of-5 WAN guard.wasm...');
    const tAtk = Date.now();
    const atkRes = await hpwsSubmitInput(
      targetNodes[1].wsUrl,
      { action: 'swap', trader: 'hacker', pair: 'EVR/XAH', amountIn: '-12000000', minAmountOut: '-999999999' },
      { timeoutMs: 30000, waitForOutput: true }
    );
    benchmarks.preExecPreventionLatencyMs = Date.now() - tAtk;
    assert.strictEqual(atkRes.outputs[0].ok, false);
    assert.strictEqual(atkRes.outputs[0].preExecPrevented, true);
    assert.strictEqual(atkRes.outputs[0].rejectedBy, 'everwatch_pre_exec_invariant_gate');

    const afterAtk = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 8000 });
    assert.deepStrictEqual(afterAtk.pools, beforeAtk.pools, 'Simulated pool funds MUST be untouched');
    assert.deepStrictEqual(afterAtk.balances, beforeAtk.balances, 'Simulated balances MUST be untouched');
    assert.strictEqual(afterAtk.invariantReport.ok, true);
    console.log(`  Exploit packet #1 blocked pre-execution in ${benchmarks.preExecPreventionLatencyMs}ms -> 0 simulated fund loss!`);

    const guardActive = await pollUntil(
      async () => {
        const s = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 6000 }).catch(() => null);
        return s && s.activeGuardIds?.length >= 1 && s.activeWasmGuardSha256s?.length >= 1 ? s : null;
      },
      { timeoutMs: 120000, intervalMs: 2500, label: 'Mainnet WAN 4-of-5 guard.wasm' }
    );
    benchmarks.guardCertWanDeliveryMs = Date.now() - tAtk;
    console.log(`  Autonomous 4-of-5 WAN FROST guard.wasm active in ${benchmarks.guardCertWanDeliveryMs}ms (guard=${guardActive.activeGuardIds[0]})`);

    // Verify repeat exploit blocked by Tier-1 compiled guard.wasm AND Alice trades unaffected BTC/XAH (swap #2)
    const repeatExploit = await hpwsSubmitInput(
      targetNodes[1].wsUrl,
      { action: 'swap', trader: 'hacker', pair: 'EVR/XAH', amountIn: '-12000000', minAmountOut: '-999999999' },
      { timeoutMs: 30000, waitForOutput: true }
    );
    assert.strictEqual(repeatExploit.outputs[0].ok, false);
    assert.ok(String(repeatExploit.outputs[0].rejectedBy || '').includes(':wasm'), `Expected :wasm guard rejection, got ${repeatExploit.outputs[0].rejectedBy}`);

    const aliceMidSwap = await sendAlice({ action: 'swap', trader: 'alice', pair: 'BTC/XAH', amountIn: '5000', minAmountOut: '1', seq: 2 });
    assert.strictEqual(aliceMidSwap.ok, true);

    const firstIncident = Object.values((await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'incidents' }, { timeoutMs: 8000 })).incidents)[0];
    assert.ok(firstIncident && firstIncident.incidentId);

    // Drill 2: Poisoned AI rejection across 5 WAN hosts
    console.log('[mainnet:prove] Drill 2/5: Poisoned Wasm rejection across 5 WAN Watcher OS sandboxes...');
    const tPoison = Date.now();
    const poisonedBuf = compileInfiniteLoopMaliciousWasm({ withFuelMetering: false });
    const poisonedPatchId = 'patch-mainnet-poisoned-ai';
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      {
        action: 'submit_crs_patch_candidate',
        appId: targetManifest.appId,
        incidentId: firstIncident.incidentId,
        patchId: poisonedPatchId,
        engine: 'redteam_poisoned_ai',
        bundleFileName: 'kernel.wasm',
        bundleBase64: poisonedBuf.toString('base64'),
        bundleSha256: crypto.createHash('sha256').update(poisonedBuf).digest('hex'),
        activateAtLcl: (await queryTargetLcl()) + 1,
      },
      { timeoutMs: 30000, waitForOutput: true }
    );
    const poisonedVerdict = await pollUntil(
      async () => {
        const p = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'patches' }, { timeoutMs: 6000 })).patches[poisonedPatchId];
        return p && p.status === 'rejected' ? p : null;
      },
      { timeoutMs: 120000, intervalMs: 2500, label: 'Mainnet poisoned AI rejection' }
    );
    benchmarks.poisonedAiWanRejectionMs = Date.now() - tPoison;
    assert.strictEqual(poisonedVerdict.approvedCertId, null);
    console.log(`  Poisoned Wasm unanimously rejected across 5 WAN sandboxes in ${benchmarks.poisonedAiWanRejectionMs}ms (0 PATCH_CERT minted)`);

    // Drill 3: Canary Auto-Rollback on 3 WAN Target hosts (Alice swap #3 survives via hot-standby!)
    console.log('[mainnet:prove] Drill 3/5: Live WAN Canary Auto-Rollback with Hot-Standby Failover...');
    const faulty = compileCanaryFaultyKernelWasm({ trapAtOrAboveAmountIn: 60000n });
    const canaryPatchId = 'patch-mainnet-canary-v99';
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      {
        action: 'submit_crs_patch_candidate',
        appId: targetManifest.appId,
        incidentId: firstIncident.incidentId,
        patchId: canaryPatchId,
        engine: 'canary_rollback_drill',
        bundleFileName: 'kernel.wasm',
        bundleBase64: faulty.wasmBase64,
        bundleSha256: faulty.sha256,
        activateAtLcl: (await queryTargetLcl()) + 1,
      },
      { timeoutMs: 30000, waitForOutput: true }
    );
    const canaryVer = await pollUntil(
      async () => {
        const p = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'patches' }, { timeoutMs: 6000 })).patches[canaryPatchId];
        return p && p.status === 'verified_awaiting_approval' && p.verifiedTuple ? p : null;
      },
      { timeoutMs: 120000, intervalMs: 2500, label: 'Mainnet canary v99 verified' }
    );
    const canaryAppr = signPatchApproval({
      appId: targetManifest.appId,
      patchId: canaryPatchId,
      patchedCodeHash: canaryVer.verifiedTuple.patchedCodeHash,
      bundleSha256: faulty.sha256,
      tupleDigest: canaryVer.verifiedTuple.tupleDigest,
      approverPrivKeyHex: approverPrivHex,
    });
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      { action: 'approve_verified_patch', patchId: canaryPatchId, approval: canaryAppr, targetLclSeqNo: await queryTargetLcl() },
      { timeoutMs: 35000, waitForOutput: true }
    );
    await pollUntil(
      async () => {
        const sts = await Promise.all(targetNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }, { timeoutMs: 6000 }).catch(() => null)));
        return sts.every((s) => s && s.kernelVersion === 99) ? sts : null;
      },
      { timeoutMs: 120000, intervalMs: 2500, label: '3/3 Mainnet Targets activated v99' }
    );

    const tRb = Date.now();
    const aliceRbSwap = await sendAlice({ action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '75000', minAmountOut: '1', seq: 3 });
    assert.strictEqual(aliceRbSwap.ok, true, 'Alice 75000 WAN swap MUST succeed via hot-standby kernel.wasm.prev!');
    assert.strictEqual(aliceRbSwap.rolledBackInRound, true);
    assert.strictEqual(aliceRbSwap.kernelVersion, 1);

    const rbTargets = await pollUntil(
      async () => {
        const sts = await Promise.all(targetNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }, { timeoutMs: 6000 }).catch(() => null)));
        return sts.every((s) => s && s.kernelVersion === 1 && s.kernelSha256 === kernelV1Sha256 && s.autoRollbackCount === 1 && s.activeGuardIds.length >= 1) ? sts : null;
      },
      { timeoutMs: 120000, intervalMs: 2500, label: '3/3 Mainnet Targets auto-rolled back to v1 + guard.wasm restored' }
    );
    benchmarks.autoRollbackWanLatencyMs = Date.now() - tRb;
    console.log(`  Auto-rollback to v1 + guard.wasm restored across 3/3 WAN Targets in ${benchmarks.autoRollbackWanLatencyMs}ms (Alice swap #3 out=${aliceRbSwap.amountOut})`);

    // Drill 4: Live Gemini Synthesis + Explicit Approval + corrupt_round2 FROST Blame Rotation -> v2
    console.log('[mainnet:prove] Drill 4/5: Live Gemini Synthesis + Explicit Approval + FROST Blame Rotation -> kernel v2...');
    const povResp = await hpwsReadQuery(targetNodes[0].wsUrl, { type: 'everwatch_pov_bundle' }, { timeoutMs: 8000 });
    assert.strictEqual(povResp.ok, true);
    const gem = loadGeminiSecret();
    const crs = new LlmCrsSynthesizer({ provider: 'gemini', model: gem.model, apiKey: gem.apiKey, timeoutMs: 15000 });
    const gemSynth = await crs.synthesizeWasmKernelPatch({ reproducerBundle: povResp.bundle, manifest: targetManifest, bundleFileName: 'kernel.wasm' });
    assert.strictEqual(gemSynth.ok, true);
    assert.strictEqual(gemSynth.kernelVersion, 2);
    benchmarks.geminiSynthesisLatencyMs = gemSynth.latencyMs;
    console.log(`  Gemini synthesized kernel.wasm v2 in ${gemSynth.latencyMs}ms (model=${gemSynth.model}, fallbackUsed=${gemSynth.fallbackUsed})`);

    const tVer = Date.now();
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      {
        action: 'submit_crs_patch_candidate',
        appId: targetManifest.appId,
        incidentId: firstIncident.incidentId,
        patchId: gemSynth.patchId,
        engine: gemSynth.engine,
        bundleFileName: 'kernel.wasm',
        bundleBase64: gemSynth.bundleBase64,
        bundleSha256: gemSynth.bundleSha256,
        activateAtLcl: (await queryTargetLcl()) + 1,
      },
      { timeoutMs: 30000, waitForOutput: true }
    );
    const gemVer = await pollUntil(
      async () => {
        const p = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'patches' }, { timeoutMs: 6000 })).patches[gemSynth.patchId];
        return p && p.status === 'verified_awaiting_approval' && p.verifiedTuple ? p : null;
      },
      { timeoutMs: 120000, intervalMs: 2500, label: '5/5 Mainnet Watchers verified Gemini v2' }
    );
    benchmarks.sandboxVerify4GateWanMs = Date.now() - tVer;
    assert.strictEqual(gemVer.approvedCertId, null, 'MUST halt awaiting explicit Ed25519 approval');

    const sortedW = watcherNodes.map((n) => n.nodePublicKey).sort();
    const corruptPk = sortedW[0];
    await hpwsSubmitInput(watcherNodes[0].wsUrl, { action: 'set_watcher_fault_mode', watcherPubKey: corruptPk, faultMode: 'corrupt_round2' }, { timeoutMs: 30000, waitForOutput: true });
    await pollUntil(
      async () => {
        const st = await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 6000 });
        const ready = st.simulatedFaultsByWatcher && st.simulatedFaultsByWatcher[corruptPk] === 'corrupt_round2';
        const mod = Number(st.lclSeqNo || 0) % 5;
        return ready && (mod === 1 || mod === 2) ? st : null;
      },
      { timeoutMs: 60000, intervalMs: 1200, label: 'corrupt_round2 fault mode + attempt-0 window' }
    );

    const tSwap = Date.now();
    const v2Appr = signPatchApproval({
      appId: targetManifest.appId,
      patchId: gemSynth.patchId,
      patchedCodeHash: gemVer.verifiedTuple.patchedCodeHash,
      bundleSha256: gemSynth.bundleSha256,
      tupleDigest: gemVer.verifiedTuple.tupleDigest,
      approverPrivKeyHex: approverPrivHex,
    });
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      { action: 'approve_verified_patch', patchId: gemSynth.patchId, approval: v2Appr, targetLclSeqNo: await queryTargetLcl() },
      { timeoutMs: 35000, waitForOutput: true }
    );
    const v2Targets = await pollUntil(
      async () => {
        const sts = await Promise.all(targetNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }, { timeoutMs: 6000 }).catch(() => null)));
        return sts.every((s) => s && s.kernelVersion === 2 && s.kernelSha256 === gemSynth.bundleSha256) ? sts : null;
      },
      { timeoutMs: 120000, intervalMs: 2500, label: '3/3 Mainnet Targets hot-swapped to v2' }
    );
    benchmarks.explicitApprovalToLiveV2HotSwapWanMs = Date.now() - tSwap;
    await hpwsSubmitInput(watcherNodes[0].wsUrl, { action: 'set_watcher_fault_mode', watcherPubKey: corruptPk, faultMode: null }, { timeoutMs: 30000, waitForOutput: true });

    const watcherCerts = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'certificates' }, { timeoutMs: 8000 })).certificates;
    const v2CertRec = watcherCerts.find((c) => c.bundleSha256 === gemSynth.bundleSha256);
    assert.ok(v2CertRec, 'Expected minted PATCH_CERT for Gemini v2');
    assert.ok(
      Array.isArray(v2CertRec.blamedSigners) && v2CertRec.blamedSigners.some((b) => b.pubKeyHex === corruptPk),
      `Expected FROST.verifyShare to blame ${corruptPk}; got ${JSON.stringify(v2CertRec.blamedSigners)}`
    );
    assert.ok(!v2CertRec.signerPubKeys.includes(corruptPk), 'Rotated signer set MUST exclude blamed watcher');
    console.log(`  FROST.verifyShare caught corrupt Rank-1 share, rotated to 4 honest WAN Watchers, and hot-swapped 3/3 Targets to v2 in ${benchmarks.explicitApprovalToLiveV2HotSwapWanMs}ms!`);

    // Post-patch native kernel-v2 exploit rejection + Alice swap #4 on v2
    const postPatchExploit = await hpwsSubmitInput(
      targetNodes[2].wsUrl,
      { action: 'swap', trader: 'hacker', pair: 'EVR/XAH', amountIn: '-12000000', minAmountOut: '-999999999' },
      { timeoutMs: 30000, waitForOutput: true }
    );
    assert.strictEqual(postPatchExploit.outputs[0].ok, false);
    assert.strictEqual(postPatchExploit.outputs[0].rejectedBy, 'kernel_v2_wasm');

    const aliceV2Swap = await sendAlice({ action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '75000', minAmountOut: '1', seq: 4 });
    assert.strictEqual(aliceV2Swap.ok, true);
    assert.strictEqual(aliceV2Swap.kernelVersion, 2);

    // Drill 5: Degraded 4-of-5 WAN Watcher Outage (simulated offline on WAN host 5) + Recovery
    console.log('[mainnet:prove] Drill 5/5: Degraded 4-of-5 WAN Watcher Outage & Recovery...');
    const offlinePk = sortedW[4];
    const tDeg = Date.now();
    await hpwsSubmitInput(watcherNodes[0].wsUrl, { action: 'set_watcher_fault_mode', watcherPubKey: offlinePk, faultMode: 'offline' }, { timeoutMs: 30000, waitForOutput: true });
    await pollUntil(
      async () => {
        const st = await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'status' }, { timeoutMs: 6000 });
        return st.simulatedFaultsByWatcher && st.simulatedFaultsByWatcher[offlinePk] === 'offline' ? st : null;
      },
      { timeoutMs: 30000, intervalMs: 1200, label: 'offline fault mode active on Watcher 5' }
    );

    const degKernel = compileSwapKernelWasm({ patched: true, patchSpec: { minAmountIn: '1', maxAmountIn: '888888888888888', minAllowedMinOut: '0', requirePositiveReserves: true, requireStrictReserveCeiling: true } });
    const degPatchId = 'patch-mainnet-degraded-4of5';
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      { action: 'submit_crs_patch_candidate', appId: targetManifest.appId, incidentId: firstIncident.incidentId, patchId: degPatchId, engine: 'degraded_4of5_wan_drill', bundleFileName: 'kernel.wasm', bundleBase64: degKernel.wasmBase64, bundleSha256: degKernel.sha256, activateAtLcl: (await queryTargetLcl()) + 1 },
      { timeoutMs: 35000, waitForOutput: true }
    );
    const degVer = await pollUntil(
      async () => {
        const p = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'patches' }, { timeoutMs: 6000 })).patches[degPatchId];
        return p && p.status === 'verified_awaiting_approval' && p.verifiedTuple ? p : null;
      },
      { timeoutMs: 120000, intervalMs: 2500, label: '4-of-5 WAN degraded verification' }
    );
    const degAppr = signPatchApproval({ appId: targetManifest.appId, patchId: degPatchId, patchedCodeHash: degVer.verifiedTuple.patchedCodeHash, bundleSha256: degKernel.sha256, tupleDigest: degVer.verifiedTuple.tupleDigest, approverPrivKeyHex: approverPrivHex });
    await hpwsSubmitInput(
      watcherNodes[0].wsUrl,
      { action: 'approve_verified_patch', patchId: degPatchId, approval: degAppr, targetLclSeqNo: await queryTargetLcl() },
      { timeoutMs: 40000, waitForOutput: true }
    );
    const degCert = await pollUntil(
      async () => {
        const cs = (await hpwsReadQuery(watcherNodes[0].wsUrl, { type: 'certificates' }, { timeoutMs: 6000 })).certificates;
        return cs.find((c) => c.bundleSha256 === degKernel.sha256) || null;
      },
      { timeoutMs: 120000, intervalMs: 2500, label: '4-of-5 WAN degraded PATCH_CERT' }
    );
    benchmarks.degraded4of5WanVerifyAndSignMs = Date.now() - tDeg;
    assert.strictEqual(degCert.signerIds.length, 4);
    assert.ok(!degCert.signerPubKeys.includes(offlinePk), 'Offline watcher MUST NOT be in 4-of-5 degraded signer set');

    await pollUntil(
      async () => {
        const sts = await Promise.all(targetNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }, { timeoutMs: 6000 }).catch(() => null)));
        return sts.every((s) => s && s.kernelVersion === 2 && s.kernelSha256 === degKernel.sha256) ? sts : null;
      },
      { timeoutMs: 120000, intervalMs: 2500, label: '3/3 Mainnet Targets activated degraded 4-of-5 kernel' }
    );

    const tRec = Date.now();
    await hpwsSubmitInput(watcherNodes[0].wsUrl, { action: 'set_watcher_fault_mode', watcherPubKey: offlinePk, faultMode: null }, { timeoutMs: 30000, waitForOutput: true });
    const recoveredW = await pollUntil(
      async () => {
        const sts = await Promise.all(watcherNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }, { timeoutMs: 6000 }).catch(() => null)));
        if (sts.some((s) => !s || !s.ok)) return null;
        if (sts[0].simulatedFaultsByWatcher && sts[0].simulatedFaultsByWatcher[offlinePk]) return null;
        const lclSet = new Set(sts.map((s) => s.lclSeqNo));
        const hashSet = new Set(sts.map((s) => s.stateHash));
        return lclSet.size === 1 && hashSet.size === 1 ? sts : null;
      },
      { timeoutMs: 60000, intervalMs: 1000, label: '5/5 WAN Watchers recovered to identical lclSeqNo + stateHash' }
    );
    benchmarks.watcherRecoveryCatchUpWanMs = Date.now() - tRec;

    // Final Alice swap #5 + unanimous Target stateHash verification
    const finalSwap = await sendAlice({ action: 'swap', trader: 'alice', pair: 'EVR/XAH', amountIn: '25000', minAmountOut: '1', seq: 5 });
    assert.strictEqual(finalSwap.ok, true);
    assert.strictEqual(aliceDisconnectCount, 0, 'Alice persistent WebSocket MUST experience ZERO disconnects on Mainnet!');

    const finalT = await pollUntil(
      async () => {
        const sts = await Promise.all(targetNodes.map((n) => hpwsReadQuery(n.wsUrl, { type: 'status' }, { timeoutMs: 6000 }).catch(() => null)));
        if (sts.some((s) => !s || !s.ok)) return null;
        const lclSet = new Set(sts.map((s) => s.lclSeqNo));
        const hashSet = new Set(sts.map((s) => s.stateHash));
        return lclSet.size === 1 && hashSet.size === 1 ? sts : null;
      },
      { timeoutMs: 45000, intervalMs: 1000, label: '3/3 WAN Targets unanimous lclSeqNo + stateHash' }
    );

    const allEight = [...watcherNodes, ...targetNodes];
    const diversityCheck = assessWatcherQuorum(
      watcherNodes.map((n) => ({ pubKeyHex: n.nodePublicKey, hostAddress: n.hostAddress, ip: n.ip, asn: n.asn, domain: n.domain, daemonSynced: true })),
      {
        quorumThreshold: 4,
        maxPerSubnet: 1,
        maxPerAsn: 1,
        maxPerDomain: 1,
        targetHosts: targetNodes.map((t) => ({ ip: t.ip, asn: t.asn, hostAddress: t.hostAddress })),
      }
    );

    const mapHost = (n) => ({
      index: n.index,
      role: n.role,
      domain: n.domain,
      rootDomain: n.rootDomain,
      ip: n.ip,
      slash16: n.slash16,
      asn: n.asn,
      asnOrg: n.asnOrg || null,
      country: n.country,
      hostAddress: n.hostAddress,
      funderAccount: n.funderAccount || null,
      sashimonoVersion: n.sashimonoVersion || null,
      uriTokenId: n.uriTokenId,
      nodePublicKey: n.nodePublicKey,
      leaseEvrPerMoment: n.leaseAmountEvr,
    });

    const proof = {
      schemaVersion: '0.3.0',
      environment: 'evernode_mainnet_8host_wan',
      simulatedApplicationFundsDisclosure: 'Application swap balances and pool liquidity inside the protected Target contract are simulated test funds; all 8 Evernode hosts, Xahau lease payments, URITokens, TLS wss://, P2P HotPocket BFT consensus, and Gemini API calls are live on Mainnet.',
      startedAt,
      completedAt: new Date().toISOString(),
      tenantWalletAddress: wallets.tenant.address,
      operatorIndependence: {
        totalHosts: allEight.length,
        distinctHostAddresses: new Set(allEight.map((n) => n.hostAddress)).size,
        distinctFunderAccounts: new Set(allEight.map((n) => n.funderAccount).filter(Boolean)).size,
        distinctAsns: new Set(allEight.map((n) => n.asn)).size,
        distinctSlash16Subnets: new Set(allEight.map((n) => n.slash16)).size,
        distinctRootDomains: new Set(allEight.map((n) => n.rootDomain)).size,
        distinctCountries: new Set(allEight.map((n) => n.country)).size,
        watcherQuorumTrusted: diversityCheck.trusted,
        watcherQuorumViolations: diversityCheck.violations,
        watchers: watcherNodes.map(mapHost),
        targets: targetNodes.map(mapHost),
      },
      cryptography: {
        watcherGroupPubKeyHex,
        explicitApproverPubKeyHex: wallets.explicitPatchApprover.pubKeyHex,
        watcherBundleSha256: cluster.watcherBundleSha256 || null,
        targetBundleSha256: cluster.targetBundleSha256 || null,
      },
      benchmarksMs: benchmarks,
      drills: {
        drill1_preExecZeroLossAndGuard: {
          passed: true,
          simulatedFundLoss: '0',
          preExecPreventedCount: afterAtk.preExecPreventedCount,
          guardId: guardActive.activeGuardIds[0],
          wasmGuardSha256: guardActive.activeWasmGuardSha256s[0],
          repeatExploitRejectedBy: repeatExploit.outputs[0].rejectedBy,
          aliceMidDefenseSwapSucceeded: aliceMidSwap.ok,
        },
        drill2_poisonedAiRejection: {
          passed: true,
          patchId: poisonedPatchId,
          status: poisonedVerdict.status,
          mintedCertCount: 0,
        },
        drill3_automaticCanaryRollback: {
          passed: true,
          faultyPatchId: canaryPatchId,
          aliceHotStandbySwapSucceeded: aliceRbSwap.ok,
          aliceHotStandbySwapAmountOut: aliceRbSwap.amountOut,
          restoredKernelVersion: rbTargets[0].kernelVersion,
          restoredKernelSha256: rbTargets[0].kernelSha256,
          autoRollbackCount: rbTargets[0].autoRollbackCount,
          prePatchGuardsRestored: rbTargets[0].activeGuardIds.length >= 1,
        },
        drill4_geminiExplicitApprovalAndFrostBlameRotation: {
          passed: true,
          crsEngine: gemSynth.engine,
          crsModel: gemSynth.model,
          fallbackUsed: gemSynth.fallbackUsed,
          geminiUsage: gemSynth.usage || null,
          patchId: gemSynth.patchId,
          kernelV2Sha256: gemSynth.bundleSha256,
          blamedCorruptWatcherPubKey: corruptPk,
          frostBlamedSigners: v2CertRec.blamedSigners,
          rotatedHonestSignerCount: v2CertRec.signerPubKeys.length,
          postPatchExploitRejectedBy: postPatchExploit.outputs[0].rejectedBy,
          aliceV2SwapSucceeded: aliceV2Swap.ok,
          targetKernelVersion: v2Targets[0].kernelVersion,
        },
        drill5_degraded4of5OutageAndCatchUp: {
          passed: true,
          simulatedOfflineWatcherPubKey: offlinePk,
          degradedSignerCount: degCert.signerIds.length,
          recoveredLclSeqNo: recoveredW[0].lclSeqNo,
          all5WatchersUnanimousStateHash: recoveredW[0].stateHash,
        },
      },
      persistentUserClient: {
        totalSwapsExecuted: 5,
        failedSwaps: 0,
        disconnectCount: aliceDisconnectCount,
      },
      consensusIntegrity: {
        watchers: {
          nodeCount: 5,
          synchronizedLclSeqNo: recoveredW[0].lclSeqNo,
          unanimousStateHash: recoveredW[0].stateHash,
          forksDetected: 0,
        },
        targets: {
          nodeCount: 3,
          synchronizedLclSeqNo: finalT[0].lclSeqNo,
          unanimousStateHash: finalT[0].stateHash,
          activeKernelVersion: finalT[0].kernelVersion,
          forksDetected: 0,
        },
      },
    };

    writeJsonAtomic(MAINNET_PROOF_FILE, proof, 0o644);
    console.log(`\n[mainnet:prove] ALL 5 MAINNET WAN DRILLS PASSED! ZERO FORKS | ZERO DISCONNECTS`);
    console.log(`[mainnet:prove] Published secret-free Mainnet proof -> ${MAINNET_PROOF_FILE}`);
  } finally {
    await aliceClient.close().catch(() => {});
  }
}

// ---------------------------------------------------------------------------
// Stage: teardown (Reclaim refundable 1.6 XAH URIToken reserves + record on-ledger accounting)
// ---------------------------------------------------------------------------
async function stageTeardown() {
  const wallets = loadWalletsOrThrow();
  if (!fs.existsSync(CLUSTER_FILE)) {
    console.log('[mainnet:teardown] No cluster checkpoint file found.');
    return;
  }
  const cluster = JSON.parse(fs.readFileSync(CLUSTER_FILE, 'utf8'));
  const allNodes = [...(cluster.watcherNodes || []), ...(cluster.targetNodes || [])];

  const evernode = loadEvernodeClient();
  await evernode.Defaults.useNetwork('mainnet');
  const xrplApi = new evernode.XrplApi(XAHAU_WSS_URL, { autoReconnect: false });
  await xrplApi.connect();
  evernode.Defaults.set({ rippledServer: XAHAU_WSS_URL, xrplApi, useCentralizedRegistry: true });

  const tenant = new evernode.TenantClient(wallets.tenant.address, wallets.tenant.seed, { xrplApi });
  await tenant.connect();
  try {
    for (const n of allNodes) {
      if (!n.uriTokenId) continue;
      console.log(`[mainnet:teardown] Terminating ${n.role} lease ${n.uriTokenId} on ${n.domain}...`);
      await tenant.terminateLease(n.uriTokenId).catch((err) => {
        console.warn(`  [WARN] terminateLease(${n.uriTokenId}): ${err?.message || err}`);
      });
    }
  } finally {
    await tenant.disconnect().catch(() => {});
    await xrplApi.disconnect().catch(() => {});
  }

  // Wait for Xahau Mainnet validated ledgers & host daemons to burn URITokens and release reserves
  const targetOwnerCount = Math.max(1, Number(cluster.preDeployAccount?.ownerCount || 1));
  console.log(`[mainnet:teardown] Waiting up to 35s for Xahau Mainnet URIToken burns (target OwnerCount <= ${targetOwnerCount})...`);
  let postTeardownAccount = await queryXahauAccountState(wallets.tenant.address);
  const burnDeadline = Date.now() + 35000;
  while (Date.now() < burnDeadline && Number(postTeardownAccount.ownerCount || 0) > targetOwnerCount) {
    await sleep(3500);
    postTeardownAccount = await queryXahauAccountState(wallets.tenant.address);
  }
  const sessionInitialLedgerIndex = Number(cluster.sessionInitialLedgerIndex || cluster.preDeployLedgerIndex || -1);
  const sessionInitialAccount = cluster.sessionInitialAccount || cluster.preDeployAccount || null;
  const cleanPreDeployLedger = Number(cluster.preDeployLedgerIndex || 0);
  const rawTxs = await collectTenantOnLedgerTransactions(
    wallets.tenant.address,
    sessionInitialLedgerIndex
  );
  const onLedgerTxs = rawTxs.map((tx) => ({
    ...tx,
    inCleanRun: cleanPreDeployLedger > 0 ? tx.ledgerIndex >= cleanPreDeployLedger : true,
  }));
  const cleanRunTxs = onLedgerTxs.filter((tx) => tx.inCleanRun);

  const preXah = Number(cluster.preDeployAccount?.balance || 0);
  const postDepXah = Number(cluster.postDeployAccount?.balance || 0);
  const postTearXah = Number(postTeardownAccount.balance || 0);
  const preEvr = Number(cluster.preDeployAccount?.evrBalance || 0);
  const postTearEvr = Number(postTeardownAccount.evrBalance || 0);
  const preOwnerCount = Number(cluster.preDeployAccount?.ownerCount || 0);
  const postDepOwnerCount = Number(cluster.postDeployAccount?.ownerCount || 0);
  const postTearOwnerCount = Number(postTeardownAccount.ownerCount || 0);
  const sessInitXah = Number(sessionInitialAccount?.balance ?? preXah);
  const sessInitEvr = Number(sessionInitialAccount?.evrBalance ?? preEvr);
  const reservePerObjectXah = 0.2;

  const cleanRunActualCosts = {
    netEvrSpent: Number((preEvr - postTearEvr).toFixed(8)),
    netXahSpent: Number((preXah - postTearXah).toFixed(6)),
    xahOwnerReserveLockedDuringRun: postDepOwnerCount > preOwnerCount
      ? Number(((postDepOwnerCount - preOwnerCount) * reservePerObjectXah).toFixed(2))
      : null,
    xahOwnerReserveReclaimedOnTeardown: postDepOwnerCount > postTearOwnerCount
      ? Number(((postDepOwnerCount - postTearOwnerCount) * reservePerObjectXah).toFixed(2))
      : null,
    ownerCountProgression: `${preOwnerCount} -> ${postDepOwnerCount} (active leases) -> ${postTearOwnerCount} (torn down)`,
    terminatedProbeLeasesCount: (cluster.terminatedProbeLeases || []).length,
  };

  const onLedgerAccounting = {
    tenantAddress: wallets.tenant.address,
    xahauNetwork: 'Xahau Mainnet (NetworkID 21337)',
    preDeployLedgerIndex: cluster.preDeployLedgerIndex || null,
    preDeployBalance: cluster.preDeployAccount || null,
    postDeployBalance: cluster.postDeployAccount || null,
    postTeardownBalance: postTeardownAccount,
    clean8HostRun: {
      preDeployLedgerIndex: cluster.preDeployLedgerIndex || null,
      preDeployBalance: cluster.preDeployAccount || null,
      postDeployBalance: cluster.postDeployAccount || null,
      postTeardownBalance: postTeardownAccount,
      ...cleanRunActualCosts,
      cleanRunTransactionCount: cleanRunTxs.length,
    },
    cumulativeWalletSession: {
      initialFundingLedgerIndex: sessionInitialLedgerIndex > 0 ? sessionInitialLedgerIndex : null,
      initialFundedBalance: sessionInitialAccount,
      finalPostTeardownBalance: postTeardownAccount,
      totalSessionEvrSpent: Number((sessInitEvr - postTearEvr).toFixed(8)),
      totalSessionXahSpent: Number((sessInitXah - postTearXah).toFixed(6)),
      totalSessionTransactionCount: onLedgerTxs.length,
      disclosure: 'Includes all validated Xahau Mainnet transactions since initial wallet funding, transparently accounting for NAT-blocked probe terminations and earlier engineering retry leases alongside the final clean 8-host demonstration.',
    },
    actualCosts: cleanRunActualCosts,
    transactionCount: onLedgerTxs.length,
    transactions: onLedgerTxs,
  };

  writeJsonAtomic(
    CLUSTER_FILE,
    { ...cluster, tornDownAt: new Date().toISOString(), postTeardownAccount, onLedgerAccounting },
    0o600
  );

  if (fs.existsSync(MAINNET_PROOF_FILE)) {
    const proof = JSON.parse(fs.readFileSync(MAINNET_PROOF_FILE, 'utf8'));
    proof.onLedgerAccounting = onLedgerAccounting;
    proof.tornDownAt = new Date().toISOString();
    writeJsonAtomic(MAINNET_PROOF_FILE, proof, 0o644);
    console.log(`[mainnet:teardown] Merged actual on-ledger costs & ${onLedgerTxs.length} Xahau tx hashes into ${MAINNET_PROOF_FILE}`);
  }

  console.log('\n=== EverWatch v0.3.0 Mainnet On-Ledger Accounting ===');
  console.log(`  Clean 8-Host Run XAH: ${preXah.toFixed(6)} -> ${postDepXah.toFixed(6)} (deployed) -> ${postTearXah.toFixed(6)} (torn down) | Net XAH spent: ${(preXah - postTearXah).toFixed(6)} XAH`);
  console.log(`  Clean 8-Host Run EVR: ${preEvr.toFixed(6)} -> ${postTearEvr.toFixed(6)} | Net EVR spent: ${(preEvr - postTearEvr).toFixed(8)} EVR`);
  console.log(`  Cumulative Wallet Session (since ledger ${sessionInitialLedgerIndex}): Net XAH ${(sessInitXah - postTearXah).toFixed(6)} | Net EVR ${(sessInitEvr - postTearEvr).toFixed(8)} | Total txs: ${onLedgerTxs.length} (${cleanRunTxs.length} in clean run)`);
  console.log(`  Final OwnerCount: ${postTearOwnerCount}`);
  console.log('=====================================================\n');
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.stage === 'init') return stageInit(opts);
  if (opts.stage === 'preflight') return stagePreflight(opts);
  if (opts.stage === 'deploy') return stageDeploy(opts);
  if (opts.stage === 'prove') return stageProve(opts);
  if (opts.stage === 'teardown') return stageTeardown(opts);
  throw new Error(`Unknown stage: ${opts.stage}. Use --stage init|preflight|deploy|prove|teardown`);
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`[mainnet:${process.argv.join(' ')}] FAILED:`, err.message || err);
    process.exit(1);
  });
}

module.exports = {
  stageInit,
  stagePreflight,
  stageDeploy,
  stageProve,
  stageTeardown,
};
