<div align="center">

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/logo-light.svg" />
  <img src="docs/brand/logo-light.svg" width="414" alt="EverWatch" />
</picture>

<br />
<br />

**Autonomous BFT cyber-defense on Evernode — real-time threat containment, host isolation, and 4-gate self-healing.**

<p>
  <a href="#quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#capabilities">Capabilities</a> &nbsp;·&nbsp;
  <a href="#defense-tiers">Defense Tiers</a> &nbsp;·&nbsp;
  <a href="#protected-protocols">Integrations</a> &nbsp;·&nbsp;
  <a href="#packages">Packages</a> &nbsp;·&nbsp;
  <a href="docs/proof.md">Proof</a> &nbsp;·&nbsp;
  <a href="#documentation">Documentation</a> &nbsp;·&nbsp;
  <a href="docs/brand/README.md">Brand</a>
</p>

</div>

---

**EverWatch** is a decentralized active cyber-defense and autonomous self-healing watcher network running as a deterministic [HotPocket](https://docs.evernode.org/) BFT cluster on [Evernode](https://evernode.org/). Designed directly for the lineage of [Sovereign Mesh](https://github.com/XRPLNick/evernode-sovereign-mesh), [Everlink](https://github.com/XRPLNick/everlink), and [SuperDex](https://github.com/XRPLNick/superdex) — and open to **any** HotPocket or external application via `@everwatch/sdk` — independent `5-of-7` watchers across disjoint BGP ASNs detect real-time anomalies, isolate compromised instances, synthesize defensive patches off-consensus, independently test every candidate inside a 4-gate OS-isolated sandbox (`node --permission`), and co-sign RFC 9591 `ed25519_FROST` deployment certificates with zero unilateral control.

> [!NOTE]
> **`v0.3.0` Proven Live on 8 Independent Evernode Mainnet Hosts (WAN) + 8 Local Containers** — Passes **31/31** unit, crypto, cross-cluster LCL, pre-execution zero-loss gate, Gemini CRS + fallback, explicit dual-control approval, Canary auto-rollback, Wasm binary/audit, red-team `--permission` sandbox, BFT trilogy, and sibling-compat tests, **and** reproduced all **5 live self-healing drills across 8 genuinely independent Evernode Mainnet hosts** (8 distinct BGP ASNs, `/16` subnets, root domains, Xahau host accounts, and Xahau funder wallets across `AT`, `US`, `FR`, `DE`, `SG`, `AU`, and `FI`, using simulated application funds — [`proofs/mainnet-8host-v030-proof.json`](proofs/mainnet-8host-v030-proof.json)): first-packet pre-execution `0`-loss prevention (`10,601 ms`) + live `4-of-5` WAN FROST `guard.wasm` (`23,471 ms`), poisoned AI Wasm rejection across `5/5` WAN OS sandboxes (`25,632 ms`, `0` certs), automatic Canary rollback with hot-standby failover (`11,678 ms`, Alice swap `#3` succeeded), live **Gemini Interactions API** (`gemini-3.5-flash-lite`, `4,597 ms`, `fallbackUsed: false`) + explicit Ed25519 approval + `corrupt_round2` FROST blame rotation + atomic `v2` hot-swap (`26,206 ms`), and degraded `4-of-5` outage + recovery with **`5/5` persistent WebSocket swaps, `0` disconnects, and `0` consensus forks** (`0.00721 EVR` + `0.013308 XAH` net clean-run cost; `1.60 XAH` reserve reclaimed; `175` validated Xahau Mainnet transactions archived) — see [`docs/proof.md`](docs/proof.md).

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/architecture-light.svg" />
  <img src="docs/brand/architecture-light.svg" width="100%" alt="EverWatch 5-of-7 HotPocket BFT active defense topology: external cross-node probes, asymmetric CRS synthesis, 4-gate OS-isolated sandbox verification, and RFC 9591 FROST certificates protecting Evernode applications" />
</picture>

<br />

Watchers run on hosts strictly disjoint from the protected application (`0` shared IPs, `/16` or `/48` subnets, BGP ASNs, or Xahau host addresses). External cross-node probes, off-consensus Cyber Reasoning System (CRS) patch synthesis, and isolated 4-gate sandbox execution run strictly outside `contract_fs/mnt`; defense actions mint a `5-of-7` `ed25519_FROST` certificate only after deterministic HotPocket BFT consensus confirms byte-identical observation or post-sandbox verification hashes across a supermajority of watchers.

## Capabilities

| Capability | Design |
|---|---|
| **Zero Unilateral Control** | Every incident confirmation, Guard, Isolation, and Patch requires `>= M'-of-N'` (`5-of-7`) non-quarantined UNL watcher agreement; rogue watchers proposing backdoors or forged hashes receive deterministic blame strikes and quarantine. |
| **RFC 9591 `ed25519_FROST`** | 3-round X25519/HKDF/AES-256-GCM encrypted DKG, domain-separated `GUARD_CERT` / `ISOLATE_CERT` / `PATCH_CERT` signing, per-share `FROST.verifyShare` identifiable-abort blame, and deterministic `(lclSeqNo + attempt)` signer rotation. |
| **Monotonic Tier-1 Guard VM & `guard.wasm`** | Zero-I/O, fuel-bounded (`maxOps <= 2000`) AST Guard VM (`sdk/guard-vm.js`) paired with a zero-dependency W3C WebAssembly 1.0 MVP binary compiler (`src/wasm/`) compiling Guards into deterministic, zero-import, fuel-metered `guard.wasm` binaries structurally incapable of loosening caps, mutating balances, or touching vault keys. |
| **Deterministic `.wasm` Kernel Hot-Swapping** | Synthesizes, Gate-1 binary-audits (`auditCandidateWasmBinary`: zero imports, zero floats/SIMD/threads, bounded memory, mandatory `fuel_remaining` trap), 4-gate OS-sandbox verifies, and atomically swaps compiled `kernel.wasm` modules live across `hpcore` containers via `post_exec.sh` with zero user disconnects. |
| **Live `hpcore` NPL FROST & `hpws` Bridge** | Real multi-container P2P NPL 3-exchange `ed25519_FROST` DKG & 2-exchange signing (`src/bridge/live-npl-frost.js`) plus `hotpocket-js-client` `wss://` cross-cluster probing, PoV fetching, and signed certificate delivery (`src/bridge/live-hpws-bridge.js`). |
| **4-Gate OS-Isolated Sandbox** | **Gate 1** lexical/AST + Wasm bytecode audit (blocks `protectedPaths`, forbidden modules, obfuscation, host imports, floats, and non-determinism) + **Gates 2–4** inside zero-dep `node --permission` / `--experimental-permission` subprocesses (blocking `net`, `child`, `worker`, and unauthorized `fs`, with `SIGKILL` timeout) verifying PoV neutralization, live shadow-traffic replay, and regressions. |
| **First-Transaction Pre-Execution Gate (`v0.3.0`)** | Speculative copy-on-write swap evaluation against `checkTargetInvariants` before state commit: blocks exploit packet `#1` with **`0` simulated fund loss** while still capturing a genuine out-of-`contract_fs` PoV reproducer for the Watchers. |
| **Automatic Canary Rollback & `ROLLBACK_CERT` (`v0.3.0`)** | `post_exec.sh` backs up `kernel.wasm` to `kernel.wasm.prev` before every swap; during the Canary Window, any Wasm trap triggers immediate in-round hot-standby failover (so live user swaps still succeed), restores pre-patch `guard.wasm`, and stages deterministic `post_exec.sh` rollback. |
| **Dual-Control Explicit Patch Approval (`v0.3.0`)** | `patchApprovalPolicy: "explicit_approval"` halts 4-gate verified patches in `verified_awaiting_approval` until an Ed25519 `PATCH_APPROVAL` signature (`signPatchApproval`) is independently verified by both Watcher consensus and the Target contract before hot-swapping. |
| **Gemini Interactions API CRS + Fallback (`v0.3.0`)** | Zero-dependency off-consensus client for `POST /v1/interactions` (`gemini-3.5-flash-lite`) with prompt-injection delimiting, strict declarative bounds validation (`validateDeclarativePatchSpec`), and automatic `DeterministicAstSynthesizer` fallback; API keys stay strictly local (`0o600`), never uploaded to third-party hosts. |
| **Dual Pluggable CRS Engines** | Offline `DeterministicAstSynthesizer` (`<50 ms`, zero API keys) for immediate Tier-1 Guards and Tier-3 AST/Wasm repairs, plus pluggable `LlmCrsSynthesizer` (`Gemini` / custom transport) with automatic offline fallback. |
| **Disjoint Quorum Guard** | Enforces IPv4 `/16` (including `::ffff:` mapped IPv6), IPv6 `/48`, BGP ASN, and registrable domain diversity, unsynced `learner` staging, and strict **Watcher-vs-Target host disjointness**. |
| **Custody-Aware Tier-3 Rollout** | `non_custodial` services hot-swap atomically at `activateAtLcl` via HotPocket `post_exec.sh`; `zero_admin_vault` protocols keep Tier-1 Guards active and propose a verified **7-day user opt-out Canary Heir succession** preserving `lsfDisableMaster` and `verifySealedCodeHash`. |
| **Ephemeral Lease Escalation** | Optional `EvernodeSandboxLeaser` (`src/sandbox/evernode-lease-runner.js`) plans and executes 1-Moment (`~1 hour`) `AcquireLease` remote sandbox slots on ASN-disjoint Evernode hosts for heavy multi-daemon builds. |
| **Universal `@everwatch/sdk`** | Any HotPocket or external application integrates via `everwatch.manifest.json`, rolling out-of-`contract_fs` `PoVRingBuffer`, read-probe hooks, and deterministic `beforeRound` Guard + `guard.wasm` evaluation — with three minimal runtime dependencies (`@noble/curves`, `hotpocket-nodejs-contract`, `hotpocket-js-client`). |

## Defense Tiers

| Tier | Trigger & Latency | Mechanism | Zero-Admin Vault Compatibility |
|---|---|---|---|
| **Tier 1 — Adaptive Guard** | Active exploit (`Class A`), 1 round | Monotonic `GUARD_CERT` filters exploit payloads, surgically pauses affected chain/pair while healthy routes keep running, and tightens caps (`maxHourlyOutflowBps` ↓, `minConfirmations` ↑). | Safe immediately — cannot loosen caps, move funds, or access keys; auto-expires at `expiresAtLcl`. |
| **Tier 2 — Instance Isolation** | Compromised / Byzantine node (`Class B`), seconds | `ISOLATE_CERT` quarantines `1..f` divergent hosts, severs peer sockets via `ctx.updatePeers`, updates `../patch.cfg` UNL (when `!unlFused`), and emits `NomadContext` / `AcquireLease` replacement + FROST re-keying intents. | Contains hijacked hosts before they stall signing rounds or poison consensus. |
| **Tier 3 — Autonomous Patch** | Confirmed code bug (`Class A`), minutes | Off-consensus CRS patch synthesis → Independent 4-gate `--permission` verification on every watcher → `5-of-7` byte-identical `(patchedCodeHash, postPoVStateHash, postShadowStateHash)` vote → `PATCH_CERT`. | `non_custodial`: atomic `post_exec.sh` hot-swap. `zero_admin_vault`: verified 7-day opt-out Canary Heir succession. |

## Protected Protocols

| Application | Custody Mode | Monitored Real-Time Invariants | Automated EverWatch Response |
|---|---|---|---|
| **[Sovereign Mesh](https://github.com/XRPLNick/evernode-sovereign-mesh)** | `non_custodial` (or multisig) | Sashimono `5,120 MiB` cgroup headroom, co-located daemon SHA-256 integrity, 12-chain tip consensus, and `SMESH1` trigger parser safety | Evicts OOM/tampered hosts via Tier-2 `ISOLATE_CERT`; neutralizes trigger exploits with Tier-1 Guards and live `post_exec.sh` Tier-3 hot-swaps |
| **[Everlink](https://github.com/XRPLNick/everlink)** | `zero_admin_vault` (core) / `non_custodial` (gateway) | `PayChannel` claim conservation, `ILP/STREAM` `REJECT T04/F08/T99` & `maxOutChannels` reserve griefing, BFT-median DEX FX jumps, and EVR runway | Quarantines griefing peers, tightens `maxPacketsPerRound`, pauses volatile FX pairs while healthy routes run, and evicts stalling nodes via `NomadContext` |
| **[SuperDex](https://github.com/XRPLNick/superdex)** | `zero_admin_vault` | Exact `BigInt` global per-asset solvency across 15 assets, multi-hop CLOB+AMM conservation, `maxHourlyOutflowBps` velocity, and repeat `FROST.verifyShare` strikes | Surgically pauses affected pair/chain and tightens `maxHourlyOutflowBps` while healthy markets trade; stages verified 7-day Canary Heir succession |
| **Any App (`@everwatch/sdk`)** | `non_custodial` or `zero_admin_vault` | Declarative `bigint_gte_field`, `numeric_lte`, and `field_equals` invariants in `everwatch.manifest.json` | Drop-in `EverWatchTargetAgent` (`handleProbe`, `ingestCertificate`, `beforeRound`, `PoVRingBuffer`) |

## Quickstart

### Install, Test & Build

```bash
npm install
npm test                    # 31/31 crypto, LCL offset, pre-exec 0-loss, Gemini CRS, explicit approval, rollback, Wasm, sandbox & BFT tests
npm run demo                # In-process 5-of-7 HotPocket BFT defense across Sovereign Mesh, Everlink & SuperDex
npm run deploy:local        # v0.2.0 8-container C++ hpcore 0.6.4 self-healing proof
npm run deploy:local:v030   # v0.3.0 8-container rehearsal & benchmark suite (all 5 drills + 5->4->5 outage)
npm run build               # Sealed Node-20 CJS contract -> dist/index.js
npm run build:sashimono     # Byte-deterministic Sashimono bundle -> dist/everwatch-sashimono-bundle.zip
npm run mainnet:init        # Generate fresh dedicated 0o600 Xahau Mainnet wallet + local 0o600 Gemini store
npm run mainnet:preflight   # Live 8-ASN Evernode Mainnet host scan + Gemini check (0 EVR spent)
npm run mainnet:deploy      # Acquire 8 ASN-disjoint Mainnet leases, lock 80%/66% BFT, 5/5 WAN FROST DKG
npm run mainnet:prove       # Run live v0.3.0 drills across the 8 Mainnet hosts -> proofs/mainnet-8host-v030-proof.json
npm run mainnet:teardown    # Terminate Mainnet leases and reclaim refundable 1.60 XAH reserves
```

### CLI & Sandbox Verification

```bash
node cli/everwatch.js init-manifest --app my-dapp --mode non_custodial --pubkey <64-hex-frost-group-key> --out everwatch.manifest.json
node cli/everwatch.js audit-patch --file ./candidate.js --manifest ./everwatch.manifest.json
node cli/everwatch.js simulate
```

### Universal `@everwatch/sdk` Integration

```js
const { defineEverWatchManifest, EverWatchTargetAgent } = require('everwatch/sdk');

const manifest = defineEverWatchManifest({
  appId: 'my-hotpocket-app',
  version: '1.0.0',
  custodyMode: 'non_custodial', // or 'zero_admin_vault'
  watcherQuorumPubKeyHex: '<64-hex-ed25519-frost-group-pubkey>',
  unlFused: false,
  protectedPaths: ['src/crypto/', 'src/keys/'],
  numericCaps: {
    maxHourlyOutflowBps: { baseline: '2000', direction: 'lower_only', min: '0' },
    minConfirmations: { baseline: '6', direction: 'raise_only', max: '144' },
  },
  routes: ['BTC', 'XRP', 'XAH'],
  invariants: [{ id: 'solvency', description: 'Vaults >= Liabilities', severity: 'critical' }],
  maxGuardTtlRounds: 600,
  minPatchWatchers: 5,
});

const agent = new EverWatchTargetAgent({ manifest, stateDir, cacheDir });
```

## Packages

| Directory | Contents |
|---|---|
| [`src/core/`](src/core/) | Canonical deterministic JSON/SHA-256 (`canonical.js`) and `5-of-7` HotPocket BFT watcher consensus state machine (`watcher-state.js`) |
| [`src/crypto/`](src/crypto/) · [`src/bridge/`](src/bridge/) | RFC 9591 `ed25519_FROST` DKG & signing (`frost.js`), live P2P NPL FROST elector (`live-npl-frost.js`), live `wss://` watcher bridge (`live-hpws-bridge.js`), Watcher-vs-Target disjoint quorum guard (`quorum-guard.js`), and signed NPL broker (`npl-broker.js`) |
| [`src/wasm/`](src/wasm/) | Zero-dependency W3C Wasm 1.0 MVP binary compiler (`wasm-compiler.js`), Gate-1 bytecode security/determinism auditor (`wasm-audit.js`), and zero-import fuel-metered V8 runtime (`wasm-runtime.js`) |
| [`src/sandbox/`](src/sandbox/) · [`src/crs/`](src/crs/) | Gate-1 lexical/AST + `.wasm` binary audit (`static-audit.js`), OS-isolated `node --permission` / `--experimental-permission` 4-gate verifier (`verifier.js`, `runner-worker.js`), ephemeral 1-Moment lease escalation (`evernode-lease-runner.js`), and dual AST/Wasm + LLM CRS synthesizers (`synthesizer.js`) |
| [`src/adapters/`](src/adapters/) | First-class protocol adapters for [Sovereign Mesh](src/adapters/sovereign-mesh.js), [Everlink](src/adapters/everlink.js), [SuperDex](src/adapters/superdex.js), and generic apps ([`universal.js`](src/adapters/universal.js)) |
| [`sdk/`](sdk/) | Universal `@everwatch/sdk` — manifest validator (`manifest.js`), monotonic Guard VM (`guard-vm.js`), out-of-`contract_fs` PoV ring buffer (`pov-ring-buffer.js`), and drop-in target agent with `guard.wasm` & `.wasm` `post_exec.sh` staging (`agent.js`) |
| [`cli/`](cli/) · [`sim/`](sim/) | Developer CLI (`cli/everwatch.js`) and full `5-of-7` multi-cluster simulator & trilogy defense demo (`sim/cluster-sim.js`, `sim/demo.js`) |
| [`config/`](config/) · [`scripts/`](scripts/) · [`deploy/`](deploy/) | Hardened private `hp.cfg.override`, `esbuild` contract bundler with pure-JS `@noble/hashes` BLAKE3 shim (`scripts/build-contract.js`), deterministic Sashimono ZIP packager (`deploy/sashimono-bundle.js`), and 8-container live `hpcore 0.6.4` proof orchestrator (`deploy/local/`) |
| [`test/`](test/) · [`docs/`](docs/) · [`proofs/`](proofs/) | 31-test unit/Wasm/sandbox/BFT/compat suite (`test/`), live 8-host Evernode Mainnet WAN & local 8-container proofs ([`docs/proof.md`](docs/proof.md), [`proofs/`](proofs/)), architecture & threat model ([`docs/TRUST_AND_ARCHITECTURE.md`](docs/TRUST_AND_ARCHITECTURE.md)), and brand manual ([`docs/brand/README.md`](docs/brand/README.md)) |

## Documentation

| Guide | Topics |
|---|---|
| [Live 8-Host Mainnet & Local Proofs](docs/proof.md) | Verified 8-host Evernode Mainnet WAN proof (`8` distinct ASNs & Xahau funders, `175` Xahau tx hashes, actual EVR/XAH costs) + 8-container local C++ `hpcore 0.6.4` benchmarks, live NPL `ed25519_FROST` DKG & certs, `5/5` OS sandbox hashes, `.wasm` `post_exec.sh` hot-swap, and `0`-disconnect persistent WebSocket receipts |
| [Trust Model & Architecture](docs/TRUST_AND_ARCHITECTURE.md) | Class A vs. Class B threat boundaries, `N >= 3f + 1` BFT fault bounds, Zero-Admin Vault immutability, and 4-gate sandbox guarantees |
| [Brand Standards](docs/brand/README.md) | Eclipse Radar Oculus (`C2`) geometry, Sentinel Amber palette, two-weight Geist outlines, and four-protocol Swiss quartet system |
| [Hardened HotPocket Config](config/hp.cfg.override) | Private NPL & consensus P2P lockdown (`msg_forwarding: false`, `peer_discovery.enabled: false`, `threshold: 80`) |

> [!WARNING]
> **Experimental Research Prototype & Honest Limitations (`v0.3.0`)** — EverWatch `v0.3.0` is an open-source research prototype and has **not** undergone a formal third-party security audit. All 5 `v0.3.0` drills (pre-execution `0`-loss invariant gate, poisoned Wasm rejection across `5/5` OS `--permission` sandboxes, automatic Canary rollback with hot-standby failover, live Gemini Interactions API synthesis + explicit Ed25519 dual-control approval + `corrupt_round2` FROST blame rotation + atomic `post_exec.sh` `.wasm` hot-swap, and degraded `4-of-5` outage + recovery with `0` disconnects and `0` forks) have been reproduced both on **8 genuinely independent Evernode Mainnet hosts** (using **simulated application funds**; see [`proofs/mainnet-8host-v030-proof.json`](proofs/mainnet-8host-v030-proof.json) and [`docs/proof.md`](docs/proof.md)) and in **8 local C++ `hpcore 0.6.4` containers**. Key technical boundaries: (1) pre-execution prevention covers invariants explicitly declared in `checkTargetInvariants`; (2) `post_exec.sh` swaps `.wasm` atomically between consensus rounds (`~2–3 s`), not mid-instruction; (3) `--permission` + zero-import fuel-metered Wasm provides process/V8 isolation rather than hardware microVM/TEE isolation unless deployed on Safe Enclave hosts; (4) third-party Evernode hosts do not expose tenant container stop/start without burning the lease, so Mainnet Drill 5 tested `4-of-5` degraded quorum exclusion/recovery via consensus `offline` fault mode while local Drill 5 executed a real `podman stop/start` process kill; and (5) security depends on an honest `M'-of-N'` watcher supermajority on hosts disjoint from the protected application.

## License

MIT — see [LICENSE](LICENSE).
