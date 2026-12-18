# Live 8-Container C++ `hpcore 0.6.4` Self-Healing Proofs (`v0.2.0` & `v0.3.0`)

Every live WebSocket swap, exploit attempt, pre-execution invariant prevention, Tier-1 compiled WebAssembly guard block, 5-container OS-isolated 4-gate sandbox verification, `4-of-5` RFC 9591 `ed25519_FROST` certificate co-signature, live Gemini Interactions API synthesis, explicit Ed25519 approval, automatic Canary rollback, `5 → 4 → 5` container outage recovery, and atomic `post_exec.sh` `.wasm` binary hot-swap below was executed end-to-end across **8 real C++ HotPocket `hpcore 0.6.4` containers** (`5` EverWatch Watcher containers + `3` Protected Target App containers) using the official Evernode Sashimono runtime image (`docker.io/evernode/sashimono:hp.latest-ubt.20.04-njs.20`, `Node v20.4.0`).

Full machine-readable, secret-free JSON receipts:
- **`v0.3.0` Local 8-Container Rehearsal & Benchmark Suite:** [`proofs/local-8container-v030-rehearsal-benchmarks.json`](../proofs/local-8container-v030-rehearsal-benchmarks.json) (`startedAt: 2026-12-17T23:55:09.642Z`, `completedAt: 2026-12-18T00:00:50.760Z`, environment: `local_podman_hpcore_0.6.4_rehearsal`)
- **`v0.2.0` Baseline 8-Container Self-Healing Proof:** [`proofs/hpcore-8container-live-wasm-self-healing-proof.json`](../proofs/hpcore-8container-live-wasm-self-healing-proof.json) (`startedAt: 2026-12-17T22:52:55.088Z`, `completedAt: 2026-12-17T22:55:12.506Z`, runtime: `podman`)

> [!IMPORTANT]
> **Honest Environment Distinction (Local Rehearsal vs. Evernode Mainnet WAN)** — Both JSON proofs above were executed on **8 local Podman containers running real C++ `hpcore 0.6.4`** (`0 EVR` spent; Drill 4 in `v0.3.0` called the live Google Gemini Interactions API over HTTPS). They are **NOT** Evernode Mainnet WAN proofs. A separate public receipt (`proofs/mainnet-8host-v030-proof.json`) is generated strictly by running `npm run mainnet:deploy` followed by `npm run mainnet:prove` across **8 genuinely independent Evernode Mainnet hosts** (8 distinct BGP ASNs, `/16` subnets, and root domains) after funding the fresh dedicated Xahau Mainnet lease wallet.

---

## `v0.3.0` 8-Container Live `hpcore 0.6.4` Rehearsal Benchmarks

Executed via `npm run deploy:local:v030` across `5` Watcher containers (`4-of-5` / `80%` BFT, group public key `1ffc2b6d8bd7fc5fbcf4a31ecfcefb3cb00d58c413628ea1aeda244b9cd6ce2b`) and `3` Protected Target containers (`2-of-3` / `66%` BFT, `preExecutionProtection: true`, `patchApprovalPolicy: "explicit_approval"`, `canaryWindowRounds: 25`):

### Measured End-to-End Latencies

| Benchmark Metric | Measured Latency | Verified Outcome |
|---|---:|---|
| `5/5` Live NPL RFC 9591 `ed25519_FROST` DKG | `31,418 ms` | Unanimous group key across 5 containers |
| **Drill 1:** First-Transaction Pre-Execution Prevention | `6,915 ms` | Exploit packet `#1` rejected pre-commit; **`0` simulated fund loss** |
| **Drill 1:** Autonomous `4-of-5` FROST `guard.wasm` Delivery | `13,400 ms` | `guard-30ff96171bdc` live on `3/3` Targets (`sha256: f5c738cf…69ac7`) |
| **Drill 2:** Poisoned AI Wasm Rejection (`5/5` OS Sandboxes) | `17,914 ms` | Un-metered loop Wasm unanimously rejected; **`0` `PATCH_CERT` minted** |
| **Drill 3:** Automatic Canary Rollback + Hot-Standby Failover | `8,106 ms` | Faulty `v99` trapped on Alice's `75,000 EVR` swap; **swap STILL succeeded (`out=74,704`)** via `kernel.wasm.prev`; `3/3` Targets restored `v1` + `guard.wasm` |
| **Drill 4:** Live Gemini Interactions API Synthesis (`gemini-3.5-flash-lite`) | `1,022 ms` | `fallbackUsed: false`, `455` total tokens (`335` in / `120` out) → `kernel.wasm v2` (`sha256: 18ffd1fb…5038`) |
| **Drill 4:** `5/5` Independent 4-Gate OS Sandbox Verification | `19,286 ms` | Halted in `verified_awaiting_approval` until cryptographic Ed25519 sign-off |
| **Drill 4:** Explicit Approval → `corrupt_round2` Blame Rotation → Live `v2` Swap | `17,377 ms` | `FROST.verifyShare` blamed corrupt Rank-1 share (`ed006c22efc848…`), rotated to 4 honest watchers, Rank-2 delivered `PATCH_CERT`, `3/3` Targets swapped to `v2` |
| **Drill 5:** Real Outage (`5 → 4`) Degraded `4-of-5` Verify + FROST Sign | `65,016 ms` | `ew-v030-watcher-5` stopped (`podman stop`); remaining 4 Watchers verified & co-signed `PATCH_CERT` (`signerIds: 4`) |
| **Drill 5:** Watcher Recovery Catch-Up (`4 → 5` via `hpfs`) | `20,605 ms` | Restarted `ew-v030-watcher-5` converged to identical `stateHash` at `lcl=50` |

### Continuity & Consensus Integrity (`v0.3.0` Rehearsal)

- **Persistent User WebSocket (`aliceClient`):** `5/5` legitimate swaps succeeded, **`0` failed swaps**, **`0` WebSocket disconnects** across 4 live `post_exec.sh` `.wasm` binary swaps (`v1 → v99 → v1 → v2 → degraded-v2`).
- **Watcher Cluster (`5` containers):** `36` unanimous 5/5 ledgers (`lcl:3..53`), **`0` BLAKE3 `stateHash` forks**.
- **Target Cluster (`3` containers):** `145` unanimous 3/3 ledgers (`lcl:3..147`), `4` verified `post_exec.sh` executions on each of the 3 containers, **`0` BLAKE3 `stateHash` forks**.

---

## Staged Evernode Mainnet `v0.3.0` Workflow (8 Independent Hosts)

```bash
GEMINI_API_KEY="<local-only-key>" npm run mainnet:init   # Fresh dedicated 0o600 Xahau wallet + local 0o600 Gemini store
npm run mainnet:preflight                                # Live Xahau Registry scan for 8 distinct BGP ASNs (0 EVR spent)
npm run mainnet:deploy                                   # Acquire 8 inbound-verified ASN-disjoint leases, lock 80%/66% BFT, 5/5 WAN DKG
npm run mainnet:prove                                    # Execute all v0.3.0 drills live on Mainnet -> proofs/mainnet-8host-v030-proof.json
npm run mainnet:teardown                                 # Terminate all 8 URIToken leases and reclaim 1.60 XAH refundable reserves
```

> [!NOTE]
> The Gemini API key is kept strictly local (`0o600` git-ignored `deploy/mainnet/out/.gemini-secret.json`) and is **never** bundled into Sashimono ZIPs uploaded to third-party Evernode hosts. Untrusted AI candidates are submitted via `submit_crs_patch_candidate` and must independently pass all 4 OS-sandboxed gates across the Watcher quorum plus an explicit Ed25519 `approve_verified_patch` signature verified by both Watchers and Targets.

---

## Honest Architectural Limitations

1. **Pre-execution invariant coverage:** The speculative copy-on-write pre-execution gate blocks exploits on packet `#1` with `0` simulated fund loss only when the attack violates an invariant declared in `checkTargetInvariants`. Logic bugs that preserve declared invariants still require runtime telemetry, anomaly detection, or post-facto PoV capture.
2. **Round-boundary `.wasm` hot-swapping (not mid-instruction injection):** HotPocket `post_exec.sh` atomically swaps `kernel.wasm` between consensus rounds (`~2–3 s` round boundary) without dropping client WebSockets; it is not live mid-instruction machine-code patching.
3. **Process/V8 isolation vs. hardware microVMs:** Candidate patch verification runs inside zero-dependency `node --permission` / `--experimental-permission` child processes (blocking `net`, `child`, `worker`, and unauthorized `fs` with `SIGKILL` timeout) alongside zero-import fuel-metered WebAssembly auditing. Hardware VM/TEE isolation requires deploying watchers on Safe Enclave or Kata-hardened Evernode hosts.
4. **AI synthesis trust boundary:** Gemini (`gemini-3.5-flash-lite` via `/v1/interactions`) runs strictly off-consensus and off-host to propose bounded declarative parameters compiled into deterministic Wasm, with automatic deterministic fallback on timeout, error, or unsafe bounds. AI output has zero unilateral deployment authority and cannot bypass the 5-Watcher 4-gate sandbox or the explicit Ed25519 approval gate.

---

## `v0.2.0` Baseline 8-Container Proof Details

### 1. 8-Container Live `hpcore 0.6.4` Topology

### EverWatch Watcher Cluster (`5` Containers · `4-of-5` / `80%` BFT · RFC 9591 `ed25519_FROST`)
Live 3-exchange encrypted NPL DKG Group Public Key (`groupPubKeyHex`):
`7fc9892c4c76174d5c6d8df02ec3385b7b78345dacac20b2f6eb8b03429724be` · Unanimous 5/5 Ledgers: **`21`** (`lcl:1..23`, **`0` BLAKE3 forks**).

| # | Container | HotPocket Node Public Key | Host Port (`wss://`) | Role |
|---|---|---|---|---|
| 1 | `ew-watcher-1` | `ed4bd4e2c0f2c0c4d9e519b9c9fe45dbc26f1732d01e5976781b9933ab33b5803b` | `127.0.0.1:27081` | Watcher UNL (`Rank 1`) |
| 2 | `ew-watcher-2` | `ed6551c7458c8f22fe076de889918de25d4cb9b10f071344790a12d7514c48eb4f` | `127.0.0.1:27082` | Watcher UNL (`Rank 2`) |
| 3 | `ew-watcher-3` | `edd9aceb0a24a1fa8bea125a66df530947d9179436880942a639d7e739de0e2a31` | `127.0.0.1:27083` | Watcher UNL (`Rank 3`) |
| 4 | `ew-watcher-4` | `ed239e33bbc0873e6567eea2db62980e430969ca2374ca43d5e7cd22a116b62f58` | `127.0.0.1:27084` | Watcher UNL (`Rank 4`) |
| 5 | `ew-watcher-5` | `edd1cbbd4752b4101d3a2cfd3aaf610e08f2454ec93d5fb1127ef44afb4217d541` | `127.0.0.1:27085` | Watcher UNL (`Rank 5`) |

### Protected Target Cluster (`3` Containers · `2-of-3` / `66%` BFT · `appId: superdex-wasm-live`)
Unanimous 3/3 Ledgers: **`43`** (`lcl:6..48`, **`0` BLAKE3 forks**) · `hpcore` `post_exec.sh` Verified Containers: **`3/3`** (`ew-target-1`, `ew-target-2`, `ew-target-3`).

| # | Container | HotPocket Node Public Key | Host Port (`wss://`) | `post_exec.sh` Swap |
|---|---|---|---|---|
| 1 | `ew-target-1` | `ed799bd592ab9b5aee963461e73a2cb36d705bd2ea40d979ee418d0565825782dc` | `127.0.0.1:27181` | Verified (`Exit code: 0`) |
| 2 | `ew-target-2` | `ed2c03af11973161cbb141139347a57a6d15604f011439501c9fb48dbac8335a52` | `127.0.0.1:27182` | Verified (`Exit code: 0`) |
| 3 | `ew-target-3` | `ed99a63b27140cdac8d07101833fed656e950895724f587e1bc3f3dc5efbe56e4a` | `127.0.0.1:27183` | Verified (`Exit code: 0`) |

---

## 2. Deterministic WebAssembly (`.wasm`) Artifacts & `4-of-5` FROST Certificates

All WebAssembly binaries are pure deterministic integer W3C Wasm 1.0 MVP (`0` host imports, `0` floating-point/SIMD/thread opcodes, `0` Start sections, inline `fuel_remaining` trap metering):

| Artifact | Role | Size | SHA-256 Digest |
|---|---|---|---|
| `kernel.wasm` (`v1`) | Initial vulnerable swap kernel (missing negative `amountIn` guard) | `224 B` | `a261c401a253d72b9a953a6e9b7253b110200786488dce19480a5af61d4895fc` |
| `guard.wasm` | Live-synthesized Tier-1 Wasm Guard embedded in `GUARD_CERT` | — | `f5c738cfabdf3244285024b1f9164a8db40053bd0819951f90090b6217f69ac7` |
| `kernel.wasm` (`v2`) | Synthesized patched swap kernel hot-swapped live via `post_exec.sh` | `317 B` | `18ffd1fba398dca6e40ba8160fac7297ff693b9d701804996b822a1f745f5038` |

### Live NPL Co-Signed RFC 9591 `ed25519_FROST` Certificates
- **`GUARD_CERT` (`ew-guard-19-1`, Watcher `lcl=19`):**
  - Domain Digest: `a25b60dcff2c28f91e6aed898882b11076675b7395d1e4da0b5a2542a0a2c85f`
  - 64-Byte FROST Signature: `09856bdcf70bc0a5a6ec2ae646b8d3427d80388bf32fccfbd359ca0c700228b6b3b8dad3b89b1d71022d99aef4ce96b92d9bba1812dcd6bdeafbcdbd48085203`
  - Rotated Signer IDs (`4-of-5`): `#1, #2, #3, #5`
- **`PATCH_CERT` (`ew-patch-23-2`, Watcher `lcl=23`):**
  - Domain Digest: `a58f411f94031d17675bd3433ed228da03c6ce2e679c822c1009ab79603b84aa`
  - 64-Byte FROST Signature: `4acb2c1b5cab07dd400025095e04432d251e643cb9612662db192eca614346bf09529ad36124b01d6570f1900711531215a1f50ea64b046b2cf06d5110414f05`
  - Rotated Signer IDs (`4-of-5`): `#1, #2, #4, #5`
  - Unanimous Sandbox Quorum: **`5/5`** (`tupleDigest`: `3406fdef858d3faefa5ba62762833633326e3277e90b89e247097bfd983bf8cf`)

---

## 3. Independent 5-Container 4-Gate OS Sandbox Verification

Every Watcher container independently ran Gate 1 (`.wasm` binary security/determinism audit) and Gates 2–4 inside an OS-isolated `node --experimental-permission` child process (`Node v20.4.0`, `permActive=true`, `netBlocked=true`, `childBlocked=true`, `workerBlocked=true`) for `patch-wasm-9d6ead4ddfa6`:

| Watcher Container | Gates | `patchedCodeHash` | `postPoVStateHash` | `postShadowStateHash` |
|---|---|---|---|---|
| `ew-watcher-1` | `4/4` | `ce21b252a5217f16…5bc2c2e5f` | `dc756cb3a1ccae2e…4f448066` | `1a2218e6fd797d0d…f30d0a98` |
| `ew-watcher-2` | `4/4` | `ce21b252a5217f16…5bc2c2e5f` | `dc756cb3a1ccae2e…4f448066` | `1a2218e6fd797d0d…f30d0a98` |
| `ew-watcher-3` | `4/4` | `ce21b252a5217f16…5bc2c2e5f` | `dc756cb3a1ccae2e…4f448066` | `1a2218e6fd797d0d…f30d0a98` |
| `ew-watcher-4` | `4/4` | `ce21b252a5217f16…5bc2c2e5f` | `dc756cb3a1ccae2e…4f448066` | `1a2218e6fd797d0d…f30d0a98` |
| `ew-watcher-5` | `4/4` | `ce21b252a5217f16…5bc2c2e5f` | `dc756cb3a1ccae2e…4f448066` | `1a2218e6fd797d0d…f30d0a98` |

---

## 4. Zero-Downtime Persistent WebSocket & Live Self-Healing Timeline

A single persistent user WebSocket (`aliceClient` on `wss://127.0.0.1:27181`) stayed open continuously across the exploit, live `guard.wasm` containment, atomic `post_exec.sh` `kernel.wasm` `v1 → v2` hot-swap, and restored trading with **`persistentUserDisconnects = 0`**:

| Target LCL | Actor | Action / Pair | Kernel | Outcome |
|---|---|---|---|---|
| `10` | `alice` (persistent `wss://`) | Swap `100,000` on `EVR/XAH` | `v1` | **Succeeded** (`out=99,600`, `fuelUsed=25`, `disconnects=0`) |
| `14` | `hacker` | Exploit `-12,000,000` on `EVR/XAH` | `v1` | **Breach triggered** (`Negative balance on hacker.XAH=-13559955`) |
| `19` | `5/5` Watchers → Targets | Deliver `4-of-5` FROST `GUARD_CERT` + `guard.wasm` | `v1` | **Tier-1 compiled `guard.wasm` live** (`guard-f758f791a335`) |
| `22` | `hacker` | Repeat exploit `-12,000,000` on `EVR/XAH` | `v1` | **BLOCKED by `guard-f758f791a335:wasm`** (`everwatch_tier1_wasm_guard_rejected`) |
| `25` | `alice` (same `wss://`) | Swap `50,000` on unaffected `BTC/XAH` | `v1` | **Succeeded during active defense** (`out=49,800`, `disconnects=0`) |
| `37` | `5/5` Watchers → `3/3` Targets | Deliver `4-of-5` FROST `PATCH_CERT` + `post_exec.sh` | `v1 → v2` | **`3/3` Target containers swapped `kernel.wasm` atomically**; Tier-1 guard retired |
| `42` | `hacker` | Repeat exploit `-12,000,000` on restored `EVR/XAH` | `v2` | **REJECTED NATIVELY by `kernel_v2_wasm`** (`fuelUsed=25`, `0` active guards) |
| `45` | `alice` (same `wss://`) | Swap `75,000` on restored `EVR/XAH` | `v2` | **Succeeded** (`out=96,218`, `fuelUsed=25`, **`disconnects=0`**) |

### Unanimous C++ `hpcore 0.6.4` BLAKE3 Ledgers Across Post-Swap Execution (`0` Forks)

| Target LCL | BLAKE3 `lclHash` | BLAKE3 `stateHash` | Agreeing Containers |
|---|---|---|---|
| `41` | `dab801f1` | `95a4ea1c` | `3/3` |
| `42` | `07d54727` | `28f8cc1c` | `3/3` (native `kernel_v2_wasm` reject) |
| `43` | `15cad7db` | `4474b7f3` | `3/3` |
| `44` | `3d453906` | `f2237078` | `3/3` |
| `45` | `54c96c9b` | `c782a0b2` | `3/3` (Alice restored `EVR/XAH` swap) |
| `46` | `bfb77d64` | `f02471fd` | `3/3` |
| `47` | `91d6a86a` | `840bc00d` | `3/3` |
| `48` | `7cd6f3d2` | `49b754ce` | `3/3` |

---

## 5. Reproduce Locally

Requires Podman or Docker with `/dev/fuse` and the public `docker.io/evernode/sashimono:hp.latest-ubt.20.04-njs.20` image:

```bash
npm install
npm run deploy:local
```

All 8 containers (`ew-watcher-1..5`, `ew-target-1..3`) and the `everwatch-live-net` bridge network are automatically torn down on completion (or manually via `npm run deploy:local:down`).
