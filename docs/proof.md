# Live 8-Container C++ `hpcore 0.6.4` Self-Healing Proof

Every live WebSocket swap, exploit breach, Tier-1 compiled WebAssembly guard block, 5-container OS-isolated 4-gate sandbox verification, `4-of-5` RFC 9591 `ed25519_FROST` certificate co-signature, and atomic `post_exec.sh` `.wasm` binary hot-swap below was executed end-to-end across **8 real C++ HotPocket `hpcore 0.6.4` containers** (`5` EverWatch Watcher containers + `3` Protected Target App containers) using the official Evernode Sashimono runtime image (`docker.io/evernode/sashimono:hp.latest-ubt.20.04-njs.20`, `Node v20.4.0`).

Full machine-readable, secret-free JSON receipt:
- **8-Container Live Wasm Self-Healing Proof:** [`proofs/hpcore-8container-live-wasm-self-healing-proof.json`](../proofs/hpcore-8container-live-wasm-self-healing-proof.json) (`startedAt: 2026-12-17T22:52:55.088Z`, `completedAt: 2026-12-17T22:55:12.506Z`, runtime: `podman`)

> [!NOTE]
> This proof runs real C++ `hpcore 0.6.4`, real TLS `wss://`, real P2P HotPocket NPL, real `ed25519_FROST` cryptography, real `node --experimental-permission` OS sandboxes, and real FUSE `hpfs` `post_exec.sh` atomic `.wasm` binary swaps across 8 local Podman containers (`0 EVR` spent). Multi-host Evernode Mainnet WAN deployment proofs across disjoint public BGP ASNs remain a separate milestone.

---

## 1. 8-Container Live `hpcore 0.6.4` Topology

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
