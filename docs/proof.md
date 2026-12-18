# Live Evernode Mainnet (8-Host WAN) & Local 8-Container Self-Healing Proofs (`v0.3.0` & `v0.2.0`)

Every live WebSocket swap, exploit attempt, pre-execution invariant prevention, Tier-1 compiled WebAssembly guard block, 5-host OS-isolated 4-gate sandbox verification, `4-of-5` RFC 9591 `ed25519_FROST` certificate co-signature, live Gemini Interactions API synthesis, explicit Ed25519 approval, automatic Canary rollback, degraded `4-of-5` outage + recovery, and atomic `post_exec.sh` `.wasm` binary hot-swap below has been verified both **live across 8 genuinely independent Evernode Mainnet hosts over public WAN** and in **8 local C++ `hpcore 0.6.4` containers** (`docker.io/evernode/sashimono:hp.latest-ubt.20.04-njs.20`, `Node v20.4.0`).

Full machine-readable, secret-free JSON receipts:
- **`v0.3.0` Live 8-Host Evernode Mainnet WAN Proof:** [`proofs/mainnet-8host-v030-proof.json`](../proofs/mainnet-8host-v030-proof.json) (`startedAt: 2026-12-18T02:21:21.272Z`, `completedAt: 2026-12-18T02:28:56.054Z`, `tornDownAt: 2026-12-18T02:30:46.298Z`, environment: `evernode_mainnet_8host_wan`, `175` validated Xahau Mainnet transaction hashes)
- **`v0.3.0` Local 8-Container Rehearsal & Benchmark Suite:** [`proofs/local-8container-v030-rehearsal-benchmarks.json`](../proofs/local-8container-v030-rehearsal-benchmarks.json) (`startedAt: 2026-12-17T23:55:09.642Z`, `completedAt: 2026-12-18T00:00:50.760Z`, environment: `local_podman_hpcore_0.6.4_rehearsal`)
- **`v0.2.0` Baseline 8-Container Self-Healing Proof:** [`proofs/hpcore-8container-live-wasm-self-healing-proof.json`](../proofs/hpcore-8container-live-wasm-self-healing-proof.json) (`startedAt: 2026-12-17T22:52:55.088Z`, `completedAt: 2026-12-17T22:55:12.506Z`, runtime: `podman`)

> [!IMPORTANT]
> **Simulated Application Funds Disclosure** — Application swap balances and pool liquidity inside the protected Target AMM contract are **simulated test funds**. All **8 Evernode hosts, Xahau Mainnet lease payments (`EVR`) and fees (`XAH`), URIToken lifecycle transactions, TLS `wss://`, P2P HotPocket BFT consensus, and Google Gemini Interactions API calls** in [`proofs/mainnet-8host-v030-proof.json`](../proofs/mainnet-8host-v030-proof.json) are **live on Mainnet** and independently verifiable on [Xahau Explorer (`raNLFD1bWPh8BHkjozdpJ7fhUsQjTDNkS9`)](https://explorer.xahau.network/account/raNLFD1bWPh8BHkjozdpJ7fhUsQjTDNkS9).

---

## `v0.3.0` Live 8-Host Evernode Mainnet WAN Proof

### 1. Verified Operator Independence (8 Distinct Hosts · 8 Distinct ASNs · 8 Distinct Xahau Funders)

Enforced programmatically via Team Cymru BGP ASN/Org lookup, Xahau `account_tx` origin-funder lookup, and `assessWatcherQuorum(..., { maxPerSubnet: 1, maxPerAsn: 1, maxPerDomain: 1, targetHosts })` (`watcherQuorumTrusted: true`, `watcherQuorumViolations: []`, `0` shared hosts, IPs, `/16` subnets, BGP ASNs, root domains, or funder wallets across `7` countries on 4 continents):

- **Watcher Cluster (`5` hosts · `4-of-5` / `80%` private BFT · `roundtime: 3000 ms`):**
  - Live `5/5` WAN NPL RFC 9591 `ed25519_FROST` Group Public Key: `0e77fb7ea6e208b1cd61ef20b02ebc6c0f055ca9775903b50f7ae629be0f3b40`
  - Sealed Watcher Bundle SHA-256: `275a10563cdb9755ebf12b0cdb1599ac62689718b1752c7f38dfe807c8cf3af3`
- **Protected Target Cluster (`3` hosts · `2-of-3` / `66%` private BFT · `roundtime: 3000 ms`):**
  - `appId: everwatch-v030-mainnet-amm`, `preExecutionProtection: true`, `patchApprovalPolicy: "explicit_approval"`, `canaryWindowRounds: 25`
  - Explicit Ed25519 Approver Public Key: `accc7ffe7e962ff56bf4b19f8f0d07eaf4da90bf543183201a4224e813dcbd46`
  - Sealed Target Bundle SHA-256: `8dc4175a6a7c4831b28b016885e5bd205bfa8e8893b1fbbd3ae82cc33f9d9689`

| Role | Host Domain | Country | IPv4 (`/16`) | BGP ASN & ISP Organization | Xahau Host Account | Xahau Funder Account | Lease (`EVR/m`) | URIToken ID (prefix) |
|---|---|---|---|---|---|---|---:|---|
| **W1** | `www.fro956.xyz` | `AT` | `152.53.126.55` (`152.53`) | `AS197540` · netcup GmbH, DE | `rUHqW9jZgjNqT8tteC8Cwq2DKdNgK8igdU` | `r4LF5L5tq7JdsAUY5YUXjAU1J6xZtm47HP` | `0.00001` | `F6A1076BC78B…9FE786A` |
| **W2** | `evernode4.cosecant.info` | `US` | `74.208.198.67` (`74.208`) | `AS8560` · IONOS SE, DE | `rW5Ucaud51KLXLuRf12UGcqj6GUHhZ3Bd` | `rsZQgYgih1KUsTGvUGGdqhsieEuJVMW73X` | `0.00007` | `F93368BC7A1C…1748CB1` |
| **W3** | `5h158.grosdarz.fr` | `FR` | `82.67.11.216` (`82.67`) | `AS12322` · Free SAS, FR | `rDwbFAGGSKN5sr6iUzFrFyM69sNrr8ZufP` | `r3ducuDgiX4ajFGMZUCF2Zc7w8bwJNouM2` | `0.00010` | `BA437D261367…723B869` |
| **W4** | `mm002.mm85auhost.org` | `DE` | `51.77.84.7` (`51.77`) | `AS16276` · OVH SAS, FR | `rf6Tar8aaNSNCNvv6B17dfKx1jTEgGrHGf` | `rULwpRJajh1dyfeu9uWtKBXM3a5WrqA69e` | `0.00050` | `EF382EDC7278…A6E706B` |
| **W5** | `porky9696.mooo.com` | `SG` | `112.199.231.118` (`112.199`) | `AS4773` · MobileOne Ltd., SG | `rstzrHRW8RMo6Gmvme7DAnbAnZP8VesbA2` | `raZ8JfmTPpxCewWaAkzxDqKEd7nYfDuMsK` | `0.00010` | `FF469F24B767…4BA7317` |
| **T1** | `host0.evrnode.fun` | `DE` | `5.142.251.252` (`5.142`) | `AS12389` · PJSC Rostelecom, RU | `rUNwBiJKmnZyYiQsrEnBVaUc3oHc6PfwDn` | `reuSP4kyXo8a6DgqrC4yNjqzjfhZ2cScs` | `0.00001` | `CC5DA78CC66E…143D3B3` |
| **T2** | `evernode-1.xah.au` | `AU` | `202.177.43.2` (`202.177`) | `AS38195` · Superloop, AU | `r4UYBJuqWfxr9whh5kk466ssNwvqXGTAuW` | `rHHziVeHiyD9haSuNAXtSyaQmrdNPGCxA6` | `0.00100` | `9FE617946878…4D69522` |
| **T3** | `bestevernode20.bestevernode.com` | `FI` | `157.180.8.248` (`157.180`) | `AS24940` · Hetzner Online GmbH, DE | `rJ4F3WfBTK8HfDThcGv5qBKcS35RihNBKn` | `rQrQ2yeYFV2KvHdkjWhwUPXx7kLzsP2h6G` | `0.00100` | `AC5D8E123D27…193DA08C` |

### 2. Live Mainnet WAN vs. Local 8-Container Benchmarks (All 5 Drills Reproduced)

| Benchmark Metric | Mainnet 8-Host WAN (`3 s` round) | Local 8-Container (`2 s` round) | Verified Live Mainnet Outcome |
|---|---:|---:|---|
| **Drill 1:** First-Transaction Pre-Execution Prevention | `10,601 ms` | `6,915 ms` | Exploit packet `#1` rejected pre-commit; **`0` simulated fund loss** (`preExecPreventedCount: 1`) |
| **Drill 1:** Autonomous `4-of-5` FROST `guard.wasm` Delivery | `23,471 ms` | `13,400 ms` | `guard-3c90d6aa981d` (`f5c738cf…69ac7`) live on `3/3` Targets; repeat exploit blocked by `:wasm`; Alice `BTC/XAH` swap `#2` succeeded |
| **Drill 2:** Poisoned AI Wasm Rejection (`5/5` OS Sandboxes) | `25,632 ms` | `17,914 ms` | Un-metered loop Wasm (`patch-mainnet-poisoned-ai`) rejected across all 5 WAN sandboxes; **`0` `PATCH_CERT` minted** |
| **Drill 3:** Automatic Canary Rollback + Hot-Standby Failover | `11,678 ms` | `8,106 ms` | Faulty `v99` trapped on Alice's `75,000 EVR` swap; **swap `#3` STILL succeeded (`out=74,704`)** via `kernel.wasm.prev`; `3/3` Targets restored `v1` + `guard.wasm` |
| **Drill 4:** Live Gemini Interactions API (`gemini-3.5-flash-lite`) | `4,597 ms` | `1,022 ms` | `fallbackUsed: false`, `452` total tokens (`338` in / `114` out) → `patch-gemini-89812005aa30` (`kernel.wasm v2`, `18ffd1fb…5038`) |
| **Drill 4:** `5/5` Independent 4-Gate OS Sandbox Verification | `26,941 ms` | `19,286 ms` | Halted in `verified_awaiting_approval` until Ed25519 explicit approval |
| **Drill 4:** Explicit Approval → `corrupt_round2` Blame Rotation → Live `v2` Swap | `26,206 ms` | `17,377 ms` | `FROST.verifyShare` blamed corrupt Rank-1 share (`ed2e358c55bbe1…`), rotated to 4 honest WAN Watchers, swapped `3/3` Targets to `v2`; native `kernel_v2_wasm` blocked exploit; Alice swap `#4` succeeded |
| **Drill 5:** Degraded `4-of-5` Watcher Outage Verify + FROST Sign | `116,187 ms` | `65,016 ms` | Watcher `edb0b2d0598d…` set `offline`; remaining 4 WAN Watchers verified & co-signed `PATCH_CERT` (`signerIds: 4`) and hot-swapped `3/3` Targets |
| **Drill 5:** Watcher Recovery Catch-Up to Unanimous State | `33,212 ms` | `20,605 ms` | All `5/5` WAN Watchers converged to identical `lclSeqNo=267` & `stateHash=9e581258…410a97` |

### 3. Continuity & Consensus Integrity (Evernode Mainnet WAN)

- **Persistent User WebSocket (`aliceClient` on `wss://host0.evrnode.fun:26202`):** `5/5` legitimate swaps succeeded, **`0` failed swaps**, **`0` WebSocket disconnects** across all 5 drills and 4 live WAN `post_exec.sh` `.wasm` binary hot-swaps (`v1 → v99 → v1 → v2 → degraded-v2`).
- **Watcher Cluster (`5` independent Mainnet hosts):** Unanimous `lclSeqNo=267`, `stateHash=9e581258a5a123483d72479f6c14124504a95101d4990f1d58ca56fe7e410a97`, **`0` forks**.
- **Target Cluster (`3` independent Mainnet hosts):** Unanimous `lclSeqNo=249`, `stateHash=828ae5ae9dd8e00b25ea4bbdf76fd2d22e1a59cae027d0aa2e04083645c54aa6`, `activeKernelVersion: 2`, **`0` forks**.

### 4. Actual On-Ledger Xahau Mainnet Costs & Validated Transaction Hashes

Dedicated tenant wallet: [`raNLFD1bWPh8BHkjozdpJ7fhUsQjTDNkS9`](https://explorer.xahau.network/account/raNLFD1bWPh8BHkjozdpJ7fhUsQjTDNkS9) (Xahau Mainnet, NetworkID `21337`). Every single transaction from initial funding (`ledger 27914536`) through final teardown is published in [`proofs/mainnet-8host-v030-proof.json`](../proofs/mainnet-8host-v030-proof.json):

| Scope | Starting Balance | Ending Balance (Post-Teardown) | Net EVR Spent | Net XAH Spent (Fees) | Refundable XAH Reserve | OwnerCount | Validated Txs |
|---|---|---|---:|---:|---|---|---:|
| **Clean 8-Host 2-Moment Run** (`ledger >= 27915408`) | `5.180298 XAH` · `0.342476 EVR` | `5.166990 XAH` · `0.335266 EVR` | **`0.00721000 EVR`** | **`0.013308 XAH`** | `1.60 XAH` locked → `1.60 XAH` reclaimed | `1 → 9 → 1` | **`68`** |
| **Cumulative Wallet Session** (from initial funding `ledger 27914536`, incl. NAT-probe terminations & engineering retries) | `5.200000 XAH` · `0.500000 EVR` | `5.166990 XAH` · `0.335266 EVR` | **`0.16473400 EVR`** | **`0.033010 XAH`** | `1.60 XAH` reclaimed (`0` active leases left) | `1 → 9 → 1` | **`175`** |

#### Clean-Run 8-Host Lifecycle Xahau Transaction Hashes (`tesSUCCESS`)

| Role | Host | `evnAcquireLease` (`URITokenBuy`) | `evnExtendLease` (+1 moment) | `evnTerminateLease` (teardown) |
|---|---|---|---|---|
| **W1** | `www.fro956.xyz` | `757E4F5AC18D7314C3F7A509F7288302811752519C509416F97917F0208A5E96` | `6316AB18B205E3CE868FEA9C5EC0CAB345D2C90FD09D36FA7A2A4FEF8E99145C` | `E13DB13E387DF233C07B3869CBE5D4EDF0765D7C59F80E6879F979C45F9981B0` |
| **W2** | `evernode4.cosecant.info` | `CB4569B425E13B63DC59C27C9DF65E0EEBFBA8CA0D86C72E545C85A118670F22` | `86A1BCB468A776C839FC93EEF8535337724F32041EEB1D89CD6D39810A42A9CC` | `8FA33BC117CA53C68C6C2B0B136F9C9D698F7A1EFB9BC2EDFBC4F08CF9B9632D` |
| **W3** | `5h158.grosdarz.fr` | `2B3217C76C1F1B36B7A9E53366A24EC59C1341AFF23E6E728ED0401DB516CF70` | `43F576242BFA527B3A531BE5DB507A8B0F5CFF81C11F0309A2DBD05C1E3F9B3B` | `F02C1489C6E146C3C1672AF58413C9E4FF6C74C80217765608BA79C45E6862E1` |
| **W4** | `mm002.mm85auhost.org` | `628E22030053E7D2206A682E1320FB68BC17173265CF0CA8B1EC2B8E5A7D70B3` | `9263B7989EFEA426EB13ED09235D01D66EA23965049A34DDD30A0EC14A0272A6` | `75B049887251FDC927D58C25B93C7FA6A9347D5305B016F725E7331C366DD8C6` |
| **W5** | `porky9696.mooo.com` | `17BC03374279097218FCBE18589CB97FDE93CAEBACC3629D798DCE5EECAADD14` | `0BAB45F23B311C1738C225DF77C75CDED6AF98ABFB0BD97DC9484D093899E150` | `196CE9052FB3F7B5C649E72E182EFE45B561931B946A856411F0D2616A2F0270` |
| **T1** | `host0.evrnode.fun` | `EC766B745E46BE8713E4520B99C282D2510F35C3C296BDFBE5B922FA652FF0B0` | `67B74F7E55EBD4277BC049C43A48325821E9145007357744DCD5731444DF48A6` | `C7425D282B1F288296A463FE2E33FE7B55128E61980717A77190A9DA956D7581` |
| **T2** | `evernode-1.xah.au` | `51F6FEF4E2065E9831FF28D1F07CAD6C777A1AAF8A11008CE148BB79B0B6B338` | `F5B342611127354425EEB280E4545532A7EE9642DDFFA10DCE4B8A07B0E4C82E` | `D20B32432B04C66CEAF9E091A696A166B2B520CB5CEE4B035AA8A0364D30D502` |
| **T3** | `bestevernode20.bestevernode.com` | `5427FBB058B31A7203A5AEEF8D2F2C2247A5B600AD9602E72EB477D395B2E207` | `A541C4D557198DDE1313ED28BF083C71C80F0C0FBAF1B1144FB66008A3089EC1` | `8DB86D76799F1AAB367F6F0B421D65570649FE038DDA209DB41274D150ADC4F1` |

The full list of all `175` validated Xahau Mainnet transactions (including `evnAcquireSuccess`, `evnExtendSuccess`, `URITokenBurn`, NAT-blocked probe terminations, and earlier engineering retry leases) is archived verbatim inside [`proofs/mainnet-8host-v030-proof.json`](../proofs/mainnet-8host-v030-proof.json).

---

## `v0.3.0` Local 8-Container Rehearsal Benchmarks (`hpcore 0.6.4`)

Executed via `npm run deploy:local:v030` across `5` local Watcher containers (`4-of-5` / `80%` BFT, group key `1ffc2b6d8bd7fc5fbcf4a31ecfcefb3cb00d58c413628ea1aeda244b9cd6ce2b`) and `3` local Target containers (`2-of-3` / `66%` BFT, `0 EVR` spent):
- **`5/5` Live NPL RFC 9591 `ed25519_FROST` DKG:** `31,418 ms`
- **Persistent User WebSocket (`aliceClient`):** `5/5` swaps succeeded, `0` failed swaps, `0` disconnects across `4` `post_exec.sh` swaps.
- **Consensus Integrity:** `36` unanimous 5/5 Watcher ledgers (`lcl:3..53`) and `145` unanimous 3/3 Target ledgers (`lcl:3..147`), **`0` BLAKE3 `stateHash` forks**.

---

## Staged Evernode Mainnet `v0.3.0` Workflow (8 Independent Hosts)

```bash
GEMINI_API_KEY="<local-only-key>" npm run mainnet:init   # Fresh dedicated 0o600 Xahau wallet + local 0o600 Gemini store
npm run mainnet:preflight                                # Live Xahau Registry scan for 8 distinct BGP ASNs (0 EVR spent)
npm run mainnet:deploy                                   # Acquire 8 inbound-verified ASN-disjoint leases, lock 80%/66% BFT, 5/5 WAN DKG
npm run mainnet:prove                                    # Execute all 5 v0.3.0 drills live on Mainnet -> proofs/mainnet-8host-v030-proof.json
npm run mainnet:teardown                                 # Terminate all 8 URIToken leases and reclaim 1.60 XAH refundable reserves
```

> [!NOTE]
> The Gemini API key is kept strictly local (`0o600` git-ignored `deploy/mainnet/out/.gemini-secret.json`) and is **never** bundled into Sashimono ZIPs uploaded to third-party Evernode hosts. Untrusted AI candidates are submitted via `submit_crs_patch_candidate` and must independently pass all 4 OS-sandboxed gates across the Watcher quorum plus an explicit Ed25519 `approve_verified_patch` signature verified by both Watchers and Targets.

---

## Honest Architectural Limitations & Empirical Mainnet Findings

1. **Pre-execution invariant coverage:** The speculative copy-on-write pre-execution gate blocks exploits on packet `#1` with `0` simulated fund loss only when the attack violates an invariant declared in `checkTargetInvariants`. Logic bugs that preserve declared invariants still require runtime telemetry, anomaly detection, or post-facto PoV capture.
2. **Round-boundary `.wasm` hot-swapping (not mid-instruction injection):** HotPocket `post_exec.sh` atomically swaps `kernel.wasm` between consensus rounds (`~2 s` local / `~3 s` WAN round boundary) without dropping client WebSockets; it is not live mid-instruction machine-code patching.
3. **Process/V8 isolation vs. hardware microVMs:** Candidate patch verification runs inside zero-dependency `node --permission` / `--experimental-permission` child processes (blocking `net`, `child`, `worker`, and unauthorized `fs` with `SIGKILL` timeout) alongside zero-import fuel-metered WebAssembly auditing. Hardware VM/TEE isolation requires deploying watchers on Safe Enclave or Kata-hardened Evernode hosts.
4. **AI synthesis trust boundary:** Gemini (`gemini-3.5-flash-lite` via `/v1/interactions`) runs strictly off-consensus and off-host to propose bounded declarative parameters compiled into deterministic Wasm, with automatic deterministic fallback on timeout, error, or unsafe bounds. AI output has zero unilateral deployment authority and cannot bypass the 5-Watcher 4-gate sandbox or the explicit Ed25519 approval gate.
5. **Real-world WAN host & cluster realities observed on Mainnet:**
   - **Outbound-only NAT / stale hosts:** Several public Evernode Mainnet hosts advertise free slots but block inbound HotPocket P2P or fail to acknowledge `AcquireLease`; `deploy/mainnet/run-mainnet-v030.js` actively filters stale heartbeats (`< 7,200 s`), verifies bidirectional P2P before lock-in, and terminates NAT-blocked probe leases (`4` probe replacements during the clean 8-host deployment).
   - **Cross-cluster LCL independence:** Watchers and Targets maintain independent HotPocket `lclSeqNo` counters; Mainnet Drill 3 caught and fixed a bug where `PATCH_CERT` `expiresAtLcl` had been anchored to Watcher `lclSeqNo` instead of Target `lclSeqNo` (fixed in commit `0442fd3` and covered by unit test).
   - **WAN round latency & simulated vs. process-level Mainnet outage:** Cross-continental WAN `3 s` rounds increased multi-round drill latencies (`10.6 s–26.9 s` for Drills 1–4, `116.2 s` for degraded `4-of-5` verification + signing) compared to local Podman (`6.9 s–19.3 s` / `65.0 s`). While local Drill 5 executed a real `podman stop` / `podman start` process kill, third-party Evernode hosts do not expose tenant Docker stop/start controls without burning the lease, so Mainnet Drill 5 exercised the same `4-of-5` degraded NPL/FROST exclusion & catch-up path via consensus `simulatedFaultsByWatcher: "offline"` on Watcher 5.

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
