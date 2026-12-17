# Trust Model, Threat Boundaries & Architecture

EverWatch follows a strict engineering rule: **never claim stronger cryptography or weaker trust assumptions than the code actually enforces.**

---

## 1. Threat Classes: Remote Exploits vs. Compromised Evernode Hosts

Evernode Sashimono hosts run standard unprivileged rootless Linux Docker containers on third-party operators' hardware—they are **not** hardware Trusted Execution Environments (Intel TDX / AMD SEV), and tenant containers cannot load kernel eBPF (`CAP_BPF` / `CAP_SYS_ADMIN`). Because a root host operator can inspect or spoof local process/cgroup telemetry inside their own container, EverWatch separates threats into two explicit classes:

| Threat Class | Adversary Capability | How EverWatch Detects It | Primary Defense |
| :--- | :--- | :--- | :--- |
| **Class A: Remote Application / Protocol Exploit** | Attacker sends crafted transactions, malformed memos, channel floods, or economic exploits to honest target nodes. | External cross-node invariant probes + deterministic `PoVRingBuffer` capture when `>= quorum` target nodes report the violation or solvency breach. | **Tier 1** instant monotonic Guard (`GUARD_CERT`) + **Tier 3** 4-gate verified patch (`PATCH_CERT`). |
| **Class B: Byzantine / Root-Compromised Evernode Host** | Up to `f = floor((N - 1) / 3)` target host operators tamper with memory, binaries, daemon RPCs, or FROST shares. | **External behavioral divergence** across peers: `stateHash` / `lclHash` mismatch, chain-tip divergence vs. honest majority, `FROST.verifyShare` identifiable-abort strikes, or Sashimono `5,120 MiB` cgroup OOM exhaustion. | **Tier 2** `ISOLATE_CERT` (`quarantinedNodes`, `ctx.updatePeers`, `../patch.cfg` UNL eviction, and `NomadContext` / `AcquireLease` host replacement + FROST re-keying). |

---

## 2. Zero Unilateral Control & BFT Fault Bounds (`N >= 3f + 1`)

- A `5-of-7` EverWatch watcher quorum tolerates up to **`f = 2` Byzantine watchers** for safety while maintaining liveness under up to 2 offline watchers.
- **Watcher-Target Host Disjointness (`src/bridge/quorum-guard.js`):** `assessWatcherQuorum` rejects any watcher cluster whose active signers share an IP address, IPv4 `/16` or IPv6 `/48` subnet prefix, BGP ASN, or Xahau host address with the protected application's host roster.
- **No Single Watcher Can Trigger Any Action:**
  - `1..4` rogue watchers claiming an exploit or compromised host are deterministically ignored (`observation_below_quorum`).
  - `1` rogue watcher proposing a backdoored Tier-3 patch is independently audited by all honest watchers through Gate 1 (static lexical audit) and Gates 2–4 (`node --permission` OS-isolated subprocess), rejected by quorum, and deterministically quarantined (`quarantinedWatchers`).
  - `<= 4` colluding watchers cannot forge an `ed25519_FROST` `GUARD_CERT`, `ISOLATE_CERT`, or `PATCH_CERT`.

---

## 3. Solving the Zero-Admin Immutability vs. Live Hot-Patch Paradox

Vault-holding Evernode protocols like **Everlink** and **SuperDEX** permanently disable vault master keys (`lsfDisableMaster`), fuse UNL changes (`unlFused = true`), seal code hashes (`verifySealedCodeHash`), and enforce a 7-day user opt-out `Heir` succession window.

If EverWatch could hot-swap arbitrary JavaScript onto live vault nodes immediately, compromising the Watcher quorum would become a direct vault-theft vector. EverWatch preserves zero-admin custody guarantees via two architectural invariants:

1. **Tier-1 Guard VM Is Strictly Monotonic (`sdk/guard-vm.js`):**
   - Evaluates a bounded AST (depth `<= 12`, nodes `<= 64`, fuel `<= 2000` ops, zero `eval`/`Function`/`vm`, zero I/O).
   - Permits only four effect kinds: `REJECT_INPUT`, `PAUSE_ROUTE`, `TIGHTEN_CAP`, and `QUARANTINE_ACTOR`.
   - `TIGHTEN_CAP` enforces `BigInt` monotonicity relative to `manifest.numericCaps` (`lower_only` caps can only decrease; `raise_only` caps like `minConfirmations` can only increase).
   - Every guard requires a finite `expiresAtLcl <= activateAtLcl + manifest.maxGuardTtlRounds`.
   - Worst-case impact of a compromised `5-of-7` Watcher quorum against a `zero_admin_vault`: temporary bounded pause—never fund theft.
2. **Custody-Aware Tier-3 Rollout (`sdk/agent.js`):**
   - `custodyMode: "non_custodial"` (e.g., Sovereign Mesh verifiers, Everlink Edge Gateways): Stages verified bundle and writes HotPocket's atomic `post_exec.sh` round handoff scheduled for `activateAtLcl`.
   - `custodyMode: "zero_admin_vault"` (e.g., Everlink core, SuperDEX): Keeps Tier-1 Guard active while staging a verified **Canary Heir Proposal** (`noticeWindowMs = 7 days`) carrying the cryptographic 4-gate verification proof hashes—preserving full user opt-out sovereignty.

---

## 4. Asymmetric Patch Synthesis vs. Symmetric 4-Gate Sandbox Verification

LLM-based Cyber Reasoning Systems (modeled on DARPA AIxCC *Buttercup* and *Atlantis*) are inherently non-deterministic and therefore **never execute inside HotPocket consensus rounds**. Instead:

1. **Off-Consensus Proposal:** Individual watchers run `DeterministicAstSynthesizer` (offline `<50ms`) or `LlmCrsSynthesizer` outside `contract_fs` and broadcast candidate proposals over Ed25519-signed NPL.
2. **Independent 4-Gate Verification on Every Watcher:**
   - **Gate 1 (`src/sandbox/static-audit.js`):** Comment-stripping lexical scanner rejects edits to `manifest.protectedPaths`, forbidden Node modules (`fs`, `child_process`, `net`, `http`, `vm`, etc.), dynamic `require`, `eval`/`Function`, bracket obfuscation (`globalThis[...]`), and consensus non-determinism (`Date.now`, `Math.random`, timers).
   - **Gate 2 (`src/sandbox/verifier.js` + `runner-worker.js`):** Spawns zero-dependency `runner-worker.js` under Node's OS/V8 permission boundary (`--permission --allow-fs-read=<sandboxReal>,<workerDirReal> --allow-fs-write=<scratchReal> --max-old-space-size=256`, scrubbed `env`, `SIGKILL` timeout). Verifies the `ReproducerBundle` **fails on unpatched** code and **passes cleanly on patched** code.
   - **Gate 3 (Shadow Live-Traffic Replay):** Replays historical committed rounds from `PoVRingBuffer` on patched code, ensuring zero regressions, bounded per-round latency, and invariant preservation.
   - **Gate 4 (Regression Suite & Digest Voting):** Runs registered regression vectors and broadcasts `(patchedCodeHash, postPoVStateHash, postShadowStateHash)` over NPL. Only when `>= quorumMin` watchers independently produce byte-identical hashes does HotPocket authorize minting `PATCH_CERT`.
   - **Heavy Build Escalation (`src/sandbox/evernode-lease-runner.js`):** For patches requiring multi-daemon builds beyond a `5.0 GiB` public Sashimono slot, watchers can optionally lease an ephemeral 1-Moment Evernode host disjoint from production hosts via `AcquireLease`.

---

## 5. HotPocket Determinism Hygiene

- All per-node secret FROST key packages (`0o600`), async NPL observation buffers, and `PoVRingBuffer` histories are strictly enforced to live **outside** `contract_fs/mnt` (`resolveRuntimeDirs` and explicit `contract_fs` path guards).
- All consensus state writes use recursive key-sorted `canonicalStringify`, `BigInt`-as-string accounting, and HotPocket consensus timestamps (`ctx.timestamp`, `ctx.lclSeqNo`).
