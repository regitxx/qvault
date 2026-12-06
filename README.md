# QVault

[![CI](https://github.com/regitxx/qvault/actions/workflows/ci.yml/badge.svg)](https://github.com/regitxx/qvault/actions/workflows/ci.yml) [![Lean 4 Verified](https://img.shields.io/badge/Lean%204-15%20theorems%20%7C%200%20sorry-18181b)](formal/YulEquiv.lean) [![PQC TLS](https://pqradar.reziiix.com/badge/tls?host=qvault.reziiix.com)](https://pqradar.reziiix.com) [![License: AGPL-3.0 / Commercial](https://img.shields.io/badge/license-AGPL--3.0%20%2F%20Commercial-18181b)](LICENSE) [![Audit Scope](https://img.shields.io/badge/audit%20scope-1%2C155%20SLOC-18181b)](AUDIT_SCOPE.md)

**Zero-Curve, Zero-Lattice Post-Quantum Crypto Vault & Drop-In Safe{Wallet} Guard for Ethereum & EVM Chains.**

Live Web App, Safe Custom App & Browser WASM Sandbox: **https://qvault.reziiix.com**

QVault protects existing **ETH, USDC, ERC-20**, and **existing Safe{Wallet} multisigs** today using **pure hash-based cryptography** over native EVM `keccak256` with **no elliptic curves (`secp256k1` never trusted)**, **no lattice assumptions**, and **no EVM hardfork or precompiles required**.

- **NEW in v0.7.0 — Lean 4 Byte-Level EVM/Yul Memory-Safety & Refinement Proofs (`formal/YulEquiv.lean`) + Browser WASM `WOTS+C-128`:** Bridges the gap between abstract cryptography and the hand-optimized inline `assembly ("memory-safe")` loops in [`contracts/WOTSPlusC128.sol`](contracts/WOTSPlusC128.sol). **15 total Lean 4.14.0 theorems** checked on every CI push (**0 `sorry`**, **0 `native_decide`**, **0 custom axioms**) prove `memory-safe` frame bounds (`[leafPtr, leafPtr+895]` and `[nodePtr, nodePtr+127]`), byte-exact 773-byte packing across all 46 overlapping 32-byte `mstore` writes, exact `122` chain-step (`123` total) `KECCAK256` opcodes, and end-to-end composition with `xmss_merkle_soundness`. Also live in Browser WASM (`185.8 ms` 1,024-leaf keygen + grind + sign, verified directly against `WOTSPlusC128.sol` on Prague EVM).
- **Lean-4-Verified Target-Sum `WOTS+C-128` Verifier (`contracts/WOTSPlusC128.sol` + `formal/QVaultProofs.lean`):** Drops all checksum chains via counter-ground target-sum incomparable encoding (`w = 8`, `L = 46`, `T = 200`), cutting pure on-chain EVM verification from `47,795` gas down to **30,587 gas** (**36.0% lower**, **~118x cheaper** than Solidity Falcon-512, **93,588 total tx gas** with **0 EIP-7623 penalty**). Every valid signature executes **exact constant 122 Keccak-256 chain steps** and preserves **128.17 bits** of exact codeword entropy (`N(46, 8, 200) >= 2^128`), proved directly in the Lean 4 kernel with **0 axioms**.
- **Live On-Chain Quantum Exposure & Safe{Wallet} Scanner:** Paste any Ethereum, Base, Arbitrum, or Optimism address on `https://qvault.reziiix.com` (no wallet needed) to inspect live `secp256k1` exposure, EIP-7702 delegation root-key risk, Safe{Wallet} `M-of-N` owner exposure, and generate a 1-click `QVaultSafeGuard` Safe Transaction Builder batch for that exact Safe.
- **Production `v0.5` WOTS+-128 Vault & Safe Guard (`1,155 SLOC`):** Pure verification at **47,795 gas** (`verifyView` at `depth=10` / 1,024 leaves) and **57,023 gas** Safe Guard co-sign, verified directly on Ethereum Mainnet forks against real deployed **Safe v1.3.0**, **Safe v1.4.1**, and **ERC-4337 EntryPoint v0.7**.
- **Drop-In `Safe{Wallet}` Post-Quantum Guard (`QVaultSafeGuard.sol`):** Multi-Safe singleton implementing Safe v1.3 / v1.4 / v1.5 `ITransactionGuard` (`0xe6d7a83a`) + Safe v1.5 `IModuleGuard` (`0x58401ed8`). Add quantum co-signing to any existing Safe treasury **without migrating a single wei**. Even if 100% of Safe ECDSA owner keys break, attackers cannot drain funds, call `setGuard(0)`, or bypass via modules.
- **Full end-to-end Commit-Reveal ETH spend:** **120,273 total tx gas** (Cancun & Prague / EIP-7623 identical — zero calldata floor penalty)
- **Canonical ERC-4337 v0.7 Account Abstraction:** Built-in `IAccount.validateUserOp` (120,532 gas) for gasless / USDC-sponsored paymasters (Pimlico, Alchemy, Coinbase Paymaster) + atomic `executeBatch` (135,343 gas for ETH + USDC)
- **Compact signature payload:** **916 bytes** (`560B` WOTS+-128 + `32B` randomizer + `320B` Merkle proof + `4B` leaf index)
- **Zero-server-trust Browser WASM signer (`qvault.wasm`, 188 KB):** **~293 ms** 1,024-leaf tree gen, **0.53 ms** sign locally in Chrome/Safari/Firefox — private keys never leave your browser. Also loads as a native **Safe{Wallet} Custom App** (`/manifest.json` + CORS) inside `app.safe.global`.
- **Live On-Chain + Instant Sandbox:** Deploy and operate real vaults or Safe Guards on **Arbitrum Sepolia, Base Sepolia, Ethereum Sepolia, Arbitrum One, Base, Optimism, and Ethereum Mainnet** via MetaMask/Rabby (relayer EOA pays gas only, zero custody authority), with WebCrypto AES-256-GCM backups 100% interoperable with the Rust CLI
- **PQC Readiness Grade:** **A+ (100/100)** on [`pqradar`](https://github.com/regitxx/pqradar) — 0 Shor-breakable primitives, 0 lattice assumptions

---

## Why Hash-Only? Why Now?

1. **Existing EOAs (`secp256k1`) are exposed the moment an address spends once** (and mempool transactions expose raw ECDSA public keys before inclusion).
2. **Pure-Solidity lattice verifiers** (Falcon-512 / ML-DSA) cost ~3.6M–15M gas on EVM without custom precompiles, incur Pectra EIP-7623 calldata bloat, and rely on structured lattice assumptions.
3. **QVault trusts ONLY `keccak256`:**
   - **Randomized, domain-separated `WOTS+-128`** (`w = 16`, 32 message nibbles + 3 checksum nibbles = 35 chains × 16 bytes = 560B) reduces security to 128-bit second-preimage resistance (neutralizing multi-target Grover attacks via per-vault, per-epoch, per-leaf, per-chain, per-step domain tags).
   - **Pre-hashed `domainSeed`** (`keccak256("QVAULT-TREE-V1" || chainId || vaultSalt || rootEpoch)`) fits every WOTS+ chain step in **55 bytes (2 EVM words / 1 Keccak-f[1600] permutation)** and enables **non-circular counterfactual `CREATE2` deployment** — receive ETH/USDC at your vault address before ever deploying on-chain, with zero init front-running.
   - **2-Phase Commit-Reveal Anti-Frontrunning (`commitIntent` → `execute`):** High-value transfers lock `keccak256("QVAULT-COMMIT-V1" || chainId || vault || intentHash || salt)` in Block *N* with **zero signature bytes revealed**, then reveal and execute in Block *N+1*.
   - **Infinite Vault Lifespan (`rotateRoot`):** Rotate to a fresh XMSS tree at the exact same vault address before exhausting leaves.
   - **Hash-Locked Emergency Quantum Freeze (`emergencyFreeze`):** Instant panic lock (~47.8k total gas) revealing a pre-committed 32-byte secret — no ECDSA key or XMSS leaf needed.
   - **Timelocked Cold-Storage Recovery (`initiateRecovery` / `finalizeRecovery`):** Separate offline XMSS tree recovers & unfreezes the vault after a configurable timelock.
   - **EIP-1271 & ERC-4337 Ready:** `isValidSignature` + `validatePQUserOp` built in.

---

## Measured Ethereum Mainnet EVM Benchmarks

Verified on real `solc 0.8.28` (`optimizer: 200 runs`, 0 warnings) bytecode running on `@ethereumjs/vm` (**Mainnet Cancun** and **Prague / Pectra EIP-7623**) using live Rust-signed ABI calldata (`depth = 10`, 1,024 one-time leaves, 916-byte signature):

| Operation | Cancun Gas | Prague (EIP-7623) Gas | Notes |
| --- | ---: | ---: | --- |
| **WOTS+C-128 Target-Sum Verify (`WOTSPlusC128.sol`)** | **30,587** | **30,587** | **NEW v0.6.0 (Lean 4 proved): 122 constant hashes, 36.0% lower gas (~118x vs Falcon-512)** |
| **WOTS+C-128 Full Tx (`verifyAndBurn`, 736B sig)** | **93,588** | **93,588** | **21k base + calldata + verify + SSTORE burn; 0 EIP-7623 penalty** |
| **Pure WOTS+-128 + XMSS Verify (`verifyView`)** | **47,795** | **47,795** | **v0.5 production vault (~75x cheaper than Solidity Falcon-512)** |
| **EIP-1271 `isValidSignature`** | **61,099** | **61,099** | Read-only PQ smart-wallet signature validation |
| **Phase 1 `commitIntent`** | **47,739** | **47,739** | 0 signature bytes revealed in mempool |
| **Phase 2 Commit-Reveal `execute` (ETH)** | **120,273** | **120,273** | Total tx gas (21k base + calldata + verify + burn + ETH transfer) |
| **Real ERC-20 Transfer (`execute` → USDC)** | **137,092** | **137,092** | Total tx gas for PQ-signed ERC-20 transfer |
| **Atomic Multi-Call (`executeBatch`: ETH + USDC)** | **135,343** | **135,343** | Multiple calls in ONE single 916-byte PQ signature |
| **ERC-4337 v0.7 `IAccount.validateUserOp`** | **120,532** | **120,532** | Gasless / USDC-sponsored paymaster compatibility (zero EOA needed) |
| **XMSS Root Rotation (`rotateRoot`)** | **108,981** | **108,981** | Resets 1,024 fresh leaves at same vault address |
| **Emergency Quantum Freeze (`emergencyFreeze`)** | **47,874** | **47,874** | Hash-locked panic switch, 0 XMSS leaves spent |
| **Cold Recovery (`initiateRecovery` / `finalizeRecovery`)** | **199,614 / 52,600** | **199,614 / 52,600** | Separate offline recovery XMSS tree + timelock |
| **Safe Guard Pure Verify (`verifySafeActionView`)** | **57,023** | **57,023** | Safe{Wallet} v1.3/v1.4/v1.5 PQ co-sign verify |
| **Safe Guard Co-Approval (`approveSafeTx`)** | **146,331** | **146,331** | Constant gas even for huge MultiSend Safe batches (`dataHash`) |
| **Safe Guard Emergency Freeze (`emergencyFreeze`)** | **35,783** | **35,783** | Hash-locked instant Safe kill switch (blocks all Safe txs) |
| **Safe Guard PQ Root Rotation (`rotateRoot`)** | **112,989** | **112,989** | Unfreezes & rotates to fresh 1,024 leaves without moving funds |

Reproduce all **4 CI verification suites** (Lean 4.14.0 kernel proofs, Rust + Browser WASM + WOTS+C-128 real Cancun & Prague EVM tests, zero-dependency Foundry fuzz tests, and real Ethereum Mainnet Safe v1.3/v1.4 + ERC-4337 EntryPoint v0.7 fork tests) yourself:

```bash
cd formal && lake build && cd ..
cargo test --locked
cargo build --release --locked --all-targets
cd evm-verify && npm install && node verify.mjs && node verify-wasm.mjs && node verify-wotsc.mjs
forge test --no-match-path foundry-test/MainnetFork.t.sol -vvv --fuzz-runs 512
forge test --match-path foundry-test/MainnetFork.t.sol --fork-url https://ethereum-rpc.publicnode.com -vvv
```

---

## Quick Start

### 1. Run the Interactive Web Vault

```bash
cargo run --release -- serve --port 8090
# Open http://127.0.0.1:8090
```

### 2. Offline CLI Signer & Encrypted Keystore

```bash
# Generate a 1,024-leaf WOTS+-128 + XMSS vault with AES-256-GCM + PBKDF2 keystore
qvault init --name "Treasury" --chain-id 1 --depth 10 --passphrase "your-strong-passphrase" -o vault.json

# Sign an ETH or USDC transfer (atomically burns the one-time leaf BEFORE returning calldata)
qvault sign -k vault.json --passphrase "your-strong-passphrase" \
  --asset ETH --to 0x000000000000000000000000000000000000bEEF --amount 0.25

# Local CPU benchmark
qvault bench --depth 10
```

---

## Repository Layout

- [`formal/QVaultProofs.lean`](formal/QVaultProofs.lean) — Standalone **Lean 4.14.0** cryptographic proof suite (9 theorems, 0 `sorry`, 0 custom axioms): target-sum antichain incomparability, chain round-trip soundness, forgery-to-preimage/collision reduction, exact 122-hash constant verification cost, kernel-verified `N(46, 8, 200) >= 2^128` (128.17-bit) codeword entropy with zero axioms, XMSS Merkle root soundness, and 256-bit replay-bitmap isolation
- [`formal/YulEquiv.lean`](formal/YulEquiv.lean) — Standalone **Lean 4.14.0** byte-level EVM/Yul memory-safety & refinement proof suite (6 theorems, 0 `sorry`, 0 custom axioms): proves `memory-safe` frame bounds (`[leafPtr, leafPtr+895]`, `[nodePtr, nodePtr+127]`), byte-exact 773-byte packing across all 46 overlapping 32-byte `mstore` writes, exact `122`/`123` `KECCAK256` opcode counts, and end-to-end composition with `QVault.xmss_merkle_soundness`
- [`contracts/WOTSPlusC128.sol`](contracts/WOTSPlusC128.sol) — Next-gen Lean-4-verified Target-Sum `WOTS+C-128` (`w=8, L=46, T=200`) pure-Keccak verifier (`30,587` verify gas, `93,588` full tx gas)
- [`contracts/WOTSPlus128.sol`](contracts/WOTSPlus128.sol) — Production `v0.5` Yul-optimized pure-Keccak WOTS+-128 + XMSS verifier library
- [`contracts/QVault.sol`](contracts/QVault.sol) — Full post-quantum smart vault (Commit-Reveal, bitmap burn, root rotation, freeze, cold recovery, EIP-1271, ERC-4337)
- [`contracts/QVaultFactory.sol`](contracts/QVaultFactory.sol) — Non-circular counterfactual `CREATE2` factory
- [`contracts/QVaultSafeGuard.sol`](contracts/QVaultSafeGuard.sol) — Multi-Safe singleton Post-Quantum Transaction Guard (`0xe6d7a83a`) & v1.5 Module Guard (`0x58401ed8`)
- [`src/`](src/) — Pure-Rust Keccak-256, parallel XMSS tree builder, WOTS+-128 & WOTS+C-128 signers (`src/wotsc.rs`), ABI calldata encoder, AES-256-GCM keystore, CLI & minimal Web Vault
- [`evm-verify/`](evm-verify/) — Real `solc 0.8.28` + `@ethereumjs/vm` cross-language verification harness (Cancun & Prague)
- [`foundry-test/`](foundry-test/) — Zero-dependency Foundry Solidity unit, fuzz & Ethereum Mainnet fork tests covering `INV-01` through `INV-14` + `WOTSPlusC128`
- [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md) & [`SECURITY.md`](SECURITY.md) — Exact 1,155 SLOC `v0.5` audit scope, formal invariants, threat model, and responsible disclosure policy

---

## Security Notice

QVault is newly engineered open-source cryptographic software verified with automated Rust, Foundry fuzz, and cross-language EVM tests. Review [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md) and [`SECURITY.md`](SECURITY.md) and have an independent smart-contract and cryptographic audit performed before securing significant mainnet funds. Never copy or restore an older keystore backup after signing with a leaf — WOTS+ leaves are strictly one-time use.

## License

Dual-licensed under **GNU AGPL-3.0** ([LICENSE](LICENSE)) and **Commercial Enterprise License** ([COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)).  
For commercial licensing, institutional custody integrations, or audits: **admin@reziiix.com**.
