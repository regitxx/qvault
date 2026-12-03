# QVault

**Zero-Curve, Zero-Lattice Post-Quantum Crypto Vault for Ethereum & EVM Chains.**

QVault protects existing **ETH, USDC, and ERC-20** assets today using **pure hash-based cryptography** (`WOTS+-128 + XMSS` over native EVM `keccak256`) — with **no elliptic curves (`secp256k1` never trusted)**, **no lattice assumptions**, and **no EVM hardfork or precompiles required**.

- **Pure signature verification:** **47,795 gas** (`verifyView` at `depth=10` / 1,024 leaves) — **~75× cheaper** than pure-Solidity Falcon-512 (~3.6M gas)
- **Full end-to-end Commit-Reveal ETH spend:** **120,273 total tx gas** (Cancun & Prague / EIP-7623 identical — zero calldata floor penalty)
- **Canonical ERC-4337 v0.7 Account Abstraction:** Built-in `IAccount.validateUserOp` (120,532 gas) for gasless / USDC-sponsored paymasters (Pimlico, Alchemy, Coinbase Paymaster) + atomic `executeBatch` (135,343 gas for ETH + USDC)
- **Compact signature payload:** **916 bytes** (`560B` WOTS+-128 + `32B` randomizer + `320B` Merkle proof + `4B` leaf index)
- **Zero-server-trust Browser WASM signer (`qvault.wasm`):** **300 ms** 1,024-leaf tree gen, **0.58 ms** sign locally in Chrome/Safari/Firefox — private keys never leave your browser
- **Live On-Chain + Instant Sandbox:** Deploy and operate real vaults on **Base Sepolia, Ethereum Sepolia, Base, Arbitrum, Optimism, and Ethereum Mainnet** via MetaMask/Rabby (relayer EOA pays gas only, zero custody authority), with WebCrypto AES-256-GCM backups 100% interoperable with the Rust CLI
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
| **Pure WOTS+-128 + XMSS Verify (`verifyView`)** | **47,795** | **47,795** | **~75× cheaper than Solidity Falcon-512 (~3.6M gas)** |
| **EIP-1271 `isValidSignature`** | **61,099** | **61,099** | Read-only PQ smart-wallet signature validation |
| **Phase 1 `commitIntent`** | **47,739** | **47,739** | 0 signature bytes revealed in mempool |
| **Phase 2 Commit-Reveal `execute` (ETH)** | **120,273** | **120,273** | Total tx gas (21k base + calldata + verify + burn + ETH transfer) |
| **Real ERC-20 Transfer (`execute` → USDC)** | **137,092** | **137,092** | Total tx gas for PQ-signed ERC-20 transfer |
| **Atomic Multi-Call (`executeBatch`: ETH + USDC)** | **135,343** | **135,343** | Multiple calls in ONE single 916-byte PQ signature |
| **ERC-4337 v0.7 `IAccount.validateUserOp`** | **120,532** | **120,532** | Gasless / USDC-sponsored paymaster compatibility (zero EOA needed) |
| **XMSS Root Rotation (`rotateRoot`)** | **108,981** | **108,981** | Resets 1,024 fresh leaves at same vault address |
| **Emergency Quantum Freeze (`emergencyFreeze`)** | **47,874** | **47,874** | Hash-locked panic switch, 0 XMSS leaves spent |
| **Cold Recovery (`initiateRecovery` / `finalizeRecovery`)** | **199,614 / 52,600** | **199,614 / 52,600** | Separate offline recovery XMSS tree + timelock |

Reproduce all **14/14** cross-language Solidity + Rust + Browser WASM EVM tests yourself:

```bash
cargo test
cargo build --release --all-targets
cd evm-verify && npm install && node verify.mjs && node verify-wasm.mjs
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

- [`contracts/WOTSPlus128.sol`](contracts/WOTSPlus128.sol) — Yul-optimized pure-Keccak WOTS+-128 + XMSS verifier library
- [`contracts/QVault.sol`](contracts/QVault.sol) — Full post-quantum smart vault (Commit-Reveal, bitmap burn, root rotation, freeze, cold recovery, EIP-1271, ERC-4337)
- [`contracts/QVaultFactory.sol`](contracts/QVaultFactory.sol) — Non-circular counterfactual `CREATE2` factory
- [`src/`](src/) — Pure-Rust Keccak-256, parallel XMSS tree builder, WOTS+-128 signer, ABI calldata encoder, AES-256-GCM keystore, CLI & minimal Web Vault
- [`evm-verify/`](evm-verify/) — Real `solc 0.8.28` + `@ethereumjs/vm` cross-language verification harness (Cancun & Prague)

---

## Security Notice

QVault is newly engineered open-source cryptographic software verified with automated unit, integration, and cross-language EVM tests. Have an independent smart-contract and cryptographic audit performed before securing significant mainnet funds. Never copy or restore an older keystore backup after signing with a leaf — WOTS+ leaves are strictly one-time use.

## License

Dual-licensed under **GNU AGPL-3.0** ([LICENSE](LICENSE)) and **Commercial Enterprise License** ([COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)).  
For commercial licensing, institutional custody integrations, or audits: **admin@reziiix.com**.
