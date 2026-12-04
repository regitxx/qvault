# Security Policy

## Audit Status

QVault (`contracts/WOTSPlus128.sol`, `contracts/QVault.sol`, `contracts/QVaultFactory.sol`, and `contracts/QVaultSafeGuard.sol`) is currently **pre-audit** open-source cryptographic software verified via:

- Rust unit and integration tests (`cargo test`)
- Cross-language Rust + Browser WASM + Solidity `0.8.28` real EVM verification on both **Mainnet Cancun** and **Prague / Pectra (EIP-7623)** (`evm-verify/verify.mjs` & `evm-verify/verify-wasm.mjs`)
- Foundry Solidity property and fuzz tests (`foundry-test/`)

**Do not use QVault to secure significant mainnet assets until an independent third-party smart-contract and cryptographic audit has been completed and published.**

See [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md) for the complete 1,155 SLOC audit scope, formal invariants (`INV-01` through `INV-14`), and known operational assumptions.

---

## Reporting a Vulnerability

If you discover a cryptographic flaw, smart-contract vulnerability, consensus/gas edge case, or Browser WASM/keystore security issue:

1. **Do NOT open a public GitHub issue or pull request.**
2. Email **admin@reziiix.com** with:
   - Affected contract, function, or Rust/WASM module
   - Minimal proof-of-concept or Foundry / EVM reproduction test
   - Estimated severity and impact
3. We aim to acknowledge reports within **24 hours** and provide an initial technical assessment within **72 hours**.

---

## Critical Operational Warning (Stateful XMSS Keys)

WOTS+-128 leaves are **strictly one-time use**. Signing two different action hashes with the same `(vault, rootEpoch, leafIndex)` weakens signature security. Never restore an older keystore backup after signing subsequent transactions.
