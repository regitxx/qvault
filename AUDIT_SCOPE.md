# QVault Smart Contract Audit Scope

This document defines the exact in-scope Solidity contracts, compiler configuration, formal security invariants, threat model, and reproducible verification commands for independent third-party audits of **QVault** (`WOTSPlus128`, `QVault`, `QVaultFactory`, and `QVaultSafeGuard`).

---

## 1. Repository & Compiler Configuration

| Parameter | Value |
| --- | --- |
| **Repository** | `https://github.com/regitxx/qvault` |
| **License** | Dual-licensed: `AGPL-3.0-or-later` + Commercial Enterprise License (`admin@reziiix.com`) |
| **Solidity Compiler** | `solc 0.8.28` (`pragma solidity ^0.8.28`) |
| **Optimizer** | Enabled (`200` runs), legacy pipeline (`viaIR = false`, 0 compiler warnings) |
| **Target EVM Versions** | Verified identically on **Mainnet Cancun** and **Prague / Pectra (EIP-7623)** |
| **External Solidity Dependencies** | **None (0 external contracts or OpenZeppelin imports)** |

---

## 2. In-Scope Contracts (1,155 SLOC / 1,433 Total Lines)

| File | Total Lines | Non-Blank / Non-Comment SLOC | Role |
| --- | ---: | ---: | --- |
| [`contracts/WOTSPlus128.sol`](contracts/WOTSPlus128.sol) | 184 | 149 | Pure-Keccak randomized WOTS+-128 (`w=16`, `n=16` bytes, 35 chains = 560B) + XMSS Merkle root recovery library with inline Yul (`memory-safe`) |
| [`contracts/QVault.sol`](contracts/QVault.sol) | 607 | 472 | Post-quantum smart vault: 2-phase commit-reveal, 256-bit leaf burn bitmap, root rotation, hash-locked emergency freeze, timelocked cold-storage recovery, EIP-1271, canonical ERC-4337 v0.7 `IAccount.validateUserOp` |
| [`contracts/QVaultFactory.sol`](contracts/QVaultFactory.sol) | 77 | 69 | Deterministic counterfactual `CREATE2` deployer binding `vaultSalt` into constructor and tree domain seed |
| [`contracts/QVaultSafeGuard.sol`](contracts/QVaultSafeGuard.sol) | 565 | 465 | Permissionless multi-Safe singleton implementing Safe v1.3/v1.4/v1.5 `ITransactionGuard` (`0xe6d7a83a`), Safe v1.5 `IModuleGuard` (`0x58401ed8`), and `IERC165` (`0x01ffc9a7`) |
| **Total** | **1,433** | **1,155** | All four production contracts |

Out of scope for the `v0.5` Solidity audit (unless separately requested): Rust CLI/WASM signer (`src/`, `wasm/`), test harnesses (`evm-verify/`, `foundry-test/`), and the standalone `v0.6`–`v0.7` next-gen verifier [`contracts/WOTSPlusC128.sol`](contracts/WOTSPlusC128.sol) (198 total lines / 165 SLOC) paired with its machine-checked Lean 4.14.0 proof suites [`formal/QVaultProofs.lean`](formal/QVaultProofs.lean) (9 cryptographic theorems) and [`formal/YulEquiv.lean`](formal/YulEquiv.lean) (6 byte-level EVM/Yul memory-safety & refinement theorems; 15 total theorems, 0 `sorry`, 0 custom axioms — verified in CI on every push).

### Optional `v0.7.0` Formally Verified Extension (`WOTSPlusC128.sol` + `formal/QVaultProofs.lean` + `formal/YulEquiv.lean`)

- **Parameters:** `w = 8`, `L = 46`, target sum `T = 200` (zero checksum chains; 736-byte raw signature; 138 digest bits extracted from a single `keccak256`).
- **Machine-checked cryptographic theorems (`formal/QVaultProofs.lean`, 9 theorems):**
  1. `QVault.target_sum_antichain` — any two distinct equal-length codewords with equal target sum satisfy `exists i, y[i] < x[i]` (incomparable encoding antichain).
  2. `QVault.chain_roundtrip_correctness` — signing `0 -> d` and verifying `d -> M` recovers exact `0 -> M` endpoint.
  3. `QVault.forgery_requires_preimage_or_collision` — distinct forged codeword reduces to either inverting `>= 1` step of `F` or finding a forward chain collision.
  4. `QVault.qvault_wotsc_exact_122_hashes` — every valid `WOTS+C-128` signature executes strictly `122` verifier chain hashes (constant gas).
  5. `QVault.qvault_wotsc_entropy_ge_128` (**0 axioms**) — kernel-evaluated exact DP proof that `N(46, 8, 200) = 383,622,699,081,216,173,208,674,832,453,584,268,400 >= 2^128` (`128.17` bits).
  6. `QVault.qvault_wotsc_fits_single_keccak` (**0 axioms**) — `46 * 3 = 138 <= 256`.
  7. `QVault.xmss_merkle_soundness` — Merkle authentication path ascension equals bottom-up `merkleRoot` for arbitrary depth `d`.
  8. `QVault.burnBit_sets_target` & `QVault.burnBit_preserves_other_bits` — 256-bit `usedLeafBitmap` burn blocks replay without mutating any other leaf bit.
- **Machine-checked byte-level EVM/Yul refinement theorems (`formal/YulEquiv.lean`, 6 theorems):**
  1. `QVault.Yul.yul_recoverLeafHash_memory_safe` — proves every memory write in `_recoverLeafHash` lies strictly in `[leafPtr, leafPtr + 895]`, justifying `assembly ("memory-safe")`.
  2. `QVault.Yul.yul_recoverLeafHash_refines_spec` — proves all 46 overlapping 32-byte `mstore(pkWrite + 16*i, x)` writes pack the exact 773-byte leaf preimage without aliasing `stepPtr = leafPtr + 800`, and match the functional spec + digit sum.
  3. `QVault.Yul.yul_recoverLeafHash_exact_122_keccaks` — proves the Yul machine executes strictly `122` chain-step `KECCAK256` opcodes (`123` total including leaf hash) whenever `digitSum = 200`.
  4. `QVault.Yul.yul_ascendMerkle_memory_safe` — proves every write in `_ascendMerkle` lies strictly in `[nodePtr, nodePtr + 127]` (`[nodePtr, nodePtr + 101]`).
  5. `QVault.Yul.yul_ascendMerkle_refines_xmss` — proves Yul's `switch and(idx, 1)` loop refines `QVault.ascendProof` with exact 102-byte domain-separated node preimages.
  6. `QVault.Yul.yul_ascendMerkle_recovers_merkleRoot` — composes directly with `QVault.xmss_merkle_soundness` to prove end-to-end Merkle root recovery for any depth `d` and leaf `idx < 2^d`.
- **Measured EVM Gas (`depth = 10`, Cancun & Prague EIP-7623 identical):** `verifyView = 30,587` gas (`30,587`–`30,687` across all 1,024 leaves; Browser WASM `185.8 ms` depth-10 keygen + grind + sign verified directly on Prague EVM at `30,617` gas); `verifyAndBurn` full tx = `93,588` gas (0 EIP-7623 penalty).

---

## 3. Cryptographic Specification Summary

- **Hash primitive:** Native EVM `keccak256` exclusively (zero elliptic curves, zero pairings, zero lattices).
- **WOTS+-128 parameters:** `w = 16`, `n = 16` bytes (128-bit truncated chain outputs), `len1 = 32` message nibbles, `len2 = 3` checksum nibbles (`max checksum = 32 * 15 = 480 < 16^3`), `len = 35` chains (`560` bytes raw signature).
- **Domain separation:**
  - Tree domain seed: `keccak256("QVAULT-TREE-V1" || chainId || vaultSalt || rootEpoch)` (32 bytes, avoids circularity with counterfactual `CREATE2` address).
  - Message digest: `bytes16(keccak256("QVAULT-MSG-V1" || chainId || vault || rootEpoch || leafIndex || randomizer || actionHash))`.
  - Chain step `F` (55 bytes, fits in 1 Keccak-f[1600] permutation): `0x01 || domainSeed(32) || leafIndex(4) || chainIdx(1) || step(1) || x(16)` truncated to top 16 bytes.
  - Leaf hash (597 bytes): `0x02 || domainSeed(32) || leafIndex(4) || pk[0..35](560)`.
  - Merkle internal node (102 bytes): `0x03 || domainSeed(32) || level(1) || parentIdx(4) || left(32) || right(32)`.
- **Recovery namespace isolation:** `QVault.sol` initializes `recoveryEpoch = 1_000_000` with its own `usedRecoveryBitmap`, separating recovery XMSS leaves from spending XMSS leaves (`rootEpoch` starting at `0`).

---

## 4. Formal Security Invariants

### WOTS+-128 & XMSS (`WOTSPlus128.sol`)
- **INV-01 (Strict Input Bounds):** `recoverRoot` MUST revert on `wotsSig.length != 560`, `merkleProof.length != treeDepth`, or `leafIndex >= (1 << treeDepth)`.
- **INV-02 (Memory Safety):** Inline `assembly ("memory-safe")` blocks in `_recoverLeafHash` and `_ascendMerkle` MUST advance the free memory pointer (`0x40`) past every written byte and never corrupt Solidity scratch/heap memory.
- **INV-03 (Cross-Domain Non-Replay):** Every recovered root binds `(chainId, vault, vaultSalt, rootEpoch, leafIndex, randomizer, actionHash)`. A valid signature on one chain, vault, epoch, leaf, or action MUST fail verification under any other tuple.

### Standalone Post-Quantum Vault (`QVault.sol` & `QVaultFactory.sol`)
- **INV-04 (One-Time Leaf Burn):** Once any spending leaf `(rootEpoch, leafIndex)` is verified via `execute`, `executeBatch`, `rotateRoot`, `updateCommitPolicy`, `validateUserOp`, or `validatePQUserOp`, its bit in `usedLeafBitmap[rootEpoch]` MUST be set and `usedLeafCount` incremented before external calls, preventing replay and reentrancy reuse.
- **INV-05 (Commit-Reveal Mempool Shield):** Any `execute` or `executeBatch` with `value >= commitThresholdWei` (or non-zero `commitSalt`) MUST revert unless `intentCommits[commitment]` exists, `block.number >= committedAt + minCommitDelayBlocks`, and `block.number <= committedAt + maxCommitWindowBlocks`. Consumed commitments MUST be deleted before external calls.
- **INV-06 (Emergency Freeze Dominance):** When `frozen == true`, `commitIntent`, `execute`, `executeBatch`, `rotateRoot`, `updateCommitPolicy`, `executeFromEntryPoint`, and `executeBatchFromEntryPoint` MUST revert; `isValidSignature` MUST return `0xffffffff`; `validateUserOp` and `validatePQUserOp` MUST return `1`. Only a completed cold-storage recovery (`initiateRecovery` + timelock + `finalizeRecovery`) can clear `frozen`.
- **INV-07 (Cold Recovery Timelock):** `finalizeRecovery` MUST revert before `pendingRecovery.executeAfter` (`>= recoveryDelaySeconds` after `initiateRecovery`) and MUST burn a recovery leaf from `recoveryRoot` / `usedRecoveryBitmap`.
- **INV-08 (ERC-4337 EntryPoint Isolation):** `validateUserOp`, `validatePQUserOp`, `executeFromEntryPoint`, and `executeBatchFromEntryPoint` MUST revert with `OnlyEntryPoint()` whenever `entryPoint == address(0)` or `msg.sender != entryPoint`.
- **INV-09 (Counterfactual Determinism):** `QVaultFactory.computeVaultAddress(...)` MUST equal the exact address deployed by `QVaultFactory.deployVault(...)` with identical constructor parameters and `salt`.

### Drop-In Safe{Wallet} Guard (`QVaultSafeGuard.sol`)
- **INV-10 (Irrevocable Initial Lock):** Once `configs[safe].xmssRoot != bytes32(0)`, `configureSafe` MUST permanently revert with `AlreadyConfigured(safe)`. Compromised Safe ECDSA owners MUST NOT be able to overwrite `xmssRoot`, `vaultSalt`, `freezeCommitment`, `minValueWei`, or `guardAllCalls`.
- **INV-11 (Safe Nonce Ordering):** Because `Safe.sol` (v1.3/v1.4/v1.5) increments `nonce++` *before* calling `guard.checkTransaction(...)`, `_checkSafeTransaction` MUST bind approvals to `ISafeNonce(safe).nonce() - 1` and revert if `currentNonce == 0`.
- **INV-12 (Unconditional Admin & DelegateCall Gating):** Even when `guardAllCalls == false` and `value < minValueWei`, `_checkSafeTransaction` MUST unconditionally require a valid, unexpired PQ approval whenever `to == safe` (blocking `setGuard(0)`, `enableModule`, `swapOwner`, `changeThreshold`, `setFallbackHandler`) or `operation == SafeOperation.DelegateCall`.
- **INV-13 (Safe v1.5 Module Guard Coverage):** `checkModuleTransaction` MUST block any module execution lacking a matching, unexpired `approvedModuleTx[safe][modKey]` bound to sequential `moduleNonce[safe]`, and MUST increment `moduleNonce[safe]` and delete the approval on consumption.
- **INV-14 (Safe Freeze Dominance & PQ-Only Recovery):** When `configs[safe].frozen == true`, `checkTransaction`, `checkModuleTransaction`, `approveSafeTx`, `approveModuleTx`, and `updatePolicy` MUST revert with `SafeIsFrozen(safe)`. Only a valid PQ-signed `rotateRoot` can rotate to a new epoch and clear `frozen`.

---

## 5. Known Design Assumptions & Operational Notes

Auditors should evaluate the contracts against these explicitly documented assumptions:
1. **128-bit post-quantum target:** Truncating WOTS+ chain outputs to `n = 16` bytes targets ~128-bit classical second-preimage resistance (~64-bit quantum Grover bound) with randomized `R` and full domain separation eliminating multi-target amortization.
2. **Stateful XMSS key management:** Like all stateful hash-based schemes (RFC 8391 / NIST SP 800-208), leaf indices MUST NEVER be reused across different messages; client software burns leaf indices before returning signatures and warns against restoring stale keystore backups.
3. **Hybrid Safe Guard model:** `QVaultSafeGuard` enforces hybrid `ECDSA (Safe owners) AND PQ (WOTS+-128 + XMSS)` co-signing on existing Safes. A quantum attacker who breaks ECDSA cannot steal funds or detach the guard, though losing either the Safe ECDSA quorum or the PQ XMSS key blocks spending (safe owners should maintain cold backups or rotate via PQ `rotateRoot` as appropriate).
4. **Epoch ceiling (`uint32`):** `QVault.sol` reserves `recoveryEpoch = 1_000_000`; `rootEpoch` is intended to stay far below `1_000_000` (each depth-10 epoch holds 1,024 signatures, ~1 billion signatures before reaching `1_000_000`). Auditors may note whether an explicit guard on `rootEpoch < recoveryEpoch - 1` in `rotateRoot`/`finalizeRecovery` is desirable as defense-in-depth.
5. **EIP-1271 / ERC-4337 `abi.decode` revert behavior:** `isValidSignature` and `validateUserOp` decode `PQSignature` directly before forwarding to `try this.verifyView(...)`; malformed ABI bytes revert rather than returning `0xffffffff`/`1`. Auditors may assess whether catching malformed `abi.decode` inputs is preferred for bundler compatibility.

---

## 6. Reproducing All Verification Suites

```bash
# 0. Lean 4.14.0 machine-checked formal proofs (9 theorems, 0 sorry, 0 custom axioms)
cd formal && lake build && cd ..

# 1. Rust cryptographic unit & integration tests (10/10)
cargo test --locked

# 2. Build release binary & EVM vector generators
cargo build --release --locked --all-targets

# 3. Real solc 0.8.28 + @ethereumjs/vm cross-language verification (Cancun + Prague / EIP-7623)
#    Includes native Rust signer + Browser WASM signer + MockSafe quantum-hijack + WOTS+C-128 suite
cd evm-verify && npm install && node verify.mjs && node verify-wasm.mjs && node verify-wotsc.mjs

# 4. Foundry unit & fuzz tests (zero external dependencies, 512 runs)
forge test --no-match-path foundry-test/MainnetFork.t.sol -vvv --fuzz-runs 512

# 5. Ethereum Mainnet Fork tests against real deployed Safe v1.3.0, Safe v1.4.1 & ERC-4337 EntryPoint v0.7
forge test --match-path foundry-test/MainnetFork.t.sol --fork-url https://ethereum-rpc.publicnode.com -vvv
```
