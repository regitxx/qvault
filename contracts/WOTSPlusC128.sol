// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;

/// @title WOTSPlusC128 — Lean-4-Verified Target-Sum Incomparable-Encoded WOTS+C-128 & XMSS Verifier
/// @notice Pure hash-based post-quantum signature verification on EVM using ONLY native keccak256.
///         Zero elliptic curves, zero lattice assumptions, zero checksum chains.
///
///         Parameters (machine-verified in `formal/QVaultProofs.lean`, zero `sorry`, zero extra axioms):
///         - Winternitz base:  w = 8  (3-bit digits 0..7, max step M = 7)
///         - Chain count:      L = 46 (46 * 16 = 736-byte signature; 46 * 3 = 138 <= 256 bits from 1 keccak256)
///         - Target sum:       T = 200 (enforces incomparable antichain encoding; eliminates checksum chains)
///         - Codeword entropy: N(46, 8, 200) = 383,622,699,081,216,173,208,674,832,453,584,268,400 >= 2^128 (128.17 bits)
///         - Verifier work:    EXACTLY L*(w-1) - T = 46*7 - 200 = 122 Keccak-256 chain steps (100% constant gas!)
///         - Signer grinding:  ~913 expected Keccak-256 hashes (~0.2 ms in Rust, ~1.5 ms in Browser WASM)
library WOTSPlusC128 {
    uint256 internal constant WOTS_W = 8;
    uint256 internal constant WOTS_MAX_STEP = 7;
    uint256 internal constant WOTS_LEN = 46;
    uint256 internal constant WOTS_TARGET_SUM = 200;
    uint256 internal constant WOTS_SIG_BYTES = 736; // 46 * 16 bytes

    error InvalidWotsCSignatureLength(uint256 actual);
    error InvalidMerkleProofLength(uint256 actual, uint256 expected);
    error LeafIndexOutOfBounds(uint32 leafIndex, uint8 treeDepth);
    error InvalidTargetSum(uint256 actualSum, uint256 expectedSum);

    /// @notice Compute the compact 32-byte tree domain seed binding (chainId, vaultSalt, rootEpoch).
    function treeDomainSeed(
        uint256 chainId,
        bytes32 vaultSalt,
        uint32 rootEpoch
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("QVAULT-WOTSC-TREE-V1", chainId, vaultSalt, rootEpoch));
    }

    /// @notice Compute the 256-bit message digest for counter-ground WOTS+C-128 encoding.
    ///         Bits `3*i .. 3*i+2` for `i in 0..45` form the 46 base-8 digits (138 bits total).
    function messageDigest256(
        uint256 chainId,
        address vault,
        uint32 rootEpoch,
        uint32 leafIndex,
        bytes32 randomizer,
        uint32 counter,
        bytes32 actionHash
    ) internal pure returns (uint256) {
        return uint256(
            keccak256(
                abi.encodePacked(
                    "QVAULT-WOTSC-MSG-V1",
                    chainId,
                    vault,
                    rootEpoch,
                    leafIndex,
                    randomizer,
                    counter,
                    actionHash
                )
            )
        );
    }

    struct SigMeta {
        uint32 leafIndex;
        bytes32 randomizer;
        uint32 counter;
    }

    /// @notice Recover the XMSS Merkle root from a WOTS+C-128 signature and Merkle authentication path.
    ///         Reverts if the 46 base-8 digits do not sum to `WOTS_TARGET_SUM` (200), enforcing the
    ///         antichain incomparability theorem and guaranteeing exactly 122 chain hash steps.
    function recoverRoot(
        uint256 chainId,
        address vault,
        bytes32 vaultSalt,
        uint32 rootEpoch,
        uint8 treeDepth,
        bytes32 actionHash,
        SigMeta memory meta,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof
    ) internal pure returns (bytes32) {
        if (wotsSig.length != WOTS_SIG_BYTES) {
            revert InvalidWotsCSignatureLength(wotsSig.length);
        }
        if (merkleProof.length != treeDepth) {
            revert InvalidMerkleProofLength(merkleProof.length, treeDepth);
        }
        if (uint256(meta.leafIndex) >= (uint256(1) << treeDepth)) {
            revert LeafIndexOutOfBounds(meta.leafIndex, treeDepth);
        }

        bytes32 domainSeed = treeDomainSeed(chainId, vaultSalt, rootEpoch);
        uint256 digest = messageDigest256(
            chainId,
            vault,
            rootEpoch,
            meta.leafIndex,
            meta.randomizer,
            meta.counter,
            actionHash
        );
        (bytes32 leafHash, uint256 digitSum) = _recoverLeafHash(domainSeed, digest, meta.leafIndex, wotsSig);
        if (digitSum != WOTS_TARGET_SUM) {
            revert InvalidTargetSum(digitSum, WOTS_TARGET_SUM);
        }
        return _ascendMerkle(domainSeed, leafHash, meta.leafIndex, treeDepth, merkleProof);
    }

    function _recoverLeafHash(
        bytes32 domainSeed,
        uint256 digest,
        uint32 leafIndex,
        bytes calldata wotsSig
    ) private pure returns (bytes32 leafHash, uint256 digitSum) {
        // Leaf buffer (773 bytes): 0x02(1) || domainSeed(32) || leafIndex(4) || pk[0..46](736)
        // Step buffer (55 bytes):  0x01(1) || domainSeed(32) || leafIndex(4) || chainIdx(1) || step(1) || x(16)
        assembly ("memory-safe") {
            let leafPtr := mload(0x40)
            let stepPtr := add(leafPtr, 800)
            mstore(0x40, add(stepPtr, 96))

            mstore8(leafPtr, 0x02)
            mstore(add(leafPtr, 1), domainSeed)
            mstore(add(leafPtr, 33), shl(224, leafIndex))

            mstore8(stepPtr, 0x01)
            mstore(add(stepPtr, 1), domainSeed)
            mstore(add(stepPtr, 33), shl(224, leafIndex))

            let sigBase := wotsSig.offset
            let pkWrite := add(leafPtr, 37)
            let xSlot := add(stepPtr, 39)
            let mask16 := 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000
            let d := digest

            for { let i := 0 } lt(i, 46) { i := add(i, 1) } {
                let digit := and(d, 7)
                d := shr(3, d)
                digitSum := add(digitSum, digit)

                let x := and(calldataload(add(sigBase, shl(4, i))), mask16)
                mstore8(add(stepPtr, 37), i)

                for { let step := digit } lt(step, 7) { step := add(step, 1) } {
                    mstore8(add(stepPtr, 38), step)
                    mstore(xSlot, x)
                    x := and(keccak256(stepPtr, 55), mask16)
                }

                mstore(add(pkWrite, shl(4, i)), x)
            }

            leafHash := keccak256(leafPtr, 773)
        }
    }

    function _ascendMerkle(
        bytes32 domainSeed,
        bytes32 leafHash,
        uint32 leafIndex,
        uint8 treeDepth,
        bytes32[] calldata merkleProof
    ) private pure returns (bytes32 current) {
        // Node buffer (102 bytes): 0x03(1) || domainSeed(32) || level(1) || parentIdx(4) || left(32) || right(32)
        current = leafHash;
        assembly ("memory-safe") {
            let nodePtr := mload(0x40)
            mstore(0x40, add(nodePtr, 128))
            mstore8(nodePtr, 0x03)
            mstore(add(nodePtr, 1), domainSeed)

            let idx := leafIndex
            let proofBase := merkleProof.offset

            for { let level := 0 } lt(level, treeDepth) { level := add(level, 1) } {
                let sibling := calldataload(add(proofBase, shl(5, level)))
                let parentIdx := shr(1, idx)

                mstore8(add(nodePtr, 33), level)
                mstore(add(nodePtr, 34), shl(224, parentIdx))

                switch and(idx, 1)
                case 0 {
                    mstore(add(nodePtr, 38), current)
                    mstore(add(nodePtr, 70), sibling)
                }
                default {
                    mstore(add(nodePtr, 38), sibling)
                    mstore(add(nodePtr, 70), current)
                }

                current := keccak256(nodePtr, 102)
                idx := parentIdx
            }
        }
    }
}
