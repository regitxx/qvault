// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;

/// @title WOTSPlus128 — Compact Randomized Domain-Separated WOTS+-128 & XMSS Verifier
/// @notice Pure hash-based post-quantum signature verification on EVM using ONLY native keccak256.
///         Zero elliptic curves (secp256k1 never trusted), zero lattice assumptions.
///         Signature size: 560 bytes WOTS+-128 + 32-byte randomizer + (depth * 32) Merkle proof.
///         Uses a pre-hashed 32-byte `domainSeed` so every WOTS+ chain step F fits in 55 bytes
///         (2 EVM words / 1 Keccak-f[1600] permutation) and enables non-circular CREATE2 vaults.
library WOTSPlus128 {
    uint256 internal constant WOTS_LEN1 = 32; // 16 bytes = 32 nibbles (w = 16)
    uint256 internal constant WOTS_LEN2 = 3;  // max checksum = 32 * 15 = 480 < 16^3
    uint256 internal constant WOTS_LEN = 35;  // 35 chains * 16 bytes = 560 bytes
    uint256 internal constant WOTS_SIG_BYTES = 560;

    error InvalidWotsSignatureLength(uint256 actual);
    error InvalidMerkleProofLength(uint256 actual, uint256 expected);
    error LeafIndexOutOfBounds(uint32 leafIndex, uint8 treeDepth);

    /// @notice Compute the compact 32-byte tree domain seed binding (chainId, vaultSalt, rootEpoch).
    function treeDomainSeed(
        uint256 chainId,
        bytes32 vaultSalt,
        uint32 rootEpoch
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("QVAULT-TREE-V1", chainId, vaultSalt, rootEpoch));
    }

    /// @notice Compute the randomized 128-bit message digest bound to chain, vault address, epoch, and leaf.
    function messageDigest128(
        uint256 chainId,
        address vault,
        uint32 rootEpoch,
        uint32 leafIndex,
        bytes32 randomizer,
        bytes32 actionHash
    ) internal pure returns (bytes16) {
        return bytes16(
            keccak256(
                abi.encodePacked(
                    "QVAULT-MSG-V1",
                    chainId,
                    vault,
                    rootEpoch,
                    leafIndex,
                    randomizer,
                    actionHash
                )
            )
        );
    }

    /// @notice Recover the XMSS Merkle root from a compact WOTS+-128 signature and Merkle authentication path.
    function recoverRoot(
        uint256 chainId,
        address vault,
        bytes32 vaultSalt,
        uint32 rootEpoch,
        uint32 leafIndex,
        uint8 treeDepth,
        bytes32 randomizer,
        bytes32 actionHash,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof
    ) internal pure returns (bytes32) {
        if (wotsSig.length != WOTS_SIG_BYTES) {
            revert InvalidWotsSignatureLength(wotsSig.length);
        }
        if (merkleProof.length != treeDepth) {
            revert InvalidMerkleProofLength(merkleProof.length, treeDepth);
        }
        if (uint256(leafIndex) >= (uint256(1) << treeDepth)) {
            revert LeafIndexOutOfBounds(leafIndex, treeDepth);
        }

        bytes32 domainSeed = treeDomainSeed(chainId, vaultSalt, rootEpoch);
        bytes16 digest = messageDigest128(chainId, vault, rootEpoch, leafIndex, randomizer, actionHash);
        bytes32 leafHash = _recoverLeafHash(domainSeed, digest, leafIndex, wotsSig);
        return _ascendMerkle(domainSeed, leafHash, leafIndex, treeDepth, merkleProof);
    }

    function _recoverLeafHash(
        bytes32 domainSeed,
        bytes16 digest,
        uint32 leafIndex,
        bytes calldata wotsSig
    ) private pure returns (bytes32 leafHash) {
        uint256 checksum = 0;
        uint128 dVal = uint128(digest);
        unchecked {
            for (uint256 i = 0; i < 32; ++i) {
                uint256 nib = (uint256(dVal) >> ((31 - i) * 4)) & 0xF;
                checksum += (15 - nib);
            }
        }

        // Leaf buffer (597 bytes): 0x02(1) || domainSeed(32) || leafIndex(4) || pk[0..35](560)
        // Step buffer (55 bytes):  0x01(1) || domainSeed(32) || leafIndex(4) || chainIdx(1) || step(1) || x(16)
        assembly ("memory-safe") {
            let leafPtr := mload(0x40)
            let stepPtr := add(leafPtr, 640)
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

            for { let i := 0 } lt(i, 35) { i := add(i, 1) } {
                let digit := 0
                switch lt(i, 32)
                case 1 {
                    digit := and(shr(mul(sub(31, i), 4), dVal), 0xF)
                }
                default {
                    let csIdx := sub(i, 32)
                    digit := and(shr(mul(sub(2, csIdx), 4), checksum), 0xF)
                }

                let x := and(calldataload(add(sigBase, mul(i, 16))), mask16)
                mstore8(add(stepPtr, 37), i)

                for { let step := digit } lt(step, 15) { step := add(step, 1) } {
                    mstore8(add(stepPtr, 38), step)
                    mstore(xSlot, x)
                    x := and(keccak256(stepPtr, 55), mask16)
                }

                mstore(add(pkWrite, mul(i, 16)), x)
            }

            leafHash := keccak256(leafPtr, 597)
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
                let sibling := calldataload(add(proofBase, mul(level, 32)))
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
