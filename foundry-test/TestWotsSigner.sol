// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;

import "../contracts/WOTSPlus128.sol";

/// @notice Pure-Solidity depth-2 (4-leaf) WOTS+-128 + XMSS reference signer for Foundry fuzz tests.
library TestWotsSigner {
    uint8 internal constant DEPTH = 2;

    struct Depth2Tree {
        bytes32 seed;
        bytes32 domainSeed;
        bytes32[4] leaves;
        bytes32[2] level1;
        bytes32 root;
    }

    function buildTree(
        bytes32 seed,
        uint256 chainId,
        bytes32 vaultSalt,
        uint32 rootEpoch
    ) internal pure returns (Depth2Tree memory t) {
        t.seed = seed;
        t.domainSeed = WOTSPlus128.treeDomainSeed(chainId, vaultSalt, rootEpoch);
        for (uint32 leaf = 0; leaf < 4; ++leaf) {
            t.leaves[leaf] = _computeLeafHash(seed, t.domainSeed, leaf);
        }
        t.level1[0] = _nodeHash(t.domainSeed, 0, 0, t.leaves[0], t.leaves[1]);
        t.level1[1] = _nodeHash(t.domainSeed, 0, 1, t.leaves[2], t.leaves[3]);
        t.root = _nodeHash(t.domainSeed, 1, 0, t.level1[0], t.level1[1]);
    }

    function sign(
        Depth2Tree memory t,
        uint256 chainId,
        address vault,
        uint32 rootEpoch,
        uint32 leafIndex,
        bytes32 randomizer,
        bytes32 actionHash
    ) internal pure returns (bytes memory wotsSig, bytes32[] memory merkleProof) {
        require(leafIndex < 4, "leafIndex out of range for depth-2 test tree");

        bytes16 digest = WOTSPlus128.messageDigest128(
            chainId,
            vault,
            rootEpoch,
            leafIndex,
            randomizer,
            actionHash
        );
        wotsSig = _signWots(t.seed, t.domainSeed, leafIndex, digest);

        merkleProof = new bytes32[](2);
        merkleProof[0] = t.leaves[leafIndex ^ 1];
        merkleProof[1] = t.level1[(leafIndex >> 1) ^ 1];
    }

    function _signWots(
        bytes32 seed,
        bytes32 domainSeed,
        uint32 leafIndex,
        bytes16 digest
    ) private pure returns (bytes memory wotsSig) {
        uint128 dVal = uint128(digest);
        uint256 checksum = 0;
        for (uint256 i = 0; i < 32; ++i) {
            checksum += 15 - ((uint256(dVal) >> ((31 - i) * 4)) & 0xF);
        }

        wotsSig = new bytes(560);
        for (uint256 i = 0; i < 35; ++i) {
            uint256 digit = i < 32
                ? (uint256(dVal) >> ((31 - i) * 4)) & 0xF
                : (checksum >> ((2 - (i - 32)) * 4)) & 0xF;
            bytes16 x = _advanceChain(seed, domainSeed, leafIndex, uint8(i), digit);
            _writeBytes16(wotsSig, i * 16, x);
        }
    }

    function _advanceChain(
        bytes32 seed,
        bytes32 domainSeed,
        uint32 leafIndex,
        uint8 chainIdx,
        uint256 steps
    ) private pure returns (bytes16 x) {
        x = _secretKey(seed, leafIndex, chainIdx);
        for (uint256 step = 0; step < steps; ++step) {
            x = _chainStep(domainSeed, leafIndex, chainIdx, uint8(step), x);
        }
    }

    function _secretKey(bytes32 seed, uint32 leafIndex, uint8 chainIdx) private pure returns (bytes16) {
        return bytes16(keccak256(abi.encodePacked("QVAULT-TEST-SK", seed, leafIndex, chainIdx)));
    }

    function _chainStep(
        bytes32 domainSeed,
        uint32 leafIndex,
        uint8 chainIdx,
        uint8 step,
        bytes16 x
    ) private pure returns (bytes16) {
        return bytes16(keccak256(abi.encodePacked(uint8(0x01), domainSeed, leafIndex, chainIdx, step, x)));
    }

    function _computeLeafHash(
        bytes32 seed,
        bytes32 domainSeed,
        uint32 leafIndex
    ) private pure returns (bytes32) {
        bytes memory pks = new bytes(560);
        for (uint256 i = 0; i < 35; ++i) {
            bytes16 x = _secretKey(seed, leafIndex, uint8(i));
            for (uint256 step = 0; step < 15; ++step) {
                x = _chainStep(domainSeed, leafIndex, uint8(i), uint8(step), x);
            }
            _writeBytes16(pks, i * 16, x);
        }
        return keccak256(abi.encodePacked(uint8(0x02), domainSeed, leafIndex, pks));
    }

    function _nodeHash(
        bytes32 domainSeed,
        uint8 level,
        uint32 parentIdx,
        bytes32 left,
        bytes32 right
    ) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x03), domainSeed, level, parentIdx, left, right));
    }

    function _writeBytes16(bytes memory buf, uint256 offset, bytes16 val) private pure {
        assembly ("memory-safe") {
            let dst := add(add(buf, 32), offset)
            let existing := mload(dst)
            let mask16 := 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000
            mstore(dst, or(and(val, mask16), and(existing, not(mask16))))
        }
    }
}
