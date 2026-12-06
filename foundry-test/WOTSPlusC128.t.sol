// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;

import "./Vm.sol";
import "../contracts/WOTSPlusC128.sol";

contract WotsCHarness {
    function recoverRoot(
        uint256 chainId,
        address vault,
        bytes32 vaultSalt,
        uint32 rootEpoch,
        uint8 treeDepth,
        bytes32 actionHash,
        WOTSPlusC128.SigMeta calldata meta,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof
    ) external pure returns (bytes32) {
        return WOTSPlusC128.recoverRoot(
            chainId,
            vault,
            vaultSalt,
            rootEpoch,
            treeDepth,
            actionHash,
            meta,
            wotsSig,
            merkleProof
        );
    }
}

/// @notice Pure-Solidity depth-2 WOTS+C-128 (w=8, L=46, T=200) fuzz suite verifying
///         Lean-4-proven invariants directly against compiled `WOTSPlusC128.sol`.
contract WOTSPlusC128FuzzTest is TestBase {
    WotsCHarness internal harness;

    function setUp() public {
        harness = new WotsCHarness();
    }

    function _sk(bytes32 seed, uint32 leaf, uint8 i) private pure returns (bytes16) {
        return bytes16(keccak256(abi.encodePacked("WOTSC-TEST-SK", seed, leaf, i)));
    }

    function _step(bytes32 ds, uint32 leaf, uint8 i, uint8 s, bytes16 x) private pure returns (bytes16) {
        return bytes16(keccak256(abi.encodePacked(uint8(0x01), ds, leaf, i, s, x)));
    }

    function _write16(bytes memory buf, uint256 off, bytes16 v) private pure {
        assembly ("memory-safe") {
            let dst := add(add(buf, 32), off)
            let mask := 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000
            mstore(dst, or(and(v, mask), and(mload(dst), not(mask))))
        }
    }

    function _leafHash(bytes32 seed, bytes32 ds, uint32 leaf) private pure returns (bytes32) {
        bytes memory pks = new bytes(736);
        for (uint256 i = 0; i < 46; ++i) {
            bytes16 x = _sk(seed, leaf, uint8(i));
            for (uint8 s = 0; s < 7; ++s) {
                x = _step(ds, leaf, uint8(i), s, x);
            }
            _write16(pks, i * 16, x);
        }
        return keccak256(abi.encodePacked(uint8(0x02), ds, leaf, pks));
    }

    function _node(bytes32 ds, uint8 lvl, uint32 pIdx, bytes32 l, bytes32 r) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x03), ds, lvl, pIdx, l, r));
    }

    function _grindCounter(
        bytes32 rand,
        bytes32 actionHash
    ) private view returns (uint32 counter, uint256 digest) {
        for (uint32 c = 0; c < 50_000; ++c) {
            uint256 d = WOTSPlusC128.messageDigest256(block.chainid, address(this), 0, 0, rand, c, actionHash);
            uint256 tmp = d;
            uint256 sum = 0;
            for (uint256 i = 0; i < 46; ++i) {
                sum += tmp & 7;
                tmp >>= 3;
            }
            if (sum == 200) return (c, d);
        }
        revert("counter grind bound exceeded");
    }

    function _signLeaf0(bytes32 seed, bytes32 ds, uint256 digest) private pure returns (bytes memory sig) {
        sig = new bytes(736);
        uint256 d = digest;
        for (uint256 i = 0; i < 46; ++i) {
            uint256 digit = d & 7;
            d >>= 3;
            bytes16 x = _sk(seed, 0, uint8(i));
            for (uint256 s = 0; s < digit; ++s) {
                x = _step(ds, 0, uint8(i), uint8(s), x);
            }
            _write16(sig, i * 16, x);
        }
    }

    function _recover(
        bytes32 salt,
        bytes32 rand,
        uint32 counter,
        bytes32 actionHash,
        bytes memory sig,
        bytes32[] memory proof
    ) private view returns (bytes32) {
        return harness.recoverRoot(
            block.chainid,
            address(this),
            salt,
            0,
            2,
            actionHash,
            WOTSPlusC128.SigMeta(0, rand, counter),
            sig,
            proof
        );
    }

    bytes32 private constant TEST_SEED = keccak256("WOTSC-SEED");
    bytes32 private constant TEST_SALT = keccak256("WOTSC-SALT");
    bytes32 private constant TEST_RAND = keccak256("WOTSC-RAND");
    bytes32 private constant TEST_ACTION = keccak256("WOTSC-ACTION");

    function _buildDepth2Tree(
        bytes32 seed,
        bytes32 ds
    ) private pure returns (bytes32 root, bytes32[] memory proof) {
        bytes32 l0 = _leafHash(seed, ds, 0);
        bytes32 l1 = _leafHash(seed, ds, 1);
        bytes32 l2 = _leafHash(seed, ds, 2);
        bytes32 l3 = _leafHash(seed, ds, 3);
        bytes32 n0 = _node(ds, 0, 0, l0, l1);
        bytes32 n1 = _node(ds, 0, 1, l2, l3);
        root = _node(ds, 1, 0, n0, n1);
        proof = new bytes32[](2);
        proof[0] = l1;
        proof[1] = n1;
    }

    function test_WotsC_ValidRecoversExactRootAndTamperFails() public {
        bytes32 ds = WOTSPlusC128.treeDomainSeed(block.chainid, TEST_SALT, 0);
        (bytes32 root, bytes32[] memory proof) = _buildDepth2Tree(TEST_SEED, ds);
        (uint32 counter, uint256 digest) = _grindCounter(TEST_RAND, TEST_ACTION);
        bytes memory sig = _signLeaf0(TEST_SEED, ds, digest);

        assertEq(_recover(TEST_SALT, TEST_RAND, counter, TEST_ACTION, sig, proof), root, "WOTS+C-128 root mismatch");

        // Flipping 1 bit in signature MUST break root recovery
        sig[0] = bytes1(uint8(sig[0]) ^ 0x01);
        assertTrue(_recover(TEST_SALT, TEST_RAND, counter, TEST_ACTION, sig, proof) != root, "tampered sig matched root");
        sig[0] = bytes1(uint8(sig[0]) ^ 0x01);

        // Cross-domain non-replay: changing salt breaks root recovery
        assertTrue(
            _recover(keccak256("OTHER-SALT"), TEST_RAND, counter, TEST_ACTION, sig, proof) != root,
            "cross-salt matched root"
        );
    }

    function test_WotsC_StrictInputBoundsRevert() public {
        bytes32[] memory proof = new bytes32[](2);
        bytes memory validLenSig = new bytes(736);

        // Wrong signature length strictly reverts
        vm.expectRevert(abi.encodeWithSelector(WOTSPlusC128.InvalidWotsCSignatureLength.selector, uint256(735)));
        _recover(TEST_SALT, TEST_RAND, 0, TEST_ACTION, new bytes(735), proof);

        // Wrong Merkle proof length strictly reverts
        bytes32[] memory badProof = new bytes32[](1);
        vm.expectRevert(abi.encodeWithSelector(WOTSPlusC128.InvalidMerkleProofLength.selector, uint256(1), uint256(2)));
        _recover(TEST_SALT, TEST_RAND, 0, TEST_ACTION, validLenSig, badProof);

        // Leaf index out of bounds strictly reverts
        WOTSPlusC128.SigMeta memory badMeta = WOTSPlusC128.SigMeta(4, TEST_RAND, 0);
        vm.expectRevert(abi.encodeWithSelector(WOTSPlusC128.LeafIndexOutOfBounds.selector, uint32(4), uint8(2)));
        harness.recoverRoot(block.chainid, address(this), TEST_SALT, 0, 2, TEST_ACTION, badMeta, validLenSig, proof);
    }

    function testFuzz_WotsC_InvalidTargetSumReverts(bytes32 salt, bytes32 rand, uint32 badCounter, bytes32 action) public {
        uint256 d = WOTSPlusC128.messageDigest256(block.chainid, address(this), 0, 0, rand, badCounter, action);
        uint256 sum = 0;
        for (uint256 i = 0; i < 46; ++i) {
            sum += d & 7;
            d >>= 3;
        }
        vm.assume(sum != 200);

        bytes32[] memory proof = new bytes32[](2);
        vm.expectRevert(abi.encodeWithSelector(WOTSPlusC128.InvalidTargetSum.selector, sum, uint256(200)));
        _recover(salt, rand, badCounter, action, new bytes(736), proof);
    }
}
