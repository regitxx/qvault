// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;

import "./Vm.sol";
import "./TestWotsSigner.sol";
import "../contracts/WOTSPlus128.sol";
import "../contracts/QVault.sol";
import "../contracts/QVaultFactory.sol";

/// @notice External harness exposing WOTSPlus128 library calls with calldata parameters for fuzzing.
contract WotsHarness {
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
    ) external pure returns (bytes32) {
        return WOTSPlus128.recoverRoot(
            chainId,
            vault,
            vaultSalt,
            rootEpoch,
            leafIndex,
            treeDepth,
            randomizer,
            actionHash,
            wotsSig,
            merkleProof
        );
    }
}

contract QVaultFuzzTest is TestBase {
    WotsHarness internal harness;
    QVaultFactory internal factory;

    function setUp() public {
        harness = new WotsHarness();
        factory = new QVaultFactory();
    }

    // INV-01 & INV-02: Valid WOTS+-128 + XMSS signatures always recover exact root across fuzzed inputs.
    function testFuzz_WotsValidSignatureRecoversExactRoot(
        bytes32 seed,
        bytes32 vaultSalt,
        bytes32 actionHash,
        bytes32 randomizer,
        uint8 leafRaw
    ) public view {
        uint32 leafIndex = uint32(leafRaw % 4);
        TestWotsSigner.Depth2Tree memory tree = TestWotsSigner.buildTree(seed, block.chainid, vaultSalt, 0);
        (bytes memory sig, bytes32[] memory proof) = TestWotsSigner.sign(
            tree,
            block.chainid,
            address(this),
            0,
            leafIndex,
            randomizer,
            actionHash
        );

        bytes32 recovered = harness.recoverRoot(
            block.chainid,
            address(this),
            vaultSalt,
            0,
            leafIndex,
            TestWotsSigner.DEPTH,
            randomizer,
            actionHash,
            sig,
            proof
        );
        assertEq(recovered, tree.root, "recovered root mismatch");
    }

    // INV-03: Mutating actionHash or any bit in the 560-byte signature breaks root recovery.
    function testFuzz_WotsTamperingBreaksRecovery(
        bytes32 seed,
        bytes32 vaultSalt,
        bytes32 actionHash,
        bytes32 wrongActionHash,
        bytes32 randomizer,
        uint16 byteIdxRaw,
        uint8 xorMask
    ) public view {
        vm.assume(actionHash != wrongActionHash);
        vm.assume(xorMask != 0);

        TestWotsSigner.Depth2Tree memory tree = TestWotsSigner.buildTree(seed, block.chainid, vaultSalt, 0);
        (bytes memory sig, bytes32[] memory proof) = TestWotsSigner.sign(
            tree,
            block.chainid,
            address(this),
            0,
            0,
            randomizer,
            actionHash
        );

        bytes32 wrongMsgRoot = harness.recoverRoot(
            block.chainid,
            address(this),
            vaultSalt,
            0,
            0,
            TestWotsSigner.DEPTH,
            randomizer,
            wrongActionHash,
            sig,
            proof
        );
        assertTrue(wrongMsgRoot != tree.root, "wrong actionHash unexpectedly matched root");

        uint256 idx = uint256(byteIdxRaw) % 560;
        sig[idx] = bytes1(uint8(sig[idx]) ^ xorMask);
        bytes32 tamperedRoot = harness.recoverRoot(
            block.chainid,
            address(this),
            vaultSalt,
            0,
            0,
            TestWotsSigner.DEPTH,
            randomizer,
            actionHash,
            sig,
            proof
        );
        assertTrue(tamperedRoot != tree.root, "tampered signature unexpectedly matched root");
    }

    // INV-01: Malformed signature length, proof length, or leaf index strictly revert.
    function testFuzz_WotsMalformedInputsRevert(uint8 badProofLen, uint32 badLeafIndex) public {
        bytes32[] memory proof = new bytes32[](2);
        bytes memory shortSig = new bytes(559);
        vm.expectRevert(abi.encodeWithSelector(WOTSPlus128.InvalidWotsSignatureLength.selector, 559));
        harness.recoverRoot(block.chainid, address(this), bytes32(0), 0, 0, 2, bytes32(0), bytes32(0), shortSig, proof);

        uint8 proofLen = uint8(badProofLen % 12);
        vm.assume(proofLen != 2);
        bytes memory okSig = new bytes(560);
        bytes32[] memory badProof = new bytes32[](proofLen);
        vm.expectRevert(abi.encodeWithSelector(WOTSPlus128.InvalidMerkleProofLength.selector, proofLen, 2));
        harness.recoverRoot(block.chainid, address(this), bytes32(0), 0, 0, 2, bytes32(0), bytes32(0), okSig, badProof);

        vm.assume(badLeafIndex >= 4);
        vm.expectRevert(abi.encodeWithSelector(WOTSPlus128.LeafIndexOutOfBounds.selector, badLeafIndex, 2));
        harness.recoverRoot(block.chainid, address(this), bytes32(0), 0, badLeafIndex, 2, bytes32(0), bytes32(0), okSig, proof);
    }

    // INV-09: Counterfactual CREATE2 address prediction matches deployed vault address exactly.
    function testFuzz_FactoryCreate2DeterministicAddress(
        bytes32 xmssRoot,
        uint8 rawDepth,
        bytes32 salt
    ) public {
        vm.assume(xmssRoot != bytes32(0));
        uint8 depth = uint8(2 + (rawDepth % 15)); // 2..16

        address predicted = factory.computeVaultAddress(
            xmssRoot,
            depth,
            bytes32(0),
            0,
            bytes32(0),
            1 ether,
            1,
            2 days,
            address(0),
            salt
        );
        address deployed = factory.deployVault(
            xmssRoot,
            depth,
            bytes32(0),
            0,
            bytes32(0),
            1 ether,
            1,
            2 days,
            address(0),
            salt
        );
        assertEq(deployed, predicted, "CREATE2 predicted address mismatch");
        assertEq(QVault(payable(deployed)).vaultSalt(), salt, "vaultSalt mismatch");
    }

    // INV-04: Valid PQ execution transfers exact ETH, burns one-time leaf, and blocks replay.
    function testFuzz_ExecuteValidAndReplayBlocked(
        bytes32 seed,
        bytes32 salt,
        uint96 amountRaw,
        bytes32 randomizer
    ) public {
        uint256 amount = uint256(amountRaw) % 0.5 ether;
        address recipient = address(0x000000000000000000000000000000000000bEEF);

        TestWotsSigner.Depth2Tree memory tree = TestWotsSigner.buildTree(seed, block.chainid, salt, 0);
        QVault vault = QVault(
            payable(
                factory.deployVault(
                    tree.root,
                    TestWotsSigner.DEPTH,
                    bytes32(0),
                    0,
                    bytes32(0),
                    1 ether,
                    1,
                    2 days,
                    address(0),
                    salt
                )
            )
        );
        vm.deal(address(vault), 1 ether);

        uint64 deadline = uint64(block.timestamp + 3600);
        bytes32 intentHash = vault.hashExecuteIntent(recipient, amount, "", deadline);
        (bytes memory wotsSig, bytes32[] memory proof) = TestWotsSigner.sign(
            tree,
            block.chainid,
            address(vault),
            0,
            0,
            randomizer,
            intentHash
        );
        QVault.PQSignature memory sig = QVault.PQSignature({
            leafIndex: 0,
            randomizer: randomizer,
            wotsSig: wotsSig,
            merkleProof: proof
        });

        uint256 beforeBal = recipient.balance;
        vault.execute(recipient, amount, "", deadline, bytes32(0), sig);

        assertEq(recipient.balance, beforeBal + amount, "recipient did not receive exact ETH");
        assertTrue(vault.isLeafUsed(0), "leaf 0 not burned");
        assertEq(vault.remainingLeaves(), 3, "remainingLeaves wrong");

        vm.expectRevert(abi.encodeWithSelector(QVault.LeafAlreadyUsed.selector, 0));
        vault.execute(recipient, amount, "", deadline, bytes32(0), sig);
    }

    // INV-05: Commit-reveal enforces high-value requirement, min delay, and expiry window.
    function testFuzz_CommitRevealTimingEnforced(
        bytes32 seed,
        bytes32 salt,
        bytes32 commitSalt,
        bytes32 randomizer
    ) public {
        vm.assume(commitSalt != bytes32(0));
        address recipient = address(0x000000000000000000000000000000000000cafE);

        TestWotsSigner.Depth2Tree memory tree = TestWotsSigner.buildTree(seed, block.chainid, salt, 0);
        QVault vault = QVault(
            payable(
                factory.deployVault(
                    tree.root,
                    TestWotsSigner.DEPTH,
                    bytes32(0),
                    0,
                    bytes32(0),
                    0.1 ether,
                    2,
                    2 days,
                    address(0),
                    salt
                )
            )
        );
        vm.deal(address(vault), 1 ether);

        bytes32 intentHash = vault.hashExecuteIntent(recipient, 0.2 ether, "", 0);
        (bytes memory wotsSig, bytes32[] memory proof) = TestWotsSigner.sign(
            tree,
            block.chainid,
            address(vault),
            0,
            0,
            randomizer,
            intentHash
        );
        QVault.PQSignature memory sig = QVault.PQSignature(0, randomizer, wotsSig, proof);

        // Missing commitSalt reverts
        vm.expectRevert(abi.encodeWithSelector(QVault.CommitRequiredForHighValue.selector, 0.2 ether, 0.1 ether));
        vault.execute(recipient, 0.2 ether, "", 0, bytes32(0), sig);

        // Commit in current block, attempt immediately -> CommitmentTooFresh
        bytes32 commitment = vault.computeCommitment(intentHash, commitSalt);
        uint256 startBlock = block.number;
        vault.commitIntent(commitment);
        vm.expectRevert(abi.encodeWithSelector(QVault.CommitmentTooFresh.selector, startBlock, startBlock + 2));
        vault.execute(recipient, 0.2 ether, "", 0, commitSalt, sig);

        // Advance 2 blocks -> succeeds
        vm.roll(startBlock + 2);
        vault.execute(recipient, 0.2 ether, "", 0, commitSalt, sig);
        assertEq(vault.intentCommits(commitment), 0, "commitment not deleted after consume");
    }

    // INV-06 & INV-07: Emergency freeze locks all spending; cold recovery timelock restores access.
    function testFuzz_EmergencyFreezeAndRecoveryTimelock(
        bytes32 seed,
        bytes32 recSeed,
        bytes32 salt,
        bytes32 freezeSecret,
        bytes32 wrongSecret,
        bytes32 randomizer
    ) public {
        vm.assume(freezeSecret != wrongSecret);
        TestWotsSigner.Depth2Tree memory spendTree = TestWotsSigner.buildTree(seed, block.chainid, salt, 0);
        TestWotsSigner.Depth2Tree memory recTree = TestWotsSigner.buildTree(recSeed, block.chainid, salt, 1_000_000);
        bytes32 freezeCommitment = keccak256(abi.encodePacked("QVAULT-FREEZE-V1", block.chainid, salt, freezeSecret));

        QVault vault = QVault(
            payable(
                factory.deployVault(
                    spendTree.root,
                    TestWotsSigner.DEPTH,
                    recTree.root,
                    TestWotsSigner.DEPTH,
                    freezeCommitment,
                    1 ether,
                    1,
                    1 days,
                    address(0),
                    salt
                )
            )
        );

        vm.expectRevert(QVault.InvalidFreezeSecret.selector);
        vault.emergencyFreeze(wrongSecret);

        vault.emergencyFreeze(freezeSecret);
        assertTrue(vault.frozen(), "vault should be frozen");

        vm.expectRevert(QVault.VaultIsFrozen.selector);
        vault.commitIntent(bytes32(uint256(1)));

        // Cold recovery using separate offline recovery XMSS tree (epoch 1_000_000)
        bytes32 freshRoot = keccak256(abi.encodePacked("NEW-ROOT", seed));
        bytes32 recAction = keccak256(
            abi.encodePacked("QVAULT-RECOVER-V1", block.chainid, address(vault), uint32(1_000_000), freshRoot, uint8(10), bytes32(0))
        );
        (bytes memory recWots, bytes32[] memory recProof) = TestWotsSigner.sign(
            recTree,
            block.chainid,
            address(vault),
            1_000_000,
            0,
            randomizer,
            recAction
        );
        vault.initiateRecovery(freshRoot, 10, bytes32(0), QVault.PQSignature(0, randomizer, recWots, recProof));

        // Finalizing before timelock reverts
        uint64 readyAt = uint64(block.timestamp) + 1 days;
        vm.expectRevert(abi.encodeWithSelector(QVault.RecoveryNotReady.selector, uint64(block.timestamp), readyAt));
        vault.finalizeRecovery();

        vm.warp(readyAt);
        vault.finalizeRecovery();
        assertFalse(vault.frozen(), "vault should be unfrozen after recovery");
        assertEq(vault.xmssRoot(), freshRoot, "xmssRoot not updated");
        assertEq(vault.rootEpoch(), 1, "rootEpoch not incremented");
    }

    // INV-08: ERC-4337 validateUserOp & EntryPoint execution strictly enforce EntryPoint caller.
    function testFuzz_ERC4337EntryPointIsolation(
        bytes32 seed,
        bytes32 salt,
        address caller,
        bytes32 userOpHash,
        bytes32 randomizer
    ) public {
        address ep = address(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
        vm.assume(caller != ep);

        TestWotsSigner.Depth2Tree memory tree = TestWotsSigner.buildTree(seed, block.chainid, salt, 0);
        QVault vault = QVault(
            payable(
                factory.deployVault(
                    tree.root,
                    TestWotsSigner.DEPTH,
                    bytes32(0),
                    0,
                    bytes32(0),
                    1 ether,
                    1,
                    2 days,
                    ep,
                    salt
                )
            )
        );
        vm.deal(address(vault), 0.1 ether);

        (bytes memory wotsSig, bytes32[] memory proof) = TestWotsSigner.sign(
            tree,
            block.chainid,
            address(vault),
            0,
            0,
            randomizer,
            userOpHash
        );
        QVault.PackedUserOperation memory op = QVault.PackedUserOperation({
            sender: address(vault),
            nonce: 0,
            initCode: "",
            callData: "",
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: abi.encode(QVault.PQSignature(0, randomizer, wotsSig, proof))
        });

        vm.prank(caller);
        vm.expectRevert(QVault.OnlyEntryPoint.selector);
        vault.validateUserOp(op, userOpHash, 0);

        uint256 epBefore = ep.balance;
        vm.prank(ep);
        uint256 validation = vault.validateUserOp(op, userOpHash, 0.01 ether);
        assertEq(validation, 0, "valid ERC-4337 UserOp rejected");
        assertTrue(vault.isLeafUsed(0), "ERC-4337 leaf not burned");
        assertEq(ep.balance, epBefore + 0.01 ether, "missingAccountFunds not prefunded");
    }
}
