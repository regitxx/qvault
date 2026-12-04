// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;

import "./Vm.sol";
import "./TestWotsSigner.sol";
import "../contracts/QVaultSafeGuard.sol";

/// @notice Minimal Safe v1.4/v1.5 mock replicating exact nonce++ before checkTransaction semantics.
contract MockSafe {
    uint256 public nonce;
    address public guard;
    address public moduleGuard;

    receive() external payable {}

    function configure(
        QVaultSafeGuard g,
        bytes32 root,
        uint8 depth,
        bytes32 salt,
        bytes32 freezeCommitment,
        uint256 minValueWei,
        bool guardAllCalls
    ) external {
        g.configureSafe(root, depth, salt, freezeCommitment, minValueWei, guardAllCalls);
        guard = address(g);
        moduleGuard = address(g);
    }

    function execTransaction(address to, uint256 value, bytes calldata data, SafeOperation operation) external {
        // Exact Safe.sol order: increment nonce BEFORE calling guard.checkTransaction
        nonce += 1;
        if (guard != address(0)) {
            ITransactionGuard(guard).checkTransaction(
                to,
                value,
                data,
                operation,
                0,
                0,
                0,
                address(0),
                payable(address(0)),
                "",
                msg.sender
            );
        }
        if (operation == SafeOperation.Call) {
            (bool ok, ) = to.call{value: value}(data);
            require(ok, "safe call failed");
        }
        if (guard != address(0)) {
            ITransactionGuard(guard).checkAfterExecution(bytes32(0), true);
        }
    }

    function execTransactionFromModule(
        address module,
        address to,
        uint256 value,
        bytes calldata data,
        SafeOperation operation
    ) external {
        bytes32 modHash;
        if (moduleGuard != address(0)) {
            modHash = IModuleGuard(moduleGuard).checkModuleTransaction(to, value, data, operation, module);
        }
        if (operation == SafeOperation.Call) {
            (bool ok, ) = to.call{value: value}(data);
            require(ok, "module call failed");
        }
        if (moduleGuard != address(0)) {
            IModuleGuard(moduleGuard).checkAfterModuleExecution(modHash, true);
        }
    }
}

contract QVaultSafeGuardFuzzTest is TestBase {
    QVaultSafeGuard internal guard;
    MockSafe internal safe;

    function setUp() public {
        guard = new QVaultSafeGuard();
        safe = new MockSafe();
        vm.deal(address(safe), 10 ether);
    }

    function test_ERC165Interfaces() public view {
        assertTrue(guard.supportsInterface(0xe6d7a83a), "ITransactionGuard missing");
        assertTrue(guard.supportsInterface(0x58401ed8), "IModuleGuard missing");
        assertTrue(guard.supportsInterface(0x01ffc9a7), "IERC165 missing");
        assertFalse(guard.supportsInterface(0xffffffff), "0xffffffff must be false");
    }

    // INV-10: Once configured, ECDSA owners cannot call configureSafe again to overwrite PQ root.
    function testFuzz_ConfigureSafePermanentLock(bytes32 root1, bytes32 root2, bytes32 salt) public {
        vm.assume(root1 != bytes32(0) && root2 != bytes32(0));
        safe.configure(guard, root1, 2, salt, bytes32(0), 1 ether, false);

        vm.prank(address(safe));
        vm.expectRevert(abi.encodeWithSelector(QVaultSafeGuard.AlreadyConfigured.selector, address(safe)));
        guard.configureSafe(root2, 2, salt, bytes32(0), 0, false);
    }

    // INV-11 & INV-12: Quantum ECDSA hijack attempts (setGuard(0), DELEGATECALL, high-value drain) all revert.
    function testFuzz_QuantumECDSAHijackBlocked(bytes32 seed, bytes32 salt, uint96 drainRaw) public {
        uint256 drainWei = 1 ether + (uint256(drainRaw) % 5 ether);
        TestWotsSigner.Depth2Tree memory tree = TestWotsSigner.buildTree(seed, block.chainid, salt, 0);
        safe.configure(guard, tree.root, TestWotsSigner.DEPTH, salt, bytes32(0), 1 ether, false);

        // 1. Self-call to remove guard (value == 0, below minValueWei) MUST still be blocked
        bytes memory detachCall = abi.encodeWithSignature("setGuard(address)", address(0));
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, detachCall, SafeOperation.Call);

        // 2. Arbitrary DelegateCall (value == 0, below minValueWei) MUST still be blocked
        vm.expectRevert();
        safe.execTransaction(address(0x1234), 0, hex"deadbeef", SafeOperation.DelegateCall);

        // 3. Value transfer >= minValueWei without PQ approval MUST be blocked
        vm.expectRevert();
        safe.execTransaction(address(0xBEEF), drainWei, "", SafeOperation.Call);
    }

    function _signSafeLeaf0(
        TestWotsSigner.Depth2Tree memory tree,
        bytes32 randomizer,
        bytes32 actionHash
    ) internal view returns (QVaultSafeGuard.PQSignature memory) {
        (bytes memory wotsSig, bytes32[] memory proof) = TestWotsSigner.sign(
            tree,
            block.chainid,
            address(safe),
            0,
            0,
            randomizer,
            actionHash
        );
        return QVaultSafeGuard.PQSignature(0, randomizer, wotsSig, proof);
    }

    function _approveSafeCall(
        TestWotsSigner.Depth2Tree memory tree,
        uint256 safeNonce,
        address recipient,
        uint256 amount,
        uint64 deadline,
        bytes32 randomizer
    ) internal {
        bytes32 dataHash = keccak256("");
        bytes32 actionHash = guard.hashSafeTxAction(
            address(safe),
            safeNonce,
            recipient,
            amount,
            dataHash,
            SafeOperation.Call,
            deadline
        );
        QVaultSafeGuard.PQSignature memory sig = _signSafeLeaf0(tree, randomizer, actionHash);
        guard.approveSafeTx(address(safe), safeNonce, recipient, amount, dataHash, SafeOperation.Call, deadline, sig);
    }

    function _approveModuleCall(
        TestWotsSigner.Depth2Tree memory tree,
        address module,
        address recipient,
        uint256 value,
        bytes32 randomizer
    ) internal {
        bytes32 dataHash = keccak256("");
        bytes32 modAction = guard.hashModuleTxAction(
            address(safe),
            0,
            module,
            recipient,
            value,
            dataHash,
            SafeOperation.Call,
            0
        );
        QVaultSafeGuard.PQSignature memory sig = _signSafeLeaf0(tree, randomizer, modAction);
        guard.approveModuleTx(address(safe), 0, module, recipient, value, dataHash, SafeOperation.Call, 0, sig);
    }

    function _rotateSafe(
        TestWotsSigner.Depth2Tree memory tree,
        bytes32 newRoot,
        bytes32 randomizer
    ) internal {
        bytes32 rotAction = keccak256(
            abi.encodePacked(
                "QVAULT-SAFE-ROTATE-V1",
                block.chainid,
                address(guard),
                address(safe),
                uint32(0),
                newRoot,
                uint8(10),
                bytes32(0),
                uint64(0)
            )
        );
        QVaultSafeGuard.PQSignature memory sig = _signSafeLeaf0(tree, randomizer, rotAction);
        guard.rotateRoot(address(safe), newRoot, 10, bytes32(0), 0, sig);
    }

    // INV-11: Valid PQ pre-approval passes exact Safe transaction & nonce, then burns approval.
    function testFuzz_ValidPQApprovalExecutesExactSafeTx(
        bytes32 seed,
        bytes32 salt,
        uint96 amountRaw,
        bytes32 randomizer
    ) public {
        uint256 amount = 1 ether + (uint256(amountRaw) % 4 ether);
        address recipient = address(0x000000000000000000000000000000000000bEEF);

        TestWotsSigner.Depth2Tree memory tree = TestWotsSigner.buildTree(seed, block.chainid, salt, 0);
        safe.configure(guard, tree.root, TestWotsSigner.DEPTH, salt, bytes32(0), 1 ether, true);

        _approveSafeCall(tree, safe.nonce(), recipient, amount, uint64(block.timestamp + 3600), randomizer);

        uint256 beforeBal = recipient.balance;
        safe.execTransaction(recipient, amount, "", SafeOperation.Call);
        assertEq(recipient.balance, beforeBal + amount, "Safe ETH transfer failed");
        assertTrue(guard.isLeafUsed(address(safe), 0), "Guard leaf 0 not burned");

        // Second execution without a new PQ approval MUST revert
        vm.expectRevert();
        safe.execTransaction(recipient, amount, "", SafeOperation.Call);
    }

    // INV-13: Safe v1.5 IModuleGuard blocks unapproved module calls and allows PQ-approved ones.
    function testFuzz_ModuleGuardEnforcesPQApproval(
        bytes32 seed,
        bytes32 salt,
        address module,
        uint96 valueRaw,
        bytes32 randomizer
    ) public {
        vm.assume(module != address(0));
        uint256 value = uint256(valueRaw) % 2 ether;
        address recipient = address(0x000000000000000000000000000000000000cafE);

        TestWotsSigner.Depth2Tree memory tree = TestWotsSigner.buildTree(seed, block.chainid, salt, 0);
        safe.configure(guard, tree.root, TestWotsSigner.DEPTH, salt, bytes32(0), 10 ether, false);

        // Unapproved module execution reverts
        vm.expectRevert();
        safe.execTransactionFromModule(module, recipient, value, "", SafeOperation.Call);

        _approveModuleCall(tree, module, recipient, value, randomizer);

        uint256 beforeBal = recipient.balance;
        safe.execTransactionFromModule(module, recipient, value, "", SafeOperation.Call);
        assertEq(recipient.balance, beforeBal + value, "module transfer failed");
        assertEq(guard.moduleNonce(address(safe)), 1, "moduleNonce did not increment");
    }

    // INV-14: Emergency freeze blocks ALL Safe transactions (even below minValueWei); PQ rotateRoot unfreezes.
    function testFuzz_SafeFreezeDominanceAndPQRotateUnfreeze(
        bytes32 seed,
        bytes32 salt,
        bytes32 freezeSecret,
        bytes32 wrongSecret,
        bytes32 newRoot,
        bytes32 randomizer
    ) public {
        vm.assume(freezeSecret != wrongSecret && newRoot != bytes32(0));
        TestWotsSigner.Depth2Tree memory tree = TestWotsSigner.buildTree(seed, block.chainid, salt, 0);
        {
            bytes32 freezeCommit = guard.computeSafeFreezeCommitment(address(safe), salt, freezeSecret);
            safe.configure(guard, tree.root, TestWotsSigner.DEPTH, salt, freezeCommit, 1 ether, false);
        }

        vm.expectRevert(QVaultSafeGuard.InvalidFreezeSecret.selector);
        guard.emergencyFreeze(address(safe), wrongSecret);

        guard.emergencyFreeze(address(safe), freezeSecret);

        // Even a tiny 1 wei transfer below minValueWei is blocked while frozen
        vm.expectRevert(abi.encodeWithSelector(QVaultSafeGuard.SafeIsFrozen.selector, address(safe)));
        safe.execTransaction(address(0xBEEF), 1 wei, "", SafeOperation.Call);

        _rotateSafe(tree, newRoot, randomizer);

        (bytes32 storedRoot, , , , uint32 epoch, , , , bool isFrozen) = guard.configs(address(safe));
        assertFalse(isFrozen, "Safe should be unfrozen after PQ rotateRoot");
        assertEq(storedRoot, newRoot, "newRoot not stored");
        assertEq(epoch, 1, "rootEpoch not incremented");
    }
}
