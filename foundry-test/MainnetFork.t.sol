// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;

import "./Vm.sol";
import "./TestWotsSigner.sol";
import "../contracts/QVault.sol";
import "../contracts/QVaultFactory.sol";
import "../contracts/QVaultSafeGuard.sol";

interface ISafeProxyFactory {
    function createProxyWithNonce(
        address _singleton,
        bytes memory initializer,
        uint256 saltNonce
    ) external returns (address proxy);
}

interface ICanonicalSafe {
    function setup(
        address[] calldata _owners,
        uint256 _threshold,
        address to,
        bytes calldata data,
        address fallbackHandler,
        address paymentToken,
        uint256 payment,
        address payable paymentReceiver
    ) external;

    function setGuard(address guard) external;
    function nonce() external view returns (uint256);
    function VERSION() external view returns (string memory);

    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) external view returns (bytes32);

    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool success);
}

interface IEntryPointV07 {
    function getUserOpHash(QVault.PackedUserOperation calldata userOp) external view returns (bytes32);
    function handleOps(QVault.PackedUserOperation[] calldata ops, address payable beneficiary) external;
}

/// @notice Real Ethereum Mainnet fork integration suite verifying QVaultSafeGuard against canonical
///         deployed Safe v1.3.0 & Safe v1.4.1 singletons, and QVault against canonical ERC-4337 EntryPoint v0.7.
///         Run with: forge test --match-path foundry-test/MainnetFork.t.sol --fork-url https://ethereum-rpc.publicnode.com -vvv
contract MainnetForkIntegrationTest is TestBase {
    // Canonical Ethereum Mainnet addresses
    address internal constant SAFE_V130_SINGLETON = 0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552;
    address internal constant SAFE_V130_FACTORY   = 0xa6B71E26C5e0845f74c812102Ca7114b6a896AB2;
    address internal constant SAFE_V141_SINGLETON = 0x41675C099F32341bf84BFc5382aF534df5C7461a;
    address internal constant SAFE_V141_FACTORY   = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address internal constant ENTRYPOINT_V07      = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;

    uint256 internal constant OWNER_PK = 0xA11CE5AFE0000000000000000000000000000000000000000000000000000001;
    address internal constant RECIPIENT = 0x000000000000000000000000000000000000bEEF;
    address internal constant BENEFICIARY = 0x000000000000000000000000000000000000cafE;

    QVaultSafeGuard internal guard;
    QVaultFactory internal vaultFactory;

    function setUp() public {
        guard = new QVaultSafeGuard();
        vaultFactory = new QVaultFactory();
    }

    function test_Fork_RealSafeV130_QuantumHijackBlockedAndPQCoSignSucceeds() public {
        _runRealSafeForkSuite(SAFE_V130_FACTORY, SAFE_V130_SINGLETON, "1.3.0", 13001);
    }

    function test_Fork_RealSafeV141_QuantumHijackBlockedAndPQCoSignSucceeds() public {
        _runRealSafeForkSuite(SAFE_V141_FACTORY, SAFE_V141_SINGLETON, "1.4.1", 14101);
    }

    function test_Fork_RealERC4337EntryPointV07_HandleOps() public {
        assertTrue(ENTRYPOINT_V07.code.length > 0, "fork must have real EntryPoint v0.7");

        bytes32 salt = keccak256("QVAULT-MAINNET-FORK-4337");
        bytes32 seed = keccak256("QVAULT-4337-SEED");
        TestWotsSigner.Depth2Tree memory tree = TestWotsSigner.buildTree(seed, block.chainid, salt, 0);

        address vaultAddr = vaultFactory.deployVault(
            tree.root,
            TestWotsSigner.DEPTH,
            bytes32(0),
            0,
            bytes32(0),
            10 ether,
            1,
            2 days,
            ENTRYPOINT_V07,
            salt
        );
        QVault vault = QVault(payable(vaultAddr));
        vm.deal(vaultAddr, 2 ether);

        bytes memory callData = abi.encodeWithSelector(
            QVault.executeFromEntryPoint.selector,
            RECIPIENT,
            0.5 ether,
            bytes("")
        );
        QVault.PackedUserOperation memory op = _buildSignedUserOp(vaultAddr, tree, callData, 0);

        QVault.PackedUserOperation[] memory ops = new QVault.PackedUserOperation[](1);
        ops[0] = op;

        uint256 beforeBal = RECIPIENT.balance;
        IEntryPointV07(ENTRYPOINT_V07).handleOps(ops, payable(BENEFICIARY));

        assertEq(RECIPIENT.balance, beforeBal + 0.5 ether, "EntryPoint v0.7 ETH transfer failed");
        assertTrue(vault.isLeafUsed(0), "ERC-4337 leaf 0 not burned on real EntryPoint");

        // Replaying burned leaf 0 with nonce 1 MUST fail AA24 signature validation on real EntryPoint v0.7
        op.nonce = 1;
        ops[0] = op;
        vm.expectRevert();
        IEntryPointV07(ENTRYPOINT_V07).handleOps(ops, payable(BENEFICIARY));
    }

    function _buildSignedUserOp(
        address vaultAddr,
        TestWotsSigner.Depth2Tree memory tree,
        bytes memory callData,
        uint256 nonce
    ) internal view returns (QVault.PackedUserOperation memory op) {
        // accountGasLimits: verificationGasLimit (500_000) << 128 | callGasLimit (150_000)
        bytes32 gasLimits = bytes32((uint256(500_000) << 128) | uint256(150_000));
        // gasFees: maxPriorityFeePerGas (1 gwei) << 128 | maxFeePerGas (500 gwei)
        bytes32 gasFees = bytes32((uint256(1 gwei) << 128) | uint256(500 gwei));

        op = QVault.PackedUserOperation({
            sender: vaultAddr,
            nonce: nonce,
            initCode: "",
            callData: callData,
            accountGasLimits: gasLimits,
            preVerificationGas: 60_000,
            gasFees: gasFees,
            paymasterAndData: "",
            signature: ""
        });

        bytes32 userOpHash = IEntryPointV07(ENTRYPOINT_V07).getUserOpHash(op);
        bytes32 rand = keccak256(abi.encodePacked("RAND-4337", nonce));
        (bytes memory wotsSig, bytes32[] memory proof) = TestWotsSigner.sign(
            tree,
            block.chainid,
            vaultAddr,
            0,
            0,
            rand,
            userOpHash
        );
        op.signature = abi.encode(QVault.PQSignature(0, rand, wotsSig, proof));
    }

    function _runRealSafeForkSuite(
        address factoryAddr,
        address singletonAddr,
        string memory expectedVersion,
        uint256 saltNonce
    ) internal {
        assertTrue(singletonAddr.code.length > 0, "fork must have real Safe singleton");
        ICanonicalSafe safe = _deployRealSafe(factoryAddr, singletonAddr, saltNonce);
        assertEq(keccak256(bytes(safe.VERSION())), keccak256(bytes(expectedVersion)), "unexpected Safe VERSION()");
        vm.deal(address(safe), 5 ether);

        bytes32 salt = keccak256(abi.encodePacked("SAFE-FORK-SALT", saltNonce));
        bytes32 freezeSecret = keccak256(abi.encodePacked("SAFE-FREEZE", saltNonce));
        TestWotsSigner.Depth2Tree memory tree = TestWotsSigner.buildTree(
            keccak256(abi.encodePacked("SAFE-SEED", saltNonce)),
            block.chainid,
            salt,
            0
        );

        // 1. Configure QVaultSafeGuard & attach it via real ECDSA-signed Safe.execTransaction calls
        {
            bytes32 freezeCommit = guard.computeSafeFreezeCommitment(address(safe), salt, freezeSecret);
            bytes memory cfgData = abi.encodeWithSelector(
                QVaultSafeGuard.configureSafe.selector,
                tree.root,
                TestWotsSigner.DEPTH,
                salt,
                freezeCommit,
                1 ether,
                false
            );
            _execRealSafe(safe, address(guard), 0, cfgData, 0, false);
            _execRealSafe(safe, address(safe), 0, abi.encodeWithSelector(ICanonicalSafe.setGuard.selector, address(guard)), 0, false);
        }

        // 2. Quantum ECDSA compromise attacks MUST all revert on REAL Safe v1.3/v1.4:
        //    (a) Attacker with 100% of ECDSA keys tries setGuard(0)
        _execRealSafe(safe, address(safe), 0, abi.encodeWithSelector(ICanonicalSafe.setGuard.selector, address(0)), 0, true);

        //    (b) Attacker tries 0-value DELEGATECALL (below 1 ether threshold)
        _execRealSafe(safe, address(0x1234), 0, hex"deadbeef", 1, true);

        //    (c) Attacker tries draining 2 ether without PQ approval
        _execRealSafe(safe, RECIPIENT, 2 ether, "", 0, true);

        // 3. Valid WOTS+-128 + XMSS PQ pre-approval allows the exact Safe tx & nonce on REAL Safe!
        uint256 targetNonce = safe.nonce();
        _approveRealSafeTx(tree, address(safe), targetNonce, RECIPIENT, 2 ether);

        uint256 beforeBal = RECIPIENT.balance;
        _execRealSafe(safe, RECIPIENT, 2 ether, "", 0, false);
        assertEq(RECIPIENT.balance, beforeBal + 2 ether, "real Safe PQ-guarded ETH transfer failed");
        assertTrue(guard.isLeafUsed(address(safe), 0), "Safe Guard leaf 0 not burned");

        // 4. Hash-locked emergencyFreeze locks even below-threshold 1 wei txs on REAL Safe!
        guard.emergencyFreeze(address(safe), freezeSecret);
        _execRealSafe(safe, RECIPIENT, 1 wei, "", 0, true);
    }

    function _deployRealSafe(
        address factoryAddr,
        address singletonAddr,
        uint256 saltNonce
    ) internal returns (ICanonicalSafe) {
        address[] memory owners = new address[](1);
        owners[0] = vm.addr(OWNER_PK);
        bytes memory initData = abi.encodeWithSelector(
            ICanonicalSafe.setup.selector,
            owners,
            1,
            address(0),
            bytes(""),
            address(0),
            address(0),
            0,
            payable(address(0))
        );
        address proxy = ISafeProxyFactory(factoryAddr).createProxyWithNonce(singletonAddr, initData, saltNonce);
        return ICanonicalSafe(proxy);
    }

    struct SafeCall {
        address to;
        uint256 value;
        bytes data;
        uint8 operation;
    }

    function _signRealSafe(ICanonicalSafe safe, SafeCall memory c) internal view returns (bytes memory) {
        uint256 n = safe.nonce();
        bytes32 txHash = safe.getTransactionHash(
            c.to,
            c.value,
            c.data,
            c.operation,
            0,
            0,
            0,
            address(0),
            address(0),
            n
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_PK, txHash);
        return abi.encodePacked(r, s, v);
    }

    function _execRealSafe(
        ICanonicalSafe safe,
        address to,
        uint256 value,
        bytes memory data,
        uint8 operation,
        bool shouldRevert
    ) internal {
        SafeCall memory c = SafeCall(to, value, data, operation);
        bytes memory sig = _signRealSafe(safe, c);
        if (shouldRevert) {
            vm.expectRevert();
            safe.execTransaction(c.to, c.value, c.data, c.operation, 0, 0, 0, address(0), payable(address(0)), sig);
        } else {
            bool ok = safe.execTransaction(c.to, c.value, c.data, c.operation, 0, 0, 0, address(0), payable(address(0)), sig);
            assertTrue(ok, "real Safe execTransaction returned false");
        }
    }

    function _approveRealSafeTx(
        TestWotsSigner.Depth2Tree memory tree,
        address safeAddr,
        uint256 safeNonce,
        address to,
        uint256 value
    ) internal {
        bytes32 dataHash = keccak256("");
        bytes32 actionHash = guard.hashSafeTxAction(safeAddr, safeNonce, to, value, dataHash, SafeOperation.Call, 0);
        bytes32 rand = keccak256(abi.encodePacked("SAFE-FORK-RAND", safeAddr, safeNonce));
        (bytes memory wotsSig, bytes32[] memory proof) = TestWotsSigner.sign(
            tree,
            block.chainid,
            safeAddr,
            0,
            0,
            rand,
            actionHash
        );
        guard.approveSafeTx(
            safeAddr,
            safeNonce,
            to,
            value,
            dataHash,
            SafeOperation.Call,
            0,
            QVaultSafeGuard.PQSignature(0, rand, wotsSig, proof)
        );
    }
}
