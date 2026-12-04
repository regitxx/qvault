// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;

import "./WOTSPlus128.sol";

/// @notice Safe{Wallet} call operation enum (matches `@safe-global/safe-smart-account` `Enum.Operation`).
enum SafeOperation {
    Call,
    DelegateCall
}

/// @notice Standard ERC-165 interface detection.
interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @notice Canonical Safe{Wallet} v1.3 / v1.4 / v1.5 Transaction Guard interface (`interfaceId == 0xe6d7a83a`).
interface ITransactionGuard {
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        SafeOperation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures,
        address msgSender
    ) external;

    function checkAfterExecution(bytes32 hash, bool success) external;
}

/// @notice Canonical Safe{Wallet} v1.5 Module Guard interface (`interfaceId == 0x58401ed8`).
interface IModuleGuard {
    function checkModuleTransaction(
        address to,
        uint256 value,
        bytes memory data,
        SafeOperation operation,
        address module
    ) external returns (bytes32 moduleTxHash);

    function checkAfterModuleExecution(bytes32 txHash, bool success) external;
}

/// @notice Minimal interface to read the Safe's current execution nonce.
interface ISafeNonce {
    function nonce() external view returns (uint256);
}

/// @title QVaultSafeGuard — Drop-In Post-Quantum Transaction & Module Guard for Safe{Wallet}
/// @notice Multi-Safe singleton guard that bolts pure-Keccak WOTS+-128 + XMSS post-quantum
///         co-signing onto ANY existing Safe{Wallet} (v1.3 / v1.4 / v1.5) WITHOUT migrating funds:
///           1. Zero elliptic-curve trust for the quantum layer; zero lattice assumptions.
///           2. Blocks ALL Safe admin self-calls (`setGuard`, `enableModule`, `swapOwner`,
///              `setFallbackHandler`), ALL `DELEGATECALL`s, and value/call transactions unless
///              pre-approved by a valid one-time WOTS+-128 + XMSS signature.
///           3. Once configured via `configureSafe`, ECDSA signers CANNOT overwrite the PQ root
///              or weaken policy — even if 100% of Safe ECDSA keys are broken by Shor's algorithm.
///           4. Compatible with unmodified Safe{Wallet} UI (`app.safe.global`) via `approveSafeTx`.
///           5. Includes hash-locked `emergencyFreeze` (~48k gas kill switch) and PQ `rotateRoot`.
contract QVaultSafeGuard is IERC165, ITransactionGuard, IModuleGuard {
    struct PQSignature {
        uint32 leafIndex;
        bytes32 randomizer;
        bytes wotsSig;          // 560 bytes (35 * 16 bytes)
        bytes32[] merkleProof;  // treeDepth * 32 bytes
    }

    struct SafeConfig {
        bytes32 xmssRoot;
        bytes32 vaultSalt;
        bytes32 freezeCommitment;
        uint256 minValueWei;
        uint32 rootEpoch;
        uint32 usedLeafCount;
        uint8 treeDepth;
        bool guardAllCalls;
        bool frozen;
    }

    // Per-Safe post-quantum configuration (permissionless singleton supports unlimited Safes)
    mapping(address => SafeConfig) public configs;
    // safe => epoch => wordIndex => 256-bit burned leaf bitmap
    mapping(address => mapping(uint32 => mapping(uint256 => uint256))) public usedLeafBitmap;
    // safe => txKey => approval deadline (type(uint64).max = no deadline, 0 = unapproved)
    mapping(address => mapping(bytes32 => uint64)) public approvedSafeTx;
    // safe => sequential module execution nonce (for Safe v1.5 IModuleGuard)
    mapping(address => uint256) public moduleNonce;
    // safe => moduleTxKey => approval deadline
    mapping(address => mapping(bytes32 => uint64)) public approvedModuleTx;

    event SafeConfigured(
        address indexed safe,
        bytes32 indexed xmssRoot,
        uint8 treeDepth,
        bytes32 vaultSalt,
        uint256 minValueWei,
        bool guardAllCalls
    );
    event SafeTxApproved(
        address indexed safe,
        uint32 indexed rootEpoch,
        uint32 indexed leafIndex,
        uint256 safeNonce,
        bytes32 txKey
    );
    event SafeTxVerified(address indexed safe, uint256 indexed safeNonce, bytes32 indexed txKey);
    event ModuleTxApproved(
        address indexed safe,
        uint32 indexed rootEpoch,
        uint32 indexed leafIndex,
        uint256 modNonce,
        bytes32 modKey
    );
    event ModuleTxVerified(address indexed safe, uint256 indexed modNonce, bytes32 indexed modKey);
    event SafeEmergencyFrozen(address indexed safe, address indexed caller);
    event SafeRootRotated(address indexed safe, uint32 indexed newEpoch, bytes32 indexed newRoot, uint8 newDepth);
    event SafePolicyUpdated(address indexed safe, uint256 newMinValueWei, bool newGuardAllCalls);

    error AlreadyConfigured(address safe);
    error SafeNotConfigured(address safe);
    error SafeIsFrozen(address safe);
    error InvalidRoot();
    error InvalidTreeDepth(uint8 depth);
    error LeafAlreadyUsed(uint32 leafIndex);
    error InvalidPQSignature();
    error InvalidSafeNonce();
    error MissingPQApproval(address safe, uint256 txNonce, bytes32 txKey);
    error MissingModulePQApproval(address safe, uint256 modNonce, bytes32 modKey);
    error ApprovalExpired(uint64 deadline, uint256 nowTs);
    error InvalidFreezeSecret();

    /// @notice ERC-165 interface support for Safe v1.3/v1.4/v1.5 TransactionGuard (`0xe6d7a83a`)
    ///         and Safe v1.5 ModuleGuard (`0x58401ed8`).
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return
            interfaceId == type(ITransactionGuard).interfaceId ||
            interfaceId == type(IModuleGuard).interfaceId ||
            interfaceId == type(IERC165).interfaceId;
    }

    /// @notice One-time initialization called BY the Safe (`msg.sender == safe`) before or alongside `setGuard`.
    ///         Cannot be overwritten once set — future updates require a valid WOTS+-128 + XMSS signature.
    function configureSafe(
        bytes32 _xmssRoot,
        uint8 _treeDepth,
        bytes32 _vaultSalt,
        bytes32 _freezeCommitment,
        uint256 _minValueWei,
        bool _guardAllCalls
    ) external {
        address safe = msg.sender;
        if (configs[safe].xmssRoot != bytes32(0)) revert AlreadyConfigured(safe);
        if (_xmssRoot == bytes32(0)) revert InvalidRoot();
        if (_treeDepth < 2 || _treeDepth > 16) revert InvalidTreeDepth(_treeDepth);

        configs[safe] = SafeConfig({
            xmssRoot: _xmssRoot,
            vaultSalt: _vaultSalt,
            freezeCommitment: _freezeCommitment,
            minValueWei: _minValueWei,
            rootEpoch: 0,
            usedLeafCount: 0,
            treeDepth: _treeDepth,
            guardAllCalls: _guardAllCalls,
            frozen: false
        });

        emit SafeConfigured(safe, _xmssRoot, _treeDepth, _vaultSalt, _minValueWei, _guardAllCalls);
    }

    /// @notice Check whether a one-time leaf index has been burned for a Safe's current epoch.
    function isLeafUsed(address safe, uint32 leafIndex) public view returns (bool) {
        uint256 word = usedLeafBitmap[safe][configs[safe].rootEpoch][leafIndex >> 8];
        return (word & (uint256(1) << (leafIndex & 0xFF))) != 0;
    }

    /// @notice Remaining one-time PQ approvals left in a Safe's current XMSS epoch.
    function remainingLeaves(address safe) external view returns (uint32) {
        SafeConfig storage cfg = configs[safe];
        if (cfg.xmssRoot == bytes32(0)) return 0;
        uint32 total = uint32(1) << cfg.treeDepth;
        return total > cfg.usedLeafCount ? total - cfg.usedLeafCount : 0;
    }

    /// @notice Canonical Safe transaction binding key consumed during `checkTransaction`.
    function computeSafeTxKey(
        address safe,
        uint32 rootEpoch,
        uint256 safeNonce,
        address to,
        uint256 value,
        bytes32 dataHash,
        SafeOperation operation
    ) public view returns (bytes32) {
        bytes memory p = abi.encodePacked("QVAULT-SAFE-KEY-V1", block.chainid, address(this), safe, rootEpoch);
        return keccak256(abi.encodePacked(p, safeNonce, to, value, dataHash, uint8(operation)));
    }

    /// @notice Canonical action hash signed with WOTS+-128 + XMSS to authorize a Safe `execTransaction`.
    function hashSafeTxAction(
        address safe,
        uint256 safeNonce,
        address to,
        uint256 value,
        bytes32 dataHash,
        SafeOperation operation,
        uint64 deadline
    ) public view returns (bytes32) {
        bytes memory p = abi.encodePacked("QVAULT-SAFE-TX-V1", block.chainid, address(this), safe, configs[safe].rootEpoch);
        return keccak256(abi.encodePacked(p, safeNonce, to, value, dataHash, uint8(operation), deadline));
    }

    /// @notice Canonical action hash signed with WOTS+-128 + XMSS to authorize a Safe v1.5 module call.
    function hashModuleTxAction(
        address safe,
        uint256 modNonce,
        address module,
        address to,
        uint256 value,
        bytes32 dataHash,
        SafeOperation operation,
        uint64 deadline
    ) public view returns (bytes32) {
        bytes memory p = abi.encodePacked(
            "QVAULT-SAFE-MOD-V1", block.chainid, address(this), safe, configs[safe].rootEpoch, modNonce
        );
        return keccak256(abi.encodePacked(p, module, to, value, dataHash, uint8(operation), deadline));
    }

    /// @notice Compute the hash-locked freeze commitment for a specific Safe.
    function computeSafeFreezeCommitment(
        address safe,
        bytes32 vaultSalt,
        bytes32 freezeSecret
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "QVAULT-SAFE-FREEZE-V1",
                block.chainid,
                address(this),
                safe,
                vaultSalt,
                freezeSecret
            )
        );
    }

    /// @notice Pre-approve a specific Safe transaction using a one-time WOTS+-128 + XMSS signature.
    ///         Accepts `dataHash = keccak256(data)` so large MultiSend batches cost constant calldata gas.
    function approveSafeTx(
        address safe,
        uint256 safeNonce,
        address to,
        uint256 value,
        bytes32 dataHash,
        SafeOperation operation,
        uint64 deadline,
        PQSignature calldata sig
    ) external returns (bytes32 txKey) {
        SafeConfig storage cfg = configs[safe];
        if (cfg.xmssRoot == bytes32(0)) revert SafeNotConfigured(safe);
        if (cfg.frozen) revert SafeIsFrozen(safe);
        if (deadline != 0 && block.timestamp > deadline) revert ApprovalExpired(deadline, block.timestamp);

        bytes32 actionHash = hashSafeTxAction(safe, safeNonce, to, value, dataHash, operation, deadline);
        _verifyAndBurnLeaf(safe, cfg, actionHash, sig);

        txKey = computeSafeTxKey(safe, cfg.rootEpoch, safeNonce, to, value, dataHash, operation);
        approvedSafeTx[safe][txKey] = deadline == 0 ? type(uint64).max : deadline;

        emit SafeTxApproved(safe, cfg.rootEpoch, sig.leafIndex, safeNonce, txKey);
    }

    /// @notice Pre-approve a specific Safe v1.5 module transaction using a one-time PQ signature.
    function approveModuleTx(
        address safe,
        uint256 modNonce,
        address module,
        address to,
        uint256 value,
        bytes32 dataHash,
        SafeOperation operation,
        uint64 deadline,
        PQSignature calldata sig
    ) external returns (bytes32 modKey) {
        bytes32 actionHash;
        (actionHash, modKey) = _computeModuleHashes(
            safe, modNonce, module, to, value, dataHash, operation, deadline
        );
        _finalizeModuleApproval(safe, modNonce, deadline, actionHash, modKey, sig);
    }

    function _finalizeModuleApproval(
        address safe,
        uint256 modNonce,
        uint64 deadline,
        bytes32 actionHash,
        bytes32 modKey,
        PQSignature calldata sig
    ) internal {
        SafeConfig storage cfg = configs[safe];
        if (cfg.xmssRoot == bytes32(0)) revert SafeNotConfigured(safe);
        if (cfg.frozen) revert SafeIsFrozen(safe);
        if (deadline != 0 && block.timestamp > deadline) revert ApprovalExpired(deadline, block.timestamp);

        _verifyAndBurnLeaf(safe, cfg, actionHash, sig);
        approvedModuleTx[safe][modKey] = deadline == 0 ? type(uint64).max : deadline;

        emit ModuleTxApproved(safe, cfg.rootEpoch, sig.leafIndex, modNonce, modKey);
    }

    function _computeModuleHashes(
        address safe,
        uint256 modNonce,
        address module,
        address to,
        uint256 value,
        bytes32 dataHash,
        SafeOperation operation,
        uint64 deadline
    ) internal view returns (bytes32 actionHash, bytes32 modKey) {
        uint32 epoch = configs[safe].rootEpoch;
        bytes memory tail = abi.encodePacked(module, to, value, dataHash, uint8(operation));
        actionHash = keccak256(
            abi.encodePacked("QVAULT-SAFE-MOD-V1", block.chainid, address(this), safe, epoch, modNonce, tail, deadline)
        );
        modKey = keccak256(
            abi.encodePacked("QVAULT-SAFE-MODKEY-V1", block.chainid, address(this), safe, epoch, modNonce, tail)
        );
    }

    /// @notice Called automatically by Safe.execTransaction BEFORE executing the target call.
    ///         Safe increments `nonce` BEFORE calling `checkTransaction`, so the executing
    ///         transaction's nonce is `ISafeNonce(msg.sender).nonce() - 1`.
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        SafeOperation operation,
        uint256,
        uint256,
        uint256,
        address,
        address payable,
        bytes memory,
        address
    ) external override {
        _checkSafeTransaction(msg.sender, to, value, keccak256(data), operation);
    }

    function _checkSafeTransaction(
        address safe,
        address to,
        uint256 value,
        bytes32 dataHash,
        SafeOperation operation
    ) internal {
        SafeConfig storage cfg = configs[safe];
        if (cfg.xmssRoot == bytes32(0)) revert SafeNotConfigured(safe);
        if (cfg.frozen) revert SafeIsFrozen(safe);

        bool mustGuard =
            cfg.guardAllCalls ||
            to == safe ||
            operation == SafeOperation.DelegateCall ||
            value >= cfg.minValueWei;
        if (!mustGuard) return;

        uint256 currentNonce = ISafeNonce(safe).nonce();
        if (currentNonce == 0) revert InvalidSafeNonce();
        uint256 txNonce = currentNonce - 1;

        bytes32 txKey = computeSafeTxKey(safe, cfg.rootEpoch, txNonce, to, value, dataHash, operation);
        uint64 exp = approvedSafeTx[safe][txKey];
        if (exp == 0) revert MissingPQApproval(safe, txNonce, txKey);
        if (exp != type(uint64).max && block.timestamp > exp) {
            revert ApprovalExpired(exp, block.timestamp);
        }

        delete approvedSafeTx[safe][txKey];
        emit SafeTxVerified(safe, txNonce, txKey);
    }

    /// @notice Post-execution hook required by Safe `ITransactionGuard`.
    function checkAfterExecution(bytes32, bool) external pure override {}

    /// @notice Called automatically by Safe v1.5 `execTransactionFromModule` BEFORE execution.
    function checkModuleTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        SafeOperation operation,
        address module
    ) external override returns (bytes32 modKey) {
        address safe = msg.sender;
        SafeConfig storage cfg = configs[safe];
        if (cfg.xmssRoot == bytes32(0)) revert SafeNotConfigured(safe);
        if (cfg.frozen) revert SafeIsFrozen(safe);

        uint256 modNonce = moduleNonce[safe];
        bytes memory tail = abi.encodePacked(module, to, value, keccak256(data), uint8(operation));
        modKey = keccak256(
            abi.encodePacked("QVAULT-SAFE-MODKEY-V1", block.chainid, address(this), safe, cfg.rootEpoch, modNonce, tail)
        );
        uint64 exp = approvedModuleTx[safe][modKey];
        if (exp == 0) revert MissingModulePQApproval(safe, modNonce, modKey);
        if (exp != type(uint64).max && block.timestamp > exp) {
            revert ApprovalExpired(exp, block.timestamp);
        }

        delete approvedModuleTx[safe][modKey];
        unchecked {
            moduleNonce[safe] = modNonce + 1;
        }
        emit ModuleTxVerified(safe, modNonce, modKey);
    }

    /// @notice Post-execution hook required by Safe v1.5 `IModuleGuard`.
    function checkAfterModuleExecution(bytes32, bool) external pure override {}

    /// @notice Hash-locked emergency panic switch: locks ALL Safe transactions immediately.
    function emergencyFreeze(address safe, bytes32 freezeSecret) external {
        SafeConfig storage cfg = configs[safe];
        if (cfg.xmssRoot == bytes32(0)) revert SafeNotConfigured(safe);
        if (cfg.freezeCommitment == bytes32(0)) revert InvalidFreezeSecret();
        if (computeSafeFreezeCommitment(safe, cfg.vaultSalt, freezeSecret) != cfg.freezeCommitment) {
            revert InvalidFreezeSecret();
        }
        cfg.frozen = true;
        emit SafeEmergencyFrozen(safe, msg.sender);
    }

    /// @notice Rotate a Safe's XMSS root to a fresh epoch (and unfreeze if frozen) purely via PQ signature.
    function rotateRoot(
        address safe,
        bytes32 newRoot,
        uint8 newDepth,
        bytes32 newFreezeCommitment,
        uint64 deadline,
        PQSignature calldata sig
    ) external {
        SafeConfig storage cfg = configs[safe];
        if (cfg.xmssRoot == bytes32(0)) revert SafeNotConfigured(safe);
        if (newRoot == bytes32(0)) revert InvalidRoot();
        if (newDepth < 2 || newDepth > 16) revert InvalidTreeDepth(newDepth);
        if (deadline != 0 && block.timestamp > deadline) revert ApprovalExpired(deadline, block.timestamp);

        bytes32 actionHash = keccak256(
            abi.encodePacked(
                "QVAULT-SAFE-ROTATE-V1",
                block.chainid,
                address(this),
                safe,
                cfg.rootEpoch,
                newRoot,
                newDepth,
                newFreezeCommitment,
                deadline
            )
        );
        _verifyAndBurnLeaf(safe, cfg, actionHash, sig);

        unchecked {
            cfg.rootEpoch += 1;
        }
        cfg.xmssRoot = newRoot;
        cfg.treeDepth = newDepth;
        cfg.usedLeafCount = 0;
        cfg.freezeCommitment = newFreezeCommitment;
        cfg.frozen = false;

        emit SafeRootRotated(safe, cfg.rootEpoch, newRoot, newDepth);
    }

    /// @notice Update Safe guard policy purely via PQ signature (ECDSA keys alone cannot weaken it).
    function updatePolicy(
        address safe,
        uint256 newMinValueWei,
        bool newGuardAllCalls,
        uint64 deadline,
        PQSignature calldata sig
    ) external {
        SafeConfig storage cfg = configs[safe];
        if (cfg.xmssRoot == bytes32(0)) revert SafeNotConfigured(safe);
        if (cfg.frozen) revert SafeIsFrozen(safe);
        if (deadline != 0 && block.timestamp > deadline) revert ApprovalExpired(deadline, block.timestamp);

        bytes32 actionHash = keccak256(
            abi.encodePacked(
                "QVAULT-SAFE-POLICY-V1",
                block.chainid,
                address(this),
                safe,
                cfg.rootEpoch,
                newMinValueWei,
                newGuardAllCalls,
                deadline
            )
        );
        _verifyAndBurnLeaf(safe, cfg, actionHash, sig);

        cfg.minValueWei = newMinValueWei;
        cfg.guardAllCalls = newGuardAllCalls;
        emit SafePolicyUpdated(safe, newMinValueWei, newGuardAllCalls);
    }

    /// @notice Pure view verification helper for benchmarking and off-chain dry-runs.
    function verifySafeActionView(
        address safe,
        bytes32 actionHash,
        PQSignature calldata sig
    ) external view returns (bool valid, bytes32 recoveredRoot) {
        SafeConfig storage cfg = configs[safe];
        if (cfg.xmssRoot == bytes32(0)) return (false, bytes32(0));
        recoveredRoot = WOTSPlus128.recoverRoot(
            block.chainid,
            safe,
            cfg.vaultSalt,
            cfg.rootEpoch,
            sig.leafIndex,
            cfg.treeDepth,
            sig.randomizer,
            actionHash,
            sig.wotsSig,
            sig.merkleProof
        );
        valid = (recoveredRoot == cfg.xmssRoot) && !isLeafUsed(safe, sig.leafIndex);
    }

    function _verifyAndBurnLeaf(
        address safe,
        SafeConfig storage cfg,
        bytes32 actionHash,
        PQSignature calldata sig
    ) internal {
        uint256 wordIdx = sig.leafIndex >> 8;
        uint256 bitMask = uint256(1) << (sig.leafIndex & 0xFF);
        uint256 word = usedLeafBitmap[safe][cfg.rootEpoch][wordIdx];
        if ((word & bitMask) != 0) revert LeafAlreadyUsed(sig.leafIndex);

        bytes32 recovered = WOTSPlus128.recoverRoot(
            block.chainid,
            safe,
            cfg.vaultSalt,
            cfg.rootEpoch,
            sig.leafIndex,
            cfg.treeDepth,
            sig.randomizer,
            actionHash,
            sig.wotsSig,
            sig.merkleProof
        );
        if (recovered != cfg.xmssRoot) revert InvalidPQSignature();

        usedLeafBitmap[safe][cfg.rootEpoch][wordIdx] = word | bitMask;
        unchecked {
            cfg.usedLeafCount += 1;
        }
    }
}
