// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;

import "./WOTSPlus128.sol";

/// @title QVault — Zero-Curve, Zero-Lattice Post-Quantum Crypto Vault
/// @notice Protects ETH, ERC-20 tokens, and arbitrary EVM calls using ONLY hash-based cryptography
///         (WOTS+-128 + XMSS Merkle trees) with:
///           1. Zero secp256k1 / ECDSA trust (cannot be drained even if ECDSA breaks)
///           2. Zero lattice assumptions (immune even if AI breakthroughs weaken lattices)
///           3. 2-Phase Commit-Reveal Anti-Frontrunning (stops mempool quantum front-runners)
///           4. Strict on-chain one-time leaf burn bitmap (prevents replay)
///           5. Seamless XMSS root rotation (infinite vault lifespan at same address)
///           6. Hash-locked Emergency Quantum Freeze (~30k gas panic stop)
///           7. Timelocked Cold-Storage XMSS Guardian Recovery
///           8. EIP-1271 & ERC-4337 / EIP-8141 compatible post-quantum signature validation
contract QVault {
    using WOTSPlus128 for *;

    bytes4 internal constant EIP1271_MAGIC_VALUE = 0x1626ba7e;
    bytes4 internal constant EIP1271_INVALID = 0xffffffff;

    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    struct PQSignature {
        uint32 leafIndex;
        bytes32 randomizer;
        bytes wotsSig;          // 560 bytes (35 * 16 bytes)
        bytes32[] merkleProof;  // treeDepth * 32 bytes
    }

    struct PendingRecovery {
        bytes32 newXmssRoot;
        uint8 newTreeDepth;
        bytes32 newFreezeCommitment;
        uint64 executeAfter;
    }

    /// @notice Canonical ERC-4337 v0.7 PackedUserOperation (compatible with EntryPoint v0.7 & all bundlers/paymasters).
    struct PackedUserOperation {
        address sender;
        uint256 nonce;
        bytes initCode;
        bytes callData;
        bytes32 accountGasLimits;
        uint256 preVerificationGas;
        bytes32 gasFees;
        bytes paymasterAndData;
        bytes signature;
    }

    // Active spending XMSS state
    bytes32 public xmssRoot;
    uint8 public treeDepth;
    uint32 public rootEpoch;
    uint32 public usedLeafCount;

    // Cold-storage recovery XMSS root (separate Merkle tree kept offline)
    bytes32 public recoveryRoot;
    uint8 public recoveryTreeDepth;
    uint32 public recoveryEpoch;

    // Hash-locked panic switch: reveal freezeSecret => immediate vault lock
    bytes32 public freezeCommitment;
    bool public frozen;

    // Anti-frontrunning commit-reveal policy
    uint256 public commitThresholdWei;
    uint32 public minCommitDelayBlocks;
    uint32 public maxCommitWindowBlocks;
    uint64 public recoveryDelaySeconds;

    // Optional ERC-4337 EntryPoint (address(0) if standalone vault)
    address public immutable entryPoint;
    // Immutable 256-bit CREATE2 salt bound into tree domain seed & freeze commitment
    bytes32 public immutable vaultSalt;

    // Replay protection: epoch => wordIndex => 256-bit leaf bitmap
    mapping(uint32 => mapping(uint256 => uint256)) public usedLeafBitmap;
    mapping(uint32 => mapping(uint256 => uint256)) public usedRecoveryBitmap;

    // Mempool anti-frontrunning commitments: commitment => blockNumber committed
    mapping(bytes32 => uint256) public intentCommits;

    PendingRecovery public pendingRecovery;

    event VaultInitialized(bytes32 indexed xmssRoot, uint8 treeDepth, bytes32 recoveryRoot);
    event IntentCommitted(bytes32 indexed commitment, uint256 blockNumber);
    event Executed(uint32 indexed rootEpoch, uint32 indexed leafIndex, address indexed to, uint256 value, bytes32 intentHash);
    event BatchExecuted(uint32 indexed rootEpoch, uint32 indexed leafIndex, uint256 callCount, bytes32 intentHash);
    event RootRotated(uint32 indexed newEpoch, bytes32 indexed newRoot, uint8 newDepth);
    event EmergencyFrozen(address indexed caller, bytes32 freezeSecretHash);
    event VaultUnfrozen(uint32 indexed newEpoch, bytes32 indexed newRoot);
    event RecoveryInitiated(bytes32 indexed newRoot, uint64 executeAfter);
    event RecoveryFinalized(uint32 indexed newEpoch, bytes32 indexed newRoot);
    event PolicyUpdated(uint256 commitThresholdWei, uint32 minCommitDelayBlocks, uint32 maxCommitWindowBlocks);

    error VaultIsFrozen();
    error InvalidTreeDepth(uint8 depth);
    error InvalidRoot();
    error LeafAlreadyUsed(uint32 leafIndex);
    error InvalidPQSignature();
    error CommitRequiredForHighValue(uint256 totalValue, uint256 threshold);
    error CommitmentMissing(bytes32 commitment);
    error CommitmentTooFresh(uint256 currentBlock, uint256 readyBlock);
    error CommitmentExpired(uint256 currentBlock, uint256 expiryBlock);
    error InvalidFreezeSecret();
    error RecoveryNotReady(uint64 nowTs, uint64 readyTs);
    error NoPendingRecovery();
    error ExecutionFailed(uint256 index, bytes reason);
    error OnlyEntryPoint();
    error IntentExpired(uint64 deadline, uint256 nowTs);

    constructor(
        bytes32 _xmssRoot,
        uint8 _treeDepth,
        bytes32 _recoveryRoot,
        uint8 _recoveryTreeDepth,
        bytes32 _freezeCommitment,
        uint256 _commitThresholdWei,
        uint32 _minCommitDelayBlocks,
        uint64 _recoveryDelaySeconds,
        address _entryPoint,
        bytes32 _vaultSalt
    ) {
        if (_xmssRoot == bytes32(0)) revert InvalidRoot();
        if (_treeDepth < 2 || _treeDepth > 16) revert InvalidTreeDepth(_treeDepth);
        if (_recoveryRoot != bytes32(0) && (_recoveryTreeDepth < 2 || _recoveryTreeDepth > 16)) {
            revert InvalidTreeDepth(_recoveryTreeDepth);
        }

        xmssRoot = _xmssRoot;
        treeDepth = _treeDepth;
        rootEpoch = 0;

        recoveryRoot = _recoveryRoot;
        recoveryTreeDepth = _recoveryTreeDepth;
        recoveryEpoch = 1_000_000; // distinct epoch namespace for recovery tree

        freezeCommitment = _freezeCommitment;
        commitThresholdWei = _commitThresholdWei;
        minCommitDelayBlocks = _minCommitDelayBlocks == 0 ? 1 : _minCommitDelayBlocks;
        maxCommitWindowBlocks = 256;
        recoveryDelaySeconds = _recoveryDelaySeconds == 0 ? 2 days : _recoveryDelaySeconds;
        entryPoint = _entryPoint;
        vaultSalt = _vaultSalt;

        emit VaultInitialized(_xmssRoot, _treeDepth, _recoveryRoot);
    }

    receive() external payable {}

    /// @notice Check if a one-time leaf index has already been burned in the current epoch.
    function isLeafUsed(uint32 leafIndex) public view returns (bool) {
        uint256 word = usedLeafBitmap[rootEpoch][leafIndex >> 8];
        return (word & (uint256(1) << (leafIndex & 0xFF))) != 0;
    }

    /// @notice Remaining one-time signatures left before root rotation is needed.
    function remainingLeaves() external view returns (uint32) {
        uint32 total = uint32(1) << treeDepth;
        return total > usedLeafCount ? total - usedLeafCount : 0;
    }

    /// @notice Compute canonical intent hash for a single call.
    function hashExecuteIntent(
        address to,
        uint256 value,
        bytes calldata data,
        uint64 deadline
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "QVAULT-EXEC-V1",
                block.chainid,
                address(this),
                rootEpoch,
                to,
                value,
                keccak256(data),
                deadline
            )
        );
    }

    /// @notice Compute canonical intent hash for a batch of calls.
    function hashBatchIntent(Call[] calldata calls, uint64 deadline) public view returns (bytes32) {
        bytes32 callsHash = keccak256(abi.encode(calls));
        return keccak256(
            abi.encodePacked(
                "QVAULT-BATCH-V1",
                block.chainid,
                address(this),
                rootEpoch,
                callsHash,
                deadline
            )
        );
    }

    /// @notice Compute anti-frontrunning commitment for Phase 1 (`commitIntent`).
    function computeCommitment(bytes32 intentHash, bytes32 commitSalt) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked("QVAULT-COMMIT-V1", block.chainid, address(this), intentHash, commitSalt)
        );
    }

    /// @notice Phase 1 of Anti-Frontrunning Shield: commit to an intent hash in block N
    ///         WITHOUT revealing any public key, WOTS+ signature, recipient, or amount.
    function commitIntent(bytes32 commitment) external {
        if (frozen) revert VaultIsFrozen();
        if (intentCommits[commitment] == 0) {
            intentCommits[commitment] = block.number;
            emit IntentCommitted(commitment, block.number);
        }
    }

    /// @notice Execute a single ETH/ERC-20/contract call authorized by a post-quantum WOTS+-128 + XMSS signature.
    ///         If `value >= commitThresholdWei` (or `commitSalt != 0`), enforces Phase 1 Commit-Reveal verification.
    function execute(
        address to,
        uint256 value,
        bytes calldata data,
        uint64 deadline,
        bytes32 commitSalt,
        PQSignature calldata sig
    ) external returns (bytes memory result) {
        if (frozen) revert VaultIsFrozen();
        if (deadline != 0 && block.timestamp > deadline) revert IntentExpired(deadline, block.timestamp);

        bytes32 intentHash = hashExecuteIntent(to, value, data, deadline);

        if (value >= commitThresholdWei || commitSalt != bytes32(0)) {
            _consumeCommitment(intentHash, commitSalt, value);
        }

        _verifyAndBurnSpendingLeaf(intentHash, sig);

        (bool ok, bytes memory ret) = to.call{value: value}(data);
        if (!ok) revert ExecutionFailed(0, ret);

        emit Executed(rootEpoch, sig.leafIndex, to, value, intentHash);
        return ret;
    }

    /// @notice Execute multiple calls atomically with a single post-quantum signature.
    function executeBatch(
        Call[] calldata calls,
        uint64 deadline,
        bytes32 commitSalt,
        PQSignature calldata sig
    ) external {
        if (frozen) revert VaultIsFrozen();
        if (deadline != 0 && block.timestamp > deadline) revert IntentExpired(deadline, block.timestamp);

        uint256 totalValue = 0;
        for (uint256 i = 0; i < calls.length; ++i) {
            totalValue += calls[i].value;
        }

        bytes32 intentHash = hashBatchIntent(calls, deadline);
        if (totalValue >= commitThresholdWei || commitSalt != bytes32(0)) {
            _consumeCommitment(intentHash, commitSalt, totalValue);
        }

        _verifyAndBurnSpendingLeaf(intentHash, sig);

        for (uint256 i = 0; i < calls.length; ++i) {
            (bool ok, bytes memory ret) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            if (!ok) revert ExecutionFailed(i, ret);
        }

        emit BatchExecuted(rootEpoch, sig.leafIndex, calls.length, intentHash);
    }

    /// @notice Rotate to a brand-new XMSS Merkle root (and optional new freeze commitment),
    ///         giving the vault an infinite lifetime at the exact same address.
    function rotateRoot(
        bytes32 newXmssRoot,
        uint8 newTreeDepth,
        bytes32 newFreezeCommitment,
        uint64 deadline,
        PQSignature calldata sig
    ) external {
        if (frozen) revert VaultIsFrozen();
        if (newXmssRoot == bytes32(0)) revert InvalidRoot();
        if (newTreeDepth < 2 || newTreeDepth > 16) revert InvalidTreeDepth(newTreeDepth);
        if (deadline != 0 && block.timestamp > deadline) revert IntentExpired(deadline, block.timestamp);

        bytes32 actionHash = keccak256(
            abi.encodePacked(
                "QVAULT-ROTATE-V1",
                block.chainid,
                address(this),
                rootEpoch,
                newXmssRoot,
                newTreeDepth,
                newFreezeCommitment,
                deadline
            )
        );
        _verifyAndBurnSpendingLeaf(actionHash, sig);

        rootEpoch += 1;
        xmssRoot = newXmssRoot;
        treeDepth = newTreeDepth;
        usedLeafCount = 0;
        if (newFreezeCommitment != bytes32(0)) {
            freezeCommitment = newFreezeCommitment;
        }

        emit RootRotated(rootEpoch, newXmssRoot, newTreeDepth);
    }

    /// @notice Update Commit-Reveal anti-frontrunning thresholds via PQ signature.
    function updateCommitPolicy(
        uint256 newThresholdWei,
        uint32 newMinDelayBlocks,
        uint32 newMaxWindowBlocks,
        uint64 deadline,
        PQSignature calldata sig
    ) external {
        if (frozen) revert VaultIsFrozen();
        if (deadline != 0 && block.timestamp > deadline) revert IntentExpired(deadline, block.timestamp);

        bytes32 actionHash = keccak256(
            abi.encodePacked(
                "QVAULT-POLICY-V1",
                block.chainid,
                address(this),
                rootEpoch,
                newThresholdWei,
                newMinDelayBlocks,
                newMaxWindowBlocks,
                deadline
            )
        );
        _verifyAndBurnSpendingLeaf(actionHash, sig);

        commitThresholdWei = newThresholdWei;
        minCommitDelayBlocks = newMinDelayBlocks == 0 ? 1 : newMinDelayBlocks;
        maxCommitWindowBlocks = newMaxWindowBlocks == 0 ? 256 : newMaxWindowBlocks;

        emit PolicyUpdated(commitThresholdWei, minCommitDelayBlocks, maxCommitWindowBlocks);
    }

    /// @notice Ultra-cheap (~30k gas) Hash-Locked Emergency Quantum Freeze.
    ///         Anyone holding the pre-committed `freezeSecret` can freeze all outgoing transfers immediately
    ///         without needing an ECDSA key or even exposing an XMSS leaf!
    function emergencyFreeze(bytes32 freezeSecret) external {
        if (freezeCommitment == bytes32(0)) revert InvalidFreezeSecret();
        bytes32 h = keccak256(abi.encodePacked("QVAULT-FREEZE-V1", block.chainid, vaultSalt, freezeSecret));
        if (h != freezeCommitment) revert InvalidFreezeSecret();

        frozen = true;
        emit EmergencyFrozen(msg.sender, h);
    }

    /// @notice Phase 1 of Cold-Storage Recovery: initiate recovery using the offline recovery XMSS tree.
    ///         Works even if the vault is frozen or the hot XMSS spending tree was lost/compromised.
    function initiateRecovery(
        bytes32 newXmssRoot,
        uint8 newTreeDepth,
        bytes32 newFreezeCommitment,
        PQSignature calldata recoverySig
    ) external {
        if (recoveryRoot == bytes32(0) || newXmssRoot == bytes32(0)) revert InvalidRoot();
        if (newTreeDepth < 2 || newTreeDepth > 16) revert InvalidTreeDepth(newTreeDepth);

        bytes32 actionHash = keccak256(
            abi.encodePacked(
                "QVAULT-RECOVER-V1",
                block.chainid,
                address(this),
                recoveryEpoch,
                newXmssRoot,
                newTreeDepth,
                newFreezeCommitment
            )
        );

        _verifyAndBurnRecoveryLeaf(actionHash, recoverySig);

        uint64 readyAt = uint64(block.timestamp) + recoveryDelaySeconds;
        pendingRecovery = PendingRecovery({
            newXmssRoot: newXmssRoot,
            newTreeDepth: newTreeDepth,
            newFreezeCommitment: newFreezeCommitment,
            executeAfter: readyAt
        });

        emit RecoveryInitiated(newXmssRoot, readyAt);
    }

    /// @notice Phase 2 of Cold-Storage Recovery: finalize once the timelock has elapsed.
    function finalizeRecovery() external {
        PendingRecovery memory pr = pendingRecovery;
        if (pr.newXmssRoot == bytes32(0)) revert NoPendingRecovery();
        if (block.timestamp < pr.executeAfter) {
            revert RecoveryNotReady(uint64(block.timestamp), pr.executeAfter);
        }

        delete pendingRecovery;
        rootEpoch += 1;
        xmssRoot = pr.newXmssRoot;
        treeDepth = pr.newTreeDepth;
        usedLeafCount = 0;
        if (pr.newFreezeCommitment != bytes32(0)) {
            freezeCommitment = pr.newFreezeCommitment;
        }
        frozen = false;

        emit RecoveryFinalized(rootEpoch, pr.newXmssRoot);
        emit VaultUnfrozen(rootEpoch, pr.newXmssRoot);
    }

    /// @notice EIP-1271 stateless post-quantum signature verification (read-only).
    ///         Signature bytes are `abi.encode(PQSignature)`.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (frozen) return EIP1271_INVALID;
        PQSignature memory sig = abi.decode(signature, (PQSignature));
        if (isLeafUsed(sig.leafIndex)) return EIP1271_INVALID;

        // Forward to external helper so calldata decoding works seamlessly
        try this.verifyView(hash, sig) returns (bool valid) {
            return valid ? EIP1271_MAGIC_VALUE : EIP1271_INVALID;
        } catch {
            return EIP1271_INVALID;
        }
    }

    /// @notice Pure/view verification helper for EIP-1271, ERC-4337 simulation, and off-chain checks.
    function verifyView(bytes32 actionHash, PQSignature calldata sig) external view returns (bool) {
        bytes32 recovered = WOTSPlus128.recoverRoot(
            block.chainid,
            address(this),
            vaultSalt,
            rootEpoch,
            sig.leafIndex,
            treeDepth,
            sig.randomizer,
            actionHash,
            sig.wotsSig,
            sig.merkleProof
        );
        return recovered == xmssRoot;
    }

    /// @notice Canonical ERC-4337 v0.7 EntryPoint validation hook (`IAccount.validateUserOp`).
    ///         Enables gasless / USDC-sponsored post-quantum transactions via any ERC-4337 bundler & paymaster
    ///         (Pimlico, Alchemy, Coinbase Paymaster, Biconomy) with ZERO classical ECDSA wallet needed.
    ///         `userOp.signature` is `abi.encode(PQSignature)`.
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256 validationData) {
        if (entryPoint == address(0) || msg.sender != entryPoint) revert OnlyEntryPoint();
        if (frozen) return 1;

        PQSignature memory sig = abi.decode(userOp.signature, (PQSignature));
        if (isLeafUsed(sig.leafIndex)) return 1;

        bool valid;
        try this.verifyView(userOpHash, sig) returns (bool ok) {
            valid = ok;
        } catch {
            valid = false;
        }
        if (!valid) return 1;

        _burnSpendingLeaf(sig.leafIndex);

        if (missingAccountFunds > 0) {
            assembly {
                pop(call(gas(), caller(), missingAccountFunds, 0, 0, 0, 0))
            }
        }
        return 0;
    }

    /// @notice Execute a single call from the verified ERC-4337 EntryPoint after `validateUserOp` succeeded.
    function executeFromEntryPoint(
        address to,
        uint256 value,
        bytes calldata data
    ) external returns (bytes memory result) {
        if (entryPoint == address(0) || msg.sender != entryPoint) revert OnlyEntryPoint();
        if (frozen) revert VaultIsFrozen();
        (bool ok, bytes memory ret) = to.call{value: value}(data);
        if (!ok) revert ExecutionFailed(0, ret);
        return ret;
    }

    /// @notice Execute a batch of calls atomically from the verified ERC-4337 EntryPoint.
    function executeBatchFromEntryPoint(Call[] calldata calls) external {
        if (entryPoint == address(0) || msg.sender != entryPoint) revert OnlyEntryPoint();
        if (frozen) revert VaultIsFrozen();
        for (uint256 i = 0; i < calls.length; ++i) {
            (bool ok, bytes memory ret) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            if (!ok) revert ExecutionFailed(i, ret);
        }
    }

    /// @notice Direct typed ERC-4337 helper (returns 0 on valid PQ UserOp signature, 1 on failure).
    function validatePQUserOp(
        bytes32 userOpHash,
        PQSignature calldata sig,
        uint256 missingAccountFunds
    ) external returns (uint256 validationData) {
        if (entryPoint == address(0) || msg.sender != entryPoint) revert OnlyEntryPoint();
        if (frozen || isLeafUsed(sig.leafIndex)) return 1;

        bytes32 recovered = WOTSPlus128.recoverRoot(
            block.chainid,
            address(this),
            vaultSalt,
            rootEpoch,
            sig.leafIndex,
            treeDepth,
            sig.randomizer,
            userOpHash,
            sig.wotsSig,
            sig.merkleProof
        );
        if (recovered != xmssRoot) return 1;

        _burnSpendingLeaf(sig.leafIndex);

        if (missingAccountFunds > 0) {
            assembly {
                pop(call(gas(), caller(), missingAccountFunds, 0, 0, 0, 0))
            }
        }
        return 0;
    }

    function _consumeCommitment(bytes32 intentHash, bytes32 commitSalt, uint256 value) internal {
        if (commitSalt == bytes32(0)) {
            revert CommitRequiredForHighValue(value, commitThresholdWei);
        }
        bytes32 commitment = computeCommitment(intentHash, commitSalt);
        uint256 committedAt = intentCommits[commitment];
        if (committedAt == 0) revert CommitmentMissing(commitment);

        uint256 readyBlock = committedAt + minCommitDelayBlocks;
        if (block.number < readyBlock) revert CommitmentTooFresh(block.number, readyBlock);

        uint256 expiryBlock = committedAt + maxCommitWindowBlocks;
        if (block.number > expiryBlock) revert CommitmentExpired(block.number, expiryBlock);

        delete intentCommits[commitment];
    }

    function _verifyAndBurnSpendingLeaf(bytes32 actionHash, PQSignature calldata sig) internal {
        if (isLeafUsed(sig.leafIndex)) revert LeafAlreadyUsed(sig.leafIndex);

        bytes32 recovered = WOTSPlus128.recoverRoot(
            block.chainid,
            address(this),
            vaultSalt,
            rootEpoch,
            sig.leafIndex,
            treeDepth,
            sig.randomizer,
            actionHash,
            sig.wotsSig,
            sig.merkleProof
        );
        if (recovered != xmssRoot) revert InvalidPQSignature();

        _burnSpendingLeaf(sig.leafIndex);
    }

    function _burnSpendingLeaf(uint32 leafIndex) internal {
        usedLeafBitmap[rootEpoch][leafIndex >> 8] |= (uint256(1) << (leafIndex & 0xFF));
        usedLeafCount += 1;
    }

    function _verifyAndBurnRecoveryLeaf(bytes32 actionHash, PQSignature calldata sig) internal {
        uint256 word = usedRecoveryBitmap[recoveryEpoch][sig.leafIndex >> 8];
        if ((word & (uint256(1) << (sig.leafIndex & 0xFF))) != 0) {
            revert LeafAlreadyUsed(sig.leafIndex);
        }

        bytes32 recovered = WOTSPlus128.recoverRoot(
            block.chainid,
            address(this),
            vaultSalt,
            recoveryEpoch,
            sig.leafIndex,
            recoveryTreeDepth,
            sig.randomizer,
            actionHash,
            sig.wotsSig,
            sig.merkleProof
        );
        if (recovered != recoveryRoot) revert InvalidPQSignature();

        usedRecoveryBitmap[recoveryEpoch][sig.leafIndex >> 8] =
            word | (uint256(1) << (sig.leafIndex & 0xFF));
    }
}
