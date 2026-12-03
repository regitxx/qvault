// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;

import "./QVault.sol";

/// @title QVaultFactory — Deterministic Counterfactual CREATE2 Deployer for QVault
/// @notice Allows users to compute their Quantum-Safe Vault address and receive ETH/ERC-20
///         BEFORE ever deploying the vault contract on-chain.
contract QVaultFactory {
    event VaultDeployed(
        address indexed vault,
        bytes32 indexed xmssRoot,
        uint8 treeDepth,
        bytes32 salt
    );

    function deployVault(
        bytes32 xmssRoot,
        uint8 treeDepth,
        bytes32 recoveryRoot,
        uint8 recoveryTreeDepth,
        bytes32 freezeCommitment,
        uint256 commitThresholdWei,
        uint32 minCommitDelayBlocks,
        uint64 recoveryDelaySeconds,
        address entryPoint,
        bytes32 salt
    ) external returns (address vault) {
        QVault deployed = new QVault{salt: salt}(
            xmssRoot,
            treeDepth,
            recoveryRoot,
            recoveryTreeDepth,
            freezeCommitment,
            commitThresholdWei,
            minCommitDelayBlocks,
            recoveryDelaySeconds,
            entryPoint,
            salt
        );
        vault = address(deployed);
        emit VaultDeployed(vault, xmssRoot, treeDepth, salt);
    }

    function computeVaultAddress(
        bytes32 xmssRoot,
        uint8 treeDepth,
        bytes32 recoveryRoot,
        uint8 recoveryTreeDepth,
        bytes32 freezeCommitment,
        uint256 commitThresholdWei,
        uint32 minCommitDelayBlocks,
        uint64 recoveryDelaySeconds,
        address entryPoint,
        bytes32 salt
    ) external view returns (address predicted) {
        bytes memory initCode = abi.encodePacked(
            type(QVault).creationCode,
            abi.encode(
                xmssRoot,
                treeDepth,
                recoveryRoot,
                recoveryTreeDepth,
                freezeCommitment,
                commitThresholdWei,
                minCommitDelayBlocks,
                recoveryDelaySeconds,
                entryPoint,
                salt
            )
        );
        bytes32 hash = keccak256(
            abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(initCode))
        );
        predicted = address(uint160(uint256(hash)));
    }
}
