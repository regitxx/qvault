use crate::keccak::{keccak256, keccak256_concat};
use crate::wots::VaultDomain;
use crate::xmss::XmssSignature;

pub fn u256_be_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&v.to_be_bytes());
    out
}

pub fn u256_be_u128(v: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[16..32].copy_from_slice(&v.to_be_bytes());
    out
}

pub fn addr_word(addr: &[u8; 20]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..32].copy_from_slice(addr);
    out
}

/// 4-byte Ethereum function selector (`keccak256(sig)[0..4]`).
pub fn selector(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

/// Canonical `QVault.hashExecuteIntent(to, value, data, deadline)` — matches Solidity bit-for-bit.
pub fn hash_execute_intent(
    domain: &VaultDomain,
    to: &[u8; 20],
    value_wei: u128,
    data: &[u8],
    deadline: u64,
) -> [u8; 32] {
    let data_hash = keccak256(data);
    keccak256_concat(&[
        b"QVAULT-EXEC-V1",
        &domain.chain_id_u256_be(),
        &domain.vault_address,
        &domain.root_epoch.to_be_bytes(),
        to,
        &u256_be_u128(value_wei),
        &data_hash,
        &deadline.to_be_bytes(),
    ])
}

/// Canonical `QVault.computeCommitment(intentHash, commitSalt)` — matches Solidity bit-for-bit.
pub fn compute_intent_commitment(
    domain: &VaultDomain,
    intent_hash: &[u8; 32],
    commit_salt: &[u8; 32],
) -> [u8; 32] {
    keccak256_concat(&[
        b"QVAULT-COMMIT-V1",
        &domain.chain_id_u256_be(),
        &domain.vault_address,
        intent_hash,
        commit_salt,
    ])
}

/// Canonical `QVault.emergencyFreeze` commitment:
/// `keccak256("QVAULT-FREEZE-V1" || chainId(32) || vaultSalt(32) || freezeSecret(32))`.
pub fn compute_freeze_commitment(
    chain_id: u64,
    vault_salt: &[u8; 32],
    freeze_secret: &[u8; 32],
) -> [u8; 32] {
    keccak256_concat(&[
        b"QVAULT-FREEZE-V1",
        &u256_be_u64(chain_id),
        vault_salt,
        freeze_secret,
    ])
}

/// Canonical `QVault.rotateRoot` action hash — matches Solidity bit-for-bit.
pub fn hash_rotate_action(
    domain: &VaultDomain,
    new_root: &[u8; 32],
    new_depth: u8,
    new_freeze_commitment: &[u8; 32],
    deadline: u64,
) -> [u8; 32] {
    keccak256_concat(&[
        b"QVAULT-ROTATE-V1",
        &domain.chain_id_u256_be(),
        &domain.vault_address,
        &domain.root_epoch.to_be_bytes(),
        new_root,
        &[new_depth],
        new_freeze_commitment,
        &deadline.to_be_bytes(),
    ])
}

/// Canonical `QVault.initiateRecovery` action hash — matches Solidity bit-for-bit.
pub fn hash_recovery_action(
    recovery_domain: &VaultDomain,
    new_root: &[u8; 32],
    new_depth: u8,
    new_freeze_commitment: &[u8; 32],
) -> [u8; 32] {
    keccak256_concat(&[
        b"QVAULT-RECOVER-V1",
        &recovery_domain.chain_id_u256_be(),
        &recovery_domain.vault_address,
        &recovery_domain.root_epoch.to_be_bytes(),
        new_root,
        &[new_depth],
        new_freeze_commitment,
    ])
}

/// Compute counterfactual EVM `CREATE2` address: `keccak256(0xff || factory || salt || keccak256(initCode))[12..32]`.
pub fn compute_create2_address(
    factory: &[u8; 20],
    salt: &[u8; 32],
    init_code_hash: &[u8; 32],
) -> [u8; 20] {
    let h = keccak256_concat(&[&[0xFF], factory, salt, init_code_hash]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&h[12..32]);
    addr
}

/// Encode ERC-20 `transfer(address,uint256)` calldata.
pub fn encode_erc20_transfer(recipient: &[u8; 20], amount: u128) -> Vec<u8> {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&selector("transfer(address,uint256)"));
    out.extend_from_slice(&addr_word(recipient));
    out.extend_from_slice(&u256_be_u128(amount));
    out
}

/// Encode `QVault.commitIntent(bytes32)` calldata.
pub fn encode_commit_intent(commitment: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&selector("commitIntent(bytes32)"));
    out.extend_from_slice(commitment);
    out
}

/// Encode `QVault.emergencyFreeze(bytes32)` calldata.
pub fn encode_emergency_freeze(freeze_secret: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&selector("emergencyFreeze(bytes32)"));
    out.extend_from_slice(freeze_secret);
    out
}

/// Encode `PQSignature` tuple `(uint32,bytes32,bytes,bytes32[])` in standard Solidity ABI layout.
pub fn encode_pq_signature_tuple(sig: &XmssSignature) -> Vec<u8> {
    // Tuple head:
    //   [0..32]   : leafIndex (uint32)
    //   [32..64]  : randomizer (bytes32)
    //   [64..96]  : offset to wotsSig (= 128)
    //   [96..128] : offset to merkleProof (= 128 + 32 + padded_len(wotsSig))
    let wots_padded = sig.wots_sig.len().div_ceil(32) * 32; // 560 -> 576
    let proof_offset = 128 + 32 + wots_padded;

    let mut out = Vec::with_capacity(proof_offset + 32 + sig.merkle_proof.len() * 32);
    out.extend_from_slice(&u256_be_u64(sig.leaf_index as u64));
    out.extend_from_slice(&sig.randomizer);
    out.extend_from_slice(&u256_be_u64(128));
    out.extend_from_slice(&u256_be_u64(proof_offset as u64));

    // wotsSig bytes
    out.extend_from_slice(&u256_be_u64(sig.wots_sig.len() as u64));
    out.extend_from_slice(&sig.wots_sig);
    out.resize(128 + 32 + wots_padded, 0);

    // merkleProof bytes32[]
    out.extend_from_slice(&u256_be_u64(sig.merkle_proof.len() as u64));
    for node in &sig.merkle_proof {
        out.extend_from_slice(node);
    }

    out
}

/// Encode `abi.encode(PQSignature)` for standalone decoding (e.g., EIP-1271 `isValidSignature`).
/// Because `PQSignature` is a dynamic tuple, Solidity's `abi.encode(sig)` prefixes a 32-byte offset (`0x20`).
pub fn encode_abi_pq_signature(sig: &XmssSignature) -> Vec<u8> {
    let tuple = encode_pq_signature_tuple(sig);
    let mut out = Vec::with_capacity(32 + tuple.len());
    out.extend_from_slice(&u256_be_u64(32));
    out.extend_from_slice(&tuple);
    out
}

/// Encode full `QVault.execute(address,uint256,bytes,uint64,bytes32,(uint32,bytes32,bytes,bytes32[]))` calldata!
pub fn encode_execute_calldata(
    to: &[u8; 20],
    value_wei: u128,
    data: &[u8],
    deadline: u64,
    commit_salt: &[u8; 32],
    sig: &XmssSignature,
) -> Vec<u8> {
    let sel = selector("execute(address,uint256,bytes,uint64,bytes32,(uint32,bytes32,bytes,bytes32[]))");
    let data_padded = data.len().div_ceil(32) * 32;
    let sig_encoded = encode_pq_signature_tuple(sig);

    // Head has 6 slots (6 * 32 = 192 bytes):
    //   0: to
    //   1: value
    //   2: offset to `data` (= 192)
    //   3: deadline
    //   4: commitSalt
    //   5: offset to `sig` (= 192 + 32 + data_padded)
    let data_offset = 192usize;
    let sig_offset = data_offset + 32 + data_padded;

    let mut out = Vec::with_capacity(4 + sig_offset + sig_encoded.len());
    out.extend_from_slice(&sel);
    out.extend_from_slice(&addr_word(to));
    out.extend_from_slice(&u256_be_u128(value_wei));
    out.extend_from_slice(&u256_be_u64(data_offset as u64));
    out.extend_from_slice(&u256_be_u64(deadline));
    out.extend_from_slice(commit_salt);
    out.extend_from_slice(&u256_be_u64(sig_offset as u64));

    // `data` dynamic bytes
    out.extend_from_slice(&u256_be_u64(data.len() as u64));
    out.extend_from_slice(data);
    out.resize(4 + sig_offset, 0);

    // `sig` dynamic tuple
    out.extend_from_slice(&sig_encoded);
    out
}

/// Encode `QVault.rotateRoot(bytes32,uint8,bytes32,uint64,(uint32,bytes32,bytes,bytes32[]))` calldata.
pub fn encode_rotate_root_calldata(
    new_root: &[u8; 32],
    new_depth: u8,
    new_freeze_commitment: &[u8; 32],
    deadline: u64,
    sig: &XmssSignature,
) -> Vec<u8> {
    let sel = selector("rotateRoot(bytes32,uint8,bytes32,uint64,(uint32,bytes32,bytes,bytes32[]))");
    let sig_encoded = encode_pq_signature_tuple(sig);

    // 5 head slots = 160 bytes
    let mut out = Vec::with_capacity(4 + 160 + sig_encoded.len());
    out.extend_from_slice(&sel);
    out.extend_from_slice(new_root);
    out.extend_from_slice(&u256_be_u64(new_depth as u64));
    out.extend_from_slice(new_freeze_commitment);
    out.extend_from_slice(&u256_be_u64(deadline));
    out.extend_from_slice(&u256_be_u64(160));
    out.extend_from_slice(&sig_encoded);
    out
}

/// Encode `QVault.initiateRecovery(bytes32,uint8,bytes32,(uint32,bytes32,bytes,bytes32[]))` calldata.
pub fn encode_initiate_recovery_calldata(
    new_root: &[u8; 32],
    new_depth: u8,
    new_freeze_commitment: &[u8; 32],
    recovery_sig: &XmssSignature,
) -> Vec<u8> {
    let sel = selector("initiateRecovery(bytes32,uint8,bytes32,(uint32,bytes32,bytes,bytes32[]))");
    let sig_encoded = encode_pq_signature_tuple(recovery_sig);

    // 4 head slots = 128 bytes
    let mut out = Vec::with_capacity(4 + 128 + sig_encoded.len());
    out.extend_from_slice(&sel);
    out.extend_from_slice(new_root);
    out.extend_from_slice(&u256_be_u64(new_depth as u64));
    out.extend_from_slice(new_freeze_commitment);
    out.extend_from_slice(&u256_be_u64(128));
    out.extend_from_slice(&sig_encoded);
    out
}

/// Encode `QVault.finalizeRecovery()` calldata.
pub fn encode_finalize_recovery_calldata() -> Vec<u8> {
    selector("finalizeRecovery()").to_vec()
}

/// Encode the 10-word constructor arguments for `QVault` (used for both direct deploy & CREATE2 initCode).
#[allow(clippy::too_many_arguments)]
pub fn encode_qvault_constructor_args(
    xmss_root: &[u8; 32],
    tree_depth: u8,
    recovery_root: &[u8; 32],
    recovery_tree_depth: u8,
    freeze_commitment: &[u8; 32],
    commit_threshold_wei: u128,
    min_commit_delay_blocks: u32,
    recovery_delay_seconds: u64,
    entry_point: &[u8; 20],
    vault_salt: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(320);
    out.extend_from_slice(xmss_root);
    out.extend_from_slice(&u256_be_u64(tree_depth as u64));
    out.extend_from_slice(recovery_root);
    out.extend_from_slice(&u256_be_u64(recovery_tree_depth as u64));
    out.extend_from_slice(freeze_commitment);
    out.extend_from_slice(&u256_be_u128(commit_threshold_wei));
    out.extend_from_slice(&u256_be_u64(min_commit_delay_blocks as u64));
    out.extend_from_slice(&u256_be_u64(recovery_delay_seconds));
    out.extend_from_slice(&addr_word(entry_point));
    out.extend_from_slice(vault_salt);
    out
}

/// Encode direct standalone `QVault` deployment bytecode (`creationCode || constructorArgs`).
/// Works on ANY EVM chain (Base Sepolia, Sepolia, Base, Arbitrum, Optimism, Mainnet) with zero factory dependency.
#[allow(clippy::too_many_arguments)]
pub fn encode_qvault_deploy_bytecode(
    creation_code: &[u8],
    xmss_root: &[u8; 32],
    tree_depth: u8,
    recovery_root: &[u8; 32],
    recovery_tree_depth: u8,
    freeze_commitment: &[u8; 32],
    commit_threshold_wei: u128,
    min_commit_delay_blocks: u32,
    recovery_delay_seconds: u64,
    entry_point: &[u8; 20],
    vault_salt: &[u8; 32],
) -> Vec<u8> {
    let args = encode_qvault_constructor_args(
        xmss_root,
        tree_depth,
        recovery_root,
        recovery_tree_depth,
        freeze_commitment,
        commit_threshold_wei,
        min_commit_delay_blocks,
        recovery_delay_seconds,
        entry_point,
        vault_salt,
    );
    let mut out = Vec::with_capacity(creation_code.len() + args.len());
    out.extend_from_slice(creation_code);
    out.extend_from_slice(&args);
    out
}

/// Encode `QVault.isLeafUsed(uint32)` calldata.
pub fn encode_is_leaf_used(leaf_index: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&selector("isLeafUsed(uint32)"));
    out.extend_from_slice(&u256_be_u64(leaf_index as u64));
    out
}

/// Encode ERC-20 `balanceOf(address)` calldata.
pub fn encode_erc20_balance_of(owner: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&selector("balanceOf(address)"));
    out.extend_from_slice(&addr_word(owner));
    out
}
