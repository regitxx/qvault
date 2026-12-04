use std::env;
use std::time::Instant;

use qvault::abi::{
    BatchCall, addr_word, compute_freeze_commitment, compute_intent_commitment,
    compute_safe_freeze_commitment, encode_abi_pq_signature, encode_approve_module_tx_calldata,
    encode_approve_safe_tx_calldata, encode_commit_intent, encode_emergency_freeze,
    encode_erc20_balance_of, encode_erc20_transfer, encode_execute_batch_calldata,
    encode_execute_calldata, encode_finalize_recovery_calldata, encode_initiate_recovery_calldata,
    encode_pq_signature_tuple, encode_rotate_root_calldata, encode_safe_configure_calldata,
    encode_safe_emergency_freeze_calldata, encode_safe_rotate_root_calldata,
    encode_safe_set_guard_calldata, encode_safe_set_module_guard_calldata,
    encode_validate_user_op_calldata, hash_batch_intent, hash_execute_intent,
    hash_recovery_action, hash_rotate_action, hash_safe_module_tx_action, hash_safe_rotate_action,
    hash_safe_tx_action, selector, u256_be_u128, u256_be_u64,
};
use qvault::keccak::{keccak256, parse_address, parse_bytes32, to_hex};
use qvault::wots::VaultDomain;
use qvault::xmss::{XmssTree, verify_xmss_signature};
use serde_json::json;

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("init");

    let chain_id: u64 = arg_val(&args, "--chain-id")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let depth: u8 = arg_val(&args, "--depth")
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    let recovery_depth: u8 = 4;

    let vault_salt = arg_val(&args, "--salt")
        .map(|s| parse_bytes32(&s).expect("valid --salt"))
        .unwrap_or([0x77u8; 32]);
    let master_seed = [0x11u8; 32];
    let recovery_seed = [0x22u8; 32];
    let freeze_secret = [0x33u8; 32];

    let freeze_commitment = compute_freeze_commitment(chain_id, &vault_salt, &freeze_secret);

    let t0 = Instant::now();
    let spend_domain_0 = VaultDomain {
        chain_id,
        vault_address: [0u8; 20],
        vault_salt,
        root_epoch: 0,
    };
    let mut tree0 = XmssTree::generate(&master_seed, spend_domain_0, depth).unwrap();
    let tree_gen_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let rec_domain = VaultDomain {
        chain_id,
        vault_address: [0u8; 20],
        vault_salt,
        root_epoch: 1_000_000,
    };
    let mut recovery_tree = XmssTree::generate(&recovery_seed, rec_domain, recovery_depth).unwrap();

    if mode == "init" {
        let commit_threshold: u128 = 500_000_000_000_000_000;
        let min_commit_delay: u64 = 1;
        let recovery_delay: u64 = 2 * 24 * 3600;
        let entry_point = arg_val(&args, "--entry-point")
            .map(|s| parse_address(&s).expect("valid --entry-point"))
            .unwrap_or([0u8; 20]);

        let encode_factory_call = |sig: &str| -> Vec<u8> {
            let mut out = Vec::with_capacity(4 + 320);
            out.extend_from_slice(&selector(sig));
            out.extend_from_slice(&tree0.root());
            out.extend_from_slice(&u256_be_u64(depth as u64));
            out.extend_from_slice(&recovery_tree.root());
            out.extend_from_slice(&u256_be_u64(recovery_depth as u64));
            out.extend_from_slice(&freeze_commitment);
            out.extend_from_slice(&u256_be_u128(commit_threshold));
            out.extend_from_slice(&u256_be_u64(min_commit_delay));
            out.extend_from_slice(&u256_be_u64(recovery_delay));
            out.extend_from_slice(&addr_word(&entry_point));
            out.extend_from_slice(&vault_salt);
            out
        };
        let compute_cd = encode_factory_call(
            "computeVaultAddress(bytes32,uint8,bytes32,uint8,bytes32,uint256,uint32,uint64,address,bytes32)",
        );
        let deploy_cd = encode_factory_call(
            "deployVault(bytes32,uint8,bytes32,uint8,bytes32,uint256,uint32,uint64,address,bytes32)",
        );

        let out = json!({
            "chain_id": chain_id,
            "vault_salt": to_hex(&vault_salt),
            "tree_depth": depth,
            "recovery_tree_depth": recovery_depth,
            "xmss_root": to_hex(&tree0.root()),
            "recovery_root": to_hex(&recovery_tree.root()),
            "freeze_commitment": to_hex(&freeze_commitment),
            "tree_gen_ms": tree_gen_ms,
            "compute_vault_calldata": to_hex(&compute_cd),
            "deploy_vault_calldata": to_hex(&deploy_cd),
            "root_epoch_calldata": to_hex(&selector("rootEpoch()")),
            "error_selectors": {
                "LeafAlreadyUsed": to_hex(&selector("LeafAlreadyUsed(uint32)")),
                "CommitRequiredForHighValue": to_hex(&selector("CommitRequiredForHighValue(uint256,uint256)")),
                "CommitmentTooFresh": to_hex(&selector("CommitmentTooFresh(uint256,uint256)")),
                "VaultIsFrozen": to_hex(&selector("VaultIsFrozen()")),
                "RecoveryNotReady": to_hex(&selector("RecoveryNotReady(uint64,uint64)"))
            }
        });
        println!("{}", serde_json::to_string(&out).unwrap());
        return;
    }

    if mode == "safe-guard" {
        let guard_addr = parse_address(
            &arg_val(&args, "--guard").expect("--guard required in safe-guard mode"),
        )
        .unwrap();
        let safe_addr = parse_address(
            &arg_val(&args, "--safe").expect("--safe required in safe-guard mode"),
        )
        .unwrap();
        let module_addr = parse_address(
            &arg_val(&args, "--module").expect("--module required in safe-guard mode"),
        )
        .unwrap();
        let recipient = parse_address(
            &arg_val(&args, "--recipient")
                .as_deref()
                .unwrap_or("0x000000000000000000000000000000000000bEEF"),
        )
        .unwrap();

        let safe_salt = [0x88u8; 32];
        let safe_seed_0 = [0x51u8; 32];
        let safe_seed_1 = [0x52u8; 32];
        let safe_freeze_secret_0 = [0x61u8; 32];
        let safe_freeze_secret_1 = [0x62u8; 32];

        let safe_dom_0 = VaultDomain {
            chain_id,
            vault_address: safe_addr,
            vault_salt: safe_salt,
            root_epoch: 0,
        };
        let safe_dom_1 = VaultDomain {
            chain_id,
            vault_address: safe_addr,
            vault_salt: safe_salt,
            root_epoch: 1,
        };
        let safe_tree_0 = XmssTree::generate(&safe_seed_0, safe_dom_0, depth).unwrap();
        let safe_tree_1 = XmssTree::generate(&safe_seed_1, safe_dom_1, depth).unwrap();

        let freeze_comm_0 = compute_safe_freeze_commitment(
            chain_id,
            &guard_addr,
            &safe_addr,
            &safe_salt,
            &safe_freeze_secret_0,
        );
        let freeze_comm_1 = compute_safe_freeze_commitment(
            chain_id,
            &guard_addr,
            &safe_addr,
            &safe_salt,
            &safe_freeze_secret_1,
        );

        let configure_cd = encode_safe_configure_calldata(
            &safe_tree_0.root(),
            depth,
            &safe_salt,
            &freeze_comm_0,
            0,
            true,
        );
        let set_guard_cd = encode_safe_set_guard_calldata(&guard_addr);
        let set_mod_guard_cd = encode_safe_set_module_guard_calldata(&guard_addr);

        // Safe tx #0 (nonce = 0): send 0.5 ETH to recipient
        let tx0_val = 500_000_000_000_000_000u128;
        let act0 = hash_safe_tx_action(
            chain_id,
            &guard_addr,
            &safe_addr,
            0,
            0,
            &recipient,
            tx0_val,
            &[],
            0,
            0,
        );
        let sig0 = safe_tree_0.sign(&safe_seed_0, 0, [0xE0u8; 32], &act0).unwrap();
        assert!(verify_xmss_signature(&safe_dom_0, depth, &safe_tree_0.root(), &act0, &sig0));
        let approve_tx0_cd = encode_approve_safe_tx_calldata(
            &safe_addr, 0, &recipient, tx0_val, &[], 0, 0, &sig0,
        );

        // Safe v1.5 Module tx (modNonce = 0): module sends 0.1 ETH to recipient
        let mod_val = 100_000_000_000_000_000u128;
        let mod_act = hash_safe_module_tx_action(
            chain_id,
            &guard_addr,
            &safe_addr,
            0,
            0,
            &module_addr,
            &recipient,
            mod_val,
            &[],
            0,
            0,
        );
        let sig_mod = safe_tree_0.sign(&safe_seed_0, 1, [0xE1u8; 32], &mod_act).unwrap();
        let approve_mod_cd = encode_approve_module_tx_calldata(
            &safe_addr,
            0,
            &module_addr,
            &recipient,
            mod_val,
            &[],
            0,
            0,
            &sig_mod,
        );

        // Emergency freeze + PQ rotateRoot (unfreezes & rotates to epoch 1)
        let freeze_cd = encode_safe_emergency_freeze_calldata(&safe_addr, &safe_freeze_secret_0);
        let rot_act = hash_safe_rotate_action(
            chain_id,
            &guard_addr,
            &safe_addr,
            0,
            &safe_tree_1.root(),
            depth,
            &freeze_comm_1,
            0,
        );
        let sig_rot = safe_tree_0.sign(&safe_seed_0, 2, [0xE2u8; 32], &rot_act).unwrap();
        let rotate_cd = encode_safe_rotate_root_calldata(
            &safe_addr,
            &safe_tree_1.root(),
            depth,
            &freeze_comm_1,
            0,
            &sig_rot,
        );

        // Post-rotation Safe tx #1 (nonce = 1, epoch = 1): send 0.2 ETH to recipient
        let tx1_val = 200_000_000_000_000_000u128;
        let act1 = hash_safe_tx_action(
            chain_id,
            &guard_addr,
            &safe_addr,
            1,
            1,
            &recipient,
            tx1_val,
            &[],
            0,
            0,
        );
        let sig1 = safe_tree_1.sign(&safe_seed_1, 0, [0xE3u8; 32], &act1).unwrap();
        let approve_tx1_cd = encode_approve_safe_tx_calldata(
            &safe_addr, 1, &recipient, tx1_val, &[], 0, 0, &sig1,
        );

        // verifySafeActionView calldata for pure verify benchmark
        let sig0_tuple = encode_pq_signature_tuple(&sig0);
        let mut verify_view_cd = Vec::new();
        verify_view_cd.extend_from_slice(&selector(
            "verifySafeActionView(address,bytes32,(uint32,bytes32,bytes,bytes32[]))",
        ));
        verify_view_cd.extend_from_slice(&addr_word(&safe_addr));
        verify_view_cd.extend_from_slice(&act0);
        verify_view_cd.extend_from_slice(&u256_be_u64(96));
        verify_view_cd.extend_from_slice(&sig0_tuple);

        // Helper MockSafe & ERC-165 calldatas for zero-dependency JS EVM verification
        let encode_bytes_arg = |sel_sig: &str, head_words: &[[u8; 32]], dyn_bytes: &[u8]| -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&selector(sel_sig));
            for w in head_words {
                out.extend_from_slice(w);
            }
            out.extend_from_slice(&u256_be_u64(dyn_bytes.len() as u64));
            out.extend_from_slice(dyn_bytes);
            let padded = dyn_bytes.len().div_ceil(32) * 32;
            out.resize(out.len() + (padded - dyn_bytes.len()), 0);
            out
        };
        let setup_guard_cd = encode_bytes_arg(
            "setupGuard(address,bytes)",
            &[addr_word(&guard_addr), u256_be_u64(64)],
            &configure_cd,
        );
        let encode_mock_exec = |fn_sig: &str, to: &[u8; 20], val: u128, data: &[u8], op: u8| -> Vec<u8> {
            let data_padded = data.len().div_ceil(32) * 32;
            let mut out = Vec::with_capacity(4 + 128 + 32 + data_padded);
            out.extend_from_slice(&selector(fn_sig));
            out.extend_from_slice(&addr_word(to));
            out.extend_from_slice(&u256_be_u128(val));
            out.extend_from_slice(&u256_be_u64(128));
            out.extend_from_slice(&u256_be_u64(op as u64));
            out.extend_from_slice(&u256_be_u64(data.len() as u64));
            out.extend_from_slice(data);
            out.resize(4 + 128 + 32 + data_padded, 0);
            out
        };
        let mock_exec_tx0_cd = encode_mock_exec(
            "execTransaction(address,uint256,bytes,uint8)",
            &recipient,
            tx0_val,
            &[],
            0,
        );
        let mock_exec_uninstall_cd = encode_mock_exec(
            "execTransaction(address,uint256,bytes,uint8)",
            &safe_addr,
            0,
            &encode_safe_set_guard_calldata(&[0u8; 20]),
            0,
        );
        let mock_exec_reconfig_cd = encode_mock_exec(
            "execTransaction(address,uint256,bytes,uint8)",
            &guard_addr,
            0,
            &configure_cd,
            0,
        );
        let mock_exec_mod_cd = encode_mock_exec(
            "execTransactionFromModule(address,uint256,bytes,uint8)",
            &recipient,
            mod_val,
            &[],
            0,
        );
        let mock_exec_tx1_cd = encode_mock_exec(
            "execTransaction(address,uint256,bytes,uint8)",
            &recipient,
            tx1_val,
            &[],
            0,
        );
        let encode_supports = |iid: [u8; 4]| -> Vec<u8> {
            let mut out = Vec::with_capacity(36);
            out.extend_from_slice(&selector("supportsInterface(bytes4)"));
            let mut w = [0u8; 32];
            w[0..4].copy_from_slice(&iid);
            out.extend_from_slice(&w);
            out
        };

        let out = json!({
            "configure_safe_calldata": to_hex(&configure_cd),
            "set_guard_calldata": to_hex(&set_guard_cd),
            "set_module_guard_calldata": to_hex(&set_mod_guard_cd),
            "setup_guard_calldata": to_hex(&setup_guard_cd),
            "mock_exec_tx0_calldata": to_hex(&mock_exec_tx0_cd),
            "mock_exec_uninstall_calldata": to_hex(&mock_exec_uninstall_cd),
            "mock_exec_reconfig_calldata": to_hex(&mock_exec_reconfig_cd),
            "mock_exec_mod_calldata": to_hex(&mock_exec_mod_cd),
            "mock_exec_tx1_calldata": to_hex(&mock_exec_tx1_cd),
            "supports_tx_guard_calldata": to_hex(&encode_supports([0xe6, 0xd7, 0xa8, 0x3a])),
            "supports_mod_guard_calldata": to_hex(&encode_supports([0x58, 0x40, 0x1e, 0xd8])),
            "supports_erc165_calldata": to_hex(&encode_supports([0x01, 0xff, 0xc9, 0xa7])),
            "supports_invalid_calldata": to_hex(&encode_supports([0xff, 0xff, 0xff, 0xff])),
            "approve_tx0_calldata": to_hex(&approve_tx0_cd),
            "approve_mod_calldata": to_hex(&approve_mod_cd),
            "freeze_calldata": to_hex(&freeze_cd),
            "rotate_calldata": to_hex(&rotate_cd),
            "approve_tx1_calldata": to_hex(&approve_tx1_cd),
            "verify_safe_action_view_calldata": to_hex(&verify_view_cd),
            "error_selectors": {
                "AlreadyConfigured": to_hex(&selector("AlreadyConfigured(address)")),
                "MissingPQApproval": to_hex(&selector("MissingPQApproval(address,uint256,bytes32)")),
                "MissingModulePQApproval": to_hex(&selector("MissingModulePQApproval(address,uint256,bytes32)")),
                "SafeIsFrozen": to_hex(&selector("SafeIsFrozen(address)"))
            }
        });
        println!("{}", serde_json::to_string(&out).unwrap());
        return;
    }

    // Mode: "vectors" — vault is now deployed at its real CREATE2 address!
    let vault_addr = parse_address(
        &arg_val(&args, "--vault").expect("--vault required in vectors mode"),
    )
    .expect("valid --vault");
    let recipient = parse_address(
        &arg_val(&args, "--recipient")
            .unwrap_or_else(|| "0x000000000000000000000000000000000000bEEF".to_string()),
    )
    .expect("valid --recipient");

    tree0.domain.vault_address = vault_addr;
    recovery_tree.domain.vault_address = vault_addr;

    // 1. Direct low-value ETH transfer (0.1 ETH, leaf #0, Epoch #0)
    let low_val: u128 = 100_000_000_000_000_000; // 0.1 ETH
    let ih0 = hash_execute_intent(&tree0.domain, &recipient, low_val, &[], 0);
    let sig0 = tree0.sign(&master_seed, 0, [0xA0u8; 32], &ih0).unwrap();
    assert!(verify_xmss_signature(&tree0.domain, depth, &tree0.root(), &ih0, &sig0));
    let direct_exec_cd = encode_execute_calldata(&recipient, low_val, &[], 0, &[0u8; 32], &sig0);

    // 2. High-value ETH transfer (1.0 ETH) WITHOUT commit (leaf #1 — should revert on-chain)
    let high_val: u128 = 1_000_000_000_000_000_000; // 1.0 ETH
    let ih1 = hash_execute_intent(&tree0.domain, &recipient, high_val, &[], 0);
    let sig1 = tree0.sign(&master_seed, 1, [0xA1u8; 32], &ih1).unwrap();
    let high_val_no_commit_cd =
        encode_execute_calldata(&recipient, high_val, &[], 0, &[0u8; 32], &sig1);

    // 3. Phase 1 Commit + Phase 2 Execute for the SAME 1.0 ETH transfer (leaf #1 with commitSalt)
    let commit_salt = [0x55u8; 32];
    let commitment = compute_intent_commitment(&tree0.domain, &ih1, &commit_salt);
    let phase1_commit_cd = encode_commit_intent(&commitment);
    let phase2_exec_cd =
        encode_execute_calldata(&recipient, high_val, &[], 0, &commit_salt, &sig1);

    // 4. EIP-1271 read-only signature check + pure verifyView (leaf #2, before leaf #2 is burned)
    let eip1271_hash = keccak256(b"QVault EIP-1271 Post-Quantum Message");
    let sig_1271 = tree0
        .sign(&master_seed, 2, [0xA2u8; 32], &eip1271_hash)
        .unwrap();
    let eip1271_sig_encoded = encode_abi_pq_signature(&sig_1271);
    let mut eip1271_calldata = Vec::new();
    eip1271_calldata.extend_from_slice(&selector("isValidSignature(bytes32,bytes)"));
    eip1271_calldata.extend_from_slice(&eip1271_hash);
    eip1271_calldata.extend_from_slice(&u256_be_u64(64));
    eip1271_calldata.extend_from_slice(&u256_be_u64(eip1271_sig_encoded.len() as u64));
    eip1271_calldata.extend_from_slice(&eip1271_sig_encoded);
    let padded_1271 = eip1271_sig_encoded.len().div_ceil(32) * 32;
    eip1271_calldata.resize(4 + 64 + 32 + padded_1271, 0);

    let mut verify_view_calldata = Vec::new();
    verify_view_calldata
        .extend_from_slice(&selector("verifyView(bytes32,(uint32,bytes32,bytes,bytes32[]))"));
    verify_view_calldata.extend_from_slice(&eip1271_hash);
    verify_view_calldata.extend_from_slice(&u256_be_u64(64));
    verify_view_calldata.extend_from_slice(&encode_pq_signature_tuple(&sig_1271));

    // 5. Rotate XMSS root from Epoch #0 -> Epoch #1 (signed with leaf #2)
    let master_seed_1 = [0x44u8; 32];
    let freeze_secret_1 = [0x66u8; 32];
    let freeze_commitment_1 = compute_freeze_commitment(chain_id, &vault_salt, &freeze_secret_1);
    let domain_1 = VaultDomain {
        chain_id,
        vault_address: vault_addr,
        vault_salt,
        root_epoch: 1,
    };
    let tree1 = XmssTree::generate(&master_seed_1, domain_1, depth).unwrap();
    let rot_hash = hash_rotate_action(&tree0.domain, &tree1.root(), depth, &freeze_commitment_1, 0);
    let sig_rot = tree0.sign(&master_seed, 2, [0xA3u8; 32], &rot_hash).unwrap();
    let rotate_root_cd =
        encode_rotate_root_calldata(&tree1.root(), depth, &freeze_commitment_1, 0, &sig_rot);

    // 6. Post-rotation ETH transfer on Epoch #1 (0.05 ETH, leaf #0)
    let val_ep1: u128 = 50_000_000_000_000_000;
    let ih_ep1 = hash_execute_intent(&tree1.domain, &recipient, val_ep1, &[], 0);
    let sig_ep1 = tree1.sign(&master_seed_1, 0, [0xB0u8; 32], &ih_ep1).unwrap();
    let epoch1_exec_cd = encode_execute_calldata(&recipient, val_ep1, &[], 0, &[0u8; 32], &sig_ep1);

    // 7. Hash-locked Emergency Quantum Freeze (revealing freeze_secret_1)
    let freeze_cd = encode_emergency_freeze(&freeze_secret_1);

    // 8. Blocked ETH transfer while frozen (Epoch #1, leaf #1 — must revert VaultIsFrozen)
    let val_blocked: u128 = 10_000_000_000_000_000;
    let ih_blk = hash_execute_intent(&tree1.domain, &recipient, val_blocked, &[], 0);
    let sig_blk = tree1.sign(&master_seed_1, 1, [0xB1u8; 32], &ih_blk).unwrap();
    let frozen_blocked_cd =
        encode_execute_calldata(&recipient, val_blocked, &[], 0, &[0u8; 32], &sig_blk);

    // 9. Cold-storage XMSS Recovery -> Epoch #2 + finalizeRecovery + post-recovery spend
    let master_seed_2 = [0x88u8; 32];
    let freeze_secret_2 = [0x99u8; 32];
    let freeze_commitment_2 = compute_freeze_commitment(chain_id, &vault_salt, &freeze_secret_2);
    let domain_2 = VaultDomain {
        chain_id,
        vault_address: vault_addr,
        vault_salt,
        root_epoch: 2,
    };
    let tree2 = XmssTree::generate(&master_seed_2, domain_2, depth).unwrap();
    let rec_action =
        hash_recovery_action(&recovery_tree.domain, &tree2.root(), depth, &freeze_commitment_2);
    let rec_sig = recovery_tree
        .sign(&recovery_seed, 0, [0xC0u8; 32], &rec_action)
        .unwrap();
    assert!(verify_xmss_signature(
        &recovery_tree.domain,
        recovery_depth,
        &recovery_tree.root(),
        &rec_action,
        &rec_sig
    ));
    let initiate_recovery_cd =
        encode_initiate_recovery_calldata(&tree2.root(), depth, &freeze_commitment_2, &rec_sig);
    let finalize_recovery_cd = encode_finalize_recovery_calldata();

    let val_ep2: u128 = 20_000_000_000_000_000;
    let ih_ep2 = hash_execute_intent(&tree2.domain, &recipient, val_ep2, &[], 0);
    let sig_ep2 = tree2.sign(&master_seed_2, 0, [0xD0u8; 32], &ih_ep2).unwrap();
    let post_recovery_exec_cd =
        encode_execute_calldata(&recipient, val_ep2, &[], 0, &[0u8; 32], &sig_ep2);

    // 10. Real ERC-20 transfer (500 USDC) on Epoch #2 (leaf #1)
    let usdc_addr = arg_val(&args, "--usdc")
        .map(|s| parse_address(&s).expect("valid --usdc"))
        .unwrap_or([0xEEu8; 20]);
    let usdc_500_data = encode_erc20_transfer(&recipient, 500_000_000);
    let ih_erc20 = hash_execute_intent(&tree2.domain, &usdc_addr, 0, &usdc_500_data, 0);
    let sig_erc20 = tree2.sign(&master_seed_2, 1, [0xD1u8; 32], &ih_erc20).unwrap();
    let erc20_exec_cd =
        encode_execute_calldata(&usdc_addr, 0, &usdc_500_data, 0, &[0u8; 32], &sig_erc20);

    // 11. Atomic Multi-Call executeBatch (0.03 ETH + 250 USDC in 1 PQ signature, Epoch #2, leaf #2)
    let batch_calls = vec![
        BatchCall {
            to: recipient,
            value_wei: 30_000_000_000_000_000,
            data: Vec::new(),
        },
        BatchCall {
            to: usdc_addr,
            value_wei: 0,
            data: encode_erc20_transfer(&recipient, 250_000_000),
        },
    ];
    let ih_batch = hash_batch_intent(&tree2.domain, &batch_calls, 0);
    let sig_batch = tree2.sign(&master_seed_2, 2, [0xD2u8; 32], &ih_batch).unwrap();
    let batch_exec_cd = encode_execute_batch_calldata(&batch_calls, 0, &[0u8; 32], &sig_batch);

    // 12. Canonical ERC-4337 v0.7 validateUserOp + executeFromEntryPoint (Epoch #2, leaf #3)
    let mut exec_from_ep_cd = Vec::new();
    exec_from_ep_cd.extend_from_slice(&selector("executeFromEntryPoint(address,uint256,bytes)"));
    exec_from_ep_cd.extend_from_slice(&addr_word(&recipient));
    exec_from_ep_cd.extend_from_slice(&u256_be_u128(10_000_000_000_000_000)); // 0.01 ETH
    exec_from_ep_cd.extend_from_slice(&u256_be_u64(96));
    exec_from_ep_cd.extend_from_slice(&u256_be_u64(0));

    let user_op_hash = keccak256(b"QVault ERC-4337 v0.7 PackedUserOperation");
    let sig_4337 = tree2.sign(&master_seed_2, 3, [0xD3u8; 32], &user_op_hash).unwrap();
    let validate_uop_cd = encode_validate_user_op_calldata(
        &vault_addr,
        0,
        &exec_from_ep_cd,
        &user_op_hash,
        1_000_000_000_000_000, // 0.001 ETH EntryPoint prefund
        &sig_4337,
    );

    let out = json!({
        "vault": to_hex(&vault_addr),
        "recipient": to_hex(&recipient),
        "xmss_root_epoch0": to_hex(&tree0.root()),
        "xmss_root_epoch1": to_hex(&tree1.root()),
        "xmss_root_epoch2": to_hex(&tree2.root()),
        "sig0_bytes": sig0.total_bytes(),
        "direct_exec_calldata": to_hex(&direct_exec_cd),
        "high_val_no_commit_calldata": to_hex(&high_val_no_commit_cd),
        "phase1_commit_calldata": to_hex(&phase1_commit_cd),
        "phase2_exec_calldata": to_hex(&phase2_exec_cd),
        "eip1271_hash": to_hex(&eip1271_hash),
        "eip1271_signature_encoded": to_hex(&eip1271_sig_encoded),
        "eip1271_calldata": to_hex(&eip1271_calldata),
        "verify_view_calldata": to_hex(&verify_view_calldata),
        "rotate_root_calldata": to_hex(&rotate_root_cd),
        "epoch1_exec_calldata": to_hex(&epoch1_exec_cd),
        "freeze_calldata": to_hex(&freeze_cd),
        "frozen_blocked_exec_calldata": to_hex(&frozen_blocked_cd),
        "initiate_recovery_calldata": to_hex(&initiate_recovery_cd),
        "finalize_recovery_calldata": to_hex(&finalize_recovery_cd),
        "post_recovery_exec_calldata": to_hex(&post_recovery_exec_cd),
        "erc20_exec_calldata": to_hex(&erc20_exec_cd),
        "batch_exec_calldata": to_hex(&batch_exec_cd),
        "validate_user_op_calldata": to_hex(&validate_uop_cd),
        "execute_from_ep_calldata": to_hex(&exec_from_ep_cd),
        "usdc_balance_of_recipient": to_hex(&encode_erc20_balance_of(&recipient))
    });
    println!("{}", serde_json::to_string(&out).unwrap());
}
