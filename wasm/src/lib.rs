#![allow(dead_code)]

#[path = "../../src/keccak.rs"]
mod keccak;
#[path = "../../src/wots.rs"]
mod wots;
#[path = "../../src/xmss.rs"]
mod xmss;
#[path = "../../src/abi.rs"]
mod abi;
#[path = "../../src/wotsc.rs"]
mod wotsc;

use std::alloc::{Layout, alloc, dealloc};
use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

use crate::abi::{
    compute_create2_address, compute_freeze_commitment, compute_intent_commitment,
    compute_safe_freeze_commitment, encode_approve_safe_tx_calldata, encode_commit_intent,
    encode_emergency_freeze, encode_erc20_balance_of, encode_erc20_transfer,
    encode_execute_calldata, encode_finalize_recovery_calldata, encode_initiate_recovery_calldata,
    encode_is_leaf_used, encode_qvault_deploy_bytecode, encode_rotate_root_calldata,
    encode_safe_configure_calldata, encode_safe_emergency_freeze_calldata,
    encode_safe_rotate_root_calldata, encode_safe_set_guard_calldata,
    encode_safe_set_module_guard_calldata, hash_execute_intent, hash_recovery_action,
    hash_rotate_action, hash_safe_rotate_action, hash_safe_tx_action, selector,
};
use crate::keccak::{keccak256, parse_address, parse_bytes32, to_hex};
use crate::wots::VaultDomain;
use crate::xmss::{XmssTree, verify_xmss_signature};

struct CachedTree {
    seed: [u8; 32],
    domain_seed: [u8; 32],
    depth: u8,
    tree: XmssTree,
}

thread_local! {
    static TREE_CACHE: RefCell<Option<CachedTree>> = const { RefCell::new(None) };
}

fn get_or_build_tree(seed: &[u8; 32], domain: VaultDomain, depth: u8) -> Result<XmssTree, String> {
    let dseed = domain.tree_domain_seed();
    let hit = TREE_CACHE.with(|c| {
        let borrow = c.borrow();
        if let Some(entry) = borrow.as_ref() {
            if entry.seed == *seed && entry.domain_seed == dseed && entry.depth == depth {
                let mut cloned = entry.tree.clone();
                cloned.domain.vault_address = domain.vault_address;
                return Some(cloned);
            }
        }
        None
    });
    if let Some(t) = hit {
        return Ok(t);
    }
    let tree = XmssTree::generate(seed, domain, depth)?;
    TREE_CACHE.with(|c| {
        *c.borrow_mut() = Some(CachedTree {
            seed: *seed,
            domain_seed: dseed,
            depth,
            tree: tree.clone(),
        });
    });
    Ok(tree)
}

static LAST_LEN: AtomicUsize = AtomicUsize::new(0);

#[unsafe(no_mangle)]
pub extern "C" fn qvault_alloc(len: usize) -> *mut u8 {
    let layout = Layout::from_size_align(len.max(1), 1).unwrap();
    unsafe { alloc(layout) }
}

#[unsafe(no_mangle)]
pub extern "C" fn qvault_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        let layout = Layout::from_size_align(len.max(1), 1).unwrap();
        unsafe { dealloc(ptr, layout) }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn qvault_last_len() -> usize {
    LAST_LEN.load(Ordering::SeqCst)
}

#[unsafe(no_mangle)]
pub extern "C" fn qvault_exec(req_ptr: *const u8, req_len: usize) -> *mut u8 {
    let req_bytes = unsafe { std::slice::from_raw_parts(req_ptr, req_len) };
    let resp_json = match dispatch(req_bytes) {
        Ok(val) => serde_json::to_vec(&val).unwrap_or_else(|e| {
            format!(r#"{{"error":"serialize: {e}"}}"#).into_bytes()
        }),
        Err(msg) => serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default(),
    };

    let out_len = resp_json.len();
    LAST_LEN.store(out_len, Ordering::SeqCst);
    let out_ptr = qvault_alloc(out_len);
    unsafe {
        std::ptr::copy_nonoverlapping(resp_json.as_ptr(), out_ptr, out_len);
    }
    out_ptr
}

fn decode_hex_vec(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")).unwrap_or(s.trim());
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if clean.len() % 2 != 0 {
        return Err("Odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let b = u8::from_str_radix(&clean[i..i + 2], 16)
            .map_err(|_| format!("Invalid hex at byte {}", i / 2))?;
        out.push(b);
    }
    Ok(out)
}

fn req_str<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .ok_or_else(|| format!("Missing string field `{key}`"))
}

fn req_u64(v: &Value, key: &str) -> Result<u64, String> {
    v.get(key)
        .and_then(|x| x.as_u64())
        .ok_or_else(|| format!("Missing integer field `{key}`"))
}

fn req_u128_str(v: &Value, key: &str) -> Result<u128, String> {
    if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
        s.trim()
            .parse::<u128>()
            .map_err(|_| format!("Invalid u128 string `{key}`"))
    } else if let Some(n) = v.get(key).and_then(|x| x.as_u64()) {
        Ok(n as u128)
    } else {
        Err(format!("Missing u128 field `{key}`"))
    }
}

fn dispatch(req_bytes: &[u8]) -> Result<Value, String> {
    let v: Value = serde_json::from_slice(req_bytes)
        .map_err(|e| format!("Invalid request JSON: {e}"))?;
    let op = req_str(&v, "op")?;

    match op {
        "build_vault" => op_build_vault(&v),
        "compute_commit" => op_compute_commit(&v),
        "sign_execute" => op_sign_execute(&v),
        "sign_rotate" => op_sign_rotate(&v),
        "encode_freeze" => op_encode_freeze(&v),
        "sign_recovery" => op_sign_recovery(&v),
        "encode_erc20_transfer" => op_encode_erc20_transfer(&v),
        "encode_reads" => op_encode_reads(&v),
        "safe_guard_setup" => op_safe_guard_setup(&v),
        "sign_safe_tx" => op_sign_safe_tx(&v),
        "encode_safe_freeze" => op_encode_safe_freeze(&v),
        "sign_safe_rotate" => op_sign_safe_rotate(&v),
        "wotsc_sign_and_verify" => op_wotsc_sign_and_verify(&v),
        other => Err(format!("Unknown WASM op `{other}`")),
    }
}

fn op_build_vault(v: &Value) -> Result<Value, String> {
    let chain_id = req_u64(v, "chain_id")?;
    let tree_depth = req_u64(v, "tree_depth")? as u8;
    let recovery_depth = v.get("recovery_tree_depth").and_then(|x| x.as_u64()).unwrap_or(4) as u8;
    let root_epoch = v.get("root_epoch").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let master_seed = parse_bytes32(req_str(v, "master_seed_hex")?)?;
    let recovery_seed = parse_bytes32(req_str(v, "recovery_seed_hex")?)?;
    let freeze_secret = parse_bytes32(req_str(v, "freeze_secret_hex")?)?;
    let vault_salt = parse_bytes32(req_str(v, "vault_salt_hex")?)?;
    let commit_threshold_wei = req_u128_str(v, "commit_threshold_wei")?;
    let min_commit_delay = v.get("min_commit_delay").and_then(|x| x.as_u64()).unwrap_or(1) as u32;
    let recovery_delay = v
        .get("recovery_delay_seconds")
        .and_then(|x| x.as_u64())
        .unwrap_or(2 * 24 * 3600);
    let entry_point = v
        .get("entry_point")
        .and_then(|x| x.as_str())
        .map(parse_address)
        .transpose()?
        .unwrap_or([0u8; 20]);

    let freeze_commitment = compute_freeze_commitment(chain_id, &vault_salt, &freeze_secret);

    let spend_domain = VaultDomain {
        chain_id,
        vault_address: [0u8; 20],
        vault_salt,
        root_epoch,
    };
    let spend_tree = get_or_build_tree(&master_seed, spend_domain, tree_depth)?;

    let rec_domain = VaultDomain {
        chain_id,
        vault_address: [0u8; 20],
        vault_salt,
        root_epoch: 1_000_000,
    };
    let rec_tree = XmssTree::generate(&recovery_seed, rec_domain, recovery_depth)?;

    let mut direct_deploy_bytecode = None;
    let mut counterfactual_address = None;

    if let Some(code_hex) = v.get("qvault_creation_code_hex").and_then(|x| x.as_str()) {
        let creation_code = decode_hex_vec(code_hex)?;
        let deploy_bytes = encode_qvault_deploy_bytecode(
            &creation_code,
            &spend_tree.root(),
            tree_depth,
            &rec_tree.root(),
            recovery_depth,
            &freeze_commitment,
            commit_threshold_wei,
            min_commit_delay,
            recovery_delay,
            &entry_point,
            &vault_salt,
        );
        if let Some(factory_hex) = v.get("factory_address").and_then(|x| x.as_str()) {
            let factory = parse_address(factory_hex)?;
            let init_hash = keccak256(&deploy_bytes);
            let predicted = compute_create2_address(&factory, &vault_salt, &init_hash);
            counterfactual_address = Some(to_hex(&predicted));
        }
        direct_deploy_bytecode = Some(to_hex(&deploy_bytes));
    }

    Ok(json!({
        "xmss_root": to_hex(&spend_tree.root()),
        "recovery_root": to_hex(&rec_tree.root()),
        "freeze_commitment": to_hex(&freeze_commitment),
        "tree_depth": tree_depth,
        "recovery_tree_depth": recovery_depth,
        "total_leaves": spend_tree.leaf_count(),
        "direct_deploy_bytecode": direct_deploy_bytecode,
        "counterfactual_address": counterfactual_address
    }))
}

fn op_compute_commit(v: &Value) -> Result<Value, String> {
    let domain = VaultDomain {
        chain_id: req_u64(v, "chain_id")?,
        vault_address: parse_address(req_str(v, "vault_address")?)?,
        vault_salt: parse_bytes32(req_str(v, "vault_salt_hex")?)?,
        root_epoch: req_u64(v, "root_epoch")? as u32,
    };
    let to = parse_address(req_str(v, "to")?)?;
    let value_wei = req_u128_str(v, "value_wei")?;
    let data = decode_hex_vec(v.get("data_hex").and_then(|x| x.as_str()).unwrap_or("0x"))?;
    let deadline = v.get("deadline").and_then(|x| x.as_u64()).unwrap_or(0);
    let commit_salt = parse_bytes32(req_str(v, "commit_salt_hex")?)?;

    let intent_hash = hash_execute_intent(&domain, &to, value_wei, &data, deadline);
    let commitment = compute_intent_commitment(&domain, &intent_hash, &commit_salt);
    let commit_calldata = encode_commit_intent(&commitment);

    Ok(json!({
        "intent_hash": to_hex(&intent_hash),
        "commitment": to_hex(&commitment),
        "commit_calldata": to_hex(&commit_calldata)
    }))
}

fn op_sign_execute(v: &Value) -> Result<Value, String> {
    let domain = VaultDomain {
        chain_id: req_u64(v, "chain_id")?,
        vault_address: parse_address(req_str(v, "vault_address")?)?,
        vault_salt: parse_bytes32(req_str(v, "vault_salt_hex")?)?,
        root_epoch: req_u64(v, "root_epoch")? as u32,
    };
    let tree_depth = req_u64(v, "tree_depth")? as u8;
    let master_seed = parse_bytes32(req_str(v, "master_seed_hex")?)?;
    let leaf_index = req_u64(v, "leaf_index")? as u32;
    let randomizer = parse_bytes32(req_str(v, "randomizer_hex")?)?;
    let to = parse_address(req_str(v, "to")?)?;
    let value_wei = req_u128_str(v, "value_wei")?;
    let data = decode_hex_vec(v.get("data_hex").and_then(|x| x.as_str()).unwrap_or("0x"))?;
    let deadline = v.get("deadline").and_then(|x| x.as_u64()).unwrap_or(0);
    let commit_salt = v
        .get("commit_salt_hex")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(parse_bytes32)
        .transpose()?
        .unwrap_or([0u8; 32]);

    let tree = get_or_build_tree(&master_seed, domain, tree_depth)?;
    let intent_hash = hash_execute_intent(&domain, &to, value_wei, &data, deadline);
    let sig = tree.sign(&master_seed, leaf_index, randomizer, &intent_hash)?;
    let verified = verify_xmss_signature(&domain, tree_depth, &tree.root(), &intent_hash, &sig);
    if !verified {
        return Err("WASM local WOTS+-128 + XMSS self-verification failed".to_string());
    }

    let calldata = encode_execute_calldata(&to, value_wei, &data, deadline, &commit_salt, &sig);
    Ok(json!({
        "xmss_root": to_hex(&tree.root()),
        "intent_hash": to_hex(&intent_hash),
        "leaf_index": leaf_index,
        "sig_bytes": sig.total_bytes(),
        "verified_locally": true,
        "execute_calldata": to_hex(&calldata)
    }))
}

fn op_sign_rotate(v: &Value) -> Result<Value, String> {
    let chain_id = req_u64(v, "chain_id")?;
    let vault_address = parse_address(req_str(v, "vault_address")?)?;
    let vault_salt = parse_bytes32(req_str(v, "vault_salt_hex")?)?;
    let root_epoch = req_u64(v, "root_epoch")? as u32;
    let tree_depth = req_u64(v, "tree_depth")? as u8;
    let master_seed = parse_bytes32(req_str(v, "master_seed_hex")?)?;
    let leaf_index = req_u64(v, "leaf_index")? as u32;
    let randomizer = parse_bytes32(req_str(v, "randomizer_hex")?)?;
    let new_master_seed = parse_bytes32(req_str(v, "new_master_seed_hex")?)?;
    let new_tree_depth = req_u64(v, "new_tree_depth")? as u8;
    let new_freeze_secret = parse_bytes32(req_str(v, "new_freeze_secret_hex")?)?;
    let deadline = v.get("deadline").and_then(|x| x.as_u64()).unwrap_or(0);

    let cur_domain = VaultDomain {
        chain_id,
        vault_address,
        vault_salt,
        root_epoch,
    };
    let next_domain = VaultDomain {
        chain_id,
        vault_address,
        vault_salt,
        root_epoch: root_epoch + 1,
    };

    let cur_tree = get_or_build_tree(&master_seed, cur_domain, tree_depth)?;
    let next_tree = get_or_build_tree(&new_master_seed, next_domain, new_tree_depth)?;
    let new_freeze_commitment = compute_freeze_commitment(chain_id, &vault_salt, &new_freeze_secret);

    let action_hash = hash_rotate_action(
        &cur_domain,
        &next_tree.root(),
        new_tree_depth,
        &new_freeze_commitment,
        deadline,
    );
    let sig = cur_tree.sign(&master_seed, leaf_index, randomizer, &action_hash)?;
    if !verify_xmss_signature(&cur_domain, tree_depth, &cur_tree.root(), &action_hash, &sig) {
        return Err("WASM rotateRoot self-verification failed".to_string());
    }

    let calldata = encode_rotate_root_calldata(
        &next_tree.root(),
        new_tree_depth,
        &new_freeze_commitment,
        deadline,
        &sig,
    );

    Ok(json!({
        "new_root_epoch": root_epoch + 1,
        "new_xmss_root": to_hex(&next_tree.root()),
        "new_freeze_commitment": to_hex(&new_freeze_commitment),
        "new_total_leaves": next_tree.leaf_count(),
        "leaf_index": leaf_index,
        "sig_bytes": sig.total_bytes(),
        "verified_locally": true,
        "rotate_calldata": to_hex(&calldata)
    }))
}

fn op_encode_freeze(v: &Value) -> Result<Value, String> {
    let freeze_secret = parse_bytes32(req_str(v, "freeze_secret_hex")?)?;
    let calldata = encode_emergency_freeze(&freeze_secret);
    Ok(json!({
        "freeze_calldata": to_hex(&calldata)
    }))
}

fn op_sign_recovery(v: &Value) -> Result<Value, String> {
    let chain_id = req_u64(v, "chain_id")?;
    let vault_address = parse_address(req_str(v, "vault_address")?)?;
    let vault_salt = parse_bytes32(req_str(v, "vault_salt_hex")?)?;
    let current_root_epoch = req_u64(v, "current_root_epoch")? as u32;
    let recovery_epoch = v
        .get("recovery_epoch")
        .and_then(|x| x.as_u64())
        .unwrap_or(1_000_000) as u32;
    let recovery_tree_depth = v
        .get("recovery_tree_depth")
        .and_then(|x| x.as_u64())
        .unwrap_or(4) as u8;
    let recovery_seed = parse_bytes32(req_str(v, "recovery_seed_hex")?)?;
    let recovery_leaf_index = req_u64(v, "recovery_leaf_index")? as u32;
    let randomizer = parse_bytes32(req_str(v, "randomizer_hex")?)?;
    let new_master_seed = parse_bytes32(req_str(v, "new_master_seed_hex")?)?;
    let new_tree_depth = req_u64(v, "new_tree_depth")? as u8;
    let new_freeze_secret = parse_bytes32(req_str(v, "new_freeze_secret_hex")?)?;

    let rec_domain = VaultDomain {
        chain_id,
        vault_address,
        vault_salt,
        root_epoch: recovery_epoch,
    };
    let next_domain = VaultDomain {
        chain_id,
        vault_address,
        vault_salt,
        root_epoch: current_root_epoch + 1,
    };

    let rec_tree = XmssTree::generate(&recovery_seed, rec_domain, recovery_tree_depth)?;
    let next_tree = XmssTree::generate(&new_master_seed, next_domain, new_tree_depth)?;
    let new_freeze_commitment = compute_freeze_commitment(chain_id, &vault_salt, &new_freeze_secret);

    let action_hash = hash_recovery_action(
        &rec_domain,
        &next_tree.root(),
        new_tree_depth,
        &new_freeze_commitment,
    );
    let rec_sig = rec_tree.sign(&recovery_seed, recovery_leaf_index, randomizer, &action_hash)?;
    if !verify_xmss_signature(
        &rec_domain,
        recovery_tree_depth,
        &rec_tree.root(),
        &action_hash,
        &rec_sig,
    ) {
        return Err("WASM recovery self-verification failed".to_string());
    }

    let init_cd = encode_initiate_recovery_calldata(
        &next_tree.root(),
        new_tree_depth,
        &new_freeze_commitment,
        &rec_sig,
    );
    let fin_cd = encode_finalize_recovery_calldata();

    Ok(json!({
        "new_root_epoch": current_root_epoch + 1,
        "new_xmss_root": to_hex(&next_tree.root()),
        "new_freeze_commitment": to_hex(&new_freeze_commitment),
        "new_total_leaves": next_tree.leaf_count(),
        "recovery_leaf_index": recovery_leaf_index,
        "sig_bytes": rec_sig.total_bytes(),
        "verified_locally": true,
        "initiate_recovery_calldata": to_hex(&init_cd),
        "finalize_recovery_calldata": to_hex(&fin_cd)
    }))
}

fn op_encode_erc20_transfer(v: &Value) -> Result<Value, String> {
    let recipient = parse_address(req_str(v, "recipient")?)?;
    let amount = req_u128_str(v, "amount_units")?;
    Ok(json!({
        "data_hex": to_hex(&encode_erc20_transfer(&recipient, amount))
    }))
}

fn op_encode_reads(v: &Value) -> Result<Value, String> {
    let leaf_index = v.get("leaf_index").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let owner = v
        .get("owner")
        .and_then(|x| x.as_str())
        .map(parse_address)
        .transpose()?;
    Ok(json!({
        "xmssRoot": to_hex(&selector("xmssRoot()")),
        "treeDepth": to_hex(&selector("treeDepth()")),
        "rootEpoch": to_hex(&selector("rootEpoch()")),
        "usedLeafCount": to_hex(&selector("usedLeafCount()")),
        "remainingLeaves": to_hex(&selector("remainingLeaves()")),
        "frozen": to_hex(&selector("frozen()")),
        "commitThresholdWei": to_hex(&selector("commitThresholdWei()")),
        "vaultSalt": to_hex(&selector("vaultSalt()")),
        "pendingRecovery": to_hex(&selector("pendingRecovery()")),
        "finalizeRecovery": to_hex(&selector("finalizeRecovery()")),
        "isLeafUsed": to_hex(&encode_is_leaf_used(leaf_index)),
        "erc20BalanceOf": owner.map(|o| to_hex(&encode_erc20_balance_of(&o)))
    }))
}

fn op_safe_guard_setup(v: &Value) -> Result<Value, String> {
    let chain_id = req_u64(v, "chain_id")?;
    let guard_address = parse_address(req_str(v, "guard_address")?)?;
    let safe_address = parse_address(req_str(v, "safe_address")?)?;
    let tree_depth = req_u64(v, "tree_depth")? as u8;
    let master_seed = parse_bytes32(req_str(v, "master_seed_hex")?)?;
    let vault_salt = parse_bytes32(req_str(v, "vault_salt_hex")?)?;
    let freeze_secret = parse_bytes32(req_str(v, "freeze_secret_hex")?)?;
    let min_value_wei = req_u128_str(v, "min_value_wei").unwrap_or(0);
    let guard_all_calls = v.get("guard_all_calls").and_then(|x| x.as_bool()).unwrap_or(true);
    let include_module_guard = v
        .get("include_module_guard")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);

    let domain = VaultDomain {
        chain_id,
        vault_address: safe_address,
        vault_salt,
        root_epoch: 0,
    };
    let tree = get_or_build_tree(&master_seed, domain, tree_depth)?;
    let freeze_commitment = compute_safe_freeze_commitment(
        chain_id,
        &guard_address,
        &safe_address,
        &vault_salt,
        &freeze_secret,
    );

    let configure_cd = encode_safe_configure_calldata(
        &tree.root(),
        tree_depth,
        &vault_salt,
        &freeze_commitment,
        min_value_wei,
        guard_all_calls,
    );
    let set_guard_cd = encode_safe_set_guard_calldata(&guard_address);
    let set_module_guard_cd = encode_safe_set_module_guard_calldata(&guard_address);

    let mut txs = vec![
        json!({
            "to": to_hex(&guard_address),
            "value": "0",
            "data": to_hex(&configure_cd)
        }),
        json!({
            "to": to_hex(&safe_address),
            "value": "0",
            "data": to_hex(&set_guard_cd)
        }),
    ];
    if include_module_guard {
        txs.push(json!({
            "to": to_hex(&safe_address),
            "value": "0",
            "data": to_hex(&set_module_guard_cd)
        }));
    }

    let safe_tx_builder_batch = json!({
        "version": "1.0",
        "chainId": chain_id.to_string(),
        "meta": {
            "name": "Enable QVault Post-Quantum Guard",
            "description": "Attach QVault WOTS+-128 + XMSS quantum-resistant co-signing guard to this Safe without moving funds."
        },
        "transactions": txs
    });

    Ok(json!({
        "xmss_root": to_hex(&tree.root()),
        "tree_depth": tree_depth,
        "total_leaves": tree.leaf_count(),
        "freeze_commitment": to_hex(&freeze_commitment),
        "configure_safe_calldata": to_hex(&configure_cd),
        "set_guard_calldata": to_hex(&set_guard_cd),
        "set_module_guard_calldata": to_hex(&set_module_guard_cd),
        "safe_tx_builder_json": safe_tx_builder_batch
    }))
}

fn op_sign_safe_tx(v: &Value) -> Result<Value, String> {
    let chain_id = req_u64(v, "chain_id")?;
    let guard_address = parse_address(req_str(v, "guard_address")?)?;
    let safe_address = parse_address(req_str(v, "safe_address")?)?;
    let vault_salt = parse_bytes32(req_str(v, "vault_salt_hex")?)?;
    let root_epoch = req_u64(v, "root_epoch")? as u32;
    let tree_depth = req_u64(v, "tree_depth")? as u8;
    let master_seed = parse_bytes32(req_str(v, "master_seed_hex")?)?;
    let leaf_index = req_u64(v, "leaf_index")? as u32;
    let randomizer = parse_bytes32(req_str(v, "randomizer_hex")?)?;
    let safe_nonce = req_u64(v, "safe_nonce")?;
    let to = parse_address(req_str(v, "to")?)?;
    let value_wei = req_u128_str(v, "value_wei")?;
    let data = decode_hex_vec(v.get("data_hex").and_then(|x| x.as_str()).unwrap_or("0x"))?;
    let operation = v.get("operation").and_then(|x| x.as_u64()).unwrap_or(0) as u8;
    let deadline = v.get("deadline").and_then(|x| x.as_u64()).unwrap_or(0);

    let domain = VaultDomain {
        chain_id,
        vault_address: safe_address,
        vault_salt,
        root_epoch,
    };
    let tree = get_or_build_tree(&master_seed, domain, tree_depth)?;
    let action_hash = hash_safe_tx_action(
        chain_id,
        &guard_address,
        &safe_address,
        root_epoch,
        safe_nonce,
        &to,
        value_wei,
        &data,
        operation,
        deadline,
    );
    let sig = tree.sign(&master_seed, leaf_index, randomizer, &action_hash)?;
    if !verify_xmss_signature(&domain, tree_depth, &tree.root(), &action_hash, &sig) {
        return Err("WASM Safe Guard self-verification failed".to_string());
    }

    let calldata = encode_approve_safe_tx_calldata(
        &safe_address,
        safe_nonce,
        &to,
        value_wei,
        &data,
        operation,
        deadline,
        &sig,
    );

    Ok(json!({
        "xmss_root": to_hex(&tree.root()),
        "action_hash": to_hex(&action_hash),
        "leaf_index": leaf_index,
        "sig_bytes": sig.total_bytes(),
        "verified_locally": true,
        "approve_safe_tx_calldata": to_hex(&calldata)
    }))
}

fn op_encode_safe_freeze(v: &Value) -> Result<Value, String> {
    let safe_address = parse_address(req_str(v, "safe_address")?)?;
    let freeze_secret = parse_bytes32(req_str(v, "freeze_secret_hex")?)?;
    let calldata = encode_safe_emergency_freeze_calldata(&safe_address, &freeze_secret);
    Ok(json!({
        "freeze_calldata": to_hex(&calldata)
    }))
}

fn op_sign_safe_rotate(v: &Value) -> Result<Value, String> {
    let chain_id = req_u64(v, "chain_id")?;
    let guard_address = parse_address(req_str(v, "guard_address")?)?;
    let safe_address = parse_address(req_str(v, "safe_address")?)?;
    let vault_salt = parse_bytes32(req_str(v, "vault_salt_hex")?)?;
    let root_epoch = req_u64(v, "root_epoch")? as u32;
    let tree_depth = req_u64(v, "tree_depth")? as u8;
    let master_seed = parse_bytes32(req_str(v, "master_seed_hex")?)?;
    let leaf_index = req_u64(v, "leaf_index")? as u32;
    let randomizer = parse_bytes32(req_str(v, "randomizer_hex")?)?;
    let new_master_seed = parse_bytes32(req_str(v, "new_master_seed_hex")?)?;
    let new_tree_depth = req_u64(v, "new_tree_depth")? as u8;
    let new_freeze_secret = parse_bytes32(req_str(v, "new_freeze_secret_hex")?)?;
    let deadline = v.get("deadline").and_then(|x| x.as_u64()).unwrap_or(0);

    let cur_domain = VaultDomain {
        chain_id,
        vault_address: safe_address,
        vault_salt,
        root_epoch,
    };
    let next_domain = VaultDomain {
        chain_id,
        vault_address: safe_address,
        vault_salt,
        root_epoch: root_epoch + 1,
    };
    let cur_tree = get_or_build_tree(&master_seed, cur_domain, tree_depth)?;
    let next_tree = get_or_build_tree(&new_master_seed, next_domain, new_tree_depth)?;
    let new_freeze_commitment = compute_safe_freeze_commitment(
        chain_id,
        &guard_address,
        &safe_address,
        &vault_salt,
        &new_freeze_secret,
    );

    let action_hash = hash_safe_rotate_action(
        chain_id,
        &guard_address,
        &safe_address,
        root_epoch,
        &next_tree.root(),
        new_tree_depth,
        &new_freeze_commitment,
        deadline,
    );
    let sig = cur_tree.sign(&master_seed, leaf_index, randomizer, &action_hash)?;
    if !verify_xmss_signature(&cur_domain, tree_depth, &cur_tree.root(), &action_hash, &sig) {
        return Err("WASM Safe Guard rotateRoot self-verification failed".to_string());
    }

    let calldata = encode_safe_rotate_root_calldata(
        &safe_address,
        &next_tree.root(),
        new_tree_depth,
        &new_freeze_commitment,
        deadline,
        &sig,
    );

    Ok(json!({
        "new_root_epoch": root_epoch + 1,
        "new_xmss_root": to_hex(&next_tree.root()),
        "new_freeze_commitment": to_hex(&new_freeze_commitment),
        "new_total_leaves": next_tree.leaf_count(),
        "leaf_index": leaf_index,
        "sig_bytes": sig.total_bytes(),
        "verified_locally": true,
        "rotate_calldata": to_hex(&calldata)
    }))
}

fn op_wotsc_sign_and_verify(v: &Value) -> Result<Value, String> {
    let chain_id = req_u64(v, "chain_id")?;
    let vault_address = parse_address(req_str(v, "vault_address")?)?;
    let vault_salt = parse_bytes32(req_str(v, "vault_salt_hex")?)?;
    let root_epoch = v.get("root_epoch").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let tree_depth = req_u64(v, "tree_depth")? as u8;
    if tree_depth == 0 || tree_depth > 14 {
        return Err("WOTS+C-128 tree_depth must be between 1 and 14".to_string());
    }
    let master_seed = parse_bytes32(req_str(v, "master_seed_hex")?)?;
    let leaf_index = v.get("leaf_index").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let randomizer = parse_bytes32(req_str(v, "randomizer_hex")?)?;
    let action_hash = parse_bytes32(req_str(v, "action_hash_hex")?)?;

    let tree = wotsc::WotsCXmssTree::build(&master_seed, chain_id, &vault_salt, root_epoch, tree_depth);
    let (counter, sig, proof) = tree.sign(
        &master_seed,
        chain_id,
        &vault_address,
        root_epoch,
        leaf_index,
        &randomizer,
        &action_hash,
    );
    let digest = wotsc::wotsc_message_digest(
        chain_id,
        &vault_address,
        root_epoch,
        leaf_index,
        &randomizer,
        counter,
        &action_hash,
    );
    let (digits, digit_sum) = wotsc::extract_base8_digits(&digest);
    let verifier_hashes: u32 = digits.iter().map(|&d| (wotsc::WOTSC_MAX_STEP - d) as u32).sum();
    if digit_sum != wotsc::WOTSC_TARGET_SUM || verifier_hashes != 122 {
        return Err("WOTS+C-128 target-sum invariant violated".to_string());
    }
    if !tree.verify(
        chain_id,
        &vault_address,
        root_epoch,
        leaf_index,
        &randomizer,
        counter,
        &action_hash,
        &sig,
        &proof,
    ) {
        return Err("WASM WOTS+C-128 self-verification failed".to_string());
    }

    let proof_hex: Vec<String> = proof.iter().map(|p| to_hex(p)).collect();
    Ok(json!({
        "scheme": "WOTS+C-128",
        "w": wotsc::WOTSC_W,
        "L": wotsc::WOTSC_LEN,
        "T": wotsc::WOTSC_TARGET_SUM,
        "xmss_root": to_hex(&tree.root),
        "vault_salt": to_hex(&vault_salt),
        "vault_addr": to_hex(&vault_address),
        "depth": tree_depth,
        "total_leaves": 1u32 << tree_depth,
        "leaf_index": leaf_index,
        "randomizer": to_hex(&randomizer),
        "counter": counter,
        "action_hash": to_hex(&action_hash),
        "digit_sum": digit_sum,
        "constant_verifier_hashes": verifier_hashes,
        "sig_bytes": sig.len(),
        "total_proof_bytes": sig.len() + 32 + 4 + 4 + proof.len() * 32,
        "wots_sig": to_hex(&sig),
        "merkle_proof": proof_hex,
        "verified_locally": true
    }))
}
