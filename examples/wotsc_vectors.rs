use std::time::Instant;
use qvault::keccak::{keccak256, to_hex};
use qvault::wotsc::{WotsCXmssTree, WOTSC_LEN, WOTSC_TARGET_SUM};

fn main() {
    let chain_id: u64 = 1;
    let master_seed = keccak256(b"QVAULT-WOTSC-BENCH-SEED-V1");
    let vault_salt = keccak256(b"QVAULT-WOTSC-BENCH-SALT-V1");
    let vault_addr = [0x11u8; 20];
    let root_epoch: u32 = 0;
    let depth: u8 = 10;

    let t0 = Instant::now();
    let tree = WotsCXmssTree::build(&master_seed, chain_id, &vault_salt, root_epoch, depth);
    let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let randomizer = keccak256(b"QVAULT-WOTSC-RAND-0");
    let action_hash = keccak256(b"QVAULT-WOTSC-ACTION-0");
    let leaf_index: u32 = 0;

    let t1 = Instant::now();
    let (counter, sig, proof) = tree.sign(
        &master_seed,
        chain_id,
        &vault_addr,
        root_epoch,
        leaf_index,
        &randomizer,
        &action_hash,
    );
    let sign_ms = t1.elapsed().as_secs_f64() * 1000.0;

    assert!(tree.verify(
        chain_id,
        &vault_addr,
        root_epoch,
        leaf_index,
        &randomizer,
        counter,
        &action_hash,
        &sig,
        &proof
    ));

    let proof_hex: Vec<String> = proof.iter().map(|p| to_hex(p)).collect();
    let out = serde_json::json!({
        "chain_id": chain_id,
        "vault_addr": to_hex(&vault_addr),
        "vault_salt": to_hex(&vault_salt),
        "root_epoch": root_epoch,
        "depth": depth,
        "leaf_index": leaf_index,
        "xmss_root": to_hex(&tree.root),
        "randomizer": to_hex(&randomizer),
        "counter": counter,
        "action_hash": to_hex(&action_hash),
        "wots_sig": to_hex(&sig),
        "merkle_proof": proof_hex,
        "sig_bytes": sig.len(),
        "total_proof_bytes": sig.len() + 32 + 4 + proof.len() * 32 + 4,
        "chains": WOTSC_LEN,
        "target_sum": WOTSC_TARGET_SUM,
        "verifier_hashes": 46 * 7 - WOTSC_TARGET_SUM,
        "keygen_ms": keygen_ms,
        "sign_ms": sign_ms,
    });
    println!("{}", serde_json::to_string(&out).unwrap());
}
