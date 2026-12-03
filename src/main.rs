use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use qvault::abi::{
    compute_intent_commitment, encode_commit_intent, encode_erc20_transfer, encode_execute_calldata,
    hash_execute_intent,
};
use qvault::cli::{Command, help_text, parse_args};
use qvault::keccak::{parse_address, parse_bytes32, to_hex};
use qvault::keystore::{decrypt_secrets, load_keystore, random_bytes_32, save_keystore_atomic};
use qvault::vault::{LiveVaultSession, parse_decimal_units};
use qvault::web::run_web_server;
use qvault::wots::VaultDomain;
use qvault::xmss::{XmssTree, verify_xmss_signature};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    match cmd {
        Command::Help => {
            print!("{}", help_text());
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("qvault {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Serve(cfg) => match run_web_server(cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("serve error: {e}");
                ExitCode::from(1)
            }
        },
        Command::Init {
            name,
            keystore_path,
            passphrase,
            chain_id,
            depth,
        } => {
            let session = match LiveVaultSession::create(
                name,
                chain_id,
                depth,
                500_000_000_000_000_000,
                0,
                0,
            ) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("init error: {e}");
                    return ExitCode::from(1);
                }
            };
            let ks = match session.export_encrypted_keystore(&passphrase) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("encrypt error: {e}");
                    return ExitCode::from(1);
                }
            };
            if let Err(e) = save_keystore_atomic(Path::new(&keystore_path), &ks) {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
            println!(
                "QVault initialized ({} one-time WOTS+-128 leaves built in {} ms)",
                session.tree.leaf_count(),
                session.tree_gen_ms
            );
            println!("  Keystore:          {keystore_path} (AES-256-GCM + PBKDF2-HMAC-SHA256)");
            println!("  CREATE2 Address:   {}", ks.vault_address);
            println!("  XMSS Root:         {}", ks.xmss_root);
            println!("  Recovery Root:     {}", ks.recovery_root);
            println!("  Freeze Commitment: {}", ks.freeze_commitment);
            ExitCode::SUCCESS
        }
        Command::Sign {
            keystore_path,
            passphrase,
            asset,
            to,
            amount,
            commit_salt,
            deadline,
        } => {
            let path = Path::new(&keystore_path);
            let mut ks = match load_keystore(path) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            let secrets = match decrypt_secrets(&ks, &passphrase) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            let master_seed = parse_bytes32(&secrets.master_seed_hex).unwrap();
            let vault_addr = parse_address(&ks.vault_address).unwrap();
            let vault_salt = parse_bytes32(&ks.vault_salt).unwrap();
            let expected_root = parse_bytes32(&ks.xmss_root).unwrap();
            let domain = VaultDomain {
                chain_id: ks.chain_id,
                vault_address: vault_addr,
                vault_salt,
                root_epoch: ks.root_epoch,
            };

            let recipient = match parse_address(&to) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("invalid --to address: {e}");
                    return ExitCode::from(1);
                }
            };
            let (call_to, value_wei, call_data) = if asset.eq_ignore_ascii_case("USDC") {
                let units = parse_decimal_units(&amount, 6).unwrap();
                let usdc = parse_address("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48").unwrap();
                (usdc, 0u128, encode_erc20_transfer(&recipient, units))
            } else {
                let wei = parse_decimal_units(&amount, 18).unwrap();
                (recipient, wei, Vec::new())
            };

            let leaf_idx = ks.next_leaf_index;
            if leaf_idx >= (1u32 << ks.tree_depth) || ks.used_leaves.contains(&leaf_idx) {
                eprintln!("error: leaf #{leaf_idx} unavailable — rotate root first");
                return ExitCode::from(1);
            }

            // Burn leaf atomically on disk BEFORE returning signature!
            ks.next_leaf_index += 1;
            ks.used_leaves.push(leaf_idx);
            if let Err(e) = save_keystore_atomic(path, &ks) {
                eprintln!("failed to persist monotonic leaf burn: {e}");
                return ExitCode::from(1);
            }

            let tree = XmssTree::generate(&master_seed, domain, ks.tree_depth).unwrap();
            assert_eq!(tree.root(), expected_root);

            let intent_hash = hash_execute_intent(&domain, &call_to, value_wei, &call_data, deadline);
            let salt_bytes = commit_salt
                .as_deref()
                .map(|s| parse_bytes32(s).unwrap())
                .unwrap_or([0u8; 32]);
            let randomizer = random_bytes_32().unwrap();
            let sig = tree.sign(&master_seed, leaf_idx, randomizer, &intent_hash).unwrap();
            assert!(verify_xmss_signature(&domain, ks.tree_depth, &expected_root, &intent_hash, &sig));

            let exec_calldata =
                encode_execute_calldata(&call_to, value_wei, &call_data, deadline, &salt_bytes, &sig);

            let out = serde_json::json!({
                "vault": ks.vault_address,
                "chain_id": ks.chain_id,
                "root_epoch": ks.root_epoch,
                "leaf_index_burned": leaf_idx,
                "remaining_leaves": (1u32 << ks.tree_depth) - (ks.used_leaves.len() as u32),
                "intent_hash": to_hex(&intent_hash),
                "commit_calldata": if salt_bytes != [0u8; 32] {
                    Some(to_hex(&encode_commit_intent(&compute_intent_commitment(&domain, &intent_hash, &salt_bytes))))
                } else { None },
                "execute_calldata": to_hex(&exec_calldata),
                "signature_bytes": sig.total_bytes(),
                "verified_locally": true
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            ExitCode::SUCCESS
        }
        Command::Bench { depth } => {
            let seed = [0x42u8; 32];
            let domain = VaultDomain {
                chain_id: 1,
                vault_address: [0x11u8; 20],
                vault_salt: [0x22u8; 32],
                root_epoch: 0,
            };
            let t0 = Instant::now();
            let tree = XmssTree::generate(&seed, domain, depth).unwrap();
            let gen_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let action = [0xABu8; 32];
            let rand = [0xCDu8; 32];
            let t1 = Instant::now();
            let sig = tree.sign(&seed, 0, rand, &action).unwrap();
            let sign_us = t1.elapsed().as_secs_f64() * 1_000_000.0;

            let t2 = Instant::now();
            let ok = verify_xmss_signature(&domain, depth, &tree.root(), &action, &sig);
            let ver_us = t2.elapsed().as_secs_f64() * 1_000_000.0;
            assert!(ok);

            println!("QVault WOTS+-128 + XMSS Benchmark (depth={depth}, {} leaves):", tree.leaf_count());
            println!("  Merkle tree generation:  {gen_ms:.2} ms");
            println!("  Single WOTS+-128 sign:   {sign_us:.1} µs");
            println!("  Single XMSS verify:      {ver_us:.1} µs");
            println!("  Signature payload size:  {} bytes", sig.total_bytes());
            println!("  Root:                    {}", to_hex(&tree.root()));
            ExitCode::SUCCESS
        }
    }
}
