use std::path::PathBuf;

use qvault::abi::{
    compute_create2_address, compute_freeze_commitment, compute_intent_commitment,
    encode_erc20_transfer, encode_execute_calldata, hash_execute_intent, selector,
};
use qvault::cli::{Command, parse_args};
use qvault::keccak::{keccak256, parse_address, parse_bytes32, to_hex};
use qvault::keystore::{
    EncryptedKeystore, VaultSecrets, decrypt_secrets, encrypt_secrets, load_keystore,
    save_keystore_atomic,
};
use qvault::vault::{LiveVaultSession, parse_decimal_units};
use qvault::analytics::AnalyticsStore;
use qvault::web::{AppState, RequestMeta, route_request, route_request_with_meta};
use qvault::wots::{VaultDomain, digest_to_digits};
use qvault::wotsc::{
    WOTSC_LEN, WOTSC_MAX_STEP, WOTSC_SIG_BYTES, WOTSC_TARGET_SUM, WotsCXmssTree,
    extract_base8_digits, wotsc_message_digest,
};
use qvault::xmss::{XmssTree, verify_xmss_signature};

#[test]
fn keccak256_matches_official_ethereum_vectors() {
    // Empty input
    assert_eq!(
        to_hex(&keccak256(b"")),
        "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    // "abc"
    assert_eq!(
        to_hex(&keccak256(b"abc")),
        "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    // Standard ERC-20 transfer(address,uint256) selector = 0xa9059cbb
    assert_eq!(selector("transfer(address,uint256)"), [0xa9, 0x05, 0x9c, 0xbb]);
    // Multi-block input (>136 bytes)
    let long = vec![0x61u8; 200];
    let h1 = keccak256(&long);
    assert_ne!(h1, [0u8; 32]);
    // Deterministic
    assert_eq!(h1, keccak256(&long));
}

#[test]
fn wots_digits_and_checksum_are_in_bounds() {
    let d_zero = [0x00u8; 16];
    let digits = digest_to_digits(&d_zero);
    // 32 nibbles of 0 => checksum = 32 * 15 = 480 = 0x1E0
    assert_eq!(digits[32], 0x1);
    assert_eq!(digits[33], 0xE);
    assert_eq!(digits[34], 0x0);

    let d_max = [0xFFu8; 16];
    let digits_max = digest_to_digits(&d_max);
    // 32 nibbles of 15 => checksum = 0
    assert_eq!(digits_max[32], 0);
    assert_eq!(digits_max[33], 0);
    assert_eq!(digits_max[34], 0);
}

#[test]
fn xmss_sign_verify_and_tamper_resistance() {
    let seed = [0x42u8; 32];
    let domain = VaultDomain {
        chain_id: 1,
        vault_address: [0x11u8; 20],
        vault_salt: [0x22u8; 32],
        root_epoch: 0,
    };
    let tree = XmssTree::generate(&seed, domain, 6).expect("tree gen");
    assert_eq!(tree.leaf_count(), 64);

    let action = keccak256(b"send 1 ETH to Alice");
    let rand = [0x99u8; 32];
    let sig = tree.sign(&seed, 17, rand, &action).expect("sign");
    assert_eq!(sig.total_bytes(), 4 + 32 + 560 + 6 * 32);

    // Valid signature passes
    assert!(verify_xmss_signature(&domain, 6, &tree.root(), &action, &sig));

    // Tampered action hash fails
    let mut bad_action = action;
    bad_action[0] ^= 0x01;
    assert!(!verify_xmss_signature(&domain, 6, &tree.root(), &bad_action, &sig));

    // Tampered WOTS signature byte fails
    let mut bad_sig = sig.clone();
    bad_sig.wots_sig[123] ^= 0x80;
    assert!(!verify_xmss_signature(&domain, 6, &tree.root(), &action, &bad_sig));

    // Tampered Merkle proof fails
    let mut bad_proof = sig.clone();
    bad_proof.merkle_proof[2][5] ^= 0x04;
    assert!(!verify_xmss_signature(&domain, 6, &tree.root(), &action, &bad_proof));

    // Cross-chain replay fails
    let other_chain = VaultDomain { chain_id: 8453, ..domain };
    assert!(!verify_xmss_signature(&other_chain, 6, &tree.root(), &action, &sig));

    // Cross-vault replay fails
    let other_vault = VaultDomain { vault_address: [0x99u8; 20], ..domain };
    assert!(!verify_xmss_signature(&other_vault, 6, &tree.root(), &action, &sig));

    // Cross-epoch replay fails
    let other_epoch = VaultDomain { root_epoch: 1, ..domain };
    assert!(!verify_xmss_signature(&other_epoch, 6, &tree.root(), &action, &sig));
}

#[test]
fn keystore_aes256_gcm_roundtrip_and_atomic_io() {
    let secrets = VaultSecrets {
        master_seed_hex: to_hex(&[0xAAu8; 32]),
        recovery_seed_hex: to_hex(&[0xBBu8; 32]),
        freeze_secret_hex: to_hex(&[0xCCu8; 32]),
    };
    let (salt_b64, nonce_b64, ciphertext_b64) =
        encrypt_secrets(&secrets, "strong-quantum-pass", 10_000).expect("encrypt");

    let ks = EncryptedKeystore {
        format: "qvault-keystore-v1".to_string(),
        vault_name: "Test".to_string(),
        chain_id: 1,
        vault_address: to_hex(&[0x11u8; 20]),
        vault_salt: to_hex(&[0x22u8; 32]),
        xmss_root: to_hex(&[0x33u8; 32]),
        tree_depth: 10,
        root_epoch: 0,
        recovery_root: to_hex(&[0x44u8; 32]),
        recovery_tree_depth: 4,
        freeze_commitment: to_hex(&[0x55u8; 32]),
        next_leaf_index: 0,
        used_leaves: vec![],
        kdf: "PBKDF2-HMAC-SHA256".to_string(),
        kdf_iterations: 10_000,
        salt_b64,
        nonce_b64,
        ciphertext_b64,
    };

    let tmp_path = PathBuf::from(format!(
        "/tmp/qvault-test-ks-{}.json",
        std::process::id()
    ));
    save_keystore_atomic(&tmp_path, &ks).expect("save atomic");
    let loaded = load_keystore(&tmp_path).expect("load");
    let _ = std::fs::remove_file(&tmp_path);

    let decrypted = decrypt_secrets(&loaded, "strong-quantum-pass").expect("decrypt");
    assert_eq!(decrypted.master_seed_hex, secrets.master_seed_hex);
    assert_eq!(decrypted.freeze_secret_hex, secrets.freeze_secret_hex);

    // Wrong passphrase rejected
    assert!(decrypt_secrets(&loaded, "wrong-passphrase").is_err());
}

#[test]
fn live_vault_full_lifecycle_commit_reveal_rotate_freeze_recover() {
    let mut v = LiveVaultSession::create(
        "Treasury".to_string(),
        1,
        6, // 64 leaves
        500_000_000_000_000_000, // 0.5 ETH threshold
        10_000_000_000_000_000_000,
        25_000_000_000,
    )
    .expect("create vault");

    let recipient = "0x000000000000000000000000000000000000dEaD";

    // 1. Direct low-value ETH transfer (< 0.5 ETH) works without commit
    let (sig0, cd0, item0) = v
        .execute_transfer("ETH", recipient, "0.1", 0, None)
        .expect("low value transfer");
    assert_eq!(sig0.leaf_index, 0);
    assert!(!cd0.is_empty());
    assert_eq!(item0.leaf_index, Some(0));

    // 2. High-value ETH transfer (>= 0.5 ETH) WITHOUT commit is rejected
    let err = v.execute_transfer("ETH", recipient, "1.0", 0, None).unwrap_err();
    assert!(err.contains("Commit-Reveal required"));

    // 3. Phase 1 Commit + Phase 2 Execute succeeds
    let (_commitment, salt, commit_cd) = v
        .commit_transfer("ETH", recipient, "1.0", 0)
        .expect("commit");
    assert_eq!(commit_cd.len(), 36);
    let (sig1, _cd1, _item1) = v
        .execute_transfer("ETH", recipient, "1.0", 0, Some(&to_hex(&salt)))
        .expect("phase 2 execute");
    assert_eq!(sig1.leaf_index, 1);

    // 4. USDC ERC-20 transfer succeeds
    let (sig2, _cd2, _) = v
        .execute_transfer("USDC", recipient, "250.50", 0, None)
        .expect("usdc transfer");
    assert_eq!(sig2.leaf_index, 2);

    // 5. Rotate XMSS root resets leaf budget at exact same vault address
    let addr_before = v.vault_address;
    let rot_item = v.rotate_root(6).expect("rotate");
    assert_eq!(rot_item.kind, "rotate");
    assert_eq!(v.vault_address, addr_before);
    assert_eq!(v.tree.domain.root_epoch, 1);
    assert_eq!(v.next_leaf_index, 0);
    assert!(v.used_leaves.is_empty());

    // 6. Emergency freeze blocks transfers
    v.emergency_freeze().expect("freeze");
    assert!(v.frozen);
    assert!(v.execute_transfer("ETH", recipient, "0.01", 0, None).is_err());

    // 7. Cold-storage XMSS recovery unfreezes and rotates to Epoch #2
    let rec_item = v.recover_and_unfreeze().expect("recover");
    assert_eq!(rec_item.kind, "recover");
    assert!(!v.frozen);
    assert_eq!(v.tree.domain.root_epoch, 2);
    assert_ne!(rec_item.calldata_hex, "0x");

    // 8. Can spend again on Epoch #2
    let (sig_post, _, _) = v
        .execute_transfer("ETH", recipient, "0.05", 0, None)
        .expect("spend after recovery");
    assert_eq!(sig_post.leaf_index, 0);
}

#[test]
fn web_router_handles_health_ui_and_vault_api_end_to_end() {
    let state = AppState::default();

    assert_eq!(route_request("GET", "/", &[], &state).status, 200);
    assert_eq!(route_request("HEAD", "/", &[], &state).status, 200);
    assert_eq!(route_request("GET", "/health", &[], &state).status, 200);
    assert_eq!(route_request("HEAD", "/health", &[], &state).status, 200);
    assert_eq!(route_request("GET", "/nonexistent", &[], &state).status, 404);

    // Create vault (depth 6 for fast test)
    let create_resp = route_request(
        "POST",
        "/api/vault/create",
        br#"{"name":"CI Vault","chain_id":1,"tree_depth":6,"commit_threshold_eth":"0.5"}"#,
        &state,
    );
    assert_eq!(create_resp.status, 200);
    let created: serde_json::Value = serde_json::from_slice(&create_resp.body).unwrap();
    let vid = created["id"].as_str().unwrap().to_string();

    // Commit
    let commit_body = format!(
        r#"{{"vault_id":"{vid}","asset":"ETH","to":"0x000000000000000000000000000000000000dEaD","amount":"1.5"}}"#
    );
    let commit_resp = route_request("POST", "/api/vault/commit", commit_body.as_bytes(), &state);
    assert_eq!(commit_resp.status, 200);
    let committed: serde_json::Value = serde_json::from_slice(&commit_resp.body).unwrap();
    let salt = committed["commit_salt"].as_str().unwrap();

    // Execute
    let exec_body = format!(
        r#"{{"vault_id":"{vid}","asset":"ETH","to":"0x000000000000000000000000000000000000dEaD","amount":"1.5","commit_salt":"{salt}"}}"#
    );
    let exec_resp = route_request("POST", "/api/vault/execute", exec_body.as_bytes(), &state);
    assert_eq!(exec_resp.status, 200);

    // Freeze
    let freeze_resp = route_request(
        "POST",
        "/api/vault/freeze",
        format!(r#"{{"vault_id":"{vid}"}}"#).as_bytes(),
        &state,
    );
    assert_eq!(freeze_resp.status, 200);

    // Recover
    let rec_resp = route_request(
        "POST",
        "/api/vault/recover",
        format!(r#"{{"vault_id":"{vid}"}}"#).as_bytes(),
        &state,
    );
    assert_eq!(rec_resp.status, 200);

    // Export keystore
    let exp_resp = route_request(
        "POST",
        "/api/vault/export",
        format!(r#"{{"vault_id":"{vid}","passphrase":"super-secret-pass"}}"#).as_bytes(),
        &state,
    );
    assert_eq!(exp_resp.status, 200);
    let ks: EncryptedKeystore = serde_json::from_slice(&exp_resp.body).unwrap();
    assert!(decrypt_secrets(&ks, "super-secret-pass").is_ok());
}

#[test]
fn cli_parser_and_abi_helpers() {
    let cmd = parse_args(&["bench".into(), "--depth".into(), "8".into()]).unwrap();
    assert!(matches!(cmd, Command::Bench { depth: 8 }));

    let units = parse_decimal_units("1.25", 18).unwrap();
    assert_eq!(units, 1_250_000_000_000_000_000);

    let recipient = parse_address("0x000000000000000000000000000000000000dEaD").unwrap();
    let cd = encode_erc20_transfer(&recipient, 1_000_000);
    assert_eq!(cd.len(), 68);
    assert_eq!(&cd[0..4], &[0xa9, 0x05, 0x9c, 0xbb]);

    let fc = compute_freeze_commitment(1, &[0x11; 32], &[0x22; 32]);
    assert_eq!(fc.len(), 32);

    let c2 = compute_create2_address(&[0x11; 20], &[0x22; 32], &[0x33; 32]);
    assert_eq!(c2.len(), 20);

    let domain = VaultDomain {
        chain_id: 1,
        vault_address: c2,
        vault_salt: [0x22; 32],
        root_epoch: 0,
    };
    let ih = hash_execute_intent(&domain, &recipient, 100, &[], 0);
    let _cm = compute_intent_commitment(&domain, &ih, &[0x44; 32]);
    let tree = XmssTree::generate(&[0x55; 32], domain, 4).unwrap();
    let sig = tree.sign(&[0x55; 32], 0, [0x66; 32], &ih).unwrap();
    let exec_cd = encode_execute_calldata(&recipient, 100, &[], 0, &[0u8; 32], &sig);
    assert!(exec_cd.len() > 700);
    let _ = parse_bytes32(&to_hex(&ih)).unwrap();
}

#[test]
fn wasm_artifacts_and_persistent_analytics_endpoints_work() {
    let tmp_dir = PathBuf::from(format!("/tmp/qvault-analytics-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let analytics = AnalyticsStore::new(Some(tmp_dir.clone()), Some("test-admin-secret".to_string()));
    let state = AppState::with_analytics(analytics);

    // 1. /qvault.wasm serves valid WebAssembly magic header (\0asm)
    let wasm_resp = route_request("GET", "/qvault.wasm", &[], &state);
    assert_eq!(wasm_resp.status, 200);
    assert_eq!(wasm_resp.content_type, "application/wasm");
    assert_eq!(&wasm_resp.body[0..4], b"\0asm");

    // 2. /api/artifacts serves real compiled QVault & QVaultFactory bytecodes
    let art_resp = route_request("GET", "/api/artifacts", &[], &state);
    assert_eq!(art_resp.status, 200);
    let art: serde_json::Value = serde_json::from_slice(&art_resp.body).unwrap();
    assert!(art["QVault"]["bytecode"].as_str().unwrap().starts_with("0x60"));
    assert!(art["QVaultFactory"]["bytecode"].as_str().unwrap().starts_with("0x60"));

    // 3. POST /api/event records privacy-safe telemetry (truncates vault address prefix)
    let ev_resp = route_request(
        "POST",
        "/api/event",
        br#"{"event_type":"onchain_deploy","mode":"onchain","chain_id":84532,"tree_depth":10,"vault_address":"0x1234567890abcdef1234567890abcdef12345678","tx_hash":"0xaaaa"}"#,
        &state,
    );
    assert_eq!(ev_resp.status, 200);

    // 4. Unauthorized admin request rejected with 401
    let unauth = route_request("GET", "/api/admin/stats", &[], &state);
    assert_eq!(unauth.status, 401);

    // 5. Authorized admin request returns persistent stats + truncated vault prefix
    let meta = RequestMeta {
        authorization: Some("Bearer test-admin-secret".to_string()),
        user_agent: Some("test-agent".to_string()),
        referer: None,
    };
    let stats_resp = route_request_with_meta("GET", "/api/admin/stats", &[], &state, &meta);
    assert_eq!(stats_resp.status, 200);
    let stats: serde_json::Value = serde_json::from_slice(&stats_resp.body).unwrap();
    assert_eq!(stats["total_events"], 1);
    assert_eq!(stats["onchain_deploys"], 1);
    assert_eq!(stats["recent_events"][0]["vault_prefix"], "0x12345678");

    let events_resp = route_request_with_meta("GET", "/api/admin/events?limit=10", &[], &state, &meta);
    assert_eq!(events_resp.status, 200);
    let evs: serde_json::Value = serde_json::from_slice(&events_resp.body).unwrap();
    assert_eq!(evs["count"], 1);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn safe_manifest_social_card_and_head_routes_work() {
    let state = AppState::default();

    // GET + HEAD Safe App manifest, icon, OG card, robots.txt, sitemap.xml
    for (path, expected_ct) in [
        ("/manifest.json", "application/json; charset=utf-8"),
        ("/safe-icon.svg", "image/svg+xml"),
        ("/og-card.png", "image/png"),
        ("/robots.txt", "text/plain; charset=utf-8"),
        ("/sitemap.xml", "application/xml; charset=utf-8"),
    ] {
        let get_resp = route_request("GET", path, &[], &state);
        assert_eq!(get_resp.status, 200, "GET {path} failed");
        assert_eq!(get_resp.content_type, expected_ct);
        assert!(!get_resp.body.is_empty(), "GET {path} returned empty body");

        let head_resp = route_request("HEAD", path, &[], &state);
        assert_eq!(head_resp.status, 200, "HEAD {path} failed");
        assert_eq!(head_resp.content_type, expected_ct);
        assert!(head_resp.body.is_empty(), "HEAD {path} should have empty body");
    }

    // PNG magic signature on /og-card.png
    let png = route_request("GET", "/og-card.png", &[], &state);
    assert_eq!(&png.body[0..8], b"\x89PNG\r\n\x1a\n");

    // HTML includes OpenGraph + Twitter card tags and Audit Scope link
    let html_resp = route_request("GET", "/", &[], &state);
    assert_eq!(html_resp.status, 200);
    let html = String::from_utf8(html_resp.body).unwrap();
    assert!(html.contains("https://qvault.reziiix.com/og-card.png"));
    assert!(html.contains("summary_large_image"));
    assert!(html.contains("AUDIT_SCOPE.md"));
}

#[test]
fn wotsc_target_sum_sign_verify_and_constant_122_hashes() {
    let seed = [0x37u8; 32];
    let salt = [0x44u8; 32];
    let vault = [0x88u8; 20];
    let rand = [0x77u8; 32];
    let action = keccak256(b"qvault wotsc-128 target sum test");

    let tree = WotsCXmssTree::build(&seed, 1, &salt, 0, 6);
    let (counter, sig, proof) = tree.sign(&seed, 1, &vault, 0, 19, &rand, &action);
    assert_eq!(sig.len(), WOTSC_SIG_BYTES);
    assert_eq!(proof.len(), 6);

    // Exact target sum == 200 and exact verifier work == 122 chain steps (Lean 4 theorem check)
    let digest = wotsc_message_digest(1, &vault, 0, 19, &rand, counter, &action);
    let (digits, sum) = extract_base8_digits(&digest);
    assert_eq!(digits.len(), WOTSC_LEN);
    assert_eq!(sum, WOTSC_TARGET_SUM);
    let verifier_steps: u32 = digits.iter().map(|&d| (WOTSC_MAX_STEP - d) as u32).sum();
    assert_eq!(verifier_steps, 122);

    // Valid signature verifies
    assert!(tree.verify(1, &vault, 0, 19, &rand, counter, &action, &sig, &proof));

    // Tampered signature fails
    let mut bad_sig = sig.clone();
    bad_sig[300] ^= 0x01;
    assert!(!tree.verify(1, &vault, 0, 19, &rand, counter, &action, &bad_sig, &proof));

    // Tampered counter fails
    assert!(!tree.verify(1, &vault, 0, 19, &rand, counter.wrapping_add(1), &action, &sig, &proof));

    // Tampered action fails
    let mut bad_action = action;
    bad_action[0] ^= 0x80;
    assert!(!tree.verify(1, &vault, 0, 19, &rand, counter, &bad_action, &sig, &proof));

    // Cross-chain replay fails
    assert!(!tree.verify(8453, &vault, 0, 19, &rand, counter, &action, &sig, &proof));

    // Cross-vault replay fails
    let other_vault = [0x99u8; 20];
    assert!(!tree.verify(1, &other_vault, 0, 19, &rand, counter, &action, &sig, &proof));
}
