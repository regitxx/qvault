use std::fs;
use std::num::NonZeroU32;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

/// Plaintext secret material held in memory only while unlocked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSecrets {
    pub master_seed_hex: String,
    pub recovery_seed_hex: String,
    pub freeze_secret_hex: String,
}

/// Encrypted on-disk vault keystore file (PBKDF2-HMAC-SHA256 + AES-256-GCM)
/// with strict monotonic leaf state tracking to prevent catastrophic WOTS+ leaf reuse.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedKeystore {
    pub format: String,
    pub vault_name: String,
    pub chain_id: u64,
    pub vault_address: String,
    pub vault_salt: String,
    pub xmss_root: String,
    pub tree_depth: u8,
    pub root_epoch: u32,
    pub recovery_root: String,
    pub recovery_tree_depth: u8,
    pub freeze_commitment: String,
    /// Strictly monotonic next unused leaf index (incremented & flushed to disk BEFORE returning a signature).
    pub next_leaf_index: u32,
    pub used_leaves: Vec<u32>,
    pub kdf: String,
    pub kdf_iterations: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

pub fn random_bytes_32() -> Result<[u8; 32], String> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 32];
    rng.fill(&mut buf)
        .map_err(|_| "OS CSPRNG failed".to_string())?;
    Ok(buf)
}

pub fn encrypt_secrets(
    secrets: &VaultSecrets,
    passphrase: &str,
    iterations: u32,
) -> Result<(String, String, String), String> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut salt).map_err(|_| "CSPRNG salt error")?;
    rng.fill(&mut nonce_bytes)
        .map_err(|_| "CSPRNG nonce error")?;

    let mut derived_key = [0u8; 32];
    let iters = NonZeroU32::new(iterations.max(10_000)).unwrap();
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        passphrase.as_bytes(),
        &mut derived_key,
    );

    let unbound = UnboundKey::new(&AES_256_GCM, &derived_key)
        .map_err(|_| "AES-256-GCM key init failed")?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = serde_json::to_vec(secrets).map_err(|e| e.to_string())?;
    key.seal_in_place_append_tag(nonce, Aad::from(b"QVAULT-KEYSTORE-V1"), &mut in_out)
        .map_err(|_| "AES-256-GCM seal failed")?;

    Ok((
        STANDARD.encode(salt),
        STANDARD.encode(nonce_bytes),
        STANDARD.encode(in_out),
    ))
}

pub fn decrypt_secrets(ks: &EncryptedKeystore, passphrase: &str) -> Result<VaultSecrets, String> {
    let salt = STANDARD
        .decode(&ks.salt_b64)
        .map_err(|e| format!("Invalid keystore salt: {e}"))?;
    let nonce_vec = STANDARD
        .decode(&ks.nonce_b64)
        .map_err(|e| format!("Invalid keystore nonce: {e}"))?;
    if nonce_vec.len() != 12 {
        return Err("Invalid AES-GCM nonce length".to_string());
    }
    let mut ciphertext = STANDARD
        .decode(&ks.ciphertext_b64)
        .map_err(|e| format!("Invalid keystore ciphertext: {e}"))?;

    let mut derived_key = [0u8; 32];
    let iters = NonZeroU32::new(ks.kdf_iterations.max(1)).unwrap();
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        passphrase.as_bytes(),
        &mut derived_key,
    );

    let unbound = UnboundKey::new(&AES_256_GCM, &derived_key)
        .map_err(|_| "AES-256-GCM key init failed")?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&nonce_vec);
    let nonce = Nonce::assume_unique_for_key(nonce_arr);

    let plaintext = key
        .open_in_place(nonce, Aad::from(b"QVAULT-KEYSTORE-V1"), &mut ciphertext)
        .map_err(|_| "Invalid passphrase or corrupted keystore".to_string())?;

    serde_json::from_slice::<VaultSecrets>(plaintext)
        .map_err(|e| format!("Corrupted keystore JSON: {e}"))
}

/// Atomically persist the keystore file (`tmp` + `rename`) so leaf burn state is crash-safe.
pub fn save_keystore_atomic(path: &Path, ks: &EncryptedKeystore) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let json = serde_json::to_string_pretty(ks).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json).map_err(|e| format!("Failed writing temp keystore: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("Failed replacing keystore atomically: {e}"))?;
    Ok(())
}

pub fn load_keystore(path: &Path) -> Result<EncryptedKeystore, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading keystore `{}`: {e}", path.display()))?;
    serde_json::from_str::<EncryptedKeystore>(&raw)
        .map_err(|e| format!("Invalid keystore JSON: {e}"))
}
