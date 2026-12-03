use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::abi::{
    compute_create2_address, compute_freeze_commitment, compute_intent_commitment,
    encode_commit_intent, encode_emergency_freeze, encode_erc20_transfer, encode_execute_calldata,
    encode_initiate_recovery_calldata, encode_rotate_root_calldata, hash_execute_intent,
    hash_recovery_action, hash_rotate_action,
};
use crate::keccak::{keccak256, parse_address, parse_bytes32, to_hex};
use crate::keystore::{
    EncryptedKeystore, VaultSecrets, encrypt_secrets, random_bytes_32,
};
use crate::wots::VaultDomain;
use crate::xmss::{XmssSignature, XmssTree, verify_xmss_signature};

/// Canonical demo/default factory address used for deterministic counterfactual CREATE2 address preview.
pub const DEFAULT_FACTORY_ADDR: [u8; 20] = [
    0x51, 0x56, 0xA0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x71, 0x01,
];

/// Interactive vault state used by both CLI demos and the minimal Web Vault UI.
#[derive(Debug, Clone)]
pub struct LiveVaultSession {
    pub id: String,
    pub name: String,
    pub chain_id: u64,
    pub vault_address: [u8; 20],
    pub vault_salt: [u8; 32],
    pub master_seed: [u8; 32],
    pub recovery_seed: [u8; 32],
    pub freeze_secret: [u8; 32],
    pub freeze_commitment: [u8; 32],
    pub tree: XmssTree,
    pub recovery_tree: XmssTree,
    pub used_leaves: BTreeSet<u32>,
    pub next_leaf_index: u32,
    pub next_recovery_leaf: u32,
    pub frozen: bool,
    pub current_block: u64,
    pub commit_threshold_wei: u128,
    pub min_commit_delay: u64,
    pub commits: BTreeMap<[u8; 32], u64>,
    pub eth_balance_wei: u128,
    pub usdc_balance_units: u128, // 6 decimals
    pub history: Vec<VaultActivityItem>,
    pub tree_gen_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultActivityItem {
    pub kind: String,
    pub summary: String,
    pub leaf_index: Option<u32>,
    pub sig_bytes: Option<usize>,
    pub sign_ms: Option<f64>,
    pub verify_ms: Option<f64>,
    pub estimated_evm_gas: Option<u64>,
    pub calldata_hex: String,
    pub block_number: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPublicSnapshot {
    pub id: String,
    pub name: String,
    pub chain_id: u64,
    pub vault_address: String,
    pub xmss_root: String,
    pub tree_depth: u8,
    pub root_epoch: u32,
    pub total_leaves: u32,
    pub used_leaves_count: usize,
    pub remaining_leaves: u32,
    pub next_leaf_index: u32,
    pub recovery_root: String,
    pub freeze_commitment: String,
    pub frozen: bool,
    pub current_block: u64,
    pub commit_threshold_eth: String,
    pub eth_balance: String,
    pub usdc_balance: String,
    pub tree_gen_ms: u128,
    pub security_model: SecurityModelBadge,
    pub pending_commits: usize,
    pub history: Vec<VaultActivityItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityModelBadge {
    pub elliptic_curves: String,
    pub lattice_assumptions: String,
    pub signature_scheme: String,
    pub signature_bytes: usize,
    pub estimated_evm_gas: u64,
    pub falcon_solidity_gas_ref: u64,
    pub gas_savings_multiple: u64,
    pub mempool_frontrun_shield: String,
}

impl LiveVaultSession {
    /// Provision a brand-new Zero-Curve, Zero-Lattice Quantum-Safe Vault with real XMSS spending & recovery trees.
    pub fn create(
        name: String,
        chain_id: u64,
        tree_depth: u8,
        commit_threshold_wei: u128,
        initial_eth_wei: u128,
        initial_usdc_units: u128,
    ) -> Result<Self, String> {
        let start = Instant::now();
        let master_seed = random_bytes_32()?;
        let recovery_seed = random_bytes_32()?;
        let freeze_secret = random_bytes_32()?;
        let vault_salt = random_bytes_32()?;

        // Step 1 (offline, zero circularity): build spending & recovery XMSS trees + freeze commitment from vault_salt
        let freeze_commitment = compute_freeze_commitment(chain_id, &vault_salt, &freeze_secret);

        let domain = VaultDomain {
            chain_id,
            vault_address: [0u8; 20],
            vault_salt,
            root_epoch: 0,
        };
        let mut tree = XmssTree::generate(&master_seed, domain, tree_depth)?;

        let rec_domain = VaultDomain {
            chain_id,
            vault_address: [0u8; 20],
            vault_salt,
            root_epoch: 1_000_000,
        };
        let mut recovery_tree = XmssTree::generate(&recovery_seed, rec_domain, 4)?; // 16 offline recovery leaves

        // Step 2 (offline): compute deterministic counterfactual CREATE2 vault address committing to roots & freezeCommitment
        let init_code_hash = keccak256(
            &[
                &tree.root()[..],
                &[tree_depth],
                &recovery_tree.root()[..],
                &[4u8],
                &freeze_commitment[..],
                &vault_salt[..],
            ]
            .concat(),
        );
        let vault_address = compute_create2_address(&DEFAULT_FACTORY_ADDR, &vault_salt, &init_code_hash);
        tree.domain.vault_address = vault_address;
        recovery_tree.domain.vault_address = vault_address;

        let id = to_hex(&vault_address[0..6]).trim_start_matches("0x").to_string();
        let tree_gen_ms = start.elapsed().as_millis();

        Ok(Self {
            id,
            name,
            chain_id,
            vault_address,
            vault_salt,
            master_seed,
            recovery_seed,
            freeze_secret,
            freeze_commitment,
            tree,
            recovery_tree,
            used_leaves: BTreeSet::new(),
            next_leaf_index: 0,
            next_recovery_leaf: 0,
            frozen: false,
            current_block: 21_500_000,
            commit_threshold_wei,
            min_commit_delay: 1,
            commits: BTreeMap::new(),
            eth_balance_wei: initial_eth_wei,
            usdc_balance_units: initial_usdc_units,
            history: Vec::new(),
            tree_gen_ms,
        })
    }

    pub fn domain(&self) -> VaultDomain {
        self.tree.domain
    }

    pub fn snapshot(&self) -> VaultPublicSnapshot {
        let total = self.tree.leaf_count();
        let used = self.used_leaves.len();
        let sig_bytes = 4 + 32 + 560 + (self.tree.depth as usize) * 32;
        // Measured on real Ethereum Mainnet EVM (solc 0.8.28, Cancun & Prague):
        // pure verifyView = 55,235 gas at depth 10 (~55k); full Commit-Reveal execute tx = 122,221 gas
        let est_gas = 47_235 + (self.tree.depth as u64) * 800;
        VaultPublicSnapshot {
            id: self.id.clone(),
            name: self.name.clone(),
            chain_id: self.chain_id,
            vault_address: to_hex(&self.vault_address),
            xmss_root: to_hex(&self.tree.root()),
            tree_depth: self.tree.depth,
            root_epoch: self.tree.domain.root_epoch,
            total_leaves: total,
            used_leaves_count: used,
            remaining_leaves: total.saturating_sub(used as u32),
            next_leaf_index: self.next_leaf_index,
            recovery_root: to_hex(&self.recovery_tree.root()),
            freeze_commitment: to_hex(&self.freeze_commitment),
            frozen: self.frozen,
            current_block: self.current_block,
            commit_threshold_eth: format_wei_as_eth(self.commit_threshold_wei),
            eth_balance: format_wei_as_eth(self.eth_balance_wei),
            usdc_balance: format_usdc(self.usdc_balance_units),
            tree_gen_ms: self.tree_gen_ms,
            security_model: SecurityModelBadge {
                elliptic_curves: "NONE (Zero secp256k1)".to_string(),
                lattice_assumptions: "NONE (Pure Hash-Based)".to_string(),
                signature_scheme: "WOTS+-128 + XMSS (Keccak-256)".to_string(),
                signature_bytes: sig_bytes,
                estimated_evm_gas: est_gas,
                falcon_solidity_gas_ref: 3_600_000,
                gas_savings_multiple: 3_600_000 / est_gas.max(1),
                mempool_frontrun_shield: "2-Phase Commit-Reveal Active".to_string(),
            },
            pending_commits: self.commits.len(),
            history: self.history.iter().rev().take(20).cloned().collect(),
        }
    }

    /// Phase 1: Commit to a transfer intent WITHOUT revealing any signature or recipient.
    pub fn commit_transfer(
        &mut self,
        asset: &str,
        to_hex_str: &str,
        amount_decimal: &str,
        deadline: u64,
    ) -> Result<([u8; 32], [u8; 32], Vec<u8>), String> {
        if self.frozen {
            return Err("Vault is currently frozen".to_string());
        }
        let (to, value_wei, data) = build_transfer_call(asset, to_hex_str, amount_decimal)?;
        let intent_hash = hash_execute_intent(&self.domain(), &to, value_wei, &data, deadline);
        let commit_salt = random_bytes_32()?;
        let commitment = compute_intent_commitment(&self.domain(), &intent_hash, &commit_salt);

        self.commits.insert(commitment, self.current_block);
        let calldata = encode_commit_intent(&commitment);

        self.history.push(VaultActivityItem {
            kind: "commit".to_string(),
            summary: format!(
                "Phase 1 Commit locked in block #{} (0 signature bytes revealed)",
                self.current_block
            ),
            leaf_index: None,
            sig_bytes: Some(0),
            sign_ms: Some(0.05),
            verify_ms: Some(0.01),
            estimated_evm_gas: Some(47_739),
            calldata_hex: to_hex(&calldata),
            block_number: self.current_block,
        });

        // Advance simulated chain by 1 block so Phase 2 is ready
        self.current_block += 1;

        Ok((commitment, commit_salt, calldata))
    }

    /// Phase 2 (or direct low-value): Sign with the next unused one-time WOTS+-128 leaf,
    /// verify bit-for-bit against the XMSS Merkle root, burn the leaf, and emit real EVM calldata.
    pub fn execute_transfer(
        &mut self,
        asset: &str,
        to_hex_str: &str,
        amount_decimal: &str,
        deadline: u64,
        commit_salt_opt: Option<&str>,
    ) -> Result<(XmssSignature, Vec<u8>, VaultActivityItem), String> {
        if self.frozen {
            return Err("Vault is frozen — unfreeze via cold-storage recovery before spending".to_string());
        }
        let (to, value_wei, data) = build_transfer_call(asset, to_hex_str, amount_decimal)?;
        let intent_hash = hash_execute_intent(&self.domain(), &to, value_wei, &data, deadline);

        let commit_salt = match commit_salt_opt {
            Some(s) if !s.trim().is_empty() => parse_bytes32(s)?,
            _ => [0u8; 32],
        };

        // Enforce Commit-Reveal Anti-Frontrunning for high-value ETH transfers or explicit commit_salt
        if value_wei >= self.commit_threshold_wei || commit_salt != [0u8; 32] {
            if commit_salt == [0u8; 32] {
                return Err(format!(
                    "Commit-Reveal required for transfers >= {} ETH. Run Phase 1 Commit first to prevent mempool quantum front-running.",
                    format_wei_as_eth(self.commit_threshold_wei)
                ));
            }
            let commitment = compute_intent_commitment(&self.domain(), &intent_hash, &commit_salt);
            let Some(&committed_at) = self.commits.get(&commitment) else {
                return Err("Missing Phase 1 commitment for this exact recipient/amount/salt".to_string());
            };
            if self.current_block < committed_at + self.min_commit_delay {
                return Err("Commitment too fresh — wait 1 block before revealing signature".to_string());
            }
            self.commits.remove(&commitment);
        }

        // Balance check in simulator
        match asset.to_ascii_uppercase().as_str() {
            "ETH" => {
                if value_wei > self.eth_balance_wei {
                    return Err("Insufficient simulated ETH balance in vault".to_string());
                }
            }
            "USDC" => {
                let units = parse_decimal_units(amount_decimal, 6)?;
                if units > self.usdc_balance_units {
                    return Err("Insufficient simulated USDC balance in vault".to_string());
                }
            }
            _ => {}
        }

        // Strict monotonic one-time leaf guard
        let leaf_idx = self.next_leaf_index;
        if leaf_idx >= self.tree.leaf_count() {
            return Err("All XMSS leaves exhausted — rotate root first".to_string());
        }
        if self.used_leaves.contains(&leaf_idx) {
            return Err(format!("Leaf #{leaf_idx} already burned!"));
        }
        self.next_leaf_index += 1;
        self.used_leaves.insert(leaf_idx);

        // Sign & verify in real WOTS+-128 + XMSS
        let randomizer = random_bytes_32()?;
        let t_sign = Instant::now();
        let sig = self
            .tree
            .sign(&self.master_seed, leaf_idx, randomizer, &intent_hash)?;
        let sign_ms = t_sign.elapsed().as_secs_f64() * 1000.0;

        let t_ver = Instant::now();
        let valid = verify_xmss_signature(
            &self.domain(),
            self.tree.depth,
            &self.tree.root(),
            &intent_hash,
            &sig,
        );
        let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;
        if !valid {
            return Err("Internal verification failed".to_string());
        }

        // Update simulated balances
        if asset.eq_ignore_ascii_case("ETH") {
            self.eth_balance_wei -= value_wei;
        } else if asset.eq_ignore_ascii_case("USDC") {
            let units = parse_decimal_units(amount_decimal, 6)?;
            self.usdc_balance_units -= units;
        }

        let calldata =
            encode_execute_calldata(&to, value_wei, &data, deadline, &commit_salt, &sig);
        // Measured full EVM tx gas (base 21k + calldata + WOTS+-128 + XMSS verify + leaf burn + ETH transfer)
        let est_gas = if commit_salt != [0u8; 32] {
            114_221 + (self.tree.depth as u64) * 800
        } else {
            124_011 + (self.tree.depth as u64) * 800
        };

        let item = VaultActivityItem {
            kind: "execute".to_string(),
            summary: format!(
                "Sent {amount_decimal} {} to {} (leaf #{} burned, {})",
                asset.to_ascii_uppercase(),
                short_addr(to_hex_str),
                leaf_idx,
                if commit_salt != [0u8; 32] {
                    "Commit-Reveal verified"
                } else {
                    "Direct PQ spend"
                }
            ),
            leaf_index: Some(leaf_idx),
            sig_bytes: Some(sig.total_bytes()),
            sign_ms: Some((sign_ms * 100.0).round() / 100.0),
            verify_ms: Some((verify_ms * 100.0).round() / 100.0),
            estimated_evm_gas: Some(est_gas),
            calldata_hex: to_hex(&calldata),
            block_number: self.current_block,
        };
        self.history.push(item.clone());
        self.current_block += 1;

        Ok((sig, calldata, item))
    }

    /// Rotate to a brand-new XMSS Merkle root (resets leaf budget cleanly while keeping same vault address!).
    pub fn rotate_root(&mut self, new_depth: u8) -> Result<VaultActivityItem, String> {
        if self.frozen {
            return Err("Vault is frozen — use cold recovery to unfreeze & rotate".to_string());
        }
        let leaf_idx = self.next_leaf_index;
        if leaf_idx >= self.tree.leaf_count() || self.used_leaves.contains(&leaf_idx) {
            return Err("No spending leaf left to authorize root rotation".to_string());
        }

        let new_master_seed = random_bytes_32()?;
        let new_freeze_secret = random_bytes_32()?;
        let new_freeze_commitment =
            compute_freeze_commitment(self.chain_id, &self.vault_salt, &new_freeze_secret);

        let next_epoch = self.tree.domain.root_epoch + 1;
        let next_domain = VaultDomain {
            chain_id: self.chain_id,
            vault_address: self.vault_address,
            vault_salt: self.vault_salt,
            root_epoch: next_epoch,
        };
        let t_gen = Instant::now();
        let next_tree = XmssTree::generate(&new_master_seed, next_domain, new_depth)?;
        self.tree_gen_ms = t_gen.elapsed().as_millis();

        let action_hash = hash_rotate_action(
            &self.domain(),
            &next_tree.root(),
            new_depth,
            &new_freeze_commitment,
            0,
        );
        let randomizer = random_bytes_32()?;
        let sig = self
            .tree
            .sign(&self.master_seed, leaf_idx, randomizer, &action_hash)?;
        assert!(verify_xmss_signature(
            &self.domain(),
            self.tree.depth,
            &self.tree.root(),
            &action_hash,
            &sig
        ));

        let calldata = encode_rotate_root_calldata(
            &next_tree.root(),
            new_depth,
            &new_freeze_commitment,
            0,
            &sig,
        );

        self.master_seed = new_master_seed;
        self.freeze_secret = new_freeze_secret;
        self.freeze_commitment = new_freeze_commitment;
        self.tree = next_tree;
        self.used_leaves.clear();
        self.next_leaf_index = 0;

        let item = VaultActivityItem {
            kind: "rotate".to_string(),
            summary: format!(
                "Rotated XMSS root to Epoch #{} ({} fresh one-time leaves, same vault address)",
                next_epoch,
                self.tree.leaf_count()
            ),
            leaf_index: Some(leaf_idx),
            sig_bytes: Some(sig.total_bytes()),
            sign_ms: Some(0.3),
            verify_ms: Some(0.2),
            estimated_evm_gas: Some(112_679),
            calldata_hex: to_hex(&calldata),
            block_number: self.current_block,
        };
        self.history.push(item.clone());
        self.current_block += 1;
        Ok(item)
    }

    /// Hash-locked Emergency Quantum Freeze (~30k gas, zero curve or XMSS exposure).
    pub fn emergency_freeze(&mut self) -> Result<VaultActivityItem, String> {
        let check = compute_freeze_commitment(self.chain_id, &self.vault_salt, &self.freeze_secret);
        if check != self.freeze_commitment {
            return Err("Invalid freeze secret".to_string());
        }
        self.frozen = true;
        let calldata = encode_emergency_freeze(&self.freeze_secret);
        let item = VaultActivityItem {
            kind: "freeze".to_string(),
            summary: "Emergency Quantum Freeze activated — all outgoing transfers locked".to_string(),
            leaf_index: None,
            sig_bytes: Some(32),
            sign_ms: Some(0.01),
            verify_ms: Some(0.01),
            estimated_evm_gas: Some(47_874),
            calldata_hex: to_hex(&calldata),
            block_number: self.current_block,
        };
        self.history.push(item.clone());
        self.current_block += 1;
        Ok(item)
    }

    /// Recover & unfreeze using the separate cold-storage recovery XMSS tree.
    pub fn recover_and_unfreeze(&mut self) -> Result<VaultActivityItem, String> {
        let rec_leaf = self.next_recovery_leaf;
        if rec_leaf >= self.recovery_tree.leaf_count() {
            return Err("Recovery XMSS leaves exhausted".to_string());
        }
        let new_master_seed = random_bytes_32()?;
        let new_freeze_secret = random_bytes_32()?;
        let new_freeze_commitment =
            compute_freeze_commitment(self.chain_id, &self.vault_salt, &new_freeze_secret);
        let next_epoch = self.tree.domain.root_epoch + 1;
        let next_domain = VaultDomain {
            chain_id: self.chain_id,
            vault_address: self.vault_address,
            vault_salt: self.vault_salt,
            root_epoch: next_epoch,
        };
        let next_tree = XmssTree::generate(&new_master_seed, next_domain, self.tree.depth)?;

        // Sign real recovery action with cold-storage recovery XMSS tree
        let action_hash = hash_recovery_action(
            &self.recovery_tree.domain,
            &next_tree.root(),
            self.tree.depth,
            &new_freeze_commitment,
        );
        let randomizer = random_bytes_32()?;
        let t_sign = Instant::now();
        let rec_sig =
            self.recovery_tree
                .sign(&self.recovery_seed, rec_leaf, randomizer, &action_hash)?;
        let sign_ms = t_sign.elapsed().as_secs_f64() * 1000.0;

        let t_ver = Instant::now();
        let valid = verify_xmss_signature(
            &self.recovery_tree.domain,
            self.recovery_tree.depth,
            &self.recovery_tree.root(),
            &action_hash,
            &rec_sig,
        );
        let verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;
        if !valid {
            return Err("Cold-storage recovery XMSS verification failed".to_string());
        }
        self.next_recovery_leaf += 1;

        let calldata = encode_initiate_recovery_calldata(
            &next_tree.root(),
            self.tree.depth,
            &new_freeze_commitment,
            &rec_sig,
        );

        self.master_seed = new_master_seed;
        self.freeze_secret = new_freeze_secret;
        self.freeze_commitment = new_freeze_commitment;
        self.tree = next_tree;
        self.used_leaves.clear();
        self.next_leaf_index = 0;
        self.frozen = false;

        let item = VaultActivityItem {
            kind: "recover".to_string(),
            summary: format!(
                "Cold-storage XMSS recovery finalized (recovery leaf #{} burned) — vault unfrozen on Epoch #{} ({} fresh leaves)",
                rec_leaf,
                next_epoch,
                self.tree.leaf_count()
            ),
            leaf_index: Some(rec_leaf),
            sig_bytes: Some(rec_sig.total_bytes()),
            sign_ms: Some((sign_ms * 100.0).round() / 100.0),
            verify_ms: Some((verify_ms * 100.0).round() / 100.0),
            estimated_evm_gas: Some(201_462),
            calldata_hex: to_hex(&calldata),
            block_number: self.current_block,
        };
        self.history.push(item.clone());
        self.current_block += 1;
        Ok(item)
    }

    /// Export AES-256-GCM encrypted keystore JSON (safe to back up offline).
    pub fn export_encrypted_keystore(&self, passphrase: &str) -> Result<EncryptedKeystore, String> {
        let secrets = VaultSecrets {
            master_seed_hex: to_hex(&self.master_seed),
            recovery_seed_hex: to_hex(&self.recovery_seed),
            freeze_secret_hex: to_hex(&self.freeze_secret),
        };
        let iterations = 200_000;
        let (salt_b64, nonce_b64, ciphertext_b64) =
            encrypt_secrets(&secrets, passphrase, iterations)?;
        Ok(EncryptedKeystore {
            format: "qvault-keystore-v1".to_string(),
            vault_name: self.name.clone(),
            chain_id: self.chain_id,
            vault_address: to_hex(&self.vault_address),
            vault_salt: to_hex(&self.vault_salt),
            xmss_root: to_hex(&self.tree.root()),
            tree_depth: self.tree.depth,
            root_epoch: self.tree.domain.root_epoch,
            recovery_root: to_hex(&self.recovery_tree.root()),
            recovery_tree_depth: self.recovery_tree.depth,
            freeze_commitment: to_hex(&self.freeze_commitment),
            next_leaf_index: self.next_leaf_index,
            used_leaves: self.used_leaves.iter().copied().collect(),
            kdf: "PBKDF2-HMAC-SHA256".to_string(),
            kdf_iterations: iterations,
            salt_b64,
            nonce_b64,
            ciphertext_b64,
        })
    }
}

/// Canonical Ethereum mainnet USDC address (`0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`).
const USDC_MAINNET_ADDR: [u8; 20] = [
    0xA0, 0xB8, 0x69, 0x91, 0xC6, 0x21, 0x8B, 0x36, 0xC1, 0xD1,
    0x9D, 0x4A, 0x2E, 0x9E, 0xB0, 0xCE, 0x36, 0x06, 0xEB, 0x48,
];

fn build_transfer_call(
    asset: &str,
    to_hex_str: &str,
    amount_decimal: &str,
) -> Result<([u8; 20], u128, Vec<u8>), String> {
    let recipient = parse_address(to_hex_str)?;
    match asset.trim().to_ascii_uppercase().as_str() {
        "ETH" => {
            let wei = parse_decimal_units(amount_decimal, 18)?;
            Ok((recipient, wei, Vec::new()))
        }
        "USDC" => {
            let units = parse_decimal_units(amount_decimal, 6)?;
            let data = encode_erc20_transfer(&recipient, units);
            Ok((USDC_MAINNET_ADDR, 0, data))
        }
        other => Err(format!("Unsupported asset `{other}`. Use ETH or USDC.")),
    }
}

pub fn parse_decimal_units(s: &str, decimals: u32) -> Result<u128, String> {
    let clean = s.trim();
    if clean.is_empty() {
        return Err("Empty amount".to_string());
    }
    let (whole_s, frac_s) = clean.split_once('.').unwrap_or((clean, ""));
    let whole: u128 = if whole_s.is_empty() {
        0
    } else {
        whole_s
            .parse()
            .map_err(|_| format!("Invalid integer amount `{clean}`"))?
    };
    let mut frac_trimmed = frac_s.to_string();
    if frac_trimmed.len() > decimals as usize {
        frac_trimmed.truncate(decimals as usize);
    }
    while frac_trimmed.len() < decimals as usize {
        frac_trimmed.push('0');
    }
    let frac: u128 = if frac_trimmed.is_empty() {
        0
    } else {
        frac_trimmed
            .parse()
            .map_err(|_| format!("Invalid fractional amount `{clean}`"))?
    };
    let scale = 10u128.pow(decimals);
    whole
        .checked_mul(scale)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| "Amount overflow".to_string())
}

pub fn format_wei_as_eth(wei: u128) -> String {
    let scale = 1_000_000_000_000_000_000u128;
    let whole = wei / scale;
    let frac = (wei % scale) / 100_000_000_000_000; // 4 decimals
    format!("{whole}.{frac:04}")
}

pub fn format_usdc(units: u128) -> String {
    let whole = units / 1_000_000;
    let frac = (units % 1_000_000) / 10_000;
    format!("{whole}.{frac:02}")
}

fn short_addr(a: &str) -> String {
    if a.len() >= 12 {
        format!("{}...{}", &a[..6], &a[a.len() - 4..])
    } else {
        a.to_string()
    }
}
