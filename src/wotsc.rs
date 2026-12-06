//! Target-Sum Incomparable-Encoded WOTS+C-128 (`w=8, L=46, T=200`) + XMSS Signer & Verifier.
//!
//! Machine-verified in `formal/QVaultProofs.lean` (Lean 4.14.0, zero `sorry`, zero custom axioms):
//! - Antichain incomparability (`target_sum_antichain`): zero checksum chains required
//! - Exact constant verifier work (`qvault_wotsc_exact_122_hashes`): 122 Keccak-256 steps on EVERY valid signature
//! - Codeword entropy (`qvault_wotsc_entropy_ge_128`): `N(46, 8, 200) >= 2^128` (128.17 bits)

use crate::keccak::keccak256;

pub const WOTSC_W: usize = 8;
pub const WOTSC_MAX_STEP: u8 = 7;
pub const WOTSC_LEN: usize = 46;
pub const WOTSC_TARGET_SUM: u32 = 200;
pub const WOTSC_SIG_BYTES: usize = 736; // 46 * 16 bytes

/// Compute the 32-byte tree domain seed matching `WOTSPlusC128.treeDomainSeed`.
pub fn wotsc_tree_domain_seed(chain_id: u64, vault_salt: &[u8; 32], root_epoch: u32) -> [u8; 32] {
    let mut buf = Vec::with_capacity(20 + 32 + 32 + 4);
    buf.extend_from_slice(b"QVAULT-WOTSC-TREE-V1");
    let mut cid = [0u8; 32];
    cid[24..32].copy_from_slice(&chain_id.to_be_bytes());
    buf.extend_from_slice(&cid);
    buf.extend_from_slice(vault_salt);
    buf.extend_from_slice(&root_epoch.to_be_bytes());
    keccak256(&buf)
}

/// Compute the 256-bit message digest matching `WOTSPlusC128.messageDigest256`.
pub fn wotsc_message_digest(
    chain_id: u64,
    vault_addr: &[u8; 20],
    root_epoch: u32,
    leaf_index: u32,
    randomizer: &[u8; 32],
    counter: u32,
    action_hash: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(19 + 32 + 20 + 4 + 4 + 32 + 4 + 32);
    buf.extend_from_slice(b"QVAULT-WOTSC-MSG-V1");
    let mut cid = [0u8; 32];
    cid[24..32].copy_from_slice(&chain_id.to_be_bytes());
    buf.extend_from_slice(&cid);
    buf.extend_from_slice(vault_addr);
    buf.extend_from_slice(&root_epoch.to_be_bytes());
    buf.extend_from_slice(&leaf_index.to_be_bytes());
    buf.extend_from_slice(randomizer);
    buf.extend_from_slice(&counter.to_be_bytes());
    buf.extend_from_slice(action_hash);
    keccak256(&buf)
}

/// Extract 46 base-8 (3-bit) digits from the low 138 bits of a big-endian 256-bit digest
/// matching Solidity's `digit := and(d, 7); d := shr(3, d)` on `uint256(digest)`.
pub fn extract_base8_digits(digest_be: &[u8; 32]) -> ([u8; WOTSC_LEN], u32) {
    // Low 138 bits live in bytes [14..32] (18 bytes = 144 bits)
    let mut digits = [0u8; WOTSC_LEN];
    let mut sum: u32 = 0;
    for (i, slot) in digits.iter_mut().enumerate() {
        let bit_pos = i * 3; // 0 = LSB of byte 31
        let mut d: u8 = 0;
        for b in 0..3 {
            let bp = bit_pos + b;
            let byte_idx = 31 - (bp / 8);
            let bit_in_byte = bp % 8;
            if (digest_be[byte_idx] >> bit_in_byte) & 1 != 0 {
                d |= 1 << b;
            }
        }
        *slot = d;
        sum += d as u32;
    }
    (digits, sum)
}

/// Grind `counter` (~913 expected hashes) until the 46 base-8 digits sum to `WOTSC_TARGET_SUM` (200).
pub fn grind_target_sum_counter(
    chain_id: u64,
    vault_addr: &[u8; 20],
    root_epoch: u32,
    leaf_index: u32,
    randomizer: &[u8; 32],
    action_hash: &[u8; 32],
) -> (u32, [u8; WOTSC_LEN]) {
    let mut counter: u32 = 0;
    loop {
        let digest = wotsc_message_digest(
            chain_id,
            vault_addr,
            root_epoch,
            leaf_index,
            randomizer,
            counter,
            action_hash,
        );
        let (digits, sum) = extract_base8_digits(&digest);
        if sum == WOTSC_TARGET_SUM {
            return (counter, digits);
        }
        counter = counter.wrapping_add(1);
    }
}

#[inline]
fn chain_step_c(domain_seed: &[u8; 32], leaf_index: u32, chain_idx: u8, step: u8, x: &[u8; 16]) -> [u8; 16] {
    let mut buf = [0u8; 55];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(domain_seed);
    buf[33..37].copy_from_slice(&leaf_index.to_be_bytes());
    buf[37] = chain_idx;
    buf[38] = step;
    buf[39..55].copy_from_slice(x);
    let h = keccak256(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[0..16]);
    out
}

fn secret_element_c(master_seed: &[u8; 32], domain_seed: &[u8; 32], leaf_index: u32, chain_idx: u8) -> [u8; 16] {
    let mut buf = [0u8; 70];
    buf[0] = 0x00;
    buf[1..33].copy_from_slice(master_seed);
    buf[33..65].copy_from_slice(domain_seed);
    buf[65..69].copy_from_slice(&leaf_index.to_be_bytes());
    buf[69] = chain_idx;
    let h = keccak256(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[0..16]);
    out
}

pub fn wotsc_leaf_hash(master_seed: &[u8; 32], domain_seed: &[u8; 32], leaf_index: u32) -> [u8; 32] {
    let mut leaf_buf = [0u8; 773];
    leaf_buf[0] = 0x02;
    leaf_buf[1..33].copy_from_slice(domain_seed);
    leaf_buf[33..37].copy_from_slice(&leaf_index.to_be_bytes());
    for i in 0..WOTSC_LEN {
        let mut x = secret_element_c(master_seed, domain_seed, leaf_index, i as u8);
        for step in 0..WOTSC_MAX_STEP {
            x = chain_step_c(domain_seed, leaf_index, i as u8, step, &x);
        }
        leaf_buf[37 + i * 16..37 + (i + 1) * 16].copy_from_slice(&x);
    }
    keccak256(&leaf_buf)
}

fn node_hash_c(domain_seed: &[u8; 32], level: u8, parent_idx: u32, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 102];
    buf[0] = 0x03;
    buf[1..33].copy_from_slice(domain_seed);
    buf[33] = level;
    buf[34..38].copy_from_slice(&parent_idx.to_be_bytes());
    buf[38..70].copy_from_slice(left);
    buf[70..102].copy_from_slice(right);
    keccak256(&buf)
}

pub struct WotsCXmssTree {
    pub depth: u8,
    pub domain_seed: [u8; 32],
    pub root: [u8; 32],
    pub levels: Vec<Vec<[u8; 32]>>,
}

impl WotsCXmssTree {
    pub fn build(master_seed: &[u8; 32], chain_id: u64, vault_salt: &[u8; 32], root_epoch: u32, depth: u8) -> Self {
        let domain_seed = wotsc_tree_domain_seed(chain_id, vault_salt, root_epoch);
        let n = 1usize << depth;
        let mut cur: Vec<[u8; 32]> = (0..n)
            .map(|i| wotsc_leaf_hash(master_seed, &domain_seed, i as u32))
            .collect();
        let mut levels = vec![cur.clone()];
        for level in 0..depth {
            let mut next = Vec::with_capacity(cur.len() / 2);
            for p in 0..(cur.len() / 2) {
                next.push(node_hash_c(&domain_seed, level, p as u32, &cur[2 * p], &cur[2 * p + 1]));
            }
            levels.push(next.clone());
            cur = next;
        }
        Self {
            depth,
            domain_seed,
            root: cur[0],
            levels,
        }
    }

    pub fn sign(
        &self,
        master_seed: &[u8; 32],
        chain_id: u64,
        vault_addr: &[u8; 20],
        root_epoch: u32,
        leaf_index: u32,
        randomizer: &[u8; 32],
        action_hash: &[u8; 32],
    ) -> (u32, Vec<u8>, Vec<[u8; 32]>) {
        let (counter, digits) = grind_target_sum_counter(
            chain_id,
            vault_addr,
            root_epoch,
            leaf_index,
            randomizer,
            action_hash,
        );
        let mut sig = vec![0u8; WOTSC_SIG_BYTES];
        for (i, &d) in digits.iter().enumerate() {
            let mut x = secret_element_c(master_seed, &self.domain_seed, leaf_index, i as u8);
            for step in 0..d {
                x = chain_step_c(&self.domain_seed, leaf_index, i as u8, step, &x);
            }
            sig[i * 16..(i + 1) * 16].copy_from_slice(&x);
        }
        let mut proof = Vec::with_capacity(self.depth as usize);
        let mut idx = leaf_index as usize;
        for level in 0..(self.depth as usize) {
            proof.push(self.levels[level][idx ^ 1]);
            idx >>= 1;
        }
        (counter, sig, proof)
    }

    pub fn verify(
        &self,
        chain_id: u64,
        vault_addr: &[u8; 20],
        root_epoch: u32,
        leaf_index: u32,
        randomizer: &[u8; 32],
        counter: u32,
        action_hash: &[u8; 32],
        sig: &[u8],
        proof: &[[u8; 32]],
    ) -> bool {
        if sig.len() != WOTSC_SIG_BYTES || proof.len() != self.depth as usize {
            return false;
        }
        let digest = wotsc_message_digest(
            chain_id,
            vault_addr,
            root_epoch,
            leaf_index,
            randomizer,
            counter,
            action_hash,
        );
        let (digits, sum) = extract_base8_digits(&digest);
        if sum != WOTSC_TARGET_SUM {
            return false;
        }
        let mut leaf_buf = [0u8; 773];
        leaf_buf[0] = 0x02;
        leaf_buf[1..33].copy_from_slice(&self.domain_seed);
        leaf_buf[33..37].copy_from_slice(&leaf_index.to_be_bytes());
        for (i, &d) in digits.iter().enumerate() {
            let mut x = [0u8; 16];
            x.copy_from_slice(&sig[i * 16..(i + 1) * 16]);
            for step in d..WOTSC_MAX_STEP {
                x = chain_step_c(&self.domain_seed, leaf_index, i as u8, step, &x);
            }
            leaf_buf[37 + i * 16..37 + (i + 1) * 16].copy_from_slice(&x);
        }
        let mut cur = keccak256(&leaf_buf);
        let mut idx = leaf_index;
        for (level, sib) in proof.iter().enumerate() {
            let parent = idx >> 1;
            cur = if idx & 1 == 0 {
                node_hash_c(&self.domain_seed, level as u8, parent, &cur, sib)
            } else {
                node_hash_c(&self.domain_seed, level as u8, parent, sib, &cur)
            };
            idx = parent;
        }
        cur == self.root
    }
}
