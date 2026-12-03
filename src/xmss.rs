use crate::keccak::keccak256;
use crate::wots::{
    VaultDomain, WOTS_SIG_BYTES, compute_leaf_commitment, wots_recover_leaf_hash, wots_sign,
};

/// Domain-separated XMSS internal Merkle node hash (102 bytes = 1 Keccak permutation — matches `WOTSPlus128.sol` bit-for-bit):
/// `keccak256(0x03 || domainSeed(32) || level(1) || parentIndex(4) || left(32) || right(32))`
pub fn hash_merkle_node(
    domain_seed: &[u8; 32],
    level: u8,
    parent_index: u32,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 102];
    buf[0] = 0x03;
    buf[1..33].copy_from_slice(domain_seed);
    buf[33] = level;
    buf[34..38].copy_from_slice(&parent_index.to_be_bytes());
    buf[38..70].copy_from_slice(left);
    buf[70..102].copy_from_slice(right);
    keccak256(&buf)
}

/// Complete post-quantum XMSS signature ready for on-chain `QVault.PQSignature` calldata.
#[derive(Debug, Clone)]
pub struct XmssSignature {
    pub leaf_index: u32,
    pub randomizer: [u8; 32],
    pub wots_sig: [u8; WOTS_SIG_BYTES],
    pub merkle_proof: Vec<[u8; 32]>,
}

impl XmssSignature {
    pub fn total_bytes(&self) -> usize {
        4 + 32 + WOTS_SIG_BYTES + self.merkle_proof.len() * 32
    }
}

/// Full in-memory XMSS Merkle tree (built in parallel across all CPU cores).
#[derive(Debug, Clone)]
pub struct XmssTree {
    pub domain: VaultDomain,
    pub depth: u8,
    /// `levels[0]` = `2^depth` leaf commitments; `levels[depth]` = `[root]`.
    pub levels: Vec<Vec<[u8; 32]>>,
}

impl XmssTree {
    /// Generate a complete XMSS Merkle tree of `2^depth` WOTS+-128 leaves in parallel.
    /// Example: depth 10 = 1,024 one-time signatures (~15-40 ms on modern multi-core CPUs!).
    pub fn generate(master_seed: &[u8; 32], domain: VaultDomain, depth: u8) -> Result<Self, String> {
        if !(2..=16).contains(&depth) {
            return Err(format!("XMSS tree depth must be 2..=16, got {depth}"));
        }
        let num_leaves = 1usize << depth;
        let mut leaves = vec![[0u8; 32]; num_leaves];

        #[cfg(target_arch = "wasm32")]
        {
            for (idx, slot) in leaves.iter_mut().enumerate() {
                *slot = compute_leaf_commitment(master_seed, &domain, idx as u32);
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            let threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .min(16)
                .min(num_leaves);

            if threads <= 1 || num_leaves <= 16 {
                for (idx, slot) in leaves.iter_mut().enumerate() {
                    *slot = compute_leaf_commitment(master_seed, &domain, idx as u32);
                }
            } else {
                let chunk_size = num_leaves.div_ceil(threads);
                std::thread::scope(|s| {
                    for (chunk_idx, chunk) in leaves.chunks_mut(chunk_size).enumerate() {
                        let base = chunk_idx * chunk_size;
                        s.spawn(move || {
                            for (offset, slot) in chunk.iter_mut().enumerate() {
                                let leaf_idx = (base + offset) as u32;
                                *slot = compute_leaf_commitment(master_seed, &domain, leaf_idx);
                            }
                        });
                    }
                });
            }
        }

        let mut levels = Vec::with_capacity(depth as usize + 1);
        levels.push(leaves);

        let domain_seed = domain.tree_domain_seed();
        for level in 0..depth {
            let prev = levels.last().unwrap();
            let next_len = prev.len() / 2;
            let mut next = Vec::with_capacity(next_len);
            for p_idx in 0..next_len {
                let h = hash_merkle_node(
                    &domain_seed,
                    level,
                    p_idx as u32,
                    &prev[p_idx * 2],
                    &prev[p_idx * 2 + 1],
                );
                next.push(h);
            }
            levels.push(next);
        }

        Ok(Self {
            domain,
            depth,
            levels,
        })
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels[self.depth as usize][0]
    }

    pub fn leaf_count(&self) -> u32 {
        1u32 << self.depth
    }

    /// Extract the Merkle authentication sibling path for `leaf_index`.
    pub fn merkle_proof(&self, leaf_index: u32) -> Result<Vec<[u8; 32]>, String> {
        if leaf_index >= self.leaf_count() {
            return Err(format!(
                "leaf_index {leaf_index} out of bounds for depth {}",
                self.depth
            ));
        }
        let mut proof = Vec::with_capacity(self.depth as usize);
        let mut idx = leaf_index as usize;
        for level in 0..self.depth as usize {
            let sibling_idx = idx ^ 1;
            proof.push(self.levels[level][sibling_idx]);
            idx >>= 1;
        }
        Ok(proof)
    }

    /// Sign `action_hash` with one-time leaf `leaf_index` and explicit `randomizer`.
    pub fn sign(
        &self,
        master_seed: &[u8; 32],
        leaf_index: u32,
        randomizer: [u8; 32],
        action_hash: &[u8; 32],
    ) -> Result<XmssSignature, String> {
        let proof = self.merkle_proof(leaf_index)?;
        let wots_sig = wots_sign(master_seed, &self.domain, leaf_index, &randomizer, action_hash);
        Ok(XmssSignature {
            leaf_index,
            randomizer,
            wots_sig,
            merkle_proof: proof,
        })
    }
}

/// Recover the XMSS Merkle root from a standalone signature (mirrors `WOTSPlus128.recoverRoot`).
pub fn recover_xmss_root(
    domain: &VaultDomain,
    tree_depth: u8,
    action_hash: &[u8; 32],
    sig: &XmssSignature,
) -> Result<[u8; 32], String> {
    if sig.merkle_proof.len() != tree_depth as usize {
        return Err(format!(
            "Expected {} Merkle proof nodes, got {}",
            tree_depth,
            sig.merkle_proof.len()
        ));
    }
    if sig.leaf_index >= (1u32 << tree_depth) {
        return Err(format!(
            "leaf_index {} out of bounds for depth {}",
            sig.leaf_index, tree_depth
        ));
    }

    let mut cur = wots_recover_leaf_hash(
        domain,
        sig.leaf_index,
        &sig.randomizer,
        action_hash,
        &sig.wots_sig,
    );

    let domain_seed = domain.tree_domain_seed();
    let mut idx = sig.leaf_index;
    for (level, sibling) in sig.merkle_proof.iter().enumerate() {
        let parent_idx = idx >> 1;
        cur = if (idx & 1) == 0 {
            hash_merkle_node(&domain_seed, level as u8, parent_idx, &cur, sibling)
        } else {
            hash_merkle_node(&domain_seed, level as u8, parent_idx, sibling, &cur)
        };
        idx = parent_idx;
    }

    Ok(cur)
}

/// Verify an `XmssSignature` against an expected on-chain `xmss_root`.
pub fn verify_xmss_signature(
    domain: &VaultDomain,
    tree_depth: u8,
    expected_root: &[u8; 32],
    action_hash: &[u8; 32],
    sig: &XmssSignature,
) -> bool {
    recover_xmss_root(domain, tree_depth, action_hash, sig)
        .map(|r| r == *expected_root)
        .unwrap_or(false)
}
