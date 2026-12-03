use crate::keccak::{keccak256, keccak256_concat};

pub const WOTS_LEN1: usize = 32; // 16 bytes = 32 nibbles (w = 16)
pub const WOTS_LEN2: usize = 3;  // max checksum 32 * 15 = 480 < 16^3
pub const WOTS_LEN: usize = 35;  // 35 chains * 16 bytes = 560 bytes
pub const WOTS_SIG_BYTES: usize = WOTS_LEN * 16;

/// Domain context bound into every WOTS+-128 and XMSS hash step (matches `WOTSPlus128.sol` bit-for-bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultDomain {
    pub chain_id: u64,
    pub vault_address: [u8; 20],
    pub vault_salt: [u8; 32],
    pub root_epoch: u32,
}

impl VaultDomain {
    pub fn chain_id_u256_be(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[24..32].copy_from_slice(&self.chain_id.to_be_bytes());
        out
    }

    /// Compact 32-byte tree domain seed matching `WOTSPlus128.treeDomainSeed`:
    /// `keccak256("QVAULT-TREE-V1" || chainId(32) || vaultSalt(32) || rootEpoch(4))`
    pub fn tree_domain_seed(&self) -> [u8; 32] {
        keccak256_concat(&[
            b"QVAULT-TREE-V1",
            &self.chain_id_u256_be(),
            &self.vault_salt,
            &self.root_epoch.to_be_bytes(),
        ])
    }
}

/// Derive the 35 secret chain starting values for a specific `(master_seed, domainSeed, leaf_index)`.
/// Uses domain tag `"QVAULT-SK-V1"` with full 256-bit seed entropy.
pub fn derive_leaf_secret_chains(
    master_seed: &[u8; 32],
    domain: &VaultDomain,
    leaf_index: u32,
) -> [[u8; 16]; WOTS_LEN] {
    let mut chains = [[0u8; 16]; WOTS_LEN];
    let domain_seed = domain.tree_domain_seed();
    let leaf_be = leaf_index.to_be_bytes();

    // Layout: "QVAULT-SK-V1"(12) || seed(32) || domainSeed(32) || leaf(4) || chainIdx(1) = 81 bytes
    let mut buf = [0u8; 81];
    buf[0..12].copy_from_slice(b"QVAULT-SK-V1");
    buf[12..44].copy_from_slice(master_seed);
    buf[44..76].copy_from_slice(&domain_seed);
    buf[76..80].copy_from_slice(&leaf_be);

    for (i, slot) in chains.iter_mut().enumerate() {
        buf[80] = i as u8;
        let h = keccak256(&buf);
        slot.copy_from_slice(&h[0..16]);
    }
    chains
}

/// Domain-separated chain step hash F (55 bytes = 2 EVM words — matches `WOTSPlus128.sol` line-for-line):
/// `bytes16(keccak256(0x01 || domainSeed(32) || leafIndex(4) || chainIndex(1) || step(1) || x(16)))`
#[inline]
pub fn wots_chain_iter(
    domain_seed: &[u8; 32],
    leaf_index: u32,
    chain_index: u8,
    start_step: u8,
    steps: u8,
    initial: [u8; 16],
) -> [u8; 16] {
    if steps == 0 {
        return initial;
    }
    let mut buf = [0u8; 55];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(domain_seed);
    buf[33..37].copy_from_slice(&leaf_index.to_be_bytes());
    buf[37] = chain_index;

    let mut cur = initial;
    for s in start_step..(start_step + steps) {
        buf[38] = s;
        buf[39..55].copy_from_slice(&cur);
        let h = keccak256(&buf);
        cur.copy_from_slice(&h[0..16]);
    }
    cur
}

/// Randomized 128-bit message digest (137 bytes — matches `WOTSPlus128.messageDigest128`):
/// `bytes16(keccak256("QVAULT-MSG-V1" || chainId(32) || vault(20) || rootEpoch(4) || leafIndex(4) || randomizer(32) || actionHash(32)))`
pub fn message_digest_128(
    domain: &VaultDomain,
    leaf_index: u32,
    randomizer: &[u8; 32],
    action_hash: &[u8; 32],
) -> [u8; 16] {
    let mut buf = [0u8; 137];
    buf[0..13].copy_from_slice(b"QVAULT-MSG-V1");
    buf[13..45].copy_from_slice(&domain.chain_id_u256_be());
    buf[45..65].copy_from_slice(&domain.vault_address);
    buf[65..69].copy_from_slice(&domain.root_epoch.to_be_bytes());
    buf[69..73].copy_from_slice(&leaf_index.to_be_bytes());
    buf[73..105].copy_from_slice(randomizer);
    buf[105..137].copy_from_slice(action_hash);

    let h = keccak256(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[0..16]);
    out
}

/// Decompose a 16-byte message digest into 35 base-16 Winternitz digits (32 message nibbles + 3 checksum nibbles).
pub fn digest_to_digits(digest: &[u8; 16]) -> [u8; WOTS_LEN] {
    let mut digits = [0u8; WOTS_LEN];
    let mut checksum: u16 = 0;

    for i in 0..16 {
        let hi = (digest[i] >> 4) & 0x0F;
        let lo = digest[i] & 0x0F;
        digits[i * 2] = hi;
        digits[i * 2 + 1] = lo;
        checksum += (15 - hi as u16) + (15 - lo as u16);
    }

    digits[32] = ((checksum >> 8) & 0x0F) as u8;
    digits[33] = ((checksum >> 4) & 0x0F) as u8;
    digits[34] = (checksum & 0x0F) as u8;
    digits
}

/// Compute the 32-byte XMSS leaf commitment hash for a leaf's 35 public key endpoints (597 bytes, domain `0x02`).
pub fn hash_wots_public_key(
    domain_seed: &[u8; 32],
    leaf_index: u32,
    pk: &[[u8; 16]; WOTS_LEN],
) -> [u8; 32] {
    let mut buf = [0u8; 597];
    buf[0] = 0x02;
    buf[1..33].copy_from_slice(domain_seed);
    buf[33..37].copy_from_slice(&leaf_index.to_be_bytes());
    for (i, elem) in pk.iter().enumerate() {
        buf[37 + i * 16..37 + (i + 1) * 16].copy_from_slice(elem);
    }
    keccak256(&buf)
}

/// Derive a leaf's WOTS+-128 public key commitment hash directly from `master_seed`.
pub fn compute_leaf_commitment(
    master_seed: &[u8; 32],
    domain: &VaultDomain,
    leaf_index: u32,
) -> [u8; 32] {
    let domain_seed = domain.tree_domain_seed();
    let sk = derive_leaf_secret_chains(master_seed, domain, leaf_index);
    let mut pk = [[0u8; 16]; WOTS_LEN];
    for i in 0..WOTS_LEN {
        pk[i] = wots_chain_iter(&domain_seed, leaf_index, i as u8, 0, 15, sk[i]);
    }
    hash_wots_public_key(&domain_seed, leaf_index, &pk)
}

/// Sign an `action_hash` with leaf `leaf_index`, returning the compact 560-byte WOTS+-128 signature.
pub fn wots_sign(
    master_seed: &[u8; 32],
    domain: &VaultDomain,
    leaf_index: u32,
    randomizer: &[u8; 32],
    action_hash: &[u8; 32],
) -> [u8; WOTS_SIG_BYTES] {
    let domain_seed = domain.tree_domain_seed();
    let sk = derive_leaf_secret_chains(master_seed, domain, leaf_index);
    let digest = message_digest_128(domain, leaf_index, randomizer, action_hash);
    let digits = digest_to_digits(&digest);

    let mut sig = [0u8; WOTS_SIG_BYTES];
    for i in 0..WOTS_LEN {
        let elem = wots_chain_iter(&domain_seed, leaf_index, i as u8, 0, digits[i], sk[i]);
        sig[i * 16..(i + 1) * 16].copy_from_slice(&elem);
    }
    sig
}

/// Recover the 32-byte leaf commitment hash from a 560-byte WOTS+-128 signature.
pub fn wots_recover_leaf_hash(
    domain: &VaultDomain,
    leaf_index: u32,
    randomizer: &[u8; 32],
    action_hash: &[u8; 32],
    wots_sig: &[u8; WOTS_SIG_BYTES],
) -> [u8; 32] {
    let domain_seed = domain.tree_domain_seed();
    let digest = message_digest_128(domain, leaf_index, randomizer, action_hash);
    let digits = digest_to_digits(&digest);

    let mut pk = [[0u8; 16]; WOTS_LEN];
    for i in 0..WOTS_LEN {
        let mut s_elem = [0u8; 16];
        s_elem.copy_from_slice(&wots_sig[i * 16..(i + 1) * 16]);
        let rem = 15 - digits[i];
        pk[i] = wots_chain_iter(&domain_seed, leaf_index, i as u8, digits[i], rem, s_elem);
    }
    hash_wots_public_key(&domain_seed, leaf_index, &pk)
}
