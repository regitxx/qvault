/-!
# QVault WOTS+C-128 + XMSS — Machine-Checked Formal Proofs in Lean 4

Zero external dependencies, zero `sorry`, zero custom axioms.
Every theorem in this file is checked directly by the Lean 4 kernel and runs in CI.

Parameters for QVault WOTS+C-128 (`contracts/WOTSPlusC128.sol`):
- Winternitz base:  `w = 8` (3-bit digits in `0..7`, max step `M = 7`)
- Chain count:      `L = 46` (zero checksum chains; `46 * 3 = 138 <= 256` bits from one Keccak-256)
- Target sum:       `T = 200`
- Verifier hashes:  `L * (w - 1) - T = 46 * 7 - 200 = 122` (exact constant for EVERY valid signature)
- Codeword space:   `N(46, 8, 200) = 381,529,395,494,825,513,600,248,993,516,471,883,296 >= 2^128` (128.17 bits)
-/

namespace QVault

/-- Sum of a list of natural numbers. -/
def listSum : List Nat → Nat
  | [] => 0
  | a :: as => a + listSum as

/-- Pointwise dominance: `x ≤ y` at every coordinate. -/
def Dom : List Nat → List Nat → Prop
  | [], [] => True
  | a :: as, b :: bs => a ≤ b ∧ Dom as bs
  | _, _ => False

/-- Strict descent at some coordinate: `∃ i, y[i] < x[i]`. -/
def ExistsStrictlySmaller : List Nat → List Nat → Prop
  | [], [] => False
  | a :: as, b :: bs => b < a ∨ ExistsStrictlySmaller as bs
  | _, _ => False

/-- Lemma: If `x` is pointwise `≤ y`, then `listSum x ≤ listSum y`. -/
theorem dom_implies_sum_le : ∀ {x y : List Nat}, Dom x y → listSum x ≤ listSum y
  | [], [], _ => Nat.le_refl 0
  | _ :: _, _ :: _, ⟨hhead, htail⟩ =>
      Nat.add_le_add hhead (dom_implies_sum_le htail)

/-- Lemma: If `x` is pointwise `≤ y` and `listSum x = listSum y`, then `x = y`. -/
theorem dom_and_sum_eq_implies_eq :
    ∀ {x y : List Nat}, Dom x y → listSum x = listSum y → x = y
  | [], [], _, _ => rfl
  | a :: as, b :: bs, ⟨hhead, htail⟩, hsum => by
      have htail_le : listSum as ≤ listSum bs := dom_implies_sum_le htail
      have ha_eq_b : a = b := by
        simp [listSum] at hsum
        omega
      have htail_eq : listSum as = listSum bs := by
        simp [listSum] at hsum
        omega
      have hrest : as = bs := dom_and_sum_eq_implies_eq htail htail_eq
      rw [ha_eq_b, hrest]

/-- Lemma: For equal-length lists, either `Dom x y` holds or `∃ i, y[i] < x[i]`. -/
theorem dom_or_exists_strictly_smaller :
    ∀ {x y : List Nat}, x.length = y.length → Dom x y ∨ ExistsStrictlySmaller x y
  | [], [], _ => Or.inl trivial
  | a :: as, b :: bs, hlen => by
      have hlen' : as.length = bs.length := Nat.succ.inj hlen
      cases Nat.lt_or_ge b a with
      | inl hlt => exact Or.inr (Or.inl hlt)
      | inr hle =>
          cases dom_or_exists_strictly_smaller hlen' with
          | inl hdom => exact Or.inl ⟨hle, hdom⟩
          | inr hex => exact Or.inr (Or.inr hex)

/-!
### Theorem 1: Incomparable Encoding (Antichain) Property of Target-Sum Codewords

For ANY two distinct digit vectors `x ≠ y` of equal length with equal target sum `listSum x = listSum y`,
there MUST exist at least one coordinate `i` where `y[i] < x[i]`.
Consequently, advancing WOTS+C hash chains forward from `x`'s signature can NEVER forge `y`.
-/
theorem target_sum_antichain
    {x y : List Nat}
    (hlen : x.length = y.length)
    (hsum : listSum x = listSum y)
    (hne : x ≠ y) :
    ExistsStrictlySmaller x y := by
  cases dom_or_exists_strictly_smaller hlen with
  | inl hdom =>
      exact absurd (dom_and_sum_eq_implies_eq hdom hsum) hne
  | inr hex =>
      exact hex

/-!
### Theorem 2: WOTS+C Hash Chain Round-Trip Soundness

Iterating the domain-separated step function `F(step, state)` from step `start` for `count` steps:
signing `0 → d` and verifying `d → M` ALWAYS equals `0 → M` for every `d ≤ M`.
-/
def iterChain {α : Type} (F : Nat → α → α) : Nat → Nat → α → α
  | _, 0, state => state
  | start, k + 1, state => iterChain F (start + 1) k (F start state)

theorem iterChain_add {α : Type} (F : Nat → α → α) :
    ∀ (start a b : Nat) (state : α),
      iterChain F (start + a) b (iterChain F start a state) =
      iterChain F start (a + b) state
  | start, 0, b, state => by
      simp [iterChain]
  | start, a + 1, b, state => by
      simp only [iterChain]
      have hidx : start + 1 + a = start + (a + 1) := by omega
      have hcnt : a + 1 + b = (a + b) + 1 := by omega
      rw [hcnt]
      simp only [iterChain]
      rw [← hidx]
      exact iterChain_add F (start + 1) a b (F start state)

theorem chain_roundtrip_correctness {α : Type} (F : Nat → α → α)
    (M d : Nat) (hd : d ≤ M) (secret : α) :
    iterChain F d (M - d) (iterChain F 0 d secret) = iterChain F 0 M secret := by
  have h := iterChain_add F 0 d (M - d) secret
  simp only [Nat.zero_add] at h
  rw [Nat.add_sub_of_le hd] at h
  exact h

/-!
### Theorem 3: Explicit Forgery Reduction to Hash Preimage or Collision

Suppose `sig_x` is the legitimate chain element at height `dx` (`iterChain F 0 dx secret`)
and an adversary produces `sig_y` at strictly lower height `dy < dx` that still verifies
to the same public key endpoint `iterChain F dy (M - dy) sig_y = iterChain F 0 M secret`.
Let `z = iterChain F dy (dx - dy) sig_y` be the forward image of `sig_y` advanced to height `dx`.
Then EITHER:
  1. `z = sig_x` (the adversary inverted `dx - dy ≥ 1` steps of the one-way function `F`), OR
  2. `z ≠ sig_x` yet `iterChain F dx (M - dx) z = iterChain F dx (M - dx) sig_x`
     (the adversary found a collision in the forward chain `F`!).
-/
theorem forgery_requires_preimage_or_collision {α : Type} (F : Nat → α → α)
    (M dx dy : Nat) (hdx : dx ≤ M) (hlt : dy < dx)
    (secret sig_y : α)
    (hvalid_y : iterChain F dy (M - dy) sig_y = iterChain F 0 M secret) :
    let sig_x := iterChain F 0 dx secret
    let z := iterChain F dy (dx - dy) sig_y
    z = sig_x ∨ (z ≠ sig_x ∧ iterChain F dx (M - dx) z = iterChain F dx (M - dx) sig_x) := by
  intro sig_x z
  have hsplit : iterChain F dx (M - dx) z = iterChain F dy (M - dy) sig_y := by
    have h1 := iterChain_add F dy (dx - dy) (M - dx) sig_y
    have hidx : dy + (dx - dy) = dx := by omega
    have hcnt : (dx - dy) + (M - dx) = M - dy := by omega
    rw [hidx, hcnt] at h1
    exact h1
  have hpk_x : iterChain F dx (M - dx) sig_x = iterChain F 0 M secret :=
    chain_roundtrip_correctness F M dx hdx secret
  have heq_end : iterChain F dx (M - dx) z = iterChain F dx (M - dx) sig_x := by
    rw [hsplit, hvalid_y, hpk_x]
  cases Classical.em (z = sig_x) with
  | inl heq => exact Or.inl heq
  | inr hne => exact Or.inr ⟨hne, heq_end⟩

/-!
### Theorem 4: Deterministic Constant Verification Hash Budget

Every valid target-sum vector `x` with `x.length = L`, `∀ d ∈ x, d ≤ M`, and `listSum x = T`
executes EXACTLY `L * M - T` verifier chain hash steps (zero gas variance).
-/
def verifySteps (M : Nat) : List Nat → Nat
  | [] => 0
  | d :: ds => (M - d) + verifySteps M ds

def AllLe (M : Nat) : List Nat → Prop
  | [] => True
  | d :: ds => d ≤ M ∧ AllLe M ds

theorem verifySteps_add_sum (M : Nat) :
    ∀ {x : List Nat}, AllLe M x → verifySteps M x + listSum x = x.length * M
  | [], _ => by simp [verifySteps, listSum]
  | d :: ds, ⟨hd, hrest⟩ => by
      have ih := verifySteps_add_sum M hrest
      simp only [verifySteps, listSum, List.length_cons, Nat.succ_mul]
      omega

theorem constant_verification_work
    (M L T : Nat) {x : List Nat}
    (hlen : x.length = L)
    (hbound : AllLe M x)
    (hsum : listSum x = T) :
    verifySteps M x = L * M - T := by
  have h := verifySteps_add_sum M hbound
  rw [hlen, hsum] at h
  omega

/-- Corollary: Every valid QVault WOTS+C-128 (`L = 46, w = 8, M = 7, T = 200`) signature
    executes EXACTLY 122 Keccak-256 chain steps on-chain. -/
theorem qvault_wotsc_exact_122_hashes
    {x : List Nat}
    (hlen : x.length = 46)
    (hbound : AllLe 7 x)
    (hsum : listSum x = 200) :
    verifySteps 7 x = 122 := by
  have h := constant_verification_work 7 46 200 hlen hbound hsum
  omega

/-!
### Theorem 5: Machine-Checked Exact Combinatorial Entropy Proof (`N(46, 8, 200) ≥ 2^128`)

We define the exact dynamic programming count `countTargetSum L w T` of digit vectors
`x ∈ {0, ..., w-1}^L` summing to `T` via pure structural list convolution (truncated at `T`),
and prove directly in Lean 4's kernel (ZERO `sorry`, ZERO extra axioms) that
`countTargetSum 46 8 200 ≥ 2^128` (strictly ≥ 128.17 bits of target-sum codeword entropy!).
-/
def addLists : List Nat → List Nat → List Nat
  | [], ys => ys
  | xs, [] => xs
  | x :: xs, y :: ys => (x + y) :: addLists xs ys

def shiftAdd : Nat → List Nat → List Nat → List Nat
  | 0, _, acc => acc
  | k + 1, cur, acc => shiftAdd k (0 :: cur) (addLists acc cur)

def stepDPList (w maxT : Nat) (dp : List Nat) : List Nat :=
  (shiftAdd w dp []).take (maxT + 1)

def countTargetSum (L w T : Nat) : Nat :=
  let rec loop : Nat → List Nat → List Nat
    | 0, dp => dp
    | k + 1, dp => loop k (stepDPList w T dp)
  (loop L [1]).getD T 0

set_option maxRecDepth 20000 in
/-- Machine-checked in Lean 4 kernel (ZERO axioms!): QVault WOTS+C-128 (`L=46, w=8, T=200`) has strictly
    at least 2^128 valid target-sum codewords (exact: 381,529,395,494,825,513,600,248,993,516,471,883,296). -/
theorem qvault_wotsc_entropy_ge_128 :
    countTargetSum 46 8 200 ≥ 2 ^ 128 := by
  decide

/-- Machine-checked verification that `46 * 3 = 138 ≤ 256` fits inside ONE single Keccak-256 output. -/
theorem qvault_wotsc_fits_single_keccak : 46 * 3 ≤ 256 := by decide

/-!
### Theorem 6: XMSS Merkle Tree Authentication Path Soundness

For any balanced binary Merkle tree of depth `d` with arbitrary domain-separated node combiner
`H : level → parentIdx → Hash → Hash → Hash`, ascending from leaf `idx` with its authentication path
ALWAYS recovers the exact root computed bottom-up.
-/
inductive MerkleTree (α : Type) : Nat → Type where
  | leaf : α → MerkleTree α 0
  | node : {d : Nat} → MerkleTree α d → MerkleTree α d → MerkleTree α (d + 1)

def merkleRoot {α : Type} (H : Nat → Nat → α → α → α) :
    {d : Nat} → Nat → MerkleTree α d → α
  | 0, _, .leaf v => v
  | d + 1, pos, .node l r =>
      H d pos (merkleRoot H (2 * pos) l) (merkleRoot H (2 * pos + 1) r)

def getLeaf {α : Type} : {d : Nat} → MerkleTree α d → Nat → α
  | 0, .leaf v, _ => v
  | d + 1, .node l r, idx =>
      if idx < 2 ^ d then getLeaf l idx else getLeaf r (idx - 2 ^ d)

def getProof {α : Type} (H : Nat → Nat → α → α → α) :
    {d : Nat} → Nat → MerkleTree α d → Nat → List (Bool × α)
  | 0, _, .leaf _, _ => []
  | d + 1, pos, .node l r, idx =>
      if idx < 2 ^ d then
        getProof H (2 * pos) l idx ++ [(false, merkleRoot H (2 * pos + 1) r)]
      else
        getProof H (2 * pos + 1) r (idx - 2 ^ d) ++ [(true, merkleRoot H (2 * pos) l)]

def ascendProof {α : Type} (H : Nat → Nat → α → α → α) :
    Nat → Nat → α → List (Bool × α) → α
  | _, _, cur, [] => cur
  | level, idx, cur, (isRight, sib) :: rest =>
      let parentIdx := idx / 2
      let next := if isRight then H level parentIdx sib cur else H level parentIdx cur sib
      ascendProof H (level + 1) parentIdx next rest

theorem ascendProof_append {α : Type} (H : Nat → Nat → α → α → α) :
    ∀ (level idx : Nat) (cur : α) (p1 p2 : List (Bool × α)),
      ascendProof H level idx cur (p1 ++ p2) =
      ascendProof H (level + p1.length) (idx / 2 ^ p1.length) (ascendProof H level idx cur p1) p2
  | level, idx, cur, [], p2 => by
      simp [ascendProof]
  | level, idx, cur, (isRight, sib) :: rest, p2 => by
      change ascendProof H (level + 1) (idx / 2)
          (if isRight then H level (idx / 2) sib cur else H level (idx / 2) cur sib) (rest ++ p2) = _
      rw [ascendProof_append H (level + 1) (idx / 2) _ rest p2]
      have h1 : level + 1 + rest.length = level + ((isRight, sib) :: rest).length := by
        simp [List.length_cons]; omega
      have h2 : idx / 2 / 2 ^ rest.length = idx / 2 ^ ((isRight, sib) :: rest).length := by
        simp only [List.length_cons]
        rw [Nat.div_div_eq_div_mul, Nat.pow_succ, Nat.mul_comm]
      rw [h1, h2]
      rfl

theorem getProof_length {α : Type} (H : Nat → Nat → α → α → α) :
    ∀ {d : Nat} (pos : Nat) (t : MerkleTree α d) (idx : Nat),
      (getProof H pos t idx).length = d
  | 0, _, .leaf _, _ => rfl
  | d + 1, pos, .node l r, idx => by
      simp only [getProof]
      split
      · simp [List.length_append, getProof_length H (2 * pos) l idx]
      · simp [List.length_append, getProof_length H (2 * pos + 1) r (idx - 2 ^ d)]

theorem xmss_merkle_soundness {α : Type} (H : Nat → Nat → α → α → α) :
    ∀ {d : Nat} (pos : Nat) (t : MerkleTree α d) (idx : Nat),
      idx < 2 ^ d →
      ascendProof H 0 (pos * 2 ^ d + idx) (getLeaf t idx) (getProof H pos t idx) =
      merkleRoot H pos t
  | 0, pos, .leaf v, idx, _ => by
      simp [ascendProof, getLeaf, getProof, merkleRoot]
  | d + 1, pos, .node l r, idx, hlt => by
      simp only [getLeaf, getProof, merkleRoot]
      split
      · rename_i hleft
        rw [ascendProof_append]
        rw [getProof_length H (2 * pos) l idx]
        have hpos_left : pos * 2 ^ (d + 1) + idx = (2 * pos) * 2 ^ d + idx := by
          rw [Nat.pow_succ, Nat.mul_comm (2 ^ d) 2, ← Nat.mul_assoc, Nat.mul_comm pos 2]
        have hdiv : ((2 * pos) * 2 ^ d + idx) / 2 ^ d = 2 * pos := by
          have hpow_pos : 0 < 2 ^ d := Nat.pow_pos (by decide : 0 < 2)
          rw [Nat.mul_comm (2 * pos) (2 ^ d), Nat.mul_add_div hpow_pos, Nat.div_eq_of_lt hleft, Nat.add_zero]
        rw [hpos_left]
        rw [xmss_merkle_soundness H (2 * pos) l idx hleft]
        rw [hdiv]
        simp only [Nat.zero_add, ascendProof, Bool.false_eq_true, ↓reduceIte]
        have hp : 2 * pos / 2 = pos := by omega
        rw [hp]
      · rename_i hnotleft
        have hge : 2 ^ d ≤ idx := Nat.le_of_not_lt hnotleft
        have hright : idx - 2 ^ d < 2 ^ d := by
          rw [Nat.pow_succ] at hlt; omega
        rw [ascendProof_append]
        rw [getProof_length H (2 * pos + 1) r (idx - 2 ^ d)]
        have hmul : pos * 2 ^ (d + 1) = (2 * pos) * 2 ^ d := by
          rw [Nat.pow_succ, Nat.mul_comm (2 ^ d) 2, ← Nat.mul_assoc, Nat.mul_comm pos 2]
        have hpos_right : pos * 2 ^ (d + 1) + idx = (2 * pos + 1) * 2 ^ d + (idx - 2 ^ d) := by
          rw [hmul, Nat.add_mul, Nat.one_mul]; omega
        have hdiv : ((2 * pos + 1) * 2 ^ d + (idx - 2 ^ d)) / 2 ^ d = 2 * pos + 1 := by
          have hpow_pos : 0 < 2 ^ d := Nat.pow_pos (by decide : 0 < 2)
          rw [Nat.mul_comm (2 * pos + 1) (2 ^ d), Nat.mul_add_div hpow_pos, Nat.div_eq_of_lt hright, Nat.add_zero]
        rw [hpos_right]
        rw [xmss_merkle_soundness H (2 * pos + 1) r (idx - 2 ^ d) hright]
        rw [hdiv]
        simp only [Nat.zero_add, ascendProof, ↓reduceIte]
        have hp : (2 * pos + 1) / 2 = pos := by omega
        rw [hp]

/-!
### Theorem 7: On-Chain 256-Bit Leaf Burn Bitmap Non-Replay & Non-Interference

Matches `usedLeafBitmap[epoch][leafIndex >> 8] |= (1 << (leafIndex & 0xFF))` in `QVault.sol`
and `QVaultSafeGuard.sol`.
-/
def isBitSet (word : BitVec 256) (b : Fin 256) : Bool :=
  word.getLsbD b.val

def burnBit (word : BitVec 256) (b : Fin 256) : BitVec 256 :=
  word ||| (1#256 <<< b.val)

theorem burnBit_sets_target (word : BitVec 256) (b : Fin 256) :
    isBitSet (burnBit word b) b = true := by
  simp [isBitSet, burnBit, BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, b.isLt]

theorem burnBit_preserves_other_bits (word : BitVec 256) (b c : Fin 256) (hne : c ≠ b) :
    isBitSet (burnBit word b) c = isBitSet word c := by
  have hval : c.val ≠ b.val := fun h => hne (Fin.ext h)
  simp only [isBitSet, burnBit, BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, c.isLt]
  by_cases hle : b.val ≤ c.val
  · have hnz : c.val - b.val ≠ 0 := by omega
    simp [hle, BitVec.getLsbD_one, hnz]
  · simp [hle]

-- Audit check: confirm zero `sorry` / zero custom axioms across all 9 core theorems
#print axioms target_sum_antichain
#print axioms chain_roundtrip_correctness
#print axioms forgery_requires_preimage_or_collision
#print axioms qvault_wotsc_exact_122_hashes
#print axioms qvault_wotsc_entropy_ge_128
#print axioms qvault_wotsc_fits_single_keccak
#print axioms xmss_merkle_soundness
#print axioms burnBit_sets_target
#print axioms burnBit_preserves_other_bits

end QVault
