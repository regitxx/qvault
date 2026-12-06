import QVaultProofs

/-!
# QVault WOTS+C-128 — Lean 4 EVM/Yul Memory-Safety & Byte-Level Refinement Proofs

Zero external dependencies, zero `sorry`, zero custom axioms.
Composes directly with `QVaultProofs.lean` to bridge the gap between the abstract
cryptographic theorems and the hand-optimized inline `assembly ("memory-safe")`
Yul loops in `contracts/WOTSPlusC128.sol`:

1. `_recoverLeafHash` (`contracts/WOTSPlusC128.sol` lines 118–155):
   - Exact byte-addressed EVM memory model (`mstore8`, 32-byte big-endian `mstore`, `readBytes`).
   - Proves `memory-safe` frame preservation: every write lies strictly in `[leafPtr, leafPtr + 895]`.
   - Proves non-aliasing between the 773-byte leaf buffer (`leafPtr .. leafPtr+772`),
     overlapping 32-byte `mstore(pkWrite + 16*i, x)` writes (`leafPtr+37 .. leafPtr+788`),
     and the 55-byte step buffer (`stepPtr = leafPtr+800 .. leafPtr+870`).
   - Proves byte-exact 773-byte leaf preimage packing under all 46 overlapping 32-byte `mstore`s.
   - Proves iterative `and(d, 7)` / `shr(3, d)` matches base-8 digit extraction `(digest / 8^i) % 8`.
   - Proves full functional refinement (`yul_recoverLeafHash_refines_spec`) and exact `122` chain-step
     `KECCAK256` opcode count (`123` total `KECCAK256` opcodes including leaf hash) whenever `digitSum = 200`.

2. `_ascendMerkle` (`contracts/WOTSPlusC128.sol` lines 167–196):
   - Proves `memory-safe` frame preservation inside `[nodePtr, nodePtr + 127]` (actually `[nodePtr, nodePtr + 101]`).
   - Proves Yul's `switch and(idx, 1)` matches `QVault.MerkleTree`'s authentication path bits at every level.
   - Composes directly with `QVault.xmss_merkle_soundness` to prove `yul_ascendMerkle_recovers_merkleRoot`.
-/

namespace QVault.Yul

/-! ## 1. Byte-Addressed EVM Memory & 256-Bit Word Primitives -/

abbrev Mem := Nat → UInt8

def mstore8 (m : Mem) (addr : Nat) (b : UInt8) : Mem :=
  fun a => if a = addr then b else m a

def wordByte (w : Nat) (k : Nat) : UInt8 :=
  UInt8.ofNat ((w / 2 ^ (8 * (31 - k))) % 256)

def mstore (m : Mem) (addr : Nat) (w : Nat) : Mem :=
  fun a => if addr ≤ a ∧ a < addr + 32 then wordByte w (a - addr) else m a

def readBytes (m : Mem) (addr len : Nat) : List UInt8 :=
  (List.range len).map (fun k => m (addr + k))

def wordBytes32 (w : Nat) : List UInt8 :=
  (List.range 32).map (fun k => wordByte w k)

def wordBytes16 (w : Nat) : List UInt8 :=
  (List.range 16).map (fun k => wordByte w k)

def be32Byte (v : Nat) (k : Nat) : UInt8 :=
  UInt8.ofNat ((v / 2 ^ (8 * (3 - k))) % 256)

def be32Bytes (v : Nat) : List UInt8 :=
  (List.range 4).map (fun k => be32Byte v k)

def mask16 (w : Nat) : Nat :=
  (w / 2 ^ 128) * 2 ^ 128

def shl224 (v : Nat) : Nat :=
  v * 2 ^ 224

/-! ### Fast Structural Memory & Slice Lemmas -/

theorem mstore8_eq (m : Mem) (addr : Nat) (b : UInt8) :
    mstore8 m addr b addr = b := by
  simp [mstore8]

theorem mstore8_ne (m : Mem) (addr a : Nat) (b : UInt8) (h : a ≠ addr) :
    mstore8 m addr b a = m a := by
  simp [mstore8, h]

theorem mstore_in_range (m : Mem) (addr a w : Nat) (h1 : addr ≤ a) (h2 : a < addr + 32) :
    mstore m addr w a = wordByte w (a - addr) := by
  simp [mstore, h1, h2]

theorem mstore_out_of_range (m : Mem) (addr a w : Nat) (h : a < addr ∨ addr + 32 ≤ a) :
    mstore m addr w a = m a := by
  unfold mstore
  split
  · rename_i hin; omega
  · rfl

theorem readBytes_zero (m : Mem) (addr : Nat) :
    readBytes m addr 0 = [] := rfl

theorem readBytes_succ (m : Mem) (addr n : Nat) :
    readBytes m addr (n + 1) = readBytes m addr n ++ [m (addr + n)] := by
  simp [readBytes, List.range_succ]

theorem readBytes_one (m : Mem) (addr : Nat) :
    readBytes m addr 1 = [m addr] := by
  have h := readBytes_succ m addr 0
  simpa [readBytes_zero] using h

theorem readBytes_add (m : Mem) (addr a b : Nat) :
    readBytes m addr (a + b) = readBytes m addr a ++ readBytes m (addr + a) b := by
  induction b with
  | zero => simp [readBytes_zero]
  | succ b ih =>
      rw [← Nat.add_assoc, readBytes_succ, ih, readBytes_succ, List.append_assoc, Nat.add_assoc]

theorem readBytes_eq_map {m : Mem} {addr len : Nat} {f : Nat → UInt8}
    (h : ∀ k, k < len → m (addr + k) = f k) :
    readBytes m addr len = (List.range len).map f := by
  unfold readBytes
  apply List.map_congr_left
  intro k hk
  exact h k (List.mem_range.mp hk)

theorem readBytes_chunks16 (m : Mem) (base : Nat) (f : Nat → Nat) :
    ∀ n, (∀ j b, j < n → b < 16 → m (base + 16 * j + b) = wordByte (f j) b) →
      readBytes m base (16 * n) = ((List.range n).map (fun j => wordBytes16 (f j))).flatten
  | 0, _ => rfl
  | n + 1, h => by
      have hmul : 16 * (n + 1) = 16 * n + 16 := by omega
      rw [hmul, readBytes_add, List.range_succ, List.map_append, List.flatten_append]
      simp only [List.map_cons, List.map_nil, List.flatten_cons, List.flatten_nil, List.append_nil]
      congr 1
      · exact readBytes_chunks16 m base f n (fun j b hj hb => h j b (by omega) hb)
      · exact readBytes_eq_map (fun b hb => h n b (by omega) hb)

theorem wordByte_shl224 (v k : Nat) (hk : k < 4) :
    wordByte (shl224 v) k = be32Byte v k := by
  unfold wordByte shl224 be32Byte
  have hpow : 8 * (31 - k) = 224 + 8 * (3 - k) := by omega
  have hpos : 0 < 2 ^ 224 := Nat.pow_pos (by decide : 0 < 2)
  rw [hpow, Nat.pow_add, ← Nat.div_div_eq_div_mul, Nat.mul_div_cancel _ hpos]

theorem wordByte_mask16 (w k : Nat) (hk : k < 16) :
    wordByte (mask16 w) k = wordByte w k := by
  unfold wordByte mask16
  have hpow : 8 * (31 - k) = 128 + 8 * (15 - k) := by omega
  have hpos : 0 < 2 ^ 128 := Nat.pow_pos (by decide : 0 < 2)
  rw [hpow, Nat.pow_add, ← Nat.div_div_eq_div_mul, Nat.mul_div_cancel _ hpos, Nat.div_div_eq_div_mul]

theorem mask16_idem (w : Nat) : mask16 (mask16 w) = mask16 w := by
  unfold mask16
  have hpos : 0 < 2 ^ 128 := Nat.pow_pos (by decide : 0 < 2)
  rw [Nat.mul_div_cancel _ hpos]

/-! ## 2. Exact Base-8 Digit Extraction Equivalence (`and(d, 7)` / `shr(3, d)`) -/

def base8Digit (digest i : Nat) : Nat :=
  (digest / 8 ^ i) % 8

def extractDigitsFrom (digest start : Nat) : Nat → List Nat
  | 0 => []
  | n + 1 => base8Digit digest start :: extractDigitsFrom digest (start + 1) n

def extractBase8Digits46 (digest : Nat) : List Nat :=
  extractDigitsFrom digest 0 46

theorem base8Digit_le_7 (digest i : Nat) : base8Digit digest i ≤ 7 := by
  have h : (digest / 8 ^ i) % 8 < 8 := Nat.mod_lt _ (by decide)
  exact Nat.lt_succ_iff.mp h

theorem base8Digit_shift (digest i : Nat) :
    (digest / 8 ^ i) / 8 = digest / 8 ^ (i + 1) := by
  rw [Nat.div_div_eq_div_mul, Nat.pow_succ]

theorem extractDigitsFrom_length (digest start n : Nat) :
    (extractDigitsFrom digest start n).length = n := by
  induction n generalizing start with
  | zero => rfl
  | succ n ih => simp [extractDigitsFrom, ih]

theorem extractBase8Digits46_length (digest : Nat) :
    (extractBase8Digits46 digest).length = 46 :=
  extractDigitsFrom_length digest 0 46

theorem extractDigitsFrom_allLe7 (digest : Nat) :
    ∀ n start, QVault.AllLe 7 (extractDigitsFrom digest start n)
  | 0, _ => trivial
  | n + 1, start => ⟨base8Digit_le_7 digest start, extractDigitsFrom_allLe7 digest n (start + 1)⟩

theorem extractBase8Digits46_allLe7 (digest : Nat) :
    QVault.AllLe 7 (extractBase8Digits46 digest) :=
  extractDigitsFrom_allLe7 digest 46 0

/-! ## 3. High-Level Functional Specification of `_recoverLeafHash` -/

def stepPreimage (domainSeed leafIndex chainIdx step x : Nat) : List UInt8 :=
  [0x01] ++ wordBytes32 domainSeed ++ be32Bytes leafIndex ++
  [UInt8.ofNat chainIdx] ++ [UInt8.ofNat step] ++ wordBytes16 x

def specStepF (K : List UInt8 → Nat) (domainSeed leafIndex chainIdx : Nat) (step : Nat) (x : Nat) : Nat :=
  mask16 (K (stepPreimage domainSeed leafIndex chainIdx step x))

def specFinishChain (K : List UInt8 → Nat) (domainSeed leafIndex chainIdx digit sigWord : Nat) : Nat :=
  QVault.iterChain (specStepF K domainSeed leafIndex chainIdx) digit (7 - digit) (mask16 sigWord)

def specLeafPreimage (K : List UInt8 → Nat) (domainSeed digest leafIndex : Nat)
    (calldataSig : Nat → Nat) : List UInt8 :=
  [0x02] ++ wordBytes32 domainSeed ++ be32Bytes leafIndex ++
  ((List.range 46).map (fun i =>
    wordBytes16 (specFinishChain K domainSeed leafIndex i (base8Digit digest i) (calldataSig i)))).flatten

def specRecoverLeafHash (K : List UInt8 → Nat) (domainSeed digest leafIndex : Nat)
    (calldataSig : Nat → Nat) : Nat :=
  K (specLeafPreimage K domainSeed digest leafIndex calldataSig)

/-! ## 4. Byte-Level EVM/Yul Operational Model of `_recoverLeafHash` (`WOTSPlusC128.sol` L118–155) -/

def yulInnerLoop (K : List UInt8 → Nat) (stepPtr : Nat) :
    Nat → Nat → Mem → Nat → Mem × Nat × Nat
  | _, 0, m, x => (m, x, 0)
  | step, count + 1, m, x =>
      let m1 := mstore8 m (stepPtr + 38) (UInt8.ofNat step)
      let m2 := mstore m1 (stepPtr + 39) x
      let x' := mask16 (K (readBytes m2 stepPtr 55))
      let res := yulInnerLoop K stepPtr (step + 1) count m2 x'
      (res.1, res.2.1, res.2.2 + 1)

def yulOuterLoop (K : List UInt8 → Nat) (leafPtr stepPtr : Nat) (calldataSig : Nat → Nat) :
    Nat → Nat → Nat → Mem → Nat → Nat → Mem × Nat × Nat
  | _, 0, _, m, digitSum, kCount => (m, digitSum, kCount)
  | i, rem + 1, d, m, digitSum, kCount =>
      let digit := d % 8
      let dNext := d / 8
      let sumNext := digitSum + digit
      let x0 := mask16 (calldataSig i)
      let m1 := mstore8 m (stepPtr + 37) (UInt8.ofNat i)
      let inner := yulInnerLoop K stepPtr digit (7 - digit) m1 x0
      let m3 := mstore inner.1 (leafPtr + 37 + 16 * i) inner.2.1
      yulOuterLoop K leafPtr stepPtr calldataSig (i + 1) rem dNext m3 sumNext (kCount + inner.2.2)

def yulInitLeafMem (m0 : Mem) (leafPtr domainSeed leafIndex : Nat) : Mem :=
  let stepPtr := leafPtr + 800
  let m1 := mstore8 m0 leafPtr 0x02
  let m2 := mstore m1 (leafPtr + 1) domainSeed
  let m3 := mstore m2 (leafPtr + 33) (shl224 leafIndex)
  let m4 := mstore8 m3 stepPtr 0x01
  let m5 := mstore m4 (stepPtr + 1) domainSeed
  mstore m5 (stepPtr + 33) (shl224 leafIndex)

structure YulLeafResult where
  mem : Mem
  leafHash : Nat
  digitSum : Nat
  stepKeccaks : Nat
  totalKeccaks : Nat

def yulRecoverLeafHash (K : List UInt8 → Nat) (m0 : Mem) (leafPtr domainSeed digest leafIndex : Nat)
    (calldataSig : Nat → Nat) : YulLeafResult :=
  let m6 := yulInitLeafMem m0 leafPtr domainSeed leafIndex
  let loopRes := yulOuterLoop K leafPtr (leafPtr + 800) calldataSig 0 46 digest m6 0 0
  { mem := loopRes.1
    leafHash := K (readBytes loopRes.1 leafPtr 773)
    digitSum := loopRes.2.1
    stepKeccaks := loopRes.2.2
    totalKeccaks := loopRes.2.2 + 1 }

/-! ## 5. Memory-Safety, Non-Aliasing & Byte-Exact Equivalence for `_recoverLeafHash` -/

def StepHeaderOK (m : Mem) (stepPtr domainSeed leafIndex chainIdx : Nat) : Prop :=
  m stepPtr = 0x01 ∧
  (∀ k, k < 32 → m (stepPtr + 1 + k) = wordByte domainSeed k) ∧
  (∀ k, k < 4 → m (stepPtr + 33 + k) = be32Byte leafIndex k) ∧
  m (stepPtr + 37) = UInt8.ofNat chainIdx

theorem readBytes_stepPtr_eq_stepPreimage
    (m : Mem) (stepPtr domainSeed leafIndex chainIdx step x : Nat)
    (hHdr : StepHeaderOK m stepPtr domainSeed leafIndex chainIdx) :
    readBytes (mstore (mstore8 m (stepPtr + 38) (UInt8.ofNat step)) (stepPtr + 39) x) stepPtr 55 =
      stepPreimage domainSeed leafIndex chainIdx step x := by
  obtain ⟨h0, hDom, hLeaf, hChain⟩ := hHdr
  have hFrame : ∀ a, a < stepPtr + 38 →
      mstore (mstore8 m (stepPtr + 38) (UInt8.ofNat step)) (stepPtr + 39) x a = m a := by
    intro a ha
    rw [mstore_out_of_range _ (stepPtr + 39) a x (by omega)]
    exact mstore8_ne m (stepPtr + 38) a _ (by omega)
  have h55 : (55 : Nat) = 1 + 32 + 4 + 1 + 1 + 16 := rfl
  rw [h55, readBytes_add, readBytes_add, readBytes_add, readBytes_add, readBytes_add]
  unfold stepPreimage
  congr 1
  · congr 1
    · congr 1
      · congr 1
        · congr 1
          · rw [readBytes_one, hFrame stepPtr (by omega), h0]
          · exact readBytes_eq_map (fun k hk => by
              rw [hFrame (stepPtr + 1 + k) (by omega)]; exact hDom k hk)
        · exact readBytes_eq_map (fun k hk => by
            have ha : stepPtr + (1 + 32) + k = stepPtr + 33 + k := by omega
            rw [ha, hFrame (stepPtr + 33 + k) (by omega)]; exact hLeaf k hk)
      · rw [readBytes_one]
        have ha : stepPtr + (1 + 32 + 4) = stepPtr + 37 := by omega
        rw [ha, hFrame (stepPtr + 37) (by omega), hChain]
    · rw [readBytes_one]
      have ha : stepPtr + (1 + 32 + 4 + 1) = stepPtr + 38 := by omega
      rw [ha, mstore_out_of_range _ (stepPtr + 39) (stepPtr + 38) x (by omega),
          mstore8_eq m (stepPtr + 38) (UInt8.ofNat step)]
  · exact readBytes_eq_map (fun k hk => by
      have ha : stepPtr + (1 + 32 + 4 + 1 + 1) + k = stepPtr + 39 + k := by omega
      rw [ha, mstore_in_range _ (stepPtr + 39) (stepPtr + 39 + k) x (by omega) (by omega)]
      have hsub : stepPtr + 39 + k - (stepPtr + 39) = k := by omega
      rw [hsub])

theorem yulInnerLoop_spec
    (K : List UInt8 → Nat) (stepPtr domainSeed leafIndex chainIdx : Nat) :
    ∀ (count step : Nat) (m : Mem) (x : Nat),
      StepHeaderOK m stepPtr domainSeed leafIndex chainIdx →
      let res := yulInnerLoop K stepPtr step count m x
      res.2.1 = QVault.iterChain (specStepF K domainSeed leafIndex chainIdx) step count x ∧
      res.2.2 = count ∧
      (∀ a, a < stepPtr + 38 ∨ stepPtr + 71 ≤ a → res.1 a = m a) := by
  intro count
  induction count with
  | zero =>
      intro step m x _
      exact ⟨rfl, rfl, fun _ _ => rfl⟩
  | succ count ih =>
      intro step m x hHdr
      dsimp only [yulInnerLoop]
      let m1 := mstore8 m (stepPtr + 38) (UInt8.ofNat step)
      let m2 := mstore m1 (stepPtr + 39) x
      have hSlice : readBytes m2 stepPtr 55 = stepPreimage domainSeed leafIndex chainIdx step x :=
        readBytes_stepPtr_eq_stepPreimage m stepPtr domainSeed leafIndex chainIdx step x hHdr
      have hFrame2 : ∀ a, a < stepPtr + 38 ∨ stepPtr + 71 ≤ a → m2 a = m a := by
        intro a ha
        dsimp only [m2, m1]
        rw [mstore_out_of_range _ (stepPtr + 39) a x (by omega)]
        exact mstore8_ne m (stepPtr + 38) a (UInt8.ofNat step) (by omega)
      have hHdr2 : StepHeaderOK m2 stepPtr domainSeed leafIndex chainIdx := by
        obtain ⟨h0, hDom, hLeaf, hChain⟩ := hHdr
        exact ⟨by rw [hFrame2 stepPtr (by omega)]; exact h0,
               fun k hk => by rw [hFrame2 (stepPtr + 1 + k) (by omega)]; exact hDom k hk,
               fun k hk => by rw [hFrame2 (stepPtr + 33 + k) (by omega)]; exact hLeaf k hk,
               by rw [hFrame2 (stepPtr + 37) (by omega)]; exact hChain⟩
      have hNext := ih (step + 1) m2 (mask16 (K (readBytes m2 stepPtr 55))) hHdr2
      obtain ⟨hVal, hCnt, hFrameRest⟩ := hNext
      refine ⟨?_, ?_, fun a ha => (hFrameRest a ha).trans (hFrame2 a ha)⟩
      · simp only [QVault.iterChain, specStepF, hSlice] at hVal ⊢
        exact hVal
      · simp only [hCnt]

def BuffersHeaderOK (m : Mem) (leafPtr domainSeed leafIndex : Nat) : Prop :=
  let stepPtr := leafPtr + 800
  m leafPtr = 0x02 ∧
  (∀ k, k < 32 → m (leafPtr + 1 + k) = wordByte domainSeed k) ∧
  (∀ k, k < 4 → m (leafPtr + 33 + k) = be32Byte leafIndex k) ∧
  m stepPtr = 0x01 ∧
  (∀ k, k < 32 → m (stepPtr + 1 + k) = wordByte domainSeed k) ∧
  (∀ k, k < 4 → m (stepPtr + 33 + k) = be32Byte leafIndex k)

theorem yulOuterLoop_invariant
    (K : List UInt8 → Nat) (leafPtr domainSeed digest leafIndex : Nat)
    (calldataSig : Nat → Nat) :
    ∀ (rem i : Nat) (m : Mem) (sumAcc kAcc : Nat),
      i + rem ≤ 46 →
      BuffersHeaderOK m leafPtr domainSeed leafIndex →
      (∀ j b, j < i → b < 16 →
        m (leafPtr + 37 + 16 * j + b) =
          wordByte (specFinishChain K domainSeed leafIndex j (base8Digit digest j) (calldataSig j)) b) →
      let res := yulOuterLoop K leafPtr (leafPtr + 800) calldataSig i rem (digest / 8 ^ i) m sumAcc kAcc
      res.2.1 = sumAcc + QVault.listSum (extractDigitsFrom digest i rem) ∧
      res.2.2 = kAcc + QVault.verifySteps 7 (extractDigitsFrom digest i rem) ∧
      (∀ j b, j < i + rem → b < 16 →
        res.1 (leafPtr + 37 + 16 * j + b) =
          wordByte (specFinishChain K domainSeed leafIndex j (base8Digit digest j) (calldataSig j)) b) ∧
      (∀ a, a < leafPtr + 37 ∨ leafPtr + 871 ≤ a → res.1 a = m a) := by
  intro rem
  induction rem with
  | zero =>
      intro i m sumAcc kAcc _ _ hPacked
      refine ⟨by simp [yulOuterLoop, extractDigitsFrom, QVault.listSum],
              by simp [yulOuterLoop, extractDigitsFrom, QVault.verifySteps],
              fun j b hj hb => hPacked j b (by omega) hb,
              fun _ _ => rfl⟩
  | succ rem ih =>
      intro i m sumAcc kAcc hBound hBuf hPacked
      dsimp only [yulOuterLoop]
      let stepPtr := leafPtr + 800
      let digit := (digest / 8 ^ i) % 8
      let x0 := mask16 (calldataSig i)
      let m1 := mstore8 m (stepPtr + 37) (UInt8.ofNat i)
      have hStepHdr : StepHeaderOK m1 stepPtr domainSeed leafIndex i := by
        obtain ⟨_, _, _, hs0, hsDom, hsLeaf⟩ := hBuf
        refine ⟨?_, ?_, ?_, ?_⟩
        · dsimp only [m1]; rw [mstore8_ne m (stepPtr + 37) stepPtr _ (by omega)]; exact hs0
        · intro k hk; dsimp only [m1]; rw [mstore8_ne m (stepPtr + 37) (stepPtr + 1 + k) _ (by omega)]; exact hsDom k hk
        · intro k hk; dsimp only [m1]; rw [mstore8_ne m (stepPtr + 37) (stepPtr + 33 + k) _ (by omega)]; exact hsLeaf k hk
        · dsimp only [m1]; exact mstore8_eq m (stepPtr + 37) (UInt8.ofNat i)
      have hInner := yulInnerLoop_spec K stepPtr domainSeed leafIndex i (7 - digit) digit m1 x0 hStepHdr
      let inner := yulInnerLoop K stepPtr digit (7 - digit) m1 x0
      have hXEnd : inner.2.1 = specFinishChain K domainSeed leafIndex i digit (calldataSig i) := hInner.1
      have hKCnt : inner.2.2 = 7 - digit := hInner.2.1
      have hInnerFrame : ∀ a, a < stepPtr + 38 ∨ stepPtr + 71 ≤ a → inner.1 a = m1 a := hInner.2.2
      let m3 := mstore inner.1 (leafPtr + 37 + 16 * i) inner.2.1
      have hIterFrame : ∀ a, a < leafPtr + 37 ∨ leafPtr + 871 ≤ a → m3 a = m a := by
        intro a ha
        dsimp only [m3]
        rw [mstore_out_of_range inner.1 (leafPtr + 37 + 16 * i) a inner.2.1 (by omega)]
        rw [hInnerFrame a (by omega)]
        dsimp only [m1]
        exact mstore8_ne m (stepPtr + 37) a _ (by omega)
      have hStepPres : ∀ a, stepPtr ≤ a ∧ a < stepPtr + 37 → m3 a = m a := by
        intro a ha
        dsimp only [m3]
        rw [mstore_out_of_range inner.1 (leafPtr + 37 + 16 * i) a inner.2.1 (by omega)]
        rw [hInnerFrame a (by omega)]
        dsimp only [m1]
        exact mstore8_ne m (stepPtr + 37) a _ (by omega)
      have hBuf3 : BuffersHeaderOK m3 leafPtr domainSeed leafIndex := by
        obtain ⟨hl0, hlDom, hlLeaf, hs0, hsDom, hsLeaf⟩ := hBuf
        exact ⟨by rw [hIterFrame leafPtr (by omega)]; exact hl0,
               fun k hk => by rw [hIterFrame (leafPtr + 1 + k) (by omega)]; exact hlDom k hk,
               fun k hk => by rw [hIterFrame (leafPtr + 33 + k) (by omega)]; exact hlLeaf k hk,
               by rw [hStepPres stepPtr (by omega)]; exact hs0,
               fun k hk => by rw [hStepPres (stepPtr + 1 + k) (by omega)]; exact hsDom k hk,
               fun k hk => by rw [hStepPres (stepPtr + 33 + k) (by omega)]; exact hsLeaf k hk⟩
      have hPacked3 : ∀ j b, j < i + 1 → b < 16 →
          m3 (leafPtr + 37 + 16 * j + b) =
            wordByte (specFinishChain K domainSeed leafIndex j (base8Digit digest j) (calldataSig j)) b := by
        intro j b hj hb
        by_cases hji : j < i
        · dsimp only [m3]
          rw [mstore_out_of_range inner.1 (leafPtr + 37 + 16 * i) (leafPtr + 37 + 16 * j + b) inner.2.1 (by omega)]
          rw [hInnerFrame (leafPtr + 37 + 16 * j + b) (by omega)]
          dsimp only [m1]
          rw [mstore8_ne m (stepPtr + 37) (leafPtr + 37 + 16 * j + b) _ (by omega)]
          exact hPacked j b hji hb
        · have hjeq : j = i := by omega
          subst hjeq
          dsimp only [m3]
          rw [mstore_in_range inner.1 (leafPtr + 37 + 16 * j) (leafPtr + 37 + 16 * j + b) inner.2.1 (by omega) (by omega)]
          have hsub : leafPtr + 37 + 16 * j + b - (leafPtr + 37 + 16 * j) = b := by omega
          rw [hsub, hXEnd]
          rfl
      rw [base8Digit_shift digest i]
      have hNext := ih (i + 1) m3 (sumAcc + digit) (kAcc + inner.2.2) (by omega) hBuf3 hPacked3
      obtain ⟨hSumNext, hKNext, hPackNext, hFrameNext⟩ := hNext
      refine ⟨?_, ?_, fun j b hj hb => hPackNext j b (by omega) hb,
              fun a ha => (hFrameNext a ha).trans (hIterFrame a ha)⟩
      · change (yulOuterLoop K leafPtr (leafPtr + 800) calldataSig (i + 1) rem
            (digest / 8 ^ (i + 1)) m3 (sumAcc + digit) (kAcc + inner.2.2)).2.1 = _
        rw [hSumNext]
        simp only [extractDigitsFrom, QVault.listSum, base8Digit, digit]
        omega
      · change (yulOuterLoop K leafPtr (leafPtr + 800) calldataSig (i + 1) rem
            (digest / 8 ^ (i + 1)) m3 (sumAcc + digit) (kAcc + inner.2.2)).2.2 = _
        rw [hKNext, hKCnt]
        simp only [extractDigitsFrom, QVault.verifySteps, base8Digit, digit]
        omega

theorem init_buffers_ok (m0 : Mem) (leafPtr domainSeed leafIndex : Nat) :
    BuffersHeaderOK (yulInitLeafMem m0 leafPtr domainSeed leafIndex) leafPtr domainSeed leafIndex ∧
    (∀ a, a < leafPtr ∨ leafPtr + 896 ≤ a → yulInitLeafMem m0 leafPtr domainSeed leafIndex a = m0 a) := by
  let stepPtr := leafPtr + 800
  let m1 := mstore8 m0 leafPtr 0x02
  let m2 := mstore m1 (leafPtr + 1) domainSeed
  let m3 := mstore m2 (leafPtr + 33) (shl224 leafIndex)
  let m4 := mstore8 m3 stepPtr 0x01
  let m5 := mstore m4 (stepPtr + 1) domainSeed
  let m6 := mstore m5 (stepPtr + 33) (shl224 leafIndex)
  change BuffersHeaderOK m6 leafPtr domainSeed leafIndex ∧
    (∀ a, a < leafPtr ∨ leafPtr + 896 ≤ a → m6 a = m0 a)
  have hStepFrame : ∀ a, a < stepPtr → m6 a = m3 a := by
    intro a ha
    dsimp only [m6, m5, m4]
    rw [mstore_out_of_range _ (stepPtr + 33) a _ (by omega)]
    rw [mstore_out_of_range _ (stepPtr + 1) a _ (by omega)]
    exact mstore8_ne m3 stepPtr a _ (by omega)
  refine ⟨⟨?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩
  · rw [hStepFrame leafPtr (by omega)]
    dsimp only [m3, m2, m1]
    rw [mstore_out_of_range _ (leafPtr + 33) leafPtr _ (by omega)]
    rw [mstore_out_of_range _ (leafPtr + 1) leafPtr _ (by omega)]
    exact mstore8_eq m0 leafPtr 0x02
  · intro k hk
    rw [hStepFrame (leafPtr + 1 + k) (by omega)]
    dsimp only [m3, m2, m1]
    rw [mstore_out_of_range _ (leafPtr + 33) (leafPtr + 1 + k) _ (by omega)]
    rw [mstore_in_range _ (leafPtr + 1) (leafPtr + 1 + k) domainSeed (by omega) (by omega)]
    have hsub : leafPtr + 1 + k - (leafPtr + 1) = k := by omega
    rw [hsub]
  · intro k hk
    rw [hStepFrame (leafPtr + 33 + k) (by omega)]
    dsimp only [m3, m2, m1]
    rw [mstore_in_range _ (leafPtr + 33) (leafPtr + 33 + k) (shl224 leafIndex) (by omega) (by omega)]
    have hsub : leafPtr + 33 + k - (leafPtr + 33) = k := by omega
    rw [hsub]
    exact wordByte_shl224 leafIndex k hk
  · dsimp only [m6, m5, m4]
    rw [mstore_out_of_range _ (stepPtr + 33) stepPtr _ (by omega)]
    rw [mstore_out_of_range _ (stepPtr + 1) stepPtr _ (by omega)]
    exact mstore8_eq m3 stepPtr 0x01
  · intro k hk
    dsimp only [m6, m5, m4]
    rw [mstore_out_of_range _ (stepPtr + 33) (stepPtr + 1 + k) _ (by omega)]
    rw [mstore_in_range _ (stepPtr + 1) (stepPtr + 1 + k) domainSeed (by omega) (by omega)]
    have hsub : stepPtr + 1 + k - (stepPtr + 1) = k := by omega
    rw [hsub]
  · intro k hk
    dsimp only [m6, m5, m4]
    rw [mstore_in_range _ (stepPtr + 33) (stepPtr + 33 + k) (shl224 leafIndex) (by omega) (by omega)]
    have hsub : stepPtr + 33 + k - (stepPtr + 33) = k := by omega
    rw [hsub]
    exact wordByte_shl224 leafIndex k hk
  · intro a ha
    dsimp only [m6, m5, m4, m3, m2, m1]
    rw [mstore_out_of_range _ (stepPtr + 33) a _ (by omega)]
    rw [mstore_out_of_range _ (stepPtr + 1) a _ (by omega)]
    rw [mstore8_ne _ stepPtr a _ (by omega)]
    rw [mstore_out_of_range _ (leafPtr + 33) a _ (by omega)]
    rw [mstore_out_of_range _ (leafPtr + 1) a _ (by omega)]
    exact mstore8_ne m0 leafPtr a _ (by omega)

/-! ### Theorem Y1: Memory-Safety of Yul `_recoverLeafHash` (`assembly ("memory-safe")`) -/

theorem yul_recoverLeafHash_memory_safe
    (K : List UInt8 → Nat) (m0 : Mem) (leafPtr domainSeed digest leafIndex : Nat)
    (calldataSig : Nat → Nat) :
    ∀ a, a < leafPtr ∨ leafPtr + 896 ≤ a →
      (yulRecoverLeafHash K m0 leafPtr domainSeed digest leafIndex calldataSig).mem a = m0 a := by
  intro a ha
  unfold yulRecoverLeafHash
  dsimp only
  let m6 := yulInitLeafMem m0 leafPtr domainSeed leafIndex
  have hInit := init_buffers_ok m0 leafPtr domainSeed leafIndex
  have hLoop := yulOuterLoop_invariant K leafPtr domainSeed digest leafIndex calldataSig
    46 0 m6 0 0 (by omega) hInit.1 (fun _ _ hj => by omega)
  have hDiv0 : digest / 8 ^ 0 = digest := Nat.div_one digest
  rw [hDiv0] at hLoop
  exact (hLoop.2.2.2 a (by omega)).trans (hInit.2 a ha)

/-! ### Theorem Y2: Byte-Exact 773-Byte Packing & Full Refinement of Yul `_recoverLeafHash` -/

theorem yul_recoverLeafHash_refines_spec
    (K : List UInt8 → Nat) (m0 : Mem) (leafPtr domainSeed digest leafIndex : Nat)
    (calldataSig : Nat → Nat) :
    let res := yulRecoverLeafHash K m0 leafPtr domainSeed digest leafIndex calldataSig
    res.leafHash = specRecoverLeafHash K domainSeed digest leafIndex calldataSig ∧
    res.digitSum = QVault.listSum (extractBase8Digits46 digest) := by
  intro res
  unfold res yulRecoverLeafHash
  dsimp only
  let m6 := yulInitLeafMem m0 leafPtr domainSeed leafIndex
  have hInit := init_buffers_ok m0 leafPtr domainSeed leafIndex
  have hLoop := yulOuterLoop_invariant K leafPtr domainSeed digest leafIndex calldataSig
    46 0 m6 0 0 (by omega) hInit.1 (fun _ _ hj => by omega)
  have hDiv0 : digest / 8 ^ 0 = digest := Nat.div_one digest
  rw [hDiv0] at hLoop
  obtain ⟨hSum, _, hPacked, hLoopFrame⟩ := hLoop
  obtain ⟨hl0, hlDom, hlLeaf, _, _, _⟩ := hInit.1
  let loopRes := yulOuterLoop K leafPtr (leafPtr + 800) calldataSig 0 46 digest m6 0 0
  refine ⟨?_, ?_⟩
  · unfold specRecoverLeafHash specLeafPreimage
    apply congrArg K
    have h773 : (773 : Nat) = 1 + 32 + 4 + 16 * 46 := rfl
    rw [h773, readBytes_add, readBytes_add, readBytes_add]
    have hP0 : readBytes loopRes.1 leafPtr 1 = [0x02] := by
      rw [readBytes_one, hLoopFrame leafPtr (by omega)]
      exact congrArg (fun b => [b]) hl0
    have hP1 : readBytes loopRes.1 (leafPtr + 1) 32 = wordBytes32 domainSeed :=
      readBytes_eq_map (fun k hk => by rw [hLoopFrame (leafPtr + 1 + k) (by omega)]; exact hlDom k hk)
    have hP2 : readBytes loopRes.1 (leafPtr + (1 + 32)) 4 = be32Bytes leafIndex :=
      readBytes_eq_map (fun k hk => by
        have ha : leafPtr + (1 + 32) + k = leafPtr + 33 + k := by omega
        rw [ha, hLoopFrame (leafPtr + 33 + k) (by omega)]; exact hlLeaf k hk)
    have hP3 : readBytes loopRes.1 (leafPtr + (1 + 32 + 4)) (16 * 46) =
        ((List.range 46).map (fun i =>
          wordBytes16 (specFinishChain K domainSeed leafIndex i (base8Digit digest i) (calldataSig i)))).flatten := by
      have ha : leafPtr + (1 + 32 + 4) = leafPtr + 37 := by omega
      rw [ha]
      exact readBytes_chunks16 loopRes.1 (leafPtr + 37)
        (fun i => specFinishChain K domainSeed leafIndex i (base8Digit digest i) (calldataSig i))
        46 (fun j b hj hb => hPacked j b (by omega) hb)
    change readBytes loopRes.1 leafPtr 1 ++ readBytes loopRes.1 (leafPtr + 1) 32 ++
        readBytes loopRes.1 (leafPtr + (1 + 32)) 4 ++ readBytes loopRes.1 (leafPtr + (1 + 32 + 4)) (16 * 46) = _
    rw [hP0, hP1, hP2, hP3]
  · simpa [extractBase8Digits46] using hSum

/-! ### Theorem Y3: Exact `122` Chain-Step (`123` Total) `KECCAK256` Opcodes on Every Valid Signature -/

theorem yul_recoverLeafHash_exact_122_keccaks
    (K : List UInt8 → Nat) (m0 : Mem) (leafPtr domainSeed digest leafIndex : Nat)
    (calldataSig : Nat → Nat)
    (hTarget : (yulRecoverLeafHash K m0 leafPtr domainSeed digest leafIndex calldataSig).digitSum = 200) :
    (yulRecoverLeafHash K m0 leafPtr domainSeed digest leafIndex calldataSig).stepKeccaks = 122 ∧
    (yulRecoverLeafHash K m0 leafPtr domainSeed digest leafIndex calldataSig).totalKeccaks = 123 := by
  have hRef := yul_recoverLeafHash_refines_spec K m0 leafPtr domainSeed digest leafIndex calldataSig
  have hSum200 : QVault.listSum (extractBase8Digits46 digest) = 200 := by
    rw [← hRef.2]; exact hTarget
  have hExact : QVault.verifySteps 7 (extractBase8Digits46 digest) = 122 :=
    QVault.qvault_wotsc_exact_122_hashes
      (extractBase8Digits46_length digest)
      (extractBase8Digits46_allLe7 digest)
      hSum200
  let m6 := yulInitLeafMem m0 leafPtr domainSeed leafIndex
  have hInit := init_buffers_ok m0 leafPtr domainSeed leafIndex
  have hLoop := yulOuterLoop_invariant K leafPtr domainSeed digest leafIndex calldataSig
    46 0 m6 0 0 (by omega) hInit.1 (fun _ _ hj => by omega)
  have hDiv0 : digest / 8 ^ 0 = digest := Nat.div_one digest
  rw [hDiv0] at hLoop
  have hStep : (yulRecoverLeafHash K m0 leafPtr domainSeed digest leafIndex calldataSig).stepKeccaks = 122 := by
    unfold yulRecoverLeafHash
    dsimp only
    have hK := hLoop.2.1
    rw [Nat.zero_add] at hK
    exact hK.trans hExact
  refine ⟨hStep, ?_⟩
  unfold yulRecoverLeafHash at hStep ⊢
  dsimp only at hStep ⊢
  omega

/-! ## 6. Byte-Level EVM/Yul Operational Model & Proof of `_ascendMerkle` (`WOTSPlusC128.sol` L167–196) -/

def nodePreimage (domainSeed level parentIdx left right : Nat) : List UInt8 :=
  [0x03] ++ wordBytes32 domainSeed ++ [UInt8.ofNat level] ++ be32Bytes parentIdx ++
  wordBytes32 left ++ wordBytes32 right

def specNodeH (K : List UInt8 → Nat) (domainSeed : Nat) (level parentIdx left right : Nat) : Nat :=
  K (nodePreimage domainSeed level parentIdx left right)

def yulMerkleLoop (K : List UInt8 → Nat) (nodePtr : Nat) :
    Nat → Nat → Mem → Nat → List Nat → Mem × Nat
  | _, _, m, current, [] => (m, current)
  | level, idx, m, current, sib :: rest =>
      let parentIdx := idx / 2
      let m1 := mstore8 m (nodePtr + 33) (UInt8.ofNat level)
      let m2 := mstore m1 (nodePtr + 34) (shl224 parentIdx)
      let lr := if idx % 2 = 0 then (current, sib) else (sib, current)
      let m3 := mstore m2 (nodePtr + 38) lr.1
      let m4 := mstore m3 (nodePtr + 70) lr.2
      let next := K (readBytes m4 nodePtr 102)
      yulMerkleLoop K nodePtr (level + 1) parentIdx m4 next rest

def yulInitNodeMem (m0 : Mem) (nodePtr domainSeed : Nat) : Mem :=
  let m1 := mstore8 m0 nodePtr 0x03
  mstore m1 (nodePtr + 1) domainSeed

def yulAscendMerkle (K : List UInt8 → Nat) (m0 : Mem) (nodePtr domainSeed leafHash leafIndex : Nat)
    (proof : List Nat) : Mem × Nat :=
  yulMerkleLoop K nodePtr 0 leafIndex (yulInitNodeMem m0 nodePtr domainSeed) leafHash proof

/-- Tag a sibling list with the exact parity bits `(idx / 2^k) % 2 == 1` used by Yul's `switch and(idx, 1)`. -/
def tagWithIdxBits {α : Type} : Nat → List α → List (Bool × α)
  | _, [] => []
  | idx, sib :: rest => (decide (idx % 2 = 1), sib) :: tagWithIdxBits (idx / 2) rest

def NodeHeaderOK (m : Mem) (nodePtr domainSeed : Nat) : Prop :=
  m nodePtr = 0x03 ∧ (∀ k, k < 32 → m (nodePtr + 1 + k) = wordByte domainSeed k)

theorem init_node_ok (m0 : Mem) (nodePtr domainSeed : Nat) :
    NodeHeaderOK (yulInitNodeMem m0 nodePtr domainSeed) nodePtr domainSeed ∧
    (∀ a, a < nodePtr ∨ nodePtr + 33 ≤ a → yulInitNodeMem m0 nodePtr domainSeed a = m0 a) := by
  unfold yulInitNodeMem
  dsimp only
  refine ⟨⟨?_, ?_⟩, ?_⟩
  · rw [mstore_out_of_range _ (nodePtr + 1) nodePtr domainSeed (by omega)]
    exact mstore8_eq m0 nodePtr 0x03
  · intro k hk
    rw [mstore_in_range _ (nodePtr + 1) (nodePtr + 1 + k) domainSeed (by omega) (by omega)]
    have hsub : nodePtr + 1 + k - (nodePtr + 1) = k := by omega
    rw [hsub]
  · intro a ha
    rw [mstore_out_of_range _ (nodePtr + 1) a domainSeed (by omega)]
    exact mstore8_ne m0 nodePtr a 0x03 (by omega)

theorem readBytes_nodePtr_eq_nodePreimage
    (m : Mem) (nodePtr domainSeed level parentIdx left right : Nat)
    (hHdr : NodeHeaderOK m nodePtr domainSeed) :
    readBytes
      (mstore (mstore (mstore (mstore8 m (nodePtr + 33) (UInt8.ofNat level))
        (nodePtr + 34) (shl224 parentIdx)) (nodePtr + 38) left) (nodePtr + 70) right)
      nodePtr 102 = nodePreimage domainSeed level parentIdx left right := by
  obtain ⟨h0, hDom⟩ := hHdr
  have hFrame : ∀ a, a < nodePtr + 33 →
      mstore (mstore (mstore (mstore8 m (nodePtr + 33) (UInt8.ofNat level))
        (nodePtr + 34) (shl224 parentIdx)) (nodePtr + 38) left) (nodePtr + 70) right a = m a := by
    intro a ha
    rw [mstore_out_of_range _ (nodePtr + 70) a right (by omega)]
    rw [mstore_out_of_range _ (nodePtr + 38) a left (by omega)]
    rw [mstore_out_of_range _ (nodePtr + 34) a (shl224 parentIdx) (by omega)]
    exact mstore8_ne m (nodePtr + 33) a _ (by omega)
  have h102 : (102 : Nat) = 1 + 32 + 1 + 4 + 32 + 32 := rfl
  rw [h102, readBytes_add, readBytes_add, readBytes_add, readBytes_add, readBytes_add]
  unfold nodePreimage
  congr 1
  · congr 1
    · congr 1
      · congr 1
        · congr 1
          · rw [readBytes_one, hFrame nodePtr (by omega), h0]
          · exact readBytes_eq_map (fun k hk => by
              rw [hFrame (nodePtr + 1 + k) (by omega)]; exact hDom k hk)
        · rw [readBytes_one]
          have ha : nodePtr + (1 + 32) = nodePtr + 33 := by omega
          rw [ha, mstore_out_of_range _ (nodePtr + 70) (nodePtr + 33) right (by omega),
              mstore_out_of_range _ (nodePtr + 38) (nodePtr + 33) left (by omega),
              mstore_out_of_range _ (nodePtr + 34) (nodePtr + 33) (shl224 parentIdx) (by omega),
              mstore8_eq m (nodePtr + 33) (UInt8.ofNat level)]
      · exact readBytes_eq_map (fun k hk => by
          have ha : nodePtr + (1 + 32 + 1) + k = nodePtr + 34 + k := by omega
          rw [ha, mstore_out_of_range _ (nodePtr + 70) (nodePtr + 34 + k) right (by omega),
              mstore_out_of_range _ (nodePtr + 38) (nodePtr + 34 + k) left (by omega),
              mstore_in_range _ (nodePtr + 34) (nodePtr + 34 + k) (shl224 parentIdx) (by omega) (by omega)]
          have hsub : nodePtr + 34 + k - (nodePtr + 34) = k := by omega
          rw [hsub]
          exact wordByte_shl224 parentIdx k hk)
    · exact readBytes_eq_map (fun k hk => by
        have ha : nodePtr + (1 + 32 + 1 + 4) + k = nodePtr + 38 + k := by omega
        rw [ha, mstore_out_of_range _ (nodePtr + 70) (nodePtr + 38 + k) right (by omega),
            mstore_in_range _ (nodePtr + 38) (nodePtr + 38 + k) left (by omega) (by omega)]
        have hsub : nodePtr + 38 + k - (nodePtr + 38) = k := by omega
        rw [hsub])
  · exact readBytes_eq_map (fun k hk => by
      have ha : nodePtr + (1 + 32 + 1 + 4 + 32) + k = nodePtr + 70 + k := by omega
      rw [ha, mstore_in_range _ (nodePtr + 70) (nodePtr + 70 + k) right (by omega) (by omega)]
      have hsub : nodePtr + 70 + k - (nodePtr + 70) = k := by omega
      rw [hsub])

theorem yulMerkleLoop_spec
    (K : List UInt8 → Nat) (nodePtr domainSeed : Nat) :
    ∀ (proof : List Nat) (level idx : Nat) (m : Mem) (current : Nat),
      NodeHeaderOK m nodePtr domainSeed →
      let res := yulMerkleLoop K nodePtr level idx m current proof
      res.2 = QVault.ascendProof (specNodeH K domainSeed) level idx current (tagWithIdxBits idx proof) ∧
      (∀ a, a < nodePtr + 33 ∨ nodePtr + 102 ≤ a → res.1 a = m a) := by
  intro proof
  induction proof with
  | nil =>
      intro level idx m current _
      exact ⟨rfl, fun _ _ => rfl⟩
  | cons sib rest ih =>
      intro level idx m current hHdr
      dsimp only [yulMerkleLoop]
      let parentIdx := idx / 2
      let m1 := mstore8 m (nodePtr + 33) (UInt8.ofNat level)
      let m2 := mstore m1 (nodePtr + 34) (shl224 parentIdx)
      let lr := if idx % 2 = 0 then (current, sib) else (sib, current)
      let m3 := mstore m2 (nodePtr + 38) lr.1
      let m4 := mstore m3 (nodePtr + 70) lr.2
      have hSlice : readBytes m4 nodePtr 102 = nodePreimage domainSeed level parentIdx lr.1 lr.2 :=
        readBytes_nodePtr_eq_nodePreimage m nodePtr domainSeed level parentIdx lr.1 lr.2 hHdr
      have hFrame4 : ∀ a, a < nodePtr + 33 ∨ nodePtr + 102 ≤ a → m4 a = m a := by
        intro a ha
        dsimp only [m4, m3, m2, m1]
        rw [mstore_out_of_range _ (nodePtr + 70) a _ (by omega)]
        rw [mstore_out_of_range _ (nodePtr + 38) a _ (by omega)]
        rw [mstore_out_of_range _ (nodePtr + 34) a _ (by omega)]
        exact mstore8_ne m (nodePtr + 33) a _ (by omega)
      have hHdr4 : NodeHeaderOK m4 nodePtr domainSeed := by
        obtain ⟨h0, hDom⟩ := hHdr
        exact ⟨by rw [hFrame4 nodePtr (by omega)]; exact h0,
               fun k hk => by rw [hFrame4 (nodePtr + 1 + k) (by omega)]; exact hDom k hk⟩
      have hNext := ih (level + 1) parentIdx m4 (K (readBytes m4 nodePtr 102)) hHdr4
      obtain ⟨hVal, hFrameRest⟩ := hNext
      refine ⟨?_, fun a ha => (hFrameRest a ha).trans (hFrame4 a ha)⟩
      rw [hVal, hSlice]
      simp only [tagWithIdxBits, QVault.ascendProof, specNodeH, lr, parentIdx]
      by_cases hmod : idx % 2 = 0
      · have hne1 : idx % 2 ≠ 1 := by omega
        simp [hmod, hne1]
      · have heq1 : idx % 2 = 1 := by omega
        simp [hmod, heq1]

theorem tagWithIdxBits_append {α : Type} (idx : Nat) (p1 p2 : List α) :
    tagWithIdxBits idx (p1 ++ p2) =
    tagWithIdxBits idx p1 ++ tagWithIdxBits (idx / 2 ^ p1.length) p2 := by
  induction p1 generalizing idx with
  | nil => simp [tagWithIdxBits]
  | cons s rest ih =>
      change (decide (idx % 2 = 1), s) :: tagWithIdxBits (idx / 2) (rest ++ p2) = _
      rw [ih (idx / 2)]
      simp only [tagWithIdxBits, List.length_cons, List.cons_append]
      rw [Nat.div_div_eq_div_mul, Nat.pow_succ, Nat.mul_comm]

theorem tagWithIdxBits_getProof {α : Type} (H : Nat → Nat → α → α → α) :
    ∀ {d : Nat} (pos : Nat) (t : QVault.MerkleTree α d) (idx : Nat),
      idx < 2 ^ d →
      tagWithIdxBits (pos * 2 ^ d + idx) ((QVault.getProof H pos t idx).map Prod.snd) =
      QVault.getProof H pos t idx
  | 0, _, .leaf _, _, _ => rfl
  | d + 1, pos, .node l r, idx, hlt => by
      simp only [QVault.getProof]
      split
      · rename_i hleft
        simp only [List.map_append, List.map_cons, List.map_nil]
        have hpos_left : pos * 2 ^ (d + 1) + idx = (2 * pos) * 2 ^ d + idx := by
          rw [Nat.pow_succ, Nat.mul_comm (2 ^ d) 2, ← Nat.mul_assoc, Nat.mul_comm pos 2]
        rw [hpos_left, tagWithIdxBits_append]
        rw [List.length_map, QVault.getProof_length H (2 * pos) l idx]
        rw [tagWithIdxBits_getProof H (2 * pos) l idx hleft]
        have hdiv : ((2 * pos) * 2 ^ d + idx) / 2 ^ d = 2 * pos := by
          have hpow_pos : 0 < 2 ^ d := Nat.pow_pos (by decide : 0 < 2)
          rw [Nat.mul_comm (2 * pos) (2 ^ d), Nat.mul_add_div hpow_pos, Nat.div_eq_of_lt hleft, Nat.add_zero]
        rw [hdiv]
        have heven : (2 * pos) % 2 ≠ 1 := by omega
        simp [tagWithIdxBits, heven]
      · rename_i hnotleft
        have hright : idx - 2 ^ d < 2 ^ d := by rw [Nat.pow_succ] at hlt; omega
        simp only [List.map_append, List.map_cons, List.map_nil]
        have hmul : pos * 2 ^ (d + 1) = (2 * pos) * 2 ^ d := by
          rw [Nat.pow_succ, Nat.mul_comm (2 ^ d) 2, ← Nat.mul_assoc, Nat.mul_comm pos 2]
        have hpos_right : pos * 2 ^ (d + 1) + idx = (2 * pos + 1) * 2 ^ d + (idx - 2 ^ d) := by
          rw [hmul, Nat.add_mul, Nat.one_mul]; omega
        rw [hpos_right, tagWithIdxBits_append]
        rw [List.length_map, QVault.getProof_length H (2 * pos + 1) r (idx - 2 ^ d)]
        rw [tagWithIdxBits_getProof H (2 * pos + 1) r (idx - 2 ^ d) hright]
        have hdiv : ((2 * pos + 1) * 2 ^ d + (idx - 2 ^ d)) / 2 ^ d = 2 * pos + 1 := by
          have hpow_pos : 0 < 2 ^ d := Nat.pow_pos (by decide : 0 < 2)
          rw [Nat.mul_comm (2 * pos + 1) (2 ^ d), Nat.mul_add_div hpow_pos, Nat.div_eq_of_lt hright, Nat.add_zero]
        rw [hdiv]
        have hodd : (2 * pos + 1) % 2 = 1 := by omega
        simp [tagWithIdxBits, hodd]

/-! ### Theorem Y4: Memory-Safety of Yul `_ascendMerkle` (`assembly ("memory-safe")`) -/

theorem yul_ascendMerkle_memory_safe
    (K : List UInt8 → Nat) (m0 : Mem) (nodePtr domainSeed leafHash leafIndex : Nat)
    (proof : List Nat) :
    ∀ a, a < nodePtr ∨ nodePtr + 128 ≤ a →
      (yulAscendMerkle K m0 nodePtr domainSeed leafHash leafIndex proof).1 a = m0 a := by
  intro a ha
  unfold yulAscendMerkle
  have hInit := init_node_ok m0 nodePtr domainSeed
  have hLoop := yulMerkleLoop_spec K nodePtr domainSeed proof 0 leafIndex
    (yulInitNodeMem m0 nodePtr domainSeed) leafHash hInit.1
  exact (hLoop.2 a (by omega)).trans (hInit.2 a (by omega))

/-! ### Theorem Y5: Byte-Level Refinement of Yul `_ascendMerkle` to `QVault.ascendProof` -/

theorem yul_ascendMerkle_refines_xmss
    (K : List UInt8 → Nat) (m0 : Mem) (nodePtr domainSeed leafHash leafIndex : Nat)
    (proof : List Nat) :
    (yulAscendMerkle K m0 nodePtr domainSeed leafHash leafIndex proof).2 =
    QVault.ascendProof (specNodeH K domainSeed) 0 leafIndex leafHash (tagWithIdxBits leafIndex proof) := by
  unfold yulAscendMerkle
  have hInit := init_node_ok m0 nodePtr domainSeed
  exact (yulMerkleLoop_spec K nodePtr domainSeed proof 0 leafIndex
    (yulInitNodeMem m0 nodePtr domainSeed) leafHash hInit.1).1

/-! ### Theorem Y6: End-to-End Composition — Yul `_ascendMerkle` Recovers Exact XMSS `merkleRoot` -/

theorem yul_ascendMerkle_recovers_merkleRoot
    (K : List UInt8 → Nat) (m0 : Mem) (nodePtr domainSeed : Nat)
    {d : Nat} (t : QVault.MerkleTree Nat d) (idx : Nat) (hidx : idx < 2 ^ d) :
    let H := specNodeH K domainSeed
    let siblings := (QVault.getProof H 0 t idx).map Prod.snd
    (yulAscendMerkle K m0 nodePtr domainSeed (QVault.getLeaf t idx) idx siblings).2 =
    QVault.merkleRoot H 0 t := by
  intro H siblings
  rw [yul_ascendMerkle_refines_xmss]
  have hZero : 0 * 2 ^ d + idx = idx := by simp
  have hTag : tagWithIdxBits idx siblings = QVault.getProof H 0 t idx := by
    have h := tagWithIdxBits_getProof H 0 t idx hidx
    rw [hZero] at h
    exact h
  rw [hTag]
  have hSound := QVault.xmss_merkle_soundness H 0 t idx hidx
  rw [hZero] at hSound
  exact hSound

-- Audit check: confirm zero `sorry` / zero custom axioms across all 6 EVM/Yul refinement theorems
#print axioms yul_recoverLeafHash_memory_safe
#print axioms yul_recoverLeafHash_refines_spec
#print axioms yul_recoverLeafHash_exact_122_keccaks
#print axioms yul_ascendMerkle_memory_safe
#print axioms yul_ascendMerkle_refines_xmss
#print axioms yul_ascendMerkle_recovers_merkleRoot

end QVault.Yul
