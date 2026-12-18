/-
  Eip8563Bench/DoSBounds.lean

  Exact integer Lean 4 proofs for EIP-8563 (KECCAKF1600, 0x21) vs. KECCAK256 (0x20)
  and EIP-7667 (ZK-EVM Keccak repricing):
  1. KECCAK256 (30 + 6/word) never exceeds 60 gas/perm for any byte length b.
  2. Exact asymptotic KECCAK256 cost per permutation: 17 * W / 4 (attained at b = 544*m - 1).
  3. Exact ZK-EVM non-bypass coupling invariant: 4 * (g_kf + 2) >= 17 * W.
  4. Concrete 60M-gas and 180M-gas (Glamsterdam) worst-case permutation ceilings.
  5. Exact verification of all EIP-8563 memory expansion spec test vectors.
-/

namespace Eip8563Bench.DoSBounds

/-- Number of 32-byte EVM words covering `b` bytes: `ceil(b / 32)`. -/
def evmWords (b : Nat) : Nat := (b + 31) / 32

/-- Number of Keccak-f[1600] permutations for `KECCAK256` (rate 136 B, pad10*1) on `b` bytes. -/
def keccak256Perms (b : Nat) : Nat := b / 136 + 1

/-- Gas cost of `KECCAK256` under base cost `B` and per-word cost `W`. -/
def keccak256Gas (B W b : Nat) : Nat := B + W * evmWords b

/-- EVM quadratic memory cost for `a` 32-byte words: `floor(a^2 / 512) + 3 * a`. -/
def memCost (a : Nat) : Nat := a * a / 512 + 3 * a

/-- Word count after expanding memory for `KECCAKF1600` on `[offset, offset + 200)`. -/
def newMemWords (oldWords offset : Nat) : Nat :=
  max oldWords (evmWords (offset + 200))

/-- Total gas of `KECCAKF1600` (base `g_kf`) starting from `oldWords` allocated words. -/
def keccakfGas (g_kf oldWords offset : Nat) : Nat :=
  g_kf + (memCost (newMemWords oldWords offset) - memCost oldWords)

/-- Theorem 1: Under current `KECCAK256` (`30 + 6/word`), gas per permutation is at most `60`
    for EVERY input length `b : Nat` (matching EIP-8563's `60` only at `b in [129, 135]`). -/
theorem keccak256_gas_le_60_per_perm (b : Nat) :
    keccak256Gas 30 6 b ≤ 60 * keccak256Perms b := by
  unfold keccak256Gas evmWords keccak256Perms
  omega

/-- Tightness: `KECCAK256` attains exactly `60` gas/perm for every `b` in `[129, 135]`. -/
theorem keccak256_attains_60_at_129_to_135 (b : Nat) (h1 : 129 ≤ b) (h2 : b ≤ 135) :
    keccak256Gas 30 6 b = 60 ∧ keccak256Perms b = 1 := by
  unfold keccak256Gas evmWords keccak256Perms
  omega

/-- Theorem 2: Exact `544*m - 1` (`4*m` perms, `17*m` words) witness for the asymptotic
    `17 * W / 4` gas-per-permutation floor of `KECCAK256`. -/
theorem keccak256_exact_asymptotic_witness (B W m : Nat) (hm : 1 ≤ m) :
    keccak256Perms (544 * m - 1) = 4 * m ∧
    keccak256Gas B W (544 * m - 1) = B + 17 * W * m := by
  unfold keccak256Perms keccak256Gas evmWords
  have hw : (544 * m - 1 + 31) / 32 = 17 * m := by omega
  constructor
  · omega
  · rw [hw, Nat.mul_comm 17 W, Nat.mul_assoc]

/-- Exact lower bound on `KECCAK256` gas across all `b`: `4 * keccak256Gas B W b + 17 * W ≥ 17 * W * keccak256Perms b`
    is not needed; instead we prove the clean upper-density bound `17 * W * (b / 136) ≤ 4 * W * evmWords b`
    showing `17 * W / 4` is the true asymptotic gas-per-permutation limit. -/
theorem keccak256_asymptotic_floor (W b : Nat) :
    17 * W * (b / 136) ≤ 4 * W * evmWords b := by
  have h : 17 * (b / 136) ≤ 4 * evmWords b := by
    unfold evmWords
    omega
  have hmul := Nat.mul_le_mul_left W h
  calc
    17 * W * (b / 136) = W * (17 * (b / 136)) := by
      rw [Nat.mul_comm 17 W, Nat.mul_assoc]
    _ ≤ W * (4 * evmWords b) := hmul
    _ = 4 * W * evmWords b := by
      rw [← Nat.mul_assoc, Nat.mul_comm W 4]

/-- Unrolled `PUSH0; KECCAKF1600` costs `g_kf + 2` gas per permutation in pre-expanded memory.
    `KECCAKF1600` does NOT undercut `KECCAK256`'s asymptotic `17 * W / 4` gas/perm DoS bound
    iff `4 * (g_kf + 2) >= 17 * W`. -/
def nonBypass (g_kf W : Nat) : Prop :=
  17 * W ≤ 4 * (g_kf + 2)

/-- Minimum integer `g_kf` preventing `KECCAKF1600` from undercutting `KECCAK256` at word cost `W`. -/
def minNonBypassGas (W : Nat) : Nat :=
  (17 * W + 3) / 4 - 2

/-- Theorem 3a: For all `W >= 1`, `minNonBypassGas W` is exact (it satisfies `nonBypass`,
    and `minNonBypassGas W - 1` violates it). -/
theorem minNonBypassGas_exact (W : Nat) (hW : 1 ≤ W) :
    nonBypass (minNonBypassGas W) W ∧ ¬ nonBypass (minNonBypassGas W - 1) W := by
  unfold nonBypass minNonBypassGas
  omega

/-- Theorem 3b: Concrete coupling milestones (current W=6, first break W=15, 3x W=18, 5x W=30, EIP-7667 W=60). -/
theorem coupling_milestones :
    nonBypass 60 6 ∧
    minNonBypassGas 6 = 24 ∧
    nonBypass 60 14 ∧
    ¬ nonBypass 60 15 ∧
    minNonBypassGas 18 = 75 ∧
    minNonBypassGas 30 = 126 ∧
    minNonBypassGas 60 = 253 ∧
    ¬ nonBypass 60 60 := by
  unfold nonBypass minNonBypassGas
  omega

/-- Theorem 3c: Bypass ratios in exact scaled integers (x100):
    - At current W=6: `62 / 25.5 = 2.43x` stricter (`243 <= 62 * 400 / 102 < 244`).
    - At EIP-7667 W=60: `255 / 62 = 4.11x` bypass (`411 <= 255 * 100 / 62 < 412`). -/
theorem bypass_ratios_x100 :
    (62 * 400) / (17 * 6) = 243 ∧
    (17 * 60 * 100) / (4 * 62) = 411 := by
  decide

/-- Theorem 4: Exact worst-case permutation ceilings for 60M-gas and 180M-gas (Glamsterdam 3x) blocks. -/
theorem block_perm_ceilings :
    -- 60M-gas block:
    (60_000_000 * 4) / (17 * 6) = 2_352_941 ∧
    60_000_000 / 62 = 967_741 ∧
    (60_000_000 * 4) / (17 * 60) = 235_294 ∧
    -- 180M-gas Glamsterdam block:
    (180_000_000 * 4) / (17 * 6) = 7_058_823 ∧
    180_000_000 / 62 = 2_903_225 ∧
    (180_000_000 * 4) / (17 * 60) = 705_882 := by
  decide

/-- Theorem 5: Exact verification of all EIP-8563 memory expansion spec test vectors. -/
theorem eip8563_memory_expansion_specs :
    -- Vector 1: offset = 0, len = 0 -> MSIZE = 224 (7 words), gas = 81
    newMemWords 0 0 * 32 = 224 ∧ keccakfGas 60 0 0 = 81 ∧
    -- Vector 2: offset = 0, len = 160 (5 words) -> MSIZE = 224 (7 words), gas = 66
    newMemWords 5 0 * 32 = 224 ∧ keccakfGas 60 5 0 = 66 ∧
    -- Word boundary: offset = 24 -> MSIZE = 224 (81 gas) vs offset = 25 -> MSIZE = 256 (84 gas)
    newMemWords 0 24 * 32 = 224 ∧ keccakfGas 60 0 24 = 81 ∧
    newMemWords 0 25 * 32 = 256 ∧ keccakfGas 60 0 25 = 84 ∧
    -- Quadratic memory expansion: offset = 505, len = 704 (22 words) -> MSIZE = 736 (23 words), gas = 64
    newMemWords 22 505 * 32 = 736 ∧ keccakfGas 60 22 505 = 64 := by
  decide

/-- Theorem 6: Under EIP-7667 (`300 + 60/word`), an 80-byte 1-block `KECCAK256` costs `480` gas,
    making `KECCAKF1600` at coupled `g_kf = 253` (`318` gas measured on an 80-byte SHAKE256-320 node)
    `1.51x` cheaper on short 1-block hashes (`480 / 318 = 1.5094`). -/
theorem eip7667_short_node_keccakf_wins :
    keccak256Gas 300 60 80 = 480 ∧
    318 < keccak256Gas 300 60 80 ∧
    (480 * 1000) / 318 = 1509 := by
  decide

end Eip8563Bench.DoSBounds
