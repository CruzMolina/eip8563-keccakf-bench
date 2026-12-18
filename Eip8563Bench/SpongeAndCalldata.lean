/-
  Eip8563Bench/SpongeAndCalldata.lean

  Exact integer Lean 4 proofs for:
  1. FIPS 202 partial-word capacity-overwrite footgun: every standard rate
     r in {72, 104, 136, 144, 168} leaves a nonzero remainder mod 32, so an unmasked
     32-byte MSTORE on the final rate word overwrites 16 or 24 bytes (128 or 192 bits)
     of Keccak capacity.
  2. Unbounded-integer offset overflow bounds from EIP-8563 edge cases (2^64 - 200 and 2^256 - 231).
  3. Glamsterdam 64-gas/nonzero-byte calldata-floor dominance for SHAKE256-320 32-level Merkle
     and leanSPHINCS-160 even if KECCAKF1600 is repriced to EIP-7667's 253 gas/perm.
-/

namespace Eip8563Bench.SpongeAndCalldata

/-- Standard FIPS 202 Keccak-f[1600] sponge rates (bytes):
    SHA3-512 (72), SHA3-384 (104), SHAKE256/SHA3-256 (136), SHA3-224 (144), SHAKE128 (168). -/
def fips202Rates : List Nat := [72, 104, 136, 144, 168]

/-- Bytes of capacity overwritten by an unmasked 32-byte MSTORE at word `r / 32`. -/
def capacityBytesClobbered (r : Nat) : Nat :=
  if r % 32 = 0 then 0 else 32 - (r % 32)

/-- Theorem 1: Every standard FIPS 202 rate has `r % 32 != 0` and an unmasked final-word
    MSTORE overwrites at least 16 bytes (128 bits) of capacity (24 bytes / 192 bits for SHAKE256). -/
theorem fips202_all_rates_clobber_capacity :
    (∀ r ∈ fips202Rates, r % 32 ≠ 0 ∧ 16 ≤ capacityBytesClobbered r) ∧
    capacityBytesClobbered 72 = 24 ∧
    capacityBytesClobbered 104 = 24 ∧
    capacityBytesClobbered 136 = 24 ∧
    capacityBytesClobbered 144 = 16 ∧
    capacityBytesClobbered 168 = 24 := by
  decide

/-- For SHAKE256 (`r = 136`, capacity = `64 B = 512 bits`), an unmasked MSTORE at byte 128
    overwrites 24 bytes (`192` bits), leaving only `320` bits of untouched capacity. -/
theorem shake256_clobbered_capacity_bits :
    64 - capacityBytesClobbered 136 = 40 ∧
    (64 - capacityBytesClobbered 136) * 8 = 320 ∧
    capacityBytesClobbered 136 * 8 = 192 := by
  decide

/-- Theorem 2: EIP-8563 overflow edge cases in exact unbounded integer arithmetic:
    - `2^64 - 200 + 200 = 2^64` (overflows unchecked u64).
    - `ceil((2^256 - 231 + 200) / 32) = 2^251` (exact non-wrapping word count). -/
theorem eip8563_overflow_bounds :
    (2 ^ 64 - 200) + 200 = 2 ^ 64 ∧
    ((2 ^ 256 - 231) + 200 + 31) / 32 = 2 ^ 251 := by
  have h1 : 2 ^ 64 ≥ 200 := by decide
  have h2 : 2 ^ 256 ≥ 231 := by
    have : 2 ^ 8 ≤ 2 ^ 256 := Nat.pow_le_pow_right (by decide) (by decide)
    omega
  have h3 : 2 ^ 256 = 32 * 2 ^ 251 := by
    change 2 ^ (5 + 251) = 2 ^ 5 * 2 ^ 251
    rw [Nat.pow_add]
  omega

/-- Glamsterdam calldata floor for `sigBytes` all-nonzero bytes inside an EIP-8141 proof frame
    (`12,000 + 64 * sigBytes`) or standard tx (`21,000 + 64 * dataBytes`). -/
def eip8141Floor (sigBytes : Nat) : Nat := 12_000 + 64 * sigBytes
def txCalldataFloor (dataBytes : Nat) : Nat := 21_000 + 64 * dataBytes

/-- Execution gas model for `P` permutations at opcode cost `g_kf` plus `gluePerPerm` EVM overhead. -/
def verifyExecGas (perms g_kf gluePerPerm : Nat) : Nat := perms * (g_kf + gluePerPerm)

/-- Theorem 3: Calldata-floor dominance across `g_kf = 60` (provisional) and `g_kf = 253` (EIP-7667):
    - 32-level SHAKE256-320 Merkle proof (`1,352 B` calldata, `32` perms, measured `6,754` / `12,930` gas):
      absorbed by `txCalldataFloor` (`107,528` gas) even at `g_kf = 253` (`12,930` gas).
    - leanSPHINCS-160 (`6,772 B`, `920` perms, conservative `150` gas/perm glue):
      absorbed by `eip8141Floor` (`445,408` gas) at BOTH `g_kf = 60` (`193,200`) and `g_kf = 253` (`370,760`)!
    - SLH-DSA-SHAKE-256s (`29,792 B`, `4,483` perms, `@AnkushinDaniil`'s measured `209` gas/perm glue):
      absorbed by `eip8141Floor` (`1,918,688` gas) at `g_kf = 60` (`1,205,927`) and only `1.08x` above floor at `g_kf = 253` (`2,071,146`). -/
theorem calldata_floor_dominance :
    -- 32-level SHAKE256-320 Merkle proof (1,352 B calldata = 40 B leaf + 32*40 B siblings + 32 B path mask)
    txCalldataFloor 1352 = 107_528 ∧
    6_754 < txCalldataFloor 1352 ∧
    12_930 < txCalldataFloor 1352 ∧
    -- leanSPHINCS-160 (6,772 B sig, 920 perms)
    eip8141Floor 6772 = 445_408 ∧
    verifyExecGas 920 60 150 < eip8141Floor 6772 ∧
    verifyExecGas 920 253 150 < eip8141Floor 6772 ∧
    -- SLH-DSA-SHAKE-256s (29,792 B sig, 4,483 perms, 209 glue/perm)
    eip8141Floor 29792 = 1_918_688 ∧
    verifyExecGas 4483 60 209 < eip8141Floor 29792 ∧
    (verifyExecGas 4483 253 209 * 100) / eip8141Floor 29792 = 107 := by
  decide

end Eip8563Bench.SpongeAndCalldata
