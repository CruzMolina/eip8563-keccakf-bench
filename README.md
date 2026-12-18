# eip8563-keccakf-bench

Formal Lean 4 proofs and a zero-dependency Osaka EVM Rust harness analyzing **EIP-8563 (`KECCAKF1600`, `0x21`)** across ZK-EVM proving-cost DoS bounds (`EIP-7667`), Hegota `SHAKE256-320` (`40 B`) sponges, and Glamsterdam `64` gas/byte calldata floors.

## Headline Findings

1. **Exact ZK-EVM Non-Bypass Coupling Invariant (`4 * (g_kf + 2) >= 17 * W`):**
   - For any `KECCAK256` (`0x20`) schedule `(B, W)` (`B` base gas + `W` gas per 32-byte word), asymptotic cost per `Keccak-f[1600]` permutation is exactly **`17 * W / 4`** (`25.5` gas/perm at `W = 6`, `255.0` gas/perm at `EIP-7667`'s `W = 60`), attained at `b = 544 * m - 1` (`4 * m` perms, `17 * m` words).
   - Unrolled `PUSH0; KECCAKF1600` (`0x21`) in pre-expanded memory costs **`g_kf + 2`** gas/perm (`62.0` gas/perm at provisional `g_kf = 60`; an EIP-170 24 KB contract fits `~12,278` unrolled pairs per loop, achieving `62.002` gas/perm on mainnet).
   - **Today (`W = 6`):** Provisional `60` gas is **`2.43x` stricter** than `KECCAK256` (`967,741` vs. `2,352,941` perms per `60M`-gas block; `2.90M` vs. `7.06M` per `180M` Glamsterdam block, or `4.14 s` vs. `10.08 s` on `leanVM`'s M4 Max CPU-only Keccak-GKR prover at `700.5k` perms/s). `60` gas is DoS-safe on both native CPUs and ZK-EVMs today.
   - **Under future ZK-EVM repricing (`W >= 15`):** The instant `KECCAK256` is repriced past `W = 14` gas/word (`59.5` gas/perm), leaving `KECCAKF1600` at `60` gas opens a ZK-EVM Keccak-proving bypass, reaching **`4.11x` under `EIP-7667`** (`W = 60`, `2.90M` vs. `706k` perms per `180M` block). Coupling `g_kf >= ceil(17 * W / 4) - 2` (`W = 18 -> 75`, `W = 30 -> 126`, `W = 60 -> 253`) closes it completely.
2. **Hegota `SHAKE256-320` (`40 B`) EVM Bytecode Measurements & Calldata-Floor Dominance:**
   - **Single-block 2-child Merkle node (`80 B -> 40 B`, `1` perm):** `125` gas at `g_kf = 60` (`65` gas sponge glue), `191` gas at `126`, `318` gas at `253` (KAT-verified byte-for-byte against Python `hashlib.shake_256`). Under `EIP-7667` (`300 + 60/word`), an `80 B` `KECCAK256` costs `480` gas, making `KECCAKF1600` at `g_kf = 253` (`318` gas) **`1.51x` cheaper** on short 1-block hashes.
   - **32-level `SHAKE256-320` Merkle proof (`32` perms, `1,352 B` calldata):** `6,754` gas (`0.06x` of `107,528` Glamsterdam tx floor) at `g_kf = 60`, `8,866` (`0.08x`) at `126`, and `12,930` (`0.12x`) at `253`.
   - **Multi-block masked `SHAKE256-320` (`256 B` / `1 KB` / `4 KB`, masked-word tail):** `756` gas (`2` perms), `2,129` gas (`8` perms, `266.1` gas/perm), and `7,526` gas (`31` perms, `242.8` gas/perm) at `g_kf = 60`.
   - **Repricing headroom (signature-only EIP-8141 frame floors `12,000 + 64 * sigBytes`; standalone tx adds `+9,000` gas):** Even at `EIP-7667`'s `253` gas/perm, `SHAKE256-320` 32-level Merkle proofs (`0.12x`) and a `SHAKE256` port of `leanSPHINCS-160` (`0.83x`; current `ethereum/lean-sphincs` verifies on `KECCAK256` at `~90.2k` today and `~446k` = `1.00x` floor under `EIP-7667`) stay absorbed by Glamsterdam's `64` gas/B calldata floor, while `SLH-DSA-SHAKE-256s` (`29,792 B`, `4,483` perms with `@AnkushinDaniil`'s measured `209` gas/perm Yul glue) sits at `1.08x` floor (`1.95x` on `128s`).
3. **Capacity-Overwrite Footgun Subtlety (`len <= 136` Silent Pass):**
   - Every FIPS 202 rate `r in {72, 104, 136, 144, 168}` satisfies `r % 32 != 0`, so an unmasked 32-byte `MSTORE` at the final rate word overwrites `16` or `24` bytes (`192` bits for `SHAKE256`) of Keccak capacity.
   - Because `CALLDATALOAD(128)` zero-pads past `CALLDATASIZE`, an unmasked `MSTORE` at byte `128` **silently passes all `len <= 136` tests** (even the exact `136 B` boundary onto zero initial capacity) and only corrupts outputs at `len >= 137` bytes.
4. **Full EIP-8563 Spec Conformance:**
   - All `EIP-8563` test vectors (Vector 1 `81` gas, Vector 2 `66` gas, `KECCAK256` equivalence `0..300 B`) and all 7 edge cases (underflow, OOG `80`/`59`, `offset = 24` vs. `25`, quadratic `offset = 505 / len = 704 -> 64` gas, adjacent `0xFF` preservation, all 5 overflow bounds, and `STATICCALL`) verified in both Lean 4 (`DoSBounds.lean`, `SpongeAndCalldata.lean`) and Rust (`rust/src/main.rs`).

![EIP-8563 ZK-EVM Coupling & PQ Calldata-Floor Analysis](assets/eip8563_keccakf_analysis.png)

## Reproduce Everything

```bash
# 1. Lean 4 kernel proofs (zero sorry, zero native_decide, standard axioms only)
lake build --wfail

# 2. Rust Osaka EVM 0x21 conformance suite, capacity-overwrite footgun proof, and gas benchmarks
cd rust && cargo test --release && cargo run --release

# 3. Regenerate chart
python3 scripts/plot_chart.py
```
