mod evm;
mod sponges;

use evm::{execute, keccak256_ref, shake256_320_ref, GasSchedule, HaltReason, U256};
use sponges::{
    build_dos_keccak256_once, build_dos_keccakf_loop, build_dos_keccakf_unrolled,
    build_multiblock_sponge_r136, build_shake256_320_merkle32, build_shake256_320_node80, Asm,
};

fn hex_to_bytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn run_spec_conformance() {
    let sched = GasSchedule::EIP8563_PROVISIONAL;

    // Vector 1: all-zero state, offset=0, len=0 -> MSIZE=224, gas=81 (plus PUSH0=2 -> 83 total, opcode itself=81)
    let v1_exp = hex_to_bytes(
        "e7dde140798f25f18a47c033f9ccd584eea95aa61e2698d54d49806f304715bd\
         57d05362054e288bd46f8e7f2da497ffc44746a4a0e5fe90762e19d60cda5b8c\
         9c05191bf7a630ad64fc8fd0b75a933035d617233fa95aeb0321710d26e6a6a9\
         5f55cfdb167ca58126c84703cd31b8439f56a5111a2ff20161aed9215a63e505\
         f270c98cf2febe641166c47b95703661cb0ed04f555a7cb8c832cf1c8ae83e8c\
         14263aae22790c94e409c5a224f94118c26504e72635f5163ba1307fe944f675\
         49a2ec5c7bfff1ea",
    );
    let mut a = Asm::new();
    a.push0();
    a.op(0x21);
    a.op(0x00);
    let r1 = execute(&a.finish(), &[], vec![], 10_000, sched, false);
    assert_eq!(r1.reason, HaltReason::Stop);
    assert_eq!(r1.memory.len(), 224);
    assert_eq!(r1.gas_used - 2, 81, "Vector 1 opcode gas must be 81");
    assert_eq!(&r1.memory[0..200], &v1_exp[..], "Vector 1 output mismatch");

    // Vector 2: Empty SHA3-256 block, offset=0, len=160 -> MSIZE=224, opcode gas=66
    let v2_exp = hex_to_bytes(
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a\
         5266beb7346bf3e26695ccca215987ff89bab376577bd9803b316afc55bdde28\
         cc8ee4f1193dac03e934e4c1ec3a1978791ee8af23a987c2331f6001e34a6821\
         5fe7099e467e2e28b8b682c2d21e7dd14e43afadd2e050f0b089a96afbf67553\
         1ef1fa3260b9c6c2b2a155f0d34d6863b2c28e988b3908d926d30b3e90103f91\
         1798474d6634fc3358de8f071a5c712b79973651927c0b145eebbdaaa7437385\
         e5707bfb0e6e1392",
    );
    let mut mem2 = vec![0u8; 160];
    mem2[0] = 0x06;
    mem2[135] = 0x80;
    let mut a2 = Asm::new();
    a2.push0();
    a2.op(0x21);
    a2.op(0x00);
    let r2 = execute(&a2.finish(), &[], mem2, 10_000, sched, false);
    assert_eq!(r2.reason, HaltReason::Stop);
    assert_eq!(r2.memory.len(), 224);
    assert_eq!(r2.gas_used - 2, 66, "Vector 2 opcode gas must be 66");
    assert_eq!(&r2.memory[0..200], &v2_exp[..], "Vector 2 output mismatch");

    // Edge cases:
    // 1. Stack underflow
    let r_uf = execute(&[0x21], &[], vec![], 10_000, sched, false);
    assert_eq!(r_uf.reason, HaltReason::StackUnderflow);

    // 2. OOG at gas=80 (with PUSH0=2 -> limit=82) and gas=59 (pre-expanded 224 -> limit=61)
    let mut a_oog = Asm::new();
    a_oog.push0();
    a_oog.op(0x21);
    let code_oog = a_oog.finish();
    let r_oog1 = execute(&code_oog, &[], vec![], 82, sched, false);
    assert_eq!(r_oog1.reason, HaltReason::OutOfGas);
    assert!(r_oog1.memory.is_empty(), "memory must be unchanged on OOG");
    let pre = vec![0xaa; 224];
    let r_oog2 = execute(&code_oog, &[], pre.clone(), 61, sched, false);
    assert_eq!(r_oog2.reason, HaltReason::OutOfGas);
    assert_eq!(r_oog2.memory, pre, "pre-expanded memory must be unchanged on OOG");

    // 3. Word boundary: offset=24 -> MSIZE=224 (81 gas) vs offset=25 -> MSIZE=256 (84 gas)
    for (off, exp_msize, exp_gas) in [(24u64, 224usize, 81u64), (25, 256, 84)] {
        let mut ab = Asm::new();
        ab.push_u64(off);
        ab.op(0x21);
        ab.op(0x00);
        let rb = execute(&ab.finish(), &[], vec![], 10_000, sched, false);
        assert_eq!(rb.reason, HaltReason::Stop);
        assert_eq!(rb.memory.len(), exp_msize);
        assert_eq!(rb.gas_used - 3, exp_gas);
    }

    // 4. Quadratic memory expansion: offset=505, len=704 -> MSIZE=736, opcode gas=64
    let mut aq = Asm::new();
    aq.push_u64(505);
    aq.op(0x21);
    aq.op(0x00);
    let rq = execute(&aq.finish(), &[], vec![0u8; 704], 10_000, sched, false);
    assert_eq!(rq.reason, HaltReason::Stop);
    assert_eq!(rq.memory.len(), 736);
    assert_eq!(rq.gas_used - 3, 64);

    // 5. Adjacent bytes untouched at offset=25, len=256, 0xFF outside [25, 225)
    let mut mem_adj = vec![0xffu8; 256];
    mem_adj[25..225].fill(0x00);
    let mut aa = Asm::new();
    aa.push_u64(25);
    aa.op(0x21);
    aa.op(0x00);
    let ra = execute(&aa.finish(), &[], mem_adj, 10_000, sched, false);
    assert_eq!(ra.reason, HaltReason::Stop);
    assert!(ra.memory[..25].iter().all(|&b| b == 0xff));
    assert_eq!(&ra.memory[25..225], &v1_exp[..]);
    assert!(ra.memory[225..256].iter().all(|&b| b == 0xff));

    // 6. All 5 overflow bounds halt with OOG and leave memory unchanged
    let overflow_offsets = [
        U256::from_u64(u64::MAX - 199), // 2^64 - 200
        U256([0, 1, 0, 0]),             // 2^64
        U256::MAX.wrapping_sub(U256::from_u64(230)), // 2^256 - 231
        U256::MAX.wrapping_sub(U256::from_u64(199)), // 2^256 - 200
        U256::MAX,                      // 2^256 - 1
    ];
    for off in overflow_offsets {
        let mut ao = Asm::new();
        ao.push_bytes32(off.to_be_bytes());
        ao.op(0x21);
        let ro = execute(&ao.finish(), &[], vec![], 1_000_000, sched, false);
        assert_eq!(ro.reason, HaltReason::OutOfGas);
        assert!(ro.memory.is_empty());
    }

    // 7. STATICCALL permitted identically to Vector 1
    let mut as_ = Asm::new();
    as_.push0();
    as_.op(0x21);
    as_.op(0x00);
    let rs = execute(&as_.finish(), &[], vec![], 10_000, sched, true);
    assert_eq!(rs.reason, HaltReason::Stop);
    assert_eq!(&rs.memory[0..200], &v1_exp[..]);

    // 8. Equivalence with KECCAK256 across 0, 1, 135, 136, 271, 272, 300 bytes
    let k256_code = build_multiblock_sponge_r136(0x01, 32, true);
    for len in [0usize, 1, 32, 135, 136, 137, 271, 272, 300] {
        let msg: Vec<u8> = (0..len).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
        let res = execute(&k256_code, &msg, vec![], 10_000_000, sched, false);
        let HaltReason::Return(out) = res.reason else {
            panic!("KECCAK256 sponge failed at len={len}: {:?}", res.reason);
        };
        assert_eq!(out, keccak256_ref(&msg), "KECCAK256 mismatch at len={len}");
    }

    // 9. Capacity-overwrite footgun proof:
    //    - Masked SHAKE256-320 passes ALL lengths 0..4096
    //    - Unmasked SHAKE256-320 SILENTLY PASSES len <= 136 (even the 136B boundary, because
    //      CALLDATALOAD(128) zero-pads bytes 136..160 onto an already-zero initial capacity!),
    //      and FAILS every >= 137 B input!
    let safe_shake = build_multiblock_sponge_r136(0x1f, 40, true);
    let buggy_shake = build_multiblock_sponge_r136(0x1f, 40, false);
    for len in [0usize, 1, 31, 32, 33, 80, 128, 135, 136, 137, 256, 271, 272, 300, 1024, 4096] {
        let msg: Vec<u8> = (0..len).map(|i| ((i * 53 + 7) & 0xff) as u8).collect();
        let expected = shake256_320_ref(&msg);
        let r_safe = execute(&safe_shake, &msg, vec![], 10_000_000, sched, false);
        let HaltReason::Return(out_safe) = r_safe.reason else {
            panic!("safe shake failed at len={len}");
        };
        assert_eq!(out_safe, expected, "safe SHAKE256-320 mismatch at len={len}");

        let r_bug = execute(&buggy_shake, &msg, vec![], 10_000_000, sched, false);
        let HaltReason::Return(out_bug) = r_bug.reason else {
            panic!("buggy shake failed at len={len}");
        };
        if len <= 136 {
            assert_eq!(out_bug, expected, "buggy sponge silently passes len={len}!");
        } else {
            assert_ne!(out_bug, expected, "buggy sponge MUST fail multi-block len={len}!");
        }
    }
}

fn make_merkle32_input() -> (Vec<u8>, [u8; 40]) {
    let mut leaf = [0u8; 40];
    for (i, b) in leaf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    let bits: u64 = 0xA5A5_5A5A; // alternating left/right path
    let mut cd = Vec::with_capacity(1352);
    cd.extend_from_slice(&leaf);
    let mut cur = leaf;
    for lvl in 0..32u64 {
        let mut sib = [0u8; 40];
        for (i, b) in sib.iter_mut().enumerate() {
            *b = ((lvl as u8).wrapping_mul(31)).wrapping_add((i as u8).wrapping_mul(13));
        }
        cd.extend_from_slice(&sib);
        let mut pair = [0u8; 80];
        if ((bits >> lvl) & 1) == 0 {
            pair[..40].copy_from_slice(&cur);
            pair[40..].copy_from_slice(&sib);
        } else {
            pair[..40].copy_from_slice(&sib);
            pair[40..].copy_from_slice(&cur);
        }
        cur = shake256_320_ref(&pair);
    }
    let mut bits_word = [0u8; 32];
    bits_word[24..32].copy_from_slice(&bits.to_be_bytes());
    cd.extend_from_slice(&bits_word);
    (cd, cur)
}

fn main() {
    run_spec_conformance();
    println!("=== EIP-8563 Spec Conformance & Capacity-Overwrite Footgun: ALL PASSED ===\n");

    let schedules = [
        ("Provisional (60 / W=6)", GasSchedule::EIP8563_PROVISIONAL),
        ("5x ZK-EVM (126 / W=30)", GasSchedule::ZKEVM_5X),
        ("EIP-7667 (253 / W=60)", GasSchedule::EIP7667),
    ];

    // 1. Worst-case DoS bytecode benchmarks (pre-expanded memory)
    println!("=== 1. Worst-Case DoS Bytecode Benchmarks (1,000 perms, pre-expanded memory) ===");
    let unrolled = build_dos_keccakf_unrolled(1000);
    let looped = build_dos_keccakf_loop(1000);
    let k256_long = build_dos_keccak256_once(136_000 - 1); // exact 1,000 perms = 4,250 words
    for (name, sched) in schedules {
        let r_un = execute(&unrolled, &[], vec![0u8; 224], 50_000_000, sched, false);
        let r_lp = execute(&looped, &[], vec![0u8; 224], 50_000_000, sched, false);
        let r_k2 = execute(&k256_long, &[], vec![0u8; 136_000], 50_000_000, sched, false);
        let g_un = r_un.gas_used as f64 / r_un.keccakf1600_calls as f64;
        let g_lp = r_lp.gas_used as f64 / r_lp.keccakf1600_calls as f64;
        let g_k2 = r_k2.gas_used as f64 / r_k2.keccak256_perms as f64;
        println!(
            "{name:24} | 0x21 unrolled: {g_un:6.2} gas/perm ({:7} perms/60M, {:7} perms/180M) | 0x21 loop: {g_lp:6.2} | 0x20 long: {g_k2:6.2} gas/perm",
            (60_000_000.0 / g_un) as u64,
            (180_000_000.0 / g_un) as u64,
        );
    }

    // Also measure bypass scenario: EIP-7667 on KECCAK256 (300 + 60/word) while KECCAKF1600 stays at 60!
    let bypass_sched = GasSchedule {
        keccak256_base: 300,
        keccak256_word: 60,
        keccakf1600_base: 60,
    };
    let r_bp_kf = execute(&unrolled, &[], vec![0u8; 224], 50_000_000, bypass_sched, false);
    let r_bp_k2 = execute(&k256_long, &[], vec![0u8; 136_000], 50_000_000, bypass_sched, false);
    println!(
        "Bypass (0x20=7667,0x21=60) | 0x21 unrolled: {:6.2} gas/perm vs 0x20 long: {:6.2} gas/perm -> {:.2}x bypass!",
        r_bp_kf.gas_used as f64 / 1000.0,
        r_bp_k2.gas_used as f64 / 1000.0,
        (r_bp_k2.gas_used as f64) / (r_bp_kf.gas_used as f64),
    );

    // 2. Real Hegota SHAKE256-320 EVM Bytecode Benchmarks
    println!("\n=== 2. Hegota SHAKE256-320 (40 B) EVM Bytecode Benchmarks ===");
    let node80_code = build_shake256_320_node80();
    let node80_in: Vec<u8> = (0..80u8).collect();
    let node80_exp = shake256_320_ref(&node80_in);

    let merkle32_code = build_shake256_320_merkle32();
    let (merkle32_cd, merkle32_exp) = make_merkle32_input();

    let multi_code = build_multiblock_sponge_r136(0x1f, 40, true);
    let msg_256: Vec<u8> = (0..256).map(|i| (i & 0xff) as u8).collect();
    let msg_1024: Vec<u8> = (0..1024).map(|i| ((i * 7) & 0xff) as u8).collect();
    let msg_4096: Vec<u8> = (0..4096).map(|i| ((i * 13) & 0xff) as u8).collect();

    for (name, sched) in schedules {
        let r_n80 = execute(&node80_code, &node80_in, vec![], 1_000_000, sched, false);
        assert_eq!(r_n80.reason, HaltReason::Return(node80_exp.to_vec()));

        let r_m32 = execute(&merkle32_code, &merkle32_cd, vec![], 1_000_000, sched, false);
        assert_eq!(r_m32.reason, HaltReason::Return(merkle32_exp.to_vec()));

        let r_256 = execute(&multi_code, &msg_256, vec![], 5_000_000, sched, false);
        let r_1k = execute(&multi_code, &msg_1024, vec![], 5_000_000, sched, false);
        let r_4k = execute(&multi_code, &msg_4096, vec![], 5_000_000, sched, false);

        println!(
            "{name:24} | 80B node (1p): {:4} gas (glue {:3}) | 32-lvl Merkle (32p): {:5} gas ({:5.1}/p, glue {:5.1}) | 256B ({}p): {:4} | 1KB ({}p): {:5} ({:5.1}/p) | 4KB ({}p): {:5} ({:5.1}/p)",
            r_n80.gas_used,
            r_n80.gas_used - sched.keccakf1600_base,
            r_m32.gas_used,
            r_m32.gas_used as f64 / 32.0,
            r_m32.gas_used as f64 / 32.0 - sched.keccakf1600_base as f64,
            r_256.keccakf1600_calls,
            r_256.gas_used,
            r_1k.keccakf1600_calls,
            r_1k.gas_used,
            r_1k.gas_used as f64 / r_1k.keccakf1600_calls as f64,
            r_4k.keccakf1600_calls,
            r_4k.gas_used,
            r_4k.gas_used as f64 / r_4k.keccakf1600_calls as f64,
        );
    }

    // 3. Calldata-floor dominance across PQ workloads
    // Print SHAKE256-320 32-level Merkle using the exact measured EVM gas above (6,754 / 8,866 / 12,930).
    println!("\n=== 3. PQ Workload Sensitivity vs. Glamsterdam 64 gas/B Calldata Floor ===");
    let merkle_floor = 21_000u64 + 64 * (merkle32_cd.len() as u64);
    let m_g60 = execute(&merkle32_code, &merkle32_cd, vec![], 1_000_000, GasSchedule::EIP8563_PROVISIONAL, false).gas_used;
    let m_g126 = execute(&merkle32_code, &merkle32_cd, vec![], 1_000_000, GasSchedule::ZKEVM_5X, false).gas_used;
    let m_g253 = execute(&merkle32_code, &merkle32_cd, vec![], 1_000_000, GasSchedule::EIP7667, false).gas_used;
    println!(
        "{:28} | Floor: {:9} | g=60: {:9} ({:.2}x) | g=126: {:9} ({:.2}x) | g=253: {:9} ({:.2}x)",
        "SHAKE256-320 32-lvl Merkle",
        merkle_floor,
        m_g60, m_g60 as f64 / merkle_floor as f64,
        m_g126, m_g126 as f64 / merkle_floor as f64,
        m_g253, m_g253 as f64 / merkle_floor as f64,
    );
    let workloads = [
        ("leanSPHINCS-160 (SHAKE port)", 920u64, 6_772u64, 12_000u64, 150u64),
        ("SLH-DSA-SHAKE-128s (Yul)", 2_174, 7_856, 12_000, 209),
        ("SLH-DSA-SHAKE-192s (Yul)", 3_123, 16_224, 12_000, 209),
        ("SLH-DSA-SHAKE-256s (Yul)", 4_483, 29_792, 12_000, 209),
    ];
    for (label, perms, bytes, base_tx, glue) in workloads {
        let floor = base_tx + 64 * bytes;
        let g60 = perms * (60 + glue);
        let g126 = perms * (126 + glue);
        let g253 = perms * (253 + glue);
        println!(
            "{label:28} | Floor: {:9} | g=60: {:9} ({:.2}x) | g=126: {:9} ({:.2}x) | g=253: {:9} ({:.2}x)",
            floor,
            g60, g60 as f64 / floor as f64,
            g126, g126 as f64 / floor as f64,
            g253, g253 as f64 / floor as f64,
        );
    }

    // Print hex of 80B node and 32-lvl Merkle root for external Python hashlib cross-check
    let hex = |bs: &[u8]| bs.iter().map(|b| format!("{b:02x}")).collect::<String>();
    println!("\nKAT node80  SHAKE256-320: {}", hex(&node80_exp));
    println!("KAT merkle32 SHAKE256-320: {}", hex(&merkle32_exp));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_eip8563_vectors_and_footgun_pass() {
        run_spec_conformance();
    }

    #[test]
    fn merkle32_matches_reference() {
        let code = build_shake256_320_merkle32();
        let (cd, exp) = make_merkle32_input();
        let res = execute(&code, &cd, vec![], 1_000_000, GasSchedule::EIP8563_PROVISIONAL, false);
        assert_eq!(res.reason, HaltReason::Return(exp.to_vec()));
        assert_eq!(res.keccakf1600_calls, 32);
    }

    #[test]
    fn node80_matches_reference() {
        let code = build_shake256_320_node80();
        let input: Vec<u8> = (0..80u8).collect();
        let exp = shake256_320_ref(&input);
        let res = execute(&code, &input, vec![], 1_000_000, GasSchedule::EIP8563_PROVISIONAL, false);
        assert_eq!(res.reason, HaltReason::Return(exp.to_vec()));
        assert_eq!(res.keccakf1600_calls, 1);
    }
}
