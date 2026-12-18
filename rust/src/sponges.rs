//! Hand-assembled EVM bytecode builders for EIP-8563 (`KECCAKF1600`, `0x21`):
//! - Worst-case DoS contracts (`PUSH0; KECCAKF1600` unrolled, looped `KECCAKF1600`, long `KECCAK256`)
//! - Hegota 1-block `SHAKE256-320` 2-child Merkle node (`80 B -> 40 B`)
//! - 32-level `SHAKE256-320` Merkle proof verifier (`1,324 B` calldata -> `40 B` root)
//! - Arbitrary-length multi-block FIPS 202 sponge (`r = 136`, configurable `domain` and `out_len`,
//!   plus a `mask_capacity` toggle to demonstrate the EIP-8563 partial-word capacity-overwrite bug).

pub struct Asm {
    code: Vec<u8>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, usize)>, // (code_offset_of_2byte_imm, label_id)
}

impl Asm {
    pub fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: Vec::new(),
            fixups: Vec::new(),
        }
    }

    pub fn new_label(&mut self) -> usize {
        let id = self.labels.len();
        self.labels.push(None);
        id
    }

    pub fn bind_jumpdest(&mut self, label: usize) {
        let pos = self.code.len();
        self.labels[label] = Some(pos);
        self.op(0x5b); // JUMPDEST
    }

    pub fn push_label(&mut self, label: usize) {
        self.op(0x61); // PUSH2
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label));
    }

    pub fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    pub fn push0(&mut self) {
        self.op(0x5f);
    }

    pub fn push_u64(&mut self, v: u64) {
        if v == 0 {
            self.push0();
            return;
        }
        let be = v.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap();
        let slice = &be[first..];
        self.op(0x5f + slice.len() as u8);
        self.code.extend_from_slice(slice);
    }

    pub fn push_bytes32(&mut self, bytes: [u8; 32]) {
        self.op(0x7f); // PUSH32
        self.code.extend_from_slice(&bytes);
    }

    pub fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = self.labels[label].expect("unbound label");
            assert!(target <= u16::MAX as usize);
            let be = (target as u16).to_be_bytes();
            self.code[pos] = be[0];
            self.code[pos + 1] = be[1];
        }
        self.code
    }
}

/// Unrolled worst-case DoS contract: `n` repetitions of `PUSH0; KECCAKF1600`.
pub fn build_dos_keccakf_unrolled(n: usize) -> Vec<u8> {
    let mut a = Asm::new();
    for _ in 0..n {
        a.push0();
        a.op(0x21); // KECCAKF1600
    }
    a.op(0x00); // STOP
    a.finish()
}

/// Looped worst-case DoS contract: `n` iterations of `KECCAKF1600(0)`.
pub fn build_dos_keccakf_loop(n: u64) -> Vec<u8> {
    let mut a = Asm::new();
    let loop_lbl = a.new_label();
    a.push_u64(n);
    a.bind_jumpdest(loop_lbl);
    // stack: [rem]
    a.push0();
    a.op(0x21); // KECCAKF1600
    a.push_u64(1);
    a.op(0x90); // SWAP1 -> [1, rem]
    a.op(0x03); // SUB -> [rem - 1]
    a.op(0x80); // DUP1
    a.push_label(loop_lbl);
    a.op(0x57); // JUMPI
    a.op(0x50); // POP
    a.op(0x00);
    a.finish()
}

/// Long-memory `KECCAK256(0, byte_len)` DoS contract (pre-expanded memory).
pub fn build_dos_keccak256_once(byte_len: u64) -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(byte_len);
    a.push0();
    a.op(0x20); // KECCAK256
    a.op(0x50); // POP
    a.op(0x00);
    a.finish()
}

/// Single-block Hegota `SHAKE256-320` 2-child Merkle node (`80 B` calldata -> `40 B` digest).
/// State lives in `memory[0..200]` (pre-zeroed on fresh call).
pub fn build_shake256_320_node80() -> Vec<u8> {
    let mut a = Asm::new();
    // Copy 80 B from calldata[0..80] into memory[0..80]
    a.push_u64(80);
    a.push0();
    a.push0();
    a.op(0x37); // CALLDATACOPY
    // Write domain separator 0x1F at byte 80, final pad bit 0x80 at byte 135
    a.push_u64(0x1f);
    a.push_u64(80);
    a.op(0x53); // MSTORE8
    a.push_u64(0x80);
    a.push_u64(135);
    a.op(0x53); // MSTORE8
    // Permute state at offset 0
    a.push0();
    a.op(0x21); // KECCAKF1600
    // Return 40 B digest from memory[0..40]
    a.push_u64(40);
    a.push0();
    a.op(0xf3); // RETURN
    a.finish()
}

/// 32-level `SHAKE256-320` Merkle proof verifier.
/// Calldata layout:
///   [0..40)      : 40-byte leaf digest
///   [40..1320)   : 32 * 40-byte sibling digests
///   [1320..1352) : uint256 bitmask (bit i = 0 => node is left child, bit i = 1 => node is right child)
/// Memory layout:
///   [0..200)     : Keccak state buffer
///   [224..424)   : 200-byte zero template for fast MCOPY clearing (zeroed on first expansion)
/// Returns the 40-byte computed root.
pub fn build_shake256_320_merkle32() -> Vec<u8> {
    let mut a = Asm::new();
    let loop_lbl = a.new_label();
    let is_right_lbl = a.new_label();
    let after_place_lbl = a.new_label();

    // Load 40-byte initial leaf into memory[0..40] (we keep running 40B node in memory[0..40])
    a.push_u64(40);
    a.push0();
    a.push0();
    a.op(0x37); // CALLDATACOPY

    // Push loop state: [cd_off = 40, bits = CALLDATALOAD(1320), remaining = 32]
    a.push_u64(40); // cd_off
    a.push_u64(1320);
    a.op(0x35); // CALLDATALOAD -> bits
    a.push_u64(32); // remaining

    a.bind_jumpdest(loop_lbl);
    // stack (top -> bottom): [rem, bits, cd_off]
    // Branch on bits & 1
    a.op(0x81); // DUP2 (bits)
    a.push_u64(1);
    a.op(0x16); // AND
    a.push_label(is_right_lbl);
    a.op(0x57); // JUMPI

    // Case 0: running node is LEFT (already in mem[0..40]), sibling goes to mem[40..80]
    a.push_u64(40); // size
    a.op(0x83); // DUP4 (cd_off)
    a.push_u64(40); // dest
    a.op(0x37); // CALLDATACOPY
    a.push_label(after_place_lbl);
    a.op(0x56); // JUMP

    // Case 1: running node is RIGHT -> MCOPY mem[0..40] to mem[40..80], sibling to mem[0..40]
    a.bind_jumpdest(is_right_lbl);
    a.push_u64(40); // size
    a.push0();      // src = 0
    a.push_u64(40); // dest = 40
    a.op(0x5e); // MCOPY
    a.push_u64(40); // size
    a.op(0x83); // DUP4 (cd_off)
    a.push0();      // dest = 0
    a.op(0x37); // CALLDATACOPY

    a.bind_jumpdest(after_place_lbl);
    // Clear mem[80..200] (120 bytes) by MCOPY from zero template at mem[224..344]
    a.push_u64(120);
    a.push_u64(224);
    a.push_u64(80);
    a.op(0x5e); // MCOPY
    // Write SHAKE256 domain 0x1F at byte 80 and pad 0x80 at byte 135
    a.push_u64(0x1f);
    a.push_u64(80);
    a.op(0x53); // MSTORE8
    a.push_u64(0x80);
    a.push_u64(135);
    a.op(0x53); // MSTORE8
    // Permute mem[0..200] -> new 40-byte digest sits in mem[0..40]!
    a.push0();
    a.op(0x21); // KECCAKF1600

    // Update [rem, bits, cd_off] -> [rem-1, bits>>1, cd_off+40]
    // 1. cd_off += 40
    a.op(0x91); // SWAP2 -> [cd_off, bits, rem]
    a.push_u64(40);
    a.op(0x01); // ADD -> [cd_off+40, bits, rem]
    a.op(0x91); // SWAP2 -> [rem, bits, cd_off+40]
    // 2. bits >>= 1
    a.op(0x90); // SWAP1 -> [bits, rem, cd_off+40]
    a.push_u64(1);
    a.op(0x1c); // SHR -> [bits>>1, rem, cd_off+40]
    a.op(0x90); // SWAP1 -> [rem, bits>>1, cd_off+40]
    // 3. rem -= 1
    a.push_u64(1);
    a.op(0x90); // SWAP1 -> [1, rem, ...]
    a.op(0x03); // SUB -> [rem-1, bits>>1, cd_off+40]
    a.op(0x80); // DUP1
    a.push_label(loop_lbl);
    a.op(0x57); // JUMPI

    // Return 40-byte root in mem[0..40]
    a.push_u64(40);
    a.push0();
    a.op(0xf3); // RETURN
    a.finish()
}

/// Arbitrary-length FIPS 202 sponge over `KECCAKF1600` (`r = 136`, configurable `domain`
/// `0x01` for Keccak-256 or `0x1f` for SHAKE256, and `out_len` <= 136).
///
/// When `mask_capacity == true`, word 4 (`memory[128..160]`) masks the incoming calldata
/// to its top 8 bytes (`0xFFFFFFFFFFFFFFFF << 192`) before XORing into state so bytes
/// `memory[136..160]` (24 bytes = 192 bits of Keccak capacity) are preserved intact.
///
/// When `mask_capacity == false`, word 4 performs an unmasked `MSTORE` at `128`, reproducing
/// the exact capacity-overwrite bug warned about in EIP-8563's Security Considerations.
pub fn build_multiblock_sponge_r136(domain: u8, out_len: u64, mask_capacity: bool) -> Vec<u8> {
    assert!(out_len <= 136);
    let mut a = Asm::new();
    let full_loop = a.new_label();
    let rem_phase = a.new_label();
    let tail_loop = a.new_label();
    let pad_phase = a.new_label();

    // High-8-byte mask: top 8 bytes = 0xFF, low 24 bytes = 0x00 (preserves capacity on XOR!)
    let mut top8_mask = [0u8; 32];
    top8_mask[..8].fill(0xff);

    // stack: [off = 0, len = CALLDATASIZE]
    a.op(0x36); // CALLDATASIZE
    a.push0();  // off = 0

    // Full 136-byte block loop: while off + 136 <= len  <=>  !(len < off + 136)
    a.bind_jumpdest(full_loop);
    // stack: [off, len]
    a.op(0x80); // DUP1 (off)
    a.push_u64(136);
    a.op(0x01); // ADD -> off + 136
    a.op(0x82); // DUP3 (len)
    a.op(0x10); // LT -> (len < off + 136)
    a.push_label(rem_phase);
    a.op(0x57); // JUMPI -> done with full blocks

    // XOR 4 full 32-byte words at memory offsets 0, 32, 64, 96
    for w in 0..4u64 {
        let mo = w * 32;
        // state[mo..mo+32] ^= CALLDATALOAD(off + mo)
        a.op(0x80); // DUP1 (off)
        if mo > 0 {
            a.push_u64(mo);
            a.op(0x01); // ADD
        }
        a.op(0x35); // CALLDATALOAD
        a.push_u64(mo);
        a.op(0x51); // MLOAD
        a.op(0x18); // XOR
        a.push_u64(mo);
        a.op(0x52); // MSTORE
    }

    // Word 4 at offset 128: bytes 128..136 are rate (8 B), bytes 136..160 are CAPACITY (24 B)!
    if mask_capacity {
        a.op(0x80); // DUP1 (off)
        a.push_u64(128);
        a.op(0x01); // ADD
        a.op(0x35); // CALLDATALOAD
        a.push_bytes32(top8_mask);
        a.op(0x16); // AND (zero out low 24 bytes so XOR never touches capacity!)
        a.push_u64(128);
        a.op(0x51); // MLOAD
        a.op(0x18); // XOR
        a.push_u64(128);
        a.op(0x52); // MSTORE
    } else {
        // BUGGY: unmasked MSTORE overwrites memory[136..160] (24 bytes of capacity!)
        a.op(0x80); // DUP1 (off)
        a.push_u64(128);
        a.op(0x01); // ADD
        a.op(0x35); // CALLDATALOAD
        a.push_u64(128);
        a.op(0x52); // MSTORE (clobbers capacity!)
    }

    // Permute state at offset 0
    a.push0();
    a.op(0x21); // KECCAKF1600

    // off += 136
    a.push_u64(136);
    a.op(0x01); // ADD
    a.push_label(full_loop);
    a.op(0x56); // JUMP

    // Final partial block: rem = len - off in [0, 135]
    a.bind_jumpdest(rem_phase);
    // stack: [off, len] -> compute rem = len - off, i = 0 -> [i, rem, off]
    a.op(0x80); // DUP1 (off)
    a.op(0x82); // DUP3 (len)
    a.op(0x03); // SUB -> len - off (wait: SUB is top - second! Let's check order!)
    // In EVM: SUB pops a (top), b (second) and pushes a - b.
    // Right above: DUP1 pushed off (stack: [off, off, len]), DUP3 pushed len (stack: [len, off, off, len]).
    // So SUB pops a = len, b = off -> pushes len - off = rem! Stack: [rem, off, len].
    a.push0(); // i = 0. Stack: [i, rem, off, len]

    // Byte-by-byte XOR for tail (<= 135 bytes; guarantees zero capacity clobber on partial block)
    // Optimize: XOR full 32-byte words first while i + 32 <= rem? Keep simple word+byte or byte loop.
    // Actually let's XOR full 32-byte words first AND remaining < 32 bytes for realistic gas!
    let word_tail_loop = a.new_label();
    a.bind_jumpdest(word_tail_loop);
    // stack: [i, rem, off, len]
    a.op(0x80); // DUP1 (i)
    a.push_u64(32);
    a.op(0x01); // i + 32
    a.op(0x82); // DUP3 (rem)
    a.op(0x10); // LT -> (rem < i + 32)
    a.push_label(tail_loop);
    a.op(0x57); // JUMPI -> byte tail

    // XOR 32 bytes at state[i..i+32] with calldata[off+i..off+i+32]
    a.op(0x82); // DUP3 (off)
    a.op(0x81); // DUP2 (i)
    a.op(0x01); // off + i
    a.op(0x35); // CALLDATALOAD
    a.op(0x81); // DUP2 (i)
    a.op(0x51); // MLOAD
    a.op(0x18); // XOR
    a.op(0x81); // DUP2 (i)
    a.op(0x52); // MSTORE
    a.push_u64(32);
    a.op(0x01); // i += 32
    a.push_label(word_tail_loop);
    a.op(0x56); // JUMP

    // Remaining 1..31 bytes: single masked 32-byte word XOR (~40 gas instead of byte-by-byte loop).
    // If i == rem (sub_rem == 0), skip directly to padding with stack [i, rem, off, len].
    a.bind_jumpdest(tail_loop);
    // stack: [i, rem, off, len]
    a.op(0x81); // DUP2 (rem)
    a.op(0x81); // DUP2 (i)
    a.op(0x14); // EQ -> (i == rem)
    a.push_label(pad_phase);
    a.op(0x57); // JUMPI

    // sub_rem = rem - i in [1, 31]; mask = (~0) << (256 - 8 * sub_rem)
    a.op(0x80); // DUP1 (i)
    a.op(0x82); // DUP3 (rem)
    a.op(0x03); // SUB -> [sub_rem, i, rem, off, len]
    a.push_u64(3);
    a.op(0x1b); // SHL -> [8*sub_rem, i, rem, off, len]
    a.push_u64(256);
    a.op(0x03); // SUB -> [256 - 8*sub_rem, i, rem, off, len]
    a.push0();
    a.op(0x19); // NOT -> [~0, shift, i, rem, off, len]
    a.op(0x90); // SWAP1 -> [shift, ~0, i, rem, off, len]
    a.op(0x1b); // SHL -> [mask, i, rem, off, len]

    // masked_cd = CALLDATALOAD(off + i) & mask
    a.op(0x83); // DUP4 (off)
    a.op(0x82); // DUP3 (i)
    a.op(0x01); // ADD -> [off+i, mask, i, rem, off, len]
    a.op(0x35); // CALLDATALOAD
    a.op(0x16); // AND -> [masked_cd, i, rem, off, len]

    // state[i..i+32] ^= masked_cd (never touches bytes >= rem, so capacity >= 136 stays intact)
    a.op(0x81); // DUP2 (i)
    a.op(0x51); // MLOAD
    a.op(0x18); // XOR
    a.op(0x81); // DUP2 (i)
    a.op(0x52); // MSTORE -> [i, rem, off, len]

    // Padding: state[rem] ^= domain; state[135] ^= 0x80 (handles rem == 135 single-byte pad automatically!)
    a.bind_jumpdest(pad_phase);
    // stack: [i, rem, off, len]
    a.op(0x81); // DUP2 (rem)
    a.op(0x51); // MLOAD
    a.push_u64(248);
    a.op(0x1c); // SHR -> mem[rem]
    a.push_u64(domain as u64);
    a.op(0x18); // XOR
    a.op(0x82); // DUP3 (rem)
    a.op(0x53); // MSTORE8

    a.push_u64(135);
    a.op(0x51); // MLOAD
    a.push_u64(248);
    a.op(0x1c); // SHR -> mem[135]
    a.push_u64(0x80);
    a.op(0x18); // XOR
    a.push_u64(135);
    a.op(0x53); // MSTORE8

    // Final Keccak-f[1600]
    a.push0();
    a.op(0x21); // KECCAKF1600

    // Return `out_len` bytes from mem[0..out_len]
    a.push_u64(out_len);
    a.push0();
    a.op(0xf3); // RETURN
    a.finish()
}
