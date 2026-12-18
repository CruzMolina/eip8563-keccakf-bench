//! Minimal, exact Osaka EVM interpreter implementing EIP-8563 (`KECCAKF1600`, `0x21`)
//! and parameterized `KECCAK256` (`0x20`) gas schedules for reproducible DoS and PQ sponge benchmarks.

use std::cmp::Ordering;

pub const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const RHO: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

/// In-place FIPS 202 `Keccak-p[1600, 24]` on a 200-byte little-endian lane buffer.
pub fn keccak_f1600(buf: &mut [u8; 200]) {
    let mut a = [[0u64; 5]; 5];
    for y in 0..5 {
        for x in 0..5 {
            let idx = 8 * (x + 5 * y);
            a[x][y] = u64::from_le_bytes(buf[idx..idx + 8].try_into().unwrap());
        }
    }
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x][y] ^= d[x];
            }
        }
        let mut b = [[0u64; 5]; 5];
        for x in 0..5 {
            for y in 0..5 {
                b[y][(2 * x + 3 * y) % 5] = a[x][y].rotate_left(RHO[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x][y] = b[x][y] ^ ((!b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]);
            }
        }
        a[0][0] ^= rc;
    }
    for y in 0..5 {
        for x in 0..5 {
            let idx = 8 * (x + 5 * y);
            buf[idx..idx + 8].copy_from_slice(&a[x][y].to_le_bytes());
        }
    }
}

/// Reference sponge helper for Keccak-256 (`domain = 0x01`, `rate = 136`, `out = 32`)
/// and SHAKE256 (`domain = 0x1f`, `rate = 136`, arbitrary `out_len`).
pub fn reference_sponge(input: &[u8], rate: usize, domain: u8, out_len: usize) -> Vec<u8> {
    let mut state = [0u8; 200];
    let mut off = 0;
    while off + rate <= input.len() {
        for i in 0..rate {
            state[i] ^= input[off + i];
        }
        keccak_f1600(&mut state);
        off += rate;
    }
    let rem = input.len() - off;
    for i in 0..rem {
        state[i] ^= input[off + i];
    }
    state[rem] ^= domain;
    state[rate - 1] ^= 0x80;
    keccak_f1600(&mut state);
    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        let take = (out_len - out.len()).min(rate);
        out.extend_from_slice(&state[..take]);
        if out.len() < out_len {
            keccak_f1600(&mut state);
        }
    }
    out
}

pub fn keccak256_ref(input: &[u8]) -> [u8; 32] {
    reference_sponge(input, 136, 0x01, 32).try_into().unwrap()
}

pub fn shake256_320_ref(input: &[u8]) -> [u8; 40] {
    reference_sponge(input, 136, 0x1f, 40).try_into().unwrap()
}

/// Exact 256-bit unsigned integer (little-endian 64-bit limbs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0, 0, 0, 0]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);
    pub const MAX: U256 = U256([u64::MAX; 4]);

    pub const fn from_u64(v: u64) -> Self {
        U256([v, 0, 0, 0])
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        let l3 = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
        let l2 = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let l1 = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
        let l0 = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
        U256([l0, l1, l2, l3])
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    pub fn as_usize(self) -> Option<usize> {
        if self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0 {
            usize::try_from(self.0[0]).ok()
        } else {
            None
        }
    }

    pub fn is_zero(self) -> bool {
        self == Self::ZERO
    }

    pub fn wrapping_add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        U256(out)
    }

    pub fn wrapping_sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let a = self.0[i] as u128;
            let b = rhs.0[i] as u128 + borrow;
            if a >= b {
                out[i] = (a - b) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        U256(out)
    }

    pub fn bitand(self, rhs: Self) -> Self {
        U256([self.0[0] & rhs.0[0], self.0[1] & rhs.0[1], self.0[2] & rhs.0[2], self.0[3] & rhs.0[3]])
    }

    pub fn bitor(self, rhs: Self) -> Self {
        U256([self.0[0] | rhs.0[0], self.0[1] | rhs.0[1], self.0[2] | rhs.0[2], self.0[3] | rhs.0[3]])
    }

    pub fn bitxor(self, rhs: Self) -> Self {
        U256([self.0[0] ^ rhs.0[0], self.0[1] ^ rhs.0[1], self.0[2] ^ rhs.0[2], self.0[3] ^ rhs.0[3]])
    }

    pub fn bitnot(self) -> Self {
        U256([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    pub fn shl(self, shift: Self) -> Self {
        let Some(s) = shift.as_usize() else {
            return Self::ZERO;
        };
        if s >= 256 {
            return Self::ZERO;
        }
        let word_shift = s / 64;
        let bit_shift = s % 64;
        let mut out = [0u64; 4];
        for i in word_shift..4 {
            out[i] = self.0[i - word_shift] << bit_shift;
            if bit_shift > 0 && i > word_shift {
                out[i] |= self.0[i - word_shift - 1] >> (64 - bit_shift);
            }
        }
        U256(out)
    }

    pub fn shr(self, shift: Self) -> Self {
        let Some(s) = shift.as_usize() else {
            return Self::ZERO;
        };
        if s >= 256 {
            return Self::ZERO;
        }
        let word_shift = s / 64;
        let bit_shift = s % 64;
        let mut out = [0u64; 4];
        for i in 0..(4 - word_shift) {
            out[i] = self.0[i + word_shift] >> bit_shift;
            if bit_shift > 0 && i + word_shift + 1 < 4 {
                out[i] |= self.0[i + word_shift + 1] << (64 - bit_shift);
            }
        }
        U256(out)
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct GasSchedule {
    pub keccak256_base: u64,
    pub keccak256_word: u64,
    pub keccakf1600_base: u64,
}

impl GasSchedule {
    pub const EIP8563_PROVISIONAL: Self = Self {
        keccak256_base: 30,
        keccak256_word: 6,
        keccakf1600_base: 60,
    };

    pub const ZKEVM_5X: Self = Self {
        keccak256_base: 150,
        keccak256_word: 30,
        keccakf1600_base: 126,
    };

    pub const EIP7667: Self = Self {
        keccak256_base: 300,
        keccak256_word: 60,
        keccakf1600_base: 253,
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HaltReason {
    Stop,
    Return(Vec<u8>),
    Revert(Vec<u8>),
    OutOfGas,
    StackUnderflow,
    StackOverflow,
    InvalidJump,
    InvalidOpcode(u8),
}

#[derive(Clone, Debug)]
pub struct ExecResult {
    pub reason: HaltReason,
    pub gas_used: u64,
    pub memory: Vec<u8>,
    pub keccak256_perms: u64,
    pub keccakf1600_calls: u64,
}

fn mem_cost(words: u64) -> Option<u64> {
    let sq = words.checked_mul(words)?;
    let quad = sq / 512;
    let lin = words.checked_mul(3)?;
    quad.checked_add(lin)
}

fn valid_jumpdests(code: &[u8]) -> Vec<bool> {
    let mut dests = vec![false; code.len()];
    let mut i = 0;
    while i < code.len() {
        let op = code[i];
        if op == 0x5b {
            dests[i] = true;
            i += 1;
        } else if (0x60..=0x7f).contains(&op) {
            i += 1 + (op - 0x5f) as usize;
        } else {
            i += 1;
        }
    }
    dests
}

/// Execute EVM bytecode with optional pre-allocated memory, static-call flag, and gas limit.
pub fn execute(
    code: &[u8],
    calldata: &[u8],
    initial_mem: Vec<u8>,
    gas_limit: u64,
    schedule: GasSchedule,
    _is_static: bool,
) -> ExecResult {
    assert!(initial_mem.len() % 32 == 0, "initial memory must be word-aligned");
    let mut mem = initial_mem;
    let mut stack: Vec<U256> = Vec::with_capacity(1024);
    let mut pc: usize = 0;
    let mut gas_used: u64 = 0;
    let mut keccak256_perms = 0u64;
    let mut keccakf1600_calls = 0u64;
    let jumpdests = valid_jumpdests(code);

    let charge = |gas_used: &mut u64, amount: u64| -> bool {
        match gas_used.checked_add(amount) {
            Some(next) if next <= gas_limit => {
                *gas_used = next;
                true
            }
            _ => false,
        }
    };

    let expand_mem_cost = |mem_len: usize, offset: U256, size: U256| -> Option<(u64, usize)> {
        if size.is_zero() {
            return Some((0, mem_len));
        }
        let off = offset.as_usize()?;
        let sz = size.as_usize()?;
        let end = off.checked_add(sz)?;
        // Cap sanity against usize / u64 overflow in exact integer arithmetic
        let new_words_u64 = (end as u64).checked_add(31)? / 32;
        let old_words_u64 = (mem_len / 32) as u64;
        if new_words_u64 <= old_words_u64 {
            return Some((0, mem_len));
        }
        let delta = mem_cost(new_words_u64)? - mem_cost(old_words_u64)?;
        let new_len = usize::try_from(new_words_u64.checked_mul(32)?).ok()?;
        Some((delta, new_len))
    };

    macro_rules! pop {
        () => {
            match stack.pop() {
                Some(v) => v,
                None => {
                    return ExecResult {
                        reason: HaltReason::StackUnderflow,
                        gas_used,
                        memory: mem,
                        keccak256_perms,
                        keccakf1600_calls,
                    };
                }
            }
        };
    }

    macro_rules! push {
        ($v:expr) => {
            if stack.len() >= 1024 {
                return ExecResult {
                    reason: HaltReason::StackOverflow,
                    gas_used,
                    memory: mem,
                    keccak256_perms,
                    keccakf1600_calls,
                };
            }
            stack.push($v);
        };
    }

    macro_rules! oog {
        () => {
            return ExecResult {
                reason: HaltReason::OutOfGas,
                gas_used: gas_limit,
                memory: mem,
                keccak256_perms,
                keccakf1600_calls,
            };
        };
    }

    while pc < code.len() {
        let op = code[pc];
        pc += 1;
        match op {
            0x00 => {
                return ExecResult {
                    reason: HaltReason::Stop,
                    gas_used,
                    memory: mem,
                    keccak256_perms,
                    keccakf1600_calls,
                };
            }
            0x01 => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let a = pop!(); let b = pop!();
                push!(a.wrapping_add(b));
            }
            0x03 => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let a = pop!(); let b = pop!();
                push!(a.wrapping_sub(b));
            }
            0x10 => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let a = pop!(); let b = pop!();
                push!(if a < b { U256::ONE } else { U256::ZERO });
            }
            0x11 => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let a = pop!(); let b = pop!();
                push!(if a > b { U256::ONE } else { U256::ZERO });
            }
            0x14 => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let a = pop!(); let b = pop!();
                push!(if a == b { U256::ONE } else { U256::ZERO });
            }
            0x15 => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let a = pop!();
                push!(if a.is_zero() { U256::ONE } else { U256::ZERO });
            }
            0x16 => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let a = pop!(); let b = pop!();
                push!(a.bitand(b));
            }
            0x17 => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let a = pop!(); let b = pop!();
                push!(a.bitor(b));
            }
            0x18 => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let a = pop!(); let b = pop!();
                push!(a.bitxor(b));
            }
            0x19 => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let a = pop!();
                push!(a.bitnot());
            }
            0x1a => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let idx = pop!(); let val = pop!();
                let res = match idx.as_usize() {
                    Some(i) if i < 32 => U256::from_u64(val.to_be_bytes()[i] as u64),
                    _ => U256::ZERO,
                };
                push!(res);
            }
            0x1b => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let shift = pop!(); let val = pop!();
                push!(val.shl(shift));
            }
            0x1c => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let shift = pop!(); let val = pop!();
                push!(val.shr(shift));
            }
            0x20 => {
                // KECCAK256(offset, size)
                let offset = pop!();
                let size = pop!();
                let Some((mem_delta, new_len)) = expand_mem_cost(mem.len(), offset, size) else {
                    oog!();
                };
                let sz = size.as_usize().unwrap();
                let words = ((sz as u64) + 31) / 32;
                let dyn_cost = schedule.keccak256_word.saturating_mul(words);
                let total = schedule.keccak256_base.saturating_add(dyn_cost).saturating_add(mem_delta);
                if !charge(&mut gas_used, total) { oog!(); }
                if new_len > mem.len() { mem.resize(new_len, 0); }
                let slice = if sz == 0 {
                    &[][..]
                } else {
                    let off = offset.as_usize().unwrap();
                    &mem[off..off + sz]
                };
                let digest = keccak256_ref(slice);
                keccak256_perms += (sz as u64) / 136 + 1;
                push!(U256::from_be_bytes(&digest));
            }
            0x21 => {
                // EIP-8563: KECCAKF1600(offset)
                // 1. Pop offset (halt with StackUnderflow if empty)
                let offset = pop!();
                // 2. Exact unbounded integer check + memory expansion for [offset, offset + 200)
                let Some((mem_delta, new_len)) = expand_mem_cost(mem.len(), offset, U256::from_u64(200)) else {
                    oog!();
                };
                let Some(total) = schedule.keccakf1600_base.checked_add(mem_delta) else {
                    oog!();
                };
                if !charge(&mut gas_used, total) { oog!(); }
                // 3. Zero-extend memory to new_words * 32
                if new_len > mem.len() { mem.resize(new_len, 0); }
                // 4. Apply Keccak-p[1600, 24] in place to memory[offset : offset + 200]
                let off = offset.as_usize().unwrap();
                let mut state = [0u8; 200];
                state.copy_from_slice(&mem[off..off + 200]);
                keccak_f1600(&mut state);
                mem[off..off + 200].copy_from_slice(&state);
                keccakf1600_calls += 1;
            }
            0x35 => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let offset = pop!();
                let mut buf = [0u8; 32];
                if let Some(off) = offset.as_usize() {
                    if off < calldata.len() {
                        let avail = (calldata.len() - off).min(32);
                        buf[..avail].copy_from_slice(&calldata[off..off + avail]);
                    }
                }
                push!(U256::from_be_bytes(&buf));
            }
            0x36 => {
                if !charge(&mut gas_used, 2) { oog!(); }
                push!(U256::from_u64(calldata.len() as u64));
            }
            0x37 => {
                let dest = pop!();
                let src = pop!();
                let size = pop!();
                let Some((mem_delta, new_len)) = expand_mem_cost(mem.len(), dest, size) else {
                    oog!();
                };
                let sz = size.as_usize().unwrap();
                let words = ((sz as u64) + 31) / 32;
                let total = 3u64.saturating_add(3 * words).saturating_add(mem_delta);
                if !charge(&mut gas_used, total) { oog!(); }
                if new_len > mem.len() { mem.resize(new_len, 0); }
                if sz > 0 {
                    let d = dest.as_usize().unwrap();
                    mem[d..d + sz].fill(0);
                    if let Some(s) = src.as_usize() {
                        if s < calldata.len() {
                            let avail = (calldata.len() - s).min(sz);
                            mem[d..d + avail].copy_from_slice(&calldata[s..s + avail]);
                        }
                    }
                }
            }
            0x50 => {
                if !charge(&mut gas_used, 2) { oog!(); }
                let _ = pop!();
            }
            0x51 => {
                let offset = pop!();
                let Some((mem_delta, new_len)) = expand_mem_cost(mem.len(), offset, U256::from_u64(32)) else {
                    oog!();
                };
                if !charge(&mut gas_used, 3 + mem_delta) { oog!(); }
                if new_len > mem.len() { mem.resize(new_len, 0); }
                let off = offset.as_usize().unwrap();
                let bytes: [u8; 32] = mem[off..off + 32].try_into().unwrap();
                push!(U256::from_be_bytes(&bytes));
            }
            0x52 => {
                let offset = pop!();
                let val = pop!();
                let Some((mem_delta, new_len)) = expand_mem_cost(mem.len(), offset, U256::from_u64(32)) else {
                    oog!();
                };
                if !charge(&mut gas_used, 3 + mem_delta) { oog!(); }
                if new_len > mem.len() { mem.resize(new_len, 0); }
                let off = offset.as_usize().unwrap();
                mem[off..off + 32].copy_from_slice(&val.to_be_bytes());
            }
            0x53 => {
                let offset = pop!();
                let val = pop!();
                let Some((mem_delta, new_len)) = expand_mem_cost(mem.len(), offset, U256::ONE) else {
                    oog!();
                };
                if !charge(&mut gas_used, 3 + mem_delta) { oog!(); }
                if new_len > mem.len() { mem.resize(new_len, 0); }
                let off = offset.as_usize().unwrap();
                mem[off] = (val.0[0] & 0xff) as u8;
            }
            0x56 => {
                if !charge(&mut gas_used, 8) { oog!(); }
                let dest = pop!();
                match dest.as_usize() {
                    Some(d) if d < jumpdests.len() && jumpdests[d] => pc = d,
                    _ => {
                        return ExecResult {
                            reason: HaltReason::InvalidJump,
                            gas_used,
                            memory: mem,
                                    keccak256_perms,
                            keccakf1600_calls,
                        };
                    }
                }
            }
            0x57 => {
                if !charge(&mut gas_used, 10) { oog!(); }
                let dest = pop!();
                let cond = pop!();
                if !cond.is_zero() {
                    match dest.as_usize() {
                        Some(d) if d < jumpdests.len() && jumpdests[d] => pc = d,
                        _ => {
                            return ExecResult {
                                reason: HaltReason::InvalidJump,
                                gas_used,
                                memory: mem,
                                            keccak256_perms,
                                keccakf1600_calls,
                            };
                        }
                    }
                }
            }
            0x59 => {
                if !charge(&mut gas_used, 2) { oog!(); }
                push!(U256::from_u64(mem.len() as u64));
            }
            0x5b => {
                if !charge(&mut gas_used, 1) { oog!(); }
            }
            0x5e => {
                // MCOPY(dest, src, size)
                let dest = pop!();
                let src = pop!();
                let size = pop!();
                let max_off = if dest >= src { dest } else { src };
                let Some((mem_delta, new_len)) = expand_mem_cost(mem.len(), max_off, size) else {
                    oog!();
                };
                let sz = size.as_usize().unwrap();
                let words = ((sz as u64) + 31) / 32;
                let total = 3u64.saturating_add(3 * words).saturating_add(mem_delta);
                if !charge(&mut gas_used, total) { oog!(); }
                if new_len > mem.len() { mem.resize(new_len, 0); }
                if sz > 0 {
                    let d = dest.as_usize().unwrap();
                    let s = src.as_usize().unwrap();
                    mem.copy_within(s..s + sz, d);
                }
            }
            0x5f => {
                if !charge(&mut gas_used, 2) { oog!(); }
                push!(U256::ZERO);
            }
            0x60..=0x7f => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let n = (op - 0x5f) as usize;
                let mut slice = [0u8; 32];
                for i in 0..n {
                    if pc + i < code.len() {
                        slice[32 - n + i] = code[pc + i];
                    }
                }
                pc += n;
                push!(U256::from_be_bytes(&slice));
            }
            0x80..=0x8f => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let n = (op - 0x7f) as usize;
                if stack.len() < n {
                    return ExecResult {
                        reason: HaltReason::StackUnderflow,
                        gas_used,
                        memory: mem,
                        keccak256_perms,
                        keccakf1600_calls,
                    };
                }
                let val = stack[stack.len() - n];
                push!(val);
            }
            0x90..=0x9f => {
                if !charge(&mut gas_used, 3) { oog!(); }
                let n = (op - 0x8f) as usize;
                if stack.len() <= n {
                    return ExecResult {
                        reason: HaltReason::StackUnderflow,
                        gas_used,
                        memory: mem,
                        keccak256_perms,
                        keccakf1600_calls,
                    };
                }
                let len = stack.len();
                stack.swap(len - 1, len - 1 - n);
            }
            0xf3 => {
                let offset = pop!();
                let size = pop!();
                let Some((mem_delta, new_len)) = expand_mem_cost(mem.len(), offset, size) else {
                    oog!();
                };
                if !charge(&mut gas_used, mem_delta) { oog!(); }
                if new_len > mem.len() { mem.resize(new_len, 0); }
                let sz = size.as_usize().unwrap();
                let out = if sz == 0 {
                    Vec::new()
                } else {
                    let off = offset.as_usize().unwrap();
                    mem[off..off + sz].to_vec()
                };
                return ExecResult {
                    reason: HaltReason::Return(out),
                    gas_used,
                    memory: mem,
                    keccak256_perms,
                    keccakf1600_calls,
                };
            }
            0xfd => {
                let offset = pop!();
                let size = pop!();
                let Some((mem_delta, new_len)) = expand_mem_cost(mem.len(), offset, size) else {
                    oog!();
                };
                if !charge(&mut gas_used, mem_delta) { oog!(); }
                if new_len > mem.len() { mem.resize(new_len, 0); }
                let sz = size.as_usize().unwrap();
                let out = if sz == 0 {
                    Vec::new()
                } else {
                    let off = offset.as_usize().unwrap();
                    mem[off..off + sz].to_vec()
                };
                return ExecResult {
                    reason: HaltReason::Revert(out),
                    gas_used,
                    memory: mem,
                    keccak256_perms,
                    keccakf1600_calls,
                };
            }
            other => {
                return ExecResult {
                    reason: HaltReason::InvalidOpcode(other),
                    gas_used,
                    memory: mem,
                    keccak256_perms,
                    keccakf1600_calls,
                };
            }
        }
    }

    ExecResult {
        reason: HaltReason::Stop,
        gas_used,
        memory: mem,
        keccak256_perms,
        keccakf1600_calls,
    }
}
