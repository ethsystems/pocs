//! A stack machine for exactly the EVM opcodes the routines use: stack, memory and calldata, no
//! gas and no storage. Anything else is a panic, so a routine that strays fails its test.

use std::collections::HashSet;

use sha3::{
    Digest,
    Keccak256,
};

/// A 256-bit word as two 128-bit halves; the derived order compares `hi` first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Word {
    pub hi: u128,
    pub lo: u128,
}

const M64: u128 = u64::MAX as u128;

/// The full 256-bit product of two 128-bit values, `(hi, lo)`.
fn mul_wide(a: u128, b: u128) -> (u128, u128) {
    let (a1, a0) = (a >> 64, a & M64);
    let (b1, b0) = (b >> 64, b & M64);
    let (p00, p01, p10, p11) = (a0 * b0, a0 * b1, a1 * b0, a1 * b1);
    let mid = (p00 >> 64) + (p01 & M64) + (p10 & M64);
    (
        p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64),
        (p00 & M64) | (mid << 64),
    )
}

impl Word {
    pub const fn new(lo: u128) -> Self {
        Self { hi: 0, lo }
    }

    pub fn from_be(b: &[u8]) -> Self {
        Self {
            hi: u128::from_be_bytes(b[..16].try_into().expect("16 bytes")),
            lo: u128::from_be_bytes(b[16..32].try_into().expect("16 bytes")),
        }
    }

    pub fn to_be(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&self.hi.to_be_bytes());
        out[16..].copy_from_slice(&self.lo.to_be_bytes());
        out
    }

    /// The word as a memory or calldata offset; offsets stay far below 2^32 here.
    pub fn offset(self) -> usize {
        assert!(self.hi == 0 && self.lo < 1 << 32, "offset {self:?}");
        usize::try_from(self.lo).expect("fits usize")
    }

    fn add(self, o: Self) -> Self {
        let (lo, c) = self.lo.overflowing_add(o.lo);
        Self {
            hi: self.hi.wrapping_add(o.hi).wrapping_add(u128::from(c)),
            lo,
        }
    }

    fn sub(self, o: Self) -> Self {
        let (lo, b) = self.lo.overflowing_sub(o.lo);
        Self {
            hi: self.hi.wrapping_sub(o.hi).wrapping_sub(u128::from(b)),
            lo,
        }
    }

    fn mul(self, o: Self) -> Self {
        let (hi, lo) = mul_wide(self.lo, o.lo);
        Self {
            hi: hi
                .wrapping_add(self.hi.wrapping_mul(o.lo))
                .wrapping_add(self.lo.wrapping_mul(o.hi)),
            lo,
        }
    }

    fn shl(self, n: Self) -> Self {
        match n {
            Self { hi: 0, lo: 0 } => self,
            Self {
                hi: 0,
                lo: n @ 1..128,
            } => Self {
                hi: self.hi << n | self.lo >> (128 - n),
                lo: self.lo << n,
            },
            Self {
                hi: 0,
                lo: n @ 128..256,
            } => Self {
                hi: self.lo << (n - 128),
                lo: 0,
            },
            _ => Self::default(),
        }
    }

    fn shr(self, n: Self) -> Self {
        match n {
            Self { hi: 0, lo: 0 } => self,
            Self {
                hi: 0,
                lo: n @ 1..128,
            } => Self {
                hi: self.hi >> n,
                lo: self.lo >> n | self.hi << (128 - n),
            },
            Self {
                hi: 0,
                lo: n @ 128..256,
            } => Self {
                hi: 0,
                lo: self.hi >> (n - 128),
            },
            _ => Self::default(),
        }
    }

    fn clz(self) -> Self {
        let n = if self.hi == 0 {
            128 + self.lo.leading_zeros()
        } else {
            self.hi.leading_zeros()
        };
        Self::new(u128::from(n))
    }

    fn bit(b: bool) -> Self {
        Self::new(u128::from(b))
    }
}

/// The machine state a routine runs on.
#[derive(Default)]
pub struct Evm {
    pub stack: Vec<Word>,
    pub mem: Vec<u8>,
    pub calldata: Vec<u8>,
}

impl Evm {
    /// The memory range `[off, off + len)`, grown (zero-filled) to cover it.
    pub fn mem_mut(&mut self, off: usize, len: usize) -> &mut [u8] {
        if self.mem.len() < off + len {
            self.mem.resize((off + len).next_multiple_of(32), 0);
        }
        &mut self.mem[off..off + len]
    }

    pub fn mload(&mut self, off: usize) -> Word {
        Word::from_be(self.mem_mut(off, 32))
    }

    pub fn mstore(&mut self, off: usize, w: Word) {
        self.mem_mut(off, 32).copy_from_slice(&w.to_be());
    }

    fn calldata_at(&self, off: Word, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        if off.hi == 0 && off.lo < self.calldata.len() as u128 {
            let off = off.offset();
            let n = len.min(self.calldata.len() - off);
            out[..n].copy_from_slice(&self.calldata[off..off + n]);
        }
        out
    }

    fn pop(&mut self) -> Word {
        self.stack.pop().expect("stack underflow")
    }

    fn push(&mut self, w: Word) {
        assert!(self.stack.len() < 1024, "stack overflow");
        self.stack.push(w);
    }

    /// Runs `code` from `start` until the program counter reaches `stop`.
    pub fn run(&mut self, code: &[u8], start: usize, stop: usize) {
        let mut dests = HashSet::new();
        let mut i = 0;
        while i < code.len() {
            match code[i] {
                0x5B => {
                    dests.insert(i);
                }
                op @ 0x60..=0x7F => i += usize::from(op - 0x5F),
                _ => {}
            }
            i += 1;
        }
        let mut pc = start;
        for _ in 0..50_000_000 {
            if pc == stop {
                return;
            }
            let op = code[pc];
            pc += 1;
            match op {
                0x01 => {
                    let (a, b) = (self.pop(), self.pop());
                    self.push(a.add(b));
                }
                0x02 => {
                    let (a, b) = (self.pop(), self.pop());
                    self.push(a.mul(b));
                }
                0x03 => {
                    let (a, b) = (self.pop(), self.pop());
                    self.push(a.sub(b));
                }
                0x10 => {
                    let (a, b) = (self.pop(), self.pop());
                    self.push(Word::bit(a < b));
                }
                0x11 => {
                    let (a, b) = (self.pop(), self.pop());
                    self.push(Word::bit(a > b));
                }
                0x14 => {
                    let (a, b) = (self.pop(), self.pop());
                    self.push(Word::bit(a == b));
                }
                0x15 => {
                    let a = self.pop();
                    self.push(Word::bit(a == Word::default()));
                }
                0x16 => {
                    let (a, b) = (self.pop(), self.pop());
                    self.push(Word {
                        hi: a.hi & b.hi,
                        lo: a.lo & b.lo,
                    });
                }
                0x17 => {
                    let (a, b) = (self.pop(), self.pop());
                    self.push(Word {
                        hi: a.hi | b.hi,
                        lo: a.lo | b.lo,
                    });
                }
                0x18 => {
                    let (a, b) = (self.pop(), self.pop());
                    self.push(Word {
                        hi: a.hi ^ b.hi,
                        lo: a.lo ^ b.lo,
                    });
                }
                0x19 => {
                    let a = self.pop();
                    self.push(Word {
                        hi: !a.hi,
                        lo: !a.lo,
                    });
                }
                0x1A => {
                    let (i, x) = (self.pop(), self.pop());
                    let b = if i < Word::new(32) {
                        x.to_be()[i.offset()]
                    } else {
                        0
                    };
                    self.push(Word::new(u128::from(b)));
                }
                0x1B => {
                    let (n, x) = (self.pop(), self.pop());
                    self.push(x.shl(n));
                }
                0x1C => {
                    let (n, x) = (self.pop(), self.pop());
                    self.push(x.shr(n));
                }
                0x1E => {
                    let a = self.pop();
                    self.push(a.clz());
                }
                0x20 => {
                    let (off, len) = (self.pop().offset(), self.pop().offset());
                    let h = Keccak256::digest(self.mem_mut(off, len));
                    self.push(Word::from_be(&h));
                }
                0x35 => {
                    let off = self.pop();
                    let w = Word::from_be(&self.calldata_at(off, 32));
                    self.push(w);
                }
                0x37 => {
                    let (dst, src, len) =
                        (self.pop().offset(), self.pop(), self.pop().offset());
                    let bytes = self.calldata_at(src, len);
                    self.mem_mut(dst, len).copy_from_slice(&bytes);
                }
                0x50 => {
                    self.pop();
                }
                0x51 => {
                    let off = self.pop().offset();
                    let w = self.mload(off);
                    self.push(w);
                }
                0x52 => {
                    let (off, w) = (self.pop().offset(), self.pop());
                    self.mstore(off, w);
                }
                0x56 => {
                    let to = self.pop().offset();
                    assert!(dests.contains(&to), "JUMP to {to:#x}, not a JUMPDEST");
                    pc = to;
                }
                0x57 => {
                    let (to, cond) = (self.pop(), self.pop());
                    if cond != Word::default() {
                        let to = to.offset();
                        assert!(dests.contains(&to), "JUMPI to {to:#x}, not a JUMPDEST");
                        pc = to;
                    }
                }
                0x58 => self.push(Word::new((pc - 1) as u128)),
                0x5B => {}
                0x5F..=0x7F => {
                    let n = usize::from(op - 0x5F);
                    let mut b = [0u8; 32];
                    b[32 - n..].copy_from_slice(&code[pc..pc + n]);
                    pc += n;
                    self.push(Word::from_be(&b));
                }
                0x80..=0x8F => {
                    let n = usize::from(op - 0x7F);
                    let w = self.stack
                        [self.stack.len().checked_sub(n).expect("DUP underflow")];
                    self.push(w);
                }
                0x90..=0x9F => {
                    let n = usize::from(op - 0x8F);
                    let top = self.stack.len() - 1;
                    self.stack
                        .swap(top, top.checked_sub(n).expect("SWAP underflow"));
                }
                _ => panic!("opcode {op:#04x} at {:#x} is outside the model", pc - 1),
            }
        }
        panic!("step limit reached");
    }
}

#[test]
fn word_arithmetic_matches_u128_where_it_fits() {
    let x = Word {
        hi: 3,
        lo: u128::MAX,
    };
    assert_eq!(x.add(Word::new(1)), Word { hi: 4, lo: 0 });
    assert_eq!(
        Word::default().sub(Word::new(1)),
        Word {
            hi: u128::MAX,
            lo: u128::MAX
        }
    );
    assert_eq!(
        Word::new(u128::MAX).mul(Word::new(u128::MAX)),
        Word {
            hi: u128::MAX - 1,
            lo: 1
        }
    );
    assert_eq!(
        Word::new(1).shl(Word::new(255)).shr(Word::new(255)),
        Word::new(1)
    );
    assert_eq!(Word::new(1).shl(Word::new(256)), Word::default());
    assert_eq!(Word::default().clz(), Word::new(256));
    assert_eq!(Word::new(1).clz(), Word::new(255));
}
