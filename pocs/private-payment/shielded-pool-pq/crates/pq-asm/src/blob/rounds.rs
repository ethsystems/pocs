//! The Fiat–Shamir round loops: `rounds_sc`, `rounds_tr`, `rounds_pb`, `rounds_ml`, `rounds_d1`.
//!
//! The challenger state lives in memory at fixed addresses: `B` at `FS + 1` after the tag byte at
//! `FS`, then `ST_BLEN`, `ST_SIDX`, `ST_MODE`, `ST_SBUF`. Every blob starts from that generic state
//! (its first absorb appends `u64_le(sidx)` if the last operation was a sample) and ends in the
//! state a refill followed by `sidx` sampled bytes leaves (`B = d`, `bl = 32`, mode 0,
//! `buf = d`). Between rounds the state lives on the stack: the next pending input
//! `d ‖ u64_le(sidx) ‖ data` is built in place at `FS + 1`, so each round hashes once. Every loop
//! runs at least one round. Products go through the subroutine of `lib`, whose address is an
//! input.
//!
//! - `sc`: sumcheck rounds. Inputs (top first): `lib, p, n, dst, s0 -> s`. Per round: absorb the
//!   32 bytes at `p`, sample `r = LE(16 bytes)`, `mstore(dst, r)`,
//!   `s := c0 + r (c1 + r (s + c1))` for the byte-reversed halves `(c0, c1)` of the 32 bytes.
//! - `tr`: the same without the arithmetic. Inputs: `p, n, dst`.
//! - `pb`: Phase B. Inputs (top first): `plan, psip, n, lib, p, s0 -> s, status` (status on top).
//!   Plan byte `j` is `flags | grind_bits << 3`; flag 1 absorbs a 26-byte root, 2 absorbs 2048
//!   bytes, 4 a nonce (5 bytes and 3 zero bytes) and a grind of `grind_bits` (< 32, 4-byte
//!   sampler). Per round: `c = LE(16 bytes at p)`, `r` sampled after the grind bytes,
//!   `mstore(rbase + 32 j, r)` with `rbase = psip + 32 n + 96`, `s := s + c (psip[j] + r)`.
//!   Status 0, or `j + 1` for a failed grind.
//! - `ml`: MLE-check rounds. Inputs: `lib, p, n, dst, s0 -> s`. Absorb the 32 bytes at `p` (`c1`,
//!   `c2` as two LE elements), sample `r`; `z = mem[dst]`; `s := s + z (c1 + c2) + r (c1 + r c2)`;
//!   `mem[dst] := r`; `dst -= 32`; `p += 32`.
//! - `d1`: degree-1 sumcheck rounds. Inputs as `ml`. Absorb the 16 bytes at `p` (`c0`), sample
//!   `r`; `s := c0 + r s`; `mem[dst] := r`; `dst -= 32`; `p += 16`.

use super::{
    FRAME,
    FS,
    M128,
    ST_BLEN,
    ST_MODE,
    ST_SBUF,
    ST_SIDX,
    stk::{
        Stk,
        Word,
        word_from_bytes,
    },
};

/// The Phase B frame words: plan, `32 n`, `psip`, `rbase`.
const PF: u128 = FRAME;
/// A Merkle root.
const ROOT: u128 = 26;

/// The byte-swap mask of `period` bits: bytes alternate between kept and dropped every
/// `period / 8` bytes, starting with kept at the most significant byte.
pub(crate) fn mask(period: usize) -> Word {
    word_from_bytes(|i| {
        if (8 * (31 - i)) % (2 * period) < period {
            0xFF
        } else {
            0
        }
    })
}

/// `x -> x` with the bytes of each 16-byte half reversed, on the top slot. The masks are the
/// slots `m8..m64`, or immediates when `inline`.
pub(crate) fn rev16(g: &mut Stk, inline: bool) {
    let m = |g: &mut Stk, k: usize| {
        if inline {
            g.p_word(&mask(k));
        } else {
            g.d(&format!("m{k}"));
        }
    };
    for k in [8, 16, 32, 64] {
        g.dup1();
        g.p(k as u128);
        g.op("SHR");
        m(g, k);
        g.op("AND");
        g.swap(1);
        m(g, k);
        g.op("AND");
        g.p(k as u128);
        g.op("SHL");
        g.op("OR");
    }
}

/// The four byte-swap masks in the slots `m8..m64`: a `DUP` is 1 byte, a `PUSH32` is 33.
pub(crate) fn push_masks(g: &mut Stk) {
    for k in [8, 16, 32, 64] {
        g.p_word(&mask(k));
        g.n(&format!("m{k}"));
    }
}

/// `16 << 248`: the `u64_le(16)` sample index byte.
fn sidx16() -> Word {
    word_from_bytes(|i| if i == 0 { 16 } else { 0 })
}

/// The generic entry: `bp` = the end of `B`, after `u64_le(sidx)` if the last operation was a
/// sample.
fn entry(g: &mut Stk) {
    g.p(ST_BLEN);
    g.op("MLOAD");
    g.p(FS + 1);
    g.op("ADD");
    g.n("bp");
    g.p(ST_MODE);
    g.op("MLOAD");
    g.pji("OBSMODE");
    g.p(ST_SIDX);
    g.op("MLOAD");
    g.p(248);
    g.op("SHL");
    g.d("bp");
    g.op("MSTORE");
    g.p(8);
    g.d("bp");
    g.op("ADD");
    g.set("bp");
    g.label("OBSMODE");
}

/// Absorbs the first `nb` bytes at `p`, hashes and keeps the digest `d` in place of `bp`.
fn first_absorb(g: &mut Stk, nb: u128) {
    g.d("p");
    g.op("CALLDATALOAD");
    g.d("bp");
    g.op("MSTORE");
    g.p(nb);
    g.d("bp");
    g.op("ADD");
    g.set("bp");
    g.p(FS);
    g.d("bp");
    g.op("SUB");
    g.p(FS);
    g.op("KECCAK256");
    g.n("d");
    g.swap(1);
    g.popn(1);
}

/// Loop head: refill state from `d`, then `r` = the first sampled lane.
fn sample_r(g: &mut Stk) {
    g.d("d");
    g.p(FS + 1);
    g.op("MSTORE");
    g.d("d");
    g.p(ST_SBUF);
    g.op("MSTORE");
    g.p_word(&sidx16());
    g.p(FS + 33);
    g.op("MSTORE");
    rev16(g, false);
    g.p(128);
    g.op("SHR");
    g.n("r");
}

/// `[.. w]` -> `[.. lo hi]`: the low and high 128-bit halves of the top, named.
fn split(g: &mut Stk, lo: &str, hi: &str) {
    g.d("w");
    g.p(M128);
    g.op("AND");
    g.n(lo);
    g.swap(1);
    g.p(128);
    g.op("SHR");
    g.n(hi);
}

/// Absorbs the next `nb` bytes at `p` and hashes the pending input, or exits after the last
/// round; the exit leaves the challenger state in memory.
fn next_round(g: &mut Stk, nb: u128, keep: usize) {
    g.p(1);
    g.d("n");
    g.op("SUB");
    g.set("n");
    g.d("n");
    g.op("ISZERO");
    g.pji("EXIT");
    g.d("p");
    g.op("CALLDATALOAD");
    g.p(FS + 41);
    g.op("MSTORE");
    g.p(41 + nb);
    g.p(FS);
    g.op("KECCAK256");
    g.n("d");
    g.pj("LOOP");
    g.label("EXIT");
    g.p(32);
    g.p(ST_BLEN);
    g.op("MSTORE");
    g.p(16);
    g.p(ST_SIDX);
    g.op("MSTORE");
    g.p(0);
    g.p(ST_MODE);
    g.op("MSTORE");
    let pop = g.st.len() - keep;
    g.popn(pop);
}

/// `sc` when `math`, else `tr`.
pub(crate) fn sc(header: &str, math: bool) -> String {
    let names: &[&str] = if math {
        &["s", "dst", "n", "p", "lib"]
    } else {
        &["dst", "n", "p"]
    };
    let mut g = Stk::new(names);
    g.line(header);
    g.line(".mark begin");
    push_masks(&mut g);
    entry(&mut g);
    first_absorb(&mut g, 32);
    g.label("LOOP");
    sample_r(&mut g);
    g.d("r");
    g.d("dst");
    g.op("MSTORE");
    if math {
        g.d("p");
        g.op("CALLDATALOAD");
        rev16(&mut g, false);
        g.n("w");
        split(&mut g, "c1", "c0");
        g.call("lib", "RET1", |g| {
            g.d("r");
            g.d("s");
            g.d("c1");
            g.op("XOR");
        });
        g.popn(1);
        g.n("p1");
        g.call("lib", "RET2", |g| {
            g.d("r");
            g.d("p1");
            g.d("c1");
            g.op("XOR");
        });
        g.popn(1);
        g.d("c0");
        g.op("XOR");
        g.set("s");
        g.popn(3);
    }
    g.popn(1);
    g.p(32);
    g.d("p");
    g.op("ADD");
    g.set("p");
    g.p(32);
    g.d("dst");
    g.op("ADD");
    g.set("dst");
    next_round(&mut g, 32, usize::from(math));
    g.line(".mark end");
    g.text()
}

/// `ml` when `layer`, else `d1`.
pub(crate) fn gkr(header: &str, layer: bool) -> String {
    let nb = if layer { 32 } else { 16 };
    let mut g = Stk::new(&["s", "dst", "n", "p", "lib"]);
    g.line(header);
    g.line(".mark begin");
    push_masks(&mut g);
    entry(&mut g);
    first_absorb(&mut g, nb);
    g.label("LOOP");
    sample_r(&mut g);
    if layer {
        g.d("dst");
        g.op("MLOAD");
        g.n("z");
    }
    g.d("r");
    g.d("dst");
    g.op("MSTORE");
    g.d("p");
    g.op("CALLDATALOAD");
    rev16(&mut g, false);
    g.n("w");
    if layer {
        split(&mut g, "e2", "e1");
        g.call("lib", "RET1", |g| {
            g.d("z");
            g.d("e1");
            g.d("e2");
            g.op("XOR");
        });
        g.popn(1);
        g.n("x1");
        g.call("lib", "RET2", |g| {
            g.d("r");
            g.d("e2");
        });
        g.popn(1);
        g.n("x2");
        g.call("lib", "RET3", |g| {
            g.d("r");
            g.d("e1");
            g.d("x2");
            g.op("XOR");
        });
        g.popn(1);
        g.d("x1");
        g.op("XOR");
        g.d("s");
        g.op("XOR");
        g.set("s");
        g.popn(5);
    } else {
        g.p(128);
        g.op("SHR");
        g.n("c0");
        g.call("lib", "RET1", |g| {
            g.d("r");
            g.d("s");
        });
        g.popn(1);
        g.d("c0");
        g.op("XOR");
        g.set("s");
        g.popn(1);
    }
    g.popn(1);
    g.p(32);
    g.d("dst");
    g.op("SUB");
    g.set("dst");
    g.p(nb);
    g.d("p");
    g.op("ADD");
    g.set("p");
    next_round(&mut g, nb, 1);
    g.line(".mark end");
    g.text()
}

/// `bp += n; p += n`.
fn adv(g: &mut Stk, n: u128) {
    g.p(n);
    g.d("bp");
    g.op("ADD");
    g.set("bp");
    g.p(n);
    g.d("p");
    g.op("ADD");
    g.set("p");
}

/// Skips to `skip` unless flag `bit` of `f` is set.
fn unless_flag(g: &mut Stk, bit: u128, skip: &str) {
    g.d("f");
    g.p(bit);
    g.op("AND");
    g.op("ISZERO");
    g.pji(skip);
}

pub(crate) fn pb(header: &str) -> String {
    let mut g = Stk::new(&["s", "p", "lib", "n", "psip", "plan"]);
    g.line(header);
    g.line(".mark begin");
    g.p(PF);
    g.op("MSTORE");
    g.d("n");
    g.p(5);
    g.op("SHL");
    g.dup1();
    g.p(PF + 32);
    g.op("MSTORE");
    g.d("psip");
    g.op("ADD");
    g.p(96);
    g.op("ADD");
    g.p(PF + 96);
    g.op("MSTORE");
    g.d("psip");
    g.p(PF + 64);
    g.op("MSTORE");
    g.popn(2);
    push_masks(&mut g);
    entry(&mut g);
    g.p(0);
    g.n("jj");
    g.label("ROUND");
    // c = LE(16 bytes at p); absorb them.
    g.d("p");
    g.op("CALLDATALOAD");
    g.dup1();
    g.d("bp");
    g.op("MSTORE");
    rev16(&mut g, false);
    g.p(128);
    g.op("SHR");
    g.n("c");
    adv(&mut g, 16);
    g.p(PF);
    g.op("MLOAD");
    g.d("jj");
    g.p(5);
    g.op("SHR");
    g.op("BYTE");
    g.n("f");
    unless_flag(&mut g, 1, "NOF1");
    g.d("p");
    g.op("CALLDATALOAD");
    g.d("bp");
    g.op("MSTORE");
    adv(&mut g, ROOT);
    g.label("NOF1");
    unless_flag(&mut g, 2, "NOF2");
    g.p(2048);
    g.d("p");
    g.d("bp");
    g.op("CALLDATACOPY");
    adv(&mut g, 2048);
    g.label("NOF2");
    unless_flag(&mut g, 4, "NOF4");
    g.d("p");
    g.op("CALLDATALOAD");
    g.p_word(&word_from_bytes(|i| if i < 5 { 0xFF } else { 0 }));
    g.op("AND");
    g.d("bp");
    g.op("MSTORE");
    g.p(8);
    g.d("bp");
    g.op("ADD");
    g.set("bp");
    g.p(5);
    g.d("p");
    g.op("ADD");
    g.set("p");
    g.label("NOF4");
    // [.. c f] -> [.. c gb gr]
    g.d("f");
    g.p(3);
    g.op("SHR");
    g.n("gb");
    g.swap(1);
    g.p(2);
    g.op("SHR");
    g.p(1);
    g.op("AND");
    g.n("gr");
    g.p(FS);
    g.d("bp");
    g.op("SUB");
    g.p(FS);
    g.op("KECCAK256");
    g.n("d");
    g.d("gr");
    g.op("ISZERO");
    g.pji("GRINDED");
    // x = bswap32(first 4 bytes of d); the low gb bits of x must be zero.
    g.d("d");
    g.p(224);
    g.op("SHR");
    for k in [8, 16] {
        g.dup1();
        g.p(k);
        g.op("SHR");
        g.d(&format!("m{k}"));
        g.op("AND");
        g.swap(1);
        g.d(&format!("m{k}"));
        g.op("AND");
        g.p(k);
        g.op("SHL");
        g.op("OR");
    }
    g.p(1);
    g.d("gb");
    g.op("SHL");
    g.p(1);
    g.swap(1);
    g.op("SUB");
    g.op("AND");
    g.pji("FAILG");
    g.label("GRINDED");
    g.d("d");
    g.d("gr");
    g.p(5);
    g.op("SHL");
    g.op("SHL");
    g.p(128);
    g.op("SHR");
    rev16(&mut g, false);
    g.n("r");
    g.d("r");
    g.p(PF + 96);
    g.op("MLOAD");
    g.d("jj");
    g.op("ADD");
    g.op("MSTORE");
    g.d("d");
    g.p(FS + 1);
    g.op("MSTORE");
    g.d("d");
    g.p(ST_SBUF);
    g.op("MSTORE");
    g.d("gr");
    g.p(2);
    g.op("SHL");
    g.p(16);
    g.op("ADD");
    g.dup1();
    g.p(ST_SIDX);
    g.op("MSTORE");
    g.p(248);
    g.op("SHL");
    g.p(FS + 33);
    g.op("MSTORE");
    g.p(FS + 41);
    g.set("bp");
    g.d("r");
    g.p(PF + 64);
    g.op("MLOAD");
    g.d("jj");
    g.op("ADD");
    g.op("MLOAD");
    g.op("XOR");
    g.n("t");
    // Drop r, d, gr, gb: [.. c t].
    for _ in 0..4 {
        g.swap(1);
        g.popn(1);
    }
    g.call_top2("lib", "RET1");
    g.popn(1);
    g.d("s");
    g.op("XOR");
    g.set("s");
    g.p(32);
    g.d("jj");
    g.op("ADD");
    g.set("jj");
    g.d("jj");
    g.p(PF + 32);
    g.op("MLOAD");
    g.op("SUB");
    g.pji("ROUND");
    g.p(32);
    g.p(ST_BLEN);
    g.op("MSTORE");
    g.p(0);
    g.p(ST_MODE);
    g.op("MSTORE");
    g.popn(8);
    g.p(0);
    g.n("status");
    g.pj("EXIT");
    g.label("FAILG");
    // Status j + 1, s := 0.
    g.p(1);
    g.d("jj");
    g.p(5);
    g.op("SHR");
    g.op("ADD");
    let below = g.st.len() - 1;
    g.swap(below);
    g.popn(below);
    g.p(0);
    g.swap(1);
    g.n("status");
    g.st[0] = "s".to_string();
    g.label("EXIT");
    g.line(".mark end");
    g.text()
}
