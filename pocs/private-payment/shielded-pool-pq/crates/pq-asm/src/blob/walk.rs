//! The sorted stack multiproof walk, embedded with `verbatim_8i_1o`.
//!
//! Inputs (first Yul argument on top): `ia, da, m, s, capb, sp, send, mpb -> status`. `ia` is the
//! memory address of the `m` sorted distinct leaf indices (32-byte words), `da` of their `m` leaf
//! digests (left-aligned 26 bytes); `s` is the number of levels to climb; `capb` is the cap
//! address (26-byte entries); `sp, send` is the calldata range of the sibling stream; `mpb` is the
//! memory address of the stack (2 words per entry; the first entry is a sentinel, so it needs
//! `2 + 2m` words). The 11-word frame at `FRAME` holds the spilled arguments and derived values.
//! At least one leaf. Status 0 accepts; 1: the sibling count is not `(send - sp) / 26`; 2: a
//! climbed node differs from its cap entry.
//!
//! `NODE` holds the tag byte 0x01 followed by room for 52 bytes. Digests are left-aligned in a
//! word; the hash input is `tag ‖ L (26 B) ‖ R (26 B)`, with `L` written first so that `R`
//! overwrites its 6 tail bytes, and the 6 tail bytes of `R` lie past the hashed range, so no
//! digest is masked inside the loop.
//!
//! Leaf `k` climbs `min(s, h_k)` levels, `h_k = 255 - clz(i_k xor i_{k+1})`; at the last level it
//! parks `(level, node)` on the stack or, at level `s`, is compared with the cap. A leaf pops the
//! stack at the level of its top entry when that is below its own end. The siblings consumed are
//! counted from the indices first, so no bound is tested inside the loop.

use super::{
    FRAME,
    NODE,
    stk::Stk,
};

const NODE1: u128 = NODE + 1;
const NODE27: u128 = NODE + 27;
const FR: [&str; 11] = [
    "IA", "DA", "M", "S", "CAPB", "SP", "SEND", "MPB", "PE", "DD", "STB",
];

/// The frame address of `name`.
fn fa(name: &str) -> u128 {
    let i = FR
        .iter()
        .position(|n| *n == name)
        .expect("a frame word name");
    FRAME + 32 * i as u128
}

/// Loads frame word `name`.
fn ld(g: &mut Stk, name: &str) {
    g.p(fa(name));
    g.op("MLOAD");
}

/// `h = 255 - clz(top)`.
fn height(g: &mut Stk) {
    g.op("XOR");
    g.op("CLZ");
    g.p(255);
    g.op("SUB");
    g.n("h");
}

/// `min(a, b)` with `b` the slot compared against: `((a < b) ? a ^ b : 0) ^ b`, branch free.
fn min(g: &mut Stk, a: &str, b: &str) {
    g.d(b);
    g.d(a);
    g.op("LT");
    g.p(0);
    g.op("SUB");
    g.d(b);
    g.d(a);
    g.op("XOR");
    g.op("AND");
    g.d(b);
    g.op("XOR");
}

/// The tail of a climb step: hash the node, shift the level mask, advance the siblings, loop.
fn tail(g: &mut Stk) {
    g.p(53);
    g.p(NODE);
    g.op("KECCAK256");
    g.set("cur");
    g.p(1);
    g.op("SHL");
    g.n("mask");
    g.upd("sp", 26, "ADD");
    g.d("mask");
    g.d("endmask");
    g.op("SUB");
    g.ji_dup("Aloop", "HOT");
    g.pj("AFTER");
}

/// A failure exit with `status`.
fn fail(g: &mut Stk, label: &str, status: u128) {
    g.label(label);
    let live = g.st.len();
    g.popn(live);
    g.p(status);
    g.n("status");
}

pub(crate) fn walk(header: &str) -> String {
    let mut g = Stk::new(&["mpb", "send", "sp", "capb", "s", "m", "da", "ia"]);
    g.line(header);
    g.line(".mark begin");
    for name in &FR[..8] {
        g.p(fa(name));
        g.op("MSTORE");
    }
    // pe = ia + 32 m; dd = da - ia; the sentinel; the stack base.
    ld(&mut g, "M");
    g.p(5);
    g.op("SHL");
    ld(&mut g, "IA");
    g.op("ADD");
    g.p(fa("PE"));
    g.op("MSTORE");
    ld(&mut g, "IA");
    ld(&mut g, "DA");
    g.op("SUB");
    g.p(fa("DD"));
    g.op("MSTORE");
    g.p(64);
    ld(&mut g, "MPB");
    g.op("ADD");
    g.p(fa("STB"));
    g.op("MSTORE");
    g.p(0);
    g.op("NOT");
    ld(&mut g, "MPB");
    g.op("MSTORE");

    // The sibling count: need = s + sum over adjacent pairs of (h < s ? h - 1 : s).
    ld(&mut g, "S");
    g.n("need");
    ld(&mut g, "IA");
    g.n("p");
    g.p(32);
    ld(&mut g, "PE");
    g.op("SUB");
    g.n("pl");
    g.label("L1");
    g.d("pl");
    g.d("p");
    g.op("LT");
    g.op("ISZERO");
    g.pji("DONE1");
    g.d("p");
    g.op("MLOAD");
    g.p(32);
    g.d("p");
    g.op("ADD");
    g.op("MLOAD");
    height(&mut g);
    ld(&mut g, "S");
    g.n("s");
    g.d("s");
    g.d("h");
    g.op("LT");
    g.pji("SMALL");
    g.d("s");
    g.d("need");
    g.op("ADD");
    g.set("need");
    g.pj("NEXT1");
    g.label("SMALL");
    g.p(1);
    g.d("h");
    g.op("SUB");
    g.d("need");
    g.op("ADD");
    g.set("need");
    g.label("NEXT1");
    g.popn(2);
    g.p(32);
    g.d("p");
    g.op("ADD");
    g.set("p");
    g.pj("L1");
    g.label("DONE1");
    g.p(26);
    g.d("need");
    g.op("MUL");
    ld(&mut g, "SP");
    ld(&mut g, "SEND");
    g.op("SUB");
    g.op("EQ");
    g.op("ISZERO");
    g.pji("FAIL1A");
    g.popn(3);

    // The persistent state.
    g.pc("ODD");
    g.n("Aodd");
    g.pc("HOT");
    g.n("Aloop");
    g.p(64);
    ld(&mut g, "MPB");
    g.op("ADD");
    g.n("st");
    ld(&mut g, "IA");
    g.n("pi");
    ld(&mut g, "SP");
    g.n("sp");

    g.label("LEAF");
    g.d("pi");
    g.op("MLOAD");
    g.n("i");
    ld(&mut g, "DD");
    g.d("pi");
    g.op("ADD");
    g.op("MLOAD");
    g.n("cur");
    g.p(32);
    g.d("pi");
    g.op("ADD");
    ld(&mut g, "PE");
    g.op("EQ");
    g.pji("LAST");
    g.p(32);
    g.d("pi");
    g.op("ADD");
    g.op("MLOAD");
    g.d("i");
    height(&mut g);
    ld(&mut g, "S");
    g.n("s");
    // top = h < s ? h : s
    min(&mut g, "h", "s");
    g.swap(2);
    g.popn(2);
    g.n("top");
    g.pj("TOPDONE");
    g.label("LAST");
    ld(&mut g, "S");
    g.n("top");
    g.label("TOPDONE");
    g.p(64);
    g.d("st");
    g.op("SUB");
    g.op("MLOAD");
    g.n("lm");
    g.p(1);
    g.n("mask");

    g.label("CLIMB");
    // ev = min(lm, top); endmask = 1 << ev
    min(&mut g, "lm", "top");
    g.p(1);
    g.swap(1);
    g.op("SHL");
    g.n("endmask");
    g.swap(1);
    g.d("mask");
    g.d("endmask");
    g.op("SUB");
    g.pji("HOT");
    g.pj("AFTER");

    g.label("HOT");
    g.d("i");
    g.d("mask");
    g.op("AND");
    g.ji_dup("Aodd", "ODD");
    g.d("cur");
    g.p(NODE1);
    g.op("MSTORE");
    g.d("sp");
    g.op("CALLDATALOAD");
    g.p(NODE27);
    g.op("MSTORE");
    tail(&mut g);
    g.label("ODD");
    g.d("sp");
    g.op("CALLDATALOAD");
    g.p(NODE1);
    g.op("MSTORE");
    g.d("cur");
    g.p(NODE27);
    g.op("MSTORE");
    tail(&mut g);

    g.label("AFTER");
    g.swap(1);
    g.popn(1);
    g.d("top");
    g.d("lm");
    g.op("LT");
    g.op("ISZERO");
    g.pji("DONE");
    // The pop step: cur := H(stack value, cur) at level lm.
    g.p(64);
    g.d("st");
    g.op("SUB");
    g.set("st");
    g.p(32);
    g.d("st");
    g.op("ADD");
    g.op("MLOAD");
    g.p(NODE1);
    g.op("MSTORE");
    g.d("cur");
    g.p(NODE27);
    g.op("MSTORE");
    g.p(53);
    g.p(NODE);
    g.op("KECCAK256");
    g.set("cur");
    g.p(1);
    g.op("SHL");
    g.n("mask");
    g.p(64);
    g.d("st");
    g.op("SUB");
    g.op("MLOAD");
    g.set("lm");
    g.pj("CLIMB");

    g.label("DONE");
    g.d("top");
    ld(&mut g, "S");
    g.op("EQ");
    g.op("ISZERO");
    g.pji("PUSHE");
    g.d("i");
    ld(&mut g, "S");
    g.op("SHR");
    g.p(26);
    g.op("MUL");
    ld(&mut g, "CAPB");
    g.op("ADD");
    g.op("MLOAD");
    g.d("cur");
    g.op("XOR");
    g.p(48);
    g.op("SHR");
    g.pji("FAIL2");
    g.pj("NEXT");
    g.label("PUSHE");
    g.d("top");
    g.d("st");
    g.op("MSTORE");
    g.d("cur");
    g.p(32);
    g.d("st");
    g.op("ADD");
    g.op("MSTORE");
    g.p(64);
    g.d("st");
    g.op("ADD");
    g.set("st");
    g.label("NEXT");
    g.popn(5);
    g.p(32);
    g.d("pi");
    g.op("ADD");
    g.set("pi");
    g.d("pi");
    ld(&mut g, "PE");
    g.op("EQ");
    g.op("ISZERO");
    g.pji("LEAF");
    g.d("st");
    ld(&mut g, "STB");
    g.op("EQ");
    g.op("ISZERO");
    g.pji("FAIL1B");
    g.popn(5);
    g.p(0);
    g.n("status");
    g.pj("EXIT");

    fail(&mut g, "FAIL2", 2);
    g.pj("EXIT");
    fail(&mut g, "FAIL1B", 1);
    g.pj("EXIT");
    fail(&mut g, "FAIL1A", 1);
    g.label("EXIT");
    assert!(g.st == ["status"], "{:?}", g.st);
    g.line(".mark end");
    g.text()
}
