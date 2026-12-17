//! The coset fold of an F-tree at arity `a = 4` with four GM tables (`D0 = 20`), unrolled over
//! the `2^a` values and the `a` layers.
//!
//! Embedded as `verbatim_1i_0o(hex, lib)`. The 16-word descriptor sits at `FRAME`:
//! 0 `m32` (32 · number of opened cosets), 1 `pos_k`, 2 `pos_prev`, 3 `val_prev`, 4 `pm` (count of
//! previous values), 5 `sp` (calldata of sent values), 6 `dg`, 7 `val_k`, 8 `hint0`, 9 `rbase`,
//! 10 `gm` (the tables, 8192 bytes each). Per opened coset `i` (leaf index `x = pos_k[i]`) it
//! rebuilds the `2^a` values (a value of the previous level when `pos_prev[qi] = x · 2^a + o`,
//! else 16 sent calldata bytes; `pos_prev[pm]` is a sentinel, so there is no bound test), hashes
//! them, folds them in `a` layers with
//! `w[t] := w[2t] + (br_l + s2t[t]) (w[2t] + w[2t+1])`, `br_l = GM(x << (a - l)) + hint[l]`,
//! and stores `val_k[i] = w[0] · prod_l (1 + r_l)`. The leaf digest is the top 26 bytes of the
//! hash. At least one coset is opened (`m32 >= 32`).

use super::{
    FRAME,
    LEAF,
    S2T,
    W,
    stk::Stk,
};

/// Loads descriptor word `k`.
pub(crate) fn rd(g: &mut Stk, k: u128) {
    g.p(FRAME + 32 * k);
    g.op("MLOAD");
}

pub(crate) fn fold(header: &str) -> String {
    let (a, ntab) = (4u128, super::GM_TABLES);
    let n = 1u128 << a;
    let mut g = Stk::new(&["lib"]);
    g.line(header);
    g.line(".mark begin");
    // The sentinel after the previous positions.
    g.p(0);
    g.op("NOT");
    rd(&mut g, 4);
    g.p(5);
    g.op("SHL");
    rd(&mut g, 2);
    g.op("ADD");
    g.op("MSTORE");
    // scale = prod_{l<a} (1 + r_l)
    rd(&mut g, 9);
    g.op("MLOAD");
    g.p(1);
    g.op("XOR");
    g.n("scale");
    for l in 1..a {
        g.call("lib", &format!("RETS{l}"), |g| {
            g.d("scale");
            rd(g, 9);
            g.p(32 * l);
            g.op("ADD");
            g.op("MLOAD");
            g.p(1);
            g.op("XOR");
        });
        g.popn(1);
        g.set("scale");
    }
    g.p(0);
    g.n("i32");
    rd(&mut g, 2);
    g.n("pp");
    rd(&mut g, 5);
    g.n("sp");
    rd(&mut g, 2);
    rd(&mut g, 3);
    g.op("SUB");
    g.n("dv");
    g.d("pp");
    g.op("MLOAD");
    g.n("nk");
    g.label("COSET");
    rd(&mut g, 1);
    g.d("i32");
    g.op("ADD");
    g.op("MLOAD");
    g.n("x");
    g.d("x");
    g.p(a);
    g.op("SHL");
    g.n("base");
    for o in 0..n {
        g.d("base");
        if o > 0 {
            g.p(o);
            g.op("ADD");
        }
        g.d("nk");
        g.op("EQ");
        g.pji(&format!("M{o}"));
        g.d("sp");
        g.op("CALLDATALOAD");
        g.p(128);
        g.op("SHR");
        g.n("v");
        g.p(16);
        g.d("sp");
        g.op("ADD");
        g.set("sp");
        g.pj(&format!("H{o}"));
        g.label(&format!("M{o}"));
        g.d("pp");
        g.d("dv");
        g.op("ADD");
        g.op("MLOAD");
        g.n("v");
        g.p(32);
        g.d("pp");
        g.op("ADD");
        g.set("pp");
        g.d("pp");
        g.op("MLOAD");
        g.set("nk");
        g.label(&format!("H{o}"));
        g.d("v");
        g.p(W + 32 * o);
        g.op("MSTORE");
        g.d("v");
        g.p(128);
        g.op("SHL");
        g.p(LEAF + 1 + 16 * o);
        g.op("MSTORE");
        g.popn(1);
    }
    // The leaf digest.
    g.p(1 + 16 * n);
    g.p(LEAF);
    g.op("KECCAK256");
    g.p(48);
    g.op("SHR");
    g.p(48);
    g.op("SHL");
    g.d("i32");
    rd(&mut g, 6);
    g.op("ADD");
    g.op("MSTORE");
    // The layers.
    for l in 0..a {
        g.d("x");
        g.p(a - l);
        g.op("SHL");
        g.n("nn");
        for b in 0..ntab {
            g.d("nn");
            if b > 0 {
                g.p(8 * b);
                g.op("SHR");
            }
            g.p(255);
            g.op("AND");
            g.p(5);
            g.op("SHL");
            rd(&mut g, 10);
            g.op("ADD");
            if b > 0 {
                g.p(8192 * b);
                g.op("ADD");
            }
            g.op("MLOAD");
            if b > 0 {
                g.op("XOR");
            }
        }
        g.swap(1);
        g.popn(1);
        rd(&mut g, 8);
        g.p(32 * l);
        g.op("ADD");
        g.op("MLOAD");
        g.op("XOR");
        g.n("br");
        for t in 0..1u128 << (a - 1 - l) {
            g.call("lib", &format!("RP{l}_{t}"), |g| {
                g.p(W + 64 * t);
                g.op("MLOAD");
                g.p(W + 64 * t + 32);
                g.op("MLOAD");
                g.op("XOR");
                g.d("br");
                if t > 0 {
                    g.p(S2T + 32 * t);
                    g.op("MLOAD");
                    g.op("XOR");
                }
            });
            g.popn(1);
            g.p(W + 64 * t);
            g.op("MLOAD");
            g.op("XOR");
            g.p(W + 32 * t);
            g.op("MSTORE");
        }
        g.popn(1);
    }
    g.call("lib", "RETV", |g| {
        g.d("scale");
        g.p(W);
        g.op("MLOAD");
    });
    g.popn(1);
    g.d("i32");
    rd(&mut g, 7);
    g.op("ADD");
    g.op("MSTORE");
    g.popn(2);
    g.p(32);
    g.d("i32");
    g.op("ADD");
    g.set("i32");
    g.d("i32");
    rd(&mut g, 0);
    g.op("SUB");
    g.pji("COSET");
    let live = g.st.len();
    g.popn(live);
    g.line(".mark end");
    g.text()
}
