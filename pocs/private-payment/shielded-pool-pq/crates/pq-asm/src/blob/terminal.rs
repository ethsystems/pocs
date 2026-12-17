//! The batched terminal check, one blob per number of GM tables.
//!
//! Embedded as `verbatim_1i_1o(hex, lib) -> status` (0 accept, 1 the check fails). Descriptor
//! words at `FRAME`: 0 `O_TERM` (calldata of the 128 terminal elements), 1 `O_TSC` (calldata of
//! the 7 terminal round pairs), 2 `RHO`, 3 `RHO1` (7 words, scratch), 4 `CF` (64 words, scratch),
//! 5 `IDX` (query indices), 6 `Q`, 7 `NFOLD`, 8 `POSL` (positions of the level values), 9 `VALL`
//! (the values), 10 `&gamma_t`, 11 `&SUMB`, 12 `&r[NFOLD]`, 13 `gm`. It folds the 128 terminal
//! elements with `rho_0..rho_6` (`CF`), forms `T = sum_k gamma_t^k y_k + gamma_t^q s_{D0}` and `E`
//! likewise with `eq(rho', x_k)` and the eq of the Phase B point, runs 7 sumcheck rounds on `T`,
//! then checks `T = C(rho') E(rho')`. At least one query, and every query index is present in
//! `POSL`.

use super::{
    M128,
    fold::rd,
    rounds::{
        push_masks,
        rev16,
    },
    stk::Stk,
};

/// Pushes `GM(x >> b)` for the live slot `x`.
fn gm_shr(g: &mut Stk, ntab: u128, b: u128) {
    for t in 0..ntab {
        g.d("x");
        if 8 * t + b > 0 {
            g.p(8 * t + b);
            g.op("SHR");
        }
        g.p(255);
        g.op("AND");
        g.p(5);
        g.op("SHL");
        rd(g, 13);
        g.op("ADD");
        if t > 0 {
            g.p(8192 * t);
            g.op("ADD");
        }
        g.op("MLOAD");
        if t > 0 {
            g.op("XOR");
        }
    }
}

/// Loads `rho_b`.
fn rho(g: &mut Stk, b: u128) {
    rd(g, 2);
    g.p(32 * b);
    g.op("ADD");
    g.op("MLOAD");
}

/// `[.. w]` -> `[.. c1 c0]`, the low and high halves of the byte-reversed word at calldata
/// descriptor word `k` plus `off` (from the slot named `off` when given).
fn load_pair(g: &mut Stk, k: u128, off: Option<&str>, b: u128) {
    if let Some(off) = off {
        g.d(off);
        rd(g, k);
        g.op("ADD");
    } else {
        rd(g, k);
        g.p(32 * b);
        g.op("ADD");
    }
    g.op("CALLDATALOAD");
    rev16(g, false);
    g.n("w");
    g.d("w");
    g.p(M128);
    g.op("AND");
    g.n("c1");
    g.swap(1);
    g.p(128);
    g.op("SHR");
    g.n("c0");
}

pub(crate) fn terminal(header: &str) -> String {
    let ntab = super::GM_TABLES;
    let mut g = Stk::new(&["lib"]);
    g.line(header);
    g.line(".mark begin");
    // CF[j] = c0 + rho_0 c1 for the 64 pairs.
    push_masks(&mut g);
    rd(&mut g, 2);
    g.op("MLOAD");
    g.n("rho0");
    g.p(0);
    g.n("j32");
    g.label("S1");
    load_pair(&mut g, 0, Some("j32"), 0);
    g.call("lib", "R1", |g| {
        g.d("rho0");
        g.d("c1");
    });
    g.popn(1);
    g.d("c0");
    g.op("XOR");
    g.d("j32");
    rd(&mut g, 4);
    g.op("ADD");
    g.op("MSTORE");
    g.popn(2);
    g.p(32);
    g.d("j32");
    g.op("ADD");
    g.set("j32");
    g.d("j32");
    g.p(2048);
    g.op("SUB");
    g.pji("S1");
    g.popn(6);
    // Fold with rho_1..rho_6.
    for b in 1..7u128 {
        let n32 = (128 >> (b + 1)) * 32;
        g.p(0);
        g.n("j32");
        g.label(&format!("S2_{b}"));
        g.call("lib", &format!("R2_{b}"), |g| {
            rho(g, b);
            g.d("j32");
            g.p(1);
            g.op("SHL");
            rd(g, 4);
            g.op("ADD");
            g.p(32);
            g.op("ADD");
            g.op("MLOAD");
        });
        g.popn(1);
        g.d("j32");
        g.p(1);
        g.op("SHL");
        rd(&mut g, 4);
        g.op("ADD");
        g.op("MLOAD");
        g.op("XOR");
        g.d("j32");
        rd(&mut g, 4);
        g.op("ADD");
        g.op("MSTORE");
        g.p(32);
        g.d("j32");
        g.op("ADD");
        g.set("j32");
        g.d("j32");
        g.p(n32);
        g.op("SUB");
        g.pji(&format!("S2_{b}"));
        g.popn(1);
    }
    // RHO1[b] = 1 + rho_b.
    for b in 0..7 {
        rho(&mut g, b);
        g.p(1);
        g.op("XOR");
        rd(&mut g, 3);
        g.p(32 * b);
        g.op("ADD");
        g.op("MSTORE");
    }
    // The queries.
    g.p(1);
    g.n("pw");
    g.p(0);
    g.n("tsum");
    g.p(0);
    g.n("esum");
    g.p(0);
    g.n("k32");
    g.label("QL");
    rd(&mut g, 5);
    g.d("k32");
    g.op("ADD");
    g.op("MLOAD");
    rd(&mut g, 7);
    g.op("SHR");
    g.n("x");
    rd(&mut g, 3);
    g.op("MLOAD");
    gm_shr(&mut g, ntab, 0);
    g.op("XOR");
    g.n("e");
    for b in 1..7 {
        g.call("lib", &format!("RQ{b}"), |g| {
            g.d("e");
            rd(g, 3);
            g.p(32 * b);
            g.op("ADD");
            g.op("MLOAD");
            gm_shr(g, ntab, b);
            g.op("XOR");
        });
        g.popn(1);
        g.set("e");
    }
    g.p(0);
    g.n("kk");
    g.label("SC");
    g.d("x");
    rd(&mut g, 8);
    g.d("kk");
    g.op("ADD");
    g.op("MLOAD");
    g.op("SUB");
    g.op("ISZERO");
    g.pji("FOUND");
    g.p(32);
    g.d("kk");
    g.op("ADD");
    g.set("kk");
    g.pj("SC");
    g.label("FOUND");
    rd(&mut g, 9);
    g.d("kk");
    g.op("ADD");
    g.op("MLOAD");
    g.n("y");
    g.d("k32");
    g.pji("NZ");
    g.d("y");
    g.set("tsum");
    g.d("e");
    g.set("esum");
    g.pj("QEND");
    g.label("NZ");
    g.call("lib", "RY", |g| {
        g.d("pw");
        g.d("y");
    });
    g.popn(1);
    g.d("tsum");
    g.op("XOR");
    g.set("tsum");
    g.call("lib", "RE", |g| {
        g.d("pw");
        g.d("e");
    });
    g.popn(1);
    g.d("esum");
    g.op("XOR");
    g.set("esum");
    g.label("QEND");
    g.popn(4);
    g.call("lib", "RW", |g| {
        g.d("pw");
        rd(g, 10);
        g.op("MLOAD");
    });
    g.popn(1);
    g.set("pw");
    g.p(32);
    g.d("k32");
    g.op("ADD");
    g.set("k32");
    g.d("k32");
    rd(&mut g, 6);
    g.p(5);
    g.op("SHL");
    g.op("SUB");
    g.pji("QL");
    g.popn(1);
    g.call("lib", "RS", |g| {
        g.d("pw");
        rd(g, 11);
        g.op("MLOAD");
    });
    g.popn(1);
    g.d("tsum");
    g.op("XOR");
    g.set("tsum");
    for b in 0..7 {
        g.call("lib", &format!("RX{b}"), |g| {
            rho(g, b);
            rd(g, 12);
            g.p(32 * b);
            g.op("ADD");
            g.op("MLOAD");
            g.p(1);
            g.op("XOR");
        });
        g.popn(1);
        g.p(1);
        g.op("XOR");
        if b == 0 {
            g.n("eb");
        } else {
            g.n("xb");
            g.call("lib", &format!("RB{b}"), |g| {
                g.d("eb");
                g.d("xb");
            });
            g.popn(1);
            g.set("eb");
            g.popn(1);
        }
    }
    g.call("lib", "RZ", |g| {
        g.d("pw");
        g.d("eb");
    });
    g.popn(1);
    g.d("esum");
    g.op("XOR");
    g.set("esum");
    g.popn(1);
    push_masks(&mut g);
    for b in 0..7 {
        load_pair(&mut g, 1, None, b);
        g.call("lib", &format!("RT{b}"), |g| {
            rho(g, b);
            g.d("tsum");
            g.d("c1");
            g.op("XOR");
        });
        g.popn(1);
        g.n("p1");
        g.call("lib", &format!("RU{b}"), |g| {
            rho(g, b);
            g.d("p1");
            g.d("c1");
            g.op("XOR");
        });
        g.popn(1);
        g.d("c0");
        g.op("XOR");
        g.set("tsum");
        g.popn(3);
    }
    g.popn(4);
    g.call("lib", "RF", |g| {
        rd(g, 4);
        g.op("MLOAD");
        g.d("esum");
    });
    g.popn(1);
    g.d("tsum");
    g.op("XOR");
    g.op("ISZERO");
    g.op("ISZERO");
    g.n("status");
    for _ in 0..4 {
        g.swap(1);
        g.popn(1);
    }
    g.line(".mark end");
    g.text()
}
