//! The run-table replay interpreter of the front end, for a 32-byte `KeccakFs`.
//!
//! One call executes one run of the table: `rep` repetitions of "observe `n_obs` elements, sample
//! `n_smp` challenges". The Yul caller walks the table and places the statement block between
//! runs, so the blob is generic over runs. `verbatim_9i_4o`, first Yul argument on top:
//! `ob, nsmp, rep, z, cd, len, idx, fsb, nat -> z, cd, len, idx`.
//! - `ob`: observed bytes per repetition (`16 n_obs`); `nsmp`, `rep`: challenges per repetition
//!   and repetitions (`rep >= 1`).
//! - `z`: memory address of the next `z_dyn` slot (native elements, one per 32-byte slot).
//! - `cd`: calldata offset of the next observed element.
//! - `len`: length of `B` (tag 0x02 first); `len = SL = 33` means sampler mode, `B = 0x02 ‖ d`.
//! - `idx`: the sample index (a multiple of 16).
//! - `fsb`: address of `B`; `nat`: the last refill's digest lanes, byte-reversed per 16 bytes.
//!
//! Per repetition `n_obs + n_smp >= 1`; a repetition with `n_obs = 0` that starts in sampler mode
//! is valid. A switch from sampler to observer appends `u64_le(idx)`; a switch from observer to
//! sampler, or an exhausted digest, refills with `K256(0x02 ‖ x)`.

use super::{
    M128,
    rounds::rev16,
    stk::Stk,
};

/// `KeccakFs` output bytes.
const OUT: u128 = 32;
/// `B`'s length in sampler mode.
const SL: u128 = 1 + OUT;
/// 16-byte lanes per digest.
const LANES: u128 = OUT / 16;

/// `B`'s digest for `B[0..len]`, written to `B[1..]`; leaves `y`, reversed per lane, on the stack
/// and at `nat`; `len := SL`.
fn refill(g: &mut Stk) {
    g.d("len");
    g.d("fsb");
    g.op("KECCAK256");
    g.n("y");
    g.d("y");
    g.p(1);
    g.d("fsb");
    g.op("ADD");
    g.op("MSTORE");
    rev16(g, true);
    g.n("y");
    g.d("y");
    g.d("nat");
    g.op("MSTORE");
    g.p(SL);
    g.set("len");
}

/// Stores lane `i` of `y` at `z + 32 i`.
fn emit_lane(g: &mut Stk, i: u128) {
    g.d("y");
    if i.is_multiple_of(2) {
        g.p(128);
        g.op("SHR");
    } else {
        g.p(M128);
        g.op("AND");
    }
    g.d("z");
    if i > 0 {
        g.p(32 * i);
        g.op("ADD");
    }
    g.op("MSTORE");
}

/// Refill, store the first lane, drop `y`, `z += 32`.
fn refill_first_lane(g: &mut Stk) {
    refill(g);
    emit_lane(g, 0);
    g.popn(1);
    g.p(32);
    g.d("z");
    g.op("ADD");
    g.set("z");
}

/// `name := name - 1`.
fn dec(g: &mut Stk, name: &str) {
    g.p(1);
    g.d(name);
    g.op("SUB");
    g.set(name);
}

pub(crate) fn replay(header: &str) -> String {
    let base = ["nat", "fsb", "idx", "len", "cd", "z", "rep", "nsmp", "ob"];
    let with_pk: Vec<&str> = base.iter().copied().chain(["p", "k"]).collect();
    let mut g = Stk::new(&base);
    g.line(header);
    g.line(".mark begin");
    g.declare("LEADLANE", &with_pk);
    g.declare("FULL", &with_pk);
    g.pj("REP");

    // Out of line: a generic lane from nat (p < LANES) and a full digest of lanes (k >= LANES).
    g.label("LEADLANE");
    g.d("k");
    g.op("ISZERO");
    g.pji("END");
    g.d("p");
    g.p(1);
    g.op("SHR");
    g.p(5);
    g.op("SHL");
    g.d("nat");
    g.op("ADD");
    g.op("MLOAD");
    g.d("p");
    g.p(1);
    g.op("AND");
    g.p(1);
    g.op("SUB");
    g.p(7);
    g.op("SHL");
    g.op("SHR");
    g.p(M128);
    g.op("AND");
    g.d("z");
    g.op("MSTORE");
    g.p(32);
    g.d("z");
    g.op("ADD");
    g.set("z");
    g.p(1);
    g.d("p");
    g.op("ADD");
    g.set("p");
    dec(&mut g, "k");
    // k = 0 ends the run here: falling into MAINL with k = 0 would underflow k.
    g.d("k");
    g.pji("LEAD");
    g.pj("END");
    g.label("FULL");
    refill(&mut g);
    for i in 0..LANES {
        emit_lane(&mut g, i);
    }
    g.popn(1);
    g.p(32 * LANES);
    g.d("z");
    g.op("ADD");
    g.set("z");
    g.p(LANES);
    g.d("k");
    g.op("SUB");
    g.set("k");
    g.d("k");
    g.pji("MAINL");
    g.pj("END");

    g.label("REP");
    g.d("ob");
    g.op("ISZERO");
    g.pji("NOOBS");
    // Sampler -> observer: append u64_le(idx).
    g.p(SL);
    g.d("len");
    g.op("SUB");
    g.pji("OPENED");
    g.d("idx");
    g.p(248);
    g.op("SHL");
    g.p(SL);
    g.d("fsb");
    g.op("ADD");
    g.op("MSTORE");
    g.p(SL + 8);
    g.set("len");
    g.label("OPENED");
    g.d("ob");
    g.d("cd");
    g.d("len");
    g.d("fsb");
    g.op("ADD");
    g.op("CALLDATACOPY");
    g.d("ob");
    g.d("len");
    g.op("ADD");
    g.set("len");
    g.p(31);
    g.op("NOT");
    g.d("ob");
    g.op("AND");
    g.d("cd");
    g.op("ADD");
    g.n("e");
    g.d("e");
    g.d("cd");
    g.op("EQ");
    g.pji("WD");
    g.label("WL");
    g.d("cd");
    g.op("CALLDATALOAD");
    rev16(&mut g, true);
    g.n("x");
    g.d("x");
    g.p(128);
    g.op("SHR");
    g.d("z");
    g.op("MSTORE");
    g.d("x");
    g.p(M128);
    g.op("AND");
    g.p(32);
    g.d("z");
    g.op("ADD");
    g.op("MSTORE");
    g.p(64);
    g.d("z");
    g.op("ADD");
    g.set("z");
    g.p(32);
    g.d("cd");
    g.op("ADD");
    g.set("cd");
    g.popn(1);
    g.d("e");
    g.d("cd");
    g.op("LT");
    g.pji("WL");
    g.label("WD");
    g.popn(1);
    g.d("ob");
    g.p(16);
    g.op("AND");
    g.op("ISZERO");
    g.pji("NOHALF");
    g.d("cd");
    g.op("CALLDATALOAD");
    rev16(&mut g, true);
    g.p(128);
    g.op("SHR");
    g.d("z");
    g.op("MSTORE");
    g.p(32);
    g.d("z");
    g.op("ADD");
    g.set("z");
    g.p(16);
    g.d("cd");
    g.op("ADD");
    g.set("cd");
    g.label("NOHALF");
    // Observer mode now; the usual unit samples one challenge: refill, the first lane, done.
    g.d("nsmp");
    g.p(1);
    g.op("SUB");
    g.pji("NOOBS");
    refill_first_lane(&mut g);
    g.p(16);
    g.set("idx");
    g.pj("SMPD");
    g.label("NOOBS");
    g.d("nsmp");
    g.op("ISZERO");
    g.pji("SMPD");
    // p: the next unread lane of nat; LANES (nothing left) in observer mode.
    g.p(LANES);
    g.n("p");
    g.p(SL);
    g.d("len");
    g.op("SUB");
    g.pji("PSET");
    g.d("idx");
    g.p(4);
    g.op("SHR");
    g.set("p");
    g.label("PSET");
    g.d("nsmp");
    g.n("k");
    g.label("LEAD");
    g.d("p");
    g.p(LANES);
    g.op("SUB");
    g.pji("LEADLANE");
    g.label("MAINL");
    g.p(LANES);
    g.d("k");
    g.op("LT");
    g.op("ISZERO");
    g.pji("FULL");
    // 1 <= k < LANES: refill, the first lane, then the rest generically.
    refill_first_lane(&mut g);
    dec(&mut g, "k");
    g.p(1);
    g.set("p");
    g.d("k");
    g.pji("LEAD");
    g.label("END");
    g.p(SL);
    g.set("len");
    g.d("p");
    g.p(4);
    g.op("SHL");
    g.set("idx");
    g.popn(2);
    g.label("SMPD");
    dec(&mut g, "rep");
    g.d("rep");
    g.pji("REP");
    g.popn(3);
    g.swap(5);
    g.popn(1);
    g.swap(3);
    g.popn(1);
    g.swap(1);
    g.line(".mark end");
    g.text()
}
