//! The routines' reference check: every generated blob runs on a stack machine (`evm`) against
//! the primitives of the Rust verifier (`Ghash128b`, `HasherChallenger<KeccakFs>`, the sumcheck
//! and MLE-check round proofs, the capped multiproof, the leaf hash, the Gao–Mateer points), on
//! seeded inputs. The challenger state each routine leaves behind must continue exactly like the
//! reference challenger.

mod evm;

use std::{
    collections::BTreeSet,
    iter::successors,
};

use binius_field::{
    Field,
    Ghash128b as B128,
};
use binius_iop::pcs::{
    merkle::{
        leaf_digest,
        multiproof_cap,
        node_digest,
    },
    query::Points,
};
use binius_ip::{
    mlecheck,
    sumcheck::{
        RoundCoeffs,
        RoundProof,
    },
};
use binius_transcript::{
    Buf,
    BufMut,
    fiat_shamir::{
        Challenger,
        HasherChallenger,
        sample_grind_bits,
    },
};
use digest::Output;
use evm::{
    Evm,
    Word,
};
use pq_asm::Blob;
use pq_keccak_suite::{
    Keccak26Leaf,
    Keccak26Suite,
    KeccakFs,
};
use sha3::{
    Digest,
    Keccak256,
};

/// The fold blob's arity and the GM tables of the fold and terminal blobs (`D0 = 20`).
const ARITY: usize = 4;
const NTAB: usize = 4;

/// The fixed memory addresses the routines share (`pq-yulgen` asserts the same). `NODE` holds
/// the Merkle node tag byte 0x01, which the caller writes, then the two children.
const NODE: usize = 0x80;
const FRAME: usize = 0xC0;
const ST_BLEN: usize = 0x2C0;
const ST_SIDX: usize = 0x2E0;
const ST_MODE: usize = 0x300;
const ST_SBUF: usize = 0x320;
const S2T: usize = 0x540;
const FS: usize = 0x640;
/// Where the tests put the GM tables (8192 bytes each).
const GM: usize = 0x10000;

type Ch = HasherChallenger<KeccakFs>;

/// splitmix64: seeded, deterministic inputs.
struct Rng(u64);

impl Rng {
    fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn u128(&mut self) -> u128 {
        u128::from(self.u64()) << 64 | u128::from(self.u64())
    }

    fn below(&mut self, n: usize) -> usize {
        (self.u64() % n as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.u64() as u8).collect()
    }

    /// A field element, an edge value one time in two.
    fn elem(&mut self) -> u128 {
        match self.below(8) {
            0 => 0,
            1 => 1,
            2 => u128::MAX,
            3 => 1 << 127,
            _ => self.u128(),
        }
    }
}

fn w(x: u128) -> Word {
    Word::new(x)
}

fn wu(x: usize) -> Word {
    Word::new(x as u128)
}

fn mul(a: u128, b: u128) -> u128 {
    u128::from(B128::new(a) * B128::new(b))
}

fn le(b: &[u8]) -> u128 {
    u128::from_le_bytes(b[..16].try_into().expect("16 bytes"))
}

/// The word whose halves are the two little-endian 16-byte lanes of `d`.
fn rev16(d: &[u8]) -> Word {
    Word {
        hi: le(&d[..16]),
        lo: le(&d[16..32]),
    }
}

fn k256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// A body ready to run, with the product subroutine at address 0 when it calls one.
struct Routine {
    code: Vec<u8>,
    start: usize,
}

impl Routine {
    fn new(blob: Blob, lib: bool) -> Self {
        let mut code = if lib { Blob::Lib.body() } else { Vec::new() };
        let start = code.len();
        code.extend(blob.body());
        Self { code, start }
    }

    fn run(&self, evm: &mut Evm) {
        evm.run(&self.code, self.start, self.code.len());
    }
}

fn observe(ch: &mut Ch, bytes: &[u8]) {
    ch.observer().put_slice(bytes);
}

fn sample16(ch: &mut Ch) -> [u8; 16] {
    let mut b = [0u8; 16];
    ch.sampler().copy_to_slice(&mut b);
    b
}

fn sample(ch: &mut Ch) -> B128 {
    B128::new(le(&sample16(ch)))
}

/// A challenger state on both sides: the reference challenger, and what the routines hold (the
/// pending input `b` after the tag byte; in sampler mode `b` is the digest and `sidx` the bytes
/// of it already sampled).
struct State {
    ch: Ch,
    b: Vec<u8>,
    sampling: bool,
    sidx: usize,
}

impl State {
    /// Kind 0: fresh (sampler at index 0); 1: observer with pending bytes; 2, 3: sampler at
    /// index 16, 32.
    fn new(rng: &mut Rng, kind: usize) -> Self {
        let d0 = k256(&[&[2]]);
        let mut s = Self {
            ch: Ch::default(),
            b: d0.to_vec(),
            sampling: true,
            sidx: 0,
        };
        if kind == 0 {
            return s;
        }
        let n = rng.below(64);
        let x = rng.bytes(n);
        observe(&mut s.ch, &x);
        s.b = [&d0[..], &0u64.to_le_bytes(), &x].concat();
        s.sampling = false;
        if kind == 1 {
            return s;
        }
        let d = k256(&[&[2], &s.b]);
        for k in 0..kind - 1 {
            assert_eq!(sample16(&mut s.ch), d[16 * k..16 * k + 16]);
        }
        s.b = d.to_vec();
        s.sampling = true;
        s.sidx = 16 * (kind - 1);
        s
    }

    /// The state in the round loops' memory image: tag and pending input at `FS`, then `ST_*`.
    fn store(&self, evm: &mut Evm) {
        evm.mem_mut(FS, 1)[0] = 2;
        evm.mem_mut(FS + 1, self.b.len()).copy_from_slice(&self.b);
        evm.mstore(ST_BLEN, wu(self.b.len()));
        evm.mstore(ST_MODE, w(u128::from(!self.sampling)));
        evm.mstore(ST_SIDX, wu(self.sidx));
        if self.sampling {
            evm.mem_mut(ST_SBUF, 32).copy_from_slice(&self.b);
        }
    }
}

/// Asserts that the state `(b, sampling, sidx)` continues like `ch`: the unread rest of the
/// digest, then one observation and one sample.
fn assert_continues(ch: &mut Ch, b: &[u8], sampling: bool, sidx: usize, rng: &mut Rng) {
    let mut sidx = sidx;
    if sampling {
        assert_eq!(b.len(), 32);
        if sidx < 32 {
            let mut rest = vec![0u8; 32 - sidx];
            ch.sampler().copy_to_slice(&mut rest);
            assert_eq!(rest, b[sidx..]);
            sidx = 32;
        }
    }
    let x = rng.bytes(16);
    observe(ch, &x);
    let want = if sampling {
        k256(&[&[2], b, &(sidx as u64).to_le_bytes(), &x])
    } else {
        k256(&[&[2], b, &x])
    };
    assert_eq!(sample16(ch), want[..16]);
}

/// [`assert_continues`] on the round loops' memory image.
fn assert_rounds_state(evm: &mut Evm, ch: &mut Ch, rng: &mut Rng) {
    let blen = evm.mload(ST_BLEN).offset();
    let sampling = evm.mload(ST_MODE) == Word::default();
    let sidx = evm.mload(ST_SIDX).offset();
    assert_eq!(evm.mem_mut(FS, 1)[0], 2);
    let b = evm.mem_mut(FS + 1, blen).to_vec();
    if sampling {
        assert_eq!(b, evm.mem_mut(ST_SBUF, 32));
    }
    assert_continues(ch, &b, sampling, sidx, rng);
}

/// The pattern pairs (the edge pairs of [`schedule_pairs`] among them), the operand-class unions,
/// 3,000 random and 500 sparse-times-dense pairs.
fn product_pairs() -> Vec<(u128, u128)> {
    let mut rng = Rng(1);
    let m = u128::MAX;
    let cls: Vec<u128> = (0..5)
        .map(|k| (k..128).step_by(5).fold(0, |a, p| a | 1 << p))
        .collect();
    let mut pats = vec![
        0,
        1,
        2,
        m,
        1 << 127,
        1 << 127 | 1,
        0x87,
        1 << 64,
        (1 << 64) - 1,
        m ^ 1,
        0x8000_0000_0000_0000,
        0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA,
        0x5555_5555_5555_5555_5555_5555_5555_5555,
    ];
    pats.extend(&cls);
    pats.extend(cls.iter().map(|c| m ^ c));
    let mut out: Vec<(u128, u128)> = pats
        .iter()
        .flat_map(|&a| pats.iter().map(move |&b| (a, b)))
        .collect();
    let pw = [0, 1, 63, 64, 126, 127];
    out.extend(
        pw.iter()
            .flat_map(|&i| pw.iter().map(move |&j| (1u128 << i, 1u128 << j))),
    );
    for i in 0..5 {
        for j in 0..5 {
            for k in 0..5 {
                out.push((cls[i] | cls[j], cls[k]));
            }
        }
    }
    assert_eq!(out.len(), 690);
    out.extend((0..3000).map(|_| (rng.u128(), rng.u128())));
    out.extend((0..500).map(|_| {
        (
            rng.u128() & rng.u128() & rng.u128(),
            rng.u128() | rng.u128() | rng.u128(),
        )
    }));
    out
}

#[test]
fn gf128mul_matches_ghash128b() {
    let r = Routine::new(Blob::Gf128Mul, false);
    let pairs = product_pairs();
    assert_eq!(pairs.len(), 4190);
    for (p, q) in pairs {
        let mut evm = Evm {
            stack: vec![w(q), w(p)],
            ..Evm::default()
        };
        r.run(&mut evm);
        assert_eq!(evm.stack, [w(q), w(mul(p, q))], "{p:#x} * {q:#x}");
    }
}

/// The GHASH product bit by bit: the carry-less 255-bit product, then each set bit `i >= 128`
/// cleared by XORing `(x^128 + x^7 + x^2 + x + 1) << (i - 128)`, from the top bit down.
fn bitwise_mul(a: u128, b: u128) -> u128 {
    let shl = |v: u128, s: u32| (v.checked_shr(128 - s).unwrap_or(0), v << s);
    let (mut hi, mut lo) = (0u128, 0u128);
    for i in (0..128).filter(|&i| b >> i & 1 == 1) {
        let (h, l) = shl(a, i);
        (hi, lo) = (hi ^ h, lo ^ l);
    }
    for s in (0..127).rev() {
        if hi >> s & 1 == 1 {
            let (h, l) = shl(0x87, s);
            (hi, lo) = (hi ^ h ^ 1 << s, lo ^ l);
        }
    }
    lo
}

/// The schedule check's pairs: every pair of 0, 1, 2^128 − 1, 2^127 and the five operand-class
/// masks (bits `p = k mod 5`), then 3,000 random pairs.
fn schedule_pairs() -> Vec<(u128, u128)> {
    let mut edges = vec![0, 1, u128::MAX, 1 << 127];
    edges.extend((0..5).map(|k| (k..128).step_by(5).fold(0u128, |a, p| a | 1 << p)));
    let mut rng = Rng(11);
    let mut out: Vec<(u128, u128)> = edges
        .iter()
        .flat_map(|&a| edges.iter().map(move |&b| (a, b)))
        .collect();
    out.extend((0..3000).map(|_| (rng.u128(), rng.u128())));
    out
}

/// The product schedule, run on the stack machine, agrees with the bit-by-bit product.
#[test]
fn gf128mul_schedule_matches_the_bitwise_product() {
    let r = Routine::new(Blob::Gf128Mul, false);
    let pairs = schedule_pairs();
    assert_eq!(pairs.len(), 3081);
    for (a, b) in pairs {
        let mut evm = Evm {
            stack: vec![w(b), w(a)],
            ..Evm::default()
        };
        r.run(&mut evm);
        assert_eq!(evm.stack, [w(b), w(bitwise_mul(a, b))], "{a:#x} * {b:#x}");
    }
}

#[test]
fn lib_returns_the_product_under_q() {
    let mut code = Blob::Lib.body();
    let ret = code.len();
    code.push(0x5B);
    for (p, q) in product_pairs() {
        let mut evm = Evm {
            stack: vec![wu(ret), w(q), w(p)],
            ..Evm::default()
        };
        evm.run(&code, 0, ret);
        assert_eq!(evm.stack, [w(mul(p, q)), w(q)], "{p:#x} * {q:#x}");
    }
}

#[test]
fn dot_products_match_the_field_sum() {
    let mut rng = Rng(2);
    for calldata in [true, false] {
        let r = Routine::new(if calldata { Blob::DotCd } else { Blob::DotMem }, false);
        for _ in 0..300 {
            let n = 1 + rng.below(40);
            let a: Vec<u128> = (0..n).map(|_| rng.elem()).collect();
            let b: Vec<u128> = (0..n).map(|_| rng.elem()).collect();
            let mut evm = Evm::default();
            let pb = 0x1000;
            let pa = if calldata {
                let pa = rng.below(64);
                evm.calldata = rng.bytes(pa);
                evm.calldata.extend(a.iter().flat_map(|x| x.to_be_bytes()));
                evm.calldata.extend(rng.bytes(32));
                pa
            } else {
                for (i, &x) in a.iter().enumerate() {
                    evm.mstore(0x4000 + 32 * i, w(x));
                }
                0x4000
            };
            for (i, &y) in b.iter().enumerate() {
                evm.mstore(pb + 32 * i, w(y));
            }
            evm.stack = vec![wu(pa), wu(pb), wu(n)];
            r.run(&mut evm);
            let want = a.iter().zip(&b).fold(0, |s, (&x, &y)| s ^ mul(x, y));
            assert_eq!(evm.stack, [w(want)], "n = {n}");
        }
    }
}

/// The round update of a round loop.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Round {
    /// Degree-2 sumcheck, 32 bytes `c0 || c1` per round.
    Sumcheck,
    /// No arithmetic, 32 bytes per round.
    Transcript,
    /// MLE-check at the point read from `dst`, 32 bytes `c1 || c2` per round, `dst` descending.
    MleCheck,
    /// Degree-1 sumcheck, 16 bytes `c0` per round, `dst` descending.
    Degree1,
}

fn check_rounds(blob: Blob, round: Round, seed: u64) {
    let r = Routine::new(blob, round != Round::Transcript);
    let mut rng = Rng(seed);
    let nb = if round == Round::Degree1 { 16 } else { 32 };
    let down = matches!(round, Round::MleCheck | Round::Degree1);
    for case in 0..200 {
        let mut st = State::new(&mut rng, case % 4);
        let n = 1 + rng.below(12);
        let p = rng.below(64);
        let mut evm = Evm {
            calldata: rng.bytes(p + nb * n + 32),
            ..Evm::default()
        };
        let dst = if down { 0x3000 + 32 * n } else { 0x3000 };
        let slot = |j: usize| if down { dst - 32 * j } else { dst + 32 * j };
        let z: Vec<u128> = (0..n).map(|_| rng.elem()).collect();
        for (j, &zj) in z.iter().enumerate() {
            evm.mstore(slot(j), w(zj));
        }
        st.store(&mut evm);
        let s0 = rng.elem();
        evm.stack = if round == Round::Transcript {
            vec![wu(dst), wu(n), wu(p)]
        } else {
            vec![w(s0), wu(dst), wu(n), wu(p), w(0)]
        };
        r.run(&mut evm);
        let mut s = B128::new(s0);
        for (j, &zj) in z.iter().enumerate() {
            let msg = evm.calldata[p + nb * j..][..nb].to_vec();
            observe(&mut st.ch, &msg);
            let rj = sample(&mut st.ch);
            let c = RoundCoeffs(msg.chunks(16).map(|c| B128::new(le(c))).collect());
            s = match round {
                Round::Sumcheck | Round::Degree1 => {
                    RoundProof(c).recover(s).evaluate(&rj)
                }
                Round::MleCheck => mlecheck::RoundProof(c)
                    .recover(s, B128::new(zj))
                    .evaluate(&rj),
                Round::Transcript => s,
            };
            assert_eq!(evm.mload(slot(j)), w(rj.into()), "case {case}, round {j}");
        }
        let want = if round == Round::Transcript {
            vec![]
        } else {
            vec![w(s.into())]
        };
        assert_eq!(evm.stack, want, "case {case}");
        assert_rounds_state(&mut evm, &mut st.ch, &mut rng);
    }
}

#[test]
fn rounds_sc_matches_the_sumcheck_round_proof() {
    check_rounds(Blob::RoundsSc, Round::Sumcheck, 3);
}

#[test]
fn rounds_tr_matches_the_challenger() {
    check_rounds(Blob::RoundsTr, Round::Transcript, 4);
}

#[test]
fn rounds_ml_matches_the_mlecheck_round_proof() {
    check_rounds(Blob::RoundsMl, Round::MleCheck, 5);
}

#[test]
fn rounds_d1_matches_the_degree_1_round_proof() {
    check_rounds(Blob::RoundsD1, Round::Degree1, 6);
}

#[test]
fn rounds_pb_matches_phase_b() {
    let r = Routine::new(Blob::RoundsPb, true);
    let mut rng = Rng(7);
    let (mut accepted, mut rejected) = (0, 0);
    for case in 0..300 {
        let mut st = State::new(&mut rng, case % 4);
        let n = 1 + rng.below(10);
        let mut plan: Vec<u8> = (0..n)
            .map(|_| rng.below(8) as u8 | (rng.below(7) as u8) << 3)
            .collect();
        let fail_at = if case % 3 == 0 {
            plan.iter().position(|f| f & 4 != 0 && f >> 3 != 0)
        } else {
            None
        };
        // A failing round grinds at a width of the profile (13 to 26 bits at D0 = 20); finding a
        // passing nonce at those widths would take 2^13 trials and more per round.
        if let Some(j) = fail_at {
            plan[j] = plan[j] & 7 | ((13 + rng.below(14)) as u8) << 3;
        }
        // Some passing rounds grind at the profile's lowest widths, 13 to 17 bits.
        if case % 10 == 1
            && let Some(j) = plan.iter().position(|f| f & 4 != 0)
        {
            plan[j] = plan[j] & 7 | ((13 + rng.below(5)) as u8) << 3;
        }
        let p = rng.below(64);
        let mut cd = rng.bytes(p);
        let psip = 0x3000;
        let alpha: Vec<u128> = (0..n).map(|_| rng.elem()).collect();
        let s0 = rng.elem();
        let mut s = B128::new(s0);
        let mut rs = Vec::new();
        let mut failed = None;
        for (j, &f) in plan.iter().enumerate() {
            let coeff = rng.bytes(16);
            cd.extend(&coeff);
            observe(&mut st.ch, &coeff);
            for (flag, len) in [(1, 26), (2, 2048)] {
                if f & flag != 0 {
                    let msg = rng.bytes(len);
                    cd.extend(&msg);
                    observe(&mut st.ch, &msg);
                }
            }
            if f & 4 != 0 {
                let bits = usize::from(f >> 3);
                let nonce = loop {
                    let nonce = rng.u64() & ((1 << 40) - 1);
                    let mut trial = st.ch.clone();
                    observe(&mut trial, &nonce.to_le_bytes());
                    let ok = sample_grind_bits(trial.sampler(), bits) == 0;
                    if ok != (fail_at == Some(j)) {
                        break nonce;
                    }
                };
                cd.extend(&nonce.to_le_bytes()[..5]);
                observe(&mut st.ch, &nonce.to_le_bytes());
                if sample_grind_bits(st.ch.sampler(), bits) != 0 {
                    failed = Some(j);
                    break;
                }
            }
            let rj = sample(&mut st.ch);
            s = mlecheck::RoundProof(RoundCoeffs(vec![B128::new(le(&coeff))]))
                .recover(s, B128::new(alpha[j]))
                .evaluate(&rj);
            rs.push(rj);
        }
        assert_eq!(failed, fail_at);
        cd.extend(rng.bytes(32));
        let mut evm = Evm {
            calldata: cd,
            ..Evm::default()
        };
        st.store(&mut evm);
        for (j, &a) in alpha.iter().enumerate() {
            evm.mstore(psip + 32 * j, w(a));
        }
        let mut plan_word = [0u8; 32];
        plan_word[..n].copy_from_slice(&plan);
        evm.stack = vec![
            w(s0),
            wu(p),
            w(0),
            wu(n),
            wu(psip),
            Word::from_be(&plan_word),
        ];
        r.run(&mut evm);
        match failed {
            Some(j) => {
                assert_eq!(evm.stack, [w(0), wu(j + 1)], "case {case}");
                rejected += 1;
            }
            None => {
                assert_eq!(evm.stack, [w(s.into()), w(0)], "case {case}");
                let rbase = psip + 32 * n + 96;
                for (j, &rj) in rs.iter().enumerate() {
                    assert_eq!(evm.mload(rbase + 32 * j), w(rj.into()), "case {case}");
                }
                assert_rounds_state(&mut evm, &mut st.ch, &mut rng);
                accepted += 1;
            }
        }
    }
    assert!(accepted > 150 && rejected > 50, "{accepted} {rejected}");
}

#[test]
fn walk_matches_the_capped_multiproof() {
    let r = Routine::new(Blob::Walk, false);
    let mut rng = Rng(8);
    let digest = |b: &[u8]| {
        let mut d = Output::<Keccak26Leaf>::default();
        d.copy_from_slice(&b[..26]);
        d
    };
    let (ia, da, capb, mpb) = (0x4000, 0x6000, 0x8000, 0xA000);
    for case in 0..300 {
        let s = 1 + rng.below(16);
        let log_cap = rng.below(5);
        let depth = s + log_cap;
        let m = 1 + rng.below(40.min(1 << depth));
        let mut set = BTreeSet::new();
        while set.len() < m {
            set.insert(rng.below(1 << depth));
        }
        let idx: Vec<usize> = set.into_iter().collect();
        // 26 digest bytes and 6 bytes the walk must ignore.
        let leaves: Vec<Vec<u8>> = (0..m).map(|_| rng.bytes(32)).collect();
        let mut stream = Vec::new();
        let caps = multiproof_cap(
            &idx,
            depth,
            log_cap,
            leaves.iter().map(|l| digest(l)),
            |_, _| {
                let d = rng.bytes(26);
                stream.extend(&d);
                digest(&d)
            },
            node_digest::<Keccak26Suite>,
        );
        let mut cap = rng.bytes(26 << log_cap);
        for (k, node) in &caps {
            cap[26 * k..26 * k + 26].copy_from_slice(node);
        }
        let sp = rng.below(64);
        let prefix = rng.bytes(sp);
        let walk = |stream: &[u8], leaves: &[Vec<u8>], cap: &[u8], send: usize| {
            let mut evm = Evm {
                calldata: [&prefix[..], stream, &[0x5A; 32]].concat(),
                ..Evm::default()
            };
            for (k, (&i, leaf)) in idx.iter().zip(leaves).enumerate() {
                evm.mstore(ia + 32 * k, wu(i));
                evm.mem_mut(da + 32 * k, 32).copy_from_slice(leaf);
            }
            evm.mem_mut(capb, cap.len()).copy_from_slice(cap);
            evm.mem_mut(NODE, 1)[0] = 1;
            evm.stack = [mpb, send, sp, capb, s, m, da, ia].map(wu).to_vec();
            r.run(&mut evm);
            evm.stack
        };
        let send = sp + stream.len();
        assert_eq!(walk(&stream, &leaves, &cap, send), [w(0)], "case {case}");
        assert_eq!(
            walk(&stream, &leaves, &cap, send + 26),
            [w(1)],
            "case {case}"
        );
        if !stream.is_empty() {
            assert_eq!(
                walk(&stream, &leaves, &cap, send - 26),
                [w(1)],
                "case {case}"
            );
            let mut bad = stream.clone();
            bad[rng.below(stream.len())] ^= 1 << rng.below(8);
            assert_eq!(walk(&bad, &leaves, &cap, send), [w(2)], "case {case}");
        }
        let k = rng.below(m);
        let mut bad = leaves.clone();
        bad[k][rng.below(26)] ^= 1 << rng.below(8);
        assert_eq!(walk(&stream, &bad, &cap, send), [w(2)], "case {case}");
        let mut tail = leaves.clone();
        tail[k][26 + rng.below(6)] ^= 1 << rng.below(8);
        assert_eq!(walk(&stream, &tail, &cap, send), [w(0)], "case {case}");
        let c = caps[rng.below(caps.len())].0;
        let mut bad = cap.clone();
        bad[26 * c + rng.below(26)] ^= 1 << rng.below(8);
        assert_eq!(walk(&stream, &leaves, &bad, send), [w(2)], "case {case}");
    }
}

/// The GM tables of `ntab` bytes (`table_b[v] = S(v << 8b)`) and `S(2t)` for `t < 8`.
fn gm_memory(points: &Points, ntab: usize) -> Evm {
    let mut evm = Evm::default();
    for b in 0..ntab {
        for v in 0..256 {
            evm.mstore(GM + 8192 * b + 32 * v, w(points.s(v << (8 * b)).into()));
        }
    }
    for t in 0..8 {
        evm.mstore(S2T + 32 * t, w(points.s(2 * t).into()));
    }
    evm
}

/// The Rust verifier's coset fold: layer `l`, pair `i` has twiddle `S(c << (a − l)) + S(2i)`,
/// `f' = f0 + (t + hint)(f0 + f1)`, and the result is rescaled by `Π (1 + r)`.
fn fold_coset(
    points: &Points,
    coset: usize,
    mut v: Vec<B128>,
    hints: &[B128],
    r: &[B128],
) -> B128 {
    let arity = hints.len();
    for (layer, &hint) in hints.iter().enumerate() {
        let base = points.s(coset << (arity - layer));
        for i in 0..1usize << (arity - 1 - layer) {
            let twiddle = base + points.s(2 * i);
            let (f0, f1) = (v[2 * i], v[2 * i + 1]);
            v[i] = f0 + (twiddle + hint) * (f0 + f1);
        }
    }
    v[0] * r.iter().map(|&r| B128::ONE + r).product::<B128>()
}

#[test]
fn fold_blobs_match_the_verifier_fold() {
    let points = Points::new(32);
    let mut rng = Rng(9);
    let (pos_k, pos_prev, val_prev, dg, val_k, hint0, rbase) =
        (0x4000, 0x5000, 0x6000, 0x7000, 0x8000, 0x9000, 0x9800);
    let (a, ntab) = (ARITY, NTAB);
    let r = Routine::new(Blob::Fold, true);
    let base = gm_memory(&points, ntab);
    for case in 0..100 {
        let m = 1 + rng.below(12);
        let mut set = BTreeSet::new();
        while set.len() < m {
            set.insert(rng.below(1 << (8 * ntab - a)));
        }
        let xs: Vec<usize> = set.into_iter().collect();
        let (mut prev, mut sent, mut cosets) = (Vec::new(), Vec::new(), Vec::new());
        for &x in &xs {
            let vals: Vec<u128> = (0..1 << a).map(|_| rng.elem()).collect();
            for (o, &v) in vals.iter().enumerate() {
                if rng.below(2) == 0 {
                    prev.push((x << a | o, v));
                } else {
                    sent.push(v);
                }
            }
            cosets.push(vals);
        }
        let hints: Vec<u128> = (0..a).map(|_| rng.elem()).collect();
        let rs: Vec<u128> = (0..a).map(|_| rng.elem()).collect();
        let sp = rng.below(64);
        let mut evm = Evm {
            mem: base.mem.clone(),
            calldata: rng.bytes(sp),
            ..Evm::default()
        };
        evm.calldata
            .extend(sent.iter().flat_map(|v| v.to_be_bytes()));
        evm.calldata.extend(rng.bytes(32));
        for (i, &x) in xs.iter().enumerate() {
            evm.mstore(pos_k + 32 * i, wu(x));
        }
        for (q, &(pos, v)) in prev.iter().enumerate() {
            evm.mstore(pos_prev + 32 * q, wu(pos));
            evm.mstore(val_prev + 32 * q, w(v));
        }
        evm.mstore(pos_prev + 32 * prev.len(), w(rng.u128()));
        for l in 0..a {
            evm.mstore(hint0 + 32 * l, w(hints[l]));
            evm.mstore(rbase + 32 * l, w(rs[l]));
        }
        let frame = [
            32 * m,
            pos_k,
            pos_prev,
            val_prev,
            prev.len(),
            sp,
            dg,
            val_k,
            hint0,
            rbase,
            GM,
        ];
        for (k, &v) in frame.iter().enumerate() {
            evm.mstore(FRAME + 32 * k, wu(v));
        }
        evm.stack = vec![w(0)];
        r.run(&mut evm);
        assert!(evm.stack.is_empty(), "fold a{a} t{ntab}, case {case}");
        let to_b = |v: &[u128]| v.iter().map(|&x| B128::new(x)).collect::<Vec<_>>();
        for (i, (&x, vals)) in xs.iter().zip(&cosets).enumerate() {
            let want = fold_coset(&points, x, to_b(vals), &to_b(&hints), &to_b(&rs));
            assert_eq!(
                evm.mload(val_k + 32 * i),
                w(want.into()),
                "fold a{a} t{ntab}, case {case}, coset {i}"
            );
            let mut leaf = [0u8; 32];
            leaf[..26].copy_from_slice(&leaf_digest::<Keccak26Suite>(&to_b(vals)));
            assert_eq!(
                evm.mem_mut(dg + 32 * i, 32),
                leaf,
                "fold a{a} t{ntab}, case {case}, coset {i}"
            );
        }
    }
}

#[test]
fn terminal_blobs_match_the_verifier_terminal_check() {
    let points = Points::new(32);
    let mut rng = Rng(10);
    let (rho_a, rho1_a, cf_a, idx_a, posl_a, vall_a, gamma_a, sumb_a, r_a) = (
        0x3000, 0x3100, 0x3200, 0x4000, 0x5000, 0x6000, 0x7000, 0x7020, 0x7040,
    );
    let ntab = NTAB;
    let r = Routine::new(Blob::Terminal, true);
    let base = gm_memory(&points, ntab);
    for case in 0..100 {
        let q = 1 + rng.below(48);
        let nfold = rng.below(9);
        let mut idx: Vec<usize> = Vec::new();
        for k in 0..q {
            let i = if k > 0 && rng.below(4) == 0 {
                idx[rng.below(k)]
            } else {
                rng.below(1 << (8 * ntab))
            };
            idx.push(i);
        }
        let x: Vec<usize> = idx.iter().map(|i| i >> nfold).collect();
        let posl: Vec<usize> = x
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let vall: Vec<u128> = posl.iter().map(|_| rng.elem()).collect();
        let y: Vec<B128> = x
            .iter()
            .map(|xk| B128::new(vall[posl.binary_search(xk).expect("present")]))
            .collect();
        let mut el = |n: usize| (0..n).map(|_| B128::new(rng.elem())).collect::<Vec<_>>();
        let terminal = el(128);
        let rho = el(7);
        let mut tsc = el(14);
        let r_final = el(7);
        let (gamma, sumb) = (B128::new(rng.elem()), B128::new(rng.elem()));
        let gp: Vec<B128> = successors(Some(B128::ONE), |&p| Some(p * gamma))
            .take(q + 1)
            .collect();
        let kernel = x
            .iter()
            .zip(&gp)
            .map(|(&xk, &pw)| {
                pw * (0..7)
                    .map(|b| B128::ONE + rho[b] + points.s(xk >> b))
                    .product::<B128>()
            })
            .sum::<B128>()
            + gp[q]
                * rho
                    .iter()
                    .zip(&r_final)
                    .map(|(&rb, &r)| B128::ONE + rb * (B128::ONE + r))
                    .product::<B128>();
        let mut folded = terminal.clone();
        for &rb in &rho {
            folded = folded.chunks(2).map(|c| c[0] + rb * c[1]).collect();
        }
        let reference = |tsc: &[B128]| {
            let mut t =
                y.iter().zip(&gp).map(|(&y, &p)| y * p).sum::<B128>() + gp[q] * sumb;
            for (b, &rb) in rho.iter().enumerate() {
                t = RoundProof(RoundCoeffs(tsc[2 * b..2 * b + 2].to_vec()))
                    .recover(t)
                    .evaluate(&rb);
            }
            t
        };
        if case % 2 == 0 {
            // The constant term shifts the last round's value one for one.
            let shift = reference(&tsc) + folded[0] * kernel;
            tsc[12] += shift;
        }
        let status = u128::from(reference(&tsc) != folded[0] * kernel);
        assert_eq!(status, (case % 2) as u128);

        let o_term = rng.below(64);
        let mut evm = Evm {
            mem: base.mem.clone(),
            calldata: rng.bytes(o_term),
            ..Evm::default()
        };
        let o_tsc = o_term + 128 * 16;
        for e in terminal.iter().chain(&tsc) {
            evm.calldata.extend(u128::from(*e).to_le_bytes());
        }
        evm.calldata.extend(rng.bytes(32));
        for b in 0..7 {
            evm.mstore(rho_a + 32 * b, w(rho[b].into()));
            evm.mstore(r_a + 32 * b, w(r_final[b].into()));
        }
        for (k, &i) in idx.iter().enumerate() {
            evm.mstore(idx_a + 32 * k, wu(i));
        }
        for (k, (&p, &v)) in posl.iter().zip(&vall).enumerate() {
            evm.mstore(posl_a + 32 * k, wu(p));
            evm.mstore(vall_a + 32 * k, w(v));
        }
        evm.mstore(gamma_a, w(gamma.into()));
        evm.mstore(sumb_a, w(sumb.into()));
        let frame = [
            o_term, o_tsc, rho_a, rho1_a, cf_a, idx_a, q, nfold, posl_a, vall_a, gamma_a,
            sumb_a, r_a, GM,
        ];
        for (k, &v) in frame.iter().enumerate() {
            evm.mstore(FRAME + 32 * k, wu(v));
        }
        evm.stack = vec![w(0)];
        r.run(&mut evm);
        assert_eq!(evm.stack, [w(status)], "terminal t{ntab}, case {case}");
        assert_eq!(evm.mload(cf_a), w(folded[0].into()));
        for (b, &rb) in rho.iter().enumerate() {
            assert_eq!(evm.mload(rho1_a + 32 * b), w((B128::ONE + rb).into()));
        }
    }
}

#[test]
fn replay_t32_matches_the_challenger() {
    let r = Routine::new(Blob::ReplayT32, false);
    let mut rng = Rng(11);
    let (nat, fsb, z0) = (0x4000, 0x5000, 0x6000);
    for case in 0..1200 {
        let mut st = State::new(&mut rng, case % 4);
        let (n_obs, nsmp) = loop {
            let (o, s) = (rng.below(6), rng.below(6));
            if o + s > 0 {
                break (o, s);
            }
        };
        let rep = 1 + rng.below(4);
        let ob = 16 * n_obs;
        let cd0 = rng.below(64);
        let mut evm = Evm {
            calldata: rng.bytes(cd0 + rep * ob + 32),
            ..Evm::default()
        };
        evm.mem_mut(fsb, 1)[0] = 2;
        evm.mem_mut(fsb + 1, st.b.len()).copy_from_slice(&st.b);
        let idx = if st.sampling {
            evm.mstore(nat, rev16(&st.b));
            st.sidx
        } else {
            16 * rng.below(3)
        };
        evm.stack = [nat, fsb, idx, 1 + st.b.len(), cd0, z0, rep, nsmp, ob]
            .map(wu)
            .to_vec();
        r.run(&mut evm);

        let mut want = Vec::new();
        let mut cd = cd0;
        for _ in 0..rep {
            if ob > 0 {
                let msg = evm.calldata[cd..cd + ob].to_vec();
                observe(&mut st.ch, &msg);
                want.extend(msg.chunks(16).map(le));
                cd += ob;
            }
            for _ in 0..nsmp {
                want.push(sample(&mut st.ch).into());
            }
        }
        let [z, cd_out, len, idx_out] = evm.stack[..] else {
            panic!("case {case}: stack {:?}", evm.stack);
        };
        assert_eq!(
            (z, cd_out),
            (wu(z0 + 32 * want.len()), wu(cd)),
            "case {case}"
        );
        for (k, &v) in want.iter().enumerate() {
            assert_eq!(evm.mload(z0 + 32 * k), w(v), "case {case}, slot {k}");
        }
        let len = len.offset();
        assert_eq!(evm.mem_mut(fsb, 1)[0], 2);
        let b = evm.mem_mut(fsb + 1, len - 1).to_vec();
        let sampling = len == 33;
        if sampling {
            assert_eq!(evm.mload(nat), rev16(&b), "case {case}");
        }
        assert_continues(&mut st.ch, &b, sampling, idx_out.offset(), &mut rng);
    }
}
