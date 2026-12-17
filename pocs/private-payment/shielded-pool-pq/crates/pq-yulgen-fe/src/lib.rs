//! Yul emitter for the front end of the EVM verifier: the decode, the transcript replay and
//! check 3a.
//!
//! [`FrontEnd::new`] builds the production front end from a validated `pq_calldata::VkCore` and
//! the VK digest, its calldata sections from `pq-calldata`'s layout. Compile the Yul with
//! `pq_yulgen::compile_runtime`.
//!
//! [`FrontEnd::yul_functions`] returns Yul `function` definitions for a standalone Yul object
//! (which allows `verbatim`):
//!
//! - `fe_replay()`: transcript rows 0–7 (vk_digest, statement, T0 root, the inner channel run
//!   table of rows 4–5 building z_dyn, T1 root, the outer IronSpartan
//!   ZK MLE-check, o-batching). It initialises the challenger, never reverts, and leaves the
//!   challenger state in memory for transcript row 8 onwards.
//! - `fe_check_3a()`: check 3a. The verifier orders it after the whole replay (including every
//!   proof-of-work site), so it calls it after the opening's rows.
//! - Derivations at the Phase-A point `a`, each taking a pointer to `a` as native elements in
//!   32-byte slots, `a_0` first: `fe_pi_transparent(a)` = eq(q′, a[..ℓπ]), the trace claim's
//!   transparent factor, and `fe_libra_eval(a)` = a_0 · libra_eval(r_x, a[3..3 + m_n], a[1..3]),
//!   the mask claim's.
//!
//! Field elements in memory are native: the u128 whose bit i is the coefficient of x^i, one per
//! 32-byte slot. The interface values that later steps consume sit at the addresses of
//! [`Layout`].

use pq_asm::Blob;
use pq_calldata::{
    DIGEST_LEN,
    Run,
    VkCore,
    check_code,
};

/// The GF(2^128) product blob ([`Blob::Gf128Mul`]), stack `[Q P] -> [Q c]`, followed by `SWAP1
/// POP`, so that `verbatim_2i_1o` sees `[Q P] -> [c]`. Operands must be < 2^128.
pub fn gf_mul_verbatim() -> String {
    Blob::Gf128Mul.hex() + "9050"
}

/// The revert code of a verifier check ID (`pq_calldata::check_code`), as a Yul literal.
fn code_literal(id: &str) -> String {
    let code = check_code(id).expect("a verifier check ID");
    format!("0x{:08x}", u32::from_be_bytes(code))
}

/// The highest memory address the front end may use, its challenger buffer B included. Memory
/// expansion to 1 MiB costs about 2.2M gas, so no accepted VK comes near it.
const MEM_LIMIT: u64 = 1 << 20;
/// The largest calldata offset the front end may compute.
const CALLDATA_LIMIT: u64 = 1 << 24;

/// A VK or memory base the front end cannot serve. `pq_calldata::VkCore` checks every other rule
/// the front end relies on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FeError {
    /// The replay runs at least one outer round.
    #[error("ℓM is 0")]
    LM,
    /// The mask's Libra evaluation folds at least one variable (`m_n = n_g − 2`).
    #[error("n_g is below 3")]
    NG,
    /// A calldata offset above [`CALLDATA_LIMIT`] or a memory address above [`MEM_LIMIT`].
    #[error("a calldata offset or memory address is above its limit")]
    TooLarge,
    /// The front end's words would sit in solc's scratch and free-memory words.
    #[error("the memory base is below 0x80")]
    MemBase,
}

/// Memory addresses of the front-end state. Every value is a native element in a 32-byte slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub fs_len: u32,
    pub fs_idx: u32,
    /// The last refill's digest lanes, byte-reversed per 16 bytes (1 slot).
    /// Valid only inside the replay loops, which refill through their inline code.
    pub fs_nat: u32,
    pub scratch: u32,
    /// a·b − c − eval (3a holds iff 0). Must not be reused before `fe_check_3a`.
    pub residual: u32,
    /// The recovered MLE-check value minus α·mask_eval_out.
    pub eval: u32,
    /// The trace claim's value t.
    pub t: u32,
    /// The precommit claim s_pre = precommit_claim.
    pub s_pre: u32,
    /// The private claim s_wit = private_claim.
    pub s_wit: u32,
    /// The mask claim mask_eval_out.
    pub mask_out: u32,
    pub k_c: u32,
    pub p: u32,
    /// o_0, o_1 at `o`, `o + 32`.
    pub o: u32,
    pub batched: u32,
    pub alpha: u32,
    /// a, b, c at `abc`, `+32`, `+64`.
    pub abc: u32,
    /// τ (ℓM slots), then r_x (ℓM slots, the round challenges reversed).
    pub tau: u32,
    pub r_x: u32,
    /// q′ (ℓπ slots), q′_i = the M8 challenge ℓπ − 1 − i.
    pub q_prime: u32,
    /// libra_eval scratch, ℓM slots.
    pub libra: u32,
    pub z_dyn: u32,
    /// The challenger's pending bytes B (tag 0x02 first). It grows with the longest observation
    /// between two samples, so it must be the highest region in use.
    pub fs_buf: u32,
    /// The first address above B at its longest (and one word of slack): the front end touches no
    /// memory at or above it.
    pub end: u32,
}

/// Calldata offsets of the front-end sections M1..M6 of Part M (SPEC.md Proof body).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sections {
    pub m1: u32,
    pub m2: u32,
    /// M3 and M4 (the run table's observed elements).
    pub m3: u32,
    pub m5: u32,
    pub m6: u32,
    /// End of M6.
    pub end: u32,
}

#[derive(Clone, Debug)]
pub struct FrontEnd {
    vk_digest: [u8; 32],
    root_len: u32,
    n_inout: u32,
    runs: Vec<Run>,
    stmt_run: u32,
    t_wire: u32,
    l_pi: u32,
    l_m: u32,
    m_n: u32,
    layout: Layout,
    sections: Sections,
}

/// Checked u64 arithmetic: `None` on overflow, so every size and address is exact or rejected.
fn add(a: u64, b: u64) -> Result<u64, FeError> {
    a.checked_add(b).ok_or(FeError::TooLarge)
}

fn mul(a: u64, b: u64) -> Result<u64, FeError> {
    a.checked_mul(b).ok_or(FeError::TooLarge)
}

fn cap(x: u64, limit: u64) -> Result<u32, FeError> {
    if x > limit {
        return Err(FeError::TooLarge);
    }
    u32::try_from(x).map_err(|_| FeError::TooLarge)
}

impl FrontEnd {
    /// The production front end of `vk` (transcript rows 0–7): row 1 absorbs `vk_digest`, the
    /// roots are the 26-byte G (`pq_calldata::DIGEST_LEN`) and the challenger is `KeccakFs`.
    ///
    /// In the `Verifier` the front end lies above the opening's and the holography's memory, so
    /// its challenger buffer B is the highest region (see the challenger hand-off in
    /// `pq-yulgen`); `VerifierFE` puts it at 0x80.
    pub fn new(vk: &VkCore, vk_digest: [u8; 32], mem_base: u32) -> Result<Self, FeError> {
        let f = vk.fields();
        if mem_base < 0x80 {
            return Err(FeError::MemBase);
        }
        if f.ell_m == 0 {
            return Err(FeError::LM);
        }
        if f.n_g < 3 {
            return Err(FeError::NG);
        }
        let m = vk.m_offsets();
        let sections = Sections {
            m1: cap(m[0], CALLDATA_LIMIT)?,
            m2: cap(m[1], CALLDATA_LIMIT)?,
            m3: cap(m[2], CALLDATA_LIMIT)?,
            m5: cap(m[4], CALLDATA_LIMIT)?,
            m6: cap(m[5], CALLDATA_LIMIT)?,
            end: cap(m[6], CALLDATA_LIMIT)?,
        };
        let g = DIGEST_LEN as u64;
        let (l_m, l_pi) = (u64::from(f.ell_m), u64::from(f.ell_pi));
        let slot = |k: u64| add(u64::from(mem_base), mul(32, k)?);
        let tau = slot(21)?;
        let r_x = add(tau, mul(32, l_m)?)?;
        let q_prime = add(r_x, mul(32, l_m)?)?;
        let libra = add(q_prime, mul(32, l_pi)?)?;
        let z_dyn = add(libra, mul(32, l_m)?)?;
        let fs_buf = add(z_dyn, mul(32, u64::from(f.n_dyn))?)?;
        // B's longest content: tag, digest, index, then the longest observation between samples.
        // The pending bytes between two samples, stretch by stretch: rows 1-3 (vk_digest,
        // statement, T0 root) run into run 0's first observation, a run with no sample accumulates
        // across its repetitions and into the next run, and the last stretch ends with T1's root
        // (row 6).
        let mut pending = add(32, m[2])?;
        let mut longest = pending;
        for run in &f.runs {
            let ob = mul(16, u64::from(run.n_obs))?;
            if run.n_smp == 0 {
                pending = add(pending, mul(ob, u64::from(run.repeat))?)?;
            } else {
                pending = add(pending, ob)?;
                longest = longest.max(pending).max(ob);
                pending = 0;
            }
            longest = longest.max(pending);
        }
        let longest = longest.max(add(pending, g)?).max(64);
        // tag, a 64-byte digest and the 8-byte index, then one word of slack for the 32-byte
        // stores and loads at the end of B.
        let end = cap(add(fs_buf, add(1 + 64 + 8 + 32, longest)?)?, MEM_LIMIT)?;

        let m = |x: u64| cap(x, MEM_LIMIT);
        let base = |k: u64| slot(k).and_then(m);
        let layout = Layout {
            fs_len: base(0)?,
            fs_idx: base(1)?,
            fs_nat: base(19)?,
            scratch: base(2)?,
            residual: base(3)?,
            eval: base(4)?,
            t: base(5)?,
            s_pre: base(6)?,
            s_wit: base(7)?,
            mask_out: base(8)?,
            k_c: base(9)?,
            p: base(10)?,
            o: base(11)?,
            batched: base(13)?,
            alpha: base(14)?,
            abc: base(15)?,
            tau: m(tau)?,
            r_x: m(r_x)?,
            q_prime: m(q_prime)?,
            libra: m(libra)?,
            z_dyn: m(z_dyn)?,
            fs_buf: m(fs_buf)?,
            end,
        };
        Ok(Self {
            vk_digest,
            root_len: cap(g, CALLDATA_LIMIT)?,
            n_inout: cap(f.n_inout.into(), CALLDATA_LIMIT)?,
            runs: f.runs.clone(),
            stmt_run: f.stmt_run.into(),
            t_wire: vk.t_wire(),
            l_pi: u32::from(f.ell_pi),
            l_m: u32::from(f.ell_m),
            m_n: u32::from(f.n_g) - 2,
            layout,
            sections,
        })
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn sections(&self) -> &Sections {
        &self.sections
    }

    /// The run table as vk_core stores it: u16 LE (n_obs, n_smp, repeat) per run, for
    /// `data "fe_runs" hex"…"` in the enclosing object.
    pub fn yul_data(&self) -> String {
        let hex: String = self
            .runs
            .iter()
            .flat_map(|r| [r.n_obs, r.n_smp, r.repeat])
            .flat_map(u16::to_le_bytes)
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("data \"fe_runs\" hex\"{hex}\"\n")
    }

    /// The Yul function definitions (module docs). The enclosing object must also contain
    /// [`Self::yul_data`].
    pub fn yul_functions(&self) -> String {
        let l = &self.layout;
        let s = &self.sections;
        let fs_b = l.fs_buf;
        let vkd = {
            let hex: String = self.vk_digest.iter().map(|b| format!("{b:02x}")).collect();
            format!("fs_obs_word(0x{hex}, 32)")
        };
        let n_full = self.n_inout / 2;
        let stmt_odd = if self.n_inout % 2 == 1 {
            format!(
                "mstore(zo, and(fe_elem({}), 0xffffffffffffffff))\n        zo := add(zo, 32)",
                16 * n_full
            )
        } else {
            String::new()
        };
        let stmt_end = if self.stmt_run as usize == self.runs.len() {
            "z := fe_push_stmt(z)"
        } else {
            ""
        };
        let tw = l.z_dyn + 32 * self.t_wire;
        let subs: [(&str, String); 36] = [
            ("$GMUL", gf_mul_verbatim()),
            ("$FS_LEN", l.fs_len.to_string()),
            ("$FS_IDX", l.fs_idx.to_string()),
            ("$FS_B1", (fs_b + 1).to_string()),
            ("$FS_B", fs_b.to_string()),
            ("$SCR", l.scratch.to_string()),
            ("$RES", l.residual.to_string()),
            ("$EVAL", l.eval.to_string()),
            ("$TW_1", (tw - 32).to_string()),
            ("$TW", tw.to_string()),
            ("$T", l.t.to_string()),
            ("$SPRE", l.s_pre.to_string()),
            ("$SWIT", l.s_wit.to_string()),
            ("$MOUT", l.mask_out.to_string()),
            ("$KC", l.k_c.to_string()),
            ("$PV", l.p.to_string()),
            ("$O1", (l.o + 32).to_string()),
            ("$O0", l.o.to_string()),
            ("$BATCH", l.batched.to_string()),
            ("$ALPHA", l.alpha.to_string()),
            ("$ABC", l.abc.to_string()),
            ("$TAU", l.tau.to_string()),
            ("$RX", l.r_x.to_string()),
            ("$QP", l.q_prime.to_string()),
            ("$LIB", l.libra.to_string()),
            ("$ZDYN", l.z_dyn.to_string()),
            ("$NRUNS", self.runs.len().to_string()),
            ("$STMT_RUN", self.stmt_run.to_string()),
            ("$STMT_FULL", (16 * n_full).to_string()),
            ("$STMT_ODD", stmt_odd),
            ("$STMT_END", stmt_end.to_string()),
            ("$VKD", vkd),
            ("$M3", s.m3.to_string()),
            ("$M5", s.m5.to_string()),
            ("$M6", s.m6.to_string()),
            ("$G", self.root_len.to_string()),
        ];
        let sl = 1 + FS_OUT;
        let more: [(&str, String); 11] = [
            ("$SL8", (sl + 8).to_string()),
            ("$SL", sl.to_string()),
            ("$FS_BSL", (fs_b + sl).to_string()),
            ("$OUT_15", (FS_OUT - 15).to_string()),
            ("$OUT", FS_OUT.to_string()),
            ("$FS_NAT", l.fs_nat.to_string()),
            ("$LPI", self.l_pi.to_string()),
            ("$CODE_3A", code_literal("3a")),
            ("$LM_1", (self.l_m - 1).to_string()),
            ("$LM", self.l_m.to_string()),
            ("$MN", self.m_n.to_string()),
        ];
        let mut subs: Vec<_> = subs.iter().chain(more.iter()).collect();
        // A key may prefix another ($T, $TAU): replace the longer first.
        subs.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
        let rev = format!("verbatim_1i_1o(hex\"{}\", ", rev_verbatim());
        let sample = SAMPLE
            .replace("$REFILL_NAT", REFILL_NAT)
            .replace("$EXTRACT", EXTRACT);
        let mut out = FUNCTIONS
            .replace("$REPLAY", &Blob::ReplayT32.hex())
            .replace("$OPEN", OPEN)
            .replace("$REFILL", REFILL)
            .replace("$SAMPLE_C", &sample.replace("$REV_Y", "y := fe_rev(y)"))
            .replace("$SAMPLE", &sample)
            .replace("$REV_XC", "x := fe_rev(x)")
            .replace("$REV_X", &format!("x := {rev}x)"))
            .replace("$REV_Y", &format!("y := {rev}y)"))
            .replace("$REV_V", &format!("y := {rev}x)"));
        for (k, v) in subs {
            out = out.replace(k, v);
        }
        debug_assert!(!out.contains('$'));
        out
    }

    /// [`Self::yul_functions`] cut at the seam of the two contracts: the replay (`fe_replay()`
    /// with the challenger it uses), for `VerifierFE`, and check 3a with the derivations at `a`,
    /// for the `Verifier`. The replay has the helpers `fe_gmul`, `fe_rev`, `fe_revert` and
    /// `fe_elem`; the `Verifier` has the two its part calls, `fe_gmul` and `fe_revert`, so every
    /// `verbatim` of each part is in its compiled code.
    pub fn yul_functions_split(&self) -> (String, String) {
        const REPLAY: [&str; 11] = [
            "fs_init",
            "fs_open",
            "fs_obs_cd",
            "fs_obs_word",
            "fs_refill",
            "fs_sample",
            "fe_push_stmt",
            "fe_replay_inner",
            "fe_replay_mle",
            "fe_replay_tail",
            "fe_replay",
        ];
        const HELPERS: [&str; 4] = ["fe_gmul", "fe_rev", "fe_revert", "fe_elem"];
        let all = self.yul_functions();
        let (mut replay, mut rest) = (String::new(), String::new());
        for f in all.split("\nfunction ").skip(1) {
            let name = &f[..f.find('(').expect("function name(")];
            let f = format!("\nfunction {f}");
            if HELPERS.contains(&name) || REPLAY.contains(&name) {
                replay += &f;
            }
            if ["fe_gmul", "fe_revert"].contains(&name)
                || !HELPERS.contains(&name) && !REPLAY.contains(&name)
            {
                rest += &f;
            }
        }
        (replay, rest)
    }
}

// Inline challenger steps for the replay loops, over the stack variables len (B's length; $SL
// means sampler mode, B = 0x02 ‖ d) and idx (the sample index, a multiple of 16 in rows 0–7).
// fs_nat holds d with each lane reversed: the native challenges of one refill.
/// `KeccakFs` output bytes.
const FS_OUT: u32 = 32;
const OPEN: &str = "if eq(len, $SL) {
            mstore($FS_BSL, shl(248, idx))
            len := $SL8
        }";
const SAMPLE: &str = "if or(iszero(eq(len, $SL)), eq(idx, $OUT)) {
            $REFILL_NAT
            len := $SL
            idx := 0
        }
        $EXTRACT
        idx := add(idx, 16)";
// B's digest from B[0..len], written to B[1..]: K256(0x02 ‖ x).
const REFILL: &str = "mstore($FS_B1, keccak256($FS_B, len))";
const REFILL_NAT: &str = "let y := keccak256($FS_B, len)
            mstore($FS_B1, y)
            $REV_Y
            mstore($FS_NAT, y)";
const EXTRACT: &str = "v := and(shr(sub(128, shl(3, idx)), mload($FS_NAT)), \
                       0xffffffffffffffffffffffffffffffff)";
/// EVM code reversing the bytes of each 16-byte lane of the top stack word (two little-endian
/// elements to two native ones): per step `x := ((x >> s) & m) | ((x & m) << s)`, as
/// `PUSH32 m, DUP2, PUSH1 s, SHR, DUP2, AND, SWAP2, AND, PUSH1 s, SHL, OR` (33 gas). It is
/// `verbatim` so that solc keeps the masks as PUSH32 (its constant optimizer otherwise loads them
/// with CODECOPY, which tripled the replay cost).
fn rev_verbatim() -> String {
    [
        (8, "00ff"),
        (16, "0000ffff"),
        (32, "00000000ffffffff"),
        (64, "0000000000000000ffffffffffffffff"),
    ]
    .iter()
    .map(|(sh, m)| {
        format!(
            "7f{}8160{sh:02x}1c8116911660{sh:02x}1b17",
            m.repeat(64 / m.len())
        )
    })
    .collect()
}

const FUNCTIONS: &str = r#"
function fe_gmul(a, b) -> c { c := verbatim_2i_1o(hex"$GMUL", a, b) }

// Reverses the bytes of each 16-byte lane: two little-endian elements -> two native ones.
function fe_rev(x) -> y { $REV_V }

function fe_revert(code) {
    mstore(0, shl(224, code))
    revert(0, 4)
}

// The little-endian element at calldata offset off, native.
function fe_elem(off) -> e { e := shr(128, fe_rev(calldataload(off))) }

// HasherChallenger<KeccakFs> (SPEC.md Hash suite). B = 0x02 ‖ pending bytes x; in sampler mode
// B = 0x02 ‖ d ($SL bytes) and d, the last refill output, is read at index fs_idx.
function fs_init() {
    mstore8($FS_B, 2)
    let len := 1
    $REFILL
    mstore($FS_LEN, $SL)
    mstore($FS_IDX, 0)
}

// Sampler -> observer appends u64_le(index).
function fs_open() -> len {
    len := mload($FS_LEN)
    if eq(len, $SL) {
        mstore($FS_BSL, shl(248, mload($FS_IDX)))
        len := $SL8
    }
}

function fs_obs_cd(off, n) {
    let len := fs_open()
    calldatacopy(add($FS_B, len), off, n)
    mstore($FS_LEN, add(len, n))
}

// Observes the n high bytes of w.
function fs_obs_word(w, n) {
    let len := fs_open()
    mstore(add($FS_B, len), w)
    mstore($FS_LEN, add(len, n))
}

function fs_refill() {
    let len := mload($FS_LEN)
    $REFILL
    mstore($FS_LEN, $SL)
    mstore($FS_IDX, 0)
}

// A field challenge: 16 sampled bytes as u128 LE, from any index. Observer -> sampler forces a
// refill.
function fs_sample() -> e {
    if iszero(eq(mload($FS_LEN), $SL)) { fs_refill() }
    let idx := mload($FS_IDX)
    switch lt(idx, $OUT_15)
    case 1 {
        e := mload(add($FS_B1, idx))
        mstore($FS_IDX, add(idx, 16))
    }
    default {
        let a := sub($OUT, idx)
        let hi := mload(add($FS_B1, idx))
        fs_refill()
        let sh := shl(3, a)
        e := or(and(hi, not(shr(sh, not(0)))), shr(sh, mload($FS_B1)))
        mstore($FS_IDX, sub(16, a))
    }
    e := shr(128, fe_rev(e))
}

// The packed statement block: wire p = inout[2p] | inout[2p + 1] << 64 = M1 bytes [16p, 16p + 16).
function fe_push_stmt(z) -> zo {
    zo := z
    for { let cd := 0 } lt(cd, $STMT_FULL) { cd := add(cd, 16) } {
        mstore(zo, fe_elem(cd))
        zo := add(zo, 32)
    }
    $STMT_ODD
}

// Rows 0-5: challenger, vk_digest, statement and T0 root, the run table into z_dyn.
function fe_replay_inner() {
    fs_init()
    $VKD
    fs_obs_cd(0, $M3)
    let len := mload($FS_LEN)
    let idx := mload($FS_IDX)
    let z := $ZDYN
    let cd := $M3
    for { let r := 0 } lt(r, $NRUNS) { r := add(r, 1) } {
        if eq(r, $STMT_RUN) { z := fe_push_stmt(z) }
        codecopy($SCR, add(dataoffset("fe_runs"), mul(r, 6)), 6)
        let w := mload($SCR)
        let ob := shl(4, or(byte(0, w), shl(8, byte(1, w))))
        let nsmp := or(byte(2, w), shl(8, byte(3, w)))
        // Hand assembly: `rep` times observe ob bytes (into
        // B and, element by element, into z_dyn), then sample nsmp challenges into z_dyn.
        z, cd, len, idx := verbatim_9i_4o(hex"$REPLAY", ob, nsmp, or(byte(4, w), shl(8, byte(5,
            w))), z, cd, len, idx, $FS_B, $FS_NAT)
    }
    $STMT_END
    mstore($FS_LEN, len)
    mstore($FS_IDX, idx)
    mstore($T, mload($TW))
    for { let i := 0 } lt(i, $LPI) { i := add(i, 1) } {
        mstore(add($QP, shl(5, i)), mload(sub($TW_1, mul(96, i))))
    }
}

// Rows 6-7 up to a, b, c: T1 root, tau, mlecheck::verify_zk (Libra mask), the 3a residual.
function fe_replay_mle() {
    let len := mload($FS_LEN)
    let idx := mload($FS_IDX)
    let v := 0
    $OPEN
    calldatacopy(add($FS_B, len), $M5, $G)
    len := add(len, $G)
    for { let k := 0 } lt(k, $LM) { k := add(k, 1) } {
        $SAMPLE_C
        mstore(add($TAU, shl(5, k)), v)
    }
    $OPEN
    calldatacopy(add($FS_B, len), $M6, 16)
    len := add(len, 16)
    $SAMPLE_C
    mstore($ALPHA, v)
    let s := fe_gmul(v, fe_elem($M6))
    // Round k binds tau[LM - 1 - k]: a_0 = s - z (a_1 + a_2), s := a_0 + c (a_1 + c a_2).
    for { let k := 0 } lt(k, $LM) { k := add(k, 1) } {
        let cd := add($M6, add(16, shl(5, k)))
        $OPEN
        calldatacopy(add($FS_B, len), cd, 32)
        len := add(len, 32)
        let x := calldataload(cd)
        $REV_XC
        $SAMPLE_C
        let a2 := and(x, 0xffffffffffffffffffffffffffffffff)
        x := shr(128, x)
        let j := shl(5, sub($LM_1, k))
        s := xor(xor(s, fe_gmul(mload(add($TAU, j)), xor(x, a2))), fe_gmul(v, xor(x, fe_gmul(v,
            a2))))
        mstore(add($RX, j), v)
    }
    let cd := add($M6, add(16, shl(5, $LM)))
    $OPEN
    calldatacopy(add($FS_B, len), cd, 64)
    mstore($FS_LEN, add(len, 64))
    mstore($FS_IDX, idx)
    let w1 := fe_rev(calldataload(cd))
    let w2 := fe_rev(calldataload(add(cd, 32)))
    let mo := shr(128, w1)
    mstore($MOUT, mo)
    let ev := xor(s, fe_gmul(mload($ALPHA), mo))
    mstore($EVAL, ev)
    let a := and(w1, 0xffffffffffffffffffffffffffffffff)
    let b := shr(128, w2)
    let c := and(w2, 0xffffffffffffffffffffffffffffffff)
    mstore($ABC, a)
    mstore(add($ABC, 32), b)
    mstore(add($ABC, 64), c)
    mstore($RES, xor(xor(fe_gmul(a, b), c), ev))
}

// Row 7 tail: o-batching.
function fe_replay_tail() {
    let o0 := fs_sample()
    let o1 := fs_sample()
    mstore($O0, o0)
    mstore($O1, o1)
    let u := fe_gmul(o0, o1)
    let bt := xor(xor(fe_gmul(xor(xor(1, o0), xor(o1, u)), mload($ABC)), fe_gmul(xor(o0, u),
        mload(add($ABC, 32)))), fe_gmul(xor(o1, u), mload(add($ABC, 64))))
    mstore($BATCH, bt)
    let cd := add($M6, add(mul(32, $LM), 80))
    fs_obs_cd(cd, 48)
    let kc := fe_elem(cd)
    let p := fe_elem(add(cd, 16))
    let pre := fe_elem(add(cd, 32))
    mstore($KC, kc)
    mstore($PV, p)
    mstore($SPRE, pre)
    mstore($SWIT, xor(xor(bt, kc), xor(p, pre)))
}

function fe_replay() {
    fe_replay_inner()
    fe_replay_mle()
    fe_replay_tail()
}

function fe_check_3a() {
    if mload($RES) { fe_revert($CODE_3A) }
}

// The multilinear extension of the n values at ptr (zero beyond n, n <= 2^nv) at the point pt,
// coordinate t paired with bit t of the index. Folds in place.
function fe_mle_fold(ptr, n, pt, nv) -> v {
    for { let pend := add(pt, shl(5, nv)) } lt(pt, pend) { pt := add(pt, 32) } {
        let r := mload(pt)
        let h := shr(1, n)
        let dst := ptr
        let src := ptr
        for { let lim := add(ptr, shl(5, h)) } lt(dst, lim) { dst := add(dst, 32) } {
            let x0 := mload(src)
            mstore(dst, xor(x0, verbatim_2i_1o(hex"$GMUL", r, xor(x0, mload(add(src, 32))))))
            src := add(src, 64)
        }
        if and(n, 1) {
            let x0 := mload(src)
            mstore(dst, xor(x0, fe_gmul(r, x0)))
            h := add(h, 1)
        }
        n := h
    }
    if n { v := mload(ptr) }
}

function fe_pi_transparent(pt) -> v {
    v := xor(1, xor(mload($QP), mload(pt)))
    for { let i := 32 } lt(i, mul(32, $LPI)) { i := add(i, 32) } {
        v := fe_gmul(v, xor(1, xor(mload(add($QP, i)), mload(add(pt, i)))))
    }
}

// x_0 · Σ_{j<ℓM} eq(j, x[3..]) Σ_{k<3} eq(k, (x_1, x_2)) r_x[j]^k.
function fe_libra_eval(pt) -> v {
    let k0 := mload(add(pt, 32))
    let k1 := mload(add(pt, 64))
    let u := fe_gmul(k0, k1)
    let e0 := xor(xor(1, k0), xor(k1, u))
    let e1 := xor(k0, u)
    let e2 := xor(k1, u)
    for { let j := 0 } lt(j, mul(32, $LM)) { j := add(j, 32) } {
        let r := mload(add($RX, j))
        mstore(add($LIB, j), xor(e0, fe_gmul(r, xor(e1, fe_gmul(e2, r)))))
    }
    v := fe_gmul(mload(pt), fe_mle_fold($LIB, $LM, add(pt, 96), $MN))
}
"#;
