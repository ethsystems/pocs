//! EVM verifier generator (SPEC.md Verifier split): the split [`Verifier`] (`VerifierFE` and
//! `Verifier`) and the data contracts `GMTables_0`, `GMTables_1` and `SetupCap`.
//!
//! The opening (transcript rows 8–16) is generated here; the front end (rows 0–7) is
//! `pq-yulgen-fe`'s. Every calldata byte is placed as `pq-calldata` places it.

mod blobs;
mod solc;
mod verifier;

use binius_iop::pcs::query::Points;
use pq_asm::Blob;
use pq_calldata::{
    A2_ENTRY,
    DIGEST_LEN as DIGEST,
    ELEM,
    NONCE,
    SALT,
    TERMINAL,
    TERMINAL_ROUNDS,
    VkCore,
    check_code,
};
use sha3::{
    Digest as _,
    Keccak256,
};
pub use solc::{
    Error as CompileError,
    Object,
    compile_runtime,
};
pub use verifier::{
    Verifier,
    VerifierError,
    VerifierLayout,
};

/// The one `D0` the generator builds a verifier for: every committed build has it. At `D0 = 20`
/// every fold arity is 4 and a query index has 30 bits, which the four Gao–Mateer tables cover.
const D0: usize = 20;
/// The Gao–Mateer byte tables of `GMTables_0` and `GMTables_1` cover `S(n)` for `n < 2^32`.
const GM_TABLES: usize = 4;
const GM_TABLE_BYTES: usize = 256 * 32;

/// The challenger buffer of the assembly blobs.
const FS_SIZE: usize = 0x1000;
/// The 16-word descriptor of the fold assembly: the walk's frame.
const FOLD_DESC: usize = 0xC0;
const COMMON: &str = include_str!("pcs_common.yul");

/// Words of a per-query list: at most `q = 14` entries and the sentinel the fold blob writes
/// after the previous level's positions, rounded up to 16.
const LIST_WORDS: usize = 16;

/// A sub-block of T0 (`oracle` 0) or T1 (1): `2^log_len` entries at block index `block` of its
/// oracle (offset `block · 2^log_len`). `log_len` is below the oracle's variable count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SubBlock {
    pub(crate) oracle: usize,
    pub(crate) log_len: usize,
    pub(crate) block: usize,
}

/// The VK and the relations the opening checks, in queue order.
#[derive(Clone, Debug)]
pub(crate) struct PcsSpec {
    pub(crate) vk: VkCore,
    pub(crate) subs: Vec<SubBlock>,
}

/// Calldata offsets of the opening's sections (SPEC.md Proof body).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PcsLayout {
    /// M7: σ_T0, σ_T1, then nonce_γ.
    pub(crate) sigma: usize,
    pub(crate) nonce_gamma: usize,
    /// M8.
    pub(crate) phase_a: usize,
    /// M9: α_T0, α_T1, v_pre, v_priv, v_dyn.
    pub(crate) alpha: usize,
    /// M11 rounds, then α′ (5 values).
    pub(crate) a_prime: usize,
    pub(crate) alpha_prime: usize,
    /// M12.
    pub(crate) nonce_r_prime: usize,
    /// M13.
    pub(crate) phase_b: usize,
    /// Root of F_k, k = 1..K.
    pub(crate) f_roots: Vec<usize>,
    pub(crate) terminal: usize,
    /// M14, M15.
    pub(crate) nonce_q: usize,
    pub(crate) terminal_rounds: usize,
    /// A1: ϱ_1..ϱ_{D0−7}, then e0inv (BE).
    pub(crate) hints: usize,
    /// A2: per tree T0, T1, F1..F_K, S: m (u8), v (u16 BE), n (u16 BE).
    pub(crate) counts: usize,
    /// A3.
    pub(crate) openings: usize,
}

impl PcsSpec {
    pub(crate) fn vk(&self) -> &VkCore {
        &self.vk
    }

    /// Trees in stream order: T0, T1, F_1..F_K, S.
    pub(crate) fn n_trees(&self) -> usize {
        self.vk.k() + 3
    }

    /// Sibling levels per leaf (depth minus cap height) of tree `t` in stream order.
    fn levels(&self, t: usize) -> usize {
        let levels = self
            .vk
            .trees()
            .nth(t)
            .expect("t is a tree of the VK")
            .levels;
        usize::try_from(levels).expect("a tree depth fits usize")
    }
}

/// The code of check `id` as a 32-bit Yul literal.
fn code_prefix(id: &str) -> String {
    let code = check_code(id).expect("a check ID");
    format!("0x{:08x}", u32::from_be_bytes(code))
}

fn code_word(id: &str) -> String {
    let code = check_code(id).expect("the generator's check IDs fit 4 bytes");
    format!("0x{}{}", hex(&code), "0".repeat(56))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn word(fill: impl Fn(usize) -> u8) -> String {
    format!("0x{}", hex(&std::array::from_fn::<u8, 32, _>(fill)))
}

/// Fixed memory regions, sized by the VK maxima. No dynamic allocation.
struct Memory {
    next: usize,
}

impl Memory {
    fn take(&mut self, bytes: usize) -> usize {
        let at = self.next;
        self.next += bytes.next_multiple_of(32);
        at
    }

    fn words(&mut self, n: usize) -> usize {
        self.take(32 * n)
    }
}

/// The memory map of the opening (rows 8–16), one region after the other from 0x80: the fixed
/// buffers of the assembly blobs, then the regions that depend on the VK. `end` is the first free
/// address.
///
/// The `Verifier`'s holography regions and then the front end's (`pq-yulgen-fe`) lie above
/// `end`, so the front end's challenger buffer B, which grows with the statement, is the highest
/// region. The challenger is shared: rows 0–7 (front end) leave the state in the front end's
/// words `fs_len`, `fs_idx` and in its buffer B (tag 0x02 first); rows 8–16 read the state from
/// `ST_BLEN`, `ST_SIDX`, `ST_MODE`, `ST_SBUF` and the buffer `FS`. After the last front-end step
/// (row 7's `fs_obs_cd` of k_c, p, precommit_claim) the challenger is in observer mode with a
/// pending B of at most 1 + 32 + 8 + 48 bytes, so the hand-off is a copy of B[1..len) to `FS + 1`
/// with `ST_BLEN = len − 1`, `ST_MODE = 1` (and `ST_SIDX`, `ST_SBUF` unread). The challenger is
/// the 32-byte `KeccakFs`.
#[derive(Clone, Debug)]
struct Regions {
    node: usize,
    walk_frame: usize,
    st: usize,
    w: usize,
    s2t: usize,
    fs: usize,
    leaf: usize,
    scalars: usize,
    m_lists: usize,
    chal: usize,
    rho1: usize,
    hint: usize,
    cnt_m: usize,
    cnt_v: usize,
    reg: usize,
    sib: usize,
    send: usize,
    sorted: usize,
    pos: Vec<usize>,
    val: Vec<usize>,
    u1: usize,
    dg: Vec<usize>,
    cf: usize,
    roots: usize,
    mpstack: usize,
    /// 16 unused words: the pinned verifier artifacts address `gm` and `cap` above them.
    unused: usize,
    gm: usize,
    cap: usize,
    end: usize,
}

impl PcsSpec {
    fn regions(&self) -> Regions {
        let vk = &self.vk;
        let d0 = vk.d0();
        let k_trees = vk.k();
        let n_trees = self.n_trees();
        let q = vk.queries();
        assert!(q < LIST_WORDS, "a list holds q entries and the sentinel");
        assert_eq!(
            vk.index_bits().div_ceil(8),
            GM_TABLES,
            "at D0 = 20 a query index has 30 bits"
        );
        let mut mem = Memory { next: 0x80 };
        let node = mem.take(64);
        // The assembly blobs address these by immediates.
        let walk_frame = mem.words(16);
        let st = mem.words(4);
        let w = mem.words(16);
        let s2t = mem.words(8);
        // The longest absorb between two samples: Phase B's terminal round (coefficient, root,
        // terminal message, nonce).
        let max_chunk = ELEM + DIGEST + ELEM * TERMINAL + 8;
        assert!(
            1 + 32 + 8 + max_chunk + 32 <= FS_SIZE,
            "the challenger buffer is fixed"
        );
        let fs = mem.take(FS_SIZE);
        let max_leaf = (SALT + 4 * ELEM)
            .max(ELEM << vk.fields().arities.iter().max().copied().unwrap_or(0))
            .max(2 * ELEM * vk.setup_rows());
        let leaf = mem.take(1 + max_leaf + 32);
        assert_eq!(
            (node, walk_frame, st, w, s2t, fs, leaf),
            (0x80, 0xC0, 0x2C0, 0x340, 0x540, 0x640, 0x1640),
            "the assembly blobs hard-code these addresses"
        );
        let scalars = mem.words(8);
        let m_lists = mem.words(2 + k_trees);
        let chal = mem.words(3 + 3 * d0 + 4 + q + 1 + TERMINAL_ROUNDS);
        let rho1 = mem.words(TERMINAL_ROUNDS);
        let hint = mem.words(vk.n_oracle_folds());
        let cnt_m = mem.words(n_trees);
        let cnt_v = mem.words(n_trees);
        let reg = mem.words(n_trees);
        let sib = mem.words(n_trees);
        let send = mem.words(n_trees);
        let lw = LIST_WORDS;
        let sorted = mem.words(lw);
        let pos: Vec<usize> = (0..2 + k_trees).map(|_| mem.words(lw)).collect();
        let val: Vec<usize> = (0..1 + k_trees).map(|_| mem.words(lw)).collect();
        let u1 = mem.words(lw);
        let dg: Vec<usize> = (0..n_trees).map(|_| mem.words(lw)).collect();
        let cf = mem.words(TERMINAL / 2);
        let roots = mem.words(1);
        let mpstack = mem.words(2 + 2 * lw);
        let unused = mem.words(16);
        let gm = mem.take(GM_TABLE_BYTES * GM_TABLES);
        let cap = mem.take(DIGEST * (1 << vk.cap_bits()) + 32);

        let regions = Regions {
            node,
            walk_frame,
            st,
            w,
            s2t,
            fs,
            leaf,
            scalars,
            m_lists,
            chal,
            rho1,
            hint,
            cnt_m,
            cnt_v,
            reg,
            sib,
            send,
            sorted,
            pos,
            val,
            u1,
            dg,
            cf,
            roots,
            mpstack,
            unused,
            gm,
            cap,
            end: mem.next,
        };
        regions.check();
        regions
    }
}

impl Regions {
    /// The regions are in address order, each non-empty and below the next, and the fixed buffers
    /// are where the assembly blobs expect them.
    fn check(&self) {
        let mut at = vec![
            self.node,
            self.walk_frame,
            self.st,
            self.w,
            self.s2t,
            self.fs,
            self.leaf,
        ];
        at.extend([
            self.scalars,
            self.m_lists,
            self.chal,
            self.rho1,
            self.hint,
            self.cnt_m,
            self.cnt_v,
        ]);
        at.extend([self.reg, self.sib, self.send, self.sorted]);
        at.extend(&self.pos);
        at.extend(&self.val);
        at.push(self.u1);
        at.extend(&self.dg);
        at.extend([
            self.cf,
            self.roots,
            self.mpstack,
            self.unused,
            self.gm,
            self.cap,
            self.end,
        ]);
        assert!(
            at.windows(2).all(|p| p[0] < p[1]),
            "the regions are disjoint and in order"
        );
    }
}

/// The challenge region, in transcript order, and the scalar words after the blob buffers.
struct Chal {
    lambda: usize,
    gamma: usize,
    bca: usize,
    psi: usize,
    bcap: usize,
    psip: usize,
    rpr: usize,
    r: usize,
    idx: usize,
    gamt: usize,
    rho: usize,
    /// sum0, sum1, eval_a, eval_ap, e0, e1, e0inv, sumb.
    scalars: [usize; 8],
}

/// Calldata offsets of the tree roots the walks compare with.
pub(crate) struct Roots<'a> {
    pub(crate) t0: usize,
    pub(crate) t1: usize,
    pub(crate) f: &'a [usize],
}

/// The generated code of the opening that `verifier.yul` and `pcs_common.yul` embed: the A2
/// decode, the per-tree leaf lists and their count checks, the F-tree folds, the multiproof walks
/// and every placeholder of `pcs_common.yul`.
pub(crate) struct Shared {
    pub(crate) decode: String,
    pub(crate) lists: String,
    pub(crate) counts: String,
    pub(crate) ftree_funcs: String,
    pub(crate) ftree_calls: String,
    pub(crate) walks: String,
    pub(crate) vars: Vec<(&'static str, String)>,
}

impl PcsSpec {
    fn chal(&self, rg: &Regions) -> Chal {
        let d0 = self.vk.d0();
        let q = self.vk.queries();
        let chal = rg.chal;
        let lambda = chal;
        let gamma = chal + 32;
        let bca = chal + 64;
        let psi = chal + 96;
        let bcap = psi + 32 * d0;
        let psip = bcap + 32;
        let rpr = psip + 32 * d0;
        let r = rpr + 96;
        let idx = r + 32 * d0;
        let gamt = idx + 32 * q;
        let rho = gamt + 32;

        // Layout facts the blobs rely on. Phase B (`rounds_pb`) derives r = psip + 32·D0 + 96. The
        // blobs are do-while loops, so every count they run is at least 1: Phase A, A′ and Phase B
        // run D0 >= 10 rounds, the walks m >= 1 leaves (q >= 1), the folds m >= 1 cosets.
        assert_eq!(
            r,
            psip + 32 * d0 + 96,
            "rounds_pb: R sits 96 bytes above the r′ words"
        );
        assert!(
            d0 >= 10 && q >= 1 && self.vk.k() != 0,
            "blob preconditions: n >= 1, m >= 1"
        );
        Chal {
            lambda,
            gamma,
            bca,
            psi,
            bcap,
            psip,
            rpr,
            r,
            idx,
            gamt,
            rho,
            scalars: std::array::from_fn(|i| rg.scalars + 32 * i),
        }
    }

    /// The calldata offsets of the proof (SPEC.md Proof body): Part M by `pq-calldata`'s
    /// `m_offsets`, the F-roots and the terminal message inside M13 by the VK's round flags, the
    /// hints A1 after Part M, the counts A2 and the openings A3. The statement block M1, the roots
    /// M2 and M5 and the sections M3, M4, M6 are the front end's.
    pub(crate) fn layout(&self) -> PcsLayout {
        let vk = &self.vk;
        let d0 = vk.d0();
        let m = vk
            .m_offsets()
            .map(|x| usize::try_from(x).expect("a calldata offset fits"));
        let mut at = m[12];
        let mut take = |n: usize| {
            at += n;
            at - n
        };
        let (mut f_roots, mut terminal) = (Vec::new(), 0);
        for j in 1..=d0 {
            let flags = vk.round_flags(j);
            take(ELEM);
            if flags.root {
                f_roots.push(take(DIGEST));
            }
            if flags.terminal {
                terminal = take(ELEM * TERMINAL);
            }
            if flags.nonce {
                take(NONCE);
            }
        }
        assert_eq!(at, m[13], "pq-calldata's M13 is the rounds of Phase B");
        let counts = usize::try_from(vk.a2_offset()).expect("a calldata offset fits");
        assert_eq!(
            counts,
            m[15] + ELEM * (d0 - 6),
            "A2 follows the D0 − 6 hints"
        );
        PcsLayout {
            sigma: m[6],
            nonce_gamma: m[6] + 2 * ELEM,
            phase_a: m[7],
            alpha: m[8],
            a_prime: m[10],
            alpha_prime: m[10] + 2 * ELEM * d0,
            nonce_r_prime: m[11],
            phase_b: m[12],
            f_roots,
            terminal,
            nonce_q: m[13],
            terminal_rounds: m[14],
            hints: m[15],
            counts,
            openings: counts + A2_ENTRY * self.n_trees(),
        }
    }

    pub(crate) fn shared(
        &self,
        rg: &Regions,
        l: &PcsLayout,
        roots: &Roots<'_>,
    ) -> Shared {
        let vk = &self.vk;
        let d0 = vk.d0();
        let k_trees = vk.k();
        let n_trees = self.n_trees();
        let q = vk.queries();
        let points = Points::new(32);
        let c = self.chal(rg);
        let Regions {
            node,
            st,
            s2t,
            fs,
            leaf,
            m_lists,
            hint,
            cnt_m,
            cnt_v,
            reg,
            sib,
            send,
            sorted,
            pos,
            val,
            u1,
            dg,
            cf,
            roots: roots_at,
            mpstack,
            gm,
            cap,
            ..
        } = rg.clone();
        let Chal {
            lambda,
            gamma,
            bca,
            psi,
            bcap,
            psip,
            rpr,
            r,
            idx,
            gamt,
            rho,
            scalars: [sum0, sum1, eval_a, eval_ap, e0, e1, e0inv, sumb],
        } = c;
        let m_t0 = m_lists;
        let m_t1 = m_lists + 32;
        let m_f = |k: usize| m_lists + 32 * (1 + k);
        let (pos_t0, pos_t1) = (pos[0], pos[1]);
        let pos_f = |k: usize| pos[1 + k];
        let val_f = |k: usize| val[k];
        let ts = k_trees + 2;

        // Phase B plan byte j - 1: flags | grind bits << 3 (the `pb` blob).
        let mut plan = [0u8; 32];
        for j in 1..=d0 {
            let flags = vk.round_flags(j);
            let mut f = u8::from(flags.root) | u8::from(flags.terminal) << 1;
            if flags.nonce {
                // The blob samples 4 bytes and keeps the width in 5 bits; the profile's widths
                // are at most D0 + 5.
                let g = vk.fields().grinds[1 + j];
                assert!(g < 32, "a Phase B grind of the profile is below 32 bits");
                f |= 4 | g << 3;
            }
            plan[j - 1] = f;
        }

        let mut decode = String::new();
        for t in 0..n_trees {
            let shape = self.vk.trees().nth(t).expect("t is a tree of the VK");
            let (e, salted) = (shape.values, shape.salted);
            decode += &format!(
                "      {{
        let w := calldataload({a2})
        let m := byte(0, w)
        let v := and(shr(232, w), 0xffff)
        let n := and(shr(216, w), 0xffff)
        if or(or(iszero(m), gt(m, {q})), or(gt(v, mul(m, {e})), gt(n, mul(m, {lev})))) {{ \
            fail({c1a}) }}
        mstore({cm}, m)
        mstore({cv}, v)
        mstore({rg}, end)
        end := add(end, add(mul(m, {salt}), shl(4, v)))
        mstore({sb}, end)
        end := add(end, mul(n, {G}))
        mstore({se}, end)
      }}
",
                a2 = l.counts + 5 * t,
                lev = shape.levels,
                c1a = code_word("1a"),
                cm = cnt_m + 32 * t,
                cv = cnt_v + 32 * t,
                rg = reg + 32 * t,
                salt = if salted { SALT } else { 0 },
                sb = sib + 32 * t,
                se = send + 32 * t,
                G = DIGEST,
            );
        }

        let mut lists = format!(
            "        mstore({m_t0}, shr_dedup(1, {pos_t0}))\n        mstore({m_t1}, \
                shr_dedup({}, {pos_t1}))\n",
            d0 - vk.d1()
        );
        for k in 1..=k_trees {
            lists += &format!(
                "        mstore({}, shr_dedup({}, {}))\n",
                m_f(k),
                vk.tree_shift(k) + vk.arities()[k - 1],
                pos_f(k)
            );
        }

        let c1b = code_word("1b");
        let mut counts = format!(
            "      if iszero(and(eq(mload({}), mload({m_t0})), eq(mload({}), shl(2, \
                mload({m_t0}))))) {{ fail({c1b}) }}\n      if iszero(and(eq(mload({}), \
                mload({m_t1})), eq(mload({}), shl(1, mload({m_t1}))))) {{ fail({c1b}) }}\n",
            cnt_m,
            cnt_v,
            cnt_m + 32,
            cnt_v + 32
        );
        for k in 1..=k_trees {
            let prev = if k == 1 { m_t0 } else { m_f(k - 1) };
            counts += &format!(
                "      if iszero(and(eq(mload({}), mload({})), eq(mload({}), sub(shl({}, \
                    mload({})), mload({prev}))))) {{ fail({c1b}) }}\n",
                cnt_m + 32 * (1 + k),
                m_f(k),
                cnt_v + 32 * (1 + k),
                vk.arities()[k - 1],
                m_f(k)
            );
        }
        counts += &format!(
            "      if iszero(and(eq(mload({}), mload({m_t0})), eq(mload({}), mul({}, \
                mload({m_t0}))))) {{ fail({c1b}) }}\n",
            cnt_m + 32 * ts,
            cnt_v + 32 * ts,
            2 * vk.setup_rows()
        );

        let mut ftree_funcs = String::new();
        let mut ftree_calls = String::new();
        for k in 1..=k_trees {
            let a = vk.arities()[k - 1];
            assert_eq!(a, 4, "at D0 = 20 every fold arity is 4 (the fold blob)");
            let shift = vk.tree_shift(k);
            let (pos_prev, val_prev, m_prev) = if k == 1 {
                (pos_t0, val[0], m_t0)
            } else {
                (pos_f(k - 1), val_f(k - 1), m_f(k - 1))
            };
            let mut s2t_stores = String::new();
            for t in 1..1usize << (a - 1) {
                s2t_stores += &format!(
                    "        mstore({}, 0x{:x})\n",
                    s2t + 32 * t,
                    u128::from(points.s(2 * t))
                );
            }
            ftree_funcs += &format!(
                "      // F_{k}: rebuild each opened coset of 2^{a} from the folded values below \
                    and the
      // sent ones, hash it, fold it with ϱ_{s1}..ϱ_{s2}, scale by Π(1 + r_j). Hand assembly; its
      // descriptor is the 11 words at {FOLD_DESC}.
      function fold_f{k}() {{
        mstore({d0}, shl(5, mload({m_k})))
        mstore({d1}, {pos_k})
        mstore({d2}, {pos_prev})
        mstore({d3}, {val_prev})
        mstore({d4}, mload({m_prev}))
        mstore({d5}, mload({reg_k}))
        mstore({d6}, {dg})
        mstore({d7}, {val_k})
        mstore({d8}, {hint0})
        mstore({d9}, {rbase})
        mstore({d10}, {gm})
{s2t_stores}        fold_run_a4()
      }}
",
                s1 = shift + 1,
                s2 = shift + a,
                reg_k = reg + 32 * (1 + k),
                m_k = m_f(k),
                pos_k = pos_f(k),
                dg = dg[1 + k],
                val_k = val_f(k),
                hint0 = hint + 32 * shift,
                rbase = r + 32 * shift,
                d0 = FOLD_DESC,
                d1 = FOLD_DESC + 32,
                d2 = FOLD_DESC + 64,
                d3 = FOLD_DESC + 96,
                d4 = FOLD_DESC + 128,
                d5 = FOLD_DESC + 160,
                d6 = FOLD_DESC + 192,
                d7 = FOLD_DESC + 224,
                d8 = FOLD_DESC + 256,
                d9 = FOLD_DESC + 288,
                d10 = FOLD_DESC + 320,
            );
            ftree_calls += &format!("      fold_f{k}()\n");
        }

        let mut walks = String::new();
        let walk = |t: usize,
                    ia: usize,
                    s: usize,
                    capb: usize,
                    root: Option<usize>,
                    id: &str| {
            let load = root.map_or(String::new(), |off| {
                format!(
                    "      mstore({roots_at}, and(calldataload({off}), {{{{MASK}}}}))\n"
                )
            });
            format!(
                "{load}      walk({t}, {ia}, {}, {s}, {capb}, {})\n",
                dg[t],
                code_word(id)
            )
        };
        walks += &walk(
            0,
            pos_t0,
            vk.index_bits() - 1,
            roots_at,
            Some(roots.t0),
            "7.T0",
        );
        walks += &walk(1, pos_t1, self.levels(1), roots_at, Some(roots.t1), "7.T1");
        for k in 1..=k_trees {
            walks += &walk(
                1 + k,
                pos_f(k),
                vk.tree_depth(k),
                roots_at,
                Some(roots.f[k - 1]),
                &format!("7.F{k}"),
            );
        }
        walks += &walk(ts, pos_t0, self.levels(ts), cap, None, "7.S");

        // Byte i (0 = most significant) is 0xff when its bit offset lies in the low half of a
        // 2·period-bit group: 0x00ff…, 0x0000ffff…, ….
        let mask = |period: usize| {
            word(|i| {
                if (8 * (31 - i)) % (2 * period) < period {
                    0xff
                } else {
                    0
                }
            })
        };

        let vars: Vec<(&'static str, String)> = vec![
            ("A3", l.openings.to_string()),
            ("CAP_LEN", (DIGEST << vk.cap_bits()).to_string()),
            ("GM_T1", (gm + GM_TABLE_BYTES).to_string()),
            ("GM2", (gm + 2 * GM_TABLE_BYTES).to_string()),
            ("GM_T3", (gm + 3 * GM_TABLE_BYTES).to_string()),
            ("GM", gm.to_string()),
            ("CAP", cap.to_string()),
            ("NODE", node.to_string()),
            ("LEAF1", (leaf + 1).to_string()),
            ("LEAF", leaf.to_string()),
            ("FS_B", (fs + 1).to_string()),
            ("FS", fs.to_string()),
            ("ST_BLEN", st.to_string()),
            ("ST_SIDX", (st + 32).to_string()),
            ("ST_MODE", (st + 64).to_string()),
            ("ST_SBUF", (st + 96).to_string()),
            ("LAMBDA", lambda.to_string()),
            ("GAMMA", gamma.to_string()),
            ("BCAP", bcap.to_string()),
            ("BCA", bca.to_string()),
            ("PSIP", psip.to_string()),
            ("PSI", psi.to_string()),
            ("RPR", rpr.to_string()),
            ("RHO1", rg.rho1.to_string()),
            ("RHO", rho.to_string()),
            ("R", r.to_string()),
            ("IDX_MASK", format!("0x{:x}", (1u64 << vk.index_bits()) - 1)),
            ("IDX", idx.to_string()),
            ("GAMT", gamt.to_string()),
            ("SUM0", sum0.to_string()),
            ("SUM1", sum1.to_string()),
            ("SUMB", sumb.to_string()),
            ("EVAL_AP", eval_ap.to_string()),
            ("EVAL_A", eval_a.to_string()),
            ("E0INV", e0inv.to_string()),
            ("E0", e0.to_string()),
            ("E1", e1.to_string()),
            ("O_SIGMA", l.sigma.to_string()),
            ("O_NG", l.nonce_gamma.to_string()),
            ("O_PA", l.phase_a.to_string()),
            ("O_ALPHAP", l.alpha_prime.to_string()),
            ("O_ALPHA", l.alpha.to_string()),
            ("O_AP", l.a_prime.to_string()),
            ("O_NR", l.nonce_r_prime.to_string()),
            ("O_PB", l.phase_b.to_string()),
            ("O_NQ", l.nonce_q.to_string()),
            ("O_TSC", l.terminal_rounds.to_string()),
            ("O_TERM", l.terminal.to_string()),
            ("O_HINTS", l.hints.to_string()),
            (
                "O_E0INV",
                (l.hints + ELEM * vk.n_oracle_folds()).to_string(),
            ),
            ("G_BATCH", vk.fields().grinds[0].to_string()),
            ("G_RP", vk.fields().grinds[1].to_string()),
            ("G_Q", vk.fields().g_q.to_string()),
            ("PLAN", format!("0x{}", hex(&plan))),
            ("LIFT_M1", (d0 - vk.d1() - 1).to_string()),
            ("LIFT", (d0 - vk.d1()).to_string()),
            ("D0M1", (d0 - 1).to_string()),
            ("D0", d0.to_string()),
            ("NFOLD", vk.n_oracle_folds().to_string()),
            ("Q", q.to_string()),
            ("G", DIGEST.to_string()),
            ("HINT", hint.to_string()),
            ("CNT_M", cnt_m.to_string()),
            ("SIB", sib.to_string()),
            ("SEND", send.to_string()),
            ("REG_T0", reg.to_string()),
            ("REG_T1", (reg + 32).to_string()),
            ("REG_S", (reg + 32 * ts).to_string()),
            ("SORTED", sorted.to_string()),
            ("M_T0", m_t0.to_string()),
            ("M_T1", m_t1.to_string()),
            ("POS_T0", pos_t0.to_string()),
            ("POS_T1", pos_t1.to_string()),
            ("POS_LAST", pos_f(k_trees).to_string()),
            ("VAL_T0", val[0].to_string()),
            ("VAL_LAST", val_f(k_trees).to_string()),
            ("U1", u1.to_string()),
            ("DG_T0", dg[0].to_string()),
            ("DG_T1", dg[1].to_string()),
            ("DG_S", dg[ts].to_string()),
            ("S_LEAF1", (1 + 2 * ELEM * vk.setup_rows()).to_string()),
            ("S_LEAF", (2 * ELEM * vk.setup_rows()).to_string()),
            ("CF", cf.to_string()),
            ("MPSTACK", mpstack.to_string()),
            ("MASK", word(|i| if i < DIGEST { 0xff } else { 0 })),
            ("M128", format!("0x{}", "f".repeat(32))),
            ("M8", mask(8)),
            ("M16", mask(16)),
            ("M32", mask(32)),
            ("M64", mask(64)),
            ("GMUL", pq_yulgen_fe::gf_mul_verbatim()),
            ("WALK_BODY", Blob::Walk.hex()),
            ("LIB_BODY", Blob::Lib.hex()),
            ("SC_BODY", Blob::RoundsSc.hex()),
            ("TR_BODY", Blob::RoundsTr.hex()),
            ("PB_BODY", Blob::RoundsPb.hex()),
            ("FOLD_BODY", Blob::Fold.hex()),
            ("TERM_BODY", Blob::Terminal.hex()),
            ("R_NFOLD", (r + 32 * vk.n_oracle_folds()).to_string()),
            ("C_1A", code_word("1a")),
            ("C_1B", code_word("1b")),
            ("C_2G", code_word("2.γ")),
            ("C_2RP", code_word("2.r′")),
            ("C_2Q", code_word("2.q")),
            ("C_2R", code_prefix("2.r_")),
            ("C_2R1", code_prefix("2.r_1")),
            ("C_4A", code_word("4a")),
            ("C_5A", code_word("5a")),
            ("C_5B", code_word("5b")),
            ("C_8A", code_word("8a")),
        ];
        Shared {
            decode,
            lists,
            counts,
            ftree_funcs,
            ftree_calls,
            walks,
            vars,
        }
    }

    /// Fills the placeholders of `template` (the common code included): `extra` first (blocks that
    /// hold placeholders of their own), then the shared pieces and the variables.
    pub(crate) fn fill(template: &str, sh: &Shared, extra: &[(&str, String)]) -> String {
        let mut out = template.to_string();
        for (k, v) in extra {
            out = out.replace(&format!("{{{{{k}}}}}"), v);
        }
        let mut out = out
            .replace("{{COMMON}}", COMMON)
            .replace("{{DECODE}}", &sh.decode)
            .replace("{{LISTS}}", &sh.lists)
            .replace("{{COUNTS}}", &sh.counts)
            .replace("{{FTREE_FUNCS}}", &sh.ftree_funcs)
            .replace("{{FTREE_CALLS}}", &sh.ftree_calls)
            .replace("{{WALKS}}", &sh.walks);
        for (name, value) in sh
            .vars
            .iter()
            .map(|(k, v)| (*k, v))
            .chain(extra.iter().map(|(k, v)| (*k, v)))
        {
            out = out.replace(&format!("{{{{{name}}}}}"), value);
        }
        assert!(!out.contains("{{"), "every placeholder is filled");
        out
    }
}

/// A Gao–Mateer table data contract (SPEC.md Verifier split).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GmTable {
    /// `GMTables_0`: T_0 and T_1.
    Low,
    /// `GMTables_1`: T_2 and T_3.
    High,
}

/// The code of `GMTables_i`: `0x00 ‖ T_{2i} ‖ T_{2i+1}`, where entry x of T_w is the 32-byte
/// big-endian word of S(x << 8w) (SPEC.md Verifier split).
pub fn gm_code(table: GmTable) -> Vec<u8> {
    let i = table as usize;
    let points = Points::new(32);
    let mut code = vec![0u8];
    for w in [2 * i, 2 * i + 1] {
        for x in 0..256usize {
            code.extend_from_slice(&[0u8; 16]);
            code.extend_from_slice(&u128::from(points.s(x << (8 * w))).to_be_bytes());
        }
    }
    code
}

/// The code of `SetupCap`: `0x00 ‖ cap[0] ‖ … ‖ cap[2^(R−1) − 1]` (SPEC.md Verifier split).
pub fn cap_code(cap: &[[u8; DIGEST]]) -> Vec<u8> {
    let mut code = vec![0u8];
    cap.iter().for_each(|node| code.extend_from_slice(node));
    code
}

/// K256 of a code: the `EXTCODEHASH` of a contract with that code.
pub fn code_hash(code: &[u8]) -> [u8; 32] {
    Keccak256::digest(code).into()
}

/// Creation code that deploys `code` as is: `PUSH2 n DUP1 PUSH1 10 PUSH0 CODECOPY PUSH0 RETURN`.
pub fn data_contract_initcode(code: &[u8]) -> Vec<u8> {
    let n = u16::try_from(code.len()).expect("a data contract fits EIP-170");
    let [hi, lo] = n.to_be_bytes();
    let mut init = vec![0x61, hi, lo, 0x80, 0x60, 10, 0x5f, 0x39, 0x5f, 0xf3];
    init.extend_from_slice(code);
    init
}
