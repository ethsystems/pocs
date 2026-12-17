//! vk_core (SPEC.md Verification key): the fields, their one validator, the byte decoder and
//! encoder, and the proof layout the fields fix.
//!
//! [`VkCore`] is the only validated form: [`VkCore::try_from`] a [`VkFields`] or vk_core bytes,
//! and [`VkCore::to_bytes`] writes the bytes back. Every count of a proof derives from it.

use binius_iop::pcs::params::{
    MAX_LOG_DIM,
    MIN_LOG_DIM,
    PcsParams,
    Profile,
    log_dim_rule,
};

use crate::{
    A2_ENTRY,
    DIGEST_LEN,
    Digest,
    ELEM,
    MAX_TREES,
    NONCE,
    TERMINAL,
};

/// The most runs a z_dyn schedule may have.
pub const MAX_RUNS: usize = 256;

/// `τ` is at least 7, the bits the inner setup row packs per element, and at most 26, the cap
/// that keeps the inner setup rows at 16 or fewer.
const TAU: std::ops::RangeInclusive<u8> = 7..=26;

/// The inner holography's addresses have at most 64 bits, one per product-tree slot.
const MAX_INNER_VARS: u8 = 64;

/// `version`, the first byte of vk_core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VkFormat {
    V1 = 1,
}

/// `build`, the second byte of vk_core: the digest of every Merkle tree (SPEC.md Hash suite).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DigestWidth {
    /// Keccak-256 truncated to 208 bits: 26-byte digests.
    Keccak208V1 = 0,
}

/// The third byte of vk_core, written as the profile's `R` (the code rate is `2^-R`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BiniusProfile {
    /// SPEC.md Profile R10: the fork's `Profile::R10`, which fixes `q`, `g_q`, the commit grinds
    /// and the fold arities for each `D0`.
    R10V1 = 10,
}

/// The π layout byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PiLayout {
    /// `ℓπ = ℓsw − 1`.
    H = 0,
    /// `ℓπ = ℓsw`.
    I = 1,
}

impl TryFrom<u8> for VkFormat {
    type Error = VkError;

    fn try_from(byte: u8) -> Result<Self, VkError> {
        match byte {
            1 => Ok(Self::V1),
            _ => Err(VkError::Format(byte)),
        }
    }
}

impl TryFrom<u8> for DigestWidth {
    type Error = VkError;

    fn try_from(byte: u8) -> Result<Self, VkError> {
        match byte {
            0 => Ok(Self::Keccak208V1),
            _ => Err(VkError::Digest(byte)),
        }
    }
}

impl TryFrom<u8> for BiniusProfile {
    type Error = VkError;

    fn try_from(byte: u8) -> Result<Self, VkError> {
        match byte {
            10 => Ok(Self::R10V1),
            _ => Err(VkError::Profile(byte)),
        }
    }
}

impl TryFrom<u8> for PiLayout {
    type Error = VkError;

    fn try_from(byte: u8) -> Result<Self, VkError> {
        match byte {
            0 => Ok(Self::H),
            1 => Ok(Self::I),
            _ => Err(VkError::Layout),
        }
    }
}

impl BiniusProfile {
    /// The fork's parameter profile.
    pub fn pcs_profile(self) -> Profile {
        match self {
            Self::R10V1 => Profile::R10,
        }
    }

    /// `R`, the profile's byte.
    pub fn log_inv_rate(self) -> u8 {
        self as u8
    }

    /// `R − 1`: the setup cap holds `2^(R − 1)` digests.
    pub fn cap_bits(self) -> usize {
        self.pcs_profile().log_setup_cap()
    }
}

/// A vk_core the decoder or the validator rejects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VkError {
    #[error("vk_core ends inside a field")]
    Truncated,
    #[error("bytes after vk_core")]
    Trailing,
    #[error("vk_bytes: the cap is not 2^(R − 1) digests")]
    Cap,
    #[error("unknown vk_core version {0}")]
    Format(u8),
    #[error("unknown digest build {0}")]
    Digest(u8),
    #[error("unknown profile R = {0}")]
    Profile(u8),
    #[error("q is not the profile's")]
    Queries,
    #[error("g_q is not the profile's")]
    QueryGrind,
    #[error("the commit grinds are not the profile's for D0")]
    Grind,
    #[error("D0 is outside [10, 22]")]
    D0Range,
    #[error("D1 is not max(ℓwit, n_g + 1) + 1 with 1 ≤ D1 < D0")]
    D1,
    #[error("D0 is not max(10, max(ℓπ, n_pre) + 1, τ − 5, D1 + 1, ℓM + 2)")]
    RuleD0,
    #[error("the fold arities are not the profile's for D0")]
    Arities,
    #[error("the π layout does not match ℓπ and ℓsw (ℓsw ≥ 6)")]
    Layout,
    #[error("τ is outside [7, 26]")]
    Tau,
    #[error(
        "no run, more than 256, a run with repeat 0 or no wire, or stmt_run after the last run"
    )]
    Runs,
    #[error("n_dyn is not the run table's wires plus ⌈n_inout / 2⌉ statement wires")]
    NDyn,
    #[error("ℓdyn is not ⌈log2 n_dyn⌉ ≤ D0")]
    LogDyn,
    #[error("the run table's observed wires are not n_enc + 2 + 15τ + 169")]
    Observed,
    #[error(
        "the trace target is not an observed wire after ℓπ rounds (obs, obs, smp) and before the \
         inner holography's wires"
    )]
    TraceWire,
    #[error("ℓcol is not max(ℓpre, ℓpriv, ℓdyn)")]
    ColumnWidth,
    #[error("n_out is not ℓM + ℓcol + 5, or τ_out is outside [1, 63]")]
    OuterShape,
    #[error("n_g is below 2 + ⌈log2 ℓM⌉")]
    MaskDims,
    #[error("par is above 1, or n_I is not in [1 + ℓsw + ℓcons, 64]")]
    InnerShape,
    #[error("the repeated ℓpre, ℓpriv differ from n_pre, ℓwit")]
    Repeated,
    #[error("m_in, m_out or m_const is not the count its rule gives")]
    SetupRows,
}

/// One run of the z_dyn schedule: `repeat` times, `n_obs` observed elements then `n_smp`
/// challenges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub n_obs: u16,
    pub n_smp: u16,
    pub repeat: u16,
}

/// The fields of vk_core in byte order, unvalidated. The repeated fields (`ℓpre = n_pre`,
/// `ℓpriv = ℓwit`) and `m_const = 1` are written by [`VkCore::to_bytes`], not stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VkFields {
    pub format: VkFormat,
    pub digest: DigestWidth,
    pub profile: BiniusProfile,
    pub q: u8,
    pub g_q: u8,
    pub d0: u8,
    pub d1: u8,
    /// `a_1..a_K` (`a_0 = 1` is written, not stored).
    pub arities: Vec<u8>,
    /// `g_γ, g_r′, g_1..g_{D0−7}`.
    pub grinds: Vec<u8>,
    pub ell_pi: u8,
    pub layout: PiLayout,
    pub n_pre: u8,
    pub ell_wit: u8,
    /// g′ has `n_g + 1` variables.
    pub n_g: u8,
    pub n_inout: u32,
    pub n_const: u32,
    pub n_enc: u32,
    pub runs: Vec<Run>,
    /// The statement block of z_dyn goes before this run (`runs.len()`: after the last).
    pub stmt_run: u16,
    pub n_dyn: u32,
    pub ell_dyn: u8,
    pub tau: u8,
    pub par: u8,
    pub n_i: u8,
    pub ell_sw: u8,
    pub ell_cons: u8,
    pub ell_m: u8,
    pub ell_col: u8,
    pub n_out: u8,
    pub tau_out: u8,
    pub m_in: u16,
    pub m_out: u16,
}

/// A validated vk_core and the fork's parameters of its opening. Only [`VkCore::try_from`]
/// constructs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VkCore {
    fields: VkFields,
    pcs: PcsParams,
}

/// The shape of a tree of the proof (SPEC.md Proof body, A2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeShape {
    /// Values per leaf.
    pub values: u64,
    /// Whether each opened leaf carries a salt (T0, T1).
    pub salted: bool,
    /// Sibling levels per leaf: the depth minus the cap height.
    pub levels: u64,
}

/// What a Phase B round sends after its coefficient.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoundFlags {
    /// The root of the F-tree this round commits.
    pub root: bool,
    /// The terminal message.
    pub terminal: bool,
    /// A nonce, whose grind precedes the round's challenge.
    pub nonce: bool,
}

/// The kind of a z_dyn wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wire {
    Obs,
    Smp,
    Stmt,
}

/// `⌈log2 n⌉`, 0 for `n ≤ 1`.
fn ceil_log2(n: u64) -> u64 {
    u64::from(n.next_power_of_two().ilog2())
}

/// Elements of the inner holography's messages: Part M section M4.
fn holo_messages(tau: u8) -> u64 {
    15 * u64::from(tau) + 169
}

/// Challenges of the inner holography.
fn holo_challenges(tau: u8) -> u64 {
    8 * u64::from(tau) + 27
}

/// The kind of z_dyn wire `index`: the runs in order, with the `n_stmt` statement wires before
/// run `stmt_run`.
fn wire(runs: &[Run], stmt_run: usize, n_stmt: u64, index: u64) -> Option<Wire> {
    let mut at = 0u64;
    for (r, run) in runs.iter().enumerate() {
        if r == stmt_run {
            if index < at + n_stmt {
                return Some(Wire::Stmt);
            }
            at += n_stmt;
        }
        let (obs, smp) = (u64::from(run.n_obs), u64::from(run.n_smp));
        let len = (obs + smp) * u64::from(run.repeat);
        if index < at + len {
            let offset = (index - at) % (obs + smp);
            return Some(if offset < obs { Wire::Obs } else { Wire::Smp });
        }
        at += len;
    }
    (stmt_run == runs.len() && index < at + n_stmt).then_some(Wire::Stmt)
}

impl TryFrom<VkFields> for VkCore {
    type Error = VkError;

    /// The validator: every rule of SPEC.md Verification key. vk_digest alone binds `n_const`,
    /// and `par`, `n_I` and `ℓcons` within their rules.
    fn try_from(f: VkFields) -> Result<Self, VkError> {
        let check = |ok: bool, error: VkError| if ok { Ok(()) } else { Err(error) };
        let (d0, d1) = (usize::from(f.d0), usize::from(f.d1));
        check((MIN_LOG_DIM..=MAX_LOG_DIM).contains(&d0), VkError::D0Range)?;
        check(
            d1 != 0
                && d1 < d0
                && u16::from(f.d1) == u16::from(f.ell_wit).max(u16::from(f.n_g) + 1) + 1,
            VkError::D1,
        )?;
        let profile = f.profile.pcs_profile();
        let pcs = PcsParams::new(profile, d0, d1).expect("D0 and D1 are in range");
        check(usize::from(f.q) == profile.n_queries(), VkError::Queries)?;
        check(
            usize::from(f.g_q) == pcs.query_grind_bits(),
            VkError::QueryGrind,
        )?;
        let grinds = [pcs.batch_grind_bits(); 2]
            .into_iter()
            .chain((1..=pcs.n_oracle_folds()).map(|j| pcs.fold_grind_bits(j)));
        check(
            f.grinds.iter().map(|&g| usize::from(g)).eq(grinds),
            VkError::Grind,
        )?;
        check(
            f.arities
                .iter()
                .map(|&a| usize::from(a))
                .eq(pcs.fold_arities().iter().copied()),
            VkError::Arities,
        )?;
        check(
            f.ell_sw >= 6 && f.ell_pi == f.ell_sw - 1 + f.layout as u8,
            VkError::Layout,
        )?;
        check(TAU.contains(&f.tau), VkError::Tau)?;
        let rule = log_dim_rule(
            usize::from(f.ell_pi),
            usize::from(f.n_pre),
            usize::from(f.tau),
            d1,
            usize::from(f.ell_m),
        );
        check(rule == d0, VkError::RuleD0)?;

        check(
            !f.runs.is_empty()
                && f.runs.len() <= MAX_RUNS
                && f.runs
                    .iter()
                    .all(|r| r.repeat != 0 && r.n_obs + r.n_smp != 0)
                && usize::from(f.stmt_run) <= f.runs.len(),
            VkError::Runs,
        )?;
        let n_stmt = u64::from(f.n_inout).div_ceil(2);
        let (mut n_obs, mut n_wires) = (0u64, n_stmt);
        for r in &f.runs {
            n_obs += u64::from(r.n_obs) * u64::from(r.repeat);
            n_wires += (u64::from(r.n_obs) + u64::from(r.n_smp)) * u64::from(r.repeat);
        }
        let n_dyn = u64::from(f.n_dyn);
        check(n_dyn == n_wires, VkError::NDyn)?;
        check(
            u64::from(f.ell_dyn) == ceil_log2(n_dyn) && f.ell_dyn <= f.d0,
            VkError::LogDyn,
        )?;
        check(
            n_obs == u64::from(f.n_enc) + 2 + holo_messages(f.tau),
            VkError::Observed,
        )?;
        // The trace target t: ℓπ rounds (obs, obs, smp) end at it, and the inner holography's
        // messages and challenges follow it to the end of z_dyn.
        let tail = 1 + holo_messages(f.tau) + holo_challenges(f.tau);
        let rounds = 3 * u64::from(f.ell_pi);
        let kind = |i| wire(&f.runs, usize::from(f.stmt_run), n_stmt, i);
        check(
            n_dyn >= tail + rounds
                && kind(n_dyn - tail) == Some(Wire::Obs)
                && (0..rounds).all(|k| {
                    let want = if k % 3 == 2 { Wire::Smp } else { Wire::Obs };
                    kind(n_dyn - tail - rounds + k) == Some(want)
                }),
            VkError::TraceWire,
        )?;
        check(
            f.ell_col == f.n_pre.max(f.ell_wit).max(f.ell_dyn),
            VkError::ColumnWidth,
        )?;
        check(
            u16::from(f.n_out) == u16::from(f.ell_m) + u16::from(f.ell_col) + 5
                && (1..64).contains(&f.tau_out),
            VkError::OuterShape,
        )?;
        check(
            u64::from(f.n_g) >= 2 + ceil_log2(u64::from(f.ell_m)),
            VkError::MaskDims,
        )?;
        check(
            f.par <= 1
                && f.n_i <= MAX_INNER_VARS
                && u16::from(f.n_i) >= 1 + u16::from(f.ell_sw) + u16::from(f.ell_cons),
            VkError::InnerShape,
        )?;
        // m_in = max(1, ⌈n_I·2^(τ − 7 − D0)⌉) and m_out = ⌈n_out·2^(τ_out − D0)⌉ rows of 2^D0.
        let rows = |bits: u128| bits.div_ceil(1 << d0);
        let m_in = rows(u128::from(f.n_i) << (f.tau - 7)).max(1);
        let m_out = rows(u128::from(f.n_out) << f.tau_out);
        check(
            u128::from(f.m_in) == m_in && u128::from(f.m_out) == m_out,
            VkError::SetupRows,
        )?;
        Ok(Self { fields: f, pcs })
    }
}

/// A cursor over vk_bytes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], VkError> {
        let (head, rest) = self.0.split_first_chunk::<N>().ok_or(VkError::Truncated)?;
        self.0 = rest;
        Ok(*head)
    }

    fn u8(&mut self) -> Result<u8, VkError> {
        Ok(self.take::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, VkError> {
        Ok(u16::from_le_bytes(self.take()?))
    }

    fn u32(&mut self) -> Result<u32, VkError> {
        Ok(u32::from_le_bytes(self.take()?))
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], VkError> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(VkError::Truncated)?;
        self.0 = rest;
        Ok(head)
    }

    /// vk_core from the front, validated.
    fn vk_core(&mut self) -> Result<VkCore, VkError> {
        let format = VkFormat::try_from(self.u8()?)?;
        let digest = DigestWidth::try_from(self.u8()?)?;
        let profile = BiniusProfile::try_from(self.u8()?)?;
        let [q, g_q, d0, d1, k] = self.take()?;
        // D0 sizes the grinds below.
        if !(MIN_LOG_DIM..=MAX_LOG_DIM).contains(&usize::from(d0)) {
            return Err(VkError::D0Range);
        }
        let (a_0, arities) = self
            .bytes(usize::from(k) + 1)?
            .split_first()
            .expect("K + 1 ≥ 1 bytes");
        if *a_0 != 1 {
            return Err(VkError::Arities);
        }
        let arities = arities.to_vec();
        let grinds = self.bytes(usize::from(d0) - 5)?.to_vec();
        let [ell_pi, layout, n_pre, ell_wit, n_g] = self.take()?;
        let layout = PiLayout::try_from(layout)?;
        let (n_inout, n_const, n_enc) = (self.u32()?, self.u32()?, self.u32()?);
        let n_runs = self.u16()?;
        if usize::from(n_runs) > MAX_RUNS {
            return Err(VkError::Runs);
        }
        let runs = (0..n_runs)
            .map(|_| {
                Ok(Run {
                    n_obs: self.u16()?,
                    n_smp: self.u16()?,
                    repeat: self.u16()?,
                })
            })
            .collect::<Result<_, VkError>>()?;
        let stmt_run = self.u16()?;
        let n_dyn = self.u32()?;
        let [
            ell_dyn,
            tau,
            par,
            n_i,
            ell_sw,
            ell_cons,
            ell_m,
            ell_pre,
            ell_priv,
            ell_col,
            n_out,
            tau_out,
        ] = self.take()?;
        if (ell_pre, ell_priv) != (n_pre, ell_wit) {
            return Err(VkError::Repeated);
        }
        let (m_in, m_out, m_const) = (self.u16()?, self.u16()?, self.u16()?);
        if m_const != 1 {
            return Err(VkError::SetupRows);
        }
        VkCore::try_from(VkFields {
            format,
            digest,
            profile,
            q,
            g_q,
            d0,
            d1,
            arities,
            grinds,
            ell_pi,
            layout,
            n_pre,
            ell_wit,
            n_g,
            n_inout,
            n_const,
            n_enc,
            runs,
            stmt_run,
            n_dyn,
            ell_dyn,
            tau,
            par,
            n_i,
            ell_sw,
            ell_cons,
            ell_m,
            ell_col,
            n_out,
            tau_out,
            m_in,
            m_out,
        })
    }
}

impl TryFrom<&[u8]> for VkCore {
    type Error = VkError;

    /// The total decoder of vk_core: every field in order, little-endian, nothing after.
    fn try_from(bytes: &[u8]) -> Result<Self, VkError> {
        let mut r = Reader(bytes);
        let vk = r.vk_core()?;
        if !r.0.is_empty() {
            return Err(VkError::Trailing);
        }
        Ok(vk)
    }
}

impl VkCore {
    /// vk_bytes = vk_core ‖ cap, decoded: the constants and the `2^(R − 1)` cap digests.
    pub fn split(vk_bytes: &[u8]) -> Result<(Self, &[Digest]), VkError> {
        let mut r = Reader(vk_bytes);
        let vk = r.vk_core()?;
        let (cap, rest) = r.0.as_chunks::<DIGEST_LEN>();
        if !rest.is_empty() || cap.len() != 1 << vk.cap_bits() {
            return Err(VkError::Cap);
        }
        Ok((vk, cap))
    }

    /// vk_core: the fields in order, integers unsigned little-endian.
    pub fn to_bytes(&self) -> Vec<u8> {
        let f = &self.fields;
        let k = u8::try_from(f.arities.len()).expect("the validator bounds K");
        let mut out = vec![
            f.format as u8,
            f.digest as u8,
            f.profile as u8,
            f.q,
            f.g_q,
            f.d0,
            f.d1,
            k,
            1,
        ];
        out.extend(&f.arities);
        out.extend(&f.grinds);
        out.extend([f.ell_pi, f.layout as u8, f.n_pre, f.ell_wit, f.n_g]);
        for word in [f.n_inout, f.n_const, f.n_enc] {
            out.extend(word.to_le_bytes());
        }
        let n_runs = u16::try_from(f.runs.len()).expect("the validator bounds the runs");
        out.extend(n_runs.to_le_bytes());
        for run in &f.runs {
            for half in [run.n_obs, run.n_smp, run.repeat] {
                out.extend(half.to_le_bytes());
            }
        }
        out.extend(f.stmt_run.to_le_bytes());
        out.extend(f.n_dyn.to_le_bytes());
        out.extend([
            f.ell_dyn, f.tau, f.par, f.n_i, f.ell_sw, f.ell_cons, f.ell_m, f.n_pre,
            f.ell_wit, f.ell_col, f.n_out, f.tau_out,
        ]);
        for count in [f.m_in, f.m_out, 1] {
            out.extend(count.to_le_bytes());
        }
        out
    }

    /// Every field.
    pub fn fields(&self) -> &VkFields {
        &self.fields
    }

    pub fn profile(&self) -> BiniusProfile {
        self.fields.profile
    }

    /// `R`.
    pub fn log_inv_rate(&self) -> usize {
        usize::from(self.fields.profile.log_inv_rate())
    }

    /// `R − 1`: the setup cap holds `2^(R − 1)` digests.
    pub fn cap_bits(&self) -> usize {
        self.fields.profile.cap_bits()
    }

    pub fn queries(&self) -> usize {
        usize::from(self.fields.q)
    }

    pub fn d0(&self) -> usize {
        usize::from(self.fields.d0)
    }

    pub fn d1(&self) -> usize {
        usize::from(self.fields.d1)
    }

    /// `a_1..a_K`.
    pub fn arities(&self) -> &[usize] {
        self.pcs.fold_arities()
    }

    /// The number of F-trees, K.
    pub fn k(&self) -> usize {
        self.fields.arities.len()
    }

    /// `m = m_in + m_out + 1` setup rows.
    pub fn setup_rows(&self) -> usize {
        usize::from(self.fields.m_in) + usize::from(self.fields.m_out) + 1
    }

    /// `D0 − 7`: the folds with a grind and a hint.
    pub fn n_oracle_folds(&self) -> usize {
        self.pcs.n_oracle_folds()
    }

    /// `D0 + R`: bits of a query index.
    pub fn index_bits(&self) -> usize {
        self.pcs.index_bits()
    }

    /// `Σ_{i<k} a_i` with `a_0 = 1`, `k` from 1: F_k position of `idx` is `idx >> shift`.
    pub fn tree_shift(&self, k: usize) -> usize {
        self.pcs.tree_shift(k)
    }

    /// Merkle depth of F_k.
    pub fn tree_depth(&self, k: usize) -> usize {
        self.pcs.tree_depth(k)
    }

    /// The z_dyn index of the trace target `t`: the inner holography's messages and challenges
    /// follow it, the last of them at `n_dyn − 1`.
    pub fn t_wire(&self) -> u32 {
        let tail = 1 + holo_messages(self.fields.tau) + holo_challenges(self.fields.tau);
        u32::try_from(u64::from(self.fields.n_dyn) - tail)
            .expect("the validator bounds t")
    }

    /// Trees in stream order: T0, T1, F1..F_K, S.
    pub fn tree_count(&self) -> usize {
        self.k() + 3
    }

    /// The trees in stream order (T0, T1, F1..F_K, S), as the decoder bounds the A2 counts.
    pub fn trees(&self) -> impl ExactSizeIterator<Item = TreeShape> {
        let shapes = self.tree_shapes();
        (0..self.tree_count()).map(move |t| shapes[t])
    }

    pub(crate) fn tree_shapes(&self) -> [TreeShape; MAX_TREES] {
        let (d0, d1, r) = (
            self.d0() as u64,
            self.d1() as u64,
            self.log_inv_rate() as u64,
        );
        let mut t = [TreeShape {
            values: 0,
            salted: false,
            levels: 0,
        }; MAX_TREES];
        t[0] = TreeShape {
            values: 4,
            salted: true,
            levels: d0 + r - 1,
        };
        t[1] = TreeShape {
            values: 2,
            salted: true,
            levels: d1 + r,
        };
        // An F-tree's cap is its root.
        for (j, &a) in self.arities().iter().enumerate() {
            t[2 + j] = TreeShape {
                values: 1 << a,
                salted: false,
                levels: self.tree_depth(j + 1) as u64,
            };
        }
        // Depth D0 + R − 1, siblings only below the 2^(R − 1)-digest cap.
        t[2 + self.k()] = TreeShape {
            values: 2 * self.setup_rows() as u64,
            salted: false,
            levels: d0,
        };
        t
    }

    /// Offsets of M1..M15 and the end of Part M (16 values).
    pub fn m_offsets(&self) -> [u64; 16] {
        let mut o = [0; 16];
        for (i, l) in self.m_lens().iter().enumerate() {
            o[i + 1] = o[i] + l;
        }
        o
    }

    /// Part M section lengths in wire order M1..M15 (M7 = σ pair then nonce_γ).
    pub(crate) fn m_lens(&self) -> [u64; 15] {
        let f = &self.fields;
        let (e, g, n) = (ELEM as u64, DIGEST_LEN as u64, NONCE as u64);
        let (d0, k, tau_o) = (u64::from(f.d0), self.k() as u64, u64::from(f.tau_out));
        [
            8 * u64::from(f.n_inout),
            g,
            e * (u64::from(f.n_enc) + 2),
            e * holo_messages(f.tau),
            g,
            e * (2 * u64::from(f.ell_m) + 8),
            2 * e + n,
            e * 2 * d0,
            5 * e,
            e * (13 * tau_o + 42),
            e * (2 * d0 + 5),
            n,
            e * (d0 + TERMINAL as u64) + k * g + n * (d0 - 7),
            n,
            14 * e,
        ]
    }

    /// Length of Part M (the offset of A1).
    pub fn part_m_len(&self) -> u64 {
        self.m_lens().iter().sum()
    }

    /// Offset of A2: Part M plus the D0 − 6 hints of A1.
    pub fn a2_offset(&self) -> u64 {
        self.part_m_len() + ELEM as u64 * (self.d0() as u64 - 6)
    }

    /// Offset of A3: A2 plus one entry per tree.
    pub(crate) fn a3_offset(&self) -> u64 {
        self.a2_offset() + (A2_ENTRY * self.tree_count()) as u64
    }

    /// What Phase B round `j` (from 1 to D0) sends after its coefficient: the root of F_k at the
    /// fork's `commit_round(k)`, the terminal message at round D0 − 6, a nonce in rounds 1 to
    /// D0 − 7.
    pub fn round_flags(&self, j: usize) -> RoundFlags {
        RoundFlags {
            root: (1..=self.k()).any(|k| self.pcs.commit_round(k) == j),
            terminal: j == self.pcs.terminal_round(),
            nonce: j <= self.pcs.n_oracle_folds(),
        }
    }
}
