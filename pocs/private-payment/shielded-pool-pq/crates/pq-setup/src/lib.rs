//! The VK generator.
//!
//! From a compiled constraint system: the π layout (padding first, then Layout-H or Layout-I),
//! the wrapper circuit and its `z_dyn` order, the D0 rule, the fold schedule and grind vector, the
//! setup rows (inner wiring columns, outer matrix columns, constants row), the setup tree with its
//! `2^(R−1)` cap, `vk_bytes` and `vk_digest`, under a [`BiniusProfile`]. A circuit outside the VK
//! caps is rejected, and so is a constant that does not fit its vk_bytes width.
//!
//! [`attach`] is the only way to give a verifier its setup from vk_bytes: it decodes them
//! ([`VkCore::split`]), requires the verifier's own constants, and computes vk_digest itself.
//!
//! [`Setup::load`] gives a prover its setup without encoding the whole setup tree: the setup file
//! ([`Setup::setup_file`]) holds the `2^R` coset subtree roots, the cap they hash to must be the
//! cap of the VK it is loaded with, and the circuit's rows must hash to the first root.

mod rows;
mod tree;

use binius_core::constraint_system::{
    ConstraintSystem,
    InoutSegment,
    zk_pi,
};
use binius_field::{
    Field,
    Ghash128b as B128,
};
use binius_iop::pcs::params::PcsParams;
use binius_prover::zk_config::ProverSetup;
use binius_spartan_verifier::wrapper::InoutKind;
use binius_verifier::zk_config::{
    self,
    ZKVerifier,
};
use pq_calldata::{
    BiniusProfile,
    DIGEST_LEN,
    DigestWidth,
    MAX_RUNS,
    PiLayout,
    Run,
    VkCore,
    VkFields,
    VkFormat,
};
use pq_keccak_suite::{
    Keccak26SaltedSuite,
    Keccak26Suite,
};
pub use rows::{
    InnerTerms,
    OuterTerms,
};
pub use tree::{
    Digest,
    SetupTree,
};

/// The format of a setup file, named by its magic (SPEC.md Setup file).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupFileFormat {
    /// `"pq-binius64-setup-v1" ‖ vk_digest ‖ root[0] ‖ … ‖ root[2^R − 1]`.
    V1,
}

impl SetupFileFormat {
    fn magic(self) -> &'static [u8] {
        match self {
            Self::V1 => b"pq-binius64-setup-v1",
        }
    }
}

/// A vk_core field, as [`Error::Width`] names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VkField {
    D0,
    D1,
    Grind,
    Arity,
    LogPi,
    NPre,
    LogWit,
    NG,
    NInout,
    NConst,
    NEnc,
    StmtRun,
    NDyn,
    LogDyn,
    Tau,
    NI,
    LogSw,
    LogCons,
    LogM,
    LogCol,
    NOut,
    TauOut,
    MIn,
    MOut,
}

/// A circuit the VK generator rejects, or VK and setup files that do not load.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("constraint system")]
    ConstraintSystem(#[from] binius_core::ConstraintSystemError),
    #[error("wrapper")]
    Verifier(#[from] zk_config::Error),
    #[error("an outer term address needs {0} bits; the product tree has 64 slots")]
    OuterAddress(usize),
    #[error("z_dyn: the statement block is not contiguous")]
    StatementBlock,
    #[error("z_dyn: a wire is neither a message nor a challenge")]
    UnknownWire,
    #[error("z_dyn: a block exceeds 2^16 − 1 wires")]
    LongBlock,
    #[error("z_dyn: more than 256 runs")]
    TooManyRuns,
    #[error("{0:?} does not fit its vk_bytes width")]
    Width(VkField),
    #[error("vk_bytes")]
    Vk(#[from] pq_calldata::VkError),
    #[error("vk_bytes: the constants are not this verifier's")]
    Mismatch,
    #[error("the wrapper's own constants differ from the VK generator's")]
    WrapperMismatch,
    #[error("setup file: not the magic, vk_digest and 2^R digests")]
    SetupFileLength,
    #[error("setup file: not a {0:?} file")]
    SetupFileFormat(SetupFileFormat),
    #[error("setup file: the file is another VK's")]
    SetupFileVk,
    #[error("setup file: the coset roots do not hash to the VK's cap")]
    SetupFileRoots,
    #[error("setup file: the circuit's setup rows do not hash to the first coset root")]
    SetupFileRows,
}

/// `value` narrowed to a vk_bytes field type, or [`Error::Width`] naming the field.
fn narrow<T: TryFrom<usize>>(value: usize, field: VkField) -> Result<T, Error> {
    T::try_from(value).map_err(|_| Error::Width(field))
}

/// The wrapper verifier of `constraint_system` under `profile`, without a setup.
pub fn verifier(
    constraint_system: ConstraintSystem,
    profile: BiniusProfile,
) -> Result<Verifier, Error> {
    Ok(Verifier::setup(constraint_system, profile.pcs_profile())?)
}

/// `verifier` with the setup of the VK `vk_bytes` attached. The constants must be `verifier`'s own
/// ([`vk_params`]); vk_digest is computed here from them and the cap, never taken from the
/// caller.
///
/// # Errors
///
/// [`Error::Vk`] for malformed vk_bytes, [`Error::Mismatch`] for another circuit's VK.
pub fn attach(verifier: Verifier, vk_bytes: &[u8]) -> Result<Verifier, Error> {
    let (params, cap) = VkCore::split(vk_bytes)?;
    let (own, ..) = constants(&verifier)?;
    attach_decoded(verifier, &own, &params, digests(cap))
}

/// [`attach`] after decoding, with `verifier`'s own constants `own`.
fn attach_decoded(
    verifier: Verifier,
    own: &VkCore,
    params: &VkCore,
    cap: Vec<Digest>,
) -> Result<Verifier, Error> {
    if params != own {
        return Err(Error::Mismatch);
    }
    let digest = pq_keccak_suite::vk_digest(&with_cap(own.to_bytes(), &cap));
    Ok(verifier.with_setup(cap, digest)?)
}

fn digests(nodes: &[[u8; DIGEST_LEN]]) -> Vec<Digest> {
    nodes.iter().map(|node| Digest::from(*node)).collect()
}

/// The coset roots of a setup file: `"pq-binius64-setup-v1" ‖ vk_digest ‖ root[0] ‖ … ‖
/// root[2^R − 1]`, exactly, with vk_digest that of `vk_bytes` and `R` that of `profile`.
fn decode_setup_file(
    bytes: &[u8],
    vk_bytes: &[u8],
    profile: BiniusProfile,
) -> Result<Vec<Digest>, Error> {
    let format = SetupFileFormat::V1;
    let magic = format.magic();
    if bytes.len() != magic.len() + 32 + (DIGEST_LEN << profile.log_inv_rate()) {
        return Err(Error::SetupFileLength);
    }
    let (prefix, rest) = bytes.split_at(magic.len());
    if prefix != magic {
        return Err(Error::SetupFileFormat(format));
    }
    let (digest, roots) = rest.split_at(32);
    if digest != pq_keccak_suite::vk_digest(vk_bytes) {
        return Err(Error::SetupFileVk);
    }
    Ok(digests(roots.as_chunks::<DIGEST_LEN>().0))
}

fn with_cap(mut core: Vec<u8>, cap: &[Digest]) -> Vec<u8> {
    for node in cap {
        core.extend(node.as_slice());
    }
    core
}

/// The wrapper verifier of the 208-bit build: salted Keccak leaves on T0 and T1, unsalted on the
/// F-trees (SPEC.md Hash suite).
pub type Verifier = ZKVerifier<Keccak26SaltedSuite, Keccak26Suite>;

/// A VK: its constants, the wrapper it was computed from and the setup.
pub struct Setup {
    /// The wrapper verifier with this setup attached (`ZKVerifier::with_setup`).
    pub verifier: Verifier,
    pub params: VkCore,
    pub tree: SetupTree,
    vk_bytes: Vec<u8>,
    /// The inner term addresses and `P_in` (the inner holography's prover reads both).
    pub inner_addresses: Vec<u64>,
    pub p_in: Vec<B128>,
    /// The outer term addresses (the outer GKR's prover reads them).
    pub outer_addresses: Vec<u64>,
}

impl Setup {
    /// The VK of `constraint_system` under `profile`: prepares π (`zk_pi::prepare` at the
    /// profile's `q`), builds the wrapper, derives every constant and commits the setup rows.
    pub fn generate(
        constraint_system: ConstraintSystem,
        profile: BiniusProfile,
    ) -> Result<Self, Error> {
        let (verifier, (params, rows, inner, outer)) =
            derive(constraint_system, profile)?;
        let tree = SetupTree::commit(
            rows,
            verifier.pcs_params().log_dim(),
            profile.pcs_profile(),
        );
        let vk_bytes = with_cap(params.to_bytes(), tree.cap());
        let vk_digest = pq_keccak_suite::vk_digest(&vk_bytes);
        let verifier = verifier.with_setup(tree.cap().to_vec(), vk_digest)?;
        Ok(Self {
            verifier,
            params,
            tree,
            vk_bytes,
            p_in: inner.packed(),
            inner_addresses: inner.addresses,
            outer_addresses: outer.addresses,
        })
    }

    /// The setup of `constraint_system` under the VK `vk_bytes` (at its profile), with the coset
    /// roots of `setup_file` ([`Self::setup_file`]) in place of the tree's encoding. The file must
    /// name `vk_bytes`' vk_digest, the constants must be the circuit's own ([`attach`]), the roots
    /// must hash to `vk_bytes`' cap, and the circuit's rows encoded on coset 0 must hash to the
    /// first root. That one coset binds the rows ([`SetupTree::rows_hash_to_first_root`]), so a
    /// circuit of the same constants but other wiring is rejected.
    ///
    /// # Errors
    ///
    /// The setup-file errors for a malformed file, one of another VK, roots that do not hash to
    /// the cap, or rows that do not hash to the first root; [`Error::Vk`] and [`Error::Mismatch`]
    /// as [`attach`]; the errors of [`Self::generate`] for the circuit.
    pub fn load(
        constraint_system: ConstraintSystem,
        vk_bytes: &[u8],
        setup_file: &[u8],
    ) -> Result<Self, Error> {
        let (vk, cap) = VkCore::split(vk_bytes)?;
        let cap = digests(cap);
        let profile = vk.profile();
        let coset_roots = decode_setup_file(setup_file, vk_bytes, profile)?;
        let (verifier, (params, rows, inner, outer)) =
            derive(constraint_system, profile)?;
        let verifier = attach_decoded(verifier, &params, &vk, cap.clone())?;
        let tree = SetupTree::with_coset_roots(
            rows,
            params.d0(),
            profile.pcs_profile(),
            coset_roots,
        );
        if tree.cap() != cap {
            return Err(Error::SetupFileRoots);
        }
        if !tree.rows_hash_to_first_root(params.d0(), profile.pcs_profile()) {
            return Err(Error::SetupFileRows);
        }
        Ok(Self {
            verifier,
            params,
            tree,
            vk_bytes: vk_bytes.to_vec(),
            p_in: inner.packed(),
            inner_addresses: inner.addresses,
            outer_addresses: outer.addresses,
        })
    }

    /// The setup file: `"pq-binius64-setup-v1" ‖ vk_digest ‖ root[0] ‖ … ‖ root[2^R − 1]`, the
    /// coset subtree roots left to right.
    pub fn setup_file(&self) -> Vec<u8> {
        let mut out = SetupFileFormat::V1.magic().to_vec();
        out.extend(self.vk_digest());
        for root in self.tree.coset_roots() {
            out.extend(root.as_slice());
        }
        out
    }

    /// vk_bytes = vk_core ‖ cap (SPEC.md Hash suite).
    pub fn vk_bytes(&self) -> &[u8] {
        &self.vk_bytes
    }

    /// `vk_digest = K256(0x05 ‖ "pq-binius64-vk-v1" ‖ vk_bytes)`.
    pub fn vk_digest(&self) -> [u8; 32] {
        pq_keccak_suite::vk_digest(&self.vk_bytes)
    }

    /// The setup data the prover reads.
    pub fn prover_setup(&self) -> ProverSetup<'_, Digest> {
        ProverSetup {
            inner_addresses: &self.inner_addresses,
            p_in: &self.p_in,
            rows: self.tree.rows(),
            coset_roots: self.tree.coset_roots(),
            outer_addresses: &self.outer_addresses,
        }
    }
}

/// A VK's constants, its setup rows and its inner and outer term tables.
pub type VkParts = (VkCore, Vec<Vec<B128>>, InnerTerms, OuterTerms);

/// The wrapper of `constraint_system` under `profile` (π prepared at its `q`) and its
/// [`VkParts`].
fn derive(
    constraint_system: ConstraintSystem,
    profile: BiniusProfile,
) -> Result<(Verifier, VkParts), Error> {
    constraint_system.validate()?;
    let profile = profile.pcs_profile();
    let (prepared, zk_trace) = zk_pi::prepare(constraint_system, profile.n_queries());
    let verifier = Verifier::from_prepared(prepared, zk_trace, profile)?;
    let parts = vk_params(&verifier)?;
    Ok((verifier, parts))
}

/// The VK constants of `verifier`, its setup rows in setup order `[inner | outer | constants]` and
/// its inner and outer term tables.
pub fn vk_params(verifier: &Verifier) -> Result<VkParts, Error> {
    let (params, inner_terms, outer_terms) = constants(verifier)?;
    let log_dim = params.d0();
    let mut rows = Vec::with_capacity(params.setup_rows());
    rows.extend(split_rows(inner_terms.rows(log_dim), log_dim));
    rows.extend(split_rows(outer_terms.rows(log_dim), log_dim));
    let mut constants_row = outer_terms.constants_row.clone();
    constants_row.resize(1 << log_dim, B128::ZERO);
    rows.push(constants_row);
    Ok((params, rows, inner_terms, outer_terms))
}

/// `ok`, or [`Error::WrapperMismatch`].
fn agree(ok: bool) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::WrapperMismatch)
    }
}

/// The VK constants of `verifier` and its inner and outer term tables, without the setup rows.
fn constants(verifier: &Verifier) -> Result<(VkCore, InnerTerms, OuterTerms), Error> {
    let pcs: &PcsParams = verifier.pcs_params();
    let log_dim = pcs.log_dim();
    let inner = verifier.inner_iop_verifier();
    let inner_cs = inner.constraint_system();
    let outer_cs = verifier.outer_iop_verifier().constraint_system();
    let inout_kinds = verifier.inout_kinds();
    let n_dyn = inout_kinds.len();
    agree(u64::try_from(n_dyn).is_ok_and(|n| n == u64::from(outer_cs.n_inout())))?;

    let inner_terms = InnerTerms::new(inner.wiring(), verifier.log_terms());
    let outer_terms = OuterTerms::new(outer_cs, n_dyn).map_err(Error::OuterAddress)?;
    let (runs, stmt_run) = run_table(inout_kinds)?;

    let batch_grind = pcs.batch_grind_bits();
    let grinds = [batch_grind, batch_grind]
        .into_iter()
        .chain((1..=pcs.n_oracle_folds()).map(|round| pcs.fold_grind_bits(round)))
        .map(|g| narrow(g, VkField::Grind))
        .collect::<Result<_, _>>()?;
    let arities = pcs
        .fold_arities()
        .iter()
        .map(|&a| narrow(a, VkField::Arity))
        .collect::<Result<_, _>>()?;
    let (m_n, m_d) = outer_cs.mask_dims();
    let wiring = inner.wiring();
    let profile = BiniusProfile::R10V1;
    agree(pcs.profile() == profile.pcs_profile())?;

    let m_in = inner_terms.n_rows(log_dim);
    let m_out = outer_terms.n_rows(log_dim);
    let fields = VkFields {
        format: VkFormat::V1,
        digest: DigestWidth::Keccak208V1,
        profile,
        q: u8::try_from(pcs.profile().n_queries()).map_err(|_| Error::WrapperMismatch)?,
        g_q: u8::try_from(pcs.query_grind_bits()).map_err(|_| Error::WrapperMismatch)?,
        d0: narrow(log_dim, VkField::D0)?,
        d1: narrow(pcs.t1_log_dim(), VkField::D1)?,
        arities,
        grinds,
        ell_pi: narrow(inner.log_witness_elems(), VkField::LogPi)?,
        layout: match inner.pi_layout() {
            Some(zk_pi::PiLayout::H) => PiLayout::H,
            Some(zk_pi::PiLayout::I) => PiLayout::I,
            // The wrapper always proves a hiding trace π.
            None => return Err(Error::WrapperMismatch),
        },
        n_pre: narrow(outer_terms.log_pre, VkField::NPre)?,
        ell_wit: narrow(outer_terms.log_priv, VkField::LogWit)?,
        n_g: narrow(m_n + m_d, VkField::NG)?,
        n_inout: narrow(inner_cs.n_inout, VkField::NInout)?,
        n_const: narrow(inner_cs.n_const(), VkField::NConst)?,
        n_enc: narrow(
            inout_kinds
                .iter()
                .filter(|&&kind| kind == InoutKind::Ciphertext)
                .count(),
            VkField::NEnc,
        )?,
        runs,
        stmt_run,
        n_dyn: narrow(n_dyn, VkField::NDyn)?,
        ell_dyn: narrow(outer_terms.log_dyn, VkField::LogDyn)?,
        tau: narrow(inner_terms.log_terms, VkField::Tau)?,
        par: inner_terms.parity(),
        n_i: narrow(inner_terms.n_vars, VkField::NI)?,
        ell_sw: narrow(wiring.log_segment_words(), VkField::LogSw)?,
        ell_cons: narrow(wiring.log_constraint_point(), VkField::LogCons)?,
        ell_m: narrow(outer_terms.log_rows, VkField::LogM)?,
        ell_col: narrow(outer_terms.log_col, VkField::LogCol)?,
        n_out: narrow(outer_terms.n_vars, VkField::NOut)?,
        tau_out: narrow(outer_terms.log_terms, VkField::TauOut)?,
        m_in: narrow(m_in, VkField::MIn)?,
        m_out: narrow(m_out, VkField::MOut)?,
    };
    agree(
        inner_cs.log_segment_words(InoutSegment::Public) == wiring.log_segment_words(),
    )?;

    // The wrapper computes the same constants for its own checks.
    let inner_params = verifier.inner_params();
    agree(
        (
            inner_params.log_terms,
            inner_params.parity,
            inner_params.n_vars,
        ) == (
            inner_terms.log_terms,
            inner_terms.parity() == 1,
            inner_terms.n_vars,
        ),
    )?;
    let outer_params = verifier.outer_params();
    agree(
        (
            outer_params.log_terms,
            outer_params.n_vars,
            outer_params.log_col,
        ) == (
            outer_terms.log_terms,
            outer_terms.n_vars,
            outer_terms.log_col,
        ),
    )?;
    agree((verifier.m_in(), verifier.m_out()) == (m_in, m_out))?;
    Ok((VkCore::try_from(fields)?, inner_terms, outer_terms))
}

fn split_rows(rows: Vec<B128>, log_dim: usize) -> Vec<Vec<B128>> {
    rows.chunks_exact(1 << log_dim)
        .map(<[B128]>::to_vec)
        .collect()
}

/// The run table of `z_dyn`: the wires before the statement block and
/// the wires after it, each cut into maximal blocks of observed elements then challenges, equal
/// consecutive blocks merged into one run; `stmt_run` is the number of runs before the block.
pub fn run_table(kinds: &[InoutKind]) -> Result<(Vec<Run>, u16), Error> {
    let start = kinds.iter().position(|&kind| kind == InoutKind::Statement);
    let end = kinds.iter().rposition(|&kind| kind == InoutKind::Statement);
    let (before, after) = match (start, end) {
        (Some(start), Some(end)) => {
            if kinds[start..=end]
                .iter()
                .any(|&kind| kind != InoutKind::Statement)
            {
                return Err(Error::StatementBlock);
            }
            (&kinds[..start], &kinds[end + 1..])
        }
        _ => (kinds, &[][..]),
    };
    let mut runs = runs_of(before)?;
    let stmt_run = narrow(runs.len(), VkField::StmtRun)?;
    runs.extend(runs_of(after)?);
    if runs.len() > MAX_RUNS {
        return Err(Error::TooManyRuns);
    }
    Ok((runs, stmt_run))
}

fn runs_of(kinds: &[InoutKind]) -> Result<Vec<Run>, Error> {
    let mut runs: Vec<Run> = Vec::new();
    let mut rest = kinds;
    while !rest.is_empty() {
        let n_obs = rest
            .iter()
            .take_while(|&&kind| matches!(kind, InoutKind::Ciphertext | InoutKind::Clear))
            .count();
        let n_smp = rest[n_obs..]
            .iter()
            .take_while(|&&kind| kind == InoutKind::Challenge)
            .count();
        if n_obs + n_smp == 0 {
            return Err(Error::UnknownWire);
        }
        let (Ok(n_obs), Ok(n_smp)) = (u16::try_from(n_obs), u16::try_from(n_smp)) else {
            return Err(Error::LongBlock);
        };
        rest = &rest[usize::from(n_obs) + usize::from(n_smp)..];
        match runs.last_mut() {
            Some(last)
                if last.n_obs == n_obs
                    && last.n_smp == n_smp
                    && last.repeat < u16::MAX =>
            {
                last.repeat += 1;
            }
            _ => runs.push(Run {
                n_obs,
                n_smp,
                repeat: 1,
            }),
        }
    }
    Ok(runs)
}
