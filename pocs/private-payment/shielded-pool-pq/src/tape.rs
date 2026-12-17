//! A proof in the Rust transcript layout (messages and advice in reading order) to the calldata
//! of SPEC.md Proof body through `pq_calldata::encode`.
//!
//! The conversion replays the transcript the way the verifier reads it (transcript rows 1–16 with
//! the run table of the VK), so every field is cut out where the verifier reads it, and the advice
//! is cut with the layout of the query indices the replay samples.

use binius_field::Ghash128b as B128;
use binius_iop::pcs::{
    merkle::{
        multiproof_cap_len,
        multiproof_len,
    },
    params::PcsParams,
    query::QueryLayout,
};
use binius_transcript::{
    VerifierTranscript,
    fiat_shamir::{
        CanSample,
        CanSampleBits,
        HasherChallenger,
    },
};
use pq_calldata::{
    DIGEST_LEN,
    Digest,
    ELEM,
    Elem,
    PhaseBParts,
    ProofParts,
    SALT,
    TERMINAL,
    TERMINAL_ROUNDS,
    TreeParts,
    VkCore,
};
use pq_keccak_suite::KeccakFs;

type Ch = HasherChallenger<KeccakFs>;

/// A proof the replay cannot cut into calldata.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the proof ends inside a transcript read")]
    Truncated(#[source] binius_transcript::Error),
    #[error("the proof has bytes after the advice")]
    Trailing(#[source] binius_transcript::Error),
    #[error("the proof of work before {0:?} fails")]
    ProofOfWork(GrindSite),
    #[error("a tree opening has more leaves or values than its wire counts hold")]
    Counts,
    #[error("the parts do not fit the VK's calldata layout")]
    Encode(#[from] pq_calldata::EncodeError),
}

/// A proof-of-work site, in transcript order (SPEC.md Verifier checks, 2.s).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrindSite {
    /// 2.γ, after σ.
    Gamma,
    /// 2.r′, before the r′ challenges.
    RPrime,
    /// 2.r_j, the oracle fold of Phase B round `j`.
    Fold(usize),
    /// 2.q, before the query indices.
    Query,
}

struct Replay {
    t: VerifierTranscript<Ch>,
}

impl Replay {
    fn msg(&mut self, n: usize) -> Result<Vec<u8>, Error> {
        let mut buf = vec![0u8; n];
        self.t
            .message()
            .read_bytes(&mut buf)
            .map_err(Error::Truncated)?;
        Ok(buf)
    }

    fn elems(&mut self, n: usize) -> Result<Vec<Elem>, Error> {
        Ok(self.msg(ELEM * n)?.as_chunks::<ELEM>().0.to_vec())
    }

    fn digest(&mut self) -> Result<Digest, Error> {
        let mut digest = [0; DIGEST_LEN];
        self.t
            .message()
            .read_bytes(&mut digest)
            .map_err(Error::Truncated)?;
        Ok(digest)
    }

    fn sample(&mut self) {
        let _: B128 = CanSample::sample(&mut self.t);
    }

    /// Reads the nonce and checks the work.
    fn grind(&mut self, site: GrindSite, bits: usize) -> Result<u64, Error> {
        let nonce = self.t.message().read::<u64>().map_err(Error::Truncated)?;
        self.t
            .verify_grind_sample(bits)
            .map_err(|_| Error::ProofOfWork(site))?;
        Ok(nonce)
    }

    fn advice(&mut self, n: usize) -> Result<Vec<u8>, Error> {
        let mut buf = vec![0u8; n];
        self.t
            .decommitment()
            .read_bytes(&mut buf)
            .map_err(Error::Truncated)?;
        Ok(buf)
    }

    fn advice_digests(&mut self, n: usize) -> Result<Vec<Digest>, Error> {
        Ok(self
            .advice(DIGEST_LEN * n)?
            .as_chunks::<DIGEST_LEN>()
            .0
            .to_vec())
    }

    fn advice_elems(&mut self, n: usize) -> Result<Vec<Elem>, Error> {
        Ok(self
            .advice(ELEM * n)?
            .as_chunks::<ELEM>()
            .0
            .iter()
            .map(be)
            .collect())
    }
}

fn be(e: &Elem) -> Elem {
    let mut r = *e;
    r.reverse();
    r
}

/// Part A values: 16 bytes little-endian each to 16 bytes big-endian.
fn be_values(bytes: &[u8]) -> Vec<u8> {
    bytes.as_chunks::<ELEM>().0.iter().flat_map(be).collect()
}

/// The wire counts of a tree opening of `leaves` leaves and `values` values.
fn counts(leaves: usize, values: usize) -> Result<(u8, u16), Error> {
    let m = u8::try_from(leaves).map_err(|_| Error::Counts)?;
    let v = u16::try_from(values).map_err(|_| Error::Counts)?;
    Ok((m, v))
}

/// The calldata of `proof` against the statement words `inout` and `vk_digest`.
pub fn to_calldata(
    vk: &VkCore,
    pcs: &PcsParams,
    vk_digest: &[u8; 32],
    inout: &[u64],
    proof: &[u8],
) -> Result<Vec<u8>, Error> {
    let d0 = pcs.log_dim();
    let mut r = Replay {
        t: VerifierTranscript::new(Ch::default(), proof.to_vec()),
    };
    // Rows 1–3.
    r.t.observe().write_bytes(vk_digest);
    for w in inout {
        r.t.observe().write_bytes(&w.to_le_bytes());
    }
    let t0_root = r.digest()?;
    // Rows 4–5: the run table.
    let mut inner = Vec::new();
    let f = vk.fields();
    for run in &f.runs {
        for _ in 0..run.repeat {
            inner.extend(r.elems(usize::from(run.n_obs))?);
            for _ in 0..run.n_smp {
                r.sample();
            }
        }
    }
    let n_f3 = usize::try_from(f.n_enc).map_err(|_| Error::Counts)? + 2;
    let holo_inner = inner.split_off(n_f3.min(inner.len()));
    let inner_f3 = inner;
    // Row 6.
    let t1_root = r.digest()?;
    // Row 7.
    let l_m = usize::from(f.ell_m);
    for _ in 0..l_m {
        r.sample();
    }
    let mut outer = r.elems(1)?;
    r.sample();
    for _ in 0..l_m {
        outer.extend(r.elems(2)?);
        r.sample();
    }
    outer.extend(r.elems(1 + 3)?);
    r.sample();
    r.sample();
    outer.extend(r.elems(3)?);
    // Row 8.
    r.sample();
    let sigma = r.elems(2)?;
    let nonce_gamma = r.grind(GrindSite::Gamma, pcs.batch_grind_bits())?;
    r.sample();
    // Rows 9–10.
    r.sample();
    let mut phase_a = Vec::new();
    for _ in 0..d0 {
        phase_a.extend(r.elems(2)?);
        r.sample();
    }
    let claims = r.elems(5)?;
    // Row 11: the outer GKR.
    r.sample();
    r.sample();
    let tau_out = usize::from(f.tau_out);
    let mut outer_gkr = Vec::new();
    for _ in 0..tau_out {
        outer_gkr.extend(r.elems(1)?);
        r.sample();
    }
    for layer in 0..6 {
        for _ in 0..tau_out + layer {
            outer_gkr.extend(r.elems(2)?);
            r.sample();
        }
        outer_gkr.extend(r.elems(2)?);
        r.sample();
    }
    // Row 12.
    r.sample();
    let mut a_prime = Vec::new();
    for _ in 0..d0 {
        a_prime.extend(r.elems(2)?);
        r.sample();
    }
    a_prime.extend(r.elems(5)?);
    // Row 13.
    let nonce_r = r.grind(GrindSite::RPrime, pcs.batch_grind_bits())?;
    for _ in 0..3 {
        r.sample();
    }
    // Row 14.
    let mut phase_b = PhaseBParts::default();
    for round in 1..=d0 {
        phase_b.c.extend(r.elems(1)?);
        if phase_b.roots.len() < pcs.fold_arities().len()
            && round == pcs.commit_round(phase_b.roots.len() + 1)
        {
            phase_b.roots.push(r.digest()?);
        }
        if round == pcs.terminal_round() {
            phase_b.terminal = r.elems(TERMINAL)?;
        }
        if round <= pcs.n_oracle_folds() {
            let nonce = r.grind(GrindSite::Fold(round), pcs.fold_grind_bits(round))?;
            phase_b.nonces.push(nonce);
        }
        r.sample();
    }
    // Row 15.
    let nonce_q = r.grind(GrindSite::Query, pcs.query_grind_bits())?;
    let indices: Vec<usize> = (0..vk.queries())
        .map(|_| {
            let index: u32 = CanSampleBits::sample_bits(&mut r.t, pcs.index_bits());
            usize::try_from(index).expect("a u32 query index fits usize")
        })
        .collect();
    // Row 16.
    r.sample();
    let mut terminal_sc = Vec::new();
    for _ in 0..TERMINAL_ROUNDS {
        terminal_sc.extend(r.elems(2)?);
        r.sample();
    }

    // Advice.
    let query = QueryLayout::new(pcs, &indices);
    let hints = r.advice_elems(pcs.n_oracle_folds() + 1)?;
    let t0_depth = pcs.index_bits() - 1;
    let t1_depth = pcs.index_bits() - pcs.t1_log_lift();
    let mut trees = Vec::new();
    // T0 and T1: per leaf, the salt then the values.
    for (leaves, per_leaf, depth) in [
        (&query.t0_leaves, 4, t0_depth),
        (&query.t1_leaves, 2, t1_depth),
    ] {
        let mut bytes = Vec::new();
        for _ in 0..leaves.len() {
            let raw = r.advice(SALT + ELEM * per_leaf)?;
            let (salt, values) = raw.split_at(SALT);
            bytes.extend(salt);
            bytes.extend(be_values(values));
        }
        let (m, v) = counts(leaves.len(), leaves.len() * per_leaf)?;
        trees.push(TreeParts {
            m,
            v,
            leaves: bytes,
            siblings: r.advice_digests(multiproof_len(leaves, depth))?,
        });
    }
    // F-trees: the sent values only; the leaf count m is the number of opened leaves.
    for (k, f) in query.f_trees.iter().enumerate() {
        let n_sent: usize = f.leaves.iter().map(|&l| f.sent_offsets(l).count()).sum();
        let raw = r.advice(ELEM * n_sent)?;
        let (m, v) = counts(f.leaves.len(), n_sent)?;
        trees.push(TreeParts {
            m,
            v,
            leaves: be_values(&raw),
            siblings: r
                .advice_digests(multiproof_len(&f.leaves, pcs.tree_depth(k + 1)))?,
        });
    }
    // The setup tree S, opened against the cap.
    let m_rows = vk.setup_rows();
    let n0 = query.t0_leaves.len();
    let raw = r.advice(ELEM * n0 * 2 * m_rows)?;
    let cap_bits = pcs.profile().log_setup_cap();
    let (m, v) = counts(n0, n0 * 2 * m_rows)?;
    trees.push(TreeParts {
        m,
        v,
        leaves: be_values(&raw),
        siblings: r.advice_digests(multiproof_cap_len(
            &query.t0_leaves,
            t0_depth,
            cap_bits,
        ))?,
    });
    r.t.finalize().map_err(Error::Trailing)?;

    let parts = ProofParts {
        statement: inout.to_vec(),
        t0_root,
        inner_f3,
        holo_inner,
        t1_root,
        outer,
        sigma,
        nonce_gamma,
        phase_a,
        claims,
        outer_gkr,
        a_prime,
        nonce_r,
        phase_b,
        nonce_q,
        terminal_sc,
        hints,
        trees,
    };
    Ok(pq_calldata::encode(vk, &parts)?)
}
