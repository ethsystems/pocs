//! The setup tree: every row encoded with the round-0 code, leaf `p` the coset
//! `{2p, 2p+1}` × all rows, unsalted leaves, the cap the `2^(R−1)` nodes at level `D0`.

use binius_field::Ghash128b as B128;
use binius_iop::pcs::{
    merkle::{
        leaf_digest,
        node_digest,
    },
    params::Profile,
};
use binius_iop_prover::pcs::encode::{
    CosetNtt,
    StreamedWord,
};
use binius_math::ntt::{
    NeighborsLastSingleThread,
    domain_context::GaoMateerOnTheFly,
};
use binius_utils::rayon::prelude::*;
use digest::Output;
use pq_keccak_suite::{
    Keccak26Leaf,
    Keccak26Suite,
};

/// A digest of the setup tree: 26 bytes.
pub type Digest = Output<Keccak26Leaf>;

/// The setup's `m` rows and its tree above the coset subtrees.
pub struct SetupTree {
    /// One word per row, each `2^D0` entries.
    rows: Vec<StreamedWord>,
    /// The `2^R` coset subtree roots, at level `D0 − 1`.
    coset_roots: Vec<Digest>,
    /// The `2^(R−1)` nodes at level `D0`.
    cap: Vec<Digest>,
}

impl SetupTree {
    /// Encodes `rows` (row-major, `2^log_dim` entries each) at the rate of `profile`, coset by
    /// coset, and hashes the tree.
    ///
    /// ## Preconditions
    ///
    /// * `rows` is non-empty and every row has `2^log_dim` entries
    pub fn commit(rows: Vec<Vec<B128>>, log_dim: usize, profile: Profile) -> Self {
        let rows = words(rows, log_dim, profile);
        let ntt = coset_ntt(log_dim, profile);
        let coset_roots = (0..1usize << profile.log_inv_rate())
            .into_par_iter()
            .map(|coset| subtree_root(leaf_digests(&encode_coset(&rows, &ntt, coset))))
            .collect::<Vec<_>>();
        Self::assemble(rows, coset_roots)
    }

    /// The tree of `rows` with its coset subtree roots given rather than computed. The caller
    /// checks the cap against the VK and the rows against the roots
    /// ([`Self::rows_hash_to_first_root`]).
    ///
    /// ## Preconditions
    ///
    /// * as [`Self::commit`], and `coset_roots` has `2^R` digests
    pub(crate) fn with_coset_roots(
        rows: Vec<Vec<B128>>,
        log_dim: usize,
        profile: Profile,
        coset_roots: Vec<Digest>,
    ) -> Self {
        assert_eq!(
            coset_roots.len(),
            1 << profile.log_inv_rate(),
            "precondition: 2^R coset roots"
        );
        Self::assemble(words(rows, log_dim, profile), coset_roots)
    }

    /// Whether the rows, encoded on coset 0, hash to the first coset root. Two different sets of
    /// rows differ at some position of every coset (a row is a message of `2^D0` coefficients and
    /// a coset has `2^D0` positions), so this check binds the rows to the roots.
    pub(crate) fn rows_hash_to_first_root(
        &self,
        log_dim: usize,
        profile: Profile,
    ) -> bool {
        let ntt = coset_ntt(log_dim, profile);
        subtree_root(leaf_digests(&encode_coset(&self.rows, &ntt, 0)))
            == self.coset_roots[0]
    }

    fn assemble(rows: Vec<StreamedWord>, coset_roots: Vec<Digest>) -> Self {
        let cap = coset_roots
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[left, right]| node_digest::<Keccak26Suite>(left, right))
            .collect::<Vec<_>>();
        Self {
            rows,
            coset_roots,
            cap,
        }
    }

    /// The row messages, in setup order.
    pub fn rows(&self) -> &[StreamedWord] {
        &self.rows
    }

    /// The `2^R` coset subtree roots.
    pub fn coset_roots(&self) -> &[Digest] {
        &self.coset_roots
    }

    /// The `2^(R−1)` cap nodes, left to right.
    pub fn cap(&self) -> &[Digest] {
        &self.cap
    }
}

fn words(rows: Vec<Vec<B128>>, log_dim: usize, profile: Profile) -> Vec<StreamedWord> {
    assert!(!rows.is_empty(), "precondition: the setup has a row");
    rows.into_iter()
        .map(|row| StreamedWord::new(row, log_dim, profile.log_inv_rate(), 0, 0, None))
        .collect()
}

/// The NTT of the round-0 code: `2^(D0 + R)` points.
fn coset_ntt(log_dim: usize, profile: Profile) -> CosetNtt {
    NeighborsLastSingleThread::new(GaoMateerOnTheFly::generate(
        log_dim + profile.log_inv_rate(),
    ))
}

/// The codeword of every row on coset `coset`, row by row.
fn encode_coset(rows: &[StreamedWord], ntt: &CosetNtt, coset: usize) -> Vec<Vec<B128>> {
    rows.iter()
        .map(|row| row.encode_coset(ntt, coset))
        .collect()
}

/// Leaf `p` of a coset: `[R_0(2p), …, R_{m−1}(2p), R_0(2p+1), …, R_{m−1}(2p+1)]`.
fn leaf_values(codewords: &[Vec<B128>], leaf: usize) -> Vec<B128> {
    (2 * leaf..2 * leaf + 2)
        .flat_map(|position| codewords.iter().map(move |codeword| codeword[position]))
        .collect()
}

/// The leaf digests of one encoded coset: one leaf per two positions.
fn leaf_digests(codewords: &[Vec<B128>]) -> Vec<Digest> {
    (0..codewords[0].len() / 2)
        .map(|leaf| leaf_digest::<Keccak26Suite>(&leaf_values(codewords, leaf)))
        .collect()
}

fn subtree_root(mut level: Vec<Digest>) -> Digest {
    while level.len() > 1 {
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[left, right]| node_digest::<Keccak26Suite>(left, right))
            .collect();
    }
    level.pop().expect("a subtree has a root")
}
