//! The MPC network in one process: one secret split into Shamir shares, and each node
//! answers a blinded request with its share and a DLEQ proof. The caller supplies the
//! randomness, so a seeded run builds the same network and the same answers.

use ark_bn254::{
    Fr,
    G1Affine,
    G1Projective,
};
use ark_ec::{
    AffineRepr,
    CurveGroup,
};
use ark_ff::UniformRand;
use rand_chacha::rand_core::RngCore;

use crate::{
    domain::voprf::{
        prove_dleq,
        share_secret,
    },
    types::{
        DleqProof,
        PartialEvaluation,
    },
};

pub struct Network {
    shares: Vec<(usize, Fr)>,
    secret: Fr,
    public_key: G1Affine,
    threshold: usize,
}

impl Network {
    /// A random secret split among `nodes`, any `threshold` of which combine.
    pub fn new(threshold: usize, nodes: usize, rng: &mut impl RngCore) -> Self {
        let secret = Fr::rand(rng);
        Self {
            shares: share_secret(secret, threshold, nodes, rng),
            secret,
            public_key: (G1Projective::from(G1Affine::generator()) * secret)
                .into_affine(),
            threshold,
        }
    }

    pub fn public_key(&self) -> G1Affine {
        self.public_key
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Every node's partial evaluation of `blinded`, with its DLEQ proof.
    pub fn evaluate(
        &self,
        blinded: G1Affine,
        rng: &mut impl RngCore,
    ) -> Vec<PartialEvaluation> {
        self.shares
            .iter()
            .map(|&(node_index, share)| {
                let (partial, proof) = prove_dleq(share, blinded, rng);
                PartialEvaluation {
                    node_index,
                    partial,
                    proof,
                }
            })
            .collect()
    }

    /// The node's public key share.
    pub fn node_public_key(&self, node_index: usize) -> G1Affine {
        let (_, share) = self
            .shares
            .iter()
            .find(|(index, _)| *index == node_index)
            .expect("node index not found");
        (G1Projective::from(G1Affine::generator()) * share).into_affine()
    }

    /// A DLEQ proof that log_G(PK) == log_{G_id}(raw_nullifier). A real network
    /// produces it jointly; this one holds the whole secret.
    pub fn aggregate_dleq_proof(
        &self,
        g_id: G1Affine,
        raw_nullifier: G1Affine,
        rng: &mut impl RngCore,
    ) -> DleqProof {
        let (q, proof) = prove_dleq(self.secret, g_id, rng);
        assert_eq!(q, raw_nullifier, "raw_nullifier must equal secret * g_id");
        proof
    }
}
