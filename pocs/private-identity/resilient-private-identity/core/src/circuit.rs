//! The inputs of the three Noir circuits by parameter name, built from a witness. The
//! same values serialize to `Prover.toml` for nargo and to an input map for noir_js.

use alloy_primitives::B256;
use ark_bn254::{
    Fq,
    Fr,
    G1Affine,
};
use ark_ff::{
    BigInteger,
    PrimeField,
};
use serde::Serialize;

use crate::{
    poseidon::{
        hash_attr,
        hash_enrollment_nullifier,
        hash_leaf,
        hash_nullifier,
    },
    types::{
        DleqProof,
        MerklePath,
        Predicate,
        SvdwWitnesses,
    },
};

const MERKLE_DEPTH: usize = 20;

/// What the link proof (pi_link) shows: the blinded request and the identity
/// commitment come from one user id.
#[derive(Debug, Clone)]
pub struct LinkWitness {
    pub user_id_hash: Fr,
    pub salt: Fr,
    pub r: Fr,
    pub g_id: G1Affine,
    pub identity_commitment: Fr,
    pub blinded_request: G1Affine,
    pub svdw: SvdwWitnesses,
}

/// What the enrollment proof shows: the leaf seals the holder's attributes, and the
/// enrollment nullifier comes from the MPC network's key.
#[derive(Debug, Clone)]
pub struct EnrollmentWitness {
    pub identity_secret: Fr,
    pub attrs: [Fr; 4],
    pub version: u32,
    pub g_id: G1Affine,
    pub raw_nullifier: G1Affine,
    pub mpc_public_key: G1Affine,
    pub dleq: DleqProof,
}

impl EnrollmentWitness {
    pub fn leaf(&self) -> Fr {
        hash_leaf(
            self.identity_secret,
            hash_attr(Fr::from(u64::from(self.version)), &self.attrs),
        )
    }

    pub fn enrollment_nullifier(&self) -> Fr {
        hash_enrollment_nullifier(
            fq_to_fr(self.raw_nullifier.x),
            fq_to_fr(self.raw_nullifier.y),
        )
    }
}

/// What the membership proof shows: a leaf of the tree answers the predicate, under
/// the relying party's external nullifier.
#[derive(Debug, Clone)]
pub struct MembershipWitness {
    pub identity_secret: Fr,
    pub attrs: [Fr; 4],
    pub version: u32,
    pub path: MerklePath,
    pub root: Fr,
    pub external_nullifier: Fr,
    pub predicate: Predicate,
}

impl MembershipWitness {
    pub fn nullifier(&self) -> Fr {
        hash_nullifier(self.identity_secret, self.external_nullifier)
    }

    /// Type 0 asks whether the attribute equals the value, type 1 whether it is set.
    pub fn predicate_result(&self) -> Fr {
        let selected = match self.predicate.attr_index {
            0 => self.attrs[0],
            _ => self.attrs[1],
        };
        let holds = match self.predicate.predicate_type {
            0 => selected == self.predicate.value,
            1 => selected == Fr::from(1u64),
            _ => false,
        };
        Fr::from(u64::from(holds))
    }
}

/// A witness for one of the circuits.
#[derive(Debug, Clone)]
pub enum Witness {
    Link(LinkWitness),
    Enrollment(EnrollmentWitness),
    Membership(MembershipWitness),
}

impl Witness {
    /// The circuit's package name under `circuits/`.
    pub fn circuit(&self) -> &'static str {
        match self {
            Self::Link(_) => "link_proof",
            Self::Enrollment(_) => "enrollment",
            Self::Membership(_) => "membership",
        }
    }

    /// The circuit's inputs by parameter name.
    pub fn inputs(&self) -> ProverInput {
        match self {
            Self::Link(w) => ProverInput::Link(w.into()),
            Self::Enrollment(w) => ProverInput::Enrollment(w.into()),
            Self::Membership(w) => ProverInput::Membership(w.into()),
        }
    }

    /// The public inputs a proof of this witness carries, in circuit order.
    pub fn public_inputs(&self) -> Vec<B256> {
        let words = match self {
            Self::Link(w) => vec![
                fr_word(w.identity_commitment),
                fq_word(w.blinded_request.x),
                fq_word(w.blinded_request.y),
                fq_word(w.g_id.x),
                fq_word(w.g_id.y),
            ],
            Self::Enrollment(w) => vec![
                fr_word(w.leaf()),
                fr_word(w.enrollment_nullifier()),
                fq_word(w.mpc_public_key.x),
                fq_word(w.mpc_public_key.y),
                fq_word(w.g_id.x),
                fq_word(w.g_id.y),
            ],
            Self::Membership(w) => vec![
                fr_word(w.root),
                fr_word(w.nullifier()),
                fr_word(w.external_nullifier),
                fr_word(Fr::from(u64::from(w.version))),
                fr_word(Fr::from(u64::from(w.predicate.predicate_type))),
                fr_word(Fr::from(u64::from(w.predicate.attr_index))),
                fr_word(w.predicate.value),
                fr_word(w.predicate_result()),
            ],
        };
        words.into_iter().map(B256::from).collect()
    }
}

/// One circuit's inputs; serializes as the inner struct.
#[derive(Serialize)]
#[serde(untagged)]
pub enum ProverInput {
    Link(LinkProofProverInput),
    Enrollment(EnrollmentProverInput),
    Membership(MembershipProverInput),
}

/// A BN254 base field element reduced into the scalar field, as the circuits hash
/// curve coordinates.
pub fn fq_to_fr(fq: Fq) -> Fr {
    Fr::from_le_bytes_mod_order(&fq.into_bigint().to_bytes_le())
}

fn fr_word(x: Fr) -> [u8; 32] {
    x.into_bigint()
        .to_bytes_be()
        .try_into()
        .expect("a 32-byte field element")
}

fn fq_word(x: Fq) -> [u8; 32] {
    x.into_bigint()
        .to_bytes_be()
        .try_into()
        .expect("a 32-byte field element")
}

/// A field element as the decimal string Noir reads.
fn decimal(x: impl PrimeField) -> String {
    x.into_bigint().to_string()
}

// Field names MUST match the Noir circuits' parameters.

#[derive(Serialize)]
pub struct MembershipProverInput {
    root: String,
    nullifier: String,
    external_nullifier: String,
    version: String,
    predicate_type: String,
    predicate_attr_index: String,
    predicate_value: String,
    predicate_result: String,
    identity_secret: String,
    attr0: String,
    attr1: String,
    attr2: String,
    attr3: String,
    proof_length: String,
    leaf_index_bits: Vec<String>,
    merkle_path: Vec<String>,
}

impl From<&MembershipWitness> for MembershipProverInput {
    fn from(w: &MembershipWitness) -> Self {
        // LeanIMT proofs may be shorter than MERKLE_DEPTH; the circuit reads
        // `proof_length` of the padded path.
        let mut siblings = w.path.siblings.clone();
        siblings.resize(MERKLE_DEPTH, Fr::from(0u64));
        let mut bits = w.path.indices.clone();
        bits.resize(MERKLE_DEPTH, 0);
        Self {
            root: decimal(w.root),
            nullifier: decimal(w.nullifier()),
            external_nullifier: decimal(w.external_nullifier),
            version: w.version.to_string(),
            predicate_type: w.predicate.predicate_type.to_string(),
            predicate_attr_index: w.predicate.attr_index.to_string(),
            predicate_value: decimal(w.predicate.value),
            predicate_result: decimal(w.predicate_result()),
            identity_secret: decimal(w.identity_secret),
            attr0: decimal(w.attrs[0]),
            attr1: decimal(w.attrs[1]),
            attr2: decimal(w.attrs[2]),
            attr3: decimal(w.attrs[3]),
            proof_length: w.path.siblings.len().to_string(),
            leaf_index_bits: bits.iter().map(ToString::to_string).collect(),
            merkle_path: siblings.into_iter().map(decimal).collect(),
        }
    }
}

#[derive(Serialize)]
pub struct EnrollmentProverInput {
    leaf: String,
    enrollment_nullifier: String,
    mpc_public_key_x: String,
    mpc_public_key_y: String,
    g_id_x: String,
    g_id_y: String,
    identity_secret: String,
    version: String,
    attr0: String,
    attr1: String,
    attr2: String,
    attr3: String,
    raw_nullifier_x: String,
    raw_nullifier_y: String,
    chaum_pedersen_c: String,
    chaum_pedersen_z: String,
}

impl From<&EnrollmentWitness> for EnrollmentProverInput {
    fn from(w: &EnrollmentWitness) -> Self {
        Self {
            leaf: decimal(w.leaf()),
            enrollment_nullifier: decimal(w.enrollment_nullifier()),
            mpc_public_key_x: decimal(w.mpc_public_key.x),
            mpc_public_key_y: decimal(w.mpc_public_key.y),
            g_id_x: decimal(w.g_id.x),
            g_id_y: decimal(w.g_id.y),
            identity_secret: decimal(w.identity_secret),
            version: w.version.to_string(),
            attr0: decimal(w.attrs[0]),
            attr1: decimal(w.attrs[1]),
            attr2: decimal(w.attrs[2]),
            attr3: decimal(w.attrs[3]),
            raw_nullifier_x: decimal(w.raw_nullifier.x),
            raw_nullifier_y: decimal(w.raw_nullifier.y),
            chaum_pedersen_c: decimal(w.dleq.c),
            chaum_pedersen_z: decimal(w.dleq.z),
        }
    }
}

#[derive(Serialize)]
pub struct LinkProofProverInput {
    identity_commitment: String,
    blinded_request_x: String,
    blinded_request_y: String,
    g_id_x: String,
    g_id_y: String,
    user_id_hash: String,
    salt: String,
    r: String,
    svdw_index: String,
    svdw_w: String,
    svdw_inv_w2: String,
    non_qr_witness_0: String,
    non_qr_witness_1: String,
}

impl From<&LinkWitness> for LinkProofProverInput {
    fn from(w: &LinkWitness) -> Self {
        Self {
            identity_commitment: decimal(w.identity_commitment),
            blinded_request_x: decimal(w.blinded_request.x),
            blinded_request_y: decimal(w.blinded_request.y),
            g_id_x: decimal(w.g_id.x),
            g_id_y: decimal(w.g_id.y),
            user_id_hash: decimal(w.user_id_hash),
            salt: decimal(w.salt),
            r: decimal(w.r),
            svdw_index: w.svdw.index.to_string(),
            svdw_w: decimal(w.svdw.w),
            svdw_inv_w2: decimal(w.svdw.inv_w2),
            non_qr_witness_0: decimal(w.svdw.non_qr_witnesses[0]),
            non_qr_witness_1: decimal(w.svdw.non_qr_witnesses[1]),
        }
    }
}
