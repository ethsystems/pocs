//! One deployment's choice at every swap point. Each field is a versioned enum whose
//! variants are the schemes this crate implements; the actors and adapters read the
//! fields they need and `match` on them.

use crate::{
    crypto::encryption::{
        AuditCipher,
        NoteCipher,
    },
    domain::{
        payload::PayloadFormat,
        public_inputs::PublicInputEncoding,
    },
    hash::HashScheme,
    ports::prover::ProofSystem,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Profile {
    pub hash: HashScheme,
    pub proof_system: ProofSystem,
    pub note_cipher: NoteCipher,
    pub audit_cipher: AuditCipher,
    pub public_inputs: PublicInputEncoding,
    pub payload: PayloadFormat,
}

impl Profile {
    /// This PoC as deployed: Poseidon over BN254, UltraHonk, and sealring over
    /// secp256k1 for both the note and audit channels.
    pub const ULTRAHONK_POSEIDON_V1: Self = Self {
        hash: HashScheme::PoseidonBn254V1,
        proof_system: ProofSystem::UltraHonkV1,
        note_cipher: NoteCipher::SealringK256V1,
        audit_cipher: AuditCipher::SealringK256V1,
        public_inputs: PublicInputEncoding::Bn254FieldV1,
        payload: PayloadFormat::V1,
    };
}

/// The code a pool exposes as `DEPLOYMENT_PROFILE`, so a client reads its `Profile` from
/// the chain. Code 0 is invalid, and a code is never reassigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DeploymentProfile {
    UltraHonkPoseidonV1 = 1,
}

impl DeploymentProfile {
    pub const fn profile(self) -> Profile {
        match self {
            Self::UltraHonkPoseidonV1 => Profile::ULTRAHONK_POSEIDON_V1,
        }
    }
}
