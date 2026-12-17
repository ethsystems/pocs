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
    ports::{
        merkle::TreeCap,
        prover::ProofSystem,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Profile {
    pub hash: HashScheme,
    pub proof_system: ProofSystem,
    pub note_cipher: NoteCipher,
    pub audit_cipher: AuditCipher,
    pub public_inputs: PublicInputEncoding,
    pub payload: PayloadFormat,
    pub tree_cap: TreeCap,
}

impl Profile {
    /// This PoC as deployed: Poseidon over BN254, UltraHonk, sealring over secp256k1
    /// for both the note and audit channels, and trees capped at their circuit depth.
    pub const ULTRAHONK_POSEIDON_V1: Self = Self {
        hash: HashScheme::PoseidonBn254V1,
        proof_system: ProofSystem::UltraHonkV1,
        note_cipher: NoteCipher::SealringK256V1,
        audit_cipher: AuditCipher::SealringK256V1,
        public_inputs: PublicInputEncoding::Bn254FieldV1,
        payload: PayloadFormat::V1,
        tree_cap: TreeCap::CircuitDepthV1,
    };

    /// The shielded-pool-pq profile: tagged Keccak, Binius64 R10 proofs, 32-byte
    /// public-input words, X-Wing sealring for both the note and audit channels, and
    /// trees capped at their circuit depth.
    pub const BINIUS64_KECCAK_V1: Self = Self {
        hash: HashScheme::KeccakPqspV1,
        proof_system: ProofSystem::Binius64R10V1,
        note_cipher: NoteCipher::SealringXWingV1,
        audit_cipher: AuditCipher::SealringXWingV1,
        public_inputs: PublicInputEncoding::Bytes32WordsV1,
        payload: PayloadFormat::V1,
        tree_cap: TreeCap::CircuitDepthV1,
    };
}

/// The code a pool exposes as `DEPLOYMENT_PROFILE`, so a client reads its `Profile` from
/// the chain. Code 0 is invalid, and a code is never reassigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DeploymentProfile {
    UltraHonkPoseidonV1 = 1,
    Binius64KeccakV1 = 2,
}

impl DeploymentProfile {
    pub const fn profile(self) -> Profile {
        match self {
            Self::UltraHonkPoseidonV1 => Profile::ULTRAHONK_POSEIDON_V1,
            Self::Binius64KeccakV1 => Profile::BINIUS64_KECCAK_V1,
        }
    }
}

/// A `DEPLOYMENT_PROFILE` code this build does not know, 0 included.
#[derive(Debug, thiserror::Error)]
#[error("unknown deployment profile code {0}")]
pub struct UnknownDeploymentProfile(pub u8);

impl TryFrom<u8> for DeploymentProfile {
    type Error = UnknownDeploymentProfile;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        match code {
            1 => Ok(Self::UltraHonkPoseidonV1),
            2 => Ok(Self::Binius64KeccakV1),
            unknown => Err(UnknownDeploymentProfile(unknown)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [DeploymentProfile; 2] = [
        DeploymentProfile::UltraHonkPoseidonV1,
        DeploymentProfile::Binius64KeccakV1,
    ];

    #[test]
    fn deployment_profile_round_trips_through_its_code() {
        for profile in ALL {
            assert_eq!(
                DeploymentProfile::try_from(profile as u8).ok(),
                Some(profile)
            );
        }
    }

    #[test]
    fn deployment_profile_refuses_code_zero_and_unknown_codes() {
        for code in [0u8, 3, u8::MAX] {
            assert!(DeploymentProfile::try_from(code).is_err(), "{code}");
        }
    }
}
