//! SPEC "Compliance note", "State commitment", and "Velocity nullifier":
//!
//! ```text
//! facts = Poseidon1(counterparty_0, amount_out_0, counterparty_1, amount_out_1, exit)
//! state = Poseidon1(epoch, seq, commit(s), flags, facts)
//! CN    = Poseidon1(CN_TAG, owner_pubkey, state, salt)
//! vn    = Poseidon1(VN_TAG, spending_key, epoch, seq)
//! ```
//!
//! `commit(s)` (SPEC "State commitment") is `policy::commit::commit`; its `STATE_TAG`
//! is computed by the caller from the deployed policy source (cross-track-constraints:
//! "`state::commit` takes the tag as a parameter") and passed in here as a plain
//! `Bytes32`, matching the Noir mirror's signature.

use ark_bn254::Fr;

use crate::{
    CN_TAG,
    VN_TAG,
    error::CryptoError,
    hash::{
        HashScheme,
        keccak_tagged,
        tags,
    },
    policy::{
        Policy,
        commit::commit as policy_commit,
    },
    poseidon::{
        poseidon4,
        poseidon5,
    },
    types::{
        Bytes32,
        Epoch,
        Flags,
        Seq,
    },
};

use super::keys::{
    OwnerPubkey,
    SpendingKey,
};

/// SPEC "Compliance note": the counterparty, per-output amount, and exit destination
/// the pool commits alongside `flags`. No policy state slot can hold any of these
/// (slots are `u64`, `counterparty[i]` is a field-wide pubkey, `exit` is a 160-bit
/// address), so without `facts` a decrypted chain has no answer to "who was paid".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    pub counterparty: [Bytes32; 2],
    pub amount_out: [u64; 2],
    pub exit: Bytes32,
}

impl Facts {
    pub fn hash(&self, scheme: HashScheme) -> Result<Bytes32, CryptoError> {
        match scheme {
            HashScheme::PoseidonBn254V1 => {
                let c0 = Fr::try_from(self.counterparty[0])?;
                let c1 = Fr::try_from(self.counterparty[1])?;
                let exit = Fr::try_from(self.exit)?;
                let hash = poseidon5(
                    c0,
                    Fr::from(self.amount_out[0]),
                    c1,
                    Fr::from(self.amount_out[1]),
                    exit,
                );
                Ok(Bytes32::from(hash))
            }
            HashScheme::KeccakPqspV1 => Ok(keccak_tagged(
                &tags::FACTS,
                &[
                    self.counterparty[0].as_ref(),
                    &self.amount_out[0].to_le_bytes(),
                    self.counterparty[1].as_ref(),
                    &self.amount_out[1].to_le_bytes(),
                    self.exit.as_ref(),
                ],
            )),
        }
    }
}

/// SPEC "State commitment": one gated transaction's committed slot state, flags, and
/// facts, for one `(epoch, seq)` position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateCommitment {
    pub epoch: Epoch,
    pub seq: Seq,
    pub flags: Flags,
    pub facts: Facts,
}

impl StateCommitment {
    /// `tag` is `STATE_TAG` (`policy::commit::state_tag::<P>(policy_source_hash)`),
    /// computed by the caller so this function stays free of file I/O.
    pub fn hash<P: Policy>(
        &self,
        scheme: HashScheme,
        tag: Bytes32,
        state: &P::State,
    ) -> Result<Bytes32, CryptoError> {
        let commit = policy_commit::<P>(scheme, tag, state)?;
        let facts = self.facts.hash(scheme)?;
        match scheme {
            HashScheme::PoseidonBn254V1 => {
                let hash = poseidon5(
                    Fr::from(self.epoch.0),
                    Fr::from(self.seq.0),
                    Fr::try_from(commit)?,
                    Fr::from(self.flags.as_u64()),
                    Fr::try_from(facts)?,
                );
                Ok(Bytes32::from(hash))
            }
            HashScheme::KeccakPqspV1 => Ok(keccak_tagged(
                &tags::STATE,
                &[
                    &self.epoch.0.to_le_bytes(),
                    &self.seq.0.to_le_bytes(),
                    commit.as_ref(),
                    &self.flags.as_u64().to_le_bytes(),
                    facts.as_ref(),
                ],
            )),
        }
    }
}

/// SPEC "Compliance note": a leaf in the commitment tree carrying the subject's
/// policy state for one epoch, generic over the deployed policy's state shape.
///
/// `Clone`/`Copy`/`Debug` are implemented by hand rather than derived: a derive would
/// add `P: Clone + Copy + Debug` bounds even though only `P::State` (already bounded
/// by `Policy`) is stored, and policy marker types like `ReferencePolicy` are
/// zero-sized units with no such derives of their own.
pub struct ComplianceNote<P: Policy> {
    pub owner_pubkey: OwnerPubkey,
    pub epoch: Epoch,
    pub seq: Seq,
    /// MUST be a fresh random value per position (SPEC "Compliance note"): the
    /// attested key set is public, so an unsalted `CN` would fall to brute force.
    pub salt: Bytes32,
    pub flags: Flags,
    pub state: P::State,
    pub facts: Facts,
}

impl<P: Policy> Clone for ComplianceNote<P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: Policy> Copy for ComplianceNote<P> {}

impl<P: Policy> core::fmt::Debug for ComplianceNote<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ComplianceNote")
            .field("owner_pubkey", &self.owner_pubkey)
            .field("epoch", &self.epoch)
            .field("seq", &self.seq)
            .field("salt", &self.salt)
            .field("flags", &self.flags)
            .field("state", &self.state)
            .field("facts", &self.facts)
            .finish()
    }
}

impl<P: Policy> ComplianceNote<P> {
    pub fn state_commitment(
        &self,
        scheme: HashScheme,
        tag: Bytes32,
    ) -> Result<Bytes32, CryptoError> {
        StateCommitment {
            epoch: self.epoch,
            seq: self.seq,
            flags: self.flags,
            facts: self.facts,
        }
        .hash::<P>(scheme, tag, &self.state)
    }

    /// `CN = Poseidon1(CN_TAG, owner_pubkey, state, salt)`.
    pub fn commitment(
        &self,
        scheme: HashScheme,
        tag: Bytes32,
    ) -> Result<Bytes32, CryptoError> {
        let state = self.state_commitment(scheme, tag)?;
        compliance_commitment(scheme, self.owner_pubkey, state, self.salt)
    }
}

/// `CN = Poseidon1(CN_TAG, owner_pubkey, state, salt)`, exposed standalone for callers
/// (e.g. the auditor) that already hold a recomputed `state` hash and do not need to
/// reconstruct a full `ComplianceNote`.
pub fn compliance_commitment(
    scheme: HashScheme,
    owner_pubkey: OwnerPubkey,
    state: Bytes32,
    salt: Bytes32,
) -> Result<Bytes32, CryptoError> {
    match scheme {
        HashScheme::PoseidonBn254V1 => {
            let owner = owner_pubkey.field()?;
            let state_fr = Fr::try_from(state)?;
            let salt_fr = Fr::try_from(salt)?;
            let hash = poseidon4(*CN_TAG, owner, state_fr, salt_fr);
            Ok(Bytes32::from(hash))
        }
        HashScheme::KeccakPqspV1 => Ok(keccak_tagged(
            &tags::CN,
            &[
                owner_pubkey.as_bytes32().as_ref(),
                state.as_ref(),
                salt.as_ref(),
            ],
        )),
    }
}

/// SPEC "Velocity nullifier": `vn = Poseidon1(VN_TAG, spending_key, epoch, seq)`. An
/// entry in the pool's nullifier mapping, making each `(epoch, seq)` position within
/// one key single-use and keeping the compliance chain linear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VelocityNullifier(pub Bytes32);

impl VelocityNullifier {
    /// `MalformedKey` when the key is not a word of `scheme`.
    pub fn derive(
        scheme: HashScheme,
        spending_key: &SpendingKey,
        epoch: Epoch,
        seq: Seq,
    ) -> Result<Self, CryptoError> {
        match scheme {
            HashScheme::PoseidonBn254V1 => Ok(Self(Bytes32::from(poseidon4(
                *VN_TAG,
                spending_key.field()?,
                Fr::from(epoch.0),
                Fr::from(seq.0),
            )))),
            HashScheme::KeccakPqspV1 => Ok(Self(keccak_tagged(
                &tags::VN,
                &[
                    &spending_key.to_bytes(),
                    &epoch.0.to_le_bytes(),
                    &seq.0.to_le_bytes(),
                ],
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::reference::ReferencePolicy;

    const SCHEME: HashScheme = HashScheme::PoseidonBn254V1;

    fn owner() -> OwnerPubkey {
        SpendingKey::random(&mut rand::rng())
            .derive_owner_pubkey(SCHEME)
            .expect("a canonical key")
    }

    fn no_counterparty_facts() -> Facts {
        Facts {
            counterparty: [*crate::NO_COUNTERPARTY; 2],
            amount_out: [500, 0],
            exit: *crate::NO_EXIT,
        }
    }

    #[test]
    fn facts_hash_is_deterministic() {
        let f = no_counterparty_facts();
        assert_eq!(f.hash(SCHEME).unwrap(), f.hash(SCHEME).unwrap());
    }

    #[test]
    fn compliance_note_commitment_is_deterministic() {
        let note = ComplianceNote::<ReferencePolicy> {
            owner_pubkey: owner(),
            epoch: Epoch(100),
            seq: Seq(0),
            salt: Bytes32::from([7u8; 32]),
            flags: Flags::NONE,
            state: ReferencePolicy::zero(),
            facts: no_counterparty_facts(),
        };
        let tag = Bytes32::from([9u8; 32]);
        assert_eq!(
            note.commitment(SCHEME, tag).unwrap(),
            note.commitment(SCHEME, tag).unwrap()
        );
    }

    #[test]
    fn compliance_note_commitment_changes_with_salt() {
        let base = ComplianceNote::<ReferencePolicy> {
            owner_pubkey: owner(),
            epoch: Epoch(100),
            seq: Seq(0),
            salt: Bytes32::from([7u8; 32]),
            flags: Flags::NONE,
            state: ReferencePolicy::zero(),
            facts: no_counterparty_facts(),
        };
        let mut salted = base;
        salted.salt = Bytes32::from([8u8; 32]);
        let tag = Bytes32::from([9u8; 32]);
        assert_ne!(
            base.commitment(SCHEME, tag).unwrap(),
            salted.commitment(SCHEME, tag).unwrap()
        );
    }

    #[test]
    fn velocity_nullifier_is_deterministic() {
        let sk = SpendingKey::random(&mut rand::rng());
        let a = VelocityNullifier::derive(SCHEME, &sk, Epoch(100), Seq(3))
            .expect("a canonical key");
        let b = VelocityNullifier::derive(SCHEME, &sk, Epoch(100), Seq(3))
            .expect("a canonical key");
        assert_eq!(a, b);
    }

    /// shielded-pool-pq SPEC "Hashes": `facts` (128 bytes), `state` (104), `cn` (112)
    /// and `vn` (64), chained through the K = 1 `commit`.
    #[test]
    fn keccak_compliance_hashes_follow_the_spec_preimages() {
        use crate::{
            hash::spec_keccak,
            policy::commit::commit,
        };
        const KECCAK: HashScheme = HashScheme::KeccakPqspV1;

        let sk = SpendingKey::from_bytes(KECCAK, [0xfe; 32]).expect("any key");
        let owner = sk
            .derive_owner_pubkey(KECCAK)
            .expect("any key under Keccak");
        let facts = Facts {
            counterparty: [Bytes32::from([0xc0; 32]), *crate::NO_COUNTERPARTY],
            amount_out: [700, 1],
            exit: *crate::NO_EXIT,
        };
        let facts_hash = spec_keccak(
            &[
                &tags::FACTS,
                &[0xc0; 32],
                &700u64.to_le_bytes(),
                crate::NO_COUNTERPARTY.as_ref(),
                &1u64.to_le_bytes(),
                crate::NO_EXIT.as_ref(),
            ],
            128,
        );
        assert_eq!(facts.hash(KECCAK).unwrap(), facts_hash);

        let note = ComplianceNote::<ReferencePolicy> {
            owner_pubkey: owner,
            epoch: Epoch(20_000),
            seq: Seq(4),
            salt: Bytes32::from([0x5a; 32]),
            flags: Flags::FLAG_AGGREGATE,
            state: [123_456],
            facts,
        };
        let tag = Bytes32::from([0x77; 32]);
        let commit = commit::<ReferencePolicy>(KECCAK, tag, &note.state).unwrap();
        let state = spec_keccak(
            &[
                &tags::STATE,
                &20_000u64.to_le_bytes(),
                &4u64.to_le_bytes(),
                commit.as_ref(),
                &2u64.to_le_bytes(),
                facts_hash.as_ref(),
            ],
            104,
        );
        assert_eq!(note.state_commitment(KECCAK, tag).unwrap(), state);
        assert_eq!(
            note.commitment(KECCAK, tag).unwrap(),
            spec_keccak(
                &[
                    &tags::CN,
                    owner.as_bytes32().as_ref(),
                    state.as_ref(),
                    &[0x5a; 32]
                ],
                112,
            )
        );
        assert_eq!(
            VelocityNullifier::derive(KECCAK, &sk, Epoch(20_000), Seq(4))
                .expect("any key under Keccak")
                .0,
            spec_keccak(
                &[
                    &tags::VN,
                    &[0xfe; 32],
                    &20_000u64.to_le_bytes(),
                    &4u64.to_le_bytes(),
                ],
                64,
            )
        );
    }

    #[test]
    fn velocity_nullifier_differs_across_seq() {
        let sk = SpendingKey::random(&mut rand::rng());
        let a = VelocityNullifier::derive(SCHEME, &sk, Epoch(100), Seq(0))
            .expect("a canonical key");
        let b = VelocityNullifier::derive(SCHEME, &sk, Epoch(100), Seq(1))
            .expect("a canonical key");
        assert_ne!(a, b);
    }
}
