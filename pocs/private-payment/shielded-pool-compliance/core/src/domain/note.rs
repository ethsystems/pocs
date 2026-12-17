//! Value notes: the parent PoC's UTXO primitive, unchanged by this extension.
//! `commitment = Poseidon1(token, amount, owner_pubkey, salt)`,
//! `nullifier = Poseidon1(commitment, spending_key)`.

use ark_bn254::Fr;
use rand::CryptoRng;

use crate::{
    error::CryptoError,
    hash::{
        HashScheme,
        keccak_tagged,
        tags,
    },
    poseidon::{
        poseidon2,
        poseidon4,
    },
    types::{
        Address,
        Bytes32,
    },
};

use super::{
    keys::{
        OwnerPubkey,
        SpendingKey,
    },
    random_canonical_bytes32,
};

/// A private balance owned by a spending key. Mirrors `circuits/deposit/src/main.nr`'s
/// `commitment` binding: `hash_4([token, amount, owner_pubkey, salt])`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Note {
    pub token: Address,
    pub amount: u64,
    pub owner_pubkey: OwnerPubkey,
    pub salt: Bytes32,
}

impl Note {
    pub fn new(
        token: Address,
        amount: u64,
        owner_pubkey: OwnerPubkey,
        rng: &mut impl CryptoRng,
    ) -> Self {
        Self {
            token,
            amount,
            owner_pubkey,
            salt: random_canonical_bytes32(rng),
        }
    }

    pub fn with_salt(
        token: Address,
        amount: u64,
        owner_pubkey: OwnerPubkey,
        salt: Bytes32,
    ) -> Self {
        Self {
            token,
            amount,
            owner_pubkey,
            salt,
        }
    }

    /// A zero-value padding note. SPEC "TxFacts construction": every minted or padded
    /// note carries a fresh random salt; a zero-value output note sets `owner_out =
    /// subject`, since pubkey `0` has no attestation leaf.
    pub fn zero(
        token: Address,
        owner_pubkey: OwnerPubkey,
        rng: &mut impl CryptoRng,
    ) -> Self {
        Self::new(token, 0, owner_pubkey, rng)
    }

    pub fn is_zero(&self) -> bool {
        self.amount == 0
    }

    pub fn commitment(&self, scheme: HashScheme) -> Result<Bytes32, CryptoError> {
        match scheme {
            HashScheme::PoseidonBn254V1 => {
                let owner = self.owner_pubkey.field()?;
                let salt = Fr::try_from(self.salt)?;
                let hash =
                    poseidon4(Fr::from(self.token), Fr::from(self.amount), owner, salt);
                Ok(Bytes32::from(hash))
            }
            // shielded-pool-pq SPEC "Hashes" and "Amounts": `token` as its 20 raw
            // bytes and the amount as `le16`, whose high 8 bytes a u64 leaves zero.
            HashScheme::KeccakPqspV1 => Ok(keccak_tagged(
                &tags::CM,
                &[
                    self.token.as_ref(),
                    &u128::from(self.amount).to_le_bytes(),
                    self.owner_pubkey.as_bytes32().as_ref(),
                    self.salt.as_ref(),
                ],
            )),
        }
    }

    pub fn nullifier(
        &self,
        scheme: HashScheme,
        spending_key: &SpendingKey,
    ) -> Result<Bytes32, CryptoError> {
        let commitment = self.commitment(scheme)?;
        match scheme {
            HashScheme::PoseidonBn254V1 => {
                let hash = poseidon2(Fr::try_from(commitment)?, spending_key.field()?);
                Ok(Bytes32::from(hash))
            }
            HashScheme::KeccakPqspV1 => Ok(keccak_tagged(
                &tags::NF,
                &[commitment.as_ref(), &spending_key.to_bytes()],
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEME: HashScheme = HashScheme::PoseidonBn254V1;

    fn subject() -> (SpendingKey, OwnerPubkey) {
        let sk = SpendingKey::random(&mut rand::rng());
        let pk = sk.derive_owner_pubkey(SCHEME).expect("a canonical key");
        (sk, pk)
    }

    #[test]
    fn commitment_is_deterministic_for_the_same_fields() {
        let (_, pk) = subject();
        let salt = Bytes32::from([0u8; 32]);
        let a = Note::with_salt(Address::from([1u8; 20]), 1000, pk, salt);
        let b = Note::with_salt(Address::from([1u8; 20]), 1000, pk, salt);
        assert_eq!(a.commitment(SCHEME).unwrap(), b.commitment(SCHEME).unwrap());
    }

    #[test]
    fn different_salts_produce_different_commitments() {
        let (_, pk) = subject();
        let a = Note::new(Address::from([1u8; 20]), 1000, pk, &mut rand::rng());
        let b = Note::new(Address::from([1u8; 20]), 1000, pk, &mut rand::rng());
        assert_ne!(a.commitment(SCHEME).unwrap(), b.commitment(SCHEME).unwrap());
    }

    #[test]
    fn nullifier_is_deterministic_for_the_same_spending_key() {
        let (sk, pk) = subject();
        let note = Note::new(Address::from([1u8; 20]), 1000, pk, &mut rand::rng());
        assert_eq!(
            note.nullifier(SCHEME, &sk).unwrap(),
            note.nullifier(SCHEME, &sk).unwrap()
        );
    }

    /// shielded-pool-pq SPEC "Hashes": `commitment` is 112 bytes with the raw token and
    /// `le16(amount)`; `nullifier` is 96 bytes.
    #[test]
    fn keccak_commitment_and_nullifier_follow_the_spec_preimages() {
        const KECCAK: HashScheme = HashScheme::KeccakPqspV1;
        let sk = SpendingKey::from_bytes(KECCAK, [0xee; 32]).expect("any key");
        let owner = sk
            .derive_owner_pubkey(KECCAK)
            .expect("any key under Keccak");
        let salt = Bytes32::from([0xab; 32]);
        let note = Note::with_salt(Address::from([0x11; 20]), u64::MAX, owner, salt);

        let mut le16 = [0u8; 16];
        le16[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        let commitment = crate::hash::spec_keccak(
            &[
                &tags::CM,
                &[0x11; 20],
                &le16,
                owner.as_bytes32().as_ref(),
                salt.as_ref(),
            ],
            112,
        );
        assert_eq!(note.commitment(KECCAK).unwrap(), commitment);
        assert_eq!(
            note.nullifier(KECCAK, &sk).unwrap(),
            crate::hash::spec_keccak(&[&tags::NF, commitment.as_ref(), &[0xee; 32]], 96)
        );
    }

    #[test]
    fn zero_note_has_zero_amount() {
        let (_, pk) = subject();
        let note = Note::zero(Address::from([1u8; 20]), pk, &mut rand::rng());
        assert!(note.is_zero());
    }
}
