//! Key material. `SpendingKey`/`OwnerPubkey` are the spend-authority pair (SPEC
//! "Compliance note"); the three ECIES key families decrypt the three payload
//! elements of SPEC "Audit Channel" and are kept as distinct types on purpose, since
//! mixing the compliance-viewing branch with the ordinary incoming-viewing branch is
//! exactly the correlation risk that section warns against.

use std::fmt;

use ark_bn254::Fr;
use rand::CryptoRng;
use zeroize::{
    Zeroize,
    ZeroizeOnDrop,
};

use crate::{
    crypto::encryption::{
        self,
        AuditCipher,
        Kem,
        NoteCipher,
        PublicKey,
        SecretKey,
    },
    error::CryptoError,
    hash::{
        HashScheme,
        keccak_tagged,
        tags,
    },
    poseidon::poseidon1,
    types::Bytes32,
};

use super::random_canonical_bytes32;

/// The master spending secret. Rejection-sampled so it always encodes a canonical
/// `Fr`, per SPEC "Compliance note": `owner_pubkey = Poseidon1(spending_key)`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SpendingKey([u8; 32]);

impl fmt::Debug for SpendingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpendingKey(REDACTED)")
    }
}

impl SpendingKey {
    pub fn random(rng: &mut impl CryptoRng) -> Self {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(random_canonical_bytes32(rng).as_ref());
        Self(bytes)
    }

    /// Refuses a key at or above the BN254 modulus with `MalformedKey`, which never
    /// carries the key bytes.
    pub fn from_canonical_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        Fr::try_from(Bytes32::from(bytes)).map_err(|_| CryptoError::MalformedKey)?;
        Ok(Self(bytes))
    }

    /// Accepts exactly the keys `scheme` accepts: under `KeccakPqspV1` all 2^256
    /// values (shielded-pool-pq SPEC "Changes from SPC"). A `PoseidonBn254V1`
    /// derivation refuses a key at or above the BN254 modulus with `MalformedKey`.
    /// The error never carries the key bytes.
    pub fn from_bytes(scheme: HashScheme, bytes: [u8; 32]) -> Result<Self, CryptoError> {
        scheme
            .check_word(Bytes32::from(bytes))
            .map_err(|_| CryptoError::MalformedKey)?;
        Ok(Self(bytes))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Only the `PoseidonBn254V1` arms call this. A key from `from_bytes` under
    /// `KeccakPqspV1` may sit at or above the modulus, and is then `MalformedKey`
    /// here rather than reduced.
    pub(crate) fn field(&self) -> Result<Fr, CryptoError> {
        Fr::try_from(Bytes32::from(self.0)).map_err(|_| CryptoError::MalformedKey)
    }

    /// SPEC "Compliance note": `owner_pubkey = Poseidon1(spending_key)`; under
    /// `KeccakPqspV1`, `K(TAG_PK ‖ spending_key)`. `MalformedKey` when the key is not
    /// a word of `scheme`.
    pub fn derive_owner_pubkey(
        &self,
        scheme: HashScheme,
    ) -> Result<OwnerPubkey, CryptoError> {
        match scheme {
            HashScheme::PoseidonBn254V1 => {
                Ok(OwnerPubkey(Bytes32::from(poseidon1(self.field()?))))
            }
            HashScheme::KeccakPqspV1 => {
                Ok(OwnerPubkey(keccak_tagged(&tags::PK, &[&self.0])))
            }
        }
    }
}

/// `owner_pubkey = Poseidon1(spending_key)`. Public: the set of attested keys is
/// itself public per SPEC "Compliance note".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OwnerPubkey(Bytes32);

impl OwnerPubkey {
    pub fn from_bytes32(bytes: Bytes32) -> Self {
        Self(bytes)
    }

    pub fn as_bytes32(&self) -> Bytes32 {
        self.0
    }

    pub(crate) fn field(&self) -> Result<Fr, CryptoError> {
        Fr::try_from(self.0)
    }
}

macro_rules! ecies_keypair {
    ($secret:ident, $public:ident, $cipher:ty, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $secret(SecretKey);

        impl fmt::Debug for $secret {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($secret), "(REDACTED)"))
            }
        }

        impl $secret {
            /// Under `SealringK256V1`, matches the sibling `shielded-pool` PoC's key
            /// generation.
            pub fn random(cipher: $cipher, rng: &mut impl CryptoRng) -> Self {
                Self(SecretKey::generate(cipher.into(), rng))
            }

            /// Under `SealringK256V1`, a 32-byte big-endian secp256k1 scalar; under
            /// `SealringXWingV1`, the 32-byte X-Wing seed.
            pub fn from_bytes(
                cipher: $cipher,
                bytes: &[u8],
            ) -> Result<Self, CryptoError> {
                SecretKey::from_bytes(cipher.into(), bytes).map(Self)
            }

            pub fn public_key(&self) -> $public {
                $public(self.0.public_key())
            }

            pub(crate) fn kem(&self) -> Kem {
                self.0.kem()
            }

            pub fn decrypt(
                &self,
                ciphertext: &[u8],
                aad: &[u8],
            ) -> Result<Vec<u8>, CryptoError> {
                encryption::decrypt(ciphertext, &self.0, aad)
            }
        }

        #[derive(Clone, PartialEq, Eq)]
        pub struct $public(PublicKey);

        impl fmt::Debug for $public {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($public))
                    .field(&hex::encode(self.to_bytes()))
                    .finish()
            }
        }

        impl $public {
            /// Under `SealringK256V1`, a SEC1 point, compressed or not; under
            /// `SealringXWingV1`, the 1216-byte draft-11 encoding.
            pub fn from_bytes(
                cipher: $cipher,
                bytes: &[u8],
            ) -> Result<Self, CryptoError> {
                PublicKey::from_bytes(cipher.into(), bytes).map(Self)
            }

            /// Under `SealringK256V1`, the compressed SEC1 point; under
            /// `SealringXWingV1`, the draft-11 encoding.
            pub fn to_bytes(&self) -> Vec<u8> {
                self.0.to_bytes()
            }

            /// The cipher this key encrypts under.
            pub fn cipher(&self) -> $cipher {
                self.0.kem().into()
            }

            pub fn encrypt(
                &self,
                plaintext: &[u8],
                aad: &[u8],
                rng: &mut impl CryptoRng,
            ) -> Vec<u8> {
                encryption::encrypt(plaintext, &self.0, aad, rng)
            }
        }
    };
}

ecies_keypair!(
    ViewingKey,
    ViewingPubkey,
    NoteCipher,
    "Decrypts `0x01` value-note payload elements. Mirrors the parent PoC's incoming \
     viewing key."
);
ecies_keypair!(
    ComplianceViewingKey,
    ComplianceViewingPubkey,
    NoteCipher,
    "Decrypts `0x02` compliance-note elements addressed to the note's own owner. SPEC \
     \"Audit Channel\": derived outside the ordinary incoming-viewing branch, since a \
     compliance note under that branch would turn any value-note grant into a \
     complete outgoing history."
);
ecies_keypair!(
    AuditViewingKey,
    AuditViewingPubkey,
    AuditCipher,
    "Decrypts `0x03` compliance-note elements addressed to the audit committee. This \
     PoC uses a single key pair (`t = n = 1`) as a deliberate, documented stand-in for \
     the SPEC's `SHOULD` of Silent Threshold Encryption; see the README's \
     implementation-divergences section."
);

/// Generates a random 32-byte salt that is always a canonical field element, so
/// `Fr::try_from` on it never fails. SPEC "Compliance note": `CN` MUST be salted with
/// a fresh random `salt` per position.
pub fn random_salt(rng: &mut impl CryptoRng) -> Bytes32 {
    random_canonical_bytes32(rng)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEME: HashScheme = HashScheme::PoseidonBn254V1;

    #[test]
    fn spending_key_derivation_is_deterministic() {
        let sk = SpendingKey::random(&mut rand::rng());
        assert_eq!(
            sk.derive_owner_pubkey(SCHEME).expect("a canonical key"),
            sk.derive_owner_pubkey(SCHEME).expect("a canonical key")
        );
    }

    #[test]
    fn distinct_spending_keys_derive_distinct_pubkeys() {
        let a = SpendingKey::random(&mut rand::rng());
        let b = SpendingKey::random(&mut rand::rng());
        assert_ne!(
            a.derive_owner_pubkey(SCHEME).expect("a canonical key"),
            b.derive_owner_pubkey(SCHEME).expect("a canonical key")
        );
    }

    #[test]
    fn spending_key_debug_is_redacted() {
        let sk = SpendingKey::random(&mut rand::rng());
        assert_eq!(format!("{sk:?}"), "SpendingKey(REDACTED)");
    }

    #[test]
    fn viewing_key_round_trips_public_key_bytes() {
        let vk = ViewingKey::random(NoteCipher::SealringK256V1, &mut rand::rng());
        let pk = vk.public_key();
        let bytes = pk.to_bytes();
        let recovered = ViewingPubkey::from_bytes(NoteCipher::SealringK256V1, &bytes)
            .expect("valid SEC1 bytes");
        assert_eq!(pk, recovered);
    }

    #[test]
    fn compliance_and_audit_viewing_keys_are_independent_types() {
        // Same underlying k256 machinery, but distinct nominal types: a
        // ComplianceViewingPubkey cannot be passed where an AuditViewingPubkey is
        // expected, even though both wrap a k256::PublicKey.
        let cvk =
            ComplianceViewingKey::random(NoteCipher::SealringK256V1, &mut rand::rng());
        let avk = AuditViewingKey::random(AuditCipher::SealringK256V1, &mut rand::rng());
        assert_ne!(cvk.public_key().to_bytes(), avk.public_key().to_bytes());
    }

    /// Both channels of the PQ profile seal and open under X-Wing.
    #[test]
    fn xwing_viewing_and_audit_keys_round_trip() {
        let vk = ViewingKey::random(NoteCipher::SealringXWingV1, &mut rand::rng());
        let pk = ViewingPubkey::from_bytes(
            NoteCipher::SealringXWingV1,
            &vk.public_key().to_bytes(),
        )
        .expect("draft-11 encoding");
        let opened = vk
            .decrypt(&pk.encrypt(b"note", b"\x01", &mut rand::rng()), b"\x01")
            .expect("own key opens");
        assert_eq!(opened, b"note");

        let avk = AuditViewingKey::random(AuditCipher::SealringXWingV1, &mut rand::rng());
        let sealed = avk.public_key().encrypt(b"cn", b"\x03", &mut rand::rng());
        assert_eq!(avk.decrypt(&sealed, b"\x03").expect("own key opens"), b"cn");
        assert!(vk.decrypt(&sealed, b"\x03").is_err());
    }

    /// shielded-pool-pq SPEC "Hashes": `owner_pubkey = K(TAG_PK ‖ spending_key)`, and a
    /// key above the BN254 modulus is valid there.
    #[test]
    fn keccak_owner_pubkey_is_the_tagged_keccak_of_the_key() {
        let bytes = [0xff; 32];
        assert!(matches!(
            SpendingKey::from_canonical_bytes(bytes),
            Err(CryptoError::MalformedKey)
        ));
        let sk = SpendingKey::from_bytes(HashScheme::KeccakPqspV1, bytes)
            .expect("any 32 bytes under Keccak");
        assert_eq!(
            sk.derive_owner_pubkey(HashScheme::KeccakPqspV1)
                .expect("any key under Keccak")
                .as_bytes32(),
            crate::hash::spec_keccak(&[&tags::PK, &bytes], 64)
        );
    }

    /// A key at or above the BN254 modulus is valid under Keccak only. Every
    /// `PoseidonBn254V1` derivation refuses it with `MalformedKey`.
    #[test]
    fn poseidon_derivations_refuse_a_key_above_the_modulus() {
        use crate::{
            domain::{
                compliance_note::VelocityNullifier,
                note::Note,
            },
            types::{
                Address,
                Epoch,
                Seq,
            },
        };

        let bytes = [0xff; 32];
        assert!(matches!(
            SpendingKey::from_bytes(SCHEME, bytes),
            Err(CryptoError::MalformedKey)
        ));
        let sk = SpendingKey::from_bytes(HashScheme::KeccakPqspV1, bytes)
            .expect("any key under Keccak");
        assert!(matches!(
            sk.derive_owner_pubkey(SCHEME),
            Err(CryptoError::MalformedKey)
        ));
        assert!(matches!(
            VelocityNullifier::derive(SCHEME, &sk, Epoch(1), Seq(0)),
            Err(CryptoError::MalformedKey)
        ));
        let owner = SpendingKey::random(&mut rand::rng())
            .derive_owner_pubkey(SCHEME)
            .expect("a canonical key");
        let note = Note::new(Address::from([0x11; 20]), 1, owner, &mut rand::rng());
        assert!(matches!(
            note.nullifier(SCHEME, &sk),
            Err(CryptoError::MalformedKey)
        ));
    }

    #[test]
    fn random_salt_is_always_canonical() {
        for _ in 0..16 {
            let salt = random_salt(&mut rand::rng());
            assert!(Fr::try_from(salt).is_ok());
        }
    }
}
