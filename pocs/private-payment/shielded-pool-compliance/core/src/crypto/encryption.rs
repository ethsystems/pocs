//! `sealring`'s suite v1 over secp256k1 (K256 KEM) or X-Wing (ML-KEM-768 with X25519).
//!
//! Callers pass already-serialized bytes, not one fixed note type, so the domain's
//! note codec is a byte-copy passthrough.
//!
//! Each key carries its KEM, so `encrypt`/`decrypt` dispatch on the key. The two
//! channel enums below name the scheme per channel; both resolve to a [`Kem`]. An
//! envelope names its own KEM in its header, so no byte is added for either choice.

use std::sync::Arc;

use k256::elliptic_curve::{
    Generate,
    sec1::ToSec1Point,
};
use rand::CryptoRng;
use sealring::{
    Domain,
    K256,
    Recipient,
    SealedNote,
    XWing,
    adapters::xwing::{
        XWingPublicKey,
        XWingSecretKey,
    },
};

use crate::error::CryptoError;

const DOMAIN_TAG: &str = "shielded-pool-compliance-ecies-v1";

/// An X-Wing decapsulation key is its draft-11 seed.
const XWING_SEED_LEN: usize = 32;

/// The cipher for the `0x01` value-note and `0x02` owner compliance-note elements.
/// The discriminants are the shielded-pool-pq SPEC "Versioned enums" codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NoteCipher {
    /// sealring suite v1, KEM over secp256k1.
    SealringK256V1 = 1,
    /// sealring suite v1, X-Wing KEM.
    SealringXWingV1 = 2,
}

/// The cipher for the `0x03` compliance-note element to the audit committee. A single
/// key stands in for Silent Threshold Encryption; see `domain::keys::AuditViewingKey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AuditCipher {
    /// sealring suite v1, KEM over secp256k1.
    SealringK256V1 = 1,
    /// sealring suite v1, X-Wing KEM, still a single key.
    SealringXWingV1 = 2,
}

/// The sealring KEM a key belongs to. Both channel enums resolve to one, so the key
/// code below is written once per KEM, not once per channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kem {
    K256,
    XWing,
}

impl From<NoteCipher> for Kem {
    fn from(cipher: NoteCipher) -> Self {
        match cipher {
            NoteCipher::SealringK256V1 => Self::K256,
            NoteCipher::SealringXWingV1 => Self::XWing,
        }
    }
}

impl From<Kem> for NoteCipher {
    fn from(kem: Kem) -> Self {
        match kem {
            Kem::K256 => Self::SealringK256V1,
            Kem::XWing => Self::SealringXWingV1,
        }
    }
}

impl From<Kem> for AuditCipher {
    fn from(kem: Kem) -> Self {
        match kem {
            Kem::K256 => Self::SealringK256V1,
            Kem::XWing => Self::SealringXWingV1,
        }
    }
}

impl From<AuditCipher> for Kem {
    fn from(cipher: AuditCipher) -> Self {
        match cipher {
            AuditCipher::SealringK256V1 => Self::K256,
            AuditCipher::SealringXWingV1 => Self::XWing,
        }
    }
}

/// The X-Wing arm keeps the expanded key inside a `Recipient`, so a scan does not
/// re-run ML-KEM key generation per envelope; behind an `Arc` because it is kilobytes
/// wide and a cloned wallet only reads it.
#[derive(Clone)]
pub(crate) enum SecretKey {
    K256(k256::SecretKey),
    XWing(Arc<Recipient<XWing>>),
}

impl SecretKey {
    pub(crate) fn generate(kem: Kem, rng: &mut impl CryptoRng) -> Self {
        match kem {
            Kem::K256 => Self::K256(k256::SecretKey::generate_from_rng(rng)),
            Kem::XWing => {
                Self::XWing(Arc::new(Recipient::new(XWingSecretKey::generate(rng))))
            }
        }
    }

    /// For `Kem::K256`, a 32-byte big-endian scalar; for `Kem::XWing`, the 32-byte
    /// seed.
    pub(crate) fn from_bytes(kem: Kem, bytes: &[u8]) -> Result<Self, CryptoError> {
        match kem {
            Kem::K256 => k256::SecretKey::from_slice(bytes)
                .map(Self::K256)
                .map_err(|_| CryptoError::MalformedKey),
            Kem::XWing => {
                let seed: &[u8; XWING_SEED_LEN] =
                    bytes.try_into().map_err(|_| CryptoError::MalformedKey)?;
                Ok(Self::XWing(Arc::new(Recipient::new(
                    XWingSecretKey::from_seed(seed),
                ))))
            }
        }
    }

    pub(crate) fn kem(&self) -> Kem {
        match self {
            Self::K256(_) => Kem::K256,
            Self::XWing(_) => Kem::XWing,
        }
    }

    pub(crate) fn public_key(&self) -> PublicKey {
        match self {
            Self::K256(secret) => PublicKey::K256(secret.public_key()),
            Self::XWing(recipient) => {
                PublicKey::XWing(Box::new(recipient.public_key().clone()))
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum PublicKey {
    K256(k256::PublicKey),
    XWing(Box<XWingPublicKey>),
}

impl PublicKey {
    pub(crate) fn kem(&self) -> Kem {
        match self {
            Self::K256(_) => Kem::K256,
            Self::XWing(_) => Kem::XWing,
        }
    }

    /// For `Kem::K256`, a SEC1 point, compressed or not; for `Kem::XWing`, the
    /// 1216-byte draft-11 encoding.
    pub(crate) fn from_bytes(kem: Kem, bytes: &[u8]) -> Result<Self, CryptoError> {
        match kem {
            Kem::K256 => k256::PublicKey::from_sec1_bytes(bytes)
                .map(Self::K256)
                .map_err(|_| CryptoError::MalformedKey),
            Kem::XWing => XWingPublicKey::try_from(bytes)
                .map(|key| Self::XWing(Box::new(key)))
                .map_err(|_| CryptoError::MalformedKey),
        }
    }

    /// For `Kem::K256`, the compressed SEC1 point; for `Kem::XWing`, the draft-11
    /// encoding.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::K256(public) => public.to_sec1_point(true).as_bytes().to_vec(),
            Self::XWing(public) => public.to_bytes().to_vec(),
        }
    }
}

struct BytesDomain;

impl Domain for BytesDomain {
    type Note = Vec<u8>;
    type Error = core::convert::Infallible;

    const DOMAIN_TAG: &'static str = DOMAIN_TAG;

    fn encode_note(note: &Self::Note, out: &mut Vec<u8>) -> Result<(), Self::Error> {
        out.extend_from_slice(note);
        Ok(())
    }

    fn decode_note(bytes: &[u8]) -> Result<Self::Note, Self::Error> {
        Ok(bytes.to_vec())
    }
}

/// Encrypts `plaintext` to `recipient`, binding `aad` into the AEAD tag.
pub(crate) fn encrypt(
    plaintext: &[u8],
    recipient: &PublicKey,
    aad: &[u8],
    rng: &mut impl CryptoRng,
) -> Vec<u8> {
    match recipient {
        PublicKey::K256(recipient) => {
            sealring::seal::<K256, BytesDomain>(recipient, &plaintext.to_vec(), aad, rng)
                .expect("sealing to a valid secp256k1 public key never fails")
                .as_bytes()
                .to_vec()
        }
        PublicKey::XWing(recipient) => {
            sealring::seal::<XWing, BytesDomain>(recipient, &plaintext.to_vec(), aad, rng)
                .expect("sealing to an imported X-Wing public key never fails")
                .as_bytes()
                .to_vec()
        }
    }
}

/// Decrypts a payload produced by [`encrypt`] under the identical `aad`. Fails with
/// [`CryptoError::MalformedCiphertext`] if the envelope framing is invalid, and
/// [`CryptoError::DecryptionFailed`] if the key commitment or the AEAD tag does not
/// verify (wrong key, tampered ciphertext, or an `aad` that disagrees with what it was
/// encrypted under).
pub(crate) fn decrypt(
    ciphertext: &[u8],
    recipient: &SecretKey,
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match recipient {
        SecretKey::K256(recipient) => {
            let envelope = SealedNote::<K256, _>::parse(ciphertext)
                .map_err(|_| CryptoError::MalformedCiphertext)?;
            let recipient = Recipient::<K256>::new(recipient.clone());

            // Every OpenError variant and a commit-mismatch `Ok(None)` collapse to the
            // same outcome: this crate has no variant finer than "decryption failed".
            sealring::open::<K256, BytesDomain, _>(&recipient, &envelope, aad)
                .map_err(|_| CryptoError::DecryptionFailed)?
                .ok_or(CryptoError::DecryptionFailed)
        }
        SecretKey::XWing(recipient) => {
            let envelope = SealedNote::<XWing, _>::parse(ciphertext)
                .map_err(|_| CryptoError::MalformedCiphertext)?;
            sealring::open::<XWing, BytesDomain, _>(recipient, &envelope, aad)
                .map_err(|_| CryptoError::DecryptionFailed)?
                .ok_or(CryptoError::DecryptionFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEMS: [Kem; 2] = [Kem::K256, Kem::XWing];

    fn key_pair(kem: Kem) -> (SecretKey, PublicKey) {
        let secret = SecretKey::generate(kem, &mut rand::rng());
        let public = secret.public_key();
        (secret, public)
    }

    #[test]
    fn round_trips_through_a_fresh_key_pair() {
        for kem in KEMS {
            let (secret, public) = key_pair(kem);

            let plaintext = b"compliance note payload";
            let ciphertext = encrypt(plaintext, &public, b"aad", &mut rand::rng());
            let decrypted =
                decrypt(&ciphertext, &secret, b"aad").expect("valid ciphertext decrypts");

            assert_eq!(decrypted, plaintext, "{kem:?}");
        }
    }

    #[test]
    fn decrypt_fails_with_the_wrong_key() {
        for kem in KEMS {
            let (_, public) = key_pair(kem);
            let (wrong_secret, _) = key_pair(kem);

            let ciphertext = encrypt(b"secret", &public, b"aad", &mut rand::rng());
            assert!(
                matches!(
                    decrypt(&ciphertext, &wrong_secret, b"aad"),
                    Err(CryptoError::DecryptionFailed)
                ),
                "{kem:?}"
            );
        }
    }

    /// The envelope names its KEM, so a key of the other KEM refuses it at parse.
    #[test]
    fn decrypt_refuses_an_envelope_of_the_other_kem() {
        let (_, k256_public) = key_pair(Kem::K256);
        let (xwing_secret, _) = key_pair(Kem::XWing);
        let ciphertext = encrypt(b"secret", &k256_public, b"aad", &mut rand::rng());
        assert!(matches!(
            decrypt(&ciphertext, &xwing_secret, b"aad"),
            Err(CryptoError::MalformedCiphertext)
        ));
    }

    #[test]
    fn decrypt_fails_on_tampered_ciphertext() {
        for kem in KEMS {
            let (secret, public) = key_pair(kem);

            let mut ciphertext = encrypt(b"secret", &public, b"aad", &mut rand::rng());
            let last = ciphertext.len() - 1;
            ciphertext[last] ^= 0xff;

            assert!(
                matches!(
                    decrypt(&ciphertext, &secret, b"aad"),
                    Err(CryptoError::DecryptionFailed)
                ),
                "{kem:?}"
            );
        }
    }

    #[test]
    fn malformed_key_bytes_are_refused_as_malformed_keys() {
        for kem in KEMS {
            assert!(
                matches!(
                    SecretKey::from_bytes(kem, &[0u8; 5]),
                    Err(CryptoError::MalformedKey)
                ),
                "{kem:?}"
            );
            assert!(
                matches!(
                    PublicKey::from_bytes(kem, &[0u8; 5]),
                    Err(CryptoError::MalformedKey)
                ),
                "{kem:?}"
            );
        }
    }

    #[test]
    fn decrypt_fails_on_truncated_ciphertext() {
        for kem in KEMS {
            let (secret, _) = key_pair(kem);
            assert!(
                matches!(
                    decrypt(&[0u8; 5], &secret, b"aad"),
                    Err(CryptoError::MalformedCiphertext)
                ),
                "{kem:?}"
            );
        }
    }

    #[test]
    fn repeated_encryptions_use_distinct_ephemeral_keys_and_ciphertexts() {
        for kem in KEMS {
            let (_, public) = key_pair(kem);

            let a = encrypt(b"same plaintext", &public, b"aad", &mut rand::rng());
            let b = encrypt(b"same plaintext", &public, b"aad", &mut rand::rng());
            assert_ne!(a, b, "{kem:?}");
        }
    }

    #[test]
    fn decrypt_fails_under_a_different_aad() {
        for kem in KEMS {
            let (secret, public) = key_pair(kem);

            let ciphertext = encrypt(b"secret", &public, b"aad-one", &mut rand::rng());
            assert!(
                matches!(
                    decrypt(&ciphertext, &secret, b"aad-two"),
                    Err(CryptoError::DecryptionFailed)
                ),
                "{kem:?}"
            );
        }
    }

    #[test]
    fn xwing_keys_round_trip_through_their_bytes() {
        let secret = SecretKey::generate(Kem::XWing, &mut rand::rng());
        let SecretKey::XWing(recipient) = &secret else {
            panic!("generated an X-Wing key")
        };
        let restored = SecretKey::from_bytes(Kem::XWing, recipient.secret_key().seed())
            .expect("a 32-byte seed");
        assert!(restored.public_key() == secret.public_key());

        let public_bytes = secret.public_key().to_bytes();
        assert_eq!(public_bytes.len(), 1216);
        let parsed =
            PublicKey::from_bytes(Kem::XWing, &public_bytes).expect("draft-11 encoding");
        assert!(parsed == secret.public_key());
    }
}
