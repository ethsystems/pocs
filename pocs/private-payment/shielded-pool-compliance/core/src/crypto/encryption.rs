//! `sealring`'s suite v1 over secp256k1 (K256 KEM),
//!
//! Callers pass already-serialized bytes, not one fixed note type, so the domain's
//! note codec is a byte-copy passthrough.
//!
//! Each key carries its KEM, so `encrypt`/`decrypt` dispatch on the key. The two
//! channel enums below name the scheme per channel; both resolve to a [`Kem`].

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
};

use crate::error::CryptoError;

const DOMAIN_TAG: &str = "shielded-pool-compliance-ecies-v1";

/// The cipher for the `0x01` value-note and `0x02` owner compliance-note elements.
/// sealring envelopes start with their own version byte and KEM id, so no byte is
/// added for this choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoteCipher {
    /// sealring suite v1, KEM over secp256k1.
    SealringK256V1,
}

/// The cipher for the `0x03` compliance-note element to the audit committee. A single
/// key stands in for Silent Threshold Encryption; see `domain::keys::AuditViewingKey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditCipher {
    /// sealring suite v1, KEM over secp256k1.
    SealringK256V1,
}

/// The sealring KEM a key belongs to. Both channel enums resolve to one, so the key
/// code below is written once per KEM, not once per channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kem {
    K256,
}

impl From<NoteCipher> for Kem {
    fn from(cipher: NoteCipher) -> Self {
        match cipher {
            NoteCipher::SealringK256V1 => Self::K256,
        }
    }
}

impl From<AuditCipher> for Kem {
    fn from(cipher: AuditCipher) -> Self {
        match cipher {
            AuditCipher::SealringK256V1 => Self::K256,
        }
    }
}

#[derive(Clone)]
pub(crate) enum SecretKey {
    K256(k256::SecretKey),
}

impl SecretKey {
    pub(crate) fn generate(kem: Kem, rng: &mut impl CryptoRng) -> Self {
        match kem {
            Kem::K256 => Self::K256(k256::SecretKey::generate_from_rng(rng)),
        }
    }

    /// For `Kem::K256`, a 32-byte big-endian scalar.
    pub(crate) fn from_bytes(kem: Kem, bytes: &[u8]) -> Result<Self, CryptoError> {
        match kem {
            Kem::K256 => k256::SecretKey::from_slice(bytes)
                .map(Self::K256)
                .map_err(|_| CryptoError::MalformedCiphertext),
        }
    }

    pub(crate) fn public_key(&self) -> PublicKey {
        match self {
            Self::K256(secret) => PublicKey::K256(secret.public_key()),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum PublicKey {
    K256(k256::PublicKey),
}

impl PublicKey {
    /// For `Kem::K256`, a SEC1 point, compressed or not.
    pub(crate) fn from_bytes(kem: Kem, bytes: &[u8]) -> Result<Self, CryptoError> {
        match kem {
            Kem::K256 => k256::PublicKey::from_sec1_bytes(bytes)
                .map(Self::K256)
                .map_err(|_| CryptoError::MalformedCiphertext),
        }
    }

    /// For `Kem::K256`, the compressed SEC1 point.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::K256(public) => public.to_sec1_point(true).as_bytes().to_vec(),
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_pair() -> (SecretKey, PublicKey) {
        let secret = SecretKey::generate(Kem::K256, &mut rand::rng());
        let public = secret.public_key();
        (secret, public)
    }

    #[test]
    fn round_trips_through_a_fresh_key_pair() {
        let (secret, public) = key_pair();

        let plaintext = b"compliance note payload";
        let ciphertext = encrypt(plaintext, &public, b"aad", &mut rand::rng());
        let decrypted =
            decrypt(&ciphertext, &secret, b"aad").expect("valid ciphertext decrypts");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn decrypt_fails_with_the_wrong_key() {
        let (_, public) = key_pair();
        let (wrong_secret, _) = key_pair();

        let ciphertext = encrypt(b"secret", &public, b"aad", &mut rand::rng());
        assert!(matches!(
            decrypt(&ciphertext, &wrong_secret, b"aad"),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn decrypt_fails_on_tampered_ciphertext() {
        let (secret, public) = key_pair();

        let mut ciphertext = encrypt(b"secret", &public, b"aad", &mut rand::rng());
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0xff;

        assert!(matches!(
            decrypt(&ciphertext, &secret, b"aad"),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn decrypt_fails_on_truncated_ciphertext() {
        let (secret, _) = key_pair();
        assert!(matches!(
            decrypt(&[0u8; 5], &secret, b"aad"),
            Err(CryptoError::MalformedCiphertext)
        ));
    }

    #[test]
    fn repeated_encryptions_use_distinct_ephemeral_keys_and_ciphertexts() {
        let (_, public) = key_pair();

        let a = encrypt(b"same plaintext", &public, b"aad", &mut rand::rng());
        let b = encrypt(b"same plaintext", &public, b"aad", &mut rand::rng());
        assert_ne!(a, b);
    }

    #[test]
    fn decrypt_fails_under_a_different_aad() {
        let (secret, public) = key_pair();

        let ciphertext = encrypt(b"secret", &public, b"aad-one", &mut rand::rng());
        assert!(matches!(
            decrypt(&ciphertext, &secret, b"aad-two"),
            Err(CryptoError::DecryptionFailed)
        ));
    }
}
