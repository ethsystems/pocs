//! SPEC "Audit Channel": encrypts the `0x03` compliance-note payload element to the
//! current audit committee key. `committee_version` is the on-chain counter every
//! `0x03` element MUST carry, so a reader can tell a stale-committee ciphertext from a
//! current one.

use rand::CryptoRng;

use crate::{
    crypto::encryption::AuditCipher,
    error::CryptoError,
};

pub trait AuditEncryptor: Send + Sync {
    /// The cipher of the committee key; the wallet refuses one that is not its profile's.
    fn cipher(&self) -> AuditCipher;
    fn committee_version(&self) -> u64;
    fn encrypt(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<u8>, CryptoError>;
}
