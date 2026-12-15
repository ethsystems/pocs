//! The custody signer's key, as an HSM or MPC platform offers it (SPEC, Key
//! Model): secp256k1 signatures over a 32-byte digest, the key never exported.
//! It is the only part of signing an adapter implements. What is signed is the
//! custody policy's choice (`domain::custody::CustodySigner`), which rebuilds
//! every digest from the fields it approves, so an adapter is never handed a
//! digest nobody rebuilt.

use crate::domain::keys::PublicSpendKey;

/// An adapter's own failure: a timeout, a denied approval, a lost session.
/// The adapter's error is kept as the source, so callers can tell them apart.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SignerError {
    #[error("the signing backend failed")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),
}

/// A digest the custody policy rebuilt, from a plan's fields and output
/// openings or from a registration's fields. Only this crate makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovedDigest([u8; 32]);

impl ApprovedDigest {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub trait DigestSigner: Send + Sync {
    fn public_key(&self) -> PublicSpendKey;
    /// A 64-byte `r ‖ s` signature over the digest, as a raw message hash.
    /// `CustodySigner` makes `s` low and checks the signature against
    /// `public_key` before it returns it.
    fn sign(&self, digest: &ApprovedDigest) -> Result<[u8; 64], SignerError>;
}
