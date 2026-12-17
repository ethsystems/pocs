use crate::{
    crypto::encryption::{
        AuditCipher,
        NoteCipher,
    },
    domain::keys::OwnerPubkey,
    error::{
        ChainError,
        CryptoError,
        MerkleError,
        PolicyError,
        ProverError,
    },
    hash::HashScheme,
    types::{
        Bytes32,
        Epoch,
    },
};

/// A blocked policy check (`PolicyBlocked`) is reached after the chain reads that name
/// the effective policy but before any merkle lookup or prover call, so a caller matching
/// on it is guaranteed the transaction never left the wallet.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("policy rejected the transaction")]
    PolicyBlocked(#[source] PolicyError),
    #[error("the pool's effective policy {0} is not one this wallet knows")]
    UnknownPolicy(Bytes32),
    #[error("no attestation currently covers owner pubkey {0:?}")]
    NoAttestation(OwnerPubkey),
    #[error("selected inputs total {have}, need at least {need}")]
    InsufficientValue { have: u64, need: u64 },
    #[error("local clock epoch {local:?} disagrees with the chain's {chain:?}")]
    EpochMismatch { local: Epoch, chain: Epoch },
    #[error("local commitment root {0} is not one the chain recognizes")]
    UnknownCommitmentRoot(Bytes32),
    #[error("merkle store operation failed")]
    Merkle(#[from] MerkleError),
    #[error("chain read failed")]
    Chain(#[from] ChainError),
    #[error("cryptographic operation failed")]
    Crypto(#[from] CryptoError),
    #[error("audit committee payload encryption failed")]
    Audit(#[source] CryptoError),
    #[error("proving backend failed")]
    Prover(#[from] ProverError),
    #[error("payload element is not a value-note element")]
    WrongElementKind,
    #[error("a wallet viewing key is not a {0:?} key")]
    WrongKeyCipher(NoteCipher),
    #[error("a transfer recipient's viewing key is not a {0:?} key")]
    WrongRecipientKeyCipher(NoteCipher),
    #[error("the audit committee key is not a {0:?} key")]
    WrongAuditCipher(AuditCipher),
    #[error(
        "the local attestation path reaches {path}, not the snapshot's attestation root {snapshot}"
    )]
    AttestationRootMismatch { path: Bytes32, snapshot: Bytes32 },
    #[error("a wallet tree hashes with {tree:?}, not the profile's {profile:?}")]
    WrongTreeScheme {
        tree: HashScheme,
        profile: HashScheme,
    },
}
