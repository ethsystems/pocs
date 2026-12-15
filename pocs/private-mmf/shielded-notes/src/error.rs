//! The adapters' errors, for reading the chain and submitting to it. The
//! domain's, the wallet's and the agent's are the core's.

use alloy::primitives::B256;
pub use shielded_notes_core::error::{
    ActorError,
    CryptoError,
    ProverError,
    ViewError,
};

use crate::chain::{
    IFundToken::IFundTokenErrors,
    IHonkVerifier::IHonkVerifierErrors,
    IShieldedPool::IShieldedPoolErrors,
};

/// Errors of the chain adapter: reading state and events, and submitting.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ChainError {
    #[error("RPC request failed")]
    Rpc(#[from] alloy::transports::TransportError),
    /// The pool refused the operation in simulation, before anything was sent.
    #[error("the pool rejected the operation: {0:?}")]
    PoolRejected(IShieldedPoolErrors),
    /// The verifier refused the proof in simulation: it does not verify against
    /// the public inputs the pool filled in, for example after a register-key
    /// rotation or with a swapped payload.
    #[error("the verifier rejected the proof: {0:?}")]
    ProofRejected(IHonkVerifierErrors),
    /// The public token refused the share movement in simulation: a
    /// withdrawal to an address it does not allowlist, or past a balance limit.
    #[error("the token rejected the transfer: {0:?}")]
    TokenRejected(IFundTokenErrors),
    /// A contract call failed other than with a pool error it declares.
    #[error("contract call failed")]
    Contract(#[source] alloy::contract::Error),
    #[error("waiting for the receipt failed")]
    Receipt(#[from] alloy::providers::PendingTransactionError),
    /// The transaction passed simulation but reverted when mined, because the
    /// state changed in between.
    #[error("transaction {0} reverted on-chain")]
    RevertedOnChain(B256),
    /// The events or a value read from the chain did not decode.
    #[error(transparent)]
    View(#[from] ViewError),
    #[error("the node returned no latest block")]
    NoLatestBlock,
}

impl From<alloy::contract::Error> for ChainError {
    /// A revert carrying one of the pool's errors becomes `PoolRejected`; one
    /// of the verifier's, `ProofRejected`; one of the token's, `TokenRejected`.
    fn from(e: alloy::contract::Error) -> Self {
        if let Some(reason) = e.as_decoded_interface_error::<IShieldedPoolErrors>() {
            return Self::PoolRejected(reason);
        }
        if let Some(reason) = e.as_decoded_interface_error::<IHonkVerifierErrors>() {
            return Self::ProofRejected(reason);
        }
        if let Some(reason) = e.as_decoded_interface_error::<IFundTokenErrors>() {
            return Self::TokenRejected(reason);
        }
        Self::Contract(e)
    }
}

/// Errors of a client's operations, which prove and then submit.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    #[error(transparent)]
    Prover(#[from] ProverError),
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error("the proving task did not complete")]
    ProvingTask(#[from] tokio::task::JoinError),
}
