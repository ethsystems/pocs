//! Mirrors `circuits/lib/src/policy.nr` one to one. `reference` is the demo
//! implementation; `commit` and `source_hash` bind a policy's identity into `STATE_TAG`.

use crate::{
    error::PolicyError,
    types::{
        Bytes32,
        Flags,
    },
};

pub mod commit;
pub mod reference;
pub mod source_hash;
pub mod tag_file;

/// Mirrors `circuits/lib/src/tx_facts.nr` field for field. Defined in
/// `domain::tx_facts`, which also owns the per-operation constructors; re-exported here
/// so `Policy` methods and existing call sites keep referring to `policy::TxFacts`.
pub use crate::domain::tx_facts::TxFacts;

/// Which compliance policy a circuit build carries. The policy compiles into the gated
/// circuits, so a version selects a circuit build and its verifiers; on chain the pool
/// tells versions apart by `policySourceHash`, never by this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PolicyVersion {
    /// `circuits/lib/src/policy.nr`, mirrored in Rust by `reference::ReferencePolicy`.
    V1 = 1,
    /// `circuits/upgrade/policy.nr`, mirrored by `reference::UpgradePolicy`: refuses
    /// any single payment over `reference::SINGLE_TX_THRESHOLD`.
    V2 = 2,
}

impl PolicyVersion {
    /// The Noir source of this version, relative to the crate root.
    pub const fn source_path(self) -> &'static str {
        match self {
            Self::V1 => "circuits/lib/src/policy.nr",
            Self::V2 => "circuits/upgrade/policy.nr",
        }
    }

    /// `advance`, then `evaluate`, under this version's rules: the next state and its
    /// flags, or the error that blocks the transaction. Both versions keep v1's one slot,
    /// so a compliance note's state carries across an upgrade.
    pub fn apply(
        self,
        tx: &TxFacts,
        prev: PolicyState,
    ) -> Result<PolicyOutcome, PolicyError> {
        fn run<P: Policy<State = PolicyState>>(
            tx: &TxFacts,
            prev: PolicyState,
        ) -> Result<PolicyOutcome, PolicyError> {
            let state = P::advance(prev, tx)?;
            let flags = P::evaluate(tx, prev, state)?;
            Ok(PolicyOutcome { state, flags })
        }
        match self {
            Self::V1 => run::<reference::ReferencePolicy>(tx, prev),
            Self::V2 => run::<reference::UpgradePolicy>(tx, prev),
        }
    }
}

/// The state slots every policy version shares.
pub type PolicyState = <reference::ReferencePolicy as Policy>::State;

/// What `PolicyVersion::apply` lets through: the state the next compliance note
/// carries, and the flags this transaction raised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyOutcome {
    pub state: PolicyState,
    pub flags: Flags,
}

/// The policy versions a wallet proves under, by the source hash a pool names for each.
/// The pool tells policies apart by `policySourceHash` alone, so the wallet looks the
/// version up there and refuses a policy it does not know.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownPolicies(std::collections::BTreeMap<Bytes32, PolicyVersion>);

impl KnownPolicies {
    pub fn new(entries: impl IntoIterator<Item = (Bytes32, PolicyVersion)>) -> Self {
        Self(entries.into_iter().collect())
    }

    /// Adds a policy, as when governance queues an upgrade.
    pub fn insert(&mut self, source_hash: Bytes32, version: PolicyVersion) {
        self.0.insert(source_hash, version);
    }

    pub fn version_of(&self, source_hash: Bytes32) -> Option<PolicyVersion> {
        self.0.get(&source_hash).copied()
    }
}

/// Mirrors the Noir `policy` module one to one. Every method is an associated function
/// with no `self`, so no `P` value ever exists: `Send + Sync` bounds belong on `State`,
/// where values do exist and may cross into a `spawn_blocking` closure, not on the trait.
///
/// A Noir `assert` inside `advance` or `evaluate` maps to `Err(PolicyError::Blocked)`,
/// which is what lets the wallet report "no satisfying witness" locally instead of
/// panicking.
pub trait Policy {
    /// Number of state slots. Mirrors `policy::K` in Noir.
    const K: usize;

    /// The pool reads the slots directly, so `State` must expose them as `u64`.
    type State: Copy + PartialEq + AsRef<[u64]> + Send + Sync + core::fmt::Debug;

    fn zero() -> Self::State;
    fn advance(prev: Self::State, tx: &TxFacts) -> Result<Self::State, PolicyError>;
    fn evaluate(
        tx: &TxFacts,
        prev: Self::State,
        next: Self::State,
    ) -> Result<Flags, PolicyError>;
}
