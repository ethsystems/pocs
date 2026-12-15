//! The recorded scenarios: their personas, their copy and the moves each one plays,
//! shared by the native tests and the wasm build.

use alloy_primitives::Address;
use serde::{
    Deserialize,
    Serialize,
};

use crate::domain::keys::{
    OwnerPubkey,
    SpendingKey,
    ViewingKey,
};

/// The first block's timestamp. Every later block is one second after the one before,
/// so attestation times, and the proofs that cover them, repeat across runs.
pub const GENESIS_TIMESTAMP: u64 = 1_767_225_600;

/// One mUSDC in base units (6 decimals).
pub const MUSDC: u64 = 1_000_000;

/// A transactor with fixed throwaway keys, so the header prints the key that opens its
/// notes. Spending-key bytes stay below the BN254 modulus (`0x3064...`).
#[derive(Debug)]
pub struct ShieldedPersona {
    pub id: &'static str,
    pub label: &'static str,
    spending: [u8; 32],
    viewing: [u8; 32],
}

pub const ALICE: ShieldedPersona = ShieldedPersona {
    id: "alice",
    label: "Alice",
    spending: [0x11; 32],
    viewing: [0x12; 32],
};

pub const BOB: ShieldedPersona = ShieldedPersona {
    id: "bob",
    label: "Bob",
    spending: [0x21; 32],
    viewing: [0x22; 32],
};

/// Never attested: her deposit is the one the pool refuses.
pub const CAROL: ShieldedPersona = ShieldedPersona {
    id: "carol",
    label: "Carol",
    spending: [0x0c; 32],
    viewing: [0x0d; 32],
};

impl ShieldedPersona {
    pub fn spending_key(&self) -> SpendingKey {
        SpendingKey::from_bytes(self.spending)
    }

    pub fn viewing_key(&self) -> ViewingKey {
        ViewingKey::from_bytes(&self.viewing).expect("valid k256 scalar")
    }

    pub fn owner(&self) -> OwnerPubkey {
        self.spending_key().derive_owner_pubkey()
    }

    pub(crate) fn viewing_secret(&self) -> &[u8; 32] {
        &self.viewing
    }
}

/// A public address a transactor withdraws to.
#[derive(Debug)]
pub struct Payout {
    pub id: &'static str,
    pub label: &'static str,
    pub role: &'static str,
    pub address: Address,
}

pub const ALICE_PUBLIC: Payout = Payout {
    id: "alice_public",
    label: "Alice's public account",
    role: "the public address Alice withdraws to",
    address: Address::new([0xaa; 20]),
};

pub const BOB_PUBLIC: Payout = Payout {
    id: "bob_public",
    label: "Bob's public account",
    role: "the public address Bob withdraws to",
    address: Address::new([0xbb; 20]),
};

/// One step a persona takes once setup is done. Amounts are in base units.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum Move<'a> {
    /// The operator funds and sends a deposit to `actor`'s key. An actor the operator
    /// never attested proves against an attestation tree of its own, which the pool
    /// refuses.
    Deposit { actor: &'a str, amount: u64 },
    /// `actor` pays `to` from one unspent note that covers `amount`, and keeps the rest
    /// as change.
    Transfer {
        actor: &'a str,
        to: &'a str,
        amount: u64,
    },
    /// `actor` withdraws its latest unspent note, whole, to the payout account `to`.
    Withdraw { actor: &'a str, to: &'a str },
    /// The last withdraw, sent again unchanged.
    Replay,
}

impl Move<'_> {
    /// Whether a reader may change the move's `amount`.
    pub fn editable(&self) -> bool {
        matches!(self, Self::Deposit { .. } | Self::Transfer { .. })
    }
}

/// One recorded run: its file stem, its test, its header copy, its personas, its setup
/// and its moves.
#[derive(Debug)]
pub struct Scenario {
    /// The trace's file stem, unique across the repository.
    pub name: &'static str,
    /// The producing test, relative to the PoC.
    pub source: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub transactors: &'static [&'static ShieldedPersona],
    pub payouts: &'static [Payout],
    /// Set when the run records a refused call.
    pub refuses: bool,
    /// What the run's few notes and keys reveal, when the run has any note to hide.
    pub crowd: Option<&'static str>,
    /// The two keys the operator attests during setup.
    pub attested: [&'static ShieldedPersona; 2],
    /// What the operator mints and lets the pool pull during setup, in base units.
    pub funding: u64,
    pub moves: &'static [Move<'static>],
}

pub static DEPOSIT_TRANSFER_WITHDRAW: Scenario = Scenario {
    name: "shielded_pool_deposit_transfer_withdraw",
    source: "tests/integration.rs",
    title: "Alice pays Bob inside the shielded pool",
    summary: "Alice deposits 1,000 mUSDC and Bob 500 mUSDC into the pool. Alice then sends Bob 700 mUSDC inside the pool and keeps 300 mUSDC as change, and Bob withdraws the 700 mUSDC to a public account.",
    transactors: &[&ALICE, &BOB],
    payouts: &[BOB_PUBLIC],
    refuses: false,
    crowd: Some(
        "The pool holds four notes and two attested keys in this run, so each proof hides its owner among very few candidates, and public amounts are easy to match.",
    ),
    attested: [&ALICE, &BOB],
    funding: 1_500 * MUSDC,
    moves: &[
        Move::Deposit {
            actor: ALICE.id,
            amount: 1_000 * MUSDC,
        },
        Move::Deposit {
            actor: BOB.id,
            amount: 500 * MUSDC,
        },
        Move::Transfer {
            actor: ALICE.id,
            to: BOB.id,
            amount: 700 * MUSDC,
        },
        Move::Withdraw {
            actor: BOB.id,
            to: BOB_PUBLIC.id,
        },
    ],
};

pub static UNATTESTED_DEPOSIT_REFUSED: Scenario = Scenario {
    name: "shielded_pool_unattested_deposit_refused",
    source: "tests/unattested_deposit_refused.rs",
    title: "An unapproved account cannot deposit",
    summary: "The operator approves Alice and Bob but not Carol. Carol's deposit of 1,000 mUSDC, proved against an approval list she built herself, is refused.",
    transactors: &[&ALICE, &BOB, &CAROL],
    payouts: &[],
    refuses: true,
    crowd: None,
    attested: [&ALICE, &BOB],
    funding: 1_000 * MUSDC,
    moves: &[Move::Deposit {
        actor: CAROL.id,
        amount: 1_000 * MUSDC,
    }],
};

pub static WITHDRAW_REPLAY_REFUSED: Scenario = Scenario {
    name: "shielded_pool_withdraw_replay_refused",
    source: "tests/withdraw_replay_refused.rs",
    title: "Alice's withdrawal cannot be paid twice",
    summary: "Alice deposits 1,000 mUSDC and withdraws it to her public account. The same withdrawal sent again is refused, because the pool has recorded that balance as spent.",
    transactors: &[&ALICE, &BOB],
    payouts: &[ALICE_PUBLIC],
    refuses: true,
    crowd: Some(
        "The pool holds one note and two attested keys in this run, so the withdraw proof hides its owner between two candidates, and its public amount matches the only deposit.",
    ),
    attested: [&ALICE, &BOB],
    funding: 1_000 * MUSDC,
    moves: &[
        Move::Deposit {
            actor: ALICE.id,
            amount: 1_000 * MUSDC,
        },
        Move::Withdraw {
            actor: ALICE.id,
            to: ALICE_PUBLIC.id,
        },
        Move::Replay,
    ],
};

pub static SCENARIOS: [&Scenario; 3] = [
    &DEPOSIT_TRANSFER_WITHDRAW,
    &UNATTESTED_DEPOSIT_REFUSED,
    &WITHDRAW_REPLAY_REFUSED,
];
