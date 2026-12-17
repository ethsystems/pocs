//! The recorded scenarios as data: who takes part, what the operator funds, and the
//! moves in order. The native tests and the wasm build play the same list.

use serde::{
    Deserialize,
    Serialize,
};

use crate::{
    domain::keys::{
        AuditViewingKey,
        ComplianceViewingKey,
        OwnerPubkey,
        SpendingKey,
        ViewingKey,
    },
    profile::Profile,
};

/// The profile of this crate's deployment: its contracts, its verifiers and the committed
/// traces are this one's. A run takes the profile of the pool it plays against
/// (`Run::new`); only `Run::resume`, which replays a committed trace, assumes this one.
pub const PROFILE: Profile = Profile::ULTRAHONK_POSEIDON_V1;

/// Every scenario runs in this epoch, the first of an attestation period, so the
/// cohort covers `MAX_ATTESTATION_EPOCHS` epochs and every run builds the same chain.
pub const BASE_EPOCH: u64 = 20_783;

/// One mUSDC in base units.
pub const MUSDC: u64 = 1_000_000;

/// A shielded-wallet persona with fixed keys, so the header prints the keys that open
/// its notes. Spending-key bytes stay below the BN254 modulus (`0x3064...`).
#[derive(Debug)]
pub struct ShieldedPersona {
    pub id: &'static str,
    pub label: &'static str,
    pub(crate) spending: [u8; 32],
    pub(crate) viewing: [u8; 32],
    pub(crate) compliance: [u8; 32],
}

pub const ALICE: ShieldedPersona = ShieldedPersona {
    id: "alice",
    label: "Alice",
    spending: [0x11; 32],
    viewing: [0x12; 32],
    compliance: [0x13; 32],
};

pub const BOB: ShieldedPersona = ShieldedPersona {
    id: "bob",
    label: "Bob",
    spending: [0x21; 32],
    viewing: [0x22; 32],
    compliance: [0x23; 32],
};

pub(crate) const SHIELDED: [&ShieldedPersona; 2] = [&ALICE, &BOB];

impl ShieldedPersona {
    pub fn spending_key(&self) -> SpendingKey {
        SpendingKey::from_canonical_bytes(self.spending).expect("canonical persona key")
    }

    pub fn viewing_key(&self, profile: Profile) -> ViewingKey {
        ViewingKey::from_bytes(profile.note_cipher, &self.viewing)
            .expect("a valid persona key under every cipher")
    }

    pub fn compliance_viewing_key(&self, profile: Profile) -> ComplianceViewingKey {
        ComplianceViewingKey::from_bytes(profile.note_cipher, &self.compliance)
            .expect("a valid persona key under every cipher")
    }

    pub fn owner(&self, profile: Profile) -> OwnerPubkey {
        self.spending_key()
            .derive_owner_pubkey(profile.hash)
            .expect("a canonical persona key is a word of every scheme")
    }
}

pub(crate) static AUDIT_KEY: [u8; 32] = [0x31; 32];

/// The audit committee's key.
pub fn audit_key(profile: Profile) -> AuditViewingKey {
    AuditViewingKey::from_bytes(profile.audit_cipher, &AUDIT_KEY)
        .expect("a valid committee key under every cipher")
}

/// A stage of the story, for the trace header.
#[derive(Debug)]
pub struct ChapterCopy {
    pub id: &'static str,
    pub title: &'static str,
    pub preview: &'static str,
    pub recap: &'static str,
    pub steps: &'static [usize],
}

/// One move of a scenario. Personas and accounts are named by trace id; amounts are
/// in base units.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Move<'a> {
    Deposit {
        actor: &'a str,
        amount: u64,
    },
    /// Pays `to` from one note that covers `amount`; the actor keeps the rest as change.
    Transfer {
        actor: &'a str,
        to: &'a str,
        amount: u64,
    },
    /// Pays `to` a whole note that covers `first`, as two notes: `first` and the rest.
    Split {
        actor: &'a str,
        to: &'a str,
        first: u64,
    },
    /// A transfer built under the policy the last `set-policy` replaced.
    StaleTransfer {
        actor: &'a str,
        to: &'a str,
        amount: u64,
    },
    /// Pays out the actor's oldest unspent note in full.
    Withdraw {
        actor: &'a str,
        to: &'a str,
    },
    /// Exits the actor's oldest unspent note through the ungated path.
    WithdrawBlocked {
        actor: &'a str,
        to: &'a str,
    },
    /// Claims the last blocked exit, sent from the actor's account.
    ClaimBlocked {
        actor: &'a str,
    },
    BlockDestination {
        to: &'a str,
    },
    /// Queues the upgraded policy for `activation`. Once it lands, the run is in that
    /// epoch, and the shell moves the chain there.
    SetPolicy {
        activation: u64,
    },
    /// The audit committee rebuilds `subject`'s epoch off the chain.
    Disclose {
        subject: &'a str,
    },
}

impl Move<'_> {
    /// Whether a reader may change the move's `amount`.
    pub fn editable(&self) -> bool {
        matches!(self, Self::Deposit { .. } | Self::Transfer { .. })
    }
}

#[derive(Debug)]
pub struct Scenario {
    pub name: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    /// The mUSDC the operator mints and approves during setup.
    pub funding: u64,
    pub chapters: &'static [ChapterCopy],
    pub moves: &'static [Move<'static>],
}

pub static DEPOSIT_MINTS_COMPLIANCE_NOTE: Scenario = Scenario {
    name: "deposit_mints_compliance_note",
    title: "Alice shields 25,000 mUSDC",
    summary: "Alice deposits into the shielded pool. The deposit mints the compliance note her epoch chain starts from, and the amount is above the single-transaction threshold, so the pool emits a public size flag.",
    funding: 25_000 * MUSDC,
    chapters: &[],
    moves: &[Move::Deposit {
        actor: ALICE.id,
        amount: 25_000 * MUSDC,
    }],
};

pub static TRANSFER_WITH_CHANGE: Scenario = Scenario {
    name: "transfer_with_change",
    title: "Alice pays Bob with change",
    summary: "Alice deposits 30,000 mUSDC and pays Bob 8,000 of it in one shielded transfer. Bob finds his note by decrypting chain data with his viewing key, and Alice keeps 22,000 as change.",
    funding: 30_000 * MUSDC,
    chapters: &[],
    moves: &[
        Move::Deposit {
            actor: ALICE.id,
            amount: 30_000 * MUSDC,
        },
        Move::Transfer {
            actor: ALICE.id,
            to: BOB.id,
            amount: 8_000 * MUSDC,
        },
    ],
};

pub static AUDITOR_RECONSTRUCTS_CHAIN: Scenario = Scenario {
    name: "auditor_reconstructs_chain",
    title: "The audit committee rebuilds Alice's epoch",
    summary: "Alice deposits, pays Bob and withdraws, and then Bob withdraws. The audit committee decrypts the compliance notes the pool emitted and rebuilds each subject's chain for the epoch. It cannot open any value note.",
    funding: 20_000 * MUSDC,
    chapters: &[
        ChapterCopy {
            id: "payments",
            title: "Payments",
            preview: "Alice puts 20,000 mUSDC into the pool, pays Bob 6,000 of it, and then both pay out to the same payee.",
            recap: "The public saw money enter and leave the pool, but not who paid whom inside it. Each step left a compliance record that only the audit committee can open.",
            steps: &[2, 3, 4, 5],
        },
        ChapterCopy {
            id: "audit",
            title: "Audit",
            preview: "The audit committee opens the compliance records and rebuilds Alice's and Bob's history for the period.",
            recap: "The committee rebuilt Alice's deposit, payment and payout, and Bob's payout, in order. Nobody else saw the review, and the committee never opened the payments themselves.",
            steps: &[6, 7],
        },
    ],
    moves: &[
        Move::Deposit {
            actor: ALICE.id,
            amount: 20_000 * MUSDC,
        },
        Move::Transfer {
            actor: ALICE.id,
            to: BOB.id,
            amount: 6_000 * MUSDC,
        },
        Move::Withdraw {
            actor: ALICE.id,
            to: "payee",
        },
        Move::Withdraw {
            actor: BOB.id,
            to: "payee",
        },
        Move::Disclose { subject: ALICE.id },
        Move::Disclose { subject: BOB.id },
    ],
};

pub static CLAIM_BLOCKED_FUNDS: Scenario = Scenario {
    name: "claim_blocked_funds",
    title: "Blocked funds go to the blocked-funds account",
    summary: "Alice exits 4,000 mUSDC through the ungated path, which credits the exit instead of paying it out. A claim from the payee reverts, and the blocked-funds account claims the credit.",
    funding: 4_000 * MUSDC,
    chapters: &[],
    moves: &[
        Move::Deposit {
            actor: ALICE.id,
            amount: 4_000 * MUSDC,
        },
        Move::WithdrawBlocked {
            actor: ALICE.id,
            to: "payee",
        },
        Move::ClaimBlocked { actor: "payee" },
        Move::ClaimBlocked {
            actor: "blocked_funds",
        },
    ],
};

pub static GATED_WITHDRAW_AND_BLOCKED_DESTINATION: Scenario = Scenario {
    name: "gated_withdraw_and_blocked_destination",
    title: "A gated withdraw, then a blocked destination",
    summary: "Alice pays Bob 12,000 mUSDC as two notes. Bob withdraws one to a payee. The operator then blocks an address, and Bob's withdrawal to it reverts although its proof is valid.",
    funding: 12_000 * MUSDC,
    chapters: &[],
    moves: &[
        Move::Deposit {
            actor: ALICE.id,
            amount: 12_000 * MUSDC,
        },
        Move::Split {
            actor: ALICE.id,
            to: BOB.id,
            first: 5_000 * MUSDC,
        },
        Move::Withdraw {
            actor: BOB.id,
            to: "payee",
        },
        Move::BlockDestination { to: "sanctioned" },
        Move::Withdraw {
            actor: BOB.id,
            to: "sanctioned",
        },
    ],
};

pub static COMPLIANCE_UPGRADE_REFUSES_OLD_TRANSFER: Scenario = Scenario {
    name: "compliance_upgrade_refuses_old_transfer",
    title: "A stricter policy refuses a payment the old one allowed",
    summary: "Alice pays Bob 15,000 mUSDC, which the original policy flags but lets through. The operator then schedules a policy that refuses any single payment over 10,000. Once it takes over, the same payment is refused, and a smaller one still goes through.",
    funding: 40_000 * MUSDC,
    chapters: &[],
    moves: &[
        Move::Deposit {
            actor: ALICE.id,
            amount: 40_000 * MUSDC,
        },
        Move::Transfer {
            actor: ALICE.id,
            to: BOB.id,
            amount: 15_000 * MUSDC,
        },
        Move::SetPolicy {
            activation: BASE_EPOCH + 3,
        },
        Move::StaleTransfer {
            actor: ALICE.id,
            to: BOB.id,
            amount: 15_000 * MUSDC,
        },
        Move::Transfer {
            actor: ALICE.id,
            to: BOB.id,
            amount: 8_000 * MUSDC,
        },
    ],
};

pub const SCENARIOS: [&Scenario; 6] = [
    &DEPOSIT_MINTS_COMPLIANCE_NOTE,
    &TRANSFER_WITH_CHANGE,
    &AUDITOR_RECONSTRUCTS_CHAIN,
    &CLAIM_BLOCKED_FUNDS,
    &GATED_WITHDRAW_AND_BLOCKED_DESTINATION,
    &COMPLIANCE_UPGRADE_REFUSES_OLD_TRANSFER,
];
