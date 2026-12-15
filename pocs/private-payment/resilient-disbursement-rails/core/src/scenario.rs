//! The recorded scenarios: their cast, their round, their copy and the moves each
//! one plays, shared by the native tests and the wasm build.

use std::ops::RangeInclusive;

use serde::{
    Deserialize,
    Serialize,
};

/// The first block's timestamp. Every later block is one second after the one before,
/// so the roster's signing time and every block repeat across runs.
pub const GENESIS_TIMESTAMP: u64 = 1_767_225_600;

/// The chain every run uses, as anvil and the wasm runner's in-memory chain number it.
pub const CHAIN_ID: u64 = 31337;

/// One mUSDC in base units (6 decimals).
pub const MUSDC: u64 = 1_000_000;

/// Anvil's default-prefunded accounts 0 to 6. They own the funder multisig
/// (`Deploy.s.sol::_funderOwnersForChain()`), the first `FUNDER_THRESHOLD` sign for it,
/// and the relay submits its n-th claim from account `n % 7`.
pub const ANVIL_OWNER_KEYS: [&str; 7] = [
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
    "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
    "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
];

/// Funder multisig threshold (`Multisig.sol::THRESHOLD`).
pub const FUNDER_THRESHOLD: usize = 4;

/// The anvil owner account the second relay submits from.
pub const SECOND_RELAY_OWNER: usize = 1;

/// Every round pays this much to each card.
pub const PER_RECIPIENT: u64 = MUSDC;

/// The roster's relay id.
pub const RELAY_ID: [u8; 32] = [0x77; 32];

/// One step a party takes once setup is done.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Move<'a> {
    /// `actor`'s card signs a voucher for the round, and its companion seals it to
    /// the relay and hands it over off the chain.
    Voucher { actor: &'a str },
    /// `actor`, the relay or the second relay, sends the claim the relay builds from
    /// `card`'s latest voucher. The claim names the account the relay sends it from.
    Claim { actor: &'a str, card: &'a str },
    /// The relay alters `card`'s claim to name another chain.
    WrongChain { card: &'a str },
    /// The relay points `card`'s payout at its own account.
    Redirect { card: &'a str },
    /// The relay tries to pay `card`'s claim from `other`'s entitlement.
    CrossSpend { card: &'a str, other: &'a str },
    /// The funder multisig's owners ask for the round's unclaimed money back. `late`
    /// moves the chain past the close time plus 30 days first, when it is not there
    /// yet.
    Recover { late: bool },
}

/// A stage of the story over the absolute indices of consecutive flow steps.
#[derive(Debug)]
pub struct Chapter {
    pub id: &'static str,
    pub title: &'static str,
    pub preview: &'static str,
    pub recap: &'static str,
    pub steps: RangeInclusive<usize>,
}

/// One recorded run: its file stem, its test, its header copy, its cast, its round
/// and its moves.
#[derive(Debug)]
pub struct Scenario {
    /// The trace's file stem, unique across the repository.
    pub name: &'static str,
    /// The producing test, relative to the PoC.
    pub source: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    /// Cards the registry enrolls.
    pub cohort: usize,
    /// A card the registry never enrolled also takes part.
    pub outsider: bool,
    /// A second relay operator takes part, from `SECOND_RELAY_OWNER`.
    pub second_relay: bool,
    /// The relay's X25519 voucher key, which the header prints.
    pub relay_key: [u8; 32],
    pub round_id: u64,
    /// The round's close time, a unix timestamp.
    pub close_time: u64,
    /// What this scenario simplifies beyond the shared list.
    pub simplifications: &'static [&'static str],
    /// The mock prover accepts a witness the real one refuses, so a mock run records
    /// other steps than the committed trace.
    pub differs_under_mock: bool,
    /// Stages of the story, for a scenario with more than 5 flow steps.
    pub chapters: &'static [Chapter],
    pub moves: &'static [Move<'static>],
}

/// Far past every run, so the round stays open.
const OPEN: u64 = 2_000_000_000;

pub static GOLDEN_PATH: Scenario = Scenario {
    name: "disbursement_golden_path",
    source: "tests/golden_path.rs",
    title: "Four recipients claim a round",
    summary: "The funder puts 4 mUSDC into the shielded pool for a cohort of 4 smartcards. Each card signs a voucher, a relay turns each voucher into a claim, and each recipient receives 1 mUSDC at a one-time address.",
    cohort: 4,
    outsider: false,
    second_relay: false,
    relay_key: [0xa1; 32],
    round_id: 0xa55,
    close_time: OPEN,
    simplifications: &[],
    differs_under_mock: false,
    chapters: &[
        Chapter {
            id: "first-payout",
            title: "First payout",
            preview: "Recipient 1 hands a voucher to the relay, and the relay turns it into a payout.",
            recap: "Recipient 1 receives 1 mUSDC at a one-time address. The relay knows which card it paid; the public and the funder see a payout from the pool but not which card it pays.",
            steps: 3..=4,
        },
        Chapter {
            id: "other-payouts",
            title: "Other payouts",
            preview: "The three other recipients claim the same way, each through the relay.",
            recap: "All 4 recipients are paid and the round's money has left the pool. The chain shows 4 payouts of 1 mUSDC to 4 new addresses, and neither the public nor the funder can match a payout to a card.",
            steps: 5..=10,
        },
    ],
    moves: &[
        Move::Voucher {
            actor: "recipient_1",
        },
        Move::Claim {
            actor: "relay",
            card: "recipient_1",
        },
        Move::Voucher {
            actor: "recipient_2",
        },
        Move::Claim {
            actor: "relay",
            card: "recipient_2",
        },
        Move::Voucher {
            actor: "recipient_3",
        },
        Move::Claim {
            actor: "relay",
            card: "recipient_3",
        },
        Move::Voucher {
            actor: "recipient_4",
        },
        Move::Claim {
            actor: "relay",
            card: "recipient_4",
        },
    ],
};

pub static RESIDUAL_RECOVERY: Scenario = Scenario {
    name: "disbursement_residual_recovery",
    source: "tests/partial_claim_residual.rs",
    title: "Unclaimed money returns to the funder",
    summary: "The funder puts 4 mUSDC into the shielded pool for a cohort of 4 smartcards, and 3 recipients claim 1 mUSDC each. An early recovery is refused; after the round closes and 30 days pass, the funder recovers the unclaimed 1 mUSDC once, and a second recovery is refused.",
    cohort: 4,
    outsider: false,
    second_relay: false,
    relay_key: [0xb1; 32],
    round_id: 0xb01,
    // An hour after genesis: open for the claims and the early recovery.
    close_time: GENESIS_TIMESTAMP + 3_600,
    simplifications: &[
        "The test moves the chain clock past the round's close time plus 30 days in one jump.",
    ],
    differs_under_mock: false,
    chapters: &[
        Chapter {
            id: "claims",
            title: "Claims",
            preview: "Three of the four recipients claim their 1 mUSDC through the relay; the fourth never claims.",
            recap: "Recipients 1 to 3 are paid at one-time addresses, and 1 mUSDC stays in the pool. The public and the funder see 3 payouts but not which cards they pay.",
            steps: 3..=8,
        },
        Chapter {
            id: "recovery",
            title: "Recovery",
            preview: "The funder's owners try to take back the unclaimed money before the round closes, after the 30-day wait, and once more.",
            recap: "The contract refuses the early request, pays the unclaimed 1 mUSDC to the funder's account once, and refuses the second request. The owners' requests and the recovery are all public.",
            steps: 9..=11,
        },
    ],
    moves: &[
        Move::Voucher {
            actor: "recipient_1",
        },
        Move::Claim {
            actor: "relay",
            card: "recipient_1",
        },
        Move::Voucher {
            actor: "recipient_2",
        },
        Move::Claim {
            actor: "relay",
            card: "recipient_2",
        },
        Move::Voucher {
            actor: "recipient_3",
        },
        Move::Claim {
            actor: "relay",
            card: "recipient_3",
        },
        Move::Recover { late: false },
        Move::Recover { late: true },
        Move::Recover { late: true },
    ],
};

pub static DOUBLE_CLAIM_REFUSED: Scenario = Scenario {
    name: "disbursement_double_claim_refused",
    source: "tests/double_claim_rejected.rs",
    title: "A card cannot claim twice",
    summary: "The funder puts 2 mUSDC into the shielded pool for a cohort of 2 smartcards, and Recipient 1 claims 1 mUSDC. A second claim from the same card for the same round is refused, and 1 mUSDC stays in the pool for Recipient 2.",
    cohort: 2,
    outsider: false,
    second_relay: false,
    relay_key: [0xc2; 32],
    round_id: 0xc02,
    close_time: OPEN,
    simplifications: &[],
    differs_under_mock: false,
    chapters: &[],
    moves: &[
        Move::Voucher {
            actor: "recipient_1",
        },
        Move::Claim {
            actor: "relay",
            card: "recipient_1",
        },
        Move::Voucher {
            actor: "recipient_1",
        },
        Move::Claim {
            actor: "relay",
            card: "recipient_1",
        },
    ],
};

pub static COPIED_CLAIM_REFUSED: Scenario = Scenario {
    name: "disbursement_copied_claim_refused",
    source: "tests/proof_stealing_rejected.rs",
    title: "Another relay cannot submit a copied claim",
    summary: "The funder puts 1 mUSDC into the shielded pool for a cohort of 1 smartcard. A second relay that submits a copy of the relay's claim is refused, and then the relay's own submission pays 1 mUSDC to Recipient 1 at a one-time address.",
    cohort: 1,
    outsider: false,
    second_relay: true,
    relay_key: [0xe4; 32],
    round_id: 0xe04,
    close_time: OPEN,
    simplifications: &[],
    differs_under_mock: false,
    chapters: &[],
    moves: &[
        Move::Voucher {
            actor: "recipient_1",
        },
        Move::Claim {
            actor: "second_relay",
            card: "recipient_1",
        },
        Move::Claim {
            actor: "relay",
            card: "recipient_1",
        },
    ],
};

pub static WRONG_CHAIN_REFUSED: Scenario = Scenario {
    name: "disbursement_wrong_chain_refused",
    source: "tests/cross_chain_replay_rejected.rs",
    title: "A claim naming another network is refused",
    summary: "The funder puts 1 mUSDC into the shielded pool for a cohort of 1 smartcard. The relay alters Recipient 1's claim to name another network, the contract refuses it, and the 1 mUSDC stays in the pool.",
    cohort: 1,
    outsider: false,
    second_relay: false,
    relay_key: [0xb5; 32],
    round_id: 0xb05,
    close_time: OPEN,
    simplifications: &[
        "The run has one chain: the relay edits the chain id in the claim's public inputs instead of submitting a claim made for another chain.",
    ],
    differs_under_mock: false,
    chapters: &[],
    moves: &[
        Move::Voucher {
            actor: "recipient_1",
        },
        Move::WrongChain {
            card: "recipient_1",
        },
    ],
};

pub static REDIRECTED_PAYOUT_REFUSED: Scenario = Scenario {
    name: "disbursement_redirected_payout_refused",
    source: "tests/wrong_recipient_rejected.rs",
    title: "A relay cannot redirect a payout",
    summary: "The funder puts 1 mUSDC into the shielded pool for a cohort of 1 smartcard. The relay keeps Recipient 1's valid claim but points the payout at its own account; the contract refuses it, and the 1 mUSDC stays in the pool.",
    cohort: 1,
    outsider: false,
    second_relay: false,
    relay_key: [0xf6; 32],
    round_id: 0xf06,
    close_time: OPEN,
    simplifications: &[],
    differs_under_mock: false,
    chapters: &[],
    moves: &[
        Move::Voucher {
            actor: "recipient_1",
        },
        Move::Redirect {
            card: "recipient_1",
        },
    ],
};

pub static CROSS_CARD_SPEND_REFUSED: Scenario = Scenario {
    name: "disbursement_cross_card_spend_refused",
    source: "tests/cross_card_spend_rejected.rs",
    title: "One card cannot spend another's entitlement",
    summary: "The funder puts 2 mUSDC into the shielded pool for a cohort of 2 smartcards. The relay holds vouchers from both cards and tries to pay Recipient 1's claim from Recipient 2's entitlement; no valid proof exists, and the 2 mUSDC stays in the pool.",
    cohort: 2,
    outsider: false,
    second_relay: false,
    relay_key: [0x07; 32],
    round_id: 0xa07,
    close_time: OPEN,
    simplifications: &[],
    differs_under_mock: true,
    chapters: &[],
    moves: &[
        Move::Voucher {
            actor: "recipient_1",
        },
        Move::Voucher {
            actor: "recipient_2",
        },
        Move::CrossSpend {
            card: "recipient_1",
            other: "recipient_2",
        },
    ],
};

pub static OUTSIDER_CARD_REFUSED: Scenario = Scenario {
    name: "disbursement_outsider_card_refused",
    source: "tests/non_cohort_member_rejected.rs",
    title: "A card outside the cohort cannot claim",
    summary: "The funder puts 2 mUSDC into the shielded pool for a cohort of 2 smartcards. A card the registry never enrolled signs a voucher, the relay cannot build a valid claim from it, and the 2 mUSDC stays in the pool.",
    cohort: 2,
    outsider: true,
    second_relay: false,
    relay_key: [0xd3; 32],
    round_id: 0xd03,
    close_time: OPEN,
    simplifications: &[
        "The relay builds the outsider's claim against a forged one-card cohort that holds the outsider's card, because the published cohort has no entry for it.",
    ],
    differs_under_mock: true,
    chapters: &[],
    moves: &[
        Move::Voucher { actor: "outsider" },
        Move::Claim {
            actor: "relay",
            card: "outsider",
        },
    ],
};

pub static SCENARIOS: [&Scenario; 8] = [
    &GOLDEN_PATH,
    &RESIDUAL_RECOVERY,
    &DOUBLE_CLAIM_REFUSED,
    &COPIED_CLAIM_REFUSED,
    &WRONG_CHAIN_REFUSED,
    &REDIRECTED_PAYOUT_REFUSED,
    &CROSS_CARD_SPEND_REFUSED,
    &OUTSIDER_CARD_REFUSED,
];
