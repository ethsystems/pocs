//! The recorded scenarios: the agreed swap, each scenario's copy and the moves it plays,
//! shared by the native tests and the wasm build.

use serde::{
    Deserialize,
    Serialize,
};

/// The first block's timestamp on both chains. Every later block is one second after
/// the one before, so the deadline and every timestamp repeat across runs.
pub const GENESIS_TIMESTAMP: u64 = 1_767_225_600;

/// The agreed deadline, one day after the first block.
pub const DEADLINE: u64 = GENESIS_TIMESTAMP + 86_400;

pub const CHAIN_A: u64 = 31337;
pub const CHAIN_B: u64 = 31338;

/// Alice's side, in whole USD.
pub const VALUE_A: u64 = 1000;
/// Bob's side, in whole BOND.
pub const VALUE_B: u64 = 50;

/// One side of the swap: Alice holds USD on chain A, Bob holds BOND on chain B.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Party {
    Alice,
    Bob,
}

impl Party {
    pub const BOTH: [Self; 2] = [Self::Alice, Self::Bob];

    pub const fn other(self) -> Self {
        match self {
            Self::Alice => Self::Bob,
            Self::Bob => Self::Alice,
        }
    }

    /// The chain that holds this party's side.
    pub const fn chain(self) -> u64 {
        match self {
            Self::Alice => CHAIN_A,
            Self::Bob => CHAIN_B,
        }
    }
}

/// One step of a scenario once setup is done.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum Move {
    /// `actor` locks its whole starting note for the other party, on its own chain.
    Lock { actor: Party },
    /// `actor` sends its side of the deal to the TEE.
    Submit { actor: Party },
    /// The TEE announces the matched swap on chain A, which releases both keys.
    Announce,
    /// The TEE stops before the second side arrives.
    Halt,
    /// Both chains' clocks pass the deadline. No step records it.
    Deadline,
    /// `actor` collects the other party's locked note with the released key.
    Claim { actor: Party },
    /// `actor` takes back its own locked note with its fallback key.
    Refund { actor: Party },
}

/// A chapter of a scenario's story, by absolute step index.
#[derive(Debug)]
pub struct ChapterCopy {
    pub id: &'static str,
    pub title: &'static str,
    pub preview: &'static str,
    pub recap: &'static str,
    pub steps: &'static [usize],
}

/// One recorded run: its file stem, its header copy, its chapters and its moves.
#[derive(Debug)]
pub struct Scenario {
    /// The trace's file stem, unique across the repository.
    pub name: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub chapters: &'static [ChapterCopy],
    /// Set when a refund in the run is mined and reverts.
    pub refuses: bool,
    pub moves: &'static [Move],
}

const LOCK: ChapterCopy = ChapterCopy {
    id: "lock",
    title: "Lock",
    preview: "Alice and Bob each lock their side of the trade on their own chain.",
    recap: "Both sides are locked, on two chains. The public and the TEE see two locked notes with the same deadline, but not who locked them, for whom, how much or which assets.",
    steps: &[3, 4],
};

const MATCH: ChapterCopy = ChapterCopy {
    id: "match",
    title: "Match",
    preview: "Alice and Bob send their sides to the TEE, which checks them and releases the keys.",
    recap: "The TEE saw both sides in full and released both keys in one message. The public can tie that message to both locked notes, but sees no names, amounts or assets.",
    steps: &[5, 6, 7],
};

const COLLECT: ChapterCopy = ChapterCopy {
    id: "collect",
    title: "Collect",
    preview: "Each side collects the other's note with the released key.",
    recap: "Alice holds 50 BOND and Bob holds 1,000 USD. The public can tie each collection to its locked note, but cannot see who collected, how much or which asset.",
    steps: &[8, 9],
};

const ALICE: Party = Party::Alice;
const BOB: Party = Party::Bob;

pub static SETTLES: Scenario = Scenario {
    name: "tee_swap_settles",
    title: "Alice and Bob swap USD for BOND across two chains",
    summary: "Alice locks 1,000 USD on chain A and Bob locks 50 BOND on chain B. The TEE checks both sides and releases the keys for both in one message, and each side collects the other's note.",
    chapters: &[LOCK, MATCH, COLLECT],
    refuses: false,
    moves: &[
        Move::Lock { actor: ALICE },
        Move::Lock { actor: BOB },
        Move::Submit { actor: ALICE },
        Move::Submit { actor: BOB },
        Move::Announce,
        Move::Claim { actor: ALICE },
        Move::Claim { actor: BOB },
    ],
};

pub static REFUND_AFTER_TEE_CRASH: Scenario = Scenario {
    name: "tee_swap_refund_after_tee_crash",
    title: "The TEE fails and both sides take their money back",
    summary: "Alice locks 1,000 USD on chain A and Bob locks 50 BOND on chain B. The TEE stops after Alice's submission, so after the deadline Alice takes back her 1,000 USD and Bob his 50 BOND.",
    chapters: &[
        LOCK,
        ChapterCopy {
            id: "tee-fails",
            title: "The TEE fails",
            preview: "Alice sends her side to the TEE, which then stops before Bob's side arrives.",
            recap: "The TEE holds Alice's details but never releases a key, so neither side can collect. None of this reaches the chain, so the public sees nothing.",
            steps: &[5, 6],
        },
        ChapterCopy {
            id: "take-back",
            title: "Take back",
            preview: "After the deadline, each side takes back its own note without the TEE.",
            recap: "Alice has her 1,000 USD back and Bob his 50 BOND. The public can tell that both locked notes were taken back, but not by whom, how much or which asset. The TEE can tell more only for Alice's side, whose details it held.",
            steps: &[7, 8],
        },
    ],
    refuses: false,
    moves: &[
        Move::Lock { actor: ALICE },
        Move::Lock { actor: BOB },
        Move::Submit { actor: ALICE },
        Move::Halt,
        Move::Deadline,
        Move::Refund { actor: ALICE },
        Move::Refund { actor: BOB },
    ],
};

pub static EARLY_REFUND_REFUSED: Scenario = Scenario {
    name: "tee_swap_early_refund_refused",
    title: "Alice cannot take back her side before the deadline",
    summary: "Alice locks 1,000 USD and Bob locks 50 BOND, and the TEE releases both keys. Alice collects the 50 BOND and then tries to take back her 1,000 USD before the deadline; the contract refuses, and Bob collects the 1,000 USD.",
    chapters: &[
        LOCK,
        MATCH,
        ChapterCopy {
            id: "collect",
            title: "Collect",
            preview: "Alice collects Bob's note, then tries to take back her own before the deadline.",
            recap: "The contract refused Alice's early attempt, so Bob still collected his 1,000 USD. The public sees the refused attempt on chain A, but not who made it, how much or which asset.",
            steps: &[8, 9, 10],
        },
    ],
    refuses: true,
    moves: &[
        Move::Lock { actor: ALICE },
        Move::Lock { actor: BOB },
        Move::Submit { actor: ALICE },
        Move::Submit { actor: BOB },
        Move::Announce,
        Move::Claim { actor: ALICE },
        Move::Refund { actor: ALICE },
        Move::Claim { actor: BOB },
    ],
};

pub static REFUND_AFTER_CLAIM_REFUSED: Scenario = Scenario {
    name: "tee_swap_refund_after_claim_refused",
    title: "Alice cannot take back what Bob collected",
    summary: "Alice and Bob swap 1,000 USD for 50 BOND and both collect. After the deadline, Alice tries to take back the 1,000 USD that Bob already collected, and the contract refuses.",
    chapters: &[
        LOCK,
        MATCH,
        COLLECT,
        ChapterCopy {
            id: "take-back",
            title: "Take back",
            preview: "After the deadline, Alice tries to take back the note that Bob already collected.",
            recap: "The contract refused, because collecting and taking back spend the same note. The public can tie the attempt to Bob's collection, but cannot see who made it, how much or which asset.",
            steps: &[10],
        },
    ],
    refuses: true,
    moves: &[
        Move::Lock { actor: ALICE },
        Move::Lock { actor: BOB },
        Move::Submit { actor: ALICE },
        Move::Submit { actor: BOB },
        Move::Announce,
        Move::Claim { actor: ALICE },
        Move::Claim { actor: BOB },
        Move::Deadline,
        Move::Refund { actor: ALICE },
    ],
};

pub static SCENARIOS: [&Scenario; 4] = [
    &SETTLES,
    &REFUND_AFTER_TEE_CRASH,
    &EARLY_REFUND_REFUSED,
    &REFUND_AFTER_CLAIM_REFUSED,
];
