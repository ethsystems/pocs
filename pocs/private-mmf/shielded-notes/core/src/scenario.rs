//! The fund's stories: their copy and the moves each one plays, shared by the
//! native tests and the wasm build. Each answers one product question, and all of
//! them start from the same trunk: the seed, then day 1, when Alice, Bob and
//! Carol subscribe. The replay draws them as one tree, merging the steps they
//! share, so every story plays the trunk's moves, word for word.
//!
//! Each day opens at 09:00 UTC (`OPENING_HOUR`). On a day with orders, the
//! clock then moves to the 14:00 UTC cut-off (`CUT_OFF_HOUR`), where the
//! transfer agent closes the day's orders before it processes them.

use std::borrow::Cow;

use serde::{
    Deserialize,
    Serialize,
};

use crate::{
    fund::{
        ALICE,
        BOB,
        CAROL,
        Fixed,
    },
    trace::Claim,
};

/// Shares and units have 6 decimals: one share is 1_000_000.
pub const SHARE: u64 = 1_000_000;

/// One basis point as a reinvestment rate: `MockFundToken.reinvest` counts 1e18
/// as 100%.
pub const BASIS_POINT: u64 = 100_000_000_000_000;

/// About 5% a year, reinvested daily: 1.37 basis points.
const DAILY_YIELD: u64 = 137 * BASIS_POINT / 100;

/// When each day opens, in hours UTC.
pub const OPENING_HOUR: u64 = 9;

/// The fund's cut-off, in hours UTC: the transfer agent processes the orders
/// that reach it by then, subscriptions with their cash, that day.
pub const CUT_OFF_HOUR: u64 = 14;

/// An investor of the stories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Who {
    Alice,
    Bob,
    Carol,
}

impl Who {
    /// The investor's place in `Fund::investors`.
    pub fn index(self) -> usize {
        self as usize
    }

    pub fn persona(self) -> &'static Fixed {
        [&ALICE, &BOB, &CAROL][self.index()]
    }
}

/// A subscription order, in USD at USD 1 a share. The fund's income starts on
/// day 2, so on day 1 a unit is worth one share, and each order is its USD in
/// units. A held order's units are locked for `held_days` days.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    pub investor: Who,
    pub usd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_days: Option<u64>,
}

/// One move of a story. Units are in base units. A move records one step,
/// except `next_day` and `cut_off`, which only move the chain's clock.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Move {
    /// Before day 1, the seed (SPEC, Deployment Parameters): the agent attests
    /// its own owner value, padded; the issuer mints one share; the agent
    /// deposits it into its own note and freezes it through the claim path,
    /// so `U` never returns to 0. The one setup move.
    Seed,
    /// The clock moves to `OPENING_HOUR` the next day.
    NextDay,
    /// The clock moves to the day's `CUT_OFF_HOUR`.
    CutOff,
    /// Onboarding (SPEC, Onboarding): each investor's wallet builds a
    /// registration, its custody signer signs it, the agent checks it and
    /// computes the owner value, and attests them in one batch.
    Onboard,
    /// The agent closes the day's orders: `subscriptions`, and the redemptions
    /// the chain carries.
    Close {
        subscriptions: Cow<'static, [Subscription]>,
    },
    /// The issuer allowlists the agent and mints the shares the day's
    /// subscriptions pull.
    Issue,
    /// The agent approves the pool and deposits the day's subscriptions into
    /// its own note.
    Deposit,
    /// The next transfer of the day's hand-out tree.
    HandOut,
    /// The agent reconciles its register against the pool and checkpoints it.
    Checkpoint,
    /// The fund reinvests the day's income, at `rate` (1e18 is 100%).
    Reinvest { rate: u64 },
    /// `actor`'s custodian approves a payment to `to`, which the next `pay`
    /// with the same terms sends.
    Approve { actor: Who, to: Who, units: u64 },
    /// `actor` pays `to`; refused when its units are locked.
    Pay { actor: Who, to: Who, units: u64 },
    /// `actor` redeems by paying units to the agent.
    Redeem { actor: Who, units: u64 },
    /// The agent withdraws the day's redemption to its own address.
    Withdraw,
    /// The issuer burns the shares the agent withdrew.
    Burn,
    /// The agent's claim on `target`'s note, sent by the relayer.
    Claim { claim: Claim, target: Who },
}

/// A chapter (SPEC Section 5.7), which opens before the move at `at`.
#[derive(Debug)]
pub struct Chapter {
    pub at: usize,
    pub id: &'static str,
    pub title: &'static str,
    pub preview: &'static str,
    pub recap: &'static str,
}

/// A story's own moves and chapter, after the trunk and day 2's income.
#[derive(Debug)]
pub struct Story {
    pub chapter: Chapter,
    pub moves: &'static [Move],
}

impl Move {
    /// Whether a reader may change the move's amount.
    pub fn editable(&self) -> bool {
        matches!(self, Self::Pay { .. } | Self::Redeem { .. })
    }
}

/// One recorded story: its file stem, its header copy, whether Carol's
/// subscription is held, and what it plays after the trunk.
#[derive(Debug)]
pub struct Scenario {
    /// The trace's file stem, unique across the repository.
    pub name: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    /// Carol's hand-out is held until day 3, and the story forks there.
    pub lock_up: bool,
    pub story: Option<Story>,
}

const DAY_ONE: [Subscription; 3] = [
    Subscription {
        investor: Who::Alice,
        usd: 100,
        held_days: None,
    },
    Subscription {
        investor: Who::Bob,
        usd: 200,
        held_days: None,
    },
    Subscription {
        investor: Who::Carol,
        usd: 300,
        held_days: None,
    },
];

const DAY_ONE_HELD: [Subscription; 3] = [
    DAY_ONE[0],
    DAY_ONE[1],
    Subscription {
        held_days: Some(2),
        ..DAY_ONE[2]
    },
];

/// Where the story's own moves start: after the trunk, day 2's opening and its
/// income.
const STORY_AT: usize = 11;

impl Scenario {
    /// Every move after the seed.
    pub fn moves(&self) -> Vec<Move> {
        let day_one: &'static [Subscription] = if self.lock_up {
            &DAY_ONE_HELD
        } else {
            &DAY_ONE
        };
        let mut moves = vec![
            Move::NextDay,
            Move::Onboard,
            Move::CutOff,
            Move::Close {
                subscriptions: Cow::Borrowed(day_one),
            },
            Move::Issue,
            Move::Deposit,
            Move::HandOut,
            Move::HandOut,
            Move::Checkpoint,
        ];
        if let Some(story) = &self.story {
            moves.extend([Move::NextDay, Move::Reinvest { rate: DAILY_YIELD }]);
            moves.extend(story.moves.iter().cloned());
        }
        moves
    }

    pub fn chapters(&self) -> Vec<&Chapter> {
        let mut chapters = vec![&SUBSCRIBE, &RECONCILE];
        if let Some(story) = &self.story {
            chapters.extend([&INCOME, &story.chapter]);
        }
        chapters
    }
}

const SUBSCRIBE: Chapter = Chapter {
    at: 0,
    id: "subscribe",
    title: "Subscribe",
    preview: "On day 1, Alice, Bob and Carol pass eligibility checks and subscribe for 100, 200 and 300 units.",
    recap: "The chain showed one batch of approvals, 600 new shares and one deposit of 600 units, then two transfers inside the account. Each investor's wallet knows only its own holding, and the transfer agent's register knows every holding.",
};

const RECONCILE: Chapter = Chapter {
    at: 8,
    id: "reconcile",
    title: "Reconcile",
    preview: "At the end of day 1, the transfer agent checks its register against the omnibus account.",
    recap: "The register accounts for every unit in the account. The public sees only the account's totals, and the transfer agent can open the register's fingerprint to an auditor.",
};

/// Day 2 opens, and the fund reinvests the day's income before any order, so
/// that a deposit that day would not share it (SPEC, Subscription, step 2).
/// The fund's income starts on day 2: on day 1, before any investor holds
/// units, only the agent's frozen seed share would earn it.
const INCOME: Chapter = Chapter {
    at: 10,
    id: "income",
    title: "Income",
    preview: "On day 2, the fund pays its daily income into the omnibus account.",
    recap: "Every holding inside the account grew at once, with no transaction per investor, and the payment showed no investor's holding.",
};

pub static DAY_ONE_STORY: Scenario = Scenario {
    name: "mmf_day_one",
    title: "Three investors subscribe privately",
    summary: "How do subscriptions stay private? The fund opens an omnibus account beside its token. On day 1 Alice, Bob and Carol pass eligibility checks and subscribe for 100, 200 and 300 units. The transfer agent deposits the 600 units in one public deposit and hands them out privately in two transfers, and the transfer agent's register matches the account.",
    lock_up: false,
    story: None,
};

pub static ALICE_PAYS_CAROL: Scenario = Scenario {
    name: "mmf_alice_pays_carol",
    title: "Alice transfers to Carol, approved by Alice's custodian",
    summary: "Can investors transfer to each other, with custody approval? After the first day, Alice's custodian checks a transfer of 30 units to Carol and approves it, and the transfer goes through because both are eligible investors. Carol's wallet finds the units; the public sees only that a transfer happened.",
    lock_up: false,
    story: Some(Story {
        chapter: Chapter {
            at: STORY_AT,
            id: "transfer",
            title: "Transfer",
            preview: "Alice transfers 30 units to Carol, with her custodian's approval.",
            recap: "The custodian approved off the chain, and the transfer went through because both are eligible investors. The public saw one more transfer, Carol saw 30 units arrive, and the transfer agent's register shows who paid whom.",
        },
        moves: &[
            Move::Approve {
                actor: Who::Alice,
                to: Who::Carol,
                units: 30 * SHARE,
            },
            Move::Pay {
                actor: Who::Alice,
                to: Who::Carol,
                units: 30 * SHARE,
            },
        ],
    }),
};

pub static CAROL_REDEEMS: Scenario = Scenario {
    name: "mmf_carol_redeems",
    title: "Carol redeems part of a holding",
    summary: "What does the public see of redemptions? On day 2 Carol redeems 80 units by transferring them to the transfer agent, which to the public is one more transfer. The transfer agent takes the day's redemptions out of the account in one withdrawal at the day's price, the issuer burns the shares, and the register still matches the account.",
    lock_up: false,
    story: Some(Story {
        chapter: Chapter {
            at: STORY_AT,
            id: "redeem",
            title: "Redeem",
            preview: "Carol redeems 80 units, and the transfer agent pays out and retires the day's redemptions.",
            recap: "To the public, Carol's redemption was one more transfer, then one withdrawal and one burn of 80.01 shares by the transfer agent. Apart from Carol, only the transfer agent knows who redeemed, and its register still matches the account.",
        },
        // SPEC, Redemption: Carol pays the agent; at the cut-off the agent
        // withdraws the redeemed note to its own address, the issuer burns the
        // shares, and the cash is paid off-chain.
        moves: &[
            Move::Redeem {
                actor: Who::Carol,
                units: 80 * SHARE,
            },
            Move::CutOff,
            Move::Close {
                subscriptions: Cow::Borrowed(&[]),
            },
            Move::Withdraw,
            Move::Burn,
            Move::Checkpoint,
        ],
    }),
};

pub static FREEZE_THEN_RELEASE: Scenario = Scenario {
    name: "mmf_freeze_then_release",
    title: "A freeze, then a release",
    summary: "Can the transfer agent act on a sanctions hit, and undo it? On day 2 the transfer agent freezes Bob's holding, and Bob's transfer to Alice is refused. On day 3 the transfer agent lifts the freeze, and Bob transfers to Alice.",
    lock_up: false,
    story: Some(Story {
        chapter: Chapter {
            at: STORY_AT,
            id: "freeze-and-release",
            title: "Freeze and release",
            preview: "On a sanctions hit, the transfer agent freezes Bob's holding on day 2 and lifts the freeze on day 3.",
            recap: "While frozen, Bob's units stayed his but could not move, and his transfer was refused before anything reached the chain. Once released, the transfer went through. The public saw three ordinary transfers and could not tell that the transfer agent made two of them.",
        },
        moves: &[
            // Day 2 of both freeze stories, after the income: the agent
            // freezes Bob's note, and Bob's payment to Alice fails.
            Move::Claim {
                claim: Claim::Freeze,
                target: Who::Bob,
            },
            Move::Pay {
                actor: Who::Bob,
                to: Who::Alice,
                units: 50 * SHARE,
            },
            Move::NextDay,
            Move::Claim {
                claim: Claim::Release,
                target: Who::Bob,
            },
            Move::Pay {
                actor: Who::Bob,
                to: Who::Alice,
                units: 50 * SHARE,
            },
        ],
    }),
};

pub static FREEZE_THEN_SEIZE: Scenario = Scenario {
    name: "mmf_freeze_then_seize",
    title: "A freeze, then a seizure",
    summary: "Can the transfer agent act on a court order? On day 2 the transfer agent freezes Bob's holding, and Bob's transfer to Alice is refused. On day 3 the transfer agent seizes Bob's units into its own holding.",
    lock_up: false,
    story: Some(Story {
        chapter: Chapter {
            at: STORY_AT,
            id: "freeze-and-seize",
            title: "Freeze and seize",
            preview: "Under a court order, the transfer agent freezes Bob's holding on day 2 and seizes it on day 3.",
            recap: "Bob's transfer was refused while his holding was frozen, and on day 3 his 200 units moved into the transfer agent's holding without his signature. The public saw two ordinary transfers and could not tell that the transfer agent made them.",
        },
        moves: &[
            // Day 2 of both freeze stories, after the income: the agent
            // freezes Bob's note, and Bob's payment to Alice fails.
            Move::Claim {
                claim: Claim::Freeze,
                target: Who::Bob,
            },
            Move::Pay {
                actor: Who::Bob,
                to: Who::Alice,
                units: 50 * SHARE,
            },
            Move::NextDay,
            Move::Claim {
                claim: Claim::Seize,
                target: Who::Bob,
            },
        ],
    }),
};

pub static LOCK_UP: Scenario = Scenario {
    name: "mmf_lock_up",
    title: "A subscription with a lock-up",
    summary: "Can the fund enforce lock-ups? On day 1 Carol receives 300 units held until day 3. Carol's transfer to Bob on day 2 is refused; on day 3 the lock-up has ended, and Carol transfers to Bob.",
    lock_up: true,
    story: Some(Story {
        chapter: Chapter {
            at: STORY_AT,
            id: "lock-up",
            title: "Lock-up",
            preview: "Carol tries to transfer 50 units to Bob on day 2, while her units are held, and again on day 3.",
            recap: "On day 2 the fund's lock-up stopped the transfer before anything reached the chain. On day 3 the lock-up had ended, and the transfer went through like any other.",
        },
        moves: &[
            Move::Pay {
                actor: Who::Carol,
                to: Who::Bob,
                units: 50 * SHARE,
            },
            Move::NextDay,
            Move::Pay {
                actor: Who::Carol,
                to: Who::Bob,
                units: 50 * SHARE,
            },
        ],
    }),
};

pub static SCENARIOS: [&Scenario; 6] = [
    &DAY_ONE_STORY,
    &ALICE_PAYS_CAROL,
    &CAROL_REDEEMS,
    &FREEZE_THEN_RELEASE,
    &FREEZE_THEN_SEIZE,
    &LOCK_UP,
];
