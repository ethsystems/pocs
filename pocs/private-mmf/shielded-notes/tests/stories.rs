//! The fund's stories, recorded as demo traces (`core/src/scenario.rs` and
//! `core/src/trace.rs`), played move by move through the core's `Run`, as the
//! wasm build plays them.
//!
//! - `mmf_day_one`: how do subscriptions stay private?
//! - `mmf_alice_pays_carol`: can investors pay each other, with custody sign-off?
//! - `mmf_carol_redeems`: what does the public see of redemptions?
//! - `mmf_freeze_then_release`: can the agent act on a sanctions hit, and undo it?
//! - `mmf_freeze_then_seize`: can the agent act on a court order?
//! - `mmf_lock_up`: can the fund enforce lock-ups? It forks at day 1's second
//!   hand-out, which creates Carol's note held until day 3.
//!
//! Record with real proofs:
//! `cargo test --release --test stories --features trace -- --test-threads=1`.
//! Check them with mock proofs, as for the flows:
//! `SN_USE_MOCK_PROOFS=1 cargo test --release --test stories --features test-mocks`.

mod common;

use common::Stage;
use shielded_notes_core::{
    scenario::{
        ALICE_PAYS_CAROL,
        CAROL_REDEEMS,
        DAY_ONE_STORY,
        FREEZE_THEN_RELEASE,
        FREEZE_THEN_SEIZE,
        LOCK_UP,
        Move,
        SHARE,
        Scenario,
    },
    trace::open,
};

#[tokio::test]
async fn day_one() {
    Stage::play(&DAY_ONE_STORY).await.finish();
}

#[tokio::test]
async fn alice_pays_carol() {
    Stage::play(&ALICE_PAYS_CAROL).await.finish();
}

#[tokio::test]
async fn carol_redeems() {
    Stage::play(&CAROL_REDEEMS).await.finish();
}

#[tokio::test]
async fn freeze_then_release() {
    Stage::play(&FREEZE_THEN_RELEASE).await.finish();
}

#[tokio::test]
async fn freeze_then_seize() {
    Stage::play(&FREEZE_THEN_SEIZE).await.finish();
}

#[tokio::test]
async fn lock_up() {
    Stage::play(&LOCK_UP).await.finish();
}

/// `scenario`'s moves with each editable move's amount, in order, set to the
/// next of `units`, in base units.
fn edited(scenario: &Scenario, units: &[u64]) -> Vec<Move> {
    let mut units = units.iter().copied();
    scenario
        .moves()
        .into_iter()
        .map(|play| match play {
            Move::Pay { actor, to, .. } => Move::Pay {
                actor,
                to,
                units: units.next().expect("an amount per editable move"),
            },
            Move::Redeem { actor, .. } => Move::Redeem {
                actor,
                units: units.next().expect("an amount per editable move"),
            },
            play => play,
        })
        .collect()
}

/// Amounts a reader may type that no trace records: each story plays them on
/// the chain, its trace checks, and its copy names them. Amounts the core
/// cannot play are refused before the move starts, with a sentence the page
/// shows.
#[tokio::test]
async fn edited_amounts() {
    let stories: [(&Scenario, &[u64], &[&str]); 4] = [
        // All but 0.000001 of Alice's units, other than her custodian approved.
        (
            &ALICE_PAYS_CAROL,
            &[100 * SHARE - 1],
            &[
                "Day 2: Alice transfers 99.999999 units to Carol",
                "Alice's custodian approved 30 units, so it checks and signs this transfer of 99.999999 units before it is sent.",
            ],
        ),
        // All of Carol's units.
        (
            &CAROL_REDEEMS,
            &[300 * SHARE],
            &[
                "Day 2: Carol redeems 300 units",
                "Carol redeemed 300 units before the cut-off.",
                "The public sees the account's totals, and that 300 units were redeemed today, but not who redeemed.",
            ],
        ),
        // All of Bob's units, frozen, then released.
        (
            &FREEZE_THEN_RELEASE,
            &[200 * SHARE, 200 * SHARE],
            &[
                "Bob's wallet will not send 200 units to Alice, because Bob's holding is frozen.",
                "Day 3: Bob transfers 200 units to Alice",
            ],
        ),
        // All of Carol's units while held, then a fraction of one.
        (
            &LOCK_UP,
            &[300 * SHARE, 12_345_678],
            &[
                "Carol's wallet will not send 300 units to Bob, because the units are held until day 3 under the fund's lock-up.",
                "Day 3: Carol transfers 12.345678 units to Bob",
            ],
        ),
    ];
    for (scenario, units, says) in stories {
        let moves = edited(scenario, units);
        let at = moves
            .iter()
            .position(|m| matches!(m, Move::Pay { .. } | Move::Redeem { .. }))
            .expect("an editable move");
        let mut stage = Stage::play_moves(scenario, moves[..at].to_vec()).await;
        let refused = |units: u64| match &moves[at] {
            Move::Pay { actor, to, .. } => Move::Pay {
                actor: *actor,
                to: *to,
                units,
            },
            Move::Redeem { actor, .. } => Move::Redeem {
                actor: *actor,
                units,
            },
            _ => unreachable!("an editable move"),
        };
        let holds = match scenario.name {
            "mmf_alice_pays_carol" => "Alice holds 100 units",
            "mmf_carol_redeems" | "mmf_lock_up" => "Carol holds 300 units",
            _ => "Bob holds 200 units",
        };
        for (units, why) in [
            (0, "The amount must be more than zero.".to_string()),
            (
                400 * SHARE,
                format!("{holds}; the amount must be at most that."),
            ),
        ] {
            let error = stage
                .run
                .prepare(&refused(units))
                .expect_err("the core refuses the amount");
            assert_eq!(error.to_string(), why, "{}", scenario.name);
        }
        for play in &moves[at..] {
            stage.step(play).await;
        }
        let text = stage
            .run
            .into_recorder()
            .into_jsonl(open)
            .unwrap_or_else(|e| panic!("{}: {e}", scenario.name));
        let trace = trace_recorder::parse(&text).expect("the trace parses");
        trace_recorder::check_notes(&trace, open).expect("its notes open");
        let copy: Vec<String> = trace
            .steps
            .iter()
            .filter_map(|s| s.plain.as_ref())
            .flat_map(|p| {
                [p.title.to_string(), p.body.to_string()]
                    .into_iter()
                    .chain(p.sees.values().map(ToString::to_string))
            })
            .collect();
        for line in says {
            assert!(
                copy.iter().any(|c| c.contains(line)),
                "{}: no copy says {line:?}",
                scenario.name
            );
        }
    }
}
