//! Parses every file in `traces/` and runs the consumer's checks on it: the validation
//! rules of trace SPEC Section 4.2, then opening each note and summing each balance
//! (Section 4.3). It needs no chain and no prover, so a `trace-recorder` change that
//! breaks a committed trace fails here first.
//!
//! It also resumes each trace after its setup, as the wasm runner does, and plays its moves
//! against the recorded proofs and outcomes: the run must rebuild the committed trace
//! byte for byte, copy included, so the wasm runner can reuse each recorded proof. Played
//! again with changed amounts, every run must still check, with copy that follows the
//! amounts, and every amount the pool would refuse must be turned down before proving.

use std::{
    fs,
    path::{
        Path,
        PathBuf,
    },
};

use alloy::{
    primitives::{
        Address,
        B256,
        Log,
        LogData,
        keccak256,
    },
    sol_types::{
        SolCall,
        SolEvent,
    },
};
use shielded_pool_core::{
    run::{
        Call,
        Deployment,
        MoveError,
        Prepared,
        Receipt,
        Run,
        abi::{
            IMockERC20,
            IShieldedPool as P,
        },
    },
    scenario::{
        MUSDC,
        Move,
    },
    trace::open,
};
use trace_recorder::{
    Artifact,
    Phase,
    Step,
    Trace,
    TxOutcome,
};

#[test]
fn every_committed_trace_checks() {
    let mut checked = 0;
    for entry in fs::read_dir(traces()).expect("traces/") {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_none_or(|ext| ext != "jsonl") {
            continue;
        }
        let text = fs::read_to_string(&path).expect("a readable trace");
        let trace = trace_recorder::parse(&text)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            !trace.header.mock_proofs,
            "{} has mock proofs",
            path.display()
        );
        trace_recorder::check_notes(&trace, open)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let replayed =
            play(&text, &[]).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            replayed == text,
            "{}: the resumed run does not rebuild the committed trace",
            path.display()
        );
        checked += 1;
    }
    assert_eq!(checked, 3, "the three recorded scenarios");
}

#[test]
fn changed_amounts_follow_into_the_copy() {
    let paid = trace("shielded_pool_deposit_transfer_withdraw");
    let cases: [(&[u64], &[&str]); 5] = [
        (
            &[1_000 * MUSDC, 500 * MUSDC, 690 * MUSDC],
            &[
                "Alice pays Bob 690 mUSDC and keeps 310 mUSDC as change",
                "that payment must have drawn on the 1,000 mUSDC deposit",
            ],
        ),
        (
            &[1_000 * MUSDC, 500 * MUSDC, 1_000 * MUSDC],
            &[
                "Alice pays Bob 1,000 mUSDC and keeps no change",
                "so either way this payout traces back to the 1,000 mUSDC deposit",
            ],
        ),
        (
            &[1_000 * MUSDC, 500 * MUSDC, 400 * MUSDC],
            &[
                "but either deposit could have funded that payment",
                "but not which deposit it traces back to",
            ],
        ),
        (
            &[1_000 * MUSDC, 500 * MUSDC, 500 * MUSDC],
            &["whether this payout spends that deposit or the payment inside the pool"],
        ),
        (
            &[1_000_250_000, 499_750_000, 999_999_999],
            &[
                "1,000.25 mUSDC enter the pool for Alice",
                "Alice pays Bob 999.999999 mUSDC and keeps 0.250001 mUSDC as change",
            ],
        ),
    ];
    for (amounts, says) in cases {
        let played = play(&paid, amounts).expect("the changed run plays");
        for said in says {
            assert!(played.contains(said), "{amounts:?}: no \"{said}\"");
        }
    }

    let played = play(
        &trace("shielded_pool_unattested_deposit_refused"),
        &[MUSDC / 2],
    )
    .expect("the refused deposit plays");
    assert!(played.contains("Deposit 0.5 mUSDC with an approval list you made yourself"));
    let played = play(
        &trace("shielded_pool_withdraw_replay_refused"),
        &[250_500_000],
    )
    .expect("the withdraw and its replay play");
    assert!(played.contains("Alice takes 250.5 mUSDC out of the pool"));

    let refusals: [(&[u64], &str); 4] = [
        (&[0], "The amount must be more than zero."),
        (
            &[1_500 * MUSDC + 1],
            "The operator holds 1,500 mUSDC to deposit; the amount must be at most that.",
        ),
        (
            &[1_200 * MUSDC, 301 * MUSDC],
            "The operator holds 300 mUSDC to deposit; the amount must be at most that.",
        ),
        (
            &[1_000 * MUSDC, 500 * MUSDC, 1_000 * MUSDC + 1],
            "Alice holds 1,000 mUSDC; the amount must be at most that.",
        ),
    ];
    for (amounts, refusal) in refusals {
        let error = play(&paid, amounts).expect_err("the pool would refuse the amount");
        assert_eq!(error.to_string(), refusal);
    }
}

fn traces() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("traces")
}

fn trace(scenario: &str) -> String {
    fs::read_to_string(traces().join(format!("{scenario}.jsonl")))
        .expect("a committed trace")
}

/// Resumes `text` after its setup and plays its scenario's moves, the editable ones with
/// `amounts` in order and the rest as recorded. Each move gets the recorded proof bytes,
/// which nothing here verifies, and the recorded outcome; a landed call's events are
/// the ones the pool emits for its calldata. Returns the checked trace.
fn play(text: &str, amounts: &[u64]) -> Result<String, MoveError> {
    let recorded = trace_recorder::parse(text).expect("a committed trace");
    let mut run = Run::resume(text, deployment(&recorded)).expect("the trace resumes");
    let flow = recorded.steps.iter().filter(|s| s.phase == Phase::Flow);
    let mut amounts = amounts.iter().copied();
    for (step, recorded_move) in flow.zip(run.scenario().moves) {
        let mut amount = |recorded| amounts.next().unwrap_or(recorded);
        let changed = match *recorded_move {
            Move::Deposit { actor, amount: a } => Move::Deposit {
                actor,
                amount: amount(a),
            },
            Move::Transfer {
                actor,
                to,
                amount: a,
            } => Move::Transfer {
                actor,
                to,
                amount: amount(a),
            },
            other => other,
        };
        let call = match run.prepare(&changed)? {
            Prepared::Prove(_) => run.call(&proof_bytes(step))?,
            Prepared::Send(call) => call,
        };
        let tx = step
            .artifacts
            .iter()
            .find_map(|a| match a {
                Artifact::Tx(tx) => Some(tx),
                _ => None,
            })
            .expect("a pool call");
        match &tx.outcome {
            TxOutcome::Confirmed {
                hash,
                block_number,
                gas_used,
            } => {
                run.landed(&Receipt {
                    tx_hash: B256::from_slice(hash),
                    block_number: *block_number,
                    gas_used: *gas_used,
                    from: call.from,
                    to: call.to,
                    logs: logs(&call),
                    input: call.data,
                })?;
            }
            TxOutcome::Rejected { revert } => {
                run.refused(&keccak256(revert.as_bytes())[..4])?;
            }
            TxOutcome::Reverted { .. } => panic!("no scenario mines a reverted call"),
        }
    }
    Ok(run
        .into_recorder()
        .into_jsonl(open)
        .expect("the played run checks"))
}

fn proof_bytes(step: &Step<'_>) -> Vec<u8> {
    step.artifacts
        .iter()
        .find_map(|a| match a {
            Artifact::Proof(proof) => Some(proof.bytes.to_vec()),
            _ => None,
        })
        .expect("a recorded proof")
}

/// The events the pool and the token emit, in order, for a pool call that lands.
fn logs(call: &Call) -> Vec<Log> {
    let pool = call.to;
    let log = |address, data: LogData| Log { address, data };
    if let Ok(c) = P::depositCall::abi_decode(&call.data) {
        vec![
            log(
                pool,
                P::Deposit {
                    commitment: c.commitment,
                    token: c.token,
                    amount: c.amount,
                    encryptedNote: c.encryptedNote,
                }
                .encode_log_data(),
            ),
            log(
                c.token,
                IMockERC20::Transfer {
                    from: c.fundingAddress,
                    to: pool,
                    value: c.amount,
                }
                .encode_log_data(),
            ),
        ]
    } else if let Ok(c) = P::transferCall::abi_decode(&call.data) {
        vec![log(
            pool,
            P::Transfer {
                nullifier1: c.inputNullifiers[0],
                nullifier2: c.inputNullifiers[1],
                commitment1: c.outputCommitments[0],
                commitment2: c.outputCommitments[1],
                encryptedNotes: c.encryptedNotes,
            }
            .encode_log_data(),
        )]
    } else if let Ok(c) = P::withdrawCall::abi_decode(&call.data) {
        vec![
            log(
                c.token,
                IMockERC20::Transfer {
                    from: pool,
                    to: c.recipient,
                    value: c.amount,
                }
                .encode_log_data(),
            ),
            log(
                pool,
                P::Withdraw {
                    nullifier: c.nullifier,
                    recipient: c.recipient,
                    token: c.token,
                    amount: c.amount,
                }
                .encode_log_data(),
            ),
        ]
    } else {
        panic!("not a pool call that lands")
    }
}

/// The deployment as the trace records it: the pool every flow call goes to, the token,
/// and the operator who funds every deposit. No move reads the registry.
fn deployment(trace: &Trace<'_>) -> Deployment {
    let operator = trace
        .header
        .personas
        .iter()
        .find(|p| &*p.id == "operator")
        .and_then(|p| p.address.as_deref())
        .expect("the operator's address");
    let pool = trace
        .steps
        .iter()
        .filter(|s| s.phase == Phase::Flow)
        .flat_map(|s| &s.artifacts)
        .find_map(|a| match a {
            Artifact::Tx(tx) => Some(Address::from_slice(&tx.to)),
            _ => None,
        })
        .expect("a pool call");
    Deployment {
        pool,
        registry: Address::ZERO,
        token: Address::from_slice(&trace.header.assets[0].address),
        operator: Address::from_slice(operator),
    }
}
