//! Every committed trace in `traces/` passes the checks a consumer runs: SPEC Section
//! 4.2, then each note opening under its key and each balance summing (Section 4.3).
//! A change to `trace-recorder` that breaks a committed trace fails here, without a
//! chain or a prover.
//!
//! It also resumes each trace after its setup, as the wasm runner does, and plays its moves
//! against the recorded proofs and outcomes: the run must rebuild the committed trace
//! byte for byte, copy included, so the wasm runner can reuse each recorded proof. Played
//! again with changed amounts, every run must still check, with copy and cells that
//! follow the amounts, and every amount the pool would refuse must be turned down
//! before proving.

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
        U256,
        keccak256,
    },
    sol_types::{
        SolCall,
        SolEvent,
    },
};
use shielded_pool_compliance_core::{
    policy::{
        PolicyVersion,
        reference::SINGLE_TX_THRESHOLD,
    },
    run::{
        Call,
        Deployment,
        MoveError,
        Prepared,
        Receipt,
        Run,
        Upgrade,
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
    types::Bytes32,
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
    assert_eq!(checked, 6, "the six recorded scenarios");
}

#[test]
fn changed_amounts_follow_into_the_copy() {
    let flagged = "A public flag also marks it as a large";
    let cases: [(&str, &[u64], &[&str], &[&str]); 9] = [
        (
            "deposit_mints_compliance_note",
            &[9_000 * MUSDC],
            &["Deposit 9,000 mUSDC into the shielded pool"],
            &[flagged],
        ),
        (
            "deposit_mints_compliance_note",
            &[10_000 * MUSDC + MUSDC / 2],
            &["Deposit 10,000.5 mUSDC into the shielded pool", flagged],
            &[],
        ),
        (
            "transfer_with_change",
            &[30_000 * MUSDC, 30_000 * MUSDC],
            &["Send 30,000 mUSDC to Bob"],
            &[],
        ),
        (
            "auditor_reconstructs_chain",
            &[20_000 * MUSDC, 20_000 * MUSDC],
            &[
                "A payout of nothing is refused",
                "Pay out 0 mUSDC to the payee",
                "Pay out 20,000 mUSDC to the payee",
                "Open Bob's compliance records",
            ],
            &[],
        ),
        (
            "auditor_reconstructs_chain",
            &[8_000 * MUSDC, 6_000 * MUSDC],
            &["Pay out 2,000 mUSDC to the payee", "Pay out 6,000 mUSDC"],
            &[flagged],
        ),
        (
            "claim_blocked_funds",
            &[3_500 * MUSDC + MUSDC / 4],
            &[
                "Exit 3,500.25 mUSDC without the destination check",
                "Claim the 3,500.25 mUSDC the pool held back",
            ],
            &[],
        ),
        (
            "gated_withdraw_and_blocked_destination",
            &[5_000 * MUSDC],
            &[
                "A payout of nothing is refused",
                "Pay out 0 mUSDC to the blocked destination",
            ],
            &[],
        ),
        (
            "compliance_upgrade_refuses_old_transfer",
            &[40_000 * MUSDC, 10_000 * MUSDC, 10_000 * MUSDC],
            &[
                "Send 10,000 mUSDC to Bob",
                "under the old policy, which flagged large payments but let them through",
            ],
            &[],
        ),
        (
            "compliance_upgrade_refuses_old_transfer",
            &[40_000 * MUSDC, 15_000 * MUSDC, 1],
            &["Send 0.000001 mUSDC to Bob"],
            &[],
        ),
    ];
    for (scenario, amounts, says, never) in cases {
        let played = play(&trace(scenario), amounts)
            .unwrap_or_else(|e| panic!("{scenario} {amounts:?}: {e}"));
        for said in says {
            assert!(
                played.contains(said),
                "{scenario} {amounts:?}: no \"{said}\""
            );
        }
        for said in never {
            assert!(!played.contains(said), "{scenario} {amounts:?}: \"{said}\"");
        }
    }

    let refusals: [(&str, &[u64], &str); 5] = [
        (
            "deposit_mints_compliance_note",
            &[0],
            "The amount must be more than zero.",
        ),
        (
            "deposit_mints_compliance_note",
            &[25_000 * MUSDC + 1],
            "The operator holds 25,000 mUSDC to deposit; the amount must be at most that.",
        ),
        (
            "transfer_with_change",
            &[30_000 * MUSDC, 30_000 * MUSDC + 1],
            "Alice holds 30,000 mUSDC; the amount must be at most that.",
        ),
        (
            "transfer_with_change",
            &[30_000 * MUSDC, 0],
            "The amount must be more than zero.",
        ),
        (
            "gated_withdraw_and_blocked_destination",
            &[4_000 * MUSDC],
            "Alice holds 4,000 mUSDC; the amount must be at most that.",
        ),
    ];
    for (scenario, amounts, refusal) in refusals {
        let error = play(&trace(scenario), amounts)
            .expect_err("the pool would refuse the amount");
        assert_eq!(error.to_string(), refusal, "{scenario} {amounts:?}");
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
/// which nothing here verifies, and the recorded outcome, except that a payout of
/// nothing is refused as the pool refuses it; a landed call's events are the ones the
/// pool emits for its calldata. Returns the checked trace.
fn play(text: &str, amounts: &[u64]) -> Result<String, MoveError> {
    let recorded = trace_recorder::parse(text).expect("a committed trace");
    let mut run = Run::resume(text, deployment(&recorded)).expect("the trace resumes");
    if let Some(upgrade) = upgrade(&recorded) {
        run.upgrade(upgrade);
    }
    let mut pool = Pool {
        token: Address::from_slice(&recorded.header.assets[0].address),
        ..Pool::default()
    };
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
        let proof = proof_bytes(step);
        let call = match run.prepare(&changed)? {
            Prepared::Prove(_) => run.call(&proof.expect("a recorded proof"))?,
            Prepared::Send(call) => call,
            Prepared::Recorded(_) => continue,
        };
        let tx = step
            .artifacts
            .iter()
            .find_map(|a| match a {
                Artifact::Tx(tx) => Some(tx),
                _ => None,
            })
            .expect("a pool call");
        let nothing =
            P::withdrawCall::abi_decode(&call.data).is_ok_and(|c| c.p.amount.is_zero());
        match &tx.outcome {
            TxOutcome::Confirmed {
                hash,
                block_number,
                gas_used,
            } if !nothing => {
                run.landed(&Receipt {
                    tx_hash: B256::from_slice(hash),
                    block_number: *block_number,
                    gas_used: *gas_used,
                    from: call.from,
                    to: call.to,
                    logs: pool.land(&call),
                    input: call.data,
                })?;
            }
            TxOutcome::Rejected { revert } if !nothing => {
                run.refused(&keccak256(revert.as_bytes())[..4])?;
            }
            TxOutcome::Reverted { .. } => panic!("no scenario mines a reverted call"),
            _ => {
                run.refused(&keccak256("ZeroAmount()")[..4])?;
            }
        }
    }
    Ok(run
        .into_recorder()
        .into_jsonl(open)
        .expect("the played run checks"))
}

fn proof_bytes(step: &Step<'_>) -> Option<Vec<u8>> {
    step.artifacts.iter().find_map(|a| match a {
        Artifact::Proof(proof) => Some(proof.bytes.to_vec()),
        _ => None,
    })
}

/// The pool's events for each call that lands, with what it carries between calls.
#[derive(Default)]
struct Pool {
    token: Address,
    /// What the last blocked exit set aside.
    blocked: U256,
    /// A queued policy, which takes over at the next proved call.
    queued: Option<P::PolicyActivated>,
}

impl Pool {
    fn land(&mut self, call: &Call) -> Vec<Log> {
        let (pool, token) = (call.to, self.token);
        let log = |address, data: LogData| Log { address, data };
        let paid = |from, to, value| {
            log(
                token,
                IMockERC20::Transfer { from, to, value }.encode_log_data(),
            )
        };
        let size_flag = |velocity_nullifier, op, amount: U256| {
            (amount > U256::from(SINGLE_TX_THRESHOLD)).then(|| {
                log(
                    pool,
                    P::SizeFlag {
                        velocityNullifier: velocity_nullifier,
                        op,
                        amount,
                    }
                    .encode_log_data(),
                )
            })
        };
        let proved = P::depositCall::abi_decode(&call.data).is_ok()
            || P::transferCall::abi_decode(&call.data).is_ok()
            || P::withdrawCall::abi_decode(&call.data).is_ok();
        let mut logs: Vec<Log> = self
            .queued
            .take_if(|_| proved)
            .map(|activated| log(pool, activated.encode_log_data()))
            .into_iter()
            .collect();
        if let Ok(P::depositCall { p }) = P::depositCall::abi_decode(&call.data) {
            logs.push(log(
                pool,
                P::Deposit {
                    commitment: p.commitment,
                    amount: p.amount,
                    velocityNullifier: p.velocityNullifier,
                    complianceCommitment: p.complianceCommitmentOut,
                    encryptedNotes: p.encryptedNotes,
                }
                .encode_log_data(),
            ));
            logs.extend(size_flag(p.velocityNullifier, 0, p.amount));
            logs.push(paid(call.from, pool, p.amount));
        } else if let Ok(P::transferCall { p }) = P::transferCall::abi_decode(&call.data)
        {
            logs.push(log(
                pool,
                P::Transfer {
                    nullifier0: p.nullifier0,
                    nullifier1: p.nullifier1,
                    commitmentOut0: p.commitmentOut0,
                    commitmentOut1: p.commitmentOut1,
                    velocityNullifier: p.velocityNullifier,
                    complianceCommitment: p.complianceCommitmentOut,
                    encryptedNotes: p.encryptedNotes,
                }
                .encode_log_data(),
            ));
        } else if let Ok(P::withdrawCall { p }) = P::withdrawCall::abi_decode(&call.data)
        {
            logs.push(log(
                pool,
                P::Withdraw {
                    nullifier: p.nullifier,
                    recipient: p.recipient,
                    amount: p.amount,
                    velocityNullifier: p.velocityNullifier,
                    complianceCommitment: p.complianceCommitmentOut,
                    encryptedNotes: p.encryptedNotes,
                }
                .encode_log_data(),
            ));
            logs.extend(size_flag(p.velocityNullifier, 1, p.amount));
            logs.push(paid(pool, p.recipient, p.amount));
        } else if let Ok(P::withdrawBlockedCall { p }) =
            P::withdrawBlockedCall::abi_decode(&call.data)
        {
            self.blocked = p.amount;
            logs.push(log(
                pool,
                P::WithdrawBlocked {
                    nullifier: p.nullifier,
                    amount: p.amount,
                }
                .encode_log_data(),
            ));
        } else if let Ok(c) = P::claimBlockedCall::abi_decode(&call.data) {
            logs.push(log(
                pool,
                P::BlockedFundsClaimed {
                    nullifier: c.nullifier,
                    amount: self.blocked,
                }
                .encode_log_data(),
            ));
            logs.push(paid(pool, call.from, self.blocked));
        } else if let Ok(c) = P::setBlockedDestinationCall::abi_decode(&call.data) {
            logs.push(log(
                pool,
                P::DestinationBlocked {
                    destination: c.destination,
                    blocked: c.blocked,
                }
                .encode_log_data(),
            ));
        } else if let Ok(c) = P::setPolicyCall::abi_decode(&call.data) {
            self.queued = Some(P::PolicyActivated {
                verifier: c.verifier,
                policySourceHash: c.sourceHash,
            });
            logs.push(log(
                pool,
                P::PolicyQueued {
                    verifier: c.verifier,
                    policySourceHash: c.sourceHash,
                    activationEpoch: c.activationEpoch,
                    sourceUri: c.sourceUri,
                    toolchainId: c.toolchainId,
                }
                .encode_log_data(),
            ));
        } else {
            panic!("not a pool call");
        }
        logs
    }
}

/// The upgraded policy the trace's `set-policy` queued, which the native shell builds.
fn upgrade(trace: &Trace<'_>) -> Option<Upgrade> {
    trace
        .steps
        .iter()
        .flat_map(|s| &s.artifacts)
        .find_map(|a| match a {
            Artifact::Tx(tx) => tx.events.iter().find(|e| &*e.name == "PolicyQueued"),
            _ => None,
        })
        .map(|queued| {
            let arg = |name: &str| queued.args[name].to_string();
            Upgrade {
                verifier: arg("verifier").parse().expect("an address"),
                source_hash: Bytes32::from(
                    arg("policySourceHash").parse::<B256>().expect("a hash").0,
                ),
                version: PolicyVersion::V2,
            }
        })
}

/// The deployment as the trace records it: the pool every flow call goes to, the token,
/// and the accounts the header names. No move reads the registry.
fn deployment(trace: &Trace<'_>) -> Deployment {
    let address = |id: &str| {
        trace
            .header
            .personas
            .iter()
            .find(|p| &*p.id == id)
            .and_then(|p| p.address.as_deref())
            .map(Address::from_slice)
            .unwrap_or_else(|| panic!("the {id} address"))
    };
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
        operator: address("operator"),
        blocked_funds: address("blocked_funds"),
        payee: address("payee"),
        sanctioned: address("sanctioned"),
    }
}
