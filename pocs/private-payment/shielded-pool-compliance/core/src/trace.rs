//! The demo trace in `crates/trace-recorder/SPEC.md` form: each step's plain copy,
//! artifacts and per-observer cells, built from plain receipt data. Every run records
//! and checks its trace; the native tests write it under `--features trace`.

use std::collections::BTreeMap;

use alloy_primitives::{
    Address as AlloyAddress,
    B256,
    Log,
};
use alloy_sol_types::{
    SolError,
    SolEvent,
    SolInterface,
};
use serde_json::json;
use trace_recorder::{
    ActionDef,
    Artifact,
    Asset,
    Balance,
    BalanceKind,
    Cell,
    Chain,
    Chapter,
    CircuitDef,
    Codec,
    Event,
    Field,
    FieldType,
    Header,
    Hex,
    Kem,
    Key,
    LayoutField,
    Level,
    MapRefs,
    Note,
    NoteDomain,
    NoteLayout,
    Observer,
    ObserverRole,
    Persona,
    Phase,
    Plain,
    Proof,
    Sealed,
    State,
    Step,
    Str,
    Term,
    Tx,
    TxOutcome,
};

use crate::{
    NO_COUNTERPARTY,
    NO_EXIT,
    domain::{
        keys::{
            OwnerPubkey,
            ViewingKey,
        },
        note::Note as ValueNote,
        payload::{
            Payload,
            PayloadElement,
            PayloadKind,
        },
        public_inputs::{
            deposit as deposit_idx,
            gated_withdraw as withdraw_idx,
            transfer as transfer_idx,
            ungated_withdraw as ungated_idx,
        },
    },
    ports::prover::CircuitProof,
    profile::Profile,
    run::{
        COMMITTEE_VERSION,
        Deployment,
        MoveError,
        Receipt,
        Run,
        abi::{
            IAttestationRegistry,
            IMockERC20,
            IShieldedPool,
        },
    },
    scenario::{
        AUDIT_KEY,
        MUSDC,
        SHIELDED,
        Scenario,
        ShieldedPersona,
        audit_key,
    },
    types::Bytes32,
    wallet::{
        CompliancePlaintext,
        ValueNotePlaintext,
    },
};

/// An account playing a persona. Its address comes from the `Deployment`.
struct Account {
    id: &'static str,
    label: &'static str,
    role: &'static str,
}

const ACCOUNTS: [Account; 4] = [
    Account {
        id: "operator",
        label: "Operator",
        role: "deployer, attester, blocklist curator, and relayer of every pool call in this run",
    },
    Account {
        id: "blocked_funds",
        label: "Blocked-funds account",
        role: "receives exits through the blocked-funds path",
    },
    Account {
        id: "payee",
        label: "Payee",
        role: "withdrawal destination",
    },
    Account {
        id: "sanctioned",
        label: "Blocked destination",
        role: "an address on the pool's blocklist",
    },
];

const AUDITOR: &str = "auditor";
const AUDITOR_LABEL: &str = "Audit committee";
const OBSERVERS: [&str; 3] = ["public", "counterparty", AUDITOR];
/// Key ids, scoped to the persona that holds them.
const VIEWING: &str = "viewing";
const COMPLIANCE: &str = "compliance";
const AUDIT: &str = "audit";
const DOMAIN: &str = "spc-ecies-v1";
const DOMAIN_TAG: &str = "shielded-pool-compliance-ecies-v1";
const VALUE_NOTE: &str = "value-note";
const COMPLIANCE_NOTE: &str = "compliance-note";
const ASSET: &str = "musdc";
const CHAIN_ID: u64 = 31337;

const FIELDS: [(&str, &str); 6] = [
    ("sender", "Sender"),
    ("recipient", "Recipient"),
    ("amount", "Amount"),
    ("asset", "Asset"),
    ("linkage", "Linkage"),
    ("policy_state", "Policy state"),
];

const ONE_TOKEN: &str = "The pool accepts one token, fixed at deployment.";
const POOL_LINKAGE: &str = "The pool holds only this run's notes, so a chain reader can tie this call to the run's other pool calls by elimination, or by public amounts that add up.";
const COHORT_SENDER: &str =
    "The proof hides which attested key spent; the anonymity set is the attested cohort.";
const AUDIT_SENDER: &str = "The 0x03 compliance note names the subject's owner_pubkey.";
const AUDIT_POLICY: &str = "The 0x03 note carries the running total and the flags.";
const SEALED_POLICY: &str = "The compliance note is a commitment and two ciphertexts.";

type Row = BTreeMap<Str<'static>, Cell<'static>>;
type Observations = BTreeMap<Str<'static>, Row>;
/// One `(level, why)` per field, in `FIELDS` order.
type Cells = [(Level, &'static str); 6];

/// A pool entry point the run called.
pub(crate) enum PoolCall<'a> {
    Deposit {
        actor: &'static str,
        proof: &'a CircuitProof,
        payload: &'a Payload,
        note: &'a ValueNote,
    },
    Transfer {
        actor: &'static str,
        proof: &'a CircuitProof,
        payload: &'a Payload,
        outputs: &'a [ValueNote; 2],
    },
    Withdraw {
        actor: &'static str,
        proof: &'a CircuitProof,
        payload: &'a Payload,
    },
    WithdrawBlocked {
        actor: &'static str,
        proof: &'a CircuitProof,
    },
    Claim {
        caller: &'static str,
    },
    BlockDestination(AlloyAddress),
    /// Governance queues a new policy pair to take over at `activation`.
    SetPolicy {
        activation: u64,
    },
}

/// The ids a gated operation's observations cite.
struct Cited {
    tx: u32,
    /// `0x01` notes with their recipient.
    value_notes: Vec<(u32, &'static str)>,
    audit_note: u32,
}

impl Deployment {
    /// The accounts' addresses, in `ACCOUNTS` order.
    fn accounts(&self) -> [AlloyAddress; 4] {
        [
            self.operator,
            self.blocked_funds,
            self.payee,
            self.sanctioned,
        ]
    }
}

impl Run {
    /// Records the operator attesting the cohort: the receipt of `addAttestations`.
    pub fn onboard(&mut self, receipt: &Receipt) {
        self.fold(&receipt.logs);
        for log in &receipt.logs {
            if let Ok(e) =
                IAttestationRegistry::AttestationAdded::decode_log_data(&log.data)
            {
                self.attest(
                    e.leaf,
                    crate::run::Attested {
                        subject: OwnerPubkey::from_bytes32(Bytes32::from(
                            e.subjectPubkeyHash.0,
                        )),
                        attester: crate::types::Address::from(e.attester.0.0),
                        generation: crate::domain::attestation::Generation(e.generation),
                        issued_at: e.issuedAt,
                        expires_at: e.expiresAt,
                    },
                );
            }
        }
        let step = self.onboard_step(receipt);
        self.push(step);
    }

    /// Records the operator minting mUSDC and approving the pool to pull it.
    pub fn fund(&mut self, mint: &Receipt, approve: &Receipt) {
        self.fold(&mint.logs);
        self.fold(&approve.logs);
        let step = self.fund_step(mint, approve);
        self.push(step);
    }

    /// Appends `step`, with its wallets, marking a repeated label as such.
    pub(crate) fn push(&mut self, mut step: Step<'static>) {
        let label = step
            .plain
            .as_ref()
            .and_then(|p| p.label.as_ref())
            .map(|l| l.to_string());
        if let Some(label) = label {
            let repeated = self.recorder.steps().iter().any(|s| {
                s.plain
                    .as_ref()
                    .and_then(|p| p.label.as_ref())
                    .map(|l| l.to_string())
                    == Some(label.clone())
            });
            if repeated {
                step.plain.as_mut().expect("labelled").label =
                    Some(format!("{label} again").into());
            }
        }
        step.wallets = self.wallets(&step.artifacts);
        self.recorder.push(step);
    }

    fn onboard_step(&mut self, receipt: &Receipt) -> Step<'static> {
        let tx = self.confirmed(receipt, "addAttestations");
        let tx_id = tx.id();
        let cohort: Vec<IAttestationRegistry::AttestationAdded> = receipt
            .logs
            .iter()
            .filter_map(|log| {
                IAttestationRegistry::AttestationAdded::decode_log_data(&log.data).ok()
            })
            .collect();
        let first = cohort.first().expect("a cohort attests at least one key");
        let (generation, expires_at) = (first.generation, first.expiresAt);
        let cohort: Vec<OwnerPubkey> = cohort
            .iter()
            .map(|e| OwnerPubkey::from_bytes32(Bytes32::from(e.subjectPubkeyHash.0)))
            .collect();
        let members: Vec<&str> = cohort
            .iter()
            .filter_map(|subject| self.shielded_of(*subject))
            .map(|p| p.label)
            .collect();
        let subjects: Vec<_> = cohort
            .iter()
            .map(|subject| {
                json!({
                    "owner_pubkey": subject.as_bytes32().to_string(),
                    "persona": self.shielded_of(*subject).map(|p| p.id),
                })
            })
            .collect();
        let state = Artifact::State(State {
            id: self.next_id(),
            label: "Attested cohort".into(),
            data: json!({
                "generation": generation,
                "expires_at": expires_at,
                "subjects": subjects,
            }),
        });
        Step {
            actor: "operator".into(),
            action: "onboard".into(),
            phase: Phase::Setup,
            plain: plain(
                format!("{} pass the eligibility checks", members.join(" and ")),
                format!(
                    "The operator checks account holders off-chain, then approves {} keys in one batch, so no one can tell which approval belongs to whom. They can now use the pool; nobody has deposited yet.",
                    cohort.len()
                ),
                "Eligibility".into(),
                None,
                &[
                    ("public", format!("The public sees that the operator approved {} keys and when the approvals expire, but not which person holds each key.", cohort.len())),
                    ("counterparty", "A counterparty sees the same public approvals, and cannot tell which key is whose.".into()),
                    (AUDITOR, "The audit committee sees the same public approvals as everyone else.".into()),
                ],
            ),
            title: format!(
                "Operator attests a cohort of {} keys, {} among them",
                cohort.len(),
                members.join(" and ")
            )
            .into(),
            roles: BTreeMap::new(),
            artifacts: vec![tx, state],
            observations: same_for_all(
                &[tx_id],
                [
                    (
                        Level::Visible,
                        "addAttestations is sent by the attester in the clear.",
                    ),
                    (
                        Level::Visible,
                        "AttestationAdded lists each subject's owner_pubkey, a pseudonym. Only the Compliance Authority maps it to an identity.",
                    ),
                    (Level::NotApplicable, "Issuing attestations moves no value."),
                    (Level::NotApplicable, "Issuing attestations moves no value."),
                    (
                        Level::NotApplicable,
                        "There is no shielded activity to link.",
                    ),
                    (
                        Level::Visible,
                        "Each attestation's generation and expiry are public.",
                    ),
                ],
            ),
            wallets: BTreeMap::new(),
        }
    }

    fn fund_step(&mut self, mint: &Receipt, approve: &Receipt) -> Step<'static> {
        let mint = self.confirmed(mint, "mint");
        let approve = self.confirmed(approve, "approve");
        let tx_id = mint.id();
        Step {
            actor: "operator".into(),
            action: "fund".into(),
            phase: Phase::Setup,
            plain: plain(
                "Accounts get test dollars".into(),
                "The operator issues the test stablecoin so the account holders have something to deposit. In production this money already exists.".into(),
                "Fund".into(),
                None,
                &[
                    ("public", "The public sees the whole issuance: who receives the test dollars, how much, and that the pool may draw on them.".into()),
                    ("counterparty", "A counterparty sees the same public issuance.".into()),
                    (AUDITOR, "The audit committee sees the same public issuance as everyone else.".into()),
                ],
            ),
            title: "Operator mints mUSDC and approves the pool to pull it".into(),
            roles: BTreeMap::new(),
            artifacts: vec![mint, approve],
            observations: same_for_all(
                &[tx_id],
                [
                    (
                        Level::Visible,
                        "Mint and approve are sent from the operator in the clear.",
                    ),
                    (
                        Level::Visible,
                        "The mint names the operator; the approval names the pool.",
                    ),
                    (
                        Level::Visible,
                        "The ERC-20 Transfer and Approval events carry the amount.",
                    ),
                    (Level::Visible, "The token contract is the call target."),
                    (
                        Level::NotApplicable,
                        "There is no shielded activity to link.",
                    ),
                    (
                        Level::NotApplicable,
                        "No policy runs on a plain ERC-20 call.",
                    ),
                ],
            ),
            wallets: BTreeMap::new(),
        }
    }

    pub(crate) fn accepted(
        &mut self,
        call: &PoolCall<'_>,
        receipt: &Receipt,
    ) -> Step<'static> {
        let (method, actor) = method_and_actor(call);
        let size_flag = receipt
            .logs
            .iter()
            .any(|log| IShieldedPool::SizeFlag::decode_log_data(&log.data).is_ok());
        let tx = self.confirmed(receipt, method);
        let tx_id = tx.id();
        let mut roles = BTreeMap::new();

        let x = label(actor);
        let (action, title, plain, artifacts, observations): (_, String, _, _, _) = match call {
            PoolCall::Deposit {
                proof: proved,
                payload,
                note,
                ..
            } => {
                let proof = self.proof(proved, "deposit", Some(tx_id));
                let (notes, cited) =
                    self.notes(payload.elements(), tx_id, actor, &[note.owner_pubkey]);
                (
                    "deposit",
                    format!("{x} deposits"),
                    plain(
                        format!("{x} moves dollars into the shielded pool"),
                        format!("The dollars leave {x}'s public account for the shielded pool. The deposit is public; what {x} does with the money afterwards is not."),
                        "Deposit".into(),
                        Some(format!("Deposit {} into the shielded pool", musdc(note.amount))),
                        &[
                            ("public", format!("The public sees that {x} deposited, and how much, but not where the money goes next.{}", if size_flag { " A public flag also marks it as a large deposit." } else { "" })),
                            ("counterparty", "A deposit has no counterparty, so others see only what the public sees.".into()),
                            (AUDITOR, format!("The audit committee sees the public deposit. Its key opens the compliance record, which names {x} as the owner and starts {x}'s running totals for the period.")),
                        ],
                    ),
                    [proof, tx].into_iter().chain(notes).collect(),
                    deposit_cells(&cited, size_flag),
                )
            }
            PoolCall::Transfer {
                proof: proved,
                payload,
                outputs,
                ..
            } => {
                let owners = outputs.map(|note| note.owner_pubkey);
                let proof = self.proof(proved, "transfer", Some(tx_id));
                let (notes, cited) =
                    self.notes(payload.elements(), tx_id, actor, &owners);
                let paid = self.paid(actor, outputs);
                let counterparty = paid.map(|(to, _)| to);
                let (title, plain) = match paid {
                    Some((to, amount)) => {
                        roles.insert("counterparty".into(), to.into());
                        let y = label(to);
                        let a = musdc(amount);
                        (
                            format!("{x} transfers to {y}"),
                            plain(
                                format!("{x} pays {y} privately"),
                                format!("The payment moves inside the pool. {y} finds it with a key only {y} holds."),
                                format!("Pay {y}"),
                                Some(format!("Send {a} to {y}")),
                                &[
                                    ("public", "The public sees that a payment happened inside the pool, but not who paid whom or how much.".into()),
                                    ("counterparty", format!("{y} finds the payment with {y}'s own key and learns the amount, {a}, but not who sent it.")),
                                    (AUDITOR, format!("The audit committee's key opens the compliance record: {x} paid {y} {a}, and where the payment falls in {x}'s running totals.")),
                                ],
                            ),
                        )
                    }
                    None => (
                        format!("{x} transfers to themselves"),
                        plain(
                            format!("{x} moves money between their own private balances"),
                            "The money stays inside the pool and with the same owner.".into(),
                            "Move".into(),
                            Some("Move money between your own balances".into()),
                            &[],
                        ),
                    ),
                };
                (
                    "transfer",
                    title,
                    plain,
                    [proof, tx].into_iter().chain(notes).collect(),
                    transfer_cells(&cited, counterparty),
                )
            }
            PoolCall::Withdraw {
                proof: proved,
                payload,
                ..
            } => {
                let to = self.withdraw_recipient(proved);
                roles.insert("counterparty".into(), to.into());
                let proof = self.proof(proved, "withdraw", Some(tx_id));
                let (notes, cited) = self.notes(payload.elements(), tx_id, actor, &[]);
                let p = label(to).to_lowercase();
                let a = musdc(word_u64(proved.public_inputs[withdraw_idx::AMOUNT]));
                let (public_flag, counterparty_flag) = if size_flag {
                    (" A public flag also marks it as a large payment.", " It also sees the public large-payment flag.")
                } else {
                    ("", "")
                };
                (
                    "withdraw",
                    format!("{x} withdraws to {}", label(to)),
                    plain(
                        format!("{x} pays out to an outside account"),
                        format!("Money leaves the pool for the {p}'s public account once the destination passes the pool's checks. The amount and destination are public; which private balance paid is not."),
                        format!("{x}'s payout"),
                        Some(format!("Pay out {a} to the {p}")),
                        &[
                            ("public", format!("The public sees {a} leave the pool for the {p}, but not whose private balance paid it.{public_flag}")),
                            ("counterparty", format!("The {p} sees {a} arrive from the pool, but not who inside the pool sent it.{counterparty_flag}")),
                            (AUDITOR, format!("The audit committee sees the public payout, and its key opens the compliance record that shows {x} made it and adds it to {x}'s running totals.")),
                        ],
                    ),
                    [proof, tx].into_iter().chain(notes).collect(),
                    withdraw_cells(&cited, size_flag),
                )
            }
            PoolCall::WithdrawBlocked { proof: proved, .. } => {
                let proof = self.proof(proved, "withdraw_ungated", Some(tx_id));
                let a = musdc(word_u64(proved.public_inputs[ungated_idx::AMOUNT]));
                (
                    "withdraw-blocked",
                    format!("{x} exits through the blocked-funds path"),
                    plain(
                        format!("{x} exits without the destination check"),
                        "An exit that skips the destination check is not paid out. The pool holds the funds for the blocked-funds account instead.".into(),
                        "Unchecked exit".into(),
                        Some(format!("Exit {a} without the destination check")),
                        &[
                            ("public", format!("The public sees {a} set aside for the blocked-funds account, but not whose private balance it came from.")),
                            ("counterparty", "No counterparty takes part; others see only what the public sees.".into()),
                            (AUDITOR, "The audit committee learns no more than the public, because this exit writes no compliance record.".into()),
                        ],
                    ),
                    vec![proof, tx],
                    same_for_all(
                        &[tx_id],
                        [
                            (
                                Level::Hidden,
                                "The ungated proof hides which note was spent.",
                            ),
                            (
                                Level::Visible,
                                "The call names the recipient; the pool credits blockedBalance for the blocked-funds account.",
                            ),
                            (
                                Level::Visible,
                                "The WithdrawBlocked event carries the amount.",
                            ),
                            (Level::Visible, ONE_TOKEN),
                            (Level::Inferable, POOL_LINKAGE),
                            (Level::NotApplicable, "This path mints no compliance note."),
                        ],
                    ),
                )
            }
            PoolCall::Claim { .. } => {
                let a = musdc(
                    receipt
                        .logs
                        .iter()
                        .find_map(|log| {
                            IShieldedPool::BlockedFundsClaimed::decode_log_data(&log.data)
                                .ok()
                        })
                        .expect("a claim emits BlockedFundsClaimed")
                        .amount
                        .to::<u64>(),
                );
                (
                    "claim-blocked",
                    format!("{x} claims blocked funds"),
                    plain(
                        "The blocked-funds account collects the held money".into(),
                        "The account set aside for blocked exits claims what the pool held back.".into(),
                        "Claim".into(),
                        Some(format!("Claim the {a} the pool held back")),
                        &[
                            ("public", format!("The public sees the blocked-funds account collect {a} and can match the claim to the earlier exit.")),
                            ("counterparty", "A counterparty sees the same public claim.".into()),
                            (AUDITOR, "The audit committee sees the same public claim; no compliance record is written for it.".into()),
                        ],
                    ),
                    vec![tx],
                    same_for_all(
                        &[tx_id],
                        [
                            (
                                Level::Visible,
                                "claimBlocked is sent by the blocked-funds account in the clear.",
                            ),
                            (
                                Level::Visible,
                                "The token Transfer event names the blocked-funds account.",
                            ),
                            (Level::Visible, "BlockedFundsClaimed carries the amount."),
                            (Level::Visible, ONE_TOKEN),
                            (
                                Level::Visible,
                                "The nullifier in BlockedFundsClaimed matches the earlier WithdrawBlocked event.",
                            ),
                            (Level::NotApplicable, "No policy runs on this path."),
                        ],
                    ),
                )
            }
            PoolCall::BlockDestination(destination) => (
                "block-destination",
                format!(
                    "Operator adds the {} to the blocklist",
                    label(self.account_of(*destination)).to_lowercase()
                ),
                plain(
                    "The operator blocks an address".into(),
                    "The operator adds an address to the pool's blocklist. Payouts to it now fail.".into(),
                    "Block".into(),
                    Some("Add the address to the blocklist".into()),
                    &[
                        ("public", "The public sees the operator add this address to the blocklist; the blocklist is public.".into()),
                        ("counterparty", "A counterparty sees the same public change to the blocklist.".into()),
                        (AUDITOR, "The audit committee sees the same public change as everyone else.".into()),
                    ],
                ),
                vec![tx],
                same_for_all(
                    &[tx_id],
                    [
                        (
                            Level::Visible,
                            "setBlockedDestination is sent by the curator in the clear.",
                        ),
                        (Level::Visible, "DestinationBlocked names the address."),
                        (Level::NotApplicable, "Blocking moves no value."),
                        (Level::NotApplicable, "Blocking moves no value."),
                        (
                            Level::NotApplicable,
                            "There is no shielded activity to link.",
                        ),
                        (Level::Visible, "The blocklist is public contract state."),
                    ],
                ),
            ),
            PoolCall::SetPolicy { activation } => (
                "set-policy",
                format!("Operator queues a new compliance policy for epoch {activation}"),
                plain(
                    "The operator schedules a stricter compliance policy".into(),
                    "The new policy refuses any single payment over the limit, where the old one only flagged it. It takes over at a later epoch, so anyone can rebuild it from its published source and object before it applies.".into(),
                    "New policy".into(),
                    Some("Schedule the stricter policy".into()),
                    &[
                        ("public", "The public sees the new policy, where its source is published and when it takes over, so anyone can check it before it applies.".into()),
                        ("counterparty", "A counterparty sees the same public notice and can object before the policy applies.".into()),
                        (AUDITOR, "The audit committee sees the same public notice as everyone else.".into()),
                    ],
                ),
                vec![tx],
                same_for_all(
                    &[tx_id],
                    [
                        (
                            Level::Visible,
                            "setPolicy is sent by the pool owner in the clear.",
                        ),
                        (Level::NotApplicable, "A policy change moves no value."),
                        (Level::NotApplicable, "A policy change moves no value."),
                        (Level::NotApplicable, "A policy change moves no value."),
                        (
                            Level::NotApplicable,
                            "There is no shielded activity to link.",
                        ),
                        (
                            Level::Visible,
                            "PolicyQueued names the new verifier, its source hash, where the source is published and the activation epoch.",
                        ),
                    ],
                ),
            ),
        };

        Step {
            actor: actor.into(),
            action: action.into(),
            phase: Phase::Flow,
            plain,
            title: title.into(),
            roles,
            artifacts,
            observations,
            wallets: BTreeMap::new(),
        }
    }

    /// The node refused the call while estimating gas, so it was never broadcast: no
    /// hash, no notes, and nothing for any observer to see.
    pub(crate) fn rejected(
        &mut self,
        call: &PoolCall<'_>,
        revert: &[u8],
    ) -> Step<'static> {
        let (method, actor) = method_and_actor(call);
        let revert = revert_name(revert);
        let from = match call {
            PoolCall::Claim { caller } => {
                self.account(caller).expect("the caller is an account")
            }
            _ => self.deployment.operator,
        };
        let proof = match call {
            PoolCall::Deposit { proof, .. } => Some(self.proof(proof, "deposit", None)),
            PoolCall::Transfer { proof, .. } => Some(self.proof(proof, "transfer", None)),
            PoolCall::Withdraw { proof, .. } => Some(self.proof(proof, "withdraw", None)),
            PoolCall::WithdrawBlocked { proof, .. } => {
                Some(self.proof(proof, "withdraw_ungated", None))
            }
            PoolCall::Claim { .. }
            | PoolCall::BlockDestination(_)
            | PoolCall::SetPolicy { .. } => None,
        };
        let to = match call {
            PoolCall::Withdraw { proof, .. } => Some(self.withdraw_recipient(proof)),
            _ => None,
        };
        let title = match to {
            Some(to) => format!(
                "The pool refuses {}'s {method} to the {}: {revert}",
                label(actor),
                label(to).to_lowercase()
            ),
            None => format!("The pool refuses {}'s {method}: {revert}", label(actor)),
        };
        let x = label(actor);
        let unseen = [
            ("public", "The public sees nothing: the pool refused the request when the wallet tried it, so it was never sent to the chain.".to_string()),
            ("counterparty", "A counterparty sees nothing; the request never reached the chain.".into()),
            (AUDITOR, "The audit committee sees nothing either; a refused request writes no compliance record.".into()),
        ];
        let plain = match (call, revert.as_str()) {
            (PoolCall::Claim { .. }, "NotBlockedFundsAccount()") => plain(
                format!("The {} cannot claim held funds", x.to_lowercase()),
                format!(
                    "Only the blocked-funds account may claim money the pool holds back, so the {}'s claim is refused.",
                    x.to_lowercase()
                ),
                "Refused claim".into(),
                Some("Claim the funds the pool held back".into()),
                &unseen,
            ),
            (PoolCall::Transfer { outputs, .. }, "WrongPolicySourceHash()") => {
                let (to, amount) =
                    self.paid(actor, outputs).expect("the payment pays someone");
                let old = if self.was_given(to, amount) {
                    "the policy that let it through before"
                } else {
                    "the old policy, which flagged large payments but let them through"
                };
                plain(
                    "A payment built under the old policy is refused".into(),
                    format!(
                        "{x}'s wallet still builds the payment under {old}. The new policy is in force from this epoch, so the pool refuses the proof and no money moves. Under the new policy the wallet cannot build this payment at all, because it is over the new single-payment limit."
                    ),
                    "Refused payment".into(),
                    Some(format!(
                        "Send {} to {} under the old policy",
                        musdc(amount),
                        label(to)
                    )),
                    &unseen,
                )
            }
            (PoolCall::Withdraw { proof: proved, .. }, "BlockedDestination()") => plain(
                "A payout to a blocked address is refused".into(),
                format!(
                    "{x}'s payout carries a valid proof, but the pool refuses it because the destination is on the blocklist."
                ),
                "Refused payout".into(),
                Some(format!(
                    "Pay out {} to the {}",
                    musdc(word_u64(proved.public_inputs[withdraw_idx::AMOUNT])),
                    label(self.withdraw_recipient(proved)).to_lowercase()
                )),
                &unseen,
            ),
            (PoolCall::Withdraw { proof: proved, .. }, "ZeroAmount()") => {
                let p = label(self.withdraw_recipient(proved)).to_lowercase();
                plain(
                    "A payout of nothing is refused".into(),
                    format!(
                        "The balance {x} pays out from holds 0 mUSDC, so the pool refuses the payout and no money moves."
                    ),
                    "Refused payout".into(),
                    Some(format!("Pay out 0 mUSDC to the {p}")),
                    &unseen,
                )
            }
            _ => plain(
                format!("The pool refuses {x}'s request"),
                "The pool checks every request and refuses this one, so no money moves."
                    .into(),
                "Refused".into(),
                Some("Send the request".into()),
                &unseen,
            ),
        };
        let tx_id = self.next_id();
        let tx = Artifact::Tx(Tx {
            id: tx_id,
            chain_id: CHAIN_ID,
            from: owned(from.as_slice()),
            to: owned(self.deployment.pool.as_slice()),
            method: method.into(),
            outcome: TxOutcome::Rejected {
                revert: revert.into(),
            },
            events: Vec::new(),
            input: None,
        });
        Step {
            actor: actor.into(),
            action: "reject".into(),
            phase: Phase::Flow,
            plain,
            title: title.into(),
            roles: to
                .map(|to| ("counterparty".into(), to.into()))
                .into_iter()
                .collect(),
            artifacts: proof.into_iter().chain([tx]).collect(),
            observations: same_for_all(
                &[tx_id],
                [(
                    Level::Hidden,
                    "The wallet simulates before it broadcasts, so the refused call never left it; only the RPC node that ran the simulation saw it. A call that reverts on-chain publishes its calldata.",
                ); 6],
            ),
            wallets: BTreeMap::new(),
        }
    }

    /// The audit committee decrypting `subject`'s `0x03` notes for the run's epoch.
    pub(crate) fn disclose(
        &mut self,
        subject: &'static ShieldedPersona,
    ) -> Result<Step<'static>, MoveError> {
        let reconstruction = self.reconstruct(subject)?;
        let (epoch, committee_version) = (self.epoch(), COMMITTEE_VERSION);
        let owner = subject.owner(self.profile);
        let key = audit_key(self.profile);
        let aad = PayloadKind::ComplianceNoteToCommittee { committee_version }.aad();
        let notes: Vec<u32> = self
            .recorded_notes(&[])
            .filter(|(_, sealed)| *sealed.aad == *aad)
            .filter(|(_, sealed)| {
                let bytes = key
                    .decrypt(&sealed.ciphertext, &sealed.aad)
                    .expect("0x03 notes open under the audit key");
                let plaintext =
                    CompliancePlaintext::decode(&bytes).expect("compliance note");
                plaintext.owner_pubkey == owner && plaintext.epoch == epoch
            })
            .map(|(note, _)| note.id)
            .collect();
        if notes.is_empty() {
            return Err(MoveError::NothingToDisclose(subject.label));
        }

        let txs: Vec<_> = reconstruction
            .txs
            .iter()
            .map(|tx| {
                json!({
                    "seq": tx.seq.0,
                    "counterparty": tx.counterparty.map(|word| self.name_of(word)),
                    "amount_out": tx.amount_out.map(|amount| amount.to_string()),
                    "exit": self.name_of(tx.exit),
                    "running_total": tx.state[0].to_string(),
                    "flags": tx.flags.as_u64(),
                    "commitment": tx.commitment.to_string(),
                })
            })
            .collect();
        let state_id = self.next_id();
        let state = Artifact::State(State {
            id: state_id,
            label: format!("{}'s reconstructed compliance chain", subject.label).into(),
            data: json!({
                "subject": subject.id,
                "epoch": epoch.0,
                "committee_version": committee_version,
                "txs": txs,
                "skipped_other_kind": reconstruction.skipped_other_kind,
                "skipped_stale_version": reconstruction.skipped_stale_version,
            }),
        });

        let off_chain = [(
            Level::Hidden,
            "Off-chain decryption by the audit committee; nothing is published.",
        ); 6];
        let opened: Vec<u32> = notes.iter().copied().chain([state_id]).collect();
        let auditor = row(
            &opened,
            [
                (
                    Level::KeyGated,
                    "Each 0x03 note names the subject's owner_pubkey.",
                ),
                (
                    Level::KeyGated,
                    "Each note's facts name the counterparties and the exit address.",
                ),
                (
                    Level::KeyGated,
                    "Each note's facts carry every output amount.",
                ),
                (Level::Visible, ONE_TOKEN),
                (
                    Level::KeyGated,
                    "seq orders the subject's transactions within the epoch.",
                ),
                (
                    Level::KeyGated,
                    "Each note carries the running total and the flags.",
                ),
            ],
        );
        Ok(Step {
            actor: AUDITOR.into(),
            action: "disclose".into(),
            phase: Phase::Flow,
            plain: plain(
                format!("The auditor reviews {}'s activity", subject.label),
                format!(
                    "The audit committee decrypts the compliance records the pool keeps and rebuilds {}'s history for the period. It still cannot open the payments themselves.",
                    subject.label
                ),
                format!("Audit {}", subject.label),
                Some(format!("Open {}'s compliance records", subject.label)),
                &[
                    ("public", "The public sees nothing; the audit committee reads records the pool already published, off the chain.".into()),
                    ("counterparty", "A counterparty sees nothing; the review publishes nothing.".into()),
                    (AUDITOR, format!("With its key, the audit committee learns each of {}'s transactions this period: who took part, the amounts, their order and the running totals. It cannot open the payments themselves.", subject.label)),
                ],
            ),
            title: format!(
                "Audit committee reconstructs {}'s epoch from on-chain ciphertexts",
                subject.label
            )
            .into(),
            roles: BTreeMap::new(),
            artifacts: vec![state],
            observations: BTreeMap::from([
                ("public".into(), row(&notes, off_chain)),
                ("counterparty".into(), row(&notes, off_chain)),
                (AUDITOR.into(), auditor),
            ]),
            wallets: BTreeMap::new(),
        })
    }

    fn confirmed(
        &mut self,
        receipt: &Receipt,
        method: &'static str,
    ) -> Artifact<'static> {
        Artifact::Tx(Tx {
            id: self.next_id(),
            chain_id: CHAIN_ID,
            from: owned(receipt.from.as_slice()),
            to: owned(receipt.to.as_slice()),
            method: method.into(),
            outcome: TxOutcome::Confirmed {
                hash: owned(receipt.tx_hash.as_slice()),
                block_number: receipt.block_number,
                gas_used: receipt.gas_used,
            },
            events: events(&receipt.logs),
            input: Some(owned(&receipt.input)),
        })
    }

    fn proof(
        &mut self,
        proof: &CircuitProof,
        circuit: &'static str,
        verified_by: Option<u32>,
    ) -> Artifact<'static> {
        Artifact::Proof(Proof {
            id: self.next_id(),
            system: "ultrahonk".into(),
            circuit: circuit.into(),
            public_inputs: proof
                .public_inputs
                .iter()
                .map(|word| owned(word.as_ref()))
                .collect(),
            bytes: owned(&proof.proof),
            precomputed: false,
            verified_by,
        })
    }

    /// One note artifact per payload element, each checked to open under the key the
    /// header names for it. `value_owners` names each `0x01` recipient, in order.
    fn notes(
        &mut self,
        elements: &[PayloadElement],
        tx: u32,
        actor: &'static str,
        value_owners: &[OwnerPubkey],
    ) -> (Vec<Artifact<'static>>, Cited) {
        let mut artifacts = Vec::with_capacity(elements.len());
        let mut value_notes = Vec::new();
        let mut audit_note = None;
        let mut owners = value_owners.iter();
        for (element_index, element) in elements.iter().enumerate() {
            let id = self.next_id();
            let aad = element.kind.aad();
            let (recipient, key, layout, label, opens) = match element.kind {
                PayloadKind::ValueNote => {
                    let owner = owners.next().expect("one owner per value note");
                    let persona = self
                        .shielded_of(*owner)
                        .expect("value notes go to personas");
                    value_notes.push((id, persona.id));
                    (
                        persona.id,
                        VIEWING,
                        VALUE_NOTE,
                        "Value note (0x01)",
                        persona
                            .viewing_key(self.profile)
                            .decrypt(&element.ciphertext, &aad)
                            .is_ok(),
                    )
                }
                PayloadKind::ComplianceNoteToOwner => {
                    let persona = SHIELDED[shielded_index(actor)];
                    (
                        persona.id,
                        COMPLIANCE,
                        COMPLIANCE_NOTE,
                        "Compliance note to the owner (0x02)",
                        persona
                            .compliance_viewing_key(self.profile)
                            .decrypt(&element.ciphertext, &aad)
                            .is_ok(),
                    )
                }
                PayloadKind::ComplianceNoteToCommittee { .. } => {
                    audit_note = Some(id);
                    (
                        AUDITOR,
                        AUDIT,
                        COMPLIANCE_NOTE,
                        "Compliance note to the audit committee (0x03)",
                        audit_key(self.profile)
                            .decrypt(&element.ciphertext, &aad)
                            .is_ok(),
                    )
                }
            };
            assert!(
                opens,
                "note {id} does not open under {recipient}'s {key} key"
            );
            artifacts.push(Artifact::Note(Note {
                id,
                label: label.into(),
                recipient: recipient.into(),
                carried_by: tx,
                element: u32::try_from(element_index).expect("payloads are short"),
                sealed: Some(Sealed {
                    domain: DOMAIN.into(),
                    layout: layout.into(),
                    key: key.into(),
                    aad: aad.into(),
                    ciphertext: owned(&element.ciphertext),
                    slot: None,
                    context: None,
                }),
                opened: None,
            }));
        }
        assert!(owners.next().is_none(), "more owners than value notes");
        let cited = Cited {
            tx,
            value_notes,
            audit_note: audit_note.expect("a gated operation carries a 0x03 note"),
        };
        (artifacts, cited)
    }

    /// Every sealed note recorded so far, then those in `current`.
    fn recorded_notes<'s>(
        &'s self,
        current: &'s [Artifact<'static>],
    ) -> impl Iterator<Item = (&'s Note<'static>, &'s Sealed<'static>)> {
        self.recorder
            .steps()
            .iter()
            .flat_map(|step| &step.artifacts)
            .chain(current)
            .filter_map(|artifact| match artifact {
                Artifact::Note(
                    note @ Note {
                        sealed: Some(sealed),
                        ..
                    },
                ) => Some((note, sealed)),
                _ => None,
            })
    }

    /// A shielded persona holds what its wallet finds by scanning: every `0x01` note
    /// addressed to it whose nullifier the pool has published.
    fn wallets(
        &self,
        current: &[Artifact<'static>],
    ) -> BTreeMap<Str<'static>, Vec<Balance<'static>>> {
        let mut wallets = BTreeMap::new();

        for persona in SHIELDED {
            let viewing_key = persona.viewing_key(self.profile);
            let spending_key = persona.spending_key();
            let mut amount = 0u128;
            let mut notes = Vec::new();
            let held = self.recorded_notes(current).filter(|(note, sealed)| {
                &*sealed.layout == VALUE_NOTE && &*note.recipient == persona.id
            });
            for (note, sealed) in held {
                let bytes = viewing_key
                    .decrypt(&sealed.ciphertext, &sealed.aad)
                    .expect("a value note opens under its recipient's key");
                let value = ValueNotePlaintext::decode(&bytes)
                    .expect("value note plaintext")
                    .into_note();
                let nullifier = value
                    .nullifier(self.profile.hash, &spending_key)
                    .expect("nullifier");
                if !self
                    .chain
                    .spent
                    .contains(&B256::from_slice(nullifier.as_ref()))
                {
                    amount += u128::from(value.amount);
                    notes.push(note.id);
                }
            }
            wallets.insert(
                persona.id.into(),
                vec![Balance {
                    asset: ASSET.into(),
                    kind: BalanceKind::Confidential,
                    amount: amount.to_string().into(),
                    notes,
                }],
            );
        }

        for (account, address) in ACCOUNTS.iter().zip(self.deployment.accounts()) {
            let balance = self.balances.get(&address).copied().unwrap_or_default();
            wallets.insert(
                account.id.into(),
                vec![Balance {
                    asset: ASSET.into(),
                    kind: BalanceKind::Public,
                    amount: balance.to_string().into(),
                    notes: Vec::new(),
                }],
            );
        }

        wallets.insert(AUDITOR.into(), Vec::new());
        wallets
    }

    fn shielded_of(&self, owner: OwnerPubkey) -> Option<&'static ShieldedPersona> {
        self.persona_of(owner).map(|i| SHIELDED[i])
    }

    fn account_of(&self, address: AlloyAddress) -> &'static str {
        let i = self
            .deployment
            .accounts()
            .iter()
            .position(|a| *a == address)
            .unwrap_or_else(|| panic!("{address} is not a persona"));
        ACCOUNTS[i].id
    }

    /// The other shielded persona a transfer pays, and how much it gets in all.
    fn paid(&self, actor: &str, outputs: &[ValueNote; 2]) -> Option<(&'static str, u64)> {
        let to = outputs
            .iter()
            .filter_map(|note| self.shielded_of(note.owner_pubkey))
            .map(|p| p.id)
            .find(|id| *id != actor)?;
        let amount = outputs
            .iter()
            .filter(|note| {
                self.shielded_of(note.owner_pubkey)
                    .is_some_and(|p| p.id == to)
            })
            .map(|note| note.amount)
            .sum();
        Some((to, amount))
    }

    fn withdraw_recipient(&self, proof: &CircuitProof) -> &'static str {
        let word = proof.public_inputs[withdraw_idx::RECIPIENT];
        let raw = word.as_ref();
        assert!(
            raw[..12].iter().all(|b| *b == 0),
            "recipient is not an address: {word}"
        );
        self.account_of(AlloyAddress::from_slice(&raw[12..]))
    }

    /// A decrypted compliance-note word as a persona id (an owner_pubkey, or an address
    /// as a field element), a sentinel's name, or hex.
    fn name_of(&self, word: Bytes32) -> Str<'static> {
        if let Some(persona) = self.shielded_of(OwnerPubkey::from_bytes32(word)) {
            return persona.id.into();
        }
        if word == *NO_COUNTERPARTY {
            return "no counterparty".into();
        }
        if word == *NO_EXIT {
            return "no exit".into();
        }
        let raw = word.as_ref();
        if raw[..12].iter().all(|b| *b == 0) {
            let address = AlloyAddress::from_slice(&raw[12..]);
            if let Some(i) = self
                .deployment
                .accounts()
                .iter()
                .position(|a| *a == address)
            {
                return ACCOUNTS[i].id.into();
            }
        }
        word.to_string().into()
    }
}

/// mUSDC with thousands separators and the decimals it needs, as the copy states it:
/// "8,000 mUSDC", "0.25 mUSDC".
pub(crate) fn musdc(base_units: u64) -> String {
    let digits = (base_units / MUSDC).to_string();
    let mut grouped = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    let fraction = base_units % MUSDC;
    if fraction != 0 {
        grouped.push('.');
        grouped.push_str(format!("{fraction:06}").trim_end_matches('0'));
    }
    format!("{grouped} mUSDC")
}

/// A `u64` public input, such as an amount, from its big-endian field word.
fn word_u64(word: Bytes32) -> u64 {
    u64::from_be_bytes(word.as_ref()[24..].try_into().expect("eight bytes"))
}

/// Bytes the trace must own, because their source does not outlive the recorder.
fn owned(bytes: &[u8]) -> Hex<'static> {
    bytes.to_vec().into()
}

/// Opens a sealed note for the checks of SPEC Section 4.3. All three key types decrypt
/// alike under the one domain. The trace does not name its profile's cipher, and a key
/// opens nothing sealed under another KEM, so each cipher is tried in turn.
pub fn open(
    domain: &NoteDomain<'_>,
    key: &Key<'_>,
    sealed: &Sealed<'_>,
) -> Option<Vec<u8>> {
    if &*domain.tag != DOMAIN_TAG {
        return None;
    }
    [
        crate::crypto::encryption::NoteCipher::SealringK256V1,
        crate::crypto::encryption::NoteCipher::SealringXWingV1,
    ]
    .into_iter()
    .find_map(|cipher| {
        ViewingKey::from_bytes(cipher, &key.secret)
            .ok()?
            .decrypt(&sealed.ciphertext, &sealed.aad)
            .ok()
    })
}

/// A step's copy for a reader who does not know the protocol (SPEC Section 5.7).
fn plain(
    title: String,
    body: String,
    label: String,
    command: Option<String>,
    sees: &[(&str, String)],
) -> Option<Plain<'static>> {
    Some(Plain {
        title: title.into(),
        body: body.into(),
        label: Some(label.into()),
        command: command.map(Into::into),
        sees: sees
            .iter()
            .map(|(observer, sentence)| {
                (observer.to_string().into(), sentence.clone().into())
            })
            .collect(),
    })
}

fn cell(level: Level, why: &'static str, evidence: &[u32]) -> Cell<'static> {
    Cell {
        level,
        why: why.into(),
        evidence: match level {
            Level::NotApplicable => Vec::new(),
            _ => evidence.to_vec(),
        },
    }
}

/// One cell per field, each citing `evidence`.
fn row(evidence: &[u32], cells: Cells) -> Row {
    FIELDS
        .iter()
        .zip(cells)
        .map(|((field, _), (level, why))| ((*field).into(), cell(level, why, evidence)))
        .collect()
}

/// Every observer learns the same: nothing beyond the chain.
fn same_for_all(evidence: &[u32], cells: Cells) -> Observations {
    OBSERVERS
        .into_iter()
        .map(|observer| (observer.into(), row(evidence, cells)))
        .collect()
}

/// The chain's view for every observer, with `audited` fields key-gated for the
/// auditor through the `0x03` note.
fn with_auditor(
    cited: &Cited,
    cells: Cells,
    audited: &[(&'static str, &'static str)],
) -> Observations {
    let mut observations = same_for_all(&[cited.tx], cells);
    let auditor = observations
        .get_mut(AUDITOR)
        .expect("every observer has a row");
    for (field, why) in audited {
        auditor.insert(
            (*field).into(),
            cell(Level::KeyGated, why, &[cited.audit_note]),
        );
    }
    observations
}

/// `SizeFlag` publishes that an amount crossed `singleTxThreshold`, a sliver of policy
/// state; without it the compliance note shows nothing.
fn policy_cell(size_flag: bool, flagged: &'static str) -> (Level, &'static str) {
    if size_flag {
        (Level::Inferable, flagged)
    } else {
        (Level::Hidden, SEALED_POLICY)
    }
}

fn deposit_cells(cited: &Cited, size_flag: bool) -> Observations {
    with_auditor(
        cited,
        [
            (
                Level::Visible,
                "The deposit is sent from the operator, and the pool pulls the tokens from it.",
            ),
            (
                Level::Hidden,
                "The new note's owner sits inside a Poseidon commitment.",
            ),
            (Level::Visible, "The Deposit event carries the amount."),
            (Level::Visible, ONE_TOKEN),
            (Level::Inferable, POOL_LINKAGE),
            policy_cell(
                size_flag,
                "A SizeFlag event says this deposit crossed singleTxThreshold.",
            ),
        ],
        &[
            ("sender", AUDIT_SENDER),
            (
                "recipient",
                "The minted note belongs to the subject the 0x03 compliance note names.",
            ),
            (
                "linkage",
                "The 0x03 note's epoch and seq place this deposit in the subject's chain.",
            ),
            ("policy_state", AUDIT_POLICY),
        ],
    )
}

fn transfer_cells(cited: &Cited, counterparty: Option<&str>) -> Observations {
    let mut observations = with_auditor(
        cited,
        [
            (Level::Hidden, COHORT_SENDER),
            (
                Level::Hidden,
                "Output owners sit inside Poseidon commitments.",
            ),
            (
                Level::Hidden,
                "Amounts sit inside commitments and ciphertexts.",
            ),
            (Level::Visible, ONE_TOKEN),
            (Level::Inferable, POOL_LINKAGE),
            (Level::Hidden, SEALED_POLICY),
        ],
        &[
            ("sender", AUDIT_SENDER),
            (
                "recipient",
                "The 0x03 note's facts name both output owners.",
            ),
            ("amount", "The 0x03 note's facts carry each output amount."),
            (
                "linkage",
                "The 0x03 note's epoch and seq place this transfer in the subject's chain.",
            ),
            ("policy_state", AUDIT_POLICY),
        ],
    );
    if let Some(persona) = counterparty {
        let notes: Vec<u32> = cited
            .value_notes
            .iter()
            .filter(|(_, recipient)| *recipient == persona)
            .map(|(id, _)| *id)
            .collect();
        let row = observations
            .get_mut("counterparty")
            .expect("every observer has a row");
        row.extend([
            (
                "sender".into(),
                cell(
                    Level::Hidden,
                    "The value note carries token, amount, owner and salt, but not the sender.",
                    &notes,
                ),
            ),
            (
                "recipient".into(),
                cell(
                    Level::KeyGated,
                    "The counterparty's viewing key opens the 0x01 note addressed to it.",
                    &notes,
                ),
            ),
            (
                "amount".into(),
                cell(Level::KeyGated, "The opened 0x01 note carries the amount.", &notes),
            ),
            (
                "policy_state".into(),
                cell(
                    Level::Hidden,
                    "The compliance notes go to the sender's compliance key and the audit committee.",
                    &[cited.tx],
                ),
            ),
        ]);
    }
    observations
}

fn withdraw_cells(cited: &Cited, size_flag: bool) -> Observations {
    with_auditor(
        cited,
        [
            (Level::Hidden, COHORT_SENDER),
            (
                Level::Visible,
                "The Withdraw event names the destination address.",
            ),
            (Level::Visible, "The Withdraw event carries the amount."),
            (Level::Visible, ONE_TOKEN),
            (Level::Inferable, POOL_LINKAGE),
            policy_cell(
                size_flag,
                "A SizeFlag event says this withdrawal crossed singleTxThreshold.",
            ),
        ],
        &[
            ("sender", AUDIT_SENDER),
            (
                "linkage",
                "The 0x03 note's epoch and seq place this withdrawal in the subject's chain.",
            ),
            ("policy_state", AUDIT_POLICY),
        ],
    )
}

fn method_and_actor(call: &PoolCall<'_>) -> (&'static str, &'static str) {
    match call {
        PoolCall::Deposit { actor, .. } => ("deposit", actor),
        PoolCall::Transfer { actor, .. } => ("transfer", actor),
        PoolCall::Withdraw { actor, .. } => ("withdraw", actor),
        PoolCall::WithdrawBlocked { actor, .. } => ("withdrawBlocked", actor),
        PoolCall::Claim { caller } => ("claimBlocked", caller),
        PoolCall::BlockDestination(_) => ("setBlockedDestination", "operator"),
        PoolCall::SetPolicy { .. } => ("setPolicy", "operator"),
    }
}

/// The custom error's signature, or the raw revert data in hex.
fn revert_name(revert: &[u8]) -> String {
    use IShieldedPool::IShieldedPoolErrors as E;
    let signature = match E::abi_decode(revert) {
        Ok(E::BlockedDestination(_)) => IShieldedPool::BlockedDestination::SIGNATURE,
        Ok(E::WrongEpoch(_)) => IShieldedPool::WrongEpoch::SIGNATURE,
        Ok(E::UnknownRoot(_)) => IShieldedPool::UnknownRoot::SIGNATURE,
        Ok(E::NullifierSpent(_)) => IShieldedPool::NullifierSpent::SIGNATURE,
        Ok(E::NotBlockedFundsAccount(_)) => {
            IShieldedPool::NotBlockedFundsAccount::SIGNATURE
        }
        Ok(E::InvalidProof(_)) => IShieldedPool::InvalidProof::SIGNATURE,
        Ok(E::PayloadMismatch(_)) => IShieldedPool::PayloadMismatch::SIGNATURE,
        Ok(E::WrongPolicySourceHash(_)) => {
            IShieldedPool::WrongPolicySourceHash::SIGNATURE
        }
        Ok(E::ZeroAmount(_)) => IShieldedPool::ZeroAmount::SIGNATURE,
        Err(_) => return Hex::from(revert).to_string(),
    };
    signature.into()
}

/// The receipt's logs, decoded for the events a demo shows. `encryptedNotes` is left
/// out: the note artifacts carry it element by element.
fn events(logs: &[Log]) -> Vec<Event<'static>> {
    let b = |v: B256| Hex::from(v.as_slice()).to_string();
    let a = |v: AlloyAddress| Hex::from(v.as_slice()).to_string();
    logs.iter()
        .filter_map(|log| {
            let (name, args): (&'static str, Vec<(&'static str, String)>) = if let Ok(e) =
                IShieldedPool::Deposit::decode_log_data(&log.data)
            {
                (
                    "Deposit",
                    vec![
                        ("commitment", b(e.commitment)),
                        ("amount", e.amount.to_string()),
                        ("velocityNullifier", b(e.velocityNullifier)),
                        ("complianceCommitment", b(e.complianceCommitment)),
                    ],
                )
            } else if let Ok(e) = IShieldedPool::Transfer::decode_log_data(&log.data) {
                (
                    "Transfer",
                    vec![
                        ("nullifier0", b(e.nullifier0)),
                        ("nullifier1", b(e.nullifier1)),
                        ("commitmentOut0", b(e.commitmentOut0)),
                        ("commitmentOut1", b(e.commitmentOut1)),
                        ("velocityNullifier", b(e.velocityNullifier)),
                        ("complianceCommitment", b(e.complianceCommitment)),
                    ],
                )
            } else if let Ok(e) = IShieldedPool::Withdraw::decode_log_data(&log.data) {
                (
                    "Withdraw",
                    vec![
                        ("nullifier", b(e.nullifier)),
                        ("recipient", a(e.recipient)),
                        ("amount", e.amount.to_string()),
                        ("velocityNullifier", b(e.velocityNullifier)),
                        ("complianceCommitment", b(e.complianceCommitment)),
                    ],
                )
            } else if let Ok(e) =
                IShieldedPool::WithdrawBlocked::decode_log_data(&log.data)
            {
                (
                    "WithdrawBlocked",
                    vec![
                        ("nullifier", b(e.nullifier)),
                        ("amount", e.amount.to_string()),
                    ],
                )
            } else if let Ok(e) =
                IShieldedPool::BlockedFundsClaimed::decode_log_data(&log.data)
            {
                (
                    "BlockedFundsClaimed",
                    vec![
                        ("nullifier", b(e.nullifier)),
                        ("amount", e.amount.to_string()),
                    ],
                )
            } else if let Ok(e) = IShieldedPool::SizeFlag::decode_log_data(&log.data) {
                (
                    "SizeFlag",
                    vec![
                        ("velocityNullifier", b(e.velocityNullifier)),
                        ("op", e.op.to_string()),
                        ("amount", e.amount.to_string()),
                    ],
                )
            } else if let Ok(e) =
                IShieldedPool::DestinationBlocked::decode_log_data(&log.data)
            {
                (
                    "DestinationBlocked",
                    vec![
                        ("destination", a(e.destination)),
                        ("blocked", e.blocked.to_string()),
                    ],
                )
            } else if let Ok(e) = IShieldedPool::PolicyQueued::decode_log_data(&log.data)
            {
                (
                    "PolicyQueued",
                    vec![
                        ("verifier", a(e.verifier)),
                        ("policySourceHash", b(e.policySourceHash)),
                        ("activationEpoch", e.activationEpoch.to_string()),
                        ("sourceUri", e.sourceUri),
                        ("toolchainId", b(e.toolchainId)),
                    ],
                )
            } else if let Ok(e) =
                IShieldedPool::PolicyActivated::decode_log_data(&log.data)
            {
                (
                    "PolicyActivated",
                    vec![
                        ("verifier", a(e.verifier)),
                        ("policySourceHash", b(e.policySourceHash)),
                    ],
                )
            } else if let Ok(e) =
                IAttestationRegistry::AttestationAdded::decode_log_data(&log.data)
            {
                (
                    "AttestationAdded",
                    vec![
                        ("leaf", b(e.leaf)),
                        ("subjectPubkeyHash", b(e.subjectPubkeyHash)),
                        ("attester", a(e.attester)),
                        ("generation", e.generation.to_string()),
                        ("issuedAt", e.issuedAt.to_string()),
                        ("expiresAt", e.expiresAt.to_string()),
                    ],
                )
            } else if let Ok(e) = IMockERC20::Transfer::decode_log_data(&log.data) {
                (
                    "ERC20.Transfer",
                    vec![
                        ("from", a(e.from)),
                        ("to", a(e.to)),
                        ("value", e.value.to_string()),
                    ],
                )
            } else if let Ok(e) = IMockERC20::Approval::decode_log_data(&log.data) {
                (
                    "ERC20.Approval",
                    vec![
                        ("owner", a(e.owner)),
                        ("spender", a(e.spender)),
                        ("value", e.value.to_string()),
                    ],
                )
            } else {
                return None;
            };
            Some(Event {
                name: name.into(),
                args: args
                    .into_iter()
                    .map(|(k, v)| (k.into(), v.into()))
                    .collect(),
            })
        })
        .collect()
}

pub(crate) fn header(
    scenario: &Scenario,
    deployment: &Deployment,
    profile: Profile,
    poc: Str<'static>,
) -> Header<'static> {
    let shielded = SHIELDED.into_iter().map(|p| Persona {
        id: p.id.into(),
        label: p.label.into(),
        role: "attested account holder with a shielded wallet".into(),
        address: None,
        owner_pubkey: Some(owned(p.owner(profile).as_bytes32().as_ref())),
        keys: vec![
            Key {
                id: VIEWING.into(),
                secret: p.viewing.as_slice().into(),
                opens: "value notes addressed to this persona (0x01)".into(),
            },
            Key {
                id: COMPLIANCE.into(),
                secret: p.compliance.as_slice().into(),
                opens: "this persona's own compliance notes (0x02)".into(),
            },
        ],
    });
    let eoas = ACCOUNTS
        .iter()
        .zip(deployment.accounts())
        .map(|(a, address)| Persona {
            id: a.id.into(),
            label: a.label.into(),
            role: a.role.into(),
            address: Some(owned(address.as_slice())),
            owner_pubkey: None,
            keys: Vec::new(),
        });
    let auditor = Persona {
        id: AUDITOR.into(),
        label: AUDITOR_LABEL.into(),
        role: "regulator quorum that holds the audit key".into(),
        address: None,
        owner_pubkey: None,
        keys: vec![Key {
            id: AUDIT.into(),
            secret: AUDIT_KEY.as_slice().into(),
            opens: "compliance notes to the audit committee (0x03)".into(),
        }],
    };

    let field = |name: &'static str, offset: u32, ty: FieldType| LayoutField {
        name: name.into(),
        offset,
        ty,
        labels: BTreeMap::new(),
    };
    let sentinel =
        |name: &'static str, offset: u32, value: Bytes32, label: &'static str| {
            LayoutField {
                labels: BTreeMap::from([(owned(value.as_ref()), label.into())]),
                ..field(name, offset, FieldType::Bytes32)
            }
        };
    let no_counterparty = *NO_COUNTERPARTY;

    Header {
        schema: trace_recorder::SCHEMA_VERSION,
        poc,
        scenario: scenario.name.into(),
        title: scenario.title.into(),
        summary: scenario.summary.into(),
        simplifications: [
            "One operator account deploys the contracts, attests the cohort, curates the blocklist, funds the deposits and relays every pool call. The spec gives these roles to separate parties.",
            "The pool holds only this run's notes, so its anonymity set is far smaller than a busy pool's.",
            "The audit committee is a single key (t = n = 1).",
            "The wallet simulates each pool call and does not broadcast one that the pool refuses.",
            "The chain is a local Anvil node.",
        ]
        .map(Str::from)
        .into(),
        mock_proofs: false,
        terms: [
            (
                "shielded pool",
                "One account that holds everyone's private balances. Outsiders see money go in and out, not who owns what inside.",
            ),
            (
                "compliance records",
                "Encrypted notes the pool keeps on every account's activity, which only the audit committee can open.",
            ),
        ]
        .map(|(term, means)| Term {
            term: term.into(),
            means: means.into(),
        })
        .into(),
        source: format!("tests/{}.rs", scenario.name).into(),
        map: MapRefs {
            use_case: "private-payments".into(),
            approach: "approach-private-payments".into(),
            patterns: [
                "pattern-shielding",
                "pattern-compliance-monitoring",
                "pattern-regulatory-disclosure-keys-proofs",
                "pattern-verifiable-attestation",
            ]
            .map(Str::from)
            .into(),
        },
        chains: vec![Chain {
            chain_id: CHAIN_ID,
            name: "Anvil (local)".into(),
        }],
        contracts: Vec::new(),
        assets: vec![Asset {
            id: ASSET.into(),
            symbol: "mUSDC".into(),
            decimals: 6,
            chain_id: CHAIN_ID,
            address: owned(deployment.token.as_slice()),
        }],
        personas: shielded.chain(eoas).chain([auditor]).collect(),
        observers: [
            ("public", ObserverRole::Public, "The public"),
            ("counterparty", ObserverRole::Counterparty, "Counterparty"),
            (AUDITOR, ObserverRole::Regulator, AUDITOR_LABEL),
        ]
        .map(|(id, role, label)| Observer {
            id: id.into(),
            role,
            label: label.into(),
        })
        .into(),
        fields: FIELDS
            .map(|(id, label)| Field {
                id: id.into(),
                label: label.into(),
            })
            .into(),
        actions: [
            ("fund", "Fund"),
            ("withdraw-blocked", "Blocked-funds exit"),
            ("block-destination", "Block a destination"),
            ("claim-blocked", "Claim blocked funds"),
            ("set-policy", "Change the compliance policy"),
        ]
        .map(|(id, label)| ActionDef {
            id: id.into(),
            label: label.into(),
        })
        .into(),
        circuits: circuits(),
        note_domains: vec![NoteDomain {
            id: DOMAIN.into(),
            kem: Kem::K256,
            tag: DOMAIN_TAG.into(),
        }],
        note_layouts: vec![
            NoteLayout {
                id: VALUE_NOTE.into(),
                label: "Value note".into(),
                codec: Codec::Fixed {
                    len: 104,
                    fields: vec![
                        field("token", 0, FieldType::Address),
                        field("amount", 32, FieldType::U64),
                        field("owner_pubkey", 40, FieldType::Bytes32),
                        field("salt", 72, FieldType::Bytes32),
                    ],
                },
            },
            NoteLayout {
                id: COMPLIANCE_NOTE.into(),
                label: "Compliance note".into(),
                codec: Codec::Fixed {
                    len: 208,
                    fields: vec![
                        field("owner_pubkey", 0, FieldType::Bytes32),
                        field("epoch", 32, FieldType::U64),
                        field("seq", 40, FieldType::U64),
                        field("salt", 48, FieldType::Bytes32),
                        field("flags", 80, FieldType::U64),
                        field("running_total", 88, FieldType::U64),
                        sentinel(
                            "counterparty_0",
                            96,
                            no_counterparty,
                            "no counterparty",
                        ),
                        sentinel(
                            "counterparty_1",
                            128,
                            no_counterparty,
                            "no counterparty",
                        ),
                        field("amount_out_0", 160, FieldType::U64),
                        field("amount_out_1", 168, FieldType::U64),
                        sentinel("exit", 176, *NO_EXIT, "no exit"),
                    ],
                },
            },
        ],
        chapters: scenario
            .chapters
            .iter()
            .map(|c| Chapter {
                id: c.id.into(),
                title: c.title.into(),
                preview: c.preview.into(),
                recap: c.recap.into(),
                steps: c.steps.to_vec(),
            })
            .collect(),
    }
}

/// Each circuit's public-input names, placed by the index constants in
/// `src/domain/public_inputs.rs`, so the two cannot drift apart.
fn circuits() -> Vec<CircuitDef<'static>> {
    fn named(
        id: &'static str,
        length: usize,
        names: &[(usize, &'static str)],
    ) -> CircuitDef<'static> {
        let mut slots = vec![None; length];
        for &(index, name) in names {
            assert!(
                slots[index].replace(name).is_none(),
                "{id} input {index} named twice"
            );
        }
        CircuitDef {
            id: id.into(),
            public_inputs: slots
                .into_iter()
                .enumerate()
                .map(|(i, name)| {
                    name.unwrap_or_else(|| panic!("{id} input {i} is unnamed"))
                        .into()
                })
                .collect(),
        }
    }
    use deposit_idx as d;
    use transfer_idx as t;
    use ungated_idx as u;
    use withdraw_idx as w;
    vec![
        named(
            "deposit",
            d::LENGTH,
            &[
                (d::COMMITMENT, "commitment"),
                (d::TOKEN, "token"),
                (d::AMOUNT, "amount"),
                (d::ATTESTATION_ROOT, "attestation_root"),
                (d::VELOCITY_NULLIFIER, "velocity_nullifier"),
                (d::COMPLIANCE_COMMITMENT_OUT, "compliance_commitment_out"),
                (d::EPOCH, "epoch"),
                (d::EPOCH_SECONDS, "epoch_seconds"),
                (d::POLICY_SOURCE_HASH, "policy_source_hash"),
                (d::COMMITMENT_ROOT, "commitment_root"),
                (d::ATTESTER_REVOCATION_ROOT, "attester_revocation_root"),
                (d::MIN_ACCEPTED_GENERATION, "min_accepted_generation"),
                (d::PAYLOAD_COMMITMENT, "payload_commitment"),
            ],
        ),
        named(
            "transfer",
            t::LENGTH,
            &[
                (t::NULLIFIER_0, "nullifier_0"),
                (t::NULLIFIER_1, "nullifier_1"),
                (t::COMMITMENT_OUT_0, "commitment_out_0"),
                (t::COMMITMENT_OUT_1, "commitment_out_1"),
                (t::COMMITMENT_ROOT, "commitment_root"),
                (t::VELOCITY_NULLIFIER, "velocity_nullifier"),
                (t::COMPLIANCE_COMMITMENT_OUT, "compliance_commitment_out"),
                (t::EPOCH, "epoch"),
                (t::EPOCH_SECONDS, "epoch_seconds"),
                (t::POLICY_SOURCE_HASH, "policy_source_hash"),
                (t::ATTESTATION_ROOT, "attestation_root"),
                (t::ATTESTER_REVOCATION_ROOT, "attester_revocation_root"),
                (t::MIN_ACCEPTED_GENERATION, "min_accepted_generation"),
                (t::PAYLOAD_COMMITMENT, "payload_commitment"),
            ],
        ),
        named(
            "withdraw",
            w::LENGTH,
            &[
                (w::NULLIFIER, "nullifier"),
                (w::TOKEN, "token"),
                (w::AMOUNT, "amount"),
                (w::RECIPIENT, "recipient"),
                (w::COMMITMENT_ROOT, "commitment_root"),
                (w::VELOCITY_NULLIFIER, "velocity_nullifier"),
                (w::COMPLIANCE_COMMITMENT_OUT, "compliance_commitment_out"),
                (w::EPOCH, "epoch"),
                (w::EPOCH_SECONDS, "epoch_seconds"),
                (w::POLICY_SOURCE_HASH, "policy_source_hash"),
                (w::ATTESTATION_ROOT, "attestation_root"),
                (w::ATTESTER_REVOCATION_ROOT, "attester_revocation_root"),
                (w::MIN_ACCEPTED_GENERATION, "min_accepted_generation"),
                (w::PAYLOAD_COMMITMENT, "payload_commitment"),
            ],
        ),
        named(
            "withdraw_ungated",
            u::LENGTH,
            &[
                (u::NULLIFIER, "nullifier"),
                (u::TOKEN, "token"),
                (u::AMOUNT, "amount"),
                (u::RECIPIENT, "recipient"),
                (u::COMMITMENT_ROOT, "commitment_root"),
            ],
        ),
    ]
}

fn shielded_index(id: &str) -> usize {
    SHIELDED
        .iter()
        .position(|p| p.id == id)
        .unwrap_or_else(|| panic!("{id} is not a shielded persona"))
}

fn label(id: &str) -> &'static str {
    SHIELDED
        .iter()
        .map(|p| (p.id, p.label))
        .chain(ACCOUNTS.iter().map(|a| (a.id, a.label)))
        .chain([(AUDITOR, AUDITOR_LABEL)])
        .find(|(candidate, _)| *candidate == id)
        .map(|(_, label)| label)
        .unwrap_or_else(|| panic!("{id} is not a persona"))
}
