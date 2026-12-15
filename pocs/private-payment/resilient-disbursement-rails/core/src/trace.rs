//! The steps of a run as demo traces in `crates/trace-recorder/SPEC.md` form: each
//! step's plain copy, its observation cells and the wallets after it, built from the
//! receipts the shell hands over and the run's own state.

use std::collections::BTreeMap;

use alloy_dyn_abi::{
    DynSolValue,
    EventExt,
};
use alloy_json_abi::{
    Error as AbiError,
    Event as AbiEvent,
    Function,
};
use alloy_primitives::{
    Address,
    Log,
    U256,
};
use sealring::{
    Domain,
    Recipient,
    SealedNote,
    X25519,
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
    Header,
    Hex,
    Kem,
    Key,
    Level,
    MapRefs,
    Message,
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
use x25519_dalek::StaticSecret;

use crate::{
    run::{
        Attempt,
        CHANNEL,
        Card,
        Deployment,
        FUNDER,
        OPERATOR,
        Opened,
        RELAY,
        RESIDUAL_ACCOUNT,
        RESIDUAL_DESTINATION,
        Receipt,
        Run,
        SECOND_RELAY,
        Sent,
        Submitter,
        second_relay_account,
    },
    scenario::{
        CHAIN_ID,
        Scenario,
    },
    types::{
        EncryptedVoucher,
        RoundHeader,
        SignedVoucher,
    },
};

/// sealring's tag for vouchers, `VoucherDomain::DOMAIN_TAG` in `src/crypto/aead.rs`.
/// `open` seals nothing itself: it opens each recorded voucher under this tag, so a
/// tag that drifted from the companion's would fail every check.
const VOUCHER_TAG: &str = "RDR/voucher-aead/v1";
const VOUCHER_DOMAIN: &str = "rdr-voucher";
const VOUCHER_LAYOUT: &str = "signed-voucher";
/// The relay persona's key id.
const VOUCHER_KEY: &str = "voucher";
const ASSET: &str = "musdc";
const DECIMALS: u32 = 6;

const PUBLIC: &str = "public";
const OBSERVERS: [&str; 3] = [PUBLIC, RELAY, FUNDER];

const FIELDS: [(&str, &str); 6] = [
    ("sender", "Payer"),
    ("recipient", "Recipient"),
    ("destination", "Payout address"),
    ("amount", "Amount"),
    ("asset", "Asset"),
    ("linkage", "Linkage"),
];

/// Events a step shows, decoded by signature.
const EVENTS: [&str; 12] = [
    "event CohortPublished(uint64 indexed version, uint256 root, uint256 size)",
    "event Transfer(address indexed from, address indexed to, uint256 value)",
    "event Approval(address indexed owner, address indexed spender, uint256 value)",
    "event ProposalCreated(uint256 indexed proposalId, address indexed proposer, address target)",
    "event ProposalConfirmed(uint256 indexed proposalId, address indexed confirmer)",
    "event ProposalExecuted(uint256 indexed proposalId)",
    "event RoundPublished(uint256 indexed roundId, uint64 cohortVersion, uint256 cohortRoot, uint256 perRecipientAmount, uint256 cohortSize, address token, uint64 closeTime, address claimContractAddress, uint256 chainId, uint64 firstPoolLeafIndex, bytes32 hHeader)",
    "event Deposited(address indexed claimContract, uint256 commitment, uint256 leafIndex, uint256 newRoot, uint256 indexed roundId)",
    "event RoundRegistered(uint256 indexed roundId, uint64 firstPoolLeafIndex)",
    "event Claimed(uint256 indexed roundId, uint256 indexed claimNullifier, address indexed destination, uint256 amount, address relaySubmitter)",
    "event Unshielded(address indexed claimContract, uint256 indexed claimNullifier, address indexed recipient, uint256 amount, uint256 roundId)",
    "event ResidualRecovered(uint256 indexed roundId, uint256 amount, address indexed destination)",
];

/// Reverts a refused call can carry, from `ClaimContract`, `ShieldedPool` and `Multisig`.
const ERRORS: [&str; 19] = [
    "error RoundClosed()",
    "error RoundOpen()",
    "error RoundNotRegistered()",
    "error BadHeaderBinding()",
    "error BadChainId()",
    "error BadRelaySubmitter()",
    "error BadPoolBinding()",
    "error NullifierConsumed()",
    "error InvalidClaimProof()",
    "error ResidualAlreadyPaid()",
    "error LimbOutOfRange()",
    "error NotMultisig()",
    "error UnknownRoot()",
    "error NullifierSpent()",
    "error InvalidProof()",
    "error InsufficientBalance()",
    "error ExecutionFailed()",
    "error BelowThreshold()",
    "error NotOwner()",
];

/// Entry points a recorded transaction calls, named by selector.
const METHODS: [&str; 7] = [
    "function publishCohort(uint256 root, uint256 size)",
    "function mint(address to, uint256 amount)",
    "function propose(address target, bytes data)",
    "function confirm(uint256 proposalId)",
    "function execute(uint256 proposalId)",
    "function claim(bytes claimProof, uint256[10] claimPublicInputs, bytes poolWithdrawProof, uint256[5] poolPublicInputs)",
    "function funderUnshieldResidual(uint256 roundId)",
];

const ONE_TOKEN: &str = "The pool holds one token, fixed at deployment.";
const NO_VALUE: &str = "Publishing the cohort moves no value.";
const NO_DESTINATION: &str = "No payout address exists before a card signs a voucher.";
const NO_CLAIM: &str = "No claim exists yet.";
const NO_MEMBER: &str = "No cohort member is involved yet.";
const OFF_CHAIN: &str = "The sealed voucher travels off-chain through ISubmission and never reaches the chain; a mesh peer would see only the ciphertext and the relay id.";
const SIMULATED: &str = "This run's submitter simulates before it broadcasts, so only the simulating RPC node saw the refused call; a claim that reverted on-chain would publish its calldata, with the proofs, the destination, the amount and the nullifier.";
const PROVER_FAILED: &str = "Proof generation fails inside the relay, so no claim is sent and nothing reaches the chain.";
const ROUND_PAYER: &str = "Claimed carries the round id, and RoundPublished ties that round to the funder multisig.";
const PAYOUT_ADDRESS: &str =
    "Claimed and the ERC-20 Transfer name the stealth destination.";
const CLAIM_AMOUNT: &str =
    "Claimed carries the amount, the round's fixed perRecipientAmount.";
const CLAIM_HIDDEN: &str = "The claim proof shows that the card key is in the cohort tree without naming it; the card key, stealth key and Merkle path are private witnesses.";
const CLAIM_ONLY_CARD: &str = "The cohort tree holds 1 card key, so a valid claim proof can only come from that card.";
const LINK_HIDDEN: &str = "The nullifier and the stealth destination are new for each card and round, and Unshielded names neither a commitment nor a leaf index.";
const LINK_ONLY_LEAF: &str =
    "The pool sub-tree holds one entitlement, so this claim can only spend it.";
const FUNDER_TABLE_MISSES: &str = "The funder holds the commitment-to-card-key table, but Claimed and Unshielded name neither a commitment nor a leaf index.";
const RESIDUAL_REFUSED: &str = "No money moves: this run's owner simulates execute, which reverts, and does not send it.";

/// What one observer learns about one field.
#[derive(Clone, Copy)]
struct Says {
    level: Level,
    why: &'static str,
}

const fn says(level: Level, why: &'static str) -> Says {
    Says { level, why }
}

type Row = BTreeMap<Str<'static>, Cell<'static>>;
type Observations = BTreeMap<Str<'static>, Row>;

/// The trace header: the scenario's copy and cast, the round's asset and the
/// circuits, note domain and terms every disbursement trace declares.
pub(crate) fn header(
    scenario: &'static Scenario,
    deployment: &Deployment,
    cards: &[Card],
    mock: bool,
    poc: Str<'static>,
) -> Header<'static> {
    Header {
        schema: trace_recorder::SCHEMA_VERSION,
        poc,
        scenario: scenario.name.into(),
        title: scenario.title.into(),
        summary: scenario.summary.into(),
        simplifications: simplifications(scenario.cohort, scenario.simplifications),
        mock_proofs: mock,
        source: scenario.source.into(),
        map: MapRefs {
            use_case: "resilient-disbursement-rails".into(),
            approach: "approach-private-payments".into(),
            patterns: [
                "pattern-shielding",
                "pattern-stealth-addresses",
                "pattern-relay-mediated-proving",
                "pattern-mesh-store-forward-submission",
                "pattern-network-anonymity",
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
        personas: personas(scenario, deployment, cards),
        observers: [
            (PUBLIC, ObserverRole::Public, "The public"),
            (RELAY, ObserverRole::Operator, "Relay"),
            (FUNDER, ObserverRole::Issuer, "Funder"),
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
            ("fund", "Fund the funder"),
            ("voucher", "Hand over a voucher"),
            ("recover-residual", "Recover unclaimed money"),
        ]
        .map(|(id, label)| ActionDef {
            id: id.into(),
            label: label.into(),
        })
        .into(),
        circuits: circuits(),
        note_domains: vec![NoteDomain {
            id: VOUCHER_DOMAIN.into(),
            kem: Kem::X25519,
            tag: VOUCHER_TAG.into(),
        }],
        note_layouts: vec![NoteLayout {
            id: VOUCHER_LAYOUT.into(),
            label: "Signed voucher (SignedVoucher as JSON)".into(),
            codec: Codec::Json,
        }],
        terms: terms(),
        chapters: scenario
            .chapters
            .iter()
            .map(|c| Chapter {
                id: c.id.into(),
                title: c.title.into(),
                preview: c.preview.into(),
                recap: c.recap.into(),
                steps: c.steps.clone().collect(),
            })
            .collect(),
    }
}

impl Run {
    /// Records the registry operator's `publishCohort` as the first setup step.
    pub fn publish_cohort(&mut self, mined: &[Receipt]) {
        let mined = self.confirmed(mined);
        let step = self.cohort_step(mined);
        self.record(step);
    }

    /// Records the funder's funding: the mint and the multisig's approval.
    pub fn fund(&mut self, mined: &[Receipt]) {
        let mined = self.confirmed(mined);
        let step = self.fund_step(mined);
        self.record(step);
    }

    /// Records the funder multisig's `publishRound`, which deposits the round.
    pub fn publish_round(&mut self, mined: &[Receipt]) {
        let mined = self.confirmed(mined);
        let step = self.round_step(mined);
        self.record(step);
    }

    /// Records the funder multisig's recovery of the round's residual: the owners'
    /// proposal, confirmations and execution.
    pub fn recovered(&mut self, mined: &[Receipt]) {
        let mined = self.confirmed(mined);
        let step = self.recovery_step(mined);
        self.record(step);
    }

    /// Records a recovery the owners proposed and confirmed but whose `execute` their
    /// simulation refused with `execute`, because the inner `funderUnshieldResidual`
    /// reverts with `inner`.
    pub fn recovery_refused(&mut self, mined: &[Receipt], execute: &[u8], inner: &[u8]) {
        let mined = self.confirmed(mined);
        let step =
            self.refused_recovery_step(mined, revert_name(execute), revert_name(inner));
        self.record(step);
    }

    pub(crate) fn voucher(
        &mut self,
        card: usize,
        envelope: &EncryptedVoucher,
        voucher: SignedVoucher,
    ) {
        let step = self.voucher_step(card, envelope, voucher);
        self.record(step);
    }

    pub(crate) fn claim(&mut self, mined: &[Receipt], attempt: &Attempt) {
        let mined = self.confirmed(mined);
        let step = self.claim_step(mined, attempt);
        self.record(step);
    }

    pub(crate) fn refused_claim(&mut self, attempt: &Attempt, revert: &[u8]) {
        let step = self.refused_claim_step(attempt, &revert_name(revert));
        self.record(step);
    }

    pub(crate) fn prover_refused(
        &mut self,
        card: usize,
        error: &str,
        other: Option<usize>,
    ) {
        let step = self.prover_refused_step(card, error, other);
        self.record(step);
    }

    fn record(&mut self, mut step: Step<'static>) {
        step.wallets = self.wallets();
        self.recorder.push(step);
    }
    fn cohort_step(&mut self, mined: Vec<Artifact<'static>>) -> Step<'static> {
        let n = self.scenario.cohort;
        let tx = only_tx(&mined);
        Step {
            actor: OPERATOR.into(),
            action: "onboard".into(),
            title: format!("Registry operator publishes cohort version 1: the Poseidon root of {} and the size {n}", count(n, "card key")).into(),
            phase: Phase::Setup,
            plain: plain(
                "The registry publishes the cohort".into(),
                format!("The registry operator has enrolled {} and publishes only a fingerprint of the list and its size. Claims are checked against that fingerprint, so no list of recipients appears on the chain.", count(n, "smartcard")),
                "Cohort",
                None,
                &[
                    (PUBLIC, format!("The public sees that the cohort has {}, but not which smartcards are enrolled.", count(n, "card"))),
                    (RELAY, format!("The relay sees what the public sees: the cohort has {}, but not which smartcards are enrolled.", count(n, "card"))),
                    (FUNDER, format!("The funder sees on the chain only that the cohort has {}, and not which smartcards are enrolled.", count(n, "card"))),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: mined,
            observations: same_for_all(
                &[tx],
                [
                    says(Level::NotApplicable, NO_VALUE),
                    says(Level::Hidden, "CohortPublished carries only the Poseidon Merkle root of the members' card keys and the member count."),
                    says(Level::NotApplicable, NO_DESTINATION),
                    says(Level::NotApplicable, NO_VALUE),
                    says(Level::NotApplicable, NO_VALUE),
                    says(Level::NotApplicable, NO_CLAIM),
                ],
            ),
            wallets: BTreeMap::new(),
        }
    }

    fn fund_step(&mut self, mined: Vec<Artifact<'static>>) -> Step<'static> {
        let total = minted(&mined);
        let tx = first_tx(&mined);
        Step {
            actor: FUNDER.into(),
            action: "fund".into(),
            title: format!("The test mints {} to the funder multisig, which approves the round factory to draw it after 4 of 7 owners confirm", musdc(total)).into(),
            phase: Phase::Setup,
            plain: plain(
                "The funder receives the round's money".into(),
                format!("The funder's multisig receives {} of test money, and four of its seven owners approve spending it on the round. In production the funder already holds this money.", musdc(total)),
                "Fund",
                None,
                &[
                    (PUBLIC, format!("The public sees the funder's multisig receive {} and approve spending it on the round.", musdc(total))),
                    (RELAY, format!("The relay sees what the public sees: the funder's multisig receives {} for the round.", musdc(total))),
                    (FUNDER, format!("The funder sees what the public sees: its multisig receives {} for the round.", musdc(total))),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: mined,
            observations: same_for_all(
                &[tx],
                [
                    says(Level::Visible, "The ERC-20 Transfer credits the funder multisig, and the multisig's execute sends the approval."),
                    says(Level::NotApplicable, NO_MEMBER),
                    says(Level::NotApplicable, NO_DESTINATION),
                    says(Level::Visible, "The ERC-20 Transfer and Approval events carry the amount."),
                    says(Level::Visible, "The token contract is the call target."),
                    says(Level::NotApplicable, NO_CLAIM),
                ],
            ),
            wallets: BTreeMap::new(),
        }
    }

    fn round_step(&mut self, mined: Vec<Artifact<'static>>) -> Step<'static> {
        let per_recipient = per_recipient(&self.header);
        let n = self.commitments.len();
        let total = per_recipient * U256::from(n);
        let tx = last_tx(&mined);
        self.publish_tx = Some(tx);
        let table = self.recorder.next_id();
        let rows: Vec<_> = self
            .commitments
            .iter()
            .zip(&self.cards)
            .enumerate()
            .map(|(position, (commitment, card))| {
                json!({
                    "cohort_position": position,
                    "persona": card.id,
                    "commitment": Hex::from(commitment.as_slice()).to_string(),
                })
            })
            .collect();
        let mut artifacts = mined;
        artifacts.push(Artifact::State(State {
            id: table,
            label: "Per-recipient commitments the funder computed, in cohort order"
                .into(),
            data: json!({ "commitments": rows }),
        }));
        let chain = [
            says(
                Level::Visible,
                "The multisig executes publishRound, and the ERC-20 Transfer moves the round total from the multisig to the round factory.",
            ),
            says(
                Level::Hidden,
                "Each Deposited event carries a Poseidon commitment over the token, amount, card key and round id; without the card keys no one can tell which card a commitment belongs to.",
            ),
            says(Level::NotApplicable, NO_DESTINATION),
            says(
                Level::Visible,
                "RoundPublished carries perRecipientAmount and cohortSize.",
            ),
            says(Level::Visible, "RoundPublished names the token."),
            says(Level::NotApplicable, NO_CLAIM),
        ];
        let mut observations = same_for_all(&[tx], chain);
        observations.get_mut(FUNDER).expect("every observer has a row").insert(
            "recipient".into(),
            cell(
                says(Level::Visible, "The funder computed each commitment from a member's card key M in cohort order, so it holds the commitment-to-card-key table."),
                &[table],
            ),
        );
        Step {
            actor: FUNDER.into(),
            action: "deposit".into(),
            title: format!(
                "Funder multisig publishes the round: publishRound deposits {} of {} into the claim contract's pool sub-tree",
                count(n, "commitment"),
                musdc(per_recipient)
            )
            .into(),
            phase: Phase::Setup,
            plain: plain(
                "The funder locks the round's money".into(),
                format!("In one transaction the funder's multisig moves {} into the shielded pool as {} of {}{}. The chain does not show which card each entitlement belongs to.", musdc(total), count(n, "entitlement"), musdc(per_recipient), if n == 1 { " for the one enrolled card" } else { ", one per enrolled card" }),
                "Lock",
                None,
                &[
                    (PUBLIC, if n == 1 { format!("The public sees the funder put {} into the pool for the round's one card, but the entitlement does not show that card's key.", musdc(total)) } else { format!("The public sees the funder put {} into the pool for {}, but not which entitlement belongs to which card.", musdc(total), count(n, "card")) }),
                    (RELAY, if n == 1 { format!("The relay sees what the public sees: {} goes into the pool for the round's one card, but the entitlement does not show that card's key.", musdc(total)) } else { format!("The relay sees what the public sees: {} goes into the pool for {}, but not which entitlement belongs to which card.", musdc(total), count(n, "card")) }),
                    (FUNDER, "The funder knows which entitlement belongs to which card, because it computed them from the cards' public keys, but not who holds each card.".into()),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts,
            observations,
            wallets: BTreeMap::new(),
        }
    }

    fn voucher_step(
        &mut self,
        card: usize,
        envelope: &EncryptedVoucher,
        voucher: SignedVoucher,
    ) -> Step<'static> {
        let message = self.recorder.next_id();
        let note = self.recorder.next_id();
        let (id, label) = (self.cards[card].id.clone(), self.cards[card].label.clone());
        let again = if self.cards[card].voucher.is_some() {
            " again"
        } else {
            ""
        };
        self.cards[card]
            .destinations
            .insert(Address::from(voucher.destination));
        self.cards[card].voucher = Some(Opened { note, voucher });
        let artifacts = vec![
            Artifact::Message(Message {
                id: message,
                channel: CHANNEL.into(),
                from: id.clone().into(),
                to: RELAY.into(),
                body: json!({
                    "relay_id": Hex::from(envelope.relay_id.as_slice()).to_string(),
                    "envelope_bytes": envelope.envelope.len(),
                }),
            }),
            Artifact::Note(Note {
                id: note,
                label: "Signed voucher sealed to the relay".into(),
                recipient: RELAY.into(),
                carried_by: message,
                element: 0,
                sealed: Some(Sealed {
                    domain: VOUCHER_DOMAIN.into(),
                    layout: VOUCHER_LAYOUT.into(),
                    key: VOUCHER_KEY.into(),
                    aad: owned(&envelope.relay_id),
                    ciphertext: owned(&envelope.envelope),
                    slot: None,
                    context: None,
                }),
                opened: None,
            }),
        ];
        Step {
            actor: id.into(),
            action: "voucher".into(),
            title: format!("{label}'s card signs SIGN_VOUCHER and the companion seals the voucher to the relay's X25519 key").into(),
            phase: Phase::Flow,
            plain: plain(
                format!("{label} hands a voucher to a relay"),
                "The smartcard signs a voucher for this round that names a one-time address for the payout, and the companion device seals it so that only the chosen relay can read it and passes it to the relay off the chain. A smartcard cannot produce the proof a claim needs, so a relay does that work.".into(),
                &format!("{}{again}", short_label("Voucher", &label)),
                Some("Sign a voucher and hand it to the relay".into()),
                &[
                    (PUBLIC, "The public sees nothing: the voucher never touches the chain.".into()),
                    (RELAY, "The relay can open the voucher, so it learns which card is claiming and where the money will go.".into()),
                    (FUNDER, "The funder sees nothing: the voucher goes to the relay off the chain.".into()),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts,
            observations: BTreeMap::from([
                (PUBLIC.into(), row(&[message], [says(Level::Hidden, OFF_CHAIN); 6])),
                (RELAY.into(), self.relay_row(note)),
                (FUNDER.into(), row(&[message], [says(Level::Hidden, OFF_CHAIN); 6])),
            ]),
            wallets: BTreeMap::new(),
        }
    }

    fn claim_step(
        &mut self,
        mined: Vec<Artifact<'static>>,
        attempt: &Attempt,
    ) -> Step<'static> {
        let tx = only_tx(&mined);
        let card = attempt.card;
        let note = self.voucher_note(card);
        let label = self.cards[card].label.clone();
        let per = musdc(per_recipient(&self.header));
        let n = self.scenario.cohort;
        let verified = (!self.mock).then_some(tx);
        let proofs = self.proofs(&attempt.sent(), verified);
        let alone = n == 1;
        let recipient = if alone {
            says(Level::Inferable, CLAIM_ONLY_CARD)
        } else {
            says(Level::Hidden, CLAIM_HIDDEN)
        };
        let linkage = if alone {
            says(Level::Inferable, LINK_ONLY_LEAF)
        } else {
            says(Level::Hidden, LINK_HIDDEN)
        };
        let chain = [
            says(Level::Visible, ROUND_PAYER),
            recipient,
            says(Level::Visible, PAYOUT_ADDRESS),
            says(Level::Visible, CLAIM_AMOUNT),
            says(Level::Visible, ONE_TOKEN),
            linkage,
        ];
        let mut funder = chain;
        if !alone {
            funder[1] = says(Level::Hidden, FUNDER_TABLE_MISSES);
        }
        let mut relay = row(&[tx], chain);
        relay.extend([
            ("recipient".into(), cell(says(Level::KeyGated, "The relay opened this card's voucher, so it knows which card key M the claim pays."), &[note])),
            ("linkage".into(), cell(says(Level::KeyGated, "The relay holds the card key M behind this claim's nullifier, so it can tie the claim to the card's claims in other rounds it serves."), &[note])),
        ]);
        let (public_sees, funder_sees) = if alone {
            (
                format!(
                    "The public sees {per} leave the pool for a new address. With 1 card in the cohort, it can tell which card was paid."
                ),
                "The funder sees what the public sees, including which card was paid, since the cohort has 1 card.",
            )
        } else {
            (
                format!(
                    "The public sees {per} leave the pool for a new address, but not which of the {n} cards it pays."
                ),
                "The funder sees what the public sees: the payout does not show which entitlement it spends.",
            )
        };
        let submitter = submitter_id(attempt.submitter);
        Step {
            actor: submitter.into(),
            action: "withdraw".into(),
            title: format!("{} submits {label}'s claim with a claim proof and a pool-withdraw proof; both verify and the pool unshields {per} to the stealth destination", label_of(submitter)).into(),
            phase: Phase::Flow,
            plain: plain(
                format!("{label} is paid at a one-time address"),
                format!("The relay proves that the voucher comes from a card in the cohort and submits the claim to the contract, and the shielded pool pays {per} to an address the card made for this round only. The relay sends the transaction and pays its fee, so the recipient needs no funded account."),
                &short_label("Pay", &label),
                Some(format!("Submit {label}'s claim for {per}")),
                &[
                    (PUBLIC, public_sees),
                    (RELAY, "The relay knows which card it paid, because it opened that card's voucher.".into()),
                    (FUNDER, funder_sees.into()),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: proofs.into_iter().chain(mined).collect(),
            observations: BTreeMap::from([
                (PUBLIC.into(), row(&[tx], chain)),
                (RELAY.into(), relay),
                (FUNDER.into(), row(&[tx], funder)),
            ]),
            wallets: BTreeMap::new(),
        }
    }

    fn refused_claim_step(&mut self, attempt: &Attempt, revert: &str) -> Step<'static> {
        let card = attempt.card;
        let note = self.voucher_note(card);
        let label = self.cards[card].label.clone();
        let submitter = submitter_id(attempt.submitter);
        let proofs = self.proofs(&attempt.sent(), None);
        let tx = self.recorder.next_id();
        let (title, body, label_word, command) = match revert {
            "NullifierConsumed()" => (
                "A card's second claim is refused".into(),
                format!("{label}'s card signs a second voucher for the same round, and the relay builds a second claim from it. The contract has already recorded a claim from this card for the round, without learning which card it was, so it refuses this one and no money moves."),
                "Second claim",
                format!("Submit {label}'s second claim"),
            ),
            "BadRelaySubmitter()" => (
                "A claim copied by another relay is refused".into(),
                "A second relay takes the relay's finished claim and submits it from its own account. Each claim names the one relay allowed to submit it, so the contract refuses the copy and no money moves.".into(),
                "Copied claim",
                format!("Submit a copy of the relay's claim for {label}"),
            ),
            "BadChainId()" => (
                "A claim naming another network is refused".into(),
                "The relay alters a valid claim so that it names a different blockchain network. The contract pays only claims that name the network it runs on, so a claim made for one network cannot be paid on another, and no money moves.".into(),
                "Wrong network",
                format!("Submit {label}'s claim altered to name another network"),
            ),
            "BadPoolBinding()" => (
                "A relay's redirected payout is refused".into(),
                "The relay keeps the recipient's valid claim but points the payout at its own account. The contract pays only the address the card signed for, so it refuses the claim and no money moves.".into(),
                "Redirect",
                format!("Redirect {label}'s payout to your own account"),
            ),
            _ => (
                "The contract refuses a claim".into(),
                "The contract checks every claim against the round the funder published and refuses this one, so no money moves.".into(),
                "Refused claim",
                format!("Submit {label}'s claim"),
            ),
        };
        let unseen = || row(&[tx], [says(Level::Hidden, SIMULATED); 6]);
        Step {
            actor: submitter.into(),
            action: "reject".into(),
            title: format!("ClaimContract refuses {}'s claim for {label}: {revert}", label_of(submitter).to_lowercase()).into(),
            phase: Phase::Flow,
            plain: plain(
                title,
                body,
                label_word,
                Some(command),
                &[
                    (PUBLIC, "The public sees nothing, because the claim is tested before it is sent and is not sent once the contract refuses it.".into()),
                    (RELAY, "The relay knows which card the claim is for and where its money should go, because it opened that card's voucher.".into()),
                    (FUNDER, "The funder sees nothing, because the claim is tested before it is sent and is not sent once the contract refuses it.".into()),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: proofs
                .into_iter()
                .chain([Artifact::Tx(Tx {
                    id: tx,
                    chain_id: CHAIN_ID,
                    from: owned(attempt.from.as_slice()),
                    to: owned(self.deployment.claim_contract.as_slice()),
                    method: "claim".into(),
                    outcome: TxOutcome::Rejected {
                        revert: revert.to_string().into(),
                    },
                    events: Vec::new(),
                    input: None,
                })])
                .collect(),
            observations: BTreeMap::from([
                (PUBLIC.into(), unseen()),
                (RELAY.into(), self.relay_row(note)),
                (FUNDER.into(), unseen()),
            ]),
            wallets: BTreeMap::new(),
        }
    }

    fn prover_refused_step(
        &mut self,
        card: usize,
        error: &str,
        other: Option<usize>,
    ) -> Step<'static> {
        let note = self.voucher_note(card);
        let label = self.cards[card].label.clone();
        let failure = self.recorder.next_id();
        let (circuit, title, plain_title, body, evidence, label_word, command, relay_sees) = match other {
            None => (
                "claim",
                format!("Relay cannot generate a claim proof for {label}'s voucher: {}", error_line(error)),
                "A card outside the cohort cannot claim".to_string(),
                "A smartcard the registry never enrolled signs a voucher, and the relay tries to build its claim. The card is not in the published cohort and the voucher's signature commits to that cohort, so no valid proof exists; the relay sends nothing to the contract and no money moves.".to_string(),
                vec![note],
                "Outsider claim",
                format!("Build a claim from the {label}'s voucher"),
                "The relay knows which card tried to claim and where it asked to be paid, because it opened that card's voucher.",
            ),
            Some(other) => {
                let other_label = self.cards[other].label.clone();
                (
                    "withdraw",
                    format!("Relay cannot generate a pool-withdraw proof that spends {other_label}'s leaf under {label}'s claim nullifier: {}", error_line(error)),
                    "One card cannot spend another card's entitlement".to_string(),
                    format!("The relay holds vouchers from 2 cards and tries to pay {label}'s claim out of the entitlement set aside for {other_label}. The proof that releases an entitlement must use the same card key as the claim, so no valid proof exists; the relay sends nothing to the contract and no money moves."),
                    vec![note, self.voucher_note(other)],
                    "Cross spend",
                    format!("Pay {label}'s claim from {other_label}'s entitlement"),
                    "The relay knows both cards and where each asked to be paid, because it opened both vouchers.",
                )
            }
        };
        let unseen = || row(&[failure], [says(Level::Hidden, PROVER_FAILED); 6]);
        let mut relay = self.relay_row(note);
        for cell in relay.values_mut() {
            if cell.evidence == [note] {
                cell.evidence.clone_from(&evidence);
            }
        }
        Step {
            actor: RELAY.into(),
            action: "reject".into(),
            title: title.into(),
            phase: Phase::Flow,
            plain: plain(
                plain_title,
                body,
                label_word,
                Some(command),
                &[
                    (
                        PUBLIC,
                        "The public sees nothing: no claim is ever sent.".into(),
                    ),
                    (RELAY, relay_sees.into()),
                    (
                        FUNDER,
                        "The funder sees nothing: no claim is ever sent.".into(),
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![Artifact::State(State {
                id: failure,
                label: format!(
                    "{} proof generation",
                    if circuit == "claim" {
                        "Claim"
                    } else {
                        "Pool-withdraw"
                    }
                )
                .into(),
                data: json!({ "circuit": circuit, "error": error_line(error) }),
            })],
            observations: BTreeMap::from([
                (PUBLIC.into(), unseen()),
                (RELAY.into(), relay),
                (FUNDER.into(), unseen()),
            ]),
            wallets: BTreeMap::new(),
        }
    }

    fn recovery_step(&mut self, mined: Vec<Artifact<'static>>) -> Step<'static> {
        let (tx, amount) = mined
            .iter()
            .find_map(|artifact| {
                let Artifact::Tx(tx) = artifact else {
                    return None;
                };
                tx.events
                    .iter()
                    .find(|e| &*e.name == "ResidualRecovered")
                    .map(|e| {
                        (
                            tx.id,
                            e.args["amount"].parse::<U256>().expect("a decimal amount"),
                        )
                    })
            })
            .expect("the recovery pays the residual");
        Step {
            actor: FUNDER.into(),
            action: "recover-residual".into(),
            title: format!("Funder multisig executes funderUnshieldResidual after closeTime + 30 days; the pool pays the residual {} to funderResidualDestination", musdc(amount)).into(),
            phase: Phase::Flow,
            plain: plain(
                "Unclaimed money returns to the funder".into(),
                format!("After the round closes and 30 more days pass, the funder's multisig recovers the {} that no card claimed. The contract pays it to an account the funder fixed when the contracts were deployed, and only once per round.", musdc(amount)),
                "Recover",
                Some(format!("Take back the unclaimed {}", musdc(amount))),
                &[
                    (PUBLIC, format!("The public sees {} return to the funder's account for unclaimed money.", musdc(amount))),
                    (RELAY, format!("The relay sees what the public sees: {} returns to the funder's account for unclaimed money.", musdc(amount))),
                    (FUNDER, format!("The funder sees what the public sees: {} returns to its account for unclaimed money.", musdc(amount))),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: mined,
            observations: same_for_all(
                &[tx],
                [
                    says(Level::Visible, "The multisig executes funderUnshieldResidual, and ResidualRecovered names the round."),
                    says(Level::NotApplicable, "The residual pays no card."),
                    says(Level::Visible, "ResidualRecovered and the ERC-20 Transfer name funderResidualDestination."),
                    says(Level::Visible, "ResidualRecovered carries the residual, (cohortSize - nullifiersConsumedCount) x perRecipientAmount."),
                    says(Level::Visible, ONE_TOKEN),
                    says(Level::NotApplicable, "The residual path takes no proof and names no entitlement."),
                ],
            ),
            wallets: BTreeMap::new(),
        }
    }

    /// The owners' propose and confirm calls were mined; `execute` was refused in
    /// simulation. `Multisig.execute` reverts with `ExecutionFailed()` whatever the
    /// inner call's reason, so the shell names the inner reason by simulating
    /// `funderUnshieldResidual` from the multisig itself.
    fn refused_recovery_step(
        &mut self,
        mined: Vec<Artifact<'static>>,
        outer: String,
        inner: String,
    ) -> Step<'static> {
        let propose = first_tx(&mined);
        let (title, body, label_word, command) = match inner.as_str() {
            "RoundOpen()" => (
                "Early recovery of unclaimed money is refused",
                "Four of the funder's seven owners approve taking back the unclaimed money while the round is still open. The contract allows that only 30 days after the round closes, so the request fails and no money moves.",
                "Early recovery",
                "Take back the unclaimed money before the round closes",
            ),
            "ResidualAlreadyPaid()" => (
                "A second recovery is refused",
                "Four of the funder's seven owners approve the recovery again. The contract pays a round's unclaimed money back only once, so the request fails and no money moves.",
                "Second recovery",
                "Take back the unclaimed money again",
            ),
            other => panic!("unexpected residual revert {other}"),
        };
        let tx = self.recorder.next_id();
        let mut artifacts = mined;
        artifacts.push(Artifact::Tx(Tx {
            id: tx,
            chain_id: CHAIN_ID,
            from: owned(self.deployment.operator.as_slice()),
            to: owned(self.deployment.multisig.as_slice()),
            method: "execute".into(),
            outcome: TxOutcome::Rejected {
                revert: outer.clone().into(),
            },
            events: Vec::new(),
            input: None,
        }));
        let mut observations = same_for_all(
            &[tx],
            [
                says(Level::Visible, ""),
                says(Level::NotApplicable, "The residual pays no card."),
                says(Level::NotApplicable, RESIDUAL_REFUSED),
                says(Level::NotApplicable, RESIDUAL_REFUSED),
                says(Level::NotApplicable, RESIDUAL_REFUSED),
                says(
                    Level::NotApplicable,
                    "The residual path takes no proof and names no entitlement.",
                ),
            ],
        );
        for row in observations.values_mut() {
            row.insert(
                "sender".into(),
                cell(
                    says(Level::Visible, "ProposalCreated and the four ProposalConfirmed calls come from funder-multisig owners in the clear, and the proposal's calldata names funderUnshieldResidual and the round id."),
                    &[propose],
                ),
            );
        }
        Step {
            actor: FUNDER.into(),
            action: "reject".into(),
            title: format!("Funder multisig owners propose and confirm funderUnshieldResidual; execute is refused with {outer} because the inner call reverts with {inner}").into(),
            phase: Phase::Flow,
            plain: plain(
                title.into(),
                body.into(),
                label_word,
                Some(command.into()),
                &[
                    (PUBLIC, "The public sees the owners approve the request on the chain, but no money moves.".into()),
                    (RELAY, "The relay sees what the public sees: the owners approve the request on the chain, but no money moves.".into()),
                    (FUNDER, "The funder sees what the public sees: its owners approve the request on the chain, but no money moves.".into()),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts,
            observations,
            wallets: BTreeMap::new(),
        }
    }

    /// What the relay learns from a voucher it opened.
    fn relay_row(&self, note: u32) -> Row {
        let mut relay = row(
            &[note],
            [
                says(
                    Level::KeyGated,
                    "The opened voucher names the round id and claim contract, and RoundPublished ties the round to the funder multisig.",
                ),
                says(
                    Level::KeyGated,
                    "The opened voucher carries the card's master public key M.",
                ),
                says(
                    Level::KeyGated,
                    "The opened voucher carries the stealth destination.",
                ),
                says(
                    Level::KeyGated,
                    "The opened voucher's context carries perRecipientAmount.",
                ),
                says(Level::Visible, ""),
                says(
                    Level::KeyGated,
                    "The card key M is the same in every round, so a relay that serves this card again can tie its claims together.",
                ),
            ],
        );
        relay.insert(
            "asset".into(),
            cell(
                says(Level::Visible, "RoundPublished names the round's token, and the claim contract accepts only that token."),
                &[self.publish_tx.expect("the round is published")],
            ),
        );
        relay
    }

    /// The claim and pool-withdraw proofs a claim carries, as sent.
    fn proofs(
        &mut self,
        sent: &Sent,
        verified_by: Option<u32>,
    ) -> [Artifact<'static>; 2] {
        let system = if self.mock { "mock" } else { "ultrahonk" };
        let mut proof = |circuit: &str,
                         inputs: &[alloy_primitives::B256],
                         bytes: &[u8]| {
            Artifact::Proof(Proof {
                id: self.recorder.next_id(),
                system: system.into(),
                circuit: circuit.to_string().into(),
                public_inputs: inputs.iter().map(|word| owned(word.as_slice())).collect(),
                bytes: owned(bytes),
                precomputed: false,
                verified_by,
            })
        };
        [
            proof("claim", &sent.claim_inputs, &sent.claim_proof),
            proof("withdraw", &sent.pool_inputs, &sent.pool_proof),
        ]
    }

    /// Each mined transaction as a confirmed Tx artifact, in order; folds its token
    /// transfers, claims and recovery into the run's state.
    fn confirmed(&mut self, mined: &[Receipt]) -> Vec<Artifact<'static>> {
        mined
            .iter()
            .map(|receipt| {
                let events = event_args(&receipt.logs);
                for event in &events {
                    let arg = |name: &str| -> U256 {
                        event.args[name].parse().expect("a decimal")
                    };
                    let account = |name: &str| -> Address {
                        event.args[name].parse().expect("an address")
                    };
                    match &*event.name {
                        "Transfer" => {
                            let value = arg("value");
                            for (name, credit) in [("from", false), ("to", true)] {
                                let balance =
                                    self.balances.entry(account(name)).or_default();
                                *balance = if credit {
                                    *balance + value
                                } else {
                                    balance.saturating_sub(value)
                                };
                            }
                        }
                        "Claimed" => {
                            self.claimed.insert(arg("claimNullifier"));
                        }
                        "ResidualRecovered" => self.recovered = true,
                        _ => {}
                    }
                }
                Artifact::Tx(Tx {
                    id: self.recorder.next_id(),
                    chain_id: CHAIN_ID,
                    from: owned(receipt.from.as_slice()),
                    to: owned(receipt.to.as_slice()),
                    method: method_name(&receipt.input).into(),
                    outcome: TxOutcome::Confirmed {
                        hash: owned(receipt.tx_hash.as_slice()),
                        block_number: receipt.block_number,
                        gas_used: receipt.gas_used,
                    },
                    events,
                    input: Some(owned(&receipt.input)),
                })
            })
            .collect()
    }

    /// Every persona's holdings: public mUSDC at its address, and for a cohort card
    /// its entitlement in the pool until it is claimed or recovered.
    fn wallets(&self) -> BTreeMap<Str<'static>, Vec<Balance<'static>>> {
        let balance_of = |address: Address| {
            public(self.balances.get(&address).copied().unwrap_or_default())
        };
        let mut wallets: BTreeMap<Str<'static>, Vec<Balance<'static>>> =
            [FUNDER, OPERATOR, RESIDUAL_ACCOUNT, SECOND_RELAY]
                .into_iter()
                .filter_map(|id| {
                    Some((id.into(), vec![balance_of(self.account_of(id)?)]))
                })
                .collect();
        wallets.insert(RELAY.into(), Vec::new());
        for card in &self.cards {
            let mut held = Vec::new();
            if card.member {
                let claimed = card.voucher.as_ref().is_some_and(|v| {
                    self.claimed
                        .contains(&U256::from_be_bytes(v.voucher.claim_nullifier))
                });
                let entitled = if self.publish_tx.is_some() && !claimed && !self.recovered
                {
                    per_recipient(&self.header)
                } else {
                    U256::ZERO
                };
                held.push(Balance {
                    asset: ASSET.into(),
                    kind: BalanceKind::Confidential,
                    amount: entitled.to_string().into(),
                    notes: Vec::new(),
                });
            }
            let paid = card
                .destinations
                .iter()
                .map(|d| self.balances.get(d).copied().unwrap_or_default())
                .fold(U256::ZERO, |sum, b| sum + b);
            held.push(public(paid));
            wallets.insert(card.id.clone().into(), held);
        }
        wallets
    }

    fn voucher_note(&self, card: usize) -> u32 {
        self.cards[card]
            .voucher
            .as_ref()
            .expect("the card's voucher is recorded before its claim")
            .note
    }
}

fn submitter_id(submitter: Submitter) -> &'static str {
    match submitter {
        Submitter::Relay => RELAY,
        Submitter::SecondRelay => SECOND_RELAY,
    }
}

fn per_recipient(header: &RoundHeader) -> U256 {
    U256::from_be_bytes(*header.per_recipient_amount.as_bytes())
}

fn personas(
    scenario: &Scenario,
    deployment: &Deployment,
    cards: &[Card],
) -> Vec<Persona<'static>> {
    let account = |id: &'static str,
                   label: &'static str,
                   role: &'static str,
                   address: Address| Persona {
        id: id.into(),
        label: label.into(),
        role: role.into(),
        address: Some(owned(address.as_slice())),
        owner_pubkey: None,
        keys: Vec::new(),
    };
    let mut personas = vec![
        account(FUNDER, "Funder", "4-of-7 multisig that publishes the round; anvil accounts 0 to 3 sign for it", deployment.multisig),
        account(OPERATOR, "Registry operator", "publishes the cohort root; the same account deploys the contracts and holds governance in this run", deployment.operator),
        Persona {
            id: RELAY.into(),
            label: "Relay".into(),
            role: "opens vouchers, generates both proofs and submits claims, from a different funder-owner account for each claim in this run".into(),
            address: None,
            owner_pubkey: None,
            keys: vec![Key {
                id: VOUCHER_KEY.into(),
                secret: owned(&scenario.relay_key),
                opens: "vouchers sealed to this relay's X25519 key".into(),
            }],
        },
        account(RESIDUAL_ACCOUNT, "Funder's residual account", "funderResidualDestination: receives the round's unclaimed money", RESIDUAL_DESTINATION),
    ];
    if scenario.second_relay {
        personas.push(account(SECOND_RELAY, "Second relay", "another relay operator; its account is also a funder-multisig owner in this run", second_relay_account()));
    }
    personas.extend(cards.iter().map(|card| Persona {
        id: card.id.clone().into(),
        label: card.label.clone().into(),
        role: if card.member {
            "holds an enrolled smartcard and a companion device".into()
        } else {
            "holds a smartcard the Registry never enrolled, and a companion device".into()
        },
        address: None,
        owner_pubkey: Some(owned(&[card.m.x, card.m.y].concat())),
        keys: Vec::new(),
    }));
    personas
}

fn simplifications(cohort: usize, extra: &[&'static str]) -> Vec<Str<'static>> {
    let anonymity: Str<'static> = if cohort == 1 {
        "The cohort has 1 card and the pool sub-tree holds only its entitlement, so a claim hides among no other cards.".into()
    } else {
        format!("The pool sub-tree holds only this round's {cohort} entitlements, so a claim hides among {cohort} cards, far fewer than a real cohort.").into()
    };
    [
        "The chain is a local Anvil node, and a script deploys the contracts before the first step.",
        "Anvil account 0 deploys the contracts, holds governance, publishes the cohort as the Registry operator and signs for the funder multisig. The relay submits each claim from one of the funder multisig's owner accounts. The SPEC gives these roles to separate parties.",
        "The smartcard is a software emulator that signs with RFC 6979 deterministic nonces, not a secure element with a hardware random-number generator.",
        "The mesh transport and the anonymous network (Tor or Nym) are in-process stand-ins: the voucher passes through a local queue, and the relay sends the claim straight to the node.",
        "The submitter simulates each call before it broadcasts and does not send one that the contracts refuse.",
        "The roster holds one relay, and its voucher key does not rotate during the run.",
        "The token is a mock stablecoin, mUSDC with 6 decimals, minted for the test.",
        "The circuits use small integer domain tags in place of the SPEC's hashed tags.",
        "Registry.publishCohort authorizes its caller by address and takes no operator signature.",
    ]
    .into_iter()
    .map(Str::from)
    .chain([anonymity])
    .chain(extra.iter().copied().map(Str::from))
    .collect()
}

fn terms() -> Vec<Term<'static>> {
    [
        ("registry", "The body that enrolls recipients' smartcards and publishes the cohort."),
        ("round", "One disbursement: a fixed amount for each card in the cohort, claimable until a set close time."),
        ("entitlement", "The amount the shielded pool holds for one card in one round."),
        ("claim", "A request to the contract to pay out one card's entitlement."),
        ("proof", "Data that shows the contract a claim is valid, for example that its card is in the cohort, without showing which card it is."),
        ("contract", "The program on the blockchain that holds the round's money and checks each claim before it pays."),
        ("cohort", "The set of smartcards the registry has enrolled; only these cards can claim from a round."),
        ("voucher", "A payment request that the recipient's smartcard signs for one round."),
        ("relay", "An independent service that turns a voucher into a claim the blockchain accepts, and sends it."),
        ("companion device", "The recipient's own device that reads the smartcard and passes its voucher on."),
        ("shielded pool", "The contract that holds a round's money as one entitlement per card, without showing which card each belongs to."),
        ("one-time address", "An address the smartcard derives for one round only, so payouts in different rounds share no address."),
        ("multisig", "An account that acts only when enough of its owners approve: here 4 of 7."),
    ]
    .map(|(term, means)| Term {
        term: term.into(),
        means: means.into(),
    })
    .into()
}

fn circuits() -> Vec<CircuitDef<'static>> {
    let circuit = |id: &'static str, inputs: &[&'static str]| CircuitDef {
        id: id.into(),
        public_inputs: inputs.iter().copied().map(Str::from).collect(),
    };
    vec![
        circuit(
            "claim",
            &[
                "round_id_hi",
                "round_id_lo",
                "cohort_root",
                "chain_id_hi",
                "chain_id_lo",
                "destination",
                "amount",
                "nullifier",
                "claim_contract_address",
                "relay_submitter",
            ],
        ),
        circuit(
            "withdraw",
            &[
                "pool_root",
                "claim_nullifier",
                "token",
                "amount",
                "recipient",
            ],
        ),
    ]
}

fn label_of(submitter: &str) -> &'static str {
    if submitter == SECOND_RELAY {
        "The second relay"
    } else {
        "The relay"
    }
}

/// A revert's error signature, or its data in hex when the error is not one the
/// contracts declare.
pub fn revert_name(data: &[u8]) -> String {
    data.get(..4)
        .and_then(|selector| {
            ERRORS
                .iter()
                .map(|signature| AbiError::parse(signature).expect("an error signature"))
                .find(|error| error.selector().as_slice() == selector)
        })
        .map_or_else(|| Hex::from(data).to_string(), |error| error.signature())
}

fn method_name(input: &[u8]) -> String {
    METHODS
        .iter()
        .map(|signature| Function::parse(signature).expect("a function signature"))
        .find(|function| input.get(..4) == Some(function.selector().as_slice()))
        .map_or_else(|| "unknown".into(), |function| function.name)
}

/// The logs that `EVENTS` names, decoded by signature.
fn event_args(logs: &[Log]) -> Vec<Event<'static>> {
    let events: Vec<AbiEvent> = EVENTS
        .iter()
        .map(|signature| AbiEvent::parse(signature).expect("an event signature"))
        .collect();
    logs.iter()
        .filter_map(|log| {
            let topic = log.topics().first()?;
            let event = events.iter().find(|e| e.selector() == *topic)?;
            let decoded = event.decode_log(&log.data).ok()?;
            let (mut indexed, mut body) =
                (decoded.indexed.into_iter(), decoded.body.into_iter());
            let args = event
                .inputs
                .iter()
                .map(|input| {
                    let value = if input.indexed {
                        indexed.next()
                    } else {
                        body.next()
                    };
                    (
                        input.name.clone().into(),
                        show(&value.expect("one value per input")).into(),
                    )
                })
                .collect();
            Some(Event {
                name: event.name.clone().into(),
                args,
            })
        })
        .collect()
}

fn show(value: &DynSolValue) -> String {
    match value {
        DynSolValue::Address(a) => Hex::from(a.as_slice()).to_string(),
        DynSolValue::Uint(u, _) => u.to_string(),
        DynSolValue::FixedBytes(word, _) => Hex::from(word.as_slice()).to_string(),
        other => format!("{other:?}"),
    }
}

fn only_tx(mined: &[Artifact<'_>]) -> u32 {
    assert_eq!(mined.len(), 1, "one transaction in this step");
    mined[0].id()
}

fn first_tx(mined: &[Artifact<'_>]) -> u32 {
    mined.first().expect("a mined transaction").id()
}

fn last_tx(mined: &[Artifact<'_>]) -> u32 {
    mined.last().expect("a mined transaction").id()
}

/// The ERC-20 amount a fund step minted.
fn minted(mined: &[Artifact<'_>]) -> U256 {
    mined
        .iter()
        .filter_map(|artifact| match artifact {
            Artifact::Tx(tx) => Some(&tx.events),
            _ => None,
        })
        .flatten()
        .find(|e| {
            &*e.name == "Transfer"
                && &*e.args["from"] == "0x0000000000000000000000000000000000000000"
        })
        .map(|e| e.args["value"].parse().expect("a decimal value"))
        .expect("the fund step mints")
}

fn public(amount: U256) -> Balance<'static> {
    Balance {
        asset: ASSET.into(),
        kind: BalanceKind::Public,
        amount: amount.to_string().into(),
        notes: Vec::new(),
    }
}

/// `n` of `noun`, with the plural when `n` is not 1.
/// "Voucher 2" for "Recipient 2"; "Outsider voucher" for any other card.
fn short_label(word: &str, card: &str) -> String {
    match card.strip_prefix("Recipient ") {
        Some(n) => format!("{word} {n}"),
        None => format!("{card} {}", word.to_lowercase()),
    }
}

fn count(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

/// Base units as mUSDC.
fn musdc(amount: U256) -> String {
    let unit = U256::from(10u64.pow(DECIMALS));
    let (whole, fraction) = (amount / unit, amount % unit);
    if fraction.is_zero() {
        format!("{whole} mUSDC")
    } else {
        let digits = format!("{fraction:0>6}");
        format!("{whole}.{} mUSDC", digits.trim_end_matches('0'))
    }
}

fn error_line(text: &str) -> &str {
    text.lines()
        .find_map(|line| line.find("error:").map(|at| line[at..].trim()))
        .or_else(|| text.lines().map(str::trim).find(|line| !line.is_empty()))
        .unwrap_or(text)
}

/// Bytes the trace must own, because their source does not outlive the recorder.
fn owned(bytes: &[u8]) -> Hex<'static> {
    bytes.to_vec().into()
}

/// sealring's voucher domain under the tag the header declares.
struct DeclaredVoucherDomain;

impl Domain for DeclaredVoucherDomain {
    type Note = Vec<u8>;
    type Error = core::convert::Infallible;

    const DOMAIN_TAG: &'static str = VOUCHER_TAG;

    fn encode_note(note: &Self::Note, out: &mut Vec<u8>) -> Result<(), Self::Error> {
        out.extend_from_slice(note);
        Ok(())
    }

    fn decode_note(bytes: &[u8]) -> Result<Self::Note, Self::Error> {
        Ok(bytes.to_vec())
    }
}

fn open_envelope(secret: &[u8], aad: &[u8], envelope: &[u8]) -> Option<Vec<u8>> {
    let secret: [u8; 32] = secret.try_into().ok()?;
    let recipient = Recipient::<X25519>::new(StaticSecret::from(secret));
    let envelope = SealedNote::<X25519, _>::parse(envelope).ok()?;
    sealring::open::<X25519, DeclaredVoucherDomain, _>(&recipient, &envelope, aad)
        .ok()
        .flatten()
}

/// Opens a sealed voucher for the checks of SPEC Section 4.3. The only domain is the
/// relay's X25519 voucher domain.
pub fn open(
    domain: &NoteDomain<'_>,
    key: &Key<'_>,
    sealed: &Sealed<'_>,
) -> Option<Vec<u8>> {
    if &*domain.tag != VOUCHER_TAG || !matches!(domain.kem, Kem::X25519) {
        return None;
    }
    open_envelope(&key.secret, &sealed.aad, &sealed.ciphertext)
}

/// A step's copy for a reader who does not know the protocol (SPEC Section 5.7).
fn plain(
    title: String,
    body: String,
    label: &str,
    command: Option<String>,
    sees: &[(&str, String)],
) -> Option<Plain<'static>> {
    Some(Plain {
        title: title.into(),
        body: body.into(),
        label: Some(label.to_string().into()),
        command: command.map(Into::into),
        sees: sees
            .iter()
            .map(|(observer, sentence)| {
                ((*observer).to_string().into(), sentence.clone().into())
            })
            .collect(),
    })
}

fn cell(says: Says, evidence: &[u32]) -> Cell<'static> {
    Cell {
        level: says.level,
        why: says.why.into(),
        evidence: match says.level {
            Level::NotApplicable => Vec::new(),
            _ => evidence.to_vec(),
        },
    }
}

/// One cell per field, in `FIELDS` order, each citing `evidence`.
fn row(evidence: &[u32], cells: [Says; 6]) -> Row {
    FIELDS
        .iter()
        .zip(cells)
        .map(|((field, _), says)| ((*field).into(), cell(says, evidence)))
        .collect()
}

/// Every observer learns the same.
fn same_for_all(evidence: &[u32], cells: [Says; 6]) -> Observations {
    OBSERVERS
        .into_iter()
        .map(|observer| (observer.into(), row(evidence, cells)))
        .collect()
}
