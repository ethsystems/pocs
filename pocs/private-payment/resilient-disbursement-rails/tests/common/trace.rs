//! Demo traces in `crates/trace-recorder/SPEC.md` form. A scenario calls
//! `AnvilHarness::begin_trace` once its cohort exists and `Tracer::finish` at the end;
//! the harness helpers record each act in between. A step takes every transaction
//! mined since the previous step, so the trace holds the whole run after setup began.
//! Every run records and checks its trace; only `--features trace` writes it.

use std::collections::{
    BTreeMap,
    BTreeSet,
};

use alloy::{
    consensus::Transaction as _,
    dyn_abi::{
        DynSolValue,
        EventExt,
    },
    eips::BlockId,
    json_abi::{
        Error as AbiError,
        Event as AbiEvent,
        Function,
    },
    primitives::{
        Address as AlloyAddress,
        Bytes,
        U256,
    },
    providers::{
        DynProvider,
        Provider,
    },
    rpc::types::{
        TransactionReceipt,
        TransactionRequest,
    },
    sol,
    sol_types::SolCall,
};
use resilient_disbursement_rails::types::{
    Bytes32,
    EncryptedVoucher,
    RoundHeader,
    SecpPubkey,
    SignedVoucher,
};
use sealring::{
    Domain,
    Recipient,
    SealedNote,
    X25519,
};
use serde_json::json;
use tokio::sync::Mutex;
use trace_recorder::{
    ActionDef,
    Artifact,
    Asset,
    Balance,
    BalanceKind,
    Cell,
    Chain,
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
    Recorder,
    Sealed,
    State,
    Step,
    Str,
    Term,
    Tx,
    TxOutcome,
};
use x25519_dalek::StaticSecret;

use super::{
    AnvilHarness,
    ClaimBundle,
    Deployment,
    IClaimContract,
    IMockERC20,
    IShieldedPool,
    proof_backend::is_mock_mode,
    u256_be_to_alloy,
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
const RELAY: &str = "relay";
const FUNDER: &str = "funder";
const OBSERVERS: [&str; 3] = [PUBLIC, RELAY, FUNDER];
const OPERATOR: &str = "registry_operator";
const RESIDUAL_ACCOUNT: &str = "residual_account";
const SECOND_RELAY: &str = "second_relay";
const OUTSIDER: &str = "outsider";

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

sol! {
    #[sol(rpc)]
    interface ITracedMultisig {
        function proposalCount() external view returns (uint256);
        function execute(uint256 proposalId) external;
    }

    #[sol(rpc)]
    interface ITracedClaimContract {
        function funderUnshieldResidual(uint256 roundId) external;
    }
}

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

/// A party the scenario adds to the standard cast.
pub enum Extra {
    /// A card holder the Registry never enrolled, with the card's master key.
    Outsider(SecpPubkey),
    /// A second relay operator, submitting from this anvil owner account.
    SecondRelay { owner: usize },
}

/// What a scenario declares when it starts recording.
pub struct TraceSetup<'a> {
    /// The trace's file stem, unique across the repository.
    pub scenario: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    /// Card master keys in cohort-position order.
    pub cohort: &'a [SecpPubkey],
    pub extras: &'a [Extra],
    /// The relay's X25519 voucher key, which the header prints.
    pub relay_key: [u8; 32],
    /// What this scenario simplifies beyond the shared list.
    pub simplifications: &'a [&'static str],
    /// The mock prover accepts a witness the real one refuses, so a mock run records
    /// other steps than the committed trace.
    pub differs_under_mock: bool,
}

/// What the relay tried to prove when its prover refused.
pub enum Attempt<'a> {
    /// A claim for a card the cohort does not hold.
    OutsiderClaim,
    /// A pool withdraw that spends the entitlement of the card behind this voucher
    /// for the claim being built.
    OtherCardsEntitlement(&'a EncryptedVoucher),
}

/// An act the harness records as one step.
pub enum Act<'a> {
    PublishCohort,
    Fund,
    PublishRound {
        header: &'a RoundHeader,
        commitments: &'a [Bytes32],
    },
    /// A companion hands a sealed voucher to the relay. Recorded once per envelope.
    Voucher(&'a EncryptedVoucher),
    /// A claim sent from `from`, refused in simulation when `refused` names the revert.
    Claim {
        bundle: &'a ClaimBundle,
        from: AlloyAddress,
        refused: Option<&'a str>,
    },
    /// The relay's prover cannot produce a claim proof for this voucher.
    ProverRefused {
        envelope: &'a EncryptedVoucher,
        error: &'a str,
        attempt: Attempt<'a>,
    },
    /// A funder-multisig attempt at `funderUnshieldResidual`, accepted or refused.
    Residual,
}

#[derive(Default)]
pub struct Tracer(Mutex<Option<Session>>);

/// A card the trace names, and what its latest voucher revealed.
struct Card {
    id: String,
    label: String,
    m: SecpPubkey,
    member: bool,
    /// The latest voucher's note and nullifier.
    voucher: Option<CardVoucher>,
    /// Every one-time address the card's vouchers named.
    destinations: BTreeSet<AlloyAddress>,
}

struct CardVoucher {
    note: u32,
    nullifier: U256,
}

struct Round {
    id: U256,
    per_recipient: U256,
    publish_tx: u32,
}

/// A transaction mined since the previous step.
struct Mined {
    artifact: Artifact<'static>,
    receipt: TransactionReceipt,
}

struct Session {
    recorder: Recorder<'static>,
    scenario: &'static str,
    differs_under_mock: bool,
    provider: DynProvider,
    deployment: Deployment,
    operator: AlloyAddress,
    residual_account: AlloyAddress,
    second_relay: Option<AlloyAddress>,
    relay_key: [u8; 32],
    chain_id: u64,
    cards: Vec<Card>,
    cohort_size: usize,
    last_block: u64,
    round: Option<Round>,
    envelopes: BTreeSet<Vec<u8>>,
}

impl AnvilHarness {
    /// Starts recording; `Tracer::finish` checks the trace and, under `--features
    /// trace`, writes it to `traces/<scenario>.jsonl`.
    pub async fn begin_trace(&self, deployment: &Deployment, setup: TraceSetup<'_>) {
        let mut cards: Vec<Card> = setup
            .cohort
            .iter()
            .enumerate()
            .map(|(i, m)| Card {
                id: format!("recipient_{}", i + 1),
                label: format!("Recipient {}", i + 1),
                m: *m,
                member: true,
                voucher: None,
                destinations: BTreeSet::new(),
            })
            .collect();
        let mut second_relay = None;
        for extra in setup.extras {
            match extra {
                Extra::Outsider(m) => cards.push(Card {
                    id: OUTSIDER.into(),
                    label: "Outsider".into(),
                    m: *m,
                    member: false,
                    voucher: None,
                    destinations: BTreeSet::new(),
                }),
                Extra::SecondRelay { owner } => {
                    second_relay = Some(self.owner_address(*owner))
                }
            }
        }
        let session = Session {
            recorder: Recorder::new(Header {
                schema: trace_recorder::SCHEMA_VERSION,
                poc: "pocs/private-payment/resilient-disbursement-rails".into(),
                scenario: setup.scenario.into(),
                title: setup.title.into(),
                summary: setup.summary.into(),
                simplifications: simplifications(
                    setup.cohort.len(),
                    setup.simplifications,
                ),
                mock_proofs: is_mock_mode(),
                source: format!("tests/{}.rs", env!("CARGO_CRATE_NAME")).into(),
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
                    chain_id: self.chain_id,
                    name: "Anvil (local)".into(),
                }],
                contracts: Vec::new(),
                assets: vec![Asset {
                    id: ASSET.into(),
                    symbol: "mUSDC".into(),
                    decimals: 6,
                    chain_id: self.chain_id,
                    address: owned(deployment.mock_token.as_slice()),
                }],
                personas: personas(
                    self,
                    deployment,
                    &cards,
                    second_relay,
                    setup.relay_key,
                ),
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
            }),
            scenario: setup.scenario,
            differs_under_mock: setup.differs_under_mock,
            provider: self.provider.clone(),
            deployment: *deployment,
            operator: self.deployer_addr,
            residual_account: self.residual_destination,
            second_relay,
            relay_key: setup.relay_key,
            chain_id: self.chain_id,
            cards,
            cohort_size: setup.cohort.len(),
            last_block: self
                .provider
                .get_block_number()
                .await
                .expect("eth_blockNumber"),
            round: None,
            envelopes: BTreeSet::new(),
        };
        *self.trace.0.lock().await = Some(session);
    }
}

impl Tracer {
    /// Checks the trace as a consumer would. Under `--features trace` it then writes
    /// it; otherwise it fails if the words differ from the committed trace, which is
    /// then stale. A mock run of a scenario whose steps differ under mock proofs skips
    /// that comparison. File I/O runs off the async workers.
    pub async fn finish(&self) {
        let Some(session) = self.0.lock().await.take() else {
            return;
        };
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("traces")
            .join(format!("{}.jsonl", session.scenario));
        tokio::task::spawn_blocking(move || {
            if !cfg!(feature = "trace") {
                session.recorder.check(open).expect("the trace checks");
                if !(is_mock_mode() && session.differs_under_mock) {
                    assert_same_words(&session.recorder, &path);
                }
                return;
            }
            assert!(
                !is_mock_mode(),
                "traces/ takes real proofs only; unset RDR_USE_MOCK_PROOFS to record"
            );
            session
                .recorder
                .finish(&path, open)
                .expect("the trace checks and writes");
        })
        .await
        .expect("the trace writer does not panic");
    }

    /// Records `act` as one step with every transaction mined since the last step.
    /// Holds the lock across the RPCs, which read the recorded state in place.
    pub async fn record(&self, act: Act<'_>) {
        let mut guard = self.0.lock().await;
        let Some(session) = guard.as_mut() else {
            return;
        };
        if let Act::Voucher(envelope) = act
            && !session.envelopes.insert(envelope.envelope.clone())
        {
            return;
        }
        let mined = session.mined().await;
        let mut step = session.step(act, mined).await;
        step.wallets = session.wallets().await;
        session.recorder.push(step);
    }
}

impl Session {
    async fn step(&mut self, act: Act<'_>, mined: Vec<Mined>) -> Step<'static> {
        match act {
            Act::PublishCohort => self.publish_cohort(mined),
            Act::Fund => self.fund(mined),
            Act::PublishRound {
                header,
                commitments,
            } => self.publish_round(mined, header, commitments),
            Act::Voucher(envelope) => self.voucher(envelope),
            Act::Claim {
                bundle,
                from,
                refused: None,
            } => self.claim(mined, bundle, from),
            Act::Claim {
                bundle,
                from,
                refused: Some(revert),
            } => self.refused_claim(bundle, from, revert),
            Act::ProverRefused {
                envelope,
                error,
                attempt,
            } => self.prover_refused(envelope, error, attempt),
            Act::Residual => self.residual(mined).await,
        }
    }

    fn publish_cohort(&mut self, mined: Vec<Mined>) -> Step<'static> {
        let n = self.cohort_size;
        let tx = only_tx(&mined);
        Step {
            actor: OPERATOR.into(),
            action: "onboard".into(),
            title: format!("Registry operator publishes cohort version 1: the Poseidon root of {} and the size {n}", count(n, "card key")).into(),
            phase: Phase::Setup,
            plain: plain(
                "The registry publishes the cohort".into(),
                format!("The registry operator has enrolled {} and publishes only a fingerprint of the list and its size. Claims are checked against that fingerprint, so no list of recipients appears on the chain.", count(n, "smartcard")),
                &[(PUBLIC, format!("The public sees that the cohort has {}, but not which smartcards are enrolled.", count(n, "card")))],
            ),
            roles: BTreeMap::new(),
            artifacts: artifacts(mined),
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

    fn fund(&mut self, mined: Vec<Mined>) -> Step<'static> {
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
                &[],
            ),
            roles: BTreeMap::new(),
            artifacts: artifacts(mined),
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

    fn publish_round(
        &mut self,
        mined: Vec<Mined>,
        header: &RoundHeader,
        commitments: &[Bytes32],
    ) -> Step<'static> {
        let per_recipient = u256_be_to_alloy(&header.per_recipient_amount);
        let n = commitments.len();
        let total = per_recipient * U256::from(n);
        let tx = last_tx(&mined);
        self.round = Some(Round {
            id: U256::from_be_slice(&header.round_id),
            per_recipient,
            publish_tx: tx,
        });
        let table = self.recorder.next_id();
        let rows: Vec<_> = commitments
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
        let mut artifacts = artifacts(mined);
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
                &[
                    (PUBLIC, format!("The public sees the funder put {} into the pool for {}, but not which entitlement belongs to which card.", musdc(total), count(n, "card"))),
                    (FUNDER, "The funder knows which entitlement belongs to which card, because it computed them from the cards' public keys, but not who holds each card.".into()),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts,
            observations,
            wallets: BTreeMap::new(),
        }
    }

    fn voucher(&mut self, envelope: &EncryptedVoucher) -> Step<'static> {
        let voucher = self.open_voucher(envelope);
        let card = self.card_of(&voucher.m);
        let message = self.recorder.next_id();
        let note = self.recorder.next_id();
        let (id, label) = (self.cards[card].id.clone(), self.cards[card].label.clone());
        self.cards[card].voucher = Some(CardVoucher {
            note,
            nullifier: U256::from_be_slice(&voucher.claim_nullifier),
        });
        self.cards[card]
            .destinations
            .insert(AlloyAddress::from_slice(&voucher.destination));
        let artifacts = vec![
            Artifact::Message(Message {
                id: message,
                channel: "ISubmission (an in-process queue in this run)".into(),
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
                &[
                    (PUBLIC, "The public sees nothing: the voucher never touches the chain.".into()),
                    (RELAY, "The relay can open the voucher, so it learns which card is claiming and where the money will go.".into()),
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

    fn claim(
        &mut self,
        mined: Vec<Mined>,
        bundle: &ClaimBundle,
        from: AlloyAddress,
    ) -> Step<'static> {
        let tx = only_tx(&mined);
        let card = self.card_of(&bundle.m_pub);
        let note = self.voucher_note(card);
        let label = self.cards[card].label.clone();
        let per = musdc(self.round().per_recipient);
        let n = self.cohort_size;
        let verified = (!is_mock_mode()).then_some(tx);
        let proofs = self.proofs(bundle, verified);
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
        let submitter = self.submitter(from);
        Step {
            actor: submitter.into(),
            action: "withdraw".into(),
            title: format!("{} submits {label}'s claim with a claim proof and a pool-withdraw proof; both verify and the pool unshields {per} to the stealth destination", label_of(submitter)).into(),
            phase: Phase::Flow,
            plain: plain(
                format!("{label} is paid at a one-time address"),
                format!("The relay proves that the voucher comes from a card in the cohort and submits the claim to the contract, and the shielded pool pays {per} to an address the card made for this round only. The relay sends the transaction and pays its fee, so the recipient needs no funded account."),
                &[
                    (PUBLIC, public_sees),
                    (RELAY, "The relay knows which card it paid, because it opened that card's voucher.".into()),
                    (FUNDER, funder_sees.into()),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: proofs.into_iter().chain(artifacts(mined)).collect(),
            observations: BTreeMap::from([
                (PUBLIC.into(), row(&[tx], chain)),
                (RELAY.into(), relay),
                (FUNDER.into(), row(&[tx], funder)),
            ]),
            wallets: BTreeMap::new(),
        }
    }

    fn refused_claim(
        &mut self,
        bundle: &ClaimBundle,
        from: AlloyAddress,
        revert: &str,
    ) -> Step<'static> {
        let card = self.card_of(&bundle.m_pub);
        let note = self.voucher_note(card);
        let label = self.cards[card].label.clone();
        let submitter = self.submitter(from);
        let proofs = self.proofs(bundle, None);
        let tx = self.recorder.next_id();
        let (title, body) = match revert {
            "NullifierConsumed()" => (
                "A card's second claim is refused".into(),
                format!("{label}'s card signs a second voucher for the same round, and the relay builds a second claim from it. The contract has already recorded a claim from this card for the round, without learning which card it was, so it refuses this one and no money moves."),
            ),
            "BadRelaySubmitter()" => (
                "A claim copied by another relay is refused".into(),
                "A second relay takes the relay's finished claim and submits it from its own account. Each claim names the one relay allowed to submit it, so the contract refuses the copy and no money moves.".into(),
            ),
            "BadChainId()" => (
                "A claim naming another network is refused".into(),
                "The relay alters a valid claim so that it names a different blockchain network. The contract pays only claims that name the network it runs on, so a claim made for one network cannot be paid on another, and no money moves.".into(),
            ),
            "BadPoolBinding()" => (
                "A relay's redirected payout is refused".into(),
                "The relay keeps the recipient's valid claim but points the payout at its own account. The contract pays only the address the card signed for, so it refuses the claim and no money moves.".into(),
            ),
            _ => (
                "The contract refuses a claim".into(),
                "The contract checks every claim against the round the funder published and refuses this one, so no money moves.".into(),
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
                &[(PUBLIC, "The public sees nothing, because the claim is tested before it is sent and is not sent once the contract refuses it.".into())],
            ),
            roles: BTreeMap::new(),
            artifacts: proofs
                .into_iter()
                .chain([Artifact::Tx(Tx {
                    id: tx,
                    chain_id: self.chain_id,
                    from: owned(from.as_slice()),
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

    fn prover_refused(
        &mut self,
        envelope: &EncryptedVoucher,
        error: &str,
        attempt: Attempt<'_>,
    ) -> Step<'static> {
        let card = self.card_of(&self.open_voucher(envelope).m);
        let note = self.voucher_note(card);
        let label = self.cards[card].label.clone();
        let failure = self.recorder.next_id();
        let (circuit, title, plain_title, body, evidence) = match attempt {
            Attempt::OutsiderClaim => (
                "claim",
                format!("Relay cannot generate a claim proof for {label}'s voucher: {}", error_line(error)),
                "A card outside the cohort cannot claim".to_string(),
                "A smartcard the registry never enrolled signs a voucher, and the relay tries to build its claim. The card is not in the published cohort and the voucher's signature commits to that cohort, so no valid proof exists; the relay sends nothing to the contract and no money moves.".to_string(),
                vec![note],
            ),
            Attempt::OtherCardsEntitlement(other) => {
                let other = self.card_of(&self.open_voucher(other).m);
                let other_label = self.cards[other].label.clone();
                (
                    "withdraw",
                    format!("Relay cannot generate a pool-withdraw proof that spends {other_label}'s leaf under {label}'s claim nullifier: {}", error_line(error)),
                    "One card cannot spend another card's entitlement".to_string(),
                    format!("The relay holds vouchers from 2 cards and tries to pay {label}'s claim out of the entitlement set aside for {other_label}. The proof that releases an entitlement must use the same card key as the claim, so no valid proof exists; the relay sends nothing to the contract and no money moves."),
                    vec![note, self.voucher_note(other)],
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
                &[(
                    PUBLIC,
                    "The public sees nothing: no claim is ever sent.".into(),
                )],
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
                data: json!({ "circuit": circuit, "error": error }),
            })],
            observations: BTreeMap::from([
                (PUBLIC.into(), unseen()),
                (RELAY.into(), relay),
                (FUNDER.into(), unseen()),
            ]),
            wallets: BTreeMap::new(),
        }
    }

    async fn residual(&mut self, mined: Vec<Mined>) -> Step<'static> {
        let recovered = mined.iter().find_map(|m| {
            event_args(&m.receipt)
                .into_iter()
                .find(|e| &*e.name == "ResidualRecovered")
                .map(|e| {
                    (
                        m.artifact.id(),
                        e.args["amount"].parse::<U256>().expect("a decimal amount"),
                    )
                })
        });
        let propose = first_tx(&mined);
        let Some((tx, amount)) = recovered else {
            return self.refused_residual(mined, propose).await;
        };
        Step {
            actor: FUNDER.into(),
            action: "recover-residual".into(),
            title: format!("Funder multisig executes funderUnshieldResidual after closeTime + 30 days; the pool pays the residual {} to funderResidualDestination", musdc(amount)).into(),
            phase: Phase::Flow,
            plain: plain(
                "Unclaimed money returns to the funder".into(),
                format!("After the round closes and 30 more days pass, the funder's multisig recovers the {} that no card claimed. The contract pays it to an account the funder fixed when the contracts were deployed, and only once per round.", musdc(amount)),
                &[(PUBLIC, format!("The public sees {} return to the funder's account for unclaimed money.", musdc(amount)))],
            ),
            roles: BTreeMap::new(),
            artifacts: artifacts(mined),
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
    /// inner call's reason, so the inner reason comes from simulating
    /// `funderUnshieldResidual` from the multisig itself.
    async fn refused_residual(
        &mut self,
        mined: Vec<Mined>,
        propose: u32,
    ) -> Step<'static> {
        let multisig = ITracedMultisig::new(self.deployment.multisig, &self.provider);
        let proposal = multisig
            .proposalCount()
            .call()
            .await
            .expect("proposalCount")
            - U256::ONE;
        let execute = TransactionRequest::default()
            .from(self.operator)
            .to(self.deployment.multisig)
            .input(
                ITracedMultisig::executeCall {
                    proposalId: proposal,
                }
                .abi_encode()
                .into(),
            );
        let inner = TransactionRequest::default()
            .from(self.deployment.multisig)
            .to(self.deployment.claim_contract)
            .input(
                ITracedClaimContract::funderUnshieldResidualCall {
                    roundId: self.round().id,
                }
                .abi_encode()
                .into(),
            );
        let outer = self.simulated_revert(execute).await;
        let inner = self.simulated_revert(inner).await;
        let (title, body) = match inner.as_str() {
            "RoundOpen()" => (
                "Early recovery of unclaimed money is refused",
                "Four of the funder's seven owners approve taking back the unclaimed money while the round is still open. The contract allows that only 30 days after the round closes, so the request fails and no money moves.",
            ),
            "ResidualAlreadyPaid()" => (
                "A second recovery is refused",
                "Four of the funder's seven owners approve the recovery again. The contract pays a round's unclaimed money back only once, so the request fails and no money moves.",
            ),
            other => panic!("unexpected residual revert {other}"),
        };
        let tx = self.recorder.next_id();
        let mut artifacts = artifacts(mined);
        artifacts.push(Artifact::Tx(Tx {
            id: tx,
            chain_id: self.chain_id,
            from: owned(self.operator.as_slice()),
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
                &[(PUBLIC, "The public sees the owners approve the request on the chain, but no money moves.".into())],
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
                &[self.round().publish_tx],
            ),
        );
        relay
    }

    /// The claim and pool-withdraw proofs a claim carries, as sent.
    fn proofs(
        &mut self,
        bundle: &ClaimBundle,
        verified_by: Option<u32>,
    ) -> [Artifact<'static>; 2] {
        let system = if is_mock_mode() { "mock" } else { "ultrahonk" };
        let mut proof = |circuit: &str, inputs: &[U256], bytes: &[u8]| {
            Artifact::Proof(Proof {
                id: self.recorder.next_id(),
                system: system.into(),
                circuit: circuit.to_string().into(),
                public_inputs: inputs
                    .iter()
                    .map(|word| owned(&word.to_be_bytes::<32>()))
                    .collect(),
                bytes: owned(bytes),
                precomputed: false,
                verified_by,
            })
        };
        [
            proof("claim", &bundle.claim_public_inputs, &bundle.claim_proof),
            proof("withdraw", &bundle.pool_public_inputs, &bundle.pool_proof),
        ]
    }

    /// Every transaction mined since the previous step, with its calldata.
    async fn mined(&mut self) -> Vec<Mined> {
        let latest = self
            .provider
            .get_block_number()
            .await
            .expect("eth_blockNumber");
        let mut mined = Vec::new();
        for block in self.last_block + 1..=latest {
            let receipts = self
                .provider
                .get_block_receipts(BlockId::number(block))
                .await
                .expect("eth_getBlockReceipts")
                .expect("a mined block");
            for receipt in receipts {
                assert!(receipt.status(), "a recorded transaction reverted on-chain");
                let input = self
                    .provider
                    .get_transaction_by_hash(receipt.transaction_hash)
                    .await
                    .expect("eth_getTransactionByHash")
                    .expect("a mined transaction")
                    .input()
                    .clone();
                let artifact = Artifact::Tx(Tx {
                    id: self.recorder.next_id(),
                    chain_id: self.chain_id,
                    from: owned(receipt.from.as_slice()),
                    to: owned(receipt.to.expect("a call, not a deployment").as_slice()),
                    method: method_name(&input).into(),
                    outcome: TxOutcome::Confirmed {
                        hash: owned(receipt.transaction_hash.as_slice()),
                        block_number: block,
                        gas_used: receipt.gas_used,
                    },
                    events: event_args(&receipt),
                    input: Some(owned(&input)),
                });
                mined.push(Mined { artifact, receipt });
            }
        }
        self.last_block = latest;
        mined
    }

    async fn simulated_revert(&self, call: TransactionRequest) -> String {
        let error = self
            .provider
            .call(call)
            .await
            .expect_err("the simulated call reverts");
        revert_name(
            error.as_error_resp().and_then(|e| e.as_revert_data()),
            &error.to_string(),
        )
    }

    /// Every persona's holdings: public mUSDC at its address, and for a cohort card
    /// its entitlement in the pool until it is claimed or recovered.
    async fn wallets(&self) -> BTreeMap<Str<'static>, Vec<Balance<'static>>> {
        let token = IMockERC20::new(self.deployment.mock_token, &self.provider);
        let pool = IShieldedPool::new(self.deployment.pool, &self.provider);
        let claims = IClaimContract::new(self.deployment.claim_contract, &self.provider);
        let balance_of = async |address: AlloyAddress| -> Balance<'static> {
            let amount = token.balanceOf(address).call().await.expect("balanceOf");
            public(amount)
        };
        let mut wallets = BTreeMap::from([
            (
                FUNDER.into(),
                vec![balance_of(self.deployment.multisig).await],
            ),
            (OPERATOR.into(), vec![balance_of(self.operator).await]),
            (
                RESIDUAL_ACCOUNT.into(),
                vec![balance_of(self.residual_account).await],
            ),
            (RELAY.into(), Vec::new()),
        ]);
        if let Some(address) = self.second_relay {
            wallets.insert(SECOND_RELAY.into(), vec![balance_of(address).await]);
        }
        let recovered = match &self.round {
            Some(round) => claims
                .residualPaid(round.id)
                .call()
                .await
                .expect("residualPaid"),
            None => false,
        };
        for card in &self.cards {
            let mut held = Vec::new();
            if card.member {
                let claimed = match &card.voucher {
                    Some(v) => pool
                        .spentClaimNullifiers(v.nullifier)
                        .call()
                        .await
                        .expect("spentClaimNullifiers"),
                    None => false,
                };
                let entitled = match &self.round {
                    Some(round) if !claimed && !recovered => round.per_recipient,
                    _ => U256::ZERO,
                };
                held.push(Balance {
                    asset: ASSET.into(),
                    kind: BalanceKind::Confidential,
                    amount: entitled.to_string().into(),
                    notes: Vec::new(),
                });
            }
            let mut paid = U256::ZERO;
            for destination in &card.destinations {
                paid += token
                    .balanceOf(*destination)
                    .call()
                    .await
                    .expect("balanceOf");
            }
            held.push(public(paid));
            wallets.insert(card.id.clone().into(), held);
        }
        wallets
    }

    fn open_voucher(&self, envelope: &EncryptedVoucher) -> SignedVoucher {
        let plaintext =
            open_envelope(&self.relay_key, &envelope.relay_id, &envelope.envelope)
                .expect("the voucher opens under the relay's key");
        serde_json::from_slice(&plaintext).expect("a SignedVoucher")
    }

    fn card_of(&self, m: &SecpPubkey) -> usize {
        self.cards
            .iter()
            .position(|card| card.m == *m)
            .expect("the voucher's card is a persona")
    }

    fn voucher_note(&self, card: usize) -> u32 {
        self.cards[card]
            .voucher
            .as_ref()
            .expect("the card's voucher is recorded before its claim")
            .note
    }

    fn submitter(&self, from: AlloyAddress) -> &'static str {
        if self.second_relay == Some(from) {
            SECOND_RELAY
        } else {
            RELAY
        }
    }

    fn round(&self) -> &Round {
        self.round.as_ref().expect("the round is published")
    }
}

fn personas(
    harness: &AnvilHarness,
    deployment: &Deployment,
    cards: &[Card],
    second_relay: Option<AlloyAddress>,
    relay_key: [u8; 32],
) -> Vec<Persona<'static>> {
    let account = |id: &'static str,
                   label: &'static str,
                   role: &'static str,
                   address: AlloyAddress| Persona {
        id: id.into(),
        label: label.into(),
        role: role.into(),
        address: Some(owned(address.as_slice())),
        owner_pubkey: None,
        keys: Vec::new(),
    };
    let mut personas = vec![
        account(FUNDER, "Funder", "4-of-7 multisig that publishes the round; anvil accounts 0 to 3 sign for it", deployment.multisig),
        account(OPERATOR, "Registry operator", "publishes the cohort root; the same account deploys the contracts and holds governance in this run", harness.deployer_addr),
        Persona {
            id: RELAY.into(),
            label: "Relay".into(),
            role: "opens vouchers, generates both proofs and submits claims, from a different funder-owner account for each claim in this run".into(),
            address: None,
            owner_pubkey: None,
            keys: vec![Key {
                id: VOUCHER_KEY.into(),
                secret: owned(&relay_key),
                opens: "vouchers sealed to this relay's X25519 key".into(),
            }],
        },
        account(RESIDUAL_ACCOUNT, "Funder's residual account", "funderResidualDestination: receives the round's unclaimed money", harness.residual_destination),
    ];
    if let Some(address) = second_relay {
        personas.push(account(SECOND_RELAY, "Second relay", "another relay operator; its account is also a funder-multisig owner in this run", address));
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

/// A revert's error signature, or the node's message when the data is unknown.
pub fn revert_name(data: Option<Bytes>, fallback: &str) -> String {
    data.as_deref()
        .and_then(|data| data.get(..4))
        .and_then(|selector| {
            ERRORS
                .iter()
                .map(|signature| AbiError::parse(signature).expect("an error signature"))
                .find(|error| error.selector().as_slice() == selector)
        })
        .map_or_else(|| fallback.to_string(), |error| error.signature())
}

fn method_name(input: &[u8]) -> String {
    METHODS
        .iter()
        .map(|signature| Function::parse(signature).expect("a function signature"))
        .find(|function| input.get(..4) == Some(function.selector().as_slice()))
        .map_or_else(|| "unknown".into(), |function| function.name)
}

/// The receipt's logs that `EVENTS` names, decoded by signature.
fn event_args(receipt: &TransactionReceipt) -> Vec<Event<'static>> {
    let events: Vec<AbiEvent> = EVENTS
        .iter()
        .map(|signature| AbiEvent::parse(signature).expect("an event signature"))
        .collect();
    receipt
        .inner
        .logs()
        .iter()
        .filter_map(|log| {
            let topic = log.topics().first()?;
            let event = events.iter().find(|e| e.selector() == *topic)?;
            let decoded = event.decode_log(&log.inner.data).ok()?;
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

/// The ERC-20 amount a fund step minted.
fn minted(mined: &[Mined]) -> U256 {
    mined
        .iter()
        .flat_map(|m| event_args(&m.receipt))
        .find(|e| {
            &*e.name == "Transfer"
                && &*e.args["from"] == "0x0000000000000000000000000000000000000000"
        })
        .map(|e| e.args["value"].parse().expect("a decimal value"))
        .expect("the fund step mints")
}

fn artifacts(mined: Vec<Mined>) -> Vec<Artifact<'static>> {
    mined.into_iter().map(|m| m.artifact).collect()
}

fn only_tx(mined: &[Mined]) -> u32 {
    assert_eq!(mined.len(), 1, "one transaction in this step");
    mined[0].artifact.id()
}

fn first_tx(mined: &[Mined]) -> u32 {
    mined.first().expect("a mined transaction").artifact.id()
}

fn last_tx(mined: &[Mined]) -> u32 {
    mined.last().expect("a mined transaction").artifact.id()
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
fn plain(title: String, body: String, sees: &[(&str, String)]) -> Option<Plain<'static>> {
    Some(Plain {
        title: title.into(),
        body: body.into(),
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

/// The words a re-record would change: titles, the summary, the simplifications, the
/// terms, each step's phase and plain copy, and every cell. The data around them
/// changes on every run.
fn words(header: &Header<'_>, steps: &[Step<'_>]) -> Vec<String> {
    let mut words = vec![header.title.to_string(), header.summary.to_string()];
    words.extend(header.simplifications.iter().map(ToString::to_string));
    words.extend(
        header
            .terms
            .iter()
            .map(|t| format!("{}: {}", t.term, t.means)),
    );
    for step in steps {
        words.push(step.title.to_string());
        words.push(format!("{:?}", step.phase));
        if let Some(plain) = &step.plain {
            words.push(plain.title.to_string());
            words.push(plain.body.to_string());
            words.extend(plain.sees.iter().map(|(o, s)| format!("{o} sees: {s}")));
        }
        for (observer, row) in &step.observations {
            for (field, cell) in row {
                words.push(format!("{observer}.{field}: {:?} {}", cell.level, cell.why));
            }
        }
    }
    words
}

/// Fails when `tests/common/trace.rs` no longer says what the committed trace says.
fn assert_same_words(recorder: &Recorder<'_>, path: &std::path::Path) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let committed = trace_recorder::parse(&text).expect("the committed trace parses");
    assert_eq!(
        words(recorder.header(), recorder.steps()),
        words(&committed.header, &committed.steps),
        "{} is stale: re-record it with --features trace",
        path.display()
    );
}
