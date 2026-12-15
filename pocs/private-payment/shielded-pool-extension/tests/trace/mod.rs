//! Demo traces in `crates/trace-recorder/SPEC.md` form. `Stage::open` starts a
//! `Tracer` for its scenario; the test records each step where it acts, and
//! `Tracer::finish` checks the trace. Only `--features trace` writes it, to
//! `traces/<scenario>.jsonl`; otherwise the check also fails when the words here
//! no longer match the committed trace.

pub mod open;

use std::{
    collections::BTreeMap,
    path::Path,
};

use alloy::{
    consensus::Transaction as _,
    primitives::{
        Address,
        B256,
        U256,
    },
    providers::{
        DynProvider,
        Provider,
        ProviderBuilder,
    },
    rpc::types::TransactionReceipt,
    sol,
    sol_types::SolError,
};
use private_payment_shielded_pool_extension::{
    adapters::{
        bb_prover::{
            ChainUpdateArtifact,
            EvmProof,
        },
        ethereum_rpc::{
            OnChainError,
            TxReceipt,
        },
    },
    crypto::encryption::decrypt_note,
    domain::{
        encrypted::EncryptedNote,
        epoch::Epoch,
        keys::{
            OwnerPubkey,
            SpendingKey,
            ViewingKey,
        },
    },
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
    Recorder,
    Sealed,
    State,
    Step,
    Str,
    Term,
    Tx,
    TxOutcome,
};

use self::open::{
    DOMAIN_TAG,
    open,
};

sol! {
    #[sol(rpc)]
    interface IPool {
        event Deposit(bytes32 indexed commitment, address indexed token, uint256 amount, bytes encryptedNote);
        event Transfer(
            bytes32 indexed nullifier1,
            bytes32 indexed nullifier2,
            bytes32 commitment1,
            bytes32 commitment2,
            bytes encryptedNotes
        );
        event Withdraw(bytes32 indexed nullifier, address indexed recipient, address indexed token, uint256 amount);
        event EpochRollover(uint64 indexed epoch, bytes32 root);
        event TokenAdded(address indexed token);
        error InvalidProof();
        function currentEpoch() external view returns (uint64);
    }

    interface IHonkVerifier {
        error SumcheckFailed();
        error ShpleminiFailed();
    }

    #[sol(rpc)]
    interface IToken {
        event Transfer(address indexed from, address indexed to, uint256 value);
        event Approval(address indexed owner, address indexed spender, uint256 value);
        function balanceOf(address account) external view returns (uint256);
    }
}

/// A shielded-wallet persona with fixed throwaway keys, so the header prints the
/// key that opens its notes. Spending-key bytes stay below the BN254 modulus.
pub struct Shielded {
    pub id: &'static str,
    pub label: &'static str,
    spending: [u8; 32],
    viewing: [u8; 32],
}

/// Alice keeps the spending key the original e2e used.
pub const ALICE: Shielded = Shielded {
    id: "alice",
    label: "Alice",
    spending: [0x03; 32],
    viewing: [0x12; 32],
};

pub const BOB: Shielded = Shielded {
    id: "bob",
    label: "Bob",
    spending: [0x21; 32],
    viewing: [0x22; 32],
};

impl Shielded {
    pub fn spending_key(&self) -> SpendingKey {
        SpendingKey::from_bytes(self.spending)
    }

    pub fn viewing_key(&self) -> ViewingKey {
        ViewingKey::from_bytes(&self.viewing).expect("valid k256 scalar")
    }

    fn owner(&self) -> OwnerPubkey {
        self.spending_key().derive_owner_pubkey()
    }
}

/// The on-chain accounts the scenarios use.
pub struct Accounts {
    pub operator: Address,
    pub alice: Address,
    pub relayer: Address,
    pub payee: Address,
}

/// One recorded scenario, named for its trace file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    Transfer,
    Withdraw,
    ReplayedTransfer,
    StaleEpoch,
    MismatchedInsertion,
}

impl Scenario {
    fn file(self) -> &'static str {
        match self {
            Self::Transfer => "pool_extension_transfer",
            Self::Withdraw => "pool_extension_withdraw",
            Self::ReplayedTransfer => "pool_extension_replayed_transfer_refused",
            Self::StaleEpoch => "pool_extension_stale_epoch_refused",
            Self::MismatchedInsertion => "pool_extension_mismatched_insertion_refused",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Transfer => "Alice pays Bob after an epoch closes",
            Self::Withdraw => "Alice pays out 1,000 USDC after an epoch closes",
            Self::ReplayedTransfer => "A replayed payment is refused",
            Self::StaleEpoch => "A payment proved before an epoch closed is refused",
            Self::MismatchedInsertion => "A relayer's mismatched record is refused",
        }
    }

    fn summary(self) -> &'static str {
        match self {
            Self::Transfer => {
                "Alice deposits 1,000 USDC in epoch 0. After the operator closes epoch 0, her wallet proves the note was not spent in it, and a relayer submits her payment of 600 USDC to Bob, with 400 USDC back to her as change."
            }
            Self::Withdraw => {
                "Alice deposits 1,000 USDC in epoch 0. After the operator closes epoch 0, her wallet proves the note was not spent in it, and a relayer submits her payout of the full 1,000 USDC to a payee's public account."
            }
            Self::ReplayedTransfer => {
                "Alice pays Bob 600 USDC through a relayer in epoch 1, as in the transfer scenario. The relayer then sends the same payment again, and the pool refuses it because its list of spent notes has moved on."
            }
            Self::StaleEpoch => {
                "Alice proves a payment of 600 USDC to Bob in epoch 1, and the operator closes epoch 1 before the relayer submits it. The pool refuses the payment, because her proof covers her note only up to epoch 1."
            }
            Self::MismatchedInsertion => {
                "Alice proves a payment of 600 USDC to Bob in epoch 1, and the relayer pairs it with a proof that records a different note as spent. The pool refuses the pair, so the relayer cannot leave Alice's note off the list of spent notes."
            }
        }
    }

    /// Bob is paid in every scenario except the withdrawal, which pays the payee.
    fn pays_bob(self) -> bool {
        self != Self::Withdraw
    }

    /// The counterparty as the subject of a `sees` sentence.
    fn subject(self) -> &'static str {
        if self.pays_bob() { "Bob" } else { "The payee" }
    }

    fn refuses(self) -> bool {
        matches!(
            self,
            Self::ReplayedTransfer | Self::StaleEpoch | Self::MismatchedInsertion
        )
    }
}

/// A spend proof Alice's wallet hands to the relayer.
pub enum Spend<'a> {
    Transfer {
        proof: &'a EvmProof,
        nullifiers: [B256; 2],
        commitments: [B256; 2],
        epoch_created: [u64; 2],
    },
    Withdraw {
        proof: &'a EvmProof,
        nullifier: B256,
        recipient: Address,
        amount: U256,
        epoch_created: u64,
    },
}

/// One sealed output note, in the order the transfer payload carries it.
pub struct SealedOutput<'a> {
    pub recipient: &'a Shielded,
    pub envelope: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpendKind {
    Transfer,
    Withdraw,
}

/// The spend Alice handed to the relayer, which later steps cite.
struct HandedOff {
    kind: SpendKind,
    proof: u32,
    message: u32,
}

const CHAIN_ID: u64 = 31337;
const ASSET: &str = "usdc";
const DOMAIN: &str = "note";
const LAYOUT: &str = "note";
const VIEWING: &str = "viewing";
const OBSERVERS: [&str; 3] = ["public", "counterparty", "relayer"];
const FIELDS: [(&str, &str); 6] = [
    ("sender", "Sender"),
    ("recipient", "Recipient"),
    ("amount", "Amount"),
    ("asset", "Asset"),
    ("linkage", "Linkage"),
    ("note_age", "Note age"),
];

const OFF_CHAIN: &str =
    "Alice's wallet makes this proof on her own machine and publishes nothing.";
const HANDED_OFF: &str =
    "The proof goes to the relayer off-chain; nothing is published yet.";
const REFUSED: &str = "This relayer runs each call against the node before it sends it and keeps a call that would fail, so only the RPC node that ran the check sees it. A call that reverted on-chain would publish its calldata: the nullifiers, the creation epochs and the output commitments.";
const REPLAY_REFUSED: &str = "The replayed calldata is already public from the transfer one step earlier. This relayer runs each call against the node before it sends it and keeps a call that would fail, so the public does not learn that a second attempt was made; a replay that reverted on-chain would show it.";
const FROM_ALICE: &str = "The proof reaches the relayer in a message from Alice's wallet; the SPEC leaves network privacy out of scope, so nothing hides that channel.";
const EPOCH_ZERO_SENDER: &str = "The proofs hide the spender, but the call's epochCreated argument names epoch 0, and epoch 0 holds one commitment, deposited from Alice's account.";
const EPOCH_ZERO_LINK: &str = "epochCreated names epoch 0, whose only commitment is Alice's deposit, so this spend links back to it.";
const ONLY_USDC: &str =
    "The call names no token, but the pool lists only USDC in this run.";
const NO_VALUE: &str = "Closing an epoch moves no value.";
const NO_NOTE: &str = "Closing an epoch touches no note.";

type Row = BTreeMap<Str<'static>, Cell<'static>>;
type Observations = BTreeMap<Str<'static>, Row>;
/// One `(level, why)` per field, in `FIELDS` order.
type Cells = [(Level, &'static str); 6];

/// Records one scenario. Steps stay here until `finish`, because a spend proof's
/// `verified_by` is only known once the relayer's transaction lands.
pub struct Tracer {
    scenario: Scenario,
    header: Header<'static>,
    steps: Vec<Step<'static>>,
    next_id: u32,
    provider: DynProvider,
    pool: Address,
    token: Address,
    accounts: Accounts,
    /// Nullifiers the pool's `Transfer` and `Withdraw` events have published.
    spent: Vec<B256>,
    handed_off: Option<HandedOff>,
}

impl Tracer {
    pub fn begin(
        scenario: Scenario,
        endpoint: &str,
        pool: Address,
        token: Address,
        accounts: Accounts,
    ) -> Self {
        let provider = ProviderBuilder::new()
            .connect_http(endpoint.parse().expect("anvil endpoint"))
            .erased();
        Self {
            header: header(scenario, token, &accounts),
            scenario,
            steps: Vec::new(),
            next_id: 0,
            provider,
            pool,
            token,
            accounts,
            spent: Vec::new(),
            handed_off: None,
        }
    }

    fn next_id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id
    }

    pub async fn list_and_mint(&mut self, listed: &TxReceipt, minted: &TxReceipt) {
        let listed = self.confirmed(listed, "addSupportedToken").await;
        let minted = self.confirmed(minted, "mint").await;
        let evidence = [listed.id(), minted.id()];
        let step = Step {
            actor: "operator".into(),
            action: "fund".into(),
            title:
                "Operator lists USDC on the pool and mints 1,000 USDC to Alice's account"
                    .into(),
            phase: Phase::Setup,
            plain: plain(
                "Alice's account is funded with 1,000 USDC",
                "The operator lists USDC as a token the pool accepts and mints 1,000 test USDC to Alice's public account. A live deployment would use real USDC that Alice already holds.",
                "Set up",
                None,
                &alike(
                    self.scenario,
                    &OBSERVERS,
                    "sees the operator list USDC on the pool and mint 1,000 USDC to Alice's public account.",
                ),
            ),
            roles: BTreeMap::new(),
            artifacts: vec![listed, minted],
            observations: same_for_all(
                &evidence,
                [
                    (
                        Level::Visible,
                        "addSupportedToken and mint are sent from the operator's account in the clear.",
                    ),
                    (
                        Level::Visible,
                        "The mint's ERC-20 Transfer event names Alice's account.",
                    ),
                    (
                        Level::Visible,
                        "The mint's ERC-20 Transfer event carries the amount.",
                    ),
                    (
                        Level::Visible,
                        "TokenAdded names the USDC contract, which the mint also targets.",
                    ),
                    (Level::NotApplicable, "No note exists yet."),
                    (Level::NotApplicable, "No note exists yet."),
                ],
            ),
            wallets: BTreeMap::new(),
        };
        self.record(step).await;
    }

    pub async fn deposit(
        &mut self,
        approved: &TxReceipt,
        deposited: &TxReceipt,
        proof: &EvmProof,
        envelope: &[u8],
    ) {
        let approved = self.confirmed(approved, "approve").await;
        let deposited = self.confirmed(deposited, "deposit").await;
        let tx = deposited.id();
        let proof = self.proof(
            "deposit",
            proof.proof.clone(),
            words(&proof.public_inputs),
            Some(tx),
        );
        let note = self.note(&ALICE, tx, 0, envelope);
        let evidence = [approved.id(), tx, note.id()];
        let step = Step {
            actor: ALICE.id.into(),
            action: "deposit".into(),
            title: "Alice approves the pool and deposits 1,000 USDC at epoch 0 with a deposit proof"
                .into(),
            phase: Phase::Flow,
            plain: plain(
                "Alice moves 1,000 USDC into the pool",
                "Alice's public account sends 1,000 USDC to the pool, and the pool publishes a sealed note, which only her viewing key opens. The note is stamped with the current epoch, so the pool can later check that it was not spent in any closed epoch.",
                "Deposit",
                Some("Deposit 1,000 USDC into the pool"),
                &alike(
                    self.scenario,
                    &OBSERVERS,
                    "sees that Alice's account deposited 1,000 USDC in epoch 0, but not who owns the new note.",
                ),
            ),
            roles: BTreeMap::new(),
            artifacts: vec![approved, proof, deposited, note],
            observations: same_for_all(
                &evidence,
                [
                    (
                        Level::Visible,
                        "Alice's account sends approve and deposit, and the pool pulls the USDC from it.",
                    ),
                    (
                        Level::Hidden,
                        "The owner key sits inside the Poseidon commitment, and the encrypted note opens only under the owner's viewing key.",
                    ),
                    (
                        Level::Visible,
                        "The deposit call's amount argument and the Deposit event carry the amount.",
                    ),
                    (Level::Visible, "The Deposit event names the USDC contract."),
                    (
                        Level::Visible,
                        "The Deposit event publishes the new commitment in a transaction sent by Alice's account.",
                    ),
                    (
                        Level::Visible,
                        "The pool feeds its public currentEpoch (0) to the deposit verifier, so the commitment binds epoch 0.",
                    ),
                ],
            ),
            wallets: BTreeMap::new(),
        };
        self.record(step).await;
    }

    pub async fn genesis(&mut self, chain: &ChainUpdateArtifact) {
        let proof = self.chain_proof(chain);
        let evidence = [proof.id()];
        let step = Step {
            actor: ALICE.id.into(),
            action: "prove".into(),
            title: "Alice's wallet makes the genesis chain proof for her note (epoch_validated_through = epoch_created = 0, accumulator = 0)"
                .into(),
            phase: Phase::Flow,
            plain: plain(
                "Alice's wallet starts a chain proof for her note",
                "On her own machine, the wallet makes the first link of a chain proof, which will show that the note was not spent in any closed epoch. Nothing is published.",
                "Start proof",
                Some("Start the chain proof for your note"),
                &alike(
                    self.scenario,
                    &OBSERVERS,
                    "sees nothing; the wallet makes this proof on Alice's own machine.",
                ),
            ),
            roles: BTreeMap::new(),
            artifacts: vec![proof],
            observations: same_for_all(&evidence, [(Level::Hidden, OFF_CHAIN); 6]),
            wallets: BTreeMap::new(),
        };
        self.record(step).await;
    }

    pub async fn rollover(&mut self, receipt: &TxReceipt) {
        let tx = self.confirmed(receipt, "rolloverEpoch").await;
        let frozen = match &tx {
            Artifact::Tx(Tx { events, .. }) => events
                .iter()
                .find(|e| &*e.name == "EpochRollover")
                .and_then(|e| e.args.get("epoch"))
                .expect("rolloverEpoch emits EpochRollover")
                .parse::<u64>()
                .expect("an epoch number"),
            _ => unreachable!("confirmed returns a tx"),
        };
        let next = frozen + 1;
        let evidence = [tx.id()];
        let step = Step {
            actor: "operator".into(),
            action: "rollover".into(),
            title: format!(
                "Operator calls rolloverEpoch: epoch {frozen}'s active nullifier root is frozen and epoch {next} begins"
            )
            .into(),
            phase: Phase::Flow,
            plain: plain(
                &format!("The operator closes epoch {frozen}"),
                &format!(
                    "The pool files away one summary value of the notes spent in epoch {frozen} and starts an empty list for epoch {next}. It keeps one value per closed epoch instead of a growing list of every spent note."
                ),
                &format!("Close epoch {frozen}"),
                Some(&format!("Close epoch {frozen}")),
                &alike(
                    self.scenario,
                    &OBSERVERS,
                    &format!(
                        "sees that epoch {frozen} closed and its summary value, but nothing about any note."
                    ),
                ),
            ),
            roles: BTreeMap::new(),
            artifacts: vec![tx],
            observations: same_for_all(
                &evidence,
                [
                    (
                        Level::Visible,
                        "rolloverEpoch is sent by the operator, the pool owner, in the clear.",
                    ),
                    (Level::NotApplicable, NO_VALUE),
                    (Level::NotApplicable, NO_VALUE),
                    (Level::NotApplicable, NO_VALUE),
                    (Level::NotApplicable, NO_NOTE),
                    (Level::NotApplicable, NO_NOTE),
                ],
            ),
            wallets: BTreeMap::new(),
        };
        self.record(step).await;
    }

    pub async fn extend(
        &mut self,
        chain: &ChainUpdateArtifact,
        phantom: B256,
        frozen_root: B256,
    ) {
        let proof = self.chain_proof(chain);
        let state = Artifact::State(State {
            id: self.next_id(),
            label: "Frozen epoch 0 non-membership".into(),
            data: json!({
                "epoch": 0,
                "frozen_nullifier_root": hex(frozen_root),
                "phantom_nullifier": hex(phantom),
                "frozen_tree": "rebuilt by the wallet from public events; empty, since nothing was spent in epoch 0",
            }),
        });
        let evidence = [proof.id(), state.id()];
        let step = Step {
            actor: ALICE.id.into(),
            action: "prove".into(),
            title: "Alice's wallet extends her chain proof over frozen epoch 0: the phantom nullifier is absent under frozenNullifierRoots[0]"
                .into(),
            phase: Phase::Flow,
            plain: plain(
                "Alice's wallet shows her note was not spent in epoch 0",
                "The wallet adds a link to the chain proof showing that the note was not spent in the closed epoch 0. It rebuilds that epoch's list of spent notes from public data on her own machine, so no server learns which note it checked.",
                "Show unspent",
                Some("Show your note was not spent in epoch 0"),
                &alike(
                    self.scenario,
                    &OBSERVERS,
                    "sees nothing; the wallet rebuilds the epoch 0 list from public data and sends no request.",
                ),
            ),
            roles: BTreeMap::new(),
            artifacts: vec![proof, state],
            observations: same_for_all(
                &evidence,
                [(
                    Level::Hidden,
                    "The wallet rebuilds frozen epoch 0's nullifier tree from public events and proves on its own machine; it sends no query and publishes nothing.",
                ); 6],
            ),
            wallets: BTreeMap::new(),
        };
        self.record(step).await;
    }

    pub async fn spend(&mut self, spend: Spend<'_>) {
        let (kind, circuit, proof) = match &spend {
            Spend::Transfer { proof, .. } => (SpendKind::Transfer, "transfer", *proof),
            Spend::Withdraw { proof, .. } => (SpendKind::Withdraw, "withdraw", *proof),
        };
        let proof = self.proof(
            circuit,
            proof.proof.clone(),
            words(&proof.public_inputs),
            None,
        );
        let body = match &spend {
            Spend::Transfer {
                nullifiers,
                commitments,
                epoch_created,
                ..
            } => json!({
                "spend_proof": proof.id(),
                "nullifiers": nullifiers.map(hex),
                "output_commitments": commitments.map(hex),
                "epoch_created": epoch_created,
                "encrypted_notes": "two sealed output notes, which the relayer passes on in the call",
            }),
            Spend::Withdraw {
                nullifier,
                recipient,
                amount,
                epoch_created,
                ..
            } => json!({
                "spend_proof": proof.id(),
                "nullifier": hex(*nullifier),
                "recipient": address(*recipient),
                "amount": amount.to_string(),
                "epoch_created": epoch_created,
            }),
        };
        let message = Artifact::Message(Message {
            id: self.next_id(),
            channel: "wallet to relayer, off-chain".into(),
            from: ALICE.id.into(),
            to: "relayer".into(),
            body,
        });
        self.handed_off = Some(HandedOff {
            kind,
            proof: proof.id(),
            message: message.id(),
        });
        let evidence = [proof.id(), message.id()];
        let unpublished = row(&[message.id()], [(Level::Hidden, HANDED_OFF); 6]);
        let unseen = alike(
            self.scenario,
            &["public", "counterparty"],
            "sees nothing; the proof goes to the relayer off the chain.",
        );
        let (title, plain, relayer) = match kind {
            SpendKind::Transfer => (
                "Alice proves the transfer spend, which verifies her chain proof recursively, and hands it to the relayer",
                plain(
                    "Alice prepares a payment of 600 USDC to Bob",
                    "Her wallet proves that she owns an unspent note and that the payment adds up, without showing which note or how much. It passes the proof to a relayer, who submits it for her.",
                    "Prepare payment",
                    Some("Prove a payment of 600 USDC to Bob"),
                    &[unseen, vec![(
                        "relayer",
                        "The relayer learns that the request came from Alice's wallet and spends a note from epoch 0, so it can link the payment to her deposit. It can tell the payment is in USDC, the only token the pool lists, but not the amounts or who is paid.".to_string(),
                    )]]
                    .concat(),
                ),
                row(&evidence, relayer_transfer_cells()),
            ),
            SpendKind::Withdraw => (
                "Alice proves the withdraw spend, which verifies her chain proof recursively, and hands it to the relayer",
                plain(
                    "Alice prepares a 1,000 USDC payout to the payee",
                    "Her wallet proves that she owns an unspent note worth the payout, without showing which note. It passes the proof to a relayer, who submits it for her.",
                    "Prepare payout",
                    Some("Prove a payout of 1,000 USDC to the payee"),
                    &[unseen, vec![(
                        "relayer",
                        "The relayer learns the payee, the amount in USDC and that the request came from Alice's wallet. The note's epoch 0 stamp also links the payout to her deposit.".to_string(),
                    )]]
                    .concat(),
                ),
                row(
                    &evidence,
                    [
                        (Level::Visible, FROM_ALICE),
                        (
                            Level::Visible,
                            "The withdraw proof's recipient public input names the payee's address.",
                        ),
                        (
                            Level::Visible,
                            "The withdraw proof's amount public input carries the amount.",
                        ),
                        (
                            Level::Visible,
                            "The withdraw proof's token public input names the USDC contract.",
                        ),
                        (
                            Level::Inferable,
                            "epoch_created_in is 0, and epoch 0 holds one commitment, deposited from Alice's account with the same amount.",
                        ),
                        (
                            Level::Visible,
                            "The public input epoch_created_in names the note's creation epoch.",
                        ),
                    ],
                ),
            ),
        };
        let step = Step {
            actor: ALICE.id.into(),
            action: "prove".into(),
            title: title.into(),
            phase: Phase::Flow,
            plain,
            roles: self.counterparty(),
            artifacts: vec![proof, message],
            observations: observe(clone_row(&unpublished), unpublished, relayer),
            wallets: BTreeMap::new(),
        };
        self.record(step).await;
    }

    /// The relayer submits the handed-off spend. `insertion` is a newly made
    /// insertion proof, or `None` when the call replays one already recorded.
    pub async fn submit(
        &mut self,
        insertion: Option<&EvmProof>,
        outcome: Result<&TxReceipt, &OnChainError>,
        notes: &[SealedOutput<'_>],
    ) {
        let handed_off = self.handed_off.take().expect("a spend was handed off");
        let (method, package) = match handed_off.kind {
            SpendKind::Transfer => ("transfer", "insertion"),
            SpendKind::Withdraw => ("withdraw", "insertion_withdraw"),
        };
        let mut artifacts = Vec::new();
        let step = match outcome {
            Ok(receipt) => {
                let tx = self.confirmed(receipt, method).await;
                let tx_id = tx.id();
                let insertion = insertion.map(|p| {
                    self.proof(
                        package,
                        p.proof.clone(),
                        words(&p.public_inputs),
                        Some(tx_id),
                    )
                });
                self.verify(handed_off.proof, tx_id);
                let notes: Vec<_> = (0u32..)
                    .zip(notes)
                    .map(|(element, n)| {
                        self.note(n.recipient, tx_id, element, n.envelope)
                    })
                    .collect();
                let note_ids: Vec<u32> = notes.iter().map(Artifact::id).collect();
                artifacts.extend(insertion);
                artifacts.push(tx);
                artifacts.extend(notes);
                self.accepted(handed_off.kind, tx_id, handed_off.message, &note_ids)
            }
            Err(error) => {
                let insertion = insertion.map(|p| {
                    self.proof(package, p.proof.clone(), words(&p.public_inputs), None)
                });
                let tx_id = self.next_id();
                let revert = revert_name(error);
                let tx = Artifact::Tx(Tx {
                    id: tx_id,
                    chain_id: CHAIN_ID,
                    from: owned(self.accounts.relayer.as_slice()),
                    to: owned(self.pool.as_slice()),
                    method: method.into(),
                    outcome: TxOutcome::Rejected {
                        revert: revert.clone().into(),
                    },
                    events: Vec::new(),
                    input: None,
                });
                artifacts.extend(insertion);
                artifacts.push(tx);
                self.rejected(tx_id, handed_off.message, &revert)
            }
        };
        self.handed_off = Some(handed_off);
        self.record(Step { artifacts, ..step }).await;
    }

    /// Checks the trace as a consumer would. Under `--features trace` it then
    /// writes it; otherwise it fails if the words differ from the committed trace.
    pub fn finish(self) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("traces")
            .join(format!("{}.jsonl", self.scenario.file()));
        let mut header = self.header;
        header.terms = terms(&header, &self.steps);
        header.chapters = chapters(self.scenario, &self.steps);
        let mut recorder = Recorder::new(header);
        for step in self.steps {
            recorder.push(step);
        }
        if cfg!(feature = "trace") {
            recorder
                .finish(&path, open)
                .expect("the trace checks and writes");
        } else {
            recorder.check(open).expect("the trace checks");
            assert_same_words(&recorder, &path);
        }
    }

    fn accepted(
        &self,
        kind: SpendKind,
        tx: u32,
        message: u32,
        notes: &[u32],
    ) -> Step<'static> {
        match kind {
            SpendKind::Transfer => {
                let public = row(
                    &[tx],
                    [
                        (Level::Inferable, EPOCH_ZERO_SENDER),
                        (
                            Level::Hidden,
                            "The output owners sit inside the Poseidon commitments in the Transfer event, and each encrypted note opens only under its owner's viewing key.",
                        ),
                        (
                            Level::Hidden,
                            "The amounts sit inside the commitments and the encrypted notes.",
                        ),
                        (Level::Inferable, ONLY_USDC),
                        (Level::Inferable, EPOCH_ZERO_LINK),
                        (
                            Level::Visible,
                            "The call's epochCreated argument publishes each input's creation epoch: 0 for the spent note, 1 for the padding note.",
                        ),
                    ],
                );
                let bob_note = &notes[..1];
                let mut counterparty = clone_row(&public);
                counterparty.extend([
                    (
                        "sender".into(),
                        cell(
                            Level::Inferable,
                            "Bob's note names no sender, but epochCreated names epoch 0, whose only commitment is Alice's deposit.",
                            &[tx],
                        ),
                    ),
                    (
                        "recipient".into(),
                        cell(
                            Level::KeyGated,
                            "Bob's viewing key opens the first note, whose owner_pubkey is his.",
                            bob_note,
                        ),
                    ),
                    (
                        "amount".into(),
                        cell(
                            Level::KeyGated,
                            "The opened note carries his amount; the change note does not open under his key.",
                            bob_note,
                        ),
                    ),
                    (
                        "asset".into(),
                        cell(Level::KeyGated, "The opened note names the USDC contract.", bob_note),
                    ),
                ]);
                let mut relayer = clone_row(&public);
                relayer.insert(
                    "sender".into(),
                    cell(Level::Visible, FROM_ALICE, &[message]),
                );
                Step {
                    actor: "relayer".into(),
                    action: "transfer".into(),
                    title: "Relayer proves the k=2 insertion of Alice's nullifiers into the active tree and submits transfer with both proofs"
                        .into(),
                    phase: Phase::Flow,
                    plain: plain(
                        "Alice pays Bob 600 USDC inside the pool",
                        "The relayer adds a record-keeping proof that marks Alice's note as spent in this epoch's list, and the pool checks both proofs together. Bob gets a sealed note for 600 USDC, and Alice gets one for her 400 USDC change.",
                        "Pay",
                        Some("Submit Alice's payment to Bob"),
                        &[
                            (
                                "public",
                                "The public sees a payment inside the pool and that it spends a note from epoch 0, which in this run can only be Alice's deposit. It does not see the amounts or that Bob was paid.",
                            ),
                            (
                                "counterparty",
                                "Bob opens his note and sees 600 USDC. The note does not name Alice, but the epoch 0 link to her deposit is open to him as it is to the public.",
                            ),
                            (
                                "relayer",
                                "The relayer knows the payment is Alice's, since her wallet sent it the request. Like the public, it can tell the payment is in USDC and links to her deposit, but not the amounts or that Bob was paid.",
                            ),
                        ],
                    ),
                    roles: self.counterparty(),
                    artifacts: Vec::new(),
                    observations: observe(public, counterparty, relayer),
                    wallets: BTreeMap::new(),
                }
            }
            SpendKind::Withdraw => {
                let public = row(
                    &[tx],
                    [
                        (
                            Level::Inferable,
                            "The proofs hide the spender, but epochCreated names epoch 0, whose only commitment is Alice's deposit of the same amount.",
                        ),
                        (
                            Level::Visible,
                            "The Withdraw event names the payee's address.",
                        ),
                        (Level::Visible, "The Withdraw event carries the amount."),
                        (
                            Level::Visible,
                            "The Withdraw event names the USDC contract.",
                        ),
                        (
                            Level::Inferable,
                            "epochCreated names epoch 0, whose only commitment is Alice's deposit of the same amount, so this spend links back to it.",
                        ),
                        (
                            Level::Visible,
                            "The call's epochCreated argument publishes the note's creation epoch, 0.",
                        ),
                    ],
                );
                let mut relayer = clone_row(&public);
                relayer.insert(
                    "sender".into(),
                    cell(Level::Visible, FROM_ALICE, &[message]),
                );
                Step {
                    actor: "relayer".into(),
                    action: "withdraw".into(),
                    title: "Relayer proves the k=1 insertion of Alice's nullifier into the active tree and submits withdraw with both proofs"
                        .into(),
                    phase: Phase::Flow,
                    plain: plain(
                        "The payee receives 1,000 USDC from the pool",
                        "The relayer adds a record-keeping proof that marks Alice's note as spent in this epoch's list, and the pool checks both proofs before it pays out. The payout is public; the proof hides which note paid it.",
                        "Pay out",
                        Some("Submit Alice's payout to the payee"),
                        &[
                            (
                                "public",
                                "The public sees 1,000 USDC go to the payee. Because the pool holds a single note from epoch 0, it can tell that the money came from Alice's deposit.",
                            ),
                            (
                                "counterparty",
                                "The payee sees 1,000 USDC arrive in its account. Like the public, it can tell that the money came from Alice's deposit, because the pool holds a single note from epoch 0.",
                            ),
                            (
                                "relayer",
                                "The relayer sees the same public payout and knows it is Alice's, since her wallet sent it the request.",
                            ),
                        ],
                    ),
                    roles: self.counterparty(),
                    artifacts: Vec::new(),
                    observations: observe(clone_row(&public), public, relayer),
                    wallets: BTreeMap::new(),
                }
            }
        }
    }

    fn rejected(&self, tx: u32, message: u32, revert: &str) -> Step<'static> {
        let (title, plain_title, body, label, command) = match self.scenario {
            Scenario::ReplayedTransfer => (
                format!(
                    "The pool refuses the relayer's replayed transfer: the insertion verifier reverts with {revert}, because the pool feeds it activeNullifierRoot, which the first submission moved past the proof's pre_active_root"
                ),
                "A second submission of the payment is refused",
                "The relayer sends the same payment again. Its record-keeping proof was made against the list of spent notes as it stood before the first submission, so the pool refuses it and no money moves.",
                "Refused replay",
                "Send Alice's payment to Bob again",
            ),
            Scenario::StaleEpoch => (
                format!(
                    "The pool refuses the transfer proved at epoch 1: the spend verifier reverts with {revert}, because the pool feeds it current_epoch = 2 and the epoch-2 accumulator"
                ),
                "A payment proved before the epoch closed is refused",
                "Alice's proof shows her note unspent up to epoch 1, but the pool is now in epoch 2. The pool checks every spend proof against the current epoch, so it refuses this one and no money moves.",
                "Refused payment",
                "Submit Alice's payment after epoch 1 has closed",
            ),
            Scenario::MismatchedInsertion => (
                format!(
                    "The pool refuses transfer with an insertion proof over a different nullifier list: the insertion verifier reverts with {revert}, because the pool feeds both verifiers the one nullifier list in the call"
                ),
                "The relayer cannot record a different spend",
                "The relayer pairs Alice's proof with a record-keeping proof that marks a different note as spent. The pool checks both proofs against the one list in the call, so the pair fails and no money moves.",
                "Refused record",
                "Submit Alice's payment with a record of a different note",
            ),
            Scenario::Transfer | Scenario::Withdraw => {
                panic!("{revert}: the golden path refuses nothing")
            }
        };
        let why = match self.scenario {
            Scenario::ReplayedTransfer => REPLAY_REFUSED,
            _ => REFUSED,
        };
        let unseen = row(&[tx], [(Level::Hidden, why); 6]);
        let relayer = row(&[tx, message], relayer_transfer_cells());
        Step {
            actor: "relayer".into(),
            action: "reject".into(),
            title: title.into(),
            phase: Phase::Flow,
            plain: plain(
                plain_title,
                body,
                label,
                Some(command),
                &[
                    alike(
                        self.scenario,
                        &["public", "counterparty"],
                        "sees nothing: the relayer checks the call before it sends it and never sends this one.",
                    ),
                    vec![(
                        "relayer",
                        "The relayer sees the pool refuse the call. It knows the payment came from Alice's wallet, links to her deposit through its epoch 0 note and is in USDC, but not the amounts or who is paid.".to_string(),
                    )],
                ]
                .concat(),
            ),
            roles: self.counterparty(),
            artifacts: Vec::new(),
            observations: observe(clone_row(&unseen), unseen, relayer),
            wallets: BTreeMap::new(),
        }
    }

    fn counterparty(&self) -> BTreeMap<Str<'static>, Str<'static>> {
        let persona = if self.scenario.pays_bob() {
            BOB.id
        } else {
            "payee"
        };
        BTreeMap::from([("counterparty".into(), persona.into())])
    }

    /// Fills each confirmed transaction's calldata and every persona's balances,
    /// then keeps the step.
    async fn record(&mut self, mut step: Step<'static>) {
        step.wallets = self.wallets(&step.artifacts).await;
        self.steps.push(step);
    }

    async fn confirmed(
        &mut self,
        receipt: &TxReceipt,
        method: &'static str,
    ) -> Artifact<'static> {
        assert!(receipt.success, "{method} reverted");
        let full: TransactionReceipt = self
            .provider
            .get_transaction_receipt(receipt.tx_hash)
            .await
            .expect("eth_getTransactionReceipt")
            .expect("a mined receipt");
        let sent = self
            .provider
            .get_transaction_by_hash(receipt.tx_hash)
            .await
            .expect("eth_getTransactionByHash")
            .expect("a mined transaction");
        let events = self.events(&full);
        Artifact::Tx(Tx {
            id: self.next_id(),
            chain_id: CHAIN_ID,
            from: owned(full.from.as_slice()),
            to: owned(full.to.expect("a call, not a deployment").as_slice()),
            method: method.into(),
            outcome: TxOutcome::Confirmed {
                hash: owned(receipt.tx_hash.as_slice()),
                block_number: receipt.block_number,
                gas_used: receipt.gas_used,
            },
            events,
            input: Some(owned(sent.input())),
        })
    }

    fn proof(
        &mut self,
        circuit: &'static str,
        bytes: Vec<u8>,
        public_inputs: Vec<Hex<'static>>,
        verified_by: Option<u32>,
    ) -> Artifact<'static> {
        Artifact::Proof(Proof {
            id: self.next_id(),
            system: "ultrahonk".into(),
            circuit: circuit.into(),
            public_inputs,
            bytes: bytes.into(),
            precomputed: false,
            verified_by,
        })
    }

    /// A chain-update proof. It is a private input of the spend proof, which
    /// verifies it recursively, so no transaction carries it.
    fn chain_proof(&mut self, chain: &ChainUpdateArtifact) -> Artifact<'static> {
        let field = |decimal: &String| {
            U256::from_str_radix(decimal, 10)
                .expect("a field element")
                .to_be_bytes::<32>()
        };
        let bytes = chain.proof.iter().flat_map(field).collect();
        let public_inputs = chain
            .public_inputs
            .iter()
            .map(|d| field(d).to_vec().into())
            .collect();
        self.proof("chain_update", bytes, public_inputs, None)
    }

    /// Points `proof` at the transaction that verified it, wherever it was recorded.
    fn verify(&mut self, proof: u32, tx: u32) {
        let found = self
            .steps
            .iter_mut()
            .flat_map(|step| &mut step.artifacts)
            .find_map(|artifact| match artifact {
                Artifact::Proof(p) if p.id == proof => Some(p),
                _ => None,
            })
            .expect("the handed-off proof is recorded");
        found.verified_by = Some(tx);
    }

    fn note(
        &mut self,
        recipient: &Shielded,
        carried_by: u32,
        element: u32,
        envelope: &[u8],
    ) -> Artifact<'static> {
        Artifact::Note(Note {
            id: self.next_id(),
            label: format!("Note to {}", recipient.label).into(),
            recipient: recipient.id.into(),
            carried_by,
            element,
            sealed: Some(Sealed {
                domain: DOMAIN.into(),
                layout: LAYOUT.into(),
                key: VIEWING.into(),
                aad: Vec::new().into(),
                ciphertext: owned(envelope),
                slot: None,
                context: None,
            }),
            opened: None,
        })
    }

    /// A shielded persona holds every note addressed to it for which the pool has
    /// published no nullifier in any epoch since the note's creation.
    async fn wallets(
        &self,
        current: &[Artifact<'static>],
    ) -> BTreeMap<Str<'static>, Vec<Balance<'static>>> {
        let pool = IPool::new(self.pool, &self.provider);
        let token = IToken::new(self.token, &self.provider);
        let epoch = pool.currentEpoch().call().await.expect("currentEpoch");
        let notes: Vec<&Note<'static>> = self
            .steps
            .iter()
            .flat_map(|step| &step.artifacts)
            .chain(current)
            .filter_map(|artifact| match artifact {
                Artifact::Note(note) => Some(note),
                _ => None,
            })
            .collect();
        let shielded = |persona: &Shielded| {
            let viewing_key = persona.viewing_key();
            let spending_key = persona.spending_key();
            let mut amount = U256::ZERO;
            let mut held = Vec::new();
            for note in notes.iter().filter(|n| &*n.recipient == persona.id) {
                let sealed = note.sealed.as_ref().expect("notes are sealed");
                let opened = decrypt_note(
                    &EncryptedNote::new(sealed.ciphertext.to_vec()),
                    &viewing_key,
                )
                .expect("a note opens under its recipient's viewing key");
                let spent = (opened.epoch_created.0..=epoch).any(|e| {
                    self.spent
                        .contains(&opened.nullifier(&spending_key, Epoch(e)).0)
                });
                if !spent {
                    amount += opened.amount;
                    held.push(note.id);
                }
            }
            Balance {
                asset: ASSET.into(),
                kind: BalanceKind::Confidential,
                amount: amount.to_string().into(),
                notes: held,
            }
        };
        let mut public = Vec::new();
        for address in [
            self.accounts.alice,
            self.accounts.operator,
            self.accounts.relayer,
            self.accounts.payee,
        ] {
            let balance = token.balanceOf(address).call().await.expect("balanceOf");
            public.push(Balance {
                asset: ASSET.into(),
                kind: BalanceKind::Public,
                amount: balance.to_string().into(),
                notes: Vec::new(),
            });
        }
        let [alice, operator, relayer, payee] = public.try_into().expect("four accounts");

        let mut wallets = BTreeMap::from([
            (ALICE.id.into(), vec![shielded(&ALICE), alice]),
            ("operator".into(), vec![operator]),
            ("relayer".into(), vec![relayer]),
        ]);
        if self.scenario.pays_bob() {
            wallets.insert(BOB.id.into(), vec![shielded(&BOB)]);
        } else {
            wallets.insert("payee".into(), vec![payee]);
        }
        wallets
    }

    /// The receipt's logs, decoded for the events a demo shows. The encrypted note
    /// bytes are left out: the note artifacts carry them one by one. Also notes
    /// every published nullifier, which the wallets read as spent.
    fn events(&mut self, receipt: &TransactionReceipt) -> Vec<Event<'static>> {
        let mut events = Vec::new();
        for log in receipt.inner.logs() {
            let (name, args): (&str, Vec<(&str, String)>) =
                if let Ok(e) = log.log_decode::<IPool::Deposit>() {
                    let e = e.inner.data;
                    (
                        "Deposit",
                        vec![
                            ("commitment", hex(e.commitment)),
                            ("token", address(e.token)),
                            ("amount", e.amount.to_string()),
                        ],
                    )
                } else if let Ok(e) = log.log_decode::<IPool::Transfer>() {
                    let e = e.inner.data;
                    self.spent.extend([e.nullifier1, e.nullifier2]);
                    (
                        "Transfer",
                        vec![
                            ("nullifier1", hex(e.nullifier1)),
                            ("nullifier2", hex(e.nullifier2)),
                            ("commitment1", hex(e.commitment1)),
                            ("commitment2", hex(e.commitment2)),
                        ],
                    )
                } else if let Ok(e) = log.log_decode::<IPool::Withdraw>() {
                    let e = e.inner.data;
                    self.spent.push(e.nullifier);
                    (
                        "Withdraw",
                        vec![
                            ("nullifier", hex(e.nullifier)),
                            ("recipient", address(e.recipient)),
                            ("token", address(e.token)),
                            ("amount", e.amount.to_string()),
                        ],
                    )
                } else if let Ok(e) = log.log_decode::<IPool::EpochRollover>() {
                    let e = e.inner.data;
                    (
                        "EpochRollover",
                        vec![("epoch", e.epoch.to_string()), ("root", hex(e.root))],
                    )
                } else if let Ok(e) = log.log_decode::<IPool::TokenAdded>() {
                    ("TokenAdded", vec![("token", address(e.inner.data.token))])
                } else if let Ok(e) = log.log_decode::<IToken::Transfer>() {
                    let e = e.inner.data;
                    (
                        "ERC20.Transfer",
                        vec![
                            ("from", address(e.from)),
                            ("to", address(e.to)),
                            ("value", e.value.to_string()),
                        ],
                    )
                } else if let Ok(e) = log.log_decode::<IToken::Approval>() {
                    let e = e.inner.data;
                    (
                        "ERC20.Approval",
                        vec![
                            ("owner", address(e.owner)),
                            ("spender", address(e.spender)),
                            ("value", e.value.to_string()),
                        ],
                    )
                } else {
                    continue;
                };
            events.push(Event {
                name: name.to_string().into(),
                args: args
                    .into_iter()
                    .map(|(k, v)| (k.to_string().into(), v.into()))
                    .collect(),
            });
        }
        events
    }
}

/// What the relayer knows of a handed-off transfer: everything the public will see,
/// plus who sent it.
fn relayer_transfer_cells() -> Cells {
    [
        (Level::Visible, FROM_ALICE),
        (
            Level::Hidden,
            "The output owners sit inside the output commitments, the only output data among the public inputs.",
        ),
        (
            Level::Hidden,
            "The spend proof's public inputs carry no amount.",
        ),
        (
            Level::Inferable,
            "The public inputs carry no token, but the pool lists only USDC in this run.",
        ),
        (
            Level::Inferable,
            "epoch_created_in_0 is 0, and epoch 0 holds one commitment, deposited from Alice's account.",
        ),
        (
            Level::Visible,
            "The public inputs epoch_created_in_0 and epoch_created_in_1 name each input's creation epoch.",
        ),
    ]
}

/// The custom error a refused call reverted with. The bb verifiers revert on a
/// proof that fails rather than return false, so their errors surface through the
/// pool before its own `InvalidProof()` can.
pub fn revert_name(error: &OnChainError) -> String {
    let text = error.to_string();
    [
        (
            IHonkVerifier::SumcheckFailed::SELECTOR,
            IHonkVerifier::SumcheckFailed::SIGNATURE,
        ),
        (
            IHonkVerifier::ShpleminiFailed::SELECTOR,
            IHonkVerifier::ShpleminiFailed::SIGNATURE,
        ),
        (
            IPool::InvalidProof::SELECTOR,
            IPool::InvalidProof::SIGNATURE,
        ),
    ]
    .into_iter()
    .find(|(selector, _)| text.contains(&::hex::encode(selector)))
    .map_or(text.clone(), |(_, signature)| signature.to_string())
}

/// 32-byte words of a bb `public_inputs` file.
fn words(bytes: &[u8]) -> Vec<Hex<'static>> {
    assert_eq!(bytes.len() % 32, 0, "public inputs are 32-byte words");
    bytes.chunks_exact(32).map(owned).collect()
}

fn owned(bytes: &[u8]) -> Hex<'static> {
    bytes.to_vec().into()
}

fn hex(word: B256) -> String {
    Hex::from(word.as_slice()).to_string()
}

fn address(address: Address) -> String {
    Hex::from(address.as_slice()).to_string()
}

/// `Cell` is not `Clone`, so rows that start alike are copied cell by cell.
fn clone_row(row: &Row) -> Row {
    row.iter()
        .map(|(field, c)| (field.to_string().into(), cell(c.level, &c.why, &c.evidence)))
        .collect()
}

fn cell(level: Level, why: &str, evidence: &[u32]) -> Cell<'static> {
    Cell {
        level,
        why: why.to_string().into(),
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

fn observe(public: Row, counterparty: Row, relayer: Row) -> Observations {
    OBSERVERS
        .into_iter()
        .map(Str::from)
        .zip([public, counterparty, relayer])
        .collect()
}

/// Every observer learns the same: what the chain shows.
fn same_for_all(evidence: &[u32], cells: Cells) -> Observations {
    observe(
        row(evidence, cells),
        row(evidence, cells),
        row(evidence, cells),
    )
}

/// A step's copy for a reader who does not know the protocol (SPEC Section 5.7).
fn plain<S: AsRef<str>>(
    title: &str,
    body: &str,
    label: &str,
    command: Option<&str>,
    sees: &[(&str, S)],
) -> Option<Plain<'static>> {
    Some(Plain {
        title: title.to_string().into(),
        body: body.to_string().into(),
        label: Some(label.to_string().into()),
        command: command.map(|c| c.to_string().into()),
        sees: sees
            .iter()
            .map(|(observer, sentence)| {
                (
                    observer.to_string().into(),
                    sentence.as_ref().to_string().into(),
                )
            })
            .collect(),
    })
}

/// One `sees` sentence per observer: each names its subject, then says `rest`.
fn alike(
    scenario: Scenario,
    observers: &[&'static str],
    rest: &str,
) -> Vec<(&'static str, String)> {
    observers
        .iter()
        .map(|&observer| {
            let subject = match observer {
                "public" => "The public",
                "counterparty" => scenario.subject(),
                _ => "The relayer",
            };
            (observer, format!("{subject} {rest}"))
        })
        .collect()
}

/// The words a re-record would change: titles, the summary, the simplifications,
/// the terms, each step's phase and plain copy, and every cell.
fn words_of(header: &Header<'_>, steps: &[Step<'_>]) -> Vec<String> {
    let mut words = vec![header.title.to_string(), header.summary.to_string()];
    words.extend(header.simplifications.iter().map(ToString::to_string));
    words.extend(
        header
            .terms
            .iter()
            .map(|t| format!("{}: {}", t.term, t.means)),
    );
    words.extend(header.chapters.iter().map(|c| {
        format!(
            "{} {:?}: {} | {} | {}",
            c.id, c.steps, c.title, c.preview, c.recap
        )
    }));
    for step in steps {
        words.push(step.title.to_string());
        words.push(format!("{:?}", step.phase));
        if let Some(plain) = &step.plain {
            words.push(plain.title.to_string());
            words.push(plain.body.to_string());
            words.push(format!("{:?} {:?}", plain.label, plain.command));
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

/// Fails when this file no longer says what the committed trace says.
fn assert_same_words(recorder: &Recorder<'_>, path: &Path) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let committed = trace_recorder::parse(&text).expect("the committed trace parses");
    assert_eq!(
        words_of(recorder.header(), recorder.steps()),
        words_of(&committed.header, &committed.steps),
        "{} is stale: re-record it with --features trace",
        path.display()
    );
}

/// Protocol words the plain copy may keep. The header declares those its copy uses.
const TERMS: [(&str, &str); 9] = [
    (
        "proof",
        "Short cryptographic evidence that a statement about the pool's data holds, which the pool checks before it acts. A wallet's proofs keep the account holder's data secret.",
    ),
    (
        "pool",
        "The contract that holds the USDC of every account holder who moved money in, and tracks each holder's share as sealed notes.",
    ),
    (
        "note",
        "One private balance in the pool, stored on the chain in sealed form. Only the holder of the matching viewing key can read it.",
    ),
    (
        "viewing key",
        "A read-only key: its holder can read the notes addressed to them but cannot spend them.",
    ),
    (
        "epoch",
        "A period of the pool's life. When the operator closes one, the pool keeps a single summary value of the notes spent in it.",
    ),
    (
        "chain proof",
        "A proof that a wallet keeps for each of its notes, extended once per closed epoch, which shows that the note was not spent in any closed epoch.",
    ),
    (
        "relayer",
        "A service that submits payments for account holders and records which notes they spent, without any power to spend them.",
    ),
    (
        "record-keeping proof",
        "The relayer's proof that it added a payment's spent notes to the current epoch's list. It holds no secret of the account holder, and it hides nothing, since the list is public.",
    ),
    (
        "USDC",
        "A mock of the USDC stablecoin deployed for this run, with 6 decimal places, that any account can mint.",
    ),
];

/// Deposit, close epoch 0, then the scenario's spend: the first two flow steps,
/// the next two, and the rest.
fn chapters(scenario: Scenario, steps: &[Step<'_>]) -> Vec<Chapter<'static>> {
    let flow: Vec<usize> = (0..steps.len())
        .filter(|&i| !matches!(steps[i].phase, Phase::Setup))
        .collect();
    let (id, title, preview, recap) = match scenario {
        Scenario::Transfer => (
            "pay",
            "Pay Bob",
            "Alice pays Bob 600 USDC through a relayer.",
            "Bob holds a note for 600 USDC and Alice one for her 400 USDC change. The public saw a payment but not the amounts or who was paid, and in this run it can link the payment to Alice's deposit.",
        ),
        Scenario::Withdraw => (
            "pay-out",
            "Pay out",
            "Alice pays out her full 1,000 USDC to a payee's public account through a relayer.",
            "The payee received 1,000 USDC in public. The proof hides which note paid, but with a single note from epoch 0 in the pool, the public can link the payout to Alice's deposit.",
        ),
        Scenario::ReplayedTransfer => (
            "pay-and-replay",
            "Pay, then replay",
            "Alice pays Bob 600 USDC through a relayer, and the relayer then sends the same payment a second time.",
            "The first payment went through and the second was refused, so the note was spent once. The relayer never sent the refused call, so the public did not see the attempt.",
        ),
        Scenario::StaleEpoch => (
            "late-payment",
            "Late payment",
            "Alice proves a payment of 600 USDC to Bob, but the operator closes epoch 1 before the relayer submits it.",
            "The pool refused the payment, because Alice's proof covered her note only up to epoch 1. The relayer never sent the call, so the public and Bob never saw the payment.",
        ),
        Scenario::MismatchedInsertion => (
            "mismatched-record",
            "Mismatched record",
            "Alice proves a payment of 600 USDC to Bob, and the relayer pairs it with a record-keeping proof for a different note.",
            "The pool refused the pair, so a relayer cannot leave Alice's note off the list of spent notes. The relayer never sent the call, so the public and Bob saw nothing.",
        ),
    };
    [
        (
            "deposit",
            "Deposit",
            "Alice moves 1,000 USDC from her public account into the pool.",
            "Alice now holds a sealed note for 1,000 USDC and the first link of its chain proof. The public saw her deposit and its amount, but not who owns the note.",
            &flow[..2],
        ),
        (
            "close-epoch",
            "Close epoch 0",
            "The operator closes epoch 0, and Alice's wallet shows that her note was not spent in it.",
            "The pool keeps one summary value for epoch 0. Alice's wallet extended her chain proof on her own machine, so no one saw which note it checked.",
            &flow[2..4],
        ),
        (id, title, preview, recap, &flow[4..]),
    ]
    .map(|(id, title, preview, recap, steps)| Chapter {
        id: id.into(),
        title: title.into(),
        preview: preview.into(),
        recap: recap.into(),
        steps: steps.to_vec(),
    })
    .into()
}

/// The terms the header's and the steps' plain copy uses.
fn terms(header: &Header<'_>, steps: &[Step<'_>]) -> Vec<Term<'static>> {
    let mut copy = format!("{} {}", header.title, header.summary);
    for plain in steps.iter().filter_map(|step| step.plain.as_ref()) {
        copy.push_str(&format!(" {} {}", plain.title, plain.body));
        plain
            .sees
            .values()
            .for_each(|sentence| copy.push_str(&format!(" {sentence}")));
    }
    let copy = copy.to_lowercase();
    TERMS
        .iter()
        .filter(|(term, _)| copy.contains(&term.to_lowercase()))
        .map(|(term, means)| Term {
            term: (*term).into(),
            means: (*means).into(),
        })
        .collect()
}

fn header(scenario: Scenario, token: Address, accounts: &Accounts) -> Header<'static> {
    let shielded =
        |persona: &Shielded, role: &'static str, address: Option<Address>| Persona {
            id: persona.id.into(),
            label: persona.label.into(),
            role: role.into(),
            address: address.map(|a| owned(a.as_slice())),
            owner_pubkey: Some(owned(persona.owner().0.as_slice())),
            keys: vec![Key {
                id: VIEWING.into(),
                secret: persona.viewing.to_vec().into(),
                opens: format!("notes addressed to {}", persona.label).into(),
            }],
        };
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
        shielded(
            &ALICE,
            "account holder with a public account and a shielded wallet",
            Some(accounts.alice),
        ),
        account(
            "operator",
            "Operator",
            "deployer, pool owner, token lister, funder of Alice's account and closer of each epoch in this run",
            accounts.operator,
        ),
        account(
            "relayer",
            "Relayer",
            "submits each spend and proves the insertion of its nullifiers into the active tree",
            accounts.relayer,
        ),
    ];
    if scenario.pays_bob() {
        personas.insert(
            1,
            shielded(&BOB, "account holder with a shielded wallet", None),
        );
    } else {
        personas.push(account(
            "payee",
            "Payee",
            "public account that receives Alice's payout",
            accounts.payee,
        ));
    }

    let mut simplifications = vec![
        "One operator account deploys the contracts, owns the pool, lists USDC, funds Alice and closes each epoch. The SPEC names a decentralised trigger for closing epochs as the production path.",
        "Epochs close when the test calls rolloverEpoch, not on the monthly cadence the SPEC targets.",
        "The deposit circuit does not check a KYC attestation. The parent shielded-pool PoC enforces that check, and this extension leaves the flow unchanged.",
        "The wallet reads its note's commitment-tree path and the pool's roots over plain RPC from the local node. The SPEC's PIR read of the path and light-client check of the roots are not exercised, and with one note in the tree the path is empty.",
        "The wallet rebuilds each frozen epoch's nullifier tree from public data on its own, the SPEC's static-file mode, so no state-replica server takes part.",
        "The relayer builds its insertion witnesses from a nullifier tree it rebuilds in the test, not from a state-replica service.",
        "The pool holds only this run's notes, so each spend's public creation epoch points to a single deposit.",
        "No proof input commits to the encrypted notes a deposit or transfer carries, so whoever submits the call could replace them with other bytes. The relayer in this run passes them on unchanged.",
        "The asset is a mock USDC that any account can mint.",
        "The chain is a local Anvil node with contracts deployed fresh for this run.",
    ];
    if scenario.refuses() {
        simplifications.push(
            "The relayer simulates each call before it broadcasts it, and does not broadcast a call that the pool refuses.",
        );
    }

    Header {
        schema: trace_recorder::SCHEMA_VERSION,
        poc: "pocs/private-payment/shielded-pool-extension".into(),
        scenario: scenario.file().into(),
        title: scenario.title().into(),
        summary: scenario.summary().into(),
        simplifications: simplifications.into_iter().map(Str::from).collect(),
        mock_proofs: false,
        source: "tests/integration.rs".into(),
        map: MapRefs {
            use_case: "private-stablecoins".into(),
            approach: "approach-private-payments".into(),
            patterns: [
                "pattern-shielding",
                "pattern-private-stablecoin-shielded-payments",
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
            symbol: "USDC".into(),
            decimals: 6,
            chain_id: CHAIN_ID,
            address: owned(token.as_slice()),
        }],
        personas,
        observers: [
            ("public", ObserverRole::Public, "The public"),
            ("counterparty", ObserverRole::Counterparty, "Counterparty"),
            ("relayer", ObserverRole::Operator, "Relayer"),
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
        actions: [("fund", "List and fund"), ("rollover", "Close an epoch")]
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
        note_layouts: vec![NoteLayout {
            id: LAYOUT.into(),
            label: "Note (token, amount, owner_pubkey, salt, epoch_created)".into(),
            codec: Codec::Json,
        }],
        terms: Vec::new(),
        chapters: Vec::new(),
    }
}

/// Each circuit's public inputs, in `main` declaration order.
fn circuits() -> Vec<CircuitDef<'static>> {
    let insertion = ["pre_active_root", "post_active_root", "pre_leaf_count"];
    [
        (
            "deposit",
            vec!["commitment", "token", "amount", "current_epoch_at_deposit"],
        ),
        (
            "chain_update",
            vec![
                "commitment",
                "epoch_created",
                "epoch_validated_through",
                "accumulator",
                "fixed_vk_hash",
            ],
        ),
        (
            "transfer",
            vec![
                "nullifier_active_0",
                "nullifier_active_1",
                "commitment_out_0",
                "commitment_out_1",
                "commitment_root",
                "current_epoch",
                "chain_vk_hash",
                "epoch_created_in_0",
                "epoch_created_in_1",
                "chain_accumulator_in_0",
                "chain_accumulator_in_1",
            ],
        ),
        (
            "withdraw",
            vec![
                "nullifier_active",
                "token",
                "amount",
                "recipient",
                "commitment_root",
                "current_epoch",
                "chain_vk_hash",
                "epoch_created_in",
                "chain_accumulator_in",
            ],
        ),
        (
            "insertion",
            [&insertion[..], &["nullifier_0", "nullifier_1"]].concat(),
        ),
        (
            "insertion_withdraw",
            [&insertion[..], &["nullifier_0"]].concat(),
        ),
    ]
    .into_iter()
    .map(|(id, names)| CircuitDef {
        id: id.into(),
        public_inputs: names.into_iter().map(Str::from).collect(),
    })
    .collect()
}
