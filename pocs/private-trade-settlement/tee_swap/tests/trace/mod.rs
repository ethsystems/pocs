//! Demo traces in `crates/trace-recorder/SPEC.md` form, built from the `Event` log that
//! `src/bin/e2e.rs` appends to at each protocol act. Every run builds and checks its
//! trace; only `--features trace` writes it to `traces/<scenario>.jsonl`.

use std::{
    collections::BTreeMap,
    path::Path,
};

use alloy::{
    consensus::Transaction as _,
    primitives::B256,
    providers::{
        DynProvider,
        Provider,
    },
    rpc::types::TransactionReceipt,
    signers::local::PrivateKeySigner,
};
use serde_json::{
    Value,
    json,
};
use tee_swap::{
    adapters::abi::{
        IPrivateUTXO,
        ITeeLock,
    },
    crypto::{
        poseidon::{
            bind_enc,
            bind_r,
        },
        stealth::grumpkin_scalar_to_b256,
    },
    domain::{
        note::Note,
        swap::SwapAnnouncement,
    },
    ports::{
        TransferProof,
        TransferPublicInputs,
        TransferWitness,
        TxReceipt,
    },
};
use trace_recorder::{
    ActionDef,
    Artifact,
    Asset,
    Balance,
    BalanceKind,
    Cell,
    Chain,
    CircuitDef,
    Event as TxEvent,
    Field,
    Header,
    Hex,
    Key,
    Level,
    MapRefs,
    Message,
    Note as NoteArtifact,
    NoteDomain,
    Observer,
    ObserverRole,
    Opened,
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

use crate::e2e::{
    ANVIL_KEY_0,
    CHAIN_ID_A,
    CHAIN_ID_B,
    E2eHarness,
    Event,
    Party,
    VALUE_A,
    VALUE_B,
};

const PUBLIC: &str = "public";
const COUNTERPARTY: &str = "counterparty";
/// The TEE is both a persona and an observer.
const TEE: &str = "tee";
const DEPLOYER: &str = "deployer";
const META_KEY: &str = "meta";
const CIRCUIT: &str = "transfer";
const RA_TLS: &str = "RA-TLS to the TEE (mock attestation)";
const SHARED_SENDER: &str = "the transaction comes from the one account that sends every call in this run; a party sending from its own account would be visible here";

/// What one party brings to the swap: its leg.
struct Side {
    id: &'static str,
    label: &'static str,
    asset: &'static str,
    symbol: &'static str,
    value: u64,
    chain_id: u64,
    chain: &'static str,
    /// Possessive pronoun, so copy does not repeat the name.
    their: &'static str,
    /// Object pronoun.
    them: &'static str,
    /// Subject pronoun.
    they: &'static str,
}

impl Side {
    /// The value as copy writes it, with thousands separators.
    fn amount(&self) -> String {
        let digits = self.value.to_string();
        let mut out = String::new();
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
                out.push(',');
            }
            out.push(c);
        }
        out
    }
}

const fn side(party: Party) -> Side {
    match party {
        Party::Alice => Side {
            id: "alice",
            label: "Alice",
            asset: "usd",
            symbol: "USD",
            value: VALUE_A,
            chain_id: CHAIN_ID_A,
            chain: "chain A",
            their: "her",
            them: "her",
            they: "she",
        },
        Party::Bob => Side {
            id: "bob",
            label: "Bob",
            asset: "bond",
            symbol: "BOND",
            value: VALUE_B,
            chain_id: CHAIN_ID_B,
            chain: "chain B",
            their: "his",
            them: "him",
            they: "he",
        },
    }
}

const fn other(party: Party) -> Party {
    match party {
        Party::Alice => Party::Bob,
        Party::Bob => Party::Alice,
    }
}

const PARTIES: [Party; 2] = [Party::Alice, Party::Bob];

#[derive(Default)]
struct PerParty<T> {
    alice: T,
    bob: T,
}

impl<T> PerParty<T> {
    const fn get(&self, party: Party) -> &T {
        match party {
            Party::Alice => &self.alice,
            Party::Bob => &self.bob,
        }
    }

    const fn get_mut(&mut self, party: Party) -> &mut T {
        match party {
            Party::Alice => &mut self.alice,
            Party::Bob => &mut self.bob,
        }
    }
}

/// What a party can spend now, or take back alone after the deadline.
#[derive(Clone, Copy, Default)]
struct Holding {
    amount: u64,
    /// The recorded note that backs `amount`, while there is one.
    note: Option<u32>,
}

/// A party's holdings of each leg's asset, USD (Alice's leg) and BOND (Bob's).
#[derive(Default)]
struct Wallet {
    usd: Holding,
    bond: Holding,
}

impl Wallet {
    const fn leg(&self, leg: Party) -> &Holding {
        match leg {
            Party::Alice => &self.usd,
            Party::Bob => &self.bond,
        }
    }

    const fn leg_mut(&mut self, leg: Party) -> &mut Holding {
        match leg {
            Party::Alice => &mut self.usd,
            Party::Bob => &mut self.bond,
        }
    }
}

/// A party's lock, which later steps cite and check against.
struct Lock {
    tx: u32,
    note: Note,
    inputs: TransferPublicInputs,
}

/// A transaction that spent a note, by its nullifier.
struct Spend {
    tx: u32,
    nullifier: B256,
}

/// One observer's cells.
struct Row {
    sender: Cell<'static>,
    recipient: Cell<'static>,
    amount: Cell<'static>,
    asset: Cell<'static>,
    linkage: Cell<'static>,
}

impl Row {
    fn all(level: Level, why: &str, evidence: &[u32]) -> Self {
        Self {
            sender: cell(level, why, evidence),
            recipient: cell(level, why, evidence),
            amount: cell(level, why, evidence),
            asset: cell(level, why, evidence),
            linkage: cell(level, why, evidence),
        }
    }

    fn into_cells(self) -> BTreeMap<Str<'static>, Cell<'static>> {
        [
            ("sender", self.sender),
            ("recipient", self.recipient),
            ("amount", self.amount),
            ("asset", self.asset),
            ("linkage", self.linkage),
        ]
        .into_iter()
        .map(|(field, cell)| (field.into(), cell))
        .collect()
    }
}

/// Every observer's row in one step.
struct View {
    public: Row,
    counterparty: Row,
    tee: Row,
}

impl View {
    /// Every observer learns the same thing.
    fn same(row: impl Fn() -> Row) -> Self {
        Self {
            public: row(),
            counterparty: row(),
            tee: row(),
        }
    }

    fn into_observations(
        self,
    ) -> BTreeMap<Str<'static>, BTreeMap<Str<'static>, Cell<'static>>> {
        BTreeMap::from([
            (PUBLIC.into(), self.public.into_cells()),
            (COUNTERPARTY.into(), self.counterparty.into_cells()),
            (TEE.into(), self.tee.into_cells()),
        ])
    }
}

struct Recording<'h> {
    recorder: Recorder<'static>,
    harness: &'h E2eHarness,
    wallets: PerParty<Wallet>,
    locks: PerParty<Option<Lock>>,
    submissions: PerParty<Option<u32>>,
    /// Each party's claim of the other side's lock.
    claims: PerParty<Option<Spend>>,
    /// The TEE's reply to the second submission, which it sends once it has announced.
    verified_reply: Option<Value>,
}

/// Builds the scenario's trace from the harness log and checks it. Under `--features
/// trace` it then writes it; otherwise it fails if the words differ from the committed
/// trace, which is then stale.
pub async fn finish(
    scenario: &'static str,
    title: &'static str,
    summary: &'static str,
    harness: &E2eHarness,
) {
    let mut recording = Recording {
        recorder: Recorder::new(header(scenario, title, summary, harness)),
        harness,
        wallets: PerParty::default(),
        locks: PerParty::default(),
        submissions: PerParty::default(),
        claims: PerParty::default(),
        verified_reply: None,
    };
    for event in &harness.log {
        recording.record(event).await;
    }
    let recorder = recording.recorder;
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("traces")
        .join(format!("{scenario}.jsonl"));
    tokio::task::spawn_blocking(move || {
        if cfg!(feature = "trace") {
            recorder
                .finish(&path, open)
                .expect("the trace checks and writes");
        } else {
            recorder.check(open).expect("the trace checks");
            assert_same_words(&recorder, &path);
        }
    })
    .await
    .expect("the trace writer does not panic");
}

impl Recording<'_> {
    async fn record(&mut self, event: &Event) {
        let step = match event {
            // The header's simplifications say the clocks jumped; no one acts.
            Event::DeadlinePassed => return,
            Event::Funded {
                party,
                note,
                receipt,
            } => self.funded(*party, note, receipt).await,
            Event::Attested(report) => self.attested(report),
            Event::Locked {
                party,
                note,
                proof,
                receipt,
            } => self.locked(*party, note, proof, receipt).await,
            Event::Submitted {
                party,
                submission,
                reply,
            } => self.submitted(*party, submission, reply),
            Event::Announced {
                announcement,
                receipt,
            } => self.announced(announcement, receipt).await,
            Event::TeeStopped => self.tee_stopped(),
            Event::Claimed {
                party,
                proof,
                receipt,
                ..
            } => self.claimed(*party, proof, receipt).await,
            Event::Refunded {
                party,
                proof,
                receipt,
            } => self.refunded(*party, proof, receipt).await,
            Event::RefundRefused {
                party,
                proof,
                receipt,
                revert,
            } => self.refund_refused(*party, proof, receipt, revert).await,
        };
        self.push(step);
    }

    fn push(&mut self, mut step: Step<'static>) {
        step.wallets = self.balances();
        self.recorder.push(step);
    }

    async fn funded(
        &mut self,
        party: Party,
        note: &Note,
        receipt: &TxReceipt,
    ) -> Step<'static> {
        let x = side(party);
        assert_eq!(
            note.value, x.value,
            "{} is funded with the agreed value",
            x.label
        );
        let tx = self.tx(x.chain_id, receipt, "fund", None).await;
        let id = tx.id();
        *self.wallets.get_mut(party).leg_mut(party) = Holding {
            amount: note.value,
            note: None,
        };
        let (label, value, symbol, chain) = (x.label, x.amount(), x.symbol, x.chain);
        Step {
            actor: DEPLOYER.into(),
            action: "fund".into(),
            title: format!("Deployer funds {label}'s {value} {symbol} note on {chain} with fund(commitment)").into(),
            phase: Phase::Setup,
            plain: plain(
                format!("{label} receives {value} {symbol} as a private note"),
                format!("The deployer creates {label}'s starting note on {chain}. The chain stores only the note's fingerprint, so outsiders cannot see the owner, the amount or the asset."),
                [(PUBLIC, format!("The public sees that the deployer created a note on {chain}, but not for whom, how much or which asset."))],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![tx],
            observations: View::same(|| Row {
                sender: cell(Level::Visible, "fund is owner-only and is sent by the deployer account in the clear.", &[id]),
                recipient: cell(Level::Hidden, "NoteCreated carries only the commitment; the owner key sits inside it.", &[id]),
                amount: cell(Level::Hidden, "The value sits inside the commitment.", &[id]),
                asset: cell(Level::Hidden, "The asset id sits inside the commitment; this PrivateUTXO accepts notes of any asset id.", &[id]),
                linkage: cell(Level::NotApplicable, "This is the first note on its chain; there is nothing earlier to link.", &[]),
            })
            .into_observations(),
            wallets: BTreeMap::new(),
        }
    }

    fn attested(
        &mut self,
        report: &tee_swap::ports::tee::AttestationReport,
    ) -> Step<'static> {
        let state = Artifact::State(State {
            id: self.recorder.next_id(),
            label: "RA-TLS attestation report".into(),
            data: serde_json::to_value(report).expect("the report serializes"),
        });
        Step {
            actor: TEE.into(),
            action: "attest".into(),
            title: "TEE serves a mock RA-TLS attestation report, which the parties' TLS client accepts in the handshake".into(),
            phase: Phase::Setup,
            plain: plain(
                "Alice and Bob check the TEE's credentials".into(),
                "Before sending any trade details, Alice and Bob check the TEE's attestation over their encrypted connection to it. In this run the attestation is a stand-in with no hardware behind it.".into(),
                [],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![state],
            observations: View::same(|| {
                Row::all(Level::NotApplicable, "The attestation moves no value and publishes nothing.", &[])
            })
            .into_observations(),
            wallets: BTreeMap::new(),
        }
    }

    async fn locked(
        &mut self,
        party: Party,
        note: &Note,
        proof: &TransferProof,
        receipt: &TxReceipt,
    ) -> Step<'static> {
        let (x, y) = (side(party), side(other(party)));
        let announced = self
            .harness
            .log
            .iter()
            .any(|e| matches!(e, Event::Announced { .. }));
        let tx = self.tx(x.chain_id, receipt, "transfer", None).await;
        let id = tx.id();
        assert!(
            lock_events(&tx).any(|commitment| commitment == note.commitment().0),
            "{}'s lock emits SwapNoteLocked for its note",
            x.label
        );
        let proof_artifact = self.proof(proof, Some(id));
        *self.locks.get_mut(party) = Some(Lock {
            tx: id,
            note: note.clone(),
            inputs: proof.public_inputs.clone(),
        });
        let first = self.locks.get(other(party)).is_none();
        let paired = self.locks.get(other(party)).as_ref().map(|lock| lock.tx);

        let (xl, yl, value, symbol, chain) =
            (x.label, y.label, x.amount(), x.symbol, x.chain);
        let public_linkage = match paired {
            None => cell(
                Level::Inferable,
                format!(
                    "The {chain} tree held only the note the deployer funded, so the nullifier can only spend that note; SwapNoteLocked publishes the timeout, which marks a swap lock."
                ),
                &[id],
            ),
            Some(earlier) => cell(
                Level::Inferable,
                format!(
                    "The {chain} tree held only the note the deployer funded, so the nullifier can only spend that note; the timeout in SwapNoteLocked equals the one in {yl}'s lock on {}, which pairs the two legs.",
                    y.chain
                ),
                &[id, earlier],
            ),
        };
        let public_sees = if first {
            format!(
                "The public sees that a note was locked on {chain} until a deadline, but not who locked it, for whom, how much or which asset."
            )
        } else {
            format!(
                "The public sees a second locked note on {chain} with the same deadline as the first, which suggests one trade. It cannot see who locked it, for whom, how much or which asset."
            )
        };
        let chain_row = || Row {
            sender: cell(
                Level::Hidden,
                format!(
                    "The proof hides the spent note and its owner, and {SHARED_SENDER}."
                ),
                &[id],
            ),
            recipient: cell(
                Level::Hidden,
                format!(
                    "pkStealth in SwapNoteLocked is a one-time key; tying it to {yl}'s meta key takes {xl}'s ephemeral secret or {yl}'s meta secret key."
                ),
                &[id],
            ),
            amount: cell(Level::Hidden, "The value sits inside newCommitment.", &[id]),
            asset: cell(
                Level::Hidden,
                "The asset id sits inside newCommitment; this PrivateUTXO accepts notes of any asset id.",
                &[id],
            ),
            linkage: clone_cell(&public_linkage),
        };
        let counterparty = Row {
            sender: cell(
                Level::Inferable,
                format!(
                    "The timeout in SwapNoteLocked equals the deadline {yl} agreed with {xl}, so {yl} can tell this lock is {xl}'s leg."
                ),
                &[id],
            ),
            recipient: cell(
                Level::Inferable,
                if announced {
                    format!(
                        "The agreed terms make {yl} the recipient; {yl} can check pkStealth only once the TEE announces {xl}'s ephemeral key."
                    )
                } else {
                    format!(
                        "The agreed terms make {yl} the recipient; {yl} cannot check pkStealth, because the TEE never announces {xl}'s ephemeral key in this run."
                    )
                },
                &[id],
            ),
            amount: cell(
                Level::Inferable,
                if announced {
                    format!(
                        "The agreed terms fix {value} {symbol}; {yl} can check the commitment only once the announcement gives {} the salt.",
                        y.them
                    )
                } else {
                    format!(
                        "The agreed terms fix {value} {symbol}; {yl} cannot check the commitment, because {} never gets the salt in this run.",
                        y.they
                    )
                },
                &[id],
            ),
            asset: cell(
                Level::Inferable,
                if announced {
                    format!(
                        "The agreed terms fix {symbol}; {yl} can check the commitment only once the announcement gives {} the salt.",
                        y.them
                    )
                } else {
                    format!(
                        "The agreed terms fix {symbol}; {yl} cannot check the commitment, because {} never gets the salt in this run.",
                        y.they
                    )
                },
                &[id],
            ),
            linkage: clone_cell(&public_linkage),
        };
        Step {
            actor: x.id.into(),
            action: "lock".into(),
            title: format!("{xl} locks a {value} {symbol} note to {yl}'s stealth address on {chain} with transfer in lock mode").into(),
            phase: Phase::Flow,
            plain: plain(
                format!("{xl} locks {value} {symbol} for {yl}"),
                format!("{xl} moves the {symbol} into a note that {yl} can collect only after the TEE releases a key, and that {xl} can take back after the deadline. The note goes to a one-time address, so the chain does not show that it is meant for {yl}."),
                [
                    (PUBLIC, public_sees),
                    (COUNTERPARTY, format!("{yl} can tell from the agreed deadline that this is {xl}'s side of the trade and expects the agreed {value} {symbol} in it, but cannot confirm that until the TEE releases the key.")),
                ],
            ),
            roles: BTreeMap::from([(COUNTERPARTY.into(), y.id.into())]),
            artifacts: vec![proof_artifact, tx],
            observations: View {
                public: chain_row(),
                counterparty,
                tee: chain_row(),
            }
            .into_observations(),
            wallets: BTreeMap::new(),
        }
    }

    fn submitted(
        &mut self,
        party: Party,
        submission: &tee_swap::domain::swap::PartySubmission,
        reply: &Value,
    ) -> Step<'static> {
        let (x, y) = (side(party), side(other(party)));
        let lock = self
            .locks
            .get(party)
            .as_ref()
            .expect("a party submits after it locks");
        assert_eq!(
            submission.note_details, lock.note,
            "{} submits its locked note",
            x.label
        );
        let lock_tx = lock.tx;
        let message = Artifact::Message(Message {
            id: self.recorder.next_id(),
            channel: RA_TLS.into(),
            from: x.id.into(),
            to: TEE.into(),
            body: serde_json::to_value(submission).expect("the submission serializes"),
        });
        let id = message.id();
        let mut artifacts = vec![message];
        if reply["status"] == "pending" {
            artifacts.push(Artifact::Message(Message {
                id: self.recorder.next_id(),
                channel: RA_TLS.into(),
                from: TEE.into(),
                to: x.id.into(),
                body: reply.clone(),
            }));
        } else {
            self.verified_reply = Some(reply.clone());
        }
        let first = self.submissions.get(other(party)).is_none();
        *self.submissions.get_mut(party) = Some(id);

        let (xl, yl, value, symbol, chain) =
            (x.label, y.label, x.amount(), x.symbol, x.chain);
        let off_chain = || {
            Row::all(
                Level::Hidden,
                "The submission goes to the TEE over TLS; nothing reaches the chain.",
                &[id],
            )
        };
        let (recipient, linkage, tee_sees) = if first {
            (
                cell(
                    Level::Hidden,
                    format!(
                        "The note's owner is {yl}'s one-time stealth key; the TEE ties it to {yl} only when {yl}'s submission brings {} meta key.",
                        y.their
                    ),
                    &[id],
                ),
                cell(
                    Level::Visible,
                    format!(
                        "Hashing the note details gives the commitment of {xl}'s SwapNoteLocked event, which the TEE reads from {chain}."
                    ),
                    &[id, lock_tx],
                ),
                format!(
                    "The TEE learns the amount, the asset and the sender behind {xl}'s locked note, but cannot yet tell that the note is meant for {yl}."
                ),
            )
        } else {
            (
                cell(Level::Visible, format!("hMeta in {xl}'s lock opens to {yl}'s meta key, which {} earlier submission gave the TEE, with the salt {xl} sent.", y.their), &[id, lock_tx]),
                cell(Level::Visible, format!("Hashing the note details gives the commitment of {xl}'s SwapNoteLocked event on {chain}, and both submissions carry the same swapId."), &[id, lock_tx]),
                "The TEE now sees both sides of the trade: who trades with whom, the amounts and the assets.".to_string(),
            )
        };
        let body = if first {
            format!(
                "{xl} sends the TEE the details of the locked note and the key material {yl} will need to collect it, over an encrypted connection. The TEE holds them until {yl}'s side arrives."
            )
        } else {
            format!(
                "{xl} sends the TEE the details of the locked note and the key material {yl} will need to collect it, over an encrypted connection. With both sides in hand, the TEE can check them against each other."
            )
        };
        Step {
            actor: x.id.into(),
            action: "submit".into(),
            title: format!("{xl} submits swapId, nonce, ephemeral key, encrypted salt and note details to the TEE over RA-TLS").into(),
            phase: Phase::Flow,
            plain: plain(
                format!("{xl} sends {} side of the deal to the TEE", x.their),
                body,
                [
                    (PUBLIC, "The public sees nothing: the details go to the TEE and never reach the chain.".to_string()),
                    (TEE, tee_sees),
                ],
            ),
            roles: BTreeMap::from([(COUNTERPARTY.into(), y.id.into())]),
            artifacts,
            observations: View {
                public: off_chain(),
                counterparty: Row::all(Level::Hidden, "The submission goes only to the TEE.", &[id]),
                tee: Row {
                    sender: cell(Level::Visible, format!("The note details name {xl}'s meta public key as fallbackOwner."), &[id]),
                    recipient,
                    amount: cell(Level::Visible, format!("The note details carry value {value}."), &[id]),
                    asset: cell(Level::Visible, format!("The note details carry the {symbol} asset id."), &[id]),
                    linkage,
                },
            }
            .into_observations(),
            wallets: BTreeMap::new(),
        }
    }

    async fn announced(
        &mut self,
        announcement: &SwapAnnouncement,
        receipt: &TxReceipt,
    ) -> Step<'static> {
        let tx = self.tx(CHAIN_ID_A, receipt, "announceSwap", None).await;
        let id = tx.id();
        let mut artifacts = vec![tx];
        if let Some(reply) = self.verified_reply.take() {
            artifacts.push(Artifact::Message(Message {
                id: self.recorder.next_id(),
                channel: RA_TLS.into(),
                from: TEE.into(),
                to: side(Party::Bob).id.into(),
                body: reply,
            }));
        }

        // Each leg's note, as its recipient rebuilt it from the announced salt.
        let mut notes = Vec::new();
        let mut lock_txs = Vec::new();
        for (element, leg) in PARTIES.into_iter().enumerate() {
            let (ephemeral_key, encrypted_salt) = match leg {
                Party::Alice => {
                    (announcement.ephemeral_key_a, announcement.encrypted_salt_a)
                }
                Party::Bob => {
                    (announcement.ephemeral_key_b, announcement.encrypted_salt_b)
                }
            };
            let lock = self.locks.get(leg).as_ref().expect("both legs locked");
            assert_eq!(
                bind_r(ephemeral_key),
                lock.inputs.h_r,
                "the announced key opens hR"
            );
            assert_eq!(
                bind_enc(encrypted_salt),
                lock.inputs.h_enc,
                "the announced salt opens hEnc"
            );
            let recipient = other(leg);
            let w = self.rebuilt_lock(recipient);
            let rebuilt = Note::with_salt(
                w.in_chain_id,
                w.in_value,
                w.in_asset_id,
                w.in_owner,
                w.in_fallback_owner,
                w.in_timeout,
                w.in_salt,
            );
            assert_eq!(rebuilt, lock.note, "the recipient rebuilds the locked note");
            lock_txs.push(lock.tx);
            let (l, r) = (side(leg), side(recipient));
            let note_id = self.recorder.next_id();
            notes.push(note_id);
            artifacts.push(Artifact::Note(NoteArtifact {
                id: note_id,
                label: format!(
                    "{}'s locked note, rebuilt by {} from the announced encrypted salt",
                    l.label, r.label
                )
                .into(),
                recipient: r.id.into(),
                carried_by: id,
                element: u32::try_from(element).expect("two legs"),
                sealed: None,
                opened: Some(Opened {
                    plaintext: json!({
                        "amount": rebuilt.value.to_string(),
                        "asset": l.symbol,
                        "asset_id": rebuilt.asset_id.to_string(),
                        "chain_id": l.chain_id,
                        "owner": rebuilt.owner.to_string(),
                        "fallback_owner": rebuilt.fallback_owner.to_string(),
                        "timeout": word_u64(rebuilt.timeout),
                        "salt": rebuilt.salt.to_string(),
                        "commitment": rebuilt.commitment().0.to_string(),
                    }),
                    decrypted_by: r.id.into(),
                }),
            }));
            *self.wallets.get_mut(leg).leg_mut(leg) = Holding::default();
            *self.wallets.get_mut(recipient).leg_mut(leg) = Holding {
                amount: rebuilt.value,
                note: Some(note_id),
            };
        }
        let submissions: Vec<u32> = PARTIES
            .into_iter()
            .map(|p| self.submissions.get(p).expect("both parties submitted"))
            .collect();
        let linked: Vec<u32> = [id].into_iter().chain(lock_txs.iter().copied()).collect();
        let matched: Vec<u32> = submissions.iter().chain(&lock_txs).copied().collect();
        let linkage = || {
            cell(
                Level::Visible,
                "Hashing each announced ephemeral key and encrypted salt gives the hR and hEnc of one SwapNoteLocked event, which ties this announcement to both locks.",
                &linked,
            )
        };

        Step {
            actor: TEE.into(),
            action: "announce".into(),
            title: "TEE checks both submissions against both locks and calls announceSwap on chain A with both ephemeral keys and encrypted salts".into(),
            phase: Phase::Flow,
            plain: plain(
                "The TEE releases the keys for both sides at once".into(),
                "The TEE checks that both locked notes match the agreed deal, then publishes one message on chain A that lets each side collect the other's note. Because one message releases both keys, either both sides can collect or neither can.".into(),
                [
                    (PUBLIC, "The public sees that a trade was matched and can tie this message to both locked notes, but not who traded, how much or which assets.".to_string()),
                    (COUNTERPARTY, "Each side opens its part of the message with its own key and confirms that the other side's note holds the agreed amount.".to_string()),
                    (TEE, "The TEE saw both sides in full before it published.".to_string()),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts,
            observations: View {
                public: Row {
                    sender: cell(Level::Hidden, "announceSwap carries the swapId, two ephemeral keys and two encrypted salts; none of them names a party.", &[id]),
                    recipient: cell(Level::Hidden, "Turning an ephemeral key into the stealth key that owns a lock takes the recipient's meta secret key.", &[id]),
                    amount: cell(Level::Hidden, "The announcement carries no value; amounts stay inside the lock commitments.", &[id]),
                    asset: cell(Level::Hidden, "The announcement carries no asset id; asset ids stay inside the lock commitments.", &[id]),
                    linkage: linkage(),
                },
                counterparty: Row {
                    sender: cell(Level::KeyGated, "Each side decrypts its encrypted salt with its meta secret key and rebuilds the other side's lock, whose fallbackOwner is the other side's meta key.", &notes),
                    recipient: cell(Level::KeyGated, "The stealth key each side derives from the announced ephemeral key and its meta secret key matches its lock's pkStealth.", &notes),
                    amount: cell(Level::KeyGated, "The rebuilt note matches the on-chain commitment only with the agreed value.", &notes),
                    asset: cell(Level::KeyGated, "The rebuilt note matches the on-chain commitment only with the agreed asset id.", &notes),
                    linkage: linkage(),
                },
                tee: Row {
                    sender: cell(Level::Visible, "Each submission named its sender's meta key as fallbackOwner.", &submissions),
                    recipient: cell(Level::Visible, "The TEE opened each lock's hMeta to the other side's meta key.", &submissions),
                    amount: cell(Level::Visible, "The TEE recomputed the swapId from both notes' values.", &submissions),
                    asset: cell(Level::Visible, "The TEE recomputed the swapId from both notes' asset ids.", &submissions),
                    linkage: cell(Level::Visible, "The TEE matched each submission to its SwapNoteLocked event by commitment.", &matched),
                },
            }
            .into_observations(),
            wallets: BTreeMap::new(),
        }
    }

    fn tee_stopped(&mut self) -> Step<'static> {
        let received: Vec<&str> = PARTIES
            .into_iter()
            .filter(|p| self.submissions.get(*p).is_some())
            .map(|p| side(p).id)
            .collect();
        assert_eq!(
            received,
            ["alice"],
            "the TEE stops after Alice's submission only"
        );
        let state = Artifact::State(State {
            id: self.recorder.next_id(),
            label: "TEE server".into(),
            data: json!({ "running": false, "submissions_received": received, "announced": false }),
        });
        Step {
            actor: TEE.into(),
            action: "halt".into(),
            title: "The TEE's RA-TLS server shuts down after Alice's submission and before Bob's".into(),
            phase: Phase::Flow,
            plain: plain(
                "The TEE goes offline before Bob's details arrive".into(),
                "The TEE stops after receiving Alice's side and never releases the keys, so neither side can collect the other's note. Both notes stay locked until the deadline.".into(),
                [],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![state],
            observations: View::same(|| {
                Row::all(Level::NotApplicable, "The TEE stops without publishing anything.", &[])
            })
            .into_observations(),
            wallets: BTreeMap::new(),
        }
    }

    async fn claimed(
        &mut self,
        party: Party,
        proof: &TransferProof,
        receipt: &TxReceipt,
    ) -> Step<'static> {
        let (x, y) = (side(party), side(other(party)));
        let tx = self.tx(y.chain_id, receipt, "transfer", None).await;
        let id = tx.id();
        let lock = self
            .locks
            .get(other(party))
            .as_ref()
            .expect("the claimed leg locked");
        assert_eq!(
            proof.public_inputs.pk_stealth, lock.inputs.pk_stealth,
            "a claim publishes the lock's pkStealth"
        );
        assert_eq!(
            proof.public_inputs.timeout, lock.inputs.timeout,
            "a claim publishes the lock's timeout"
        );
        let lock_tx = lock.tx;
        let proof_artifact = self.proof(proof, Some(id));
        self.wallets.get_mut(party).leg_mut(other(party)).note = None;
        *self.claims.get_mut(party) = Some(Spend {
            tx: id,
            nullifier: proof.public_inputs.nullifier,
        });

        let (xl, yl, value, symbol, chain) =
            (x.label, y.label, y.amount(), y.symbol, y.chain);
        let linkage = || {
            cell(
                Level::Visible,
                format!(
                    "The claim's pkStealth input equals the pkStealth in {yl}'s SwapNoteLocked event, so anyone can tie the claim to that lock."
                ),
                &[id, lock_tx],
            )
        };
        let new_owner = || {
            cell(
                Level::Hidden,
                format!("{xl}'s new note sits inside newCommitment with a fresh salt."),
                &[id],
            )
        };
        Step {
            actor: x.id.into(),
            action: "claim".into(),
            title: format!("{xl} claims {yl}'s locked note on {chain} with transfer in claim mode, spending with the derived stealth key").into(),
            phase: Phase::Flow,
            plain: plain(
                format!("{xl} collects {value} {symbol}"),
                format!("{xl} uses the released key and {} own secret key to move {yl}'s {value} {symbol} into a fresh note that only {xl} controls. The fresh note has no deadline, so it looks like any other note.", x.their),
                [
                    (PUBLIC, format!("The public can tie this claim to {yl}'s locked note on {chain}, but cannot see who claimed it, how much or which asset.")),
                    (COUNTERPARTY, format!("{yl} can tell that {xl} collected the note and that it still holds {value} {symbol}, but not where {xl} keeps it next.")),
                ],
            ),
            roles: BTreeMap::from([(COUNTERPARTY.into(), y.id.into())]),
            artifacts: vec![proof_artifact, tx],
            observations: View {
                public: Row {
                    sender: cell(Level::Hidden, format!("The proof spends with a one-time stealth key, and {SHARED_SENDER}."), &[id]),
                    recipient: cell(Level::Hidden, format!("The new note's owner, {xl}'s meta key, sits inside newCommitment."), &[id]),
                    amount: cell(Level::Hidden, "The value sits inside the spent and the new commitments.", &[id]),
                    asset: cell(Level::Hidden, "The asset id sits inside the spent and the new commitments.", &[id]),
                    linkage: linkage(),
                },
                counterparty: Row {
                    sender: cell(Level::Visible, format!("pkStealth is the stealth key {yl} derived for {xl} when locking."), &[id, lock_tx]),
                    recipient: new_owner(),
                    amount: cell(Level::Inferable, format!("The circuit keeps the value equal from input to output, and {yl} locked {value}."), &[id, lock_tx]),
                    asset: cell(Level::Inferable, format!("The circuit keeps the asset id equal from input to output, and {yl} locked {symbol}."), &[id, lock_tx]),
                    linkage: linkage(),
                },
                tee: Row {
                    sender: cell(Level::Visible, format!("pkStealth matches a lock the TEE checked, whose hMeta opened to {xl}'s meta key."), &[id, lock_tx]),
                    recipient: new_owner(),
                    amount: cell(Level::Inferable, "The circuit keeps the value equal from input to output, and the TEE saw the locked note's value.", &[id, lock_tx]),
                    asset: cell(Level::Inferable, "The circuit keeps the asset id equal from input to output, and the TEE saw the locked note's asset id.", &[id, lock_tx]),
                    linkage: linkage(),
                },
            }
            .into_observations(),
            wallets: BTreeMap::new(),
        }
    }

    async fn refunded(
        &mut self,
        party: Party,
        proof: &TransferProof,
        receipt: &TxReceipt,
    ) -> Step<'static> {
        let (x, y) = (side(party), side(other(party)));
        let tx = self.tx(x.chain_id, receipt, "transfer", None).await;
        let id = tx.id();
        let lock = self
            .locks
            .get(party)
            .as_ref()
            .expect("the refunded leg locked");
        assert_eq!(
            proof.public_inputs.pk_stealth,
            B256::ZERO,
            "a refund publishes a zero pkStealth"
        );
        assert_eq!(
            proof.public_inputs.timeout, lock.inputs.timeout,
            "a refund publishes the lock's timeout"
        );
        let lock_tx = lock.tx;
        let proof_artifact = self.proof(proof, Some(id));
        let (xl, yl, value, symbol, chain) =
            (x.label, y.label, x.amount(), x.symbol, x.chain);
        let observations = self.refund_view(party, id, lock_tx, || cell(Level::Inferable, format!("The refund publishes the timeout of {xl}'s SwapNoteLocked event with a zero pkStealth, and no other note on {chain} carries that timeout."), &[id, lock_tx]));
        Step {
            actor: x.id.into(),
            action: "refund".into(),
            title: format!("{xl} refunds the locked note on {chain} with transfer in refund mode after the timeout, spending with the fallback key").into(),
            phase: Phase::Flow,
            plain: plain(
                format!("{xl} takes back {value} {symbol} after the deadline"),
                format!("Once the deadline passes, {xl} moves the locked note into a fresh note of {0} own, using only {0} own key. The TEE never held a key that could move the money, so its failure delays the trade but takes nothing from either side.", x.their),
                [
                    (PUBLIC, format!("The public can tell that a locked note on {chain} was taken back after its deadline, but not by whom, how much or which asset.")),
                    (COUNTERPARTY, format!("{yl} can tell that {xl} took back {} side and expects it to hold the agreed {value} {symbol}, but cannot confirm it.", x.their)),
                ],
            ),
            roles: BTreeMap::from([(COUNTERPARTY.into(), y.id.into())]),
            artifacts: vec![proof_artifact, tx],
            observations,
            wallets: BTreeMap::new(),
        }
    }

    async fn refund_refused(
        &mut self,
        party: Party,
        proof: &TransferProof,
        receipt: &TxReceipt,
        revert: &str,
    ) -> Step<'static> {
        let (x, y) = (side(party), side(other(party)));
        let tx = self.tx(x.chain_id, receipt, "transfer", Some(revert)).await;
        let id = tx.id();
        let lock = self
            .locks
            .get(party)
            .as_ref()
            .expect("the refunded leg locked");
        assert_eq!(
            proof.public_inputs.pk_stealth,
            B256::ZERO,
            "a refund publishes a zero pkStealth"
        );
        assert_eq!(
            proof.public_inputs.timeout, lock.inputs.timeout,
            "a refund publishes the lock's timeout"
        );
        let lock_tx = lock.tx;
        let proof_artifact = self.proof(proof, None);
        let (xl, yl, value, symbol, chain) =
            (x.label, y.label, x.amount(), x.symbol, x.chain);
        let (yv, ysym) = (y.amount(), y.symbol);

        let (when, linkage, plain) = match revert {
            "RefundNotReady()" => {
                assert!(self.claims.get(party).is_some(), "{xl} has already claimed");
                assert!(
                    self.claims.get(other(party)).is_none(),
                    "{yl} has not claimed yet"
                );
                (
                    "before the timeout".to_string(),
                    cell(
                        Level::Inferable,
                        format!(
                            "The reverted call is public and carries the timeout of {xl}'s SwapNoteLocked event with a zero pkStealth, and no other note on {chain} carries that timeout."
                        ),
                        &[id, lock_tx],
                    ),
                    plain(
                        format!(
                            "{xl} cannot take back {value} {symbol} before the deadline"
                        ),
                        format!(
                            "After collecting {yl}'s {yv} {ysym}, {xl} tries to take back the {value} {symbol} locked for {yl}. The contract refuses because the deadline has not passed, so {yl} can still collect."
                        ),
                        [
                            (
                                PUBLIC,
                                format!(
                                    "The public sees a refused attempt to take back a locked note on {chain}, but not who made it, how much or which asset."
                                ),
                            ),
                            (
                                COUNTERPARTY,
                                format!(
                                    "{yl} can tell that {xl} tried to take back {} side early and that the contract kept it locked for {}.",
                                    x.their, y.them
                                ),
                            ),
                        ],
                    ),
                )
            }
            "NullifierAlreadySpent()" => {
                let spend = self
                    .claims
                    .get(other(party))
                    .as_ref()
                    .expect("the counterparty claimed this lock");
                assert_eq!(
                    proof.public_inputs.nullifier, spend.nullifier,
                    "the refund repeats the claim's nullifier"
                );
                (
                    format!("after {yl} claimed it"),
                    cell(
                        Level::Visible,
                        format!(
                            "The reverted call is public, and its nullifier equals the one in the NoteSpent event of {yl}'s claim on {chain}."
                        ),
                        &[id, spend.tx],
                    ),
                    plain(
                        format!(
                            "{xl} cannot take back {value} {symbol} that {yl} already collected"
                        ),
                        format!(
                            "After the deadline, {xl} tries to take back the {value} {symbol} that {yl} has already collected. Collecting and taking back spend the same note, so the contract refuses the second."
                        ),
                        [
                            (
                                PUBLIC,
                                format!(
                                    "The public can tie this refused attempt to {yl}'s earlier collection on {chain}, but cannot see who made it, how much or which asset."
                                ),
                            ),
                            (
                                COUNTERPARTY,
                                format!(
                                    "{yl} can tell that {xl} tried to take back the note {} already holds, and that the contract refused.",
                                    y.they
                                ),
                            ),
                        ],
                    ),
                )
            }
            other => panic!("unexpected refund refusal {other}"),
        };
        let observations = self.refund_view(party, id, lock_tx, || clone_cell(&linkage));
        Step {
            actor: x.id.into(),
            action: "reject".into(),
            title: format!("PrivateUTXO reverts {xl}'s refund of {} lock on {chain} {when}: {revert}", x.their).into(),
            phase: Phase::Flow,
            plain,
            roles: BTreeMap::from([(COUNTERPARTY.into(), y.id.into())]),
            artifacts: vec![proof_artifact, tx],
            observations,
            wallets: BTreeMap::new(),
        }
    }

    /// What each observer learns from a refund of `party`'s lock, carried out or reverted.
    fn refund_view(
        &self,
        party: Party,
        id: u32,
        lock_tx: u32,
        linkage: impl Fn() -> Cell<'static>,
    ) -> BTreeMap<Str<'static>, BTreeMap<Str<'static>, Cell<'static>>> {
        let x = side(party);
        let (xl, value, symbol, chain) = (x.label, x.amount(), x.symbol, x.chain);
        let new_owner = || {
            cell(
                Level::Hidden,
                "The new note's owner sits inside newCommitment.",
                &[id],
            )
        };
        let chain_row = || Row {
            sender: cell(
                Level::Hidden,
                format!(
                    "The proof spends with {xl}'s fallback key, which stays private, and {SHARED_SENDER}."
                ),
                &[id],
            ),
            recipient: new_owner(),
            amount: cell(
                Level::Hidden,
                "The value sits inside the spent and the new commitments.",
                &[id],
            ),
            asset: cell(
                Level::Hidden,
                "The asset id sits inside the spent and the new commitments.",
                &[id],
            ),
            linkage: linkage(),
        };
        let tee = if self.submissions.get(party).is_some() {
            Row {
                sender: cell(
                    Level::Inferable,
                    format!(
                        "The TEE holds {xl}'s note details, whose timeout this refund publishes."
                    ),
                    &[id, lock_tx],
                ),
                recipient: new_owner(),
                amount: cell(
                    Level::Inferable,
                    format!(
                        "The circuit keeps the value equal from input to output, and the TEE saw {value} in {xl}'s note details."
                    ),
                    &[id, lock_tx],
                ),
                asset: cell(
                    Level::Inferable,
                    format!(
                        "The circuit keeps the asset id equal from input to output, and the TEE saw {symbol} in {xl}'s note details."
                    ),
                    &[id, lock_tx],
                ),
                linkage: linkage(),
            }
        } else {
            chain_row()
        };
        View {
            public: chain_row(),
            counterparty: Row {
                sender: cell(Level::Inferable, format!("A zero pkStealth with the agreed deadline on {chain} marks a refund of {xl}'s lock, which only {xl}'s key can prove."), &[id, lock_tx]),
                recipient: new_owner(),
                amount: cell(Level::Inferable, format!("The circuit keeps the value equal from input to output, and the agreed terms fix {value} {symbol}."), &[id, lock_tx]),
                asset: cell(Level::Inferable, format!("The circuit keeps the asset id equal from input to output, and the agreed terms fix {symbol}."), &[id, lock_tx]),
                linkage: linkage(),
            },
            tee,
        }
        .into_observations()
    }

    /// The counterparty's locked note as `claimer` rebuilt it from the announcement.
    fn rebuilt_lock(&self, claimer: Party) -> &TransferWitness {
        self.harness
            .log
            .iter()
            .find_map(|event| match event {
                Event::Claimed { party, witness, .. } if *party == claimer => {
                    Some(&**witness)
                }
                _ => None,
            })
            .expect("each party claims after the announcement")
    }

    fn provider(&self, chain_id: u64) -> &DynProvider {
        match chain_id {
            CHAIN_ID_A => self.harness.chain_a.rpc.provider(),
            CHAIN_ID_B => self.harness.chain_b.rpc.provider(),
            other => panic!("chain {other} is not in this run"),
        }
    }

    /// A mined transaction with its calldata, which a verified proof must sit in. One
    /// the contract reverted carries `revert`.
    async fn tx(
        &mut self,
        chain_id: u64,
        receipt: &TxReceipt,
        method: &'static str,
        revert: Option<&str>,
    ) -> Artifact<'static> {
        assert_eq!(
            receipt.success,
            revert.is_none(),
            "{method} has the expected outcome"
        );
        let provider = self.provider(chain_id);
        let mined = provider
            .get_transaction_receipt(receipt.tx_hash)
            .await
            .expect("eth_getTransactionReceipt")
            .expect("a mined receipt");
        let sent = provider
            .get_transaction_by_hash(receipt.tx_hash)
            .await
            .expect("eth_getTransactionByHash")
            .expect("a mined transaction");
        assert_eq!(
            mined.status(),
            receipt.success,
            "{method} mined as reported"
        );
        Artifact::Tx(Tx {
            id: self.recorder.next_id(),
            chain_id,
            from: owned(mined.from.as_slice()),
            to: owned(mined.to.expect("a call, not a deployment").as_slice()),
            method: method.into(),
            outcome: match revert {
                None => TxOutcome::Confirmed {
                    hash: owned(mined.transaction_hash.as_slice()),
                    block_number: mined.block_number.expect("a mined receipt"),
                    gas_used: mined.gas_used,
                },
                Some(revert) => TxOutcome::Reverted {
                    hash: owned(mined.transaction_hash.as_slice()),
                    block_number: mined.block_number.expect("a mined receipt"),
                    gas_used: mined.gas_used,
                    revert: revert.to_string().into(),
                },
            },
            events: events(&mined),
            input: Some(owned(sent.input())),
        })
    }

    fn proof(
        &mut self,
        proof: &TransferProof,
        verified_by: Option<u32>,
    ) -> Artifact<'static> {
        let p = &proof.public_inputs;
        Artifact::Proof(Proof {
            id: self.recorder.next_id(),
            system: "ultrahonk".into(),
            circuit: CIRCUIT.into(),
            public_inputs: [
                p.nullifier,
                p.root,
                p.new_commitment,
                p.timeout,
                p.pk_stealth,
                p.h_swap,
                p.h_r,
                p.h_meta,
                p.h_enc,
            ]
            .iter()
            .map(|word| owned(word.as_slice()))
            .collect(),
            bytes: owned(&proof.proof),
            precomputed: false,
            verified_by,
        })
    }

    fn balances(&self) -> BTreeMap<Str<'static>, Vec<Balance<'static>>> {
        let mut wallets: BTreeMap<Str<'static>, Vec<Balance<'static>>> = PARTIES
            .into_iter()
            .map(|holder| {
                let wallet = self.wallets.get(holder);
                let balances = PARTIES
                    .into_iter()
                    .map(|leg| {
                        let holding = wallet.leg(leg);
                        Balance {
                            asset: side(leg).asset.into(),
                            kind: BalanceKind::Confidential,
                            amount: holding.amount.to_string().into(),
                            notes: holding.note.into_iter().collect(),
                        }
                    })
                    .collect();
                (side(holder).id.into(), balances)
            })
            .collect();
        wallets.insert(TEE.into(), Vec::new());
        wallets.insert(DEPLOYER.into(), Vec::new());
        wallets
    }
}

/// The commitments a recorded transaction's `SwapNoteLocked` events name.
fn lock_events<'a>(tx: &'a Artifact<'_>) -> impl Iterator<Item = B256> + 'a {
    let Artifact::Tx(tx) = tx else {
        panic!("not a transaction")
    };
    tx.events
        .iter()
        .filter(|event| &*event.name == "SwapNoteLocked")
        .map(|event| event.args["commitment"].parse().expect("a bytes32"))
}

/// The receipt's logs, decoded for the events a demo shows.
fn events(receipt: &TransactionReceipt) -> Vec<TxEvent<'static>> {
    let word = |value: B256| value.to_string();
    receipt
        .inner
        .logs()
        .iter()
        .filter_map(|log| {
            let (name, args): (&str, Vec<(&str, String)>) =
                if let Ok(e) = log.log_decode::<IPrivateUTXO::SwapNoteLocked>() {
                    let e = e.inner.data;
                    (
                        "SwapNoteLocked",
                        vec![
                            ("commitment", word(e.commitment)),
                            ("timeout", e.timeout.to_string()),
                            ("pkStealth", word(e.pkStealth)),
                            ("hSwap", word(e.hSwap)),
                            ("hR", word(e.hR)),
                            ("hMeta", word(e.hMeta)),
                            ("hEnc", word(e.hEnc)),
                        ],
                    )
                } else if let Ok(e) = log.log_decode::<IPrivateUTXO::NoteCreated>() {
                    (
                        "NoteCreated",
                        vec![("commitment", word(e.inner.data.commitment))],
                    )
                } else if let Ok(e) = log.log_decode::<IPrivateUTXO::NoteSpent>() {
                    (
                        "NoteSpent",
                        vec![("nullifier", word(e.inner.data.nullifier))],
                    )
                } else if let Ok(e) = log.log_decode::<ITeeLock::SwapRevealed>() {
                    ("SwapRevealed", vec![("swapId", word(e.inner.data.swapId))])
                } else {
                    return None;
                };
            Some(TxEvent {
                name: name.to_string().into(),
                args: args
                    .into_iter()
                    .map(|(k, v)| (k.to_string().into(), v.into()))
                    .collect(),
            })
        })
        .collect()
}

/// No note in this PoC is a sealring ciphertext: the announcement's salts are XORed with
/// a Poseidon2 mask over a Grumpkin ECDH secret. Every note is recorded `opened`, so no
/// key opens anything here.
fn open(_: &NoteDomain<'_>, _: &Key<'_>, _: &Sealed<'_>) -> Option<Vec<u8>> {
    None
}

fn owned(bytes: &[u8]) -> Hex<'static> {
    bytes.to_vec().into()
}

/// A 32-byte big-endian word that holds a `u64`, such as a timeout.
fn word_u64(word: B256) -> u64 {
    u64::from_be_bytes(word[24..].try_into().expect("8 bytes"))
}

fn cell(level: Level, why: impl Into<String>, evidence: &[u32]) -> Cell<'static> {
    Cell {
        level,
        why: why.into().into(),
        evidence: match level {
            Level::NotApplicable => Vec::new(),
            _ => evidence.to_vec(),
        },
    }
}

fn clone_cell(cell: &Cell<'static>) -> Cell<'static> {
    Cell {
        level: cell.level,
        why: cell.why.to_string().into(),
        evidence: cell.evidence.clone(),
    }
}

/// A step's copy for a reader who does not know the protocol (SPEC Section 5.7).
fn plain<const N: usize>(
    title: String,
    body: String,
    sees: [(&str, String); N],
) -> Option<Plain<'static>> {
    Some(Plain {
        title: title.into(),
        body: body.into(),
        sees: sees
            .into_iter()
            .map(|(observer, sentence)| (observer.to_string().into(), sentence.into()))
            .collect(),
    })
}

/// The words a re-record would change: titles, the summary, the simplifications, the
/// terms, each step's phase and plain copy, and every cell. Hashes, salts and the
/// timeout change on every run, so they stay out.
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

/// Fails when this file no longer says what the committed trace says.
fn assert_same_words(recorder: &Recorder<'_>, path: &Path) {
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

fn header(
    scenario: &'static str,
    title: &'static str,
    summary: &'static str,
    harness: &E2eHarness,
) -> Header<'static> {
    let deployer: PrivateKeySigner = ANVIL_KEY_0.parse().expect("the anvil key parses");
    let party = |party: Party, role: &str| {
        let s = side(party);
        let meta = match party {
            Party::Alice => &harness.alice.meta_key,
            Party::Bob => &harness.bob.meta_key,
        };
        Persona {
            id: s.id.into(),
            label: s.label.into(),
            role: role.to_string().into(),
            address: None,
            owner_pubkey: Some(owned(meta.pk_x().as_slice())),
            keys: vec![Key {
                id: META_KEY.into(),
                secret: owned(grumpkin_scalar_to_b256(&meta.sk).as_slice()),
                opens: format!("the encrypted salt addressed to {} in a swap announcement, through Grumpkin ECDH with the announced ephemeral key and an XOR with a Poseidon2 mask (not a sealring key); it is also {}'s spending key", s.label, s.label).into(),
            }],
        }
    };
    let happened = |what: fn(&Event) -> bool| harness.log.iter().any(what);
    let claims = happened(|e| matches!(e, Event::Claimed { .. }));
    let warped = happened(|e| matches!(e, Event::DeadlinePassed));
    let refused = happened(|e| matches!(e, Event::RefundRefused { .. }));
    let refunds = refused || happened(|e| matches!(e, Event::Refunded { .. }));
    let announced = happened(|e| matches!(e, Event::Announced { .. }));
    let mut simplifications = vec![
        "The TEE is a mock. Its server runs in the test process, and its attestation is a fixed report of type mock with no hardware quote behind it.",
        "One Anvil account deploys the contracts, creates the starting notes and sends every other transaction, the TEE's announcement included. The PoC has no relayer, and the spec has the TEE send through a smart account.",
        "The PrivateUTXO owner creates the starting notes with a PoC-only fund call instead of a deposit.",
        "Each chain's PrivateUTXO holds only this run's notes, so a spend's anonymity set is one or two notes.",
        "USD and BOND exist only as asset ids inside notes. There is no token contract, so each asset's address in this trace is the PrivateUTXO contract on its chain, and amounts are whole units with 0 decimals.",
        "The spec has one PrivateUTXO per asset with a public asset id. This PoC's PrivateUTXO accepts notes of any asset id, so the asset stays inside the commitment.",
        "The spec makes the chain id a public input that the contract checks. This PoC's circuit keeps the chain id only inside the commitment.",
        "The TEE does not enforce a minimum time to the deadline. The spec asks it to reject deadlines shorter than 24 to 48 hours.",
        "There is no KYC check and no regulator access.",
        "The chains are two local Anvil nodes, chain A (31337) and chain B (31338).",
    ];
    if claims {
        simplifications.extend([
            "Each claiming party takes the other side's ephemeral public key from the shared test process instead of rebuilding it from the announced x-coordinate. The ECDH result is the same.",
            "Each party claims right after the announcement, without the random delay the spec recommends.",
        ]);
    }
    // SPEC T7 says claims and refunds look the same and the two legs link only by timing.
    match (claims, refunds) {
        (true, false) => simplifications.push("A claim publishes its lock's one-time key, so anyone can link the claim exactly to its lock and tell it apart from a refund. The spec says claims and refunds look the same."),
        (false, true) => simplifications.push("A refund publishes a zero one-time key, so anyone can tell it apart from a claim. The spec says claims and refunds look the same."),
        (true, true) => simplifications.push("A claim publishes its lock's one-time key and a refund publishes a zero key, so anyone can link a claim exactly to its lock and tell a claim from a refund. The spec says claims and refunds look the same."),
        (false, false) => {}
    }
    if announced {
        simplifications.push("After the announcement, anyone can hash its ephemeral keys and encrypted salts and match them to the locks on both chains, so the two sides of the trade link by computation. The spec expects only a link by timing.");
    }
    if warped {
        simplifications.push("Both chains move their clocks past the deadline instead of waiting 24 hours.");
    }
    if refused {
        simplifications.push("The refused refund is sent once with a fixed gas limit, so it is mined and reverts on-chain, and its calldata, proof included, becomes public. A wallet that simulates the call first would not broadcast it.");
    }
    let asset = |party: Party, address: &alloy::primitives::Address| {
        let s = side(party);
        Asset {
            id: s.asset.into(),
            symbol: s.symbol.into(),
            decimals: 0,
            chain_id: s.chain_id,
            address: owned(address.as_slice()),
        }
    };
    Header {
        schema: trace_recorder::SCHEMA_VERSION,
        poc: "pocs/private-trade-settlement/tee_swap".into(),
        scenario: scenario.into(),
        title: title.into(),
        summary: summary.into(),
        simplifications: simplifications.into_iter().map(Str::from).collect(),
        mock_proofs: false,
        source: "tests/e2e_traces.rs".into(),
        map: MapRefs {
            use_case: "private-bonds".into(),
            approach: "approach-private-trade-settlement".into(),
            patterns: ["pattern-tee-zk-settlement", "pattern-stealth-addresses", "pattern-shielding"]
                .map(Str::from)
                .into(),
        },
        chains: vec![
            Chain {
                chain_id: CHAIN_ID_A,
                name: "Chain A (local Anvil)".into(),
            },
            Chain {
                chain_id: CHAIN_ID_B,
                name: "Chain B (local Anvil)".into(),
            },
        ],
        assets: vec![
            asset(Party::Alice, &harness.chain_a.private_utxo),
            asset(Party::Bob, &harness.chain_b.private_utxo),
        ],
        contracts: Vec::new(),
        personas: vec![
            party(Party::Alice, "Party A: holds USD on chain A and swaps it for BOND"),
            party(Party::Bob, "Party B: holds BOND on chain B and swaps it for USD"),
            Persona {
                id: TEE.into(),
                label: "TEE".into(),
                role: "settlement coordinator that checks both submissions and announces the swap; its attestation and signing key are mocked in this run".into(),
                address: None,
                owner_pubkey: None,
                keys: Vec::new(),
            },
            Persona {
                id: DEPLOYER.into(),
                label: "Deployer".into(),
                role: "deploys the contracts on both chains, owns PrivateUTXO and funds the starting notes; its account also sends every other transaction in this run".into(),
                address: Some(owned(deployer.address().as_slice())),
                owner_pubkey: None,
                keys: Vec::new(),
            },
        ],
        observers: vec![
            Observer {
                id: PUBLIC.into(),
                role: ObserverRole::Public,
                label: "The public".into(),
            },
            Observer {
                id: COUNTERPARTY.into(),
                role: ObserverRole::Counterparty,
                label: "Counterparty".into(),
            },
            Observer {
                id: TEE.into(),
                role: ObserverRole::Operator,
                label: "The TEE".into(),
            },
        ],
        fields: [
            ("sender", "Sender"),
            ("recipient", "Recipient"),
            ("amount", "Amount"),
            ("asset", "Asset"),
            ("linkage", "Linkage"),
        ]
        .map(|(id, label)| Field {
            id: id.into(),
            label: label.into(),
        })
        .into(),
        actions: [
            ("fund", "Fund a starting note"),
            ("attest", "Attest"),
            ("lock", "Lock a note for the swap"),
            ("announce", "Announce the swap"),
            ("halt", "TEE stops"),
            ("claim", "Claim the counterparty's note"),
            ("refund", "Refund after the deadline"),
        ]
        .map(|(id, label)| ActionDef {
            id: id.into(),
            label: label.into(),
        })
        .into(),
        circuits: vec![CircuitDef {
            id: CIRCUIT.into(),
            public_inputs: [
                "nullifier",
                "root",
                "new_commitment",
                "timeout",
                "pk_stealth",
                "h_swap",
                "h_R",
                "h_meta",
                "h_enc",
            ]
            .map(Str::from)
            .into(),
        }],
        note_domains: Vec::new(),
        note_layouts: Vec::new(),
        terms: [
            ("TEE", "A trusted execution environment: a sealed server whose hardware can prove which program it runs. Here it checks both sides of the trade and releases the keys that let each side collect."),
            ("note", "A private record of value. The chain stores only a fingerprint of it, and the holder keeps the amount, the asset and the owner."),
            ("one-time address", "An address made for a single payment. Only the intended recipient can recognise it and spend from it."),
            ("attestation", "A statement, signed by the TEE's hardware, of which program the TEE runs."),
        ]
        .map(|(term, means)| Term {
            term: term.into(),
            means: means.into(),
        })
        .into(),
    }
}
