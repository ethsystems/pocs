//! The end-to-end runs as demo traces in `crates/trace-recorder/SPEC.md` form. The
//! harness (`Stage`) calls the `OnChain` port directly, so it hands each act's
//! transaction to `Tracer` right after it lands, and each refused call's error. `Tracer` reads the receipt, the calldata and the notes back
//! from the chain. Every run records and checks the trace; only `--features trace`
//! writes it.

use std::collections::BTreeMap;

use alloy::{
    consensus::Transaction as _,
    contract::Error as CallError,
    primitives::{
        Address,
        B256,
        U256,
        keccak256,
    },
    providers::{
        DynProvider,
        Provider,
    },
    rpc::types::TransactionReceipt,
};
use private_payment_shielded_pool::{
    crypto::encryption::{
        NoteDomain as SealedNoteDomain,
        decrypt_note,
    },
    domain::{
        encrypted::{
            EncryptedNote,
            EncryptedTransferNotes,
        },
        keys::{
            OwnerPubkey,
            SpendingKey,
            ViewingKey,
        },
        note::Note as PoolNote,
        proof::{
            DepositProof,
            TransferProof,
            WithdrawProof,
        },
    },
};
use sealring::Domain as _;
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
    Step,
    Str,
    Term,
    Tx,
    TxOutcome,
};

use super::{
    Deployment,
    IAttestationRegistry,
    IMockERC20,
    IShieldedPool,
    project_root,
    receipt,
    transfer_notes,
};

const CHAIN_ID: u64 = 31337;
const ASSET: &str = "musdc";
const DECIMALS: u8 = 6;
/// Key id, scoped to the persona that holds it.
const VIEWING: &str = "viewing";
const NOTE_DOMAIN: &str = "note";
const NOTE_LAYOUT: &str = "note";

/// A transactor with fixed throwaway keys, so the header prints the key that opens its
/// notes. Spending-key bytes stay below the BN254 modulus (`0x3064...`).
pub struct ShieldedPersona {
    pub id: &'static str,
    pub label: &'static str,
    spending: [u8; 32],
    viewing: [u8; 32],
}

pub const ALICE: ShieldedPersona = ShieldedPersona {
    id: "alice",
    label: "Alice",
    spending: [0x11; 32],
    viewing: [0x12; 32],
};

pub const BOB: ShieldedPersona = ShieldedPersona {
    id: "bob",
    label: "Bob",
    spending: [0x21; 32],
    viewing: [0x22; 32],
};

/// Never attested: her deposit is the one the pool refuses.
pub const CAROL: ShieldedPersona = ShieldedPersona {
    id: "carol",
    label: "Carol",
    spending: [0x0c; 32],
    viewing: [0x0d; 32],
};

const ALL: [&ShieldedPersona; 3] = [&ALICE, &BOB, &CAROL];

impl ShieldedPersona {
    pub fn spending_key(&self) -> SpendingKey {
        SpendingKey::from_bytes(self.spending)
    }

    pub fn viewing_key(&self) -> ViewingKey {
        ViewingKey::from_bytes(&self.viewing).expect("valid k256 scalar")
    }

    pub fn owner(&self) -> OwnerPubkey {
        self.spending_key().derive_owner_pubkey()
    }
}

/// A public address a transactor withdraws to.
pub struct Payout {
    pub id: &'static str,
    pub label: &'static str,
    pub role: &'static str,
    pub address: Address,
}

pub const ALICE_PUBLIC: Payout = Payout {
    id: "alice_public",
    label: "Alice's public account",
    role: "the public address Alice withdraws to",
    address: Address::new([0xaa; 20]),
};

pub const BOB_PUBLIC: Payout = Payout {
    id: "bob_public",
    label: "Bob's public account",
    role: "the public address Bob withdraws to",
    address: Address::new([0xbb; 20]),
};

/// One recorded run: its file stem, its test, its header copy and its personas.
pub struct Scenario {
    /// The trace's file stem, unique across the repository.
    pub name: &'static str,
    /// The producing test, relative to the PoC.
    pub source: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub transactors: &'static [&'static ShieldedPersona],
    pub payouts: &'static [Payout],
    /// Set when the run records a refused call.
    pub refuses: bool,
    /// What the run's few notes and keys reveal, when the run has any note to hide.
    pub crowd: Option<&'static str>,
}

const OPERATOR: &str = "operator";

/// What one observer learns about one field, before it cites evidence.
#[derive(Clone, Copy)]
struct Says {
    level: Level,
    why: &'static str,
}

const fn visible(why: &'static str) -> Says {
    Says {
        level: Level::Visible,
        why,
    }
}

const fn hidden(why: &'static str) -> Says {
    Says {
        level: Level::Hidden,
        why,
    }
}

const fn inferable(why: &'static str) -> Says {
    Says {
        level: Level::Inferable,
        why,
    }
}

const fn key_gated(why: &'static str) -> Says {
    Says {
        level: Level::KeyGated,
        why,
    }
}

const fn not_applicable(why: &'static str) -> Says {
    Says {
        level: Level::NotApplicable,
        why,
    }
}

/// One observer's row of the matrix.
struct Row {
    sender: Says,
    recipient: Says,
    amount: Says,
    asset: Says,
    linkage: Says,
    policy_state: Says,
}

type Cells = BTreeMap<Str<'static>, Cell<'static>>;
type Observations = BTreeMap<Str<'static>, Cells>;

impl Row {
    /// Every cell cites `evidence` unless it is `n/a`.
    fn cite(&self, evidence: &[u32]) -> Cells {
        [
            ("sender", self.sender),
            ("recipient", self.recipient),
            ("amount", self.amount),
            ("asset", self.asset),
            ("linkage", self.linkage),
            ("policy_state", self.policy_state),
        ]
        .into_iter()
        .map(|(field, says)| (field.into(), cell(says, evidence)))
        .collect()
    }

    /// The public and the counterparty see the same.
    fn for_all(&self, evidence: &[u32]) -> Observations {
        ["public", "counterparty"]
            .into_iter()
            .map(|observer| (observer.into(), self.cite(evidence)))
            .collect()
    }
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

const NO_VALUE: &str = "This call moves no value.";
const NOTHING_TO_LINK: &str = "No note is created or spent, so there is nothing to link.";

const CONFIGURE: Row = Row {
    sender: visible(
        "The owner account signs addAttester and addSupportedToken, so its address is on both transactions.",
    ),
    recipient: not_applicable(NO_VALUE),
    amount: not_applicable(NO_VALUE),
    asset: visible("The TokenAdded event names the token the pool accepts."),
    linkage: not_applicable(NOTHING_TO_LINK),
    policy_state: visible(
        "The AttesterAdded event names the address that may issue attestations.",
    ),
};

const ONBOARD: Row = Row {
    sender: visible(
        "The attester signs each addAttestation, so its address is on both transactions.",
    ),
    recipient: visible(
        "Each AttestationAdded event publishes the subject's owner key (subjectPubkeyHash), a pseudonym; nothing on-chain ties it to a person.",
    ),
    amount: not_applicable(NO_VALUE),
    asset: not_applicable(NO_VALUE),
    linkage: not_applicable(NOTHING_TO_LINK),
    policy_state: visible(
        "AttestationAdded publishes the leaf, the attester, the issue time and the expiry, which is 0 (none) in this run.",
    ),
};

const FUND: Row = Row {
    sender: visible(
        "The operator's account signs both mint and approve, so its address is on each transaction.",
    ),
    recipient: visible(
        "The ERC-20 Transfer event names the operator, and the Approval event names the pool as spender.",
    ),
    amount: visible("Both events record the value in base units."),
    asset: visible("Both calls go to the mUSDC token contract."),
    linkage: not_applicable(NOTHING_TO_LINK),
    policy_state: not_applicable("No attestation gates a plain ERC-20 call."),
};

const DEPOSIT: Row = Row {
    sender: visible(
        "deposit requires msg.sender to equal fundingAddress; both are the operator's account, which the pool pulls the tokens from.",
    ),
    recipient: hidden(
        "The owner key is hashed into the Poseidon commitment and sealed in the note; the proof shows only that it is one of the two attested keys.",
    ),
    amount: visible("The calldata and the Deposit event both state it."),
    asset: visible("The calldata and the Deposit event both name the token."),
    linkage: hidden(
        "A later spend publishes a nullifier that cannot be matched to this commitment without the owner's spending key.",
    ),
    policy_state: visible(
        "The proof verifies against the attestation root the pool reads from the registry, so the owner key holds an attestation.",
    ),
};

const NO_ATTESTATION_CHECK: &str =
    "Only deposits check an attestation; this circuit proves note ownership alone.";
const ONE_TOKEN: &str = "The Transfer event names no token, but the pool supports only mUSDC in this run (one TokenAdded event).";

const TRANSFER_PUBLIC: Row = Row {
    sender: hidden(
        "The proof hides which key spent, and the call comes from the operator's account, which sends every pool call in this run.",
    ),
    recipient: hidden(
        "Each output's owner key is hashed into its Poseidon commitment and sealed in a note that only that owner's viewing key opens.",
    ),
    amount: hidden(
        "Each output amount is hashed into its commitment and sealed in its note.",
    ),
    asset: inferable(ONE_TOKEN),
    linkage: hidden(
        "The two nullifiers cannot be matched to the commitments they spend, and the pool holds two notes at this point; a later public withdrawal can narrow this.",
    ),
    policy_state: not_applicable(NO_ATTESTATION_CHECK),
};

const WITHDRAW_SOLE_NOTE: Row = Row {
    sender: hidden(
        "The proof hides whose key spent, so the owner is one of the two attested keys, and the operator's account sends the call.",
    ),
    recipient: visible(
        "The calldata's recipient and the Withdraw event both give the destination address.",
    ),
    amount: visible("The calldata and the Withdraw event both state it."),
    asset: visible("The calldata and the Withdraw event both name the token."),
    linkage: inferable(
        "The pool holds a single note, made by the one deposit, so this withdrawal spends that deposit.",
    ),
    policy_state: not_applicable(NO_ATTESTATION_CHECK),
};

const WITHDRAW_TRANSFER_OUTPUT: Row = Row {
    sender: hidden(
        "The proof hides which note was spent and whose key spent it, and the operator's account sends the call.",
    ),
    recipient: visible(
        "The calldata's recipient and the Withdraw event both give the destination address.",
    ),
    amount: visible("The calldata and the Withdraw event both state it."),
    asset: visible("The calldata and the Withdraw event both name the token."),
    linkage: inferable(
        "A note is withdrawn whole and no deposit had this amount, so the spent note is a transfer output; only one deposit was large enough to fund it, so the transfer must have spent that deposit.",
    ),
    policy_state: not_applicable(NO_ATTESTATION_CHECK),
};

/// Records the run. The test is the only writer, so it holds the tracer by `&mut`.
pub struct Tracer {
    recorder: Recorder<'static>,
    provider: DynProvider,
    pool: Address,
    token: Address,
    operator: Address,
    scenario: &'static Scenario,
    /// Keys attested so far, for the deposit's recipient claim.
    attested: usize,
    /// Every deposit's amount so far, for the withdraw's linkage claim.
    deposited: Vec<U256>,
    transferred: bool,
}

impl Tracer {
    pub fn new(
        scenario: &'static Scenario,
        deployment: &Deployment,
        operator: Address,
    ) -> Self {
        Self {
            recorder: Recorder::new(header(scenario, deployment.token, operator)),
            provider: deployment.provider(),
            pool: deployment.pool,
            token: deployment.token,
            operator,
            scenario,
            attested: 0,
            deposited: Vec::new(),
            transferred: false,
        }
    }

    pub async fn configure(&mut self, add_attester: B256, add_token: B256) {
        let attester = self.confirmed(add_attester, "addAttester").await;
        let token = self.confirmed(add_token, "addSupportedToken").await;
        let evidence = [attester.tx.id(), token.tx.id()];
        self.record(Step {
            actor: OPERATOR.into(),
            action: "configure".into(),
            title: "Operator adds itself as an attester and adds mUSDC as a supported token"
                .into(),
            phase: Phase::Setup,
            plain: plain(
                "The operator sets up the pool",
                "The operator names itself as the party that approves users, and lets the pool accept mUSDC. This happens once, before anyone is approved or deposits.",
                &[],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![attester.tx, token.tx],
            observations: CONFIGURE.for_all(&evidence),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    pub async fn onboard(&mut self, attested: [(&ShieldedPersona, B256); 2]) {
        let mut artifacts = Vec::new();
        for (_, tx) in attested {
            artifacts.push(self.confirmed(tx, "addAttestation").await.tx);
        }
        self.attested += attested.len();
        let evidence: Vec<u32> = artifacts.iter().map(Artifact::id).collect();
        let [(a, _), (b, _)] = attested.map(|(p, tx)| (p.label, tx));
        self.record(Step {
            actor: OPERATOR.into(),
            action: "onboard".into(),
            title: format!("Operator, as attester, attests {a}'s and {b}'s owner keys").into(),
            phase: Phase::Setup,
            plain: plain(
                &format!("{a} and {b} are approved to use the pool"),
                "The operator records an approval for each of them, which the spec places after an identity check off-chain. An approval names a pseudonym, not a person.",
                &[(
                    "public",
                    "The public sees that two pseudonyms were approved, but not who they belong to.",
                )],
            ),
            roles: BTreeMap::new(),
            artifacts,
            observations: ONBOARD.for_all(&evidence),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    pub async fn fund(&mut self, mint: B256, approve: B256) {
        let mint = self.confirmed(mint, "mint").await;
        let approve = self.confirmed(approve, "approve").await;
        let amount = mint
            .receipt
            .inner
            .logs()
            .iter()
            .find_map(|log| log.log_decode::<IMockERC20::Transfer>().ok())
            .expect("a mint Transfer event")
            .inner
            .data
            .value;
        let evidence = [mint.tx.id(), approve.tx.id()];
        self.record(Step {
            actor: OPERATOR.into(),
            action: "fund".into(),
            title: format!(
                "Operator mints {} and approves the pool to pull it",
                musdc(amount)
            )
            .into(),
            phase: Phase::Setup,
            plain: plain(
                &format!("The operator is funded with {}", musdc(amount)),
                "The operator creates the test currency and authorizes the pool to collect it at deposit time. With real USDC, this money would come from the operator's existing holdings.",
                &[],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![mint.tx, approve.tx],
            observations: FUND.for_all(&evidence),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    pub async fn deposit(
        &mut self,
        depositor: &ShieldedPersona,
        tx: B256,
        proof: &DepositProof,
    ) {
        assert_eq!(
            self.attested, 2,
            "the deposit's recipient cell says two keys are attested"
        );
        let landed = self.confirmed(tx, "deposit").await;
        let event = landed
            .receipt
            .inner
            .logs()
            .iter()
            .find_map(|log| log.log_decode::<IShieldedPool::Deposit>().ok())
            .expect("a Deposit event")
            .inner
            .data;
        let tx_id = landed.tx.id();
        let proof = self.proof(
            "deposit",
            &proof.proof,
            &proof.public_inputs_as_array(),
            Some(tx_id),
        );
        let notes =
            self.notes(tx_id, &[EncryptedNote::new(event.encryptedNote.to_vec())]);
        self.deposited.push(event.amount);
        let x = depositor.label;
        let amount = musdc(event.amount);
        self.record(Step {
            actor: depositor.id.into(),
            action: "deposit".into(),
            title: format!(
                "{x} deposits {amount} with a deposit proof; the operator's account funds and sends the call"
            )
            .into(),
            phase: Phase::Flow,
            plain: plain(
                &format!("{amount} enter the pool for {x}"),
                &format!(
                    "The operator's account pays {amount} into the pool, and {x} gets a private balance of that amount. The proof shows that an approved pseudonym owns the balance without saying which one."
                ),
                &[(
                    "public",
                    &format!(
                        "The public sees {amount} move from the operator's account into the pool, and that an approved pseudonym owns them, but not which one."
                    ),
                )],
            ),
            roles: BTreeMap::new(),
            artifacts: [proof, landed.tx].into_iter().chain(notes).collect(),
            observations: DEPOSIT.for_all(&[tx_id]),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    pub async fn transfer(
        &mut self,
        sender: &ShieldedPersona,
        tx: B256,
        proof: &TransferProof,
    ) {
        self.transferred = true;
        let landed = self.confirmed(tx, "transfer").await;
        let tx_id = landed.tx.id();
        let proof = self.proof(
            "transfer",
            &proof.proof,
            &proof.public_inputs_as_array(),
            Some(tx_id),
        );
        let EncryptedTransferNotes { note_1, note_2 } =
            transfer_notes(&self.provider, tx).await;
        let notes = self.notes(tx_id, &[note_1, note_2]);

        let outputs: Vec<Opened> = notes.iter().map(opened).collect();
        let paid = outputs
            .iter()
            .find(|o| o.recipient.id != sender.id)
            .expect("a note to the counterparty");
        let change = outputs
            .iter()
            .find(|o| o.recipient.id == sender.id)
            .expect("a change note");
        let (x, y) = (sender.label, paid.recipient.label);
        let (to_y, kept) = (musdc(paid.note.amount), musdc(change.note.amount));

        let counterparty = Row {
            sender: inferable(
                "The counterparty's own deposit note is still unspent, so the transfer spent the pool's only other note, which the run's other attested key made.",
            ),
            recipient: key_gated(
                "One element of encryptedNotes decrypts under the counterparty's viewing key and names its owner key.",
            ),
            amount: key_gated(
                "The decrypted note states the amount; the change note does not decrypt under the counterparty's key.",
            ),
            asset: inferable(ONE_TOKEN),
            linkage: inferable(
                "The counterparty's own note is unspent, so one of the two nullifiers spends the run's other deposit.",
            ),
            policy_state: not_applicable(NO_ATTESTATION_CHECK),
        };
        let mut observations = TRANSFER_PUBLIC.for_all(&[tx_id]);
        let mut row = counterparty.cite(&[tx_id]);
        row.insert("recipient".into(), cell(counterparty.recipient, &[paid.id]));
        row.insert("amount".into(), cell(counterparty.amount, &[paid.id]));
        observations.insert("counterparty".into(), row);

        self.record(Step {
            actor: sender.id.into(),
            action: "transfer".into(),
            title: format!(
                "{x} transfers {to_y} to {y} and {kept} back to {x} in one 2-in-2-out transfer"
            )
            .into(),
            phase: Phase::Flow,
            plain: plain(
                &format!("{x} sends {y} {to_y} inside the pool"),
                &format!(
                    "{x} pays {y} {to_y} and keeps {kept} as change, all inside the pool. Each new balance is an encrypted note on the chain that only its owner's viewing key opens, which is how {y} finds the payment."
                ),
                &[
                    (
                        "public",
                        "The public sees one transaction inside the pool and two new notes. It cannot tell who paid, who received or how much, and it can tell the currency was mUSDC only because the pool accepts no other token.",
                    ),
                    (
                        "counterparty",
                        &format!(
                            "{y} opens the note and learns of the {to_y} payment. {y}'s own deposit is still unspent, so {y} can work out that the payment came from the other approved pseudonym, but {y} cannot open {x}'s change."
                        ),
                    ),
                ],
            ),
            roles: BTreeMap::from([("counterparty".into(), paid.recipient.id.into())]),
            artifacts: [proof, landed.tx].into_iter().chain(notes).collect(),
            observations,
            wallets: BTreeMap::new(),
        })
        .await;
    }

    pub async fn withdraw(
        &mut self,
        owner: &ShieldedPersona,
        tx: B256,
        proof: &WithdrawProof,
    ) {
        let landed = self.confirmed(tx, "withdraw").await;
        let event = landed
            .receipt
            .inner
            .logs()
            .iter()
            .find_map(|log| log.log_decode::<IShieldedPool::Withdraw>().ok())
            .expect("a Withdraw event")
            .inner
            .data;
        let to = self
            .scenario
            .payouts
            .iter()
            .find(|p| p.address == event.recipient)
            .expect("withdraws go to a payout persona");
        let source = self.withdraw_source(event.amount);
        let tx_id = landed.tx.id();
        let proof = self.proof(
            "withdraw",
            &proof.proof,
            &proof.public_inputs_as_array(),
            Some(tx_id),
        );
        let x = owner.label;
        let amount = musdc(event.amount);
        let (spent, row, inference) = match source {
            WithdrawSource::SoleDeposit => (
                "the note from the deposit",
                &WITHDRAW_SOLE_NOTE,
                "Because the pool held a single balance, the public can tell this payout spends the earlier deposit.".to_owned(),
            ),
            WithdrawSource::TransferOutput { deposit } => (
                "the note received in the transfer",
                &WITHDRAW_TRANSFER_OUTPUT,
                format!(
                    "No deposit was {amount}, so the money must come from the payment inside the pool, and that payment must have drawn on the {} deposit.",
                    musdc(deposit)
                ),
            ),
        };
        self.record(Step {
            actor: owner.id.into(),
            action: "withdraw".into(),
            title: format!("{x} withdraws {amount} to {}, spending {spent}", to.label).into(),
            phase: Phase::Flow,
            plain: plain(
                &format!("{x} takes {amount} out of the pool"),
                &format!(
                    "{x} converts {amount} of private balance into ordinary tokens at a public account {x} chose. Anyone can see the payout and where it went, but the proof does not say whose balance funded it."
                ),
                &[(
                    "public",
                    &format!(
                        "The public sees {amount} paid to an outside account, but not that {x} owns it or whose balance paid. {inference}"
                    ),
                )],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![proof, landed.tx],
            observations: row.for_all(&[tx_id]),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    /// Which earlier note a withdrawal must spend, as the public can work it out. A
    /// note is withdrawn whole. With no transfer, the pool holds only deposit notes.
    /// After a transfer, a withdrawn amount no deposit had is a transfer output, and
    /// a deposit without which the other deposits fall short must have funded it.
    fn withdraw_source(&self, amount: U256) -> WithdrawSource {
        if !self.transferred {
            assert_eq!(
                self.deposited,
                [amount],
                "the linkage cell says the pool holds one note, of the withdrawn amount"
            );
            return WithdrawSource::SoleDeposit;
        }
        assert!(
            !self.deposited.contains(&amount),
            "the linkage cell says no deposit had the withdrawn amount"
        );
        let total = self.deposited.iter().fold(U256::ZERO, |sum, d| sum + d);
        let forced: Vec<U256> = self
            .deposited
            .iter()
            .copied()
            .filter(|d| total - d < amount)
            .collect();
        let [deposit] = forced[..] else {
            panic!(
                "the linkage cell says exactly one deposit had to fund the withdrawn note"
            );
        };
        WithdrawSource::TransferOutput { deposit }
    }

    /// Records a pool call that the harness wallet refused in simulation, so it was
    /// never broadcast.
    pub async fn refused(&mut self, attempt: Refused<'_>, error: &CallError) {
        assert!(
            self.scenario.refuses,
            "the header lists the simulating wallet"
        );
        let revert = revert_name(error);
        let method = attempt.method();
        let (actor, title, plain, published, proof) = match attempt {
            Refused::WithdrawReplay { owner } => (
                OPERATOR,
                format!(
                    "Operator resubmits {}'s withdraw unchanged; the pool refuses it: {revert}",
                    owner.label
                ),
                plain(
                    "A second payout from the same balance is refused",
                    "The same withdrawal is sent a second time. The pool keeps a marker for every balance already spent, so it refuses the copy and no money moves.",
                    &[(
                        "public",
                        "The public sees nothing of this attempt, because the wallet tested the call and never sent it.",
                    )],
                ),
                "the same nullifier, token, amount and recipient as the earlier withdraw",
                None,
            ),
            Refused::UnattestedDeposit { depositor, proof } => (
                depositor.id,
                format!(
                    "{x} proves a deposit against an attestation tree {x} built and the operator's account submits it; the pool supplies the registry's root and the verifier refuses it: {revert}",
                    x = depositor.label
                ),
                plain(
                    "A deposit from an unapproved pseudonym is refused",
                    &format!(
                        "{}, whom the operator never approved, proves her pseudonym is on an approval list she made herself. The pool checks the proof against its own list instead, so it refuses the deposit and no money moves.",
                        depositor.label
                    ),
                    &[(
                        "public",
                        "The public sees nothing of this attempt, because the wallet tested the call and never sent it.",
                    )],
                ),
                "the commitment, token, amount, funding address and encrypted note",
                // A real proof that no verifier accepted, so it names no transaction.
                Some(self.proof(
                    "deposit",
                    &proof.proof,
                    &proof.public_inputs_as_array(),
                    None,
                )),
            ),
        };
        let tx_id = self.recorder.next_id();
        let tx = Artifact::Tx(Tx {
            id: tx_id,
            chain_id: CHAIN_ID,
            from: owned(self.operator.as_slice()),
            to: owned(self.pool.as_slice()),
            method: method.into(),
            outcome: TxOutcome::Rejected {
                revert: revert.clone().into(),
            },
            events: Vec::new(),
            input: None,
        });
        let why = format!(
            "The harness wallet simulated the call and never broadcast it, so only the simulating RPC node saw it; mined and reverted, its calldata would publish {published}."
        );
        let says = Says {
            level: Level::Hidden,
            why: Box::leak(why.into_boxed_str()),
        };
        let row = Row {
            sender: says,
            recipient: says,
            amount: says,
            asset: says,
            linkage: says,
            policy_state: says,
        };
        self.record(Step {
            actor: actor.into(),
            action: "reject".into(),
            title: title.into(),
            phase: Phase::Flow,
            plain,
            roles: BTreeMap::new(),
            artifacts: proof.into_iter().chain([tx]).collect(),
            observations: row.for_all(&[tx_id]),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    /// Runs the consumer's checks. With `--features trace` it writes the file; without
    /// it, it compares the copy with the committed file and fails on any drift. The
    /// harness always deploys the real verifiers and `BBProver` has no mock mode, so
    /// there is no mock trace to refuse.
    pub fn finish(self) {
        let path = project_root()
            .join("traces")
            .join(format!("{}.jsonl", self.scenario.name));
        if cfg!(feature = "trace") {
            self.recorder
                .finish(&path, open)
                .expect("the trace checks and writes");
        } else {
            self.recorder.check(open).expect("the trace checks");
            assert_same_words(&self.recorder, &path);
        }
    }

    async fn record(&mut self, mut step: Step<'static>) {
        step.wallets = self.wallets(&step.artifacts).await;
        self.recorder.push(step);
    }

    /// A confirmed transaction with its calldata and decoded events.
    async fn confirmed(&mut self, hash: B256, method: &'static str) -> Landed {
        let receipt = receipt(&self.provider, hash).await;
        assert!(receipt.status(), "{method} reverted");
        let input = self
            .provider
            .get_transaction_by_hash(hash)
            .await
            .expect("eth_getTransactionByHash")
            .expect("a mined transaction")
            .input()
            .to_vec();
        let tx = Artifact::Tx(Tx {
            id: self.recorder.next_id(),
            chain_id: CHAIN_ID,
            from: owned(receipt.from.as_slice()),
            to: owned(receipt.to.expect("a call, not a deployment").as_slice()),
            method: method.into(),
            outcome: TxOutcome::Confirmed {
                hash: owned(hash.as_slice()),
                block_number: receipt.block_number.expect("a mined receipt"),
                gas_used: receipt.gas_used,
            },
            events: events(&receipt),
            input: Some(input.into()),
        });
        Landed { tx, receipt }
    }

    fn proof(
        &mut self,
        circuit: &'static str,
        bytes: &[u8],
        public_inputs: &[B256],
        verified_by: Option<u32>,
    ) -> Artifact<'static> {
        Artifact::Proof(Proof {
            id: self.recorder.next_id(),
            system: "ultrahonk".into(),
            circuit: circuit.into(),
            public_inputs: public_inputs
                .iter()
                .map(|word| owned(word.as_slice()))
                .collect(),
            bytes: owned(bytes),
            precomputed: false,
            verified_by,
        })
    }

    /// One note artifact per envelope, addressed to the persona whose viewing key
    /// opens it, as a wallet scanning the chain would find it.
    fn notes(
        &mut self,
        carried_by: u32,
        envelopes: &[EncryptedNote],
    ) -> Vec<Artifact<'static>> {
        envelopes
            .iter()
            .enumerate()
            .map(|(element, envelope)| {
                // Exactly one key opens each note, which the copy relies on when it
                // says a counterparty cannot read the other output.
                let openers: Vec<&ShieldedPersona> = self
                    .scenario
                    .transactors
                    .iter()
                    .copied()
                    .filter(|p| decrypt_note(envelope, &p.viewing_key()).is_ok())
                    .collect();
                let [recipient] = openers[..] else {
                    panic!("note {element} opens under {} viewing keys", openers.len());
                };
                Artifact::Note(Note {
                    id: self.recorder.next_id(),
                    label: format!("Note to {}", recipient.label).into(),
                    recipient: recipient.id.into(),
                    carried_by,
                    element: u32::try_from(element).expect("two notes at most"),
                    sealed: Some(Sealed {
                        domain: NOTE_DOMAIN.into(),
                        layout: NOTE_LAYOUT.into(),
                        key: VIEWING.into(),
                        aad: Hex::from(Vec::new()),
                        ciphertext: owned(envelope.as_bytes()),
                        slot: None,
                        context: None,
                    }),
                    opened: None,
                })
            })
            .collect()
    }

    /// A transactor holds every note addressed to it whose nullifier the pool has not
    /// recorded; an account holds its token balance.
    async fn wallets(
        &self,
        current: &[Artifact<'static>],
    ) -> BTreeMap<Str<'static>, Vec<Balance<'static>>> {
        let pool = IShieldedPool::new(self.pool, &self.provider);
        let token = IMockERC20::new(self.token, &self.provider);
        let recorded: Vec<Opened> = self
            .recorder
            .steps()
            .iter()
            .flat_map(|step| &step.artifacts)
            .chain(current)
            .filter(|artifact| matches!(artifact, Artifact::Note(_)))
            .map(opened)
            .collect();
        let mut wallets = BTreeMap::new();
        for persona in self.scenario.transactors {
            let spending_key = persona.spending_key();
            let mut amount = U256::ZERO;
            let mut notes = Vec::new();
            for held in recorded.iter().filter(|o| o.recipient.id == persona.id) {
                let nullifier = held.note.nullifier(&spending_key).0;
                if !pool.nullifiers(nullifier).call().await.expect("nullifiers") {
                    amount += held.note.amount;
                    notes.push(held.id);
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
        let accounts = self
            .scenario
            .payouts
            .iter()
            .map(|p| (p.id, p.address))
            .chain([(OPERATOR, self.operator)]);
        for (id, address) in accounts {
            let balance = token.balanceOf(address).call().await.expect("balanceOf");
            wallets.insert(
                id.into(),
                vec![Balance {
                    asset: ASSET.into(),
                    kind: BalanceKind::Public,
                    amount: balance.to_string().into(),
                    notes: Vec::new(),
                }],
            );
        }
        wallets
    }
}

/// A pool call the harness wallet refused.
pub enum Refused<'a> {
    /// The landed withdraw sent again, unchanged.
    WithdrawReplay { owner: &'a ShieldedPersona },
    /// A deposit proved against an attestation tree the depositor built.
    UnattestedDeposit {
        depositor: &'a ShieldedPersona,
        proof: &'a DepositProof,
    },
}

impl Refused<'_> {
    fn method(&self) -> &'static str {
        match self {
            Self::WithdrawReplay { .. } => "withdraw",
            Self::UnattestedDeposit { .. } => "deposit",
        }
    }
}

/// The note a withdrawal must have spent, as the public can derive it.
enum WithdrawSource {
    SoleDeposit,
    TransferOutput { deposit: U256 },
}

/// The pool's and the Honk verifier's errors this PoC can raise on a pool call.
const ERRORS: [&str; 8] = [
    "NullifierAlreadySpent()",
    "InvalidProof()",
    "InvalidRoot()",
    "IdenticalNullifiers()",
    "FundingAddressMismatch()",
    "SumcheckFailed()",
    "ShpleminiFailed()",
    "ConsistencyCheckFailed()",
];

/// The refused call's error signature, matched by selector.
fn revert_name(error: &CallError) -> String {
    let data = error
        .as_revert_data()
        .unwrap_or_else(|| panic!("not a revert: {error}"));
    ERRORS
        .into_iter()
        .find(|signature| data.starts_with(&keccak256(signature)[..4]))
        .map_or_else(|| Hex::from(&data[..]).to_string(), str::to_owned)
}

/// A recorded transaction and the receipt it came from.
struct Landed {
    tx: Artifact<'static>,
    receipt: TransactionReceipt,
}

/// A recorded note, opened with its recipient's viewing key.
struct Opened {
    id: u32,
    recipient: &'static ShieldedPersona,
    note: PoolNote,
}

fn opened(artifact: &Artifact<'_>) -> Opened {
    let Artifact::Note(Note {
        id,
        recipient,
        sealed: Some(sealed),
        ..
    }) = artifact
    else {
        panic!("not a sealed note");
    };
    let recipient = ALL
        .into_iter()
        .find(|p| p.id == &**recipient)
        .expect("notes go to transactors");
    let note = decrypt_note(
        &EncryptedNote::new(sealed.ciphertext.to_vec()),
        &recipient.viewing_key(),
    )
    .expect("a note opens under its recipient's viewing key");
    Opened {
        id: *id,
        recipient,
        note,
    }
}

/// Opens a sealed note for the checks of SPEC Section 4.3, with the PoC's own
/// decryption. The plaintext is the note's JSON, as `NoteDomain` encodes it.
pub fn open(
    domain: &NoteDomain<'_>,
    key: &Key<'_>,
    sealed: &Sealed<'_>,
) -> Option<Vec<u8>> {
    if !matches!(domain.kem, Kem::K256)
        || &*domain.tag != SealedNoteDomain::DOMAIN_TAG
        || !sealed.aad.is_empty()
    {
        return None;
    }
    let note = decrypt_note(
        &EncryptedNote::new(sealed.ciphertext.to_vec()),
        &ViewingKey::from_bytes(&key.secret).ok()?,
    )
    .ok()?;
    serde_json::to_vec(&note).ok()
}

/// Copies bytes into the trace, which outlives the receipts they come from.
fn owned(bytes: &[u8]) -> Hex<'static> {
    bytes.to_vec().into()
}

/// Whole mUSDC with thousands separators, e.g. `1,500 mUSDC`.
fn musdc(base_units: U256) -> String {
    let unit = U256::from(10u64).pow(U256::from(DECIMALS));
    assert!(
        (base_units % unit).is_zero(),
        "this run moves whole mUSDC only"
    );
    let digits = (base_units / unit).to_string();
    let mut grouped = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    format!("{grouped} mUSDC")
}

/// Plain copy for a business reader (trace SPEC Section 5.7).
fn plain(title: &str, body: &str, sees: &[(&str, &str)]) -> Option<Plain<'static>> {
    Some(Plain {
        title: title.to_owned().into(),
        body: body.to_owned().into(),
        sees: sees
            .iter()
            .map(|(observer, sentence)| {
                ((*observer).to_owned().into(), (*sentence).to_owned().into())
            })
            .collect(),
    })
}

/// Every human-written string in the trace: header copy, step titles and phases,
/// plain copy and cell reasons. Hashes, keys and ciphertexts differ on each run, so
/// the drift check skips them.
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

/// Panics when the copy in this file has drifted from the committed trace.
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

/// Decodes the receipt's pool, registry and token events. Note artifacts already
/// carry the encrypted payloads, so the events omit them.
fn events(receipt: &TransactionReceipt) -> Vec<Event<'static>> {
    let b = |v: B256| Hex::from(v.as_slice()).to_string();
    let a = |v: Address| Hex::from(v.as_slice()).to_string();
    receipt
        .inner
        .logs()
        .iter()
        .filter_map(|log| {
            let (name, args): (&str, Vec<(&str, String)>) = if let Ok(e) =
                log.log_decode::<IShieldedPool::Deposit>()
            {
                let e = e.inner.data;
                (
                    "Deposit",
                    vec![
                        ("commitment", b(e.commitment)),
                        ("token", a(e.token)),
                        ("amount", e.amount.to_string()),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IShieldedPool::Transfer>() {
                let e = e.inner.data;
                (
                    "Transfer",
                    vec![
                        ("nullifier1", b(e.nullifier1)),
                        ("nullifier2", b(e.nullifier2)),
                        ("commitment1", b(e.commitment1)),
                        ("commitment2", b(e.commitment2)),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IShieldedPool::Withdraw>() {
                let e = e.inner.data;
                (
                    "Withdraw",
                    vec![
                        ("nullifier", b(e.nullifier)),
                        ("recipient", a(e.recipient)),
                        ("token", a(e.token)),
                        ("amount", e.amount.to_string()),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IShieldedPool::TokenAdded>() {
                ("TokenAdded", vec![("token", a(e.inner.data.token))])
            } else if let Ok(e) = log.log_decode::<IAttestationRegistry::AttesterAdded>()
            {
                (
                    "AttesterAdded",
                    vec![("attester", a(e.inner.data.attester))],
                )
            } else if let Ok(e) =
                log.log_decode::<IAttestationRegistry::AttestationAdded>()
            {
                let e = e.inner.data;
                (
                    "AttestationAdded",
                    vec![
                        ("leaf", b(e.leaf)),
                        ("subjectPubkeyHash", b(e.subjectPubkeyHash)),
                        ("attester", a(e.attester)),
                        ("issuedAt", e.issuedAt.to_string()),
                        ("expiresAt", e.expiresAt.to_string()),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IMockERC20::Transfer>() {
                let e = e.inner.data;
                (
                    "ERC20.Transfer",
                    vec![
                        ("from", a(e.from)),
                        ("to", a(e.to)),
                        ("value", e.value.to_string()),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IMockERC20::Approval>() {
                let e = e.inner.data;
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

fn header(scenario: &Scenario, token: Address, operator: Address) -> Header<'static> {
    let transactors = scenario.transactors.iter().map(|p| Persona {
        id: p.id.into(),
        label: p.label.into(),
        role: if p.id == CAROL.id {
            "transactor with a shielded wallet whose key is never attested"
        } else {
            "attested transactor with a shielded wallet"
        }
        .into(),
        address: None,
        owner_pubkey: Some(owned(p.owner().as_bytes())),
        keys: vec![Key {
            id: VIEWING.into(),
            secret: owned(&p.viewing),
            opens: "notes addressed to this persona".into(),
        }],
    });
    let operator = Persona {
        id: OPERATOR.into(),
        label: "Operator".into(),
        role: "deployer, pool owner, compliance authority (attester), funding account of every deposit and sender of every pool call in this run".into(),
        address: Some(owned(operator.as_slice())),
        owner_pubkey: None,
        keys: Vec::new(),
    };
    let payouts = scenario.payouts.iter().map(|p| Persona {
        id: p.id.into(),
        label: p.label.into(),
        role: p.role.into(),
        address: Some(owned(p.address.as_slice())),
        owner_pubkey: None,
        keys: Vec::new(),
    });
    let mut simplifications = vec![
        "A single operator account plays every role except the transactors: it deploys and owns the contracts, attests keys, is the funding address of every deposit and submits every pool call in place of a relayer. In the spec, the transactors, a relayer and a compliance authority are separate parties.",
        "Deposits come from the account that funds them, because the pool requires the sender to be the funding address. The spec's relayed deposit is not implemented.",
        "The pool owner is a single key. The spec requires a multi-party owner for a deployment that holds real value.",
        "The operator attests two fixed test keys; the identity check the spec places before an attestation does not happen.",
        "The regulator in the spec, who would be given viewing keys, takes no part in this run.",
        "The asset is a mock stablecoin that any account can mint.",
        "Everything runs on a local Anvil chain with contracts deployed fresh for this run.",
    ];
    simplifications.extend(scenario.crowd);
    if scenario.refuses {
        simplifications.push(
            "The harness wallet tests each pool call against the node before sending it, and does not send one the pool would refuse.",
        );
    }

    let circuit = |id: &'static str, inputs: &[&'static str]| CircuitDef {
        id: id.into(),
        public_inputs: inputs.iter().map(|&name| name.into()).collect(),
    };

    Header {
        schema: trace_recorder::SCHEMA_VERSION,
        poc: "pocs/private-payment/shielded-pool".into(),
        scenario: scenario.name.into(),
        title: scenario.title.into(),
        summary: scenario.summary.into(),
        simplifications: simplifications.into_iter().map(Str::from).collect(),
        mock_proofs: false,
        source: scenario.source.into(),
        map: MapRefs {
            use_case: "private-stablecoins".into(),
            approach: "approach-private-payments".into(),
            patterns: [
                "pattern-shielding",
                "pattern-private-stablecoin-shielded-payments",
                "pattern-verifiable-attestation",
                "pattern-user-controlled-viewing-keys",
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
            decimals: DECIMALS,
            chain_id: CHAIN_ID,
            address: owned(token.as_slice()),
        }],
        personas: transactors.chain([operator]).chain(payouts).collect(),
        observers: [
            ("public", ObserverRole::Public, "The public"),
            ("counterparty", ObserverRole::Counterparty, "Counterparty"),
        ]
        .map(|(id, role, label)| Observer {
            id: id.into(),
            role,
            label: label.into(),
        })
        .into(),
        fields: [
            ("sender", "Sender"),
            ("recipient", "Recipient"),
            ("amount", "Amount"),
            ("asset", "Asset"),
            ("linkage", "Linkage"),
            ("policy_state", "Attestation status"),
        ]
        .map(|(id, label)| Field {
            id: id.into(),
            label: label.into(),
        })
        .into(),
        actions: [("configure", "Configure the pool"), ("fund", "Fund")]
            .map(|(id, label)| ActionDef {
                id: id.into(),
                label: label.into(),
            })
            .into(),
        circuits: vec![
            circuit(
                "deposit",
                &[
                    "commitment",
                    "token",
                    "amount",
                    "funding_address",
                    "attestation_root",
                    "payload_hash",
                ],
            ),
            circuit(
                "transfer",
                &[
                    "nullifier_0",
                    "nullifier_1",
                    "commitment_out_0",
                    "commitment_out_1",
                    "commitment_root",
                    "payload_hash",
                ],
            ),
            circuit(
                "withdraw",
                &["nullifier", "token", "amount", "recipient", "commitment_root"],
            ),
        ],
        note_domains: vec![NoteDomain {
            id: NOTE_DOMAIN.into(),
            kem: Kem::K256,
            tag: SealedNoteDomain::DOMAIN_TAG.into(),
        }],
        note_layouts: vec![NoteLayout {
            id: NOTE_LAYOUT.into(),
            label: "Note (token, amount, owner_pubkey, salt)".into(),
            codec: Codec::Json,
        }],
        terms: [
            (
                "pool",
                "One contract that holds everyone's private balances, so outsiders see money enter and leave but not who owns what inside.",
            ),
            (
                "approval",
                "An on-chain record by the operator that lets a pseudonym deposit into the pool and names no person.",
            ),
            (
                "pseudonym",
                "A code that stands for one account holder on the chain without showing who that holder is.",
            ),
            (
                "proof",
                "A cryptographic check the pool verifies before it acts, which shows a statement is true without showing the data behind it.",
            ),
            (
                "note",
                "An encrypted record of one private balance, published on the chain, that only its owner's viewing key opens.",
            ),
            (
                "viewing key",
                "A key that lets its holder read the balances sent to them, without the power to spend them.",
            ),
            (
                "mUSDC",
                "A test stablecoin that stands in for USDC in this run, with 6 decimal places.",
            ),
        ]
        .map(|(term, means)| Term {
            term: term.into(),
            means: means.into(),
        })
        .into(),
    }
}
