//! The steps of a run as demo traces in `crates/trace-recorder/SPEC.md` form: each
//! step's plain copy, its observation cells and the wallets after it, built from the
//! receipts the shell hands over and the run's own state.

use std::collections::BTreeMap;

use alloy_primitives::{
    Address,
    B256,
    U256,
    keccak256,
};
use alloy_sol_types::SolEvent;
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
    Sealed,
    Step,
    Str,
    Term,
    Tx,
    TxOutcome,
};

use crate::{
    crypto::encryption::{
        NoteDomain as SealedNoteDomain,
        decrypt_note,
    },
    domain::{
        encrypted::{
            EncryptedNote,
            EncryptedTransferNotes,
        },
        keys::ViewingKey,
        note::Note as PoolNote,
        proof::{
            DepositProof,
            TransferProof,
            WithdrawProof,
        },
    },
    run::{
        Attested,
        Held,
        Receipt,
        Refused,
        Run,
        abi::{
            IAttestationRegistry::{
                AttestationAdded,
                AttesterAdded,
            },
            IMockERC20::{
                Approval,
                Transfer as TokenTransfer,
            },
            IShieldedPool::{
                Deposit,
                TokenAdded,
                Transfer as PoolTransfer,
                Withdraw,
            },
        },
    },
    scenario::{
        CAROL,
        Scenario,
        ShieldedPersona,
    },
};

const CHAIN_ID: u64 = 31337;
const ASSET: &str = "musdc";
const DECIMALS: u8 = 6;
/// Key id, scoped to the persona that holds it.
const VIEWING: &str = "viewing";
const NOTE_DOMAIN: &str = "note";
const NOTE_LAYOUT: &str = "note";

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

/// The public cannot tie a withdrawal to a deposit, though it may know the spent
/// note came from the transfer.
const UNLINKED_OUTPUT: &str = "A note is withdrawn whole and no deposit had this amount, so the spent note is a transfer output; either deposit was large enough to fund that transfer, so the withdrawal cannot be tied to a deposit.";
const UNLINKED_SAME_AMOUNT: &str = "A note is withdrawn whole and a deposit had this amount, so the spent note may be that deposit's note or a transfer output that either deposit could have funded; the withdrawal cannot be tied to a deposit.";
const LINKED_EITHER_WAY: &str = "A note is withdrawn whole and one deposit had this amount; the spent note is that deposit's note or a transfer output that only that deposit was large enough to fund, so either way the withdrawal traces back to that deposit.";

impl Run {
    pub fn configure(&mut self, add_attester: &Receipt, add_token: &Receipt) {
        let attester = self.confirmed(add_attester, "addAttester");
        let token = self.confirmed(add_token, "addSupportedToken");
        let evidence = [attester.id(), token.id()];
        self.record(Step {
            actor: OPERATOR.into(),
            action: "configure".into(),
            title: "Operator adds itself as an attester and adds mUSDC as a supported token"
                .into(),
            phase: Phase::Setup,
            plain: plain(
                "Set up pool",
                None,
                "The operator sets up the pool",
                "The operator names itself as the party that approves users, and lets the pool accept mUSDC. This happens once, before anyone is approved or deposits.",
                &[
                    (
                        "public",
                        "The public sees the operator name itself as the approver and add mUSDC to the pool. No money moves.",
                    ),
                    (
                        "counterparty",
                        "A counterparty sees the same as the public: who approves users and which currency the pool accepts.",
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![attester, token],
            observations: CONFIGURE.for_all(&evidence),
            wallets: BTreeMap::new(),
        });
    }

    /// Records the operator attesting the scenario's two keys, one receipt each, and
    /// keeps the registry's attestations for later deposits.
    pub fn onboard(&mut self, receipts: &[Receipt; 2]) {
        let mut artifacts = Vec::new();
        for receipt in receipts {
            artifacts.push(self.confirmed(receipt, "addAttestation"));
            let event = receipt
                .logs
                .iter()
                .find_map(|log| AttestationAdded::decode_log_data(&log.data).ok())
                .expect("an AttestationAdded event");
            self.attest(
                event.leaf,
                Attested {
                    subject: event.subjectPubkeyHash,
                    attester: event.attester,
                    issued_at: event.issuedAt,
                    expires_at: event.expiresAt,
                },
            );
        }
        let evidence: Vec<u32> = artifacts.iter().map(Artifact::id).collect();
        let [a, b] = self.scenario.attested.map(|p| p.label);
        self.record(Step {
            actor: OPERATOR.into(),
            action: "onboard".into(),
            title: format!("Operator, as attester, attests {a}'s and {b}'s owner keys").into(),
            phase: Phase::Setup,
            plain: plain(
                "Approve users",
                None,
                &format!("{a} and {b} are approved to use the pool"),
                "The operator records an approval for each of them, which the spec places after an identity check off-chain. An approval names a pseudonym, not a person.",
                &[
                    (
                        "public",
                        "The public sees that two pseudonyms were approved, but not who they belong to.",
                    ),
                    (
                        "counterparty",
                        "A counterparty sees the same as the public: two pseudonyms were approved, but not who they belong to.",
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts,
            observations: ONBOARD.for_all(&evidence),
            wallets: BTreeMap::new(),
        });
    }

    pub fn fund(&mut self, mint: &Receipt, approve: &Receipt) {
        let amount = mint
            .logs
            .iter()
            .find_map(|log| TokenTransfer::decode_log_data(&log.data).ok())
            .expect("a mint Transfer event")
            .value;
        let mint = self.confirmed(mint, "mint");
        let approve = self.confirmed(approve, "approve");
        let evidence = [mint.id(), approve.id()];
        let amount = musdc(amount);
        self.record(Step {
            actor: OPERATOR.into(),
            action: "fund".into(),
            title: format!("Operator mints {amount} and approves the pool to pull it").into(),
            phase: Phase::Setup,
            plain: plain(
                "Fund operator",
                None,
                &format!("The operator is funded with {amount}"),
                "The operator creates the test currency and authorizes the pool to collect it at deposit time. With real USDC, this money would come from the operator's existing holdings.",
                &[
                    (
                        "public",
                        &format!(
                            "The public sees the operator's account get {amount} and let the pool collect it."
                        ),
                    ),
                    (
                        "counterparty",
                        &format!(
                            "A counterparty sees the same as the public: the operator's account gets {amount} and lets the pool collect it."
                        ),
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![mint, approve],
            observations: FUND.for_all(&evidence),
            wallets: BTreeMap::new(),
        });
    }

    pub(crate) fn deposit(
        &mut self,
        depositor: &ShieldedPersona,
        receipt: &Receipt,
        proof: &DepositProof,
        leaf: u64,
    ) {
        assert_eq!(
            self.attested.len(),
            2,
            "the deposit's recipient cell says two keys are attested"
        );
        let event = receipt
            .logs
            .iter()
            .find_map(|log| Deposit::decode_log_data(&log.data).ok())
            .expect("a Deposit event");
        let landed = self.confirmed(receipt, "deposit");
        let tx_id = landed.id();
        let proof = self.proof(
            "deposit",
            &proof.proof,
            &proof.public_inputs_as_array(),
            Some(tx_id),
        );
        let notes = self.notes(
            tx_id,
            &[EncryptedNote::new(event.encryptedNote.to_vec())],
            leaf,
        );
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
                &format!("{x} deposits"),
                Some(&format!("Deposit {amount} into the pool")),
                &format!("{amount} enter the pool for {x}"),
                &format!(
                    "The operator's account pays {amount} into the pool, and {x} gets a private balance of that amount. The proof shows that an approved pseudonym owns the balance without saying which one."
                ),
                &[
                    (
                        "public",
                        &format!(
                            "The public sees {amount} move from the operator's account into the pool, and that an approved pseudonym owns them, but not which one."
                        ),
                    ),
                    (
                        "counterparty",
                        &format!(
                            "A counterparty sees the same as the public: {amount} move from the operator's account into the pool, owned by an approved pseudonym, but not which one."
                        ),
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: [proof, landed].into_iter().chain(notes).collect(),
            observations: DEPOSIT.for_all(&[tx_id]),
            wallets: BTreeMap::new(),
        });
    }

    pub(crate) fn transfer(
        &mut self,
        sender: &ShieldedPersona,
        receipt: &Receipt,
        proof: &TransferProof,
        leaf: u64,
    ) {
        self.transferred = true;
        let event = receipt
            .logs
            .iter()
            .find_map(|log| PoolTransfer::decode_log_data(&log.data).ok())
            .expect("a Transfer event");
        let landed = self.confirmed(receipt, "transfer");
        let tx_id = landed.id();
        let proof = self.proof(
            "transfer",
            &proof.proof,
            &proof.public_inputs_as_array(),
            Some(tx_id),
        );
        let EncryptedTransferNotes { note_1, note_2 } =
            EncryptedTransferNotes::from_bytes(&event.encryptedNotes)
                .expect("two encrypted notes");
        let notes = self.notes(tx_id, &[note_1, note_2], leaf);

        let outputs = &self.notes[self.notes.len() - 2..];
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
        let (paid_id, counterparty_id) = (paid.id, paid.recipient.id);
        let keeps = if change.note.amount.is_zero() {
            "keeps no change".to_owned()
        } else {
            format!("keeps {kept} as change")
        };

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
        row.insert("recipient".into(), cell(counterparty.recipient, &[paid_id]));
        row.insert("amount".into(), cell(counterparty.amount, &[paid_id]));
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
                &format!("Pay {y}"),
                Some(&format!("Send {to_y} to {y}")),
                &format!("{x} sends {y} {to_y} inside the pool"),
                &format!(
                    "{x} pays {y} {to_y} and {keeps}, all inside the pool. Each new balance is an encrypted note on the chain that only its owner's viewing key opens, which is how {y} finds the payment."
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
            roles: BTreeMap::from([("counterparty".into(), counterparty_id.into())]),
            artifacts: [proof, landed].into_iter().chain(notes).collect(),
            observations,
            wallets: BTreeMap::new(),
        });
    }

    pub(crate) fn withdraw(
        &mut self,
        owner: &ShieldedPersona,
        receipt: &Receipt,
        proof: &WithdrawProof,
    ) {
        let event = receipt
            .logs
            .iter()
            .find_map(|log| Withdraw::decode_log_data(&log.data).ok())
            .expect("a Withdraw event");
        let to = self
            .scenario
            .payouts
            .iter()
            .find(|p| p.address == event.recipient)
            .expect("withdraws go to a payout persona");
        let source = self.withdraw_source(event.amount);
        let landed = self.confirmed(receipt, "withdraw");
        let tx_id = landed.id();
        let proof = self.proof(
            "withdraw",
            &proof.proof,
            &proof.public_inputs_as_array(),
            Some(tx_id),
        );
        let x = owner.label;
        let amount = musdc(event.amount);
        let spent = if self.transferred {
            "the note received in the transfer"
        } else {
            "the note from the deposit"
        };
        let linked = |linkage| Row {
            linkage,
            ..WITHDRAW_TRANSFER_OUTPUT
        };
        let (row, inference, traced) = match source {
            WithdrawSource::SoleDeposit => (
                WITHDRAW_SOLE_NOTE,
                "Because the pool held a single balance, the public can tell this payout spends the earlier deposit.".to_owned(),
                true,
            ),
            WithdrawSource::TransferOutput { deposit } => (
                WITHDRAW_TRANSFER_OUTPUT,
                format!(
                    "No deposit was {amount}, so the money must come from the payment inside the pool, and that payment must have drawn on the {} deposit.",
                    musdc(deposit)
                ),
                true,
            ),
            WithdrawSource::DepositEitherWay => (
                linked(inferable(LINKED_EITHER_WAY)),
                format!(
                    "A deposit was also {amount}, and only that deposit could have funded the payment inside the pool, so either way this payout traces back to the {amount} deposit."
                ),
                true,
            ),
            WithdrawSource::UnlinkedOutput => (
                linked(hidden(UNLINKED_OUTPUT)),
                format!(
                    "No deposit was {amount}, so the money must come from the payment inside the pool, but either deposit could have funded that payment, so the public cannot tell whose deposit paid."
                ),
                false,
            ),
            WithdrawSource::UnlinkedSameAmount => (
                linked(hidden(UNLINKED_SAME_AMOUNT)),
                format!(
                    "A deposit was also {amount}, so the public cannot tell whether this payout spends that deposit or the payment inside the pool, which either deposit could have funded."
                ),
                false,
            ),
        };
        let counterparty = if traced {
            format!(
                "A counterparty learns the same as the public: {amount} paid to an outside account and which deposit it traces back to, but not that {x} owns the account or whose balance paid."
            )
        } else {
            format!(
                "A counterparty learns the same as the public: {amount} paid to an outside account, but not which deposit it traces back to, that {x} owns the account or whose balance paid."
            )
        };
        self.record(Step {
            actor: owner.id.into(),
            action: "withdraw".into(),
            title: format!("{x} withdraws {amount} to {}, spending {spent}", to.label).into(),
            phase: Phase::Flow,
            plain: plain(
                &format!("{x} withdraws"),
                Some(&format!("Withdraw {amount} to your public account")),
                &format!("{x} takes {amount} out of the pool"),
                &format!(
                    "{x} converts {amount} of private balance into ordinary tokens at a public account {x} chose. Anyone can see the payout and where it went, but the proof does not say whose balance funded it."
                ),
                &[
                    (
                        "public",
                        &format!(
                            "The public sees {amount} paid to an outside account, but not that {x} owns it or whose balance paid. {inference}"
                        ),
                    ),
                    ("counterparty", &counterparty),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![proof, landed],
            observations: row.for_all(&[tx_id]),
            wallets: BTreeMap::new(),
        });
    }

    /// Which earlier note a withdrawal must spend, as the public can work it out. A
    /// note is withdrawn whole. With no transfer, the pool holds only deposit notes.
    /// After a transfer, the spent note is a transfer output or a deposit of the same
    /// amount, and a deposit without which the other deposits fall short must have
    /// funded the output.
    fn withdraw_source(&self, amount: U256) -> WithdrawSource {
        if !self.transferred {
            assert_eq!(
                self.deposited,
                [amount],
                "the linkage cell says the pool holds one note, of the withdrawn amount"
            );
            return WithdrawSource::SoleDeposit;
        }
        let total = self.deposited.iter().fold(U256::ZERO, |sum, d| sum + d);
        let forced: Vec<U256> = self
            .deposited
            .iter()
            .copied()
            .filter(|d| total - d < amount)
            .collect();
        match (self.deposited.contains(&amount), &forced[..]) {
            (false, &[deposit]) => WithdrawSource::TransferOutput { deposit },
            (true, &[deposit]) if deposit == amount => WithdrawSource::DepositEitherWay,
            (false, []) => WithdrawSource::UnlinkedOutput,
            (true, []) => WithdrawSource::UnlinkedSameAmount,
            _ => panic!(
                "a payment from one note leaves at most one deposit that had to fund it"
            ),
        }
    }

    /// Records a pool call that the wallet refused in simulation, so it was never
    /// broadcast.
    pub(crate) fn refuse(&mut self, attempt: Refused<'_>, revert: &[u8]) {
        assert!(
            self.scenario.refuses,
            "the header lists the simulating wallet"
        );
        let revert = revert_name(revert);
        let method = match attempt {
            Refused::WithdrawReplay { .. } => "withdraw",
            Refused::UnattestedDeposit { .. } => "deposit",
        };
        let (actor, title, plain, published, proof) = match attempt {
            Refused::WithdrawReplay { owner } => (
                OPERATOR,
                format!(
                    "Operator resubmits {}'s withdraw unchanged; the pool refuses it: {revert}",
                    owner.label
                ),
                plain(
                    "Refused replay",
                    Some(&format!("Send {}'s withdrawal a second time", owner.label)),
                    "A second payout from the same balance is refused",
                    "The same withdrawal is sent a second time. The pool keeps a marker for every balance already spent, so it refuses the copy and no money moves.",
                    &[
                        (
                            "public",
                            "The public sees nothing of this attempt, because the wallet tested the call and never sent it.",
                        ),
                        (
                            "counterparty",
                            "A counterparty sees nothing of this attempt either, because the wallet tested the call and never sent it.",
                        ),
                    ],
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
                    "Refused deposit",
                    Some(&format!(
                        "Deposit {} with an approval list you made yourself",
                        musdc(proof.public_inputs.amount)
                    )),
                    "A deposit from an unapproved pseudonym is refused",
                    &format!(
                        "{}, whom the operator never approved, proves her pseudonym is on an approval list she made herself. The pool checks the proof against its own list instead, so it refuses the deposit and no money moves.",
                        depositor.label
                    ),
                    &[
                        (
                            "public",
                            "The public sees nothing of this attempt, because the wallet tested the call and never sent it.",
                        ),
                        (
                            "counterparty",
                            "A counterparty sees nothing of this attempt either, because the wallet tested the call and never sent it.",
                        ),
                    ],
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
        let tx_id = self.next_id();
        let tx = Artifact::Tx(Tx {
            id: tx_id,
            chain_id: CHAIN_ID,
            from: owned(self.deployment.operator.as_slice()),
            to: owned(self.deployment.pool.as_slice()),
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
        });
    }

    fn record(&mut self, mut step: Step<'static>) {
        step.wallets = self.wallets();
        self.recorder.push(step);
    }

    /// A confirmed transaction with its calldata and decoded events. Folds the spent
    /// nullifiers and the token balances its events publish into the run.
    fn confirmed(
        &mut self,
        receipt: &Receipt,
        method: &'static str,
    ) -> Artifact<'static> {
        for log in &receipt.logs {
            if let Ok(e) = PoolTransfer::decode_log_data(&log.data) {
                self.spent.extend([e.nullifier1, e.nullifier2]);
            } else if let Ok(e) = Withdraw::decode_log_data(&log.data) {
                self.spent.insert(e.nullifier);
            } else if let Ok(e) = TokenTransfer::decode_log_data(&log.data) {
                if !e.from.is_zero() {
                    *self.balances.entry(e.from).or_default() -= e.value;
                }
                *self.balances.entry(e.to).or_default() += e.value;
            }
        }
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
            events: events(receipt),
            input: Some(owned(&receipt.input)),
        })
    }

    fn proof(
        &mut self,
        circuit: &'static str,
        bytes: &[u8],
        public_inputs: &[B256],
        verified_by: Option<u32>,
    ) -> Artifact<'static> {
        Artifact::Proof(Proof {
            id: self.next_id(),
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
    /// opens it, as a wallet scanning the chain would find it. Each note is held at
    /// `first_leaf` plus its position.
    fn notes(
        &mut self,
        carried_by: u32,
        envelopes: &[EncryptedNote],
        first_leaf: u64,
    ) -> Vec<Artifact<'static>> {
        let mut artifacts = Vec::new();
        for (element, envelope) in envelopes.iter().enumerate() {
            // Exactly one key opens each note, which the copy relies on when it
            // says a counterparty cannot read the other output.
            let opened: Vec<(&'static ShieldedPersona, PoolNote)> = self
                .scenario
                .transactors
                .iter()
                .filter_map(|p| {
                    Some((*p, decrypt_note(envelope, &p.viewing_key()).ok()?))
                })
                .collect();
            let [(recipient, note)] =
                <[_; 1]>::try_from(opened).unwrap_or_else(|opened| {
                    panic!("note {element} opens under {} viewing keys", opened.len())
                });
            let id = self.next_id();
            artifacts.push(Artifact::Note(Note {
                id,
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
            }));
            self.notes.push(Held {
                id,
                recipient,
                note,
                leaf: first_leaf + element as u64,
            });
        }
        artifacts
    }

    /// A transactor holds every note addressed to it whose nullifier the pool has not
    /// published; an account holds its token balance.
    fn wallets(&self) -> BTreeMap<Str<'static>, Vec<Balance<'static>>> {
        let mut wallets = BTreeMap::new();
        for persona in self.scenario.transactors {
            let held: Vec<&Held> = self.unspent(persona).collect();
            wallets.insert(
                persona.id.into(),
                vec![Balance {
                    asset: ASSET.into(),
                    kind: BalanceKind::Confidential,
                    amount: held
                        .iter()
                        .fold(U256::ZERO, |sum, h| sum + h.note.amount)
                        .to_string()
                        .into(),
                    notes: held.iter().map(|h| h.id).collect(),
                }],
            );
        }
        let accounts = self
            .scenario
            .payouts
            .iter()
            .map(|p| (p.id, p.address))
            .chain([(OPERATOR, self.deployment.operator)]);
        for (id, address) in accounts {
            let balance = self.balances.get(&address).copied().unwrap_or_default();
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

/// The note a withdrawal must have spent, as the public can derive it.
enum WithdrawSource {
    SoleDeposit,
    /// No deposit had the amount, and one deposit had to fund the transfer output.
    TransferOutput {
        deposit: U256,
    },
    /// One deposit had the amount and had to fund any transfer output of it.
    DepositEitherWay,
    /// No deposit had the amount, and either deposit could fund the transfer output.
    UnlinkedOutput,
    /// A deposit had the amount, and either deposit could fund a transfer output.
    UnlinkedSameAmount,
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
fn revert_name(data: &[u8]) -> String {
    ERRORS
        .into_iter()
        .find(|signature| data.starts_with(&keccak256(signature)[..4]))
        .map_or_else(|| Hex::from(data).to_string(), str::to_owned)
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

/// mUSDC with thousands separators and the decimals it needs, e.g. `1,500 mUSDC` or
/// `0.25 mUSDC`.
pub(crate) fn musdc(base_units: U256) -> String {
    let unit = U256::from(10u64).pow(U256::from(DECIMALS));
    let digits = (base_units / unit).to_string();
    let mut grouped = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    let fraction = base_units % unit;
    if !fraction.is_zero() {
        let fraction = format!(
            "{:0>width$}",
            fraction.to_string(),
            width = usize::from(DECIMALS)
        );
        grouped.push('.');
        grouped.push_str(fraction.trim_end_matches('0'));
    }
    format!("{grouped} mUSDC")
}

/// Plain copy for a business reader (trace SPEC Section 5.7).
fn plain(
    label: &str,
    command: Option<&str>,
    title: &str,
    body: &str,
    sees: &[(&str, &str)],
) -> Option<Plain<'static>> {
    Some(Plain {
        title: title.to_owned().into(),
        body: body.to_owned().into(),
        label: Some(label.to_owned().into()),
        command: command.map(|c| c.to_owned().into()),
        sees: sees
            .iter()
            .map(|(observer, sentence)| {
                ((*observer).to_owned().into(), (*sentence).to_owned().into())
            })
            .collect(),
    })
}

/// Decodes the receipt's pool, registry and token events. Note artifacts already
/// carry the encrypted payloads, so the events omit them.
fn events(receipt: &Receipt) -> Vec<Event<'static>> {
    let b = |v: B256| Hex::from(v.as_slice()).to_string();
    let a = |v: Address| Hex::from(v.as_slice()).to_string();
    receipt
        .logs
        .iter()
        .filter_map(|log| {
            let log = &log.data;
            let (name, args): (&str, Vec<(&str, String)>) =
                if let Ok(e) = Deposit::decode_log_data(log) {
                    (
                        "Deposit",
                        vec![
                            ("commitment", b(e.commitment)),
                            ("token", a(e.token)),
                            ("amount", e.amount.to_string()),
                        ],
                    )
                } else if let Ok(e) = PoolTransfer::decode_log_data(log) {
                    (
                        "Transfer",
                        vec![
                            ("nullifier1", b(e.nullifier1)),
                            ("nullifier2", b(e.nullifier2)),
                            ("commitment1", b(e.commitment1)),
                            ("commitment2", b(e.commitment2)),
                        ],
                    )
                } else if let Ok(e) = Withdraw::decode_log_data(log) {
                    (
                        "Withdraw",
                        vec![
                            ("nullifier", b(e.nullifier)),
                            ("recipient", a(e.recipient)),
                            ("token", a(e.token)),
                            ("amount", e.amount.to_string()),
                        ],
                    )
                } else if let Ok(e) = TokenAdded::decode_log_data(log) {
                    ("TokenAdded", vec![("token", a(e.token))])
                } else if let Ok(e) = AttesterAdded::decode_log_data(log) {
                    ("AttesterAdded", vec![("attester", a(e.attester))])
                } else if let Ok(e) = AttestationAdded::decode_log_data(log) {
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
                } else if let Ok(e) = TokenTransfer::decode_log_data(log) {
                    (
                        "ERC20.Transfer",
                        vec![
                            ("from", a(e.from)),
                            ("to", a(e.to)),
                            ("value", e.value.to_string()),
                        ],
                    )
                } else if let Ok(e) = Approval::decode_log_data(log) {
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
    token: Address,
    operator: Address,
    poc: Str<'static>,
) -> Header<'static> {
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
            secret: owned(p.viewing_secret()),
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
        poc,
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
        chapters: Vec::new(),
    }
}
