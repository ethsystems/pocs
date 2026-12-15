//! The fund's stories as demo traces, in `crates/trace-recorder/SPEC.md` form.
//! `run.rs` plays a story a move at a time and hands each move's receipts here;
//! `Trace` builds the step: its artifacts, a cell for every observer and field,
//! and every persona's holdings after it. It reads the chain only through the
//! fund's `Ledger`, which the receipts fill, so the wasm runner records the same
//! steps a native run does.
//!
//! The format has no place yet for five things the fund shows: what units are
//! worth in shares, the day, the day's orders, the transfer agent's register,
//! and proving time.
//! Each step carries them as `state` artifacts, which a consumer shows as data
//! and checks not at all. The agent's copy of each note, from the register
//! feed, is not sealring, so it is recorded `opened`, on the agent's word. A
//! payment the wallet refuses never reaches the chain, so its `reject` step has
//! no transaction, only a `state` artifact saying what was tried.

use std::collections::{
    BTreeMap,
    HashMap,
};

use alloy_primitives::{
    B256,
    U256,
    hex,
};
use alloy_sol_types::SolEvent;
use ark_bn254::Fr;
use serde::{
    Deserialize,
    Serialize,
};
use serde_json::{
    Value,
    json,
};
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
    Message,
    Note,
    NoteDomain,
    NoteLayout,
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

use crate::{
    agent::{
        Holder,
        PADDING_ID,
    },
    chain::{
        self,
        AttestationBatch,
        abi::{
            IAttestationRegistry,
            IFundToken,
            IShieldedPool,
        },
    },
    domain::{
        keys::{
            Registration,
            ViewingKey,
        },
        note::{
            LOCK_FREEZE,
            LOCK_HOLD,
        },
    },
    fund::{
        AGENT_KEYS,
        ALICE,
        BOB,
        CAROL,
        Fixed,
        Fund,
        INVESTORS,
        Receipt,
    },
    scenario::CUT_OFF_HOUR,
    types::Bytes32,
    wallet::Wallet,
};

/// How long a proof took, on what. A shell that does not measure it leaves
/// the proving state without it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proving {
    pub seconds: f64,
    pub threads: usize,
    pub machine: String,
}

/// A pool call the run proved and sent, with what the trace records of it.
pub struct Proved {
    pub receipt: Receipt,
    pub circuit: &'static str,
    pub public_inputs: Vec<Bytes32>,
    pub proof: Vec<u8>,
    pub proving: Option<Proving>,
    pub payload: Vec<u8>,
    /// The commitments it creates, in output order.
    pub outputs: Vec<Fr>,
}

/// What the seed sent: the attestation batch and its receipts, the issuer's
/// allowlisting and mint, the agent's approval, its deposit and its freeze.
pub struct Seeded {
    pub batch: AttestationBatch,
    pub attested: Vec<Receipt>,
    pub issued: Vec<Receipt>,
    pub approve: Receipt,
    pub deposit: Proved,
    pub freeze: Proved,
}

/// The agent's claims on a holder's note (SPEC, Claims).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Claim {
    Freeze,
    Release,
    Seize,
}

const OBSERVERS: [&str; 3] = ["public", "counterparty", "agent"];
const FIELDS: [(&str, &str); 6] = [
    ("sender", "Sender"),
    ("recipient", "Recipient"),
    ("amount", "Amount"),
    ("asset", "Asset"),
    ("linkage", "Linkage"),
    ("policy_state", "Locks and eligibility"),
];
const ISSUER: &str = "issuer";
const RELAYER_ID: &str = "relayer";
const CUSTODIAN: &str = "custodian";
/// Key ids, scoped to the persona that holds them.
const VIEWING: &str = "viewing";
const DOMAIN: &str = "sn-recipient-v1";
const DOMAIN_TAG: &str = "shielded-notes-recipient-v1";
const NOTE_LAYOUT: &str = "mmf-note";
/// `wallet.rs`: each payload element's AAD is this, then the output's index.
const PAYLOAD_AAD: &[u8] = b"shielded-notes-payload";
const UNITS: &str = "units";
const SHARES: &str = "shares";
const CHAIN_ID: u64 = 31337;

const ONE_FUND: &str = "The pool holds one fund's units.";
const SPENDER_HIDDEN: &str =
    "The proof hides which note was spent and whose; the relayer sends it.";
const CLAIM_HIDDEN: &str =
    "The proof hides that it is a claim, and which note it spends; the relayer sends it.";
const COMMITMENTS_HIDE_OWNERS: &str = "The commitments hide their owners.";
const COMMITMENTS_HIDE_UNITS: &str = "Units are inside the commitments.";
const UNLINKED: &str = "Nullifiers and commitments don't tie it to any earlier note.";
const LOCKS_INSIDE: &str = "Locks are inside the commitments.";
const NO_UNITS_MOVE: &str = "No confidential units move.";
const FEED_OWNERS: &str = "The register feed names each output's owner value, which the agent maps to an investor ID.";
const FEED_UNITS: &str = "The register feed carries each output's units.";
const FEED_FOLLOWS: &str = "With every investor's nullifier key, the agent follows each note from its spend to the new notes.";
const FEED_LOCKS: &str = "The register feed carries each output's lock terms.";
const NO_LOCK: &str = "The opening carries the note's lock terms: none.";

/// One `(level, why, evidence)` per field, in `FIELDS` order.
type Cells<'s> = [(Level, &'s str, &'s [u32]); 6];
type Row = BTreeMap<Str<'static>, Cell<'static>>;
type Observations = BTreeMap<Str<'static>, Row>;

/// The ids each step's cells cite: its `state` artifacts.
struct Snapshot {
    artifacts: Vec<Artifact<'static>>,
    pool: u32,
    register: u32,
}

/// What the public could count today, for the checkpoint's inference.
#[derive(Default)]
struct Today {
    /// The aggregate deposit and its units.
    deposit: Option<(u32, u64)>,
    transfers: Vec<u32>,
    /// Each withdrawal and its units.
    withdrawals: Vec<(u32, u64)>,
}

/// The two copies of one output: the holder's, sealed to its viewing key, and the
/// agent's, from the register feed.
struct Output {
    holder: u32,
    feed: u32,
    recipient: &'static str,
    units: u64,
    /// `(reason, release_after)`, `(0, 0)` for none.
    lock: (u64, u64),
}

/// A pool call's artifacts: its proof, its transaction, the notes it creates and
/// its proving time.
struct PoolCall {
    artifacts: Vec<Artifact<'static>>,
    tx: u32,
    outputs: Vec<Output>,
}

impl PoolCall {
    fn holders(&self) -> Vec<u32> {
        self.outputs.iter().map(|o| o.holder).collect()
    }

    fn feeds(&self) -> Vec<u32> {
        self.outputs.iter().map(|o| o.feed).collect()
    }

    /// The notes addressed to `recipient`, or the transaction if there are none.
    fn notes_to(&self, recipient: &str) -> Vec<u32> {
        let notes: Vec<u32> = self
            .outputs
            .iter()
            .filter(|o| o.recipient == recipient)
            .map(|o| o.holder)
            .collect();
        if notes.is_empty() {
            vec![self.tx]
        } else {
            notes
        }
    }
}

pub struct Trace {
    recorder: Recorder<'static>,
    last_id: u32,
    mock_proofs: bool,
    day: u64,
    /// The current day's epoch.
    epoch: u64,
    today: Today,
    /// Each holder copy's note id, by commitment, for the balances that list it.
    held: HashMap<B256, u32>,
}

impl Trace {
    /// `poc` is the header's: `Run::new` names the kit and `Run::resume` takes it from
    /// the recorded trace, so the kit's path is not compiled into the wasm build.
    pub fn begin(
        f: &Fund,
        poc: Str<'static>,
        scenario: &'static str,
        title: &str,
        summary: &str,
    ) -> Self {
        Self {
            recorder: Recorder::new(header(f, poc, scenario, title, summary)),
            last_id: 0,
            mock_proofs: f.chain.deployed.mock_proofs,
            day: 0,
            epoch: f.env().epoch,
            today: Today::default(),
            held: HashMap::new(),
        }
    }

    /// Call once the chain's clock has moved to the next day's epoch.
    pub fn next_day(&mut self, f: &Fund) {
        self.day += 1;
        self.epoch = f.env().epoch;
        self.today = Today::default();
    }

    pub fn recorder(&self) -> &Recorder<'static> {
        &self.recorder
    }

    pub fn into_recorder(self) -> Recorder<'static> {
        self.recorder
    }

    /// Puts back the recorded setup steps in place of the ones just rebuilt,
    /// which differ only in what every run changes: hashes, proofs and gas.
    pub fn restore(
        &mut self,
        setup: Vec<Step<'static>>,
    ) -> Result<(), serde_json::Error> {
        let header = Header::deserialize(serde_json::to_value(self.recorder.header())?)?;
        self.recorder = Recorder::new(header);
        for step in setup {
            self.recorder.push(step);
        }
        Ok(())
    }

    fn next_id(&mut self) -> u32 {
        self.last_id += 1;
        self.last_id
    }

    /// The seed (SPEC, Deployment Parameters), as one step: the agent attests its
    /// own owner value with padding, the issuer mints one share, and the agent
    /// deposits it into its own note and freezes it through the claim path.
    pub fn seed(&mut self, f: &mut Fund, seeded: &Seeded) {
        self.sync(f);
        let mut artifacts = Vec::new();
        let mut txs = Vec::new();
        for receipt in &seeded.attested {
            let tx = self.tx(receipt, "addAttestations", false);
            txs.push(tx.id());
            artifacts.push(tx);
        }
        artifacts.push(self.batch_state(f, &seeded.batch));
        let [allowlist, mint] = &seeded.issued[..] else {
            panic!("setAllowlisted, then mint");
        };
        for (receipt, method) in [
            (allowlist, "setAllowlisted"),
            (mint, "mint"),
            (&seeded.approve, "approve"),
        ] {
            let tx = self.tx(receipt, method, false);
            txs.push(tx.id());
            artifacts.push(tx);
        }
        let deposit = self.pool_call(f, &seeded.deposit, "deposit");
        let freeze = self.pool_call(f, &seeded.freeze, "transfer");
        txs.extend([deposit.tx, freeze.tx]);
        let snapshot = self.snapshot(f, None);

        let deposit_tx = [deposit.tx];
        let freeze_tx = [freeze.tx];
        let both = [deposit.tx, freeze.tx];
        let notes = [deposit.holders(), freeze.holders()].concat();
        let feeds = [deposit.feeds(), freeze.feeds()].concat();
        let freeze_feeds = freeze.feeds();
        let public: Cells = [
            (
                Level::Visible,
                "Every seed transaction comes from the agent's address, which is also the issuer's here.",
                &txs,
            ),
            (
                Level::Inferable,
                "No investor is attested yet, so the seed's note can only be the agent's.",
                &deposit_tx,
            ),
            (
                Level::Visible,
                "The Deposit event shows one unit, paid with one share.",
                &deposit_tx,
            ),
            (Level::Visible, ONE_FUND, &deposit_tx),
            (
                Level::Inferable,
                "The pool holds only the seed's note, so the transfer after the deposit must spend it.",
                &both,
            ),
            (
                Level::Inferable,
                "The freeze is inside the new commitment, but the protocol freezes the seed for good.",
                &freeze_tx,
            ),
        ];
        let agent: Cells = [
            (
                Level::Visible,
                "The agent sent every seed transaction.",
                &txs,
            ),
            (Level::Visible, "The seed is the agent's own note.", &notes),
            (Level::Visible, "One unit.", &feeds),
            (Level::Visible, ONE_FUND, &deposit_tx),
            (
                Level::Visible,
                "The agent froze its own seed note.",
                &freeze_tx,
            ),
            (
                Level::KeyGated,
                "The register feed carries the freeze: released only through the claim path.",
                &freeze_feeds,
            ),
        ];
        let title = format!(
            "{}: the transfer agent seeds the pool with one frozen unit",
            self.when()
        );
        artifacts.extend(deposit.artifacts);
        artifacts.extend(freeze.artifacts);
        artifacts.extend(snapshot.artifacts);
        let observations = observations([public, public, agent]);
        let copy = plain(
            "The fund opens its omnibus account".into(),
            "The fund opens an omnibus account beside its token: one account that holds the shares of every investor who subscribes privately. The transfer agent puts in one share of its own and freezes it, so the account is never empty.".into(),
            "Set up",
            None,
            &[
                (
                    "public",
                    "The public sees the transfer agent open the account with one share.".into(),
                ),
                (
                    "counterparty",
                    "An investor sees what the public sees: the transfer agent opens the account with one share.".into(),
                ),
                (
                    "agent",
                    "The transfer agent made every transaction here, and holds the frozen share.".into(),
                ),
            ],
        );
        self.push(
            f,
            step(
                "agent",
                "seed",
                title,
                copy,
                BTreeMap::new(),
                artifacts,
                observations,
            ),
        );
    }

    /// The investors who `joined`, each with the registration it signed, and the
    /// attestation batch that attests them.
    pub fn attest(
        &mut self,
        f: &mut Fund,
        joined: &[(usize, Registration, [u8; 64])],
        batch: &AttestationBatch,
        receipts: &[Receipt],
    ) {
        self.sync(f);
        let mut artifacts = Vec::new();
        let mut messages = Vec::new();
        for (i, registration, signature) in joined {
            let id = self.next_id();
            messages.push(id);
            artifacts.push(Artifact::Message(Message {
                id,
                channel: "onboarding".into(),
                from: INVESTORS[*i].id.into(),
                to: "agent".into(),
                body: json!({
                    "investor_id": registration.investor_id,
                    "pk": {
                        "x": hex::encode_prefixed(registration.pk.x),
                        "y": hex::encode_prefixed(registration.pk.y),
                    },
                    "nk_hash": fr_hex(registration.nk_hash),
                    "vpk": hex::encode_prefixed(registration.vpk.to_sec1_bytes()),
                    "signature": hex::encode_prefixed(signature),
                }),
            }));
        }
        let mut txs = Vec::new();
        for receipt in receipts {
            let tx = self.tx(receipt, "addAttestations", false);
            txs.push(tx.id());
            artifacts.push(tx);
        }
        let batch_state = self.batch_state(f, batch);
        let batch_id = batch_state.id();
        artifacts.push(batch_state);
        let snapshot = self.snapshot(f, None);
        let names: Vec<&str> = joined.iter().map(|(i, ..)| INVESTORS[*i].label).collect();
        let title = format!(
            "{}: the transfer agent attests {} in a batch of {}",
            self.when(),
            list(&names),
            batch.owners().count()
        );

        let tx = &txs[..];
        let agent_knows = [&messages[..], &[batch_id]].concat();
        let public: Cells = [
            (
                Level::Visible,
                "addAttestations is sent from the transfer agent's address, the registry's attester.",
                tx,
            ),
            (
                Level::Visible,
                "AttestationAdded lists each owner value: a pseudonym nothing on-chain ties to an investor.",
                tx,
            ),
            (Level::NotApplicable, "Attesting moves no units.", &[]),
            (Level::NotApplicable, "Attesting moves no units.", &[]),
            (
                Level::Hidden,
                "The batch is padded with fresh owner values, so the public cannot tell how many are new investors.",
                tx,
            ),
            (
                Level::Visible,
                "Each attestation's generation and expiry date are public.",
                tx,
            ),
        ];
        let mut investor = public;
        investor[1] = (
            Level::Visible,
            "An investor finds its own owner value in the batch, and learns nothing about the others.",
            tx,
        );
        let agent: Cells = [
            (Level::Visible, "The agent sent the batch.", tx),
            (
                Level::Visible,
                "The agent computed each owner value from a signed registration and records it against the investor ID.",
                &agent_knows,
            ),
            (Level::NotApplicable, "Attesting moves no units.", &[]),
            (Level::NotApplicable, "Attesting moves no units.", &[]),
            (
                Level::Visible,
                "The agent knows which owner values are investors' and which are its padding.",
                &[batch_id],
            ),
            (
                Level::Visible,
                "The agent checked each investor's jurisdiction and the caps before attesting.",
                &agent_knows,
            ),
        ];
        artifacts.extend(snapshot.artifacts);
        let observations = observations([public, investor, agent]);
        let copy = plain(
            self.on("Investors pass eligibility checks"),
            format!(
                "{} send their KYC and eligibility information to the transfer agent, which approves them and enrolls their wallets in one batch. They can now hold the fund's shares, but none has subscribed yet.",
                list(&names)
            ),
            "Eligibility",
            Some(format!("Approve {} in one batch", list(&names))),
            &[
                (
                    "public",
                    format!(
                        "The public sees a batch of {} approvals, but not whom they are for or how many belong to new investors.",
                        batch.owners().count()
                    ),
                ),
                (
                    "counterparty",
                    "Each investor finds their own approval in the batch, and learns nothing about the others.".into(),
                ),
                (
                    "agent",
                    "The transfer agent knows whom it approved, and which approvals in the batch are padding.".into(),
                ),
            ],
        );
        self.push(
            f,
            step(
                "agent",
                "onboard",
                title,
                copy,
                BTreeMap::new(),
                artifacts,
                observations,
            ),
        );
    }

    /// The day's cut-off (SPEC, Subscription, step 1, and Redemption, step 2):
    /// the transfer agent closes the orders that reached it by then. Each
    /// subscription is an off-chain order, `(investor, usd)` at USD 1 a share,
    /// whose cash the agent has confirmed. Each redemption is a transfer to the
    /// agent that the chain already carries, and the agent finds it with
    /// `redemptions`. Call it once the chain's clock has passed `CUT_OFF_HOUR`.
    pub fn close_orders(&mut self, f: &mut Fund, subscriptions: &[(usize, u64)]) {
        self.sync(f);
        let env = f.env();
        let cut_off =
            env.timestamp - env.timestamp % crate::EPOCH_SECONDS + CUT_OFF_HOUR * 3_600;
        assert!(env.timestamp >= cut_off, "the clock has passed the cut-off");
        let cut_off_text = format!("{CUT_OFF_HOUR}:00 UTC");

        let mut artifacts = Vec::new();
        let mut evidence = Vec::new();
        let mut subscribed = Vec::new();
        for &(i, usd) in subscriptions {
            let investor = INVESTORS[i];
            let id = self.next_id();
            evidence.push(id);
            artifacts.push(Artifact::Message(Message {
                id,
                channel: "orders".into(),
                from: investor.id.into(),
                to: "agent".into(),
                body: json!({
                    "order": "subscription",
                    "investor_id": investor.investor_id,
                    "usd": format!("{usd}.00"),
                }),
            }));
            subscribed.push(json!({
                "holder": investor.investor_id,
                "persona": investor.id,
                "usd": format!("{usd}.00"),
                "shares": usd.to_string(),
                "cash_received": true,
            }));
        }
        let view = f.view();
        let redemptions = f.agent.redemptions(&view);
        let mut redeemed = Vec::new();
        let mut redeemers = Vec::new();
        for r in &redemptions {
            let investor = INVESTORS
                .iter()
                .find(|p| p.investor_id == r.investor_id.as_str())
                .expect("an investor redeems");
            evidence.push(self.held[&chain::b256(r.commitment)]);
            redeemers.push((investor.label, amount(u128::from(r.units))));
            redeemed.push(json!({
                "holder": investor.investor_id,
                "persona": investor.id,
                "units": fraction(u128::from(r.units)),
            }));
        }
        let state = self.next_id();
        evidence.push(state);
        artifacts.push(Artifact::State(State {
            id: state,
            label: "The day's orders".into(),
            data: json!({
                "cut_off": utc(cut_off),
                "share_price_usd": "1.00",
                "subscriptions": subscribed,
                "subscriptions_usd": format!(
                    "{}.00",
                    subscriptions.iter().map(|(_, usd)| usd).sum::<u64>()
                ),
                "redemptions": redeemed,
                "redemptions_units": fraction(
                    redemptions.iter().map(|r| u128::from(r.units)).sum()
                ),
            }),
        }));
        let snapshot = self.snapshot(f, None);
        artifacts.extend(snapshot.artifacts);

        let mut counts = Vec::new();
        if !subscriptions.is_empty() {
            counts.push(plural(subscriptions.len(), "subscription"));
        }
        if !redemptions.is_empty() {
            counts.push(plural(redemptions.len(), "redemption"));
        }
        let counts: Vec<&str> = counts.iter().map(String::as_str).collect();
        let title = format!(
            "{}: the transfer agent closes {} at the {cut_off_text} cut-off",
            self.when(),
            list(&counts)
        );

        let public = off_chain("The orders close outside the chain.", &evidence);
        let investor = off_chain("An investor knows only its own order.", &evidence);
        let agent: Cells = [
            (
                Level::Visible,
                "The agent knows who placed each order.",
                &evidence,
            ),
            (
                Level::Visible,
                "Subscribed units go to each investor's own holding; redeemed units have come to the agent's.",
                &evidence,
            ),
            (Level::Visible, "Each order states its amount.", &evidence),
            (
                Level::Visible,
                "The orders are for the fund's shares.",
                &evidence,
            ),
            (Level::NotApplicable, "No note moves at the cut-off.", &[]),
            (
                Level::Visible,
                "Only investors the agent approved can place orders.",
                &evidence,
            ),
        ];
        let observations = observations([public, investor, agent]);

        let mut body = Vec::new();
        if !subscriptions.is_empty() {
            let names: Vec<&str> = subscriptions
                .iter()
                .map(|(i, _)| INVESTORS[*i].label)
                .collect();
            let usd: Vec<String> = subscriptions
                .iter()
                .map(|(_, usd)| usd.to_string())
                .collect();
            let usd: Vec<&str> = usd.iter().map(String::as_str).collect();
            body.push(format!(
                "{} {} ordered USD {} of shares. They place their orders and pay the cash outside the chain, as with any fund.",
                list(&names),
                if names.len() == 1 { "has" } else { "have" },
                list(&usd)
            ));
        }
        if !redeemers.is_empty() {
            let names: Vec<&str> = redeemers.iter().map(|(name, _)| *name).collect();
            let units: Vec<&str> =
                redeemers.iter().map(|(_, units)| units.as_str()).collect();
            body.push(format!(
                "{} redeemed {} units before the cut-off.",
                list(&names),
                list(&units)
            ));
        }
        body.push(if subscriptions.is_empty() {
            "At the cut-off the transfer agent closes the day's orders.".to_string()
        } else {
            "At the cut-off the transfer agent confirms the cash and closes the day's orders.".to_string()
        });
        body.push(if subscriptions.len() + redeemers.len() == 1 {
            "The chain shows only the day's total, not who placed the order.".to_string()
        } else {
            "It processes them as one batch, so the chain shows only the day's totals."
                .to_string()
        });
        let copy = plain(
            self.on(&format!(
                "The day's orders close at the {cut_off_text} cut-off"
            )),
            body.join(" "),
            self.repeat("Cut-off"),
            Some(format!(
                "Close the day's orders at the {cut_off_text} cut-off"
            )),
            &[
                (
                    "public",
                    "The public sees nothing: the orders close outside the chain.".into(),
                ),
                (
                    "counterparty",
                    "Each investor knows only their own order.".into(),
                ),
                (
                    "agent",
                    if subscriptions.is_empty() {
                        "The transfer agent sees every order: who placed it and for how much.".into()
                    } else {
                        "The transfer agent sees every order: who placed it, for how much, and the cash received.".into()
                    },
                ),
            ],
        );
        self.push(
            f,
            step(
                "agent",
                "close",
                title,
                copy,
                BTreeMap::new(),
                artifacts,
                observations,
            ),
        );
    }

    /// The issuer's side of a deposit: it allowlists the agent and mints it the
    /// shares the deposit will pull.
    pub fn issue(&mut self, f: &mut Fund, receipts: &[Receipt]) {
        self.sync(f);
        let [allowlist, mint] = receipts else {
            panic!("setAllowlisted, then mint");
        };
        let allowlist = self.tx(allowlist, "setAllowlisted", false);
        let mint = self.tx(mint, "mint", false);
        let shares = token_moved(&mint);
        let txs = [allowlist.id(), mint.id()];
        let snapshot = self.snapshot(f, None);
        let title = format!(
            "{}: the issuer mints {} for the transfer agent",
            self.when(),
            count(shares, "share")
        );
        let cells: Cells = [
            (
                Level::Visible,
                "setAllowlisted and mint are sent by the issuer in the clear.",
                &txs,
            ),
            (
                Level::Visible,
                "The mint names the transfer agent's address.",
                &txs,
            ),
            (
                Level::Visible,
                "The token's Transfer event carries the shares minted: what the agent will deposit.",
                &txs[1..],
            ),
            (Level::Visible, "The fund token is the call target.", &txs),
            (Level::NotApplicable, NO_UNITS_MOVE, &[]),
            (
                Level::Visible,
                "The agent's address is allowlisted in public.",
                &txs[..1],
            ),
        ];
        let mut artifacts = vec![allowlist, mint];
        artifacts.extend(snapshot.artifacts);
        let observations = observations([cells, cells, cells]);
        let copy = plain(
            self.on(&format!(
                "The issuer creates {} shares for the day's subscriptions",
                amount(shares)
            )),
            "Once the cash for the day's subscriptions has arrived, the issuer creates the matching shares on the public token, in the transfer agent's name. The transfer agent then moves them into the omnibus account.".into(),
            "Mint",
            Some(format!(
                "Create {} shares for the transfer agent",
                amount(shares)
            )),
            &[
                (
                    "public",
                    format!(
                        "The public sees {} new shares go to the transfer agent: the day's subscriptions in total.",
                        amount(shares)
                    ),
                ),
                (
                    "counterparty",
                    format!(
                        "An investor sees what the public sees: {} new shares go to the transfer agent, the day's subscriptions in total.",
                        amount(shares)
                    ),
                ),
                (
                    "agent",
                    "The transfer agent sees the same mint, and knows it is the day's subscriptions it will deposit.".into(),
                ),
            ],
        );
        self.push(
            f,
            step(
                ISSUER,
                "issue",
                title,
                copy,
                BTreeMap::new(),
                artifacts,
                observations,
            ),
        );
    }

    /// The day's aggregate deposit into the agent's own note, with the agent's
    /// approval of the pool.
    pub fn deposit(&mut self, f: &mut Fund, approve: &Receipt, proved: &Proved) {
        self.sync(f);
        let approve = self.tx(approve, "approve", false);
        let call = self.pool_call(f, proved, "deposit");
        let snapshot = self.snapshot(f, None);
        let units = call.outputs[0].units;
        self.today.deposit = Some((call.tx, units));
        let title = format!(
            "{}: the transfer agent deposits the day's {} as one aggregate",
            self.when(),
            count(u128::from(units), "unit")
        );

        let txe = [call.tx];
        let holders = call.holders();
        let feeds = call.feeds();
        let public: Cells = [
            (
                Level::Visible,
                "The deposit is sent and funded by the transfer agent's address.",
                &txe,
            ),
            (
                Level::Inferable,
                "The commitment hides the owner, but the agent deposits the day's total into its own note.",
                &txe,
            ),
            (
                Level::Visible,
                "The Deposit event carries the units and the shares pulled: the day's total subscriptions.",
                &txe,
            ),
            (Level::Visible, ONE_FUND, &txe),
            (
                Level::Hidden,
                "Nothing ties the deposit to any investor.",
                &txe,
            ),
            (
                Level::Hidden,
                "The note's lock is inside its commitment.",
                &txe,
            ),
        ];
        let agent: Cells = [
            (
                Level::Visible,
                "The agent built and sent the deposit.",
                &txe,
            ),
            (
                Level::Visible,
                "The deposit goes to the agent's own owner value.",
                &holders,
            ),
            (Level::Visible, "The agent chose the amount.", &txe),
            (Level::Visible, ONE_FUND, &txe),
            (
                Level::KeyGated,
                "The register feed, opened with the register key, carries the note's opening.",
                &feeds,
            ),
            (
                Level::KeyGated,
                "The register feed carries the note's lock terms: none.",
                &feeds,
            ),
        ];
        let mut artifacts = vec![approve];
        artifacts.extend(call.artifacts);
        artifacts.extend(snapshot.artifacts);
        let observations = observations([public, public, agent]);
        let units_text = amount(u128::from(units));
        let copy = plain(
            self.on("The day's subscriptions enter the omnibus account in one deposit"),
            format!(
                "The transfer agent moves the day's {units_text} units into the omnibus account in a single deposit, so no one can match an amount to an investor. Inside the account, the units are the transfer agent's until it hands them out."
            ),
            "Deposit",
            Some(format!(
                "Deposit the day's {units_text} units into the omnibus account"
            )),
            &[
                (
                    "public",
                    format!(
                        "The public sees one deposit of {units_text} units into the omnibus account, but not who subscribed or for how much."
                    ),
                ),
                (
                    "counterparty",
                    format!(
                        "An investor sees the same deposit of {units_text} units as the public, and cannot tell from it who else subscribed or for how much."
                    ),
                ),
                (
                    "agent",
                    "The transfer agent made the deposit, into its own holding inside the account.".into(),
                ),
            ],
        );
        self.push(
            f,
            step(
                "agent",
                "deposit",
                title,
                copy,
                BTreeMap::new(),
                artifacts,
                observations,
            ),
        );
    }

    /// One transfer of the day's hand-out tree. An output with a holding period
    /// goes through the claim path, which looks the same on-chain.
    pub fn hand_out(&mut self, f: &mut Fund, proved: &Proved) {
        self.sync(f);
        let call = self.pool_call(f, proved, "transfer");
        let snapshot = self.snapshot(f, None);
        let deposit = self.today.deposit.expect("the day's deposit").0;
        self.today.transfers.push(call.tx);

        let investors: Vec<&Output> = call
            .outputs
            .iter()
            .filter(|o| o.recipient != "agent")
            .collect();
        let held = investors.iter().find(|o| o.lock.0 == LOCK_HOLD);
        let shown = held.or(investors.first()).expect("an investor's note");
        let roles = BTreeMap::from([("counterparty".into(), Str::from(shown.recipient))]);
        let hold_why = held.map(|o| {
            format!(
                "The opening carries the hold: spendable from day {}.",
                self.day_of(o.lock.1)
            )
        });

        let txe = [call.tx];
        let after_deposit = [deposit, call.tx];
        let shown_notes = [shown.holder];
        let feeds = call.feeds();
        let tx_and_feeds = [&txe[..], &feeds].concat();
        let public: Cells = [
            (
                Level::Inferable,
                "A transfer right after the day's aggregate deposit is most likely the agent's hand-out; the proof itself hides who spent.",
                &after_deposit,
            ),
            (Level::Hidden, COMMITMENTS_HIDE_OWNERS, &txe),
            (Level::Hidden, COMMITMENTS_HIDE_UNITS, &txe),
            (Level::Visible, ONE_FUND, &txe),
            (
                Level::Inferable,
                "N subscriptions take N - 1 hand-out transfers, so the transfers after the deposit hint at how many investors subscribed.",
                &after_deposit,
            ),
            (
                Level::Hidden,
                if held.is_some() {
                    "The hold is inside its commitment, and the claim path it takes looks like any transfer."
                } else {
                    LOCKS_INSIDE
                },
                &txe,
            ),
        ];
        let investor: Cells = [
            (
                Level::Inferable,
                "The note's opening doesn't name the sender, but a note right after subscribing is the agent's hand-out.",
                &shown_notes,
            ),
            (
                Level::KeyGated,
                "Its viewing key opens its own note, addressed to its owner value.",
                &shown_notes,
            ),
            (
                Level::KeyGated,
                "The opened note carries its units.",
                &shown_notes,
            ),
            (Level::Visible, ONE_FUND, &txe),
            (
                Level::Hidden,
                "It sees only its own note, not the other output or the rest of the tree.",
                &txe,
            ),
            (
                Level::KeyGated,
                hold_why.as_deref().unwrap_or(NO_LOCK),
                &shown_notes,
            ),
        ];
        let agent: Cells = [
            (
                Level::Visible,
                if held.is_some() {
                    "The agent signed the hand-out with its claim key, which a held note needs, and proved it; the relayer sent it."
                } else {
                    "The agent signed and proved the hand-out from its own note; the relayer sent it."
                },
                &txe,
            ),
            (Level::KeyGated, FEED_OWNERS, &feeds),
            (Level::KeyGated, FEED_UNITS, &feeds),
            (Level::Visible, ONE_FUND, &txe),
            (Level::KeyGated, FEED_FOLLOWS, &tx_and_feeds),
            (Level::KeyGated, FEED_LOCKS, &feeds),
        ];
        let parts: Vec<String> = call
            .outputs
            .iter()
            .map(|o| match o.recipient {
                "agent" => {
                    format!("keeps {} for the next round", whole(u128::from(o.units)))
                }
                id if o.lock.0 == LOCK_HOLD => format!(
                    "{} {} units, held until day {}",
                    label(id),
                    whole(u128::from(o.units)),
                    self.day_of(o.lock.1)
                ),
                id => format!("{} {} units", label(id), whole(u128::from(o.units))),
            })
            .collect();
        let title = format!(
            "{}: the transfer agent hands {}",
            self.when(),
            list(&parts.iter().map(String::as_str).collect::<Vec<_>>())
        );
        let mut artifacts = call.artifacts;
        artifacts.extend(snapshot.artifacts);
        let observations = observations([public, investor, agent]);
        let names: Vec<&str> = investors.iter().map(|o| label(o.recipient)).collect();
        let amounts: Vec<String> = investors
            .iter()
            .map(|o| amount(u128::from(o.units)))
            .collect();
        let amounts: Vec<&str> = amounts.iter().map(String::as_str).collect();
        let mut body = match names[..] {
            [one] => format!(
                "{one} receives the units inside the omnibus account, and {one}'s wallet finds them with {one}'s own key."
            ),
            _ => "Each investor receives their units inside the omnibus account, and their wallet finds them with a key only they hold.".to_string(),
        };
        if let Some(kept) = call.outputs.iter().find(|o| o.recipient == "agent") {
            body += &format!(
                " The transfer agent keeps the other {} units for its next transfer, which splits them again.",
                amount(u128::from(kept.units))
            );
        }
        let held_text =
            held.map(|o| format!(", held until day {}", self.day_of(o.lock.1)));
        if let Some(o) = held {
            body += &format!(
                " {}'s units are held until day {} under the fund's lock-up.",
                label(o.recipient),
                self.day_of(o.lock.1)
            );
        }
        let held_title = held
            .map(|o| {
                format!(
                    ", {}'s held until day {}",
                    label(o.recipient),
                    self.day_of(o.lock.1)
                )
            })
            .unwrap_or_default();
        let copy = plain(
            self.on(&format!(
                "{} {} {} units privately{held_title}",
                list(&names),
                if names.len() == 1 { "receives" } else { "receive" },
                list(&amounts)
            )),
            body,
            format!("Hand out to {}", list(&names)),
            Some(format!(
                "Hand {} {} units{held_title}",
                list(&names),
                list(&amounts)
            )),
            &[
                (
                    "public",
                    "The public sees one more transfer inside the account, likely the transfer agent handing out the day's subscriptions, but not who received what or how much.".into(),
                ),
                (
                    "counterparty",
                    format!(
                        "{}'s wallet finds {} units{}. The note does not name the sender, but units that arrive right after subscribing are most likely the transfer agent's hand-out. The wallet sees nothing of the transfer's other output.",
                        label(shown.recipient),
                        amount(u128::from(shown.units)),
                        held_text.as_deref().unwrap_or("")
                    ),
                ),
                (
                    "agent",
                    "The transfer agent reads every new holding with its key, so its register shows who received what.".into(),
                ),
            ],
        );
        self.push(
            f,
            step(
                "agent",
                "transfer",
                title,
                copy,
                roles,
                artifacts,
                observations,
            ),
        );
    }

    /// The fund's daily reinvestment into the pool: `m` rises, and every note is
    /// worth more shares without changing.
    pub fn reinvest(&mut self, f: &mut Fund, receipt: &Receipt) {
        self.sync(f);
        let tx = self.tx(receipt, "reinvest", false);
        let shares = token_moved(&tx);
        let txe = [tx.id()];
        let snapshot = self.snapshot(f, None);
        let value = [tx.id(), snapshot.pool];
        let title = format!(
            "{}: the fund reinvests the day's yield, {} shares into the pool",
            self.when(),
            fraction(shares)
        );
        let cells: Cells = [
            (
                Level::Visible,
                "reinvest is sent by the issuer in the clear.",
                &txe,
            ),
            (
                Level::Visible,
                "The token's Transfer event mints the yield to the pool's address, as to every holder.",
                &txe,
            ),
            (
                Level::Visible,
                "The yield is public. The multiplier rises, and every note is worth more shares without changing.",
                &value,
            ),
            (Level::Visible, "The fund token is the call target.", &txe),
            (Level::NotApplicable, NO_UNITS_MOVE, &[]),
            (Level::NotApplicable, "The yield applies no policy.", &[]),
        ];
        let mut artifacts = vec![tx];
        artifacts.extend(snapshot.artifacts);
        let observations = observations([cells, cells, cells]);
        let copy = plain(
            self.on("Daily income is reinvested"),
            format!(
                "The fund reinvests the day's income, {} shares, into the omnibus account, as it does for every holder of its token. Every holding inside the account is worth more at once, with no transaction per investor.",
                four(shares)
            ),
            "Income",
            Some(format!(
                "Reinvest the day's income of {} shares",
                four(shares)
            )),
            &[
                (
                    "public",
                    "The public sees the income paid into the omnibus account, as it sees every holder's, and that each unit is now worth more.".into(),
                ),
                (
                    "counterparty",
                    "An investor sees the same income as the public, and that each of their units is now worth more.".into(),
                ),
                (
                    "agent",
                    "The transfer agent sees the same payment, and its register needs no change: each holding keeps its units, and each unit is worth more.".into(),
                ),
            ],
        );
        self.push(
            f,
            step(
                ISSUER,
                "yield",
                title,
                copy,
                BTreeMap::new(),
                artifacts,
                observations,
            ),
        );
    }

    /// The day's close: the agent reconciles its register against the pool and
    /// publishes the checkpoint.
    pub fn checkpoint(&mut self, f: &mut Fund, receipt: &Receipt, remainder: U256) {
        self.sync(f);
        let tx = self.tx(receipt, "checkpoint", false);
        let txe = [tx.id()];
        let snapshot = self.snapshot(f, Some(remainder));
        let register = [snapshot.register];
        let today = &self.today;
        let day: Vec<u32> = today
            .deposit
            .iter()
            .map(|(id, _)| *id)
            .chain(today.transfers.iter().copied())
            .chain(today.withdrawals.iter().map(|(id, _)| *id))
            .chain([tx.id()])
            .collect();
        let transfers = today.transfers.len();
        let inference = match (today.deposit, today.withdrawals.as_slice()) {
            (Some((_, units)), _) if transfers == 1 => format!(
                "Over the day the public sees one aggregate deposit of {} units, then 1 transfer: one or two subscriptions, since a transfer has two outputs.",
                whole(u128::from(units)),
            ),
            (Some((_, units)), _) => {
                let subscriptions = transfers + 1;
                format!(
                    "Over the day the public sees one aggregate deposit of {} units, then {}: about {subscriptions} subscriptions, {} units each on average.",
                    whole(u128::from(units)),
                    plural(transfers, "transfer"),
                    whole(u128::from(units) / subscriptions as u128),
                )
            }
            (None, [(_, units)]) => format!(
                "Over the day the public sees {} and one withdrawal of {} units to the agent: the day's redemptions, but not who redeemed.",
                plural(transfers, "transfer"),
                amount(u128::from(*units)),
            ),
            _ => format!(
                "Over the day the public sees {}, and nothing that ties them to anyone.",
                plural(transfers, "transfer")
            ),
        };
        let title = format!(
            "{}: the transfer agent reconciles its register and checkpoints it",
            self.when()
        );
        let public: Cells = [
            (
                Level::Visible,
                "checkpoint is sent from the transfer agent's address.",
                &txe,
            ),
            (Level::NotApplicable, "A checkpoint moves no units.", &[]),
            (
                Level::Visible,
                "Checkpoint publishes B, U and m: the pool's total confidential supply.",
                &txe,
            ),
            (Level::Visible, ONE_FUND, &txe),
            (Level::Inferable, &inference, &day),
            (
                Level::Hidden,
                "The register hash is salted, so it confirms nothing without that day's salt.",
                &txe,
            ),
        ];
        let agent: Cells = [
            (Level::Visible, "The agent sent the checkpoint.", &txe),
            (Level::NotApplicable, "A checkpoint moves no units.", &[]),
            (
                Level::Visible,
                "The register holds every position, and its units add up to the pool's U.",
                &register,
            ),
            (Level::Visible, ONE_FUND, &txe),
            (
                Level::Visible,
                "The register maps every note to an investor ID.",
                &register,
            ),
            (
                Level::Visible,
                "The agent keeps the day's salt and can open the hash to an auditor.",
                &register,
            ),
        ];
        let mut artifacts = vec![tx];
        artifacts.extend(snapshot.artifacts);
        let observations = observations([public, public, agent]);
        let today = &self.today;
        let public_sees = match (today.deposit, today.withdrawals.as_slice()) {
            (Some(_), _) => format!(
                "The public sees the account's totals. From today's deposit and {}, it can estimate {} subscriptions, but not who made them or any investor's holding.",
                plural(transfers, "transfer"),
                if transfers == 1 {
                    "one or two".to_string()
                } else {
                    format!("about {}", transfers + 1)
                }
            ),
            (None, [(_, units)]) => format!(
                "The public sees the account's totals, and that {} units were redeemed today, but not who redeemed.",
                amount(u128::from(*units))
            ),
            _ if transfers == 0 => {
                "The public sees the account's totals, and no other activity today."
                    .to_string()
            }
            _ => format!(
                "The public sees the account's totals and {} today, but nothing that ties them to anyone.",
                plural(transfers, "transfer")
            ),
        };
        let copy = plain(
            self.on("The transfer agent's register matches the omnibus account"),
            "At the end of the day, the transfer agent checks that its register accounts for every unit in the omnibus account, then publishes the account's totals and a sealed fingerprint of the register.".into(),
            self.repeat("Reconcile"),
            Some("Reconcile the register and publish the day's totals".into()),
            &[
                ("public", public_sees),
                (
                    "counterparty",
                    "An investor learns what the public learns, and cannot open the register's sealed fingerprint.".into(),
                ),
                (
                    "agent",
                    "The transfer agent's register holds every investor's position, and the transfer agent can open the day's fingerprint to an auditor.".into(),
                ),
            ],
        );
        self.push(
            f,
            step(
                "agent",
                "checkpoint",
                title,
                copy,
                BTreeMap::new(),
                artifacts,
                observations,
            ),
        );
    }

    /// The custody signer approves a payment's plan: the wallet sends it the plan
    /// and the output openings, and it signs once it has rebuilt the digest.
    pub fn approve(
        &mut self,
        f: &mut Fund,
        payer: usize,
        payee: usize,
        request: Value,
        signature: &[u8; 64],
    ) {
        self.sync(f);
        let (from, to) = (INVESTORS[payer], INVESTORS[payee]);
        let units = request["units"].as_str().unwrap_or_default().to_string();
        let asked = self.next_id();
        let signed = self.next_id();
        let mut artifacts = vec![
            Artifact::Message(Message {
                id: asked,
                channel: "custody".into(),
                from: from.id.into(),
                to: CUSTODIAN.into(),
                body: request,
            }),
            Artifact::Message(Message {
                id: signed,
                channel: "custody".into(),
                from: CUSTODIAN.into(),
                to: from.id.into(),
                body: json!({ "signature": hex::encode_prefixed(signature) }),
            }),
        ];
        let snapshot = self.snapshot(f, None);
        let messages = [asked, signed];
        let public = off_chain("The approval happens off-chain.", &messages);
        let investor = off_chain(
            "The payee learns of the payment only when its note lands.",
            &messages,
        );
        let agent = off_chain("Custody approvals never reach the agent.", &messages);
        let title = format!(
            "{}: {}'s custodian approves paying {} {units} units",
            self.when(),
            from.label,
            to.label
        );
        artifacts.extend(snapshot.artifacts);
        let roles = BTreeMap::from([("counterparty".into(), Str::from(to.id))]);
        let observations = observations([public, investor, agent]);
        let copy = plain(
            self.on(&format!(
                "{}'s custodian approves a transfer to {}",
                from.label, to.label
            )),
            format!(
                "{} asks to transfer {units} units to {}. As today, the custodian approves before anything happens: it checks that {} is an eligible investor and that the amounts add up, then signs. Nothing reaches the chain yet.",
                from.label, to.label, to.label
            ),
            "Approve",
            Some(format!(
                "Approve {}'s transfer of {units} units to {}",
                from.label, to.label
            )),
            &[
                (
                    "public",
                    "The public sees nothing: the approval happens off the chain.".into(),
                ),
                (
                    "counterparty",
                    format!("{} hears of nothing until the units arrive.", to.label),
                ),
                (
                    "agent",
                    "The transfer agent does not see custody approvals.".into(),
                ),
            ],
        );
        self.push(
            f,
            step(
                CUSTODIAN,
                "approve",
                title,
                copy,
                roles,
                artifacts,
                observations,
            ),
        );
    }

    /// One investor pays another through the owner path, sent by the relayer.
    /// `approved`: the units of an approval the payer's custodian gave for
    /// another amount, when there is one.
    pub fn pay(
        &mut self,
        f: &mut Fund,
        payer: usize,
        payee: usize,
        approved: Option<u64>,
        proved: &Proved,
    ) {
        self.sync(f);
        let (from, to) = (INVESTORS[payer], INVESTORS[payee]);
        let call = self.pool_call(f, proved, "transfer");
        let snapshot = self.snapshot(f, None);
        self.today.transfers.push(call.tx);
        let units = call
            .outputs
            .iter()
            .find(|o| o.recipient == to.id)
            .expect("a note to the payee")
            .units;

        let txe = [call.tx];
        let payee_notes = call.notes_to(to.id);
        let feeds = call.feeds();
        let tx_and_feeds = [&txe[..], &feeds].concat();
        let public = any_transfer(SPENDER_HIDDEN, &txe);
        let investor: Cells = [
            (
                Level::Hidden,
                "The note's opening doesn't name the payer; the payee knows only what the payer said off-chain.",
                &payee_notes,
            ),
            (
                Level::KeyGated,
                "Its viewing key opens the note sent to its owner value.",
                &payee_notes,
            ),
            (
                Level::KeyGated,
                "The opened note carries its units.",
                &payee_notes,
            ),
            (Level::Visible, ONE_FUND, &txe),
            (
                Level::Hidden,
                "It sees only its own note, not the payer's change or other notes.",
                &txe,
            ),
            (Level::KeyGated, NO_LOCK, &payee_notes),
        ];
        let agent: Cells = [
            (
                Level::KeyGated,
                "With the payer's nullifier key, the agent sees whose note was spent.",
                &tx_and_feeds,
            ),
            (Level::KeyGated, FEED_OWNERS, &feeds),
            (Level::KeyGated, FEED_UNITS, &feeds),
            (Level::Visible, ONE_FUND, &txe),
            (Level::KeyGated, FEED_FOLLOWS, &tx_and_feeds),
            (Level::KeyGated, FEED_LOCKS, &feeds),
        ];
        let title = format!(
            "{}: {} pays {} {} units",
            self.when(),
            from.label,
            to.label,
            amount(u128::from(units))
        );
        let mut artifacts = call.artifacts;
        artifacts.extend(snapshot.artifacts);
        let roles = BTreeMap::from([("counterparty".into(), Str::from(to.id))]);
        let observations = observations([public, investor, agent]);
        let units_text = amount(u128::from(units));
        let copy = plain(
            self.on(&format!(
                "{} transfers {units_text} units to {}",
                from.label, to.label
            )),
            format!(
                "{}The transfer goes through because {} and {} are both eligible investors: every transfer checks both. {}'s wallet finds the units with {}'s own key.",
                approved.map_or(String::new(), |approved| format!(
                    "{}'s custodian approved {} units, so it checks and signs this transfer of {units_text} units before it is sent. ",
                    from.label,
                    amount(u128::from(approved))
                )),
                from.label,
                to.label,
                to.label,
                to.label
            ),
            "Transfer",
            Some(format!("Transfer {units_text} units to {}", to.label)),
            &[
                (
                    "public",
                    "The public sees one more transfer inside the account, but not who paid whom or how much.".into(),
                ),
                (
                    "counterparty",
                    format!(
                        "{} sees {units_text} units arrive, but not who sent them unless {} says so.",
                        to.label, from.label
                    ),
                ),
                (
                    "agent",
                    format!(
                        "The transfer agent sees that {} transferred {units_text} units to {}, and updates its register.",
                        from.label, to.label
                    ),
                ),
            ],
        );
        self.push(
            f,
            step(
                from.id,
                "transfer",
                title,
                copy,
                roles,
                artifacts,
                observations,
            ),
        );
    }

    /// A redemption (SPEC, Redemption, step 1): the investor pays units to the
    /// agent's owner value, as it would pay anyone.
    pub fn redeem(&mut self, f: &mut Fund, investor: usize, proved: &Proved) {
        self.sync(f);
        let from = INVESTORS[investor];
        let call = self.pool_call(f, proved, "transfer");
        let snapshot = self.snapshot(f, None);
        self.today.transfers.push(call.tx);
        let units = call
            .outputs
            .iter()
            .find(|o| o.recipient == "agent")
            .expect("a note to the agent")
            .units;

        let txe = [call.tx];
        let feeds = call.feeds();
        let tx_and_feeds = [&txe[..], &feeds].concat();
        let public = any_transfer(SPENDER_HIDDEN, &txe);
        let agent: Cells = [
            (
                Level::KeyGated,
                "The spent nullifier matches the redeemer's nullifier key, so the agent knows who redeemed.",
                &tx_and_feeds,
            ),
            (
                Level::KeyGated,
                "The register feed shows a note to the agent's own owner value: a redemption.",
                &feeds,
            ),
            (Level::KeyGated, FEED_UNITS, &feeds),
            (Level::Visible, ONE_FUND, &txe),
            (Level::KeyGated, FEED_FOLLOWS, &tx_and_feeds),
            (Level::KeyGated, FEED_LOCKS, &feeds),
        ];
        let title = format!(
            "{}: {} redeems {} units with a transfer to the transfer agent",
            self.when(),
            from.label,
            amount(u128::from(units))
        );
        let mut artifacts = call.artifacts;
        artifacts.extend(snapshot.artifacts);
        let observations = observations([public, public, agent]);
        let units_text = amount(u128::from(units));
        let copy = plain(
            self.on(&format!("{} redeems {units_text} units", from.label)),
            format!(
                "{} redeems by transferring {units_text} units to the transfer agent, approved by {}'s custodian like any transfer. The transfer agent records the redemption in its register and pays {} cash at the day's price.",
                from.label, from.label, from.label
            ),
            "Redeem",
            Some(format!("Redeem {units_text} units")),
            &[
                (
                    "public",
                    "The public sees one more transfer inside the account, and cannot tell it is a redemption.".into(),
                ),
                (
                    "counterparty",
                    "An investor sees what the public sees, and cannot tell the transfer is a redemption or whose it is.".into(),
                ),
                (
                    "agent",
                    format!(
                        "The transfer agent sees that {} redeemed {units_text} units.",
                        from.label
                    ),
                ),
            ],
        );
        self.push(
            f,
            step(
                from.id,
                "redeem",
                title,
                copy,
                BTreeMap::new(),
                artifacts,
                observations,
            ),
        );
    }

    /// The agent withdraws a redeemed note to its own address (SPEC, Redemption,
    /// step 3): the pool pays its units at the day's multiplier.
    pub fn withdraw(&mut self, f: &mut Fund, proved: &Proved) {
        self.sync(f);
        let call = self.pool_call(f, proved, "withdraw");
        let event = |name: &str| {
            event_arg(&call.artifacts, "Withdraw", name)
                .parse::<u128>()
                .expect("a decimal")
        };
        let (units, shares) = (event("units"), event("shares"));
        self.today
            .withdrawals
            .push((call.tx, u64::try_from(units).expect("units fit a u64")));
        let snapshot = self.snapshot(f, None);
        let txe = [call.tx];
        let ties = [call.tx, snapshot.register];
        let public: Cells = [
            (
                Level::Inferable,
                "A withdrawal to the agent's address is the day's redemptions; the proof hides which note it spends.",
                &txe,
            ),
            (
                Level::Visible,
                "Withdraw names the recipient: the agent's address.",
                &txe,
            ),
            (
                Level::Visible,
                "Withdraw publishes the units and the shares paid at the day's multiplier.",
                &txe,
            ),
            (Level::Visible, ONE_FUND, &txe),
            (
                Level::Hidden,
                "The withdrawal shows the day's total, not who redeemed or how many did.",
                &txe,
            ),
            (
                Level::Hidden,
                "The withdrawn note's lock terms stay inside the proof.",
                &txe,
            ),
        ];
        let agent: Cells = [
            (
                Level::Visible,
                "The agent signed, proved and sent the withdrawal.",
                &txe,
            ),
            (
                Level::Visible,
                "The shares go to the agent's own address.",
                &txe,
            ),
            (
                Level::Visible,
                "The agent withdraws the whole redeemed note.",
                &txe,
            ),
            (Level::Visible, ONE_FUND, &txe),
            (
                Level::Visible,
                "The register ties the withdrawn note to the investor who redeemed it.",
                &ties,
            ),
            (
                Level::Visible,
                "The agent pays the investor cash off-chain.",
                &ties,
            ),
        ];
        let title = format!(
            "{}: the transfer agent withdraws the day's redemptions, {} units for {} shares",
            self.when(),
            amount(units),
            two(shares)
        );
        let mut artifacts = call.artifacts;
        artifacts.extend(snapshot.artifacts);
        let observations = observations([public, public, agent]);
        let copy = plain(
            self.on("The transfer agent pays out the day's redemptions"),
            format!(
                "The transfer agent takes the day's redemptions out of the omnibus account in one withdrawal, {} units for {} shares at the day's price, and pays each investor cash outside the chain.",
                amount(units),
                two(shares)
            ),
            "Pay out",
            Some(format!(
                "Withdraw the day's redemptions, {} units for {} shares",
                amount(units),
                two(shares)
            )),
            &[
                (
                    "public",
                    format!(
                        "The public sees {} shares leave the account for the transfer agent's address, but not who redeemed or how many did.",
                        two(shares)
                    ),
                ),
                (
                    "counterparty",
                    format!(
                        "An investor sees what the public sees: {} shares leave the account for the transfer agent's address, with nothing to show who redeemed.",
                        two(shares)
                    ),
                ),
                (
                    "agent",
                    "The transfer agent knows whose redemption it pays, from its register.".into(),
                ),
            ],
        );
        self.push(
            f,
            step(
                "agent",
                "withdraw",
                title,
                copy,
                BTreeMap::new(),
                artifacts,
                observations,
            ),
        );
    }

    /// The issuer burns the shares the agent withdrew.
    pub fn burn(&mut self, f: &mut Fund, receipt: &Receipt) {
        self.sync(f);
        let tx = self.tx(receipt, "burn", false);
        let shares = token_moved(&tx);
        let txe = [tx.id()];
        let snapshot = self.snapshot(f, None);
        let cells: Cells = [
            (
                Level::Visible,
                "burn is sent by the issuer in the clear.",
                &txe,
            ),
            (
                Level::Visible,
                "The burn names the transfer agent's address.",
                &txe,
            ),
            (
                Level::Visible,
                "The token's Transfer event shows the shares burnt: the day's redemptions.",
                &txe,
            ),
            (Level::Visible, "The fund token is the call target.", &txe),
            (Level::NotApplicable, NO_UNITS_MOVE, &[]),
            (
                Level::NotApplicable,
                "Cash is paid off-chain, which the run does not model.",
                &[],
            ),
        ];
        let title = format!(
            "{}: the issuer burns the {} shares the transfer agent withdrew",
            self.when(),
            two(shares)
        );
        let mut artifacts = vec![tx];
        artifacts.extend(snapshot.artifacts);
        let observations = observations([cells, cells, cells]);
        let copy = plain(
            self.on("The issuer retires the redeemed shares"),
            format!(
                "The issuer burns the {} shares the transfer agent took out, so the token's supply matches the fund again.",
                two(shares)
            ),
            "Burn",
            Some(format!("Burn the {} redeemed shares", two(shares))),
            &[
                (
                    "public",
                    format!(
                        "The public sees {} shares burned from the transfer agent's address.",
                        two(shares)
                    ),
                ),
                (
                    "counterparty",
                    format!(
                        "An investor sees the same burn of {} shares as the public.",
                        two(shares)
                    ),
                ),
                (
                    "agent",
                    format!(
                        "The transfer agent sees the burn of the {} shares it took out for the day's redemptions.",
                        two(shares)
                    ),
                ),
            ],
        );
        self.push(
            f,
            step(
                ISSUER,
                "burn",
                title,
                copy,
                BTreeMap::new(),
                artifacts,
                observations,
            ),
        );
    }

    /// The agent's claim on an investor's note, signed with its claim key and
    /// sent by the relayer like any transfer.
    pub fn claim(
        &mut self,
        f: &mut Fund,
        claim: Claim,
        investor: usize,
        proved: &Proved,
    ) {
        self.sync(f);
        let target = INVESTORS[investor];
        let call = self.pool_call(f, proved, "transfer");
        let snapshot = self.snapshot(f, None);
        self.today.transfers.push(call.tx);
        let units: u64 = call.outputs.iter().map(|o| o.units).sum();

        let txe = [call.tx];
        let holder_notes = call.notes_to(target.id);
        let tx_and_notes = [&txe[..], &holder_notes].concat();
        let outputs = call.holders();
        let feeds = call.feeds();
        let register = [snapshot.register];
        let public = any_transfer(CLAIM_HIDDEN, &txe);
        let investor_cells: Cells = match claim {
            Claim::Seize => [
                (
                    Level::Inferable,
                    "The holder's note was spent without its signature; only the agent's claim path does that.",
                    &txe,
                ),
                (
                    Level::Hidden,
                    "No new note opens under the holder's key: the units went elsewhere.",
                    &txe,
                ),
                (Level::Inferable, "Its whole note left it.", &txe),
                (Level::Visible, ONE_FUND, &txe),
                (
                    Level::KeyGated,
                    "Its nullifier key shows its note spent.",
                    &txe,
                ),
                (
                    Level::Hidden,
                    "The new note isn't the holder's to open.",
                    &txe,
                ),
            ],
            Claim::Freeze | Claim::Release => [
                (
                    Level::Inferable,
                    "The holder's note was re-created without its signature; only the agent's claim path does that.",
                    &tx_and_notes,
                ),
                (
                    Level::KeyGated,
                    "Its viewing key opens the re-created note: still its own.",
                    &holder_notes,
                ),
                (Level::KeyGated, "The same units.", &holder_notes),
                (Level::Visible, ONE_FUND, &txe),
                (
                    Level::KeyGated,
                    "Its nullifier key shows its old note spent.",
                    &txe,
                ),
                (
                    Level::KeyGated,
                    if claim == Claim::Freeze {
                        "The opening carries the freeze: released only through the claim path."
                    } else {
                        "The opening carries no lock: the note is spendable again."
                    },
                    &holder_notes,
                ),
            ],
        };
        let agent: Cells = [
            (
                Level::Visible,
                "The agent signed the claim with its claim key.",
                &txe,
            ),
            (
                Level::Visible,
                if claim == Claim::Seize {
                    "The units go to the agent's own owner value."
                } else {
                    "The note stays with the holder's owner value."
                },
                &outputs,
            ),
            (
                Level::Visible,
                "The register holds the note's units.",
                &register,
            ),
            (Level::Visible, ONE_FUND, &txe),
            (
                Level::Visible,
                "The agent chose the target note from its register.",
                &register,
            ),
            (
                Level::Visible,
                match claim {
                    Claim::Freeze => "The agent set the freeze.",
                    Claim::Release => "The agent lifted the freeze.",
                    Claim::Seize => "The seized note carries no lock.",
                },
                &feeds,
            ),
        ];
        let title = match claim {
            Claim::Freeze => format!(
                "{}: the transfer agent freezes {}'s {} units through the claim path",
                self.when(),
                target.label,
                whole(u128::from(units))
            ),
            Claim::Release => format!(
                "{}: the transfer agent releases {}'s note",
                self.when(),
                target.label
            ),
            Claim::Seize => format!(
                "{}: the transfer agent seizes {}'s {} units to its own owner value",
                self.when(),
                target.label,
                whole(u128::from(units))
            ),
        };
        let action = match claim {
            Claim::Freeze => "freeze",
            Claim::Release => "release",
            Claim::Seize => "seize",
        };
        let mut artifacts = call.artifacts;
        artifacts.extend(snapshot.artifacts);
        let roles = BTreeMap::from([("counterparty".into(), Str::from(target.id))]);
        let observations = observations([public, investor_cells, agent]);
        let (t, u) = (target.label, amount(u128::from(units)));
        let (event, body, holder_sees) = match claim {
            Claim::Freeze => (
                format!("The transfer agent freezes {t}'s holding"),
                format!(
                    "The transfer agent freezes {t}'s {u} units without {t}'s signature, as a sanctions screen or a court may require. The units stay {t}'s but cannot move."
                ),
                format!("{t}'s wallet shows the {u} units still there, frozen."),
            ),
            Claim::Release => (
                format!("The transfer agent releases {t}'s holding"),
                format!(
                    "The transfer agent lifts the freeze, and {t}'s {u} units can move again."
                ),
                format!("{t}'s wallet shows the {u} units spendable again."),
            ),
            Claim::Seize => (
                format!("The transfer agent seizes {t}'s holding"),
                format!(
                    "The transfer agent moves {t}'s {u} units into its own holding without {t}'s signature, as a court order may require."
                ),
                format!("{t}'s wallet shows the {u} units gone."),
            ),
        };
        let verb = match claim {
            Claim::Freeze => "Freeze",
            Claim::Release => "Release",
            Claim::Seize => "Seize",
        };
        let copy = plain(
            self.on(&event),
            body,
            verb,
            Some(format!("{verb} {t}'s holding")),
            &[
                (
                    "public",
                    "The public sees one more transfer inside the account, and cannot tell that the transfer agent made it.".into(),
                ),
                ("counterparty", holder_sees),
                (
                    "agent",
                    format!(
                        "The transfer agent chose the holding from its register and signed with its own key, not {t}'s."
                    ),
                ),
            ],
        );
        self.push(
            f,
            step("agent", action, title, copy, roles, artifacts, observations),
        );
    }

    /// A payment the payer's wallet cannot make, because its units are locked.
    /// Nothing reaches the chain; `attempt` says what was tried and what refused.
    pub fn refuse(
        &mut self,
        f: &mut Fund,
        payer: usize,
        payee: usize,
        units: u64,
        attempt: Value,
    ) {
        self.sync(f);
        let (from, to) = (INVESTORS[payer], INVESTORS[payee]);
        let locked = f.investors[payer]
            .wallet
            .notes
            .iter()
            .find(|n| !n.spent && n.note.units > 0 && n.lock_terms.reason != 0)
            .expect("a locked note")
            .lock_terms;
        let state = self.next_id();
        let mut artifacts = vec![Artifact::State(State {
            id: state,
            label: format!("{}'s wallet: the payment it could not make", from.label)
                .into(),
            data: attempt,
        })];
        let snapshot = self.snapshot(f, None);
        let why = if locked.reason == LOCK_FREEZE {
            "the note is frozen".to_string()
        } else {
            format!(
                "the units are held until day {}",
                self.day_of(locked.release_after)
            )
        };
        let evidence = [state];
        let register = [snapshot.register];
        let public = off_chain("Nothing reaches the chain.", &evidence);
        let investor =
            off_chain("Nothing is sent, so the payee hears of nothing.", &evidence);
        let mut agent = off_chain(
            "Nothing reaches the chain, so the agent sees no attempt.",
            &evidence,
        );
        agent[5] = (
            Level::Visible,
            if locked.reason == LOCK_FREEZE {
                "The agent set the freeze, so it knows the note cannot move."
            } else {
                "The agent set the hold when it handed the note out."
            },
            &register,
        );
        let title = format!(
            "{}: {} tries to pay {} {} units, but {why}",
            self.when(),
            from.label,
            to.label,
            amount(u128::from(units))
        );
        artifacts.extend(snapshot.artifacts);
        let roles = BTreeMap::from([("counterparty".into(), Str::from(to.id))]);
        let observations = observations([public, investor, agent]);
        let u = amount(u128::from(units));
        let (reason, agent_sees) = if locked.reason == LOCK_FREEZE {
            (
                format!("{}'s holding is frozen", from.label),
                format!(
                    "The transfer agent sees no attempt, but it set the freeze, so it knows {}'s units cannot move.",
                    from.label
                ),
            )
        } else {
            (
                format!(
                    "the units are held until day {} under the fund's lock-up",
                    self.day_of(locked.release_after)
                ),
                "The transfer agent sees no attempt, but it set the lock-up when it handed out the units.".to_string(),
            )
        };
        let copy = plain(
            self.on(&format!(
                "{}'s transfer to {} is refused",
                from.label, to.label
            )),
            format!(
                "{}'s wallet will not send {u} units to {}, because {reason}. A modified wallet could not either: no valid proof exists for the transfer. Nothing reaches the chain.",
                from.label, to.label
            ),
            "Refused transfer",
            Some(format!("Transfer {u} units to {}", to.label)),
            &[
                (
                    "public",
                    "The public sees nothing: no transaction is sent.".into(),
                ),
                ("counterparty", format!("{} hears of nothing.", to.label)),
                ("agent", agent_sees),
            ],
        );
        self.push(
            f,
            step(
                from.id,
                "reject",
                title,
                copy,
                roles,
                artifacts,
                observations,
            ),
        );
    }

    /// Opens a chapter (SPEC Section 5.7): the flow steps pushed from here on
    /// are its, until the next one opens.
    pub fn chapter(
        &mut self,
        id: &'static str,
        title: &'static str,
        preview: &'static str,
        recap: &'static str,
    ) {
        self.recorder.header_mut().chapters.push(Chapter {
            id: id.into(),
            title: title.into(),
            preview: preview.into(),
            recap: recap.into(),
            steps: Vec::new(),
        });
    }

    /// Records `step` with every persona's holdings after it.
    fn push(&mut self, f: &Fund, mut step: Step<'static>) {
        step.wallets = self.wallets(f);
        let index = self.recorder.steps().len();
        if step.phase == Phase::Flow
            && let Some(chapter) = self.recorder.header_mut().chapters.last_mut()
        {
            chapter.steps.push(index);
        }
        self.recorder.push(step);
    }

    /// Brings every party up to the chain: the agent reads the register feed, and
    /// each investor's wallet scans the recipient payloads.
    fn sync(&self, f: &mut Fund) {
        f.sync();
    }

    /// A Plain Copy title, with its day.
    fn on(&self, event: &str) -> String {
        match self.day {
            0 => event.to_string(),
            day => format!("Day {day}: {event}"),
        }
    }

    /// A label for a step that recurs each day, with its day after day 1.
    fn repeat(&self, label: &str) -> String {
        match self.day {
            0 | 1 => label.to_string(),
            day => format!("Day {day} {}", label.to_lowercase()),
        }
    }

    fn when(&self) -> String {
        match self.day {
            0 => "Before day 1".to_string(),
            day => format!("Day {day}"),
        }
    }

    /// The story's day an epoch falls on.
    fn day_of(&self, epoch: u64) -> u64 {
        self.day + epoch - self.epoch
    }

    /// The transaction, proof, notes and proving time of one pool call.
    fn pool_call(&mut self, f: &Fund, proved: &Proved, method: &'static str) -> PoolCall {
        let tx = self.tx(&proved.receipt, method, true);
        let tx_id = tx.id();
        let proof = self.proof(proved, tx_id);
        let (notes, outputs) = self.notes(f, tx_id, proved);
        let proving = self.proving(proved);
        let mut artifacts = vec![proof, tx];
        artifacts.extend(notes);
        artifacts.push(proving);
        PoolCall {
            artifacts,
            tx: tx_id,
            outputs,
        }
    }

    fn tx(
        &mut self,
        receipt: &Receipt,
        method: &'static str,
        with_input: bool,
    ) -> Artifact<'static> {
        let input = with_input.then(|| owned(&receipt.input));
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
            input,
        })
    }

    fn proof(&mut self, proved: &Proved, tx: u32) -> Artifact<'static> {
        Artifact::Proof(Proof {
            id: self.next_id(),
            system: if self.mock_proofs {
                "mock"
            } else {
                "ultrahonk"
            }
            .into(),
            circuit: proved.circuit.into(),
            public_inputs: proved
                .public_inputs
                .iter()
                .map(|word| owned(word.as_ref()))
                .collect(),
            bytes: owned(&proved.proof),
            precomputed: false,
            verified_by: Some(tx),
        })
    }

    /// The format's proof has no place for how long proving took.
    fn proving(&mut self, proved: &Proved) -> Artifact<'static> {
        Artifact::State(State {
            id: self.next_id(),
            label: "Proving, on the owner's machine".into(),
            data: match &proved.proving {
                Some(p) => json!({
                    "circuit": proved.circuit,
                    "seconds": (p.seconds * 10.0).round() / 10.0,
                    "threads": p.threads,
                    "machine": p.machine,
                    "proof_bytes": proved.proof.len(),
                }),
                None => json!({
                    "circuit": proved.circuit,
                    "proof_bytes": proved.proof.len(),
                }),
            },
        })
    }

    /// An attestation batch as the agent built it: which owner values are whose.
    fn batch_state(&mut self, f: &Fund, batch: &AttestationBatch) -> Artifact<'static> {
        let owners: Vec<Value> = batch
            .owners()
            .map(|owner| {
                json!({
                    "owner": fr_hex(*owner),
                    "holder": holder_name(f, *owner),
                })
            })
            .collect();
        Artifact::State(State {
            id: self.next_id(),
            label: "Attestation batch, as the agent built it".into(),
            data: json!({
                "generation": batch.generation(),
                "expires": utc(batch.expires_at()),
                "size": owners.len(),
                "owners": owners,
            }),
        })
    }

    /// The notes a pool call creates. For each output: the holder's copy, in the
    /// recipient payload, which its viewing key opens; and the agent's copy, from
    /// the register feed, which no sealring key opens, so the trace carries it
    /// opened. Both copies are the output's `element`.
    fn notes(
        &mut self,
        f: &Fund,
        tx: u32,
        proved: &Proved,
    ) -> (Vec<Artifact<'static>>, Vec<Output>) {
        let readers: [(&'static str, &ViewingKey); 4] = [
            (ALICE.id, &f.investors[0].wallet.keys.view),
            (BOB.id, &f.investors[1].wallet.keys.view),
            (CAROL.id, &f.investors[2].wallet.keys.view),
            ("agent", &f.agent.wallet.keys.view),
        ];
        let mut artifacts = Vec::new();
        let mut outputs = Vec::new();
        for (j, commitment) in proved.outputs.iter().enumerate() {
            let element = payload_element(&proved.payload, j)
                .expect("one payload element per output");
            let aad = [PAYLOAD_AAD, &[j as u8]].concat();
            let (recipient, plaintext) = readers
                .iter()
                .find_map(|(id, vk)| vk.decrypt(element, &aad).ok().map(|p| (*id, p)))
                .unwrap_or_else(|| {
                    panic!("output {j} opens under no persona's viewing key")
                });
            let units =
                u64::from_be_bytes(plaintext[56..64].try_into().expect("8 bytes"));
            let holder = self.next_id();
            artifacts.push(Artifact::Note(Note {
                id: holder,
                label: format!("Note to {}", label(recipient)).into(),
                recipient: recipient.into(),
                carried_by: tx,
                element: j as u32,
                sealed: Some(Sealed {
                    domain: DOMAIN.into(),
                    layout: NOTE_LAYOUT.into(),
                    key: VIEWING.into(),
                    aad: aad.into(),
                    ciphertext: owned(element),
                    slot: None,
                    context: None,
                }),
                opened: None,
            }));
            self.held.insert(chain::b256(*commitment), holder);

            let entry = f
                .agent
                .register
                .iter()
                .find(|e| e.commitment == *commitment)
                .expect("the agent read the output from the feed");
            assert_eq!(entry.note.units, units, "the feed and the payload agree");
            let feed = self.next_id();
            artifacts.push(Artifact::Note(Note {
                id: feed,
                label: "Register feed copy".into(),
                recipient: "agent".into(),
                carried_by: tx,
                element: j as u32,
                sealed: None,
                opened: Some(Opened {
                    plaintext: json!({
                        "token": fr_hex(entry.note.token),
                        "units": entry.note.units.to_string(),
                        "owner": fr_hex(entry.note.owner),
                        "holder": entry.holder.as_ref().map_or("unknown", Holder::as_str),
                        "salt": fr_hex(entry.note.salt),
                        "lock": fr_hex(entry.note.lock),
                        "lock_reason": entry.lock_terms.reason,
                        "release_after": entry.lock_terms.release_after.to_string(),
                        "claim_party": fr_hex(entry.lock_terms.claim_party),
                    }),
                    decrypted_by: "agent".into(),
                }),
            }));
            outputs.push(Output {
                holder,
                feed,
                recipient,
                units,
                lock: (entry.lock_terms.reason, entry.lock_terms.release_after),
            });
        }
        (artifacts, outputs)
    }

    /// What the format cannot carry yet, as `state` artifacts: the pool's counters
    /// and the day; every holding valued in shares, with its locked units; and the
    /// agent's register.
    fn snapshot(&mut self, f: &Fund, remainder: Option<U256>) -> Snapshot {
        let env = f.env();
        let totals = f.chain.totals();
        let m = totals.multiplier;
        let block = f.chain.block();

        let pool = self.next_id();
        let pool_state = Artifact::State(State {
            id: pool,
            label: "Pool and day".into(),
            data: json!({
                "day": self.day,
                "epoch": env.epoch,
                "date": utc(env.timestamp),
                "block": block,
                "shares_B": fraction(totals.balance.to::<u128>()),
                "units_U": fraction(totals.units),
                "multiplier_m": multiplier(m),
            }),
        });

        let mut values = serde_json::Map::new();
        for (p, investor) in INVESTORS.iter().zip(&f.investors) {
            values.insert(p.id.to_string(), value(&investor.wallet, m));
        }
        values.insert("agent".to_string(), value(&f.agent.wallet, m));
        let holdings = self.next_id();
        let holdings_state = Artifact::State(State {
            id: holdings,
            label: "Holdings valued in shares, at m".into(),
            data: Value::Object(values),
        });

        let positions: Vec<Value> = f
            .agent
            .positions()
            .into_iter()
            .filter(|(holder, _)| holder != PADDING_ID)
            .map(|(holder, units)| {
                let persona = INVESTORS
                    .iter()
                    .find(|p| p.investor_id == holder)
                    .map_or("agent", |p| p.id);
                json!({
                    "holder": holder,
                    "persona": persona,
                    "units": fraction(u128::from(units)),
                    "shares": fraction(shares(u128::from(units), m)),
                })
            })
            .collect();
        let view = f.view();
        let redemptions: Vec<Value> = f
            .agent
            .redemptions(&view)
            .iter()
            .map(|r| {
                json!({
                    "holder": r.investor_id.as_str(),
                    "units": fraction(u128::from(r.units)),
                })
            })
            .collect();
        let mut register_data = json!({
            "positions": positions,
            "pending_redemptions": redemptions,
            "register_units": fraction(f.agent.total_units()),
            "pool_units_U": fraction(totals.units),
            "reconciled": f.agent.total_units() == totals.units,
        });
        if let Some(remainder) = remainder {
            register_data["register_hash"] =
                json!(f.agent.register_hash(env.epoch).to_string());
            register_data["rounding_remainder_shares"] =
                json!(fraction(remainder.to::<u128>()));
        }
        let register = self.next_id();
        let register_state = Artifact::State(State {
            id: register,
            label: "The transfer agent's register".into(),
            data: register_data,
        });

        Snapshot {
            artifacts: vec![pool_state, holdings_state, register_state],
            pool,
            register,
        }
    }

    /// Every persona's holdings: each investor's and the agent's unspent notes,
    /// in units, and the agent's shares on the public side. The format sums the
    /// notes, so a balance shows units, not what they are worth, and a locked
    /// unit counts like any other.
    fn wallets(&self, f: &Fund) -> BTreeMap<Str<'static>, Vec<Balance<'static>>> {
        let mut wallets = BTreeMap::new();
        for (p, investor) in INVESTORS.iter().zip(&f.investors) {
            wallets.insert(p.id.into(), vec![self.confidential(&investor.wallet)]);
        }
        let shares = f.chain.balance(f.chain.deployed.agent);
        wallets.insert(
            "agent".into(),
            vec![
                self.confidential(&f.agent.wallet),
                Balance {
                    asset: SHARES.into(),
                    kind: BalanceKind::Public,
                    amount: shares.to_string().into(),
                    notes: Vec::new(),
                },
            ],
        );
        for persona in [ISSUER, RELAYER_ID, CUSTODIAN] {
            wallets.insert(persona.into(), Vec::new());
        }
        wallets
    }

    fn confidential(&self, wallet: &Wallet) -> Balance<'static> {
        let held: Vec<_> = wallet
            .notes
            .iter()
            .filter(|n| !n.spent && n.note.units > 0)
            .collect();
        Balance {
            asset: UNITS.into(),
            kind: BalanceKind::Confidential,
            amount: held
                .iter()
                .map(|n| u128::from(n.note.units))
                .sum::<u128>()
                .to_string()
                .into(),
            notes: held
                .iter()
                .map(|n| self.held[&chain::b256(n.commitment)])
                .collect(),
        }
    }
}

fn header(
    f: &Fund,
    poc: Str<'static>,
    scenario: &'static str,
    title: &str,
    summary: &str,
) -> Header<'static> {
    let viewing = |p: &Fixed| Key {
        id: VIEWING.into(),
        secret: p.view.as_slice().to_vec().into(),
        opens: "notes sent to this owner value, through the recipient payload".into(),
    };
    let investors = INVESTORS
        .iter()
        .zip(&f.investors)
        .map(|(p, investor)| Persona {
            id: p.id.into(),
            label: p.label.into(),
            role: format!(
                "investor {}, with a wallet and a custody signer",
                p.investor_id
            )
            .into(),
            address: None,
            owner_pubkey: Some(fr_bytes(investor.owner())),
            keys: vec![viewing(p)],
        });
    let agent = Persona {
        id: "agent".into(),
        label: AGENT_KEYS.label.into(),
        role: "the fund's transfer agent: attests owners, deposits the day's subscriptions, hands them out, redeems, claims, and keeps the register".into(),
        address: Some(owned(f.chain.deployed.agent.as_slice())),
        owner_pubkey: Some(fr_bytes(f.agent.owner())),
        keys: vec![viewing(&AGENT_KEYS)],
    };
    let others = [
        (
            ISSUER,
            "Issuer",
            "the fund's issuer: allowlists, mints and burns the public token, and reinvests the yield",
            Some(f.chain.deployed.agent),
        ),
        (
            RELAYER_ID,
            "Relayer",
            "submits transfers and pays their gas",
            Some(f.chain.deployed.relayer),
        ),
        (
            CUSTODIAN,
            "Custodian",
            "holds each investor's spend key and signs the plans it approves",
            None,
        ),
    ]
    .map(|(id, label, role, address)| Persona {
        id: id.into(),
        label: label.into(),
        role: role.into(),
        address: address.map(|a| owned(a.as_slice())),
        owner_pubkey: None,
        keys: Vec::new(),
    });

    let field = |name: &'static str, offset: u32, ty: FieldType| LayoutField {
        name: name.into(),
        offset,
        ty,
        labels: BTreeMap::new(),
    };
    let labelled = |name: &'static str,
                    offset: u32,
                    ty: FieldType,
                    labels: &[(u64, &'static str)]| LayoutField {
        labels: labels
            .iter()
            .map(|(value, label)| (word(*value), Str::from(*label)))
            .collect(),
        ..field(name, offset, ty)
    };

    Header {
        schema: trace_recorder::SCHEMA_VERSION,
        poc,
        scenario: scenario.into(),
        title: title.to_string().into(),
        summary: summary.to_string().into(),
        simplifications: [
            "One account is both the issuer and the transfer agent, so the issuer's allowlisting, mints, burns and yield come from the agent's address.",
            "Before day 1, the seed is one step, although it holds the issuer's mint as well as the agent's attestation, deposit and freeze.",
            "Onboarding's KYC is one call that records each investor's jurisdiction, and cash for subscriptions and redemptions is settled off-chain, not modelled.",
            "Subscription orders are recorded where the day's orders close, at the cut-off, not as each one arrives.",
            "The fund reinvests once, when day 2 opens, although a fund reinvests every day.",
            "The keys in this header are throwaway keys, fixed so that a reader can open the notes; they protect nothing else.",
            "The custodian is a software key inside the test, not an HSM or an MPC signer.",
            "The relayer is a second local account, run by the test.",
            "The pool holds only this run's notes and three investors, so its anonymity set is far smaller than a fund's.",
            "The fund token is a mock with the issuer's allowlist, mint, burn and daily reinvestment.",
            "The chain is a local Anvil node, and a day is one epoch, reached by moving the node's clock.",
        ]
        .map(Str::from)
        .into(),
        mock_proofs: f.chain.deployed.mock_proofs,
        source: "tests/stories.rs".into(),
        map: MapRefs {
            use_case: "private-money-market-funds".into(),
            approach: "approach-private-money-market-funds".into(),
            patterns: [
                "pattern-shielding",
                "pattern-verifiable-attestation",
                "pattern-regulatory-disclosure-keys-proofs",
            ]
            .map(Str::from)
            .into(),
        },
        chains: vec![Chain {
            chain_id: CHAIN_ID,
            name: "Anvil (local)".into(),
        }],
        contracts: Vec::new(),
        assets: vec![
            Asset {
                id: SHARES.into(),
                symbol: "MMF".into(),
                decimals: 6,
                chain_id: CHAIN_ID,
                address: owned(f.chain.deployed.contracts.token.as_slice()),
            },
            // Notes hold units, which the pool values at m; the format has no
            // such notion, so units stand as an asset at the pool's address.
            Asset {
                id: UNITS.into(),
                symbol: "units".into(),
                decimals: 6,
                chain_id: CHAIN_ID,
                address: owned(f.chain.deployed.contracts.pool.as_slice()),
            },
        ],
        personas: investors.chain([agent]).chain(others).collect(),
        observers: [
            ("public", ObserverRole::Public, "The public"),
            ("counterparty", ObserverRole::Counterparty, "An investor"),
            ("agent", ObserverRole::Operator, "The transfer agent"),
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
            ("seed", "Seed the pool"),
            ("close", "Close the day's orders"),
            ("issue", "Issue shares"),
            ("approve", "Approve a plan"),
            ("freeze", "Freeze through the claim path"),
            ("release", "Release through the claim path"),
            ("seize", "Seize through the claim path"),
            ("burn", "Burn shares"),
            ("yield", "Reinvest the yield"),
            ("checkpoint", "Checkpoint the register"),
        ]
        .map(|(id, label)| ActionDef {
            id: id.into(),
            label: label.into(),
        })
        .into(),
        circuits: circuits(),
        terms: [
            (
                "omnibus account",
                "One account on the chain that holds the fund's shares for every investor who chose privacy. The public sees its totals, not who owns what inside it.",
            ),
            (
                "units",
                "What a holding inside the omnibus account is counted in. Each unit is worth a number of fund shares, which grows each day as income is reinvested.",
            ),
            (
                "register",
                "The transfer agent's record of every investor's holding, which it rebuilds from the chain with its own key.",
            ),
        ]
        .map(|(term, means)| Term {
            term: term.into(),
            means: means.into(),
        })
        .into(),
        note_domains: vec![NoteDomain {
            id: DOMAIN.into(),
            kem: Kem::K256,
            tag: DOMAIN_TAG.into(),
        }],
        note_layouts: vec![NoteLayout {
            id: NOTE_LAYOUT.into(),
            label: "Note opening and lock terms".into(),
            codec: Codec::Fixed {
                len: 256,
                fields: vec![
                    field("token", 0, FieldType::Address),
                    // The note's units. Rule 10 counts a field named `amount`.
                    field("amount", 32, FieldType::U256),
                    field("owner", 64, FieldType::Bytes32),
                    field("salt", 96, FieldType::Bytes32),
                    labelled("lock", 128, FieldType::Bytes32, &[(0, "unlocked")]),
                    labelled(
                        "lock_reason",
                        160,
                        FieldType::U256,
                        &[(0, "none"), (LOCK_FREEZE, "freeze"), (LOCK_HOLD, "hold")],
                    ),
                    labelled(
                        "release_after",
                        192,
                        FieldType::U256,
                        &[(0, "none"), (u64::MAX, "never")],
                    ),
                    labelled("claim_party", 224, FieldType::Bytes32, &[(0, "none")]),
                ],
            },
        }],
        chapters: Vec::new(),
    }
}

/// Each circuit's public inputs, in the order of `DepositWitness`,
/// `TransferWitness` and `WithdrawWitness::public_inputs`.
fn circuits() -> Vec<CircuitDef<'static>> {
    let named = |id: &'static str, head: &[&str], feed: usize| CircuitDef {
        id: id.into(),
        public_inputs: head
            .iter()
            .map(|s| s.to_string())
            .chain(if feed == 0 {
                Vec::new()
            } else {
                ["register_key_x", "register_key_y", "feed_r_x", "feed_r_y"]
                    .map(String::from)
                    .into_iter()
                    .chain((0..feed).map(|i| format!("feed_ct_{i}")))
                    .chain(["payload_commitment".to_string()])
                    .collect()
            })
            .map(Str::from)
            .collect(),
    };
    vec![
        named(
            "deposit",
            &[
                "commitment",
                "token",
                "units",
                "funding_address",
                "attestation_root",
                "min_accepted_generation",
                "epoch",
                "chain_id",
                "pool",
            ],
            8,
        ),
        named(
            "transfer",
            &[
                "nullifier_0",
                "nullifier_1",
                "commitment_out_0",
                "commitment_out_1",
                "commitment_root",
                "attestation_root",
                "min_accepted_generation",
                "epoch",
                "chain_id",
                "pool",
                "claim_key_hash",
            ],
            16,
        ),
        named(
            "withdraw",
            &[
                "nullifier",
                "token",
                "units",
                "recipient",
                "commitment_root",
                "attestation_root",
                "min_accepted_generation",
                "epoch",
                "chain_id",
                "pool",
            ],
            0,
        ),
    ]
}

/// Opens a sealed note for the checks of SPEC Section 4.3: every sealed note here
/// is a recipient payload element under one domain.
pub fn open(
    domain: &NoteDomain<'_>,
    key: &Key<'_>,
    sealed: &Sealed<'_>,
) -> Option<Vec<u8>> {
    if &*domain.tag != DOMAIN_TAG {
        return None;
    }
    ViewingKey::from_secret(&key.secret)
        .ok()?
        .decrypt(&sealed.ciphertext, &sealed.aad)
        .ok()
}

/// The events a reader of the chain sees, with blobs summarised by size.
fn events(receipt: &Receipt) -> Vec<Event<'static>> {
    receipt
        .logs
        .iter()
        .filter_map(|log| {
            let topic = *log.topics().first()?;
            let (name, args): (&str, Vec<(&str, String)>) = if topic
                == IShieldedPool::Deposit::SIGNATURE_HASH
            {
                let e = IShieldedPool::Deposit::decode_log_data(&log.data).ok()?;
                (
                    "Deposit",
                    vec![
                        ("commitment", e.commitment.to_string()),
                        ("units", e.units.to_string()),
                        ("shares", e.shares.to_string()),
                        ("feedCt", format!("{} field elements", e.feedCt.len())),
                        (
                            "recipientPayload",
                            format!("{} bytes", e.recipientPayload.len()),
                        ),
                    ],
                )
            } else if topic == IShieldedPool::Transfer::SIGNATURE_HASH {
                let e = IShieldedPool::Transfer::decode_log_data(&log.data).ok()?;
                (
                    "Transfer",
                    vec![
                        ("nullifier0", e.nullifier0.to_string()),
                        ("nullifier1", e.nullifier1.to_string()),
                        ("commitment0", e.commitment0.to_string()),
                        ("commitment1", e.commitment1.to_string()),
                        ("feedCt", format!("{} field elements", e.feedCt.len())),
                        (
                            "recipientPayload",
                            format!("{} bytes", e.recipientPayload.len()),
                        ),
                    ],
                )
            } else if topic == IShieldedPool::Withdraw::SIGNATURE_HASH {
                let e = IShieldedPool::Withdraw::decode_log_data(&log.data).ok()?;
                (
                    "Withdraw",
                    vec![
                        ("nullifier", e.nullifier.to_string()),
                        ("recipient", e.recipient.to_string()),
                        ("units", e.units.to_string()),
                        ("shares", e.shares.to_string()),
                    ],
                )
            } else if topic == IShieldedPool::Checkpoint::SIGNATURE_HASH {
                let e = IShieldedPool::Checkpoint::decode_log_data(&log.data).ok()?;
                (
                    "Checkpoint",
                    vec![
                        ("epoch", e.epoch.to_string()),
                        ("balance", e.balance.to_string()),
                        ("totalUnits", e.totalUnits.to_string()),
                        ("multiplier", e.multiplier.to_string()),
                        ("registerHash", e.registerHash.to_string()),
                    ],
                )
            } else if topic == IAttestationRegistry::AttestationAdded::SIGNATURE_HASH {
                let e =
                    IAttestationRegistry::AttestationAdded::decode_log_data(&log.data)
                        .ok()?;
                (
                    "AttestationAdded",
                    vec![
                        ("owner", e.owner.to_string()),
                        ("generation", e.generation.to_string()),
                        ("issuedAt", e.issuedAt.to_string()),
                        ("expiresAt", e.expiresAt.to_string()),
                    ],
                )
            } else if topic == IFundToken::Transfer::SIGNATURE_HASH {
                let e = IFundToken::Transfer::decode_log_data(&log.data).ok()?;
                (
                    "Transfer",
                    vec![
                        ("from", e.from.to_string()),
                        ("to", e.to.to_string()),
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
                    .map(|(k, v)| (Str::from(k), Str::from(v)))
                    .collect(),
            })
        })
        .collect()
}

/// The shares a mint, a reinvestment or a burn moved, from the token's Transfer
/// event.
fn token_moved(tx: &Artifact<'_>) -> u128 {
    let Artifact::Tx(tx) = tx else {
        panic!("a transaction");
    };
    tx.events
        .iter()
        .filter(|e| &*e.name == "Transfer" && e.args.contains_key("value"))
        .map(|e| e.args["value"].parse::<u128>().expect("a decimal value"))
        .sum()
}

/// An argument of the first `event` among `artifacts`' transactions.
fn event_arg(artifacts: &[Artifact<'_>], event: &str, arg: &str) -> String {
    artifacts
        .iter()
        .filter_map(|a| match a {
            Artifact::Tx(tx) => Some(tx),
            _ => None,
        })
        .flat_map(|tx| &tx.events)
        .find(|e| &*e.name == event)
        .and_then(|e| e.args.get(arg))
        .unwrap_or_else(|| panic!("a {event} event with {arg}"))
        .to_string()
}

/// Output `j`'s element of a recipient payload: each is prefixed with its length.
fn payload_element(payload: &[u8], j: usize) -> Option<&[u8]> {
    let mut rest = payload;
    for i in 0..=j {
        let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let element = rest.get(4..4 + len)?;
        if i == j {
            return Some(element);
        }
        rest = &rest[4 + len..];
    }
    None
}

fn holder_name(f: &Fund, owner: Fr) -> &'static str {
    if owner == f.agent.owner() {
        return "transfer agent";
    }
    INVESTORS
        .iter()
        .zip(&f.investors)
        .find(|(_, investor)| investor.owner() == owner)
        .map_or("padding", |(p, _)| p.investor_id)
}

fn label(id: &str) -> &'static str {
    INVESTORS
        .iter()
        .find(|p| p.id == id)
        .map_or(AGENT_KEYS.label, |p| p.label)
}

/// A wallet's unspent units, what they are worth in shares at `m`, and how many
/// of them are locked.
fn value(wallet: &Wallet, m: U256) -> Value {
    let unspent = wallet.notes.iter().filter(|n| !n.spent);
    let units: u128 = unspent.clone().map(|n| u128::from(n.note.units)).sum();
    let locked: u128 = unspent
        .filter(|n| n.lock_terms.reason != 0)
        .map(|n| u128::from(n.note.units))
        .sum();
    json!({
        "units": fraction(units),
        "shares": fraction(shares(units, m)),
        "locked_units": fraction(locked),
    })
}

/// A note's worth in shares' base units: floor(units * m / S).
fn shares(units: u128, m: U256) -> u128 {
    (U256::from(units) * m / U256::from(crate::S)).to::<u128>()
}

/// Base units (6 decimals) as whole units, for titles.
fn whole(base: u128) -> String {
    (base / 1_000_000).to_string()
}

/// Base units (6 decimals) to two decimals, rounded down, for titles.
fn two(base: u128) -> String {
    format!("{}.{:02}", base / 1_000_000, base % 1_000_000 / 10_000)
}

/// Base units (6 decimals) for Plain Copy: whole when they are, else with
/// every decimal they carry.
pub(crate) fn amount(base: u128) -> String {
    if base.is_multiple_of(1_000_000) {
        whole(base)
    } else {
        fraction(base).trim_end_matches('0').to_string()
    }
}

/// Base units (6 decimals) to four decimals, rounded down, for small amounts.
fn four(base: u128) -> String {
    format!("{}.{:04}", base / 1_000_000, base % 1_000_000 / 100)
}

/// Base units (6 decimals) with all six.
fn fraction(base: u128) -> String {
    format!("{}.{:06}", base / 1_000_000, base % 1_000_000)
}

/// "1 unit", "600 units".
fn count(base: u128, noun: &str) -> String {
    plural((base / 1_000_000) as usize, noun)
}

/// "1 transfer", "2 transfers".
fn plural(n: usize, noun: &str) -> String {
    match n {
        1 => format!("1 {noun}"),
        n => format!("{n} {noun}s"),
    }
}

/// The multiplier, scaled by S = 10^18, to 9 decimals.
fn multiplier(m: U256) -> String {
    let s = U256::from(crate::S);
    let fraction = (m % s) / U256::from(1_000_000_000u64);
    format!("{}.{:09}", m / s, fraction.to::<u64>())
}

fn list(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => one.to_string(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// What the chain shows of any shielded transfer, whatever it is underneath.
fn any_transfer<'s>(sender: &'s str, tx: &'s [u32]) -> Cells<'s> {
    [
        (Level::Hidden, sender, tx),
        (Level::Hidden, COMMITMENTS_HIDE_OWNERS, tx),
        (Level::Hidden, COMMITMENTS_HIDE_UNITS, tx),
        (Level::Visible, ONE_FUND, tx),
        (Level::Hidden, UNLINKED, tx),
        (Level::Hidden, LOCKS_INSIDE, tx),
    ]
}

/// An observer that learns nothing of an off-chain step.
fn off_chain<'s>(why: &'s str, evidence: &'s [u32]) -> Cells<'s> {
    [(Level::Hidden, why, evidence); 6]
}

/// A step whose holdings `Trace::push` fills in. The seed is the one setup
/// step: it happens once, before the week.
fn step(
    actor: &'static str,
    action: &'static str,
    title: String,
    copy: Plain<'static>,
    roles: BTreeMap<Str<'static>, Str<'static>>,
    artifacts: Vec<Artifact<'static>>,
    observations: Observations,
) -> Step<'static> {
    Step {
        actor: actor.into(),
        action: action.into(),
        title: title.into(),
        phase: if action == "seed" {
            Phase::Setup
        } else {
            Phase::Flow
        },
        plain: Some(copy),
        roles,
        artifacts,
        observations,
        wallets: BTreeMap::new(),
    }
}

/// Plain Copy (SPEC Section 5.7): the business event, what happened and why,
/// and what an observer learns, for a reader who knows the fund but not the
/// protocol, with the step's progress-bar label and, for a flow step, the
/// actor's command.
fn plain(
    title: String,
    body: String,
    label: impl Into<Str<'static>>,
    command: Option<String>,
    sees: &[(&'static str, String)],
) -> Plain<'static> {
    Plain {
        title: title.into(),
        body: body.into(),
        label: Some(label.into()),
        command: command.map(Into::into),
        sees: sees
            .iter()
            .map(|(observer, sentence)| {
                (Str::from(*observer), Str::from(sentence.clone()))
            })
            .collect(),
    }
}

fn observations(rows: [Cells<'_>; 3]) -> Observations {
    OBSERVERS
        .into_iter()
        .zip(rows)
        .map(|(observer, cells)| {
            let row = FIELDS
                .iter()
                .zip(cells)
                .map(|((field, _), (level, why, evidence))| {
                    let cell = Cell {
                        level,
                        why: why.to_string().into(),
                        evidence: match level {
                            Level::NotApplicable => Vec::new(),
                            _ => evidence.to_vec(),
                        },
                    };
                    ((*field).into(), cell)
                })
                .collect();
            (observer.into(), row)
        })
        .collect()
}

/// The words a re-record would change: titles, the summary, the simplifications
/// and every cell. The data around them changes on every run.
pub fn words(header: &Header<'_>, steps: &[Step<'_>]) -> Vec<String> {
    let mut words = vec![header.title.to_string(), header.summary.to_string()];
    words.extend(header.simplifications.iter().map(ToString::to_string));
    words.extend(header.observers.iter().map(|o| o.label.to_string()));
    words.extend(
        header
            .terms
            .iter()
            .map(|t| format!("{}: {}", t.term, t.means)),
    );
    for c in &header.chapters {
        words.push(format!(
            "{} {}: {} {} {:?}",
            c.id, c.title, c.preview, c.recap, c.steps
        ));
    }
    for step in steps {
        words.push(step.title.to_string());
        words.push(format!("{:?}", step.phase));
        if let Some(copy) = &step.plain {
            words.push(copy.title.to_string());
            words.push(copy.body.to_string());
            words.push(format!("label: {:?}", copy.label));
            words.push(format!("command: {:?}", copy.command));
            for (observer, sentence) in &copy.sees {
                words.push(format!("{observer} sees: {sentence}"));
            }
        }
        for (observer, row) in &step.observations {
            for (field, cell) in row {
                words.push(format!("{observer}.{field}: {:?} {}", cell.level, cell.why));
            }
        }
    }
    words
}

/// Bytes the trace must own, because their source does not outlive the recorder.
fn owned(bytes: &[u8]) -> Hex<'static> {
    bytes.to_vec().into()
}

fn fr_bytes(f: Fr) -> Hex<'static> {
    owned(chain::b256(f).as_slice())
}

fn fr_hex(f: Fr) -> String {
    chain::b256(f).to_string()
}

/// A `u64` as the 32-byte big-endian word a layout label keys on.
fn word(value: u64) -> Hex<'static> {
    owned(U256::from(value).to_be_bytes::<32>().as_slice())
}

/// A Unix timestamp as a UTC date and time.
fn utc(timestamp: u64) -> String {
    let days = (timestamp / 86_400) as i64;
    let seconds = timestamp % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        seconds / 3_600,
        (seconds % 3_600) / 60
    )
}
