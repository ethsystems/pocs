//! Records demo traces (`crates/trace-recorder`). After each phase the tracer reads the blocks
//! anvil mined since the last step and the batch data the parties received, and builds steps
//! from them: transactions, batch proofs, batch data messages and the notes each bank opens.
//! Notes are sealed (sealring suite v2): the trace declares each day key that opens one.
//! Each step then gets the wallets of every persona.
#![allow(dead_code)]

use alloy::{
    consensus::Transaction as _,
    primitives::{
        Address,
        Bytes,
    },
    providers::Provider,
    rpc::types::TransactionReceipt,
    sol_types::SolCall,
};
use host::{
    chain::{
        DemoToken,
        EEZ,
        PolicyContract,
        ProofAdapter,
    },
    roles::Member,
    scenario::Scenario,
};
use k256::{
    Scalar,
    elliptic_curve::PrimeField,
};
use risc0_zkvm::{
    ReceiptClaim,
    sha::{
        Digest,
        Digestible,
    },
};
use serde_json::{
    Value,
    json,
};
use std::{
    collections::{
        BTreeMap,
        BTreeSet,
    },
    path::PathBuf,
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
    Codec,
    Chapter,
    Contract,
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
    Persona,
    Phase,
    Plain,
    Proof,
    Recorder,
    SCHEMA_VERSION,
    Sealed,
    State,
    Step,
    Str,
    Term,
    Tx,
    TxOutcome,
};
use zone_core::{
    Hash,
    ZoneHasher,
    model::{
        ciphertext,
        leg::LegData,
        note::Note as ZoneNote,
    },
    primitives::{
        hash::ZoneId,
        sizes::{
            LEG_CT,
            LEG_DATA,
            LEG_PLAINTEXT,
            NOTE,
            NOTE_CT,
            PLACE,
            TERMS,
        },
    },
};

const NOTE_DOMAIN: &str = "zone-note";
const LEG_DOMAIN: &str = "zone-leg";

pub const POC: &str = "pocs/private-repo/eez-member";
pub const SOURCE: &str = "crates/host/tests/traces.rs";

pub const OBSERVERS: [(&str, &str, ObserverRole); 5] = [
    ("public", "The public", ObserverRole::Public),
    ("sequencer", "The sequencer", ObserverRole::Operator),
    ("counterparty", "The other bank", ObserverRole::Counterparty),
    ("agent", "The asset agent", ObserverRole::Issuer),
    ("regulator", "The regulator", ObserverRole::Regulator),
];

pub const FIELDS: [(&str, &str); 7] = [
    ("sender", "Who pays"),
    ("recipient", "Who is paid"),
    ("amount", "Amount"),
    ("asset", "Asset"),
    ("terms", "Deal terms (rate, tenor, collateral, swap price)"),
    ("linkage", "Link to the bank's other activity"),
    ("policy_state", "Zone membership, rules and status"),
];

const ACTIONS: [(&str, &str); 12] = [
    ("deploy", "Deploy contracts"),
    ("rules", "List owners and turn rules on"),
    ("issue", "Issue cash into the zone"),
    ("shield", "Turn a deposit into a private note"),
    ("payout", "Pay a withdrawal record on Ethereum"),
    ("draw", "Draw on a secured intraday loan"),
    ("repay", "Repay a loan"),
    ("claim", "Claim a loan's collateral"),
    ("force", "Append a match to the inbox"),
    ("halt", "Halt the zone"),
    ("resume", "Resume the zone"),
    ("switch-adapter", "Choose a new proof adapter"),
];

const TERMS_COPY: [(&str, &str); 10] = [
    (
        "zone",
        "a private ledger shared by member banks; Ethereum stores only a fingerprint of its state and accepts a new one only with a proof",
    ),
    (
        "EEZ",
        "the Ethereum Economic Zone: the contracts on Ethereum that check each zone's proofs and record each zone's state",
    ),
    (
        "leg",
        "one bank's side of a deal, which that bank proves on its own",
    ),
    (
        "batch",
        "a set of deals the zone settles together, with one proof that Ethereum checks",
    ),
    (
        "sequencer",
        "the operator that collects deals and posts batches; it cannot read amounts or who pays whom",
    ),
    (
        "asset agent",
        "the institution responsible for one asset, such as the GBP agent; it can read the notes of its own asset only",
    ),
    (
        "committee",
        "three parties, one of them the regulator; any two together can pause the zone, change how proofs are checked, or open one bank's records for named days",
    ),
    (
        "note",
        "a private record of who owns how much of an asset, readable only by its owner and the asset's agent",
    ),
    (
        "inbox",
        "a queue on Ethereum where anyone can put a deal or deposit; after a fixed delay the next batch must take it",
    ),
    (
        "grant",
        "permission, approved by two committee parties, for the regulator to read one bank's records for named days",
    ),
];

/// Real proofs: the `trace` feature without `RISC0_DEV_MODE=1`. The tests' plain runs and
/// dev-mode recordings use mock seals.
pub fn real() -> bool {
    cfg!(feature = "trace") && std::env::var("RISC0_DEV_MODE").as_deref() != Ok("1")
}

const MOCK_PROOFS: &str = "Proofs are RISC Zero dev-mode receipts: every statement runs and its output is checked, but no proof is generated, and the chain checks seals with RISC Zero's mock verifier.";

const SIMPLIFICATIONS: [&str; 6] = [
    "Ethereum is a local anvil chain whose block times the demo sets, so batch times and deadlines do not depend on proving time.",
    "Every party runs in one process. Each keeps its own keys and rebuilds the zone state from Ethereum events and the batch data it receives.",
    "Batch data reaches the parties through one shared board in memory, standing in for the sequencer's and the committee's network messages.",
    "The banks send deals to the sequencer directly, without a relay, so the sequencer learns which bank sends each deal.",
    "The committee's check of each bank's identity is a stub, and the price source signs one fixed T-bill price.",
    "Only two banks are members, so a batch hides a bank's activity among two banks.",
];

/// The cells of one step: every observer and field, n/a unless set.
pub struct Cells(BTreeMap<(&'static str, &'static str), (Level, String)>);

impl Cells {
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }

    pub fn set(
        mut self,
        obs: &'static str,
        field: &'static str,
        level: Level,
        why: &str,
    ) -> Self {
        assert!(OBSERVERS.iter().any(|o| o.0 == obs), "observer {obs}");
        assert!(FIELDS.iter().any(|f| f.0 == field), "field {field}");
        self.0.insert((obs, field), (level, why.to_string()));
        self
    }

    /// Sets `fields` of `obs` to one level and reason.
    pub fn row(
        mut self,
        obs: &'static str,
        fields: &[&'static str],
        level: Level,
        why: &str,
    ) -> Self {
        for f in fields {
            self = self.set(obs, f, level, why);
        }
        self
    }
}

/// One step as a scenario describes it. The tracer adds the artifacts and wallets.
pub struct Spec {
    pub actor: &'static str,
    pub action: &'static str,
    pub title: String,
    pub setup: bool,
    pub plain_title: String,
    pub body: String,
    pub label: Option<String>,
    /// Kept for flow steps only: a setup step has no button.
    pub command: Option<String>,
    pub sees: Vec<(&'static str, String)>,
    pub roles: Vec<(&'static str, &'static str)>,
    pub cells: Cells,
    /// How many of the new blocks this step takes; `None` takes them all.
    pub blocks: Option<u64>,
}

impl Spec {
    pub fn new(
        actor: &'static str,
        action: &'static str,
        title: impl Into<String>,
    ) -> Self {
        Self {
            actor,
            action,
            title: title.into(),
            setup: false,
            plain_title: String::new(),
            body: String::new(),
            label: None,
            command: None,
            sees: vec![],
            roles: vec![],
            cells: Cells::new(),
            blocks: None,
        }
    }

    pub fn setup(mut self, setup: bool) -> Self {
        self.setup = setup;
        self
    }

    pub fn plain(mut self, title: impl Into<String>, body: impl Into<String>) -> Self {
        self.plain_title = title.into();
        self.body = body.into();
        self
    }

    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    pub fn command(mut self, command: impl Into<String>) -> Self {
        self.command = Some(command.into());
        self
    }

    pub fn sees(mut self, obs: &'static str, s: impl Into<String>) -> Self {
        self.sees.push((obs, s.into()));
        self
    }

    /// The same thing seen by every observer.
    pub fn everyone_sees(self, what: &str) -> Self {
        [
            ("public", "The public"),
            ("sequencer", "The sequencer"),
            ("counterparty", "Each bank"),
            ("agent", "Each asset agent"),
            ("regulator", "The regulator"),
        ]
        .into_iter()
        .fold(self, |spec, (obs, who)| {
            spec.sees(obs, format!("{who} sees {what}."))
        })
    }

    pub fn roles(mut self, roles: &[(&'static str, &'static str)]) -> Self {
        self.roles = roles.to_vec();
        self
    }

    pub fn cells(mut self, cells: Cells) -> Self {
        self.cells = cells;
        self
    }

    pub fn blocks(mut self, n: u64) -> Self {
        self.blocks = Some(n);
        self
    }
}

/// Where a leg or a note ciphertext travelled: the carrying artifact and its position there.
#[derive(Clone, Copy)]
pub struct Loc {
    pub carrier: u32,
    pub element: u32,
}

pub struct Tracer {
    rec: Recorder<'static>,
    scenario: &'static str,
    next_block: u64,
    roots: BTreeSet<Hash>,
    pub legs: BTreeMap<(Hash, u8), Loc>,
    cms: BTreeMap<Hash, Loc>,
    /// Each note ciphertext by its commitment, with the number of its leg's anchor.
    cts: BTreeMap<Hash, ([u8; NOTE_CT], u64)>,
    notes: BTreeMap<Hash, u32>,
    pending: Vec<Artifact<'static>>,
    zone_ids: Vec<ZoneId>,
}

/// The persona id suffix of zone `k`.
fn sfx(k: usize) -> &'static str {
    ["", "_b"][k]
}

/// The asset id suffix of zone `k`.
fn asfx(k: usize) -> &'static str {
    ["", "-b"][k]
}

fn zone_label(zones: usize, k: usize) -> &'static str {
    match (zones, k) {
        (1, _) => "",
        (_, 0) => "Zone A ",
        _ => "Zone B ",
    }
}

pub fn hex(b: &[u8]) -> Hex<'static> {
    Hex::from(b.to_vec())
}

fn hexs(b: &[u8]) -> String {
    format!("0x{}", alloy::hex::encode(b))
}

/// `1234567` as `1,234,567`.
pub fn n(v: u128) -> String {
    let s = v.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// GBP, EUR and T-bill of zone `k`: asset id, symbol, zone asset.
fn assets(s: &Scenario, k: usize) -> [(String, &'static str, Hash); 3] {
    [
        (format!("gbp{}", asfx(k)), "GBP", s.assets.gbp),
        (format!("eur{}", asfx(k)), "EUR", s.assets.eur),
        (format!("tbill{}", asfx(k)), "T-bill", s.assets.tbill),
    ]
}

fn symbol(s: &Scenario, asset: &Hash) -> &'static str {
    match asset {
        a if *a == s.assets.gbp => "GBP",
        a if *a == s.assets.eur => "EUR",
        a if *a == s.assets.tbill => "T-bill",
        _ => "unknown asset",
    }
}

impl Tracer {
    pub fn new(
        scenario: &'static str,
        title: &str,
        summary: &str,
        zones: &[&Scenario],
    ) -> Self {
        let chain_id = deploy::CHAIN_ID;
        let mut personas = vec![
            Persona {
                id: "northgate".into(),
                label: "Northgate Bank".into(),
                role: "member bank".into(),
                address: Some(hex(zones[0].alice.account.as_slice())),
                owner_pubkey: None,
                keys: vec![],
            },
            Persona {
                id: "harbour".into(),
                label: "Harbour Bank".into(),
                role: "member bank".into(),
                address: Some(hex(zones[0].bob.account.as_slice())),
                owner_pubkey: None,
                keys: vec![],
            },
        ];
        let mut asset_list = vec![];
        let mut contracts = vec![];
        let mut eez_named = false;
        for (k, s) in zones.iter().enumerate() {
            let z = zone_label(zones.len(), k);
            let dep = &s.env.zone.deployment;
            let persona =
                |id: &str, label: String, role: &str, address: Option<Address>| Persona {
                    id: format!("{id}{}", sfx(k)).into(),
                    label: label.into(),
                    role: role.to_string().into(),
                    address: address.map(|a| hex(a.as_slice())),
                    owner_pubkey: None,
                    keys: vec![],
                };
            personas.extend([
                persona(
                    "sequencer",
                    format!("{z}Sequencer"),
                    "zone operator; orders deals and posts batches",
                    Some(Address::from(s.env.zone.cfg.sequencer)),
                ),
                persona(
                    "gbp_agent",
                    format!("{z}GBP agent"),
                    "asset agent; issues GBP and reads GBP notes",
                    None,
                ),
                persona(
                    "eur_agent",
                    format!("{z}EUR agent"),
                    "asset agent; issues EUR and reads EUR notes",
                    None,
                ),
                persona(
                    "tbill_agent",
                    format!("{z}T-bill agent"),
                    "asset agent; reads T-bill notes",
                    None,
                ),
                persona(
                    "regulator",
                    format!("{z}Regulator"),
                    "committee party 1; reads a bank's records under a grant",
                    Some(dep.approvals[0]),
                ),
                persona(
                    "committee",
                    format!("{z}Committee parties 2 and 3"),
                    "keep batch data available; approve halts, grants and proof adapter changes",
                    Some(dep.approvals[1]),
                ),
                persona(
                    "deployer",
                    format!("{z}Deployer"),
                    "deploys the zone's contracts; issues the public T-bill token",
                    Some(dep.deployer),
                ),
            ]);
            if k == 0 {
                personas.push(Persona {
                    id: "price_source".into(),
                    label: "Price source".into(),
                    role: "signs T-bill prices for loans".into(),
                    address: None,
                    owner_pubkey: None,
                    keys: vec![],
                });
            }
            for (id, symbol, asset) in assets(s, k) {
                let address = if symbol == "T-bill" {
                    dep.token.as_slice().to_vec()
                } else {
                    asset.to_vec()
                };
                asset_list.push(Asset {
                    id: id.into(),
                    symbol: format!("{symbol}{}", ["", " (zone B)"][k]).into(),
                    decimals: 0,
                    chain_id,
                    address: Hex::from(address),
                });
            }
            let mut name = |a: Address, label: String| {
                contracts.push(Contract {
                    chain_id,
                    address: hex(a.as_slice()),
                    label: label.into(),
                });
            };
            if !eez_named {
                name(dep.eez, "EEZ".into());
                eez_named = true;
            }
            name(dep.policy, format!("{z}Policy contract"));
            name(dep.adapter, format!("{z}Proof adapter"));
            name(
                dep.verifier,
                format!(
                    "{z}RISC Zero {} verifier",
                    if real() { "Groth16" } else { "mock" }
                ),
            );
            name(dep.token, format!("{z}T-bill token"));
        }
        let header = Header {
            schema: SCHEMA_VERSION,
            poc: POC.into(),
            scenario: scenario.into(),
            title: title.to_string().into(),
            summary: summary.to_string().into(),
            simplifications: SIMPLIFICATIONS
                .iter()
                .chain((!real()).then_some(&MOCK_PROOFS))
                .map(|s| Str::from(*s))
                .collect(),
            mock_proofs: !real(),
            source: SOURCE.into(),
            map: MapRefs {
                use_case: "private-repo".into(),
                approach: "approach-private-trade-settlement".into(),
                patterns: vec![
                    "pattern-shielding".into(),
                    "pattern-regulatory-disclosure-keys-proofs".into(),
                ],
            },
            chains: vec![Chain {
                chain_id,
                name: "Ethereum (local anvil)".into(),
            }],
            assets: asset_list,
            contracts,
            personas,
            observers: OBSERVERS
                .iter()
                .map(|(id, label, role)| Observer {
                    id: (*id).into(),
                    role: *role,
                    label: (*label).into(),
                })
                .collect(),
            fields: FIELDS
                .iter()
                .map(|(id, label)| Field {
                    id: (*id).into(),
                    label: (*label).into(),
                })
                .collect(),
            actions: ACTIONS
                .iter()
                .map(|(id, label)| ActionDef {
                    id: (*id).into(),
                    label: (*label).into(),
                })
                .collect(),
            circuits: vec![
                CircuitDef {
                    id: "batch".into(),
                    public_inputs: vec!["claim digest".into()],
                },
                CircuitDef {
                    id: "leg".into(),
                    public_inputs: vec!["claim digest".into()],
                },
            ],
            note_domains: vec![
                NoteDomain {
                    id: NOTE_DOMAIN.into(),
                    kem: Kem::K256,
                    tag: "zone/note-ct".into(),
                },
                NoteDomain {
                    id: LEG_DOMAIN.into(),
                    kem: Kem::K256,
                    tag: "zone/leg-ct".into(),
                },
            ],
            note_layouts: layouts(zones),
            terms: TERMS_COPY
                .iter()
                .map(|(term, means)| Term {
                    term: (*term).into(),
                    means: (*means).into(),
                })
                .collect(),
            chapters: Vec::new(),
        };
        Self {
            rec: Recorder::new(header),
            scenario,
            next_block: 0,
            roots: BTreeSet::new(),
            legs: BTreeMap::new(),
            cms: BTreeMap::new(),
            cts: BTreeMap::new(),
            notes: BTreeMap::new(),
            pending: vec![],
            zone_ids: zones.iter().map(|s| *s.env.zh().zone_id()).collect(),
        }
    }

    /// Chapters as (id, title, preview, recap, flow step indices).
    pub fn chapters(&mut self, chapters: &[(&str, &str, &str, &str, &[usize])]) {
        self.rec.header_mut().chapters = chapters
            .iter()
            .map(|(id, title, preview, recap, steps)| Chapter {
                id: (*id).to_owned().into(),
                title: (*title).to_owned().into(),
                preview: (*preview).to_owned().into(),
                recap: (*recap).to_owned().into(),
                steps: steps.to_vec(),
            })
            .collect();
    }

    pub fn id(&mut self) -> u32 {
        self.rec.next_id()
    }

    /// A message for the next step.
    pub fn message(&mut self, channel: &str, from: &str, to: &str, body: Value) -> u32 {
        let id = self.id();
        self.pending.push(Artifact::Message(Message {
            id,
            channel: channel.to_string().into(),
            from: from.to_string().into(),
            to: to.to_string().into(),
            body,
        }));
        id
    }

    /// A state snapshot for the next step.
    pub fn state(&mut self, label: &str, data: Value) -> u32 {
        let id = self.id();
        self.pending.push(Artifact::State(State {
            id,
            label: label.to_string().into(),
            data,
        }));
        id
    }

    /// Declares key `id` of `persona` once: `secret` opens what is sealed to its point.
    pub fn key(&mut self, persona: &str, id: &str, secret: &Scalar, opens: &str) {
        let keys = &mut self
            .rec
            .header_mut()
            .personas
            .iter_mut()
            .find(|p| &*p.id == persona)
            .expect("a declared persona")
            .keys;
        if keys.iter().all(|k| &*k.id != id) {
            keys.push(Key {
                id: id.to_string().into(),
                secret: hex(&secret.to_repr()),
                opens: opens.to_string().into(),
            });
        }
    }

    /// Names `owner` in each layout field that holds an owner, so a consumer shows the bank.
    fn label_owner(&mut self, owner: &Hash, name: &str) {
        for layout in &mut self.rec.header_mut().note_layouts {
            let Codec::Fixed { fields, .. } = &mut layout.codec else {
                continue;
            };
            for f in fields.iter_mut().filter(|f| f.name.ends_with("owner")) {
                f.labels.insert(hex(owner), name.to_string().into());
            }
        }
    }

    /// A leg ciphertext for the next step, sealed to `key` of `recipient` (slot 0).
    #[allow(clippy::too_many_arguments)]
    pub fn sealed_leg(
        &mut self,
        label: &str,
        recipient: &str,
        key: &str,
        at: Loc,
        leg: &LegData,
        zone: &ZoneId,
    ) -> u32 {
        let id = self.id();
        self.pending.push(Artifact::Note(Note {
            id,
            label: label.to_string().into(),
            recipient: recipient.to_string().into(),
            carried_by: at.carrier,
            element: at.element,
            sealed: Some(Sealed {
                domain: LEG_DOMAIN.into(),
                layout: "leg".into(),
                key: key.to_string().into(),
                aad: hex(&ciphertext::leg_aad(&leg.match_id, leg.index)),
                ciphertext: hex(&leg.leg_ct),
                slot: Some(0),
                context: Some(hex(zone)),
            }),
            opened: None,
        }));
        id
    }

    /// Records one step from `spec` over `zones`: the new blocks, the batch data of each post
    /// in them, the notes the banks can now open, and every wallet.
    pub fn step(&mut self, zones: &mut [&mut Scenario], spec: Spec) {
        let mut artifacts = std::mem::take(&mut self.pending);
        self.scan(zones, spec.blocks, &mut artifacts);
        self.new_notes(zones, &mut artifacts);
        let wallets = wallets(zones, &self.notes, self.next_block.saturating_sub(1));

        let ids_of = |pick: &dyn Fn(&Artifact) -> bool| -> Vec<u32> {
            artifacts
                .iter()
                .filter(|a| pick(a))
                .map(Artifact::id)
                .collect()
        };
        let all = ids_of(&|_| true);
        assert!(!all.is_empty(), "step {:?} has no artifacts", spec.title);
        let txs = ids_of(&|a| matches!(a, Artifact::Tx(_)));
        let private = ids_of(&|a| {
            matches!(
                a,
                Artifact::Message(_) | Artifact::Note(_) | Artifact::State(_)
            )
        });
        let evidence = |obs: &str| {
            let first = if obs == "public" { &txs } else { &private };
            if first.is_empty() {
                all.clone()
            } else {
                first.clone()
            }
        };
        let mut observations = BTreeMap::new();
        for (obs, ..) in OBSERVERS {
            let mut row = BTreeMap::new();
            for (field, _) in FIELDS {
                let cell = match spec.cells.0.get(&(obs, field)) {
                    Some((level, why)) => Cell {
                        level: *level,
                        why: why.clone().into(),
                        evidence: if *level == Level::NotApplicable {
                            vec![]
                        } else {
                            evidence(obs)
                        },
                    },
                    None => Cell {
                        level: Level::NotApplicable,
                        why: "Not part of this step.".into(),
                        evidence: vec![],
                    },
                };
                row.insert(Str::from(field), cell);
            }
            observations.insert(Str::from(obs), row);
        }
        self.rec.push(Step {
            actor: spec.actor.into(),
            action: spec.action.into(),
            title: spec.title.into(),
            phase: if spec.setup {
                Phase::Setup
            } else {
                Phase::Flow
            },
            plain: Some(Plain {
                title: spec.plain_title.into(),
                body: spec.body.into(),
                label: spec.label.map(Into::into),
                command: if spec.setup {
                    None
                } else {
                    spec.command.map(Into::into)
                },
                sees: spec
                    .sees
                    .into_iter()
                    .map(|(o, s)| (Str::from(o), Str::from(s)))
                    .collect(),
            }),
            roles: spec
                .roles
                .into_iter()
                .map(|(o, p)| (Str::from(o), Str::from(p)))
                .collect(),
            artifacts,
            observations,
            wallets,
        });
    }

    /// The transactions of the next `blocks` blocks (all new blocks for `None`), with the
    /// proofs their calldata carries and the batch data of each post.
    fn scan(
        &mut self,
        zones: &[&mut Scenario],
        blocks: Option<u64>,
        out: &mut Vec<Artifact<'static>>,
    ) {
        let chain = &zones[0].env.chain;
        let head = chain
            .block_on(chain.provider.get_block_number())
            .expect("block number");
        let last = match blocks {
            Some(0) => return,
            Some(b) => self.next_block + b - 1,
            None => head,
        };
        assert!(
            last <= head,
            "expected {blocks:?} new blocks, head is {head}"
        );
        for number in self.next_block..=last {
            let block = chain
                .block_on(chain.provider.get_block_by_number(number.into()).full())
                .expect("block")
                .expect("a block at each number up to the head");
            let txs: Vec<_> = block.transactions.txns().cloned().collect();
            for tx in txs {
                let hash = *tx.inner.tx_hash();
                let receipt = chain
                    .block_on(chain.provider.get_transaction_receipt(hash))
                    .expect("receipt")
                    .expect("a mined transaction has a receipt");
                self.tx(zones, tx.inner.signer(), tx.to(), tx.input(), &receipt, out);
            }
        }
        self.next_block = last + 1;
    }

    fn tx(
        &mut self,
        zones: &[&mut Scenario],
        from: Address,
        to: Option<Address>,
        input: &Bytes,
        receipt: &TransactionReceipt,
        out: &mut Vec<Artifact<'static>>,
    ) {
        let id = self.id();
        let to = to.or(receipt.contract_address).unwrap_or_default();
        let method = if receipt.contract_address.is_some() {
            "create".to_string()
        } else {
            method_name(input)
        };
        let events = events(receipt);
        out.push(Artifact::Tx(Tx {
            id,
            chain_id: deploy::CHAIN_ID,
            from: hex(from.as_slice()),
            to: hex(to.as_slice()),
            method: method.into(),
            outcome: TxOutcome::Confirmed {
                hash: hex(receipt.transaction_hash.as_slice()),
                block_number: receipt.block_number.unwrap_or_default(),
                gas_used: receipt.gas_used,
            },
            events,
            input: Some(hex(input)),
        }));
        // Each zone has its own program keys; a call names its zone by its proof adapter. A
        // zone that chose a new adapter is the one zone of its storyline.
        for (adapter, circuit, seal, journal) in
            verified(&zones[0].env.chain, receipt.transaction_hash)
        {
            let zone = zones
                .iter()
                .find(|s| s.env.zone.deployment.adapter == adapter)
                .or((zones.len() == 1).then_some(&zones[0]))
                .expect("a verify call goes to a zone's proof adapter");
            let program = &zone.env.zone.program;
            let key = match circuit {
                "batch" => program.batch_key(),
                _ => program.leg_key(),
            };
            let claim = ReceiptClaim::ok(Digest::from_bytes(key), journal).digest();
            self.proof(out, circuit, &seal, claim.as_bytes(), id);
        }
        if let Ok(call) = PolicyContract::appendCall::abi_decode(input)
            && call.kind == 1
        {
            for k in 0..2 {
                let data = &call.entry[k * LEG_DATA..(k + 1) * LEG_DATA];
                if let Some(leg) = LegData::decode(data) {
                    self.place(
                        &leg,
                        Loc {
                            carrier: id,
                            element: k as u32,
                        },
                    );
                }
            }
        }
        // Each post's batch data, as the board holds it for the root the post committed.
        for log in receipt.inner.logs() {
            let Ok(done) = log.log_decode::<EEZ::L2ExecutionPerformed>() else {
                continue;
            };
            let (rollup, root) = (done.inner.data.rollupId, done.inner.data.newRoot);
            let Some(k) = zones
                .iter()
                .position(|s| s.env.zone.deployment.rollup_id == rollup)
            else {
                continue;
            };
            if !self.roots.insert(root.0) {
                continue;
            }
            let candidate = zones[k]
                .env
                .board
                .lock()
                .expect("board")
                .get(&root.0)
                .and_then(|by| by.values().next().cloned());
            let Some(candidate) = candidate else {
                continue;
            };
            let d = &candidate.data;
            let legs: Vec<LegData> = d
                .matches
                .iter()
                .flatten()
                .filter_map(|b| LegData::decode(b))
                .chain(
                    d.halves
                        .iter()
                        .filter_map(|h| Some(LegData::decode_half(h)?.0)),
                )
                .collect();
            let mid = self.id();
            out.push(Artifact::Message(Message {
                id: mid,
                channel: "batch data".into(),
                from: format!("sequencer{}", sfx(k)).into(),
                to: format!("committee{}", sfx(k)).into(),
                body: json!({
                    "zone root": hexs(&root.0),
                    "batch time": candidate.batch_time,
                    "registry updates": d.updates.len(),
                    "matches": d.matches.len(),
                    "cross-zone legs": d.halves.len(),
                    "legs": legs.iter().map(|l| json!({
                        "match id": hexs(&l.match_id),
                        "index": l.index,
                        "anchor": l.anchor.number,
                        "nullifiers": l.nullifiers.iter().map(|h| hexs(h)).collect::<Vec<_>>(),
                        "commitments": l.commitments.iter().map(|h| hexs(h)).collect::<Vec<_>>(),
                        "withdrawal": hexs(&l.withdrawal),
                    })).collect::<Vec<_>>(),
                }),
            }));
            for (pos, leg) in legs.iter().enumerate() {
                self.place(
                    leg,
                    Loc {
                        carrier: mid,
                        element: pos as u32,
                    },
                );
            }
        }
    }

    /// Notes where leg `leg` and its note ciphertexts travelled; the first carrier wins.
    fn place(&mut self, leg: &LegData, at: Loc) {
        self.legs.entry((leg.match_id, leg.index)).or_insert(at);
        for (j, cm) in leg.commitments.iter().enumerate() {
            self.cms.entry(*cm).or_insert(Loc {
                carrier: at.carrier,
                element: at.element * 4 + j as u32,
            });
            self.cts
                .entry(*cm)
                .or_insert((leg.note_ct[j], leg.anchor.number));
        }
    }

    fn proof(
        &mut self,
        out: &mut Vec<Artifact<'static>>,
        circuit: &str,
        seal: &[u8],
        claim: &[u8],
        by: u32,
    ) {
        let id = self.id();
        out.push(Artifact::Proof(Proof {
            id,
            system: if real() {
                "risc0 (Groth16)"
            } else {
                "risc0 (dev mode, mock seal)"
            }
            .into(),
            circuit: circuit.to_string().into(),
            public_inputs: vec![hex(claim)],
            bytes: hex(seal),
            precomputed: false,
            verified_by: Some(by),
        }));
    }

    /// A note artifact for each unspent note a bank holds, and each loan note it drew, that no
    /// step recorded yet, sealed to the bank's day key for the day of its leg's anchor (SPEC
    /// 4.9). A loan note is the one note whose `data` is not zero: the draw's match ID (4.11).
    fn new_notes(
        &mut self,
        zones: &mut [&mut Scenario],
        out: &mut Vec<Artifact<'static>>,
    ) {
        let n = zones.len();
        for (k, s) in zones.iter_mut().enumerate() {
            let env = s.env.clone();
            let zh = env.zh();
            for (who, bank) in
                [("northgate", "Northgate Bank"), ("harbour", "Harbour Bank")]
            {
                for (_, symbol, asset) in assets(s, k) {
                    let member = member(s, who);
                    let held = member.notes(&env, &asset).expect("notes");
                    let loans = member.loans.iter().filter_map(|l| l.note);
                    let notes: Vec<(ZoneNote, bool)> = held
                        .iter()
                        .map(|o| (o.note, false))
                        .chain(loans.filter(|n| n.asset == asset).map(|n| (n, true)))
                        .collect();
                    for (note, loan) in notes {
                        let cm = note.cm(&zh);
                        if self.notes.contains_key(&cm) {
                            continue;
                        }
                        // A note whose batch a later step records is counted there.
                        let Some(&at) = self.cms.get(&cm) else {
                            continue;
                        };
                        let (ct, anchor) = self.cts[&cm];
                        let batch_time = member.follower.state().ledger.history
                            [anchor as usize]
                            .batch_time;
                        let day = (batch_time / 86_400) as u32;
                        let dsk = member.dsk(&env, day);
                        let slot = (1..=2)
                            .find(|&j| {
                                ciphertext::open_note_ct(&zh, &dsk, j, &ct, &cm).is_some()
                            })
                            .expect("a bank reads its own note");
                        let key = format!("day {day}{}", ["", " (zone B)"][k]);
                        let z = zone_label(n, k);
                        self.key(
                            who,
                            &key,
                            &dsk,
                            &format!("{z}notes sealed to {bank} on day {day}"),
                        );
                        if !loan {
                            self.label_owner(&note.owner, bank);
                        }
                        let id = self.id();
                        out.push(Artifact::Note(Note {
                            id,
                            label: format!(
                                "{symbol} {}note",
                                ["", "loan "][loan as usize]
                            )
                            .into(),
                            recipient: who.into(),
                            carried_by: at.carrier,
                            element: at.element,
                            sealed: Some(Sealed {
                                domain: NOTE_DOMAIN.into(),
                                layout: "note".into(),
                                key: key.into(),
                                aad: hex(&cm),
                                ciphertext: hex(&ct),
                                slot: Some(slot),
                                context: Some(hex(zh.zone_id())),
                            }),
                            opened: None,
                        }));
                        self.notes.insert(cm, id);
                    }
                }
            }
        }
    }

    /// Checks the trace; under the `trace` feature, writes it. With real proofs it goes to the
    /// PoC's `traces/`; with mock proofs to `$EEZ_TRACE_DIR` or `tasks/eez-member-traces/` at
    /// the repository root, never to `traces/`.
    pub fn finish(self) {
        let zones = self.zone_ids.clone();
        let open = |d: &NoteDomain<'_>, k: &Key<'_>, s: &Sealed<'_>| {
            open_sealed(&zones, d, k, s)
        };
        self.rec.check(open).expect("trace checks");
        if cfg!(feature = "trace") {
            let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let dir = if real() {
                root.join("../../traces")
            } else {
                std::env::var("EEZ_TRACE_DIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| {
                        root.join("../../../../../tasks/eez-member-traces")
                    })
            };
            let path = dir.join(format!("{}.jsonl", self.scenario));
            self.rec.finish(&path, open).expect("write trace");
            eprintln!("wrote {}", path.display());
        }
    }
}

pub fn member<'a>(s: &'a mut Scenario, who: &str) -> &'a mut Member {
    match who {
        "northgate" => &mut s.alice,
        "harbour" => &mut s.bob,
        _ => panic!("no member {who}"),
    }
}

/// Each member owner of zone `s` by its owner hash, named by its bank.
pub fn owner_names(s: &mut Scenario) -> BTreeMap<Hash, String> {
    let env = s.env.clone();
    let mut names = BTreeMap::new();
    for (who, label) in [("northgate", "Northgate Bank"), ("harbour", "Harbour Bank")] {
        for asset in [s.assets.gbp, s.assets.eur, s.assets.tbill] {
            let owner = member(s, who).owner(&env, &asset);
            names.insert(owner, label.to_string());
        }
    }
    names
}

/// What one place of a leg plaintext holds.
enum Held {
    /// A note of a member owner, named by its bank.
    Bank(String, ZoneNote),
    /// A joint loan note, whose owner is no single bank.
    Loan(ZoneNote),
    /// A deposit voucher: both reader fields are zero (SPEC 4.9).
    Deposit(ZoneNote),
}

/// A leg plaintext (`salt ‖ terms ‖` four consumed then four created places), told as one
/// sentence of what the bank did, plus the notes it spent and created.
pub fn leg_json(s: &Scenario, names: &BTreeMap<Hash, String>, plaintext: &[u8]) -> Value {
    let places = |range: std::ops::Range<usize>| -> Vec<Held> {
        range
            .filter_map(|i| {
                let o = 32 + TERMS + i * PLACE;
                let record: &[u8; NOTE] = plaintext[o..o + NOTE].try_into().ok()?;
                if record.iter().all(|b| *b == 0) {
                    return None;
                }
                let note = ZoneNote::decode(record);
                let first_reader = &plaintext[o + NOTE..o + NOTE + 32];
                Some(match names.get(&note.owner) {
                    Some(bank) => Held::Bank(bank.clone(), note),
                    None if first_reader.iter().all(|b| *b == 0) => Held::Deposit(note),
                    None => Held::Loan(note),
                })
            })
            .collect()
    };
    let amount = |n: &ZoneNote| format!("{} {}", self::n(n.amount), symbol(s, &n.asset));
    let note_of = |h: &Held| match h {
        Held::Bank(_, n) | Held::Loan(n) | Held::Deposit(n) => *n,
    };
    let (spent, created) = (places(0..4), places(4..8));
    let describe = |h: &Held| match h {
        Held::Bank(bank, n) => format!("{} of {bank}", amount(n)),
        Held::Loan(n) => format!("{} in a joint loan note", amount(n)),
        Held::Deposit(n) => format!("a deposit of {}", amount(n)),
    };
    let payer = spent.iter().find_map(|h| match h {
        Held::Bank(bank, _) => Some(bank.clone()),
        _ => None,
    });
    let summary = if spent.is_empty() {
        let first = created
            .first()
            .map(note_of)
            .expect("an issue creates a note");
        let to = match created.first() {
            Some(Held::Bank(bank, _)) => bank.clone(),
            _ => "a member".into(),
        };
        format!(
            "The {} agent issued {} to {to}.",
            symbol(s, &first.asset),
            created
                .iter()
                .map(|h| amount(&note_of(h)))
                .collect::<Vec<_>>()
                .join(" and ")
        )
    } else if let Some(Held::Deposit(d)) =
        spent.iter().find(|h| matches!(h, Held::Deposit(_)))
    {
        let to = match created.first() {
            Some(Held::Bank(bank, _)) => bank.clone(),
            _ => "A member".into(),
        };
        format!(
            "{to} turned a deposit of {} from Ethereum into a private note.",
            amount(d)
        )
    } else {
        let me = payer.clone().unwrap_or_else(|| "The lender".into());
        let mut parts = vec![];
        for h in &spent {
            if let Held::Loan(n) = h {
                parts.push(format!("unlocked {} from the loan note", amount(n)));
            }
        }
        let mut kept = vec![];
        for h in &created {
            match h {
                Held::Bank(bank, n) if *bank == me => kept.push(amount(n)),
                Held::Bank(bank, n) => {
                    parts.push(format!("paid {} to {bank}", amount(n)))
                }
                Held::Loan(n) => {
                    parts.push(format!("locked {} in a loan note", amount(n)))
                }
                Held::Deposit(n) => {
                    parts.push(format!("created a deposit of {}", amount(n)))
                }
            }
        }
        // What the leg spent and did not create again left the zone as a withdrawal record.
        let mut assets: Vec<Hash> = spent.iter().map(|h| note_of(h).asset).collect();
        assets.dedup();
        for asset in assets {
            let total = |list: &[Held]| -> u128 {
                list.iter()
                    .map(note_of)
                    .filter(|n| n.asset == asset)
                    .map(|n| n.amount)
                    .sum()
            };
            let out = total(&spent).saturating_sub(total(&created));
            if out > 0 {
                parts.push(format!(
                    "withdrew {} {} to Ethereum",
                    self::n(out),
                    symbol(s, &asset)
                ));
            }
        }
        if !kept.is_empty() {
            parts.push(format!("kept {}", kept.join(" and ")));
        }
        let last = parts.pop().unwrap_or_default();
        match parts.is_empty() {
            true => format!("{me} {last}."),
            false => format!("{me} {} and {last}.", parts.join(", ")),
        }
    };
    json!({
        "summary": summary,
        "spent": spent.iter().map(describe).collect::<Vec<_>>(),
        "created": created.iter().map(describe).collect::<Vec<_>>(),
    })
}

fn wallets(
    zones: &mut [&mut Scenario],
    notes: &BTreeMap<Hash, u32>,
    block: u64,
) -> BTreeMap<Str<'static>, Vec<Balance<'static>>> {
    let mut w: BTreeMap<Str<'static>, Vec<Balance<'static>>> = BTreeMap::new();
    for (k, s) in zones.iter_mut().enumerate() {
        let zh = s.env.zh();
        for id in [
            "sequencer",
            "gbp_agent",
            "eur_agent",
            "tbill_agent",
            "regulator",
            "committee",
            "deployer",
        ] {
            w.insert(format!("{id}{}", sfx(k)).into(), vec![]);
        }
        if k == 0 {
            w.insert("price_source".into(), vec![]);
        }
        let token = s.env.zone.deployment.token;
        for who in ["northgate", "harbour"] {
            let mut list = vec![];
            for (id, _, asset) in assets(s, k) {
                let env = s.env.clone();
                let owned: Vec<_> = member(s, who)
                    .notes(&env, &asset)
                    .expect("notes")
                    .into_iter()
                    .filter(|o| notes.contains_key(&o.note.cm(&zh)))
                    .collect();
                list.push(Balance {
                    asset: id.clone().into(),
                    kind: BalanceKind::Confidential,
                    amount: owned
                        .iter()
                        .map(|o| o.note.amount)
                        .sum::<u128>()
                        .to_string()
                        .into(),
                    notes: owned.iter().map(|o| notes[&o.note.cm(&zh)]).collect(),
                });
            }
            let account = member(s, who).account;
            let chain = &s.env.chain;
            let tokens = chain
                .block_on(
                    DemoToken::new(token, &chain.provider)
                        .balanceOf(account)
                        .block(block.into())
                        .call(),
                )
                .expect("balanceOf");
            list.push(Balance {
                asset: format!("tbill{}", asfx(k)).into(),
                kind: BalanceKind::Public,
                amount: tokens.to_string().into(),
                notes: vec![],
            });
            w.entry(who.into()).or_default().extend(list);
        }
    }
    w
}

fn method_name(input: &[u8]) -> String {
    let Some(sel) = input.get(..4) else {
        return "transfer".into();
    };
    let known: [([u8; 4], &str); 8] = [
        (EEZ::postAndVerifyBatchCall::SELECTOR, "postAndVerifyBatch"),
        (PolicyContract::appendCall::SELECTOR, "append"),
        (PolicyContract::depositCall::SELECTOR, "deposit"),
        (PolicyContract::payCall::SELECTOR, "pay"),
        (PolicyContract::approveCall::SELECTOR, "approve"),
        (DemoToken::mintCall::SELECTOR, "mint"),
        (DemoToken::approveCall::SELECTOR, "approve"),
        (DemoToken::transferCall::SELECTOR, "transfer"),
    ];
    known
        .iter()
        .find(|(s, _)| s == sel)
        .map(|(_, name)| name.to_string())
        .unwrap_or_else(|| format!("call {}", hexs(sel)))
}

fn events(receipt: &TransactionReceipt) -> Vec<Event<'static>> {
    let mut out = vec![];
    let ev = |name: &str, args: Vec<(&str, String)>| Event {
        name: name.to_string().into(),
        args: args
            .into_iter()
            .map(|(k, v)| (Str::from(k.to_string()), Str::from(v)))
            .collect(),
    };
    for log in receipt.inner.logs() {
        if let Ok(e) = log.log_decode::<PolicyContract::Appended>() {
            let d = &e.inner.data;
            out.push(ev(
                "Appended",
                vec![
                    ("i", d.i.to_string()),
                    ("tau", d.tau.to_string()),
                    ("kind", d.kind.to_string()),
                ],
            ));
        } else if let Ok(e) = log.log_decode::<PolicyContract::Recorded>() {
            let d = &e.inner.data;
            out.push(ev(
                "Recorded",
                vec![
                    ("id", d.id.to_string()),
                    ("token", d.token.to_string().to_lowercase()),
                    ("amount", d.amount.to_string()),
                    ("to", d.to.to_string().to_lowercase()),
                ],
            ));
        } else if let Ok(e) = log.log_decode::<PolicyContract::Settled>() {
            let d = &e.inner.data;
            out.push(ev(
                "Settled",
                vec![
                    ("last", d.last.to_string()),
                    ("records", d.records.to_string()),
                ],
            ));
        } else if let Ok(e) = log.log_decode::<PolicyContract::Paid>() {
            out.push(ev("Paid", vec![("id", e.inner.data.id.to_string())]));
        } else if let Ok(e) = log.log_decode::<PolicyContract::Approved>() {
            let d = &e.inner.data;
            out.push(ev(
                "Approved",
                vec![
                    ("party", d.party.to_string().to_lowercase()),
                    ("action", ACTION_NAMES[usize::from(d.action)].to_string()),
                    ("counter", d.counter.to_string()),
                ],
            ));
        } else if let Ok(e) = log.log_decode::<PolicyContract::Acted>() {
            let d = &e.inner.data;
            out.push(ev(
                "Acted",
                vec![
                    ("action", ACTION_NAMES[usize::from(d.action)].to_string()),
                    ("counter", d.counter.to_string()),
                ],
            ));
        } else if let Ok(e) = log.log_decode::<EEZ::L2ExecutionPerformed>() {
            let d = &e.inner.data;
            out.push(ev(
                "L2ExecutionPerformed",
                vec![
                    ("rollupId", d.rollupId.to_string()),
                    ("newRoot", hexs(&d.newRoot.0)),
                ],
            ));
        } else if let Ok(e) = log.log_decode::<EEZ::RollupCreated>() {
            let d = &e.inner.data;
            out.push(ev(
                "RollupCreated",
                vec![
                    ("rollupId", d.rollupId.to_string()),
                    (
                        "rollupContract",
                        d.rollupContract.to_string().to_lowercase(),
                    ),
                ],
            ));
        } else if let Ok(e) = log.log_decode::<DemoToken::Transfer>() {
            let d = &e.inner.data;
            out.push(ev(
                "Transfer",
                vec![
                    ("from", d.from.to_string().to_lowercase()),
                    ("to", d.to.to_string().to_lowercase()),
                    ("value", d.value.to_string()),
                ],
            ));
        }
    }
    out
}

/// Each proof that transaction `tx` verified, in call order, with the adapter it called, from anvil's call trace: the
/// proof adapter's `verify` (a batch; its journal is the public inputs hash) and `verifyLeg`
/// (a leg; its journal is the leg data). Read from the calls, because EEZ derives the batch
/// journal on chain.
fn verified(
    chain: &host::chain::Chain,
    tx: alloy::primitives::B256,
) -> Vec<(Address, &'static str, Vec<u8>, Vec<u8>)> {
    let trace: Value = chain
        .block_on(chain.provider.raw_request(
            "debug_traceTransaction".into(),
            (tx, json!({ "tracer": "callTracer" })),
        ))
        .expect("call trace");
    fn walk(call: &Value, out: &mut Vec<(Address, &'static str, Vec<u8>, Vec<u8>)>) {
        let input = call["input"]
            .as_str()
            .and_then(|h| alloy::hex::decode(h).ok())
            .unwrap_or_default();
        let to = call["to"]
            .as_str()
            .and_then(|a| a.parse().ok())
            .unwrap_or_default();
        if let Ok(c) = ProofAdapter::verifyCall::abi_decode(&input) {
            out.push((to, "batch", c.proof.to_vec(), c.publicInputsHash.to_vec()));
        } else if let Ok(c) = ProofAdapter::verifyLegCall::abi_decode(&input) {
            out.push((to, "leg", c.seal.to_vec(), c.legData.to_vec()));
        }
        for sub in call["calls"].as_array().into_iter().flatten() {
            walk(sub, out);
        }
    }
    let mut out = vec![];
    walk(&trace, &mut out);
    out
}

/// Opens a sealed note or leg as a consumer would: sealring `open_slot` under the note's
/// context, then the commitment or `match_id` check of SPEC 4.9. A leg ciphertext's
/// `match_id` names a cross-zone leg's partner, so each other zone is tried as partner.
pub fn open_sealed(
    zones: &[ZoneId],
    domain: &NoteDomain<'_>,
    key: &Key<'_>,
    sealed: &Sealed<'_>,
) -> Option<Vec<u8>> {
    let zone: ZoneId = (**sealed.context.as_ref()?).try_into().ok()?;
    let zh = ZoneHasher::new(zone);
    let sk: [u8; 32] = (*key.secret).try_into().ok()?;
    let sk = Option::<Scalar>::from(Scalar::from_repr(sk.into()))?;
    let slot = sealed.slot?;
    if &*domain.id == NOTE_DOMAIN {
        let ct: &[u8; NOTE_CT] = (*sealed.ciphertext).try_into().ok()?;
        let cm: Hash = (*sealed.aad).try_into().ok()?;
        return Some(
            ciphertext::open_note_ct(&zh, &sk, slot, ct, &cm)?
                .encode()
                .to_vec(),
        );
    }
    let ct: &[u8; LEG_CT] = (*sealed.ciphertext).try_into().ok()?;
    let (match_id, index) = sealed.aad.split_first_chunk::<32>()?;
    let partners =
        std::iter::once(None).chain(zones.iter().filter(|z| **z != zone).map(Some));
    partners
        .into_iter()
        .find_map(|p| ciphertext::open_leg_ct(&zh, &sk, ct, match_id, *index.first()?, p))
        .map(|pt| pt.to_vec())
}

/// The note layout (SPEC 4.7, 176 bytes) and the leg plaintext layout (4.9, 2528 bytes):
/// salt, the two rules, then four spent and four created places. Asset fields name their
/// asset; owner labels are added as banks receive notes.
fn layouts(zones: &[&Scenario]) -> Vec<NoteLayout<'static>> {
    let asset_labels = || -> BTreeMap<Hex<'static>, Str<'static>> {
        zones
            .iter()
            .enumerate()
            .flat_map(|(k, s)| {
                assets(s, k).map(|(_, symbol, a)| {
                    (hex(&a), format!("{symbol}{}", ["", " (zone B)"][k]).into())
                })
            })
            .collect()
    };
    let field = |name: String, offset: usize, ty: FieldType| LayoutField {
        name: name.into(),
        offset: offset as u32,
        ty,
        labels: BTreeMap::new(),
    };
    let record = |prefix: &str, base: usize| {
        let p = |n: &str| format!("{prefix}{n}");
        let mut asset = field(p("asset"), base, FieldType::Bytes32);
        asset.labels = asset_labels();
        vec![
            asset,
            field(p("amount"), base + 32, FieldType::U128),
            field(p("owner"), base + 48, FieldType::Bytes32),
        ]
    };
    let mut note = record("", 0);
    note.extend([
        field("data".into(), 80, FieldType::Bytes32),
        field("rho".into(), 112, FieldType::Bytes32),
        field("rseed".into(), 144, FieldType::Bytes32),
    ]);
    let mut leg = vec![
        field("salt".into(), 0, FieldType::Bytes32),
        field("rule of leg 0".into(), 32, FieldType::Bytes32),
        field("rule of leg 1".into(), 64, FieldType::Bytes32),
    ];
    for i in 0..8 {
        let prefix = if i < 4 {
            format!("spent {} ", i + 1)
        } else {
            format!("created {} ", i - 3)
        };
        leg.extend(record(&prefix, 32 + TERMS + i * PLACE));
    }
    vec![
        NoteLayout {
            id: "note".into(),
            label: "Zone note".into(),
            codec: Codec::Fixed {
                len: NOTE as u32,
                fields: note,
            },
        },
        NoteLayout {
            id: "leg".into(),
            label: "Leg plaintext".into(),
            codec: Codec::Fixed {
                len: LEG_PLAINTEXT as u32,
                fields: leg,
            },
        },
    ]
}

const ACTION_NAMES: [&str; 3] = ["halt", "resume", "choose adapter"];
