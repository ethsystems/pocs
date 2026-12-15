//! The steps of a run as demo traces in `crates/trace-recorder/SPEC.md` form: each
//! step's plain copy, its observation cells and the wallets after it, built from the
//! receipts the shell hands over and the run's own state.

use std::{
    borrow::Cow,
    collections::BTreeMap,
};

use alloy_primitives::{
    Address,
    U256,
};
use alloy_sol_types::{
    SolError,
    SolEvent,
};
use ark_bn254::{
    Fr,
    G1Affine,
};
use ark_ff::{
    BigInteger,
    PrimeField,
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
    Event,
    Field,
    Header,
    Hex,
    Key,
    Level,
    MapRefs,
    Message,
    NoteDomain,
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

use crate::{
    circuit::{
        LinkWitness,
        MembershipWitness,
        Witness,
    },
    run::{
        Receipt,
        Run,
        abi::{
            IEnrollment,
            IIdentityTree,
            IIdentityVerifier,
        },
    },
    scenario::{
        ALICE,
        CHAIN_ID,
        Crowd,
        GOVERNANCE,
        GOVERNANCE_ONLY,
        GUARDIAN,
        Party,
        RELYING_PARTY_B,
        Scenario,
    },
    types::PartialEvaluation,
};

const ETH: &str = "eth";
/// ERC-7528's address for the native asset.
const NATIVE: [u8; 20] = [0xee; 20];

pub(crate) const PUBLIC: &str = "public";
pub(crate) const RELYING_PARTY: &str = "relying_party";
pub(crate) const MPC: &str = "mpc";

/// Every field a scenario may declare; each scenario keeps the ones that apply.
const FIELDS: [(&str, &str); 8] = [
    ("identity", "Real-world identity"),
    ("holder", "Which holder"),
    ("attributes", "Credential attributes"),
    ("predicate", "Predicate asked"),
    ("predicate_result", "Predicate result"),
    ("linkage", "Linkage"),
    ("amount", "Deposit"),
    ("policy_state", "Registry settings"),
];
pub(crate) const CHECK_FIELDS: &[&str] = &[
    "identity",
    "holder",
    "attributes",
    "predicate",
    "predicate_result",
    "linkage",
    "amount",
];
pub(crate) const STAKE_FIELDS: &[&str] =
    &["identity", "holder", "attributes", "linkage", "amount"];
pub(crate) const ROTATION_FIELDS: &[&str] = &[
    "identity",
    "holder",
    "attributes",
    "linkage",
    "amount",
    "policy_state",
];

/// The age check a relying party asks for: `external_nullifier` derives from these.
pub(crate) struct AgeCheck {
    pub(crate) chain_id: u64,
    pub(crate) verifier_address: Address,
    pub(crate) scope: u64,
}

impl AgeCheck {
    pub(crate) fn verifier_address(&self) -> Fr {
        Fr::from_be_bytes_mod_order(self.verifier_address.as_slice())
    }
}

/// Which of a holder's vOPRF requests a step records.
pub(crate) enum Attempt {
    First,
    Repeat,
}

/// Which key proposal a step records.
pub(crate) enum Proposal {
    First,
    Second,
}

/// A call the contracts refuse, with the error the scenario expects.
#[derive(Clone, Copy)]
pub(crate) enum Refusal<'a> {
    /// The relying party resubmits the accepted membership proof.
    Replay { relying_party: &'static Party },
    /// Alice enrolls a second leaf for the same email.
    DuplicateEnrollment {
        witness: &'a Witness,
        proof: &'a [u8],
    },
    /// Another account asks for Alice's stake.
    NotStaker { actor: &'static Party },
    /// Governance finalizes the key before the activation block.
    EarlyFinalize,
}

impl Refusal<'_> {
    fn revert(&self) -> &'static str {
        match self {
            Self::Replay { .. } => IIdentityVerifier::NullifierUsed::SIGNATURE,
            Self::DuplicateEnrollment { .. } => {
                IIdentityTree::DuplicateEnrollmentNullifier::SIGNATURE
            }
            Self::NotStaker { .. } => IEnrollment::NotStaker::SIGNATURE,
            Self::EarlyFinalize => IEnrollment::TimelockNotExpired::SIGNATURE,
        }
    }
}

/// One observer's cell for one field, before it cites evidence.
#[derive(Clone)]
struct Says {
    level: Level,
    why: Cow<'static, str>,
}

const fn says(level: Level, why: &'static str) -> Says {
    Says {
        level,
        why: Cow::Borrowed(why),
    }
}

fn says_owned(level: Level, why: String) -> Says {
    Says {
        level,
        why: Cow::Owned(why),
    }
}

/// One observer's cells for a step, field by field.
#[derive(Clone)]
struct View {
    identity: Says,
    holder: Says,
    attributes: Says,
    predicate: Says,
    predicate_result: Says,
    linkage: Says,
    deposit: Says,
    policy: Says,
}

impl View {
    /// The same cell for every field.
    fn all(says: Says) -> Self {
        Self {
            identity: says.clone(),
            holder: says.clone(),
            attributes: says.clone(),
            predicate: says.clone(),
            predicate_result: says.clone(),
            linkage: says.clone(),
            deposit: says.clone(),
            policy: says,
        }
    }

    /// No holder takes part: only the deposit and the settings may apply.
    fn governance(deposit: Says, policy: Says) -> Self {
        Self {
            deposit,
            policy,
            ..Self::all(NO_HOLDER)
        }
    }

    fn row(
        self,
        fields: &[&str],
        evidence: &[u32],
    ) -> BTreeMap<Str<'static>, Cell<'static>> {
        let cells = [
            self.identity,
            self.holder,
            self.attributes,
            self.predicate,
            self.predicate_result,
            self.linkage,
            self.deposit,
            self.policy,
        ];
        FIELDS
            .iter()
            .zip(cells)
            .filter(|((field, _), _)| fields.contains(field))
            .map(|((field, _), says)| {
                let evidence = match says.level {
                    Level::NotApplicable => Vec::new(),
                    _ => evidence.to_vec(),
                };
                (
                    (*field).into(),
                    Cell {
                        level: says.level,
                        why: says.why.into_owned().into(),
                        evidence,
                    },
                )
            })
            .collect()
    }
}

type Observations = BTreeMap<Str<'static>, BTreeMap<Str<'static>, Cell<'static>>>;

/// Every observer's view of a step. A scenario keeps the observers it declares.
struct Views {
    public: View,
    relying_party: View,
    mpc: View,
}

impl Views {
    fn same(view: View) -> Self {
        Self {
            public: view.clone(),
            relying_party: view.clone(),
            mpc: view,
        }
    }
}

/// Each observer's evidence for a step.
struct Cites<'a> {
    public: &'a [u32],
    relying_party: &'a [u32],
    mpc: &'a [u32],
}

impl<'a> Cites<'a> {
    fn all(evidence: &'a [u32]) -> Self {
        Self {
            public: evidence,
            relying_party: evidence,
            mpc: evidence,
        }
    }
}

const NO_HOLDER: Says = says(Level::NotApplicable, "No holder takes part in this step.");
const NO_PREDICATE: Says =
    says(Level::NotApplicable, "No predicate is asked in this step.");
const NO_DEPOSIT: Says = says(Level::NotApplicable, "No value moves in this step.");
const NO_POLICY: Says = says(
    Level::NotApplicable,
    "The step changes no registry setting.",
);
const NO_ATTRIBUTES: Says = says(
    Level::NotApplicable,
    "The vOPRF request carries no attributes; they enter only the enrollment proof.",
);
const NO_HISTORY: Says = says(
    Level::NotApplicable,
    "No earlier holder activity exists to link to.",
);
const FRESH_BLINDING: Says = says(
    Level::Hidden,
    "Each request is blinded with a fresh r, so the network cannot tell that two requests share an email.",
);
const NO_HOLDER_IN_REQUEST: Says = says(
    Level::Hidden,
    "The request carries no account or leaf. This in-process run passes no network address, which a real node would also see.",
);
const NO_IDENTITY: Says = says(Level::Hidden, "The proof carries no identity.");
const ENROLLED_IDENTITY: Says = says(
    Level::Hidden,
    "Only the enrollment nullifier, a vOPRF output keyed by the MPC network, and the leaf commitment identify the entry; neither names the email.",
);
const ENROLLED_ATTRIBUTES: Says = says(
    Level::Hidden,
    "The leaf is a Poseidon commitment to identity_secret and attr_hash, and the enrollment proof keeps the attribute vector private.",
);
const ONE_LEAF_HOLDER: Says = says(
    Level::Inferable,
    "The membership proof hides which leaf proved, but the tree holds only Alice's leaf, so the proof can only be hers.",
);
const TWO_LEAF_HOLDER: Says = says(
    Level::Hidden,
    "The membership proof hides which leaf proved. The tree holds two leaves, Alice's and Carol's, both declaring age_over_18 = 1, so an observer can narrow the holder to their two accounts but not to one.",
);
const PRIVATE_ATTRIBUTES: Says = says(
    Level::Hidden,
    "The membership proof keeps nationality, name hash and enrollment day private; the over-18 answer is only the predicate result.",
);
const ONE_LEAF_LINKAGE: Says = says(
    Level::Inferable,
    "The nullifier hashes identity_secret with the external nullifier, so it names no leaf and differs at other scopes; with one leaf in the tree the proof links to Alice's enrollment by elimination.",
);
const TWO_LEAF_LINKAGE: Says = says(
    Level::Hidden,
    "The nullifier hashes identity_secret with this relying party's external nullifier, so it names no leaf and differs at every other relying party. With two leaves in the tree, nothing ties this check to another check or to one enrollment.",
);
const OFF_CHAIN: Says = says(
    Level::Hidden,
    "The exchange is off the chain and does not reach this observer.",
);
const SIMULATED: Says = says(
    Level::Hidden,
    "The wallet simulates before it broadcasts, so the refused call never left it; only the RPC node that ran the simulation saw it. A call that reverts on-chain publishes its calldata.",
);

/// Every protocol word the plain copy may keep. A trace declares the ones it uses.
const TERMS: [(&str, &str); 7] = [
    (
        "registry",
        "The contracts on the chain that hold one sealed entry for each enrolled person and check proofs against those entries.",
    ),
    (
        "MPC network",
        "Seven independent operators who jointly compute each person's enrollment tag. Any four of them together can compute it.",
    ),
    (
        "enrollment tag",
        "A value the MPC network derives from a person's email. The same email always gives the same tag, and the registry accepts each tag once.",
    ),
    (
        "zero-knowledge proof",
        "Data that shows a statement is true without showing the facts behind it.",
    ),
    (
        "use tag",
        "A value each proof carries that is fixed for one person at one service. The registry records it, so the same proof cannot be used twice.",
    ),
    (
        "network key",
        "The public value that stands for the MPC network's shared secret. The registry checks each enrollment proof against it.",
    ),
    (
        "guardian",
        "An account, separate from governance, that can cancel a proposed key change before it takes effect.",
    ),
];

/// Artifact ids that later steps cite.
#[derive(Default)]
pub(crate) struct Earlier {
    enroll_txs: Vec<u32>,
    membership: Option<u32>,
    /// The id the verifier transaction takes, reserved by `prove` so that the
    /// membership proof can name it in `verified_by`.
    verify_tx: Option<u32>,
    /// Whether the MPC network has already answered a request in this run.
    evaluated: bool,
}

impl Earlier {
    fn membership(&self) -> u32 {
        self.membership.expect("Alice proved membership")
    }

    fn verify_tx(&self) -> u32 {
        self.verify_tx
            .expect("prove reserved the verifier transaction's id")
    }
}

impl Run {
    pub(crate) fn record_deploy(&mut self, stake: U256, key: G1Affine) {
        let state = self.next_id();
        let address = |a: Address| owned(a.as_slice()).to_string();
        let observations = self.cite(
            Views::same(View {
                identity: says(Level::NotApplicable, "Deployment involves no holder."),
                holder: says(Level::NotApplicable, "Deployment involves no holder."),
                attributes: says(Level::NotApplicable, "Deployment involves no holder."),
                predicate: NO_PREDICATE,
                predicate_result: NO_PREDICATE,
                linkage: NO_HISTORY,
                deposit: says(
                    Level::Visible,
                    "Enrollment.stakeAmount is public contract state: 0.1 ETH per leaf.",
                ),
                policy: says(
                    Level::Visible,
                    "Enrollment stores mpcPublicKey, the multisig and the guardian as public state.",
                ),
            }),
            Cites::all(&[state]),
        );
        let step = Step {
            actor: GOVERNANCE.id.into(),
            action: "deploy".into(),
            title: "Governance deploys IdentityTree, Enrollment and IdentityVerifier with UltraHonk verifiers and authorizes Enrollment to insert leaves".into(),
            phase: Phase::Setup,
            plain: plain_owned(
                "The registry contracts go live".to_owned(),
                "Governance deploys the registry and sets the deposit for each entry at 0.1 ETH. The registry records which MPC network it trusts and checks each enrollment proof against that network.".to_owned(),
                "Set up".to_owned(),
                None,
                vec![
                    (
                        PUBLIC,
                        "The public sees the contracts, the 0.1 ETH deposit and which MPC network the registry trusts.".to_owned(),
                    ),
                    self.relying_parties(
                        "The relying party sees the contracts, the 0.1 ETH deposit and which MPC network the registry trusts.",
                        "Both relying parties see the contracts, the 0.1 ETH deposit and which MPC network the registry trusts.",
                    ),
                    (
                        MPC,
                        "The MPC network sees the contracts, the 0.1 ETH deposit and that the registry trusts its key.".to_owned(),
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![Artifact::State(State {
                id: state,
                label: "Deployment".into(),
                data: json!({
                    "identity_tree": address(self.deployment.identity_tree),
                    "enrollment": address(self.deployment.enrollment),
                    "identity_verifier": address(self.deployment.identity_verifier),
                    "verifiers": "UltraHonk verifier contracts generated by bb 6.0.0",
                    "stake_amount": stake.to_string(),
                    "mpc_public_key": {
                        "x": field(key.x).to_string(),
                        "y": field(key.y).to_string(),
                    },
                }),
            })],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step);
    }

    pub(crate) fn evaluate(
        &mut self,
        holder: &Party,
        request: &LinkWitness,
        link_proof: &[u8],
        answers: &[PartialEvaluation],
        attempt: Attempt,
    ) {
        let name = holder.label;
        let proof = self.next_id();
        let ask_id = self.next_id();
        let answer_id = self.next_id();
        let link_proof = Artifact::Proof(Proof {
            id: proof,
            system: "ultrahonk".into(),
            circuit: "link_proof".into(),
            public_inputs: vec![
                field(request.identity_commitment),
                field(request.blinded_request.x),
                field(request.blinded_request.y),
                field(request.g_id.x),
                field(request.g_id.y),
            ],
            bytes: owned(link_proof),
            precomputed: false,
            verified_by: None,
        });
        let ask = Artifact::Message(Message {
            id: ask_id,
            channel: "vOPRF request (in-process)".into(),
            from: holder.id.into(),
            to: MPC.into(),
            body: json!({
                "blinded_request": point(request.blinded_request),
                "identity_commitment": field(request.identity_commitment).to_string(),
                "g_id": point(request.g_id),
                "link_proof": proof,
            }),
        });
        let partials: Vec<Value> = answers
            .iter()
            .map(|a| {
                json!({
                    "node": a.node_index,
                    "partial_evaluation": point(a.partial),
                    "dleq": {
                        "c": field(a.proof.c).to_string(),
                        "z": field(a.proof.z).to_string(),
                    },
                })
            })
            .collect();
        let answer = Artifact::Message(Message {
            id: answer_id,
            channel: "vOPRF response (in-process)".into(),
            from: MPC.into(),
            to: holder.id.into(),
            body: json!({ "partial_evaluations": partials }),
        });
        let mpc_linkage = if self.earlier.evaluated {
            FRESH_BLINDING
        } else {
            NO_HISTORY
        };
        self.earlier.evaluated = true;
        let off_chain = View {
            identity: OFF_CHAIN,
            holder: OFF_CHAIN,
            attributes: NO_ATTRIBUTES,
            predicate: NO_PREDICATE,
            predicate_result: NO_PREDICATE,
            linkage: NO_HISTORY,
            deposit: NO_DEPOSIT,
            policy: NO_POLICY,
        };
        let public_sees = (
            PUBLIC,
            "The public sees nothing: the request does not touch the chain.",
        );
        let rp_sees = self.relying_parties(
            "The relying party sees nothing: the request does not touch the chain.",
            "Neither relying party sees anything: the request does not touch the chain.",
        );
        let (title, plain) = match attempt {
            Attempt::First => (
                format!(
                    "{name} sends a blinded vOPRF request with pi_link to the MPC network and combines 4 of 7 partial evaluations"
                ),
                plain_owned(
                    format!("{name} requests her enrollment tag"),
                    format!(
                        "{name} sends the MPC network a request built from her email in a form the operators cannot read, with a proof that it was built correctly. Each of the seven operators answers with its share, and {name} combines four shares into her enrollment tag."
                    ),
                    format!("{name}'s tag"),
                    Some("Request your enrollment tag".to_owned()),
                    vec![
                        (public_sees.0, public_sees.1.to_owned()),
                        rp_sees,
                        (
                            MPC,
                            format!("The MPC network cannot read {name}'s email from the request."),
                        ),
                    ],
                ),
            ),
            Attempt::Repeat => (
                format!(
                    "{name} sends a second blinded vOPRF request for the same email and derives the same enrollment nullifier"
                ),
                plain_owned(
                    format!("{name} requests a tag for the same email again"),
                    format!(
                        "{name} repeats the request with the same email, and the combined answer gives the same enrollment tag as before."
                    ),
                    "Repeat request".to_owned(),
                    Some("Request a tag for the same email again".to_owned()),
                    vec![
                        (public_sees.0, public_sees.1.to_owned()),
                        rp_sees,
                        (
                            MPC,
                            "The MPC network cannot tell that this request repeats an earlier one."
                                .to_owned(),
                        ),
                    ],
                ),
            ),
        };
        let observations = self.cite(
            Views {
                public: off_chain.clone(),
                relying_party: off_chain.clone(),
                mpc: View {
                    identity: says_owned(
                        Level::Hidden,
                        format!("The request is blinded with {name}'s random r, so the network cannot read the identity point."),
                    ),
                    holder: NO_HOLDER_IN_REQUEST,
                    linkage: mpc_linkage,
                    ..off_chain
                },
            },
            Cites::all(&[proof, ask_id, answer_id]),
        );
        let step = Step {
            actor: holder.id.into(),
            action: "evaluate".into(),
            title: title.into(),
            phase: Phase::Flow,
            plain,
            roles: BTreeMap::new(),
            artifacts: vec![link_proof, ask, answer],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step);
    }

    pub(crate) fn enroll(
        &mut self,
        holder: &Party,
        receipt: &Receipt,
        witness: &Witness,
        proof: &[u8],
    ) {
        let name = holder.label;
        let tx = self.confirmed(receipt, "enroll");
        self.earlier.enroll_txs.push(tx.id());
        let proof = self.enrollment_proof(witness, proof, Some(tx.id()));
        let evidence = [proof.id(), tx.id()];
        let observations = self.cite(
            Views::same(View {
                identity: ENROLLED_IDENTITY,
                holder: says_owned(
                    Level::Visible,
                    format!(
                        "{name}'s own account sends enroll, and Enrollment.stakers records it against her leaf."
                    ),
                ),
                attributes: ENROLLED_ATTRIBUTES,
                predicate: NO_PREDICATE,
                predicate_result: NO_PREDICATE,
                linkage: says_owned(
                    Level::Visible,
                    format!(
                        "Enrolled and LeafInserted tie {name}'s leaf, its index and her enrollment nullifier to her sending account."
                    ),
                ),
                deposit: says(
                    Level::Visible,
                    "enroll carries a msg.value of 0.1 ETH, which Enrollment checks against stakeAmount.",
                ),
                policy: NO_POLICY,
            }),
            Cites::all(&evidence),
        );
        let step = Step {
            actor: holder.id.into(),
            action: "onboard".into(),
            title: format!(
                "{name} calls Enrollment.enroll with her leaf, enrollment nullifier, G_id and enrollment proof, staking 0.1 ETH"
            )
            .into(),
            phase: Phase::Flow,
            plain: plain_owned(
                format!("{name} enrolls with a 0.1 ETH deposit"),
                format!(
                    "{name} adds one sealed entry to the registry from her own account and locks 0.1 ETH. The entry seals attributes she declared herself, and a proof shows that her enrollment tag came from the MPC network."
                ),
                format!("{name} enrolls"),
                Some("Enroll with a 0.1 ETH deposit".to_owned()),
                vec![
                    (
                        PUBLIC,
                        format!(
                            "The public sees {name}'s account lock 0.1 ETH and add an entry, but not her email or the attributes in it."
                        ),
                    ),
                    self.relying_parties(
                        &format!(
                            "The relying party sees {name}'s account lock 0.1 ETH and add an entry, but not her email or the attributes in it."
                        ),
                        &format!(
                            "Both relying parties see {name}'s account lock 0.1 ETH and add an entry, but not her email or the attributes in it."
                        ),
                    ),
                    (
                        MPC,
                        format!(
                            "The MPC network sees {name}'s account lock 0.1 ETH and add an entry, but not her email or the attributes in it."
                        ),
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![proof, tx],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step);
    }

    pub(crate) fn prove(
        &mut self,
        relying_party: &Party,
        check: &AgeCheck,
        witness: &MembershipWitness,
        proof: &[u8],
    ) {
        let rp = Rp::of(relying_party);
        let ask = self.next_id();
        let membership = self.next_id();
        let answer = self.next_id();
        let verify_tx = self.next_id();
        self.earlier.membership = Some(membership);
        self.earlier.verify_tx = Some(verify_tx);
        let inputs: Vec<Hex<'static>> = Witness::Membership(witness.clone())
            .public_inputs()
            .iter()
            .map(|word| owned(word.as_slice()))
            .collect();
        let ask = Artifact::Message(Message {
            id: ask,
            channel: "Age check request (in-process)".into(),
            from: relying_party.id.into(),
            to: ALICE.id.into(),
            body: json!({
                "chain_id": check.chain_id,
                "verifier_address": owned(check.verifier_address.as_slice()).to_string(),
                "scope": check.scope,
                "external_nullifier": field(witness.external_nullifier).to_string(),
                "predicate_type": witness.predicate.predicate_type,
                "predicate_attr_index": witness.predicate.attr_index,
                "predicate_value": field(witness.predicate.value).to_string(),
            }),
        });
        let answer = Artifact::Message(Message {
            id: answer,
            channel: "Proof presentation (in-process)".into(),
            from: ALICE.id.into(),
            to: relying_party.id.into(),
            body: json!({
                "proof": membership,
                "public_inputs": inputs.iter().map(ToString::to_string).collect::<Vec<_>>(),
            }),
        });
        let membership = Artifact::Proof(Proof {
            id: membership,
            system: "ultrahonk".into(),
            circuit: "membership".into(),
            public_inputs: inputs,
            bytes: owned(proof),
            precomputed: false,
            verified_by: Some(verify_tx),
        });
        let exchange = [ask.id(), membership.id(), answer.id()];
        let with_enrollments: Vec<u32> = exchange
            .iter()
            .chain(&self.earlier.enroll_txs)
            .copied()
            .collect();
        let off_chain = View {
            identity: OFF_CHAIN,
            holder: OFF_CHAIN,
            attributes: OFF_CHAIN,
            predicate: OFF_CHAIN,
            predicate_result: OFF_CHAIN,
            linkage: OFF_CHAIN,
            deposit: NO_DEPOSIT,
            policy: NO_POLICY,
        };
        let crowd = self.scenario.crowd;
        let rp_sees = match crowd {
            Crowd::OnlyAlice => format!(
                "{} learns the question, the yes answer and a use tag fixed for Alice at its service. With only Alice in the registry, it can tell the proof is hers.",
                rp.the_cap
            ),
            Crowd::AliceAndCarol => format!(
                "{} learns the question, the yes answer and a use tag that is different at every other service. The registry holds two entries, and the proof does not show which one made it.",
                rp.the_cap
            ),
        };
        let observations = self.cite(
            Views {
                public: off_chain.clone(),
                relying_party: View {
                    identity: NO_IDENTITY,
                    holder: holder_cell(crowd),
                    attributes: PRIVATE_ATTRIBUTES,
                    predicate: says_owned(
                        Level::Visible,
                        format!(
                            "{} chose predicate_type 1, attribute index 0 and value 0, and they are public inputs of the proof.",
                            rp.the_cap
                        ),
                    ),
                    predicate_result: says(
                        Level::Visible,
                        "predicate_result 1 is a public input of the proof.",
                    ),
                    linkage: linkage_cell(crowd),
                    deposit: NO_DEPOSIT,
                    policy: NO_POLICY,
                },
                mpc: off_chain,
            },
            Cites {
                public: &exchange,
                relying_party: &with_enrollments,
                mpc: &exchange,
            },
        );
        let step = Step {
            actor: ALICE.id.into(),
            action: "prove".into(),
            title: format!(
                "{} asks for a boolean predicate on attribute 0 under its external nullifier, and Alice answers with a membership proof",
                rp.the_cap
            )
            .into(),
            phase: Phase::Flow,
            plain: plain_owned(
                rp.prove_title(),
                format!(
                    "{} asks whether Alice's entry says she is over 18. Alice answers with a zero-knowledge proof that an entry in the registry says so, and the proof does not point to the entry.",
                    rp.the_cap
                ),
                rp.prove_label(),
                Some(format!("Prove to {} that you are over 18", rp.the)),
                vec![
                    (
                        PUBLIC,
                        "The public sees nothing yet: the proof travels off the chain.".to_owned(),
                    ),
                    (RELYING_PARTY, rp_sees),
                    (
                        MPC,
                        format!(
                            "The MPC network sees nothing: the proof goes from Alice to {} off the chain.",
                            rp.the
                        ),
                    ),
                ],
            ),
            roles: rp.roles(),
            artifacts: vec![ask, membership, answer],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step);
    }

    pub(crate) fn verify(&mut self, relying_party: &Party, receipt: &Receipt) {
        let rp = Rp::of(relying_party);
        let id = self.earlier.verify_tx();
        let tx = self.tx_with_id(id, receipt, "verifyProof");
        let evidence: Vec<u32> = [id]
            .iter()
            .chain(&self.earlier.enroll_txs)
            .copied()
            .collect();
        let crowd = self.scenario.crowd;
        let public_sees = match (crowd, rp.second) {
            (Crowd::OnlyAlice, _) => "The public sees that an entry passed an over-18 check, including the question and the answer, but the proof does not show which entry. With only Alice in the registry, the entry can only be hers.".to_owned(),
            (Crowd::AliceAndCarol, false) => format!(
                "The public sees that an entry passed an over-18 check at {}, including the question and the answer, but not which of the two entries.",
                rp.the
            ),
            (Crowd::AliceAndCarol, true) => format!(
                "The public sees a second over-18 check, at {}, with a different use tag, so it cannot tell whether one person or two passed the two checks.",
                rp.the
            ),
        };
        let rp_sees = match (crowd, rp.second) {
            (_, true) => "Relying party B receives a use tag that differs from the one relying party A recorded, so even together the two services cannot match their checks by it.".to_owned(),
            (Crowd::OnlyAlice, false) => format!(
                "{} sees the registry accept the proof and record its use tag. With only Alice in the registry, it can tell the proof is hers.",
                rp.the_cap
            ),
            (Crowd::AliceAndCarol, false) => format!(
                "{} sees the registry accept the proof and record its use tag, but not which of the two entries made it.",
                rp.the_cap
            ),
        };
        let sees = vec![
            (
                MPC,
                public_sees.replacen("The public", "The MPC network", 1),
            ),
            (PUBLIC, public_sees),
            (RELYING_PARTY, rp_sees),
        ];
        let holder = match crowd {
            Crowd::OnlyAlice => says_owned(
                Level::Inferable,
                format!(
                    "The membership proof hides which leaf proved, but the tree holds only Alice's leaf, so the proof can only be hers. {}'s account sends the call, not Alice's.",
                    rp.the_cap
                ),
            ),
            Crowd::AliceAndCarol => TWO_LEAF_HOLDER,
        };
        let observations = self.cite(
            Views::same(View {
                identity: NO_IDENTITY,
                holder,
                attributes: PRIVATE_ATTRIBUTES,
                predicate: says(
                    Level::Visible,
                    "verifyProof's calldata and ProofVerified carry predicateType 1, predicateAttrIndex 0 and predicateValue 0 in the clear.",
                ),
                predicate_result: says(
                    Level::Visible,
                    "verifyProof's calldata and ProofVerified carry predicateResult 1.",
                ),
                linkage: linkage_cell(crowd),
                deposit: NO_DEPOSIT,
                policy: NO_POLICY,
            }),
            Cites::all(&evidence),
        );
        let step = Step {
            actor: relying_party.id.into(),
            action: "submit".into(),
            title: format!(
                "{} calls IdentityVerifier.verifyProof, which accepts the proof and marks the nullifier used",
                rp.the_cap
            )
            .into(),
            phase: Phase::Flow,
            plain: plain_owned(
                format!("{} checks the proof on chain", rp.the_cap),
                format!(
                    "{} submits Alice's proof to the registry, which accepts it and records her use tag for this service. The proof itself does not say which entry made it.",
                    rp.the_cap
                ),
                rp.verify_label(),
                Some("Submit Alice's proof to the registry".to_owned()),
                sees,
            ),
            roles: rp.roles(),
            artifacts: vec![tx],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step);
    }

    pub(crate) fn unstake(&mut self, receipt: &Receipt) {
        let tx = self.confirmed(receipt, "unstake");
        let evidence: Vec<u32> = [tx.id()]
            .iter()
            .chain(&self.earlier.enroll_txs)
            .copied()
            .collect();
        let observations = self.cite(
            Views::same(View {
                identity: says(
                    Level::Hidden,
                    "Unstaked and LeafRemoved carry only the leaf commitment and Alice's account; neither names the email.",
                ),
                holder: says(
                    Level::Visible,
                    "Alice's own account sends unstake, and Unstaked names it as the staker.",
                ),
                attributes: says(
                    Level::Hidden,
                    "LeafRemoved publishes the leaf commitment, not the attributes behind it.",
                ),
                predicate: NO_PREDICATE,
                predicate_result: NO_PREDICATE,
                linkage: says(
                    Level::Visible,
                    "Unstaked carries the same leaf as Alice's Enrolled event, so it ties her exit to her enrollment and her account.",
                ),
                deposit: says(
                    Level::Visible,
                    "Unstaked carries the 0.1 ETH that Enrollment sends back to Alice's account.",
                ),
                policy: NO_POLICY,
            }),
            Cites::all(&evidence),
        );
        let step = Step {
            actor: ALICE.id.into(),
            action: "withdraw".into(),
            title: "Alice calls Enrollment.unstake; IdentityTree removes her leaf and Enrollment returns her 0.1 ETH stake".into(),
            phase: Phase::Flow,
            plain: plain(
                "Alice leaves the registry and gets her deposit back",
                "Alice removes her entry from the registry, and the 0.1 ETH she locked returns to her account. The deposit is a bond, not a fee.",
                "Refund",
                Some("Remove your entry and take back your 0.1 ETH"),
                &[
                    (
                        PUBLIC,
                        "The public sees Alice's account remove an entry and receive 0.1 ETH, but not her email or the attributes in the entry.",
                    ),
                    (
                        MPC,
                        "The MPC network sees Alice's account remove an entry and receive 0.1 ETH, but not her email or the attributes in the entry.",
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![tx],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step);
    }

    pub(crate) fn propose(&mut self, receipt: &Receipt, proposal: Proposal) {
        let tx = self.confirmed(receipt, "proposeMPCPublicKey");
        let (title, plain_title, body, label, command) = match proposal {
            Proposal::First => (
                "Governance calls Enrollment.proposeMPCPublicKey with a new key; it can be finalized after 14,400 blocks",
                "Governance proposes a new network key",
                "Governance proposes a new key for the MPC network. It can take effect only after a waiting period of 14,400 blocks, about 48 hours, and the guardian can cancel it until then.",
                "Propose key",
                "Propose a new network key",
            ),
            Proposal::Second => (
                "Governance calls Enrollment.proposeMPCPublicKey with a second new key",
                "Governance proposes another key change",
                "Governance proposes a second new key for the MPC network, which again has to wait 14,400 blocks.",
                "Propose again",
                "Propose a second new key",
            ),
        };
        let observations = self.cite(
            Views::same(View::governance(
                NO_DEPOSIT,
                says(
                    Level::Visible,
                    "MPCKeyProposed carries the proposed key and its activation block in the clear.",
                ),
            )),
            Cites::all(&[tx.id()]),
        );
        self.governance_step(
            GOVERNANCE.id,
            "propose-key",
            title,
            plain(
                plain_title,
                body,
                label,
                Some(command),
                &[
                    (
                        PUBLIC,
                        "The public sees the proposed key and the block from which it can take effect.",
                    ),
                    (
                        MPC,
                        "The MPC network sees the proposed key and the block from which it can take effect.",
                    ),
                ],
            ),
            tx,
            observations,
        );
    }

    pub(crate) fn finalize(&mut self, receipt: &Receipt) {
        let tx = self.confirmed(receipt, "finalizeMPCPublicKey");
        let observations = self.cite(
            Views::same(View::governance(
                NO_DEPOSIT,
                says(
                    Level::Visible,
                    "MPCKeyFinalized carries the new key, and mpcPublicKey is public state.",
                ),
            )),
            Cites::all(&[tx.id()]),
        );
        self.governance_step(
            GOVERNANCE.id,
            "finalize-key",
            "After 14,400 blocks, governance calls Enrollment.finalizeMPCPublicKey and the proposed key becomes mpcPublicKey",
            plain(
                "The new network key takes effect",
                "After the waiting period, governance puts the new key into effect. The registry now checks enrollment proofs against the new key.",
                "Apply key",
                Some("Put the new key into effect"),
                &[
                    (PUBLIC, "The public sees the new key take effect."),
                    (MPC, "The MPC network sees the new key take effect."),
                ],
            ),
            tx,
            observations,
        );
    }

    pub(crate) fn veto(&mut self, receipt: &Receipt) {
        let tx = self.confirmed(receipt, "vetoPendingKey");
        let observations = self.cite(
            Views::same(View::governance(
                NO_DEPOSIT,
                says(
                    Level::Visible,
                    "PendingKeyVetoed is public, and pendingKeyActivation returns to 0.",
                ),
            )),
            Cites::all(&[tx.id()]),
        );
        self.governance_step(
            GUARDIAN.id,
            "veto-key",
            "The guardian calls Enrollment.vetoPendingKey and clears the second proposal",
            plain(
                "The guardian cancels the second key change",
                "The guardian cancels the pending key change before it takes effect, so the MPC network keeps its current key.",
                "Veto",
                Some("Cancel the pending key change"),
                &[
                    (PUBLIC, "The public sees the cancellation."),
                    (MPC, "The MPC network sees the cancellation."),
                ],
            ),
            tx,
            observations,
        );
    }

    fn governance_step(
        &mut self,
        actor: &'static str,
        action: &'static str,
        title: &'static str,
        plain: Option<Plain<'static>>,
        tx: Artifact<'static>,
        observations: Observations,
    ) {
        let step = Step {
            actor: actor.into(),
            action: action.into(),
            title: title.into(),
            phase: Phase::Flow,
            plain,
            roles: BTreeMap::new(),
            artifacts: vec![tx],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step);
    }

    /// The node refused the call while estimating gas, so it was never broadcast:
    /// no hash, and nothing for any observer to see.
    pub(crate) fn refuse(&mut self, refusal: Refusal<'_>) {
        let revert = refusal.revert();
        let (actor, to, method) = match refusal {
            Refusal::Replay { relying_party } => (
                relying_party,
                self.deployment.identity_verifier,
                "verifyProof",
            ),
            Refusal::DuplicateEnrollment { .. } => {
                (&ALICE, self.deployment.enrollment, "enroll")
            }
            Refusal::NotStaker { actor } => {
                (actor, self.deployment.enrollment, "unstake")
            }
            Refusal::EarlyFinalize => (
                &GOVERNANCE_ONLY,
                self.deployment.enrollment,
                "finalizeMPCPublicKey",
            ),
        };
        let from = self.address(actor.id);
        let proof = match refusal {
            Refusal::DuplicateEnrollment { witness, proof } => {
                Some(self.enrollment_proof(witness, proof, None))
            }
            _ => None,
        };
        let tx = self.next_id();
        let unsent = |who: &str| {
            [
                (PUBLIC, "The public sees"),
                (RELYING_PARTY, "The relying party sees"),
                (MPC, "The MPC network sees"),
            ]
            .map(|(observer, sees)| {
                (
                    observer,
                    format!("{sees} nothing: {who} wallet tested the call and did not send it."),
                )
            })
            .to_vec()
        };
        let (title, plain, views, cites) = match refusal {
            Refusal::Replay { relying_party } => {
                let rp = Rp::of(relying_party);
                let replayed = vec![
                    self.earlier.membership(),
                    self.earlier.verify_tx(),
                    tx,
                ]
                .into_iter()
                .chain(self.earlier.enroll_txs.iter().copied())
                .collect::<Vec<_>>();
                (
                    format!(
                        "{} resubmits the same proof; IdentityVerifier refuses it: {revert}",
                        rp.the_cap
                    ),
                    plain_owned(
                        "The same proof cannot be used twice".to_owned(),
                        format!(
                            "{} submits the same proof again. The registry has already recorded its use tag, so it refuses the proof and nothing changes.",
                            rp.the_cap
                        ),
                        "Reuse refused".to_owned(),
                        Some("Submit the same proof again".to_owned()),
                        unsent(&format!("{}'s", rp.the))
                            .into_iter()
                            .filter(|(observer, _)| *observer != RELYING_PARTY)
                            .chain([(
                                RELYING_PARTY,
                                format!(
                                    "{} learns from the refusal that this use tag was already spent at its service.",
                                    rp.the_cap
                                ),
                            )])
                            .collect(),
                    ),
                    Views {
                        // The relying party sent the call itself, from the proof it holds.
                        relying_party: View {
                            identity: NO_IDENTITY,
                            holder: holder_cell(self.scenario.crowd),
                            attributes: PRIVATE_ATTRIBUTES,
                            predicate: says_owned(
                                Level::Visible,
                                format!(
                                    "{} sends predicateType 1, predicateAttrIndex 0 and predicateValue 0 itself.",
                                    rp.the_cap
                                ),
                            ),
                            predicate_result: says_owned(
                                Level::Visible,
                                format!("{} sends predicateResult 1 itself.", rp.the_cap),
                            ),
                            linkage: says_owned(
                                Level::Visible,
                                format!(
                                    "NullifierUsed tells {} that this nullifier is already spent at its scope, which ties the attempt to the accepted verification.",
                                    rp.the
                                ),
                            ),
                            deposit: NO_DEPOSIT,
                            policy: NO_POLICY,
                        },
                        ..Views::same(View {
                            deposit: NO_DEPOSIT,
                            policy: NO_POLICY,
                            ..View::all(SIMULATED)
                        })
                    },
                    Some(replayed),
                )
            }
            Refusal::DuplicateEnrollment { .. } => (
                format!(
                    "Alice calls Enrollment.enroll with a new leaf and the same enrollment nullifier; IdentityTree refuses it: {revert}"
                ),
                plain_owned(
                    "A second entry for the same email is refused".to_owned(),
                    "Alice tries to add a second entry with the same email. Her enrollment tag is already in the registry, so the registry refuses the entry and takes no deposit.".to_owned(),
                    "Second entry refused".to_owned(),
                    Some("Enroll the same email again".to_owned()),
                    unsent("Alice's"),
                ),
                Views::same(View {
                    predicate: NO_PREDICATE,
                    predicate_result: NO_PREDICATE,
                    policy: NO_POLICY,
                    ..View::all(SIMULATED)
                }),
                None,
            ),
            Refusal::NotStaker { .. } => (
                format!(
                    "Another account calls Enrollment.unstake on Alice's leaf; Enrollment refuses it: {revert}"
                ),
                plain_owned(
                    "Another account cannot take Alice's deposit".to_owned(),
                    "Another account asks for Alice's deposit back. Only the account that locked a deposit can take it back, so the registry refuses.".to_owned(),
                    "Refund refused".to_owned(),
                    Some("Take back Alice's deposit".to_owned()),
                    unsent("that account's"),
                ),
                Views::same(View {
                    predicate: NO_PREDICATE,
                    predicate_result: NO_PREDICATE,
                    policy: NO_POLICY,
                    ..View::all(SIMULATED)
                }),
                None,
            ),
            Refusal::EarlyFinalize => (
                format!(
                    "Governance calls Enrollment.finalizeMPCPublicKey before the activation block; Enrollment refuses it: {revert}"
                ),
                plain_owned(
                    "The new key cannot take effect early".to_owned(),
                    "Governance tries to put the new key into effect before the waiting period ends, and the registry refuses.".to_owned(),
                    "Too early".to_owned(),
                    Some("Put the new key into effect early".to_owned()),
                    unsent("governance's"),
                ),
                Views::same(View::governance(NO_DEPOSIT, SIMULATED)),
                None,
            ),
        };
        let observations = match &cites {
            Some(replayed) => self.cite(
                views,
                Cites {
                    public: &[tx],
                    relying_party: replayed,
                    mpc: &[tx],
                },
            ),
            None => self.cite(views, Cites::all(&[tx])),
        };
        let roles = match refusal {
            Refusal::Replay { relying_party } => Rp::of(relying_party).roles(),
            _ => BTreeMap::new(),
        };
        let step = Step {
            actor: actor.id.into(),
            action: "reject".into(),
            title: title.into(),
            phase: Phase::Flow,
            plain,
            roles,
            artifacts: proof
                .into_iter()
                .chain([Artifact::Tx(Tx {
                    id: tx,
                    chain_id: CHAIN_ID,
                    from: owned(from.as_slice()),
                    to: owned(to.as_slice()),
                    method: method.into(),
                    outcome: TxOutcome::Rejected {
                        revert: revert.into(),
                    },
                    events: Vec::new(),
                    input: None,
                })])
                .collect(),
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step);
    }

    /// The scenario's observers and fields, each citing its own evidence.
    fn cite(&self, views: Views, cites: Cites<'_>) -> Observations {
        let fields = self.scenario.fields;
        [
            (PUBLIC, views.public, cites.public),
            (RELYING_PARTY, views.relying_party, cites.relying_party),
            (MPC, views.mpc, cites.mpc),
        ]
        .into_iter()
        .filter(|(observer, _, _)| self.scenario.observers.contains(observer))
        .map(|(observer, view, evidence)| (observer.into(), view.row(fields, evidence)))
        .collect()
    }

    /// What the relying-party column sees before a check names who plays it.
    fn relying_parties(&self, one: &str, both: &str) -> (&'static str, String) {
        let sentence = match self.scenario.crowd {
            Crowd::OnlyAlice => one,
            Crowd::AliceAndCarol => both,
        };
        (RELYING_PARTY, sentence.to_owned())
    }

    fn record(&mut self, mut step: Step<'static>) {
        if let Some(plain) = &mut step.plain {
            plain.sees.retain(|observer, _| {
                self.scenario.observers.contains(&observer.as_ref())
            });
        }
        let mut wallets = BTreeMap::from([(MPC.into(), Vec::new())]);
        for &(party, _) in &self.accounts {
            wallets.insert(
                party.into(),
                vec![Balance {
                    asset: ETH.into(),
                    kind: BalanceKind::Public,
                    amount: self.balances[party].to_string().into(),
                    notes: Vec::new(),
                }],
            );
        }
        step.wallets = wallets;
        self.recorder.push(step);
    }

    fn confirmed(
        &mut self,
        receipt: &Receipt,
        method: &'static str,
    ) -> Artifact<'static> {
        let id = self.next_id();
        self.tx_with_id(id, receipt, method)
    }

    fn tx_with_id(
        &self,
        id: u32,
        receipt: &Receipt,
        method: &'static str,
    ) -> Artifact<'static> {
        Artifact::Tx(Tx {
            id,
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

    fn enrollment_proof(
        &mut self,
        witness: &Witness,
        proof: &[u8],
        verified_by: Option<u32>,
    ) -> Artifact<'static> {
        Artifact::Proof(Proof {
            id: self.next_id(),
            system: "ultrahonk".into(),
            circuit: witness.circuit().into(),
            public_inputs: witness
                .public_inputs()
                .iter()
                .map(|word| owned(word.as_slice()))
                .collect(),
            bytes: owned(proof),
            precomputed: false,
            verified_by,
        })
    }
}

/// How a relying party is named in the copy.
struct Rp {
    id: &'static str,
    /// Mid-sentence: "the relying party", "relying party A".
    the: String,
    /// At the start of a sentence.
    the_cap: String,
    /// The second of two relying parties in the scenario.
    second: bool,
}

impl Rp {
    fn of(party: &Party) -> Self {
        // "Relying party A" keeps its letter upper-case mid-sentence.
        let (the, the_cap) = match party.id {
            RELYING_PARTY => (
                "the relying party".to_owned(),
                "The relying party".to_owned(),
            ),
            _ => (
                party.label.replacen("Relying", "relying", 1),
                party.label.to_owned(),
            ),
        };
        Self {
            id: party.id,
            the,
            the_cap,
            second: party.id == RELYING_PARTY_B.id,
        }
    }

    fn prove_title(&self) -> String {
        match self.id {
            RELYING_PARTY => "Alice proves her entry says over 18".to_owned(),
            _ => format!("Alice proves she is over 18 to {}", self.the),
        }
    }

    fn prove_label(&self) -> String {
        match self.id {
            RELYING_PARTY => "Prove age".to_owned(),
            _ => format!("Prove to {}", self.letter()),
        }
    }

    fn verify_label(&self) -> String {
        match self.id {
            RELYING_PARTY => "Verify proof".to_owned(),
            _ => format!("Verify at {}", self.letter()),
        }
    }

    fn letter(&self) -> &str {
        self.the.trim_start_matches("relying party ")
    }

    /// The relying-party column of the matrix is played by this party.
    fn roles(&self) -> BTreeMap<Str<'static>, Str<'static>> {
        match self.id {
            RELYING_PARTY => BTreeMap::new(),
            id => BTreeMap::from([(RELYING_PARTY.into(), id.into())]),
        }
    }
}

fn holder_cell(crowd: Crowd) -> Says {
    match crowd {
        Crowd::OnlyAlice => ONE_LEAF_HOLDER,
        Crowd::AliceAndCarol => TWO_LEAF_HOLDER,
    }
}

fn linkage_cell(crowd: Crowd) -> Says {
    match crowd {
        Crowd::OnlyAlice => ONE_LEAF_LINKAGE,
        Crowd::AliceAndCarol => TWO_LEAF_LINKAGE,
    }
}

fn word(v: U256) -> String {
    owned(&v.to_be_bytes::<32>()).to_string()
}

/// The receipt's logs, decoded for the events a demo shows.
fn events(receipt: &Receipt) -> Vec<Event<'static>> {
    receipt
        .logs
        .iter()
        .filter_map(|log| {
            let log = &log.data;
            let (name, args): (&str, Vec<(&str, String)>) = if let Ok(e) =
                IEnrollment::Enrolled::decode_log_data(log)
            {
                (
                    "Enrolled",
                    vec![
                        ("leaf", word(e.leaf)),
                        ("enrollmentNullifier", word(e.enrollmentNullifier)),
                    ],
                )
            } else if let Ok(e) = IEnrollment::Unstaked::decode_log_data(log) {
                (
                    "Unstaked",
                    vec![
                        ("leaf", word(e.leaf)),
                        ("staker", owned(e.staker.as_slice()).to_string()),
                        ("amount", e.amount.to_string()),
                    ],
                )
            } else if let Ok(e) = IEnrollment::MPCKeyProposed::decode_log_data(log) {
                (
                    "MPCKeyProposed",
                    vec![
                        ("x", word(e.x)),
                        ("y", word(e.y)),
                        ("activationBlock", e.activationBlock.to_string()),
                    ],
                )
            } else if let Ok(e) = IEnrollment::MPCKeyFinalized::decode_log_data(log) {
                ("MPCKeyFinalized", vec![("x", word(e.x)), ("y", word(e.y))])
            } else if IEnrollment::PendingKeyVetoed::decode_log_data(log).is_ok() {
                ("PendingKeyVetoed", Vec::new())
            } else if let Ok(e) = IIdentityTree::LeafInserted::decode_log_data(log) {
                (
                    "LeafInserted",
                    vec![
                        ("index", e.index.to_string()),
                        ("leaf", word(e.leaf)),
                        ("enrollmentNullifier", word(e.enrollmentNullifier)),
                        ("newRoot", word(e.newRoot)),
                    ],
                )
            } else if let Ok(e) = IIdentityTree::LeafRemoved::decode_log_data(log) {
                (
                    "LeafRemoved",
                    vec![("leaf", word(e.leaf)), ("newRoot", word(e.newRoot))],
                )
            } else if let Ok(e) = IIdentityVerifier::ProofVerified::decode_log_data(log) {
                (
                    "ProofVerified",
                    vec![
                        ("nullifier", word(e.nullifier)),
                        ("root", word(e.root)),
                        ("externalNullifier", word(e.externalNullifier)),
                        ("version", e.version.to_string()),
                        ("predicateType", e.predicateType.to_string()),
                        ("predicateAttrIndex", e.predicateAttrIndex.to_string()),
                        ("predicateValue", e.predicateValue.to_string()),
                        ("predicateResult", e.predicateResult.to_string()),
                    ],
                )
            } else {
                return None;
            };
            Some(Event {
                name: name.to_owned().into(),
                args: args
                    .into_iter()
                    .map(|(k, v)| (k.to_owned().into(), v.into()))
                    .collect(),
            })
        })
        .collect()
}

pub(crate) fn header(
    scenario: &Scenario,
    accounts: &[(&'static str, Address)],
    poc: Str<'static>,
) -> Header<'static> {
    let address = |id: &str| {
        accounts
            .iter()
            .find(|(party, _)| *party == id)
            .map(|(_, at)| owned(at.as_slice()))
    };
    Header {
        schema: trace_recorder::SCHEMA_VERSION,
        poc,
        scenario: scenario.name.into(),
        title: scenario.title.into(),
        summary: scenario.summary.into(),
        simplifications: scenario
            .simplifications
            .iter()
            .map(|s| Str::from(*s))
            .collect(),
        mock_proofs: false,
        source: "tests/integration.rs".into(),
        map: MapRefs {
            use_case: "private-identity".into(),
            approach: "approach-private-identity".into(),
            patterns: vec!["pattern-voprf-nullifiers".into()],
        },
        chains: vec![Chain {
            chain_id: CHAIN_ID,
            name: "Anvil (local)".into(),
        }],
        contracts: Vec::new(),
        assets: vec![Asset {
            id: ETH.into(),
            symbol: "ETH".into(),
            decimals: 18,
            chain_id: CHAIN_ID,
            address: NATIVE.as_slice().into(),
        }],
        personas: scenario
            .parties
            .iter()
            .map(|p| Persona {
                id: p.id.into(),
                label: p.label.into(),
                role: p.role.into(),
                address: address(p.id),
                owner_pubkey: None,
                keys: Vec::new(),
            })
            .collect(),
        observers: [
            (PUBLIC, ObserverRole::Public, "The public"),
            (RELYING_PARTY, ObserverRole::Counterparty, "Relying party"),
            (MPC, ObserverRole::Operator, "MPC network"),
        ]
        .into_iter()
        .filter(|(id, _, _)| scenario.observers.contains(id))
        .map(|(id, role, label)| Observer {
            id: id.into(),
            role,
            label: label.into(),
        })
        .collect(),
        fields: FIELDS
            .into_iter()
            .filter(|(id, _)| scenario.fields.contains(id))
            .map(|(id, label)| Field {
                id: id.into(),
                label: label.into(),
            })
            .collect(),
        actions: [
            ("deploy", "Deploy contracts"),
            ("evaluate", "vOPRF evaluation"),
            ("propose-key", "Propose an MPC key"),
            ("finalize-key", "Finalize an MPC key"),
            ("veto-key", "Veto an MPC key"),
        ]
        .map(|(id, label)| ActionDef {
            id: id.into(),
            label: label.into(),
        })
        .into(),
        circuits: [
            (
                "link_proof",
                &[
                    "identity_commitment",
                    "blinded_request_x",
                    "blinded_request_y",
                    "g_id_x",
                    "g_id_y",
                ][..],
            ),
            (
                "enrollment",
                &[
                    "leaf",
                    "enrollment_nullifier",
                    "mpc_public_key_x",
                    "mpc_public_key_y",
                    "g_id_x",
                    "g_id_y",
                ][..],
            ),
            (
                "membership",
                &[
                    "root",
                    "nullifier",
                    "external_nullifier",
                    "version",
                    "predicate_type",
                    "predicate_attr_index",
                    "predicate_value",
                    "predicate_result",
                ][..],
            ),
        ]
        .map(|(id, names)| CircuitDef {
            id: id.into(),
            public_inputs: names.iter().map(|name| Str::from(*name)).collect(),
        })
        .into(),
        note_domains: Vec::new(),
        note_layouts: Vec::new(),
        terms: Vec::new(),
        chapters: Vec::new(),
    }
}

/// Completes the header from the steps: the scenario's chapters, the terms the copy
/// uses, and only the actions and circuits that occur.
pub(crate) fn finish_header(
    recorder: &mut Recorder<'static>,
    chapters: Vec<Chapter<'static>>,
) {
    let steps = recorder.steps();
    let actions: Vec<String> = steps.iter().map(|s| s.action.to_string()).collect();
    let circuits: Vec<String> = steps
        .iter()
        .flat_map(|s| &s.artifacts)
        .filter_map(|a| match a {
            Artifact::Proof(p) => Some(p.circuit.to_string()),
            _ => None,
        })
        .collect();
    let copy = step_copy(steps);
    let header = recorder.header_mut();
    header.chapters = chapters;
    header.terms = used_terms(header, &copy);
    header
        .actions
        .retain(|a| actions.iter().any(|id| *id == *a.id));
    header
        .circuits
        .retain(|c| circuits.iter().any(|id| *id == *c.id));
}

/// Every word of the steps' plain copy.
fn step_copy(steps: &[Step<'_>]) -> String {
    let mut copy = String::new();
    for plain in steps.iter().filter_map(|s| s.plain.as_ref()) {
        copy.push_str(&format!(" {} {}", plain.title, plain.body));
        for word in plain.label.iter().chain(&plain.command) {
            copy.push_str(&format!(" {word}"));
        }
        for sentence in plain.sees.values() {
            copy.push_str(&format!(" {sentence}"));
        }
    }
    copy
}

/// The terms whose words the plain copy, the chapters or the header's title and
/// summary use.
fn used_terms(header: &Header<'_>, step_copy: &str) -> Vec<Term<'static>> {
    let mut copy = format!("{} {}{step_copy}", header.title, header.summary);
    for c in &header.chapters {
        copy.push_str(&format!(" {} {} {}", c.title, c.preview, c.recap));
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

/// This PoC has no encrypted notes, so nothing opens.
pub fn no_notes(_: &NoteDomain<'_>, _: &Key<'_>, _: &Sealed<'_>) -> Option<Vec<u8>> {
    None
}

/// A field element as the 32-byte big-endian word the verifiers take.
fn field(x: impl PrimeField) -> Hex<'static> {
    x.into_bigint().to_bytes_be().into()
}

fn point(p: G1Affine) -> Value {
    json!({ "x": field(p.x).to_string(), "y": field(p.y).to_string() })
}

fn owned(bytes: &[u8]) -> Hex<'static> {
    bytes.to_vec().into()
}

/// A step's copy for a reader who does not know the protocol (SPEC Section 5.7).
fn plain(
    title: &'static str,
    body: &'static str,
    label: &'static str,
    command: Option<&'static str>,
    sees: &[(&'static str, &'static str)],
) -> Option<Plain<'static>> {
    plain_owned(
        title.to_owned(),
        body.to_owned(),
        label.to_owned(),
        command.map(str::to_owned),
        sees.iter()
            .map(|(observer, sentence)| (*observer, (*sentence).to_owned()))
            .collect(),
    )
}

fn plain_owned(
    title: String,
    body: String,
    label: String,
    command: Option<String>,
    sees: Vec<(&'static str, String)>,
) -> Option<Plain<'static>> {
    Some(Plain {
        title: title.into(),
        body: body.into(),
        label: Some(label.into()),
        command: command.map(Into::into),
        sees: sees
            .into_iter()
            .map(|(observer, sentence)| (observer.into(), sentence.into()))
            .collect(),
    })
}
