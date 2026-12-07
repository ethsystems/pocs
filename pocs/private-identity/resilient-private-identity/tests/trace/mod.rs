//! Demo traces of the real-proof tests, in `crates/trace-recorder/SPEC.md` form. Each
//! test opens a `Scenario` and records each step where it acts. Every run checks the
//! trace and fails when the words differ from the committed file; only
//! `--features trace` writes it. The traced tests use `BBProver` and the generated
//! UltraHonk verifiers only, so no trace holds a mock proof.

use std::{
    borrow::Cow,
    collections::BTreeMap,
    path::{
        Path,
        PathBuf,
    },
    sync::Mutex,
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
    },
    rpc::types::TransactionReceipt,
    sol_types::SolError,
};
use ark_bn254::{
    Fr,
    G1Affine,
};
use ark_ff::{
    BigInteger,
    PrimeField,
};
use resilient_private_identity::{
    ports::mpc::{
        BlindEvaluateRequest,
        MpcNetwork,
    },
    types::{
        DleqProof,
        EnrollmentData,
        MembershipProofData,
        PartialEvaluation,
    },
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

use super::{
    IEnrollment,
    IIdentityTree,
    IIdentityVerifier,
};

pub const CHAIN_ID: u64 = 31337;
const ETH: &str = "eth";
/// ERC-7528's address for the native asset.
const NATIVE: [u8; 20] = [0xee; 20];

const PUBLIC: &str = "public";
const RELYING_PARTY: &str = "relying_party";
const MPC: &str = "mpc";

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
const CHECK_FIELDS: &[&str] = &[
    "identity",
    "holder",
    "attributes",
    "predicate",
    "predicate_result",
    "linkage",
    "amount",
];
const STAKE_FIELDS: &[&str] = &["identity", "holder", "attributes", "linkage", "amount"];
const ROTATION_FIELDS: &[&str] = &[
    "identity",
    "holder",
    "attributes",
    "linkage",
    "amount",
    "policy_state",
];

/// A party in a scenario. `account` is its Anvil account index, if it has one.
pub struct Party {
    pub id: &'static str,
    pub label: &'static str,
    role: &'static str,
    pub account: Option<usize>,
}

pub const ALICE: Party = Party {
    id: "alice",
    label: "Alice",
    role: "holder: enrolls once from her own account, then proves attributes",
    account: Some(1),
};
pub const CAROL: Party = Party {
    id: "carol",
    label: "Carol",
    role: "second holder, enrolled from her own account",
    account: Some(3),
};
pub const THE_RELYING_PARTY: Party = Party {
    id: RELYING_PARTY,
    label: "Relying party",
    role: "verifier that asks for the age check and submits the proof on chain",
    account: Some(2),
};
pub const RELYING_PARTY_A: Party = Party {
    id: "relying_party_a",
    label: "Relying party A",
    role: "first service that asks for the age check and submits the proof on chain",
    account: Some(2),
};
pub const RELYING_PARTY_B: Party = Party {
    id: "relying_party_b",
    label: "Relying party B",
    role: "second service that asks for the age check and submits the proof on chain",
    account: Some(4),
};
pub const STRANGER: Party = Party {
    id: "stranger",
    label: "Another account",
    role: "an account that did not lock the deposit",
    account: Some(5),
};
pub const GOVERNANCE: Party = Party {
    id: "governance",
    label: "Governance",
    role: "deployer, governance multisig and guardian in this run",
    account: Some(0),
};
pub const GOVERNANCE_ONLY: Party = Party {
    id: "governance",
    label: "Governance",
    role: "deployer and governance multisig in this run",
    account: Some(0),
};
pub const GUARDIAN: Party = Party {
    id: "guardian",
    label: "Guardian",
    role: "can veto a pending MPC key change",
    account: Some(6),
};
const MPC_NETWORK: Party = Party {
    id: MPC,
    label: "MPC network",
    role: "threshold vOPRF network, 4 of 7, simulated in one process",
    account: None,
};

/// How many holders the registry holds when proofs are checked.
#[derive(Clone, Copy)]
enum Crowd {
    OnlyAlice,
    AliceAndCarol,
}

/// What one recorded run is, and the words its header carries.
pub struct Scenario {
    name: &'static str,
    title: &'static str,
    summary: &'static str,
    simplifications: Vec<&'static str>,
    parties: Vec<&'static Party>,
    observers: &'static [&'static str],
    fields: &'static [&'static str],
    crowd: Crowd,
}

const MPC_IN_PROCESS: &str = "The MPC network runs in one process: one secret split into seven shares, any four of which are combined. No operator runs separately and no request crosses a network, so no node sees a caller's network address or timing.";
const LINK_CHECK: &str = "The MPC network checks Alice's link proof off the chain with the bb command-line verifier, against the public inputs her prover last wrote to disk rather than the values in her request. No transaction records that check.";
const ONE_GOVERNANCE: &str = "One Anvil account deploys the contracts and plays both the governance multisig and the guardian. The spec gives governance to a 4-of-7 multisig and the veto to a separate guardian.";
const SELF_DECLARED: &str = "Alice declares her own attributes; nothing checks them against an identity document.";
const NO_RELAYER: &str = "Alice sends her enrollment from her own account with no relayer. The spec requires relayer infrastructure for a deployment that claims privacy.";
const SIMULATE_FIRST: &str =
    "Wallets simulate each call and do not broadcast one that the contracts refuse.";
const LOCAL_CHAIN: &str = "The chain is a local Anvil node.";

impl Scenario {
    pub fn age_check() -> Self {
        Self {
            name: "voprf_enrollment_and_age_proof",
            title: "Alice enrolls once and passes one age check",
            summary: "Alice locks a 0.1 ETH deposit to add one entry to the registry, then proves to a relying party that her entry says she is over 18. A second use of the same proof and a second entry for the same email are both refused.",
            simplifications: vec![
                MPC_IN_PROCESS,
                LINK_CHECK,
                ONE_GOVERNANCE,
                "The registry holds only Alice's entry, so any valid proof against its root can only be hers. In a busy registry the proof hides which entry proved.",
                SELF_DECLARED,
                NO_RELAYER,
                "The relying party derives its external nullifier from chain id 31337, verifier address 0 and scope 1, not from its own address and a hashed application name as the spec says, and nothing checks the value.",
                SIMULATE_FIRST,
                LOCAL_CHAIN,
            ],
            parties: vec![&ALICE, &THE_RELYING_PARTY, &GOVERNANCE, &MPC_NETWORK],
            observers: &[PUBLIC, RELYING_PARTY, MPC],
            fields: CHECK_FIELDS,
            crowd: Crowd::OnlyAlice,
        }
    }

    pub fn two_relying_parties() -> Self {
        Self {
            name: "voprf_age_proofs_at_two_relying_parties",
            title: "Alice passes age checks at two services",
            summary: "Alice and Carol each lock a 0.1 ETH deposit to add an entry to the registry. Alice then proves to relying party A and to relying party B that her entry says she is over 18, and each service receives a different use tag.",
            simplifications: vec![
                MPC_IN_PROCESS,
                "The MPC network checks each link proof off the chain with the bb command-line verifier, against the public inputs the prover last wrote to disk rather than the values in the request. No transaction records that check.",
                ONE_GOVERNANCE,
                "The registry holds two entries, Alice's and Carol's, so an observer can narrow any proof to their two accounts. A busy registry hides the holder among many.",
                "Alice and Carol share one in-process copy of the identity tree. The spec has each holder rebuild it from LeafInserted events.",
                "Holders declare their own attributes; nothing checks them against an identity document.",
                "Holders send their enrollment from their own account with no relayer. The spec requires relayer infrastructure for a deployment that claims privacy.",
                "Each relying party derives its external nullifier from chain id 31337, its own address and scope 1, not from a hashed application name as the spec says, and nothing checks the value.",
                LOCAL_CHAIN,
            ],
            parties: vec![
                &ALICE,
                &CAROL,
                &RELYING_PARTY_A,
                &RELYING_PARTY_B,
                &GOVERNANCE,
                &MPC_NETWORK,
            ],
            observers: &[PUBLIC, RELYING_PARTY, MPC],
            fields: CHECK_FIELDS,
            crowd: Crowd::AliceAndCarol,
        }
    }

    pub fn unstake() -> Self {
        Self {
            name: "voprf_enrollment_unstake_refund",
            title: "Alice enrolls and takes her deposit back",
            summary: "Alice locks a 0.1 ETH deposit to add one entry to the registry, then removes the entry and gets the 0.1 ETH back. Another account's attempt to take her deposit is refused.",
            simplifications: vec![
                MPC_IN_PROCESS,
                LINK_CHECK,
                ONE_GOVERNANCE,
                SELF_DECLARED,
                NO_RELAYER,
                SIMULATE_FIRST,
                LOCAL_CHAIN,
            ],
            parties: vec![&ALICE, &STRANGER, &GOVERNANCE, &MPC_NETWORK],
            observers: &[PUBLIC, MPC],
            fields: STAKE_FIELDS,
            crowd: Crowd::OnlyAlice,
        }
    }

    pub fn key_rotation() -> Self {
        Self {
            name: "voprf_mpc_key_rotation_and_veto",
            title: "Governance changes the MPC network's key",
            summary: "Governance proposes a new key for the MPC network, waits out 14,400 blocks and puts it into effect, and Alice then enrolls with a 0.1 ETH deposit under the new key. An early attempt to apply the key is refused, and the guardian cancels a second proposal.",
            simplifications: vec![
                MPC_IN_PROCESS,
                LINK_CHECK,
                "One Anvil account deploys the contracts and plays the governance multisig. The spec gives governance to a 4-of-7 multisig.",
                "Each new key comes from a freshly simulated network with a new secret, not from a resharing among the same operators.",
                "The run mines 14,400 empty blocks on the local chain to pass the waiting period.",
                "The spec accepts the previous key for 14,400 blocks after a change. The run does not exercise that grace period: the generated verifier reverts on a proof for the wrong key instead of returning false, so Enrollment.enroll never reaches its retry with the previous key.",
                SELF_DECLARED,
                NO_RELAYER,
                SIMULATE_FIRST,
                LOCAL_CHAIN,
            ],
            parties: vec![&ALICE, &GOVERNANCE_ONLY, &GUARDIAN, &MPC_NETWORK],
            observers: &[PUBLIC, MPC],
            fields: ROTATION_FIELDS,
            crowd: Crowd::OnlyAlice,
        }
    }
}

/// The age check a relying party asks for: `external_nullifier` derives from these.
pub struct AgeCheck {
    pub chain_id: u64,
    pub verifier_address: Address,
    pub scope: u64,
}

impl AgeCheck {
    pub fn verifier_address(&self) -> Fr {
        Fr::from_be_bytes_mod_order(self.verifier_address.as_slice())
    }
}

/// Wraps the MPC network to keep the last request and its answers, which
/// `IdentityClient::enroll` does not return.
pub struct RecordingMpc<M> {
    inner: M,
    last: Mutex<Option<Evaluation>>,
}

pub struct Evaluation {
    request: BlindEvaluateRequest,
    answers: Vec<PartialEvaluation>,
}

impl<M> RecordingMpc<M> {
    pub fn new(inner: M) -> Self {
        Self {
            inner,
            last: Mutex::new(None),
        }
    }

    /// The evaluation since the last `take`.
    pub fn take(&self) -> Evaluation {
        self.last
            .lock()
            .expect("the MPC recorder lock is not poisoned")
            .take()
            .expect("the MPC network evaluated a request")
    }
}

impl<M: MpcNetwork> MpcNetwork for RecordingMpc<M> {
    fn evaluate(&self, request: &BlindEvaluateRequest) -> Vec<PartialEvaluation> {
        let answers = self.inner.evaluate(request);
        *self
            .last
            .lock()
            .expect("the MPC recorder lock is not poisoned") = Some(Evaluation {
            request: BlindEvaluateRequest {
                blinded_request: request.blinded_request,
                identity_commitment: request.identity_commitment,
                g_id: request.g_id,
                link_proof: request.link_proof.clone(),
            },
            answers: answers.clone(),
        });
        answers
    }

    fn public_key(&self) -> G1Affine {
        self.inner.public_key()
    }

    fn threshold(&self) -> usize {
        self.inner.threshold()
    }

    fn node_public_key(&self, node_index: usize) -> G1Affine {
        self.inner.node_public_key(node_index)
    }

    fn aggregate_dleq_proof(&self, g_id: G1Affine, raw_nullifier: G1Affine) -> DleqProof {
        self.inner.aggregate_dleq_proof(g_id, raw_nullifier)
    }
}

#[derive(Clone, Copy)]
pub struct Contracts {
    pub identity_tree: Address,
    pub enrollment: Address,
    pub identity_verifier: Address,
}

/// Which of a holder's vOPRF requests a step records.
pub enum Attempt {
    First,
    Repeat,
}

/// Which key proposal a step records.
pub enum Proposal {
    First,
    Second,
}

/// A call the contracts refuse, with the error the test expects.
#[derive(Clone, Copy)]
pub enum Refusal<'a> {
    /// The relying party resubmits the accepted membership proof.
    Replay { relying_party: &'a Party },
    /// Alice enrolls a second leaf for the same email.
    DuplicateEnrollment {
        data: &'a EnrollmentData,
        proof: &'a [u8],
    },
    /// Another account asks for Alice's stake.
    NotStaker,
    /// Governance finalizes the key before the activation block.
    EarlyFinalize,
}

impl Refusal<'_> {
    pub fn revert(&self) -> &'static str {
        match self {
            Self::Replay { .. } => IIdentityVerifier::NullifierUsed::SIGNATURE,
            Self::DuplicateEnrollment { .. } => {
                IIdentityTree::DuplicateEnrollmentNullifier::SIGNATURE
            }
            Self::NotStaker => IEnrollment::NotStaker::SIGNATURE,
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
struct Earlier {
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

pub struct Tracer {
    scenario: Scenario,
    header: Header<'static>,
    steps: Vec<Step<'static>>,
    next_id: u32,
    provider: DynProvider,
    /// Each party with an account, and its address.
    accounts: Vec<(&'static str, Address)>,
    contracts: Contracts,
    earlier: Earlier,
}

impl Tracer {
    pub fn new(
        scenario: Scenario,
        provider: DynProvider,
        addresses: &[Address],
        contracts: Contracts,
    ) -> Self {
        let accounts: Vec<_> = scenario
            .parties
            .iter()
            .filter_map(|p| Some((p.id, addresses[p.account?])))
            .collect();
        Self {
            header: header(&scenario, &accounts),
            scenario,
            steps: Vec::new(),
            next_id: 0,
            provider,
            accounts,
            contracts,
            earlier: Earlier::default(),
        }
    }

    pub async fn deploy(&mut self) {
        let enrollment = IEnrollment::new(self.contracts.enrollment, &self.provider);
        let stake = enrollment
            .stakeAmount()
            .call()
            .await
            .expect("Enrollment.stakeAmount");
        let key = enrollment
            .mpcPublicKey()
            .call()
            .await
            .expect("Enrollment.mpcPublicKey");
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
            plain: plain(
                "The registry contracts go live",
                "Governance deploys the registry and sets the deposit for each entry at 0.1 ETH. The registry records which MPC network it trusts and checks each enrollment proof against that network.",
                &[(
                    PUBLIC,
                    "The public sees the contracts, the 0.1 ETH deposit and which MPC network the registry trusts.",
                )],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![Artifact::State(State {
                id: state,
                label: "Deployment".into(),
                data: json!({
                    "identity_tree": address(self.contracts.identity_tree),
                    "enrollment": address(self.contracts.enrollment),
                    "identity_verifier": address(self.contracts.identity_verifier),
                    "verifiers": "UltraHonk verifier contracts generated by bb 6.0.0",
                    "stake_amount": stake.to_string(),
                    "mpc_public_key": {
                        "x": word(key.x),
                        "y": word(key.y),
                    },
                }),
            })],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step).await;
    }

    pub async fn evaluate(
        &mut self,
        holder: &Party,
        evaluation: Evaluation,
        attempt: Attempt,
    ) {
        let Evaluation { request, answers } = evaluation;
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
            bytes: request.link_proof.clone().into(),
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
                    vec![
                        (public_sees.0, public_sees.1.to_owned()),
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
                    vec![
                        (public_sees.0, public_sees.1.to_owned()),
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
        self.record(step).await;
    }

    pub async fn enroll(
        &mut self,
        holder: &Party,
        receipt: &TransactionReceipt,
        data: &EnrollmentData,
        proof: &[u8],
    ) {
        let name = holder.label;
        let tx = self.confirmed(receipt, "enroll");
        self.earlier.enroll_txs.push(tx.id());
        let proof = self.enrollment_proof(data, proof, Some(tx.id()));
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
                vec![(
                    PUBLIC,
                    format!(
                        "The public sees {name}'s account lock 0.1 ETH and add an entry, but not her email or the attributes in it."
                    ),
                )],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![proof, tx],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step).await;
    }

    pub async fn prove(
        &mut self,
        relying_party: &Party,
        check: &AgeCheck,
        proof: &MembershipProofData,
    ) {
        let rp = Rp::of(relying_party);
        let ask = self.next_id();
        let membership = self.next_id();
        let answer = self.next_id();
        let verify_tx = self.next_id();
        self.earlier.membership = Some(membership);
        self.earlier.verify_tx = Some(verify_tx);
        let inputs = membership_inputs(proof);
        let ask = Artifact::Message(Message {
            id: ask,
            channel: "Age check request (in-process)".into(),
            from: relying_party.id.into(),
            to: ALICE.id.into(),
            body: json!({
                "chain_id": check.chain_id,
                "verifier_address": owned(check.verifier_address.as_slice()).to_string(),
                "scope": check.scope,
                "external_nullifier": field(proof.external_nullifier).to_string(),
                "predicate_type": proof.predicate_type,
                "predicate_attr_index": proof.predicate_attr_index,
                "predicate_value": field(proof.predicate_value).to_string(),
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
            bytes: proof.proof_bytes.clone().into(),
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
                vec![
                    (
                        PUBLIC,
                        "The public sees nothing yet: the proof travels off the chain.".to_owned(),
                    ),
                    (RELYING_PARTY, rp_sees),
                ],
            ),
            roles: rp.roles(),
            artifacts: vec![ask, membership, answer],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step).await;
    }

    pub async fn verify(&mut self, relying_party: &Party, receipt: &TransactionReceipt) {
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
        let mut sees = vec![(PUBLIC, public_sees)];
        if rp.second {
            sees.push((
                RELYING_PARTY,
                "Relying party B receives a use tag that differs from the one relying party A recorded, so even together the two services cannot match their checks by it.".to_owned(),
            ));
        }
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
                sees,
            ),
            roles: rp.roles(),
            artifacts: vec![tx],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step).await;
    }

    pub async fn unstake(&mut self, receipt: &TransactionReceipt) {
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
                &[(
                    PUBLIC,
                    "The public sees Alice's account remove an entry and receive 0.1 ETH, but not her email or the attributes in the entry.",
                )],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![tx],
            observations,
            wallets: BTreeMap::new(),
        };
        self.record(step).await;
    }

    pub async fn propose(&mut self, receipt: &TransactionReceipt, proposal: Proposal) {
        let tx = self.confirmed(receipt, "proposeMPCPublicKey");
        let (title, plain_title, body) = match proposal {
            Proposal::First => (
                "Governance calls Enrollment.proposeMPCPublicKey with a new key; it can be finalized after 14,400 blocks",
                "Governance proposes a new network key",
                "Governance proposes a new key for the MPC network. It can take effect only after a waiting period of 14,400 blocks, about 48 hours, and the guardian can cancel it until then.",
            ),
            Proposal::Second => (
                "Governance calls Enrollment.proposeMPCPublicKey with a second new key",
                "Governance proposes another key change",
                "Governance proposes a second new key for the MPC network, which again has to wait 14,400 blocks.",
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
                &[(
                    PUBLIC,
                    "The public sees the proposed key and the block from which it can take effect.",
                )],
            ),
            tx,
            observations,
        )
        .await;
    }

    pub async fn finalize(&mut self, receipt: &TransactionReceipt) {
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
                &[(PUBLIC, "The public sees the new key take effect.")],
            ),
            tx,
            observations,
        )
        .await;
    }

    pub async fn veto(&mut self, receipt: &TransactionReceipt) {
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
                &[(PUBLIC, "The public sees the cancellation.")],
            ),
            tx,
            observations,
        )
        .await;
    }

    async fn governance_step(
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
        self.record(step).await;
    }

    /// The node refused the call while estimating gas, so it was never broadcast:
    /// no hash, and nothing for any observer to see.
    pub async fn refuse(&mut self, refusal: Refusal<'_>) {
        let revert = refusal.revert();
        let (actor, to, method) = match refusal {
            Refusal::Replay { relying_party } => (
                relying_party,
                self.contracts.identity_verifier,
                "verifyProof",
            ),
            Refusal::DuplicateEnrollment { .. } => {
                (&ALICE, self.contracts.enrollment, "enroll")
            }
            Refusal::NotStaker => (&STRANGER, self.contracts.enrollment, "unstake"),
            Refusal::EarlyFinalize => (
                &GOVERNANCE_ONLY,
                self.contracts.enrollment,
                "finalizeMPCPublicKey",
            ),
        };
        let from = self.address(actor.id);
        let proof = match refusal {
            Refusal::DuplicateEnrollment { data, proof } => {
                Some(self.enrollment_proof(data, proof, None))
            }
            _ => None,
        };
        let tx = self.next_id();
        let unsent = |who: &str| {
            (
                PUBLIC,
                format!(
                    "The public sees nothing: {who} wallet tested the call and did not send it."
                ),
            )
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
                        vec![
                            unsent(&format!("{}'s", rp.the)),
                            (
                                RELYING_PARTY,
                                format!(
                                    "{} learns from the refusal that this use tag was already spent at its service.",
                                    rp.the_cap
                                ),
                            ),
                        ],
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
                    vec![unsent("Alice's")],
                ),
                Views::same(View {
                    predicate: NO_PREDICATE,
                    predicate_result: NO_PREDICATE,
                    policy: NO_POLICY,
                    ..View::all(SIMULATED)
                }),
                None,
            ),
            Refusal::NotStaker => (
                format!(
                    "Another account calls Enrollment.unstake on Alice's leaf; Enrollment refuses it: {revert}"
                ),
                plain_owned(
                    "Another account cannot take Alice's deposit".to_owned(),
                    "Another account asks for Alice's deposit back. Only the account that locked a deposit can take it back, so the registry refuses.".to_owned(),
                    vec![unsent("that account's")],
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
                    vec![unsent("governance's")],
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
        self.record(step).await;
    }

    /// Checks the trace as a consumer would. Under `--features trace` it then writes
    /// it; otherwise it fails if the words differ from the committed trace.
    pub fn finish(self) {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("traces")
            .join(format!("{}.jsonl", self.scenario.name));
        let mut header = self.header;
        header.terms = used_terms(&header, &self.steps);
        header
            .actions
            .retain(|a| self.steps.iter().any(|s| s.action == a.id));
        header.circuits.retain(|c| {
            self.steps.iter().any(|s| {
                s.artifacts
                    .iter()
                    .any(|a| matches!(a, Artifact::Proof(p) if p.circuit == c.id))
            })
        });
        let mut recorder = Recorder::new(header);
        for step in self.steps {
            recorder.push(step);
        }
        if cfg!(feature = "trace") {
            recorder
                .finish(&path, no_notes)
                .expect("the trace checks and writes");
        } else {
            recorder.check(no_notes).expect("the trace checks");
            assert_same_words(&recorder, &path);
        }
    }

    fn next_id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id
    }

    fn address(&self, party: &str) -> Address {
        self.accounts
            .iter()
            .find(|(id, _)| *id == party)
            .map(|(_, address)| *address)
            .unwrap_or_else(|| panic!("{party} has no account in this scenario"))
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

    async fn record(&mut self, mut step: Step<'static>) {
        for artifact in &mut step.artifacts {
            if let Artifact::Tx(Tx {
                outcome: TxOutcome::Confirmed { hash, .. },
                input,
                ..
            }) = artifact
            {
                let tx = self
                    .provider
                    .get_transaction_by_hash(B256::from_slice(hash))
                    .await
                    .expect("eth_getTransactionByHash")
                    .expect("a mined transaction");
                *input = Some(owned(tx.input()));
            }
        }
        let mut wallets = BTreeMap::from([(MPC.into(), Vec::new())]);
        for &(party, address) in &self.accounts {
            let amount = self
                .provider
                .get_balance(address)
                .await
                .expect("eth_getBalance");
            wallets.insert(
                party.into(),
                vec![Balance {
                    asset: ETH.into(),
                    kind: BalanceKind::Public,
                    amount: amount.to_string().into(),
                    notes: Vec::new(),
                }],
            );
        }
        step.wallets = wallets;
        self.steps.push(step);
    }

    fn confirmed(
        &mut self,
        receipt: &TransactionReceipt,
        method: &'static str,
    ) -> Artifact<'static> {
        let id = self.next_id();
        self.tx_with_id(id, receipt, method)
    }

    fn tx_with_id(
        &self,
        id: u32,
        receipt: &TransactionReceipt,
        method: &'static str,
    ) -> Artifact<'static> {
        assert!(receipt.status(), "{method} reverted");
        Artifact::Tx(Tx {
            id,
            chain_id: CHAIN_ID,
            from: owned(receipt.from.as_slice()),
            to: owned(receipt.to.expect("a call, not a deployment").as_slice()),
            method: method.into(),
            outcome: TxOutcome::Confirmed {
                hash: owned(receipt.transaction_hash.as_slice()),
                block_number: receipt.block_number.expect("a mined receipt"),
                gas_used: receipt.gas_used,
            },
            events: events(receipt),
            input: None,
        })
    }

    fn enrollment_proof(
        &mut self,
        data: &EnrollmentData,
        proof: &[u8],
        verified_by: Option<u32>,
    ) -> Artifact<'static> {
        Artifact::Proof(Proof {
            id: self.next_id(),
            system: "ultrahonk".into(),
            circuit: "enrollment".into(),
            public_inputs: vec![
                field(data.leaf),
                field(data.enrollment_nullifier),
                field(data.mpc_public_key.x),
                field(data.mpc_public_key.y),
                field(data.g_id.x),
                field(data.g_id.y),
            ],
            bytes: proof.to_vec().into(),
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

/// The membership circuit's public inputs, in `IdentityVerifier.verifyProof` order.
fn membership_inputs(proof: &MembershipProofData) -> Vec<Hex<'static>> {
    vec![
        field(proof.root),
        field(proof.nullifier),
        field(proof.external_nullifier),
        field(Fr::from(proof.version)),
        field(Fr::from(proof.predicate_type)),
        field(Fr::from(proof.predicate_attr_index)),
        field(proof.predicate_value),
        field(proof.predicate_result),
    ]
}

fn word(v: U256) -> String {
    owned(&v.to_be_bytes::<32>()).to_string()
}

/// The receipt's logs, decoded for the events a demo shows.
fn events(receipt: &TransactionReceipt) -> Vec<Event<'static>> {
    receipt
        .inner
        .logs()
        .iter()
        .filter_map(|log| {
            let (name, args): (&str, Vec<(&str, String)>) = if let Ok(e) =
                log.log_decode::<IEnrollment::Enrolled>()
            {
                let e = e.inner.data;
                (
                    "Enrolled",
                    vec![
                        ("leaf", word(e.leaf)),
                        ("enrollmentNullifier", word(e.enrollmentNullifier)),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IEnrollment::Unstaked>() {
                let e = e.inner.data;
                (
                    "Unstaked",
                    vec![
                        ("leaf", word(e.leaf)),
                        ("staker", owned(e.staker.as_slice()).to_string()),
                        ("amount", e.amount.to_string()),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IEnrollment::MPCKeyProposed>() {
                let e = e.inner.data;
                (
                    "MPCKeyProposed",
                    vec![
                        ("x", word(e.x)),
                        ("y", word(e.y)),
                        ("activationBlock", e.activationBlock.to_string()),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IEnrollment::MPCKeyFinalized>() {
                let e = e.inner.data;
                ("MPCKeyFinalized", vec![("x", word(e.x)), ("y", word(e.y))])
            } else if log.log_decode::<IEnrollment::PendingKeyVetoed>().is_ok() {
                ("PendingKeyVetoed", Vec::new())
            } else if let Ok(e) = log.log_decode::<IIdentityTree::LeafInserted>() {
                let e = e.inner.data;
                (
                    "LeafInserted",
                    vec![
                        ("index", e.index.to_string()),
                        ("leaf", word(e.leaf)),
                        ("enrollmentNullifier", word(e.enrollmentNullifier)),
                        ("newRoot", word(e.newRoot)),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IIdentityTree::LeafRemoved>() {
                let e = e.inner.data;
                (
                    "LeafRemoved",
                    vec![("leaf", word(e.leaf)), ("newRoot", word(e.newRoot))],
                )
            } else if let Ok(e) = log.log_decode::<IIdentityVerifier::ProofVerified>() {
                let e = e.inner.data;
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

fn header(scenario: &Scenario, accounts: &[(&'static str, Address)]) -> Header<'static> {
    let address = |id: &str| {
        accounts
            .iter()
            .find(|(party, _)| *party == id)
            .map(|(_, at)| owned(at.as_slice()))
    };
    Header {
        schema: trace_recorder::SCHEMA_VERSION,
        poc: "pocs/private-identity/resilient-private-identity".into(),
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
    }
}

/// The terms whose words the plain copy or the header's title and summary use.
fn used_terms(header: &Header<'_>, steps: &[Step<'_>]) -> Vec<Term<'static>> {
    let mut copy = format!("{} {}", header.title, header.summary);
    for plain in steps.iter().filter_map(|s| s.plain.as_ref()) {
        copy.push_str(&format!(" {} {}", plain.title, plain.body));
        for sentence in plain.sees.values() {
            copy.push_str(&format!(" {sentence}"));
        }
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
    sees: &[(&'static str, &'static str)],
) -> Option<Plain<'static>> {
    plain_owned(
        title.to_owned(),
        body.to_owned(),
        sees.iter()
            .map(|(observer, sentence)| (*observer, (*sentence).to_owned()))
            .collect(),
    )
}

fn plain_owned(
    title: String,
    body: String,
    sees: Vec<(&'static str, String)>,
) -> Option<Plain<'static>> {
    Some(Plain {
        title: title.into(),
        body: body.into(),
        sees: sees
            .into_iter()
            .map(|(observer, sentence)| (observer.into(), sentence.into()))
            .collect(),
    })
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

/// Fails when this module no longer says what the committed trace says.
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
