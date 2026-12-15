//! Demo traces of the anvil scenarios, in `crates/trace-recorder/SPEC.md` form. The
//! `petition` stage records each step beside the chain call it makes. Every run
//! records and checks its trace; only `--features trace` writes it.
//!
//! Each scenario binary uses a subset of these steps.
#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    path::{
        Path,
        PathBuf,
    },
};

use alloy::{
    consensus::Transaction as _,
    primitives::{
        Address as AlloyAddress,
        B256,
        U256,
    },
    providers::{
        DynProvider,
        Provider,
    },
    rpc::types::TransactionReceipt,
    sol,
};
use ark_bn254::Fr;
use resilient_civic_participation::{
    RESOLUTION_CLASS_MAX,
    adapters::chain_registry::IPetitionRegistry,
    blob::KZG_OPENING_COUNT,
    poseidon::fr_to_be_bytes,
    types::{
        BatchSubmission,
        Bytes32,
        ResolutionSubmission,
        SignerSubmission,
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

use crate::petition::{
    BOUNTY,
    CLASSES,
    IMockERC20,
};

sol! {
    /// Registry events the chain adapter does not bind.
    interface IRegistryClose {
        event PetitionUnresolved(bytes32 indexed petitionId);
        event BountyRefunded(bytes32 indexed petitionId, address recipient, uint256 amount);
    }
}

const CHAIN_ID: u64 = 31337;
const ASSET: &str = "musdc";

/// What a trace header says about one scenario.
pub struct Scenario {
    /// The trace file stem, unique across the repository because the replay keys
    /// runs by file name.
    pub name: &'static str,
    /// The producing test, relative to the PoC.
    pub source: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    /// Simplifications that only this scenario makes, after the shared ones.
    pub simplifications: &'static [&'static str],
    /// The declared terms this scenario's plain copy uses, from `TERMS`.
    pub terms: &'static [&'static str],
    /// `OPEN_AND_SIGN`, then the chapter of every later flow step.
    pub chapters: &'static [ChapterCopy; 2],
}

/// A chapter's words.
pub struct ChapterCopy {
    pub id: &'static str,
    pub title: &'static str,
    pub preview: &'static str,
    pub recap: &'static str,
}

pub const OPEN_AND_SIGN: ChapterCopy = ChapterCopy {
    id: "open-and-sign",
    title: "Open and sign",
    preview: "The organizer opens a petition with a bounty, and six enrolled people sign it.",
    recap: "Six people signed, three in each class. The public has seen only the rules and the bounty; the relayer holds the signatures and sees each one's class, but not who made it.",
};

/// Every declared term, for scenarios that publish, wait out the dispute window and close.
pub const ALL_TERMS: &[&str] = &[
    "class",
    "credential issuer",
    "relayer",
    "proof",
    "blob",
    "petition contract",
    "dispute window",
];

/// For scenarios that resolve.
pub const RESOLVER_COPY: &str = "The resolver reads the signature records from the relayer's copy inside the test process, not from the blob the chain carries. The registry checks the resolution proof against its own stored state.";
/// For scenarios with a refused call.
pub const WALLET_SIMULATES: &str = "Each wallet simulates a call before it broadcasts it and does not broadcast one the registry refuses. A call that is mined and then reverts publishes its calldata.";

/// A call the registry refuses, which the caller's wallet simulates and never sends.
#[derive(Clone, Copy)]
pub enum Refusal {
    /// The relayer resends a batch that is already on chain.
    BatchReplay,
    /// The relayer sends its batch after `closeAtBlock`.
    LateBatch,
    /// The resolver calls `resolve` inside the dispute window.
    EarlyResolve,
    /// The organizer calls `markUnresolved` inside the resolver's grace period.
    EarlyMarkUnresolved,
}

/// The words of one refusal step.
struct RefusalCopy {
    actor: &'static Account,
    method: &'static str,
    revert: &'static str,
    title: &'static str,
    plain_title: &'static str,
    body: &'static str,
    /// Why an outside observer learns nothing from the unsent call.
    unsent: &'static str,
    /// What the public learns from the step.
    sees: &'static str,
    label: &'static str,
    command: &'static str,
    relayer_sees: &'static str,
    issuer_sees: &'static str,
}

impl Refusal {
    fn copy(self) -> RefusalCopy {
        match self {
            Self::BatchReplay => RefusalCopy {
                actor: &RELAYER,
                method: "publishBatch",
                revert: "PriorStateMismatch()",
                title: "Relayer resends the published batch; publishBatch reverts with PriorStateMismatch() because priorRunningRoot, priorIdentityTagSetRoot and priorLeafCount no longer match the petition record",
                plain_title: "A second copy of the batch is refused",
                body: "The relayer tries to post the same six signatures a second time. The petition contract takes a batch only if it starts from the current count, so the copy is refused and the six signatures count once.",
                unsent: "The resend repeats the published batch, so this stays as that batch left it; the relayer's wallet simulated the resend and did not broadcast it.",
                sees: "The public learns nothing new: the wallet checked the call first and did not send it.",
                label: "Refused resend",
                command: "Post the same batch again",
                relayer_sees: "The relayer learns nothing new: the wallet checked the call first and did not send it.",
                issuer_sees: "The credential issuer learns nothing new: the wallet checked the call first and did not send it. From the first batch it can still tell that everyone it enrolled signed, but not which record is whose.",
            },
            Self::LateBatch => RefusalCopy {
                actor: &RELAYER,
                method: "publishBatch",
                revert: "InvalidState()",
                title: "Relayer calls publishBatch after closeAtBlock; the petition has left SigningOpen, so publishBatch reverts with InvalidState()",
                plain_title: "Signatures sent after the deadline are refused",
                body: "The relayer tries to post the six signatures after the signing period has ended. The petition contract takes batches only while signing is open, so none of these signatures count.",
                unsent: "The relayer's wallet simulated publishBatch and did not broadcast it, so only the RPC node saw it; mined and reverted, its calldata would show every record's nullifier, identity_tag and class_tag in blsFields.",
                sees: "The public sees nothing: the wallet checked the call first and did not send it, so no signature from this petition reaches the chain.",
                label: "Refused batch",
                command: "Post the six signatures after signing has closed",
                relayer_sees: "The relayer still holds the six signatures and their classes, so it can count three in each class. It cannot tell who made any of them.",
                issuer_sees: "The credential issuer sees nothing: the wallet checked the call first and did not send it, so no signature from this petition reaches the chain.",
            },
            Self::EarlyResolve => RefusalCopy {
                actor: &RESOLVER,
                method: "resolve",
                revert: "TooEarly()",
                title: "Resolver calls resolve in the dispute window, before closeAtBlock + 100,800 blocks; resolve reverts with TooEarly()",
                plain_title: "Settling during the dispute window is refused",
                body: "The resolver tries to settle the result while the dispute window is still open. The petition contract takes a result only after the window ends, so the attempt is refused and the bounty stays locked.",
                unsent: "The resolver's wallet simulated resolve and did not broadcast it; mined and reverted, its calldata would show b and b_per_class, which counting class_tag across the published records against classThresholds already gives.",
                sees: "The public learns nothing new: the wallet checked the call first and did not send it. The public can already work out the result from the posted signatures and the targets.",
                label: "Refused settlement",
                command: "Settle the petition during the dispute window",
                relayer_sees: "The relayer learns nothing new: the wallet checked the call first and did not send it. Like the public, it can already work out the result from the posted signatures and the targets.",
                issuer_sees: "The credential issuer learns nothing new: the wallet checked the call first and did not send it. Like the public, it can already work out the result from the posted signatures and the targets.",
            },
            Self::EarlyMarkUnresolved => RefusalCopy {
                actor: &ORGANIZER,
                method: "markUnresolved",
                revert: "TooEarly()",
                title: "Organizer calls markUnresolved at closeAtBlock + 100,800 blocks, inside the 300-block grace period; markUnresolved reverts with TooEarly()",
                plain_title: "The organizer cannot reclaim the bounty yet",
                body: "When the dispute window ends, the resolver gets one hour in which only a valid result can close the petition. The organizer's request to take the bounty back in that hour is refused.",
                unsent: "The organizer's wallet simulated markUnresolved and did not broadcast it; its calldata holds only the petition id.",
                sees: "The public learns nothing new: the wallet checked the call first and did not send it.",
                label: "Refused reclaim",
                command: "Take back the bounty during the resolver's grace hour",
                relayer_sees: "The relayer learns nothing new: the wallet checked the call first and did not send it.",
                issuer_sees: "The credential issuer learns nothing new: the wallet checked the call first and did not send it.",
            },
        }
    }
}

/// An account that sends transactions or holds the bounty token.
struct Account {
    id: &'static str,
    label: &'static str,
    role: &'static str,
}

const ORGANIZER: Account = Account {
    id: "organizer",
    label: "Organizer",
    role: "registers the petition and escrows the bounty; in this run it also deploys the contracts and mints the bounty token",
};
const RELAYER: Account = Account {
    id: "relayer",
    label: "Relayer",
    role: "collects signer SNARKs, proves the batch SNARK and publishes the batch with its blob",
};
const RESOLVER: Account = Account {
    id: "resolver",
    label: "Resolver",
    role: "proves the outcome after the dispute window and claims the bounty",
};
const REGISTRY: Account = Account {
    id: "registry",
    label: "Petition contract",
    role: "the PetitionRegistry contract, which holds the petition state and the escrowed bounty",
};

/// In `Accounts` order.
const ACCOUNTS: [Account; 4] = [ORGANIZER, RELAYER, RESOLVER, REGISTRY];

/// The addresses behind `ACCOUNTS`, in the same order.
pub struct Accounts {
    pub organizer: AlloyAddress,
    pub relayer: AlloyAddress,
    pub resolver: AlloyAddress,
    pub registry: AlloyAddress,
}

impl Accounts {
    fn addresses(&self) -> [AlloyAddress; 4] {
        [self.organizer, self.relayer, self.resolver, self.registry]
    }
}

/// Signer personas, in enrollment order. They never send a transaction.
const SIGNERS: [&str; 6] = [
    "signer_1", "signer_2", "signer_3", "signer_4", "signer_5", "signer_6",
];
const ISSUER: &str = "issuer";
const ISSUER_LABEL: &str = "Credential issuer";

/// Observer ids.
const PUBLIC: &str = "public";
const RELAYER_VIEW: &str = "relayer";
const ISSUER_VIEW: &str = "issuer";

/// One cell per field the header declares.
struct Row {
    signer: Cell<'static>,
    class: Cell<'static>,
    attributes: Cell<'static>,
    tally: Cell<'static>,
    linkage: Cell<'static>,
    amount: Cell<'static>,
    asset: Cell<'static>,
}

impl Row {
    fn into_map(self) -> BTreeMap<Str<'static>, Cell<'static>> {
        BTreeMap::from([
            ("signer".into(), self.signer),
            ("class".into(), self.class),
            ("attributes".into(), self.attributes),
            ("tally".into(), self.tally),
            ("linkage".into(), self.linkage),
            ("amount".into(), self.amount),
            ("asset".into(), self.asset),
        ])
    }
}

/// The rows of the three observers.
struct Views {
    public: Row,
    relayer: Row,
    issuer: Row,
}

impl Views {
    fn into_map(self) -> BTreeMap<Str<'static>, BTreeMap<Str<'static>, Cell<'static>>> {
        BTreeMap::from([
            (PUBLIC.into(), self.public.into_map()),
            (RELAYER_VIEW.into(), self.relayer.into_map()),
            (ISSUER_VIEW.into(), self.issuer.into_map()),
        ])
    }
}

pub struct Tracer {
    recorder: Recorder<'static>,
    scenario: &'static str,
    provider: DynProvider,
    token: AlloyAddress,
    accounts: [AlloyAddress; 4],
    mock_verifier: bool,
    chapters: &'static [ChapterCopy; 2],
    /// The publishBatch transaction and the batch state, once a batch lands.
    published: Option<[u32; 2]>,
}

impl Tracer {
    /// Starts recording. Under `--features trace` it refuses the mock verifiers before
    /// any proving starts, since `traces/` takes only proofs a real verifier accepted.
    pub fn begin(
        scenario: Scenario,
        provider: DynProvider,
        token: AlloyAddress,
        accounts: &Accounts,
        mock_verifier: bool,
    ) -> Self {
        assert!(
            !(cfg!(feature = "trace") && mock_verifier),
            "traces/ takes real verifiers only; set USE_MOCK_VERIFIER=false to record"
        );
        let name = scenario.name;
        let chapters = scenario.chapters;
        let recorder = Recorder::new(header(scenario, token, accounts, mock_verifier));
        recorder.check(open).expect("the trace header checks");
        Self {
            recorder,
            scenario: name,
            provider,
            token,
            accounts: accounts.addresses(),
            mock_verifier,
            chapters,
            published: None,
        }
    }

    pub async fn fund(
        &mut self,
        mint: &TransactionReceipt,
        approve: &TransactionReceipt,
    ) {
        let mint = self.confirmed(mint, "mint");
        let approve = self.confirmed(approve, "approve");
        let ids = [mint.id(), approve.id()];
        let none = "Funding the bounty involves no signature.";
        let row = || Row {
            signer: na(none),
            class: na(none),
            attributes: na(none),
            tally: na(none),
            linkage: na(none),
            amount: cell(
                Level::Visible,
                "The mint's Transfer event and the Approval event carry the amount in clear.",
                &ids,
            ),
            asset: cell(
                Level::Visible,
                "The mUSDC token contract is the target of both calls.",
                &ids,
            ),
        };
        self.push(Step {
            actor: ORGANIZER.id.into(),
            action: "fund".into(),
            title: "Organizer mints 1,000 mUSDC and approves the PetitionRegistry to pull it".into(),
            phase: Phase::Setup,
            plain: plain(
                "The organizer gets test dollars for the bounty",
                "The organizer issues itself 1,000 mUSDC of a test stablecoin and allows the petition contract to take that amount. A real organizer pays the bounty from funds it already holds.",
                "Fund bounty",
                None,
                &[
                    (
                        PUBLIC,
                        "The public sees the organizer receive 1,000 mUSDC and allow the petition contract to take it.",
                    ),
                    (
                        RELAYER_VIEW,
                        "The relayer, like the public, sees the organizer receive 1,000 mUSDC and allow the petition contract to take it.",
                    ),
                    (
                        ISSUER_VIEW,
                        "The credential issuer, like the public, sees the organizer receive 1,000 mUSDC and allow the petition contract to take it.",
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![mint, approve],
            observations: Views {
                public: row(),
                relayer: row(),
                issuer: row(),
            }
            .into_map(),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    /// The credential layer appends one `attr_hash` leaf per signer, in `SIGNERS` order.
    pub async fn enroll(&mut self, r_root: &Bytes32, attr_hashes: &[Bytes32]) {
        assert_eq!(
            attr_hashes.len(),
            SIGNERS.len(),
            "one leaf per signer persona"
        );
        let leaves: Vec<_> = SIGNERS
            .iter()
            .zip(attr_hashes)
            .map(|(persona, leaf)| json!({ "persona": persona, "attr_hash": hex(leaf) }))
            .collect();
        let state_id = self.recorder.next_id();
        let state = Artifact::State(State {
            id: state_id,
            label: "RI credential tree".into(),
            data: json!({ "r_root": hex(r_root), "leaves": leaves }),
        });
        let ids = [state_id];
        let none = "Enrollment makes no signature.";
        let sealed = "Each leaf is attr_hash = Poseidon1(DOMAIN_ATTR, attrs, chain_root, attr_version, identity_secret), which shows no attribute; only the root R is published later.";
        let outsider = || Row {
            signer: na(none),
            class: cell(Level::Hidden, sealed, &ids),
            attributes: cell(Level::Hidden, sealed, &ids),
            tally: na(none),
            linkage: na(none),
            amount: na("Enrollment moves no money."),
            asset: na("Enrollment moves no money."),
        };
        let given = "The issuer receives only attr_hash, a Poseidon1 hash that also binds identity_secret, so it cannot read attr[class_index] or any other attribute.";
        self.push(Step {
            actor: ISSUER.into(),
            action: "onboard".into(),
            title: "RI credential layer appends six attr_hash leaves, one per signer, under root R".into(),
            phase: Phase::Setup,
            plain: plain(
                "Six people enroll with the credential issuer",
                "Each person sends the credential issuer a fingerprint of their attributes, their class among them, and the issuer adds it to its list. The fingerprint hides the attributes, so the issuer cannot read anyone's class.",
                "Enroll",
                None,
                &[
                    (
                        PUBLIC,
                        "The public sees nothing of anyone's attributes: the list stays with the credential issuer, and only a short summary of it is published later.",
                    ),
                    (
                        RELAYER_VIEW,
                        "The relayer, like the public, sees nothing of anyone's attributes or class.",
                    ),
                    (
                        ISSUER_VIEW,
                        "The credential issuer knows who enrolled, but sees only a fingerprint of each person's attributes.",
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![state],
            observations: Views {
                public: outsider(),
                relayer: outsider(),
                issuer: Row {
                    class: cell(Level::Hidden, given, &ids),
                    attributes: cell(Level::Hidden, given, &ids),
                    ..outsider()
                },
            }
            .into_map(),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    pub async fn register(&mut self, receipt: &TransactionReceipt) {
        let registered = receipt
            .logs()
            .iter()
            .find_map(|log| {
                log.log_decode::<IPetitionRegistry::PetitionRegistered>()
                    .ok()
            })
            .expect("PetitionRegistered")
            .inner
            .data;
        assert_eq!(
            registered.classSet, CLASSES,
            "the copy names classes 826 and 840"
        );
        assert_eq!(
            registered.bounty,
            U256::from(BOUNTY),
            "the copy names 1,000 mUSDC"
        );
        let [first, second] = <[u64; 2]>::try_from(registered.classThresholds)
            .expect("one threshold per class");
        let tx = self.confirmed(receipt, "register");
        let ids = [tx.id()];
        let none = "Registration makes no signature.";
        let row = || Row {
            signer: na(none),
            class: na(
                "PetitionRegistered lists the class set and thresholds, not any signer's class.",
            ),
            attributes: na(
                "The predicate is public in calldata, but no signer's attributes are involved yet.",
            ),
            tally: na("No signature is counted yet; the leaf count starts at 0."),
            linkage: na(none),
            amount: cell(
                Level::Visible,
                "PetitionRegistered carries the bounty, and the token's Transfer event moves it from the organizer to the registry.",
                &ids,
            ),
            asset: cell(
                Level::Visible,
                "The registry's bountyToken is fixed at deployment, and the Transfer event comes from the mUSDC contract.",
                &ids,
            ),
        };
        self.push(Step {
            actor: ORGANIZER.id.into(),
            action: "register".into(),
            title: format!("Organizer calls register: a predicate over attr[2], class set {{826, 840}}, thresholds {first} and {second}, and 1,000 mUSDC escrowed as the bounty").into(),
            phase: Phase::Flow,
            plain: plain(
                "The organizer opens a petition with a bounty",
                &format!("The organizer publishes the eligibility rule, the two classes it counts and a target of {first} signatures in class 826 and {second} in class 840, and locks 1,000 mUSDC in the petition contract as a reward for whoever settles the result. Everyone can read the rules before anyone signs."),
                "Open",
                Some("Open the petition with a 1,000 mUSDC bounty"),
                &[
                    (
                        PUBLIC,
                        "The public sees the eligibility rule, the classes, the targets and the 1,000 mUSDC bounty.",
                    ),
                    (
                        RELAYER_VIEW,
                        "The relayer, like the public, sees the eligibility rule, the classes, the targets and the 1,000 mUSDC bounty.",
                    ),
                    (
                        ISSUER_VIEW,
                        "The credential issuer, like the public, sees the eligibility rule, the classes, the targets and the 1,000 mUSDC bounty.",
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![tx],
            observations: Views {
                public: row(),
                relayer: row(),
                issuer: row(),
            }
            .into_map(),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    /// Signer `index` (from 0, in `SIGNERS` order) hands its SNARK and tuple to the
    /// relayer. The batch SNARK verifies it in-circuit, so it has no `verified_by`.
    pub async fn sign(&mut self, index: usize, submission: &SignerSubmission) {
        let proof_id = self.recorder.next_id();
        let proof = Artifact::Proof(Proof {
            id: proof_id,
            system: "ultrahonk".into(),
            circuit: "signer".into(),
            public_inputs: [
                submission.r_root,
                submission.petition_id,
                submission.predicate_hash,
                word(u64::from(submission.class_index)),
                word(u64::from(submission.class_tag)),
                word(u64::from(submission.slot)),
                submission.nullifier,
                submission.identity_tag,
            ]
            .iter()
            .map(|w| owned(w))
            .collect(),
            bytes: owned(&submission.proof_bytes),
            precomputed: false,
            verified_by: None,
        });
        let message_id = self.recorder.next_id();
        let message = Artifact::Message(Message {
            id: message_id,
            channel: "signer to relayer".into(),
            from: SIGNERS[index].into(),
            to: RELAYER.id.into(),
            body: json!({
                "proof": proof_id,
                "nullifier": hex(&submission.nullifier),
                "identity_tag": hex(&submission.identity_tag),
                "class_tag": submission.class_tag,
            }),
        });
        let ids = [proof_id, message_id];
        let n = index + 1;
        let class = submission.class_tag;
        let offchain = "Nothing reaches the chain in this step: the signature travels off-chain to the relayer.";
        let absent = "The signature goes to the relayer only; the issuer receives nothing in this step.";
        let unseen = |why: &'static str| Row {
            signer: cell(Level::Hidden, why, &ids),
            class: cell(Level::Hidden, why, &ids),
            attributes: cell(Level::Hidden, why, &ids),
            tally: na(
                "One signature carries no count; counting happens at publication and resolution.",
            ),
            linkage: cell(Level::Hidden, why, &ids),
            amount: na("Signing moves no money."),
            asset: na("Signing moves no money."),
        };
        let relayer = Row {
            signer: cell(
                Level::Hidden,
                "The signer SNARK's public inputs (R, petition_id, predicate_hash, class_index, class_tag, slot, nullifier, identity_tag) name no signer. This assumes the signer reaches the relayer over an anonymous transport such as Tor, which the run does not model.",
                &ids,
            ),
            class: cell(
                Level::Visible,
                "class_tag is a public input of the signer SNARK and travels in the message.",
                &ids,
            ),
            attributes: cell(
                Level::Hidden,
                "attr_vector is a private input; the proof shows only that it satisfies the predicate and that attrs[class_index] equals class_tag.",
                &ids,
            ),
            linkage: cell(
                Level::Hidden,
                "nullifier and identity_tag hash petition_id with v_slot, the signer's FSRT value for this petition's slot, and the nullifier also binds identity_secret, so neither value repeats across petitions.",
                &ids,
            ),
            ..unseen(offchain)
        };
        self.push(Step {
            actor: SIGNERS[index].into(),
            action: "sign".into(),
            title: format!(
                "Signer {n} proves the signer SNARK for class {class} at slot 0 and sends it with (nullifier, identity_tag, class_tag) to the relayer"
            )
            .into(),
            phase: Phase::Flow,
            plain: plain(
                &format!("Signer {n} signs the petition"),
                &format!(
                    "Signer {n} proves that they meet the eligibility rule and belong to class {class}, without showing who they are or any other attribute, and hands the signature to the relayer. The relayer posts signatures in batches, so no signer needs an account on the chain."
                ),
                &format!("Sign {n}"),
                Some(&format!("Sign the petition in class {class}")),
                &[
                    (
                        PUBLIC,
                        "The public sees nothing yet: the signature has not reached the chain.",
                    ),
                    (
                        RELAYER_VIEW,
                        "The relayer receives the signature and its class, but not the signer's identity or other attributes, provided the signer reaches it over an anonymous network.",
                    ),
                    (
                        ISSUER_VIEW,
                        "The credential issuer sees nothing: the signature goes only to the relayer.",
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![proof, message],
            observations: Views {
                public: unseen(offchain),
                relayer,
                issuer: unseen(absent),
            }
            .into_map(),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    pub async fn publish(
        &mut self,
        receipt: &TransactionReceipt,
        batch: &BatchSubmission,
    ) {
        assert_eq!(
            batch.records.len(),
            SIGNERS.len(),
            "the copy names six records"
        );
        let tx = self.confirmed(receipt, "publishBatch");
        let tx_id = tx.id();
        let pi = &batch.public_inputs;
        let proof = Artifact::Proof(Proof {
            id: self.recorder.next_id(),
            system: "ultrahonk".into(),
            circuit: "batch".into(),
            public_inputs: [
                pi.petition_id,
                pi.r_root,
                pi.predicate_hash,
                pi.class_index,
                pi.slot,
                pi.batch_size,
                pi.prior_running_root,
                pi.new_running_root,
                pi.prior_identity_tag_set_root,
                pi.new_identity_tag_set_root,
                pi.prior_leaf_count,
                pi.new_leaf_count,
                pi.batch_versioned_hash,
            ]
            .iter()
            .chain(&pi.bls_fields)
            .chain([&pi.signer_vk_hash])
            .map(fr)
            .collect(),
            bytes: owned(&batch.proof_bytes),
            precomputed: false,
            verified_by: Some(tx_id),
        });
        let records: Vec<_> = batch
            .records
            .iter()
            .map(|r| {
                json!({
                    "nullifier": hex(&r.nullifier),
                    "identity_tag": hex(&r.identity_tag),
                    "class_tag": r.class_tag,
                })
            })
            .collect();
        let state_id = self.recorder.next_id();
        let state = Artifact::State(State {
            id: state_id,
            label: "Blob records, public plaintext".into(),
            data: json!({
                "batch_versioned_hash": hex(&fr_to_be_bytes(&pi.batch_versioned_hash)),
                "records": records,
            }),
        });
        let ids = [tx_id, state_id];
        self.published = Some(ids);
        let no_money = "Publishing a batch moves no money.";
        // What the chain shows, which every observer reads; `signer` differs by observer.
        let on_chain = |signer: Cell<'static>| Row {
            signer,
            class: cell(
                Level::Visible,
                "Each blob record carries class_tag in clear, and the same bytes sit in the blsFields argument of publishBatch.",
                &ids,
            ),
            attributes: cell(
                Level::Hidden,
                "Records carry only nullifier, identity_tag and class_tag; the attributes stay private inputs of each signer SNARK.",
                &ids,
            ),
            tally: cell(
                Level::Inferable,
                "BatchPublished gives newLeafCount 6, and counting class_tag across the blob records gives three in each class.",
                &ids,
            ),
            linkage: cell(
                Level::Hidden,
                "Each record's nullifier and identity_tag hash petition_id with v_slot, so they do not repeat across petitions.",
                &ids,
            ),
            amount: na(no_money),
            asset: na(no_money),
        };
        let public = on_chain(cell(
            Level::Hidden,
            "Records carry nullifier, a Poseidon1 hash over v_slot and identity_secret, and identity_tag, a Poseidon1 hash over v_slot and petition_id; publishBatch comes from the relayer's account, not a signer's.",
            &ids,
        ));
        let relayer = on_chain(cell(
            Level::Hidden,
            "The relayer holds the six signer SNARKs and tuples, none of which names a signer, assuming they arrived over an anonymous transport.",
            &ids,
        ));
        let issuer = on_chain(cell(
            Level::Inferable,
            "The issuer appended six attr_hash leaves under R and the batch holds six records under R, so every enrollee signed; which record is whose stays hidden.",
            &ids,
        ));
        self.push(Step {
            actor: RELAYER.id.into(),
            action: "submit".into(),
            title: "Relayer calls publishBatch with the recursive batch SNARK over six signer SNARKs, and the records ride in an EIP-4844 blob".into(),
            phase: Phase::Flow,
            plain: plain(
                "The relayer posts six signatures in one transaction",
                "The relayer combines the six signatures into one proof and posts it in a single transaction, with the signature records attached as a blob. One proof for the batch keeps the cost per signature low, and the attached records let anyone recount the result.",
                "Post batch",
                Some("Post the six signatures in one transaction"),
                &[
                    (
                        PUBLIC,
                        "The public sees six signature records, each with its class, and can count three in class 826 and three in class 840. It cannot tell who made any record.",
                    ),
                    (
                        RELAYER_VIEW,
                        "The relayer already holds the six signatures and their classes, and still cannot tell who made any of them.",
                    ),
                    (
                        ISSUER_VIEW,
                        "The credential issuer enrolled six people and sees six records, so it can tell that all six signed, but not which record is whose.",
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![proof, tx, state],
            observations: Views {
                public,
                relayer,
                issuer,
            }
            .into_map(),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    pub async fn resolve(
        &mut self,
        receipt: &TransactionReceipt,
        resolution: &ResolutionSubmission,
    ) {
        let resolved = receipt
            .logs()
            .iter()
            .find_map(|log| log.log_decode::<IPetitionRegistry::PetitionResolved>().ok())
            .expect("PetitionResolved")
            .inner
            .data;
        let met = <[bool; 2]>::try_from(resolved.bPerClass.as_slice())
            .expect("one outcome bit per class");
        assert_eq!(
            resolved.b,
            met.iter().all(|m| *m),
            "b is the AND of b_per_class"
        );
        let outcome = CLASSES
            .iter()
            .zip(met)
            .map(|(class, met)| {
                let verb = if met { "reached" } else { "fell short of" };
                format!("class {class} {verb} its target")
            })
            .collect::<Vec<_>>()
            .join(" and ");
        let verdict = if resolved.b { "succeeds" } else { "fails" };
        let tx = self.confirmed(receipt, "resolve");
        let tx_id = tx.id();
        let pi = &resolution.public_inputs;
        let padded = |values: &[Fr]| {
            let mut out: Vec<Fr> = values.to_vec();
            out.resize(RESOLUTION_CLASS_MAX, Fr::from(0u64));
            out
        };
        let inputs: Vec<Fr> =
            [pi.predicate_hash, pi.r_root, pi.running_root, pi.leaf_count]
                .into_iter()
                .chain(padded(&pi.class_set))
                .chain([Fr::from(pi.class_set.len() as u64)])
                .chain(padded(&pi.class_thresholds))
                .chain([pi.b])
                .chain(padded(&pi.b_per_class))
                .chain([pi.class_index])
                .collect();
        let proof = Artifact::Proof(Proof {
            id: self.recorder.next_id(),
            system: "ultrahonk".into(),
            circuit: "resolution".into(),
            public_inputs: inputs.iter().map(fr).collect(),
            bytes: owned(&resolution.proof_bytes),
            precomputed: false,
            verified_by: Some(tx_id),
        });
        let ids = [tx_id];
        let nothing_new = "The resolution publishes only per-class outcome bits; it adds nothing about any single signature.";
        let row = || Row {
            signer: na(nothing_new),
            class: na(nothing_new),
            attributes: na(nothing_new),
            tally: cell(
                Level::Visible,
                format!(
                    "PetitionResolved carries b = {} and b_per_class = {:?}, and the resolution SNARK proves them from the leaves under running_root against the stored thresholds.",
                    resolved.b, met
                ),
                &ids,
            ),
            linkage: na(nothing_new),
            amount: cell(
                Level::Visible,
                "BountyPaid and the token's Transfer event carry the 1,000 mUSDC bounty to the resolver.",
                &ids,
            ),
            asset: cell(
                Level::Visible,
                "The Transfer event comes from the mUSDC contract, the registry's bountyToken.",
                &ids,
            ),
        };
        self.push(Step {
            actor: RESOLVER.id.into(),
            action: "resolve".into(),
            title: "Resolver calls resolve with the resolution SNARK after the dispute window; PetitionResolved sets b and b_per_class, and BountyPaid sends the bounty to the resolver".into(),
            phase: Phase::Flow,
            plain: plain(
                "The resolver settles the petition and is paid",
                &format!("After the dispute window, the resolver recounts the signature records and proves the result: {outcome}, so the petition {verdict}. The petition contract checks the proof, records the result and pays the 1,000 mUSDC bounty to the resolver."),
                "Settle",
                Some("Settle the petition and claim the 1,000 mUSDC bounty"),
                &[
                    (
                        PUBLIC,
                        &format!("The public sees that {outcome}, and that the resolver received 1,000 mUSDC. It learns nothing new about any signer."),
                    ),
                    (
                        RELAYER_VIEW,
                        &format!("The relayer, like the public, sees that {outcome}, and that the resolver received 1,000 mUSDC. It learns nothing new about any signer."),
                    ),
                    (
                        ISSUER_VIEW,
                        &format!("The credential issuer, like the public, sees that {outcome}, and that the resolver received 1,000 mUSDC. It learns nothing new about any signer."),
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![proof, tx],
            observations: Views {
                public: row(),
                relayer: row(),
                issuer: row(),
            }
            .into_map(),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    /// A call the registry refuses with `revert`. The caller's wallet simulates it and
    /// does not broadcast it, so the step records a `rejected` transaction.
    pub async fn refused(&mut self, refusal: Refusal, revert: &str) {
        let copy = refusal.copy();
        assert_eq!(revert, copy.revert, "the copy names the revert");
        let from = ACCOUNTS
            .iter()
            .position(|a| a.id == copy.actor.id)
            .map(|i| self.accounts[i])
            .expect("the actor is an account");
        let tx_id = self.recorder.next_id();
        let tx = Artifact::Tx(Tx {
            id: tx_id,
            chain_id: CHAIN_ID,
            from: owned(from.as_slice()),
            to: owned(self.accounts[3].as_slice()),
            method: copy.method.into(),
            outcome: TxOutcome::Rejected {
                revert: revert.to_string().into(),
            },
            events: Vec::new(),
            input: None,
        });
        let ids = [tx_id];
        let no_money = "The refused call moves no money.";
        let unsent = copy.unsent;
        // This call, and the batch already on chain that the observer reads.
        let seen: Vec<u32> = ids
            .iter()
            .chain(self.published.iter().flatten())
            .copied()
            .collect();
        let outsider = || match refusal {
            Refusal::BatchReplay => Row {
                signer: cell(Level::Hidden, unsent, &seen),
                class: cell(Level::Visible, unsent, &seen),
                attributes: cell(Level::Hidden, unsent, &seen),
                tally: cell(Level::Inferable, unsent, &seen),
                linkage: cell(Level::Hidden, unsent, &seen),
                amount: na(no_money),
                asset: na(no_money),
            },
            Refusal::LateBatch => Row {
                signer: cell(Level::Hidden, unsent, &ids),
                class: cell(Level::Hidden, unsent, &ids),
                attributes: cell(Level::Hidden, unsent, &ids),
                tally: cell(Level::Hidden, unsent, &ids),
                linkage: cell(Level::Hidden, unsent, &ids),
                amount: na(no_money),
                asset: na(no_money),
            },
            Refusal::EarlyResolve => {
                let none = "A resolve call carries no single signature's data.";
                Row {
                    signer: na(none),
                    class: na(none),
                    attributes: na(none),
                    tally: cell(Level::Inferable, unsent, &seen),
                    linkage: na(none),
                    amount: na(no_money),
                    asset: na(no_money),
                }
            }
            Refusal::EarlyMarkUnresolved => {
                let none = "A markUnresolved call carries only the petition id.";
                Row {
                    signer: na(none),
                    class: na(none),
                    attributes: na(none),
                    tally: na(none),
                    linkage: na(none),
                    amount: na(no_money),
                    asset: na(no_money),
                }
            }
        };
        // The relayer holds the records of a batch that never landed.
        let relayer = match refusal {
            Refusal::LateBatch => Row {
                signer: cell(
                    Level::Hidden,
                    "The records name no signer, and the relayer received them over what the spec assumes is an anonymous transport.",
                    &ids,
                ),
                class: cell(
                    Level::Visible,
                    "The relayer built these records and holds each class_tag.",
                    &ids,
                ),
                attributes: cell(
                    Level::Hidden,
                    "The attributes stay private inputs of each signer SNARK.",
                    &ids,
                ),
                tally: cell(
                    Level::Inferable,
                    "Counting the class_tag values the relayer holds gives three in each class.",
                    &ids,
                ),
                linkage: cell(
                    Level::Hidden,
                    "Each record's nullifier and identity_tag hash petition_id with v_slot, so they do not repeat across petitions.",
                    &ids,
                ),
                amount: na(no_money),
                asset: na(no_money),
            },
            Refusal::BatchReplay
            | Refusal::EarlyResolve
            | Refusal::EarlyMarkUnresolved => outsider(),
        };
        self.push(Step {
            actor: copy.actor.id.into(),
            action: "reject".into(),
            title: copy.title.into(),
            phase: Phase::Flow,
            plain: plain(
                copy.plain_title,
                copy.body,
                copy.label,
                Some(copy.command),
                &[
                    (PUBLIC, copy.sees),
                    (RELAYER_VIEW, copy.relayer_sees),
                    (ISSUER_VIEW, copy.issuer_sees),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![tx],
            observations: Views {
                public: outsider(),
                relayer,
                issuer: match refusal {
                    Refusal::BatchReplay => Row {
                        signer: cell(
                            Level::Inferable,
                            "The published batch already holds six records under R, where the issuer appended six leaves, so every enrollee signed; the unsent resend repeats those records.",
                            &seen,
                        ),
                        ..outsider()
                    },
                    _ => outsider(),
                },
            }
            .into_map(),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    /// Anyone may close a petition no one resolved once the grace period ends; here the
    /// organizer does, so it takes both the refund and the caller's rebate.
    pub async fn mark_unresolved(&mut self, receipt: &TransactionReceipt) {
        let tx = self.confirmed(receipt, "markUnresolved");
        let ids = [tx.id()];
        let none =
            "Closing an unresolved petition publishes nothing about any signature.";
        let row = || Row {
            signer: na(none),
            class: na(none),
            attributes: na(none),
            tally: cell(
                Level::Visible,
                "PetitionUnresolved records that the petition has no outcome, and the registry replaces running_root with the tombstone value 1.",
                &ids,
            ),
            linkage: na(none),
            amount: cell(
                Level::Visible,
                "BountyRefunded and the token's Transfer events carry the refund and the caller's rebate, which add up to the 1,000 mUSDC bounty.",
                &ids,
            ),
            asset: cell(
                Level::Visible,
                "The Transfer events come from the mUSDC contract, the registry's bountyToken.",
                &ids,
            ),
        };
        self.push(Step {
            actor: ORGANIZER.id.into(),
            action: "mark-unresolved".into(),
            title: "Organizer calls markUnresolved at closeAtBlock + 100,800 + 300 blocks; the registry writes the tombstone root, emits PetitionUnresolved and refunds the bounty less a capped rebate, which also goes to the organizer as caller".into(),
            phase: Phase::Flow,
            plain: plain(
                "The organizer takes back the unclaimed bounty",
                "No one settled the result by the end of the grace hour, so the petition closes without an outcome. The petition contract returns the bounty less a small fee that it pays to whoever closes the petition; the organizer closed it, so all 1,000 mUSDC come back to the organizer.",
                "Reclaim",
                Some("Close the petition and take back the 1,000 mUSDC bounty"),
                &[
                    (
                        PUBLIC,
                        "The public sees that the petition has no outcome and that 1,000 mUSDC went back to the organizer.",
                    ),
                    (
                        RELAYER_VIEW,
                        "The relayer, like the public, sees that the petition has no outcome and that 1,000 mUSDC went back to the organizer.",
                    ),
                    (
                        ISSUER_VIEW,
                        "The credential issuer, like the public, sees that the petition has no outcome and that 1,000 mUSDC went back to the organizer.",
                    ),
                ],
            ),
            roles: BTreeMap::new(),
            artifacts: vec![tx],
            observations: Views {
                public: row(),
                relayer: row(),
                issuer: row(),
            }
            .into_map(),
            wallets: BTreeMap::new(),
        })
        .await;
    }

    /// Checks the trace as a consumer would. Under `--features trace` it then writes it;
    /// otherwise it fails if the words differ from the committed trace, which is then
    /// stale.
    pub fn finish(mut self) {
        self.chapter();
        assert_terms_used(&self.recorder);
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("traces")
            .join(format!("{}.jsonl", self.scenario));
        if !cfg!(feature = "trace") {
            self.recorder.check(open).expect("the trace checks");
            assert_same_words(&self.recorder, &path);
            return;
        }
        assert!(!self.mock_verifier, "traces/ takes real verifiers only");
        self.recorder
            .finish(&path, open)
            .expect("the trace checks and writes");
    }

    /// Opening and signing make the first chapter; every later flow step, the second.
    fn chapter(&mut self) {
        let flow: Vec<(usize, bool)> = self
            .recorder
            .steps()
            .iter()
            .enumerate()
            .filter(|(_, step)| step.phase == Phase::Flow)
            .map(|(i, step)| (i, matches!(step.action.as_ref(), "register" | "sign")))
            .collect();
        let pick = |open: bool| {
            flow.iter()
                .filter(|(_, o)| *o == open)
                .map(|(i, _)| *i)
                .collect()
        };
        self.recorder.header_mut().chapters = self
            .chapters
            .iter()
            .zip([pick(true), pick(false)])
            .map(|(copy, steps)| Chapter {
                id: copy.id.into(),
                title: copy.title.into(),
                preview: copy.preview.into(),
                recap: copy.recap.into(),
                steps,
            })
            .collect();
    }

    async fn push(&mut self, mut step: Step<'static>) {
        self.calldata(&mut step.artifacts).await;
        step.wallets = self.wallets().await;
        self.recorder.push(step);
    }

    fn confirmed(
        &mut self,
        receipt: &TransactionReceipt,
        method: &'static str,
    ) -> Artifact<'static> {
        assert!(receipt.status(), "{method} reverted");
        Artifact::Tx(Tx {
            id: self.recorder.next_id(),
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

    /// Each confirmed transaction's calldata, which a verified proof must sit in.
    async fn calldata(&self, artifacts: &mut [Artifact<'static>]) {
        for artifact in artifacts {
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
    }

    /// Accounts hold public mUSDC; signers and the issuer hold nothing in this run.
    async fn wallets(&self) -> BTreeMap<Str<'static>, Vec<Balance<'static>>> {
        let token = IMockERC20::new(self.token, &self.provider);
        let mut wallets = BTreeMap::new();
        for (account, address) in ACCOUNTS.iter().zip(self.accounts) {
            let amount = token.balanceOf(address).call().await.expect("balanceOf");
            wallets.insert(
                account.id.into(),
                vec![Balance {
                    asset: ASSET.into(),
                    kind: BalanceKind::Public,
                    amount: amount.to_string().into(),
                    notes: Vec::new(),
                }],
            );
        }
        for persona in SIGNERS.into_iter().chain([ISSUER]) {
            wallets.insert(persona.into(), Vec::new());
        }
        wallets
    }
}

/// The run has no notes, so nothing opens.
pub fn open(_: &NoteDomain<'_>, _: &Key<'_>, _: &Sealed<'_>) -> Option<Vec<u8>> {
    None
}

fn cell(level: Level, why: impl Into<Str<'static>>, evidence: &[u32]) -> Cell<'static> {
    Cell {
        level,
        why: why.into(),
        evidence: match level {
            Level::NotApplicable => Vec::new(),
            _ => evidence.to_vec(),
        },
    }
}

fn na(why: &'static str) -> Cell<'static> {
    cell(Level::NotApplicable, why, &[])
}

/// A step's copy for a reader who does not know the protocol (SPEC Section 5.7).
fn plain(
    title: &str,
    body: &str,
    label: &str,
    command: Option<&str>,
    sees: &[(&str, &str)],
) -> Option<Plain<'static>> {
    Some(Plain {
        title: title.to_string().into(),
        body: body.to_string().into(),
        label: Some(label.to_string().into()),
        command: command.map(|c| c.to_string().into()),
        sees: sees
            .iter()
            .map(|(observer, sentence)| {
                (observer.to_string().into(), sentence.to_string().into())
            })
            .collect(),
    })
}

/// Bytes the trace must own, because their source does not outlive the recorder.
fn owned(bytes: &[u8]) -> Hex<'static> {
    bytes.to_vec().into()
}

fn hex(bytes: &[u8]) -> String {
    Hex::from(bytes).to_string()
}

fn fr(value: &Fr) -> Hex<'static> {
    owned(&fr_to_be_bytes(value))
}

/// A small integer as a 32-byte big-endian public input.
fn word(value: u64) -> Bytes32 {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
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
    words.extend(header.chapters.iter().map(|c| {
        format!(
            "{} {}: {} {} {:?}",
            c.id, c.title, c.preview, c.recap, c.steps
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

/// Fails when the header declares a term that no plain copy in this trace uses.
fn assert_terms_used(recorder: &Recorder<'_>) {
    let header = recorder.header();
    let mut copy = format!("{} {}", header.title, header.summary);
    for plain in recorder.steps().iter().filter_map(|s| s.plain.as_ref()) {
        copy.push_str(&format!(" {} {}", plain.title, plain.body));
        for sentence in plain.sees.values() {
            copy.push_str(&format!(" {sentence}"));
        }
    }
    let copy = copy.to_lowercase();
    for term in &header.terms {
        assert!(
            copy.contains(&term.term.to_string()),
            "the plain copy does not use the declared term {}",
            term.term
        );
    }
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

/// The receipt's logs, decoded for the events a demo shows.
fn events(receipt: &TransactionReceipt) -> Vec<Event<'static>> {
    let b = |v: alloy::primitives::FixedBytes<32>| hex(v.as_slice());
    let a = |v: AlloyAddress| hex(v.as_slice());
    receipt
        .logs()
        .iter()
        .filter_map(|log| {
            let (name, args): (&'static str, Vec<(&'static str, String)>) = if let Ok(e) =
                log.log_decode::<IPetitionRegistry::PetitionRegistered>()
            {
                let e = e.inner.data;
                (
                    "PetitionRegistered",
                    vec![
                        ("petitionId", b(e.petitionId)),
                        ("slot", e.slot.to_string()),
                        ("rRoot", b(e.rRoot)),
                        ("predicateHash", b(e.predicateHash)),
                        ("classSet", format!("{:?}", e.classSet)),
                        ("classThresholds", format!("{:?}", e.classThresholds)),
                        ("classIndex", e.classIndex.to_string()),
                        ("closeAtBlock", e.closeAtBlock.to_string()),
                        ("bounty", e.bounty.to_string()),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IPetitionRegistry::BatchPublished>() {
                let e = e.inner.data;
                (
                    "BatchPublished",
                    vec![
                        ("petitionId", b(e.petitionId)),
                        ("batchIndex", e.batchIndex.to_string()),
                        ("batchVersionedHash", b(e.batchVersionedHash)),
                        ("newRunningRoot", b(e.newRunningRoot)),
                        ("newIdentityTagSetRoot", b(e.newIdentityTagSetRoot)),
                        ("newLeafCount", e.newLeafCount.to_string()),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IPetitionRegistry::PetitionResolved>()
            {
                let e = e.inner.data;
                (
                    "PetitionResolved",
                    vec![
                        ("petitionId", b(e.petitionId)),
                        ("b", e.b.to_string()),
                        ("bPerClass", format!("{:?}", e.bPerClass)),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IPetitionRegistry::BountyPaid>() {
                let e = e.inner.data;
                (
                    "BountyPaid",
                    vec![
                        ("petitionId", b(e.petitionId)),
                        ("recipient", a(e.recipient)),
                        ("amount", e.amount.to_string()),
                    ],
                )
            } else if let Ok(e) = log.log_decode::<IRegistryClose::PetitionUnresolved>() {
                (
                    "PetitionUnresolved",
                    vec![("petitionId", b(e.inner.data.petitionId))],
                )
            } else if let Ok(e) = log.log_decode::<IRegistryClose::BountyRefunded>() {
                let e = e.inner.data;
                (
                    "BountyRefunded",
                    vec![
                        ("petitionId", b(e.petitionId)),
                        ("recipient", a(e.recipient)),
                        ("amount", e.amount.to_string()),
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

fn header(
    scenario: Scenario,
    token: AlloyAddress,
    accounts: &Accounts,
    mock_verifier: bool,
) -> Header<'static> {
    let account_personas =
        ACCOUNTS
            .iter()
            .zip(accounts.addresses())
            .map(|(account, address)| Persona {
                id: account.id.into(),
                label: account.label.into(),
                role: account.role.into(),
                address: Some(owned(address.as_slice())),
                owner_pubkey: None,
                keys: Vec::new(),
            });
    let signer_personas = SIGNERS.iter().enumerate().map(|(i, id)| Persona {
        id: (*id).into(),
        label: format!("Signer {}", i + 1).into(),
        role: format!(
            "enrolled signer in class {}; never sends a transaction",
            CLASSES[i / 3]
        )
        .into(),
        address: None,
        owner_pubkey: None,
        keys: Vec::new(),
    });
    let issuer = Persona {
        id: ISSUER.into(),
        label: ISSUER_LABEL.into(),
        role: "the ResilientIdentity credential layer, which keeps the tree of attr_hash leaves under root R".into(),
        address: None,
        owner_pubkey: None,
        keys: Vec::new(),
    };
    let named = |id: &str, names: Vec<String>| CircuitDef {
        id: id.to_string().into(),
        public_inputs: names.into_iter().map(Str::from).collect(),
    };
    let fixed =
        |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
    let array =
        |name: &'static str, len: usize| (0..len).map(move |i| format!("{name}[{i}]"));
    Header {
        schema: trace_recorder::SCHEMA_VERSION,
        poc: "pocs/civic-participation/resilient-civic-participation".into(),
        scenario: scenario.name.into(),
        title: scenario.title.into(),
        summary: scenario.summary.into(),
        simplifications: [
            "The credential issuer is an in-memory tree inside the test process. It stands in for the ResilientIdentity credential layer and adds every fingerprint it receives without checking it, so each signer's attributes are self-declared. Its root is created moments before the petition, where the spec asks for a root published at least 30 days earlier.",
            "Signers hand their signatures to the relayer inside the test process. The spec assumes an anonymous network, such as Tor, between them.",
            "All six enrolled people sign, so the credential issuer can tell that each of them took part. A real petition has far more eligible people than signers.",
            "The batch proof covers exactly 6 signatures, where the spec allows up to 100, and the relayer proves one batch.",
            "Each signer's forward-secure chain holds 32 slots instead of the spec's 2^24.",
            "The petition identifier drops the top byte of its keccak256 hash so that it fits the proof system's field.",
            "The run registers one petition, so it does not show that signatures stay unlinkable across petitions.",
            "No one files a dispute. A dispute needs a faulty batch, which only a mock verifier would accept, so the dispute path has no real-proof trace.",
            "The organizer's account also deploys the contracts and mints the bounty token.",
            "The chain is a local Anvil node, and the run mines the blocks it waits for at once instead of waiting for them.",
        ]
        .into_iter()
        .chain(scenario.simplifications.iter().copied())
        .map(Str::from)
        .collect(),
        mock_proofs: mock_verifier,
        source: scenario.source.into(),
        map: MapRefs {
            use_case: "resilient-civic-participation".into(),
            approach: "approach-civic-participation".into(),
            patterns: [
                "pattern-blob-anchored-state-with-dispute",
                "pattern-forward-secure-pseudorandom-tree",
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
            address: owned(token.as_slice()),
        }],
        personas: account_personas
            .chain(signer_personas)
            .chain([issuer])
            .collect(),
        observers: [
            (PUBLIC, ObserverRole::Public, "The public"),
            (RELAYER_VIEW, ObserverRole::Operator, "Relayer"),
            (ISSUER_VIEW, ObserverRole::Issuer, ISSUER_LABEL),
        ]
        .map(|(id, role, label)| Observer {
            id: id.into(),
            role,
            label: label.into(),
        })
        .into(),
        fields: [
            ("signer", "Who signed"),
            ("class", "Signer's class"),
            ("attributes", "Other credential attributes"),
            ("tally", "Count and outcome per class"),
            ("linkage", "Link across petitions"),
            ("amount", "Bounty amount"),
            ("asset", "Bounty token"),
        ]
        .map(|(id, label)| Field {
            id: id.into(),
            label: label.into(),
        })
        .into(),
        actions: [
            ("fund", "Fund the bounty"),
            ("register", "Register a petition"),
            ("sign", "Sign a petition"),
            ("resolve", "Resolve a petition"),
            ("mark-unresolved", "Mark a petition unresolved"),
        ]
        .map(|(id, label)| ActionDef {
            id: id.into(),
            label: label.into(),
        })
        .into(),
        circuits: vec![
            named(
                "signer",
                fixed(&[
                    "r_root",
                    "petition_id",
                    "predicate_hash",
                    "class_index",
                    "class_tag",
                    "slot",
                    "nullifier",
                    "identity_tag",
                ]),
            ),
            named(
                "batch",
                fixed(&[
                    "petition_id",
                    "r_root",
                    "predicate_hash",
                    "class_index",
                    "slot",
                    "batch_size",
                    "prior_running_root",
                    "new_running_root",
                    "prior_identity_tag_set_root",
                    "new_identity_tag_set_root",
                    "prior_leaf_count",
                    "new_leaf_count",
                    "batch_versioned_hash",
                ])
                .into_iter()
                .chain(array("bls_fields", KZG_OPENING_COUNT))
                .chain(["signer_vk_hash".to_string()])
                .collect(),
            ),
            named(
                "resolution",
                fixed(&["predicate_hash", "r_root", "running_root", "leaf_count"])
                    .into_iter()
                    .chain(array("class_set", RESOLUTION_CLASS_MAX))
                    .chain(["class_set_len".to_string()])
                    .chain(array("class_thresholds", RESOLUTION_CLASS_MAX))
                    .chain(["b".to_string()])
                    .chain(array("b_per_class", RESOLUTION_CLASS_MAX))
                    .chain(["class_index".to_string()])
                    .collect(),
            ),
        ],
        note_domains: Vec::new(),
        note_layouts: Vec::new(),
        terms: scenario
            .terms
            .iter()
            .map(|name| {
                let (term, means) = TERMS
                    .iter()
                    .find(|(term, _)| term == name)
                    .unwrap_or_else(|| panic!("{name} is a declared term"));
                Term {
                    term: (*term).into(),
                    means: (*means).into(),
                }
            })
            .collect(),
        chapters: Vec::new(),
    }
}

/// Every protocol word a scenario's plain copy may use, with its plain meaning.
const TERMS: [(&str, &str); 7] = [
    (
        "class",
        "The group a signer is counted in, such as a country. Each signature shows its class, so the petition can count each group separately.",
    ),
    (
        "credential issuer",
        "The service that keeps the list of enrolled credentials that signers prove membership of.",
    ),
    (
        "relayer",
        "A service that collects signatures and posts them to the chain together, so signers never use an account of their own.",
    ),
    (
        "proof",
        "A short piece of data that shows a statement is true without revealing the facts behind it.",
    ),
    (
        "blob",
        "A data attachment to an Ethereum transaction. The network keeps it for about 18 days, and anyone can read it in that time.",
    ),
    (
        "petition contract",
        "The program on Ethereum that holds the petition's rules, its signature records and the bounty.",
    ),
    (
        "dispute window",
        "The two weeks between the close of signing and settlement, set aside for challenges to a posted batch of signatures.",
    ),
];
