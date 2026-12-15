//! Demo traces in `crates/trace-recorder/SPEC.md` form. `Stage` calls one method here
//! per protocol act; each builds that step's artifacts, cells and copy, and `Stage`
//! adds the calldata and the wallets. Every run checks its trace, and fails if the
//! words differ from the committed one; only `--features trace` writes it.

use std::collections::BTreeMap;

use alloy::{
    consensus::Transaction as _,
    primitives::{Address, B256, U256},
    providers::{DynProvider, Provider},
    rpc::types::TransactionReceipt,
    sol,
};
use serde_json::json;
pub use trace_recorder::Phase;
use trace_recorder::{
    ActionDef, Artifact, Asset, Balance, BalanceKind, Cell, Chain, CircuitDef, Event, Field,
    Header, Hex, Key, Level, MapRefs, Message, NoteDomain, Observer, ObserverRole, Persona, Plain,
    Proof, Recorder, Sealed, State, Step, Str, Term, Tx, TxOutcome,
};

use super::{
    project_root, Caveat, Contracts, ProofMode, Receipt, Scenario, Who, ALICE_DEPOSIT,
    AUDITOR_PUBKEY, MTK,
};

const CHAIN_ID: u64 = 31337;
const ASSET: &str = "mtk";
const PUBLIC: &str = "public";
const OPERATOR: &str = "operator";
const AUDITOR: &str = "auditor";

const FIELDS: [(&str, &str); 7] = [
    ("sender", "Sender"),
    ("recipient", "Recipient"),
    ("amount", "Amount"),
    ("asset", "Asset"),
    ("balance", "Account balances"),
    ("linkage", "Linkage"),
    ("policy_state", "Policy state"),
];

const SIMPLIFICATIONS: [&str; 8] = [
    "One process plays every party: it holds Alice's and Bob's secret keys, builds every proof and keeps the operator's account table. In the spec each user proves with their own key.",
    "The private balances in the wallets come from the operator's account table. Only the operator holds that table, as the spec's data model says; the chain holds only account roots.",
    "No bridge call writes a deposit credit into the account root, so the operator deploys with a starting root that already credits Alice's 12 MTK. The wallets show that balance from her deposit on.",
    "The account tree has depth 4 and holds two accounts, Alice's and Bob's, and Bob's starts empty; the spec uses depth 20. The allowlist holds the same two keys.",
    "Balances are 64-bit integers of base units, so with 18 decimals one account holds at most about 18.4 MTK. The run uses amounts below that.",
    "MockToken (MTK) is a test token that the operator mints.",
    "Each wallet simulates a call and does not broadcast one that reverts.",
    "The chain is a local Anvil node.",
];

/// Protocol words the plain copy keeps. A scenario's header declares those its copy uses.
const TERMS: [(&str, &str); 7] = [
    (
        "private ledger",
        "the operator's off-chain book of account balances; the chain holds only its account root.",
    ),
    (
        "account root",
        "one fingerprint of the whole private ledger, stored on the chain; it changes whenever a balance changes and shows no balance.",
    ),
    (
        "account key",
        "the public identifier of an account in the private ledger; a deposit names it in public.",
    ),
    (
        "allowlist",
        "the operator's list of account keys approved to deposit; the chain stores only its fingerprint.",
    ),
    (
        "proof",
        "a short cryptographic check that a statement about private data is true, which the chain verifies without seeing the data.",
    ),
    (
        "bridge",
        "the contract that holds the deposited tokens and pays them back out.",
    ),
    (
        "operator",
        "the firm that runs the private ledger and submits proofs to the chain.",
    ),
];

sol! {
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event Deposit(address indexed depositor, bytes32 pubkey, uint256 amount);
    event Withdrawal(address indexed recipient, uint256 amount);
    event TransferBatchPosted(bytes32 indexed oldRoot, bytes32 indexed newRoot);
    event Frozen(uint256 timestamp);
    event EscapeWithdrawal(uint256 indexed leafIndex, address indexed recipient, uint64 amount);
    event ForcedWithdrawalRequested(uint256 indexed requestId, address indexed recipient, uint64 amount, uint256 deadline);
    event RootTransition(bytes32 indexed oldRoot, bytes32 indexed newRoot);
    event DisclosureVerified(bytes32 indexed root, uint64 threshold, bytes32 indexed disclosureKeyHash);
}

/// A row of the operator's account table, as the operator state artifact shows it.
pub struct AccountRow {
    pub holder: Who,
    pub pubkey: [u8; 32],
    pub balance: u64,
    pub salt: [u8; 32],
    pub leaf: usize,
}

/// What the deployment step records.
pub struct Deployed {
    pub contracts: Contracts,
    pub account_root: [u8; 32],
    pub allowlist_root: [u8; 32],
    pub image_ids: BTreeMap<&'static str, [u8; 32]>,
    pub accounts: Vec<AccountRow>,
    pub real_verifier: bool,
}

/// A proof as a step records it.
pub struct Proved<'r> {
    pub circuit: &'static str,
    pub receipt: &'r Receipt,
    pub mode: ProofMode,
}

/// A call whose simulation reverted, so it was never broadcast.
pub struct Refusal {
    pub method: &'static str,
    pub revert: String,
}

/// One persona's holdings after a step.
pub struct Wallet {
    pub who: Who,
    pub public: U256,
    /// The operator's table balance; `None` for a party with no ledger account.
    pub private: Option<u64>,
}

/// A step that produced a proof a later step can cite.
pub struct WithProof {
    pub step: Step<'static>,
    pub proof_id: u32,
}

/// The ids a disclosure's on-chain check reuses from its hand-off.
pub struct Handoff {
    proof_id: u32,
    message_id: u32,
    /// Reserved for the verifying transaction, which the proof names before it exists.
    tx_id: u32,
}

/// What one observer learns about one field.
#[derive(Clone)]
struct Seen {
    level: Level,
    why: String,
}

/// What one observer learns about each field of one step.
#[derive(Clone)]
struct Learns {
    sender: Seen,
    recipient: Seen,
    amount: Seen,
    asset: Seen,
    balance: Seen,
    linkage: Seen,
    policy_state: Seen,
}

impl Learns {
    /// The same level and reason for every field.
    fn uniform(level: Level, why: &str) -> Self {
        let seen = || Seen {
            level,
            why: why.to_owned(),
        };
        Self {
            sender: seen(),
            recipient: seen(),
            amount: seen(),
            asset: seen(),
            balance: seen(),
            linkage: seen(),
            policy_state: seen(),
        }
    }

    fn by_field(&self) -> [(&'static str, &Seen); 7] {
        [
            ("sender", &self.sender),
            ("recipient", &self.recipient),
            ("amount", &self.amount),
            ("asset", &self.asset),
            ("balance", &self.balance),
            ("linkage", &self.linkage),
            ("policy_state", &self.policy_state),
        ]
    }
}

/// What one observer learns in a step, and the artifacts that show it.
#[derive(Clone)]
struct View {
    learns: Learns,
    evidence: Vec<u32>,
}

/// Every observer's view of a step. The auditor reads the chain like the public unless
/// the step hands it more.
struct Views {
    public: View,
    operator: View,
    auditor: Option<View>,
}

fn seen(level: Level, why: impl Into<String>) -> Seen {
    Seen {
        level,
        why: why.into(),
    }
}

fn na(why: &str) -> Seen {
    seen(Level::NotApplicable, why)
}

/// The step's copy for a reader who does not know the protocol (SPEC Section 5.7).
fn plain(
    title: String,
    body: String,
    label: &'static str,
    command: Option<String>,
    sees: &[(&'static str, String)],
) -> Option<Plain<'static>> {
    Some(Plain {
        title: title.into(),
        body: body.into(),
        label: Some(label.into()),
        command: command.map(Into::into),
        sees: sees
            .iter()
            .map(|(observer, sentence)| ((*observer).into(), sentence.clone().into()))
            .collect(),
    })
}

fn owned(bytes: &[u8]) -> Hex<'static> {
    bytes.to_vec().into()
}

fn hex_string(bytes: &[u8]) -> String {
    owned(bytes).to_string()
}

/// Whole MTK, the unit every amount in the scenarios uses.
fn mtk(base_units: u64) -> String {
    assert_eq!(base_units % MTK, 0, "the scenarios move whole MTK");
    format!("{} MTK", base_units / MTK)
}

const fn label(who: Who) -> &'static str {
    match who {
        Who::Operator => "Operator",
        Who::Alice => "Alice",
        Who::Bob => "Bob",
        Who::Mallory => "Mallory",
        Who::Auditor => "Auditor",
    }
}

const fn persona_id(who: Who) -> &'static str {
    match who {
        Who::Operator => "operator",
        Who::Alice => "alice",
        Who::Bob => "bob",
        Who::Mallory => "mallory",
        Who::Auditor => "auditor",
    }
}

const fn persona_role(who: Who) -> &'static str {
    match who {
        Who::Operator => {
            "runs the private ledger, deploys the contracts, mints the test token and submits transfer and withdrawal proofs"
        }
        Who::Alice => "account holder",
        Who::Bob => "account holder whose account opens empty",
        Who::Mallory => "outside party with her own account key, not on the allowlist",
        Who::Auditor => "auditor who receives and checks a disclosure proof",
    }
}

/// Why a refused call shows nothing to anyone: the harness wallet does not send it.
fn simulated_refusal(caller: Who, would_publish: &str) -> Learns {
    Learns::uniform(
        Level::Hidden,
        &format!(
            "{}'s wallet simulates the call and does not broadcast it once it reverts, so no observer sees it. A call that reverted on-chain would publish {would_publish}.",
            label(caller)
        ),
    )
}

pub struct Tracer {
    scenario: &'static str,
    title: &'static str,
    summary: &'static str,
    caveats: &'static [Caveat],
    cast: Vec<Who>,
    addresses: BTreeMap<Who, Address>,
    owner_keys: BTreeMap<Who, [u8; 32]>,
    contracts: Contracts,
    mode: ProofMode,
    steps: Vec<Step<'static>>,
    next_id: u32,
}

impl Tracer {
    pub fn new(
        scenario: &Scenario,
        addresses: &BTreeMap<Who, Address>,
        contracts: Contracts,
        mode: ProofMode,
    ) -> Self {
        let cast: Vec<Who> = addresses.keys().copied().collect();
        let owner_keys = cast
            .iter()
            .filter_map(|who| match who {
                Who::Auditor => Some((*who, AUDITOR_PUBKEY)),
                _ => who.account_key().map(|key| (*who, key)),
            })
            .collect();
        Self {
            scenario: env!("CARGO_CRATE_NAME"),
            title: scenario.title,
            summary: scenario.summary,
            caveats: scenario.caveats,
            cast,
            addresses: addresses.clone(),
            owner_keys,
            contracts,
            mode,
            steps: Vec::new(),
            next_id: 0,
        }
    }

    pub fn cast(&self) -> Vec<Who> {
        self.cast.clone()
    }

    pub fn push(&mut self, step: Step<'static>) {
        self.steps.push(step);
    }

    fn id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id
    }

    fn has_auditor(&self) -> bool {
        self.cast.contains(&Who::Auditor)
    }

    fn with_auditor(
        &self,
        mut sees: Vec<(&'static str, String)>,
        auditor: String,
    ) -> Vec<(&'static str, String)> {
        if self.has_auditor() {
            sees.push((AUDITOR, auditor));
        }
        sees
    }

    fn address(&self, who: Who) -> Address {
        self.addresses[&who]
    }

    /// Checks the trace as a consumer would. Under `--features trace` it then writes
    /// it; otherwise it fails if the words differ from the committed trace.
    pub fn finish(self) {
        let path = project_root()
            .join("traces")
            .join(format!("{}.jsonl", self.scenario));
        let header = self.header();
        let mut recorder = Recorder::new(header);
        for step in self.steps {
            recorder.push(step);
        }
        if !cfg!(feature = "trace") {
            recorder.check(open).expect("the trace checks");
            assert_same_words(&recorder, &path);
            return;
        }
        assert_eq!(
            self.mode,
            ProofMode::Groth16,
            "traces/ takes real Groth16 proofs only: build with --release --features groth16,trace and unset RISC0_DEV_MODE"
        );
        recorder
            .finish(&path, open)
            .expect("the trace checks and writes");
    }

    pub fn deploy(&mut self, deployed: &Deployed) -> Step<'static> {
        let state = self.id();
        let table = self.id();
        let c = &deployed.contracts;
        let artifacts = vec![
            Artifact::State(State {
                id: state,
                label: "Deployed contracts".into(),
                data: json!({
                    "verifier": if deployed.real_verifier { "RiscZeroGroth16Verifier" } else { "MockRiscZeroVerifier" },
                    "verifier_address": hex_string(c.verifier.as_slice()),
                    "token": hex_string(c.token.as_slice()),
                    "transfer_verifier": hex_string(c.transfer_verifier.as_slice()),
                    "bridge": hex_string(c.bridge.as_slice()),
                    "disclosure_verifier": hex_string(c.disclosure_verifier.as_slice()),
                    "account_root": hex_string(&deployed.account_root),
                    "allowlist_root": hex_string(&deployed.allowlist_root),
                    "image_ids": deployed
                        .image_ids
                        .iter()
                        .map(|(guest, id)| (guest.to_string(), hex_string(id)))
                        .collect::<BTreeMap<_, _>>(),
                }),
            }),
            operator_table(table, &deployed.accounts),
        ];
        let chain = Learns {
            sender: na("Deployment moves no tokens."),
            recipient: na("Deployment moves no tokens."),
            amount: na("Deployment moves no tokens."),
            asset: seen(
                Level::Visible,
                "ValidiumBridge's constructor names the MockToken contract.",
            ),
            balance: seen(
                Level::Hidden,
                "The constructors take only the 32-byte account root, a SHA-256 Merkle root over salted account commitments.",
            ),
            linkage: na("No account acts in this step."),
            policy_state: seen(
                Level::Hidden,
                "The bridge stores only the allowlist root, which does not list the approved keys.",
            ),
        };
        let operator = Learns {
            balance: seen(
                Level::Visible,
                "The operator built the starting tree from its account table, which credits Alice with 12 MTK and opens Bob's account empty.",
            ),
            policy_state: seen(
                Level::Visible,
                "The operator built the allowlist tree from Alice's and Bob's account keys.",
            ),
            ..chain.clone()
        };
        self.step(
            Who::Operator,
            "deploy",
            Phase::Setup,
            "Operator deploys the RISC Zero verifier, MockToken, TransferVerifier, ValidiumBridge and DisclosureVerifier with the starting account root and allowlist root".into(),
            plain(
                "The operator sets up the private ledger".into(),
                format!(
                    "The operator puts the contracts on the chain with the account root of its private ledger, which already credits Alice for the {} she will deposit. The balances stay with the operator.",
                    mtk(ALICE_DEPOSIT)
                ),
                "Set up",
                None,
                &self.with_auditor(
                    vec![
                        (
                            PUBLIC,
                            "The public sees the contracts and the account root, but no balance or account.".into(),
                        ),
                        (
                            OPERATOR,
                            "The operator knows every starting balance and which account keys are on the allowlist, because it built both.".into(),
                        ),
                    ],
                    "The auditor sees what the public sees: the contracts and the account root, but no balance or account.".into(),
                ),
            ),
            artifacts,
            Views {
                public: View {
                    learns: chain,
                    evidence: vec![state],
                },
                operator: View {
                    learns: operator,
                    evidence: vec![state, table],
                },
                auditor: None,
            },
        )
    }

    pub fn fund(
        &mut self,
        holder: Who,
        amount: u64,
        mint: &TransactionReceipt,
        approve: &TransactionReceipt,
    ) -> Step<'static> {
        let h = label(holder);
        let mint_tx = self.confirmed(mint, "mint");
        let approve_tx = self.confirmed(approve, "approve");
        let evidence = vec![mint_tx.id(), approve_tx.id()];
        let chain = Learns {
            sender: seen(Level::Visible, "The operator's address sends the mint."),
            recipient: seen(
                Level::Visible,
                format!("The ERC-20 Transfer event names {h}'s address."),
            ),
            amount: seen(
                Level::Visible,
                "The ERC-20 Transfer and Approval events carry the amount.",
            ),
            asset: seen(Level::Visible, "The MockToken contract is the call target."),
            balance: na("No ledger balance changes."),
            linkage: na("No ledger account acts."),
            policy_state: na("No policy runs on an ERC-20 call."),
        };
        self.step(
            Who::Operator,
            "fund",
            Phase::Setup,
            format!(
                "Operator mints {} to {h} and {h} approves ValidiumBridge to pull it",
                mtk(amount)
            ),
            plain(
                format!("{h} gets test tokens"),
                format!(
                    "The operator issues {} of the test token to {h}'s public address so there is something to deposit. In production these tokens already exist.",
                    mtk(amount)
                ),
                "Fund",
                None,
                &self.with_auditor(
                    vec![
                        (
                            PUBLIC,
                            format!("The public sees {} minted to {h}'s address and {h}'s approval for the bridge to take it.", mtk(amount)),
                        ),
                        (
                            OPERATOR,
                            "The operator sees the same mint and approval as the public.".into(),
                        ),
                    ],
                    "The auditor sees the same mint and approval as the public.".into(),
                ),
            ),
            vec![mint_tx, approve_tx],
            Views {
                public: View {
                    learns: chain.clone(),
                    evidence: evidence.clone(),
                },
                operator: View {
                    learns: chain,
                    evidence,
                },
                auditor: None,
            },
        )
    }

    pub fn deposit(
        &mut self,
        holder: Who,
        amount: u64,
        phase: Phase,
        proved: &Proved<'_>,
        mined: &TransactionReceipt,
        table: &[AccountRow],
    ) -> WithProof {
        let h = label(holder);
        let a = mtk(amount);
        let proof_id = self.id();
        let tx = self.confirmed(mined, "deposit");
        let tx_id = tx.id();
        let table_id = self.id();
        let chain = Learns {
            sender: seen(
                Level::Visible,
                format!("The deposit is sent from {h}'s address, and the Deposit event names it as depositor."),
            ),
            recipient: seen(
                Level::Visible,
                "The Deposit event publishes the account key the deposit is for.",
            ),
            amount: seen(
                Level::Visible,
                "The amount argument and the Deposit event carry the amount.",
            ),
            asset: seen(Level::Visible, "The bridge holds one token, fixed at deployment."),
            balance: seen(
                Level::Inferable,
                format!("This account key has no earlier deposit and no proof has moved the account root, so a chain reader can take the account's balance to be {a}."),
            ),
            linkage: seen(
                Level::Visible,
                format!("The Deposit event ties {h}'s address to the account key."),
            ),
            policy_state: seen(
                Level::Visible,
                "The bridge verifies the membership proof before it takes the tokens, so a mined deposit shows the key is on the allowlist; the proof hides which leaf it is.",
            ),
        };
        let operator = Learns {
            sender: seen(
                Level::Visible,
                "The operator reads the depositor from the Deposit event.",
            ),
            recipient: seen(
                Level::Visible,
                "The operator matches the account key to its table.",
            ),
            amount: seen(
                Level::Visible,
                "The operator credits this amount in its table.",
            ),
            asset: chain.asset.clone(),
            balance: seen(
                Level::Visible,
                "The operator's table holds the account's balance.",
            ),
            linkage: seen(
                Level::Visible,
                "The operator keeps the depositing address and the account key side by side.",
            ),
            policy_state: seen(Level::Visible, "The operator built the allowlist."),
        };
        let artifacts = vec![
            self.proof(proof_id, proved, Some(tx_id)),
            tx,
            operator_table(table_id, table),
        ];
        let step = self.step(
            holder,
            "deposit",
            phase,
            format!("{h} proves allowlist membership and deposits {a} into ValidiumBridge"),
            plain(
                format!("{h} deposits {a}"),
                format!(
                    "{h} moves {a} from a public address into the private ledger. The bridge first checks a proof that the account key is on the allowlist, and the proof does not show which entry it is."
                ),
                "Deposit",
                (phase == Phase::Flow).then(|| format!("Deposit {a} into the private ledger")),
                &self.with_auditor(
                    vec![
                        (
                            PUBLIC,
                            format!("The public sees {h}'s address deposit {a} and the account key it is for, but not where that account sits in the private ledger. With no earlier deposit to that key, it can take the account's balance to be {a}."),
                        ),
                        (
                            OPERATOR,
                            format!("The operator sees the deposit and credits {a} to {h}'s account, so it knows the full balance and which address paid it in."),
                        ),
                    ],
                    format!("The auditor sees what the public sees: {h}'s address deposit {a} and the account key it is for, but not where that account sits in the private ledger. With no earlier deposit to that key, it can take the account's balance to be {a}."),
                ),
            ),
            artifacts,
            Views {
                public: View {
                    learns: chain,
                    evidence: vec![tx_id],
                },
                operator: View {
                    learns: operator,
                    evidence: vec![tx_id, table_id],
                },
                auditor: None,
            },
        );
        WithProof { step, proof_id }
    }

    pub fn deposit_refused(
        &mut self,
        stranger: Who,
        reused_proof: u32,
        refusal: &Refusal,
    ) -> Step<'static> {
        let s = label(stranger);
        let tx = self.rejected(stranger, self.contracts.bridge, refusal);
        let evidence = vec![tx.id(), reused_proof];
        let learns = simulated_refusal(
            stranger,
            &format!("{s}'s address, her account key, the amount and the copied proof"),
        );
        self.step(
            stranger,
            "reject",
            Phase::Flow,
            format!(
                "ValidiumBridge refuses {s}'s deposit that reuses Alice's membership proof for {s}'s own account key: {}",
                refusal.revert
            ),
            plain(
                "A deposit with a copied approval is refused".into(),
                format!(
                    "{s} copies Alice's allowlist proof and tries to deposit to her own account key, which is not on the allowlist. The proof covers Alice's key only, so the bridge refuses the deposit and no tokens move."
                ),
                "Refused deposit",
                Some("Deposit with Alice's copied proof".into()),
                &[
                    (
                        PUBLIC,
                        "The public sees nothing: the refused deposit is never sent.".into(),
                    ),
                    (
                        OPERATOR,
                        "The operator sees nothing: the refused deposit is never sent.".into(),
                    ),
                ],
            ),
            vec![tx],
            Views {
                public: View {
                    learns: learns.clone(),
                    evidence: evidence.clone(),
                },
                operator: View { learns, evidence },
                auditor: None,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn transfer(
        &mut self,
        from: Who,
        to: Who,
        amount: u64,
        proved: &Proved<'_>,
        execute: &TransactionReceipt,
        mirror: &TransactionReceipt,
        table: &[AccountRow],
    ) -> WithProof {
        let (f, t, a) = (label(from), label(to), mtk(amount));
        let proof_id = self.id();
        let execute_tx = self.confirmed(execute, "executeTransfer");
        let mirror_tx = self.confirmed(mirror, "postTransferBatch");
        let (execute_id, mirror_id) = (execute_tx.id(), mirror_tx.id());
        let table_id = self.id();
        let chain = Learns {
            sender: seen(
                Level::Inferable,
                format!("The journal holds only the old and new account roots and the operator's address sends both calls, but {f}'s is the only deposit in this run, so a chain reader can take {f}'s account as the payer."),
            ),
            recipient: seen(
                Level::Hidden,
                "Nothing on-chain names the payee: the journal holds only the old and new account roots.",
            ),
            amount: seen(
                Level::Hidden,
                "No calldata argument or event carries the amount; the proof hides it.",
            ),
            asset: seen(Level::Visible, "The bridge holds one token, fixed at deployment."),
            balance: seen(
                Level::Hidden,
                "The new root commits to both new balances under fresh salts, so it reveals neither.",
            ),
            linkage: seen(
                Level::Inferable,
                format!("With one deposit in this run, a chain reader can tie this transfer to {f}'s deposit."),
            ),
            policy_state: na("No allowlist or threshold check runs in a transfer."),
        };
        let operator = Learns {
            sender: seen(
                Level::Visible,
                format!("The operator builds the proof inputs from {f}'s account record."),
            ),
            recipient: seen(
                Level::Visible,
                format!("The operator updates {t}'s account record in its table."),
            ),
            amount: seen(
                Level::Visible,
                "The operator moves the amount between the two records.",
            ),
            asset: chain.asset.clone(),
            balance: seen(
                Level::Visible,
                "The operator's table holds both new balances.",
            ),
            linkage: seen(Level::Visible, "The operator's table names both accounts."),
            policy_state: chain.policy_state.clone(),
        };
        let artifacts = vec![
            self.proof(proof_id, proved, Some(execute_id)),
            execute_tx,
            mirror_tx,
            operator_table(table_id, table),
        ];
        let step = self.step(
            from,
            "transfer",
            Phase::Flow,
            format!("{f} pays {t} {a}: the operator posts the transfer proof to TransferVerifier.executeTransfer and mirrors it with ValidiumBridge.postTransferBatch"),
            plain(
                format!("{f} pays {t} {a}"),
                "The operator updates both accounts in the private ledger and posts a proof that the update is valid. The chain receives only the old and new account roots, so it does not learn who paid whom or how much.".into(),
                "Pay",
                Some(format!("Pay {t} {a}")),
                &[
                    (
                        PUBLIC,
                        format!("The public sees that the private ledger changed, but not the payee or the amount. With one deposit in this run, it can guess that {f} paid."),
                    ),
                    (
                        OPERATOR,
                        format!("The operator sees that {f} paid {t} {a} and holds both new balances in its records."),
                    ),
                ],
            ),
            artifacts,
            Views {
                public: View {
                    learns: chain,
                    evidence: vec![execute_id, mirror_id],
                },
                operator: View {
                    learns: operator,
                    evidence: vec![execute_id, table_id],
                },
                auditor: None,
            },
        );
        WithProof { step, proof_id }
    }

    pub fn replay_refused(
        &mut self,
        by: Who,
        replayed_proof: u32,
        refusal: &Refusal,
    ) -> Step<'static> {
        let b = label(by);
        let tx = self.rejected(by, self.contracts.transfer_verifier, refusal);
        let evidence = vec![tx.id(), replayed_proof];
        let learns = simulated_refusal(
            by,
            &format!("{b}'s address and the same roots and seal as the original transfer, which name no payer, payee or amount"),
        );
        self.step(
            by,
            "reject",
            Phase::Flow,
            format!(
                "TransferVerifier refuses {b}'s replay of Alice's transfer proof: {}",
                refusal.revert
            ),
            plain(
                "Replaying the same payment is refused".into(),
                format!(
                    "{b} tries to resubmit the proof of Alice's payment. The account root has already moved past it, so the contract refuses the proof and the payment cannot be applied twice."
                ),
                "Refused replay",
                Some("Resubmit the proof of Alice's payment".into()),
                &[
                    (
                        PUBLIC,
                        "The public sees nothing: the refused replay is never sent.".into(),
                    ),
                    (
                        OPERATOR,
                        "The operator sees nothing: the refused replay is never sent.".into(),
                    ),
                ],
            ),
            vec![tx],
            Views {
                public: View {
                    learns: learns.clone(),
                    evidence: evidence.clone(),
                },
                operator: View { learns, evidence },
                auditor: None,
            },
        )
    }

    pub fn withdraw(
        &mut self,
        holder: Who,
        amount: u64,
        proved: &Proved<'_>,
        mined: &TransactionReceipt,
        table: &[AccountRow],
    ) -> Step<'static> {
        let (h, a, d) = (label(holder), mtk(amount), mtk(ALICE_DEPOSIT));
        let proof_id = self.id();
        let tx = self.confirmed(mined, "withdraw");
        let tx_id = tx.id();
        let table_id = self.id();
        let chain = Learns {
            sender: seen(
                Level::Inferable,
                "The journal carries no account key and the operator's address sends the call, but the payout goes to the address that made the only deposit in this run, so a chain reader can take that account as the payer.",
            ),
            recipient: seen(
                Level::Visible,
                format!("The recipient argument and the Withdrawal event name {h}'s address."),
            ),
            amount: seen(
                Level::Visible,
                "The amount argument and the Withdrawal event carry the amount.",
            ),
            asset: seen(Level::Visible, "The bridge holds one token, fixed at deployment."),
            balance: seen(
                Level::Inferable,
                format!("No transfer has been posted to the bridge in this run, so a chain reader can subtract the {a} payout from the {d} deposit."),
            ),
            linkage: seen(
                Level::Visible,
                "The payout goes to the address that made the deposit.",
            ),
            policy_state: na("No allowlist or threshold check runs in a withdrawal."),
        };
        let operator = Learns {
            sender: seen(
                Level::Visible,
                format!("The operator builds the proof inputs from {h}'s account record."),
            ),
            recipient: chain.recipient.clone(),
            amount: chain.amount.clone(),
            asset: chain.asset.clone(),
            balance: seen(
                Level::Visible,
                "The operator's table holds the new balance.",
            ),
            linkage: seen(
                Level::Visible,
                "The operator's table ties the account to its depositing address.",
            ),
            policy_state: chain.policy_state.clone(),
        };
        let artifacts = vec![
            self.proof(proof_id, proved, Some(tx_id)),
            tx,
            operator_table(table_id, table),
        ];
        self.step(
            holder,
            "withdraw",
            Phase::Flow,
            format!("{h} withdraws {a}: the operator submits the withdrawal proof to ValidiumBridge.withdraw, which pays {h}'s address"),
            plain(
                format!("{h} takes {a} back out"),
                format!(
                    "The bridge pays {a} to {h}'s public address after it checks a proof that the account holds at least that much. The proof lowers the balance in the private ledger without showing it."
                ),
                "Withdraw",
                Some(format!("Withdraw {a} to your address")),
                &[
                    (
                        PUBLIC,
                        format!("The public sees {a} paid to {h}'s address and can tie it to the deposit from that address. With no other activity in this run, it can work out the balance left."),
                    ),
                    (
                        OPERATOR,
                        format!("The operator sees {a} paid to {h}'s address and knows from its records how much the account still holds."),
                    ),
                ],
            ),
            artifacts,
            Views {
                public: View {
                    learns: chain,
                    evidence: vec![tx_id],
                },
                operator: View {
                    learns: operator,
                    evidence: vec![tx_id, table_id],
                },
                auditor: None,
            },
        )
    }

    pub fn forced_request(
        &mut self,
        holder: Who,
        amount: u64,
        proved: &Proved<'_>,
        mined: &TransactionReceipt,
        table: &[AccountRow],
    ) -> Step<'static> {
        let (h, a, d) = (label(holder), mtk(amount), mtk(ALICE_DEPOSIT));
        let proof_id = self.id();
        let tx = self.confirmed(mined, "requestForcedWithdrawal");
        let tx_id = tx.id();
        let table_id = self.id();
        let chain = Learns {
            sender: seen(
                Level::Visible,
                format!("{h}'s own address sends the request, and it is the address that made the deposit."),
            ),
            recipient: seen(
                Level::Visible,
                "The recipient argument and the ForcedWithdrawalRequested event name the address to pay.",
            ),
            amount: seen(
                Level::Visible,
                "The amount argument and the ForcedWithdrawalRequested event carry the amount.",
            ),
            asset: seen(Level::Visible, "The bridge holds one token, fixed at deployment."),
            balance: seen(
                Level::Inferable,
                format!("No transfer has been posted to the bridge in this run, so a chain reader can take the account's balance to be the {d} deposit."),
            ),
            linkage: seen(
                Level::Visible,
                "The request comes from the address that made the deposit.",
            ),
            policy_state: seen(
                Level::Visible,
                "The ForcedWithdrawalRequested event carries the deadline by which the operator must pay.",
            ),
        };
        let operator = Learns {
            balance: seen(
                Level::Visible,
                "The operator's table holds the account's balance.",
            ),
            ..chain.clone()
        };
        let artifacts = vec![
            self.proof(proof_id, proved, Some(tx_id)),
            tx,
            operator_table(table_id, table),
        ];
        self.step(
            holder,
            "force_withdraw",
            Phase::Flow,
            format!("{h} submits a forced withdrawal of {a} with the withdrawal proof to ValidiumBridge.requestForcedWithdrawal"),
            plain(
                format!("{h} asks the bridge directly for {a}"),
                format!(
                    "{h} sends a withdrawal proof to the bridge without the operator. The bridge checks it, records the request and gives the operator one day to pay it."
                ),
                "Request",
                Some(format!("Ask the bridge for {a}")),
                &[
                    (
                        PUBLIC,
                        format!("The public sees {h}'s address ask for {a} to be paid to it."),
                    ),
                    (
                        OPERATOR,
                        format!("The operator sees {h}'s address ask for {a} and the one-day deadline to pay it, and knows the account's balance from its records."),
                    ),
                ],
            ),
            artifacts,
            Views {
                public: View {
                    learns: chain,
                    evidence: vec![tx_id],
                },
                operator: View {
                    learns: operator,
                    evidence: vec![tx_id, table_id],
                },
                auditor: None,
            },
        )
    }

    /// `holder` hands the auditor a disclosure proof off-chain.
    pub fn disclosure_handoff(
        &mut self,
        holder: Who,
        threshold: u64,
        proved: &Proved<'_>,
    ) -> (Step<'static>, Handoff) {
        let (h, th) = (label(holder), mtk(threshold));
        let handoff = Handoff {
            proof_id: self.id(),
            message_id: self.id(),
            tx_id: self.id(),
        };
        let journal = &proved.receipt.journal;
        let message = Artifact::Message(Message {
            id: handoff.message_id,
            channel: "direct, off-chain".into(),
            from: persona_id(holder).into(),
            to: persona_id(Who::Auditor).into(),
            body: json!({
                "account_root": hex_string(&journal[0]),
                "threshold": threshold.to_string(),
                "disclosure_key_hash": hex_string(&journal[2]),
                "proof": handoff.proof_id,
            }),
        });
        let off_chain = Learns::uniform(
            Level::Hidden,
            &format!("The proof travels off-chain from {h} to the auditor; nothing reaches the chain in this step."),
        );
        let auditor = Learns {
            sender: seen(
                Level::Visible,
                format!("{h} sends the proof, and the disclosure key hash covers {h}'s account key and the auditor's key."),
            ),
            recipient: seen(
                Level::Visible,
                "The disclosure key hash covers the auditor's key, so the proof is addressed to this auditor.",
            ),
            amount: seen(Level::Visible, "The journal carries the threshold."),
            asset: seen(Level::Visible, "The private ledger holds one token."),
            balance: seen(
                Level::Hidden,
                "The journal carries only the threshold; the proof hides the balance.",
            ),
            linkage: seen(
                Level::Inferable,
                format!("The auditor can hash each account key published in a Deposit event with its own key and match {h}'s to the disclosure key hash."),
            ),
            policy_state: seen(
                Level::Visible,
                "A valid proof shows the balance meets the threshold.",
            ),
        };
        let operator = Learns {
            balance: seen(
                Level::Visible,
                format!("The operator's table holds {h}'s balance."),
            ),
            ..Learns::uniform(
                Level::Hidden,
                &format!("The proof goes from {h} to the auditor without the operator."),
            )
        };
        let artifacts = vec![
            self.proof(handoff.proof_id, proved, Some(handoff.tx_id)),
            message,
        ];
        let step = self.step(
            holder,
            "disclose",
            Phase::Flow,
            format!("{h} proves a balance of at least {th} against the account root and sends the disclosure proof to the auditor"),
            plain(
                format!("{h} shows the auditor a balance of at least {th}"),
                format!(
                    "{h} gives the auditor a proof that the balance is at least {th}. The proof is tied to {h}'s account and to this auditor, and it does not show the balance."
                ),
                "Disclose",
                Some(format!("Send the auditor proof of at least {th}")),
                &[
                    (
                        AUDITOR,
                        format!("The auditor learns that {h}'s balance is at least {th}, but not the balance."),
                    ),
                    (
                        OPERATOR,
                        format!("The operator sees nothing: the proof goes straight to the auditor. It already knows {h}'s balance from its records."),
                    ),
                    (
                        PUBLIC,
                        "The public sees nothing: the proof goes straight to the auditor.".into(),
                    ),
                ],
            ),
            artifacts,
            Views {
                public: View {
                    learns: off_chain,
                    evidence: vec![handoff.message_id],
                },
                operator: View {
                    learns: operator,
                    evidence: vec![handoff.message_id],
                },
                auditor: Some(View {
                    learns: auditor,
                    evidence: vec![handoff.message_id, handoff.proof_id],
                }),
            },
        );
        (step, handoff)
    }

    /// The auditor checks the handed-off proof with `DisclosureVerifier`.
    pub fn disclosure_checked(
        &mut self,
        holder: Who,
        threshold: u64,
        handoff: Handoff,
        mined: &TransactionReceipt,
    ) -> Step<'static> {
        let (h, th) = (label(holder), mtk(threshold));
        let tx = self.confirmed_as(handoff.tx_id, mined, "verifyDisclosure");
        let tx_id = tx.id();
        let hash_test = format!(
            "The calldata names no account, but the bridge holds only {h}'s {d} deposit and no transfer has been posted in this run, so the one account that can meet a {th} threshold is hers.",
            d = mtk(ALICE_DEPOSIT)
        );
        let chain = Learns {
            sender: seen(Level::Inferable, hash_test.clone()),
            recipient: seen(
                Level::Visible,
                "The auditor's address sends the call, and the hash covers the auditor's key.",
            ),
            amount: seen(
                Level::Visible,
                "The threshold argument and the DisclosureVerified event carry the threshold.",
            ),
            asset: seen(Level::Visible, "The private ledger holds one token."),
            balance: seen(
                Level::Hidden,
                "The journal carries only the threshold; the proof hides the balance.",
            ),
            linkage: seen(Level::Inferable, hash_test),
            policy_state: seen(
                Level::Visible,
                "The DisclosureVerified event records that a proof met the threshold at this account root.",
            ),
        };
        let auditor = Learns {
            sender: seen(Level::Visible, format!("{h} handed the auditor this proof.")),
            linkage: seen(
                Level::Inferable,
                format!("The auditor can hash each account key published in a Deposit event with its own key and match {h}'s to the disclosure key hash."),
            ),
            ..chain.clone()
        };
        let in_table = format!(
            "Only {h}'s account in the operator's table holds at least {th}, so the operator can tell the proof is hers."
        );
        let operator = Learns {
            sender: seen(Level::Inferable, in_table.clone()),
            balance: seen(
                Level::Visible,
                format!("The operator's table holds {h}'s balance."),
            ),
            linkage: seen(Level::Inferable, in_table),
            ..chain.clone()
        };
        self.step(
            Who::Auditor,
            "disclose",
            Phase::Flow,
            format!("The auditor verifies {h}'s disclosure proof with DisclosureVerifier.verifyDisclosure"),
            plain(
                "The auditor checks the proof on the chain".into(),
                format!(
                    "The auditor submits the proof to the chain, which checks it against the account root it holds. The record shows that an account met a {th} threshold for this auditor, and names neither the account nor its balance."
                ),
                "Verify",
                Some(format!("Check {h}'s proof on the chain")),
                &[
                    (
                        AUDITOR,
                        format!("The auditor sees the chain accept {h}'s proof of at least {th}, and still does not learn the balance."),
                    ),
                    (
                        OPERATOR,
                        format!("The operator sees that an account met a {th} threshold for this auditor. Only {h}'s account in its records holds that much, so it can tell the proof is hers."),
                    ),
                    (
                        PUBLIC,
                        format!("The public sees that an account met a {th} threshold for this auditor. With one {d} deposit in this run and no posted transfer, it can tell the account is {h}'s.", d = mtk(ALICE_DEPOSIT)),
                    ),
                ],
            ),
            vec![tx],
            Views {
                public: View {
                    learns: chain.clone(),
                    evidence: vec![tx_id],
                },
                operator: View {
                    learns: operator,
                    evidence: vec![tx_id],
                },
                auditor: Some(View {
                    learns: auditor,
                    evidence: vec![tx_id, handoff.message_id],
                }),
            },
        )
    }

    pub fn freeze_after_inactivity(
        &mut self,
        by: Who,
        mined: &TransactionReceipt,
    ) -> Step<'static> {
        let b = label(by);
        self.freeze_step(
            by,
            mined,
            "freeze",
            format!("After seven days with no proof, {b} calls ValidiumBridge.freeze"),
            plain(
                "The bridge freezes after the operator goes quiet".into(),
                "The operator has posted no proof to the bridge for seven days, so anyone may freeze it. A frozen bridge takes no more deposits or proofs, and each account holder can reclaim tokens directly.".into(),
                "Freeze",
                Some("Freeze the bridge".into()),
                &[
                    (PUBLIC, "The public sees that the bridge is frozen.".into()),
                    (OPERATOR, "The operator sees that the bridge is frozen.".into()),
                ],
            ),
        )
    }

    pub fn freeze_on_expired_request(
        &mut self,
        by: Who,
        mined: &TransactionReceipt,
    ) -> Step<'static> {
        let b = label(by);
        self.freeze_step(
            by,
            mined,
            "freezeOnExpiredRequest",
            format!("After the one-day deadline passes unpaid, {b} calls ValidiumBridge.freezeOnExpiredRequest"),
            plain(
                "The bridge freezes when the deadline passes".into(),
                "The operator did not pay the request within a day, so anyone may freeze the bridge. This stops an operator from blocking one customer's exit while it keeps running.".into(),
                "Freeze",
                Some("Freeze the bridge".into()),
                &[
                    (PUBLIC, "The public sees that the bridge is frozen.".into()),
                    (OPERATOR, "The operator sees that the bridge is frozen.".into()),
                ],
            ),
        )
    }

    fn freeze_step(
        &mut self,
        by: Who,
        mined: &TransactionReceipt,
        method: &'static str,
        title: String,
        plain: Option<Plain<'static>>,
    ) -> Step<'static> {
        let tx = self.confirmed(mined, method);
        let tx_id = tx.id();
        let learns = Learns {
            sender: na("No tokens move."),
            recipient: na("No tokens move."),
            amount: na("No tokens move."),
            asset: na("No tokens move."),
            balance: na("No balance changes."),
            linkage: na("No ledger account acts."),
            policy_state: seen(
                Level::Visible,
                "The Frozen event records that the bridge is frozen.",
            ),
        };
        self.step(
            by,
            "freeze",
            Phase::Flow,
            title,
            plain,
            vec![tx],
            Views {
                public: View {
                    learns: learns.clone(),
                    evidence: vec![tx_id],
                },
                operator: View {
                    learns,
                    evidence: vec![tx_id],
                },
                auditor: None,
            },
        )
    }

    pub fn escape(
        &mut self,
        holder: Who,
        balance: u64,
        mined: &TransactionReceipt,
        table: &[AccountRow],
    ) -> Step<'static> {
        let (h, a) = (label(holder), mtk(balance));
        let tx = self.confirmed(mined, "escapeWithdraw");
        let tx_id = tx.id();
        let table_id = self.id();
        let chain = Learns {
            sender: seen(
                Level::Visible,
                format!("The pubkey argument reveals {h}'s account key, and {h}'s address sends the call."),
            ),
            recipient: seen(
                Level::Visible,
                "The EscapeWithdrawal event names the address paid, which must be the address that made the deposit.",
            ),
            amount: seen(
                Level::Visible,
                "The balance argument and the EscapeWithdrawal event carry the amount.",
            ),
            asset: seen(Level::Visible, "The bridge holds one token, fixed at deployment."),
            balance: seen(
                Level::Visible,
                "The balance and salt arguments reveal the full account record.",
            ),
            linkage: seen(
                Level::Visible,
                format!("The account key matches the one in {h}'s Deposit event."),
            ),
            policy_state: na("No allowlist or threshold check runs in an escape."),
        };
        let operator = Learns {
            balance: seen(
                Level::Visible,
                "The operator's table holds the account's balance.",
            ),
            ..chain.clone()
        };
        self.step(
            holder,
            "escape",
            Phase::Flow,
            format!("{h} escapes with {a} by revealing the account key, balance, salt and Merkle path to ValidiumBridge.escapeWithdraw"),
            plain(
                format!("{h} reclaims {a}"),
                format!(
                    "{h} shows the bridge the account record, which the bridge checks against the last account root before it pays {a}. {h} gives up privacy for this account to get the tokens back without the operator."
                ),
                "Reclaim",
                Some(format!("Reclaim {a} from the bridge")),
                &[
                    (
                        PUBLIC,
                        format!("The public sees {h}'s account key, the full balance of {a} and the address paid."),
                    ),
                    (
                        OPERATOR,
                        format!("The operator sees {h}'s account key, the full balance of {a} and the address paid, which match its own records."),
                    ),
                ],
            ),
            vec![tx, operator_table(table_id, table)],
            Views {
                public: View {
                    learns: chain,
                    evidence: vec![tx_id],
                },
                operator: View {
                    learns: operator,
                    evidence: vec![tx_id, table_id],
                },
                auditor: None,
            },
        )
    }

    pub fn escape_refused(&mut self, caller: Who, holder: Who, refusal: &Refusal) -> Step<'static> {
        let (c, h) = (label(caller), label(holder));
        let tx = self.rejected(caller, self.contracts.bridge, refusal);
        let evidence = vec![tx.id()];
        let learns = simulated_refusal(
            caller,
            &format!("{h}'s account key, balance, salt and Merkle path, as {h}'s own claim does"),
        );
        self.step(
            caller,
            "reject",
            Phase::Flow,
            format!(
                "ValidiumBridge refuses {c}'s copy of {h}'s escapeWithdraw claim: {}",
                refusal.revert
            ),
            plain(
                "A copied recovery claim is refused".into(),
                format!(
                    "{c} tries to submit a copy of {h}'s claim from her own address. The bridge pays a claim only to the address that made the account's deposit, so it refuses {c} and no tokens move."
                ),
                "Refused claim",
                Some(format!("Submit a copy of {h}'s claim")),
                &[
                    (
                        PUBLIC,
                        "The public sees nothing: the refused claim is never sent.".into(),
                    ),
                    (
                        OPERATOR,
                        "The operator sees nothing: the refused claim is never sent.".into(),
                    ),
                ],
            ),
            vec![tx],
            Views {
                public: View {
                    learns: learns.clone(),
                    evidence: evidence.clone(),
                },
                operator: View { learns, evidence },
                auditor: None,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn step(
        &self,
        actor: Who,
        action: &'static str,
        phase: Phase,
        title: String,
        plain: Option<Plain<'static>>,
        artifacts: Vec<Artifact<'static>>,
        views: Views,
    ) -> Step<'static> {
        let auditor = views.auditor.unwrap_or_else(|| views.public.clone());
        let mut observations = BTreeMap::from([(PUBLIC, views.public), (OPERATOR, views.operator)]);
        if self.has_auditor() {
            observations.insert(AUDITOR, auditor);
        }
        let roles = if self.has_auditor() {
            BTreeMap::from([(AUDITOR.into(), persona_id(Who::Auditor).into())])
        } else {
            BTreeMap::new()
        };
        let roles = {
            let mut roles = roles;
            roles.insert(OPERATOR.into(), persona_id(Who::Operator).into());
            roles
        };
        Step {
            actor: persona_id(actor).into(),
            action: action.into(),
            title: title.into(),
            phase,
            plain,
            roles,
            artifacts,
            observations: observations
                .into_iter()
                .map(|(observer, view)| (observer.into(), row(&view)))
                .collect(),
            wallets: BTreeMap::new(),
        }
    }

    fn proof(&self, id: u32, proved: &Proved<'_>, verified_by: Option<u32>) -> Artifact<'static> {
        Artifact::Proof(Proof {
            id,
            system: match proved.mode {
                ProofMode::Groth16 => "risc0-groth16",
                ProofMode::MockVerifier | ProofMode::NoGuests => "mock",
            }
            .into(),
            circuit: proved.circuit.into(),
            public_inputs: proved.receipt.journal.iter().map(|f| owned(f)).collect(),
            bytes: owned(&proved.receipt.seal),
            precomputed: false,
            verified_by,
        })
    }

    fn confirmed(
        &mut self,
        receipt: &TransactionReceipt,
        method: &'static str,
    ) -> Artifact<'static> {
        let id = self.id();
        self.confirmed_as(id, receipt, method)
    }

    fn confirmed_as(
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

    fn rejected(&mut self, caller: Who, to: Address, refusal: &Refusal) -> Artifact<'static> {
        Artifact::Tx(Tx {
            id: self.id(),
            chain_id: CHAIN_ID,
            from: owned(self.address(caller).as_slice()),
            to: owned(to.as_slice()),
            method: refusal.method.into(),
            outcome: TxOutcome::Rejected {
                revert: refusal.revert.clone().into(),
            },
            events: Vec::new(),
            input: None,
        })
    }

    pub fn wallets(&self, wallets: &[Wallet]) -> BTreeMap<Str<'static>, Vec<Balance<'static>>> {
        wallets
            .iter()
            .map(|w| {
                let public = Balance {
                    asset: ASSET.into(),
                    kind: BalanceKind::Public,
                    amount: w.public.to_string().into(),
                    notes: Vec::new(),
                };
                let private = w.private.map(|amount| Balance {
                    asset: ASSET.into(),
                    kind: BalanceKind::Confidential,
                    amount: amount.to_string().into(),
                    notes: Vec::new(),
                });
                (
                    persona_id(w.who).into(),
                    std::iter::once(public).chain(private).collect(),
                )
            })
            .collect()
    }

    fn header(&self) -> Header<'static> {
        let copy = self.plain_copy();
        let mut simplifications: Vec<Str<'static>> =
            SIMPLIFICATIONS.iter().map(|s| (*s).into()).collect();
        simplifications.extend(self.caveats.iter().map(|caveat| {
            match caveat {
                Caveat::ClockWarp => {
                    "The run moves the Anvil clock forward past the bridge's timeout instead of waiting."
                }
                Caveat::TwoRoots => {
                    "TransferVerifier and ValidiumBridge keep separate account roots, so the operator posts each transfer proof to both."
                }
                Caveat::DisclosureRootFixed => {
                    "DisclosureVerifier stores the account root once, at deployment, so the run discloses against the starting root."
                }
            }
            .into()
        }));
        let mut observers = vec![
            Observer {
                id: PUBLIC.into(),
                role: ObserverRole::Public,
                label: "The public".into(),
            },
            Observer {
                id: OPERATOR.into(),
                role: ObserverRole::Operator,
                label: "The operator".into(),
            },
        ];
        if self.has_auditor() {
            observers.push(Observer {
                id: AUDITOR.into(),
                role: ObserverRole::Regulator,
                label: "The auditor".into(),
            });
        }
        Header {
            schema: trace_recorder::SCHEMA_VERSION,
            poc: "pocs/diy-validium".into(),
            scenario: self.scenario.into(),
            title: self.title.into(),
            summary: self.summary.into(),
            simplifications,
            mock_proofs: self.mode != ProofMode::Groth16,
            source: format!("host/tests/{}.rs", self.scenario).into(),
            map: MapRefs {
                use_case: "private-payments".into(),
                approach: "approach-private-payments".into(),
                patterns: vec![
                    "pattern-verifiable-attestation".into(),
                    "pattern-regulatory-disclosure-keys-proofs".into(),
                ],
            },
            chains: vec![Chain {
                chain_id: CHAIN_ID,
                name: "Anvil (local)".into(),
            }],
            contracts: Vec::new(),
            assets: vec![Asset {
                id: ASSET.into(),
                symbol: "MTK".into(),
                decimals: 18,
                chain_id: CHAIN_ID,
                address: owned(self.contracts.token.as_slice()),
            }],
            personas: self
                .cast
                .iter()
                .map(|who| Persona {
                    id: persona_id(*who).into(),
                    label: label(*who).into(),
                    role: persona_role(*who).into(),
                    address: Some(owned(self.address(*who).as_slice())),
                    owner_pubkey: self.owner_keys.get(who).map(|key| owned(key)),
                    keys: Vec::new(),
                })
                .collect(),
            observers,
            fields: FIELDS
                .iter()
                .map(|(id, label)| Field {
                    id: (*id).into(),
                    label: (*label).into(),
                })
                .collect(),
            actions: [
                ("deploy", "Deploy the contracts"),
                ("fund", "Mint and approve test tokens"),
                ("freeze", "Freeze the bridge"),
                ("escape", "Reclaim tokens from a frozen bridge"),
                ("force_withdraw", "Request a forced withdrawal"),
            ]
            .into_iter()
            .map(|(id, label)| ActionDef {
                id: id.into(),
                label: label.into(),
            })
            .collect(),
            circuits: [
                ("membership", &["allowlist_root", "pubkey"][..]),
                ("transfer", &["old_root", "new_root"][..]),
                (
                    "withdrawal",
                    &["old_root", "new_root", "amount", "recipient"][..],
                ),
                (
                    "disclosure",
                    &["merkle_root", "threshold", "disclosure_key_hash"][..],
                ),
            ]
            .into_iter()
            .map(|(id, inputs)| CircuitDef {
                id: id.into(),
                public_inputs: inputs.iter().map(|name| (*name).into()).collect(),
            })
            .collect(),
            note_domains: Vec::new(),
            note_layouts: Vec::new(),
            terms: TERMS
                .iter()
                .filter(|(term, _)| copy.contains(term))
                .map(|(term, means)| Term {
                    term: (*term).into(),
                    means: (*means).into(),
                })
                .collect(),
            chapters: Vec::new(),
        }
    }

    /// Every plain string, lowercased, for picking the terms the copy uses.
    fn plain_copy(&self) -> String {
        let mut copy = format!("{} {}", self.title, self.summary);
        for plain in self.steps.iter().filter_map(|s| s.plain.as_ref()) {
            copy.push_str(&format!(" {} {}", plain.title, plain.body));
            for sentence in plain.sees.values() {
                copy.push_str(&format!(" {sentence}"));
            }
        }
        copy.to_lowercase()
    }
}

/// The operator's account table, which only the operator holds.
fn operator_table(id: u32, rows: &[AccountRow]) -> Artifact<'static> {
    Artifact::State(State {
        id,
        label: "Operator's account table".into(),
        data: json!(rows
            .iter()
            .map(|row| json!({
                "holder": persona_id(row.holder),
                "pubkey": hex_string(&row.pubkey),
                "balance": row.balance.to_string(),
                "salt": hex_string(&row.salt),
                "leaf_index": row.leaf,
            }))
            .collect::<Vec<_>>()),
    })
}

fn row(view: &View) -> BTreeMap<Str<'static>, Cell<'static>> {
    view.learns
        .by_field()
        .into_iter()
        .map(|(field, seen)| {
            let evidence = match seen.level {
                Level::NotApplicable => Vec::new(),
                _ => view.evidence.clone(),
            };
            (
                field.into(),
                Cell {
                    level: seen.level,
                    why: seen.why.clone().into(),
                    evidence,
                },
            )
        })
        .collect()
}

/// Each confirmed transaction's calldata, which a verified proof must sit in.
pub async fn fill_calldata(provider: &DynProvider, artifacts: &mut [Artifact<'static>]) {
    for artifact in artifacts {
        if let Artifact::Tx(Tx {
            outcome: TxOutcome::Confirmed { hash, .. },
            input,
            ..
        }) = artifact
        {
            let tx = provider
                .get_transaction_by_hash(B256::from_slice(hash))
                .await
                .expect("eth_getTransactionByHash")
                .expect("a mined transaction");
            *input = Some(owned(tx.input()));
        }
    }
}

/// The receipt's logs, decoded for the events a reader needs.
fn events(receipt: &TransactionReceipt) -> Vec<Event<'static>> {
    let b = |v: B256| hex_string(v.as_slice());
    let a = |v: Address| hex_string(v.as_slice());
    receipt
        .inner
        .logs()
        .iter()
        .filter_map(|log| {
            let (name, args): (&str, Vec<(&str, String)>) =
                if let Ok(e) = log.log_decode::<Deposit>() {
                    let e = e.inner.data;
                    (
                        "ValidiumBridge.Deposit",
                        vec![
                            ("depositor", a(e.depositor)),
                            ("pubkey", b(e.pubkey)),
                            ("amount", e.amount.to_string()),
                        ],
                    )
                } else if let Ok(e) = log.log_decode::<Withdrawal>() {
                    let e = e.inner.data;
                    (
                        "ValidiumBridge.Withdrawal",
                        vec![
                            ("recipient", a(e.recipient)),
                            ("amount", e.amount.to_string()),
                        ],
                    )
                } else if let Ok(e) = log.log_decode::<TransferBatchPosted>() {
                    let e = e.inner.data;
                    (
                        "ValidiumBridge.TransferBatchPosted",
                        vec![("oldRoot", b(e.oldRoot)), ("newRoot", b(e.newRoot))],
                    )
                } else if let Ok(e) = log.log_decode::<Frozen>() {
                    (
                        "ValidiumBridge.Frozen",
                        vec![("timestamp", e.inner.data.timestamp.to_string())],
                    )
                } else if let Ok(e) = log.log_decode::<EscapeWithdrawal>() {
                    let e = e.inner.data;
                    (
                        "ValidiumBridge.EscapeWithdrawal",
                        vec![
                            ("leafIndex", e.leafIndex.to_string()),
                            ("recipient", a(e.recipient)),
                            ("amount", e.amount.to_string()),
                        ],
                    )
                } else if let Ok(e) = log.log_decode::<ForcedWithdrawalRequested>() {
                    let e = e.inner.data;
                    (
                        "ValidiumBridge.ForcedWithdrawalRequested",
                        vec![
                            ("requestId", e.requestId.to_string()),
                            ("recipient", a(e.recipient)),
                            ("amount", e.amount.to_string()),
                            ("deadline", e.deadline.to_string()),
                        ],
                    )
                } else if let Ok(e) = log.log_decode::<DisclosureVerified>() {
                    let e = e.inner.data;
                    (
                        "DisclosureVerifier.DisclosureVerified",
                        vec![
                            ("root", b(e.root)),
                            ("threshold", e.threshold.to_string()),
                            ("disclosureKeyHash", b(e.disclosureKeyHash)),
                        ],
                    )
                } else if let Ok(e) = log.log_decode::<Transfer>() {
                    let e = e.inner.data;
                    (
                        "MockToken.Transfer",
                        vec![
                            ("from", a(e.from)),
                            ("to", a(e.to)),
                            ("value", e.value.to_string()),
                        ],
                    )
                } else if let Ok(e) = log.log_decode::<Approval>() {
                    let e = e.inner.data;
                    (
                        "MockToken.Approval",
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

/// This PoC records no notes, so no sealed note ever opens.
pub fn open(_: &NoteDomain<'_>, _: &Key<'_>, _: &Sealed<'_>) -> Option<Vec<u8>> {
    None
}

/// The words a re-record would change: the titles, summary, simplifications and terms,
/// each step's phase and plain copy, and every cell. The data around them changes on
/// every run.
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
            words.extend(plain.label.iter().map(ToString::to_string));
            words.extend(plain.command.iter().map(ToString::to_string));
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
