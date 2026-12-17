//! One run of a scenario, with no chain or prover I/O. A shell, the native tests or the
//! wasm build, proves what `prepare` asks for, sends what `call` returns, and hands back
//! the receipt or the revert. The run keeps each persona's wallet, the client-side
//! trees and the registry's attestations, and records each step of the demo trace
//! (`trace.rs`).

use std::{
    collections::{
        BTreeMap,
        BTreeSet,
    },
    future::Future,
    pin::pin,
    task::{
        Context,
        Poll,
        Waker,
    },
};

use alloy_primitives::{
    Address,
    B256,
    Bytes,
    Log,
    U256,
    keccak256,
};
use alloy_sol_types::{
    SolCall,
    SolEvent,
};
use rand::{
    SeedableRng,
    rngs::ChaCha20Rng,
};
use serde::{
    Deserialize,
    Serialize,
};
use trace_recorder::{
    Artifact,
    BalanceKind,
    Phase,
    Recorder,
    Step,
};

use crate::{
    adapters::{
        ecies_audit::EciesAuditEncryptor,
        lean_tree::{
            AttestationTree,
            CommitmentTree,
        },
        revocation_tree::RevocationTree,
    },
    auditor::Auditor,
    domain::{
        attestation::Generation,
        keys::OwnerPubkey,
        note::Note,
        payload::{
            Payload,
            PayloadElement,
        },
        public_inputs::{
            deposit as deposit_idx,
            gated_withdraw as withdraw_idx,
            transfer as transfer_idx,
            ungated_withdraw as ungated_idx,
        },
    },
    error::ChainError,
    policy::{
        KnownPolicies,
        PolicyVersion,
        commit::state_tag,
        reference::ReferencePolicy,
        tag_file,
    },
    ports::{
        chain::{
            BlockPin,
            ChainReader,
            PolicyPair,
            RegistrySnapshot,
        },
        clock::Clock,
        merkle::{
            LeafIndex,
            MerkleStore,
        },
        prover::{
            CircuitProof,
            ProofRequest,
        },
        registry::{
            AttestationRecord,
            AttestationSource,
        },
    },
    profile::Profile,
    scenario::{
        BASE_EPOCH,
        Move,
        PROFILE,
        SCENARIOS,
        SHIELDED,
        Scenario,
        ShieldedPersona,
        audit_key,
    },
    trace::{
        PoolCall,
        header,
        musdc,
    },
    types::{
        self,
        Bytes32,
        Epoch,
    },
    wallet::{
        self,
        DepositRequest,
        OwnedNote,
        TransferOutput,
        TransferRequest,
        Wallet,
        WalletKeys,
        WithdrawRequest,
    },
};

pub mod abi {
    alloy_sol_types::sol! {
        interface IShieldedPool {
            struct DepositParams {
                bytes proof;
                bytes32 commitment;
                uint256 token;
                uint256 amount;
                bytes32 attestationRoot;
                bytes32 velocityNullifier;
                bytes32 complianceCommitmentOut;
                uint256 epoch;
                uint256 epochSeconds;
                bytes32 policySourceHash;
                bytes32 commitmentRoot;
                bytes32 attesterRevocationRoot;
                uint256 minAcceptedGeneration;
                bytes32 payloadCommitment;
                bytes encryptedNotes;
            }

            struct TransferParams {
                bytes proof;
                bytes32 nullifier0;
                bytes32 nullifier1;
                bytes32 commitmentOut0;
                bytes32 commitmentOut1;
                bytes32 commitmentRoot;
                bytes32 velocityNullifier;
                bytes32 complianceCommitmentOut;
                uint256 epoch;
                uint256 epochSeconds;
                bytes32 policySourceHash;
                bytes32 attestationRoot;
                bytes32 attesterRevocationRoot;
                uint256 minAcceptedGeneration;
                bytes32 payloadCommitment;
                bytes encryptedNotes;
            }

            struct WithdrawParams {
                bytes proof;
                bytes32 nullifier;
                uint256 token;
                uint256 amount;
                address recipient;
                bytes32 commitmentRoot;
                bytes32 velocityNullifier;
                bytes32 complianceCommitmentOut;
                uint256 epoch;
                uint256 epochSeconds;
                bytes32 policySourceHash;
                bytes32 attestationRoot;
                bytes32 attesterRevocationRoot;
                uint256 minAcceptedGeneration;
                bytes32 payloadCommitment;
                bytes encryptedNotes;
            }

            struct WithdrawBlockedParams {
                bytes proof;
                bytes32 nullifier;
                uint256 token;
                uint256 amount;
                address recipient;
                bytes32 commitmentRoot;
            }

            function deposit(DepositParams calldata p) external;
            function transfer(TransferParams calldata p) external;
            function withdraw(WithdrawParams calldata p) external;
            function withdrawBlocked(WithdrawBlockedParams calldata p) external;
            function claimBlocked(bytes32 nullifier) external;
            function setBlockedDestination(address destination, bool blocked) external;
            function setPolicy(
                address verifier,
                bytes32 sourceHash,
                uint256 activationEpoch,
                string calldata sourceUri,
                bytes32 toolchainId
            ) external;

            event Deposit(
                bytes32 indexed commitment,
                uint256 amount,
                bytes32 indexed velocityNullifier,
                bytes32 complianceCommitment,
                bytes encryptedNotes
            );
            event Transfer(
                bytes32 indexed nullifier0,
                bytes32 indexed nullifier1,
                bytes32 commitmentOut0,
                bytes32 commitmentOut1,
                bytes32 velocityNullifier,
                bytes32 complianceCommitment,
                bytes encryptedNotes
            );
            event Withdraw(
                bytes32 indexed nullifier,
                address indexed recipient,
                uint256 amount,
                bytes32 velocityNullifier,
                bytes32 complianceCommitment,
                bytes encryptedNotes
            );
            event WithdrawBlocked(bytes32 indexed nullifier, uint256 amount);
            event BlockedFundsClaimed(bytes32 indexed nullifier, uint256 amount);
            event SizeFlag(bytes32 indexed velocityNullifier, uint8 op, uint256 amount);
            event DestinationBlocked(address indexed destination, bool blocked);
            event PolicyQueued(
                address verifier, bytes32 policySourceHash, uint256 activationEpoch, string sourceUri, bytes32 toolchainId
            );
            event PolicyActivated(address verifier, bytes32 policySourceHash);

            error BlockedDestination();
            error WrongEpoch();
            error UnknownRoot();
            error NullifierSpent();
            error NotBlockedFundsAccount();
            error InvalidProof();
            error PayloadMismatch();
            error WrongPolicySourceHash();
            error ZeroAmount();
        }

        interface IAttestationRegistry {
            event AttestationAdded(
                bytes32 indexed leaf,
                bytes32 indexed subjectPubkeyHash,
                address indexed attester,
                uint64 generation,
                uint64 issuedAt,
                uint64 expiresAt
            );
        }

        interface IMockERC20 {
            event Transfer(address indexed from, address indexed to, uint256 value);
            event Approval(address indexed owner, address indexed spender, uint256 value);
        }
    }
}

/// Seeds every note salt and sealing key, so a run that plays the same moves after the
/// same setup builds the same notes and public inputs, and a recorded proof still fits.
const SEED: u64 = 0x5eed;

/// `ShieldedPool.committeeVersion` as deployed; nothing in a scenario rotates it.
pub const COMMITTEE_VERSION: u64 = 0;

/// Where the upgraded policy's source is published, as `setPolicy` names it.
const UPGRADE_SOURCE_URI: &str =
    "pocs/private-payment/shielded-pool-compliance/circuits/upgrade/policy.nr";
const UPGRADE_TOOLCHAIN: &str = "nargo 1.0.0, bb 6.0.0";

/// The deployed contracts and the accounts that play a persona.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Deployment {
    pub pool: Address,
    pub registry: Address,
    pub token: Address,
    /// Deploys, attests, curates the blocklist, funds and relays every pool call.
    pub operator: Address,
    pub blocked_funds: Address,
    pub payee: Address,
    pub sanctioned: Address,
}

/// What a run takes from the pool it plays against, besides its addresses: the
/// deployment's profile and the policy source hash the pool starts with.
#[derive(Debug, Clone, Copy)]
pub struct PoolProfile {
    pub profile: Profile,
    pub policy_source_hash: Bytes32,
}

/// The upgraded policy `set-policy` queues. Its verifiers are built and deployed by the
/// native shell, which hands them over before the move.
#[derive(Debug, Clone, Copy)]
pub struct Upgrade {
    pub verifier: Address,
    pub source_hash: Bytes32,
    /// The rules the upgraded policy's circuits carry, which the wallets prove under once
    /// it takes over.
    pub version: PolicyVersion,
}

/// A mined, successful transaction.
#[derive(Debug, Clone)]
pub struct Receipt {
    pub tx_hash: B256,
    pub block_number: u64,
    pub gas_used: u64,
    pub from: Address,
    pub to: Address,
    pub input: Bytes,
    pub logs: Vec<Log>,
}

/// A call for the shell to send.
#[derive(Debug, Clone, Serialize)]
pub struct Call {
    pub from: Address,
    pub to: Address,
    pub data: Bytes,
}

/// What the shell does with a prepared move.
#[derive(Debug)]
pub enum Prepared<'a> {
    /// Prove the request, then send what `Run::call` returns for the proof.
    Prove(&'a ProofRequest),
    /// Send the call; there is nothing to prove.
    Send(Call),
    /// The move needed nothing from the shell and is recorded as this step.
    Recorded(&'a Step<'static>),
}

#[derive(Debug, thiserror::Error)]
pub enum MoveError {
    #[error("`{0}` is not a persona or account of this kit")]
    Unknown(String),
    #[error("The amount must be more than zero.")]
    Zero,
    #[error("The operator holds {0} to deposit; the amount must be at most that.")]
    OverFunding(String),
    #[error("{0} holds {1}; the amount must be at most that.")]
    NoCover(&'static str, String),
    #[error("{0} holds no unspent note")]
    NothingToWithdraw(&'static str),
    #[error("no blocked exit has landed to claim")]
    NothingToClaim,
    #[error("the upgraded policy's verifiers are deployed by the native shell only")]
    NoUpgrade,
    #[error("no policy has been replaced")]
    NoReplacedPolicy,
    #[error("the audit committee finds no compliance note of {0}")]
    NothingToDisclose(&'static str),
    #[error("a move is already waiting for its receipt")]
    Busy,
    #[error("no move is waiting for {0}")]
    Idle(&'static str),
    #[error("the chain's answer does not fit the move waiting for it")]
    Mismatch,
    #[error(transparent)]
    Wallet(#[from] wallet::Error),
    #[error(transparent)]
    Audit(#[from] crate::auditor::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum ResumeError {
    #[error(transparent)]
    Trace(#[from] trace_recorder::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("no scenario `{0}`")]
    UnknownScenario(String),
    #[error("setup step: {0}")]
    Setup(String),
}

pub(crate) type PersonaWallet = Wallet<CommitmentTree, AttestationTree>;

/// What a proved move built, kept until its receipt or revert.
pub(crate) enum Built {
    Deposit {
        wallet: PersonaWallet,
        payload: Payload,
        note: Note,
        leaf: LeafIndex,
    },
    Transfer {
        wallet: PersonaWallet,
        payload: Payload,
        outputs: [Note; 2],
        leaves: [LeafIndex; 2],
    },
    Withdraw {
        wallet: PersonaWallet,
        payload: Payload,
    },
    WithdrawBlocked,
}

/// A call with nothing to prove.
#[derive(Clone, Copy)]
pub(crate) enum Sent {
    Claim { caller: &'static str },
    BlockDestination(Address),
    SetPolicy { activation: u64 },
}

/// A move between `prepare` and its receipt or revert. The proof is set once `call`
/// has it.
enum Pending {
    Proving {
        actor: usize,
        request: ProofRequest,
        built: Built,
        proof: Option<CircuitProof>,
    },
    Sending(Sent),
}

/// An attestation the registry published, as the client keeps it.
pub(crate) struct Attested {
    pub(crate) subject: OwnerPubkey,
    pub(crate) attester: types::Address,
    pub(crate) generation: Generation,
    pub(crate) issued_at: u64,
    pub(crate) expires_at: u64,
}

/// A value note a persona received, at its commitment-tree leaf.
struct Held {
    owner: usize,
    note: Note,
    leaf: LeafIndex,
}

/// The chain as the run knows it, which the wallets read through a `View`.
pub(crate) struct Ledger {
    epoch: Epoch,
    attestations: AttestationTree,
    attested: Vec<Attested>,
    revocations: RevocationTree,
    /// Every commitment root the pool has had, oldest first.
    roots: Vec<Bytes32>,
    /// Nullifiers the pool's events published.
    pub(crate) spent: BTreeSet<B256>,
}

impl Ledger {
    /// The chain as the wallets read it, under `policy`.
    fn view(&self, policy: PolicyPair) -> View<'_> {
        View {
            chain: self,
            policy,
        }
    }
}

/// A scenario in progress. The shell is the only writer, so it holds the run by `&mut`.
pub struct Run {
    pub(crate) scenario: &'static Scenario,
    /// The profile of the pool the run plays against.
    pub(crate) profile: Profile,
    pub(crate) deployment: Deployment,
    rng: ChaCha20Rng,
    pub(crate) recorder: Recorder<'static>,
    last_id: u32,
    policy: PolicyPair,
    replaced: Option<PolicyPair>,
    upgrade: Option<Upgrade>,
    pub(crate) chain: Ledger,
    /// One per shielded persona, in `SHIELDED` order.
    wallets: Vec<PersonaWallet>,
    held: Vec<Held>,
    /// Token balances folded from the token's events.
    pub(crate) balances: BTreeMap<Address, U256>,
    /// The pool's payload elements and compliance commitments, in chain order.
    elements: Vec<PayloadElement>,
    anchors: BTreeSet<Bytes32>,
    blocked: Option<B256>,
    pending: Option<Pending>,
}

impl Run {
    /// A run on a freshly deployed chain; the shell then records its setup with
    /// `onboard` and `fund`.
    pub fn new(
        scenario: &'static Scenario,
        deployment: Deployment,
        pool: PoolProfile,
    ) -> Self {
        Self::start(
            scenario,
            deployment,
            pool,
            "pocs/private-payment/shielded-pool-compliance".into(),
        )
    }

    /// `new` with the header's `poc` given: `resume` takes it from the recorded trace,
    /// so the kit's path is not compiled into the wasm build.
    fn start(
        scenario: &'static Scenario,
        deployment: Deployment,
        PoolProfile {
            profile,
            policy_source_hash,
        }: PoolProfile,
        poc: trace_recorder::Str<'static>,
    ) -> Self {
        Self {
            recorder: Recorder::new(header(scenario, &deployment, profile, poc)),
            scenario,
            profile,
            deployment,
            rng: ChaCha20Rng::seed_from_u64(SEED),
            last_id: 0,
            policy: PolicyPair {
                verifier: types::Address::from([0; 20]),
                policy_source_hash,
            },
            replaced: None,
            upgrade: None,
            chain: Ledger {
                epoch: Epoch(BASE_EPOCH),
                attestations: AttestationTree::new(profile.hash, profile.tree_cap),
                attested: Vec::new(),
                revocations: RevocationTree::new(profile.hash),
                roots: Vec::new(),
                spent: BTreeSet::new(),
            },
            wallets: SHIELDED
                .iter()
                .map(|persona| {
                    Wallet::new(
                        CommitmentTree::new(profile.hash, profile.tree_cap),
                        AttestationTree::new(profile.hash, profile.tree_cap),
                        WalletKeys {
                            spending_key: persona.spending_key(),
                            compliance_viewing_key: persona
                                .compliance_viewing_key(profile),
                            viewing_key: persona.viewing_key(profile),
                        },
                        profile,
                        KnownPolicies::new([(policy_source_hash, PolicyVersion::V1)]),
                    )
                    .expect("persona keys and trees fit the run's profile")
                })
                .collect(),
            held: Vec::new(),
            balances: BTreeMap::new(),
            elements: Vec::new(),
            anchors: BTreeSet::new(),
            blocked: None,
            pending: None,
        }
    }

    /// Picks up a recorded scenario after its setup steps, on a chain loaded with the
    /// state that setup left. The setup steps are kept as recorded.
    pub fn resume(recorded: &str, deployment: Deployment) -> Result<Self, ResumeError> {
        let trace = trace_recorder::parse(recorded)?;
        let scenario = SCENARIOS
            .into_iter()
            .find(|s| s.name == &*trace.header.scenario)
            .ok_or_else(|| {
                ResumeError::UnknownScenario(trace.header.scenario.to_string())
            })?;
        let mut run = Self::start(
            scenario,
            deployment,
            PoolProfile {
                profile: PROFILE,
                policy_source_hash: initial_policy_source_hash(),
            },
            trace.header.poc.to_string().into(),
        );
        let setup = || trace.steps.iter().take_while(|s| s.phase == Phase::Setup);
        let bad = |what: &str| ResumeError::Setup(what.to_owned());
        for step in setup() {
            for artifact in &step.artifacts {
                run.last_id = run.last_id.max(artifact.id());
                let Artifact::Tx(tx) = artifact else { continue };
                for event in tx.events.iter().filter(|e| &*e.name == "AttestationAdded") {
                    let arg = |name: &str| {
                        event
                            .args
                            .get(name)
                            .map(|v| v.to_string())
                            .ok_or_else(|| bad(name))
                    };
                    let word = |name: &str| -> Result<B256, ResumeError> {
                        arg(name)?.parse().map_err(|_| bad(name))
                    };
                    let number = |name: &str| -> Result<u64, ResumeError> {
                        arg(name)?.parse().map_err(|_| bad(name))
                    };
                    let attester: Address =
                        arg("attester")?.parse().map_err(|_| bad("attester"))?;
                    run.attest(
                        word("leaf")?,
                        Attested {
                            subject: OwnerPubkey::from_bytes32(Bytes32::from(
                                word("subjectPubkeyHash")?.0,
                            )),
                            attester: types::Address::from(attester.0.0),
                            generation: Generation(number("generation")?),
                            issued_at: number("issuedAt")?,
                            expires_at: number("expiresAt")?,
                        },
                    );
                }
            }
        }
        let last = setup().last().ok_or_else(|| bad("none recorded"))?;
        for (id, balances) in &last.wallets {
            let Some(address) = run.account(id).ok() else {
                continue;
            };
            for balance in balances
                .iter()
                .filter(|b| matches!(b.kind, BalanceKind::Public))
            {
                let amount = balance.amount.parse().map_err(|_| bad("balance"))?;
                run.balances.insert(address, amount);
            }
        }
        for step in setup() {
            run.recorder
                .push(Step::deserialize(serde_json::to_value(step)?)?);
        }
        Ok(run)
    }

    pub fn scenario(&self) -> &'static Scenario {
        self.scenario
    }

    /// Hands over the upgraded policy a later `set-policy` move queues.
    pub fn upgrade(&mut self, upgrade: Upgrade) {
        for wallet in &mut self.wallets {
            wallet.know_policy(upgrade.source_hash, upgrade.version);
        }
        self.upgrade = Some(upgrade);
    }

    /// Builds the move's notes and witness. Draws from the run's seeded generator, so
    /// call it once per move.
    pub fn prepare(&mut self, step: &Move<'_>) -> Result<Prepared<'_>, MoveError> {
        if self.pending.is_some() {
            return Err(MoveError::Busy);
        }
        let token = types::Address::from(self.deployment.token.0.0);
        let pending = match *step {
            Move::Deposit { actor, amount } => {
                let actor = shielded(actor)?;
                let funds = self
                    .balances
                    .get(&self.deployment.operator)
                    .map_or(0, |b| b.to::<u64>());
                if amount == 0 {
                    return Err(MoveError::Zero);
                }
                if amount > funds {
                    return Err(MoveError::OverFunding(musdc(funds)));
                }
                let mut wallet = self.wallets[actor].clone();
                let view = self.chain.view(self.policy);
                let built = ready(wallet.build_deposit(
                    &view,
                    &view,
                    &self.audit(),
                    &view,
                    DepositRequest { token, amount },
                    &mut self.rng,
                ))?;
                Pending::Proving {
                    actor,
                    request: built.request,
                    built: Built::Deposit {
                        wallet,
                        payload: built.payload,
                        note: built.note,
                        leaf: built.output_index,
                    },
                    proof: None,
                }
            }
            Move::Transfer { actor, to, amount } => {
                self.transfer(actor, to, actor, amount, self.policy)?
            }
            Move::Split { actor, to, first } => {
                self.transfer(actor, to, to, first, self.policy)?
            }
            Move::StaleTransfer { actor, to, amount } => {
                let policy = self.replaced.ok_or(MoveError::NoReplacedPolicy)?;
                self.transfer(actor, to, actor, amount, policy)?
            }
            Move::Withdraw { actor, to } => {
                let actor = shielded(actor)?;
                let input = self.oldest(actor)?;
                let recipient = self.account(to)?;
                let mut wallet = self.wallets[actor].clone();
                let view = self.chain.view(self.policy);
                let built = ready(wallet.build_withdraw(
                    &view,
                    &view,
                    &self.audit(),
                    &view,
                    WithdrawRequest {
                        token,
                        amount: input.note.amount,
                        input,
                        recipient: types::Address::from(recipient.0.0),
                    },
                    &mut self.rng,
                ))?;
                Pending::Proving {
                    actor,
                    request: built.request,
                    built: Built::Withdraw {
                        wallet,
                        payload: built.payload,
                    },
                    proof: None,
                }
            }
            Move::WithdrawBlocked { actor, to } => {
                let actor = shielded(actor)?;
                let input = self.oldest(actor)?;
                let recipient = self.account(to)?;
                let built = ready(self.wallets[actor].build_withdraw_blocked(
                    &self.chain.view(self.policy),
                    WithdrawRequest {
                        token,
                        amount: input.note.amount,
                        input,
                        recipient: types::Address::from(recipient.0.0),
                    },
                ))?;
                Pending::Proving {
                    actor,
                    request: built.request,
                    built: Built::WithdrawBlocked,
                    proof: None,
                }
            }
            Move::ClaimBlocked { actor } => {
                self.account(actor)?;
                Pending::Sending(Sent::Claim {
                    caller: account_id(actor)?,
                })
            }
            Move::BlockDestination { to } => {
                Pending::Sending(Sent::BlockDestination(self.account(to)?))
            }
            Move::SetPolicy { activation } => {
                self.upgrade.ok_or(MoveError::NoUpgrade)?;
                Pending::Sending(Sent::SetPolicy { activation })
            }
            Move::Disclose { subject } => {
                let step = self.disclose(SHIELDED[shielded(subject)?])?;
                self.push(step);
                return Ok(Prepared::Recorded(self.last_step()));
            }
        };
        if let Pending::Sending(sent) = pending {
            let call = self.send(sent)?;
            self.pending = Some(pending);
            return Ok(Prepared::Send(call));
        }
        let Pending::Proving { request, .. } = self.pending.insert(pending) else {
            unreachable!("a proving move was just stored")
        };
        Ok(Prepared::Prove(request))
    }

    /// The pool call that carries `proof` for the prepared move.
    pub fn call(&mut self, proof: &[u8]) -> Result<Call, MoveError> {
        let Some(Pending::Proving {
            request,
            built,
            proof: slot,
            ..
        }) = self.pending.as_mut()
        else {
            return Err(MoveError::Idle("a proof"));
        };
        let proved = slot.insert(CircuitProof {
            proof: proof.to_vec(),
            public_inputs: request.public_inputs(),
        });
        let data = calldata(proved, built);
        Ok(Call {
            from: self.deployment.operator,
            to: self.deployment.pool,
            data,
        })
    }

    /// Records the pending move's landed call as the next step.
    pub fn landed(&mut self, receipt: &Receipt) -> Result<&Step<'static>, MoveError> {
        let pending = self.pending.take().ok_or(MoveError::Idle("a receipt"))?;
        self.fold(&receipt.logs);
        let step = match pending {
            Pending::Proving {
                actor,
                built,
                proof: Some(proof),
                ..
            } => {
                let step = self.accepted(&pool_call(actor, &built, &proof), receipt);
                self.keep(actor, built, &proof);
                step
            }
            Pending::Sending(sent) => {
                if let Sent::SetPolicy { activation } = sent {
                    let upgrade = self.upgrade.ok_or(MoveError::NoUpgrade)?;
                    self.replaced = Some(self.policy);
                    self.policy = PolicyPair {
                        verifier: types::Address::from(upgrade.verifier.0.0),
                        policy_source_hash: upgrade.source_hash,
                    };
                    self.chain.epoch = Epoch(activation);
                }
                self.accepted(&sent_call(sent), receipt)
            }
            Pending::Proving { proof: None, .. } => return Err(MoveError::Mismatch),
        };
        self.push(step);
        Ok(self.last_step())
    }

    /// Records the pending move as refused: the wallet's simulation reverted with
    /// `revert`, so the call was never sent.
    pub fn refused(&mut self, revert: &[u8]) -> Result<&Step<'static>, MoveError> {
        let step = match self.pending.take().ok_or(MoveError::Idle("a revert"))? {
            Pending::Proving {
                actor,
                built,
                proof: Some(proof),
                ..
            } => self.rejected(&pool_call(actor, &built, &proof), revert),
            Pending::Sending(sent) => self.rejected(&sent_call(sent), revert),
            Pending::Proving { proof: None, .. } => return Err(MoveError::Mismatch),
        };
        self.push(step);
        Ok(self.last_step())
    }

    pub fn recorder(&self) -> &Recorder<'static> {
        &self.recorder
    }

    pub fn into_recorder(self) -> Recorder<'static> {
        self.recorder
    }

    /// The next artifact id.
    pub(crate) fn next_id(&mut self) -> u32 {
        self.last_id += 1;
        self.last_id
    }

    /// Records an attestation the registry published, in leaf order, into the client
    /// tree, each wallet's mirror, and the attester revocation tree.
    pub(crate) fn attest(&mut self, leaf: B256, attested: Attested) {
        let leaf = Bytes32::from(leaf.0);
        self.chain
            .attestations
            .insert(leaf)
            .expect("an attestation leaf");
        for wallet in &self.wallets {
            wallet
                .observe_attestation(leaf)
                .expect("an attestation leaf");
        }
        if !self.chain.revocations.contains(attested.attester) {
            self.chain
                .revocations
                .add_attester(attested.attester)
                .expect("an attester slot");
        }
        self.chain.attested.push(attested);
    }

    /// Folds the pool's and token's events into the run's view of the chain.
    pub(crate) fn fold(&mut self, logs: &[Log]) {
        use abi::{
            IMockERC20,
            IShieldedPool as P,
        };
        for log in logs {
            let mut chained = |payload: &Bytes, commitment: B256| {
                self.elements.extend(
                    Payload::decode(self.profile.payload, payload)
                        .expect("the pool emits a well-formed payload")
                        .elements()
                        .iter()
                        .cloned(),
                );
                self.anchors.insert(Bytes32::from(commitment.0));
            };
            if let Ok(e) = P::Deposit::decode_log_data(&log.data) {
                chained(&e.encryptedNotes, e.complianceCommitment);
                self.chain.spent.insert(e.velocityNullifier);
            } else if let Ok(e) = P::Transfer::decode_log_data(&log.data) {
                chained(&e.encryptedNotes, e.complianceCommitment);
                self.chain.spent.extend([
                    e.nullifier0,
                    e.nullifier1,
                    e.velocityNullifier,
                ]);
            } else if let Ok(e) = P::Withdraw::decode_log_data(&log.data) {
                chained(&e.encryptedNotes, e.complianceCommitment);
                self.chain.spent.extend([e.nullifier, e.velocityNullifier]);
            } else if let Ok(e) = P::WithdrawBlocked::decode_log_data(&log.data) {
                self.chain.spent.insert(e.nullifier);
                self.blocked = Some(e.nullifier);
            } else if let Ok(e) = IMockERC20::Transfer::decode_log_data(&log.data) {
                *self.balances.entry(e.from).or_default() -= e.value;
                *self.balances.entry(e.to).or_default() += e.value;
            }
        }
        self.balances.remove(&Address::ZERO);
    }

    fn last_step(&self) -> &Step<'static> {
        self.recorder
            .steps()
            .last()
            .expect("a step was just recorded")
    }

    fn transfer(
        &mut self,
        actor: &str,
        to: &str,
        change: &str,
        amount: u64,
        policy: PolicyPair,
    ) -> Result<Pending, MoveError> {
        let actor = shielded(actor)?;
        let to = SHIELDED[shielded(to)?];
        let change = SHIELDED[shielded(change)?];
        let label = SHIELDED[actor].label;
        if amount == 0 {
            return Err(MoveError::Zero);
        }
        let input = self
            .unspent(actor)
            .find(|held| held.note.amount >= amount)
            .map(|held| OwnedNote {
                note: held.note,
                leaf_index: held.leaf,
            })
            .ok_or_else(|| {
                let largest = self.unspent(actor).map(|held| held.note.amount).max();
                MoveError::NoCover(label, musdc(largest.unwrap_or(0)))
            })?;
        let token = input.note.token;
        let owner = self.wallets[actor].owner_pubkey();
        let mut wallet = self.wallets[actor].clone();
        let view = self.chain.view(policy);
        let audit = self.audit();
        let rng = &mut self.rng;
        let profile = self.profile;
        let ballast = OwnedNote {
            note: Note::zero(token, owner, rng),
            leaf_index: LeafIndex(0),
        };
        let output = |persona: &ShieldedPersona, amount: u64| TransferOutput {
            owner: persona.owner(profile),
            amount,
            viewing_pubkey: persona.viewing_key(profile).public_key(),
        };
        let built = ready(wallet.build_transfer(
            &view,
            &view,
            &audit,
            &view,
            TransferRequest {
                token,
                inputs: [input, ballast],
                outputs: [
                    output(to, amount),
                    output(change, input.note.amount - amount),
                ],
            },
            rng,
        ))?;
        Ok(Pending::Proving {
            actor,
            request: built.request,
            built: Built::Transfer {
                wallet,
                payload: built.payload,
                outputs: built.outputs,
                leaves: built.output_indices,
            },
            proof: None,
        })
    }

    fn send(&self, sent: Sent) -> Result<Call, MoveError> {
        use abi::IShieldedPool as P;
        let Deployment { pool, operator, .. } = self.deployment;
        let (from, data) = match sent {
            Sent::Claim { caller } => (
                self.account(caller)?,
                P::claimBlockedCall {
                    nullifier: self.blocked.ok_or(MoveError::NothingToClaim)?,
                }
                .abi_encode(),
            ),
            Sent::BlockDestination(destination) => (
                operator,
                P::setBlockedDestinationCall {
                    destination,
                    blocked: true,
                }
                .abi_encode(),
            ),
            Sent::SetPolicy { activation } => {
                let upgrade = self.upgrade.ok_or(MoveError::NoUpgrade)?;
                (
                    operator,
                    P::setPolicyCall {
                        verifier: upgrade.verifier,
                        sourceHash: B256::from_slice(upgrade.source_hash.as_ref()),
                        activationEpoch: U256::from(activation),
                        sourceUri: UPGRADE_SOURCE_URI.into(),
                        toolchainId: keccak256(UPGRADE_TOOLCHAIN),
                    }
                    .abi_encode(),
                )
            }
        };
        Ok(Call {
            from,
            to: pool,
            data: data.into(),
        })
    }

    /// Keeps what a landed proved move built: the actor's advanced wallet, the leaves
    /// every other wallet now observes, and the value notes each persona received.
    fn keep(&mut self, actor: usize, built: Built, proof: &CircuitProof) {
        let pi = &proof.public_inputs;
        let (wallet, leaves) = match built {
            Built::Deposit {
                wallet, note, leaf, ..
            } => {
                self.held.push(Held {
                    owner: actor,
                    note,
                    leaf,
                });
                (
                    wallet,
                    vec![
                        pi[deposit_idx::COMMITMENT],
                        pi[deposit_idx::COMPLIANCE_COMMITMENT_OUT],
                    ],
                )
            }
            Built::Transfer {
                wallet,
                outputs,
                leaves,
                ..
            } => {
                for (note, leaf) in outputs.into_iter().zip(leaves) {
                    if let Some(owner) = self.persona_of(note.owner_pubkey) {
                        self.held.push(Held { owner, note, leaf });
                    }
                }
                (
                    wallet,
                    vec![
                        pi[transfer_idx::COMMITMENT_OUT_0],
                        pi[transfer_idx::COMMITMENT_OUT_1],
                        pi[transfer_idx::COMPLIANCE_COMMITMENT_OUT],
                    ],
                )
            }
            Built::Withdraw { wallet, .. } => {
                (wallet, vec![pi[withdraw_idx::COMPLIANCE_COMMITMENT_OUT]])
            }
            Built::WithdrawBlocked => return,
        };
        for (i, other) in self.wallets.iter().enumerate() {
            if i != actor {
                for leaf in &leaves {
                    other.observe_commitment(*leaf).expect("a commitment leaf");
                }
            }
        }
        self.chain.roots.push(wallet.commitment_root());
        self.wallets[actor] = wallet;
    }

    /// The notes `owner` holds whose nullifier the pool has not published, oldest
    /// first.
    fn unspent(&self, owner: usize) -> impl Iterator<Item = &Held> {
        let key = SHIELDED[owner].spending_key();
        self.held.iter().filter(move |held| {
            held.owner == owner
                && !held.note.nullifier(self.profile.hash, &key).is_ok_and(|n| {
                    self.chain.spent.contains(&B256::from_slice(n.as_ref()))
                })
        })
    }

    fn oldest(&self, owner: usize) -> Result<OwnedNote, MoveError> {
        self.unspent(owner)
            .next()
            .map(|held| OwnedNote {
                note: held.note,
                leaf_index: held.leaf,
            })
            .ok_or(MoveError::NothingToWithdraw(SHIELDED[owner].label))
    }

    fn audit(&self) -> EciesAuditEncryptor {
        EciesAuditEncryptor::new(audit_key(self.profile).public_key(), COMMITTEE_VERSION)
    }

    /// Whether a landed call gave `persona` a note of `amount`.
    pub(crate) fn was_given(&self, persona: &str, amount: u64) -> bool {
        self.held
            .iter()
            .any(|held| SHIELDED[held.owner].id == persona && held.note.amount == amount)
    }

    pub(crate) fn persona_of(&self, owner: OwnerPubkey) -> Option<usize> {
        SHIELDED.iter().position(|p| p.owner(self.profile) == owner)
    }

    /// An account's address by trace id.
    pub(crate) fn account(&self, id: &str) -> Result<Address, MoveError> {
        let d = &self.deployment;
        Ok(match id {
            "operator" => d.operator,
            "blocked_funds" => d.blocked_funds,
            "payee" => d.payee,
            "sanctioned" => d.sanctioned,
            _ => return Err(MoveError::Unknown(id.to_owned())),
        })
    }

    /// The audit committee rebuilds `subject`'s chain for the run's epoch.
    pub(crate) fn reconstruct(
        &self,
        subject: &ShieldedPersona,
    ) -> Result<crate::auditor::ChainReconstruction, MoveError> {
        Ok(
            Auditor::new(audit_key(self.profile), self.profile)?.reconstruct_chain(
                state_tag_of(self.profile, self.policy),
                COMMITTEE_VERSION,
                &self.elements,
                subject.owner(self.profile),
                self.chain.epoch,
                &self.anchors,
            )?,
        )
    }

    pub(crate) fn epoch(&self) -> Epoch {
        self.chain.epoch
    }
}

/// The chain as a wallet reads it: the run's epoch and the registry's trees, under
/// one policy.
struct View<'a> {
    chain: &'a Ledger,
    policy: PolicyPair,
}

impl ChainReader for View<'_> {
    async fn current_epoch(&self) -> Result<Epoch, ChainError> {
        Ok(self.chain.epoch)
    }

    async fn commitment_root(&self) -> Result<Bytes32, ChainError> {
        Ok(self
            .chain
            .roots
            .last()
            .copied()
            .unwrap_or(Bytes32::from([0; 32])))
    }

    async fn is_known_commitment_root(&self, root: Bytes32) -> Result<bool, ChainError> {
        Ok(self.chain.roots.contains(&root))
    }

    async fn registry_values(&self) -> Result<RegistrySnapshot, ChainError> {
        Ok(RegistrySnapshot {
            attestation_root: self
                .chain
                .attestations
                .root()
                .unwrap_or(Bytes32::from([0; 32])),
            attester_revocation_root: self.chain.revocations.root(),
            min_accepted_generation: 0,
        })
    }

    async fn effective_policy(&self) -> Result<PolicyPair, ChainError> {
        Ok(self.policy)
    }

    async fn is_nullifier_spent(&self, nullifier: Bytes32) -> Result<bool, ChainError> {
        Ok(self
            .chain
            .spent
            .contains(&B256::from_slice(nullifier.as_ref())))
    }
}

impl Clock for View<'_> {
    /// An hour into the epoch, where the native shell puts the chain.
    fn now_unix(&self) -> u64 {
        self.chain.epoch.0 * crate::EPOCH_SECONDS + 3600
    }
}

impl AttestationSource for View<'_> {
    /// The ledger holds one state, so `at` changes nothing.
    async fn current_attestation(
        &self,
        owner_pubkey: OwnerPubkey,
        _at: Option<BlockPin>,
    ) -> Result<Option<AttestationRecord>, ChainError> {
        let Some(index) = self
            .chain
            .attested
            .iter()
            .rposition(|a| a.subject == owner_pubkey)
        else {
            return Ok(None);
        };
        let attested = &self.chain.attested[index];
        Ok(Some(AttestationRecord {
            attester: attested.attester,
            generation: attested.generation,
            issued_at: attested.issued_at,
            expires_at: attested.expires_at,
            leaf_index: LeafIndex(index as u64),
            revoked_at: self
                .chain
                .revocations
                .revoked_at_epoch_of(attested.attester)
                .unwrap_or(u64::MAX),
            revocation_proof: self
                .chain
                .revocations
                .proof(attested.attester)
                .unwrap_or_default(),
        }))
    }
}

/// Polls a wallet future once: the run's chain view answers at once, so it never
/// waits.
fn ready<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => unreachable!("the run's chain view never waits"),
    }
}

/// `POLICY_SOURCE_HASH` as this crate's circuits carry it.
fn initial_policy_source_hash() -> Bytes32 {
    let (source_hash, _) =
        tag_file::parse(include_str!("../../circuits/lib/src/policy_tag.nr"))
            .expect("policy_tag.nr carries the policy source hash");
    source_hash
}

fn state_tag_of(profile: Profile, policy: PolicyPair) -> Bytes32 {
    state_tag::<ReferencePolicy>(profile.hash, policy.policy_source_hash)
        .expect("a canonical policy source hash")
}

fn shielded(id: &str) -> Result<usize, MoveError> {
    SHIELDED
        .iter()
        .position(|p| p.id == id)
        .ok_or_else(|| MoveError::Unknown(id.to_owned()))
}

fn account_id(id: &str) -> Result<&'static str, MoveError> {
    ["operator", "blocked_funds", "payee", "sanctioned"]
        .into_iter()
        .find(|a| *a == id)
        .ok_or_else(|| MoveError::Unknown(id.to_owned()))
}

fn pool_call<'a>(
    actor: usize,
    built: &'a Built,
    proof: &'a CircuitProof,
) -> PoolCall<'a> {
    let actor = SHIELDED[actor].id;
    match built {
        Built::Deposit { payload, note, .. } => PoolCall::Deposit {
            actor,
            proof,
            payload,
            note,
        },
        Built::Transfer {
            payload, outputs, ..
        } => PoolCall::Transfer {
            actor,
            proof,
            payload,
            outputs,
        },
        Built::Withdraw { payload, .. } => PoolCall::Withdraw {
            actor,
            proof,
            payload,
        },
        Built::WithdrawBlocked => PoolCall::WithdrawBlocked { actor, proof },
    }
}

fn sent_call(sent: Sent) -> PoolCall<'static> {
    match sent {
        Sent::Claim { caller } => PoolCall::Claim { caller },
        Sent::BlockDestination(destination) => PoolCall::BlockDestination(destination),
        Sent::SetPolicy { activation } => PoolCall::SetPolicy { activation },
    }
}

/// The pool call that carries a proof, its public inputs in calldata order.
fn calldata(proved: &CircuitProof, built: &Built) -> Bytes {
    use abi::IShieldedPool as P;
    let pi = &proved.public_inputs;
    let b = |i: usize| B256::from_slice(pi[i].as_ref());
    let u = |i: usize| U256::from_be_slice(pi[i].as_ref());
    let a = |i: usize| Address::from_slice(&pi[i].as_ref()[12..]);
    let proof = Bytes::from(proved.proof.clone());
    match built {
        Built::Deposit { payload, .. } => {
            use deposit_idx as d;
            P::depositCall {
                p: P::DepositParams {
                    proof,
                    commitment: b(d::COMMITMENT),
                    token: u(d::TOKEN),
                    amount: u(d::AMOUNT),
                    attestationRoot: b(d::ATTESTATION_ROOT),
                    velocityNullifier: b(d::VELOCITY_NULLIFIER),
                    complianceCommitmentOut: b(d::COMPLIANCE_COMMITMENT_OUT),
                    epoch: u(d::EPOCH),
                    epochSeconds: u(d::EPOCH_SECONDS),
                    policySourceHash: b(d::POLICY_SOURCE_HASH),
                    commitmentRoot: b(d::COMMITMENT_ROOT),
                    attesterRevocationRoot: b(d::ATTESTER_REVOCATION_ROOT),
                    minAcceptedGeneration: u(d::MIN_ACCEPTED_GENERATION),
                    payloadCommitment: b(d::PAYLOAD_COMMITMENT),
                    encryptedNotes: payload.encode().into(),
                },
            }
            .abi_encode()
        }
        Built::Transfer { payload, .. } => {
            use transfer_idx as t;
            P::transferCall {
                p: P::TransferParams {
                    proof,
                    nullifier0: b(t::NULLIFIER_0),
                    nullifier1: b(t::NULLIFIER_1),
                    commitmentOut0: b(t::COMMITMENT_OUT_0),
                    commitmentOut1: b(t::COMMITMENT_OUT_1),
                    commitmentRoot: b(t::COMMITMENT_ROOT),
                    velocityNullifier: b(t::VELOCITY_NULLIFIER),
                    complianceCommitmentOut: b(t::COMPLIANCE_COMMITMENT_OUT),
                    epoch: u(t::EPOCH),
                    epochSeconds: u(t::EPOCH_SECONDS),
                    policySourceHash: b(t::POLICY_SOURCE_HASH),
                    attestationRoot: b(t::ATTESTATION_ROOT),
                    attesterRevocationRoot: b(t::ATTESTER_REVOCATION_ROOT),
                    minAcceptedGeneration: u(t::MIN_ACCEPTED_GENERATION),
                    payloadCommitment: b(t::PAYLOAD_COMMITMENT),
                    encryptedNotes: payload.encode().into(),
                },
            }
            .abi_encode()
        }
        Built::Withdraw { payload, .. } => {
            use withdraw_idx as w;
            P::withdrawCall {
                p: P::WithdrawParams {
                    proof,
                    nullifier: b(w::NULLIFIER),
                    token: u(w::TOKEN),
                    amount: u(w::AMOUNT),
                    recipient: a(w::RECIPIENT),
                    commitmentRoot: b(w::COMMITMENT_ROOT),
                    velocityNullifier: b(w::VELOCITY_NULLIFIER),
                    complianceCommitmentOut: b(w::COMPLIANCE_COMMITMENT_OUT),
                    epoch: u(w::EPOCH),
                    epochSeconds: u(w::EPOCH_SECONDS),
                    policySourceHash: b(w::POLICY_SOURCE_HASH),
                    attestationRoot: b(w::ATTESTATION_ROOT),
                    attesterRevocationRoot: b(w::ATTESTER_REVOCATION_ROOT),
                    minAcceptedGeneration: u(w::MIN_ACCEPTED_GENERATION),
                    payloadCommitment: b(w::PAYLOAD_COMMITMENT),
                    encryptedNotes: payload.encode().into(),
                },
            }
            .abi_encode()
        }
        Built::WithdrawBlocked => {
            use ungated_idx as g;
            P::withdrawBlockedCall {
                p: P::WithdrawBlockedParams {
                    proof,
                    nullifier: b(g::NULLIFIER),
                    token: u(g::TOKEN),
                    amount: u(g::AMOUNT),
                    recipient: a(g::RECIPIENT),
                    commitmentRoot: b(g::COMMITMENT_ROOT),
                },
            }
            .abi_encode()
        }
    }
    .into()
}
