//! One run of a scenario, with no chain or prover I/O. A shell, the native tests or the
//! wasm build, proves what `prepare` asks for, sends what `call` returns, and hands back the
//! receipt or the revert. The run keeps the client-side trees and notes and records each
//! step of the demo trace (`trace.rs`).

use std::collections::{
    BTreeMap,
    BTreeSet,
};

use alloy_primitives::{
    Address,
    B256,
    Bytes,
    Log,
    U256,
};
use alloy_sol_types::SolCall;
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
    circuit::Witness,
    crypto::{
        encryption::encrypt_note,
        poseidon::poseidon4,
    },
    domain::{
        encrypted::EncryptedTransferNotes,
        note::Note,
        proof::{
            DepositProof,
            TransferProof,
            WithdrawProof,
        },
        witness::{
            DepositWitness,
            TransferWitness,
            WithdrawWitness,
        },
    },
    scenario::{
        GENESIS_TIMESTAMP,
        Move,
        Payout,
        SCENARIOS,
        Scenario,
        ShieldedPersona,
    },
    trace::{
        header,
        musdc,
    },
    tree::{
        AttestationTree,
        CommitmentTree,
        b256_to_bytes,
        bytes_to_b256,
    },
};

pub mod abi {
    alloy_sol_types::sol! {
        interface IShieldedPool {
            function deposit(
                bytes calldata proof,
                bytes32 commitment,
                address token,
                uint256 amount,
                address fundingAddress,
                bytes calldata encryptedNote
            ) external;
            function transfer(
                bytes calldata proof,
                bytes32[2] calldata inputNullifiers,
                bytes32[2] calldata outputCommitments,
                bytes32 root,
                bytes calldata encryptedNotes
            ) external;
            function withdraw(
                bytes calldata proof,
                bytes32 nullifier,
                address token,
                uint256 amount,
                address recipient,
                bytes32 root
            ) external;

            event Deposit(bytes32 indexed commitment, address indexed token, uint256 amount, bytes encryptedNote);
            event Transfer(
                bytes32 indexed nullifier1,
                bytes32 indexed nullifier2,
                bytes32 commitment1,
                bytes32 commitment2,
                bytes encryptedNotes
            );
            event Withdraw(bytes32 indexed nullifier, address indexed recipient, address indexed token, uint256 amount);
            event TokenAdded(address indexed token);
        }

        interface IAttestationRegistry {
            event AttestationAdded(
                bytes32 indexed leaf,
                bytes32 indexed subjectPubkeyHash,
                address indexed attester,
                uint64 issuedAt,
                uint64 expiresAt
            );
            event AttesterAdded(address indexed attester);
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

/// The deployed contracts and the operator account that sends every call.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Deployment {
    pub pool: Address,
    pub registry: Address,
    pub token: Address,
    pub operator: Address,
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
pub enum Prepared {
    /// Prove the witness, then send what `Run::call` returns for the proof.
    Prove(Witness),
    /// Send the call; there is nothing to prove.
    Send(Call),
}

#[derive(Debug, thiserror::Error)]
pub enum MoveError {
    #[error("`{0}` is not a persona or payout account of this scenario")]
    Unknown(String),
    #[error("The amount must be more than zero.")]
    Zero,
    #[error("The operator holds {0} to deposit; the amount must be at most that.")]
    OverFunding(String),
    #[error("{0} holds {1}; the amount must be at most that.")]
    NoCover(&'static str, String),
    #[error("{0} holds no unspent note")]
    NothingToWithdraw(&'static str),
    #[error("no withdraw has landed to send again")]
    NothingToReplay,
    #[error("a move is already waiting for its receipt")]
    Busy,
    #[error("no move is waiting for {0}")]
    Idle(&'static str),
    #[error("the chain's answer does not fit the move waiting for it")]
    Mismatch,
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

/// A move between `prepare` and its receipt or revert. The proof is set once `call` has
/// it.
enum Pending {
    Deposit {
        depositor: &'static ShieldedPersona,
        witness: DepositWitness,
        payload: Bytes,
        proof: Option<DepositProof>,
    },
    Transfer {
        sender: &'static ShieldedPersona,
        witness: TransferWitness,
        payload: Bytes,
        proof: Option<TransferProof>,
    },
    Withdraw {
        owner: &'static ShieldedPersona,
        witness: WithdrawWitness,
        proof: Option<WithdrawProof>,
    },
    Replay,
}

/// An attestation the registry published, as the client keeps it.
pub(crate) struct Attested {
    pub(crate) subject: B256,
    pub(crate) attester: Address,
    pub(crate) issued_at: u64,
    pub(crate) expires_at: u64,
}

/// A recorded note, opened with its recipient's viewing key, at its commitment-tree leaf.
pub(crate) struct Held {
    pub(crate) id: u32,
    pub(crate) recipient: &'static ShieldedPersona,
    pub(crate) note: Note,
    pub(crate) leaf: u64,
}

/// A withdraw that landed, kept so it can be sent again.
pub(crate) struct Withdrawal {
    pub(crate) owner: &'static ShieldedPersona,
    call: Call,
}

/// A scenario in progress. The shell is the only writer, so it holds the run by `&mut`.
pub struct Run {
    pub(crate) scenario: &'static Scenario,
    pub(crate) deployment: Deployment,
    rng: ChaCha20Rng,
    pub(crate) recorder: Recorder<'static>,
    last_id: u32,
    attestations: AttestationTree,
    pub(crate) attested: Vec<Attested>,
    commitments: CommitmentTree,
    pub(crate) notes: Vec<Held>,
    /// Nullifiers the pool's events published.
    pub(crate) spent: BTreeSet<B256>,
    /// Token balances folded from the token's events.
    pub(crate) balances: BTreeMap<Address, U256>,
    /// Every deposit's amount so far, for the withdraw's linkage claim.
    pub(crate) deposited: Vec<U256>,
    pub(crate) transferred: bool,
    pending: Option<Pending>,
    pub(crate) withdrawal: Option<Withdrawal>,
}

impl Run {
    /// A run on a freshly deployed chain; the shell then records its setup with
    /// `configure`, `onboard` and `fund`.
    pub fn new(scenario: &'static Scenario, deployment: Deployment) -> Self {
        Self::start(
            scenario,
            deployment,
            "pocs/private-payment/shielded-pool".into(),
        )
    }

    /// `new` with the header's `poc` given: `resume` takes it from the recorded trace,
    /// so the kit's path is not compiled into the wasm build.
    fn start(
        scenario: &'static Scenario,
        deployment: Deployment,
        poc: trace_recorder::Str<'static>,
    ) -> Self {
        Self {
            recorder: Recorder::new(header(
                scenario,
                deployment.token,
                deployment.operator,
                poc,
            )),
            scenario,
            deployment,
            rng: ChaCha20Rng::seed_from_u64(SEED),
            last_id: 0,
            attestations: AttestationTree::new(),
            attested: Vec::new(),
            commitments: CommitmentTree::new(),
            notes: Vec::new(),
            spent: BTreeSet::new(),
            balances: BTreeMap::new(),
            deposited: Vec::new(),
            transferred: false,
            pending: None,
            withdrawal: None,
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
        let mut run =
            Self::start(scenario, deployment, trace.header.poc.to_string().into());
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
                    let leaf: B256 = arg("leaf")?.parse().map_err(|_| bad("leaf"))?;
                    run.attestations.insert(&b256_to_bytes(&leaf));
                    run.attested.push(Attested {
                        subject: arg("subjectPubkeyHash")?
                            .parse()
                            .map_err(|_| bad("subjectPubkeyHash"))?,
                        attester: arg("attester")?
                            .parse()
                            .map_err(|_| bad("attester"))?,
                        issued_at: arg("issuedAt")?
                            .parse()
                            .map_err(|_| bad("issuedAt"))?,
                        expires_at: arg("expiresAt")?
                            .parse()
                            .map_err(|_| bad("expiresAt"))?,
                    });
                }
            }
        }
        let last = setup().last().ok_or_else(|| bad("none recorded"))?;
        for (id, balances) in &last.wallets {
            let address = match &**id {
                "operator" => deployment.operator,
                id => match scenario.payouts.iter().find(|p| p.id == id) {
                    Some(payout) => payout.address,
                    None => continue,
                },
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

    /// Builds the move's notes and witness. Draws from the run's seeded generator, so
    /// call it once per move.
    pub fn prepare(&mut self, step: &Move<'_>) -> Result<Prepared, MoveError> {
        if self.pending.is_some() {
            return Err(MoveError::Busy);
        }
        let token = self.deployment.token;
        let (pending, prepared) = match *step {
            Move::Deposit { actor, amount } => {
                let depositor = transactor(self.scenario, actor)?;
                let funds = self
                    .balances
                    .get(&self.deployment.operator)
                    .copied()
                    .unwrap_or_default();
                if amount == 0 {
                    return Err(MoveError::Zero);
                }
                if U256::from(amount) > funds {
                    return Err(MoveError::OverFunding(musdc(funds)));
                }
                let note = Note::new(
                    token,
                    U256::from(amount),
                    depositor.owner(),
                    &mut self.rng,
                );
                let payload = Bytes::from(
                    encrypt_note(
                        &note,
                        &depositor.viewing_key().derive_viewing_pubkey(),
                        &mut self.rng,
                    )
                    .to_bytes(),
                );
                let witness = self.deposit_witness(depositor, &note, &payload);
                let prepared = Prepared::Prove(Witness::Deposit(witness.clone()));
                (
                    Pending::Deposit {
                        depositor,
                        witness,
                        payload,
                        proof: None,
                    },
                    prepared,
                )
            }
            Move::Transfer { actor, to, amount } => {
                let sender = transactor(self.scenario, actor)?;
                let recipient = transactor(self.scenario, to)?;
                let paid = U256::from(amount);
                if paid.is_zero() {
                    return Err(MoveError::Zero);
                }
                let input = self
                    .unspent(sender)
                    .find(|held| held.note.amount >= paid)
                    .ok_or_else(|| {
                        let largest =
                            self.unspent(sender).map(|held| held.note.amount).max();
                        MoveError::NoCover(
                            sender.label,
                            musdc(largest.unwrap_or_default()),
                        )
                    })?;
                let (input_note, leaf) = (input.note.clone(), input.leaf);
                let proof = self
                    .commitments
                    .generate_commitment_proof(leaf)
                    .expect("a proof for a held leaf");
                // A fresh salt per ballast note, so its nullifier never repeats.
                let ballast = Note::zero(token, sender.owner(), &mut self.rng);
                let outputs = [
                    Note::new(token, paid, recipient.owner(), &mut self.rng),
                    Note::new(
                        token,
                        input_note.amount - paid,
                        sender.owner(),
                        &mut self.rng,
                    ),
                ];
                let payload = Bytes::from(
                    EncryptedTransferNotes::new(
                        encrypt_note(
                            &outputs[0],
                            &recipient.viewing_key().derive_viewing_pubkey(),
                            &mut self.rng,
                        ),
                        encrypt_note(
                            &outputs[1],
                            &sender.viewing_key().derive_viewing_pubkey(),
                            &mut self.rng,
                        ),
                    )
                    .to_bytes(),
                );
                // The ballast reuses the real input's path, which the circuit skips for a
                // zero amount.
                let witness = TransferWitness::new(
                    sender.spending_key(),
                    [input_note, ballast],
                    outputs,
                    [proof.clone(), proof],
                    self.commitment_root(),
                    &payload,
                );
                let prepared = Prepared::Prove(Witness::Transfer(witness.clone()));
                (
                    Pending::Transfer {
                        sender,
                        witness,
                        payload,
                        proof: None,
                    },
                    prepared,
                )
            }
            Move::Withdraw { actor, to } => {
                let owner = transactor(self.scenario, actor)?;
                let payout = payout(self.scenario, to)?;
                let held = self
                    .unspent(owner)
                    .last()
                    .ok_or(MoveError::NothingToWithdraw(owner.label))?;
                let (note, leaf) = (held.note.clone(), held.leaf);
                let witness = WithdrawWitness::new(
                    owner.spending_key(),
                    note,
                    self.commitments
                        .generate_commitment_proof(leaf)
                        .expect("a proof for a held leaf"),
                    self.commitment_root(),
                    payout.address,
                );
                let prepared = Prepared::Prove(Witness::Withdraw(witness.clone()));
                (
                    Pending::Withdraw {
                        owner,
                        witness,
                        proof: None,
                    },
                    prepared,
                )
            }
            Move::Replay => {
                let call = self
                    .withdrawal
                    .as_ref()
                    .ok_or(MoveError::NothingToReplay)?
                    .call
                    .clone();
                (Pending::Replay, Prepared::Send(call))
            }
        };
        self.pending = Some(pending);
        Ok(prepared)
    }

    /// The pool call that carries `proof` for the prepared move.
    pub fn call(&mut self, proof: &[u8]) -> Result<Call, MoveError> {
        let Deployment {
            pool,
            token,
            operator,
            ..
        } = self.deployment;
        let proof = Bytes::copy_from_slice(proof);
        let data = match self.pending.as_mut().ok_or(MoveError::Idle("a proof"))? {
            Pending::Deposit {
                witness,
                payload,
                proof: slot,
                ..
            } => {
                let proved = slot.insert(witness.proof(proof));
                abi::IShieldedPool::depositCall {
                    proof: proved.proof.clone(),
                    commitment: witness.commitment,
                    token,
                    amount: witness.amount,
                    fundingAddress: witness.funding_address,
                    encryptedNote: payload.clone(),
                }
                .abi_encode()
            }
            Pending::Transfer {
                witness,
                payload,
                proof: slot,
                ..
            } => {
                let proved = slot.insert(witness.proof(proof));
                abi::IShieldedPool::transferCall {
                    proof: proved.proof.clone(),
                    inputNullifiers: witness.nullifiers,
                    outputCommitments: witness.output_commitments,
                    root: witness.commitment_root,
                    encryptedNotes: payload.clone(),
                }
                .abi_encode()
            }
            Pending::Withdraw {
                witness,
                proof: slot,
                ..
            } => {
                let proved = slot.insert(witness.proof(proof));
                abi::IShieldedPool::withdrawCall {
                    proof: proved.proof.clone(),
                    nullifier: witness.nullifier,
                    token,
                    amount: witness.amount,
                    recipient: witness.recipient,
                    root: witness.commitment_root,
                }
                .abi_encode()
            }
            Pending::Replay => return Err(MoveError::Idle("a proof")),
        };
        Ok(Call {
            from: operator,
            to: pool,
            data: data.into(),
        })
    }

    /// Records the pending move's landed call as the next step.
    pub fn landed(&mut self, receipt: &Receipt) -> Result<&Step<'static>, MoveError> {
        match self.pending.take().ok_or(MoveError::Idle("a receipt"))? {
            Pending::Deposit {
                depositor,
                witness,
                proof: Some(proof),
                ..
            } => {
                let leaf = self.insert_commitment(witness.commitment);
                self.deposit(depositor, receipt, &proof, leaf);
            }
            Pending::Transfer {
                sender,
                witness,
                proof: Some(proof),
                ..
            } => {
                let leaf = self.insert_commitment(witness.output_commitments[0]);
                self.insert_commitment(witness.output_commitments[1]);
                self.transfer(sender, receipt, &proof, leaf);
            }
            Pending::Withdraw {
                owner,
                witness: _,
                proof: Some(proof),
            } => {
                self.withdraw(owner, receipt, &proof);
                self.withdrawal = Some(Withdrawal {
                    owner,
                    call: Call {
                        from: receipt.from,
                        to: receipt.to,
                        data: receipt.input.clone(),
                    },
                });
            }
            _ => return Err(MoveError::Mismatch),
        }
        Ok(self.last_step())
    }

    /// Records the pending move as refused: the wallet's simulation reverted with
    /// `revert`, so the call was never sent.
    pub fn refused(&mut self, revert: &[u8]) -> Result<&Step<'static>, MoveError> {
        match self.pending.take().ok_or(MoveError::Idle("a revert"))? {
            Pending::Deposit {
                depositor,
                proof: Some(proof),
                ..
            } if !self.is_attested(depositor) => {
                self.refuse(
                    Refused::UnattestedDeposit {
                        depositor,
                        proof: &proof,
                    },
                    revert,
                );
            }
            Pending::Replay => {
                let owner = self
                    .withdrawal
                    .as_ref()
                    .expect("a replay follows a withdraw")
                    .owner;
                self.refuse(Refused::WithdrawReplay { owner }, revert);
            }
            _ => return Err(MoveError::Mismatch),
        }
        Ok(self.last_step())
    }

    pub fn recorder(&self) -> &Recorder<'static> {
        &self.recorder
    }

    pub fn into_recorder(self) -> Recorder<'static> {
        self.recorder
    }

    /// Records the registry's attestations, in leaf order.
    pub(crate) fn attest(&mut self, leaf: B256, attested: Attested) {
        self.attestations.insert(&b256_to_bytes(&leaf));
        self.attested.push(attested);
    }

    /// The next artifact id.
    pub(crate) fn next_id(&mut self) -> u32 {
        self.last_id += 1;
        self.last_id
    }

    fn last_step(&self) -> &Step<'static> {
        self.recorder
            .steps()
            .last()
            .expect("a step was just recorded")
    }

    fn is_attested(&self, persona: &ShieldedPersona) -> bool {
        self.attested.iter().any(|a| a.subject == persona.owner().0)
    }

    /// The notes `persona` holds whose nullifier the pool has not published, oldest
    /// first.
    pub(crate) fn unspent<'a>(
        &'a self,
        persona: &'a ShieldedPersona,
    ) -> impl DoubleEndedIterator<Item = &'a Held> + 'a {
        let key = persona.spending_key();
        self.notes.iter().filter(move |held| {
            held.recipient.id == persona.id
                && !self.spent.contains(&held.note.nullifier(&key).0)
        })
    }

    fn insert_commitment(&mut self, commitment: B256) -> u64 {
        let leaf = self.commitments.len() as u64;
        self.commitments.insert(&b256_to_bytes(&commitment));
        leaf
    }

    fn commitment_root(&self) -> B256 {
        bytes_to_b256(&self.commitments.root().expect("a note in the pool"))
    }

    /// A deposit to an attested key proves against the registry's tree. One to a key the
    /// operator never attested proves against a one-leaf tree the depositor builds.
    fn deposit_witness(
        &self,
        depositor: &ShieldedPersona,
        note: &Note,
        payload: &[u8],
    ) -> DepositWitness {
        let operator = self.deployment.operator;
        let witness = |tree: &AttestationTree, index: usize, attested: &Attested| {
            DepositWitness::new(
                note,
                depositor.spending_key(),
                operator,
                bytes_to_b256(&tree.root().expect("an attestation root")),
                attested.attester,
                attested.issued_at,
                attested.expires_at,
                tree.generate_attestation_proof(index as u64)
                    .expect("an attestation proof"),
                payload,
            )
        };
        let owner = depositor.owner().0;
        if let Some(index) = self.attested.iter().position(|a| a.subject == owner) {
            return witness(&self.attestations, index, &self.attested[index]);
        }
        let own = Attested {
            subject: owner,
            attester: operator,
            issued_at: GENESIS_TIMESTAMP,
            expires_at: 0,
        };
        let mut tree = AttestationTree::new();
        tree.insert(&b256_to_bytes(&poseidon4(
            owner,
            B256::left_padding_from(operator.as_slice()),
            B256::from(U256::from(own.issued_at)),
            B256::ZERO,
        )));
        witness(&tree, 0, &own)
    }
}

/// A pool call the wallet refused in simulation.
pub(crate) enum Refused<'a> {
    /// The landed withdraw sent again, unchanged.
    WithdrawReplay { owner: &'static ShieldedPersona },
    /// A deposit proved against an attestation tree the depositor built.
    UnattestedDeposit {
        depositor: &'static ShieldedPersona,
        proof: &'a DepositProof,
    },
}

fn transactor(
    scenario: &Scenario,
    id: &str,
) -> Result<&'static ShieldedPersona, MoveError> {
    scenario
        .transactors
        .iter()
        .copied()
        .find(|p| p.id == id)
        .ok_or_else(|| MoveError::Unknown(id.to_owned()))
}

fn payout(scenario: &'static Scenario, id: &str) -> Result<&'static Payout, MoveError> {
    scenario
        .payouts
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| MoveError::Unknown(id.to_owned()))
}
