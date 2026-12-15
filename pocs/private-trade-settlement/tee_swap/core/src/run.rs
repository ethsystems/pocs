//! One run of a scenario, with no chain, prover or server I/O. A shell, the native tests
//! or the wasm build, proves what `prepare` asks for, sends what `call` returns on the chain
//! it names and hands back the receipt, asks the TEE with `serve`, and moves both
//! chains' clocks for a warp. The run keeps the parties' keys, notes and trees and the
//! mock TEE's state, and records each step of the demo trace (`trace.rs`).

use alloy_primitives::{
    Address,
    B256,
    Bytes,
    Log,
    U256,
};
use alloy_sol_types::SolCall;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::{
    Deserialize,
    Serialize,
};
use trace_recorder::{
    Artifact,
    Phase,
    Recorder,
    Step,
};

use crate::{
    circuit::{
        TransferProof,
        TransferWitness,
    },
    domain::{
        note::Note,
        stealth::{
            EphemeralKeyPair,
            MetaKeyPair,
        },
        swap::{
            PartySubmission,
            SwapAnnouncement,
            SwapTerms,
        },
    },
    merkle_tree::LocalMerkleTree,
    party::{
        ClaimOutput,
        PartyRole,
        RefundOutput,
        prepare_claim,
        prepare_lock,
        prepare_refund,
    },
    scenario::{
        CHAIN_A,
        DEADLINE,
        Move,
        Party,
        SCENARIOS,
        Scenario,
        VALUE_A,
        VALUE_B,
    },
    tee::{
        Mismatch,
        SwapLockData,
        verify_swap,
    },
    trace::header,
};

pub(crate) mod abi {
    alloy_sol_types::sol! {
        interface IPrivateUTXO {
            function fund(bytes32 commitment) external;
            function transfer(
                bytes calldata proof,
                bytes32 nullifier,
                bytes32 root,
                bytes32 newCommitment,
                uint256 timeout,
                bytes32 pkStealth,
                bytes32 hSwap,
                bytes32 hR,
                bytes32 hMeta,
                bytes32 hEnc
            ) external;

            event SwapNoteLocked(
                bytes32 indexed commitment,
                uint256 timeout,
                bytes32 pkStealth,
                bytes32 hSwap,
                bytes32 hR,
                bytes32 hMeta,
                bytes32 hEnc
            );
            event NoteCreated(bytes32 indexed commitment);
            event NoteSpent(bytes32 indexed nullifier);

            error InvalidProof();
            error NullifierAlreadySpent();
            error InvalidRoot();
            error ClaimExpired();
            error RefundNotReady();
            error OnlyOwner();
        }

        interface ITeeLock {
            function announceSwap(
                bytes32 swapId,
                bytes32 ephemeralKeyA,
                bytes32 ephemeralKeyB,
                bytes32 encryptedSaltA,
                bytes32 encryptedSaltB
            ) external;

            event SwapRevealed(bytes32 indexed swapId);
        }
    }
}

/// Seeds every key, salt and ephemeral key, so a run that plays the same moves after
/// the same setup builds the same notes and public inputs, and a recorded proof still
/// fits.
const SEED: u64 = 0x5eed;

/// A refund's gas limit. It is sent without a gas estimate, so a refund the contract
/// refuses is mined and reverts, as the trace records it.
const REFUND_GAS: u64 = 5_000_000;

/// The swap's agreed nonce.
const NONCE: B256 = B256::repeat_byte(0xFF);

/// The contracts on one chain.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Contracts {
    pub private_utxo: Address,
    pub tee_lock: Address,
}

/// Both chains' contracts and the one account that sends every call, the TEE's
/// announcement included.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Deployment {
    pub chain_a: Contracts,
    pub chain_b: Contracts,
    pub operator: Address,
}

impl Deployment {
    /// The contracts on the chain that holds `party`'s side.
    pub fn on(&self, party: Party) -> &Contracts {
        match party {
            Party::Alice => &self.chain_a,
            Party::Bob => &self.chain_b,
        }
    }
}

/// A mined transaction.
#[derive(Debug, Clone)]
pub struct Receipt {
    pub tx_hash: B256,
    pub block_number: u64,
    pub gas_used: u64,
    pub from: Address,
    pub to: Address,
    pub input: Bytes,
    pub logs: Vec<Log>,
    /// The revert data of a call that was mined and reverted.
    pub revert: Option<Bytes>,
}

/// A call for the shell to send on `chain`. With `gas` set it goes out with that limit
/// and no estimate, so it is mined even when it reverts.
#[derive(Debug, Clone, Serialize)]
pub struct Call {
    pub chain: u64,
    pub from: Address,
    pub to: Address,
    pub data: Bytes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas: Option<u64>,
}

/// What a party sends the TEE, or the TEE's own stop.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TeeRequest {
    Submit(PartySubmission),
    Halt,
}

/// What the shell does with a prepared move.
#[derive(Debug)]
pub enum Prepared {
    /// Prove the witness, then send what `Run::call` returns for the proof.
    Prove(TransferWitness),
    /// Send the call; there is nothing to prove.
    Send(Call),
    /// Deliver the request to the TEE, then record its answer with `Run::serve`.
    Service(TeeRequest),
    /// Move both chains' clocks to `timestamp` and mine a block on each. Nothing is
    /// recorded; go on to the next move.
    Warp { timestamp: u64 },
}

#[derive(Debug, thiserror::Error)]
pub enum MoveError {
    #[error("{0:?} has not locked")]
    NotLocked(Party),
    #[error("the TEE has announced no swap")]
    NotAnnounced,
    #[error("the TEE has stopped")]
    TeeStopped,
    #[error("the TEE refuses the submissions: {0}")]
    Refused(#[from] Mismatch),
    #[error("a move is already waiting for its outcome")]
    Busy,
    #[error("no move is waiting for {0}")]
    Idle(&'static str),
    #[error("the trace has no copy for this outcome")]
    NoCopy,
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

/// One value per party.
#[derive(Debug, Default)]
pub(crate) struct PerParty<T> {
    pub(crate) alice: T,
    pub(crate) bob: T,
}

impl<T> PerParty<T> {
    pub(crate) const fn get(&self, party: Party) -> &T {
        match party {
            Party::Alice => &self.alice,
            Party::Bob => &self.bob,
        }
    }

    pub(crate) const fn get_mut(&mut self, party: Party) -> &mut T {
        match party {
            Party::Alice => &mut self.alice,
            Party::Bob => &mut self.bob,
        }
    }
}

/// What a party can spend now, or take back alone after the deadline.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Holding {
    pub(crate) amount: u64,
    /// The recorded note that backs `amount`, while there is one.
    pub(crate) note: Option<u32>,
}

/// A party's holdings of each side's asset, USD (Alice's side) and BOND (Bob's).
#[derive(Debug, Default)]
pub(crate) struct Wallet {
    usd: Holding,
    bond: Holding,
}

impl Wallet {
    pub(crate) const fn leg(&self, leg: Party) -> &Holding {
        match leg {
            Party::Alice => &self.usd,
            Party::Bob => &self.bond,
        }
    }

    pub(crate) const fn leg_mut(&mut self, leg: Party) -> &mut Holding {
        match leg {
            Party::Alice => &mut self.usd,
            Party::Bob => &mut self.bond,
        }
    }
}

/// A party's landed lock, which later steps cite and check against.
#[derive(Debug)]
pub(crate) struct Lock {
    pub(crate) tx: u32,
    pub(crate) leaf: u64,
    pub(crate) note: Note,
    /// The lock's `SwapNoteLocked` event, as the mined receipt carries it.
    pub(crate) event: SwapLockData,
    pub(crate) ephemeral: EphemeralKeyPair,
    pub(crate) submission: PartySubmission,
}

/// A transaction that spent a note, by its nullifier.
#[derive(Debug)]
pub(crate) struct Spend {
    pub(crate) tx: u32,
    pub(crate) nullifier: B256,
}

/// The mock TEE: the submission it holds, and the swap it matched.
#[derive(Debug, Default)]
struct Tee {
    first: Option<Party>,
    announcement: Option<SwapAnnouncement>,
    stopped: bool,
}

/// A move between `prepare` and its outcome. The proof is set once `call` has it.
enum Pending {
    Lock {
        party: Party,
        lock: Box<crate::party::LockOutput>,
        proof: Option<TransferProof>,
    },
    Claim {
        party: Party,
        claim: ClaimOutput,
        proof: Option<TransferProof>,
    },
    Refund {
        party: Party,
        refund: RefundOutput,
        proof: Option<TransferProof>,
    },
    Submit {
        party: Party,
    },
    Halt,
    Announce,
}

/// A scenario in progress. The shell is the only writer, so it holds the run by `&mut`.
pub struct Run {
    pub(crate) scenario: &'static Scenario,
    pub(crate) deployment: Deployment,
    rng: ChaCha20Rng,
    pub(crate) recorder: Recorder<'static>,
    last_id: u32,
    pub(crate) keys: PerParty<MetaKeyPair>,
    terms: SwapTerms,
    starting: PerParty<Note>,
    /// The commitment tree of the chain that holds each party's side, as its client
    /// mirrors it.
    trees: PerParty<LocalMerkleTree>,
    pub(crate) wallets: PerParty<Wallet>,
    pub(crate) locks: PerParty<Option<Lock>>,
    pub(crate) submissions: PerParty<Option<u32>>,
    /// Each party's claim of the other side's lock.
    pub(crate) claims: PerParty<Option<Spend>>,
    tee: Tee,
    pending: Option<Pending>,
}

impl Run {
    /// A run on two freshly deployed chains; the shell then records the setup with
    /// `fund` and `funded` for each party, then `attested`.
    pub fn new(scenario: &'static Scenario, deployment: Deployment) -> Self {
        Self::start(
            scenario,
            deployment,
            "pocs/private-trade-settlement/tee_swap".into(),
        )
    }

    /// `new` with the header's `poc` given: `resume` takes it from the recorded trace,
    /// so the kit's path is not compiled into the wasm build.
    fn start(
        scenario: &'static Scenario,
        deployment: Deployment,
        poc: trace_recorder::Str<'static>,
    ) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(SEED);
        let keys = PerParty {
            alice: MetaKeyPair::generate(&mut rng),
            bob: MetaKeyPair::generate(&mut rng),
        };
        let asset = |party: Party| B256::repeat_byte(party as u8 + 1);
        let chain_id =
            |party: Party| B256::left_padding_from(&party.chain().to_be_bytes());
        let timeout = B256::left_padding_from(&DEADLINE.to_be_bytes());
        let starting = PerParty {
            alice: Note::new(
                chain_id(Party::Alice),
                VALUE_A,
                asset(Party::Alice),
                keys.alice.pk_x(),
                B256::ZERO,
                B256::ZERO,
                &mut rng,
            ),
            bob: Note::new(
                chain_id(Party::Bob),
                VALUE_B,
                asset(Party::Bob),
                keys.bob.pk_x(),
                B256::ZERO,
                B256::ZERO,
                &mut rng,
            ),
        };
        let terms = SwapTerms::new(
            chain_id(Party::Alice),
            chain_id(Party::Bob),
            VALUE_A,
            VALUE_B,
            asset(Party::Alice),
            asset(Party::Bob),
            timeout,
            keys.alice.pk_x(),
            keys.bob.pk_x(),
            NONCE,
        );
        Self {
            recorder: Recorder::new(header(scenario, &deployment, &keys, poc)),
            scenario,
            deployment,
            rng,
            last_id: 0,
            keys,
            terms,
            starting,
            trees: PerParty::default(),
            wallets: PerParty::default(),
            locks: PerParty::default(),
            submissions: PerParty::default(),
            claims: PerParty::default(),
            tee: Tee::default(),
            pending: None,
        }
    }

    /// Picks up a recorded scenario after its setup steps, on chains loaded with the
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
        for step in trace.steps.iter().take_while(|s| s.phase == Phase::Setup) {
            for artifact in &step.artifacts {
                run.last_id = run.last_id.max(artifact.id());
                let Artifact::Tx(tx) = artifact else { continue };
                for created in tx.events.iter().filter(|e| &*e.name == "NoteCreated") {
                    let party = Party::BOTH
                        .into_iter()
                        .find(|p| {
                            created.args.get("commitment").map(|c| &**c)
                                == Some(&*run.starting.get(*p).commitment().0.to_string())
                        })
                        .ok_or_else(|| {
                            ResumeError::Setup(
                                "a funded note this run does not rebuild".into(),
                            )
                        })?;
                    run.fund_state(party);
                }
            }
            run.recorder
                .push(Step::deserialize(serde_json::to_value(step)?)?);
        }
        Ok(run)
    }

    pub fn scenario(&self) -> &'static Scenario {
        self.scenario
    }

    /// The setup call that creates `party`'s starting note on its chain.
    pub fn fund(&self, party: Party) -> Call {
        let data = abi::IPrivateUTXO::fundCall {
            commitment: self.starting.get(party).commitment().0,
        }
        .abi_encode();
        self.call_on(party, data, None)
    }

    /// Builds the move's notes, keys and witness, or the TEE request, call or warp it
    /// takes. Draws from the run's seeded generator, so call it once per move.
    pub fn prepare(&mut self, step: &Move) -> Result<Prepared, MoveError> {
        if self.pending.is_some() {
            return Err(MoveError::Busy);
        }
        let (pending, prepared) = match *step {
            Move::Lock { actor } => {
                let tree = self.trees.get(actor);
                let lock = prepare_lock(
                    &self.terms,
                    self.keys.get(actor),
                    &self.keys.get(actor.other()).pk.into(),
                    self.starting.get(actor),
                    &tree.generate_proof(0).expect("the starting note's leaf"),
                    tree.current_root().expect("a funded tree"),
                    &mut self.rng,
                );
                let prepared = Prepared::Prove(lock.witness.clone());
                (
                    Pending::Lock {
                        party: actor,
                        lock: Box::new(lock),
                        proof: None,
                    },
                    prepared,
                )
            }
            Move::Submit { actor } => {
                if self.tee.stopped {
                    return Err(MoveError::TeeStopped);
                }
                let lock = self.lock(actor)?;
                let prepared =
                    Prepared::Service(TeeRequest::Submit(lock.submission.clone()));
                (Pending::Submit { party: actor }, prepared)
            }
            Move::Halt => (Pending::Halt, Prepared::Service(TeeRequest::Halt)),
            Move::Announce => {
                let announcement = self
                    .tee
                    .announcement
                    .as_ref()
                    .ok_or(MoveError::NotAnnounced)?;
                let data = abi::ITeeLock::announceSwapCall {
                    swapId: announcement.swap_id,
                    ephemeralKeyA: announcement.ephemeral_key_a,
                    ephemeralKeyB: announcement.ephemeral_key_b,
                    encryptedSaltA: announcement.encrypted_salt_a,
                    encryptedSaltB: announcement.encrypted_salt_b,
                }
                .abi_encode();
                let call = Call {
                    chain: CHAIN_A,
                    from: self.deployment.operator,
                    to: self.deployment.chain_a.tee_lock,
                    data: data.into(),
                    gas: None,
                };
                (Pending::Announce, Prepared::Send(call))
            }
            Move::Deadline => {
                return Ok(Prepared::Warp {
                    timestamp: DEADLINE + 1,
                });
            }
            Move::Claim { actor } => {
                let announcement = self
                    .tee
                    .announcement
                    .as_ref()
                    .ok_or(MoveError::NotAnnounced)?;
                let lock = locked(&self.locks, actor.other())?;
                let tree = self.trees.get(actor.other());
                let claim = prepare_claim(
                    announcement,
                    self.keys.get(actor),
                    &lock.ephemeral.r_pub.into(),
                    &self.terms,
                    role(actor),
                    &tree.generate_proof(lock.leaf).expect("the lock's leaf"),
                    tree.current_root().expect("a funded tree"),
                    &mut self.rng,
                );
                let prepared = Prepared::Prove(claim.witness.clone());
                (
                    Pending::Claim {
                        party: actor,
                        claim,
                        proof: None,
                    },
                    prepared,
                )
            }
            Move::Refund { actor } => {
                let lock = locked(&self.locks, actor)?;
                let tree = self.trees.get(actor);
                let refund = prepare_refund(
                    &lock.note,
                    &self.keys.get(actor).sk,
                    &tree.generate_proof(lock.leaf).expect("the lock's leaf"),
                    tree.current_root().expect("a funded tree"),
                    &mut self.rng,
                );
                let prepared = Prepared::Prove(refund.witness.clone());
                (
                    Pending::Refund {
                        party: actor,
                        refund,
                        proof: None,
                    },
                    prepared,
                )
            }
        };
        self.pending = Some(pending);
        Ok(prepared)
    }

    /// The `PrivateUTXO.transfer` call that carries `proof` for the prepared move, on
    /// the chain that holds the spent note.
    pub fn call(&mut self, proof: &[u8]) -> Result<Call, MoveError> {
        let (spent_on, witness, slot, gas) =
            match self.pending.as_mut().ok_or(MoveError::Idle("a proof"))? {
                Pending::Lock { party, lock, proof } => {
                    (*party, &lock.witness, proof, None)
                }
                Pending::Claim {
                    party,
                    claim,
                    proof,
                } => (party.other(), &claim.witness, proof, None),
                Pending::Refund {
                    party,
                    refund,
                    proof,
                } => (*party, &refund.witness, proof, Some(REFUND_GAS)),
                _ => return Err(MoveError::Idle("a proof")),
            };
        let p = slot
            .insert(TransferProof::new(
                Bytes::copy_from_slice(proof),
                witness.public_inputs(),
            ))
            .clone();
        let data = abi::IPrivateUTXO::transferCall {
            proof: p.proof,
            nullifier: p.public_inputs.nullifier,
            root: p.public_inputs.root,
            newCommitment: p.public_inputs.new_commitment,
            timeout: U256::from_be_bytes(p.public_inputs.timeout.0),
            pkStealth: p.public_inputs.pk_stealth,
            hSwap: p.public_inputs.h_swap,
            hR: p.public_inputs.h_r,
            hMeta: p.public_inputs.h_meta,
            hEnc: p.public_inputs.h_enc,
        }
        .abi_encode();
        Ok(self.call_on(spent_on, data, gas))
    }

    /// Records the pending move's mined call as the next step. A refund that was mined
    /// and reverted carries its revert data in `receipt`.
    pub fn landed(&mut self, receipt: &Receipt) -> Result<&Step<'static>, MoveError> {
        let step = match self.pending.take().ok_or(MoveError::Idle("a receipt"))? {
            Pending::Refund {
                party,
                proof: Some(proof),
                ..
            } if receipt.revert.is_some() => self.refund_refused(party, &proof, receipt),
            _ if receipt.revert.is_some() => return Err(MoveError::NoCopy),
            Pending::Lock {
                party,
                lock,
                proof: Some(proof),
            } => {
                let tree = self.trees.get_mut(party);
                let leaf = tree.len() as u64;
                tree.insert_commitment(&lock.locked_note.commitment());
                self.locked(party, *lock, proof, leaf, receipt)
            }
            Pending::Claim {
                party,
                claim,
                proof: Some(proof),
            } => {
                self.trees
                    .get_mut(party.other())
                    .insert_commitment(&claim.output_note.commitment());
                self.claimed(party, &proof, receipt)
            }
            Pending::Refund {
                party,
                refund,
                proof: Some(proof),
            } => {
                self.trees
                    .get_mut(party)
                    .insert_commitment(&refund.output_note.commitment());
                self.refunded(party, &proof, receipt)
            }
            Pending::Announce => {
                let announcement = self
                    .tee
                    .announcement
                    .clone()
                    .ok_or(MoveError::NotAnnounced)?;
                self.announced(&announcement, receipt)
            }
            _ => return Err(MoveError::NoCopy),
        };
        self.record(step);
        Ok(self.last_step())
    }

    /// Answers the pending TEE request with the mock TEE and records the step: the
    /// first submission is held, the second is checked against both locks, and a halt
    /// stops the TEE.
    pub fn serve(&mut self) -> Result<&Step<'static>, MoveError> {
        let step = match self.pending.take().ok_or(MoveError::Idle("the TEE"))? {
            Pending::Submit { party } => {
                let verified = match self.tee.first {
                    None => {
                        self.tee.first = Some(party);
                        false
                    }
                    Some(first) => {
                        let (a, b) = (self.lock(first)?, self.lock(party)?);
                        let announcement = verify_swap(
                            &a.submission,
                            &b.submission,
                            &a.event,
                            &b.event,
                        )?;
                        self.tee.announcement = Some(announcement);
                        true
                    }
                };
                let submission = self.lock(party)?.submission.clone();
                self.submitted(party, &submission, verified)
            }
            Pending::Halt => {
                self.tee.stopped = true;
                self.tee_stopped()
            }
            _ => return Err(MoveError::Idle("the TEE")),
        };
        self.record(step);
        Ok(self.last_step())
    }

    /// The wallet refused the pending call in simulation, so it was never mined. No
    /// recorded move ends this way, so the trace has no copy for it.
    pub fn refused(&mut self, _revert: &[u8]) -> Result<&Step<'static>, MoveError> {
        self.pending.take().ok_or(MoveError::Idle("a revert"))?;
        Err(MoveError::NoCopy)
    }

    pub fn recorder(&self) -> &Recorder<'static> {
        &self.recorder
    }

    pub fn into_recorder(self) -> Recorder<'static> {
        self.recorder
    }

    /// A setup note on `party`'s chain: the client's tree and wallet take it.
    pub(crate) fn fund_state(&mut self, party: Party) {
        let note = self.starting.get(party);
        self.trees
            .get_mut(party)
            .insert_commitment(&note.commitment());
        *self.wallets.get_mut(party).leg_mut(party) = Holding {
            amount: note.value,
            note: None,
        };
    }

    pub(crate) fn starting(&self, party: Party) -> &Note {
        self.starting.get(party)
    }

    /// The counterparty's locked note as `claimer` rebuilds it from the announcement.
    pub(crate) fn rebuilt(
        &self,
        claimer: Party,
        announcement: &SwapAnnouncement,
    ) -> Note {
        let lock = self
            .locks
            .get(claimer.other())
            .as_ref()
            .expect("both sides locked");
        crate::party::rebuild_locked_note(
            announcement,
            self.keys.get(claimer),
            &lock.ephemeral.r_pub.into(),
            &self.terms,
            role(claimer),
        )
    }

    /// The next artifact id.
    pub(crate) fn next_id(&mut self) -> u32 {
        self.last_id += 1;
        self.last_id
    }

    fn lock(&self, party: Party) -> Result<&Lock, MoveError> {
        locked(&self.locks, party)
    }

    fn call_on(&self, party: Party, data: Vec<u8>, gas: Option<u64>) -> Call {
        Call {
            chain: party.chain(),
            from: self.deployment.operator,
            to: self.deployment.on(party).private_utxo,
            data: data.into(),
            gas,
        }
    }

    fn last_step(&self) -> &Step<'static> {
        self.recorder
            .steps()
            .last()
            .expect("a step was just recorded")
    }
}

fn locked(locks: &PerParty<Option<Lock>>, party: Party) -> Result<&Lock, MoveError> {
    locks.get(party).as_ref().ok_or(MoveError::NotLocked(party))
}

const fn role(party: Party) -> PartyRole {
    match party {
        Party::Alice => PartyRole::A,
        Party::Bob => PartyRole::B,
    }
}
