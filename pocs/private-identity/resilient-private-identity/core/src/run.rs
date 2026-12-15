//! One run of a scenario, with no chain or prover I/O. A shell, the native tests or the
//! wasm build, proves what `prepare` asks for, then either sends what `call` returns and
//! hands back the receipt or the revert, or hands the proof over off the chain with
//! `message`. The run plays the holders, the relying parties and the MPC network, keeps
//! the identity tree, and records each step of the demo trace (`trace.rs`).

use std::collections::BTreeMap;

use alloy_primitives::{
    Address,
    B256,
    Bytes,
    Log,
    U256,
};
use alloy_sol_types::{
    SolCall,
    SolError,
    SolEvent,
};
use ark_bn254::{
    Fr,
    G1Affine,
};
use ark_ff::{
    AdditiveGroup,
    BigInteger,
    PrimeField,
    UniformRand,
};
use rand_chacha::{
    ChaCha20Rng,
    rand_core::SeedableRng,
};
use serde::{
    Deserialize,
    Serialize,
};
use sha2::{
    Digest,
    Sha256,
};
use trace_recorder::{
    Artifact,
    BalanceKind,
    Phase,
    Recorder,
    Step,
};

use crate::{
    circuit::{
        EnrollmentWitness,
        LinkWitness,
        MembershipWitness,
        Witness,
    },
    domain::voprf::{
        aggregate,
        blind,
        hash_to_curve,
        unblind,
        verify_dleq,
    },
    mpc::Network,
    poseidon::{
        hash_external_nullifier,
        hash_link,
    },
    scenario::{
        CHAIN_ID,
        Move,
        Party,
        Scenario,
    },
    trace::{
        AgeCheck,
        Attempt,
        Earlier,
        Proposal,
        Refusal,
        finish_header,
        header,
    },
    tree::LeanImtMerkleStore,
    types::{
        DleqProof,
        PartialEvaluation,
        Predicate,
        SvdwWitnesses,
    },
};

pub(crate) mod abi {
    alloy_sol_types::sol! {
        interface IIdentityTree {
            event LeafInserted(uint256 indexed index, uint256 leaf, uint256 enrollmentNullifier, uint256 newRoot);
            event LeafRemoved(uint256 leaf, uint256 newRoot);

            error DuplicateEnrollmentNullifier();
        }

        interface IEnrollment {
            function enroll(
                uint256 leaf,
                uint256 enrollmentNullifier,
                uint256 gIdX,
                uint256 gIdY,
                bytes calldata proof
            ) external payable;
            function unstake(uint256 leaf, uint256[] calldata siblingNodes) external;
            function proposeMPCPublicKey(uint256 x, uint256 y) external;
            function finalizeMPCPublicKey() external;
            function vetoPendingKey() external;

            event Enrolled(uint256 indexed leaf, uint256 enrollmentNullifier);
            event Unstaked(uint256 indexed leaf, address staker, uint256 amount);
            event MPCKeyProposed(uint256 x, uint256 y, uint256 activationBlock);
            event MPCKeyFinalized(uint256 x, uint256 y);
            event PendingKeyVetoed();

            error NotStaker();
            error TimelockNotExpired();
        }

        interface IIdentityVerifier {
            function verifyProof(
                bytes calldata proof,
                uint256 root,
                uint256 nullifier,
                uint256 externalNullifier,
                uint256 version,
                uint256 predicateType,
                uint256 predicateAttrIndex,
                uint256 predicateValue,
                uint256 predicateResult
            ) external;

            event ProofVerified(
                uint256 indexed nullifier,
                uint256 root,
                uint256 externalNullifier,
                uint256 version,
                uint256 predicateType,
                uint256 predicateAttrIndex,
                uint256 predicateValue,
                uint256 predicateResult
            );

            error NullifierUsed();
        }
    }
}

use abi::{
    IEnrollment,
    IIdentityTree,
    IIdentityVerifier,
};

/// Seeds every network secret, blinding factor, salt and identity secret, so a run
/// that plays the same moves after the same setup builds the same requests and public
/// inputs, and a recorded proof still fits.
const SEED: u64 = 0x5eed;
const THRESHOLD: usize = 4;
const NODES: usize = 7;
const VERSION: u32 = 1;
/// age_over_18 == 1.
const AGE_OVER_18: Predicate = Predicate {
    predicate_type: 1,
    attr_index: 0,
    value: Fr::ZERO,
};

/// The deployed contracts, and the node's accounts by the index a `Party` names.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Deployment {
    pub identity_tree: Address,
    pub enrollment: Address,
    pub identity_verifier: Address,
    pub accounts: Vec<Address>,
}

/// A mined, successful transaction.
#[derive(Debug, Clone)]
pub struct Receipt {
    pub tx_hash: B256,
    pub block_number: u64,
    pub gas_used: u64,
    pub effective_gas_price: u128,
    pub from: Address,
    pub to: Address,
    pub input: Bytes,
    pub logs: Vec<Log>,
}

/// A call for the shell to send, with `value` wei, after it mines `mine` empty blocks.
#[derive(Debug, Clone, Serialize)]
pub struct Call {
    pub from: Address,
    pub to: Address,
    pub data: Bytes,
    #[serde(skip_serializing_if = "U256::is_zero")]
    pub value: U256,
    #[serde(skip_serializing_if = "is_zero")]
    pub mine: u64,
}

/// Where a proof goes when no transaction carries it.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Route {
    pub channel: &'static str,
    pub from: &'static str,
    pub to: &'static str,
}

/// What the shell does with a prepared move.
#[derive(Debug)]
pub enum Prepared {
    /// Prove the witness, then send what `Run::call` returns for the proof.
    Prove(Witness),
    /// Prove the witness, then hand the proof over with `Run::message`.
    Present { witness: Witness, route: Route },
    /// Send the call; there is nothing to prove.
    Send(Call),
}

#[derive(Debug, thiserror::Error)]
pub enum MoveError {
    #[error("`{0}` is not a party of this scenario")]
    Unknown(String),
    #[error("{0} has no enrollment tag to enroll with")]
    NoTag(&'static str),
    #[error("{0} is not enrolled")]
    NotEnrolled(&'static str),
    #[error("{0} holds no proof to submit")]
    NothingToSubmit(&'static str),
    #[error("no MPC key is proposed")]
    NoProposal,
    #[error("the MPC network did not answer with enough valid evaluations")]
    Evaluation,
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

/// A move between `prepare` and its outcome. The proof is set once `call` has it.
enum Pending {
    Evaluate {
        holder: usize,
        user_id: String,
        witness: LinkWitness,
    },
    Enroll {
        holder: usize,
        witness: EnrollmentWitness,
        proof: Option<Bytes>,
    },
    Prove {
        relying_party: &'static Party,
        check: AgeCheck,
        witness: MembershipWitness,
    },
    Submit {
        relying_party: &'static Party,
    },
    Unstake {
        actor: &'static Party,
    },
    Propose {
        network: Network,
    },
    Finalize,
    Veto,
}

/// The enrollment tag a holder combined, with what its enrollment proof needs.
struct Tag {
    g_id: G1Affine,
    raw_nullifier: G1Affine,
    mpc_public_key: G1Affine,
    dleq: DleqProof,
}

/// A holder's leaf in the identity tree.
struct Enrolled {
    identity_secret: Fr,
    leaf: Fr,
    index: usize,
}

struct Holder {
    party: &'static Party,
    attrs: [Fr; 4],
    /// The user ids it has asked the MPC network about.
    asked: Vec<String>,
    tag: Option<Tag>,
    enrolled: Option<Enrolled>,
}

/// A membership proof a holder handed to a relying party.
struct Presented {
    relying_party: &'static str,
    witness: MembershipWitness,
    proof: Bytes,
}

/// The MPC networks: the one whose key the registry trusts, and a proposed one.
struct Networks {
    active: Network,
    proposed: Option<Network>,
    proposals: usize,
}

/// A scenario in progress. The shell is the only writer, so it holds the run by `&mut`.
pub struct Run {
    pub(crate) scenario: Scenario,
    pub(crate) deployment: Deployment,
    /// Each party with an account, and its address.
    pub(crate) accounts: Vec<(&'static str, Address)>,
    rng: ChaCha20Rng,
    pub(crate) recorder: Recorder<'static>,
    last_id: u32,
    pub(crate) earlier: Earlier,
    networks: Networks,
    tree: LeanImtMerkleStore,
    holders: Vec<Holder>,
    presented: Vec<Presented>,
    /// Each account's ETH balance, folded from receipts.
    pub(crate) balances: BTreeMap<&'static str, U256>,
    /// The deposit each enrollment locks.
    stake: U256,
    pending: Option<Pending>,
}

impl Run {
    /// A run on a freshly deployed chain, whose registry trusts `first_mpc_key()`; the
    /// shell then records the deployment with `deploy`.
    pub fn new(scenario: Scenario, deployment: Deployment) -> Self {
        Self::start(
            scenario,
            deployment,
            "pocs/private-identity/resilient-private-identity".into(),
        )
    }

    /// `new` with the header's `poc` given: `resume` takes it from the recorded trace,
    /// so the kit's path is not compiled into the wasm build.
    fn start(
        scenario: Scenario,
        deployment: Deployment,
        poc: trace_recorder::Str<'static>,
    ) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(SEED);
        let active = Network::new(THRESHOLD, NODES, &mut rng);
        let accounts: Vec<_> = scenario
            .parties
            .iter()
            .filter_map(|p| Some((p.id, deployment.accounts[p.account?])))
            .collect();
        let holders = scenario
            .parties
            .iter()
            .filter_map(|&party| {
                Some(Holder {
                    party,
                    attrs: party.attributes?.map(Fr::from),
                    asked: Vec::new(),
                    tag: None,
                    enrolled: None,
                })
            })
            .collect();
        Self {
            recorder: Recorder::new(header(&scenario, &accounts, poc)),
            scenario,
            deployment,
            accounts,
            rng,
            last_id: 0,
            earlier: Earlier::default(),
            networks: Networks {
                active,
                proposed: None,
                proposals: 0,
            },
            tree: LeanImtMerkleStore::new(),
            holders,
            presented: Vec::new(),
            balances: BTreeMap::new(),
            stake: U256::ZERO,
            pending: None,
        }
    }

    /// The key of the MPC network a run starts with, which the deploy registers.
    pub fn first_mpc_key() -> G1Affine {
        Network::new(THRESHOLD, NODES, &mut ChaCha20Rng::seed_from_u64(SEED)).public_key()
    }

    /// Picks up a recorded scenario after its setup steps, on a chain loaded with the
    /// state that setup left. The setup steps are kept as recorded.
    pub fn resume(recorded: &str, deployment: Deployment) -> Result<Self, ResumeError> {
        let trace = trace_recorder::parse(recorded)?;
        let scenario = Scenario::all()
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
                if let Artifact::State(state) = artifact
                    && let Some(stake) = state.data["stake_amount"].as_str()
                {
                    run.stake = stake.parse().map_err(|_| bad("stake_amount"))?;
                }
            }
        }
        let last = setup().last().ok_or_else(|| bad("none recorded"))?;
        for &(id, _) in &run.accounts {
            let balance = last
                .wallets
                .get(id)
                .and_then(|b| b.iter().find(|b| matches!(b.kind, BalanceKind::Public)))
                .ok_or_else(|| bad(id))?;
            let amount = balance.amount.parse().map_err(|_| bad("balance"))?;
            run.balances.insert(id, amount);
        }
        for step in setup() {
            run.recorder
                .push(Step::deserialize(serde_json::to_value(step)?)?);
        }
        Ok(run)
    }

    pub fn scenario(&self) -> &Scenario {
        &self.scenario
    }

    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }

    /// Records the deployment: `stake` is the deposit the registry takes, `balances`
    /// each of `Deployment::accounts`' ETH balance, in order.
    pub fn deploy(&mut self, stake: U256, balances: &[U256]) {
        self.stake = stake;
        for &(id, address) in &self.accounts {
            let index = self
                .deployment
                .accounts
                .iter()
                .position(|a| *a == address)
                .expect("an account of the node");
            self.balances.insert(id, balances[index]);
        }
        let key = self.networks.active.public_key();
        self.record_deploy(stake, key);
    }

    /// Builds the move's request, witness or call. Draws from the run's seeded
    /// generator, so call it once per move.
    pub fn prepare(&mut self, step: &Move<'_>) -> Result<Prepared, MoveError> {
        if self.pending.is_some() {
            return Err(MoveError::Busy);
        }
        let (pending, prepared) = match *step {
            Move::Evaluate { actor, email } => {
                let holder = self.holder(actor)?;
                let user_id = format!("email:{email}");
                let user_id_hash = Fr::from_be_bytes_mod_order(&Sha256::digest(&user_id));
                let svdw = hash_to_curve(user_id_hash);
                let salt = Fr::rand(&mut self.rng);
                let r = Fr::rand(&mut self.rng);
                let witness = LinkWitness {
                    user_id_hash,
                    salt,
                    r,
                    g_id: svdw.point,
                    identity_commitment: hash_link(user_id_hash, salt),
                    blinded_request: blind(svdw.point, r),
                    svdw: SvdwWitnesses {
                        index: svdw.index,
                        w: svdw.w,
                        inv_w2: svdw.inv_w2,
                        non_qr_witnesses: svdw.non_qr_witnesses,
                    },
                };
                let prepared = Prepared::Present {
                    witness: Witness::Link(witness.clone()),
                    route: Route {
                        channel: "vOPRF request (in-process)",
                        from: self.holders[holder].party.id,
                        to: crate::trace::MPC,
                    },
                };
                (
                    Pending::Evaluate {
                        holder,
                        user_id,
                        witness,
                    },
                    prepared,
                )
            }
            Move::Enroll { actor } => {
                let holder = self.holder(actor)?;
                let h = &self.holders[holder];
                let tag = h.tag.as_ref().ok_or(MoveError::NoTag(h.party.label))?;
                let witness = EnrollmentWitness {
                    identity_secret: Fr::rand(&mut self.rng),
                    attrs: h.attrs,
                    version: VERSION,
                    g_id: tag.g_id,
                    raw_nullifier: tag.raw_nullifier,
                    mpc_public_key: tag.mpc_public_key,
                    dleq: tag.dleq.clone(),
                };
                let prepared = Prepared::Prove(Witness::Enrollment(witness.clone()));
                (
                    Pending::Enroll {
                        holder,
                        witness,
                        proof: None,
                    },
                    prepared,
                )
            }
            Move::Prove { actor, to } => {
                let holder = self.holder(actor)?;
                let relying_party = self.party(to)?;
                let h = &self.holders[holder];
                let enrolled = h
                    .enrolled
                    .as_ref()
                    .ok_or(MoveError::NotEnrolled(h.party.label))?;
                let check = AgeCheck {
                    chain_id: CHAIN_ID,
                    verifier_address: match self.scenario.scoped {
                        true => self.address(relying_party.id),
                        false => Address::ZERO,
                    },
                    scope: 1,
                };
                let witness = MembershipWitness {
                    identity_secret: enrolled.identity_secret,
                    attrs: h.attrs,
                    version: VERSION,
                    path: self.tree.get_proof(enrolled.index),
                    root: self.tree.root().expect("an enrolled leaf"),
                    external_nullifier: hash_external_nullifier(
                        Fr::from(check.chain_id),
                        check.verifier_address(),
                        Fr::from(check.scope),
                    ),
                    predicate: AGE_OVER_18,
                };
                let prepared = Prepared::Present {
                    witness: Witness::Membership(witness.clone()),
                    route: Route {
                        channel: "Proof presentation (in-process)",
                        from: h.party.id,
                        to: relying_party.id,
                    },
                };
                (
                    Pending::Prove {
                        relying_party,
                        check,
                        witness,
                    },
                    prepared,
                )
            }
            Move::Submit { actor } => {
                let relying_party = self.party(actor)?;
                let presented = self
                    .presented
                    .iter()
                    .rfind(|p| p.relying_party == relying_party.id)
                    .ok_or(MoveError::NothingToSubmit(relying_party.label))?;
                let w = &presented.witness;
                let data = IIdentityVerifier::verifyProofCall {
                    proof: presented.proof.clone(),
                    root: word(w.root),
                    nullifier: word(w.nullifier()),
                    externalNullifier: word(w.external_nullifier),
                    version: U256::from(w.version),
                    predicateType: U256::from(w.predicate.predicate_type),
                    predicateAttrIndex: U256::from(w.predicate.attr_index),
                    predicateValue: word(w.predicate.value),
                    predicateResult: word(w.predicate_result()),
                }
                .abi_encode();
                let call = self.call_from(
                    relying_party,
                    self.deployment.identity_verifier,
                    data,
                );
                (Pending::Submit { relying_party }, Prepared::Send(call))
            }
            Move::Unstake { actor, holder } => {
                let actor = self.party(actor)?;
                let holder = &self.holders[self.holder(holder)?];
                let enrolled = holder
                    .enrolled
                    .as_ref()
                    .ok_or(MoveError::NotEnrolled(holder.party.label))?;
                let data = IEnrollment::unstakeCall {
                    leaf: word(enrolled.leaf),
                    siblingNodes: self
                        .tree
                        .get_proof(enrolled.index)
                        .siblings
                        .into_iter()
                        .map(word)
                        .collect(),
                }
                .abi_encode();
                let call = self.call_from(actor, self.deployment.enrollment, data);
                (Pending::Unstake { actor }, Prepared::Send(call))
            }
            Move::Propose { actor } => {
                let actor = self.party(actor)?;
                let network = Network::new(THRESHOLD, NODES, &mut self.rng);
                let key = network.public_key();
                let data = IEnrollment::proposeMPCPublicKeyCall {
                    x: word(key.x),
                    y: word(key.y),
                }
                .abi_encode();
                let call = self.call_from(actor, self.deployment.enrollment, data);
                (Pending::Propose { network }, Prepared::Send(call))
            }
            Move::Finalize { actor, wait } => {
                let actor = self.party(actor)?;
                if self.networks.proposed.is_none() {
                    return Err(MoveError::NoProposal);
                }
                let data = IEnrollment::finalizeMPCPublicKeyCall {}.abi_encode();
                let mut call = self.call_from(actor, self.deployment.enrollment, data);
                call.mine = wait;
                (Pending::Finalize, Prepared::Send(call))
            }
            Move::Veto { actor } => {
                let actor = self.party(actor)?;
                let data = IEnrollment::vetoPendingKeyCall {}.abi_encode();
                let call = self.call_from(actor, self.deployment.enrollment, data);
                (Pending::Veto, Prepared::Send(call))
            }
        };
        self.pending = Some(pending);
        Ok(prepared)
    }

    /// The call that carries `proof` for the prepared move.
    pub fn call(&mut self, proof: &[u8]) -> Result<Call, MoveError> {
        let Some(Pending::Enroll {
            holder,
            witness,
            proof: slot,
        }) = &mut self.pending
        else {
            return Err(MoveError::Idle("a proof to send"));
        };
        let proof = slot.insert(Bytes::copy_from_slice(proof)).clone();
        let data = IEnrollment::enrollCall {
            leaf: word(witness.leaf()),
            enrollmentNullifier: word(witness.enrollment_nullifier()),
            gIdX: word(witness.g_id.x),
            gIdY: word(witness.g_id.y),
            proof,
        }
        .abi_encode();
        let holder = self.holders[*holder].party;
        let mut call = self.call_from(holder, self.deployment.enrollment, data);
        call.value = self.stake;
        Ok(call)
    }

    /// Hands `proof` over off the chain and records the step. A request to the MPC
    /// network is answered here, by the network this run plays.
    pub fn message(&mut self, proof: &[u8]) -> Result<&Step<'static>, MoveError> {
        match self
            .pending
            .take()
            .ok_or(MoveError::Idle("a proof to hand over"))?
        {
            Pending::Evaluate {
                holder,
                user_id,
                witness,
            } => {
                let network = &self.networks.active;
                let answers = network.evaluate(witness.blinded_request, &mut self.rng);
                let raw_nullifier =
                    combine(network, &witness, &answers).ok_or(MoveError::Evaluation)?;
                let dleq = network.aggregate_dleq_proof(
                    witness.g_id,
                    raw_nullifier,
                    &mut self.rng,
                );
                let tag = Tag {
                    g_id: witness.g_id,
                    raw_nullifier,
                    mpc_public_key: network.public_key(),
                    dleq,
                };
                let h = &mut self.holders[holder];
                let attempt = match h.asked.contains(&user_id) {
                    true => Attempt::Repeat,
                    false => Attempt::First,
                };
                h.asked.push(user_id);
                h.tag = Some(tag);
                let party = h.party;
                self.evaluate(party, &witness, proof, &answers, attempt);
            }
            Pending::Prove {
                relying_party,
                check,
                witness,
            } => {
                self.prove(relying_party, &check, &witness, proof);
                self.presented.push(Presented {
                    relying_party: relying_party.id,
                    witness,
                    proof: Bytes::copy_from_slice(proof),
                });
            }
            other => {
                self.pending = Some(other);
                return Err(MoveError::Idle("a proof to hand over"));
            }
        }
        Ok(self.last_step())
    }

    /// Records the pending move's landed call as the next step.
    pub fn landed(&mut self, receipt: &Receipt) -> Result<&Step<'static>, MoveError> {
        let pending = self.pending.take().ok_or(MoveError::Idle("a receipt"))?;
        let value = match pending {
            Pending::Enroll { .. } => self.stake,
            _ => U256::ZERO,
        };
        self.fold(receipt, value);
        match pending {
            Pending::Enroll {
                holder,
                witness,
                proof: Some(proof),
            } => {
                let leaf = witness.leaf();
                let index = self.tree.insert(leaf);
                let h = &mut self.holders[holder];
                h.enrolled = Some(Enrolled {
                    identity_secret: witness.identity_secret,
                    leaf,
                    index,
                });
                let party = h.party;
                self.enroll(party, receipt, &Witness::Enrollment(witness), &proof);
            }
            Pending::Submit { relying_party } => self.verify(relying_party, receipt),
            Pending::Unstake { .. } => self.unstake(receipt),
            Pending::Propose { network } => {
                let proposal = match self.networks.proposals {
                    0 => Proposal::First,
                    _ => Proposal::Second,
                };
                self.networks.proposals += 1;
                self.networks.proposed = Some(network);
                self.propose(receipt, proposal);
            }
            Pending::Finalize => {
                self.networks.active =
                    self.networks.proposed.take().ok_or(MoveError::NoProposal)?;
                self.finalize(receipt);
            }
            Pending::Veto => {
                self.networks.proposed = None;
                self.veto(receipt);
            }
            _ => return Err(MoveError::NoCopy),
        }
        Ok(self.last_step())
    }

    /// Records the pending move as refused: the wallet's simulation reverted with
    /// `revert`, so the call was never sent.
    pub fn refused(&mut self, revert: &[u8]) -> Result<&Step<'static>, MoveError> {
        let reverts = |selector: [u8; 4]| revert.starts_with(&selector);
        match self.pending.take().ok_or(MoveError::Idle("a revert"))? {
            Pending::Submit { relying_party }
                if reverts(IIdentityVerifier::NullifierUsed::SELECTOR) =>
            {
                self.refuse(Refusal::Replay { relying_party });
            }
            Pending::Enroll {
                witness,
                proof: Some(proof),
                ..
            } if reverts(IIdentityTree::DuplicateEnrollmentNullifier::SELECTOR) => {
                self.refuse(Refusal::DuplicateEnrollment {
                    witness: &Witness::Enrollment(witness),
                    proof: &proof,
                });
            }
            Pending::Unstake { actor } if reverts(IEnrollment::NotStaker::SELECTOR) => {
                self.refuse(Refusal::NotStaker { actor });
            }
            Pending::Finalize if reverts(IEnrollment::TimelockNotExpired::SELECTOR) => {
                self.refuse(Refusal::EarlyFinalize);
            }
            _ => return Err(MoveError::NoCopy),
        }
        Ok(self.last_step())
    }

    /// Each account's ETH balance as the run has folded it.
    pub fn balances(&self) -> impl Iterator<Item = (Address, U256)> + '_ {
        self.accounts
            .iter()
            .map(|&(id, address)| (address, self.balances[id]))
    }

    pub fn recorder(&self) -> &Recorder<'static> {
        &self.recorder
    }

    /// The trace, its header completed from the steps recorded.
    pub fn into_recorder(mut self) -> Recorder<'static> {
        finish_header(
            &mut self.recorder,
            std::mem::take(&mut self.scenario.chapters),
        );
        self.recorder
    }

    /// The next artifact id.
    pub(crate) fn next_id(&mut self) -> u32 {
        self.last_id += 1;
        self.last_id
    }

    pub(crate) fn address(&self, party: &str) -> Address {
        self.accounts
            .iter()
            .find(|(id, _)| *id == party)
            .map(|(_, address)| *address)
            .unwrap_or_else(|| panic!("{party} has no account in this scenario"))
    }

    fn last_step(&self) -> &Step<'static> {
        self.recorder
            .steps()
            .last()
            .expect("a step was just recorded")
    }

    fn party(&self, id: &str) -> Result<&'static Party, MoveError> {
        self.scenario
            .parties
            .iter()
            .copied()
            .find(|p| p.id == id && p.account.is_some())
            .ok_or_else(|| MoveError::Unknown(id.to_owned()))
    }

    fn holder(&self, id: &str) -> Result<usize, MoveError> {
        self.holders
            .iter()
            .position(|h| h.party.id == id)
            .ok_or_else(|| MoveError::Unknown(id.to_owned()))
    }

    fn call_from(&self, party: &Party, to: Address, data: Vec<u8>) -> Call {
        Call {
            from: self.address(party.id),
            to,
            data: data.into(),
            value: U256::ZERO,
            mine: 0,
        }
    }

    /// Takes the gas and `value` from the sender, and pays out any stake the receipt
    /// returns.
    fn fold(&mut self, receipt: &Receipt, value: U256) {
        let fee = U256::from(receipt.gas_used) * U256::from(receipt.effective_gas_price);
        if let Some(&(id, _)) = self.accounts.iter().find(|(_, a)| *a == receipt.from) {
            *self.balances.entry(id).or_default() -= fee + value;
        }
        for log in &receipt.logs {
            if let Ok(e) = IEnrollment::Unstaked::decode_log_data(&log.data)
                && let Some(&(id, _)) = self.accounts.iter().find(|(_, a)| *a == e.staker)
            {
                *self.balances.entry(id).or_default() += e.amount;
            }
        }
    }
}

/// The raw nullifier from `threshold` answers whose DLEQ proofs check, unblinded.
fn combine(
    network: &Network,
    witness: &LinkWitness,
    answers: &[PartialEvaluation],
) -> Option<G1Affine> {
    let valid: Vec<(usize, G1Affine)> = answers
        .iter()
        .filter(|a| {
            verify_dleq(
                network.node_public_key(a.node_index),
                witness.blinded_request,
                a.partial,
                &a.proof,
            )
        })
        .map(|a| (a.node_index, a.partial))
        .take(network.threshold())
        .collect();
    (valid.len() == network.threshold()).then(|| unblind(aggregate(&valid), witness.r))
}

/// A field element as the uint256 the contracts take.
fn word(x: impl PrimeField) -> U256 {
    U256::from_be_slice(&x.into_bigint().to_bytes_be())
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}
