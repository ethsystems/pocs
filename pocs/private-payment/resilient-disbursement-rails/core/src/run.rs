//! One run of a scenario, with no chain or prover I/O. A shell, the native tests or the
//! wasm build, proves what `prepare` asks for, sends what `call` returns or hands over
//! the voucher, and hands back the receipt, the revert or the prover's refusal. The
//! run keeps the cards, the round, the trees and the relay's opened vouchers, and
//! records each step of the demo trace (`trace.rs`).

use std::{
    collections::{
        BTreeMap,
        BTreeSet,
    },
    sync::Arc,
};

use alloy_primitives::{
    Address,
    B256,
    Bytes,
    Log,
    U256,
};
use alloy_sol_types::SolCall;
use k256::{
    SecretKey,
    ecdsa::SigningKey,
};
use rand::{
    RngExt,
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
use x25519_dalek::{
    PublicKey,
    StaticSecret,
};

use crate::{
    adapters::{
        lean_imt_merkle::LeanImtMerkleStore,
        software_smartcard::SoftwareSmartcard,
    },
    clock::MockClock,
    companion::{
        Companion,
        types::{
            HeaderBundle,
            RelayDescriptor,
            RelayRoster,
        },
    },
    crypto::{
        aead::decrypt_from_companion,
        ecdsa::derive_pubkey,
        multisig::address_from_verifying_key,
    },
    funder::Funder,
    ports::merkle::MerkleStore,
    poseidon::{
        fr_from_be_bytes,
        hash_m_packed,
    },
    scenario::{
        ANVIL_OWNER_KEYS,
        CHAIN_ID,
        FUNDER_THRESHOLD,
        GENESIS_TIMESTAMP,
        Move,
        PER_RECIPIENT,
        RELAY_ID,
        SCENARIOS,
        SECOND_RELAY_OWNER,
        Scenario,
    },
    trace,
    types::{
        Bytes32,
        ClaimWitness,
        CohortMerklePath,
        EncryptedVoucher,
        PoolMerklePath,
        PoolWithdrawWitness,
        RoundHeader,
        SecpPubkey,
        SignedHeader,
        SignedVoucher,
        U256Be,
    },
    witness::{
        ClaimProverInput,
        Paths,
        PoolWithdrawProverInput,
        Witnesses,
        claim_public_inputs,
        entitlement,
        fr_to_be_bytes,
        pool_public_inputs,
        witnesses,
    },
};

pub(crate) mod abi {
    alloy_sol_types::sol! {
        interface IClaimContract {
            function claim(
                bytes calldata claimProof,
                uint256[10] calldata claimPublicInputs,
                bytes calldata poolWithdrawProof,
                uint256[5] calldata poolPublicInputs
            ) external;
        }
    }
}

/// Seeds every card key and voucher envelope, so a run that plays the same moves
/// after the same setup builds the same vouchers and public inputs, and a recorded
/// proof still fits.
const SEED: u64 = 0x5eed;

/// The chain id a wrong-chain claim names.
const OTHER_CHAIN: u64 = CHAIN_ID + 1;

/// Anvil account 7: `funderResidualDestination`, which plays no other role.
pub const RESIDUAL_DESTINATION: Address = Address::new([
    0x14, 0xdc, 0x79, 0x96, 0x4d, 0xa2, 0xc0, 0x8b, 0x23, 0x69, 0x8b, 0x3d, 0x3c, 0xc7,
    0xca, 0x32, 0x19, 0x3d, 0x99, 0x55,
]);

/// The deployed contracts and the account that deployed them, which also publishes
/// the cohort.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Deployment {
    pub registry: Address,
    pub multisig: Address,
    pub pool: Address,
    pub claim_contract: Address,
    pub factory: Address,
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

/// A witness for the shell to prove.
#[derive(Debug, Clone)]
pub enum Witness {
    Claim(ClaimWitness),
    Withdraw(PoolWithdrawWitness),
}

impl Witness {
    /// The circuit's directory under `circuits/`.
    pub fn circuit(&self) -> &'static str {
        match self {
            Self::Claim(_) => "claim",
            Self::Withdraw(_) => "withdraw",
        }
    }

    /// The circuit's input map, as noir_js takes it.
    pub fn inputs(&self) -> serde_json::Value {
        match self {
            Self::Claim(w) => serde_json::to_value(ClaimProverInput::from(w)),
            Self::Withdraw(w) => serde_json::to_value(PoolWithdrawProverInput::from(w)),
        }
        .expect("circuit inputs serialize")
    }

    pub fn public_inputs(&self) -> Vec<B256> {
        match self {
            Self::Claim(w) => claim_public_inputs(w).map(B256::from).into(),
            Self::Withdraw(w) => pool_public_inputs(w).map(B256::from).into(),
        }
    }
}

/// A sealed voucher on its way to the relay, off the chain.
#[derive(Debug, Clone, Serialize)]
pub struct Handover {
    pub channel: &'static str,
    pub from: String,
    pub to: &'static str,
    pub body: serde_json::Value,
}

/// What the shell does next with a move.
#[derive(Debug)]
pub enum Prepared {
    /// Prove the witness, then hand the proof to `Run::call`.
    Prove(Witness),
    /// Send the call.
    Send(Call),
    /// Hand the voucher over, then call `Run::delivered`.
    Message(Handover),
}

#[derive(Debug, thiserror::Error)]
pub enum MoveError {
    #[error("`{0}` is not a party of this scenario")]
    Unknown(String),
    #[error("{0} has handed the relay no voucher")]
    NoVoucher(String),
    #[error("a move is already waiting for its outcome")]
    Busy,
    #[error("no move is waiting for {0}")]
    Idle(&'static str),
    #[error("the trace has no copy for this outcome")]
    NoCopy,
    #[error(
        "the funder's recovery sends several calls and moves the clock: only the native run plays it"
    )]
    NotLive,
    #[error("voucher: {0}")]
    Voucher(String),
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

/// A card the trace names, and what its latest voucher revealed to the relay.
pub(crate) struct Card {
    pub(crate) id: String,
    pub(crate) label: String,
    pub(crate) member: bool,
    pub(crate) m: SecpPubkey,
    pre_key: Bytes32,
    smartcard: SoftwareSmartcard,
    /// The latest voucher the relay opened, and its note.
    pub(crate) voucher: Option<Opened>,
    /// Every one-time address the card's vouchers named.
    pub(crate) destinations: BTreeSet<Address>,
}

pub(crate) struct Opened {
    pub(crate) note: u32,
    pub(crate) voucher: SignedVoucher,
}

/// Who sends a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Submitter {
    Relay,
    SecondRelay,
}

/// What the relay does to a claim before it sends it.
#[derive(Debug, Clone, Copy)]
enum Tamper {
    None,
    WrongChain,
    Redirect,
}

/// A claim between `prepare` and its outcome, with the proofs `call` has so far.
pub(crate) struct Attempt {
    pub(crate) card: usize,
    pub(crate) submitter: Submitter,
    pub(crate) from: Address,
    tamper: Tamper,
    witnesses: Witnesses,
    claim_proof: Option<Bytes>,
    pool_proof: Option<Bytes>,
}

/// The proofs a sent claim carries, with the public inputs as sent.
pub(crate) struct Sent {
    pub(crate) claim_proof: Bytes,
    pub(crate) claim_inputs: [B256; 10],
    pub(crate) pool_proof: Bytes,
    pub(crate) pool_inputs: [B256; 5],
}

impl Attempt {
    pub(crate) fn sent(&self) -> Sent {
        let mut claim_inputs = claim_public_inputs(&self.witnesses.claim).map(B256::from);
        if let Tamper::WrongChain = self.tamper {
            claim_inputs[3] = B256::ZERO;
            claim_inputs[4] = B256::from(U256::from(OTHER_CHAIN));
        }
        Sent {
            claim_proof: self.claim_proof.clone().unwrap_or_default(),
            claim_inputs,
            pool_proof: self.pool_proof.clone().unwrap_or_default(),
            pool_inputs: pool_public_inputs(&self.witnesses.pool).map(B256::from),
        }
    }
}

enum Pending {
    Voucher {
        card: usize,
        envelope: EncryptedVoucher,
    },
    Claim(Attempt),
    CrossSpend {
        card: usize,
        other: usize,
    },
}

/// A scenario in progress. The shell is the only writer, so it holds the run by `&mut`.
pub struct Run {
    pub(crate) scenario: &'static Scenario,
    pub(crate) deployment: Deployment,
    pub(crate) mock: bool,
    rng: ChaCha20Rng,
    pub(crate) recorder: Recorder<'static>,
    pub(crate) cards: Vec<Card>,
    pub(crate) header: RoundHeader,
    funder_sig: Vec<u8>,
    roster: RelayRoster,
    funder_owners: Vec<crate::types::Address>,
    pub(crate) commitments: Vec<Bytes32>,
    /// The transaction that published the round, once it has.
    pub(crate) publish_tx: Option<u32>,
    /// Token balances folded from the token's events.
    pub(crate) balances: BTreeMap<Address, U256>,
    /// Claim nullifiers the claim contract's events published.
    pub(crate) claimed: BTreeSet<U256>,
    /// The funder recovered the round's residual.
    pub(crate) recovered: bool,
    /// Claims the relay has built to send itself: it sends the n-th from owner account
    /// `n % 7`.
    relay_claims: usize,
    pending: Option<Pending>,
}

impl Run {
    /// A run on a freshly deployed chain; the shell then records its setup with
    /// `publish_cohort`, `fund` and `publish_round`. `mock` marks a run whose
    /// verifiers and prover are mocks.
    pub fn new(scenario: &'static Scenario, deployment: Deployment, mock: bool) -> Self {
        Self::start(
            scenario,
            deployment,
            mock,
            "pocs/private-payment/resilient-disbursement-rails".into(),
        )
    }

    /// `new` with the header's `poc` given: `resume` takes it from the recorded trace,
    /// so the kit's path is not compiled into the wasm build.
    fn start(
        scenario: &'static Scenario,
        deployment: Deployment,
        mock: bool,
        poc: trace_recorder::Str<'static>,
    ) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(SEED);
        let mut cards: Vec<Card> = (0..scenario.cohort)
            .map(|i| {
                let mut pre_key = [0u8; 32];
                pre_key[24..].copy_from_slice(&(i as u64).to_be_bytes());
                card(
                    format!("recipient_{}", i + 1),
                    format!("Recipient {}", i + 1),
                    true,
                    pre_key,
                    &mut rng,
                )
            })
            .collect();
        if scenario.outsider {
            cards.push(card(
                "outsider".into(),
                "Outsider".into(),
                false,
                [0xc0; 32],
                &mut rng,
            ));
        }
        let funder = Funder::with_multisig(
            ANVIL_OWNER_KEYS[..FUNDER_THRESHOLD]
                .iter()
                .map(|key| signing_key(key))
                .collect(),
            owner_addresses().map(|a| a.into_array()).into(),
            FUNDER_THRESHOLD,
            deployment.multisig.into_array(),
            deployment.claim_contract.into_array(),
            RESIDUAL_DESTINATION.into_array(),
        )
        .expect("the anvil owners form the funder multisig");
        let members: Vec<SecpPubkey> =
            cards.iter().filter(|c| c.member).map(|c| c.m).collect();
        let mut round_id = [0u8; 32];
        round_id[24..].copy_from_slice(&scenario.round_id.to_be_bytes());
        let header = funder.build_round_header(
            round_id,
            1,
            fr_to_be_bytes(&cohort_tree(&members).root().expect("a cohort")),
            U256Be::from_u64(PER_RECIPIENT),
            members.len() as u64,
            deployment.token.into_array(),
            scenario.close_time,
            U256Be::from_u64(CHAIN_ID),
        );
        let commitments = funder
            .compute_round_commitments(&header, &members)
            .expect("one commitment per member");
        let funder_sig = funder
            .sign_round_header(&header)
            .expect("the funder signs the header");
        let mut roster = RelayRoster {
            relays: vec![RelayDescriptor {
                relay_id: RELAY_ID,
                static_pub_x25519: *PublicKey::from(&StaticSecret::from(
                    scenario.relay_key,
                ))
                .as_bytes(),
                rotation_epoch: 0,
            }],
            signed_at_unix: GENESIS_TIMESTAMP,
            signature: Vec::new(),
        };
        roster.signature = funder
            .sign_roster(&roster)
            .expect("the funder signs the roster");
        Self {
            recorder: Recorder::new(trace::header(
                scenario,
                &deployment,
                &cards,
                mock,
                poc,
            )),
            scenario,
            deployment,
            mock,
            rng,
            cards,
            header,
            funder_sig,
            roster,
            funder_owners: funder.funder_owners,
            commitments,
            publish_tx: None,
            balances: BTreeMap::new(),
            claimed: BTreeSet::new(),
            recovered: false,
            relay_claims: 0,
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
            trace.header.mock_proofs,
            trace.header.poc.to_string().into(),
        );
        let setup: Vec<_> = trace
            .steps
            .iter()
            .take_while(|s| s.phase == Phase::Setup)
            .collect();
        let bad = |what: &str| ResumeError::Setup(what.to_owned());
        run.publish_tx = setup
            .iter()
            .find(|s| &*s.action == "deposit")
            .and_then(|s| {
                s.artifacts
                    .iter()
                    .rev()
                    .find(|a| matches!(a, Artifact::Tx(_)))
            })
            .map(Artifact::id);
        let last = setup.last().ok_or_else(|| bad("none recorded"))?;
        for (id, held) in &last.wallets {
            let Some(address) = run.account_of(id) else {
                continue;
            };
            for balance in held
                .iter()
                .filter(|b| matches!(b.kind, BalanceKind::Public))
            {
                let amount = balance.amount.parse().map_err(|_| bad("balance"))?;
                run.balances.insert(address, amount);
            }
        }
        let last_id = setup
            .iter()
            .flat_map(|s| &s.artifacts)
            .map(Artifact::id)
            .max()
            .unwrap_or(0);
        for _ in 0..last_id {
            run.recorder.next_id();
        }
        for step in setup {
            run.recorder
                .push(Step::deserialize(serde_json::to_value(step)?)?);
        }
        Ok(run)
    }

    pub fn scenario(&self) -> &'static Scenario {
        self.scenario
    }

    pub fn mock(&self) -> bool {
        self.mock
    }

    /// The round header the funder signs and publishes.
    pub fn round_header(&self) -> &RoundHeader {
        &self.header
    }

    /// The per-card commitments the round deposits, in cohort order.
    pub fn commitments(&self) -> &[Bytes32] {
        &self.commitments
    }

    /// The members' card keys, in cohort order, which the registry publishes as a
    /// tree.
    pub fn cohort(&self) -> Vec<SecpPubkey> {
        self.cards
            .iter()
            .filter(|c| c.member)
            .map(|c| c.m)
            .collect()
    }

    /// A destination a card's voucher named, for a balance check.
    pub fn destinations(&self, card: &str) -> Vec<Address> {
        self.cards
            .iter()
            .filter(|c| c.id == card)
            .flat_map(|c| c.destinations.iter().copied())
            .collect()
    }

    /// Builds the move's voucher or witness. Draws from the run's seeded generator, so
    /// call it once per move.
    pub fn prepare(&mut self, step: &Move<'_>) -> Result<Prepared, MoveError> {
        if self.pending.is_some() {
            return Err(MoveError::Busy);
        }
        let (pending, prepared) = match *step {
            Move::Voucher { actor } => {
                let card = self.card(actor)?;
                let envelope = self.seal_voucher(card)?;
                let handover = Handover {
                    channel: CHANNEL,
                    from: self.cards[card].id.clone(),
                    to: RELAY,
                    body: serde_json::json!({
                        "relay_id": B256::from(envelope.relay_id),
                        "envelope_bytes": envelope.envelope.len(),
                    }),
                };
                (
                    Pending::Voucher { card, envelope },
                    Prepared::Message(handover),
                )
            }
            Move::Claim { actor, card } => {
                let submitter = match actor {
                    RELAY => Submitter::Relay,
                    SECOND_RELAY if self.scenario.second_relay => Submitter::SecondRelay,
                    other => return Err(MoveError::Unknown(other.to_owned())),
                };
                let attempt = self.attempt(card, submitter, Tamper::None)?;
                let prepared =
                    Prepared::Prove(Witness::Claim(attempt.witnesses.claim.clone()));
                (Pending::Claim(attempt), prepared)
            }
            Move::WrongChain { card } => {
                let attempt = self.attempt(card, Submitter::Relay, Tamper::WrongChain)?;
                let prepared =
                    Prepared::Prove(Witness::Claim(attempt.witnesses.claim.clone()));
                (Pending::Claim(attempt), prepared)
            }
            Move::Redirect { card } => {
                let attempt = self.attempt(card, Submitter::Relay, Tamper::Redirect)?;
                let prepared =
                    Prepared::Prove(Witness::Claim(attempt.witnesses.claim.clone()));
                (Pending::Claim(attempt), prepared)
            }
            Move::CrossSpend { card, other } => {
                let (card, other) = (self.card(card)?, self.card(other)?);
                let own = self.witnesses(card, self.relay_account())?;
                let mut spend = self.witnesses(other, self.relay_account())?.pool;
                // The nullifier and payout of `card`'s claim against `other`'s leaf:
                // the circuit ties the nullifier to the leaf's card key, so no proof
                // exists.
                spend.claim_nullifier = own.pool.claim_nullifier;
                spend.recipient = own.pool.recipient;
                (
                    Pending::CrossSpend { card, other },
                    Prepared::Prove(Witness::Withdraw(spend)),
                )
            }
            Move::Recover { .. } => return Err(MoveError::NotLive),
        };
        self.pending = Some(pending);
        Ok(prepared)
    }

    /// Takes the proof of the witness the run last asked for. Returns the next witness
    /// to prove, or, once a claim has both its proofs, the claim to send.
    pub fn call(&mut self, proof: &[u8]) -> Result<Prepared, MoveError> {
        let Some(Pending::Claim(attempt)) = self.pending.as_mut() else {
            return Err(MoveError::Idle("a proof"));
        };
        let proof = Bytes::copy_from_slice(proof);
        if attempt.claim_proof.is_none() {
            attempt.claim_proof = Some(proof);
            return Ok(Prepared::Prove(Witness::Withdraw(
                attempt.witnesses.pool.clone(),
            )));
        }
        attempt.pool_proof = Some(proof);
        let sent = attempt.sent();
        let data = abi::IClaimContract::claimCall {
            claimProof: sent.claim_proof,
            claimPublicInputs: sent.claim_inputs.map(|word| U256::from_be_bytes(word.0)),
            poolWithdrawProof: sent.pool_proof,
            poolPublicInputs: sent.pool_inputs.map(|word| U256::from_be_bytes(word.0)),
        }
        .abi_encode();
        Ok(Prepared::Send(Call {
            from: attempt.from,
            to: self.deployment.claim_contract,
            data: data.into(),
        }))
    }

    /// Records the handed-over voucher as the next step.
    pub fn delivered(&mut self) -> Result<&Step<'static>, MoveError> {
        match self.pending.take().ok_or(MoveError::Idle("a handover"))? {
            Pending::Voucher { card, envelope } => {
                let voucher = self.open(&envelope)?;
                self.voucher(card, &envelope, voucher);
            }
            _ => return Err(MoveError::NoCopy),
        }
        Ok(self.last_step())
    }

    /// Records the pending claim's mined transaction as the next step.
    pub fn landed(&mut self, receipt: &Receipt) -> Result<&Step<'static>, MoveError> {
        match self.pending.take().ok_or(MoveError::Idle("a receipt"))? {
            Pending::Claim(attempt) => {
                self.claim(std::slice::from_ref(receipt), &attempt)
            }
            _ => return Err(MoveError::NoCopy),
        }
        Ok(self.last_step())
    }

    /// Records the pending claim as refused: the submitter's simulation reverted with
    /// `revert`, so the call was never sent.
    pub fn refused(&mut self, revert: &[u8]) -> Result<&Step<'static>, MoveError> {
        match self.pending.take().ok_or(MoveError::Idle("a revert"))? {
            Pending::Claim(attempt) => self.refused_claim(&attempt, revert),
            _ => return Err(MoveError::NoCopy),
        }
        Ok(self.last_step())
    }

    /// Records that the prover could not prove the witness the run last asked for,
    /// with its `error`. Nothing reaches the chain.
    pub fn unprovable(&mut self, error: &str) -> Result<&Step<'static>, MoveError> {
        match self
            .pending
            .take()
            .ok_or(MoveError::Idle("a prover error"))?
        {
            Pending::Claim(attempt) if !self.cards[attempt.card].member => {
                self.prover_refused(attempt.card, error, None);
            }
            Pending::CrossSpend { card, other } => {
                self.prover_refused(card, error, Some(other));
            }
            _ => return Err(MoveError::NoCopy),
        }
        Ok(self.last_step())
    }

    pub fn recorder(&self) -> &Recorder<'static> {
        &self.recorder
    }

    pub fn into_recorder(self) -> Recorder<'static> {
        self.recorder
    }

    pub(crate) fn last_step(&self) -> &Step<'static> {
        self.recorder
            .steps()
            .last()
            .expect("a step was just recorded")
    }

    /// A persona's public account, when it has one.
    pub(crate) fn account_of(&self, id: &str) -> Option<Address> {
        match id {
            FUNDER => Some(self.deployment.multisig),
            OPERATOR => Some(self.deployment.operator),
            RESIDUAL_ACCOUNT => Some(RESIDUAL_DESTINATION),
            SECOND_RELAY if self.scenario.second_relay => Some(second_relay_account()),
            _ => None,
        }
    }

    fn card(&self, id: &str) -> Result<usize, MoveError> {
        self.cards
            .iter()
            .position(|c| c.id == id)
            .ok_or_else(|| MoveError::Unknown(id.to_owned()))
    }

    /// The account the relay sends its next claim from.
    fn relay_account(&self) -> Address {
        owner_addresses()[self.relay_claims % ANVIL_OWNER_KEYS.len()]
    }

    /// The card signs a voucher for the round and its companion seals it to the
    /// relay, after checking the funder's signatures on the header and the roster.
    fn seal_voucher(&mut self, card: usize) -> Result<EncryptedVoucher, MoveError> {
        let bundle = HeaderBundle {
            signed: SignedHeader {
                header: self.header.clone(),
                signature: self.funder_sig.clone(),
            },
            first_pool_leaf_index: 0,
        };
        let Card {
            smartcard, pre_key, ..
        } = &mut self.cards[card];
        Companion::new(
            smartcard,
            *pre_key,
            self.roster.clone(),
            self.funder_owners.clone(),
            FUNDER_THRESHOLD,
            Arc::new(MockClock::new(self.roster.signed_at_unix)),
        )
        .build_voucher(&bundle, &mut self.rng)
        .map_err(|e| MoveError::Voucher(e.to_string()))
    }

    /// The relay opens a voucher with its key.
    fn open(&self, envelope: &EncryptedVoucher) -> Result<SignedVoucher, MoveError> {
        let plain = decrypt_from_companion(
            &StaticSecret::from(self.scenario.relay_key),
            envelope,
        )
        .map_err(|e| MoveError::Voucher(e.to_string()))?;
        serde_json::from_slice(&plain).map_err(|e| MoveError::Voucher(e.to_string()))
    }

    /// The claim the relay builds from `card`'s latest voucher, and the account that
    /// sends it.
    fn attempt(
        &mut self,
        card: &str,
        submitter: Submitter,
        tamper: Tamper,
    ) -> Result<Attempt, MoveError> {
        let card = self.card(card)?;
        let bound = self.relay_account();
        let mut witnesses = self.witnesses(card, bound)?;
        let from = match submitter {
            Submitter::Relay => {
                self.relay_claims += 1;
                bound
            }
            Submitter::SecondRelay => second_relay_account(),
        };
        if let Tamper::Redirect = tamper {
            witnesses.pool.recipient =
                fr_from_be_bytes(&B256::left_padding_from(bound.as_slice()).0);
        }
        Ok(Attempt {
            card,
            submitter,
            from,
            tamper,
            witnesses,
            claim_proof: None,
            pool_proof: None,
        })
    }

    /// The relay's witnesses for `card`'s latest voucher, bound to `submitter`. A card
    /// the cohort does not hold proves against a forged one-card cohort and pool that
    /// hold only its own key and entitlement.
    fn witnesses(&self, card: usize, submitter: Address) -> Result<Witnesses, MoveError> {
        let Card {
            id,
            member,
            voucher,
            ..
        } = &self.cards[card];
        let voucher = &voucher
            .as_ref()
            .ok_or_else(|| MoveError::NoVoucher(id.clone()))?
            .voucher;
        let token = self.header.token;
        let commitment = entitlement(voucher, &token);
        let (cohort, position, pool) = if *member {
            let position = self.cards[..card].iter().filter(|c| c.member).count();
            (
                cohort_tree(&self.cohort()),
                position,
                pool_tree(&self.commitments),
            )
        } else {
            (cohort_tree(&[voucher.m]), 0, pool_tree(&[commitment]))
        };
        let leaf = if *member {
            self.commitments
                .iter()
                .position(|c| *c == commitment)
                .ok_or_else(|| MoveError::NoVoucher(id.clone()))?
        } else {
            0
        };
        let cohort_path = cohort.get_proof(position).expect("a member's leaf");
        let pool_path = pool.get_proof(leaf).expect("an entitlement's leaf");
        Ok(witnesses(
            voucher,
            &token,
            Paths {
                cohort_root: fr_to_be_bytes(&cohort.root().expect("a cohort")),
                cohort: CohortMerklePath {
                    siblings: cohort_path.siblings.iter().map(fr_to_be_bytes).collect(),
                    indices: cohort_path.indices,
                },
                pool_root: fr_to_be_bytes(&pool.root().expect("a pool sub-tree")),
                pool: PoolMerklePath {
                    siblings: pool_path.siblings.iter().map(fr_to_be_bytes).collect(),
                    indices: pool_path.indices,
                },
            },
            &submitter.into_array(),
        ))
    }
}

/// A card with a master key drawn from `rng`.
fn card(
    id: String,
    label: String,
    member: bool,
    pre_key: Bytes32,
    rng: &mut ChaCha20Rng,
) -> Card {
    let m = loop {
        if let Ok(key) = SecretKey::from_slice(&rng.random::<[u8; 32]>()) {
            break key;
        }
    };
    Card {
        id,
        label,
        member,
        m: derive_pubkey(&m),
        pre_key,
        smartcard: SoftwareSmartcard::new(Some(pre_key), true).with_master_key(m),
        voucher: None,
        destinations: BTreeSet::new(),
    }
}

fn signing_key(hex_key: &str) -> SigningKey {
    let bytes: B256 = hex_key.parse().expect("a 32-byte key");
    SigningKey::from_slice(bytes.as_slice()).expect("a secp256k1 key")
}

/// The seven anvil owner accounts, in order.
pub fn owner_addresses() -> [Address; 7] {
    ANVIL_OWNER_KEYS.map(|key| {
        Address::from(address_from_verifying_key(signing_key(key).verifying_key()))
    })
}

/// The account the second relay sends from.
pub fn second_relay_account() -> Address {
    owner_addresses()[SECOND_RELAY_OWNER]
}

fn cohort_tree(members: &[SecpPubkey]) -> LeanImtMerkleStore {
    let mut tree = LeanImtMerkleStore::new();
    for m in members {
        tree.insert(hash_m_packed(
            fr_from_be_bytes(&m.x[..16]),
            fr_from_be_bytes(&m.x[16..32]),
            fr_from_be_bytes(&m.y[..16]),
            fr_from_be_bytes(&m.y[16..32]),
        ));
    }
    tree
}

fn pool_tree(commitments: &[Bytes32]) -> LeanImtMerkleStore {
    let mut tree = LeanImtMerkleStore::new();
    for c in commitments {
        tree.insert(fr_from_be_bytes(c));
    }
    tree
}

pub(crate) const CHANNEL: &str = "ISubmission (an in-process queue in this run)";
pub(crate) const RELAY: &str = "relay";
pub(crate) const SECOND_RELAY: &str = "second_relay";
pub(crate) const FUNDER: &str = "funder";
pub(crate) const OPERATOR: &str = "registry_operator";
pub(crate) const RESIDUAL_ACCOUNT: &str = "residual_account";
