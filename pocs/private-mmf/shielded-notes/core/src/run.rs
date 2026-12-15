//! One run of a story, with no chain or prover I/O. A shell, the native tests
//! or the wasm build, plays each move: it moves the clock, proves and sends what
//! the run asks for, and hands back each receipt, until the run has recorded
//! the move's step (`trace.rs`). The run keeps the fund (`fund.rs`): the agent,
//! the wallets and the chain as the receipts show it.

use std::collections::VecDeque;

use alloy_primitives::{
    Address as AlloyAddress,
    B256,
    Bytes,
    Log,
    U256,
};
use alloy_sol_types::{
    SolCall,
    SolEvent,
};
use ark_bn254::Fr;
use serde::{
    Deserialize,
    Serialize,
};
use serde_json::{
    Value,
    json,
};
use trace_recorder::{
    Artifact,
    Phase,
    Recorder,
    Step,
    Tx,
    TxOutcome,
};

use crate::{
    EPOCH_SECONDS,
    S,
    agent::{
        ClaimAction,
        HandOutOrder,
        HandOutSource,
        Holder,
        PlannedHandOut,
    },
    chain::{
        self,
        AttestationBatch,
        abi::{
            IAttestationRegistry,
            IFundToken,
            IShieldedPool,
        },
        to_address,
    },
    domain::{
        keys::Registration,
        note::LockOpening,
        witness::{
            DepositWitness,
            WithdrawWitness,
        },
    },
    fund::{
        Deployed,
        Fund,
        INVESTORS,
        Receipt,
    },
    ports::prover::ProofRequest,
    poseidon::poseidon5,
    scenario::{
        CUT_OFF_HOUR,
        Move,
        OPENING_HOUR,
        SCENARIOS,
        SHARE,
        Scenario,
        Who,
    },
    trace::{
        self,
        Claim,
        Proved,
        Proving,
        Seeded,
        Trace,
    },
    wallet::{
        BuiltTransfer,
        Output,
        PendingTransfer,
    },
};

/// A call for the shell to send.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Call {
    pub from: AlloyAddress,
    pub to: AlloyAddress,
    pub data: Bytes,
}

/// What the shell does next for the move in play.
#[derive(Debug)]
pub enum Next {
    /// Mine one empty block at this timestamp. The move is done.
    Time(u64),
    /// Prove this, then send what `Run::call` returns for the proof.
    Prove(ProofRequest),
    /// Send this call.
    Send(Call),
    /// The move recorded its step, `Run::last_step`.
    Step,
}

#[derive(Debug, thiserror::Error)]
pub enum MoveError {
    #[error("a move is still in play")]
    Busy,
    #[error("no move is waiting for {0}")]
    Idle(&'static str),
    #[error("{0}")]
    Refused(String),
    #[error("the {0} move does not fit the run's state")]
    Misplaced(&'static str),
}

#[derive(Debug, thiserror::Error)]
pub enum ResumeError {
    #[error(transparent)]
    Trace(#[from] trace_recorder::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("no scenario `{0}`")]
    UnknownScenario(String),
    #[error(transparent)]
    Move(#[from] MoveError),
    #[error("the recorded trace: {0}")]
    Recorded(&'static str),
}

/// A witness ready to prove, with what the pool call needs besides the proof.
enum Witnessed {
    Deposit {
        witness: Box<DepositWitness>,
        payload: Vec<u8>,
    },
    Transfer(Box<BuiltTransfer>),
    Withdraw(Box<WithdrawWitness>),
}

impl Witnessed {
    fn request(&self) -> ProofRequest {
        match self {
            Self::Deposit { witness, .. } => ProofRequest::Deposit(witness.clone()),
            Self::Transfer(built) => {
                ProofRequest::Transfer(Box::new(built.witness.clone()))
            }
            Self::Withdraw(witness) => ProofRequest::Withdraw(witness.clone()),
        }
    }

    fn calldata(&self, proof: &[u8]) -> Bytes {
        match self {
            Self::Deposit { witness, payload } => {
                chain::deposit_calldata(witness, proof, payload)
            }
            Self::Transfer(built) => {
                chain::transfer_calldata(&built.witness, proof, &built.payload)
            }
            Self::Withdraw(witness) => chain::withdraw_calldata(witness, proof),
        }
    }

    fn proved(
        self,
        receipt: Receipt,
        proof: Vec<u8>,
        proving: Option<Proving>,
    ) -> Proved {
        let (circuit, public_inputs, payload, outputs) = match self {
            Self::Deposit { witness, payload } => (
                "deposit",
                witness.public_inputs(),
                payload,
                vec![witness.commitment],
            ),
            Self::Transfer(built) => (
                "transfer",
                built.witness.public_inputs(),
                built.payload.clone(),
                built.witness.commitments_out.to_vec(),
            ),
            Self::Withdraw(witness) => {
                ("withdraw", witness.public_inputs(), Vec::new(), Vec::new())
            }
        };
        Proved {
            receipt,
            circuit,
            public_inputs,
            proof,
            proving,
            payload,
            outputs,
        }
    }
}

/// A proof a move needs, built when its turn comes, from the chain as it is
/// then.
enum Build {
    SeedDeposit,
    Deposit,
    FreezeSeed,
    Ready(Witnessed, AlloyAddress),
}

enum Task {
    Send(Call),
    Prove(Build),
}

/// What the move in play waits for.
enum Waiting {
    Receipt,
    Proof(Witnessed, AlloyAddress),
    Landing(Witnessed, Vec<u8>, Option<Proving>),
}

/// A payment the payer's wallet refused, and what the run tried instead.
struct Refusal {
    attempt: Value,
    payer: usize,
    payee: usize,
    units: u64,
}

/// What a `pay` comes to.
enum Payment {
    Built(BuiltTransfer),
    /// Refused with nothing to prove.
    Refused(Refusal),
    /// Refused by the wallet; the run asks for a proof the circuit refuses.
    Attempt(Refusal, BuiltTransfer),
}

/// What a move keeps between its calls for its step.
enum Memo {
    None,
    Seed(AttestationBatch),
    Onboard(Vec<(usize, Registration, [u8; 64])>, AttestationBatch),
    Checkpoint(U256),
    Withdraw(U256),
    Refusal(Refusal),
}

/// The move in play.
struct Active {
    play: Move,
    tasks: VecDeque<Task>,
    waiting: Option<Waiting>,
    receipts: Vec<Receipt>,
    proved: Vec<Proved>,
    memo: Memo,
}

/// A payment its custodian approved, for the `pay` with the same terms.
struct Approved {
    payer: usize,
    payee: usize,
    units: u64,
    pending: PendingTransfer,
    signature: [u8; 64],
}

/// The day's orders, as the agent closed them, and what it has done with them.
#[derive(Default)]
struct Day {
    total: u64,
    plan: Vec<PlannedHandOut>,
    /// Each hand-out transfer's output commitments.
    handed: Vec<Vec<Fr>>,
    /// The shares the agent withdrew, for the issuer to burn.
    paid: Option<U256>,
}

/// A story in progress. The shell is the only writer, so it holds the run by
/// `&mut`.
pub struct Run {
    scenario: &'static Scenario,
    fund: Fund,
    trace: Trace,
    /// The flow moves prepared so far, for the chapters.
    played: usize,
    active: Option<Active>,
    approved: Option<Approved>,
    day: Day,
}

impl Run {
    /// A run on a freshly deployed chain; the shell then plays `Move::Seed`.
    pub fn new(scenario: &'static Scenario, deployed: Deployed) -> Self {
        Self::start(scenario, deployed, "pocs/private-mmf/shielded-notes".into())
    }

    /// `new` with the header's `poc` given: `resume` takes it from the recorded trace,
    /// so the kit's path is not compiled into the wasm build.
    fn start(
        scenario: &'static Scenario,
        deployed: Deployed,
        poc: trace_recorder::Str<'static>,
    ) -> Self {
        let fund = Fund::new(deployed);
        Self {
            trace: Trace::begin(
                &fund,
                poc,
                scenario.name,
                scenario.title,
                scenario.summary,
            ),
            scenario,
            fund,
            played: 0,
            active: None,
            approved: None,
            day: Day::default(),
        }
    }

    /// Picks up a recorded story after its seed, on a chain loaded with the
    /// state the seed left. The seed is played again against its recorded
    /// calls, which draws the same secrets, and its recorded step is kept.
    pub fn resume(recorded: &str, deployed: Deployed) -> Result<Self, ResumeError> {
        let trace = trace_recorder::parse(recorded)?;
        let scenario = SCENARIOS
            .into_iter()
            .find(|s| s.name == &*trace.header.scenario)
            .ok_or_else(|| {
                ResumeError::UnknownScenario(trace.header.scenario.to_string())
            })?;
        let mut run =
            Self::start(scenario, deployed, trace.header.poc.to_string().into());
        let setup = trace
            .steps
            .iter()
            .take_while(|s| s.phase == Phase::Setup)
            .count();
        run.replay(
            &Move::Seed,
            &mut Recorded::of(&trace.steps[..setup], &deployed)?,
        )?;
        let mut steps = Vec::new();
        for step in &trace.steps[..setup] {
            steps.push(Step::deserialize(serde_json::to_value(step)?)?);
        }
        run.trace.restore(steps)?;
        Ok(run)
    }

    /// Plays `play` against the calls a trace recorded for it: their proofs,
    /// their receipts, and the circuit's refusals.
    pub fn replay(
        &mut self,
        play: &Move,
        recorded: &mut Recorded,
    ) -> Result<(), ResumeError> {
        let mut next = self.prepare(play)?;
        loop {
            next = match next {
                Next::Step | Next::Time(_) => return Ok(()),
                Next::Prove(_) if self.refusing() => {
                    let reason = recorded
                        .refusals
                        .pop_front()
                        .ok_or(ResumeError::Recorded("no refusal left"))?;
                    self.refused(reason.as_bytes())?
                }
                Next::Prove(_) => {
                    let proof = recorded
                        .proofs
                        .pop_front()
                        .ok_or(ResumeError::Recorded("no proof left"))?;
                    self.call(&proof, None)?;
                    self.landed(recorded.receipt()?)?
                }
                Next::Send(_) => self.landed(recorded.receipt()?)?,
            };
        }
    }

    /// Whether the move in play asks for a proof the circuit should refuse.
    pub fn refusing(&self) -> bool {
        matches!(
            self.active,
            Some(Active {
                memo: Memo::Refusal(_),
                ..
            })
        )
    }

    pub fn scenario(&self) -> &'static Scenario {
        self.scenario
    }

    pub fn fund(&self) -> &Fund {
        &self.fund
    }

    pub fn last_step(&self) -> &Step<'static> {
        self.trace
            .recorder()
            .steps()
            .last()
            .expect("a step was recorded")
    }

    pub fn recorder(&self) -> &Recorder<'static> {
        self.trace.recorder()
    }

    pub fn into_recorder(self) -> Recorder<'static> {
        self.trace.into_recorder()
    }

    /// Starts a move. Draws from the fund's seeded generator, so call it once
    /// per move, in order.
    pub fn prepare(&mut self, play: &Move) -> Result<Next, MoveError> {
        if self.active.is_some() {
            return Err(MoveError::Busy);
        }
        if let Move::Pay { actor, units, .. } | Move::Redeem { actor, units } = play {
            self.check_amount(*actor, *units)?;
        }
        if !matches!(play, Move::Seed) {
            for chapter in self.scenario.chapters() {
                if chapter.at == self.played {
                    self.trace.chapter(
                        chapter.id,
                        chapter.title,
                        chapter.preview,
                        chapter.recap,
                    );
                }
            }
            self.played += 1;
        }
        let d = self.fund.chain.deployed;
        let agent = d.agent;
        let token = |data: Vec<u8>| {
            Task::Send(Call {
                from: agent,
                to: d.contracts.token,
                data: data.into(),
            })
        };
        let mut tasks = VecDeque::new();
        let mut memo = Memo::None;
        match play {
            Move::NextDay => return Ok(Next::Time(self.clock_to(1, OPENING_HOUR, true))),
            Move::CutOff => return Ok(Next::Time(self.clock_to(0, CUT_OFF_HOUR, false))),
            Move::Seed => {
                let batch = self.attestation_batch();
                tasks.extend(self.attest_calls(&batch));
                tasks.extend(self.issue(SHARE).map(token));
                tasks.push_back(token(self.approve()));
                tasks.extend([
                    Task::Prove(Build::SeedDeposit),
                    Task::Prove(Build::FreezeSeed),
                ]);
                memo = Memo::Seed(batch);
            }
            Move::Onboard => {
                let env = self.fund.env();
                let Fund {
                    agent, investors, ..
                } = &mut self.fund;
                let mut joined = Vec::new();
                for (i, investor) in investors.iter().enumerate() {
                    let registration = investor.wallet.registration(&env, &investor.id);
                    let signature = investor
                        .signer
                        .sign_registration(&registration)
                        .map_err(|e| MoveError::Refused(e.to_string()))?;
                    let owner = investor.register_with(agent, &env);
                    assert_eq!(owner, investor.owner());
                    joined.push((i, registration, signature));
                }
                let batch = self.attestation_batch();
                tasks.extend(self.attest_calls(&batch));
                memo = Memo::Onboard(joined, batch);
            }
            Move::Close { subscriptions } => {
                let epoch = self.fund.env().epoch;
                let orders: Vec<HandOutOrder> = subscriptions
                    .iter()
                    .map(|s| {
                        let investor = &self.fund.investors[s.investor.index()];
                        HandOutOrder {
                            owner: investor.owner(),
                            vpk: investor.vpk(),
                            units: s.usd * SHARE,
                            hold_until: s.held_days.map(|days| epoch + days),
                        }
                    })
                    .collect();
                self.day = Day {
                    total: orders.iter().map(|o| o.units).sum(),
                    plan: self.fund.agent.plan_hand_out(&orders),
                    ..Day::default()
                };
                let closed: Vec<(usize, u64)> = subscriptions
                    .iter()
                    .map(|s| (s.investor.index(), s.usd))
                    .collect();
                self.trace.close_orders(&mut self.fund, &closed);
                return Ok(Next::Step);
            }
            Move::Issue => tasks.extend(self.issue(self.day.total).map(token)),
            Move::Deposit => {
                tasks.push_back(token(self.approve()));
                tasks.push_back(Task::Prove(Build::Deposit));
            }
            Move::HandOut => {
                let step = self
                    .day
                    .plan
                    .get(self.day.handed.len())
                    .cloned()
                    .ok_or(MoveError::Misplaced("hand_out"))?;
                let (view, env) = self.fund.sync();
                let source = match step.source {
                    HandOutSource::Aggregate => self
                        .fund
                        .agent
                        .wallet
                        .spendable(env.epoch)
                        .into_iter()
                        .find(|n| n.note.units == self.day.total),
                    HandOutSource::Output { transfer, index } => {
                        let c = self.day.handed[transfer][index];
                        self.fund
                            .agent
                            .wallet
                            .notes
                            .iter()
                            .find(|n| n.commitment == c)
                            .copied()
                    }
                }
                .ok_or(MoveError::Misplaced("hand_out"))?;
                let Fund { agent, rng, .. } = &mut self.fund;
                let built = agent
                    .hand_out_transfer(&view, &env, source, step.outputs, rng)
                    .map_err(refused)?;
                tasks.push_back(self.relay(built));
            }
            Move::Checkpoint => {
                let (view, env) = self.fund.sync();
                let totals = self.fund.chain.totals();
                let found = self.fund.agent.reconcile(&view, totals).map_err(refused)?;
                assert!(
                    found.remainder
                        >= totals.balance
                            - U256::from(totals.units) * totals.multiplier
                                / U256::from(S),
                    "the remainder is at least the pool-level bound"
                );
                tasks.push_back(Task::Send(Call {
                    from: agent,
                    to: d.contracts.pool,
                    data: IShieldedPool::checkpointCall {
                        epoch: U256::from(env.epoch),
                        registerHash: self.fund.agent.register_hash(env.epoch),
                        expectedUnits: U256::from(self.fund.agent.total_units()),
                    }
                    .abi_encode()
                    .into(),
                }));
                memo = Memo::Checkpoint(found.remainder);
            }
            Move::Reinvest { rate } => tasks.push_back(token(
                IFundToken::reinvestCall {
                    holders: vec![d.contracts.pool],
                    rateWad: U256::from(*rate),
                }
                .abi_encode(),
            )),
            Move::Approve { actor, to, units } => {
                self.approve_payment(actor.index(), to.index(), *units)?;
                return Ok(Next::Step);
            }
            Move::Pay { actor, to, units } => {
                let (payer, payee, units) = (actor.index(), to.index(), *units);
                match self.pay(payer, payee, units)? {
                    Payment::Built(built) => tasks.push_back(self.relay(built)),
                    Payment::Refused(refusal) => {
                        self.refuse(refusal);
                        return Ok(Next::Step);
                    }
                    Payment::Attempt(refusal, built) => {
                        tasks.push_back(self.relay(built));
                        memo = Memo::Refusal(refusal);
                    }
                }
            }
            Move::Redeem { actor, units } => {
                let (view, env) = self.fund.sync();
                let Fund {
                    agent,
                    investors,
                    rng,
                    ..
                } = &mut self.fund;
                let investor = &investors[actor.index()];
                let built = investor
                    .wallet
                    .pay(
                        &investor.signer,
                        &view,
                        &env,
                        agent.owner(),
                        agent.wallet.vpk(),
                        *units,
                        rng,
                    )
                    .map_err(refused)?;
                tasks.push_back(self.relay(built));
            }
            Move::Withdraw => {
                // SPEC, Redemption, step 3: the agent withdraws the redeemed note
                // to its own address.
                let (view, env) = self.fund.sync();
                let a = &self.fund.agent;
                let redemption = a
                    .redemptions(&view)
                    .into_iter()
                    .next()
                    .ok_or(MoveError::Misplaced("withdraw"))?;
                let note = a
                    .wallet
                    .notes
                    .iter()
                    .find(|n| n.commitment == redemption.commitment)
                    .ok_or(MoveError::Misplaced("withdraw"))?;
                let witness = a
                    .wallet
                    .withdraw(a.signer(), &view, &env, note, to_address(agent))
                    .map_err(refused)?;
                tasks.push_back(Task::Prove(Build::Ready(
                    Witnessed::Withdraw(Box::new(witness)),
                    agent,
                )));
                memo = Memo::Withdraw(self.fund.chain.balance(agent));
            }
            Move::Burn => {
                let paid = self.day.paid.take().ok_or(MoveError::Misplaced("burn"))?;
                tasks.push_back(token(
                    IFundToken::burnCall {
                        from: agent,
                        amount: paid,
                    }
                    .abi_encode(),
                ));
            }
            Move::Claim { claim, target } => {
                let (view, env) = self.fund.sync();
                let Fund {
                    agent,
                    investors,
                    rng,
                    ..
                } = &mut self.fund;
                let id = &investors[target.index()].id;
                let note = agent
                    .register
                    .iter()
                    .find(|e| {
                        !e.spent
                            && e.note.units > 0
                            && e.holder.as_ref().map(Holder::as_str) == Some(id)
                    })
                    .ok_or(MoveError::Misplaced("claim"))?
                    .commitment;
                let action = match claim {
                    Claim::Freeze => ClaimAction::Freeze,
                    Claim::Release => ClaimAction::Release,
                    Claim::Seize => ClaimAction::Seize {
                        to: agent.owner(),
                        to_vpk: agent.wallet.vpk(),
                    },
                };
                let built = agent
                    .claim(&view, &env, note, action, rng)
                    .map_err(refused)?;
                tasks.push_back(self.relay(built));
            }
        }
        self.active = Some(Active {
            play: play.clone(),
            tasks,
            waiting: None,
            receipts: Vec::new(),
            proved: Vec::new(),
            memo,
        });
        Ok(self.next())
    }

    /// The pool call that carries `proof` for the move's pending proof.
    pub fn call(
        &mut self,
        proof: &[u8],
        proving: Option<Proving>,
    ) -> Result<Call, MoveError> {
        let active = self.active.as_mut().ok_or(MoveError::Idle("a proof"))?;
        if let Memo::Refusal(_) = active.memo {
            return Err(MoveError::Refused(
                "the circuit should refuse a locked note".into(),
            ));
        }
        let Some(Waiting::Proof(witnessed, from)) = active.waiting.take() else {
            return Err(MoveError::Idle("a proof"));
        };
        let call = Call {
            from,
            to: self.fund.chain.deployed.contracts.pool,
            data: witnessed.calldata(proof),
        };
        active.waiting = Some(Waiting::Landing(witnessed, proof.to_vec(), proving));
        Ok(call)
    }

    /// Takes the receipt of the call the move sent, and goes on with the move.
    pub fn landed(&mut self, receipt: Receipt) -> Result<Next, MoveError> {
        let active = self.active.as_mut().ok_or(MoveError::Idle("a receipt"))?;
        self.fund.chain.land(&receipt);
        match active.waiting.take() {
            Some(Waiting::Receipt) => active.receipts.push(receipt),
            Some(Waiting::Landing(witnessed, proof, proving)) => active
                .proved
                .push(witnessed.proved(receipt, proof, proving)),
            _ => return Err(MoveError::Idle("a receipt")),
        }
        Ok(self.next())
    }

    /// Records the move as refused: the circuit's assertion `reason` failed
    /// where the run asked for a proof of a payment its wallet refused.
    pub fn refused(&mut self, reason: &[u8]) -> Result<Next, MoveError> {
        let Some(Active {
            memo: Memo::Refusal(_),
            waiting: Some(Waiting::Proof(..)),
            ..
        }) = self.active
        else {
            return Err(MoveError::Idle("a refusal"));
        };
        let Some(Active {
            memo: Memo::Refusal(mut refusal),
            ..
        }) = self.active.take()
        else {
            unreachable!("checked above");
        };
        refusal.attempt["circuit"] = json!(format!(
            "no proof exists: the circuit asserts \"{}\"",
            String::from_utf8_lossy(reason)
        ));
        self.refuse(refusal);
        Ok(Next::Step)
    }

    /// The move's next task, or its step once it has none left.
    fn next(&mut self) -> Next {
        let active = self.active.as_mut().expect("a move in play");
        match active.tasks.pop_front() {
            Some(Task::Send(call)) => {
                active.waiting = Some(Waiting::Receipt);
                Next::Send(call)
            }
            Some(Task::Prove(build)) => {
                let (witnessed, from) = self.build(build);
                let request = witnessed.request();
                self.active.as_mut().expect("a move in play").waiting =
                    Some(Waiting::Proof(witnessed, from));
                Next::Prove(request)
            }
            None => {
                let active = self.active.take().expect("a move in play");
                self.record(active);
                Next::Step
            }
        }
    }

    fn build(&mut self, build: Build) -> (Witnessed, AlloyAddress) {
        let d = self.fund.chain.deployed;
        let funder = to_address(d.agent);
        let (view, env) = self.fund.sync();
        let Fund { agent, rng, .. } = &mut self.fund;
        match build {
            Build::Ready(witnessed, from) => (witnessed, from),
            Build::SeedDeposit | Build::Deposit => {
                let (witness, payload) = if let Build::SeedDeposit = build {
                    agent.seed_deposit(&view, &env, SHARE, funder, rng)
                } else {
                    agent.wallet.deposit(
                        agent.signer(),
                        &view,
                        &env,
                        self.day.total,
                        funder,
                        rng,
                    )
                }
                .expect("build the deposit");
                (
                    Witnessed::Deposit {
                        witness: Box::new(witness),
                        payload,
                    },
                    d.agent,
                )
            }
            Build::FreezeSeed => (
                Witnessed::Transfer(Box::new(
                    agent
                        .freeze_seed(&view, &env, rng)
                        .expect("build the seed's freeze"),
                )),
                d.relayer,
            ),
        }
    }

    /// Records a finished move's step.
    fn record(&mut self, active: Active) {
        let Active {
            play,
            receipts,
            mut proved,
            memo,
            ..
        } = active;
        let f = &mut self.fund;
        let t = &mut self.trace;
        match (play, memo) {
            (Move::Seed, Memo::Seed(batch)) => {
                let mut receipts = receipts.into_iter();
                let attested = receipts.by_ref().take(batch.parts().len()).collect();
                let issued = receipts.by_ref().take(2).collect();
                let approve = receipts.next().expect("the approval");
                let freeze = proved.pop().expect("the freeze");
                let deposit = proved.pop().expect("the deposit");
                t.seed(
                    f,
                    &Seeded {
                        batch,
                        attested,
                        issued,
                        approve,
                        deposit,
                        freeze,
                    },
                );
            }
            (Move::Onboard, Memo::Onboard(joined, batch)) => {
                t.attest(f, &joined, &batch, &receipts);
            }
            (Move::Issue, _) => t.issue(f, &receipts),
            (Move::Deposit, _) => t.deposit(f, &receipts[0], &proved[0]),
            (Move::HandOut, _) => {
                t.hand_out(f, &proved[0]);
                self.day.handed.push(proved[0].outputs.clone());
            }
            (Move::Checkpoint, Memo::Checkpoint(remainder)) => {
                t.checkpoint(f, &receipts[0], remainder);
            }
            (Move::Reinvest { .. }, _) => t.reinvest(f, &receipts[0]),
            (Move::Pay { actor, to, .. }, _) => {
                // An approval still held is for other units: the pay took one
                // with its own terms.
                let approved = self
                    .approved
                    .as_ref()
                    .filter(|a| (a.payer, a.payee) == (actor.index(), to.index()))
                    .map(|a| a.units);
                t.pay(f, actor.index(), to.index(), approved, &proved[0]);
            }
            (Move::Redeem { actor, .. }, _) => t.redeem(f, actor.index(), &proved[0]),
            (Move::Withdraw, Memo::Withdraw(before)) => {
                self.day.paid = Some(f.chain.balance(f.chain.deployed.agent) - before);
                t.withdraw(f, &proved[0]);
            }
            (Move::Burn, _) => t.burn(f, &receipts[0]),
            (Move::Claim { claim, target }, _) => {
                t.claim(f, claim, target.index(), &proved[0]);
            }
            (play, _) => unreachable!("{play:?} records no step here"),
        }
    }

    /// A reader's amount for `actor`'s pay or redemption: more than zero, and
    /// at most what `actor` holds, locked units included.
    fn check_amount(&self, actor: Who, units: u64) -> Result<(), MoveError> {
        let held: u64 = self.fund.investors[actor.index()]
            .wallet
            .notes
            .iter()
            .filter(|n| !n.spent)
            .map(|n| n.note.units)
            .sum();
        let why = if units == 0 {
            "The amount must be more than zero.".to_string()
        } else if units > held {
            format!(
                "{} holds {} units; the amount must be at most that.",
                INVESTORS[actor.index()].label,
                trace::amount(u128::from(held))
            )
        } else {
            return Ok(());
        };
        Err(MoveError::Refused(why))
    }

    /// Moves the clock to `hour` UTC, `days` days on. A new day opens there.
    fn clock_to(&mut self, days: u64, hour: u64, new_day: bool) -> u64 {
        let now = self.fund.chain.timestamp();
        let target = (now / EPOCH_SECONDS + days) * EPOCH_SECONDS + hour * 3_600;
        self.fund.chain.jump(target);
        if new_day {
            self.trace.next_day(&self.fund);
        }
        target
    }

    /// The agent's next attestation batch, as `attest_due`.
    fn attestation_batch(&mut self) -> AttestationBatch {
        let (view, env) = (self.fund.view(), self.fund.env());
        let public = self.fund.holding_publicly();
        let Fund { agent, rng, .. } = &mut self.fund;
        let round = agent
            .attestation_batch(&view, &env, &public, 0, rng)
            .expect("build the attestation batch");
        assert!(round.over_cap.is_empty(), "within the investor cap");
        round.batch
    }

    fn attest_calls(&self, batch: &AttestationBatch) -> Vec<Task> {
        let d = self.fund.chain.deployed;
        (0..batch.parts().len())
            .map(|i| {
                Task::Send(Call {
                    from: d.agent,
                    to: d.contracts.registry,
                    data: batch.calldata(i),
                })
            })
            .collect()
    }

    /// The issuer's side of a deposit of `units`, as `mint_for_deposit`: it
    /// allowlists the agent and mints exactly the shares the deposit pulls,
    /// ceil(units * m / S).
    fn issue(&self, units: u64) -> [Vec<u8>; 2] {
        let agent = self.fund.chain.deployed.agent;
        let m = self.fund.chain.totals().multiplier;
        let shares = (U256::from(units) * m).div_ceil(U256::from(S));
        [
            IFundToken::setAllowlistedCall {
                holder: agent,
                value: true,
            }
            .abi_encode(),
            IFundToken::mintCall {
                to: agent,
                amount: shares,
            }
            .abi_encode(),
        ]
    }

    /// The agent's approval of the pool, which goes with its deposit.
    fn approve(&self) -> Vec<u8> {
        IFundToken::approveCall {
            spender: self.fund.chain.deployed.contracts.pool,
            amount: U256::MAX,
        }
        .abi_encode()
    }

    /// The owner proves a transfer and hands the relayer only the submission.
    fn relay(&self, built: BuiltTransfer) -> Task {
        Task::Prove(Build::Ready(
            Witnessed::Transfer(Box::new(built)),
            self.fund.chain.deployed.relayer,
        ))
    }

    /// A payment the custodian approves first (SPEC, Transaction Plan): the
    /// wallet fixes the plan, and the custody signer rebuilds its digest from
    /// the fields and the output openings and signs it. The `pay` that follows
    /// finishes the witness against the chain as it is then.
    fn approve_payment(
        &mut self,
        from: usize,
        to: usize,
        units: u64,
    ) -> Result<(), MoveError> {
        let (view, env) = self.fund.sync();
        let Fund { investors, rng, .. } = &mut self.fund;
        let (payer, payee) = (&investors[from], &investors[to]);
        let input = payer
            .wallet
            .spendable(env.epoch)
            .into_iter()
            .filter(|n| n.note.units >= units)
            .min_by_key(|n| n.note.units)
            .ok_or(MoveError::Misplaced("approve"))?;
        let change = input.note.units - units;
        let outputs = [
            Output {
                owner: payee.owner(),
                units,
                lock_terms: LockOpening::NONE,
                vpk: payee.vpk(),
            },
            Output {
                owner: payer.owner(),
                units: change,
                lock_terms: LockOpening::NONE,
                vpk: payer.vpk(),
            },
        ];
        let pending = payer
            .wallet
            .prepare_transfer(&env, vec![input], outputs, rng)
            .map_err(refused)?;
        let request = json!({
            "pay": INVESTORS[to].label,
            "units": (units / SHARE).to_string(),
            "from_note_units": (input.note.units / SHARE).to_string(),
            "change_units": (change / SHARE).to_string(),
            "to_owner_value": chain::b256(payee.owner()).to_string(),
            "recipient_attested": view
                .attestation_of(payee.owner(), env.epoch, env.min_accepted_generation)
                .is_some(),
            "valid_until_epoch": pending.plan.expiry / EPOCH_SECONDS,
            "plan_digest": chain::b256(pending.plan.digest()).to_string(),
        });
        let signature = payer
            .signer
            .sign_plan(&pending.plan, &pending.outputs)
            .map_err(|e| MoveError::Refused(e.to_string()))?;
        self.trace
            .approve(&mut self.fund, from, to, request, &signature);
        self.approved = Some(Approved {
            payer: from,
            payee: to,
            units,
            pending,
            signature,
        });
        Ok(())
    }

    /// An owner-path payment: the approved one with these terms, or one the
    /// wallet's custody signer signs in one go. A payment whose units are
    /// locked the wallet refuses; with real proofs, the run then asks for a
    /// proof of it anyway, which the circuit refuses too.
    fn pay(&mut self, from: usize, to: usize, units: u64) -> Result<Payment, MoveError> {
        let (view, env) = self.fund.sync();
        if let Some(approved) = self
            .approved
            .take_if(|a| (a.payer, a.payee, a.units) == (from, to, units))
        {
            return approved
                .pending
                .finish(approved.signature, &view, &env, &mut self.fund.rng)
                .map(Payment::Built)
                .map_err(refused);
        }
        let mock = self.fund.chain.deployed.mock_proofs;
        let Fund { investors, rng, .. } = &mut self.fund;
        let (payer, payee) = (&investors[from], &investors[to]);
        let wallet = match payer.wallet.pay(
            &payer.signer,
            &view,
            &env,
            payee.owner(),
            payee.vpk(),
            units,
            rng,
        ) {
            Ok(built) => return Ok(Payment::Built(built)),
            Err(e) => e,
        };
        let locked = *payer
            .wallet
            .notes
            .iter()
            .find(|n| !n.spent && n.note.units > 0)
            .ok_or(MoveError::Misplaced("pay"))?;
        let mut refusal = Refusal {
            attempt: json!({
                "tried": format!(
                    "pay {} {} units",
                    INVESTORS[to].label,
                    trace::amount(u128::from(units))
                ),
                "wallet": format!("{wallet}"),
                "circuit": "not tried: mock proofs check no circuit",
                "spendable_units": (payer.wallet.balance(env.epoch) / SHARE).to_string(),
                "locked_units": (locked.note.units / SHARE).to_string(),
            }),
            payer: from,
            payee: to,
            units,
        };
        if mock {
            return Ok(Payment::Refused(refusal));
        }
        let attempt = payer.wallet.transfer(
            &payer.signer,
            &view,
            &env,
            vec![locked],
            [
                Output {
                    owner: payee.owner(),
                    units,
                    lock_terms: LockOpening::NONE,
                    vpk: payee.vpk(),
                },
                Output {
                    owner: payer.owner(),
                    units: locked.note.units - units,
                    lock_terms: LockOpening::NONE,
                    vpk: payer.vpk(),
                },
            ],
            rng,
        );
        Ok(match attempt {
            Ok(built) => Payment::Attempt(refusal, built),
            Err(e) => {
                refusal.attempt["circuit"] =
                    json!(format!("the wallet will not build it: {e}"));
                Payment::Refused(refusal)
            }
        })
    }

    fn refuse(&mut self, r: Refusal) {
        self.trace
            .refuse(&mut self.fund, r.payer, r.payee, r.units, r.attempt);
    }
}

/// What a trace recorded of its calls, in order: each transaction as its
/// receipt, with its logs rebuilt from its events and calldata, each proof,
/// and each assertion a circuit refused.
pub struct Recorded {
    receipts: VecDeque<Receipt>,
    pub proofs: VecDeque<Vec<u8>>,
    refusals: VecDeque<String>,
}

const ASSERTS: &str = "no proof exists: the circuit asserts \"";

impl Recorded {
    pub fn of(steps: &[Step<'_>], d: &Deployed) -> Result<Self, ResumeError> {
        let mut recorded = Self {
            receipts: VecDeque::new(),
            proofs: VecDeque::new(),
            refusals: VecDeque::new(),
        };
        for artifact in steps.iter().flat_map(|s| &s.artifacts) {
            match artifact {
                Artifact::Tx(tx) => recorded.receipts.push_back(receipt_of(tx, d)?),
                Artifact::Proof(proof) => recorded.proofs.push_back(proof.bytes.to_vec()),
                Artifact::State(state) => {
                    if let Some(reason) = state.data["circuit"]
                        .as_str()
                        .and_then(|c| c.strip_prefix(ASSERTS))
                        .and_then(|c| c.strip_suffix('"'))
                    {
                        recorded.refusals.push_back(reason.to_string());
                    }
                }
                _ => {}
            }
        }
        Ok(recorded)
    }

    fn receipt(&mut self) -> Result<Receipt, ResumeError> {
        self.receipts
            .pop_front()
            .ok_or(ResumeError::Recorded("no transaction left"))
    }
}

/// A recorded transaction as its receipt. Its events carry every log field
/// the run reads, but an attestation's leaf, which is the registry's hash of
/// the others, and the register feed and payload, which are in the calldata.
fn receipt_of(tx: &Tx<'_>, d: &Deployed) -> Result<Receipt, ResumeError> {
    let bad = ResumeError::Recorded;
    let TxOutcome::Confirmed {
        hash,
        block_number,
        gas_used,
    } = &tx.outcome
    else {
        return Err(bad("a transaction that did not land"));
    };
    let from = AlloyAddress::from_slice(&tx.from);
    let to = AlloyAddress::from_slice(&tx.to);
    let input = Bytes::copy_from_slice(tx.input.as_deref().unwrap_or_default());
    let mut logs = Vec::new();
    for event in &tx.events {
        let arg = |name: &str| -> Result<&str, ResumeError> {
            event
                .args
                .get(name)
                .map(|v| &**v)
                .ok_or(bad("an event argument"))
        };
        let num = |name: &str| -> Result<U256, ResumeError> {
            arg(name)?.parse().map_err(|_| bad("a number"))
        };
        let word = |name: &str| -> Result<B256, ResumeError> {
            arg(name)?.parse().map_err(|_| bad("a word"))
        };
        let (address, data) = match &*event.name {
            "AttestationAdded" => {
                let (owner, generation, issued_at, expires_at) = (
                    word("owner")?,
                    num("generation")?.to::<u64>(),
                    num("issuedAt")?.to::<u64>(),
                    num("expiresAt")?.to::<u64>(),
                );
                let leaf = poseidon5(
                    chain::fr_of_b256(owner).map_err(|_| bad("an owner value"))?,
                    Fr::from(to_address(from)),
                    Fr::from(generation),
                    Fr::from(issued_at),
                    Fr::from(expires_at),
                );
                let e = IAttestationRegistry::AttestationAdded {
                    leaf: chain::b256(leaf),
                    owner,
                    attester: from,
                    generation,
                    issuedAt: issued_at,
                    expiresAt: expires_at,
                };
                (d.contracts.registry, e.encode_log_data())
            }
            "Transfer" if event.args.contains_key("from") => {
                let e = IFundToken::Transfer {
                    from: arg("from")?.parse().map_err(|_| bad("an address"))?,
                    to: arg("to")?.parse().map_err(|_| bad("an address"))?,
                    value: num("value")?,
                };
                (d.contracts.token, e.encode_log_data())
            }
            "Transfer" => {
                let p = IShieldedPool::transferCall::abi_decode(&input)
                    .map_err(|_| bad("transfer calldata"))?
                    .p;
                let e = IShieldedPool::Transfer {
                    nullifier0: p.nullifier0,
                    nullifier1: p.nullifier1,
                    commitment0: p.commitmentOut0,
                    commitment1: p.commitmentOut1,
                    feedR: p.feedR,
                    feedCt: p.feedCt,
                    recipientPayload: p.recipientPayload,
                };
                (d.contracts.pool, e.encode_log_data())
            }
            "Deposit" => {
                let p = IShieldedPool::depositCall::abi_decode(&input)
                    .map_err(|_| bad("deposit calldata"))?
                    .p;
                let e = IShieldedPool::Deposit {
                    commitment: p.commitment,
                    units: p.units,
                    shares: num("shares")?,
                    feedR: p.feedR,
                    feedCt: p.feedCt,
                    recipientPayload: p.recipientPayload,
                };
                (d.contracts.pool, e.encode_log_data())
            }
            "Withdraw" => {
                let e = IShieldedPool::Withdraw {
                    nullifier: word("nullifier")?,
                    recipient: arg("recipient")?
                        .parse()
                        .map_err(|_| bad("an address"))?,
                    units: num("units")?.to::<u64>(),
                    shares: num("shares")?,
                };
                (d.contracts.pool, e.encode_log_data())
            }
            "Checkpoint" => {
                let e = IShieldedPool::Checkpoint {
                    epoch: num("epoch")?,
                    balance: num("balance")?,
                    totalUnits: num("totalUnits")?,
                    multiplier: num("multiplier")?,
                    registerHash: word("registerHash")?,
                };
                (d.contracts.pool, e.encode_log_data())
            }
            _ => return Err(bad("an event the run does not know")),
        };
        logs.push(Log { address, data });
    }
    Ok(Receipt {
        tx_hash: B256::from_slice(hash),
        block_number: *block_number,
        gas_used: *gas_used,
        from,
        to,
        input,
        logs,
    })
}

fn refused(e: impl std::fmt::Display) -> MoveError {
    MoveError::Refused(e.to_string())
}
