//! The end-to-end demo of SPEC 6 on anvil, one method per phase. The scenario owns the demo
//! state; each phase returns the values the demo prints and the tests assert.
use crate::{
    chain::{
        self,
        Chain,
        DemoToken,
        PolicyContract,
        ProofAdapter,
        Verifier,
    },
    error::{
        Error,
        Result,
    },
    follow::Board,
    prove::{
        Mode,
        Prover,
        RuleProgram,
    },
    roles::{
        self,
        Agent,
        BatchPost,
        Committee,
        Env,
        Grant,
        JointPart,
        JointPost,
        LeafState,
        Lei,
        Member,
        Output,
        PriceSource,
        RuleLeg,
        Sequencer,
    },
    zone::{
        self,
        Program,
    },
};
use alloy::{
    primitives::{
        Address,
        U256,
    },
    sol_types::SolValue,
};
use rand::rngs::StdRng;
use std::sync::{
    Arc,
    LazyLock,
    atomic::{
        AtomicU64,
        Ordering,
    },
};
use zone_core::{
    Hash,
    model::{
        ciphertext,
        config::ZoneParams,
        leg::{
            DrawBody,
            Terms,
            VKEY_CREDIT,
            VKEY_TRANSFER,
        },
        note,
        update::{
            Kind,
            Params,
            Update,
        },
    },
    rules::credit,
    statement::{
        batch::{
            cross::deal,
            hints::SPENT,
        },
        leg::witness::OwnerAddress,
    },
};

const DAY: u64 = 86_400;

/// The example rules, built from `rules/`. Any zone's agents can turn them on.
pub static SWAP: LazyLock<RuleProgram> = LazyLock::new(|| {
    RuleProgram::new(rule_methods::SWAP_ELF).expect("the swap rule's ELF")
});
pub static WINDOW: LazyLock<RuleProgram> = LazyLock::new(|| {
    RuleProgram::new(rule_methods::WINDOW_ELF).expect("the window rule's ELF")
});

/// Anvil's genesis: 09:00 UTC on `d_0`.
const GENESIS_TIME: u64 = deploy::D0 as u64 * DAY + 9 * 3600;

/// `Deploy.s.sol` sends six transactions for a zone with a new EEZ, and five for a zone that
/// registers with an existing one. `Chain::start` mines deployment blocks one second apart, so
/// however forge groups the transactions into blocks, deployment ends this many seconds after
/// the chain's head at most. The zone's clock starts there.
const NEW_EEZ_DEPLOYMENT_SECONDS: u64 = 6;
const JOINING_DEPLOYMENT_SECONDS: u64 = 5;

/// The demo clock: batch times advance by the zone's cadence; legs wait out the anchor age.
/// The zones on one chain share one time, so blocks in either zone take increasing times and
/// a joint post's `t` is one time for both.
pub struct Clock {
    t: Arc<AtomicU64>,
    cadence: u64,
}

impl Clock {
    pub fn now(&self) -> u64 {
        self.t.load(Ordering::SeqCst)
    }

    /// The next batch time, one cadence on.
    pub fn next_batch(&mut self) -> u64 {
        self.wait(self.cadence)
    }

    pub fn wait(&mut self, seconds: u64) -> u64 {
        self.t.fetch_add(seconds, Ordering::SeqCst) + seconds
    }
}

/// The three assets: two cash assets and the public T-bill token.
#[derive(Clone, Copy)]
pub struct Assets {
    pub gbp: Hash,
    pub eur: Hash,
    pub tbill: Hash,
}

fn named_asset(name: &str) -> Hash {
    let mut a = [0u8; 32];
    a[0] = 0x01;
    a[1..1 + name.len()].copy_from_slice(name.as_bytes());
    a
}

fn token_asset(token: Address) -> Hash {
    let mut a = [0u8; 32];
    a[12..].copy_from_slice(token.as_slice());
    a
}

/// A batch the sequencer posted.
pub struct Posted {
    pub batch_time: u64,
}

pub struct Swapped {
    pub batch_time: u64,
    pub alice_gbp: u128,
    pub alice_eur: u128,
    pub bob_gbp: u128,
    pub bob_eur: u128,
}

pub struct Shielded {
    pub batch_time: u64,
    pub alice_tbill: u128,
}

pub struct Drawn {
    pub batch_time: u64,
    pub repayment: u128,
    pub alice_gbp: u128,
    pub alice_tbill: u128,
}

pub struct Repaid {
    pub batch_time: u64,
    pub alice_gbp: u128,
    pub alice_tbill: u128,
    pub bob_gbp: u128,
}

pub struct PaidOut {
    pub batch_time: u64,
    /// The withdrawal record the payout pays.
    pub record_id: usize,
    /// Alice's token balance on Ethereum after the payout.
    pub alice_tokens: U256,
}

pub struct Forced {
    pub batch_time: u64,
    pub alice_eur: u128,
}

pub struct Resumed {
    /// `h`, the total of the halts.
    pub halt_total: u64,
}

pub struct Disclosed {
    pub day: u32,
    /// How many leg plaintexts of Alice the regulator opened.
    pub legs_read: usize,
}

pub struct Claimed {
    pub batch_time: u64,
    /// The loan's collateral, `c_amount`.
    pub collateral: u128,
    pub bob_tbill_before: u128,
    pub bob_tbill_after: u128,
    /// Whether the loan note's nullifier is in the nullifier tree.
    pub loan_note_spent: bool,
}

pub struct Voided {
    pub batch_time: u64,
    /// Whether the batch applied the inbox entry of the void match.
    pub entry_applied: bool,
    /// Commitment leaves the batch added.
    pub commitments_added: u64,
    /// The void match's commitments in the commitment tree.
    pub commitments_in_tree: usize,
    /// The void match's nullifiers in the nullifier tree, besides those the settled match
    /// shares with it.
    pub nullifiers_in_tree: usize,
    pub alice_eur_before: u128,
    pub alice_eur_after: u128,
}

pub struct AdapterSwitched {
    pub new_adapter: Address,
    /// A batch after the choice, before `adapter_timelock` ends.
    pub before_timelock: Posted,
    /// A batch after `adapter_timelock`.
    pub after_timelock: Posted,
}

/// A loan Bob offers Alice: GBP against T-bills, at the anchor both legs share.
pub struct LoanOffer {
    pub anchor: u64,
    pub owners: [OwnerAddress; 4],
    pub body: DrawBody,
}

pub struct Scenario {
    pub env: Env,
    pub prover: Prover,
    pub clock: Clock,
    pub assets: Assets,
    /// Parties 1 to 3; party 1 is the regulator.
    pub committee: Vec<Committee>,
    pub alice: Member,
    pub bob: Member,
    pub oracle: PriceSource,
    pub gbp_agent: Agent,
    pub eur_agent: Agent,
    pub tbill_agent: Agent,
    pub sequencer: Sequencer,
    rng: StdRng,
}

impl Scenario {
    /// SPEC 6.1: starts anvil, deploys zone A with a new EEZ, and creates its parties.
    pub fn deploy(mode: Mode, verifier: Verifier) -> Result<Self> {
        let chain = Chain::start(GENESIS_TIME)?;
        let start = GENESIS_TIME + NEW_EEZ_DEPLOYMENT_SECONDS;
        let time = Arc::new(AtomicU64::new(start));
        Self::deploy_zone(&chain, &zone::A, None, time, mode, verifier)
    }

    /// SPEC 6.1: deploys `program`'s zone on this zone's chain, registered with this zone's
    /// EEZ, and creates its parties, which prove in this zone's mode. Alice and Bob keep their
    /// Ethereum accounts and draw their keys and seeds for each zone; each zone has its own
    /// committee, sequencer and asset agents. Both zones share one clock, which moves past
    /// the chain's head first. Each zone's `Env` then names the other as its partner.
    pub fn join(
        &mut self,
        program: &'static Program,
        verifier: Verifier,
    ) -> Result<Self> {
        let chain = &self.env.chain;
        let head = chain.now()?.max(self.clock.now());
        let eez = self.env.zone.deployment.eez;
        let time = self.clock.t.clone();
        time.store(head + JOINING_DEPLOYMENT_SECONDS, Ordering::SeqCst);
        let mut joined = Self::deploy_zone(
            chain,
            program,
            Some(eez),
            time,
            self.prover.mode,
            verifier,
        )?;
        joined.env.partner = Some(self.env.zone);
        self.env.partner = Some(joined.env.zone);
        Ok(joined)
    }

    /// Deploys `program`'s zone, registered with `eez` or with a new EEZ, and creates its
    /// parties with the zone's clock at `time`, where deployment must end.
    fn deploy_zone(
        chain: &Chain,
        program: &'static Program,
        eez: Option<Address>,
        time: Arc<AtomicU64>,
        mode: Mode,
        verifier: Verifier,
    ) -> Result<Self> {
        let zone = chain::deploy(chain, program, eez, verifier)?;
        let clock = Clock {
            t: time,
            cadence: zone.cfg.leg.params.cadence,
        };
        if chain.now()? > clock.now() {
            return Err(Error::DeploymentOverran(clock.now()));
        }
        let env = Env {
            chain: chain.clone(),
            zone,
            board: Board::default(),
            partner: None,
        };
        let prover = Prover { mode, zone };

        let mut committee: Vec<Committee> = (1..=3)
            .map(|party| Committee::new(&env, party))
            .collect::<Result<_>>()?;
        for (k, party) in committee.iter().enumerate() {
            if party.key() != zone.cfg.committee[k] {
                return Err(Error::CommitteeKeyMismatch(party.party));
            }
        }
        let alice = Member::new(&env, "Alice", 0xa1, "ALICEBANK", chain.account(5))?;
        let bob = Member::new(&env, "Bob", 0xb1, "BOBBANK", chain.account(6))?;
        // The stub of the customer check of 4.5: each party has checked both banks' keys.
        for party in &mut committee {
            party
                .customers
                .extend([(alice.entity, alice.ak), (bob.entity, bob.ak)]);
        }
        let oracle = PriceSource::new(0x70)?;
        let assets = Assets {
            gbp: named_asset("GBP"),
            eur: named_asset("EUR"),
            tbill: token_asset(zone.deployment.token),
        };
        let cash = Params {
            basis_days: 365,
            max_tenor: DAY,
            max_price_age: 3600,
            price_key: [0; 32],
        };
        let tbill_params = Params {
            price_key: oracle.key(),
            ..cash
        };
        let seed = program.agent_seed;
        let gbp_agent = Agent::new(&env, "GBP agent", assets.gbp, seed, cash)?;
        let eur_agent = Agent::new(&env, "EUR agent", assets.eur, seed + 1, cash)?;
        let tbill_agent =
            Agent::new(&env, "T-bill agent", assets.tbill, seed + 2, tbill_params)?;
        let sequencer = Sequencer::new(&env)?;
        let rng = env.rng(7);
        Ok(Self {
            env,
            prover,
            clock,
            assets,
            committee,
            alice,
            bob,
            oracle,
            gbp_agent,
            eur_agent,
            tbill_agent,
            sequencer,
            rng,
        })
    }

    pub fn rollup_id(&self) -> u64 {
        self.env.zone.deployment.rollup_id
    }

    pub fn params(&self) -> ZoneParams {
        self.env.zone.cfg.leg.params
    }

    /// Posts the sequencer's batch at the next batch time.
    pub fn post_next(&mut self) -> Result<Posted> {
        let t = self.clock.next_batch();
        self.post_at(t)
    }

    /// Posts the sequencer's batch at `t`. No phase expects the sequencer to leave a match
    /// or an update out, so one it leaves out fails the phase.
    pub fn post_at(&mut self, t: u64) -> Result<Posted> {
        let left = self.sequencer.post(&self.env, &self.prover, t, t)?;
        if !left.matches.is_empty() || !left.updates.is_empty() {
            return Err(Error::MatchesLeftOut(
                left.matches.len() + left.updates.len(),
            ));
        }
        Ok(Posted { batch_time: t })
    }

    /// 6.1 step 4 and 4.5: the three assets and the enrolment of Alice and Bob.
    pub fn register_assets_and_members(&mut self) -> Result<Posted> {
        let env = &self.env;
        let committee = &mut self.committee;
        for agent in [&self.gbp_agent, &self.eur_agent, &self.tbill_agent] {
            let keys = agent.asset_keys();
            let mut u = Update {
                kind: Kind::SetAsset,
                key: agent.asset,
                version: 0,
                payload: [&keys.agent_key[..], &keys.agent_enc, &keys.params.encode()]
                    .concat(),
                sigs: vec![],
            };
            u.sigs = [committee[0].sign(env, &u)?, committee[1].sign(env, &u)?].concat();
            self.sequencer.receive_update(u.encode())?;
        }
        for member in [&self.alice, &self.bob] {
            let mut lists = vec![];
            for party in committee.iter_mut() {
                lists.extend(party.receive_seeds(env, &member.seeds(env, party.party))?);
            }
            send_lists(env, committee, &lists)?;
            let (ak, d_root) = (member.ak, member.d_root(env));
            let mut u = member.enrolment(env);
            let sigs = [
                committee[0].sign_enrolment(env, &ak, &d_root)?,
                committee[1].sign_enrolment(env, &ak, &d_root)?,
            ]
            .concat();
            u.sigs.extend(sigs);
            self.sequencer.receive_update(u.encode())?;
        }
        let posted = self.post_next()?;
        // Once the enrolments apply, each party sends its lists again, then the day keys.
        for k in 0..3 {
            let lists = self.committee[k].resend_lists(&self.env)?;
            send_lists(&self.env, &mut self.committee, &lists)?;
        }
        self.send_day_keys()?;
        Ok(posted)
    }

    /// Each committee party sends the day keys of every applied enrolment to the members
    /// and asset agents (5.6), the keys notes to a member are wrapped to.
    fn send_day_keys(&mut self) -> Result<()> {
        for party in &mut self.committee {
            for keys in party.day_keys(&self.env)? {
                for book in [
                    &mut self.alice.dpks,
                    &mut self.bob.dpks,
                    &mut self.gbp_agent.dpks,
                    &mut self.eur_agent.dpks,
                    &mut self.tbill_agent.dpks,
                ] {
                    book.receive(keys.clone());
                }
            }
        }
        Ok(())
    }

    /// 4.6: each member lists an owner of each asset; the agents turn the rules on.
    pub fn list_owners_and_rules(&mut self) -> Result<Posted> {
        let env = &self.env;
        for member in [&mut self.alice, &mut self.bob] {
            for agent in [
                &mut self.gbp_agent,
                &mut self.eur_agent,
                &mut self.tbill_agent,
            ] {
                let listing = member.listing(env, &agent.asset);
                let owner = agent.accept(env, &listing)?;
                let update = agent.set_owner(env, &owner, LeafState::On)?;
                self.sequencer.receive_update(update)?;
            }
        }
        for vkey in [VKEY_TRANSFER, SWAP.vkey().0, VKEY_CREDIT] {
            let updates = [
                self.gbp_agent.set_rule(env, &vkey, LeafState::On),
                self.eur_agent.set_rule(env, &vkey, LeafState::On),
            ];
            for update in updates {
                self.sequencer.receive_update(update)?;
            }
        }
        for vkey in [VKEY_TRANSFER, VKEY_CREDIT] {
            let update = self.tbill_agent.set_rule(env, &vkey, LeafState::On);
            self.sequencer.receive_update(update)?;
        }
        self.post_next()
    }

    /// 4.8: 1,000,000 GBP to Alice and 1,000,000 EUR to Bob.
    pub fn issue(&mut self) -> Result<Posted> {
        let env = &self.env;
        let now = self.clock.wait(self.params().anchor_age);
        let alice_gbp = self.alice.owner(env, &self.assets.gbp);
        let bob_eur = self.bob.owner(env, &self.assets.eur);
        let gbp_issue = self.gbp_agent.issue(env, now, &alice_gbp, 1_000_000)?;
        let m = self.prover.prove_match(gbp_issue)?;
        self.sequencer.receive_match(&self.prover, m)?;
        let eur_issue = self.eur_agent.issue(env, now, &bob_eur, 1_000_000)?;
        let m = self.prover.prove_match(eur_issue)?;
        self.sequencer.receive_match(&self.prover, m)?;
        self.post_next()
    }

    /// 5.2: Alice swaps 100,000 GBP for Bob's 115,000 EUR.
    pub fn swap(&mut self) -> Result<Swapped> {
        let env = &self.env;
        let Assets { gbp, eur, .. } = self.assets;
        let now = self.clock.wait(self.params().anchor_age);
        self.alice.follower.sync()?;
        let anchor = roles::anchor(self.alice.follower.state(), now)?;
        let to_bob = self.bob.owner_address(env, &gbp);
        let to_alice = self.alice.owner_address(env, &eur);
        let terms = Terms {
            vkeys: [SWAP.vkey().0; 2],
            body: rule_swap::body([
                rule_swap::Payment {
                    asset: gbp,
                    amount: 100_000,
                    to: self.bob.owner(env, &gbp),
                },
                rule_swap::Payment {
                    asset: eur,
                    amount: 115_000,
                    to: self.alice.owner(env, &eur),
                },
            ]),
        };
        let salt = self.alice.salt();
        let leg0 = self.alice.rule_leg(
            env,
            RuleLeg {
                salt,
                terms: terms.clone(),
                index: 0,
                anchor,
                outputs: vec![Output {
                    asset: gbp,
                    amount: 100_000,
                    to: to_bob,
                }],
                partner: None,
            },
        )?;
        let leg1 = self.bob.rule_leg(
            env,
            RuleLeg {
                salt,
                terms,
                index: 1,
                anchor,
                outputs: vec![Output {
                    asset: eur,
                    amount: 115_000,
                    to: to_alice,
                }],
                partner: None,
            },
        )?;
        let rule0 = self.prover.prove_rule(&SWAP, &leg0, &[])?;
        let rule1 = self.prover.prove_rule(&SWAP, &leg1, &[])?;
        let m = self
            .prover
            .prove_match_under([leg0, leg1], [Some(&rule0), Some(&rule1)])?;
        self.sequencer.receive_match(&self.prover, m)?;
        let Posted { batch_time } = self.post_next()?;
        self.swapped(batch_time)
    }

    /// Alice's and Bob's GBP and EUR after the batch at `batch_time`.
    fn swapped(&mut self, batch_time: u64) -> Result<Swapped> {
        let env = &self.env;
        let Assets { gbp, eur, .. } = self.assets;
        Ok(Swapped {
            batch_time,
            alice_gbp: self.alice.balance(env, &gbp)?,
            alice_eur: self.alice.balance(env, &eur)?,
            bob_gbp: self.bob.balance(env, &gbp)?,
            bob_eur: self.bob.balance(env, &eur)?,
        })
    }

    /// 6.4: Alice deposits 500,000 public T-bill tokens and shields them.
    pub fn deposit_and_shield(&mut self) -> Result<Shielded> {
        let t = self.clock.next_batch();
        let deposit =
            roles::deposit(&self.env, t, self.alice.account, 500_000, &mut self.rng)?;
        // The deposit is due after force_delay; the sequencer posts an empty batch then.
        let t = self.clock.wait(self.params().force_delay);
        self.post_at(t)?;
        let now = self.clock.wait(self.params().anchor_age);
        let shield = self.alice.shield(&self.env, now, &deposit)?;
        let m = self.prover.prove_match(shield)?;
        self.sequencer.receive_match(&self.prover, m)?;
        let Posted { batch_time } = self.post_next()?;
        Ok(Shielded {
            batch_time,
            alice_tbill: self.alice.balance(&self.env, &self.assets.tbill)?,
        })
    }

    /// The terms of a loan of `principal` GBP from Bob to Alice against 100,000 T-bills,
    /// priced at `now`.
    pub fn loan_offer(&mut self, now: u64, principal: u128) -> Result<LoanOffer> {
        let env = &self.env;
        let Assets { gbp, tbill, .. } = self.assets;
        self.alice.follower.sync()?;
        self.bob.follower.sync()?;
        let anchor = roles::anchor(self.alice.follower.state(), now)?;
        let owners = [
            self.alice.owner_address(env, &gbp),
            self.bob.owner_address(env, &gbp),
            self.alice.owner_address(env, &tbill),
            self.bob.owner_address(env, &tbill),
        ];
        let zh = env.zh();
        let owner = |address: &OwnerAddress| address.owner(&zh);
        let (rate, tenor) = (50_000_000i64, 3600u64);
        let repayment = credit::repayment(principal, rate, tenor, 365)
            .ok_or(Error::RepaymentOverflow)?;
        let body = DrawBody {
            cash: gbp,
            principal,
            rate,
            tenor,
            repayment,
            collateral: tbill,
            c_amount: 100_000,
            haircut: 1000,
            b_cash: owner(&owners[0]),
            l_cash: owner(&owners[1]),
            o_b: owner(&owners[2]),
            o_l: owner(&owners[3]),
            round: self
                .oracle
                .round(env, &tbill, &gbp, 990_000_000_000_000_000, now),
        };
        Ok(LoanOffer {
            anchor,
            owners,
            body,
        })
    }

    /// 4.11: Alice draws 80,000 GBP from Bob against 100,000 T-bills.
    pub fn draw(&mut self) -> Result<Drawn> {
        let now = self.clock.wait(self.params().anchor_age);
        let LoanOffer {
            anchor,
            owners,
            body,
        } = self.loan_offer(now, 80_000)?;
        let env = &self.env;
        let salt = self.bob.salt();
        let lender_leg = self.bob.draw_leg(env, salt, &body, owners, anchor)?;
        let borrower_leg = self.alice.draw_leg(env, salt, &body, owners, anchor)?;
        self.alice
            .record_loan(salt, &body, owners, Some(&borrower_leg));
        self.bob.record_loan(salt, &body, owners, None);
        let m = self.prover.prove_match([lender_leg, borrower_leg])?;
        self.sequencer.receive_match(&self.prover, m)?;
        let Posted { batch_time } = self.post_next()?;
        Ok(Drawn {
            batch_time,
            repayment: body.repayment,
            alice_gbp: self.alice.balance(&self.env, &self.assets.gbp)?,
            alice_tbill: self.alice.balance(&self.env, &self.assets.tbill)?,
        })
    }

    /// 4.11: Alice repays the loan.
    pub fn repay(&mut self) -> Result<Repaid> {
        let now = self.clock.wait(self.params().anchor_age);
        let repay = self.alice.close(&self.env, now, 0)?;
        self.sequencer
            .receive_match(&self.prover, self.prover.prove_match(repay)?)?;
        let Posted { batch_time } = self.post_next()?;
        let env = &self.env;
        Ok(Repaid {
            batch_time,
            alice_gbp: self.alice.balance(env, &self.assets.gbp)?,
            alice_tbill: self.alice.balance(env, &self.assets.tbill)?,
            bob_gbp: self.bob.balance(env, &self.assets.gbp)?,
        })
    }

    /// 6.7: Alice unshields 100,000 T-bills to her Ethereum account, and is paid out.
    pub fn unshield_and_pay_out(&mut self) -> Result<PaidOut> {
        let env = &self.env;
        let now = self.clock.wait(self.params().anchor_age);
        let unshield = self.alice.unshield(
            env,
            now,
            &self.assets.tbill,
            100_000,
            self.alice.account,
        )?;
        let m = self.prover.prove_match(unshield)?;
        let withdrawal = m
            .legs
            .iter()
            .map(|l| l.data.withdrawal)
            .find(|w| w.iter().any(|b| *b != 0))
            .ok_or(Error::NotFound("the unshield's withdrawal"))?;
        self.sequencer.receive_match(&self.prover, m)?;
        let Posted { batch_time } = self.post_next()?;
        let env = &self.env;
        let chain = &env.chain;
        let policy = PolicyContract::new(env.zone.deployment.policy, &chain.provider);
        self.alice.follower.sync()?;
        // The first unpaid record with the unshield's bytes; another may land in the batch.
        let mut record_id = None;
        for (id, record) in self.alice.follower.state().records.iter().enumerate() {
            if *record == withdrawal
                && !chain.block_on(policy.records(U256::from(id)).call())?.paid
            {
                record_id = Some(id);
                break;
            }
        }
        let record_id = record_id.ok_or(Error::NotFound("the unshield's record"))?;
        let tx = policy
            .pay(U256::from(record_id))
            .from(self.alice.account)
            .into_transaction_request();
        chain.mine(self.clock.next_batch(), vec![tx])?;
        let token = DemoToken::new(env.zone.deployment.token, &chain.provider);
        let alice_tokens = chain.block_on(token.balanceOf(self.alice.account).call())?;
        Ok(PaidOut {
            batch_time,
            record_id,
            alice_tokens,
        })
    }

    /// 6.9: the sequencer stops; Bob appends a transfer of 5,000 EUR to Alice and, once it
    /// is overdue, posts the batch himself.
    pub fn forced_inclusion(&mut self) -> Result<Forced> {
        let env = &self.env;
        let now = self.clock.wait(self.params().anchor_age);
        let to = self.alice.owner_address(env, &self.assets.eur);
        let transfer = self.bob.transfer(env, now, &self.assets.eur, 5_000, to)?;
        let m = self.prover.prove_match(transfer)?;
        roles::append_match(
            env,
            &self.prover,
            self.clock.next_batch(),
            self.bob.account,
            &m,
        )?;
        let p = self.params();
        let t = self.clock.wait(p.force_delay + p.cadence + p.skew);
        self.bob.follower.sync()?;
        roles::post_batch(
            env,
            &self.prover,
            self.bob.follower.state(),
            BatchPost {
                poster: self.bob.account,
                batch_time: t,
                block_time: t,
                included: Default::default(),
                leg_receipts: &[],
            },
        )?;
        Ok(Forced {
            batch_time: t,
            alice_eur: self.alice.balance(&self.env, &self.assets.eur)?,
        })
    }

    /// 4.14: two parties halt the zone; an hour later two resume it.
    pub fn halt_and_resume(&mut self) -> Result<Resumed> {
        let env = &self.env;
        let committee = &self.committee;
        let halt = vec![
            committee[0].approve(env, 0, vec![])?,
            committee[1].approve(env, 0, vec![])?,
        ];
        env.chain.mine(self.clock.next_batch(), halt)?;
        let resume = vec![
            committee[0].approve(env, 1, vec![])?,
            committee[2].approve(env, 1, vec![])?,
        ];
        env.chain.mine(self.clock.wait(3600), resume)?;
        self.post_next()?;
        Ok(Resumed {
            halt_total: self.sequencer.follower.state().h,
        })
    }

    /// 4.15: the regulator reads Alice's legs of today under a grant party 2 approves.
    pub fn disclose(&mut self) -> Result<Disclosed> {
        let day = (self.clock.now() / DAY) as u32;
        self.disclose_of(self.alice.entity, self.alice.ak, day)
    }

    /// 4.15: the regulator reads the legs on `day` of the member with LEI `entity` and key
    /// `ak`, under grant 1, which party 2 approves. Party 2 releases once the chain is past the
    /// day's end plus `skew`, so the phase first posts an empty batch then, if needed. Run it
    /// with no open loan: the time it moves counts toward loan deadlines.
    pub fn disclose_of(&mut self, entity: Lei, ak: Hash, day: u32) -> Result<Disclosed> {
        let release_at = (u64::from(day) + 1) * DAY + self.params().skew;
        if self.env.chain.now()? < release_at {
            self.clock.wait(release_at - self.clock.now());
            self.post_at(release_at)?;
        }
        let env = &self.env;
        let grant = Grant {
            n: 1,
            entity,
            first: day,
            last: day,
        };
        let [regulator, approver, ..] = &mut self.committee[..] else {
            unreachable!("the committee has three parties");
        };
        let request = regulator.request_grant(env, grant)?;
        approver.approve_grant(env, grant, &request)?;
        let shares = approver.release(env, 1, day)?;
        let dsk = *regulator
            .day_keys_of(env, 1, day, &shares)?
            .get(&ak)
            .ok_or(Error::NotEnrolled)?;
        let zh = env.zh();
        let legs_read = regulator
            .follower
            .state()
            .legs
            .iter()
            .filter(|applied| {
                let leg = &applied.data;
                ciphertext::open_leg_ct(
                    &zh,
                    &dsk,
                    &leg.leg_ct,
                    &leg.match_id,
                    leg.index,
                    applied.partner.as_ref(),
                )
                .is_some()
            })
            .count();
        Ok(Disclosed { day, legs_read })
    }

    /// 4.11: Bob lends Alice 80,000 GBP again. She does not repay, and once the claim time
    /// `z_s + tenor + grace` has passed, Bob claims the collateral.
    pub fn claim_after_missed_repayment(&mut self) -> Result<Claimed> {
        let drawn = self.draw()?;
        let loan_index = self.bob.loans.len() - 1;
        let loan = self.bob.loans[loan_index].clone();
        let loan_cm = self
            .bob
            .loan_note(&self.env, loan_index)?
            .cm(&self.env.zh());
        let p = self.params();
        let h = self.sequencer.follower.state().h;
        let claim_time = drawn.batch_time - h + loan.body.tenor + p.grace;
        let env = &self.env;
        let bob_tbill_before = self.bob.balance(env, &self.assets.tbill)?;
        // An empty batch at the claim time, the first leaf a claim can anchor to.
        let t = claim_time + h;
        self.clock.wait(t - self.clock.now());
        self.post_at(t)?;
        let now = self.clock.wait(p.anchor_age);
        let claim = self.bob.close(&self.env, now, loan_index)?;
        self.sequencer
            .receive_match(&self.prover, self.prover.prove_match(claim)?)?;
        let Posted { batch_time } = self.post_next()?;
        let env = &self.env;
        self.sequencer.follower.sync()?;
        let zh = env.zh();
        let loan_nullifier = note::nullifier(&zh, &loan.salt, &loan_cm);
        let nullifiers = &self.sequencer.follower.state().ledger.nullifiers;
        Ok(Claimed {
            batch_time,
            collateral: loan.body.c_amount,
            bob_tbill_before,
            bob_tbill_after: self.bob.balance(env, &self.assets.tbill)?,
            loan_note_spent: nullifiers.value(&loan_nullifier) == SPENT,
        })
    }

    /// 4.10: Bob signs two transfers to Alice that spend the same EUR note. He appends one
    /// to the inbox; the sequencer settles the other first. When the inbox match falls due,
    /// the batch applies it as void.
    pub fn void_inbox_match(&mut self) -> Result<Voided> {
        let env = &self.env;
        let eur = self.assets.eur;
        let now = self.clock.wait(self.params().anchor_age);
        let to = self.alice.owner_address(env, &eur);
        let settled = self.bob.transfer(env, now, &eur, 1_000, to)?;
        let void = self.bob.transfer(env, now, &eur, 2_000, to)?;
        let settled = self.prover.prove_match(settled)?;
        let void = self.prover.prove_match(void)?;
        let t = self.clock.next_batch();
        roles::append_match(env, &self.prover, t, self.bob.account, &void)?;
        self.sequencer
            .receive_match(&self.prover, settled.clone())?;
        self.post_next()?;
        let alice_eur_before = self.alice.balance(&self.env, &eur)?;
        self.sequencer.follower.sync()?;
        let state = self.sequencer.follower.state();
        let (cm_before, applied_before) = (state.ledger.cm_size(), state.applied);
        // The append is due after force_delay.
        let t = self.clock.wait(self.params().force_delay);
        self.post_at(t)?;
        self.sequencer.follower.sync()?;
        let state = self.sequencer.follower.state();
        let settled_nullifiers: Vec<&Hash> = settled
            .legs
            .iter()
            .flat_map(|l| &l.data.nullifiers)
            .collect();
        let void_legs = || void.legs.iter().map(|l| &l.data);
        let nullifiers_in_tree = void_legs()
            .flat_map(|l| &l.nullifiers)
            .filter(|nf| !settled_nullifiers.contains(nf))
            .filter(|nf| state.ledger.nullifiers.value(nf) == SPENT)
            .count();
        let commitments_in_tree = void_legs()
            .flat_map(|l| &l.commitments)
            .filter(|cm| state.cm_index.contains_key(*cm))
            .count();
        let entry_applied = state.applied > applied_before;
        let commitments_added = state.ledger.cm_size() - cm_before;
        Ok(Voided {
            batch_time: t,
            entry_applied,
            commitments_added,
            commitments_in_tree,
            nullifiers_in_tree,
            alice_eur_before,
            alice_eur_after: self.alice.balance(&self.env, &eur)?,
        })
    }

    /// 4.14, 6.10: the deployer deploys a second proof adapter with the same verifier,
    /// program keys and approval addresses; two parties choose it. A batch before
    /// `adapter_timelock` of zone time still goes through the old adapter, and a batch after
    /// it through the new one.
    pub fn switch_adapter(&mut self) -> Result<AdapterSwitched> {
        let env = &self.env;
        let chain = &env.chain;
        let dep = &env.zone.deployment;
        let deploy_adapter = ProofAdapter::deploy_builder(
            &chain.provider,
            dep.verifier,
            env.zone.program.batch_key().into(),
            env.zone.program.leg_key().into(),
            dep.approvals,
        )
        .from(dep.deployer)
        .into_transaction_request();
        let receipts = chain.mine(self.clock.next_batch(), vec![deploy_adapter])?;
        let new_adapter = receipts[0]
            .contract_address
            .ok_or(Error::NotFound("new adapter address"))?;
        let params = new_adapter.abi_encode();
        let approvals = vec![
            self.committee[0].approve(env, 2, params.clone())?,
            self.committee[1].approve(env, 2, params)?,
        ];
        chain.mine(self.clock.next_batch(), approvals)?;
        let before_timelock = self.post_next()?;
        self.clock.wait(self.params().adapter_timelock);
        let after_timelock = self.post_next()?;
        Ok(AdapterSwitched {
            new_adapter,
            before_timelock,
            after_timelock,
        })
    }
}

/// Registration and the issues in zone `a`, then in zone `b` on the same chain, then an empty
/// zone `a` batch, so that both zones have a leaf a joint post's legs can anchor to.
/// Each point list to the two parties other than its signer.
fn send_lists(
    env: &Env,
    committee: &mut [Committee],
    lists: &[roles::PointList],
) -> Result<()> {
    for list in lists {
        for party in committee
            .iter_mut()
            .filter(|p| p.party != list.signer_party)
        {
            party.receive_list(env, list)?;
        }
    }
    Ok(())
}

pub fn issue_in_both(a: &mut Scenario, b: &mut Scenario) -> Result<()> {
    for s in [&mut *a, &mut *b] {
        s.register_assets_and_members()?;
        s.list_owners_and_rules()?;
        s.issue()?;
    }
    a.post_next()?;
    Ok(())
}

/// The cross-zone deal of the README's "Cross-zone extension", proved and not yet sent: Alice
/// pays Bob 100,000 GBP in zone `a` (leg 0), and Bob pays Alice 115,000 EUR in zone `b`
/// (leg 1), under the swap rule. Each leg pays the counterparty's owner in the leg's own zone.
/// Zone `a`'s sequencer is the courier.
pub fn cross_zone_post(a: &mut Scenario, b: &mut Scenario) -> Result<JointPost> {
    let now = a.clock.wait(a.params().anchor_age);
    let (gbp, eur) = (a.assets.gbp, b.assets.eur);
    let (zone_a, zone_b) = (*a.env.zh().zone_id(), *b.env.zh().zone_id());
    let terms = Terms {
        vkeys: [SWAP.vkey().0; 2],
        body: rule_swap::body([
            rule_swap::Payment {
                asset: gbp,
                amount: 100_000,
                to: a.bob.owner(&a.env, &gbp),
            },
            rule_swap::Payment {
                asset: eur,
                amount: 115_000,
                to: b.alice.owner(&b.env, &eur),
            },
        ]),
    };
    let salt = a.alice.salt();
    a.alice.follower.sync()?;
    b.bob.follower.sync()?;
    let to_bob = a.bob.owner_address(&a.env, &gbp);
    let to_alice = b.alice.owner_address(&b.env, &eur);
    let leg0 = a.alice.rule_leg(
        &a.env,
        RuleLeg {
            salt,
            terms: terms.clone(),
            index: 0,
            anchor: roles::anchor(a.alice.follower.state(), now)?,
            outputs: vec![Output {
                asset: gbp,
                amount: 100_000,
                to: to_bob,
            }],
            partner: Some(zone_b),
        },
    )?;
    let leg1 = b.bob.rule_leg(
        &b.env,
        RuleLeg {
            salt,
            terms,
            index: 1,
            anchor: roles::anchor(b.bob.follower.state(), now)?,
            outputs: vec![Output {
                asset: eur,
                amount: 115_000,
                to: to_alice,
            }],
            partner: Some(zone_a),
        },
    )?;
    let rule_a = a.prover.prove_rule(&SWAP, &leg0, &[])?;
    let rule_b = b.prover.prove_rule(&SWAP, &leg1, &[])?;
    let half_a = a.prover.prove_leg(&leg0, Some(&rule_a))?;
    let half_b = b.prover.prove_leg(&leg1, Some(&rule_b))?;
    let list = deal(&half_a.data.match_id, &[zone_a, zone_b]).to_vec();
    let courier = Address::from(a.env.zone.cfg.sequencer);
    let t = a.clock.next_batch();
    roles::joint_post(
        [
            JointPart {
                env: &a.env,
                prover: &a.prover,
                sequencer: &mut a.sequencer,
                halves: vec![half_a],
            },
            JointPart {
                env: &b.env,
                prover: &b.prover,
                sequencer: &mut b.sequencer,
                halves: vec![half_b],
            },
        ],
        list,
        courier,
        t,
    )
}

/// The cross-zone deal settled in one joint post: Alice's and Bob's GBP and EUR in zone `a`,
/// then in zone `b`.
pub fn cross_zone_swap(a: &mut Scenario, b: &mut Scenario) -> Result<[Swapped; 2]> {
    let post = cross_zone_post(a, b)?;
    let t = post.batch_time;
    post.send()?;
    Ok([a.swapped(t)?, b.swapped(t)?])
}
