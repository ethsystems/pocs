//! A member (SPEC 2.3): a bank with one key `ak`, three day-key seeds and an owner per asset.
//! It finds its notes by opening note ciphertexts, and builds the legs of its operations.
use super::{
    DayKeyBook,
    Deposit,
    Draft,
    Env,
    Lei,
    Seeds,
    anchor,
    padding,
};
use crate::{
    error::{
        Error,
        Result,
    },
    follow::Follower,
    legs,
};
use alloy::primitives::Address;
use k256::{
    Scalar,
    schnorr::SigningKey,
};
use rand::{
    Rng,
    rngs::StdRng,
};
use std::collections::BTreeMap;
use zone_core::{
    Hash,
    crypto::{
        daykey,
        sig::{
            self,
            Sig,
        },
    },
    model::{
        ciphertext,
        leg::{
            DrawBody,
            Terms,
            VKEY_CREDIT,
            VKEY_TRANSFER,
        },
        note::{
            self,
            Note,
        },
        update::{
            Kind,
            Update,
            member_key,
        },
    },
    primitives::{
        hash::{
            Tag,
            ZoneId,
        },
        sizes::SLOTS,
    },
    statement::{
        batch::hints::SPENT,
        leg::witness::{
            CreditWitness,
            LegWitness,
            OwnerAddress,
            Recipient,
            Spend,
            SpendKey,
        },
    },
};

/// A note a member holds, with its position in the commitment tree.
#[derive(Clone, Copy, Debug)]
pub struct Owned {
    pub note: Note,
    pub pos: u64,
}

/// An owner listing (4.6).
pub struct Listing {
    pub asset: Hash,
    pub ak: Hash,
    pub nkh: Hash,
    pub sig: Sig,
    pub nk: Hash,
}

/// A drawn loan, as both members of the draw keep it.
#[derive(Clone)]
pub struct Loan {
    pub salt: Hash,
    pub terms: Terms,
    pub body: DrawBody,
    pub owners: [OwnerAddress; 4],
    /// The loan note; the lender finds it once the draw settles (`Member::loan_note`).
    pub note: Option<Note>,
}

/// One member's leg under the external rule its terms name: it pays each output from this
/// member's notes. What the rule requires of the leg is the caller's to know.
pub struct RuleLeg {
    pub salt: Hash,
    pub terms: Terms,
    pub index: u8,
    pub anchor: u64,
    pub outputs: Vec<Output>,
    /// The partner zone of a cross-zone leg, `None` for a leg in this zone.
    pub partner: Option<ZoneId>,
}

/// A note a leg creates: `amount` of `asset` for the owner address `to`.
pub struct Output {
    pub asset: Hash,
    pub amount: u128,
    pub to: OwnerAddress,
}

pub struct Member {
    pub name: &'static str,
    sk: SigningKey,
    pub ak: Hash,
    seeds: [Hash; 3],
    pub entity: Lei,
    nk: BTreeMap<Hash, Hash>,
    pub dpks: DayKeyBook,
    pub follower: Follower,
    pub account: Address,
    pub loans: Vec<Loan>,
    rng: StdRng,
}

impl Member {
    pub fn new(
        env: &Env,
        name: &'static str,
        seed: u8,
        entity: &str,
        account: Address,
    ) -> Result<Self> {
        let mut rng = env.rng(u32::from(seed));
        let seeds = [rng.r#gen(), rng.r#gen(), rng.r#gen()];
        // A separate `ak` in each zone, so the member's entries in two zones do not link.
        let sk = SigningKey::from_bytes(&rng.r#gen::<[u8; 32]>())?;
        let mut lei = [b'0'; 20];
        lei[..entity.len()].copy_from_slice(entity.as_bytes());
        let ak = sig::public(&sk);
        let p = &env.zone.cfg.leg.params;
        let own = daykey::dpks(&env.zh(), &seeds, p.d0, p.days);
        let mut dpks = DayKeyBook::default();
        dpks.accepted.insert(ak, own);
        Ok(Self {
            name,
            sk,
            ak,
            seeds,
            entity: lei,
            nk: BTreeMap::new(),
            dpks,
            follower: env.follower()?,
            account,
            loans: vec![],
            rng,
        })
    }

    /// This member's day secret `dsk(d)`, which opens what is sealed to its `dpk(d)`.
    pub fn dsk(&self, env: &Env, day: u32) -> Scalar {
        daykey::dsk(&env.zh(), &self.seeds, day)
    }

    pub fn d_root(&self, env: &Env) -> Hash {
        daykey::root(&env.zh(), env.first_day(), &self.dpks.accepted[&self.ak])
    }

    /// The two seeds other than `s_x` for committee party `x`.
    pub fn seeds_for(&self, x: u8) -> [(u8, Hash); 2] {
        let mut others = (1..=3u8)
            .filter(|y| *y != x)
            .map(|y| (y, self.seeds[y as usize - 1]));
        let mut next = || others.next().expect("two of the three seeds are not s_x");
        [next(), next()]
    }

    /// The Seeds message to committee party `x` (5.6): its two seeds, with this member's
    /// signature over its Add member update.
    pub fn seeds(&self, env: &Env, x: u8) -> Seeds {
        let add_sig = self.enrolment(env).sigs;
        Seeds {
            ak: self.ak,
            d_root: self.d_root(env),
            entity: self.entity,
            seeds: self.seeds_for(x),
            add_sig: add_sig
                .try_into()
                .expect("an Add member update carries one signature"),
        }
    }

    /// The Add member update, signed by `ak`; the committee adds two signatures.
    pub fn enrolment(&self, env: &Env) -> Update {
        let mut u = Update {
            kind: Kind::AddMember,
            key: member_key(&env.zh(), &self.ak),
            version: 0,
            payload: [self.ak, self.d_root(env)].concat(),
            sigs: vec![],
        };
        u.sigs = sig::sign(&self.sk, &u.digest(&env.zh()), &[0; 32]).to_vec();
        u
    }

    /// The nullifier key of this member's owner of `asset`, drawn on first use.
    fn nk(&mut self, asset: &Hash) -> Hash {
        let rng = &mut self.rng;
        *self.nk.entry(*asset).or_insert_with(|| rng.r#gen())
    }

    pub fn owner_address(&mut self, env: &Env, asset: &Hash) -> OwnerAddress {
        OwnerAddress {
            ak: self.ak,
            nkh: note::nkh(&env.zh(), &self.nk(asset)),
        }
    }

    pub fn owner(&mut self, env: &Env, asset: &Hash) -> Hash {
        self.owner_address(env, asset).owner(&env.zh())
    }

    pub fn listing(&mut self, env: &Env, asset: &Hash) -> Listing {
        let OwnerAddress { ak, nkh } = self.owner_address(env, asset);
        let sig = sig::sign(
            &self.sk,
            &env.zh().hash(Tag::Listing, &[&asset[..], &ak, &nkh]),
            &[0; 32],
        );
        Listing {
            asset: *asset,
            ak,
            nkh,
            sig,
            nk: self.nk(asset),
        }
    }

    pub fn salt(&mut self) -> Hash {
        self.rng.r#gen()
    }

    /// Unspent notes of `asset` this member owns, found by opening each note ciphertext
    /// with its day key.
    pub fn notes(&mut self, env: &Env, asset: &Hash) -> Result<Vec<Owned>> {
        self.follower.sync()?;
        let zh = env.zh();
        let owner = self.owner(env, asset);
        let nk = self.nk(asset);
        let state = self.follower.state();
        let mut notes = vec![];
        for applied in &state.legs {
            let leg = &applied.data;
            if !leg
                .commitments
                .iter()
                .any(|cm| state.cm_index.contains_key(cm))
            {
                continue;
            }
            let Some(anchor) = state.ledger.history.get(leg.anchor.number as usize)
            else {
                continue;
            };
            let day = (anchor.batch_time / 86_400) as u32;
            let dsk = daykey::dsk(&zh, &self.seeds, day);
            for j in 0..4 {
                let cm = leg.commitments[j];
                let Some(&pos) = state.cm_index.get(&cm) else {
                    continue;
                };
                let Some(n) =
                    ciphertext::open_note_ct(&zh, &dsk, 1, &leg.note_ct[j], &cm)
                else {
                    continue;
                };
                let unspent = state
                    .ledger
                    .nullifiers
                    .value(&note::nullifier(&zh, &nk, &cm))
                    != SPENT;
                if n.owner == owner && n.asset == *asset && unspent {
                    notes.push(Owned { note: n, pos });
                }
            }
        }
        Ok(notes)
    }

    /// The total of this member's unspent notes of `asset`.
    pub fn balance(&mut self, env: &Env, asset: &Hash) -> Result<u128> {
        Ok(self.notes(env, asset)?.iter().map(|o| o.note.amount).sum())
    }

    /// Notes of `asset` that cover `amount`, at most `max`, and their total.
    fn select(
        &mut self,
        env: &Env,
        asset: &Hash,
        amount: u128,
        max: usize,
    ) -> Result<(Vec<Owned>, u128)> {
        let mut notes = self.notes(env, asset)?;
        notes.sort_by_key(|o| std::cmp::Reverse(o.note.amount));
        let mut picked = vec![];
        let mut total = 0u128;
        for o in notes.into_iter().take(max) {
            if total >= amount {
                break;
            }
            total += o.note.amount;
            picked.push(o);
        }
        if total < amount {
            return Err(Error::InsufficientNotes {
                member: self.name,
                amount,
            });
        }
        Ok((picked, total))
    }

    fn spend(&mut self, o: &Owned, anchor: u64) -> Spend {
        let nk = self.nk(&o.note.asset);
        Spend {
            record: o.note.encode(),
            key: SpendKey::Member { ak: self.ak, nk },
            position: o.pos,
            path: self.follower.state().ledger.cm_path(anchor, o.pos),
        }
    }

    /// Spends notes of `asset` for `amount` and returns the change, as a draft's spends and
    /// change output.
    fn pay(
        &mut self,
        env: &Env,
        draft: &mut Draft,
        asset: &Hash,
        amount: u128,
        max: usize,
    ) -> Result<()> {
        let (notes, total) = self.select(env, asset, amount, max)?;
        for o in &notes {
            let spend = self.spend(o, draft.anchor);
            draft.spends.push(spend);
        }
        if total > amount {
            let me = self.owner_address(env, asset);
            let owner = self.owner(env, asset);
            let change =
                legs::note(&mut self.rng, *asset, total - amount, owner, [0; 32]);
            draft.outputs.push((change, Recipient::Member(me)));
        }
        Ok(())
    }

    fn build(&mut self, env: &Env, draft: Draft) -> Result<LegWitness> {
        let state = self.follower.state();
        self.dpks.settle(env, state);
        draft.build(env, state, &self.dpks.accepted, &self.sk, &mut self.rng)
    }

    /// The leg built from `draft` and its padding leg.
    fn with_padding(
        &mut self,
        env: &Env,
        draft: Draft,
        salt: Hash,
        terms: &Terms,
        anchor: u64,
    ) -> Result<[LegWitness; 2]> {
        let leg = self.build(env, draft)?;
        let pad = padding(
            env,
            self.follower.state(),
            salt,
            terms,
            anchor,
            &mut self.rng,
        )?;
        Ok([leg, pad])
    }

    /// A transfer of `amount` of `asset` to the owner address `to`, with its padding leg.
    pub fn transfer(
        &mut self,
        env: &Env,
        now: u64,
        asset: &Hash,
        amount: u128,
        to: OwnerAddress,
    ) -> Result<[LegWitness; 2]> {
        self.follower.sync()?;
        let anchor = anchor(self.follower.state(), now)?;
        let terms = Terms::one_leg(VKEY_TRANSFER);
        let salt = self.salt();
        let mut draft = Draft::new(salt, terms.clone(), 0, anchor);
        let owner = to.owner(&env.zh());
        draft.outputs.push((
            legs::note(&mut self.rng, *asset, amount, owner, [0; 32]),
            Recipient::Member(to),
        ));
        self.pay(env, &mut draft, asset, amount, 4)?;
        self.with_padding(env, draft, salt, &terms, anchor)
    }

    /// This member's leg under an external rule.
    pub fn rule_leg(&mut self, env: &Env, leg: RuleLeg) -> Result<LegWitness> {
        self.follower.sync()?;
        let draft = self.rule_draft(env, leg)?;
        self.build(env, draft)
    }

    /// A one-leg operation under an external rule (`vkey_1` is padding), with its padding leg.
    pub fn rule_op(&mut self, env: &Env, leg: RuleLeg) -> Result<[LegWitness; 2]> {
        self.follower.sync()?;
        let (salt, terms, anchor) = (leg.salt, leg.terms.clone(), leg.anchor);
        let draft = self.rule_draft(env, leg)?;
        self.with_padding(env, draft, salt, &terms, anchor)
    }

    fn rule_draft(&mut self, env: &Env, leg: RuleLeg) -> Result<Draft> {
        let mut draft = Draft::new(leg.salt, leg.terms, leg.index, leg.anchor);
        draft.partner = leg.partner;
        for o in leg.outputs {
            let owner = o.to.owner(&env.zh());
            draft.outputs.push((
                legs::note(&mut self.rng, o.asset, o.amount, owner, [0; 32]),
                Recipient::Member(o.to),
            ));
            let free = SLOTS - draft.spends.len();
            self.pay(env, &mut draft, &o.asset, o.amount, free)?;
        }
        Ok(draft)
    }

    /// A shield of a deposit voucher (6.4) into this member's owner of the token's asset.
    pub fn shield(
        &mut self,
        env: &Env,
        now: u64,
        deposit: &Deposit,
    ) -> Result<[LegWitness; 2]> {
        self.follower.sync()?;
        let state = self.follower.state();
        let zh = env.zh();
        // The deposit at its inbox index `i`, which must hold this lock, token and amount;
        // its voucher leaf by `acc_i`.
        let i = deposit.index;
        let (token, amount) = (deposit.token, deposit.amount);
        let entry = i
            .checked_sub(1)
            .and_then(|k| state.inbox.get(k as usize))
            .ok_or(Error::DepositNotFound)?;
        let expected = [&token[..], &amount.to_be_bytes(), &deposit.lock].concat();
        if entry.kind != 0 || entry.bytes != expected {
            return Err(Error::DepositNotFound);
        }
        let voucher =
            note::voucher(&token, amount, &deposit.lock, &state.acc[i as usize]);
        let pos = *state
            .cm_index
            .get(&note::voucher_leaf(&zh, &voucher))
            .ok_or(Error::VoucherNotApplied)?;
        let anchor = anchor(state, now)?;
        let path = state.ledger.cm_path(anchor, pos);
        let mut asset = [0u8; 32];
        asset[12..].copy_from_slice(&token);
        let terms = Terms::one_leg(VKEY_TRANSFER);
        let salt = self.salt();
        let mut draft = Draft::new(salt, terms.clone(), 0, anchor);
        draft.spends.push(Spend {
            record: voucher,
            key: SpendKey::Voucher {
                secret: deposit.secret,
            },
            position: pos,
            path,
        });
        let me = self.owner_address(env, &asset);
        let owner = self.owner(env, &asset);
        let n = legs::note(&mut self.rng, asset, amount, owner, [0; 32]);
        draft.outputs.push((n, Recipient::Member(me)));
        self.with_padding(env, draft, salt, &terms, anchor)
    }

    /// An unshield of `amount` of a public token to the Ethereum address `to` (6.7).
    pub fn unshield(
        &mut self,
        env: &Env,
        now: u64,
        asset: &Hash,
        amount: u128,
        to: Address,
    ) -> Result<[LegWitness; 2]> {
        self.follower.sync()?;
        let anchor = anchor(self.follower.state(), now)?;
        let terms = Terms::one_leg(VKEY_TRANSFER);
        let salt = self.salt();
        let mut draft = Draft::new(salt, terms.clone(), 0, anchor);
        draft.withdrawal[..20].copy_from_slice(&asset[12..]);
        draft.withdrawal[20..36].copy_from_slice(&amount.to_be_bytes());
        draft.withdrawal[36..].copy_from_slice(to.as_slice());
        self.pay(env, &mut draft, asset, amount, 4)?;
        self.with_padding(env, draft, salt, &terms, anchor)
    }

    /// This member's leg of a draw (4.11): leg 0 if it lends, leg 1 if it borrows.
    pub fn draw_leg(
        &mut self,
        env: &Env,
        salt: Hash,
        body: &DrawBody,
        owners: [OwnerAddress; 4],
        anchor: u64,
    ) -> Result<LegWitness> {
        self.follower.sync()?;
        let zh = env.zh();
        let terms = Terms {
            vkeys: [VKEY_CREDIT; 2],
            body: body.encode(),
        };
        let lender = owners[1].ak == self.ak;
        let index = if lender { 0 } else { 1 };
        let mut draft = Draft::new(salt, terms.clone(), index, anchor);
        draft.credit = Some(CreditWitness::Draw { owners });
        draft.extra_members = vec![owners[0].ak, owners[1].ak];
        if lender {
            draft.extra_allow =
                vec![(body.cash, body.l_cash), (body.collateral, body.o_l)];
            draft.outputs.push((
                legs::note(
                    &mut self.rng,
                    body.cash,
                    body.principal,
                    body.b_cash,
                    [0; 32],
                ),
                Recipient::Member(owners[0]),
            ));
            self.pay(env, &mut draft, &body.cash, body.principal, 3)?;
        } else {
            draft.extra_allow =
                vec![(body.cash, body.b_cash), (body.collateral, body.o_b)];
            let match_id = note::match_id(&zh, &salt, &terms.encode());
            let owner = note::joint_owner(&zh, &body.o_b, &body.o_l, &salt);
            draft.outputs.push((
                legs::note(
                    &mut self.rng,
                    body.collateral,
                    body.c_amount,
                    owner,
                    match_id,
                ),
                Recipient::Joint {
                    borrower: owners[2],
                    lender: owners[3],
                },
            ));
            self.pay(env, &mut draft, &body.collateral, body.c_amount, 3)?;
        }
        self.build(env, draft)
    }

    /// Records a draw this member signed. The borrower takes the loan note from its own leg;
    /// the lender passes `None` and finds it once the draw settles.
    pub fn record_loan(
        &mut self,
        salt: Hash,
        body: &DrawBody,
        owners: [OwnerAddress; 4],
        borrower_leg: Option<&LegWitness>,
    ) {
        let terms = Terms {
            vkeys: [VKEY_CREDIT; 2],
            body: body.encode(),
        };
        self.loans.push(Loan {
            salt,
            terms,
            body: *body,
            owners,
            note: borrower_leg.map(|w| legs::created_note(w, 0)),
        });
    }

    /// The loan note of loan `loan_index`. The lender finds it in the settled borrower leg of
    /// the draw, by the match ID of the salt and terms it signed, with or without an inbox
    /// delay: it opens each commitment slot at position 2, the lender's (4.11), and takes the
    /// note owned by the joint owner, carrying the match ID, of the collateral and amount
    /// signed.
    pub fn loan_note(&mut self, env: &Env, loan_index: usize) -> Result<Note> {
        let loan = self
            .loans
            .get(loan_index)
            .ok_or(Error::LoanNotSettled)?
            .clone();
        if let Some(note) = loan.note {
            return Ok(note);
        }
        self.follower.sync()?;
        let zh = env.zh();
        let state = self.follower.state();
        let id = note::match_id(&zh, &loan.salt, &loan.terms.encode());
        let b = loan.body;
        let joint = note::joint_owner(&zh, &b.o_b, &b.o_l, &loan.salt);
        let found = state
            .legs
            .iter()
            .map(|applied| &applied.data)
            .filter(|leg| leg.match_id == id && leg.index == 1)
            .find_map(|leg| {
                let anchor = state.ledger.history.get(leg.anchor.number as usize)?;
                let day = (anchor.batch_time / 86_400) as u32;
                let dsk = daykey::dsk(&zh, &self.seeds, day);
                (0..4).find_map(|j| {
                    let cm = leg.commitments[j];
                    let n = ciphertext::open_note_ct(&zh, &dsk, 2, &leg.note_ct[j], &cm)?;
                    let ok = n.owner == joint
                        && n.data == id
                        && n.asset == b.collateral
                        && n.amount == b.c_amount;
                    ok.then_some(n)
                })
            })
            .ok_or(Error::LoanNotSettled)?;
        self.loans[loan_index].note = Some(found);
        Ok(found)
    }

    /// A repay (borrower) or a claim (lender) of loan `loan_index`, with its padding leg.
    pub fn close(
        &mut self,
        env: &Env,
        now: u64,
        loan_index: usize,
    ) -> Result<[LegWitness; 2]> {
        let note = self.loan_note(env, loan_index)?;
        self.follower.sync()?;
        let zh = env.zh();
        let loan = self.loans[loan_index].clone();
        let state = self.follower.state();
        let anchor = anchor(state, now)?;
        let cm = note.cm(&zh);
        let pos = *state.cm_index.get(&cm).ok_or(Error::LoanNotSettled)?;
        let start_index = state
            .ledger
            .history
            .iter()
            .position(|leaf| (leaf.cm_start..leaf.cm_end).contains(&pos))
            .ok_or(Error::StartLeafNotFound)? as u64;
        let start = state.ledger.history[start_index as usize];
        let in_time = u128::from(state.ledger.history[anchor as usize].zone_time)
            <= u128::from(start.zone_time) + u128::from(loan.body.tenor);
        let start_path = if start_index == anchor {
            vec![]
        } else {
            state.ledger.history_path(start_index, anchor)
        };
        let path = state.ledger.cm_path(anchor, pos);
        let terms = Terms::one_leg(VKEY_CREDIT);
        let salt = self.salt();
        let mut draft = Draft::new(salt, terms.clone(), 0, anchor);
        draft.credit = Some(CreditWitness::Close {
            draw_salt: loan.salt,
            draw_terms: loan.terms.encode(),
            owners: loan.owners,
            start,
            start_index,
            start_path,
        });
        draft.spends.push(Spend {
            record: note.encode(),
            key: SpendKey::Joint,
            position: pos,
            path,
        });
        draft.extra_members = vec![loan.owners[0].ak, loan.owners[1].ak];
        let b = loan.body;
        // As the leg statement dispatches: a member that signed both legs of its draw repays
        // until the deadline, then claims.
        let (borrower, lender) =
            (loan.owners[2].ak == self.ak, loan.owners[3].ak == self.ak);
        if borrower && (!lender || in_time) {
            draft.outputs.push((
                legs::note(&mut self.rng, b.cash, b.repayment, b.l_cash, [0; 32]),
                Recipient::Member(loan.owners[1]),
            ));
            draft.outputs.push((
                legs::note(&mut self.rng, b.collateral, b.c_amount, b.o_b, [0; 32]),
                Recipient::Member(loan.owners[2]),
            ));
            self.pay(env, &mut draft, &b.cash, b.repayment, 2)?;
        } else {
            draft.outputs.push((
                legs::note(&mut self.rng, b.collateral, b.c_amount, b.o_l, [0; 32]),
                Recipient::Member(loan.owners[3]),
            ));
        }
        self.with_padding(env, draft, salt, &terms, anchor)
    }
}
