//! An asset agent (SPEC 2.3): it lists owners, turns rules on and off, issues notes of its
//! asset, and reads every note ciphertext of it (wrap 0).
use super::{
    DayKeyBook,
    Draft,
    Env,
    Listing,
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
use k256::{
    ProjectivePoint,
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
        daykey::{
            self,
            Point33,
        },
        sig,
    },
    model::{
        ciphertext,
        leg::{
            Terms,
            VKEY_AGENT,
            VKEY_PAD,
        },
        note::{
            self,
            Note,
        },
        update::{
            Kind,
            Params,
            Update,
        },
    },
    primitives::{
        hash::Tag,
        sizes::{
            BODY,
            NOTE_CT,
        },
    },
    statement::leg::witness::{
        LegWitness,
        OwnerAddress,
        Recipient,
    },
};

/// The state of a leaf of `allow_root` or `rules_root` (4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafState {
    On,
    Off,
}

impl LeafState {
    fn byte(self) -> u8 {
        match self {
            Self::On => 1,
            Self::Off => 2,
        }
    }
}

/// The asset keys of a Set asset update (6.1 step 4).
#[derive(Clone, Copy)]
pub struct AssetKeys {
    pub agent_key: Hash,
    pub agent_enc: Point33,
    pub params: Params,
}

/// An owner the agent listed: its owner address and the `nk` the listing carried.
#[derive(Clone, Copy)]
struct ListedOwner {
    address: OwnerAddress,
    nk: Hash,
}

pub struct Agent {
    pub name: &'static str,
    pub asset: Hash,
    sk: SigningKey,
    enc: Scalar,
    pub params: Params,
    /// Each owner this agent listed, with its owner address and `nk` (4.6).
    owners: BTreeMap<Hash, ListedOwner>,
    /// The asset entry's version the next update of this agent applies at.
    pub version: u64,
    /// The updates this agent signed, by version, until its follower shows them applied.
    signed: BTreeMap<u64, Vec<u8>>,
    pub dpks: DayKeyBook,
    pub follower: Follower,
    rng: StdRng,
}

impl Agent {
    pub fn new(
        env: &Env,
        name: &'static str,
        asset: Hash,
        seed: u8,
        params: Params,
    ) -> Result<Self> {
        Ok(Self {
            name,
            asset,
            sk: SigningKey::from_bytes(&[seed; 32])?,
            enc: Scalar::from(u64::from(seed) * 7_919 + 13),
            params,
            owners: BTreeMap::new(),
            version: 1,
            signed: BTreeMap::new(),
            dpks: DayKeyBook::default(),
            follower: env.follower()?,
            rng: env.rng(u32::from(seed) << 8),
        })
    }

    pub fn asset_keys(&self) -> AssetKeys {
        AssetKeys {
            agent_key: sig::public(&self.sk),
            agent_enc: daykey::compress(&(ProjectivePoint::GENERATOR * self.enc)),
            params: self.params,
        }
    }

    /// Checks an owner listing (4.6) and keeps its owner address and `nk`.
    pub fn accept(&mut self, env: &Env, listing: &Listing) -> Result<Hash> {
        let zh = env.zh();
        if listing.asset != self.asset {
            return Err(Error::ListingForOtherAsset);
        }
        let digest = zh.hash(
            Tag::Listing,
            &[&listing.asset[..], &listing.ak, &listing.nkh],
        );
        if !sig::verify(&listing.ak, &digest, &listing.sig) {
            return Err(Error::BadListingSignature);
        }
        if note::nkh(&zh, &listing.nk) != listing.nkh {
            return Err(Error::NullifierKeyMismatch);
        }
        let owner = note::member_owner(&zh, &listing.ak, &listing.nkh);
        let address = OwnerAddress {
            ak: listing.ak,
            nkh: listing.nkh,
        };
        self.owners.insert(
            owner,
            ListedOwner {
                address,
                nk: listing.nk,
            },
        );
        Ok(owner)
    }

    fn update(&mut self, env: &Env, kind: Kind, payload: Vec<u8>) -> Vec<u8> {
        let mut u = Update {
            kind,
            key: self.asset,
            version: self.version,
            payload,
            sigs: vec![],
        };
        u.sigs = sig::sign(&self.sk, &u.digest(&env.zh()), &[0; 32]).to_vec();
        self.version += 1;
        let bytes = u.encode();
        self.signed.insert(u.version, bytes.clone());
        bytes
    }

    /// The updates this agent signed that its follower does not show applied, in version
    /// order: to send to the sequencer again, or to append to the inbox, in order, before an
    /// update the agent appends there itself, since a later version applies only after them.
    /// Its next update follows the asset entry's version; a committee Set asset moves it, and
    /// an update signed below it is applied or void.
    pub fn outstanding(&mut self) -> Result<Vec<Vec<u8>>> {
        self.follower.sync()?;
        let assets = &self.follower.state().ledger.registry.assets;
        if let Some(applied) = assets.get(&self.asset).map(|a| a.entry.version) {
            self.signed.retain(|v, _| *v >= applied);
            self.version = self.version.max(applied);
        }
        Ok(self.signed.values().cloned().collect())
    }

    /// A Set owner update of a listed owner.
    pub fn set_owner(
        &mut self,
        env: &Env,
        owner: &Hash,
        state: LeafState,
    ) -> Result<Vec<u8>> {
        if !self.owners.contains_key(owner) {
            return Err(Error::OwnerNotListed);
        }
        Ok(self.update(env, Kind::SetOwner, [&owner[..], &[state.byte()]].concat()))
    }

    /// A Set rule update of the leg program `vkey`.
    pub fn set_rule(&mut self, env: &Env, vkey: &Hash, state: LeafState) -> Vec<u8> {
        self.update(env, Kind::SetRule, [&vkey[..], &[state.byte()]].concat())
    }

    /// An issue of `amount` to the listed owner `owner` (4.8), with its padding leg.
    pub fn issue(
        &mut self,
        env: &Env,
        now: u64,
        owner: &Hash,
        amount: u128,
    ) -> Result<[LegWitness; 2]> {
        self.follower.sync()?;
        let to = self.owners.get(owner).ok_or(Error::OwnerNotListed)?.address;
        let anchor = anchor(self.follower.state(), now)?;
        let terms = Terms {
            vkeys: [VKEY_AGENT, VKEY_PAD],
            body: [0; BODY],
        };
        let salt: Hash = self.rng.r#gen();
        let mut draft = Draft::new(salt, terms.clone(), 0, anchor);
        draft.outputs.push((
            legs::note(&mut self.rng, self.asset, amount, *owner, [0; 32]),
            Recipient::Member(to),
        ));
        let state = self.follower.state();
        self.dpks.settle(env, state);
        let leg =
            draft.build(env, state, &self.dpks.accepted, &self.sk, &mut self.rng)?;
        let pad = padding(env, state, salt, &terms, anchor, &mut self.rng)?;
        Ok([leg, pad])
    }

    /// The `nk` of a listed owner, with which the agent sees that owner's notes spent.
    pub fn nullifier_key(&self, owner: &Hash) -> Option<Hash> {
        self.owners.get(owner).map(|listed| listed.nk)
    }

    /// Opens a note ciphertext as the asset's agent (wrap 0).
    pub fn read_note(&self, env: &Env, ct: &[u8; NOTE_CT], cm: &Hash) -> Option<Note> {
        ciphertext::open_note_ct(&env.zh(), &self.enc, 0, ct, cm)
    }
}
