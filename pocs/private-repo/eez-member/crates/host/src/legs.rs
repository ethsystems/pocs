//! Leg witnesses: the parts every form shares, `rho`, the signature and the rule input.
use crate::{
    adapters::CaptureRule,
    error::{
        Error,
        Result,
    },
};
use k256::{
    Scalar,
    elliptic_curve::PrimeField,
    schnorr::SigningKey,
};
use rand::{
    Rng,
    rngs::StdRng,
};
use zone_core::{
    Hash,
    ZoneHasher,
    crypto::sig,
    model::{
        ciphertext,
        config::LegConfig,
        leg::Terms,
        note::{
            self,
            Note,
        },
        state::HistoryLeaf,
    },
    primitives::sizes::{
        LEG_CT,
        NOTE_CT,
        SLOTS,
        WITHDRAWAL,
        WRAP,
    },
    statement::leg::{
        self,
        witness::{
            CreatedSlot,
            CreditWitness,
            LegSigner,
            LegWitness,
            NewNote,
            Recipient,
            RegistryView,
            SpendKey,
        },
    },
};

/// A fresh nonzero scalar, as bytes.
pub fn secret(rng: &mut StdRng) -> Hash {
    loop {
        let b: Hash = rng.r#gen();
        if let Some(s) = Option::<Scalar>::from(Scalar::from_repr(b.into()))
            && !bool::from(s.is_zero())
        {
            return b;
        }
    }
}

fn fresh_point(rng: &mut StdRng) -> [u8; 33] {
    let e = Scalar::from_repr(secret(rng).into())
        .expect("`secret` returns a canonical scalar");
    zone_core::crypto::daykey::compress(&(k256::ProjectivePoint::GENERATOR * e))
}

/// An unused ciphertext with `slots` reader slots: the sealring header, a fresh point, then
/// random bytes (4.9).
fn unused_ct<const L: usize>(rng: &mut StdRng, slots: u8) -> [u8; L] {
    let mut b = [0u8; L];
    b[..3].copy_from_slice(&ciphertext::header(slots));
    b[3..36].copy_from_slice(&fresh_point(rng));
    rng.fill(&mut b[36..]);
    b
}

/// An unused note ciphertext.
pub fn unused_slot(rng: &mut StdRng) -> CreatedSlot {
    CreatedSlot::Unused(unused_ct::<NOTE_CT>(rng, 3))
}

/// A created note for `to`, with fresh encryption randomness.
pub fn note_slot(rng: &mut StdRng, note: Note, to: Recipient) -> CreatedSlot {
    let mut filler = [[0u8; WRAP]; 3];
    filler.iter_mut().for_each(|w| rng.fill(&mut w[..]));
    CreatedSlot::Note(NewNote {
        note,
        to,
        ephemeral_secret: secret(rng),
        content_key: rng.r#gen(),
        filler,
    })
}

/// A note with a fresh `rseed`; `rho` is set when the leg is finished.
pub fn note(
    rng: &mut StdRng,
    asset: Hash,
    amount: u128,
    owner: Hash,
    data: Hash,
) -> Note {
    Note {
        asset,
        amount,
        owner,
        data,
        rho: [0; 32],
        rseed: rng.r#gen(),
    }
}

/// A leg with nothing consumed or created yet.
pub fn blank(
    rng: &mut StdRng,
    salt: Hash,
    terms: &Terms,
    index: u8,
    anchor_number: u64,
    anchor: HistoryLeaf,
) -> LegWitness {
    let padding_ct = unused_ct::<LEG_CT>(rng, 1);
    LegWitness {
        salt,
        terms: terms.encode(),
        index,
        anchor_number,
        anchor,
        pseed: rng.r#gen(),
        signer: None,
        registry: RegistryView::default(),
        consumed: Default::default(),
        created: core::array::from_fn(|_| unused_slot(rng)),
        withdrawal: [0; WITHDRAWAL],
        leg_ephemeral_secret: secret(rng),
        leg_content_key: rng.r#gen(),
        padding_ct,
        credit: None,
        partner: None,
    }
}

/// The nullifier each consumed slot produces, and a pad elsewhere.
fn nullifiers(zh: &ZoneHasher, w: &LegWitness) -> [Hash; SLOTS] {
    core::array::from_fn(|j| match &w.consumed[j] {
        None => note::pad(zh, &w.pseed, 0, j as u8),
        Some(s) => match &s.key {
            SpendKey::Member { nk, .. } => {
                note::nullifier(zh, nk, &Note::decode(&s.record).cm(zh))
            }
            SpendKey::Voucher { secret } => {
                note::voucher_nf(zh, secret, &note::voucher_leaf(zh, &s.record))
            }
            SpendKey::Joint => {
                let Some(CreditWitness::Close { draw_salt, .. }) = &w.credit else {
                    panic!("a joint spend needs its draw")
                };
                note::nullifier(zh, draw_salt, &Note::decode(&s.record).cm(zh))
            }
        },
    })
}

/// Sets `rho` of each created note to its nullifier slot (4.7), then signs the leg (rule 6).
pub fn finish(
    cfg: &LegConfig,
    mut w: LegWitness,
    sk: Option<&SigningKey>,
) -> Result<LegWitness> {
    let zh = cfg.zh;
    let nfs = nullifiers(&zh, &w);
    for (j, o) in w.created.iter_mut().enumerate() {
        if let CreatedSlot::Note(c) = o {
            c.note.rho = nfs[j];
        }
    }
    if let Some(sk) = sk {
        let ak = sig::public(sk);
        w.signer = Some(LegSigner {
            key: ak,
            signature: [0; 64],
        });
        let digest = leg::signing_digest(cfg, &w)?;
        w.signer = Some(LegSigner {
            key: ak,
            signature: sig::sign(sk, &digest, &rand::random()),
        });
    }
    Ok(w)
}

/// The 2601-byte input of the leg's external rule.
pub fn rule_input(cfg: &LegConfig, w: &LegWitness) -> Result<Vec<u8>> {
    let mut got = CaptureRule::default();
    leg::leg(cfg, w, &mut got)?;
    got.0.ok_or(Error::NoExternalRule)
}

/// The created note in slot `j` of a finished witness.
pub fn created_note(w: &LegWitness, j: usize) -> Note {
    match &w.created[j] {
        CreatedSlot::Note(c) => c.note,
        CreatedSlot::Unused(_) => panic!("slot {j} is unused"),
    }
}
