//! Note and leg ciphertexts (SPEC 4.9), sealed with `sealring` suite v2 under the zone ID as
//! context. The leg statement recomputes them from `e` and `K`, so sealing is a pure function
//! of its inputs.
use crate::{
    crypto::{
        daykey::Point33,
        kem::K256,
    },
    model::note::{
        self,
        Note,
    },
    primitives::{
        hash::{
            Hash,
            ZoneHasher,
            ZoneId,
        },
        sizes::{
            HASH,
            LEG_CT,
            LEG_PLAINTEXT,
            NOTE,
            NOTE_CT,
            SEAL_HEADER,
            TERMS,
            WRAP,
        },
    },
};
use alloc::vec::Vec;
use k256::{
    NonZeroScalar,
    PublicKey,
    Scalar,
    SecretKey,
};
use sealring::{
    Domain,
    Kem,
    MultiSealedNote,
    Recipient,
    open_slot,
    seal_multi,
};

struct NoteText;
struct LegText;

impl Domain for NoteText {
    type Note = [u8; NOTE];
    type Error = ();
    const DOMAIN_TAG: &'static str = "zone/note-ct";

    fn encode_note(n: &Self::Note, out: &mut Vec<u8>) -> Result<(), ()> {
        out.extend_from_slice(n);
        Ok(())
    }

    fn decode_note(b: &[u8]) -> Result<Self::Note, ()> {
        b.try_into().map_err(|_| ())
    }
}

impl Domain for LegText {
    type Note = [u8; LEG_PLAINTEXT];
    type Error = ();
    const DOMAIN_TAG: &'static str = "zone/leg-ct";

    fn encode_note(n: &Self::Note, out: &mut Vec<u8>) -> Result<(), ()> {
        out.extend_from_slice(n);
        Ok(())
    }

    fn decode_note(b: &[u8]) -> Result<Self::Note, ()> {
        b.try_into().map_err(|_| ())
    }
}

/// The header of a sealring v2 envelope with `slots` readers: `0x02 ‖ kem_id ‖ N`. An unused
/// ciphertext starts with it so that it has the shape of a used one.
pub fn header(slots: u8) -> [u8; SEAL_HEADER] {
    [2, K256::KEM_ID, slots]
}

fn secret(s: &Scalar) -> Option<SecretKey> {
    Option::<NonZeroScalar>::from(NonZeroScalar::new(*s)).map(SecretKey::from)
}

fn seal<D: Domain, const N: usize, const L: usize>(
    zone: &ZoneId,
    e: &Scalar,
    k: &Hash,
    readers: &[Option<Point33>; N],
    filler: &[[u8; WRAP]; N],
    text: &D::Note,
    aad: &[u8],
) -> Option<[u8; L]> {
    let mut keys: [Option<PublicKey>; N] = core::array::from_fn(|_| None);
    for (key, r) in keys.iter_mut().zip(readers) {
        if let Some(p) = r {
            *key = Some(PublicKey::from_sec1_bytes(p).ok()?);
        }
    }
    let keys: [Option<&PublicKey>; N] = core::array::from_fn(|i| keys[i].as_ref());
    seal_multi::<K256, D, N>(&secret(e)?, k, filler, &keys, text, zone, aad)
        .ok()?
        .as_bytes()
        .try_into()
        .ok()
}

/// `None` also when the slot authenticates and the payload does not open: the leg statement
/// recomputes every ciphertext from `e` and `K`, so a settled leg cannot carry one.
fn open<D: Domain>(
    zone: &ZoneId,
    sk: &Scalar,
    slot: u8,
    ct: &[u8],
    aad: &[u8],
) -> Option<D::Note> {
    let envelope = MultiSealedNote::<K256, _>::parse(ct).ok()?;
    open_slot::<K256, D, _>(&Recipient::new(secret(sk)?), slot, &envelope, zone, aad)
        .ok()
        .flatten()
}

/// A note ciphertext with slots for `agent_enc`, then the readers in order. A slot with no
/// reader is `filler`, which is random bytes.
pub fn note_ct(
    zh: &ZoneHasher,
    e: &Scalar,
    k: &Hash,
    note: &Note,
    cm: &Hash,
    recipients: &[Option<Point33>; 3],
    filler: &[[u8; WRAP]; 3],
) -> Option<[u8; NOTE_CT]> {
    seal::<NoteText, 3, NOTE_CT>(
        zh.zone_id(),
        e,
        k,
        recipients,
        filler,
        &note.encode(),
        cm,
    )
}

/// Open a note ciphertext at slot `pos`, 0 to 2. `cm` is commitment slot `j` of the leg data
/// that carries note ciphertext `j`. The note is discarded unless it hashes to `cm` (4.9).
pub fn open_note_ct(
    zh: &ZoneHasher,
    sk: &Scalar,
    pos: u8,
    ct: &[u8; NOTE_CT],
    cm: &Hash,
) -> Option<Note> {
    let note = Note::decode(&open::<NoteText>(zh.zone_id(), sk, pos, ct, cm)?);
    (note.cm(zh) == *cm).then_some(note)
}

/// Open a leg ciphertext with the subject's day secret. The plaintext is discarded unless its
/// salt and terms hash to `match_id` (4.9). `partner` is the partner zone a cross-zone leg's
/// journal names, and `None` otherwise.
pub fn open_leg_ct(
    zh: &ZoneHasher,
    dsk: &Scalar,
    ct: &[u8; LEG_CT],
    match_id: &Hash,
    index: u8,
    partner: Option<&ZoneId>,
) -> Option<[u8; LEG_PLAINTEXT]> {
    let pt = open::<LegText>(zh.zone_id(), dsk, 0, ct, &leg_aad(match_id, index))?;
    let (salt, rest) = pt.split_first_chunk::<HASH>()?;
    let terms = rest.first_chunk::<TERMS>()?;
    (note::leg_match_id(zh, index, partner, salt, terms) == *match_id).then_some(pt)
}

/// `aad` of a leg ciphertext: `match_id ‖ u8(index)`.
pub fn leg_aad(match_id: &Hash, index: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[..32].copy_from_slice(match_id);
    a[32] = index;
    a
}

/// A leg ciphertext with one slot, for the subject's `dpk(d)`.
pub fn leg_ct(
    zh: &ZoneHasher,
    e: &Scalar,
    k: &Hash,
    subject: &Point33,
    plaintext: &[u8; LEG_PLAINTEXT],
    match_id: &Hash,
    index: u8,
) -> Option<[u8; LEG_CT]> {
    let aad = leg_aad(match_id, index);
    // The filler of a slot with a reader is never written.
    let unused = [[1; WRAP]];
    seal::<LegText, 1, LEG_CT>(
        zh.zone_id(),
        e,
        k,
        &[Some(*subject)],
        &unused,
        plaintext,
        &aad,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::daykey::compress,
        primitives::{
            hash::zone_id,
            sizes::POINT,
        },
    };
    use k256::ProjectivePoint;

    fn key(i: u8) -> (Scalar, Point33) {
        let s = Scalar::from(u64::from(i) + 1000);
        (s, compress(&(ProjectivePoint::GENERATOR * s)))
    }

    #[test]
    fn note_ct_opens_for_each_recipient_and_no_one_else() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let (agent, reader, other) = (key(1), key(2), key(3));
        let note = Note {
            amount: 42,
            ..Default::default()
        };
        let cm = note.cm(&zh);
        let e = Scalar::from(77u64);
        let ct = note_ct(
            &zh,
            &e,
            &[9; 32],
            &note,
            &cm,
            &[Some(agent.1), Some(reader.1), None],
            &[[0xee; WRAP]; 3],
        )
        .unwrap();
        assert_eq!(ct.len(), NOTE_CT);
        assert_eq!(open_note_ct(&zh, &agent.0, 0, &ct, &cm), Some(note));
        assert_eq!(open_note_ct(&zh, &reader.0, 1, &ct, &cm), Some(note));
        assert_eq!(open_note_ct(&zh, &other.0, 1, &ct, &cm), None, "wrong key");
        assert_eq!(
            open_note_ct(&zh, &reader.0, 0, &ct, &cm),
            None,
            "wrong position"
        );
        assert_eq!(
            open_note_ct(&zh, &reader.0, 1, &ct, &[0; 32]),
            None,
            "wrong cm"
        );
        assert_eq!(
            &ct[SEAL_HEADER + POINT + 2 * WRAP..SEAL_HEADER + POINT + 3 * WRAP],
            &[0xee; WRAP],
            "filler kept"
        );
    }

    fn sealed_leg(
        zh: &ZoneHasher,
        subject: &Point33,
        pt: &[u8; LEG_PLAINTEXT],
        match_id: &Hash,
    ) -> [u8; LEG_CT] {
        leg_ct(zh, &Scalar::from(5u64), &[1; 32], subject, pt, match_id, 1).unwrap()
    }

    #[test]
    fn leg_ct_opens_for_the_subject() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let subject = key(4);
        let pt = [7u8; LEG_PLAINTEXT];
        let match_id = note::match_id(&zh, &[7; HASH], &[7; TERMS]);
        let ct = sealed_leg(&zh, &subject.1, &pt, &match_id);
        assert_eq!(
            open_leg_ct(&zh, &subject.0, &ct, &match_id, 1, None),
            Some(pt)
        );
        assert_eq!(
            open_leg_ct(&zh, &subject.0, &ct, &match_id, 0, None),
            None,
            "aad binds index"
        );
    }

    #[test]
    fn cross_zone_leg_ct_opens_with_its_partner() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let partner = zone_id(1, [1; 20]);
        let subject = key(4);
        let pt = [7u8; LEG_PLAINTEXT];
        let match_id =
            note::leg_match_id(&zh, 1, Some(&partner), &[7; HASH], &[7; TERMS]);
        let ct = sealed_leg(&zh, &subject.1, &pt, &match_id);
        let open = |p| open_leg_ct(&zh, &subject.0, &ct, &match_id, 1, p);
        assert_eq!(open(Some(&partner)), Some(pt));
        assert_eq!(open(None), None, "the zone-tagged match_id differs");
        assert_eq!(open(Some(&zone_id(1, [2; 20]))), None, "another partner");
    }

    #[test]
    fn leg_ct_is_discarded_when_plaintext_does_not_hash_to_match_id() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let subject = key(4);
        let pt = [7u8; LEG_PLAINTEXT];
        // Decrypts and authenticates under this match_id, but its salt and terms hash elsewhere.
        let ct = sealed_leg(&zh, &subject.1, &pt, &[2; 32]);
        assert_eq!(open_leg_ct(&zh, &subject.0, &ct, &[2; 32], 1, None), None);
    }
}
