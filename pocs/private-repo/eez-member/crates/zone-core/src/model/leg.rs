//! Leg data, terms, the draw body and the leg plaintext (SPEC 4.9, 4.10, 4.11).
use crate::primitives::{
    hash::{
        Hash,
        ZoneId,
    },
    sizes::*,
};
use alloc::vec::Vec;

pub const VKEY_PAD: Hash = [0xff; 32];
pub const VKEY_AGENT: Hash = [0xfe; 32];
pub const VKEY_CREDIT: Hash = [0xfd; 32];
pub const VKEY_TRANSFER: Hash = [0xfc; 32];

/// Number and hash of the history leaf a leg proves against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Anchor {
    pub number: u64,
    pub hash: Hash,
}

/// A leg's public outputs, 5077 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegData {
    pub match_id: Hash,
    pub index: u8,
    pub anchor: Anchor,
    pub nullifiers: [Hash; SLOTS],
    pub commitments: [Hash; SLOTS],
    pub withdrawal: [u8; WITHDRAWAL],
    pub leg_ct: [u8; LEG_CT],
    pub note_ct: [[u8; NOTE_CT]; SLOTS],
}

impl LegData {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(LEG_DATA);
        b.extend_from_slice(&self.match_id);
        b.push(self.index);
        b.extend_from_slice(&self.anchor.number.to_be_bytes());
        b.extend_from_slice(&self.anchor.hash);
        self.nullifiers.iter().for_each(|h| b.extend_from_slice(h));
        self.commitments.iter().for_each(|h| b.extend_from_slice(h));
        b.extend_from_slice(&self.withdrawal);
        b.extend_from_slice(&self.leg_ct);
        self.note_ct.iter().for_each(|c| b.extend_from_slice(c));
        debug_assert_eq!(b.len(), LEG_DATA);
        b
    }

    /// A leg's journal: its leg data, then the partner's zone ID for a cross-zone leg.
    pub fn journal(&self, partner: Option<&ZoneId>) -> Vec<u8> {
        let mut b = self.encode();
        if let Some(p) = partner {
            b.extend_from_slice(p);
        }
        b
    }

    /// A cross-zone leg's journal: its leg data and its partner's zone ID.
    pub fn decode_half(b: &[u8]) -> Option<(Self, ZoneId)> {
        let (data, partner) = b.split_at_checked(LEG_DATA)?;
        Some((Self::decode(data)?, partner.try_into().ok()?))
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != LEG_DATA {
            return None;
        }
        let mut r = Reader(b);
        Some(Self {
            match_id: r.take(),
            index: r.take::<1>()[0],
            anchor: Anchor {
                number: u64::from_be_bytes(r.take()),
                hash: r.take(),
            },
            nullifiers: core::array::from_fn(|_| r.take()),
            commitments: core::array::from_fn(|_| r.take()),
            withdrawal: r.take(),
            leg_ct: r.take(),
            note_ct: core::array::from_fn(|_| r.take()),
        })
    }
}

/// Reads fixed-size arrays off a slice whose length the caller has checked.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl Reader<'_> {
    pub(crate) fn take<const N: usize>(&mut self) -> [u8; N] {
        let (head, rest) = self
            .0
            .split_first_chunk()
            .expect("the caller checked the length of what it reads");
        self.0 = rest;
        *head
    }
}

/// `vkey_0 ‖ vkey_1 ‖ body`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    pub vkeys: [Hash; 2],
    pub body: [u8; BODY],
}

impl Terms {
    pub fn encode(&self) -> [u8; TERMS] {
        let mut b = [0u8; TERMS];
        b[..32].copy_from_slice(&self.vkeys[0]);
        b[32..64].copy_from_slice(&self.vkeys[1]);
        b[64..].copy_from_slice(&self.body);
        b
    }

    pub fn decode(b: &[u8; TERMS]) -> Self {
        let mut r = Reader(b);
        Self {
            vkeys: [r.take(), r.take()],
            body: r.take(),
        }
    }

    /// A one-leg operation: `vkey_1` is the padding vkey.
    pub fn one_leg(vkey: Hash) -> Self {
        Self {
            vkeys: [vkey, VKEY_PAD],
            body: [0; BODY],
        }
    }
}

/// The body of a draw (4.11): 410 of its 512 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrawBody {
    pub cash: Hash,
    pub principal: u128,
    pub rate: i64,
    pub tenor: u64,
    pub repayment: u128,
    pub collateral: Hash,
    pub c_amount: u128,
    pub haircut: u16,
    pub b_cash: Hash,
    pub l_cash: Hash,
    pub o_b: Hash,
    pub o_l: Hash,
    pub round: [u8; SIGNED_PRICE_ROUND],
}

impl DrawBody {
    pub fn encode(&self) -> [u8; BODY] {
        let mut b = [0u8; BODY];
        let mut v = Vec::with_capacity(DRAW_BODY);
        v.extend_from_slice(&self.cash);
        v.extend_from_slice(&self.principal.to_be_bytes());
        v.extend_from_slice(&self.rate.to_be_bytes());
        v.extend_from_slice(&self.tenor.to_be_bytes());
        v.extend_from_slice(&self.repayment.to_be_bytes());
        v.extend_from_slice(&self.collateral);
        v.extend_from_slice(&self.c_amount.to_be_bytes());
        v.extend_from_slice(&self.haircut.to_be_bytes());
        for o in [&self.b_cash, &self.l_cash, &self.o_b, &self.o_l] {
            v.extend_from_slice(o);
        }
        v.extend_from_slice(&self.round);
        b[..DRAW_BODY].copy_from_slice(&v);
        b
    }

    /// `None` when the 102 bytes after the draw fields are not zero.
    pub fn decode(b: &[u8; BODY]) -> Option<Self> {
        if b[DRAW_BODY..].iter().any(|&x| x != 0) {
            return None;
        }
        let mut r = Reader(b);
        Some(Self {
            cash: r.take(),
            principal: u128::from_be_bytes(r.take()),
            rate: i64::from_be_bytes(r.take()),
            tenor: u64::from_be_bytes(r.take()),
            repayment: u128::from_be_bytes(r.take()),
            collateral: r.take(),
            c_amount: u128::from_be_bytes(r.take()),
            haircut: u16::from_be_bytes(r.take()),
            b_cash: r.take(),
            l_cash: r.take(),
            o_b: r.take(),
            o_l: r.take(),
            round: r.take(),
        })
    }
}

/// A place of the leg plaintext: a 176-byte record and the `ak` of its two readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub record: [u8; NOTE],
    pub readers: [Hash; 2],
}

impl Place {
    pub const EMPTY: Place = Place {
        record: [0; NOTE],
        readers: [[0; 32]; 2],
    };
}

/// `salt ‖ terms ‖` four consumed then four created places: 2528 bytes.
pub fn leg_plaintext(
    salt: &Hash,
    terms: &Terms,
    consumed: &[Place; SLOTS],
    created: &[Place; SLOTS],
) -> [u8; LEG_PLAINTEXT] {
    let mut b = [0u8; LEG_PLAINTEXT];
    b[..32].copy_from_slice(salt);
    b[32..32 + TERMS].copy_from_slice(&terms.encode());
    for (i, p) in consumed.iter().chain(created.iter()).enumerate() {
        let o = 32 + TERMS + i * PLACE;
        b[o..o + NOTE].copy_from_slice(&p.record);
        b[o + NOTE..o + NOTE + 32].copy_from_slice(&p.readers[0]);
        b[o + NOTE + 32..o + PLACE].copy_from_slice(&p.readers[1]);
    }
    b
}

/// The 2601-byte public input of an external rule: `u8(index) ‖ u64(a_t) ‖ u64(a_z) ‖ withdrawal ‖ plaintext`.
pub fn rule_input(
    index: u8,
    a_t: u64,
    a_z: u64,
    withdrawal: &[u8; WITHDRAWAL],
    plaintext: &[u8; LEG_PLAINTEXT],
) -> Vec<u8> {
    let mut b = Vec::with_capacity(RULE_INPUT);
    b.push(index);
    b.extend_from_slice(&a_t.to_be_bytes());
    b.extend_from_slice(&a_z.to_be_bytes());
    b.extend_from_slice(withdrawal);
    b.extend_from_slice(plaintext);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leg_data_roundtrip() {
        let l = LegData {
            match_id: [1; 32],
            index: 1,
            anchor: Anchor {
                number: 9,
                hash: [2; 32],
            },
            nullifiers: [[3; 32]; 4],
            commitments: [[4; 32]; 4],
            withdrawal: [5; 56],
            leg_ct: [6; LEG_CT],
            note_ct: [[7; NOTE_CT]; 4],
        };
        let b = l.encode();
        assert_eq!(b.len(), 5077);
        assert_eq!(l.journal(None), b, "a normal leg's journal is its leg data");
        let half = l.journal(Some(&[8; ZONE_ID]));
        assert_eq!(half.len(), HALF);
        assert_eq!(LegData::decode(&half), None);
        assert_eq!(LegData::decode_half(&b), None);
        assert_eq!(LegData::decode(&b), Some(l.clone()));
        assert_eq!(LegData::decode_half(&half), Some((l, [8; ZONE_ID])));
    }

    #[test]
    fn draw_body_roundtrip_and_zero_tail() {
        let d = DrawBody {
            cash: [1; 32],
            principal: 10_000_000,
            rate: 53_000_000,
            tenor: 14_400,
            repayment: 10_000_246,
            collateral: [2; 32],
            c_amount: 5,
            haircut: 200,
            b_cash: [3; 32],
            l_cash: [4; 32],
            o_b: [5; 32],
            o_l: [6; 32],
            round: [7; 152],
        };
        let mut b = d.encode();
        assert_eq!(DrawBody::decode(&b), Some(d));
        b[500] = 1;
        assert_eq!(DrawBody::decode(&b), None);
    }

    #[test]
    fn rule_input_is_2601_bytes() {
        let pt = leg_plaintext(
            &[0; 32],
            &Terms::one_leg(VKEY_TRANSFER),
            &[Place::EMPTY; 4],
            &[Place::EMPTY; 4],
        );
        assert_eq!(rule_input(0, 1, 2, &[0; 56], &pt).len(), 2601);
    }
}
