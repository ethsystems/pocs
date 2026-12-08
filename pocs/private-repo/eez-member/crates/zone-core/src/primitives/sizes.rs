//! Byte sizes of the wire formats, derived from their parts as SPEC section 4 defines them.
//! The tests compare each derivation with the number the SPEC states.

pub use zone_rule::sizes::{
    ADDRESS,
    BODY,
    HASH,
    LEG_PLAINTEXT,
    NOTE,
    PLACE,
    RULE_INPUT,
    SLOTS,
    TERMS,
    WITHDRAWAL,
};

pub const POINT: usize = 33;
pub const SIG: usize = 64;
pub const AEAD_TAG: usize = 16;

/// 4.9: a sealring v2 envelope opens with `0x02 ‖ kem_id ‖ N`.
pub const SEAL_HEADER: usize = 3;
/// 4.9: a reader slot is `commit_i ‖ ChaCha20-Poly1305(k_i, K)`.
pub const WRAP: usize = sealring::SLOT_LEN;
/// 4.9: the commitment to the payload key.
pub const PAYLOAD_COMMIT: usize = HASH;
/// 4.9: header, `epk`, three slots, payload commit, `ct`.
pub const NOTE_CT: usize =
    SEAL_HEADER + POINT + 3 * WRAP + PAYLOAD_COMMIT + NOTE + AEAD_TAG;
/// 4.9: header, `epk`, one slot, payload commit, `ct`.
pub const LEG_CT: usize =
    SEAL_HEADER + POINT + WRAP + PAYLOAD_COMMIT + LEG_PLAINTEXT + AEAD_TAG;
/// 4.10: anchor is `u64(number) ‖ hash`.
pub const ANCHOR: usize = 8 + HASH;
/// 4.10: the leg data, which is a leg's public outputs.
pub const LEG_DATA: usize = HASH
    + 1
    + ANCHOR
    + SLOTS * HASH
    + SLOTS * HASH
    + WITHDRAWAL
    + LEG_CT
    + SLOTS * NOTE_CT;
/// 4.1: `u64(chain id) ‖ policy contract address`.
pub const ZONE_ID: usize = 8 + ADDRESS;
/// A cross-zone leg's public outputs: its leg data, then the partner's zone ID.
pub const HALF: usize = LEG_DATA + ZONE_ID;
/// An item of a joint post's list of deals: `match_id ‖ zone_id_0 ‖ zone_id_1`.
pub const DEAL: usize = HASH + 2 * ZONE_ID;
/// 4.13: the public outputs of a match's two legs, before `leg_key`.
pub const MATCH_ENTRY: usize = 2 * LEG_DATA;
/// 4.13: `token ‖ u128(amount) ‖ lock`.
pub const DEPOSIT: usize = ADDRESS + 16 + HASH;
/// 4.14: `u64(t) ‖ u64(h) ‖ acc_applied ‖ u64(last) ‖ acc_last`.
pub const CUSTOM_DATA: usize = 8 + 8 + HASH + 8 + HASH;
/// 4.16: `collateral ‖ quote ‖ u128(price) ‖ u64(time)`.
pub const PRICE_ROUND: usize = HASH + HASH + 16 + 8;
pub const SIGNED_PRICE_ROUND: usize = PRICE_ROUND + SIG;
/// 4.6: `u16(basis_days) ‖ u64(max_tenor) ‖ u64(max_price_age) ‖ price_key`.
pub const PARAMS: usize = 2 + 8 + 8 + HASH;
/// 4.6: a committee signature is `u8(party) ‖ signature`.
pub const COMMITTEE_SIG: usize = 1 + SIG;
/// 4.6: `u8(kind) ‖ key ‖ u64(version)`.
pub const UPDATE_HEAD: usize = 1 + HASH + 8;
/// 4.6, kinds 0 to 3: head, payload, signatures.
pub const UPDATE: [usize; 4] = [
    UPDATE_HEAD + (HASH + POINT + PARAMS) + 2 * COMMITTEE_SIG,
    UPDATE_HEAD + (HASH + 1) + SIG,
    UPDATE_HEAD + (HASH + 1) + SIG,
    UPDATE_HEAD + (HASH + HASH) + SIG + 2 * COMMITTEE_SIG,
];
/// 4.11: the draw fields that the 512-byte body holds.
pub const DRAW_BODY: usize =
    HASH + 16 + 8 + 8 + 16 + HASH + 16 + 2 + 4 * HASH + SIGNED_PRICE_ROUND;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_spec() {
        assert_eq!(NOTE, 176, "4.7");
        assert_eq!(WRAP, 80, "4.9");
        assert_eq!(NOTE_CT, 500, "4.9");
        assert_eq!(PLACE, 240, "4.9");
        assert_eq!(LEG_PLAINTEXT, 2528, "4.9");
        assert_eq!(LEG_PLAINTEXT + AEAD_TAG, 2544, "4.9 ct");
        assert_eq!(LEG_CT, 2692, "4.9");
        assert_eq!(RULE_INPUT, 2601, "4.8");
        assert_eq!(MATCH_ENTRY, 10154, "4.13");
        assert_eq!((HALF, DEAL), (5105, 88));
        assert_eq!(DEPOSIT, 68, "4.13");
        assert_eq!(UPDATE, [286, 138, 138, 299], "4.13");
        assert_eq!(CUSTOM_DATA, 88, "4.14");
        assert_eq!(WITHDRAWAL, 56, "4.8");
        assert_eq!(PRICE_ROUND, 88, "4.16");
        assert_eq!(SIGNED_PRICE_ROUND, 152, "4.11 round");
        assert_eq!(DRAW_BODY, 410, "4.11");
        const { assert!(DRAW_BODY <= BODY) };
    }
}
