//! The value-note plaintext's `token` slot holds the address word: 12 zero bytes, then the
//! 20-byte address. The decoder rejects a plaintext with a nonzero byte in the first 12 bytes
//! as `MalformedCiphertext`.

use shielded_pool_compliance::{
    domain::keys::OwnerPubkey,
    error::CryptoError,
    types::{
        Address,
        Bytes32,
    },
    wallet::ValueNotePlaintext,
};

#[test]
fn a_value_note_token_slot_with_nonzero_high_bytes_is_rejected() {
    let plaintext = ValueNotePlaintext {
        token: Address::from([0xff; 20]),
        amount: 42_000,
        owner_pubkey: OwnerPubkey::from_bytes32(Bytes32::from([6; 32])),
        salt: Bytes32::from([7; 32]),
    };
    let bytes = plaintext.encode();
    assert_eq!(&bytes[..12], &[0; 12], "the address word");
    assert_eq!(
        ValueNotePlaintext::decode(&bytes).expect("decodes"),
        plaintext
    );

    for at in [0, 11] {
        let mut bad = bytes.clone();
        bad[at] = 1;
        assert!(
            matches!(
                ValueNotePlaintext::decode(&bad),
                Err(CryptoError::MalformedCiphertext)
            ),
            "byte {at}"
        );
    }
}
