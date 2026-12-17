use ark_bn254::Fr;

use super::Policy;
use crate::{
    STATE_DOMAIN,
    error::CryptoError,
    hash::{
        HashScheme,
        keccak_tagged,
        tags,
    },
    poseidon::{
        poseidon3,
        poseidon4,
    },
    types::Bytes32,
};

/// `PADDED = 3 * ceil(K / 3)` under `PoseidonBn254V1`. Padding is pool-side, so no length crosses the policy
/// interface.
pub const fn padded(k: usize) -> usize {
    3 * k.div_ceil(3)
}

/// Binds the policy identity and `K` into the state commitment. Without it a subject
/// reopens the same leaf under a successor slot layout. Takes no `State`, so unlike
/// `commit` it has nothing to check `K` against.
pub fn state_tag<P: Policy>(
    scheme: HashScheme,
    policy_source_hash: Bytes32,
) -> Result<Bytes32, CryptoError> {
    match scheme {
        HashScheme::PoseidonBn254V1 => Ok(Bytes32::from(poseidon3(
            *STATE_DOMAIN,
            Fr::try_from(policy_source_hash)?,
            Fr::from(P::K as u64),
        ))),
        HashScheme::KeccakPqspV1 => {
            // shielded-pool-pq SPEC "Off-circuit hashes": `policy::K` MUST be at least
            // 1. A policy with no slots is a build mistake, so this panics like
            // `commit`'s length check.
            assert!(P::K >= 1, "policy::K must be at least 1");
            Ok(keccak_tagged(
                &tags::SDOM,
                &[policy_source_hash.as_ref(), &(P::K as u64).to_le_bytes()],
            ))
        }
    }
}

/// Slots per Keccak `chunk` call (shielded-pool-pq SPEC "State commitment"): 10
/// `le8` slots after the 16-byte tag and the 32-byte accumulator fill 128 of the 135
/// bytes of one block.
const KECCAK_SLOTS_PER_CHUNK: usize = 10;

/// # Panics
///
/// Panics if `state.as_ref().len() != P::K`. `Policy::K` and `Policy::State` are two
/// sources of truth for the same length; a mismatch would otherwise silently commit to
/// the wrong preimage instead of failing visibly.
pub fn commit<P: Policy>(
    scheme: HashScheme,
    tag: Bytes32,
    state: &P::State,
) -> Result<Bytes32, CryptoError> {
    assert_eq!(
        state.as_ref().len(),
        P::K,
        "policy state length must equal K"
    );
    match scheme {
        HashScheme::PoseidonBn254V1 => {
            let mut slots = vec![Fr::from(0u64); padded(P::K)];
            for (i, s) in state.as_ref().iter().enumerate() {
                slots[i] = Fr::from(*s);
            }
            let mut acc = Fr::try_from(tag)?;
            for chunk in slots.chunks(3) {
                acc = poseidon4(acc, chunk[0], chunk[1], chunk[2]);
            }
            Ok(Bytes32::from(acc))
        }
        HashScheme::KeccakPqspV1 => {
            let padded = KECCAK_SLOTS_PER_CHUNK * P::K.div_ceil(KECCAK_SLOTS_PER_CHUNK);
            let mut slots = vec![0u64; padded];
            slots[..P::K].copy_from_slice(state.as_ref());
            let mut acc = tag;
            for chunk in slots.chunks(KECCAK_SLOTS_PER_CHUNK) {
                let le: Vec<u8> = chunk.iter().flat_map(|s| s.to_le_bytes()).collect();
                acc = keccak_tagged(&tags::SLOTS, &[acc.as_ref(), &le]);
            }
            Ok(acc)
        }
    }
}

#[cfg(test)]
mod tests {
    use ark_ff::{
        BigInteger,
        PrimeField,
    };
    use num_bigint::BigUint;

    use super::*;
    use crate::{
        error::PolicyError,
        policy::{
            TxFacts,
            reference::ReferencePolicy,
        },
        types::Flags,
    };

    const SCHEME: HashScheme = HashScheme::PoseidonBn254V1;

    fn assert_fr_eq_decimal(actual: Bytes32, expected_decimal: &str) {
        let expected = BigUint::parse_bytes(expected_decimal.as_bytes(), 10)
            .expect("valid decimal literal");
        let actual_bytes = Fr::try_from(actual)
            .expect("a Poseidon output is canonical")
            .into_bigint()
            .to_bytes_be();
        assert_eq!(BigUint::from_bytes_be(&actual_bytes), expected);
    }

    /// Cross-language parity vector: `tag = 7`, `K = 1` state `[42]`. Noir's
    /// `state::commit` on the same inputs, appended as a `#[test]` in
    /// `circuits/lib/src/state.nr`, must produce this same decimal.
    #[test]
    fn commit_parity_vector_tag_7_state_42() {
        let result = commit::<ReferencePolicy>(SCHEME, Bytes32::from(7u64), &[42u64])
            .expect("7 is canonical");
        assert_fr_eq_decimal(
            result,
            "21596994159255025703084662498772874565058600479438079129086634022518144844191",
        );
    }

    struct TwoSlotPolicy;
    impl Policy for TwoSlotPolicy {
        const K: usize = 2;
        type State = [u64; 2];
        fn zero() -> Self::State {
            [0; 2]
        }
        fn advance(prev: Self::State, _tx: &TxFacts) -> Result<Self::State, PolicyError> {
            Ok(prev)
        }
        fn evaluate(
            _tx: &TxFacts,
            _prev: Self::State,
            _next: Self::State,
        ) -> Result<Flags, PolicyError> {
            Ok(Flags::NONE)
        }
    }

    struct ThreeSlotPolicy;
    impl Policy for ThreeSlotPolicy {
        const K: usize = 3;
        type State = [u64; 3];
        fn zero() -> Self::State {
            [0; 3]
        }
        fn advance(prev: Self::State, _tx: &TxFacts) -> Result<Self::State, PolicyError> {
            Ok(prev)
        }
        fn evaluate(
            _tx: &TxFacts,
            _prev: Self::State,
            _next: Self::State,
        ) -> Result<Flags, PolicyError> {
            Ok(Flags::NONE)
        }
    }

    /// `STATE_TAG` absorbs `K`, so a `K = 2` state `(a, b)` must commit differently from a
    /// `K = 3` state `(a, b, 0)` even though the padded preimage bytes agree past `K`.
    #[test]
    fn commit_distinguishes_k2_from_k3_with_same_leading_values() {
        let zero = Bytes32::from(0u64);
        let tag2 = state_tag::<TwoSlotPolicy>(SCHEME, zero).expect("0 is canonical");
        let tag3 = state_tag::<ThreeSlotPolicy>(SCHEME, zero).expect("0 is canonical");
        let c2 = commit::<TwoSlotPolicy>(SCHEME, tag2, &[7, 9]).expect("canonical tag");
        let c3 =
            commit::<ThreeSlotPolicy>(SCHEME, tag3, &[7, 9, 0]).expect("canonical tag");
        assert_ne!(c2, c3);
    }

    struct ElevenSlotPolicy;
    impl Policy for ElevenSlotPolicy {
        const K: usize = 11;
        type State = [u64; 11];
        fn zero() -> Self::State {
            [0; 11]
        }
        fn advance(prev: Self::State, _tx: &TxFacts) -> Result<Self::State, PolicyError> {
            Ok(prev)
        }
        fn evaluate(
            _tx: &TxFacts,
            _prev: Self::State,
            _next: Self::State,
        ) -> Result<Flags, PolicyError> {
            Ok(Flags::NONE)
        }
    }

    /// shielded-pool-pq SPEC "State commitment": `STATE_TAG` is 56 bytes, and K = 11
    /// pads to 20 slots, two `chunk` calls of 128 bytes each.
    #[test]
    fn keccak_state_tag_and_commit_follow_the_spec() {
        use crate::hash::spec_keccak;
        const KECCAK: HashScheme = HashScheme::KeccakPqspV1;

        let source = Bytes32::from([0xff; 32]);
        let tag = state_tag::<ElevenSlotPolicy>(KECCAK, source).expect("any word");
        assert_eq!(
            tag,
            spec_keccak(&[&tags::SDOM, &[0xff; 32], &11u64.to_le_bytes()], 56)
        );

        let state: [u64; 11] = core::array::from_fn(|i| i as u64 + 1);
        let le = |slots: &[u64]| -> Vec<u8> {
            let mut out: Vec<u8> = slots.iter().flat_map(|s| s.to_le_bytes()).collect();
            out.resize(80, 0);
            out
        };
        let first = spec_keccak(&[&tags::SLOTS, tag.as_ref(), &le(&state[..10])], 128);
        let second = spec_keccak(&[&tags::SLOTS, first.as_ref(), &le(&state[10..])], 128);
        assert_eq!(
            commit::<ElevenSlotPolicy>(KECCAK, tag, &state).expect("any tag"),
            second
        );
    }

    struct MismatchedPolicy;
    impl Policy for MismatchedPolicy {
        const K: usize = 1;
        type State = [u64; 2];
        fn zero() -> Self::State {
            [0; 2]
        }
        fn advance(prev: Self::State, _tx: &TxFacts) -> Result<Self::State, PolicyError> {
            Ok(prev)
        }
        fn evaluate(
            _tx: &TxFacts,
            _prev: Self::State,
            _next: Self::State,
        ) -> Result<Flags, PolicyError> {
            Ok(Flags::NONE)
        }
    }

    #[test]
    #[should_panic(expected = "policy state length must equal K")]
    fn commit_panics_when_state_length_disagrees_with_declared_k() {
        let _ = commit::<MismatchedPolicy>(SCHEME, Bytes32::from(0u64), &[1, 2]);
    }
}
