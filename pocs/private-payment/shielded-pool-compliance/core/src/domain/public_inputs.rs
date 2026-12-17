//! The four public-input ABI orderings. SPEC "Circuit Constraints (diff)" fixes these
//! exactly: Noir `main` parameter order, `contracts/src/PublicInputs.sol` index for
//! index, and here. `compliance_commitment_out` sits at index 5 on deposit and index 6
//! on transfer and gated withdraw; that asymmetry is fixed by the SPEC, not a bug to
//! "correct".

use ark_bn254::Fr;

use crate::{
    error::CryptoError,
    ports::prover::Circuit,
    types::{
        Bytes32,
        Epoch,
    },
};

fn u64_to_bytes32(v: u64) -> Bytes32 {
    Bytes32::from(v)
}

/// shielded-pool-pq SPEC "Public inputs": the leading bytes of `P` that MUST be zero
/// for an `Address` (`P[0..12]`) and a `U64` (`P[0..24]`) input.
const ADDRESS_ZERO_BYTES: usize = 12;
const U64_ZERO_BYTES: usize = 24;

/// How the verifier reads each 32-byte public input. Mirrors
/// `PublicInputs.PublicInputEncoding` in the contracts; the discriminants are the
/// shielded-pool-pq SPEC "Versioned enums" codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PublicInputEncoding {
    /// Each input is one BN254 field element, big-endian, as UltraHonk reads it.
    Bn254FieldV1 = 1,
    /// shielded-pool-pq SPEC "Public inputs": each input is its 32 bytes as four
    /// little-endian u64 statement words. Any `Bytes32` input is valid; an `Address`
    /// or `U64` input carries zero high bytes, so `2^64 + x` cannot verify as `x`.
    Bytes32WordsV1 = 2,
}

impl PublicInputEncoding {
    /// The Solidity twin is `PublicInputs.requireCanonical`. Under `Bn254FieldV1`,
    /// `2^256 / p` is about 5.29, so a prover submitting `x + p` for any field-typed
    /// input presents the same field element to the verifier and an unseen key to
    /// whatever mapping reads the raw bytes (e.g. `nullifiers`), forking state at a
    /// value that should be unique.
    ///
    /// Under `Bytes32WordsV1` the widths come from `circuit`'s `ADDRESS_INPUTS` and
    /// `U64_INPUTS`, the twins of the contract's per-circuit masks, and `inputs` must
    /// number `circuit`'s `LENGTH`: a short list would skip a typed input's check.
    pub fn require_canonical(
        self,
        circuit: Circuit,
        inputs: &[Bytes32],
    ) -> Result<(), CryptoError> {
        match self {
            Self::Bn254FieldV1 => {
                for &input in inputs {
                    Fr::try_from(input)?;
                }
                Ok(())
            }
            Self::Bytes32WordsV1 => {
                let (length, addresses, u64s) = match circuit {
                    Circuit::Deposit => (
                        deposit::LENGTH,
                        deposit::ADDRESS_INPUTS,
                        deposit::U64_INPUTS,
                    ),
                    Circuit::Transfer => (
                        transfer::LENGTH,
                        transfer::ADDRESS_INPUTS,
                        transfer::U64_INPUTS,
                    ),
                    Circuit::Withdraw => (
                        gated_withdraw::LENGTH,
                        gated_withdraw::ADDRESS_INPUTS,
                        gated_withdraw::U64_INPUTS,
                    ),
                    Circuit::WithdrawBlocked => (
                        ungated_withdraw::LENGTH,
                        ungated_withdraw::ADDRESS_INPUTS,
                        ungated_withdraw::U64_INPUTS,
                    ),
                };
                if inputs.len() != length {
                    return Err(CryptoError::InputCount {
                        expected: length,
                        actual: inputs.len(),
                    });
                }
                for (i, &input) in inputs.iter().enumerate() {
                    let zero_prefix = if u64s.contains(&i) {
                        U64_ZERO_BYTES
                    } else if addresses.contains(&i) {
                        ADDRESS_ZERO_BYTES
                    } else {
                        0
                    };
                    if input.as_ref()[..zero_prefix].iter().any(|&b| b != 0) {
                        return Err(CryptoError::NotCanonical(input));
                    }
                }
                Ok(())
            }
        }
    }

    /// One `Bytes32`-typed word, such as a root or a nullifier the chain returns:
    /// under `Bn254FieldV1` it must be below the modulus, under `Bytes32WordsV1` any
    /// value is valid.
    pub fn check_bytes32(self, word: Bytes32) -> Result<Bytes32, CryptoError> {
        match self {
            Self::Bn254FieldV1 => {
                Fr::try_from(word)?;
                Ok(word)
            }
            Self::Bytes32WordsV1 => Ok(word),
        }
    }
}

/// Indexes into the deposit circuit's 13 public inputs. Mirrors
/// `contracts/src/PublicInputs.sol::DepositPublicInputs`.
pub mod deposit {
    use super::*;

    pub const COMMITMENT: usize = 0;
    pub const TOKEN: usize = 1;
    pub const AMOUNT: usize = 2;
    pub const ATTESTATION_ROOT: usize = 3;
    pub const VELOCITY_NULLIFIER: usize = 4;
    pub const COMPLIANCE_COMMITMENT_OUT: usize = 5;
    pub const EPOCH: usize = 6;
    pub const EPOCH_SECONDS: usize = 7;
    pub const POLICY_SOURCE_HASH: usize = 8;
    pub const COMMITMENT_ROOT: usize = 9;
    pub const ATTESTER_REVOCATION_ROOT: usize = 10;
    pub const MIN_ACCEPTED_GENERATION: usize = 11;
    pub const PAYLOAD_COMMITMENT: usize = 12;
    pub const LENGTH: usize = 13;
    /// Typed inputs under `Bytes32WordsV1` (shielded-pool-pq SPEC "Public inputs").
    pub const ADDRESS_INPUTS: &[usize] = &[TOKEN];
    pub const U64_INPUTS: &[usize] =
        &[AMOUNT, EPOCH, EPOCH_SECONDS, MIN_ACCEPTED_GENERATION];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Fields {
        pub commitment: Bytes32,
        pub token: Bytes32,
        pub amount: u64,
        pub attestation_root: Bytes32,
        pub velocity_nullifier: Bytes32,
        pub compliance_commitment_out: Bytes32,
        pub epoch: Epoch,
        pub epoch_seconds: u64,
        pub policy_source_hash: Bytes32,
        pub commitment_root: Bytes32,
        pub attester_revocation_root: Bytes32,
        pub min_accepted_generation: u64,
        pub payload_commitment: Bytes32,
    }

    impl Fields {
        pub fn ordered(&self) -> [Bytes32; LENGTH] {
            [
                self.commitment,
                self.token,
                u64_to_bytes32(self.amount),
                self.attestation_root,
                self.velocity_nullifier,
                self.compliance_commitment_out,
                u64_to_bytes32(self.epoch.0),
                u64_to_bytes32(self.epoch_seconds),
                self.policy_source_hash,
                self.commitment_root,
                self.attester_revocation_root,
                u64_to_bytes32(self.min_accepted_generation),
                self.payload_commitment,
            ]
        }
    }
}

/// Indexes into the transfer circuit's 14 public inputs. Mirrors
/// `contracts/src/PublicInputs.sol::TransferPublicInputs`.
pub mod transfer {
    use super::*;

    pub const NULLIFIER_0: usize = 0;
    pub const NULLIFIER_1: usize = 1;
    pub const COMMITMENT_OUT_0: usize = 2;
    pub const COMMITMENT_OUT_1: usize = 3;
    pub const COMMITMENT_ROOT: usize = 4;
    pub const VELOCITY_NULLIFIER: usize = 5;
    pub const COMPLIANCE_COMMITMENT_OUT: usize = 6;
    pub const EPOCH: usize = 7;
    pub const EPOCH_SECONDS: usize = 8;
    pub const POLICY_SOURCE_HASH: usize = 9;
    pub const ATTESTATION_ROOT: usize = 10;
    pub const ATTESTER_REVOCATION_ROOT: usize = 11;
    pub const MIN_ACCEPTED_GENERATION: usize = 12;
    pub const PAYLOAD_COMMITMENT: usize = 13;
    pub const LENGTH: usize = 14;
    /// Typed inputs under `Bytes32WordsV1` (shielded-pool-pq SPEC "Public inputs").
    pub const ADDRESS_INPUTS: &[usize] = &[];
    pub const U64_INPUTS: &[usize] = &[EPOCH, EPOCH_SECONDS, MIN_ACCEPTED_GENERATION];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Fields {
        pub nullifier_0: Bytes32,
        pub nullifier_1: Bytes32,
        pub commitment_out_0: Bytes32,
        pub commitment_out_1: Bytes32,
        pub commitment_root: Bytes32,
        pub velocity_nullifier: Bytes32,
        pub compliance_commitment_out: Bytes32,
        pub epoch: Epoch,
        pub epoch_seconds: u64,
        pub policy_source_hash: Bytes32,
        pub attestation_root: Bytes32,
        pub attester_revocation_root: Bytes32,
        pub min_accepted_generation: u64,
        pub payload_commitment: Bytes32,
    }

    impl Fields {
        pub fn ordered(&self) -> [Bytes32; LENGTH] {
            [
                self.nullifier_0,
                self.nullifier_1,
                self.commitment_out_0,
                self.commitment_out_1,
                self.commitment_root,
                self.velocity_nullifier,
                self.compliance_commitment_out,
                u64_to_bytes32(self.epoch.0),
                u64_to_bytes32(self.epoch_seconds),
                self.policy_source_hash,
                self.attestation_root,
                self.attester_revocation_root,
                u64_to_bytes32(self.min_accepted_generation),
                self.payload_commitment,
            ]
        }
    }
}

/// Indexes into the gated withdraw circuit's 14 public inputs. Mirrors
/// `contracts/src/PublicInputs.sol::WithdrawPublicInputs`.
pub mod gated_withdraw {
    use super::*;

    pub const NULLIFIER: usize = 0;
    pub const TOKEN: usize = 1;
    pub const AMOUNT: usize = 2;
    pub const RECIPIENT: usize = 3;
    pub const COMMITMENT_ROOT: usize = 4;
    pub const VELOCITY_NULLIFIER: usize = 5;
    pub const COMPLIANCE_COMMITMENT_OUT: usize = 6;
    pub const EPOCH: usize = 7;
    pub const EPOCH_SECONDS: usize = 8;
    pub const POLICY_SOURCE_HASH: usize = 9;
    pub const ATTESTATION_ROOT: usize = 10;
    pub const ATTESTER_REVOCATION_ROOT: usize = 11;
    pub const MIN_ACCEPTED_GENERATION: usize = 12;
    pub const PAYLOAD_COMMITMENT: usize = 13;
    pub const LENGTH: usize = 14;
    /// Typed inputs under `Bytes32WordsV1` (shielded-pool-pq SPEC "Public inputs").
    pub const ADDRESS_INPUTS: &[usize] = &[TOKEN, RECIPIENT];
    pub const U64_INPUTS: &[usize] =
        &[AMOUNT, EPOCH, EPOCH_SECONDS, MIN_ACCEPTED_GENERATION];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Fields {
        pub nullifier: Bytes32,
        pub token: Bytes32,
        pub amount: u64,
        pub recipient: Bytes32,
        pub commitment_root: Bytes32,
        pub velocity_nullifier: Bytes32,
        pub compliance_commitment_out: Bytes32,
        pub epoch: Epoch,
        pub epoch_seconds: u64,
        pub policy_source_hash: Bytes32,
        pub attestation_root: Bytes32,
        pub attester_revocation_root: Bytes32,
        pub min_accepted_generation: u64,
        pub payload_commitment: Bytes32,
    }

    impl Fields {
        pub fn ordered(&self) -> [Bytes32; LENGTH] {
            [
                self.nullifier,
                self.token,
                u64_to_bytes32(self.amount),
                self.recipient,
                self.commitment_root,
                self.velocity_nullifier,
                self.compliance_commitment_out,
                u64_to_bytes32(self.epoch.0),
                u64_to_bytes32(self.epoch_seconds),
                self.policy_source_hash,
                self.attestation_root,
                self.attester_revocation_root,
                u64_to_bytes32(self.min_accepted_generation),
                self.payload_commitment,
            ]
        }
    }
}

/// Indexes into the ungated withdraw circuit's 5 public inputs, the parent's
/// unchanged. Mirrors `contracts/src/PublicInputs.sol::UngatedWithdrawPublicInputs`.
/// `amount` is `Field`-typed here (`circuits/withdraw_ungated/src/main.nr` ports the
/// parent circuit unchanged in statement), unlike the gated circuits' `u64` `amount`.
pub mod ungated_withdraw {
    use super::*;

    pub const NULLIFIER: usize = 0;
    pub const TOKEN: usize = 1;
    pub const AMOUNT: usize = 2;
    pub const RECIPIENT: usize = 3;
    pub const COMMITMENT_ROOT: usize = 4;
    pub const LENGTH: usize = 5;
    /// Typed inputs under `Bytes32WordsV1`. `amount` is `U64` there, not the unchecked
    /// field of the Noir circuit (shielded-pool-pq SPEC "Changes from SPC").
    pub const ADDRESS_INPUTS: &[usize] = &[TOKEN, RECIPIENT];
    pub const U64_INPUTS: &[usize] = &[AMOUNT];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Fields {
        pub nullifier: Bytes32,
        pub token: Bytes32,
        pub amount: Bytes32,
        pub recipient: Bytes32,
        pub commitment_root: Bytes32,
    }

    impl Fields {
        pub fn ordered(&self) -> [Bytes32; LENGTH] {
            [
                self.nullifier,
                self.token,
                self.amount,
                self.recipient,
                self.commitment_root,
            ]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compliance_commitment_out_sits_at_the_spec_fixed_indices() {
        // SPEC-fixed indices: 5 on deposit, 6 on transfer and gated withdraw.
        assert_eq!(deposit::COMPLIANCE_COMMITMENT_OUT, 5);
        assert_eq!(transfer::COMPLIANCE_COMMITMENT_OUT, 6);
        assert_eq!(gated_withdraw::COMPLIANCE_COMMITMENT_OUT, 6);
    }

    #[test]
    fn lengths_match_the_spec_input_counts() {
        assert_eq!(deposit::LENGTH, 13);
        assert_eq!(transfer::LENGTH, 14);
        assert_eq!(gated_withdraw::LENGTH, 14);
        assert_eq!(ungated_withdraw::LENGTH, 5);
    }

    #[test]
    fn deposit_fields_order_matches_the_index_constants() {
        let f = deposit::Fields {
            commitment: Bytes32::from([1u8; 32]),
            token: Bytes32::from([2u8; 32]),
            amount: 1000,
            attestation_root: Bytes32::from([3u8; 32]),
            velocity_nullifier: Bytes32::from([4u8; 32]),
            compliance_commitment_out: Bytes32::from([5u8; 32]),
            epoch: Epoch(100),
            epoch_seconds: 86400,
            policy_source_hash: Bytes32::from([6u8; 32]),
            commitment_root: Bytes32::from([7u8; 32]),
            attester_revocation_root: Bytes32::from([8u8; 32]),
            min_accepted_generation: 1,
            payload_commitment: Bytes32::from([9u8; 32]),
        };
        let ordered = f.ordered();
        assert_eq!(ordered[deposit::COMMITMENT], f.commitment);
        assert_eq!(ordered[deposit::TOKEN], f.token);
        assert_eq!(
            ordered[deposit::COMPLIANCE_COMMITMENT_OUT],
            f.compliance_commitment_out
        );
        assert_eq!(ordered[deposit::MIN_ACCEPTED_GENERATION], u64_to_bytes32(1));
        assert_eq!(ordered[deposit::PAYLOAD_COMMITMENT], f.payload_commitment);
    }

    #[test]
    fn require_canonical_rejects_a_value_at_the_modulus() {
        let modulus_bytes: [u8; 32] = crate::BN254_MODULUS
            .to_bytes_be()
            .try_into()
            .expect("32 bytes");
        let inputs = [Bytes32::from([0u8; 32]), Bytes32::from(modulus_bytes)];
        assert!(
            PublicInputEncoding::Bn254FieldV1
                .require_canonical(Circuit::Deposit, &inputs)
                .is_err()
        );
    }

    /// shielded-pool-pq SPEC "Canonicalization": a `Bytes32` input takes any value; a
    /// nonzero byte in `P[0..12]` of an `Address` or `P[0..24]` of a `U64` rejects.
    #[test]
    fn bytes32_words_check_only_the_typed_inputs() {
        const ENC: PublicInputEncoding = PublicInputEncoding::Bytes32WordsV1;
        let top = Bytes32::from([0xff; 32]);
        let mut address = [0u8; 32];
        address[12..].fill(0xff);
        let mut wide_u64 = [0u8; 32];
        wide_u64[23] = 1;

        let cases: [(Circuit, usize, &[usize], &[usize]); 4] = [
            (
                Circuit::Deposit,
                deposit::LENGTH,
                deposit::ADDRESS_INPUTS,
                deposit::U64_INPUTS,
            ),
            (
                Circuit::Transfer,
                transfer::LENGTH,
                transfer::ADDRESS_INPUTS,
                transfer::U64_INPUTS,
            ),
            (
                Circuit::Withdraw,
                gated_withdraw::LENGTH,
                gated_withdraw::ADDRESS_INPUTS,
                gated_withdraw::U64_INPUTS,
            ),
            (
                Circuit::WithdrawBlocked,
                ungated_withdraw::LENGTH,
                ungated_withdraw::ADDRESS_INPUTS,
                ungated_withdraw::U64_INPUTS,
            ),
        ];
        for (circuit, length, addresses, u64s) in cases {
            let valid: Vec<Bytes32> = (0..length)
                .map(|i| {
                    if u64s.contains(&i) {
                        Bytes32::from(u64::MAX)
                    } else if addresses.contains(&i) {
                        Bytes32::from(address)
                    } else {
                        top
                    }
                })
                .collect();
            assert!(
                ENC.require_canonical(circuit, &valid).is_ok(),
                "{circuit:?}"
            );
            let mut long = valid.clone();
            long.push(Bytes32::from(0u64));
            for wrong in [&valid[..length - 1], &long[..]] {
                assert!(
                    matches!(
                        ENC.require_canonical(circuit, wrong),
                        Err(CryptoError::InputCount { expected, actual })
                            if expected == length && actual == wrong.len()
                    ),
                    "{circuit:?} with {} inputs",
                    wrong.len()
                );
            }
            assert!(
                PublicInputEncoding::Bn254FieldV1
                    .require_canonical(circuit, &valid)
                    .is_err()
            );

            for &i in addresses {
                let mut bad = valid.clone();
                let mut word = address;
                word[11] = 1;
                bad[i] = Bytes32::from(word);
                assert!(
                    ENC.require_canonical(circuit, &bad).is_err(),
                    "{circuit:?} {i}"
                );
            }
            for &i in u64s {
                let mut bad = valid.clone();
                bad[i] = Bytes32::from(wide_u64);
                assert!(
                    ENC.require_canonical(circuit, &bad).is_err(),
                    "{circuit:?} {i}"
                );
            }
        }
        assert_eq!(gated_withdraw::ADDRESS_INPUTS, &[1, 3]);
        assert_eq!(deposit::U64_INPUTS, &[2, 6, 7, 11]);
        assert_eq!(transfer::U64_INPUTS, &[7, 8, 12]);
    }

    #[test]
    fn require_canonical_accepts_values_below_the_modulus() {
        let inputs = [Bytes32::from([0u8; 32]), Bytes32::from([1u8; 32])];
        assert!(
            PublicInputEncoding::Bn254FieldV1
                .require_canonical(Circuit::Deposit, &inputs)
                .is_ok()
        );
    }
}
