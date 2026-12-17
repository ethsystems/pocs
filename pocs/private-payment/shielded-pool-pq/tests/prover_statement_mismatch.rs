//! `BiniusProver::prove` refuses a request whose public inputs are not the statement its witness
//! gives, with `Error::StatementMismatch` naming the first such input, before any proving.

use pq_gated_circuit::{
    Input,
    MAX_DEPTH,
    ungated,
};
use shielded_pool_compliance_core::{
    domain::{
        keys::SpendingKey,
        public_inputs::ungated_withdraw::Fields,
        witness::BlockedWithdrawWitness,
    },
    error::ProverError,
    hash::HashScheme,
    policy::PolicyVersion,
    ports::{
        merkle::MerklePath,
        prover::{
            Circuit,
            ProofRequest,
            Prover,
        },
    },
    types::{
        Address,
        Bytes32,
    },
};
use shielded_pool_pq::{
    BiniusProver,
    Error,
};

const KEY: [u8; 32] = [3; 32];
const SALT: [u8; 32] = [4; 32];
const AMOUNT: u64 = 500;

/// The ungated withdraw's statement for a note opened at the root of a one-leaf tree.
fn statement() -> [Bytes32; 5] {
    ungated::Witness {
        spending_key: Bytes32::from(KEY),
        token: Address::from([0x11; 20]),
        recipient: Address::from([0x22; 20]),
        note: Input {
            amount: AMOUNT,
            salt: Bytes32::from(SALT),
            proof_length: 0,
            index_bits: 0,
            path: [Bytes32::from([0; 32]); MAX_DEPTH],
        },
    }
    .statement()
    .0
}

fn request(inputs: [Bytes32; 5]) -> ProofRequest {
    let [nullifier, token, amount, recipient, commitment_root] = inputs;
    ProofRequest::WithdrawBlocked(Box::new(BlockedWithdrawWitness {
        public: Fields {
            nullifier,
            token,
            amount,
            recipient,
            commitment_root,
        },
        spending_key: SpendingKey::from_bytes(HashScheme::KeccakPqspV1, KEY)
            .expect("a key"),
        note_salt: Bytes32::from(SALT),
        note_proof: MerklePath::new(Vec::new()),
    }))
}

fn mismatch_at(inputs: [Bytes32; 5]) -> usize {
    let prover = BiniusProver::committed(PolicyVersion::V1);
    let ProverError::Backend(error) =
        prover.prove(&request(inputs)).expect_err("refused")
    else {
        panic!("not a backend error");
    };
    match error.downcast_ref::<Error>() {
        Some(&Error::StatementMismatch {
            circuit: Circuit::WithdrawBlocked,
            index,
        }) => index,
        _ => panic!("not a statement mismatch: {error}"),
    }
}

#[test]
fn prove_refuses_inputs_other_than_the_witness_statement() {
    let honest = statement();
    shielded_pool_pq::witness::check(&request(honest)).expect("the control assigns");
    for (index, change) in [(0, 31), (1, 0), (4, 0)] {
        let mut inputs = honest;
        let mut word: [u8; 32] = inputs[index].into();
        word[change] ^= 1;
        inputs[index] = Bytes32::from(word);
        assert_eq!(mismatch_at(inputs), index, "input {index}, byte {change}");
    }
}
