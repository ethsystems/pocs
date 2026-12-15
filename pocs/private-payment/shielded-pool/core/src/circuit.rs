//! The inputs of the three Noir circuits by parameter name, built from a witness. The
//! same values serialize to `Prover.toml` for nargo and to an input map for noir_js.

use alloy_primitives::{
    Address,
    B256,
    Bytes,
    U256,
};
use serde::Serialize;

use crate::domain::{
    merkle::{
        MAX_ATTESTATION_TREE_DEPTH,
        MAX_COMMITMENT_TREE_DEPTH,
    },
    witness::{
        DepositWitness,
        TransferWitness,
        WithdrawWitness,
    },
};

/// A witness for one of the circuits.
#[derive(Debug, Clone)]
pub enum Witness {
    Deposit(DepositWitness),
    Transfer(TransferWitness),
    Withdraw(WithdrawWitness),
}

impl Witness {
    /// The circuit's package name under `circuits/`.
    pub fn circuit(&self) -> &'static str {
        match self {
            Self::Deposit(_) => "deposit",
            Self::Transfer(_) => "transfer",
            Self::Withdraw(_) => "withdraw",
        }
    }

    /// The circuit's inputs by parameter name.
    pub fn inputs(&self) -> ProverInput {
        match self {
            Self::Deposit(w) => ProverInput::Deposit(w.into()),
            Self::Transfer(w) => ProverInput::Transfer(w.into()),
            Self::Withdraw(w) => ProverInput::Withdraw(w.into()),
        }
    }

    /// The public inputs a proof of this witness carries, in circuit order.
    pub fn public_inputs(&self) -> Vec<B256> {
        match self {
            Self::Deposit(w) => w.proof(Bytes::new()).public_inputs_as_array().to_vec(),
            Self::Transfer(w) => w.proof(Bytes::new()).public_inputs_as_array().to_vec(),
            Self::Withdraw(w) => w.proof(Bytes::new()).public_inputs_as_array().to_vec(),
        }
    }
}

/// One circuit's inputs; serializes as the inner struct.
#[derive(Serialize)]
#[serde(untagged)]
pub enum ProverInput {
    Deposit(DepositProverInput),
    Transfer(TransferProverInput),
    Withdraw(WithdrawProverInput),
}

/// Format a B256 as a hex string for Noir.
fn format_field(value: &B256) -> String {
    format!("{}", value)
}

/// Format an Address as a hex field for Noir (left-padded to 32 bytes).
fn format_field_from_address(addr: &Address) -> String {
    let b256 = B256::left_padding_from(addr.as_slice());
    format_field(&b256)
}

/// Format a U256 as a decimal string for Noir.
fn format_u256(value: &U256) -> String {
    value.to_string()
}

/// Pad a B256 path to `max_depth` and convert each element to a hex string.
fn pad_field_array(path: &[B256], max_depth: usize) -> Vec<String> {
    let mut padded = path.to_vec();
    padded.resize(max_depth, B256::ZERO);
    padded.iter().map(|v| format_field(v)).collect()
}

/// Pad an index array to `max_depth`.
fn pad_index_array(indices: &[u8], max_depth: usize) -> Vec<u8> {
    let mut padded = indices.to_vec();
    padded.resize(max_depth, 0);
    padded
}

#[derive(Serialize)]
pub struct DepositProverInput {
    commitment: String,
    token: String,
    amount: String,
    funding_address: String,
    attestation_root: String,
    payload_hash: String,
    spending_key: String,
    salt: String,
    attester: String,
    issued_at: u64,
    expires_at: u64,
    attestation_proof_length: usize,
    attestation_path: Vec<String>,
    attestation_indices: Vec<u8>,
}

impl From<&DepositWitness> for DepositProverInput {
    fn from(w: &DepositWitness) -> Self {
        Self {
            commitment: format_field(&w.commitment),
            token: format_field_from_address(&w.token),
            amount: format_u256(&w.amount),
            funding_address: format_field_from_address(&w.funding_address),
            attestation_root: format_field(&w.attestation_root),
            payload_hash: format_field(&w.payload_hash),
            spending_key: format_field(&w.spending_key.0),
            salt: format_field(&w.salt),
            attester: format_field_from_address(&w.attester),
            issued_at: w.issued_at,
            expires_at: w.expires_at,
            attestation_proof_length: w.attestation_proof.proof_length,
            attestation_path: pad_field_array(
                &w.attestation_proof.path,
                MAX_ATTESTATION_TREE_DEPTH,
            ),
            attestation_indices: pad_index_array(
                &w.attestation_proof.indices,
                MAX_ATTESTATION_TREE_DEPTH,
            ),
        }
    }
}

#[derive(Serialize)]
pub struct TransferProverInput {
    nullifier_0: String,
    nullifier_1: String,
    commitment_out_0: String,
    commitment_out_1: String,
    commitment_root: String,
    payload_hash: String,
    spending_key: String,
    token_in_0: String,
    amount_in_0: String,
    salt_in_0: String,
    token_in_1: String,
    amount_in_1: String,
    salt_in_1: String,
    token_out_0: String,
    amount_out_0: String,
    owner_out_0: String,
    salt_out_0: String,
    token_out_1: String,
    amount_out_1: String,
    owner_out_1: String,
    salt_out_1: String,
    proof_length_0: usize,
    path_0: Vec<String>,
    indices_0: Vec<u8>,
    proof_length_1: usize,
    path_1: Vec<String>,
    indices_1: Vec<u8>,
}

impl From<&TransferWitness> for TransferProverInput {
    fn from(w: &TransferWitness) -> Self {
        Self {
            nullifier_0: format_field(&w.nullifiers[0]),
            nullifier_1: format_field(&w.nullifiers[1]),
            commitment_out_0: format_field(&w.output_commitments[0]),
            commitment_out_1: format_field(&w.output_commitments[1]),
            commitment_root: format_field(&w.commitment_root),
            payload_hash: format_field(&w.payload_hash),
            spending_key: format_field(&w.spending_key.0),
            token_in_0: format_field_from_address(&w.input_notes[0].token),
            amount_in_0: format_u256(&w.input_notes[0].amount),
            salt_in_0: format_field(&w.input_notes[0].salt),
            token_in_1: format_field_from_address(&w.input_notes[1].token),
            amount_in_1: format_u256(&w.input_notes[1].amount),
            salt_in_1: format_field(&w.input_notes[1].salt),
            token_out_0: format_field_from_address(&w.output_notes[0].token),
            amount_out_0: format_u256(&w.output_notes[0].amount),
            owner_out_0: format_field(&w.output_notes[0].owner_pubkey.0),
            salt_out_0: format_field(&w.output_notes[0].salt),
            token_out_1: format_field_from_address(&w.output_notes[1].token),
            amount_out_1: format_u256(&w.output_notes[1].amount),
            owner_out_1: format_field(&w.output_notes[1].owner_pubkey.0),
            salt_out_1: format_field(&w.output_notes[1].salt),
            proof_length_0: w.input_proofs[0].proof_length,
            path_0: pad_field_array(&w.input_proofs[0].path, MAX_COMMITMENT_TREE_DEPTH),
            indices_0: pad_index_array(
                &w.input_proofs[0].indices,
                MAX_COMMITMENT_TREE_DEPTH,
            ),
            proof_length_1: w.input_proofs[1].proof_length,
            path_1: pad_field_array(&w.input_proofs[1].path, MAX_COMMITMENT_TREE_DEPTH),
            indices_1: pad_index_array(
                &w.input_proofs[1].indices,
                MAX_COMMITMENT_TREE_DEPTH,
            ),
        }
    }
}

#[derive(Serialize)]
pub struct WithdrawProverInput {
    nullifier: String,
    token: String,
    amount: String,
    recipient: String,
    commitment_root: String,
    spending_key: String,
    salt: String,
    proof_length: usize,
    path: Vec<String>,
    indices: Vec<u8>,
}

impl From<&WithdrawWitness> for WithdrawProverInput {
    fn from(w: &WithdrawWitness) -> Self {
        Self {
            nullifier: format_field(&w.nullifier),
            token: format_field_from_address(&w.token),
            amount: format_u256(&w.amount),
            recipient: format_field_from_address(&w.recipient),
            commitment_root: format_field(&w.commitment_root),
            spending_key: format_field(&w.spending_key.0),
            salt: format_field(&w.note.salt),
            proof_length: w.commitment_proof.proof_length,
            path: pad_field_array(&w.commitment_proof.path, MAX_COMMITMENT_TREE_DEPTH),
            indices: pad_index_array(
                &w.commitment_proof.indices,
                MAX_COMMITMENT_TREE_DEPTH,
            ),
        }
    }
}
