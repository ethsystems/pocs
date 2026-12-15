//! The transfer circuit's witness, public inputs and proof, and its inputs by parameter
//! name, which serialize to `Prover.toml` for nargo and to an input map for noir_js.

use alloy_primitives::{
    B256,
    Bytes,
};
use serde::Serialize;

/// Public inputs for the unified transfer circuit (9 fields).
///
/// These are the values that the on-chain verifier checks against the proof.
/// The same structure is used for lock, claim, refund, and standard transfer —
/// mode discrimination happens via the `timeout` + `pk_stealth` + `h_swap` values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferPublicInputs {
    /// Nullifier of the spent input note
    pub nullifier: B256,
    /// Merkle root for input note inclusion
    pub root: B256,
    /// Commitment of the newly created output note
    pub new_commitment: B256,
    /// Lock: output timeout. Claim/Refund: input timeout. Transfer: 0.
    pub timeout: B256,
    /// Lock: stealth x-coord. Claim: in_owner. Refund/Transfer: 0.
    pub pk_stealth: B256,
    /// Lock: binding commitment for swap_id. Others: 0.
    pub h_swap: B256,
    /// Lock: binding commitment for ephemeral key. Others: 0.
    pub h_r: B256,
    /// Lock: binding commitment for counterparty meta key. Others: 0.
    pub h_meta: B256,
    /// Lock: binding commitment for encrypted salt. Others: 0.
    pub h_enc: B256,
}

/// A proof for the unified transfer circuit
#[derive(Debug, Clone)]
pub struct TransferProof {
    /// Serialized proof in Barretenberg format
    pub proof: Bytes,
    /// Public inputs extracted from the witness
    pub public_inputs: TransferPublicInputs,
}

impl TransferProof {
    /// Create a new `TransferProof` from raw proof bytes and the public inputs.
    pub fn new(proof: Bytes, public_inputs: TransferPublicInputs) -> Self {
        Self {
            proof,
            public_inputs,
        }
    }
}

/// Full witness for the unified transfer circuit (public + private inputs).
///
/// Used by the `Prover` to generate a ZK proof.
#[derive(Debug, Clone)]
pub struct TransferWitness {
    // ── Public inputs (9) ──
    pub nullifier: B256,
    pub root: B256,
    pub new_commitment: B256,
    pub timeout: B256,
    pub pk_stealth: B256,
    pub h_swap: B256,
    pub h_r: B256,
    pub h_meta: B256,
    pub h_enc: B256,

    // ── Private: input note ──
    pub sk_lo: B256,
    pub sk_hi: B256,
    pub in_chain_id: B256,
    pub in_value: u64,
    pub in_asset_id: B256,
    pub in_owner: B256,
    pub in_fallback_owner: B256,
    pub in_timeout: B256,
    pub in_salt: B256,
    pub proof_length: u32,
    pub path_elements: Vec<B256>,
    pub path_indices: Vec<u8>,

    // ── Private: output note ──
    pub out_chain_id: B256,
    pub out_value: u64,
    pub out_asset_id: B256,
    pub out_owner: B256,
    pub out_fallback_owner: B256,
    pub out_timeout: B256,
    pub out_salt: B256,

    // ── Private: lock-mode extras (zeroed in spend mode) ──
    pub swap_id: B256,
    pub r_lo: B256,
    pub r_hi: B256,
    pub pk_meta_x: B256,
    pub pk_meta_y: B256,
    pub encrypted_salt: B256,
}

/// Circuit's MAX_DEPTH (must match `circuits/transfer/src/main.nr`).
pub const CIRCUIT_MAX_DEPTH: usize = 20;

/// Format a B256 as a hex string for Noir (`0x…`).
fn format_field(value: &B256) -> String {
    format!("{}", value)
}

/// Pad a B256 path to `max_depth` and convert each element to a hex string.
fn pad_field_array(path: &[B256], max_depth: usize) -> Vec<String> {
    let mut padded = path.to_vec();
    padded.resize(max_depth, B256::ZERO);
    padded.iter().map(format_field).collect()
}

/// Pad an index array to `max_depth`.
fn pad_index_array(indices: &[u8], max_depth: usize) -> Vec<u8> {
    let mut padded = indices.to_vec();
    padded.resize(max_depth, 0);
    padded
}

/// TOML-serializable input for the unified transfer circuit.
///
/// Field names **must** match the Noir circuit parameter names exactly.
#[derive(Serialize)]
pub struct ProverInput {
    // -- Public inputs (9) --
    nullifier: String,
    root: String,
    new_commitment: String,
    timeout: String,
    pk_stealth: String,
    h_swap: String,
    #[serde(rename = "h_R")]
    h_r: String,
    h_meta: String,
    h_enc: String,

    // -- Private: input note --
    sk_lo: String,
    sk_hi: String,
    in_chain_id: String,
    in_value: u64,
    in_asset_id: String,
    in_owner: String,
    in_fallback_owner: String,
    in_timeout: String,
    in_salt: String,
    proof_length: u32,
    path_elements: Vec<String>,
    path_indices: Vec<u8>,

    // -- Private: output note --
    out_chain_id: String,
    out_value: u64,
    out_asset_id: String,
    out_owner: String,
    out_fallback_owner: String,
    out_timeout: String,
    out_salt: String,

    // -- Private: lock-mode extras --
    swap_id: String,
    r_lo: String,
    r_hi: String,
    pk_meta_x: String,
    pk_meta_y: String,
    encrypted_salt: String,
}

impl From<&TransferWitness> for ProverInput {
    fn from(w: &TransferWitness) -> Self {
        Self {
            // Public
            nullifier: format_field(&w.nullifier),
            root: format_field(&w.root),
            new_commitment: format_field(&w.new_commitment),
            timeout: format_field(&w.timeout),
            pk_stealth: format_field(&w.pk_stealth),
            h_swap: format_field(&w.h_swap),
            h_r: format_field(&w.h_r),
            h_meta: format_field(&w.h_meta),
            h_enc: format_field(&w.h_enc),
            // Private: input note
            sk_lo: format_field(&w.sk_lo),
            sk_hi: format_field(&w.sk_hi),
            in_chain_id: format_field(&w.in_chain_id),
            in_value: w.in_value,
            in_asset_id: format_field(&w.in_asset_id),
            in_owner: format_field(&w.in_owner),
            in_fallback_owner: format_field(&w.in_fallback_owner),
            in_timeout: format_field(&w.in_timeout),
            in_salt: format_field(&w.in_salt),
            proof_length: w.proof_length,
            path_elements: pad_field_array(&w.path_elements, CIRCUIT_MAX_DEPTH),
            path_indices: pad_index_array(&w.path_indices, CIRCUIT_MAX_DEPTH),
            // Private: output note
            out_chain_id: format_field(&w.out_chain_id),
            out_value: w.out_value,
            out_asset_id: format_field(&w.out_asset_id),
            out_owner: format_field(&w.out_owner),
            out_fallback_owner: format_field(&w.out_fallback_owner),
            out_timeout: format_field(&w.out_timeout),
            out_salt: format_field(&w.out_salt),
            // Private: lock extras
            swap_id: format_field(&w.swap_id),
            r_lo: format_field(&w.r_lo),
            r_hi: format_field(&w.r_hi),
            pk_meta_x: format_field(&w.pk_meta_x),
            pk_meta_y: format_field(&w.pk_meta_y),
            encrypted_salt: format_field(&w.encrypted_salt),
        }
    }
}

impl TransferWitness {
    /// The public inputs a proof of this witness carries.
    pub fn public_inputs(&self) -> TransferPublicInputs {
        TransferPublicInputs {
            nullifier: self.nullifier,
            root: self.root,
            new_commitment: self.new_commitment,
            timeout: self.timeout,
            pk_stealth: self.pk_stealth,
            h_swap: self.h_swap,
            h_r: self.h_r,
            h_meta: self.h_meta,
            h_enc: self.h_enc,
        }
    }
}

impl TransferPublicInputs {
    /// The words in circuit order, as the verifier takes them.
    pub fn words(&self) -> [B256; 9] {
        [
            self.nullifier,
            self.root,
            self.new_commitment,
            self.timeout,
            self.pk_stealth,
            self.h_swap,
            self.h_r,
            self.h_meta,
            self.h_enc,
        ]
    }
}
