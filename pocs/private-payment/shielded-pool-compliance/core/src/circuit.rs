//! Each circuit's `main` arguments by parameter name, built from a witness. The same
//! map serializes to `Prover.toml` for nargo and is the input map noir_js takes.

use ark_bn254::Fr;
use serde_json::{
    Map,
    Value,
};

use crate::{
    domain::witness::{
        AttestationWitness,
        BlockedWithdrawWitness,
        ComplianceWitness,
        DepositWitness,
        TransferWitness,
        WithdrawWitness,
    },
    ports::{
        merkle::{
            MerklePath,
            Side,
        },
        prover::ProofRequest,
    },
    types::{
        Address,
        Bytes32,
    },
};

const COMMITMENT_DEPTH: usize = crate::MAX_COMMITMENT_TREE_DEPTH as usize;
const ATTESTATION_DEPTH: usize = crate::MAX_ATTESTATION_TREE_DEPTH as usize;
const REVOCATION_DEPTH: usize = crate::ATTESTER_TREE_DEPTH as usize;

fn field_hex(bytes: Bytes32) -> String {
    format!("0x{}", hex::encode(bytes.as_ref()))
}

fn address_field_hex(address: Address) -> String {
    field_hex(Bytes32::from(Fr::from(address)))
}

fn u64_str(v: u64) -> String {
    v.to_string()
}

struct PaddedPath {
    length: usize,
    indices: Vec<bool>,
    siblings_hex: Vec<String>,
}

/// Pads a variable-length `MerklePath` to `depth` with zero siblings and `false`
/// indices, recording the real step count separately. `PathStep.side == Side::Right`
/// becomes `true`, matching the vendored Noir `binary_merkle_root` convention.
fn pad_path(path: &MerklePath, depth: usize) -> PaddedPath {
    let steps = path.steps();
    assert!(
        steps.len() <= depth,
        "merkle path has {} steps, exceeds circuit depth {depth}",
        steps.len()
    );
    let mut indices = Vec::with_capacity(depth);
    let mut siblings_hex = Vec::with_capacity(depth);
    for step in steps {
        indices.push(step.side == Side::Right);
        siblings_hex.push(field_hex(step.sibling));
    }
    let zero = field_hex(Bytes32::from([0u8; 32]));
    while indices.len() < depth {
        indices.push(false);
        siblings_hex.push(zero.clone());
    }
    PaddedPath {
        length: steps.len(),
        indices,
        siblings_hex,
    }
}

fn merkle_path_values(pad: &PaddedPath) -> (Value, Value) {
    let indices = Value::Array(pad.indices.iter().map(|b| Value::Bool(*b)).collect());
    let path = Value::Array(
        pad.siblings_hex
            .iter()
            .cloned()
            .map(Value::String)
            .collect(),
    );
    (indices, path)
}

fn attestation_witness_value(witness: &AttestationWitness) -> Value {
    let att = pad_path(&witness.attestation_proof, ATTESTATION_DEPTH);
    let rev = pad_path(&witness.revocation_proof, REVOCATION_DEPTH);
    let (att_indices, att_path) = merkle_path_values(&att);
    let (rev_indices, rev_path) = merkle_path_values(&rev);

    let mut table = Map::new();
    table.insert(
        "attester".into(),
        Value::String(address_field_hex(witness.attester)),
    );
    table.insert(
        "generation".into(),
        Value::String(u64_str(witness.generation.0)),
    );
    table.insert(
        "issued_at".into(),
        Value::String(u64_str(witness.issued_at)),
    );
    table.insert(
        "expires_at".into(),
        Value::String(u64_str(witness.expires_at)),
    );
    table.insert(
        "att_proof_length".into(),
        Value::String(u64_str(att.length as u64)),
    );
    table.insert("att_indices".into(), att_indices);
    table.insert("att_path".into(), att_path);
    table.insert(
        "revoked_at".into(),
        Value::String(u64_str(witness.revoked_at)),
    );
    table.insert("rev_indices".into(), rev_indices);
    table.insert("rev_path".into(), rev_path);
    Value::Object(table)
}

fn prev_state_value(state: crate::domain::witness::PolicyState) -> Value {
    let mut table = Map::new();
    let s: Vec<Value> = state
        .as_ref()
        .iter()
        .map(|v| Value::String(u64_str(*v)))
        .collect();
    table.insert("s".into(), Value::Array(s));
    Value::Object(table)
}

fn insert_compliance(table: &mut Map<String, Value>, c: &ComplianceWitness) {
    table.insert("seq".into(), Value::String(u64_str(c.seq.0)));
    table.insert("epoch_in".into(), Value::String(u64_str(c.epoch_in.0)));
    table.insert("prev".into(), prev_state_value(c.prev));
    table.insert("flags_in".into(), Value::String(u64_str(c.flags_in)));
    table.insert(
        "cp_in".into(),
        Value::Array(
            c.cp_in
                .iter()
                .map(|b| Value::String(field_hex(*b)))
                .collect(),
        ),
    );
    table.insert(
        "amt_in".into(),
        Value::Array(
            c.amt_in
                .iter()
                .map(|v| Value::String(u64_str(*v)))
                .collect(),
        ),
    );
    table.insert("exit_in".into(), Value::String(field_hex(c.exit_in)));
    table.insert("salt_in".into(), Value::String(field_hex(c.salt_in)));
    table.insert("salt_out".into(), Value::String(field_hex(c.salt_out)));

    let cn = pad_path(&c.cn_proof, COMMITMENT_DEPTH);
    let (cn_indices, cn_path) = merkle_path_values(&cn);
    table.insert(
        "cn_proof_length".into(),
        Value::String(u64_str(cn.length as u64)),
    );
    table.insert("cn_indices".into(), cn_indices);
    table.insert("cn_path".into(), cn_path);
}

fn spending_key_hex(key: &crate::domain::keys::SpendingKey) -> String {
    field_hex(Bytes32::from(key.to_bytes()))
}

fn deposit_inputs(w: &DepositWitness) -> Map<String, Value> {
    let mut t = Map::new();
    let f = &w.public;
    t.insert("commitment".into(), Value::String(field_hex(f.commitment)));
    t.insert("token".into(), Value::String(field_hex(f.token)));
    t.insert("amount".into(), Value::String(u64_str(f.amount)));
    t.insert(
        "attestation_root".into(),
        Value::String(field_hex(f.attestation_root)),
    );
    t.insert(
        "velocity_nullifier".into(),
        Value::String(field_hex(f.velocity_nullifier)),
    );
    t.insert(
        "compliance_commitment_out".into(),
        Value::String(field_hex(f.compliance_commitment_out)),
    );
    t.insert("epoch".into(), Value::String(u64_str(f.epoch.0)));
    t.insert(
        "epoch_seconds".into(),
        Value::String(u64_str(f.epoch_seconds)),
    );
    t.insert(
        "policy_source_hash".into(),
        Value::String(field_hex(f.policy_source_hash)),
    );
    t.insert(
        "commitment_root".into(),
        Value::String(field_hex(f.commitment_root)),
    );
    t.insert(
        "attester_revocation_root".into(),
        Value::String(field_hex(f.attester_revocation_root)),
    );
    t.insert(
        "min_accepted_generation".into(),
        Value::String(u64_str(f.min_accepted_generation)),
    );
    t.insert(
        "payload_commitment".into(),
        Value::String(field_hex(f.payload_commitment)),
    );

    t.insert(
        "spending_key".into(),
        Value::String(spending_key_hex(&w.spending_key)),
    );
    t.insert("salt".into(), Value::String(field_hex(w.note_salt)));
    t.insert(
        "attestation_witness".into(),
        attestation_witness_value(&w.attestation),
    );
    insert_compliance(&mut t, &w.compliance);

    t
}

fn transfer_inputs(w: &TransferWitness) -> Map<String, Value> {
    let mut t = Map::new();
    let f = &w.public;
    t.insert(
        "nullifier_0".into(),
        Value::String(field_hex(f.nullifier_0)),
    );
    t.insert(
        "nullifier_1".into(),
        Value::String(field_hex(f.nullifier_1)),
    );
    t.insert(
        "commitment_out_0".into(),
        Value::String(field_hex(f.commitment_out_0)),
    );
    t.insert(
        "commitment_out_1".into(),
        Value::String(field_hex(f.commitment_out_1)),
    );
    t.insert(
        "commitment_root".into(),
        Value::String(field_hex(f.commitment_root)),
    );
    t.insert(
        "velocity_nullifier".into(),
        Value::String(field_hex(f.velocity_nullifier)),
    );
    t.insert(
        "compliance_commitment_out".into(),
        Value::String(field_hex(f.compliance_commitment_out)),
    );
    t.insert("epoch".into(), Value::String(u64_str(f.epoch.0)));
    t.insert(
        "epoch_seconds".into(),
        Value::String(u64_str(f.epoch_seconds)),
    );
    t.insert(
        "policy_source_hash".into(),
        Value::String(field_hex(f.policy_source_hash)),
    );
    t.insert(
        "attestation_root".into(),
        Value::String(field_hex(f.attestation_root)),
    );
    t.insert(
        "attester_revocation_root".into(),
        Value::String(field_hex(f.attester_revocation_root)),
    );
    t.insert(
        "min_accepted_generation".into(),
        Value::String(u64_str(f.min_accepted_generation)),
    );
    t.insert(
        "payload_commitment".into(),
        Value::String(field_hex(f.payload_commitment)),
    );

    t.insert(
        "spending_key".into(),
        Value::String(spending_key_hex(&w.spending_key)),
    );

    let token_hex = address_field_hex(w.token);
    t.insert("token_in_0".into(), Value::String(token_hex.clone()));
    t.insert(
        "amount_in_0".into(),
        Value::String(u64_str(w.inputs[0].amount)),
    );
    t.insert(
        "salt_in_0".into(),
        Value::String(field_hex(w.inputs[0].salt)),
    );
    t.insert("token_in_1".into(), Value::String(token_hex.clone()));
    t.insert(
        "amount_in_1".into(),
        Value::String(u64_str(w.inputs[1].amount)),
    );
    t.insert(
        "salt_in_1".into(),
        Value::String(field_hex(w.inputs[1].salt)),
    );
    t.insert("token_out_0".into(), Value::String(token_hex.clone()));
    t.insert(
        "amount_out_0".into(),
        Value::String(u64_str(w.outputs[0].amount)),
    );
    t.insert(
        "owner_out_0".into(),
        Value::String(field_hex(w.outputs[0].owner.as_bytes32())),
    );
    t.insert(
        "salt_out_0".into(),
        Value::String(field_hex(w.outputs[0].salt)),
    );
    t.insert("token_out_1".into(), Value::String(token_hex));
    t.insert(
        "amount_out_1".into(),
        Value::String(u64_str(w.outputs[1].amount)),
    );
    t.insert(
        "owner_out_1".into(),
        Value::String(field_hex(w.outputs[1].owner.as_bytes32())),
    );
    t.insert(
        "salt_out_1".into(),
        Value::String(field_hex(w.outputs[1].salt)),
    );

    let pad0 = pad_path(&w.inputs[0].proof, COMMITMENT_DEPTH);
    let pad1 = pad_path(&w.inputs[1].proof, COMMITMENT_DEPTH);
    t.insert(
        "proof_length_0".into(),
        Value::String(u64_str(pad0.length as u64)),
    );
    t.insert(
        "proof_length_1".into(),
        Value::String(u64_str(pad1.length as u64)),
    );
    let (indices_0, path_0) = merkle_path_values(&pad0);
    let (indices_1, path_1) = merkle_path_values(&pad1);
    t.insert("path_0".into(), path_0);
    t.insert("indices_0".into(), indices_0);
    t.insert("path_1".into(), path_1);
    t.insert("indices_1".into(), indices_1);

    t.insert(
        "subject_attestation".into(),
        attestation_witness_value(&w.subject_attestation),
    );
    t.insert(
        "out0_attestation".into(),
        attestation_witness_value(&w.output_attestations[0]),
    );
    t.insert(
        "out1_attestation".into(),
        attestation_witness_value(&w.output_attestations[1]),
    );

    insert_compliance(&mut t, &w.compliance);

    t
}

fn withdraw_inputs(w: &WithdrawWitness) -> Map<String, Value> {
    let mut t = Map::new();
    let f = &w.public;
    t.insert("nullifier".into(), Value::String(field_hex(f.nullifier)));
    t.insert("token".into(), Value::String(field_hex(f.token)));
    t.insert("amount".into(), Value::String(u64_str(f.amount)));
    t.insert("recipient".into(), Value::String(field_hex(f.recipient)));
    t.insert(
        "commitment_root".into(),
        Value::String(field_hex(f.commitment_root)),
    );
    t.insert(
        "velocity_nullifier".into(),
        Value::String(field_hex(f.velocity_nullifier)),
    );
    t.insert(
        "compliance_commitment_out".into(),
        Value::String(field_hex(f.compliance_commitment_out)),
    );
    t.insert("epoch".into(), Value::String(u64_str(f.epoch.0)));
    t.insert(
        "epoch_seconds".into(),
        Value::String(u64_str(f.epoch_seconds)),
    );
    t.insert(
        "policy_source_hash".into(),
        Value::String(field_hex(f.policy_source_hash)),
    );
    t.insert(
        "attestation_root".into(),
        Value::String(field_hex(f.attestation_root)),
    );
    t.insert(
        "attester_revocation_root".into(),
        Value::String(field_hex(f.attester_revocation_root)),
    );
    t.insert(
        "min_accepted_generation".into(),
        Value::String(u64_str(f.min_accepted_generation)),
    );
    t.insert(
        "payload_commitment".into(),
        Value::String(field_hex(f.payload_commitment)),
    );

    t.insert(
        "spending_key".into(),
        Value::String(spending_key_hex(&w.spending_key)),
    );
    t.insert("salt".into(), Value::String(field_hex(w.note_salt)));

    let pad = pad_path(&w.note_proof, COMMITMENT_DEPTH);
    t.insert(
        "proof_length".into(),
        Value::String(u64_str(pad.length as u64)),
    );
    let (indices, path) = merkle_path_values(&pad);
    t.insert("path".into(), path);
    t.insert("indices".into(), indices);

    t.insert(
        "subject_attestation".into(),
        attestation_witness_value(&w.attestation),
    );
    insert_compliance(&mut t, &w.compliance);

    t
}

fn withdraw_ungated_inputs(w: &BlockedWithdrawWitness) -> Map<String, Value> {
    let mut t = Map::new();
    let f = &w.public;
    t.insert("nullifier".into(), Value::String(field_hex(f.nullifier)));
    t.insert("token".into(), Value::String(field_hex(f.token)));
    // The parent PoC's circuit, untouched: `amount` stays Field-typed here, unlike
    // the gated circuits' u64 `amount`.
    t.insert("amount".into(), Value::String(field_hex(f.amount)));
    t.insert("recipient".into(), Value::String(field_hex(f.recipient)));
    t.insert(
        "commitment_root".into(),
        Value::String(field_hex(f.commitment_root)),
    );

    t.insert(
        "spending_key".into(),
        Value::String(spending_key_hex(&w.spending_key)),
    );
    t.insert("salt".into(), Value::String(field_hex(w.note_salt)));

    let pad = pad_path(&w.note_proof, COMMITMENT_DEPTH);
    t.insert(
        "proof_length".into(),
        Value::String(u64_str(pad.length as u64)),
    );
    let (indices, path) = merkle_path_values(&pad);
    t.insert("path".into(), path);
    t.insert("indices".into(), indices);

    t
}

/// The circuit's `main` arguments by name, as `Prover.toml` and noir_js take them.
pub fn inputs(request: &ProofRequest) -> Map<String, Value> {
    match request {
        ProofRequest::Deposit(w) => deposit_inputs(w),
        ProofRequest::Transfer(w) => transfer_inputs(w),
        ProofRequest::Withdraw(w) => withdraw_inputs(w),
        ProofRequest::WithdrawBlocked(w) => withdraw_ungated_inputs(w),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::merkle::PathStep;

    #[test]
    #[should_panic(expected = "exceeds circuit depth")]
    fn pad_path_panics_when_the_path_exceeds_the_circuit_depth() {
        let steps: Vec<PathStep> = (0..40)
            .map(|_| PathStep {
                sibling: Bytes32::from([0u8; 32]),
                side: Side::Left,
            })
            .collect();
        let _ = pad_path(&MerklePath::new(steps), COMMITMENT_DEPTH);
    }
}
