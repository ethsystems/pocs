//! Each circuit's inputs, rendered from a witness: the one table `nargo
//! execute` reads as `Prover.toml` and the wasm runner hands `noir_js` as JSON.

use ark_bn254::Fr;
use toml::Value;

use crate::{
    domain::{
        feed::FeedSecret,
        grumpkin::Point,
        keys::PublicSpendKey,
        note::{
            LockOpening,
            Note,
        },
        tree::MerkleProof,
        witness::{
            AttestationWitness,
            DepositWitness,
            InputWitness,
            TransferWitness,
            WithdrawWitness,
        },
    },
    error::ProverError,
    ports::prover::ProofRequest,
    types::Bytes32,
};

const COMMITMENT_DEPTH: usize = crate::MAX_COMMITMENT_TREE_DEPTH as usize;
const ATTESTATION_DEPTH: usize = crate::MAX_ATTESTATION_TREE_DEPTH as usize;

fn hex_value(fr: Fr) -> Value {
    Value::String(Bytes32::from(fr).to_string())
}

fn u64_value(v: u64) -> Value {
    Value::String(v.to_string())
}

fn u128_value(v: u128) -> Value {
    Value::String(format!("0x{v:x}"))
}

fn bytes_value(bytes: &[u8]) -> Value {
    Value::Array(
        bytes
            .iter()
            .map(|b| Value::Integer(i64::from(*b)))
            .collect(),
    )
}

fn point_value(p: &Point) -> Value {
    Value::Array(vec![hex_value(p.x), hex_value(p.y)])
}

fn fields_value(fields: &[Fr]) -> Value {
    Value::Array(fields.iter().map(|f| hex_value(*f)).collect())
}

fn table(entries: Vec<(&str, Value)>) -> Value {
    Value::Table(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

/// Every Merkle path in the request fits its circuit's tree depth. A tree that
/// outgrew the circuit is a runtime condition, so it is an error here rather
/// than the assertion in `padded_path`.
fn check_path_lengths(request: &ProofRequest) -> Result<(), ProverError> {
    let check = |path: &MerkleProof, depth: usize| {
        if path.0.len() > depth {
            return Err(ProverError::PathTooLong {
                steps: path.0.len(),
                depth,
            });
        }
        Ok(())
    };
    match request {
        ProofRequest::Deposit(w) => check(&w.attestation.path, ATTESTATION_DEPTH),
        ProofRequest::Transfer(w) => {
            for input in &w.inputs {
                check(&input.path, COMMITMENT_DEPTH)?;
            }
            check(&w.input_attestation.path, ATTESTATION_DEPTH)?;
            for a in &w.output_attestations {
                check(&a.path, ATTESTATION_DEPTH)?;
            }
            Ok(())
        }
        ProofRequest::Withdraw(w) => {
            check(&w.input.path, COMMITMENT_DEPTH)?;
            check(&w.attestation.path, ATTESTATION_DEPTH)
        }
    }
}

/// A proof padded to `depth` with zero siblings and `false` indices, with its
/// real length recorded separately: `(proof_length, indices, path)`. The length
/// is checked by `check_path_lengths` before any rendering.
fn padded_path(proof: &MerkleProof, depth: usize) -> (Value, Value, Value) {
    assert!(
        proof.0.len() <= depth,
        "proof of {} steps exceeds depth {depth}",
        proof.0.len()
    );
    let mut indices = vec![Value::Boolean(false); depth];
    let mut path = vec![hex_value(Fr::from(0u64)); depth];
    for (i, step) in proof.0.iter().enumerate() {
        indices[i] = Value::Boolean(step.is_right);
        path[i] = hex_value(step.sibling);
    }
    (
        u64_value(proof.0.len() as u64),
        Value::Array(indices),
        Value::Array(path),
    )
}

fn spend_key_value(key: &PublicSpendKey) -> Value {
    table(vec![("x", bytes_value(&key.x)), ("y", bytes_value(&key.y))])
}

fn attestation_value(w: &AttestationWitness) -> Value {
    let (length, indices, path) = padded_path(&w.path, ATTESTATION_DEPTH);
    table(vec![
        ("attester", hex_value(Fr::from(w.attester))),
        ("generation", u64_value(w.generation)),
        ("issued_at", u64_value(w.issued_at)),
        ("expires_at", u64_value(w.expires_at)),
        ("proof_length", length),
        ("indices", indices),
        ("path", path),
    ])
}

fn lock_opening_value(o: &LockOpening) -> Value {
    table(vec![
        ("reason", hex_value(Fr::from(o.reason))),
        ("release_after", u64_value(o.release_after)),
        ("claim_party", hex_value(o.claim_party)),
    ])
}

fn input_value(w: &InputWitness) -> Value {
    let (length, indices, path) = padded_path(&w.path, COMMITMENT_DEPTH);
    table(vec![
        ("units", u64_value(w.units)),
        ("salt", hex_value(w.salt)),
        ("lock", hex_value(w.lock)),
        ("lock_opening", lock_opening_value(&w.lock_opening)),
        ("proof_length", length),
        ("indices", indices),
        ("path", path),
    ])
}

fn note_value(n: &Note) -> Value {
    table(vec![
        ("token", hex_value(n.token)),
        ("units", u64_value(n.units)),
        ("owner", hex_value(n.owner)),
        ("salt", hex_value(n.salt)),
        ("lock", hex_value(n.lock)),
    ])
}

fn feed_secret_value(s: &FeedSecret) -> Value {
    let (lo, hi) = s.limbs();
    table(vec![("lo", u128_value(lo)), ("hi", u128_value(hi))])
}

fn deposit_table(w: &DepositWitness) -> Value {
    table(vec![
        ("commitment", hex_value(w.commitment)),
        ("token", hex_value(Fr::from(w.token))),
        ("units", u64_value(w.units)),
        ("funding_address", hex_value(Fr::from(w.funding_address))),
        ("attestation_root", hex_value(w.attestation_root)),
        (
            "min_accepted_generation",
            u64_value(w.min_accepted_generation),
        ),
        ("epoch", u64_value(w.epoch)),
        ("chain_id", hex_value(Fr::from(w.chain_id))),
        ("pool", hex_value(Fr::from(w.pool))),
        ("expiry", u64_value(w.expiry)),
        ("register_key", point_value(&w.register_key)),
        ("feed_r", point_value(&w.feed_r)),
        ("feed_ct", fields_value(&w.feed_ct)),
        ("payload_commitment", hex_value(w.payload_commitment)),
        ("owner_key", spend_key_value(&w.owner_key)),
        ("nk", hex_value(w.nk)),
        ("signature", bytes_value(&w.signature)),
        ("salt", hex_value(w.salt)),
        ("attestation_witness", attestation_value(&w.attestation)),
        ("feed_secret", feed_secret_value(&w.feed_secret)),
    ])
}

fn transfer_table(w: &TransferWitness) -> Value {
    table(vec![
        ("nullifier_0", hex_value(w.nullifiers[0])),
        ("nullifier_1", hex_value(w.nullifiers[1])),
        ("commitment_out_0", hex_value(w.commitments_out[0])),
        ("commitment_out_1", hex_value(w.commitments_out[1])),
        ("commitment_root", hex_value(w.commitment_root)),
        ("attestation_root", hex_value(w.attestation_root)),
        (
            "min_accepted_generation",
            u64_value(w.min_accepted_generation),
        ),
        ("epoch", u64_value(w.epoch)),
        ("chain_id", hex_value(Fr::from(w.chain_id))),
        ("pool", hex_value(Fr::from(w.pool))),
        ("expiry", u64_value(w.expiry)),
        ("claim_key_hash", hex_value(w.claim_key_hash)),
        ("register_key", point_value(&w.register_key)),
        ("feed_r", point_value(&w.feed_r)),
        ("feed_ct", fields_value(&w.feed_ct)),
        ("payload_commitment", hex_value(w.payload_commitment)),
        ("claim", Value::Boolean(w.claim)),
        ("token", hex_value(Fr::from(w.token))),
        ("owner_key", spend_key_value(&w.owner_key)),
        ("nk", hex_value(w.nk)),
        ("claim_key", spend_key_value(&w.claim_key)),
        ("signature", bytes_value(&w.signature)),
        (
            "inputs",
            Value::Array(w.inputs.iter().map(input_value).collect()),
        ),
        (
            "outputs",
            Value::Array(w.outputs.iter().map(note_value).collect()),
        ),
        (
            "output_locks",
            Value::Array(w.output_locks.iter().map(lock_opening_value).collect()),
        ),
        ("input_attestation", attestation_value(&w.input_attestation)),
        (
            "output_attestations",
            Value::Array(
                w.output_attestations
                    .iter()
                    .map(attestation_value)
                    .collect(),
            ),
        ),
        ("feed_secret", feed_secret_value(&w.feed_secret)),
    ])
}

fn withdraw_table(w: &WithdrawWitness) -> Value {
    table(vec![
        ("nullifier", hex_value(w.nullifier)),
        ("token", hex_value(Fr::from(w.token))),
        ("units", u64_value(w.units)),
        ("recipient", hex_value(Fr::from(w.recipient))),
        ("commitment_root", hex_value(w.commitment_root)),
        ("attestation_root", hex_value(w.attestation_root)),
        (
            "min_accepted_generation",
            u64_value(w.min_accepted_generation),
        ),
        ("epoch", u64_value(w.epoch)),
        ("chain_id", hex_value(Fr::from(w.chain_id))),
        ("pool", hex_value(Fr::from(w.pool))),
        ("expiry", u64_value(w.expiry)),
        ("owner_key", spend_key_value(&w.owner_key)),
        ("nk", hex_value(w.nk)),
        ("signature", bytes_value(&w.signature)),
        ("input", input_value(&w.input)),
        ("attestation_witness", attestation_value(&w.attestation)),
    ])
}

/// The circuit's inputs, a table whose every key is a parameter name of the
/// circuit's `main`: `nargo execute` takes it as `Prover.toml`, `noir_js` as
/// JSON. Fails if a Merkle path outgrew its circuit's tree depth.
pub fn inputs(request: &ProofRequest) -> Result<Value, ProverError> {
    check_path_lengths(request)?;
    Ok(match request {
        ProofRequest::Deposit(w) => deposit_table(w),
        ProofRequest::Transfer(w) => transfer_table(w),
        ProofRequest::Withdraw(w) => withdraw_table(w),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_path_records_the_real_length() {
        let proof = MerkleProof(vec![crate::domain::tree::Step {
            sibling: Fr::from(5u64),
            is_right: true,
        }]);
        let (length, indices, path) = padded_path(&proof, 4);
        assert_eq!(length, Value::String("1".into()));
        assert_eq!(indices.as_array().unwrap().len(), 4);
        assert_eq!(indices.as_array().unwrap()[0], Value::Boolean(true));
        assert_eq!(path.as_array().unwrap().len(), 4);
    }
}
