//! SPC's witness records (`domain::witness`) as the witnesses of `pq-gated-circuit`, and the
//! value vector each circuit build assigns from them.
//!
//! The circuit computes its statement from the witness; that statement must be SPC's public
//! inputs byte for byte, or the proof would be for other inputs than the ones the pool checks. A
//! mismatch is reported before the minutes of proving start.

use binius_core::constraint_system::{
    ConstraintSystem,
    ValueVec,
};
use binius_frontend::PopulateError;
use pq_gated_circuit::{
    ATT_DEPTH,
    Attestation,
    Compliance,
    Input,
    MAX_DEPTH,
    Output,
    Policy,
    Public,
    REV_DEPTH,
    Statement,
    V1,
    V2,
    deposit,
    reference::Opening,
    ungated,
    withdraw,
};
use shielded_pool_compliance_core::{
    domain::witness::{
        AttestationWitness,
        ComplianceWitness,
        TransferWitness,
    },
    policy::PolicyVersion,
    ports::{
        merkle::{
            MerklePath,
            Side,
        },
        prover::{
            Circuit,
            ProofRequest,
        },
    },
    types::{
        Address,
        Bytes32,
        Epoch,
    },
};

use crate::{
    Error,
    TreeKind,
};

/// `P[0..12]` of an `Address` input and `P[0..24]` of a `U64` input are zero (SPEC.md Public
/// inputs); the circuit reads the rest.
const ADDRESS_OFFSET: usize = 12;
const U64_OFFSET: usize = 24;

/// One circuit build's constraint system with the assigned values of one request.
pub struct Assigned {
    pub constraint_system: ConstraintSystem,
    pub values: ValueVec,
    /// The statement words the proof is for: word `4i + j` is `u64_le(P_i[8j..8j+8])`.
    pub inout: Vec<u64>,
}

/// The 20 address bytes of an `Address` input; nonzero high bytes are left to the statement
/// check, which then fails.
fn address(word: Bytes32) -> Address {
    <[u8; 20]>::try_from(&word.as_ref()[ADDRESS_OFFSET..])
        .expect("20 bytes")
        .into()
}

fn u64_input(word: Bytes32) -> u64 {
    u64::from_be_bytes(word.as_ref()[U64_OFFSET..].try_into().expect("8 bytes"))
}

/// A LeanIMT opening as the circuit takes it: the step count, the side bits (1 for a right
/// child) and the siblings, zero past the count.
pub fn opening<const D: usize>(
    path: &MerklePath,
    tree: TreeKind,
) -> Result<Opening<D>, Error> {
    let steps = path.steps();
    if steps.len() > D {
        return Err(Error::PathTooLong {
            tree,
            len: steps.len(),
            max: D,
        });
    }
    let mut siblings = [Bytes32::from([0; 32]); D];
    let mut index_bits = 0;
    for (i, step) in steps.iter().enumerate() {
        siblings[i] = step.sibling;
        match step.side {
            Side::Left => {}
            Side::Right => index_bits |= 1 << i,
        }
    }
    Ok(Opening {
        length: u64::try_from(steps.len()).expect("at most D steps"),
        index_bits,
        siblings,
    })
}

/// The circuit has no wire for the revocation path's length: unless `forced`, a path shorter than
/// `REV_DEPTH` is refused here rather than padded with zero siblings.
fn attestation(a: &AttestationWitness, forced: bool) -> Result<Attestation, Error> {
    let att = opening::<ATT_DEPTH>(&a.attestation_proof, TreeKind::Attestation)?;
    let rev = opening::<REV_DEPTH>(&a.revocation_proof, TreeKind::Revocation)?;
    if !forced && usize::try_from(rev.length) != Ok(REV_DEPTH) {
        return Err(Error::PathTooShort {
            tree: TreeKind::Revocation,
            len: a.revocation_proof.len(),
            exact: REV_DEPTH,
        });
    }
    Ok(Attestation {
        attester: a.attester,
        generation: a.generation.0,
        issued_at: a.issued_at,
        expires_at: a.expires_at,
        proof_length: att.length,
        index_bits: att.index_bits,
        path: att.siblings,
        revoked_at: a.revoked_at,
        rev_slot: rev.index_bits,
        rev_path: rev.siblings,
    })
}

/// The circuit takes the predecessor's epoch from the public `epoch`, so unless `forced` an
/// `epoch_in` other than it is refused here, as SPC's `compliance.nr` asserts.
fn compliance(
    c: &ComplianceWitness,
    epoch: Epoch,
    forced: bool,
) -> Result<Compliance, Error> {
    if !forced && c.epoch_in != epoch {
        return Err(Error::EpochMismatch {
            epoch_in: c.epoch_in.0,
            epoch: epoch.0,
        });
    }
    let cn = opening::<MAX_DEPTH>(&c.cn_proof, TreeKind::ComplianceNote)?;
    Ok(Compliance {
        seq: c.seq.0,
        prev: c.prev,
        flags_in: c.flags_in,
        cp_in: c.cp_in,
        amt_in: c.amt_in,
        exit_in: c.exit_in,
        salt_in: c.salt_in,
        salt_out: c.salt_out,
        proof_length: cn.length,
        index_bits: cn.index_bits,
        path: cn.siblings,
    })
}

fn input(amount: u64, salt: Bytes32, path: &MerklePath) -> Result<Input, Error> {
    let cm = opening::<MAX_DEPTH>(path, TreeKind::Commitment)?;
    Ok(Input {
        amount,
        salt,
        proof_length: cm.length,
        index_bits: cm.index_bits,
        path: cm.siblings,
    })
}

/// The circuit's statement must be the request's public inputs.
fn check_statement<const N: usize>(
    circuit: Circuit,
    statement: &Statement<N>,
    request: &ProofRequest,
) -> Result<(), Error> {
    let inputs = request.public_inputs();
    match (0..N).find(|&i| inputs.get(i) != Some(&statement.0[i])) {
        Some(index) => Err(Error::StatementMismatch { circuit, index }),
        None if inputs.len() != N => Err(Error::StatementMismatch { circuit, index: N }),
        None => Ok(()),
    }
}

/// The values of the statement wires: the witness's statement, once it is the request's public
/// inputs, or with `forced` the request's public inputs as they are.
fn statement<const N: usize>(
    circuit: Circuit,
    derived: Statement<N>,
    request: &ProofRequest,
    forced: bool,
) -> Result<Statement<N>, Error> {
    if !forced {
        check_statement(circuit, &derived, request)?;
        return Ok(derived);
    }
    <[Bytes32; N]>::try_from(request.public_inputs())
        .map(Statement)
        .map_err(|_| Error::StatementMismatch { circuit, index: N })
}

fn words<const N: usize>(statement: &Statement<N>) -> Vec<u64> {
    statement.words().iter().map(|w| w.0).collect()
}

/// Builds the circuit of `request` under policy `P` and assigns its witness. Fails when the
/// witness's statement is not the request's public inputs, or when an assertion of the circuit
/// does not hold, as when `P` blocks the transaction.
pub fn assign<P: Policy>(request: &ProofRequest) -> Result<Assigned, Error> {
    let (assigned, populated) = assign_as::<P>(request, false)?;
    populated.map_err(|source| Error::Unsatisfied {
        circuit: request.circuit(),
        source,
    })?;
    Ok(assigned)
}

/// Assigns `request`'s witness with the request's public inputs on the statement wires, whatever
/// statement the witness gives, and returns the values with what population found. Whether they
/// satisfy the circuit is then the constraint system's to say. The circuit has no wire for
/// `epoch_in`, which it takes from the statement's epoch. Fails only for a path past its tree's
/// depth.
#[cfg(feature = "test-helpers")]
pub fn assign_forced<P: Policy>(request: &ProofRequest) -> Assignment {
    assign_as::<P>(request, true)
}

/// The assigned values and what population found, or the refusal before it.
pub type Assignment = Result<(Assigned, Result<(), PopulateError>), Error>;

fn assign_as<P: Policy>(request: &ProofRequest, forced: bool) -> Assignment {
    let circuit = request.circuit();
    let (constraint_system, (values, populated), inout) = match request {
        ProofRequest::Deposit(w) => {
            let witness = deposit::Witness {
                spending_key: w.spending_key.to_bytes().into(),
                token: address(w.public.token),
                amount: w.public.amount,
                salt: w.note_salt,
                attestation: attestation(&w.attestation, forced)?,
                compliance: compliance(&w.compliance, w.public.epoch, forced)?,
            };
            let public = Public {
                epoch: w.public.epoch.0,
                min_accepted_generation: w.public.min_accepted_generation,
                payload_commitment: w.public.payload_commitment,
            };
            let statement = statement(
                circuit,
                witness.statement::<P>(&public, w.public.commitment_root),
                request,
                forced,
            )?;
            let build = deposit::GatedDeposit::build::<P>();
            (
                build.circuit.constraint_system().clone(),
                build.assign(&statement, &witness),
                words(&statement),
            )
        }
        ProofRequest::Transfer(w) => {
            let (witness, public) = transfer(w, forced)?;
            let statement =
                statement(circuit, witness.statement::<P>(&public), request, forced)?;
            let build = pq_gated_circuit::GatedTransfer::build::<P>();
            (
                build.circuit.constraint_system().clone(),
                build.assign(&statement, &witness),
                words(&statement),
            )
        }
        ProofRequest::Withdraw(w) => {
            let witness = withdraw::Witness {
                spending_key: w.spending_key.to_bytes().into(),
                token: address(w.public.token),
                recipient: address(w.public.recipient),
                note: input(w.public.amount, w.note_salt, &w.note_proof)?,
                attestation: attestation(&w.attestation, forced)?,
                compliance: compliance(&w.compliance, w.public.epoch, forced)?,
            };
            let public = Public {
                epoch: w.public.epoch.0,
                min_accepted_generation: w.public.min_accepted_generation,
                payload_commitment: w.public.payload_commitment,
            };
            let statement =
                statement(circuit, witness.statement::<P>(&public), request, forced)?;
            let build = withdraw::GatedWithdraw::build::<P>();
            (
                build.circuit.constraint_system().clone(),
                build.assign(&statement, &witness),
                words(&statement),
            )
        }
        ProofRequest::WithdrawBlocked(w) => {
            let witness = ungated::Witness {
                spending_key: w.spending_key.to_bytes().into(),
                token: address(w.public.token),
                recipient: address(w.public.recipient),
                note: input(u64_input(w.public.amount), w.note_salt, &w.note_proof)?,
            };
            let statement = statement(circuit, witness.statement(), request, forced)?;
            let build = ungated::UngatedWithdraw::build();
            (
                build.circuit.constraint_system().clone(),
                build.assign(&statement, &witness),
                words(&statement),
            )
        }
    };
    Ok((
        Assigned {
            constraint_system,
            values,
            inout,
        },
        populated,
    ))
}

/// SPC's transfer witness as the gated transfer circuit's, with its public values.
#[cfg(feature = "test-helpers")]
pub fn transfer_witness(
    w: &TransferWitness,
) -> Result<(pq_gated_circuit::Witness, Public), Error> {
    transfer(w, false)
}

fn transfer(
    w: &TransferWitness,
    forced: bool,
) -> Result<(pq_gated_circuit::Witness, Public), Error> {
    let [i0, i1] = &w.inputs;
    let witness = pq_gated_circuit::Witness {
        spending_key: w.spending_key.to_bytes().into(),
        token: w.token,
        inputs: [
            input(i0.amount, i0.salt, &i0.proof)?,
            input(i1.amount, i1.salt, &i1.proof)?,
        ],
        outputs: w.outputs.map(|o| Output {
            amount: o.amount,
            owner: o.owner.as_bytes32(),
            salt: o.salt,
        }),
        attestations: [
            attestation(&w.subject_attestation, forced)?,
            attestation(&w.output_attestations[0], forced)?,
            attestation(&w.output_attestations[1], forced)?,
        ],
        compliance: compliance(&w.compliance, w.public.epoch, forced)?,
    };
    let public = Public {
        epoch: w.public.epoch.0,
        min_accepted_generation: w.public.min_accepted_generation,
        payload_commitment: w.public.payload_commitment,
    };
    Ok((witness, public))
}

/// The constraint system of `circuit`'s build under `policy`, which the verifier is set up from.
pub(crate) fn constraint_system(
    circuit: Circuit,
    policy: PolicyVersion,
) -> ConstraintSystem {
    fn gated<P: Policy>(circuit: Circuit) -> ConstraintSystem {
        let built = match circuit {
            Circuit::Deposit => deposit::GatedDeposit::build::<P>().circuit,
            Circuit::Transfer => pq_gated_circuit::GatedTransfer::build::<P>().circuit,
            Circuit::Withdraw => withdraw::GatedWithdraw::build::<P>().circuit,
            Circuit::WithdrawBlocked => ungated::UngatedWithdraw::build().circuit,
        };
        built.constraint_system().clone()
    }
    match policy {
        PolicyVersion::V1 => gated::<V1>(circuit),
        PolicyVersion::V2 => gated::<V2>(circuit),
    }
}

/// Assigns `request` to the circuit of its policy: `V2` when a public input is `V2`'s
/// `POLICY_SOURCE_HASH`, else `V1` (the ungated withdraw has no policy). The scenario
/// harness runs this before the mock prover, so the circuits see every scenario's witnesses.
#[cfg(feature = "test-helpers")]
pub fn check(request: &ProofRequest) -> Result<(), Error> {
    let v2 = pq_gated_circuit::policy_source_hash::<V2>();
    if request.public_inputs().contains(&v2) {
        assign::<V2>(request).map(drop)
    } else {
        assign::<V1>(request).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use shielded_pool_compliance_core::{
        policy::{
            Policy as _,
            reference::ReferencePolicy,
        },
        types::Seq,
    };

    use super::*;

    #[test]
    fn an_epoch_in_other_than_the_epoch_is_refused() {
        let mut c = ComplianceWitness {
            seq: Seq(0),
            epoch_in: Epoch(7),
            prev: ReferencePolicy::zero(),
            flags_in: 0,
            cp_in: [Bytes32::from([0; 32]); 2],
            amt_in: [0, 0],
            exit_in: Bytes32::from([0; 32]),
            salt_in: Bytes32::from([0; 32]),
            salt_out: Bytes32::from([0; 32]),
            cn_proof: MerklePath::new(Vec::new()),
        };
        assert!(compliance(&c, Epoch(7), false).is_ok());
        c.epoch_in = Epoch(8);
        assert!(matches!(
            compliance(&c, Epoch(7), false),
            Err(Error::EpochMismatch {
                epoch_in: 8,
                epoch: 7
            })
        ));
    }
}
