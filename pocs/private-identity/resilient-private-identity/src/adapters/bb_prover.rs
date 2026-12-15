use std::{
    path::PathBuf,
    process::Command,
};

use ark_bn254::{
    Fr,
    G1Affine,
};
use resilient_private_identity_core::circuit::{
    EnrollmentWitness,
    LinkWitness,
    MembershipWitness,
    Witness,
};
use serde::Serialize;

use crate::{
    error::ProofError,
    ports::proof::{
        LinkProofVerifier,
        ProofBackend,
    },
    types::{
        DleqProof,
        MerklePath,
        Predicate,
        SvdwWitnesses,
    },
};

// BBProver

/// BBProver generates ZK proofs by shelling out to `nargo` and `bb` (Barretenberg CLI).
///
/// Flow for each circuit:
/// 1. Serialize witness values to Prover.toml in the circuit directory
/// 2. Run `nargo execute witness` to compile witness
/// 3. Run `bb prove` to generate the proof from the compiled circuit JSON + witness
/// 4. Read proof bytes from the output file
pub struct BBProver {
    project_root: PathBuf,
}

impl BBProver {
    pub fn new(project_root: PathBuf) -> Self {
        Self { project_root }
    }

    /// Proves `circuit` (its directory under `circuits/`) on `inputs`, named as its
    /// parameters.
    pub fn prove(
        &self,
        circuit: &str,
        inputs: &impl Serialize,
    ) -> Result<Vec<u8>, ProofError> {
        let toml = toml::to_string(inputs).map_err(|e| {
            ProofError::Generation(format!("Failed to serialize {circuit} input: {e}"))
        })?;
        self.prove_circuit(circuit, &toml)
    }

    /// Execute a circuit: write Prover.toml, run nargo, run bb, read proof.
    fn prove_circuit(
        &self,
        circuit_name: &str,
        prover_toml_content: &str,
    ) -> Result<Vec<u8>, ProofError> {
        let circuit_dir = self.project_root.join("circuits").join(circuit_name);

        if !circuit_dir.exists() {
            return Err(ProofError::Generation(format!(
                "Circuit directory not found: {}",
                circuit_dir.display()
            )));
        }

        // 1. Write Prover.toml
        let prover_toml_path = circuit_dir.join("Prover.toml");
        std::fs::write(&prover_toml_path, prover_toml_content).map_err(|e| {
            ProofError::Generation(format!("Failed to write Prover.toml: {e}"))
        })?;

        // 2. Run nargo execute witness
        let nargo_output = Command::new("nargo")
            .args(["execute", "witness"])
            .current_dir(&circuit_dir)
            .output()
            .map_err(|e| ProofError::Generation(format!("Failed to run nargo: {e}")))?;

        if !nargo_output.status.success() {
            let stderr = String::from_utf8_lossy(&nargo_output.stderr);
            return Err(ProofError::Generation(format!(
                "nargo execute failed: {stderr}"
            )));
        }

        // 3. Run bb prove
        //    Circuit JSON: <project_root>/target/<package_name>.json
        //    Witness: <project_root>/target/witness.gz (nargo puts it at workspace root)
        let package_name = match circuit_name {
            "membership" => "rpi_membership",
            "enrollment" => "rpi_enrollment",
            "link_proof" => "rpi_link_proof",
            _ => {
                return Err(ProofError::Generation(format!(
                    "Unknown circuit: {circuit_name}"
                )));
            }
        };

        let circuit_json = self
            .project_root
            .join("target")
            .join(format!("{package_name}.json"));
        let witness_path = self.project_root.join("target").join("witness.gz");
        let output_dir = self.project_root.join("target");

        // 3a. Generate VK (required by bb prove -t evm)
        let vk_output = Command::new("bb")
            .args([
                "write_vk",
                "-b",
                circuit_json.to_str().unwrap(),
                "-t",
                "evm",
                "-o",
                output_dir.to_str().unwrap(),
            ])
            .output()
            .map_err(|e| {
                ProofError::Generation(format!("Failed to run bb write_vk: {e}"))
            })?;

        if !vk_output.status.success() {
            let stderr = String::from_utf8_lossy(&vk_output.stderr);
            return Err(ProofError::Generation(format!(
                "bb write_vk failed: {stderr}"
            )));
        }

        // 3b. Generate proof
        let bb_output = Command::new("bb")
            .args([
                "prove",
                "-b",
                circuit_json.to_str().unwrap(),
                "-w",
                witness_path.to_str().unwrap(),
                "-t",
                "evm",
                "-o",
                output_dir.to_str().unwrap(),
            ])
            .output()
            .map_err(|e| ProofError::Generation(format!("Failed to run bb: {e}")))?;

        if !bb_output.status.success() {
            let stderr = String::from_utf8_lossy(&bb_output.stderr);
            return Err(ProofError::Generation(format!("bb prove failed: {stderr}")));
        }

        // 4. Read proof bytes
        let proof_path = output_dir.join("proof");
        let proof = std::fs::read(&proof_path).map_err(|e| {
            ProofError::Generation(format!(
                "Failed to read proof at {}: {e}",
                proof_path.display()
            ))
        })?;

        Ok(proof)
    }
}

impl LinkProofVerifier for BBProver {
    fn verify_link_proof(
        &self,
        proof: &[u8],
        _identity_commitment: Fr,
        _blinded_request: G1Affine,
        _g_id: G1Affine,
    ) -> Result<bool, ProofError> {
        let output_dir = self.project_root.join("target");
        let proof_path = output_dir.join("proof");
        let vk_path = output_dir.join("vk");

        // Write proof bytes to file for bb verify
        std::fs::write(&proof_path, proof).map_err(|e| {
            ProofError::Verification(format!("Failed to write proof: {e}"))
        })?;

        // VK must already exist from a prior prove_circuit("link_proof", ...) call.
        if !vk_path.exists() {
            return Err(ProofError::Verification(
                "VK not found — link proof must be generated before verification".into(),
            ));
        }

        let bb_output = Command::new("bb")
            .args([
                "verify",
                "-p",
                proof_path.to_str().unwrap(),
                "-t",
                "evm",
                "-k",
                vk_path.to_str().unwrap(),
            ])
            .output()
            .map_err(|e| {
                ProofError::Verification(format!("Failed to run bb verify: {e}"))
            })?;

        Ok(bb_output.status.success())
    }
}

impl ProofBackend for BBProver {
    fn generate_membership_proof(
        &self,
        identity_secret: Fr,
        attrs: &[Fr; 4],
        version: u32,
        merkle_path: &MerklePath,
        root: Fr,
        external_nullifier: Fr,
        predicate: &Predicate,
    ) -> Result<Vec<u8>, ProofError> {
        if predicate.predicate_type > 1 {
            return Err(ProofError::Generation(
                "Unsupported predicate type".to_string(),
            ));
        }
        let witness = Witness::Membership(MembershipWitness {
            identity_secret,
            attrs: *attrs,
            version,
            path: merkle_path.clone(),
            root,
            external_nullifier,
            predicate: predicate.clone(),
        });
        self.prove(witness.circuit(), &witness.inputs())
    }

    fn generate_enrollment_proof(
        &self,
        identity_secret: Fr,
        attrs: &[Fr; 4],
        version: u32,
        g_id: G1Affine,
        raw_nullifier: G1Affine,
        mpc_public_key: G1Affine,
        dleq_proof: &DleqProof,
    ) -> Result<Vec<u8>, ProofError> {
        let witness = Witness::Enrollment(EnrollmentWitness {
            identity_secret,
            attrs: *attrs,
            version,
            g_id,
            raw_nullifier,
            mpc_public_key,
            dleq: dleq_proof.clone(),
        });
        self.prove(witness.circuit(), &witness.inputs())
    }

    fn generate_link_proof(
        &self,
        user_id_hash: Fr,
        salt: Fr,
        r: Fr,
        g_id: G1Affine,
        identity_commitment: Fr,
        blinded_request: G1Affine,
        svdw: &SvdwWitnesses,
    ) -> Result<Vec<u8>, ProofError> {
        let witness = Witness::Link(LinkWitness {
            user_id_hash,
            salt,
            r,
            g_id,
            identity_commitment,
            blinded_request,
            svdw: svdw.clone(),
        });
        self.prove(witness.circuit(), &witness.inputs())
    }
}
