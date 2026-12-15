//! `BBProver`: shells to `nargo` + `bb` to generate proofs. Mirrors the
//! reference identity PoC's structure.
//!
//! The per-circuit `*ProverInput` structs (`core/src/witness.rs`) match the
//! circuit input field names one-for-one.

use std::{
    path::PathBuf,
    process::Command,
};

use resilient_disbursement_rails_core::witness::{
    ClaimProverInput,
    PoolWithdrawProverInput,
};

use crate::{
    error::ProofError,
    ports::proof::ProofBackend,
    types::{
        ClaimWitness,
        PoolWithdrawWitness,
    },
};

pub struct BBProver {
    project_root: PathBuf,
}

impl BBProver {
    pub fn new(project_root: PathBuf) -> Self {
        Self { project_root }
    }

    /// Run nargo + bb. Writes Prover.toml under `circuits/<circuit_name>`,
    /// runs `nargo execute witness`, then `bb write_vk` (-t evm) and `bb
    /// prove` (-t evm), and returns the proof bytes.
    pub fn prove_circuit(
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
        let prover_toml_path = circuit_dir.join("Prover.toml");
        std::fs::write(&prover_toml_path, prover_toml_content)
            .map_err(|e| ProofError::Generation(format!("write Prover.toml: {e}")))?;

        // nargo execute witness - runs from the circuit subdir.
        let nargo = Command::new("nargo")
            .args(["execute", "witness"])
            .current_dir(&circuit_dir)
            .output()
            .map_err(|e| ProofError::Generation(format!("spawn nargo: {e}")))?;
        if !nargo.status.success() {
            // Only the circuit's assertion message: the rest of stderr names local
            // paths.
            let stderr = String::from_utf8_lossy(&nargo.stderr);
            let assertion = stderr
                .lines()
                .find_map(|line| line.find("error:").map(|at| line[at..].trim()))
                .unwrap_or("no error line");
            return Err(ProofError::Generation(format!(
                "nargo execute failed: {assertion}"
            )));
        }

        let package_name = match circuit_name {
            "claim" => "rdr_claim",
            "withdraw" => "rdr_withdraw",
            other => {
                return Err(ProofError::Generation(format!("unknown circuit: {other}")));
            }
        };

        let circuit_json = self
            .project_root
            .join("target")
            .join(format!("{package_name}.json"));
        let witness_path = self.project_root.join("target").join("witness.gz");
        let output_dir = self.project_root.join("target");

        // bb write_vk (required by `bb prove -t evm`).
        let vk = Command::new("bb")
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
            .map_err(|e| ProofError::Generation(format!("spawn bb write_vk: {e}")))?;
        if !vk.status.success() {
            return Err(ProofError::Generation(format!(
                "bb write_vk failed: {}",
                String::from_utf8_lossy(&vk.stderr)
            )));
        }

        // bb prove.
        let bb = Command::new("bb")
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
            .map_err(|e| ProofError::Generation(format!("spawn bb prove: {e}")))?;
        if !bb.status.success() {
            return Err(ProofError::Generation(format!(
                "bb prove failed: {}",
                String::from_utf8_lossy(&bb.stderr)
            )));
        }

        let proof = std::fs::read(output_dir.join("proof"))
            .map_err(|e| ProofError::Generation(format!("read proof: {e}")))?;
        Ok(proof)
    }
}

impl ProofBackend for BBProver {
    fn generate_claim_proof(&self, w: &ClaimWitness) -> Result<Vec<u8>, ProofError> {
        let toml_content = toml::to_string(&ClaimProverInput::from(w))
            .map_err(|e| ProofError::WitnessSerialization(format!("claim toml: {e}")))?;
        self.prove_circuit("claim", &toml_content)
    }

    fn generate_pool_withdraw_proof(
        &self,
        w: &PoolWithdrawWitness,
    ) -> Result<Vec<u8>, ProofError> {
        let toml_content =
            toml::to_string(&PoolWithdrawProverInput::from(w)).map_err(|e| {
                ProofError::WitnessSerialization(format!("pool_withdraw toml: {e}"))
            })?;
        self.prove_circuit("withdraw", &toml_content)
    }
}
