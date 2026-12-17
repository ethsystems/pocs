//! `BiniusProver`, the `Prover` adapter of SPC's `ProofSystem::Binius64R10V1`.
//!
//! `prove` builds the circuit witness from a `ProofRequest` (`crate::witness`), proves it with
//! the build's committed setup at the VK's production grinds, and returns the proof field of
//! SPEC.md Proof field: the version byte, then the verifier calldata. `verify` decodes that same
//! field, runs the Rust verifier on it (`crate::transcript`), and accepts only the field that the
//! verified transcript encodes back to.
//!
//! Both block: one proof takes tens of minutes and several GB, so callers run `prove` inside
//! `tokio::task::spawn_blocking`, as the port asks.

use std::{
    fs,
    path::PathBuf,
};

use binius_core::word::Word;
use binius_iop::pcs::params::PcsParams;
use binius_prover::{
    OptimalPackedB128,
    zk_config::{
        ProverRand,
        ZKProver,
    },
};
use binius_transcript::{
    ProverTranscript,
    VerifierTranscript,
    fiat_shamir::HasherChallenger,
};
use pq_calldata::{
    ProofParts,
    VkCore,
};
use pq_keccak_suite::{
    Keccak26SaltedSuite,
    Keccak26Suite,
    KeccakFs,
};
use pq_setup::{
    Setup,
    Verifier,
};
use shielded_pool_compliance_core::{
    error::ProverError,
    policy::PolicyVersion,
    ports::prover::{
        Circuit,
        CircuitProof,
        ProofRequest,
        ProofSystem,
        Prover,
    },
};

use crate::{
    Error,
    tape,
    transcript,
    witness,
};

type Challenger = HasherChallenger<KeccakFs>;
type ZkProver = ZKProver<OptimalPackedB128, Keccak26SaltedSuite, Keccak26Suite>;

/// The version byte of the proof field: the `ProofSystem` code (SPEC.md Versioned enums).
pub const VERSION: u8 = ProofSystem::Binius64R10V1 as u8;

/// A proof attempt fails transiently only when a proof of work overflows its 5-byte nonce or a
/// fold challenge is degenerate, each with negligible probability; the prover then reseeds
/// ([`transient`]). Any other error is returned at once.
const PROVE_ATTEMPTS: usize = 3;

/// A committed build of `pq-gated-circuit`: one circuit compiled under one policy. The ungated
/// withdraw compiles in no policy, so one build serves every policy version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitBuild {
    GatedDepositPolicyV1,
    GatedTransferPolicyV1,
    GatedWithdrawPolicyV1,
    GatedDepositPolicyV2,
    GatedTransferPolicyV2,
    GatedWithdrawPolicyV2,
    UngatedWithdrawV1,
}

/// A file of a committed build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BuildFile {
    /// vk_bytes.
    Vk,
    /// The setup file (`pq_setup::SetupFileFormat`).
    Setup,
}

impl CircuitBuild {
    pub const ALL: [Self; 7] = [
        Self::GatedDepositPolicyV1,
        Self::GatedTransferPolicyV1,
        Self::GatedWithdrawPolicyV1,
        Self::GatedDepositPolicyV2,
        Self::GatedTransferPolicyV2,
        Self::GatedWithdrawPolicyV2,
        Self::UngatedWithdrawV1,
    ];

    /// The build that proves `circuit` under `policy`.
    pub fn of(circuit: Circuit, policy: PolicyVersion) -> Self {
        match (circuit, policy) {
            (Circuit::Deposit, PolicyVersion::V1) => Self::GatedDepositPolicyV1,
            (Circuit::Transfer, PolicyVersion::V1) => Self::GatedTransferPolicyV1,
            (Circuit::Withdraw, PolicyVersion::V1) => Self::GatedWithdrawPolicyV1,
            (Circuit::Deposit, PolicyVersion::V2) => Self::GatedDepositPolicyV2,
            (Circuit::Transfer, PolicyVersion::V2) => Self::GatedTransferPolicyV2,
            (Circuit::Withdraw, PolicyVersion::V2) => Self::GatedWithdrawPolicyV2,
            (Circuit::WithdrawBlocked, PolicyVersion::V1 | PolicyVersion::V2) => {
                Self::UngatedWithdrawV1
            }
        }
    }

    /// The name of the build's files under `crates/pq-gated-circuit/tests/kat/` and of its
    /// directory under `contracts/verifiers/`.
    pub fn name(self) -> &'static str {
        match self {
            Self::GatedDepositPolicyV1 => "gated-deposit",
            Self::GatedTransferPolicyV1 => "gated-transfer",
            Self::GatedWithdrawPolicyV1 => "gated-withdraw",
            Self::GatedDepositPolicyV2 => "gated-deposit-v2",
            Self::GatedTransferPolicyV2 => "gated-transfer-v2",
            Self::GatedWithdrawPolicyV2 => "gated-withdraw-v2",
            Self::UngatedWithdrawV1 => "withdraw-ungated",
        }
    }

    /// The file name of `file`.
    pub(crate) fn file(self, file: BuildFile) -> String {
        let extension = match file {
            BuildFile::Vk => "vk",
            BuildFile::Setup => "setup",
        };
        format!("{}.{extension}", self.name())
    }
}

/// The adapter, for the builds of one policy version. It holds only where the committed files
/// are; each call loads what it needs, so no setup stays in memory between proofs.
#[derive(Debug, Clone)]
pub struct BiniusProver {
    kat_dir: PathBuf,
    policy: PolicyVersion,
}

/// A build's verification key and the values derived from it that both directions need.
struct Keys {
    vk: Vec<u8>,
    core: VkCore,
}

impl BiniusProver {
    /// The builds of `policy` committed in this repository.
    pub fn committed(policy: PolicyVersion) -> Self {
        Self::new(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("crates/pq-gated-circuit/tests/kat"),
            policy,
        )
    }

    /// The builds of `policy` whose files are in `kat_dir`.
    pub fn new(kat_dir: PathBuf, policy: PolicyVersion) -> Self {
        Self { kat_dir, policy }
    }

    fn file(&self, circuit: Circuit, file: BuildFile) -> PathBuf {
        self.kat_dir
            .join(CircuitBuild::of(circuit, self.policy).file(file))
    }

    /// Whether `circuit` has a committed setup and verification key.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn has_build(&self, circuit: Circuit) -> bool {
        self.build_exists(circuit)
    }

    fn build_exists(&self, circuit: Circuit) -> bool {
        [BuildFile::Vk, BuildFile::Setup]
            .into_iter()
            .all(|file| self.file(circuit, file).is_file())
    }

    fn read(&self, circuit: Circuit, file: BuildFile) -> Result<Vec<u8>, ProverError> {
        if !self.build_exists(circuit) {
            return Err(backend(Error::NoBuild(circuit)));
        }
        let path = self.file(circuit, file);
        fs::read(&path).map_err(|source| backend(Error::Read { path, source }))
    }

    fn keys(&self, circuit: Circuit) -> Result<Keys, ProverError> {
        let vk = self.read(circuit, BuildFile::Vk)?;
        let (core, _) = VkCore::split(&vk).map_err(|e| backend(Error::Vk(e)))?;
        Ok(Keys { vk, core })
    }

    /// The proof field of a proof of `circuit`'s build in the Rust transcript layout (as the
    /// committed KAT proofs are), against the statement words `inout`. The proof must be one the
    /// Rust verifier accepts.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn proof_field(
        &self,
        circuit: Circuit,
        inout: &[u64],
        proof: &[u8],
    ) -> Result<Vec<u8>, ProverError> {
        let keys = self.keys(circuit)?;
        let verifier = self.verifier(circuit, &keys)?;
        to_field(&keys, verifier.pcs_params(), inout, proof)
    }

    /// The Rust transcript of a proof field: the bytes `verify` runs the Rust verifier on.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn transcript_of(
        &self,
        circuit: Circuit,
        field: &[u8],
    ) -> Result<Vec<u8>, ProverError> {
        let keys = self.keys(circuit)?;
        let parts = decode(&keys, field).ok_or_else(|| backend(Error::Malformed))?;
        let verifier = self.verifier(circuit, &keys)?;
        Ok(transcript::from_parts(verifier.pcs_params(), &parts))
    }

    /// The committed KAT proof of `circuit`'s build, as the pool receives it: the proof field
    /// of `<build>-production.proof`, and `<build>.statement` as the public inputs.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn kat_proof(&self, circuit: Circuit) -> Result<CircuitProof, ProverError> {
        let name = CircuitBuild::of(circuit, self.policy).name();
        let read = |suffix: &str| {
            let path = self.kat_dir.join(format!("{name}{suffix}"));
            fs::read(&path).map_err(|source| backend(Error::Read { path, source }))
        };
        let statement = read(".statement")?;
        let inout: Vec<u64> = statement
            .as_chunks::<8>()
            .0
            .iter()
            .map(|w| u64::from_le_bytes(*w))
            .collect();
        Ok(CircuitProof {
            proof: self.proof_field(circuit, &inout, &read("-production.proof")?)?,
            public_inputs: statement
                .as_chunks::<32>()
                .0
                .iter()
                .map(|p| shielded_pool_compliance_core::types::Bytes32::from(*p))
                .collect(),
        })
    }

    /// The Rust verifier of `circuit`'s build, with its VK attached.
    fn verifier(&self, circuit: Circuit, keys: &Keys) -> Result<Verifier, ProverError> {
        let constraint_system = witness::constraint_system(circuit, self.policy);
        let verifier = pq_setup::verifier(constraint_system, keys.core.profile())
            .map_err(|e| backend(Error::Setup(e)))?;
        pq_setup::attach(verifier, &keys.vk).map_err(|e| backend(Error::Setup(e)))
    }
}

/// The proof field (SPEC.md Proof field) of `proof`, in the Rust transcript layout, against the
/// statement words `inout`.
fn to_field(
    keys: &Keys,
    pcs: &PcsParams,
    inout: &[u64],
    proof: &[u8],
) -> Result<Vec<u8>, ProverError> {
    let digest = pq_keccak_suite::vk_digest(&keys.vk);
    let calldata = tape::to_calldata(&keys.core, pcs, &digest, inout, proof)
        .map_err(|e| backend(Error::Calldata(e)))?;
    let mut field = Vec::with_capacity(1 + calldata.len());
    field.push(VERSION);
    field.extend(calldata);
    Ok(field)
}

fn backend(error: Error) -> ProverError {
    ProverError::Backend(Box::new(error))
}

impl Prover for BiniusProver {
    fn proof_system(&self) -> ProofSystem {
        ProofSystem::Binius64R10V1
    }

    fn prove(&self, request: &ProofRequest) -> Result<CircuitProof, ProverError> {
        let circuit = request.circuit();
        let keys = self.keys(circuit)?;
        let setup_file = self.read(circuit, BuildFile::Setup)?;
        let assigned = match self.policy {
            PolicyVersion::V1 => witness::assign::<pq_gated_circuit::V1>(request),
            PolicyVersion::V2 => witness::assign::<pq_gated_circuit::V2>(request),
        }
        .map_err(backend)?;
        let setup = Setup::load(assigned.constraint_system, &keys.vk, &setup_file)
            .map_err(|e| backend(Error::Setup(e)))?;
        let prover =
            ZkProver::setup(&setup.verifier).map_err(|e| backend(Error::Prove(e)))?;

        let mut attempt = 0;
        let proof = loop {
            attempt += 1;
            let rand = ProverRand::from_os()
                .map_err(|e| backend(Error::Entropy(Box::new(e))))?;
            let mut t = ProverTranscript::new(Challenger::default());
            match prover.prove(&assigned.values, rand, &setup.prover_setup(), &mut t) {
                Ok(()) => break t.finalize(),
                Err(e) if transient(&e) && attempt < PROVE_ATTEMPTS => {
                    tracing_note(&e);
                }
                Err(e) => return Err(backend(Error::Prove(e))),
            }
        };

        let field =
            to_field(&keys, setup.verifier.pcs_params(), &assigned.inout, &proof)?;
        Ok(CircuitProof {
            proof: field,
            public_inputs: request.public_inputs(),
        })
    }

    fn verify(
        &self,
        circuit: Circuit,
        proof: &CircuitProof,
    ) -> Result<bool, ProverError> {
        let keys = self.keys(circuit)?;
        let Some(parts) = decode(&keys, &proof.proof) else {
            return Ok(false);
        };
        let statement: Vec<u8> = parts
            .statement
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let inputs: Vec<u8> = proof
            .public_inputs
            .iter()
            .flat_map(|p| p.as_ref().to_vec())
            .collect();
        if statement != inputs {
            return Ok(false);
        }
        let verifier = self.verifier(circuit, &keys)?;
        let inout: Vec<Word> = parts.statement.iter().map(|&w| Word(w)).collect();
        let transcript = transcript::from_parts(verifier.pcs_params(), &parts);
        let mut t = VerifierTranscript::new(Challenger::default(), transcript.clone());
        if verifier.verify(&inout, &mut t).is_err() || t.finalize().is_err() {
            return Ok(false);
        }
        // The decoder fixes each `v` but only bounds `m` and `n`, which the query indices fix, so
        // other counts can decode to the same transcript. The chain rejects those (SPEC.md
        // Verifier checks, check 3): accept only the field the transcript encodes to.
        Ok(
            to_field(&keys, verifier.pcs_params(), &parts.statement, &transcript)
                .is_ok_and(|field| field == proof.proof),
        )
    }
}

/// The calldata parts of a proof field: its version byte, then calldata that decodes under the
/// build's VK with no byte left over (`pq_calldata` rejects a short or a trailing byte).
fn decode(keys: &Keys, field: &[u8]) -> Option<ProofParts> {
    let (&VERSION, calldata) = field.split_first()? else {
        return None;
    };
    let decoded = pq_calldata::Proof::try_from((&keys.core, calldata)).ok()?;
    Some(decoded.to_parts(&keys.core))
}

/// Whether a fresh seed can cure `error`: only the opening's nonce overflow and degenerate
/// challenge depend on the seed. A bad witness never gets here: [`witness::assign`] refuses it
/// before proving starts.
fn transient(error: &::binius_prover::zk_config::Error) -> bool {
    matches!(error, ::binius_prover::zk_config::Error::Opening(_))
}

/// A failed attempt is retried with a fresh seed.
fn tracing_note(error: &impl std::fmt::Display) {
    tracing::warn!(%error, "binius prover: attempt failed, reseeding");
}

#[cfg(test)]
mod tests {
    use ::binius_prover::zk_config::Error;
    use binius_iop_prover::pcs::ProveError;

    #[test]
    fn only_a_seed_dependent_failure_is_retried() {
        assert!(super::transient(&Error::Opening(
            ProveError::DegenerateChallenge
        )));
        assert!(!super::transient(&Error::NoSetup));
    }
}
