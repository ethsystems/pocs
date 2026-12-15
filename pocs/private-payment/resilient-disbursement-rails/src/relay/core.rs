//! Relay actor: decrypts voucher, looks up `leaf_index` via on-chain
//! commitment-index map, builds claim and pool-withdraw witnesses, and
//! generates both proofs. The actual on-chain submission is delegated to
//! the caller (the example wires it to alloy).

use resilient_disbursement_rails_core::witness::{
    Paths,
    Witnesses,
    entitlement,
    witnesses,
};

use crate::{
    crypto::aead::decrypt_from_companion,
    error::PoolError,
    ports::proof::ProofBackend,
    relay::{
        error::RelayError,
        types::KeyArchive,
    },
    types::{
        Address,
        Bytes32,
        ClaimWitness,
        CohortMerklePath,
        EncryptedVoucher,
        PoolMerklePath,
        PoolWithdrawWitness,
        SignedVoucher,
    },
};

/// Pool-side state the relay needs. Production deployments back this with
/// alloy + the IPool ABI; tests can use an in-memory mock.
pub trait OnChainPool: Send + Sync {
    fn commitment_index(
        &self,
        claim_contract: &Address,
        commitment: &Bytes32,
    ) -> Result<Option<u64>, PoolError>;
    fn sub_tree_root(&self, claim_contract: &Address) -> Result<Bytes32, PoolError>;
    fn pool_merkle_path(
        &self,
        claim_contract: &Address,
        leaf_index: u64,
    ) -> Result<PoolMerklePath, PoolError>;
}

/// Cohort tree state per version.
pub trait OnChainCohort: Send + Sync {
    fn cohort_root(&self, cohort_version: u64) -> Result<Bytes32, PoolError>;
    fn cohort_merkle_path(
        &self,
        cohort_version: u64,
        cohort_position: u64,
    ) -> Result<CohortMerklePath, PoolError>;
}

pub struct Relay<P: ProofBackend, OC: OnChainPool, OR: OnChainCohort> {
    pub prover: P,
    pub keys: KeyArchive,
    pub pool: OC,
    pub cohort: OR,
    pub claim_contract: Address,
    pub relay_submitter: Address,
}

impl<P: ProofBackend, OC: OnChainPool, OR: OnChainCohort> Relay<P, OC, OR> {
    pub fn new(
        prover: P,
        keys: KeyArchive,
        pool: OC,
        cohort: OR,
        claim_contract: Address,
        relay_submitter: Address,
    ) -> Self {
        Self {
            prover,
            keys,
            pool,
            cohort,
            claim_contract,
            relay_submitter,
        }
    }

    fn decrypt(&self, env: &EncryptedVoucher) -> Result<Vec<u8>, RelayError> {
        if let Ok(plain) = decrypt_from_companion(&self.keys.current_sk, env) {
            return Ok(plain);
        }
        if let Some(prev) = &self.keys.previous_sk {
            if let Ok(plain) = decrypt_from_companion(prev, env) {
                return Ok(plain);
            }
        }
        Err(RelayError::AeadFailure(
            crate::crypto::aead::AeadError::DecryptFailed,
        ))
    }

    /// Decrypt + parse + recompute commitment + lookup leaf index + build
    /// witnesses + generate both proofs. The caller submits them on-chain.
    /// `token` and the cohort coordinates are supplied separately because
    /// the voucher does not contain them (per Design Z prime).
    ///
    /// Performs a synchronous voucher-key rotation at entry if the
    /// configured `rotation_interval` has elapsed (SPEC §ISubmission).
    pub fn submit_voucher(
        &mut self,
        env: &EncryptedVoucher,
        token: Address,
        cohort_version: u64,
        cohort_position: u64,
    ) -> Result<SubmissionArtifacts, RelayError> {
        if self.keys.is_due() {
            self.keys.rotate();
        }
        let plain = self.decrypt(env)?;
        let voucher: SignedVoucher = serde_json::from_slice(&plain)
            .map_err(|e| RelayError::BadVoucherFormat(e.to_string()))?;

        let commitment = entitlement(&voucher, &token);
        let leaf_index = self
            .pool
            .commitment_index(&self.claim_contract, &commitment)
            .map_err(RelayError::Pool)?
            .ok_or(RelayError::CommitmentNotFound)?;
        let Witnesses {
            claim: claim_witness,
            pool: pool_witness,
        } = witnesses(
            &voucher,
            &token,
            Paths {
                cohort_root: self.cohort.cohort_root(cohort_version)?,
                cohort: self
                    .cohort
                    .cohort_merkle_path(cohort_version, cohort_position)?,
                pool_root: self.pool.sub_tree_root(&self.claim_contract)?,
                pool: self
                    .pool
                    .pool_merkle_path(&self.claim_contract, leaf_index)?,
            },
            &self.relay_submitter,
        );
        let claim_proof = self.prover.generate_claim_proof(&claim_witness)?;
        let pool_proof = self.prover.generate_pool_withdraw_proof(&pool_witness)?;

        Ok(SubmissionArtifacts {
            voucher,
            claim_witness,
            claim_proof,
            pool_witness,
            pool_proof,
        })
    }
}

pub struct SubmissionArtifacts {
    pub voucher: SignedVoucher,
    pub claim_witness: ClaimWitness,
    pub claim_proof: Vec<u8>,
    pub pool_witness: PoolWithdrawWitness,
    pub pool_proof: Vec<u8>,
}
