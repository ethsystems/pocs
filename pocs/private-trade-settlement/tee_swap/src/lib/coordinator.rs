use std::collections::HashMap;

use alloy::primitives::B256;
use tokio::sync::Mutex;

use tee_swap_core::tee::{Mismatch, verify_swap};

use crate::crypto::poseidon::commitment_hash;
use crate::domain::swap::{PartySubmission, SwapAnnouncement};
use crate::ports::chain::{ChainError, ChainPort};
use crate::ports::store::{StoreError, SwapStore};
use crate::ports::{SwapLockData, TxReceipt};

/// Error type for coordinator verification failures.
#[derive(Debug, thiserror::Error)]
pub enum CoordinatorError {
    #[error(transparent)]
    Mismatch(#[from] Mismatch),

    #[error("missing lock data for pending submission")]
    MissingLockData,

    #[error(
        "timeout too short: need at least {minimum_remaining}s remaining, got {actual_remaining}s"
    )]
    TimeoutTooShort {
        minimum_remaining: u64,
        actual_remaining: u64,
    },

    #[error("unknown chain_id: {0}")]
    UnknownChain(B256),

    #[error("chain error: {0}")]
    Chain(#[from] ChainError),

    #[error("store error: {0}")]
    Store(#[from] StoreError),
}

/// Result of handling a party submission.
#[derive(Debug)]
pub enum SubmissionResult {
    /// First submission buffered, waiting for counterparty.
    Pending,
    /// Both submissions verified. Announcement posted on-chain.
    Verified {
        announcement: SwapAnnouncement,
        tx_receipt: TxReceipt,
    },
}

/// TEE swap coordinator — performs hash-only verification (SPEC §Phase 2)
/// and posts swap announcements on-chain (Phase 3).
///
/// Generic over `ChainPort` (blockchain interaction) and `SwapStore`
/// (submission buffering). Chains are registered at instantiation;
/// the announcement chain (TeeLock) is fixed.
pub struct SwapCoordinator<C: ChainPort, S: SwapStore> {
    store: S,
    /// chain_id → chain port (one per chain involved in the swap)
    chains: HashMap<B256, C>,
    /// Which chain hosts the TeeLock contract (fixed at TEE instantiation)
    announcement_chain_id: B256,
    pending_lock_data: Mutex<HashMap<B256, SwapLockData>>,
    /// Minimum seconds remaining before timeout for a swap to be accepted.
    /// Default 0 = no validation (backward compatible).
    min_timeout_secs: u64,
}

impl<C: ChainPort, S: SwapStore> SwapCoordinator<C, S> {
    pub fn new(store: S, chains: HashMap<B256, C>, announcement_chain_id: B256) -> Self {
        Self {
            store,
            chains,
            announcement_chain_id,
            pending_lock_data: Mutex::new(HashMap::new()),
            min_timeout_secs: 0,
        }
    }

    /// Set the minimum timeout remaining (in seconds) for swap acceptance.
    pub fn with_min_timeout(mut self, secs: u64) -> Self {
        self.min_timeout_secs = secs;
        self
    }

    /// Handle a party submission.
    ///
    /// Reads lock data from the submission's chain, buffers or verifies,
    /// and posts the announcement on-chain when both parties have submitted.
    ///
    /// - First submission for a swap_id: reads lock data, buffers in store. Returns `Pending`.
    /// - Second submission: reads lock data, retrieves the first, runs hash-only
    ///   verification, posts announcement on TeeLock chain, returns `Verified`.
    pub async fn handle_submission(
        &self,
        submission: PartySubmission,
    ) -> Result<SubmissionResult, CoordinatorError> {
        let swap_id = submission.swap_id;

        // Resolve chain from submission's note chain_id
        let chain = self
            .chains
            .get(&submission.note_details.chain_id)
            .ok_or(CoordinatorError::UnknownChain(submission.note_details.chain_id))?;

        // Compute commitment and read lock data from chain
        let commitment = commitment_hash(&submission.note_details);
        let lock_data = chain.get_swap_lock_data(commitment).await?;

        match self.store.submit(submission.clone()).await? {
            // First submission — buffer lock data and wait.
            None => {
                let mut pending = self.pending_lock_data.lock().await;
                pending.insert(swap_id, lock_data);
                Ok(SubmissionResult::Pending)
            }
            // Second submission — retrieve first's lock data, verify, announce.
            Some(first_submission) => {
                let first_lock_data = {
                    let mut pending = self.pending_lock_data.lock().await;
                    pending
                        .remove(&swap_id)
                        .ok_or(CoordinatorError::MissingLockData)?
                };

                // Validate timeout has enough remaining time.
                if self.min_timeout_secs > 0 {
                    let timeout_bytes: [u8; 8] = lock_data.timeout.0[24..32]
                        .try_into()
                        .unwrap_or([0u8; 8]);
                    let timeout_ts = u64::from_be_bytes(timeout_bytes);
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let remaining = timeout_ts.saturating_sub(now);
                    if remaining < self.min_timeout_secs {
                        return Err(CoordinatorError::TimeoutTooShort {
                            minimum_remaining: self.min_timeout_secs,
                            actual_remaining: remaining,
                        });
                    }
                }

                let announcement = verify_swap(
                    &first_submission,
                    &submission,
                    &first_lock_data,
                    &lock_data,
                )?;

                // Post announcement on the TeeLock chain
                let announcement_chain = self
                    .chains
                    .get(&self.announcement_chain_id)
                    .ok_or(CoordinatorError::UnknownChain(self.announcement_chain_id))?;
                let tx_receipt = announcement_chain.announce_swap(&announcement).await?;

                Ok(SubmissionResult::Verified {
                    announcement,
                    tx_receipt,
                })
            }
        }
    }

    /// Check if a pending (first-party) submission exists for this swap.
    pub async fn has_pending(&self, swap_id: B256) -> Result<bool, CoordinatorError> {
        Ok(self.store.has_pending(swap_id).await?)
    }

    /// Retrieve a swap announcement from the announcement chain.
    pub async fn get_announcement(
        &self,
        swap_id: B256,
    ) -> Result<SwapAnnouncement, CoordinatorError> {
        let chain = self
            .chains
            .get(&self.announcement_chain_id)
            .ok_or(CoordinatorError::UnknownChain(self.announcement_chain_id))?;
        Ok(chain.get_announcement(swap_id).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::merkle_tree::LocalMerkleTree;
    use crate::adapters::memory_store::InMemorySwapStore;
    use crate::adapters::mock_chain::MockChainPort;
    use crate::domain::note::Note;
    use crate::domain::stealth::MetaKeyPair;
    use crate::domain::swap::SwapTerms;
    use crate::party::prepare_lock;

    /// Test fixture providing two parties, swap terms, locked notes, submissions,
    /// and lock data for coordinator testing.
    struct TestFixture {
        sub_a: PartySubmission,
        sub_b: PartySubmission,
        lock_data_a: SwapLockData,
        lock_data_b: SwapLockData,
        swap_id: B256,
    }

    impl TestFixture {
        fn new() -> Self {
            let mut rng = ark_std::test_rng();
            let meta_a = MetaKeyPair::generate(&mut rng);
            let meta_b = MetaKeyPair::generate(&mut rng);

            let terms = SwapTerms::new(
                B256::left_padding_from(&[1]),    // chain_id_a
                B256::left_padding_from(&[2]),    // chain_id_b
                1000,                              // value_a (USD)
                50,                                // value_b (BOND)
                B256::repeat_byte(0x01),           // asset_id_a
                B256::repeat_byte(0x02),           // asset_id_b
                B256::left_padding_from(&[0x00, 0x01, 0x51, 0x80]), // timeout ~24h
                meta_a.pk_x(),
                meta_b.pk_x(),
                B256::repeat_byte(0xFF),           // nonce
            );

            // Fund and lock Party A
            let mut tree_a = LocalMerkleTree::new();
            let note_a = Note::new(
                terms.chain_id_a, terms.value_a, terms.asset_id_a,
                meta_a.pk_x(), B256::ZERO, B256::ZERO,
                &mut rng,
            );
            let leaf_idx_a = tree_a.len() as u64;
            tree_a.insert_commitment(&note_a.commitment());
            let proof_a = tree_a.generate_proof(leaf_idx_a).unwrap();
            let root_a = tree_a.current_root().unwrap();

            let lock_a = prepare_lock(
                &terms, &meta_a, &meta_b.pk.into(),
                &note_a, &proof_a, root_a,
                &mut rng,
            );

            // Fund and lock Party B
            let mut tree_b = LocalMerkleTree::new();
            let note_b = Note::new(
                terms.chain_id_b, terms.value_b, terms.asset_id_b,
                meta_b.pk_x(), B256::ZERO, B256::ZERO,
                &mut rng,
            );
            let leaf_idx_b = tree_b.len() as u64;
            tree_b.insert_commitment(&note_b.commitment());
            let proof_b = tree_b.generate_proof(leaf_idx_b).unwrap();
            let root_b = tree_b.current_root().unwrap();

            let lock_b = prepare_lock(
                &terms, &meta_b, &meta_a.pk.into(),
                &note_b, &proof_b, root_b,
                &mut rng,
            );

            // Build lock data from witness (simulating on-chain SwapNoteLocked events)
            let lock_data_a = SwapLockData {
                commitment: lock_a.locked_note.commitment().0,
                timeout: lock_a.witness.timeout,
                pk_stealth: lock_a.witness.pk_stealth,
                h_swap: lock_a.witness.h_swap,
                h_r: lock_a.witness.h_r,
                h_meta: lock_a.witness.h_meta,
                h_enc: lock_a.witness.h_enc,
            };

            let lock_data_b = SwapLockData {
                commitment: lock_b.locked_note.commitment().0,
                timeout: lock_b.witness.timeout,
                pk_stealth: lock_b.witness.pk_stealth,
                h_swap: lock_b.witness.h_swap,
                h_r: lock_b.witness.h_r,
                h_meta: lock_b.witness.h_meta,
                h_enc: lock_b.witness.h_enc,
            };

            Self {
                sub_a: lock_a.submission,
                sub_b: lock_b.submission,
                lock_data_a,
                lock_data_b,
                swap_id: terms.swap_id,
            }
        }
    }

    // ── verify_swap tests ──

    #[test]
    fn test_verify_swap_happy_path() {
        let f = TestFixture::new();
        let result = verify_swap(&f.sub_a, &f.sub_b, &f.lock_data_a, &f.lock_data_b);
        assert!(result.is_ok());
    }

    #[test]
    fn test_announcement_fields_correct() {
        let f = TestFixture::new();
        let announcement = verify_swap(&f.sub_a, &f.sub_b, &f.lock_data_a, &f.lock_data_b).unwrap();

        assert_eq!(announcement.swap_id, f.swap_id);
        assert_eq!(announcement.ephemeral_key_a, f.sub_a.ephemeral_pubkey);
        assert_eq!(announcement.ephemeral_key_b, f.sub_b.ephemeral_pubkey);
        assert_eq!(announcement.encrypted_salt_a, f.sub_a.encrypted_salt);
        assert_eq!(announcement.encrypted_salt_b, f.sub_b.encrypted_salt);
    }

    #[test]
    fn test_role_determination_order_independent() {
        let f = TestFixture::new();

        // Submit B first, then A (reversed order)
        let result = verify_swap(&f.sub_b, &f.sub_a, &f.lock_data_b, &f.lock_data_a);
        assert!(result.is_ok());

        let announcement = result.unwrap();
        // Announcement should still have A's key as ephemeral_key_a
        assert_eq!(announcement.ephemeral_key_a, f.sub_a.ephemeral_pubkey);
        assert_eq!(announcement.ephemeral_key_b, f.sub_b.ephemeral_pubkey);
    }

    #[test]
    fn test_swap_id_mismatch_rejected() {
        let f = TestFixture::new();
        let mut sub_b_bad = f.sub_b.clone();
        sub_b_bad.swap_id = B256::repeat_byte(0xDE);

        let result = verify_swap(&f.sub_a, &sub_b_bad, &f.lock_data_a, &f.lock_data_b);
        assert!(matches!(result, Err(Mismatch::SwapIdMismatch)));
    }

    #[test]
    fn test_nonce_mismatch_rejected() {
        let f = TestFixture::new();
        let mut sub_b_bad = f.sub_b.clone();
        sub_b_bad.nonce = B256::repeat_byte(0xDE);

        let result = verify_swap(&f.sub_a, &sub_b_bad, &f.lock_data_a, &f.lock_data_b);
        assert!(matches!(result, Err(Mismatch::NonceMismatch)));
    }

    #[test]
    fn test_commitment_mismatch_rejected() {
        let f = TestFixture::new();
        let mut sub_a_bad = f.sub_a.clone();
        sub_a_bad.note_details.value = 9999; // tamper with value

        let result = verify_swap(&sub_a_bad, &f.sub_b, &f.lock_data_a, &f.lock_data_b);
        // Role determination will fail because tampered value changes the swap_id recomputation
        assert!(result.is_err());
    }

    #[test]
    fn test_binding_h_swap_mismatch() {
        let f = TestFixture::new();
        let mut lock_a_bad = f.lock_data_a.clone();
        lock_a_bad.h_swap = B256::repeat_byte(0xDE);

        let result = verify_swap(&f.sub_a, &f.sub_b, &lock_a_bad, &f.lock_data_b);
        assert!(matches!(
            result,
            Err(Mismatch::BindingMismatch { party: "A", binding: "h_swap" })
        ));
    }

    #[test]
    fn test_binding_h_r_mismatch() {
        let f = TestFixture::new();
        let mut lock_a_bad = f.lock_data_a.clone();
        lock_a_bad.h_r = B256::repeat_byte(0xDE);

        let result = verify_swap(&f.sub_a, &f.sub_b, &lock_a_bad, &f.lock_data_b);
        assert!(matches!(
            result,
            Err(Mismatch::BindingMismatch { party: "A", binding: "h_r" })
        ));
    }

    #[test]
    fn test_binding_h_meta_mismatch() {
        let f = TestFixture::new();
        let mut lock_b_bad = f.lock_data_b.clone();
        lock_b_bad.h_meta = B256::repeat_byte(0xDE);

        let result = verify_swap(&f.sub_a, &f.sub_b, &f.lock_data_a, &lock_b_bad);
        assert!(matches!(
            result,
            Err(Mismatch::BindingMismatch { party: "B", binding: "h_meta" })
        ));
    }

    #[test]
    fn test_binding_h_enc_mismatch() {
        let f = TestFixture::new();
        let mut lock_a_bad = f.lock_data_a.clone();
        lock_a_bad.h_enc = B256::repeat_byte(0xDE);

        let result = verify_swap(&f.sub_a, &f.sub_b, &lock_a_bad, &f.lock_data_b);
        assert!(matches!(
            result,
            Err(Mismatch::BindingMismatch { party: "A", binding: "h_enc" })
        ));
    }

    #[test]
    fn test_swap_id_recomputation_mismatch() {
        let f = TestFixture::new();
        // Tamper with note value but fix commitment to match (so commitment check passes
        // but swap_id recomputation fails). Easiest: tamper lock_data commitment to match
        // the tampered note, so commitment check passes but swap_id recomputation fails.
        let mut sub_a_bad = f.sub_a.clone();
        sub_a_bad.note_details.value = 9999;
        let tampered_commitment = commitment_hash(&sub_a_bad.note_details);
        let mut lock_a_fixed = f.lock_data_a.clone();
        lock_a_fixed.commitment = tampered_commitment;

        let result = verify_swap(&sub_a_bad, &f.sub_b, &lock_a_fixed, &f.lock_data_b);
        assert!(matches!(
            result,
            Err(Mismatch::SwapIdRecomputationFailed)
        ));
    }

    #[test]
    fn test_timeout_mismatch_rejected() {
        let f = TestFixture::new();
        let mut lock_a_bad = f.lock_data_a.clone();
        lock_a_bad.timeout = B256::repeat_byte(0xDE);

        let result = verify_swap(&f.sub_a, &f.sub_b, &lock_a_bad, &f.lock_data_b);
        assert!(matches!(
            result,
            Err(Mismatch::TimeoutLockMismatch { .. })
        ));
    }

    // ── handle_submission tests (with MockChainPort) ──

    /// Create a coordinator pre-populated with on-chain lock data from the fixture.
    async fn create_test_coordinator(
        f: &TestFixture,
    ) -> SwapCoordinator<MockChainPort, InMemorySwapStore> {
        let chain_a = MockChainPort::new();
        chain_a
            .insert_lock_data(f.lock_data_a.commitment, f.lock_data_a.clone())
            .await;

        let chain_b = MockChainPort::new();
        chain_b
            .insert_lock_data(f.lock_data_b.commitment, f.lock_data_b.clone())
            .await;

        let chain_id_a = f.sub_a.note_details.chain_id;
        let chain_id_b = f.sub_b.note_details.chain_id;

        let mut chains = HashMap::new();
        chains.insert(chain_id_a, chain_a);
        chains.insert(chain_id_b, chain_b);

        SwapCoordinator::new(InMemorySwapStore::new(), chains, chain_id_a)
    }

    #[tokio::test]
    async fn test_first_submission_returns_pending() {
        let f = TestFixture::new();
        let coordinator = create_test_coordinator(&f).await;

        let result = coordinator
            .handle_submission(f.sub_a)
            .await
            .unwrap();

        assert!(matches!(result, SubmissionResult::Pending));
    }

    #[tokio::test]
    async fn test_second_submission_returns_verified() {
        let f = TestFixture::new();
        let coordinator = create_test_coordinator(&f).await;

        coordinator
            .handle_submission(f.sub_a.clone())
            .await
            .unwrap();

        let result = coordinator
            .handle_submission(f.sub_b.clone())
            .await
            .unwrap();

        match result {
            SubmissionResult::Verified { announcement, tx_receipt } => {
                assert_eq!(announcement.swap_id, f.swap_id);
                assert!(tx_receipt.success);
            }
            SubmissionResult::Pending => panic!("Expected Verified, got Pending"),
        }
    }

    #[tokio::test]
    async fn test_handle_submission_order_independent() {
        let f = TestFixture::new();
        let coordinator = create_test_coordinator(&f).await;

        // Submit B first, then A
        coordinator
            .handle_submission(f.sub_b.clone())
            .await
            .unwrap();

        let result = coordinator
            .handle_submission(f.sub_a.clone())
            .await
            .unwrap();

        match result {
            SubmissionResult::Verified { announcement, .. } => {
                assert_eq!(announcement.swap_id, f.swap_id);
                assert_eq!(announcement.ephemeral_key_a, f.sub_a.ephemeral_pubkey);
                assert_eq!(announcement.ephemeral_key_b, f.sub_b.ephemeral_pubkey);
            }
            SubmissionResult::Pending => panic!("Expected Verified, got Pending"),
        }
    }

    #[tokio::test]
    async fn test_chain_read_failure() {
        let f = TestFixture::new();

        // Create coordinator with empty chains (no lock data inserted)
        let chain_a = MockChainPort::new();
        let chain_b = MockChainPort::new();

        let chain_id_a = f.sub_a.note_details.chain_id;
        let chain_id_b = f.sub_b.note_details.chain_id;

        let mut chains = HashMap::new();
        chains.insert(chain_id_a, chain_a);
        chains.insert(chain_id_b, chain_b);

        let coordinator = SwapCoordinator::new(InMemorySwapStore::new(), chains, chain_id_a);

        let result = coordinator.handle_submission(f.sub_a).await;
        assert!(matches!(result, Err(CoordinatorError::Chain(_))));
    }

    #[tokio::test]
    async fn test_timeout_too_short_rejected() {
        let f = TestFixture::new();

        let chain_a = MockChainPort::new();
        chain_a
            .insert_lock_data(f.lock_data_a.commitment, f.lock_data_a.clone())
            .await;

        let chain_b = MockChainPort::new();
        chain_b
            .insert_lock_data(f.lock_data_b.commitment, f.lock_data_b.clone())
            .await;

        let chain_id_a = f.sub_a.note_details.chain_id;
        let chain_id_b = f.sub_b.note_details.chain_id;

        let mut chains = HashMap::new();
        chains.insert(chain_id_a, chain_a);
        chains.insert(chain_id_b, chain_b);

        // Set a high minimum so the fixture's timeout is rejected
        let coordinator = SwapCoordinator::new(InMemorySwapStore::new(), chains, chain_id_a)
            .with_min_timeout(999_999_999);

        // First submission succeeds (timeout check is on the second)
        coordinator
            .handle_submission(f.sub_a.clone())
            .await
            .unwrap();

        let result = coordinator.handle_submission(f.sub_b.clone()).await;
        assert!(matches!(
            result,
            Err(CoordinatorError::TimeoutTooShort { .. })
        ));
    }

    #[tokio::test]
    async fn test_unknown_chain_rejected() {
        let f = TestFixture::new();

        // Create coordinator with only chain_a, no chain_b
        let chain_a = MockChainPort::new();
        chain_a
            .insert_lock_data(f.lock_data_a.commitment, f.lock_data_a.clone())
            .await;

        let chain_id_a = f.sub_a.note_details.chain_id;

        let mut chains = HashMap::new();
        chains.insert(chain_id_a, chain_a);

        let coordinator = SwapCoordinator::new(InMemorySwapStore::new(), chains, chain_id_a);

        // Party B's submission references chain_b which is not registered
        let result = coordinator.handle_submission(f.sub_b).await;
        assert!(matches!(result, Err(CoordinatorError::UnknownChain(_))));
    }
}
