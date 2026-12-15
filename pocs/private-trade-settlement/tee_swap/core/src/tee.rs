//! The TEE's checks, without its server or chain access: it matches two submissions
//! against the two locks they name and, when every check passes, builds the
//! announcement that releases both keys.

use alloy_primitives::B256;

use crate::{
    crypto::poseidon::{
        bind_enc,
        bind_meta,
        bind_r,
        bind_swap,
        commitment_hash,
        swap_id_hash,
    },
    domain::swap::{
        PartySubmission,
        SwapAnnouncement,
    },
};

/// On-chain lock data read from a `SwapNoteLocked` event.
///
/// The TEE reads this to verify binding commitments against off-chain submissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapLockData {
    /// Commitment of the locked note
    pub commitment: B256,
    /// Timeout timestamp
    pub timeout: B256,
    /// Stealth address (owner of the locked note)
    pub pk_stealth: B256,
    /// Binding commitment: H(DOMAIN_BIND_SWAP, swap_id, salt)
    pub h_swap: B256,
    /// Binding commitment: H(DOMAIN_BIND_R, R.x)
    pub h_r: B256,
    /// Binding commitment: H(DOMAIN_BIND_META, pk_meta.x, salt)
    pub h_meta: B256,
    /// Binding commitment: H(DOMAIN_BIND_ENC, encrypted_salt)
    pub h_enc: B256,
}

/// Minimal transaction receipt for PoC.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TxReceipt {
    pub tx_hash: B256,
    pub success: bool,
}

/// Why the TEE refuses a pair of submissions.
#[derive(Debug, thiserror::Error)]
pub enum Mismatch {
    #[error("swap_id mismatch: submissions reference different swaps")]
    SwapIdMismatch,

    #[error("nonce mismatch between submissions")]
    NonceMismatch,

    #[error(
        "commitment mismatch for {party}: recomputed {recomputed}, on-chain {on_chain}"
    )]
    CommitmentMismatch {
        party: &'static str,
        recomputed: B256,
        on_chain: B256,
    },

    #[error("binding commitment mismatch for {party}: {binding} check failed")]
    BindingMismatch {
        party: &'static str,
        binding: &'static str,
    },

    #[error("swap_id does not match recomputed value from note details")]
    SwapIdRecomputationFailed,

    #[error("timeout mismatch between notes: a={timeout_a}, b={timeout_b}")]
    TimeoutMismatch { timeout_a: B256, timeout_b: B256 },

    #[error(
        "timeout mismatch: note timeout {note} does not match on-chain lock {on_chain}"
    )]
    TimeoutLockMismatch { note: B256, on_chain: B256 },
}

/// Pure hash-only verification of two swap submissions against on-chain lock data.
///
/// Implements SPEC §Phase 2 — the TEE's verification logic. No elliptic curve
/// operations; only Poseidon hash comparisons.
///
/// The two submissions may arrive in either order (A first or B first).
/// Role determination is performed internally by trying both orderings
/// when recomputing the swap_id.
pub fn verify_swap(
    sub_1: &PartySubmission,
    sub_2: &PartySubmission,
    lock_1: &SwapLockData,
    lock_2: &SwapLockData,
) -> Result<SwapAnnouncement, Mismatch> {
    // ── Step 1: Swap ID and nonce agreement ──
    if sub_1.swap_id != sub_2.swap_id {
        return Err(Mismatch::SwapIdMismatch);
    }
    if sub_1.nonce != sub_2.nonce {
        return Err(Mismatch::NonceMismatch);
    }

    let swap_id = sub_1.swap_id;
    let nonce = sub_1.nonce;

    // ── Step 2: Determine roles (A vs B) via swap_id recomputation ──
    // The swap_id_hash is order-dependent. Try (sub_1=A, sub_2=B) first.
    // pk_meta is derived from fallback_owner (each party sets fallback_owner = own_pk_meta.x).
    let timeout = sub_1.note_details.timeout;

    let (sub_a, sub_b, lock_a, lock_b) =
        determine_roles(sub_1, sub_2, lock_1, lock_2, timeout, nonce, swap_id)?;

    // ── Step 3: Commitment correctness ──
    verify_commitment(sub_a, lock_a, "A")?;
    verify_commitment(sub_b, lock_b, "B")?;

    // ── Step 4: Binding commitment openings (4 checks per party) ──
    let pk_meta_a = sub_a.note_details.fallback_owner;
    let pk_meta_b = sub_b.note_details.fallback_owner;

    verify_bindings(sub_a, lock_a, swap_id, pk_meta_b, "A")?;
    verify_bindings(sub_b, lock_b, swap_id, pk_meta_a, "B")?;

    // ── Step 5: Timeout consistency ──
    if sub_a.note_details.timeout != sub_b.note_details.timeout {
        return Err(Mismatch::TimeoutMismatch {
            timeout_a: sub_a.note_details.timeout,
            timeout_b: sub_b.note_details.timeout,
        });
    }
    if lock_a.timeout != sub_a.note_details.timeout {
        return Err(Mismatch::TimeoutLockMismatch {
            note: sub_a.note_details.timeout,
            on_chain: lock_a.timeout,
        });
    }
    if lock_b.timeout != sub_b.note_details.timeout {
        return Err(Mismatch::TimeoutLockMismatch {
            note: sub_b.note_details.timeout,
            on_chain: lock_b.timeout,
        });
    }

    // ── Step 6: Construct announcement ──
    Ok(SwapAnnouncement {
        swap_id,
        ephemeral_key_a: sub_a.ephemeral_pubkey,
        ephemeral_key_b: sub_b.ephemeral_pubkey,
        encrypted_salt_a: sub_a.encrypted_salt,
        encrypted_salt_b: sub_b.encrypted_salt,
    })
}

/// Determine which submission is Party A and which is Party B by recomputing
/// the swap_id from note details in both orderings.
fn determine_roles<'a>(
    sub_1: &'a PartySubmission,
    sub_2: &'a PartySubmission,
    lock_1: &'a SwapLockData,
    lock_2: &'a SwapLockData,
    timeout: B256,
    nonce: B256,
    expected_swap_id: B256,
) -> Result<
    (
        &'a PartySubmission,
        &'a PartySubmission,
        &'a SwapLockData,
        &'a SwapLockData,
    ),
    Mismatch,
> {
    // Try ordering: sub_1 = A, sub_2 = B
    let try_1_as_a = swap_id_hash(
        sub_1.note_details.value,
        sub_1.note_details.asset_id,
        sub_1.note_details.chain_id,
        sub_2.note_details.value,
        sub_2.note_details.asset_id,
        sub_2.note_details.chain_id,
        timeout,
        sub_1.note_details.fallback_owner,
        sub_2.note_details.fallback_owner,
        nonce,
    );

    if try_1_as_a == expected_swap_id {
        return Ok((sub_1, sub_2, lock_1, lock_2));
    }

    // Try ordering: sub_2 = A, sub_1 = B
    let try_2_as_a = swap_id_hash(
        sub_2.note_details.value,
        sub_2.note_details.asset_id,
        sub_2.note_details.chain_id,
        sub_1.note_details.value,
        sub_1.note_details.asset_id,
        sub_1.note_details.chain_id,
        timeout,
        sub_2.note_details.fallback_owner,
        sub_1.note_details.fallback_owner,
        nonce,
    );

    if try_2_as_a == expected_swap_id {
        return Ok((sub_2, sub_1, lock_2, lock_1));
    }

    Err(Mismatch::SwapIdRecomputationFailed)
}

/// Verify that recomputed commitment from note details matches on-chain lock data.
fn verify_commitment(
    sub: &PartySubmission,
    lock: &SwapLockData,
    party: &'static str,
) -> Result<(), Mismatch> {
    let recomputed = commitment_hash(&sub.note_details);
    if recomputed != lock.commitment {
        return Err(Mismatch::CommitmentMismatch {
            party,
            recomputed,
            on_chain: lock.commitment,
        });
    }
    Ok(())
}

/// Verify the 4 binding commitments for a party's submission against on-chain lock data.
///
/// - h_swap: binds deposit to this specific swap
/// - h_r: binds to the ephemeral public key R
/// - h_meta: binds to the counterparty's meta public key
/// - h_enc: binds to the encrypted salt
fn verify_bindings(
    sub: &PartySubmission,
    lock: &SwapLockData,
    swap_id: B256,
    counterparty_pk_meta: B256,
    party: &'static str,
) -> Result<(), Mismatch> {
    if bind_swap(swap_id, sub.note_details.salt) != lock.h_swap {
        return Err(Mismatch::BindingMismatch {
            party,
            binding: "h_swap",
        });
    }

    if bind_r(sub.ephemeral_pubkey) != lock.h_r {
        return Err(Mismatch::BindingMismatch {
            party,
            binding: "h_r",
        });
    }

    if bind_meta(counterparty_pk_meta, sub.note_details.salt) != lock.h_meta {
        return Err(Mismatch::BindingMismatch {
            party,
            binding: "h_meta",
        });
    }

    if bind_enc(sub.encrypted_salt) != lock.h_enc {
        return Err(Mismatch::BindingMismatch {
            party,
            binding: "h_enc",
        });
    }

    Ok(())
}
