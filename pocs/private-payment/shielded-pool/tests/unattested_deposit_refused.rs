//! A deposit for a key the operator never attested: the depositor proves membership
//! of an attestation tree she built, the pool checks the proof against the
//! registry's root instead, and the verifier refuses it. Records
//! `traces/shielded_pool_unattested_deposit_refused.jsonl`.
//!
//! ```bash
//! cargo test --test unattested_deposit_refused -- --nocapture
//! ```

mod common;

use common::Stage;
use shielded_pool_core::scenario::UNATTESTED_DEPOSIT_REFUSED;

#[tokio::test]
async fn unattested_deposit_refused() {
    Stage::play(&UNATTESTED_DEPOSIT_REFUSED).await.finish();
}
