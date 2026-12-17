//! SPC's `stale_epoch_proof_rejected` under the PQ profile, against this PoC's contracts.
//! Each proof request is assigned to its Binius64 circuit (`harness_request_check`) before SPC's
//! mock prover proves it.

use shielded_pool_pq::witness::check as harness_request_check;

#[rustfmt::skip]
#[path = "../../shielded-pool-compliance/tests/stale_epoch_proof_rejected.rs"]
mod spc;
