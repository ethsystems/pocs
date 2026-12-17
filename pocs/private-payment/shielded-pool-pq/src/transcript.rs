//! The verifier calldata back to the Rust transcript layout: the inverse of `tape::to_calldata`.
//!
//! The pool sees only the calldata, so `BiniusProver::verify` checks exactly those bytes: it
//! decodes them (`pq_calldata`), writes the parts back in the order the Rust verifier reads them,
//! and runs the Rust verifier on the result. The order is the replay's of `tape.rs` (transcript
//! rows 1–16, then the advice); a Part A element is big-endian on the wire and little-endian
//! in the transcript, and a nonce is 5 bytes on the wire and a `u64` in the transcript.

use binius_iop::pcs::params::PcsParams;
use pq_calldata::{
    Elem,
    ProofParts,
    SALT,
};

/// T0 and T1 leaves carry a salt (SPEC.md Hash suite); the F-trees and the setup tree do not.
const SALTED_TREES: usize = 2;

fn put_le(out: &mut Vec<u8>, elems: &[Elem]) {
    elems.iter().for_each(|e| out.extend_from_slice(e));
}

/// Part A bytes: each 16-byte element reversed.
fn put_be(out: &mut Vec<u8>, bytes: &[u8]) {
    for e in bytes.as_chunks::<16>().0 {
        out.extend(e.iter().rev());
    }
}

/// The transcript of `parts` for the verifier with `pcs`.
pub fn from_parts(pcs: &PcsParams, parts: &ProofParts) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&parts.t0_root);
    put_le(&mut out, &parts.inner_f3);
    put_le(&mut out, &parts.holo_inner);
    out.extend_from_slice(&parts.t1_root);
    put_le(&mut out, &parts.outer);
    put_le(&mut out, &parts.sigma);
    out.extend_from_slice(&parts.nonce_gamma.to_le_bytes());
    put_le(&mut out, &parts.phase_a);
    put_le(&mut out, &parts.claims);
    put_le(&mut out, &parts.outer_gkr);
    put_le(&mut out, &parts.a_prime);
    out.extend_from_slice(&parts.nonce_r.to_le_bytes());

    let pb = &parts.phase_b;
    let (mut roots, mut nonces) = (0, pb.nonces.iter());
    for round in 1..=pcs.log_dim() {
        out.extend_from_slice(&pb.c[round - 1]);
        if roots < pcs.fold_arities().len() && round == pcs.commit_round(roots + 1) {
            out.extend_from_slice(&pb.roots[roots]);
            roots += 1;
        }
        if round == pcs.terminal_round() {
            put_le(&mut out, &pb.terminal);
        }
        if round <= pcs.n_oracle_folds() {
            out.extend_from_slice(
                &nonces
                    .next()
                    .expect("a nonce per oracle fold")
                    .to_le_bytes(),
            );
        }
    }
    out.extend_from_slice(&parts.nonce_q.to_le_bytes());
    put_le(&mut out, &parts.terminal_sc);

    let hints: Vec<u8> = parts.hints.concat();
    put_be(&mut out, &hints);
    for (t, tree) in parts.trees.iter().enumerate() {
        if t < SALTED_TREES {
            let leaf = tree.leaves.len() / usize::from(tree.m);
            for chunk in tree.leaves.chunks(leaf) {
                out.extend_from_slice(&chunk[..SALT]);
                put_be(&mut out, &chunk[SALT..]);
            }
        } else {
            put_be(&mut out, &tree.leaves);
        }
        tree.siblings.iter().for_each(|s| out.extend_from_slice(s));
    }
    out
}
