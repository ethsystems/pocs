//! `BiniusProver::verify` on the proof field of each build's committed KAT proof (the bytes the
//! pool receives, generated in-process by `BiniusProver::kat_proof`): the Rust verifier accepts
//! it, the calldata decodes back to the committed transcript exactly, and every rule of SPEC.md
//! Proof field rejects; a circuit without a build is a typed error. Live proving is the E2E's
//! (`tests/e2e_anvil.rs`).

use std::{
    fs,
    path::PathBuf,
};

use pq_calldata::{
    DecodeError,
    EncodeError,
    Proof,
    Section,
    VkCore,
    encode,
};
use shielded_pool_compliance_core::{
    error::ProverError,
    policy::PolicyVersion,
    ports::prover::{
        Circuit,
        CircuitProof,
        Prover,
    },
    types::Bytes32,
};
use shielded_pool_pq::{
    BiniusProver,
    CircuitBuild,
    Error,
    binius_prover::VERSION,
};

/// Every committed build, as the circuit and policy that select it.
const BUILDS: [(Circuit, PolicyVersion); 7] = [
    (Circuit::Deposit, PolicyVersion::V1),
    (Circuit::Transfer, PolicyVersion::V1),
    (Circuit::Withdraw, PolicyVersion::V1),
    (Circuit::Deposit, PolicyVersion::V2),
    (Circuit::Transfer, PolicyVersion::V2),
    (Circuit::Withdraw, PolicyVersion::V2),
    (Circuit::WithdrawBlocked, PolicyVersion::V1),
];

#[test]
fn builds_are_every_circuit_build() {
    assert_eq!(
        BUILDS.map(|(circuit, policy)| CircuitBuild::of(circuit, policy)),
        CircuitBuild::ALL
    );
}

fn kat_proof(circuit: Circuit, policy: PolicyVersion) -> CircuitProof {
    BiniusProver::committed(policy)
        .kat_proof(circuit)
        .expect("the committed proof converts")
}

#[test]
fn each_committed_proof_verifies_and_rejects_each_change() {
    for (circuit, policy) in BUILDS {
        let build = CircuitBuild::of(circuit, policy).name();
        let prover = BiniusProver::committed(policy);
        let proof = kat_proof(circuit, policy);
        assert_eq!(proof.proof[0], VERSION, "{build}");
        assert!(
            prover.verify(circuit, &proof).expect("verifies"),
            "{build}: the committed proof"
        );

        let rejects = |p: CircuitProof, what: &str| {
            assert!(
                !prover.verify(circuit, &p).expect("answers"),
                "{build}: {what}"
            );
        };
        let mut p = proof.clone();
        p.proof[0] = 1;
        rejects(p, "the UltraHonk version byte");

        let mut p = proof.clone();
        p.proof.remove(0);
        rejects(p, "no version byte");

        let mut p = proof.clone();
        let mut last: [u8; 32] = (*p.public_inputs.last().expect("inputs")).into();
        last[31] ^= 1;
        *p.public_inputs.last_mut().expect("inputs") = Bytes32::from(last);
        rejects(p, "an input other than the statement");

        let mut p = proof.clone();
        p.public_inputs.pop();
        rejects(p, "one input short");

        let mut p = proof.clone();
        *p.proof.last_mut().expect("bytes") ^= 1;
        rejects(p, "the last proof byte changed");

        let mut p = proof.clone();
        let front_end = 1 + 32 * p.public_inputs.len() + 100;
        p.proof[front_end] ^= 1;
        rejects(p, "a byte of the front end's part changed");

        let mut p = proof.clone();
        p.proof.push(0);
        rejects(p, "a trailing byte");

        let mut p = proof.clone();
        p.proof.truncate(p.proof.len() - 1);
        rejects(p, "a truncated proof");
    }
}

#[test]
fn each_committed_calldata_decodes_to_the_committed_transcript() {
    let kat = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("crates/pq-gated-circuit/tests/kat");
    for (circuit, policy) in BUILDS {
        let build = CircuitBuild::of(circuit, policy).name();
        let transcript =
            fs::read(kat.join(format!("{build}-production.proof"))).expect("committed");
        let field = kat_proof(circuit, policy).proof;
        assert_eq!(
            BiniusProver::committed(policy)
                .transcript_of(circuit, &field)
                .expect("decodes"),
            transcript,
            "{build}: the calldata decodes to the transcript byte for byte"
        );
    }
}

#[test]
fn a_circuit_without_a_build_is_a_typed_error() {
    let empty = tempfile::tempdir().expect("tempdir");
    let prover = BiniusProver::new(empty.path().to_path_buf(), PolicyVersion::V1);
    assert!(!prover.has_build(Circuit::Transfer));
    match prover.verify(
        Circuit::Transfer,
        &kat_proof(Circuit::Transfer, PolicyVersion::V1),
    ) {
        Err(ProverError::Backend(source)) => match source.downcast_ref::<Error>() {
            Some(Error::NoBuild(Circuit::Transfer)) => {}
            other => panic!("expected NoBuild(Transfer), got {other:?}"),
        },
        other => panic!("expected a backend error, got {other:?}"),
    }
}

/// The gated transfer's VK.
fn transfer_vk() -> VkCore {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("crates/pq-gated-circuit/tests/kat/gated-transfer.vk");
    VkCore::split(&fs::read(&path).expect("committed"))
        .expect("decodes")
        .0
}

/// The calldata of the gated transfer's proof field (the version byte dropped).
fn transfer_calldata() -> Vec<u8> {
    kat_proof(Circuit::Transfer, PolicyVersion::V1).proof[1..].to_vec()
}

#[test]
fn the_committed_proof_decodes_and_re_encodes_byte_for_byte() {
    let vk = transfer_vk();
    let calldata = transfer_calldata();
    let proof = Proof::try_from((&vk, calldata.as_slice())).expect("the proof decodes");
    assert_eq!(encode(&vk, &proof.to_parts(&vk)), Ok(calldata));
}

#[test]
fn a_truncated_or_extended_proof_is_rejected() {
    let vk = transfer_vk();
    let calldata = transfer_calldata();
    for len in [0, 1, calldata.len() / 2, calldata.len() - 1] {
        assert_eq!(
            Proof::try_from((&vk, &calldata[..len])).map(|_| ()),
            Err(DecodeError::Truncated),
            "{len} bytes"
        );
    }
    let mut long = calldata;
    long.push(0);
    assert_eq!(
        Proof::try_from((&vk, long.as_slice())).map(|_| ()),
        Err(DecodeError::Trailing)
    );
}

#[test]
fn an_oversize_tree_count_is_rejected_before_it_sizes_anything() {
    let vk = transfer_vk();
    let mut calldata = transfer_calldata();
    let a2 = usize::try_from(vk.a2_offset()).expect("fits");
    calldata[a2] = u8::try_from(vk.queries() + 1).expect("q < 255");
    assert!(matches!(
        Proof::try_from((&vk, calldata.as_slice())),
        Err(DecodeError::BadM(tree)) if tree.index() == 0
    ));
}

/// F_1's `v, n` rewritten to `v − 13, n + 8` keeps every length: 13 values are 8 siblings.
#[test]
fn a_value_count_the_m_counts_do_not_force_is_rejected() {
    let vk = transfer_vk();
    let mut calldata = transfer_calldata();
    let e = usize::try_from(vk.a2_offset()).expect("fits") + 2 * pq_calldata::A2_ENTRY;
    let v = u16::from_be_bytes([calldata[e + 1], calldata[e + 2]]) - 13;
    let n = u16::from_be_bytes([calldata[e + 3], calldata[e + 4]]) + 8;
    calldata[e + 1..e + 3].copy_from_slice(&v.to_be_bytes());
    calldata[e + 3..e + 5].copy_from_slice(&n.to_be_bytes());
    assert!(matches!(
        Proof::try_from((&vk, calldata.as_slice())),
        Err(DecodeError::BadV(tree)) if tree.index() == 2
    ));
}

#[test]
fn a_sibling_count_above_the_tree_depth_is_rejected() {
    let vk = transfer_vk();
    let mut calldata = transfer_calldata();
    let e = usize::try_from(vk.a2_offset()).expect("fits");
    calldata[e + 3..e + 5].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(matches!(
        Proof::try_from((&vk, calldata.as_slice())),
        Err(DecodeError::BadN(tree)) if tree.index() == 0
    ));
}

#[test]
fn the_encoder_rejects_parts_that_do_not_fit_the_vk() {
    let vk = transfer_vk();
    let calldata = transfer_calldata();
    let parts = Proof::try_from((&vk, calldata.as_slice()))
        .expect("the proof decodes")
        .to_parts(&vk);
    let mut bad = parts.clone();
    bad.statement.pop();
    assert_eq!(
        encode(&vk, &bad),
        Err(EncodeError::Section(Section::Statement))
    );
    let mut bad = parts.clone();
    bad.nonce_gamma = 1 << 40;
    assert_eq!(encode(&vk, &bad), Err(EncodeError::NonceTooLarge));
    let mut bad = parts;
    bad.trees[0].m = 0;
    assert!(matches!(
        encode(&vk, &bad),
        Err(EncodeError::Counts(DecodeError::BadM(tree))) if tree.index() == 0
    ));
}
