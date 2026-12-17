//! What the KAT binaries of the four circuits share: the scenario helpers, the failure collector,
//! and the gate (R10 setup, one production-grind proof, the committed files).
//!
//! The files of build `stem` under `tests/kat/`: `stem.vk`, `stem.setup`,
//! `stem-production.proof`, and `stem.statement` (the packed public inputs `P_0 ‖ … ‖ P_{n−1}`,
//! the statement the proof is for). The prover seed of each proof file is its entry in `KAT_SEEDS`.
//! The ignored gate tests recompute these files and fail unless each matches its pin or committed
//! copy; with `KAT_WRITE=1` they write them instead, to regenerate a build on purpose.
//! Setup and proof each run at nice 19 on 4 threads: `RAYON_NUM_THREADS=4 nice -n 19 cargo test
//! --release -j 4 -p pq-gated-circuit --test <binary> -- --ignored <test> --exact
//! --test-threads=1`.

#![allow(dead_code, reason = "each KAT binary uses a part")]

use std::{
    fs,
    path::PathBuf,
    time::Instant,
};

use binius_core::{
    constraint_system::{
        ConstraintSystem,
        ValueVec,
    },
    word::Word,
};
use binius_frontend::{
    Circuit,
    PopulateError,
};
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
    fiat_shamir::{
        CanSample,
        HasherChallenger,
    },
};
use hex_literal::hex;
use pq_calldata::BiniusProfile;
use pq_gated_circuit::{
    ATT_DEPTH,
    Attestation,
    Compliance,
    EPOCH_SECONDS,
    MAX_DEPTH,
    REV_DEPTH,
    Statement,
    reference::{
        self,
        LeanImt,
        aw,
    },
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
use sha2::{
    Digest as _,
    Sha256,
};
use shielded_pool_compliance_core::{
    NO_COUNTERPARTY,
    types::{
        Address,
        Bytes32,
    },
};

pub type B128 = binius_field::Ghash128b;
type Ch = HasherChallenger<KeccakFs>;
type Prover = ZKProver<OptimalPackedB128, Keccak26SaltedSuite, Keccak26Suite>;

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn kat_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/kat")
}

/// The encoding vectors, the one copy in the compliance pool's folder (SPEC.md Hashes).
pub fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../shielded-pool-compliance/vectors/encodings-v1.json")
}

// ---------------------------------------------------------------- scenarios

/// `SHA-256("pq-gated-circuit/kat/" ‖ label)`.
pub fn rnd(label: &str) -> Bytes32 {
    sha256(&[b"pq-gated-circuit/kat/", label.as_bytes()]).into()
}

pub fn address(label: &str) -> Address {
    <[u8; 20]>::try_from(&rnd(label).as_ref()[..20])
        .expect("20 bytes")
        .into()
}

pub const EPOCH: u64 = 20_437;

/// The registry's attester list (revocation slots 0, 1, 2): the subject's, an attester revoked
/// long ago, the recipient's.
pub fn attesters() -> [Address; 3] {
    [
        address("attester-a"),
        address("attester-c"),
        address("attester-b"),
    ]
}

/// An attestation under attester slot `attester`, valid from 3 epochs before [`EPOCH`] to 60
/// after; its openings are filled in by [`open_attestations`].
pub fn attestation(attester: usize, generation: u64, revoked_at: u64) -> Attestation {
    Attestation {
        attester: attesters()[attester],
        generation,
        issued_at: (EPOCH - 3) * EPOCH_SECONDS,
        expires_at: (EPOCH + 60) * EPOCH_SECONDS,
        proof_length: 0,
        index_bits: 0,
        path: [Bytes32::from([0; 32]); ATT_DEPTH],
        revoked_at,
        rev_slot: attester as u64,
        rev_path: [Bytes32::from([0; 32]); REV_DEPTH],
    }
}

/// The subject's spending key in every scenario.
pub fn spending_key() -> Bytes32 {
    rnd("spending-key")
}

/// A seq-1 compliance chain whose predecessor is a gated withdraw of 3e9 earlier in the epoch.
pub fn compliance_seq_1() -> Compliance {
    Compliance {
        seq: 1,
        prev: [3_000_000_000],
        flags_in: 0,
        cp_in: [*NO_COUNTERPARTY; 2],
        amt_in: [3_000_000_000, 0],
        exit_in: aw(&address("exit")),
        salt_in: rnd("cn-salt-in"),
        salt_out: rnd("cn-salt-out"),
        proof_length: 0,
        index_bits: 0,
        path: [Bytes32::from([0; 32]); MAX_DEPTH],
    }
}

/// Builds the attestation tree `[f0, the distinct leaves of (attestation, owner)…, f1]` and the
/// revocation tree over [`attesters`] with each instance's `revoked_at` (slot 1 revoked at 100),
/// and fills in every opening.
pub fn open_attestations(attestations: &mut [Attestation], owners: &[Bytes32]) {
    let mut leaves = vec![rnd("att-f0")];
    for (a, owner) in attestations.iter().zip(owners) {
        let leaf = a.leaf(owner);
        if !leaves.contains(&leaf) {
            leaves.push(leaf);
        }
    }
    leaves.push(rnd("att-f1"));
    let tree = LeanImt::new(&leaves);
    let mut revoked_at = [u64::MAX, 100, u64::MAX];
    for (a, owner) in attestations.iter_mut().zip(owners) {
        let index = leaves
            .iter()
            .position(|l| *l == a.leaf(owner))
            .expect("a leaf");
        pq_gated_circuit::reference::Opening {
            length: a.proof_length,
            index_bits: a.index_bits,
            siblings: a.path,
        } = tree.opening(index);
        revoked_at[a.rev_slot as usize] = a.revoked_at;
    }
    let rev_leaves = attesters()
        .iter()
        .zip(revoked_at)
        .map(|(a, at)| reference::rev_leaf(a, at))
        .collect::<Vec<_>>();
    let paths = reference::revocation_tree(&rev_leaves).paths;
    for a in attestations {
        a.rev_path = paths[a.rev_slot as usize];
    }
}

/// The commitment tree `[f0, leaves[0], f1, leaves[1], f2, …]`: `leaves[i]` at index `2i + 1`.
pub fn commitment_tree(leaves: &[Bytes32]) -> LeanImt {
    let mut all = vec![rnd("cm-f0")];
    for (i, leaf) in leaves.iter().enumerate() {
        all.push(*leaf);
        all.push(rnd(&format!("cm-f{}", i + 1)));
    }
    LeanImt::new(&all)
}

/// The assertions an assignment fails (paths without the root's `.`), after checking that the
/// constraint system agrees.
pub fn failures(
    circuit: &Circuit,
    (values, result): (ValueVec, Result<(), PopulateError>),
) -> Vec<String> {
    let verified = circuit.constraint_system().verify(&values);
    match result {
        Ok(()) => {
            verified.expect("a satisfying assignment satisfies the constraint system");
            Vec::new()
        }
        Err(error) => {
            assert!(verified.is_err(), "the constraint system must reject");
            assert_eq!(error.total, error.failures.len(), "every failure retained");
            error
                .failures
                .iter()
                .map(|f| f.path.trim_start_matches('.').to_string())
                .collect()
        }
    }
}

/// `(AND, IMUL, BMUL, private words)` and `(D0, D1, ℓM, τ, ℓπ, n_inout)`.
pub type Counts = ((usize, usize, usize, usize), (u8, u8, u8, u8, u8, u32));

/// [`Counts`] of a circuit.
pub fn counts_and_params(circuit: &Circuit) -> Counts {
    let cs = circuit.constraint_system();
    let counts = (
        cs.n_and_constraints(),
        cs.n_imul_constraints(),
        cs.n_bmul_constraints(),
        cs.n_private,
    );
    let verifier =
        pq_setup::verifier(cs.clone(), BiniusProfile::R10V1).expect("verifier setup");
    let (params, ..) = pq_setup::vk_params(&verifier).expect("VK constants");
    let f = params.fields();
    let got = (f.d0, f.d1, f.ell_m, f.tau, f.ell_pi, f.n_inout);
    eprintln!(
        "AND, IMUL, BMUL, private words: {counts:?}; D0, D1, ℓM, τ, ℓπ, n_inout: {got:?}"
    );
    (counts, got)
}

/// The 32-byte value with byte `i` set to `v`.
pub fn with_byte(p: Bytes32, i: usize, v: u8) -> Bytes32 {
    let mut bytes: [u8; 32] = p.into();
    bytes[i] = v;
    bytes.into()
}

pub fn names(base: &str, n: usize) -> Vec<String> {
    (0..n).map(|j| format!("{base}[{j}]")).collect()
}

/// `statement` with input `i` replaced by `p`.
pub fn replace<const N: usize>(
    statement: &Statement<N>,
    i: usize,
    p: Bytes32,
) -> Statement<N> {
    let mut out = statement.0;
    out[i] = p;
    Statement(out)
}

/// The width cases of a `U64` input `i` named `name`: byte 0 and byte 23 nonzero, each failing
/// only its zero-word assertion.
pub fn u64_width_cases<const N: usize>(
    statement: &Statement<N>,
    i: usize,
    name: &str,
) -> Vec<(String, Statement<N>, Vec<String>)> {
    [(0, 0), (23, 2)]
        .into_iter()
        .map(|(byte, word)| {
            (
                format!("{name}_byte_{byte}"),
                replace(statement, i, with_byte(statement.0[i], byte, 1)),
                vec![format!("{name}_high[{word}]")],
            )
        })
        .collect()
}

/// The width cases of an `Address` input `i` named `name`: byte 0 and byte 11 nonzero (byte 11 is
/// the `NO_COUNTERPARTY` sentinel's 2^160 bit), each failing only its zero-bytes assertion.
pub fn address_width_cases<const N: usize>(
    statement: &Statement<N>,
    i: usize,
    name: &str,
) -> Vec<(String, Statement<N>, Vec<String>)> {
    [(0, 0), (11, 1)]
        .into_iter()
        .map(|(byte, word)| {
            (
                format!("{name}_byte_{byte}"),
                replace(statement, i, with_byte(statement.0[i], byte, 1)),
                vec![format!("{name}_high[{word}]")],
            )
        })
        .collect()
}

/// `policy_source_hash` with its last bit flipped: fails only the constant's last word.
pub fn wrong_policy_case<const N: usize>(
    statement: &Statement<N>,
    i: usize,
) -> (String, Statement<N>, Vec<String>) {
    let p = statement.0[i];
    (
        "policy_source_hash".into(),
        replace(statement, i, with_byte(p, 31, p.as_ref()[31] ^ 1)),
        vec!["policy_source_hash[3]".into()],
    )
}

// ---------------------------------------------------------------- the gate

/// The files of build `stem`.
pub struct Files {
    pub vk: String,
    pub setup: String,
    pub proof: String,
    pub statement: String,
}

pub fn files(stem: &str) -> Files {
    Files {
        vk: format!("{stem}.vk"),
        setup: format!("{stem}.setup"),
        proof: format!("{stem}-production.proof"),
        statement: format!("{stem}.statement"),
    }
}

/// The prover seed of each committed proof file: fixed 32-byte values, so that
/// `gate_production_proof` reproduces the committed proofs byte for byte (it checks that it does).
pub const KAT_SEEDS: [(&str, [u8; 32]); 7] = [
    (
        "gated-transfer-production.proof",
        hex!("21f8982178dab0d1d757b0e87161d6ca9df744e964910a014168cb74408ab7d9"),
    ),
    (
        "gated-transfer-v2-production.proof",
        hex!("65901345fe2d4364c9a8cd74c362a5fc16e0063452487cec1422363fb9df2350"),
    ),
    (
        "gated-deposit-production.proof",
        hex!("b3485d6eb6ec354906f2426f188005894d10ca19f3caa7673f2a305cecfa6735"),
    ),
    (
        "gated-deposit-v2-production.proof",
        hex!("5169228bd37481777b660099a8befbd854f8f6ada9c739d52cdd5ea349149979"),
    ),
    (
        "gated-withdraw-production.proof",
        hex!("61817eac38833bd1f843f315391fb1af0a6ee5f0892793b0e1ce48ae0594b101"),
    ),
    (
        "gated-withdraw-v2-production.proof",
        hex!("0291e79015981ac8043fc8bbace054bedf2af49ada4bbc4215d494c86d918ef2"),
    ),
    (
        "withdraw-ungated-production.proof",
        hex!("a971f39afda198c4ea021d274fcf854c22294bb334ff55d774216003fc0dd82b"),
    ),
];

/// The prover seed of a proof file. A new build needs its own entry in [`KAT_SEEDS`].
pub fn kat_seed(proof_file: &str) -> [u8; 32] {
    KAT_SEEDS
        .iter()
        .find(|(name, _)| *name == proof_file)
        .unwrap_or_else(|| panic!("no prover seed for {proof_file}"))
        .1
}

pub fn verify(
    verifier: &Verifier,
    inout: &[Word],
    proof: Vec<u8>,
) -> Result<B128, String> {
    let mut transcript = VerifierTranscript::new(Ch::default(), proof);
    verifier
        .verify(inout, &mut transcript)
        .map_err(|error| error.to_string())?;
    let state: B128 = transcript.sample();
    transcript
        .finalize()
        .map_err(|error| format!("finalize: {error}"))?;
    Ok(state)
}

/// The packed public inputs `P_0 ‖ … ‖ P_{n−1}`.
pub fn statement_bytes<const N: usize>(statement: &Statement<N>) -> Vec<u8> {
    statement
        .0
        .iter()
        .copied()
        .flat_map(<[u8; 32]>::from)
        .collect()
}

/// The statement words of packed public inputs: word `4i + j` is `u64_le(P_i[8j..8j+8])`.
pub fn statement_words(bytes: &[u8]) -> Vec<Word> {
    assert_eq!(bytes.len() % 32, 0);
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|w| Word(u64::from_le_bytes(*w)))
        .collect()
}

/// Whether the gate tests write the files they compute: `KAT_WRITE=1`.
fn kat_write() -> bool {
    std::env::var("KAT_WRITE").as_deref() == Ok("1")
}

/// Writes `bytes` to `name` under `KAT_WRITE=1`; otherwise asserts that their SHA-256 is `pin`.
fn pinned_output(name: &str, bytes: &[u8], pin: &[u8; 32]) {
    if kat_write() {
        fs::write(kat_dir().join(name), bytes).expect(name);
        eprintln!("wrote {name}");
    } else {
        assert_eq!(
            sha256(&[bytes]),
            *pin,
            "{name}: the recomputed file is not the pinned one (KAT_WRITE=1 writes it)"
        );
    }
}

/// Computes the R10 setup of `cs`: `stem.vk` and `stem.setup` must match `pins`, or with
/// `KAT_WRITE=1` they are written.
pub fn gate_setup(cs: ConstraintSystem, stem: &str, pins: &Pins) {
    let f = files(stem);
    let start = Instant::now();
    let setup = Setup::generate(cs, BiniusProfile::R10V1)
        .expect("the circuit is inside the VK caps");
    eprintln!("setup: {:.1?}", start.elapsed());
    eprintln!("params: {:?}", setup.params);
    pinned_output(&f.vk, setup.vk_bytes(), &pins.vk);
    pinned_output(&f.setup, &setup.setup_file(), &pins.setup);
}

/// Loads the setup of [`gate_setup`] and proves `values` at the VK's production grinds with the
/// file's `KAT_SEEDS` seed: `stem-production.proof` must match `pins` and `stem.statement` the
/// committed file, or with `KAT_WRITE=1` they are written. Then verifies the proof, checks the
/// final challenger state, and rejects it with input `changed` altered by one bit. Prints the
/// prover's `tracing` spans (the grinds among them).
pub fn gate_production_proof<const N: usize>(
    cs: ConstraintSystem,
    values: &ValueVec,
    statement: &Statement<N>,
    stem: &str,
    pins: &Pins,
    changed: usize,
) {
    tracing_subscriber::fmt()
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
        .with_target(false)
        .with_timer(tracing_subscriber::fmt::time::uptime())
        .with_writer(std::io::stderr)
        .init();
    let f = files(stem);
    let read = |name: &str| fs::read(kat_dir().join(name)).expect(name);
    let start = Instant::now();
    let setup =
        Setup::load(cs, &read(&f.vk), &read(&f.setup)).expect("the setup file loads");
    eprintln!("load: {:.1?}", start.elapsed());
    let verifier = setup.verifier.clone();
    let prover = Prover::setup(&verifier).expect("prover setup");
    let start = Instant::now();
    let mut transcript = ProverTranscript::new(Ch::default());
    prover
        .prove(
            values,
            ProverRand::new(kat_seed(&f.proof)),
            &setup.prover_setup(),
            &mut transcript,
        )
        .expect("prove");
    let proof = transcript.finalize();
    eprintln!("prove: {:.1?}, {} bytes", start.elapsed(), proof.len());
    pinned_output(&f.proof, &proof, &pins.proof);
    let statement_file = statement_bytes(statement);
    if kat_write() {
        fs::write(kat_dir().join(&f.statement), &statement_file).expect(&f.statement);
    } else {
        assert_eq!(read(&f.statement), statement_file, "{}", f.statement);
    }

    let words = statement.words();
    let state = verify(&verifier, &words, proof.clone()).expect("accepted");
    eprintln!("accepted; final state {:#034x}", u128::from(state));
    if !kat_write() {
        assert_eq!(u128::from(state), pins.final_state, "final state");
    }
    let mut altered = words;
    altered[4 * changed].0 ^= 1;
    let error = verify(&verifier, &altered, proof).expect_err("rejected");
    eprintln!("input {changed} changed: {error}");
}

/// The pins of a build's committed files: SHA-256 of the VK, the setup file and the proof, and
/// the verifier's final challenger state on the proof.
pub struct Pins {
    pub vk: [u8; 32],
    pub setup: [u8; 32],
    pub proof: [u8; 32],
    pub final_state: u128,
}

fn read_pinned(name: &str, pin: &[u8; 32]) -> Vec<u8> {
    let bytes = fs::read(kat_dir().join(name)).expect(name);
    assert_eq!(sha256(&[&bytes]), *pin, "{name}");
    bytes
}

/// The committed setup file of `stem` loads with its VK and `cs`; `stem.statement` is
/// `statement`; the proof verifies under it with the statement file's words; and it is rejected
/// with each input of `changed` altered by one bit, with any one proof byte changed (one per 4 KiB
/// and the last), and with a trailing byte.
pub fn committed_gate_proof<const N: usize>(
    cs: ConstraintSystem,
    statement: &Statement<N>,
    stem: &str,
    pins: &Pins,
    changed: &[usize],
) {
    let f = files(stem);
    let setup = Setup::load(
        cs,
        &read_pinned(&f.vk, &pins.vk),
        &read_pinned(&f.setup, &pins.setup),
    )
    .expect("the committed setup file loads");
    assert_eq!(setup.params.d0(), 20, "D0");
    let bytes = fs::read(kat_dir().join(&f.statement)).expect("the statement file");
    assert_eq!(bytes, statement_bytes(statement), "{}", f.statement);
    let words = statement_words(&bytes);
    assert_eq!(words, statement.words());
    let proof = read_pinned(&f.proof, &pins.proof);
    let state = verify(&setup.verifier, &words, proof.clone()).expect("accepted");
    assert_eq!(u128::from(state), pins.final_state, "final state");

    for &i in changed {
        let mut altered = words.clone();
        altered[4 * i].0 ^= 1;
        verify(&setup.verifier, &altered, proof.clone()).expect_err("an altered input");
    }
    let mut trailing = proof.clone();
    trailing.push(0);
    verify(&setup.verifier, &words, trailing).expect_err("a trailing byte");
    for i in (0..proof.len()).step_by(4096).chain([proof.len() - 1]) {
        let mut flipped = proof.clone();
        flipped[i] ^= 1;
        verify(&setup.verifier, &words, flipped)
            .expect_err(&format!("proof byte {i} changed"));
    }
}
