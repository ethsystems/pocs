//! `BiniusProver::verify` rejects what the on-chain verifier rejects, on mutations of the proof
//! field of the gated transfer's committed KAT proof, generated in-process by
//! `BiniusProver::kat_proof`.
//!
//! Two count rewrites keep every length and, with the moved bytes rearranged, decode (before the
//! decoder fixed `v`) to the committed Rust transcript: a value split (`v − 13, n + 8`: 13 values
//! are 8 siblings) and a sibling moved to the next tree (`n + 1` and the next tree's `n − 1`).
//! The chain rejects both at check 1b; a test each pins `verify` to the same answer.
//!
//! The corpus test checks agreement on a seeded corpus: bit flips in every section, A2 count
//! rewrites (the two above among them), truncations and trailing bytes. The chain side is
//! `RealVerifier.t.sol`'s `testVerifyCorpus`, run through `forge test`. It is ignored by default:
//! forge runs the verifier, about 5M gas, on every case. Run it with
//! `cargo test --release --test verify_agrees_with_chain -- --ignored`.

use std::{
    fs,
    ops::Range,
    panic,
    path::PathBuf,
    process::Command,
    sync::LazyLock,
    thread,
    time::Instant,
};

use pq_calldata::{
    DIGEST_LEN,
    ELEM,
    VkCore,
};
use rand::{
    RngExt,
    SeedableRng,
    rngs::StdRng,
};
use shielded_pool_compliance_core::{
    policy::PolicyVersion,
    ports::prover::{
        Circuit,
        CircuitProof,
        Prover,
    },
};
use shielded_pool_pq::BiniusProver;

const STEM: &str = "gated-transfer";
const SEED: u64 = 0x5236;
const FLIPS_PER_SECTION: usize = 8;
/// R6's split: 13 values (208 bytes) are 8 siblings.
const SPLIT_V: u16 = 13;
const SPLIT_N: u16 = 8;
const SPLIT_BYTES: usize = SPLIT_V as usize * ELEM;

/// The generated field cut or zero-extended to `len`, then `edits` written over it.
struct Case {
    name: String,
    len: usize,
    edits: Vec<(usize, Vec<u8>)>,
}

impl Case {
    fn apply(&self, base: &[u8]) -> Vec<u8> {
        let mut f = base.to_vec();
        f.resize(self.len, 0);
        for (o, d) in &self.edits {
            f[*o..*o + d.len()].copy_from_slice(d);
        }
        f
    }

    /// The line `testVerifyCorpus` reads.
    fn line(&self) -> String {
        let mut b = u32::try_from(self.len).expect("len").to_be_bytes().to_vec();
        b.extend(
            u16::try_from(self.edits.len())
                .expect("edits")
                .to_be_bytes(),
        );
        for (o, d) in &self.edits {
            b.extend(u32::try_from(*o).expect("offset").to_be_bytes());
            b.extend(u32::try_from(d.len()).expect("len").to_be_bytes());
            b.extend(d);
        }
        hex::encode(b)
    }
}

/// The gated transfer's KAT proof, as the pool receives it. Converted once: every case starts
/// from it.
fn kat_proof() -> &'static CircuitProof {
    static PROOF: LazyLock<CircuitProof> = LazyLock::new(|| {
        BiniusProver::committed(PolicyVersion::V1)
            .kat_proof(Circuit::Transfer)
            .expect("the committed proof converts")
    });
    &PROOF
}

fn reversed_chunks(b: &[u8]) -> Vec<u8> {
    b.chunks(ELEM)
        .flat_map(|c| c.iter().rev().copied())
        .collect()
}

/// The A2 entry of tree `t`.
fn entry(m: u8, v: u16, n: u16) -> Vec<u8> {
    let mut b = vec![m];
    b.extend(v.to_be_bytes());
    b.extend(n.to_be_bytes());
    b
}

/// A tree's counts and the field ranges of its leaves and siblings.
struct Tree {
    m: u8,
    v: u16,
    n: u16,
    leaves: Range<usize>,
    siblings: Range<usize>,
}

/// The field offset of A2 and the trees of `field`.
fn layout(vk: &VkCore, field: &[u8]) -> (usize, Vec<Tree>) {
    let calldata = &field[1..];
    let proof = pq_calldata::Proof::try_from((vk, calldata)).expect("decodes");
    let span = |s: &[u8]| {
        let o = 1 + s.as_ptr() as usize - calldata.as_ptr() as usize;
        o..o + s.len()
    };
    let trees = proof
        .trees()
        .iter()
        .map(|t| Tree {
            m: t.m,
            v: t.v,
            n: u16::try_from(t.siblings.len() / DIGEST_LEN).expect("n"),
            leaves: span(t.leaves),
            siblings: span(t.siblings),
        })
        .collect();
    (1 + usize::try_from(vk.a2_offset()).expect("offset"), trees)
}

/// Tree `t`'s `v, n` rewritten to `v − 13, n + 8`, its last 13 values read as its first 8
/// siblings. A value is big-endian on the wire and a sibling is not, so the moved chunks are
/// byte-reversed, and the Rust transcript is unchanged.
fn value_split(field: &[u8], a2: usize, trees: &[Tree], t: usize) -> Case {
    let tr = &trees[t];
    let from = tr.leaves.end - SPLIT_BYTES;
    Case {
        name: format!("tree {t}: v, n = v - 13, n + 8"),
        len: field.len(),
        edits: vec![
            (a2 + 5 * t, entry(tr.m, tr.v - SPLIT_V, tr.n + SPLIT_N)),
            (from, reversed_chunks(&field[from..tr.leaves.end])),
        ],
    }
}

/// The reverse of [`value_split`]: tree `t`'s first 8 siblings read as 13 more values.
fn value_join(field: &[u8], a2: usize, trees: &[Tree], t: usize) -> Case {
    let tr = &trees[t];
    let to = tr.leaves.end + SPLIT_BYTES;
    Case {
        name: format!("tree {t}: v, n = v + 13, n - 8"),
        len: field.len(),
        edits: vec![
            (a2 + 5 * t, entry(tr.m, tr.v + SPLIT_V, tr.n - SPLIT_N)),
            (tr.leaves.end, reversed_chunks(&field[tr.leaves.end..to])),
        ],
    }
}

/// Unsalted tree `t + 1`'s `n − 1` and tree `t`'s `n + 1`: the leaves of `t + 1` start one
/// digest later, the bytes rearranged so the Rust transcript is unchanged. Every `v` stays.
fn moved_sibling(field: &[u8], a2: usize, trees: &[Tree], t: usize) -> Case {
    let (tr, next) = (&trees[t], &trees[t + 1]);
    let l = next.leaves.clone();
    // Transcript order: the next tree's leaves (each chunk reversed), then its first sibling.
    let mut r = reversed_chunks(&field[l.clone()]);
    r.extend_from_slice(&field[l.end..l.end + DIGEST_LEN]);
    let mut moved = r[..DIGEST_LEN].to_vec();
    moved.extend(reversed_chunks(&r[DIGEST_LEN..]));
    Case {
        name: format!("trees {t}, {}: n + 1, n - 1", t + 1),
        len: field.len(),
        edits: vec![
            (a2 + 5 * t, entry(tr.m, tr.v, tr.n + 1)),
            (a2 + 5 * (t + 1), entry(next.m, next.v, next.n - 1)),
            (l.start, moved),
        ],
    }
}

fn corpus(vk: &VkCore, field: &[u8]) -> Vec<Case> {
    let mut rng = StdRng::seed_from_u64(SEED);
    let at = |o: u64| 1 + usize::try_from(o).expect("offset");
    let (a2, trees) = layout(vk, field);
    let mo = vk.m_offsets();

    let mut sections: Vec<(String, Range<usize>)> = vec![("version".into(), 0..1)];
    sections.extend((0..15).map(|i| (format!("M{}", i + 1), at(mo[i])..at(mo[i + 1]))));
    sections.push(("A1".into(), at(vk.part_m_len())..a2));
    sections.push(("A2".into(), a2..a2 + 5 * trees.len()));
    for (t, tree) in trees.iter().enumerate() {
        sections.push((format!("tree {t} leaves"), tree.leaves.clone()));
        sections.push((format!("tree {t} siblings"), tree.siblings.clone()));
    }

    let len = field.len();
    let mut cases = vec![Case {
        name: "unchanged".into(),
        len,
        edits: vec![],
    }];
    for (name, r) in sections.iter().filter(|(_, r)| !r.is_empty()) {
        for _ in 0..FLIPS_PER_SECTION {
            let o = rng.random_range(r.clone());
            let bit = rng.random_range(0..8);
            cases.push(Case {
                name: format!("{name}: bit {bit} of byte {o}"),
                len,
                edits: vec![(o, vec![field[o] ^ (1 << bit)])],
            });
        }
    }

    for (t, tree) in trees.iter().enumerate() {
        let (m, v, n) = (tree.m, tree.v, tree.n);
        // m sizes only the salts of T0 and T1: for an F-tree or S it changes no length.
        let mut counts = vec![
            (m.wrapping_sub(1), v, n),
            (m + 1, v, n),
            (m, v.wrapping_sub(1), n),
            (m, v + 1, n),
            (m, v, n.wrapping_sub(1)),
            (m, v, n + 1),
        ];
        counts.push((
            rng.random_range(0..=m + 2),
            rng.random_range(0..=v + 20),
            rng.random_range(0..=n + 20),
        ));
        for (m, v, n) in counts {
            cases.push(Case {
                name: format!("tree {t}: m, v, n = {m}, {v}, {n}"),
                len,
                edits: vec![(a2 + 5 * t, entry(m, v, n))],
            });
        }
        if v >= SPLIT_V {
            cases.push(value_split(field, a2, &trees, t));
        }
        if n >= SPLIT_N {
            cases.push(value_join(field, a2, &trees, t));
        }
        // T0 and T1 are salted; the trees after them are not.
        if t >= 2 && t + 1 < trees.len() && trees[t + 1].n >= 1 {
            cases.push(moved_sibling(field, a2, &trees, t));
        }
    }

    let mut cut: Vec<usize> = vec![
        0,
        1,
        a2,
        a2 + 1,
        len - 1,
        len - DIGEST_LEN,
        len - SPLIT_BYTES,
    ];
    cut.extend((0..9).map(|_| rng.random_range(1..len)));
    for l in cut {
        cases.push(Case {
            name: format!("truncated to {l}"),
            len: l,
            edits: vec![],
        });
    }
    let mut tails = vec![1, ELEM, DIGEST_LEN, 32];
    tails.extend((0..12).map(|_| rng.random_range(1..=64)));
    for k in tails {
        let tail: Vec<u8> = (0..k).map(|_| rng.random()).collect();
        cases.push(Case {
            name: format!("{k} trailing bytes"),
            len: len + k,
            edits: vec![(len, tail)],
        });
    }
    cases
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn vk() -> VkCore {
    let bytes = fs::read(
        root()
            .join("crates/pq-gated-circuit/tests/kat")
            .join(format!("{STEM}.vk")),
    )
    .expect("committed");
    VkCore::split(&bytes).expect("vk").0
}

/// `verify`'s answer on `case`, and whether the field decodes to the committed transcript.
fn verify_case(case: &Case) -> (bool, bool) {
    let field = kat_proof().proof.as_slice();
    let mutated = case.apply(field);
    let prover = BiniusProver::committed(PolicyVersion::V1);
    let same = prover.transcript_of(Circuit::Transfer, &mutated).ok()
        == Some(
            prover
                .transcript_of(Circuit::Transfer, field)
                .expect("decodes"),
        );
    let proof = CircuitProof {
        proof: mutated,
        public_inputs: kat_proof().public_inputs.clone(),
    };
    (
        prover.verify(Circuit::Transfer, &proof).expect("answers"),
        same,
    )
}

/// R6: F_1's `v = 210, n = 286` rewritten to `197, 294`. The chain rejects at check 1b
/// (`RealVerifier.t.sol`'s `testNonCanonicalCountSplitFailsCheck1b`); the decoder now rejects the
/// count, where it used to decode the bytes to the committed transcript.
#[test]
fn a_value_split_does_not_verify() {
    let field = kat_proof().proof.as_slice();
    let (a2, trees) = layout(&vk(), field);
    assert_eq!(
        (trees[2].v, trees[2].n),
        (210, 286),
        "F_1's committed counts"
    );
    let (verifies, _) = verify_case(&value_split(field, a2, &trees, 2));
    assert!(!verifies, "the split encoding");
}

/// The last F-tree's `n + 1` and S's `n − 1`: every `v` is the one the `m` counts force, so the bytes decode,
/// to the committed transcript. Only the re-encoding in `verify` tells them apart.
#[test]
fn a_sibling_moved_to_the_next_tree_does_not_verify() {
    let field = kat_proof().proof.as_slice();
    let (a2, trees) = layout(&vk(), field);
    let (verifies, same) =
        verify_case(&moved_sibling(field, a2, &trees, trees.len() - 2));
    assert!(same, "the bytes decode to the committed transcript");
    assert!(!verifies, "the moved encoding");
}

#[test]
#[ignore = "forge runs the on-chain verifier, about 5M gas, on every case"]
fn verify_agrees_with_the_chain_on_mutated_proofs() {
    let root = root();
    let field = kat_proof().proof.as_slice();
    let public_inputs = &kat_proof().public_inputs;
    let cases = corpus(&vk(), field);

    let cache = root.join("contracts/cache");
    fs::create_dir_all(&cache).expect("cache dir");
    let dir = tempfile::Builder::new()
        .prefix("verify-corpus-")
        .tempdir_in(&cache)
        .expect("corpus dir");
    let lines: String = cases.iter().map(|c| c.line() + "\n").collect();
    fs::write(dir.path().join(format!("{STEM}.cases")), lines).expect("write cases");

    let start = Instant::now();
    let status = Command::new("forge")
        .args([
            "test",
            "--match-contract",
            "RealTransferVerifierTest",
            "--match-test",
            "testVerifyCorpus",
        ])
        .env("VERIFY_CORPUS", dir.path())
        .current_dir(&root)
        .status()
        .expect("forge runs");
    assert!(status.success(), "forge test");
    let forge_time = start.elapsed();
    let chain: Vec<bool> = fs::read_to_string(dir.path().join(format!("{STEM}.results")))
        .expect("results")
        .lines()
        .map(|l| l == "1")
        .collect();
    assert_eq!(chain.len(), cases.len(), "a result per case");

    let start = Instant::now();
    let prover = BiniusProver::committed(PolicyVersion::V1);
    let threads = thread::available_parallelism().map_or(1, |n| n.get().min(4));
    // `None`: `verify` panicked.
    let rust: Vec<Option<bool>> = thread::scope(|s| {
        cases
            .chunks(cases.len().div_ceil(threads))
            .map(|chunk| {
                let (prover, field, public_inputs) = (&prover, field, public_inputs);
                s.spawn(move || {
                    chunk
                        .iter()
                        .map(|c| {
                            let proof = CircuitProof {
                                proof: c.apply(field),
                                public_inputs: public_inputs.clone(),
                            };
                            panic::catch_unwind(|| {
                                prover.verify(Circuit::Transfer, &proof)
                            })
                            .ok()
                            .map(|r| r.expect("answers"))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .flat_map(|h| h.join().expect("thread"))
            .collect()
    });
    let rust_time = start.elapsed();

    let disagree: Vec<String> = cases
        .iter()
        .zip(rust.iter().zip(&chain))
        .filter(|(_, (r, c))| **r != Some(**c))
        .map(|(case, (r, c))| format!("{}: rust {r:?}, chain {c}", case.name))
        .collect();
    eprintln!(
        "{} cases; accepted: rust {}, chain {}; rust panics {}; disagreements {}; forge \
         {forge_time:.1?}, rust {rust_time:.1?}",
        cases.len(),
        rust.iter().filter(|r| **r == Some(true)).count(),
        chain.iter().filter(|c| **c).count(),
        rust.iter().filter(|r| r.is_none()).count(),
        disagree.len()
    );
    assert!(
        rust[0] == Some(true) && chain[0],
        "both accept the unchanged field"
    );
    assert!(
        disagree.is_empty(),
        "disagreements:\n{}",
        disagree.join("\n")
    );
}
