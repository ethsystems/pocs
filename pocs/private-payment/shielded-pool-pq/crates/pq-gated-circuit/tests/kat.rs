//! KATs of the gated transfer (shielded-pool-pq `SPEC.md`, SPC `circuits/transfer/src/main.nr`)
//! under policy v1 and policy v2, and of the spec's encodings.
//!
//! `encodings_match_spec_vectors`: every hash, tree and public-input encoding of
//! [`pq_gated_circuit::reference`] against the compliance pool's `vectors/encodings-v1.json`,
//! pinned by SHA-256; the statement words of all four circuits'
//! vector statements.
//!
//! `honest_transfer_and_counts`: an honest seq-1 transfer (two real inputs, one output to an
//! attested recipient under another attester, change to the subject, the single-transaction flag
//! raised) satisfies the v1 constraint system with the statement the witness builder computes.
//! Pins the AND, IMUL, BMUL counts, the private words and the R10 VK constants (`D0`, `D1`, `ℓM`,
//! `τ`). `honest_transfer_v2_and_counts`: the same with 9e9 to the recipient and 6e9 change under
//! v2.
//!
//! `invalid_transfer_witnesses_fail`, `invalid_transfer_witnesses_fail_v2`: each scenario case
//! changes the honest scenario, rebuilds its trees, recomputes the statement (u64 results
//! wrapping), and must fail exactly the pinned assertions (`ConstraintSystem::verify` agrees). The
//! other cases change only the witness, against the honest statement, or only the statement.
//! `v1_transfer_has_no_v2_witness`: the honest v1 transfer fails v2 at the single-transaction
//! block, and only there.
//!
//! `committed_transfer_proof_verifies`, `committed_transfer_proof_verifies_v2`: the committed R10
//! VK, setup file, production-grind proof (pinned by SHA-256) and statement file load and verify; a
//! changed `payload_commitment` (not constrained in the circuit) or `epoch`, a changed proof byte
//! and a trailing byte are rejected.
//!
//! `gate_setup`, `gate_production_proof` and their `_v2` twins (ignored) recompute those files
//! and check them against the pins (`tests/common`). v1: setup 1455 s (peak RSS 2.4 GB), one proof 1757 s, of which the 34-bit
//! query grind 1401 s (peak RSS 7.3 GB).

mod common;

use std::fs;

use common::{
    EPOCH,
    Pins,
    address,
    attestation,
    compliance_seq_1,
    failures,
    kat_dir,
    names,
    open_attestations,
    replace,
    rnd,
    sha256,
    spending_key,
    u64_width_cases,
    vectors_path,
    wrong_policy_case,
};
use hex_literal::hex;
use pq_gated_circuit::{
    ATT_DEPTH,
    EPOCH_SECONDS,
    GatedTransfer,
    Input,
    MAX_DEPTH,
    Output,
    Policy,
    Public,
    Statement,
    TAG_ATT,
    TAG_CM,
    TAG_CN,
    TAG_FACTS,
    TAG_NF,
    TAG_NODE,
    TAG_PK,
    TAG_POLSRC,
    TAG_REV,
    TAG_SDOM,
    TAG_SLOTS,
    TAG_STATE,
    TAG_VN,
    V1,
    V2,
    Verdict,
    Witness,
    deposit,
    input,
    policy,
    policy_source_hash,
    reference::{
        self,
        LeanImt,
        be32,
    },
    state_tag,
    ungated,
    withdraw,
};
use serde_json::Value;
use shielded_pool_compliance_core::{
    NO_COUNTERPARTY,
    NO_EXIT,
    domain::{
        compliance_note::{
            self,
            ComplianceNote,
        },
        keys::OwnerPubkey,
    },
    types::{
        Address,
        Bytes32,
        Epoch,
        Flags,
        Seq,
    },
};

/// SHA-256 of the compliance pool's `vectors/encodings-v1.json`.
const VECTORS_SHA256: [u8; 32] =
    hex!("6d550cc044e3008faeb4fa68c2707b3b8ef87e99d7c020c117dc51ab7d9432dd");

fn unhex(value: &Value) -> Vec<u8> {
    let s = value.as_str().expect("a hex string");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn unhex_n<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value).try_into().expect("length")
}

fn unhex_b(value: &Value) -> Bytes32 {
    unhex_n::<32>(value).into()
}

fn unhex_a(value: &Value) -> Address {
    unhex_n::<20>(value).into()
}

fn int(value: &Value) -> u64 {
    value.as_u64().expect("a u64")
}

fn cases<'a>(vectors: &'a Value, name: &str) -> &'a [Value] {
    vectors[name].as_array().expect("an array")
}

/// The words of `circuit`'s vector statement against [`Statement::words`] of its inputs, after
/// checking its input count.
fn statement_words_match<const N: usize>(v: &Value, circuit: &str) {
    let t = &v["public_inputs"][circuit];
    assert_eq!(int(&t["n"]) as usize, N, "{circuit}");
    let inputs = t["inputs"].as_array().expect("inputs");
    let statement = Statement::<N>(std::array::from_fn(|i| unhex_b(&inputs[i]["P"])));
    let words: Vec<String> = statement
        .words()
        .iter()
        .map(|w| format!("{:016x}", w.0))
        .collect();
    let expected: Vec<String> = inputs
        .iter()
        .flat_map(|i| i["words_u64_le"].as_array().expect("4 words").iter())
        .map(|w| w.as_str().expect("hex").to_string())
        .collect();
    assert_eq!(words, expected, "{circuit}");
    assert_eq!(
        unhex(&t["statement"]),
        statement
            .0
            .iter()
            .copied()
            .flat_map(<[u8; 32]>::from)
            .collect::<Vec<u8>>(),
        "{circuit}"
    );
}

#[test]
fn encodings_match_spec_vectors() {
    let bytes = fs::read(vectors_path()).expect("encodings-v1.json");
    assert_eq!(sha256(&[&bytes]), VECTORS_SHA256, "encodings-v1.json");
    let v: Value = serde_json::from_slice(&bytes).expect("JSON");

    let tags: [(&str, &[u8]); 13] = [
        ("TAG_PK", &TAG_PK),
        ("TAG_CM", &TAG_CM),
        ("TAG_NF", &TAG_NF),
        ("TAG_NODE", &TAG_NODE),
        ("TAG_ATT", &TAG_ATT),
        ("TAG_REV", &TAG_REV),
        ("TAG_FACTS", &TAG_FACTS),
        ("TAG_STATE", &TAG_STATE),
        ("TAG_CN", &TAG_CN),
        ("TAG_SDOM", &TAG_SDOM),
        ("TAG_SLOTS", &TAG_SLOTS),
        ("TAG_VN", &TAG_VN),
        ("TAG_POLSRC", &TAG_POLSRC),
    ];
    for (name, tag) in tags {
        assert_eq!(unhex(&v["tags"][name]), tag, "{name}");
    }
    assert_eq!(unhex_b(&v["no_counterparty"]), *NO_COUNTERPARTY);
    assert_eq!(unhex_b(&v["no_exit"]), *NO_EXIT);

    let mut n = 0;
    let mut check = |name: &str, case: &Value, got: Bytes32| {
        assert_eq!(got, unhex_b(&case["digest"]), "{name} {}", case["name"]);
        assert_eq!(
            got,
            reference::k(&[&unhex(&case["preimage"])]),
            "{name} preimage"
        );
        n += 1;
    };
    for c in cases(&v, "owner_pubkey") {
        check(
            "owner_pubkey",
            c,
            reference::owner_pubkey(&unhex_b(&c["spending_key"])),
        );
    }
    // SPC core takes a u64 amount; the larger amounts only fix the byte layout.
    let mut notes = Vec::new();
    for c in cases(&v, "commitment") {
        let amount = u128::from_le_bytes(unhex_n(&c["amount_le16"]));
        let (token, owner, salt) = (
            unhex_a(&c["token"]),
            unhex_b(&c["owner_pubkey"]),
            unhex_b(&c["salt"]),
        );
        match u64::try_from(amount) {
            Ok(amount) => {
                let note = reference::note(&token, amount, &owner, &salt);
                let got = reference::commitment(&note);
                check("commitment", c, got);
                notes.push((got, note));
            }
            Err(_) => {
                let layout = [
                    &TAG_CM[..],
                    token.as_ref(),
                    &amount.to_le_bytes(),
                    owner.as_ref(),
                    salt.as_ref(),
                ]
                .concat();
                assert_eq!(unhex(&c["preimage"]), layout, "commitment {}", c["name"]);
                check("commitment", c, reference::k(&[&layout]));
            }
        }
    }
    // A commitment no note in the file gives only fixes the byte layout.
    for c in cases(&v, "nullifier") {
        let (cm, sk) = (unhex_b(&c["commitment"]), unhex_b(&c["spending_key"]));
        match notes.iter().find(|(got, _)| *got == cm) {
            Some((_, note)) => check("nullifier", c, reference::nullifier(note, &sk)),
            None => {
                let layout = [&TAG_NF[..], cm.as_ref(), sk.as_ref()].concat();
                assert_eq!(unhex(&c["preimage"]), layout, "nullifier {}", c["name"]);
                check("nullifier", c, reference::k(&[&layout]));
            }
        }
    }
    for c in cases(&v, "node") {
        check(
            "node",
            c,
            reference::node(&unhex_b(&c["l"]), &unhex_b(&c["r"])),
        );
    }
    for c in cases(&v, "att_leaf") {
        let got = reference::att_leaf(
            &unhex_b(&c["owner_pubkey"]),
            &unhex_a(&c["attester"]),
            int(&c["generation"]),
            int(&c["issued_at"]),
            int(&c["expires_at"]),
        );
        check("att_leaf", c, got);
    }
    for c in cases(&v, "rev_leaf") {
        let got = reference::rev_leaf(&unhex_a(&c["attester"]), int(&c["revoked_at"]));
        check("rev_leaf", c, got);
    }
    for c in cases(&v, "vn") {
        let got = reference::vn(
            &unhex_b(&c["spending_key"]),
            int(&c["epoch"]),
            int(&c["seq"]),
        );
        check("vn", c, got);
    }
    for c in cases(&v, "policy_source_hash") {
        let source = unhex(&c["source"]);
        match c.get("digest") {
            Some(digest) => {
                assert_eq!(
                    reference::canonical_source(&source),
                    Some(unhex(&c["canonical_source"]))
                );
                assert_eq!(
                    reference::policy_source_hash(&source),
                    Some(unhex_b(digest))
                );
            }
            None => assert_eq!(
                reference::policy_source_hash(&source),
                None,
                "{}",
                c["name"]
            ),
        }
        n += 1;
    }
    for c in cases(&v, "lean_imt") {
        let leaves: Vec<Bytes32> = c["leaves"]
            .as_array()
            .expect("leaves")
            .iter()
            .map(unhex_b)
            .collect();
        let tree = LeanImt::new(&leaves);
        assert_eq!(tree.root(), unhex_b(&c["root"]), "lean_imt {}", c["size"]);
        for (i, leaf) in leaves.iter().enumerate() {
            let opening = tree.opening::<MAX_DEPTH>(i);
            assert_eq!(opening.root(*leaf), tree.root());
        }
        n += 1;
    }
    let rt = &v["revocation_tree"];
    assert_eq!(
        reference::revocation_tree(&[]).root,
        unhex_b(&rt["empty_tree_root"])
    );
    let leaves: Vec<Bytes32> = rt["attesters"]
        .as_array()
        .expect("attesters")
        .iter()
        .map(|a| {
            let leaf =
                reference::rev_leaf(&unhex_a(&a["attester"]), int(&a["revoked_at"]));
            assert_eq!(leaf, unhex_b(&a["leaf"]));
            leaf
        })
        .collect();
    let reference::RevocationTree { root, paths } = reference::revocation_tree(&leaves);
    assert_eq!(root, unhex_b(&rt["root"]));
    for o in rt["openings"].as_array().expect("openings") {
        let slot = int(&o["slot"]) as usize;
        let siblings: Vec<Bytes32> = o["siblings"]
            .as_array()
            .expect("5")
            .iter()
            .map(unhex_b)
            .collect();
        assert_eq!(paths[slot].to_vec(), siblings, "slot {slot}");
    }

    statement_words_match::<{ pq_gated_circuit::N_INPUTS }>(&v, "transfer");
    statement_words_match::<{ deposit::N_INPUTS }>(&v, "deposit");
    statement_words_match::<{ withdraw::N_INPUTS }>(&v, "gated_withdraw");
    statement_words_match::<{ ungated::N_INPUTS }>(&v, "withdraw_ungated");
    eprintln!(
        "{n} hash vectors, the revocation tree and the four statements' words agree"
    );
}

// ---------------------------------------------------------------- the honest scenario

/// The honest seq-1 transfer before its trees are built ([`open`]): inputs 9e9 + 6e9, 12e9 to the
/// recipient (over the 10e9 single-transaction threshold), 3e9 change; the predecessor note is a
/// gated withdraw of 3e9 earlier in the epoch.
fn honest() -> (Witness, Public) {
    let spending_key = spending_key();
    let pk = reference::owner_pubkey(&spending_key);
    let note = |amount, label: &str| Input {
        amount,
        salt: rnd(label),
        proof_length: 0,
        index_bits: 0,
        path: [Bytes32::from([0; 32]); MAX_DEPTH],
    };
    let witness = Witness {
        spending_key,
        token: address("token"),
        inputs: [
            note(9_000_000_000, "salt-in-0"),
            note(6_000_000_000, "salt-in-1"),
        ],
        outputs: [
            Output {
                amount: 12_000_000_000,
                owner: reference::owner_pubkey(&rnd("recipient-key")),
                salt: rnd("salt-out-0"),
            },
            Output {
                amount: 3_000_000_000,
                owner: pk,
                salt: rnd("salt-out-1"),
            },
        ],
        attestations: [
            attestation(0, 2, u64::MAX),
            attestation(2, 3, EPOCH + 30),
            attestation(0, 2, u64::MAX),
        ],
        compliance: compliance_seq_1(),
    };
    let public = Public {
        epoch: EPOCH,
        min_accepted_generation: 2,
        payload_commitment: reference::k(&[b"payload"]),
    };
    (witness, public)
}

/// The honest v2 transfer: [`honest`] with 9e9 to the recipient and 6e9 change, under the
/// threshold.
fn honest_v2() -> (Witness, Public) {
    let (mut w, public) = honest();
    w.outputs[0].amount = 9_000_000_000;
    w.outputs[1].amount = 6_000_000_000;
    (w, public)
}

/// Builds the three trees from the witness's plain values under `P` and fills in every opening:
/// commitment tree `[f0, in_0, cn_prev, f1, in_1, f2]`, attestation and revocation trees per
/// [`open_attestations`].
fn open<P: Policy>(w: &mut Witness, epoch: u64) {
    let pk = w.owner_pubkey();
    let notes = w.inputs.each_ref().map(|i| {
        reference::commitment(&reference::note(&w.token, i.amount, &pk, &i.salt))
    });
    let cn_prev = w.predecessor::<P>(epoch);
    let tree = LeanImt::new(&[
        rnd("cm-f0"),
        notes[0],
        cn_prev,
        rnd("cm-f1"),
        notes[1],
        rnd("cm-f2"),
    ]);
    for (input, index) in w.inputs.iter_mut().zip([1, 4]) {
        pq_gated_circuit::reference::Opening {
            length: input.proof_length,
            index_bits: input.index_bits,
            siblings: input.path,
        } = tree.opening(index);
    }
    let c = &mut w.compliance;
    pq_gated_circuit::reference::Opening {
        length: c.proof_length,
        index_bits: c.index_bits,
        siblings: c.path,
    } = tree.opening(2);
    let owners = [pk, w.outputs[0].owner, w.outputs[1].owner];
    open_attestations(&mut w.attestations, &owners);
}

fn opened<P: Policy>(
    scenario: fn() -> (Witness, Public),
) -> (Witness, Public, Statement) {
    let (mut w, public) = scenario();
    open::<P>(&mut w, public.epoch);
    let statement = w.statement::<P>(&public);
    (w, public, statement)
}

fn honest_opened() -> (Witness, Public, Statement) {
    opened::<V1>(honest)
}

/// `(AND, IMUL, BMUL)` constraints and private words.
const COUNTS: (usize, usize, usize, usize) = (112_544, 0, 1_995, 115_313);
/// The R10 VK's `D0`, `D1`, `ℓM`, `τ`, `ℓπ`, `n_inout`.
const VK_PARAMS: (u8, u8, u8, u8, u8, u32) = (20, 19, 18, 22, 16, 56);
/// The same for the v2 build.
const COUNTS_V2: (usize, usize, usize, usize) = (112_544, 0, 1_995, 115_313);
const VK_PARAMS_V2: (u8, u8, u8, u8, u8, u32) = (20, 19, 18, 22, 16, 56);

#[test]
fn honest_transfer_and_counts() {
    let circuit = GatedTransfer::build::<V1>();
    let (w, public, statement) = honest_opened();
    let tx = w.tx_facts(public.epoch);
    let (next, overflow) = policy::advance(&w.compliance.prev, &tx);
    assert!(!overflow);
    assert_eq!(
        policy::evaluate(&tx, &w.compliance.prev, &next),
        policy::FLAG_SINGLE_TX
    );
    assert_eq!(
        failures(&circuit.circuit, circuit.assign(&statement, &w)),
        Vec::<String>::new()
    );
    assert_eq!(
        common::counts_and_params(&circuit.circuit),
        (COUNTS, VK_PARAMS)
    );
}

#[test]
fn honest_transfer_v2_and_counts() {
    let circuit = GatedTransfer::build::<V2>();
    let (w, public, statement) = opened::<V2>(honest_v2);
    let tx = w.tx_facts(public.epoch);
    let next = V2::advance(&w.compliance.prev, &tx).expect("no overflow");
    assert_eq!(
        V2::evaluate(&tx, &w.compliance.prev, &next),
        Verdict::Pass { flags: Flags::NONE }
    );
    assert_ne!(
        statement.0[input::POLICY_SOURCE_HASH],
        policy_source_hash::<V1>()
    );
    assert_eq!(
        failures(&circuit.circuit, circuit.assign(&statement, &w)),
        Vec::<String>::new()
    );
    assert_eq!(
        common::counts_and_params(&circuit.circuit),
        (COUNTS_V2, VK_PARAMS_V2)
    );
}

/// The honest v1 transfer (12e9 to the recipient, flagged under v1) has no witness under v2: the
/// v2 statement of the same witness fails only the block. Every other witness of the same notes
/// gives the same `value_out` (the outputs' amounts and owners are bound by `commitment_out_0/1`),
/// so the block holds for all of them.
#[test]
fn v1_transfer_has_no_v2_witness() {
    let v1 = GatedTransfer::build::<V1>();
    let v2 = GatedTransfer::build::<V2>();
    let (w, public, statement) = honest_opened();
    assert_eq!(
        failures(&v1.circuit, v1.assign(&statement, &w)),
        Vec::<String>::new()
    );
    let (w, _, statement) = opened::<V2>(honest);
    let tx = w.tx_facts(public.epoch);
    let next = V2::advance(&w.compliance.prev, &tx).expect("no overflow");
    assert!(
        V2::evaluate(&tx, &w.compliance.prev, &next).blocks(),
        "v2 blocks it"
    );
    assert_eq!(
        failures(&v2.circuit, v2.assign(&statement, &w)),
        vec!["policy_single_tx_over_threshold".to_string()]
    );
}

type Edit = fn(&mut Witness, &mut Public);

/// Scenario edits after the honest trees are built; then the trees are rebuilt (unless the edit
/// is outside them) and the statement is recomputed.
fn scenarios() -> Vec<(&'static str, Edit, bool, Vec<String>)> {
    vec![
        (
            // The policy's hard block: the epoch total would pass 2^64.
            "policy_blocks_total_overflow",
            |w, _| w.compliance.prev = [u64::MAX - 1_000_000_000],
            true,
            vec!["policy_total_overflow".into()],
        ),
        (
            "expired_out0_attestation",
            |w, p| w.attestations[1].expires_at = (p.epoch + 1) * EPOCH_SECONDS - 1,
            true,
            vec!["out0_attestation_expired".into()],
        ),
        (
            "revoked_out0_attester",
            |w, p| w.attestations[1].revoked_at = p.epoch,
            true,
            vec!["out0_attestation_attester_revoked".into()],
        ),
        (
            "retired_subject_generation",
            |w, p| w.attestations[0].generation = p.min_accepted_generation - 1,
            true,
            vec!["subject_attestation_generation_retired".into()],
        ),
        (
            // The predecessor note is from the previous epoch: no seq-1 chain at this epoch.
            "stale_epoch_predecessor",
            |_, p| p.epoch += 1,
            false,
            names("predecessor_membership", 4),
        ),
        (
            "sum_in_overflow",
            |w, _| {
                w.inputs[0].amount = u64::MAX;
                w.inputs[1].amount = 1;
                w.outputs[0].amount = 0;
                w.outputs[1].amount = 0;
            },
            true,
            vec!["sum_in_overflow".into()],
        ),
        (
            "sum_out_overflow",
            |w, _| {
                w.inputs[0].amount = 0;
                w.inputs[1].amount = 0;
                w.outputs[0].amount = 1;
                w.outputs[1].amount = u64::MAX;
            },
            true,
            vec!["sum_out_overflow".into()],
        ),
        (
            "seq_overflow",
            |w, _| w.compliance.seq = u64::MAX,
            true,
            vec!["seq_overflow".into()],
        ),
        (
            "epoch_end_overflow",
            |w, p| {
                p.epoch = u64::MAX / EPOCH_SECONDS;
                for a in &mut w.attestations {
                    (a.expires_at, a.revoked_at) = (u64::MAX, u64::MAX);
                }
            },
            true,
            vec!["epoch_end_overflow".into()],
        ),
        (
            // The seq-0 branch: the canonical origin, no predecessor opened.
            "seq_0_honest",
            |w, _| {
                w.compliance.seq = 0;
                w.compliance.prev = policy::zero();
                w.compliance.path = [Bytes32::from([9; 32]); MAX_DEPTH];
            },
            false,
            vec![],
        ),
        (
            "seq_0_prev_not_zero",
            |w, _| w.compliance.seq = 0,
            true,
            vec!["origin_prev[0]".into()],
        ),
        (
            "seq_0_flags_in",
            |w, _| {
                w.compliance.seq = 0;
                w.compliance.prev = policy::zero();
                w.compliance.flags_in = policy::FLAG_AGGREGATE;
            },
            true,
            vec!["origin_flags".into()],
        ),
        (
            // A zero input 1 is not opened in the tree; its nullifier stays constrained.
            "zero_note_input_1",
            |w, _| {
                w.inputs[1].amount = 0;
                w.outputs[0].amount -= 6_000_000_000;
                w.inputs[1].path = [Bytes32::from([9; 32]); MAX_DEPTH];
            },
            false,
            vec![],
        ),
        (
            // Change to the subject one unit above the inputs: value out is unchanged.
            "conservation_off_by_one",
            |w, _| w.outputs[1].amount += 1,
            false,
            vec!["conservation".into()],
        ),
        (
            "input_1_not_in_tree",
            |w, _| w.inputs[1].path = [Bytes32::from([9; 32]); MAX_DEPTH],
            false,
            names("membership_1", 4),
        ),
        (
            // A zero input 1 is not opened, so its length cap fails alone.
            "proof_length_1_past_max_depth",
            |w, _| {
                w.inputs[1].amount = 0;
                w.outputs[0].amount -= 6_000_000_000;
                w.inputs[1].proof_length = MAX_DEPTH as u64 + 1;
            },
            false,
            vec!["proof_length_1".into()],
        ),
        (
            // The longer opening also changes the computed root.
            "out1_att_proof_length_past_cap",
            |w, _| w.attestations[2].proof_length = ATT_DEPTH as u64 + 1,
            false,
            [
                vec!["out1_attestation_att_proof_length".into()],
                names("out1_attestation_membership", 4),
            ]
            .concat(),
        ),
        (
            "cn_proof_length_past_max_depth",
            |w, _| w.compliance.proof_length = MAX_DEPTH as u64 + 1,
            false,
            [
                vec!["cn_proof_length".into()],
                names("predecessor_membership", 4),
            ]
            .concat(),
        ),
        (
            // epoch + 1 wraps to 0, so no attester's revocation epoch is above the epoch.
            "epoch_plus_one_overflow",
            |w, p| {
                p.epoch = u64::MAX;
                for a in &mut w.attestations {
                    (a.expires_at, a.revoked_at) = (u64::MAX, u64::MAX);
                }
            },
            true,
            vec![
                "epoch_plus_one_overflow".into(),
                "subject_attestation_attester_revoked".into(),
                "out0_attestation_attester_revoked".into(),
                "out1_attestation_attester_revoked".into(),
            ],
        ),
        (
            // The screened key's attester is not in the registry's list.
            "unregistered_out1_attester",
            |w, _| w.attestations[2].attester = address("not-an-attester"),
            true,
            names("out1_attestation_revocation_membership", 4),
        ),
        (
            // owner_out_0 is a key with no attestation leaf.
            "unattested_owner_out_0",
            |w, _| w.outputs[0].owner = reference::owner_pubkey(&rnd("unattested-key")),
            false,
            names("out0_attestation_membership", 4),
        ),
    ]
}

/// Runs the scenario edits and the statement edits of `P`'s build on `honest`; `extra` are
/// scenario edits of that build only.
fn invalid<P: Policy>(
    honest: fn() -> (Witness, Public),
    extra: Vec<(&'static str, Edit, bool, Vec<String>)>,
) {
    let circuit = GatedTransfer::build::<P>();
    let mut report = Vec::new();
    for (name, edit, reopen, expected) in scenarios().into_iter().chain(extra) {
        let (mut w, mut public) = honest();
        open::<P>(&mut w, public.epoch);
        edit(&mut w, &mut public);
        if reopen {
            open::<P>(&mut w, public.epoch);
        }
        let got = failures(
            &circuit.circuit,
            circuit.assign(&w.statement::<P>(&public), &w),
        );
        report.push((name.to_string(), got.clone()));
        assert_eq!(got, expected, "{name}");
    }

    // Witness edits against the honest statement: input 0's opening no longer gives the root.
    let witness_edits: [(&str, Edit, Vec<String>); 2] = [
        (
            "input_0_not_in_tree",
            |w, _| w.inputs[0].path[0] = Bytes32::from([9; 32]),
            names("membership_0", 4),
        ),
        (
            "proof_length_0_past_max_depth",
            |w, _| w.inputs[0].proof_length = MAX_DEPTH as u64 + 1,
            [vec!["proof_length_0".into()], names("membership_0", 4)].concat(),
        ),
    ];
    for (name, edit, expected) in witness_edits {
        let (mut w, mut public, statement) = opened::<P>(honest);
        edit(&mut w, &mut public);
        let got = failures(&circuit.circuit, circuit.assign(&statement, &w));
        report.push((name.to_string(), got.clone()));
        assert_eq!(got, expected, "{name}");
    }

    // Statement edits on the honest witness.
    let (w, public, honest) = opened::<P>(honest);
    let mut statements = Vec::new();
    for (i, name) in [
        (input::EPOCH, "epoch"),
        (input::MIN_ACCEPTED_GENERATION, "min_accepted_generation"),
    ] {
        statements.extend(u64_width_cases(&honest, i, name));
    }
    let p = |i: usize| honest.0[i];
    for k in 0..2 {
        statements.push((
            format!("wrong_nullifier_{k}"),
            replace(&honest, input::NULLIFIER_0 + k, rnd("another-nullifier")),
            names(&format!("nullifier_{k}"), 4),
        ));
        statements.push((
            format!("wrong_commitment_out_{k}"),
            replace(
                &honest,
                input::COMMITMENT_OUT_0 + k,
                rnd("another-commitment"),
            ),
            names(&format!("commitment_out_{k}"), 4),
        ));
    }
    statements.extend([
        (
            "epoch_seconds_byte_0".to_string(),
            replace(
                &honest,
                input::EPOCH_SECONDS,
                common::with_byte(p(input::EPOCH_SECONDS), 0, 1),
            ),
            vec!["epoch_seconds[0]".to_string()],
        ),
        (
            "epoch_seconds_byte_23".into(),
            replace(
                &honest,
                input::EPOCH_SECONDS,
                common::with_byte(p(input::EPOCH_SECONDS), 23, 1),
            ),
            vec!["epoch_seconds[2]".into()],
        ),
        (
            "epoch_seconds_86401".into(),
            replace(&honest, input::EPOCH_SECONDS, be32(EPOCH_SECONDS + 1)),
            vec!["epoch_seconds[3]".into()],
        ),
        (
            // A proof for this epoch replayed at the next: the epoch word alone changes.
            "stale_epoch_statement".into(),
            replace(&honest, input::EPOCH, be32(public.epoch + 1)),
            [
                names("predecessor_membership", 4),
                names("velocity_nullifier", 4),
                names("compliance_commitment_out", 4),
            ]
            .concat(),
        ),
        wrong_policy_case(&honest, input::POLICY_SOURCE_HASH),
        (
            // The flags cannot be changed: a compliance note minted with other flags.
            "forged_flags".into(),
            replace(
                &honest,
                input::COMPLIANCE_COMMITMENT_OUT,
                cn_out_with_flags::<P>(&w, &public, Flags::FLAG_AGGREGATE),
            ),
            names("compliance_commitment_out", 4),
        ),
        (
            // Not constrained in the circuit; the proof binds it (gate_production_proof).
            "payload_commitment_free".into(),
            replace(&honest, input::PAYLOAD_COMMITMENT, [7; 32].into()),
            vec![],
        ),
    ]);
    for (name, statement, expected) in statements {
        let got = failures(&circuit.circuit, circuit.assign(&statement, &w));
        report.push((name.clone(), got.clone()));
        assert_eq!(got, expected, "{name}");
    }
    eprintln!("{report:#?}");
}

#[test]
fn invalid_transfer_witnesses_fail() {
    invalid::<V1>(honest, vec![]);
}

#[test]
fn invalid_transfer_witnesses_fail_v2() {
    invalid::<V2>(
        honest_v2,
        vec![(
            // 10e9 + 1 to the recipient: flagged under v1, blocked under v2.
            "v2_blocks_single_tx",
            |w, _| {
                w.outputs[0].amount = 10_000_000_001;
                w.outputs[1].amount = 4_999_999_999;
            },
            true,
            vec!["policy_single_tx_over_threshold".into()],
        )],
    );
}

/// `compliance_commitment_out` of the honest transfer under `P` with `flags` in place of the
/// policy's.
fn cn_out_with_flags<P: Policy>(w: &Witness, public: &Public, flags: Flags) -> Bytes32 {
    let tx = w.tx_facts(public.epoch);
    let note = ComplianceNote::<P::Mirror> {
        owner_pubkey: OwnerPubkey::from_bytes32(w.owner_pubkey()),
        epoch: Epoch(public.epoch),
        seq: Seq(w.compliance.seq + 1),
        salt: w.compliance.salt_out,
        flags,
        state: P::advance(&w.compliance.prev, &tx).expect("no overflow"),
        facts: compliance_note::Facts {
            counterparty: tx.counterparty.map(Into::into),
            amount_out: w.outputs.each_ref().map(|o| o.amount),
            exit: tx.exit.into(),
        },
    };
    reference::cn(&note, &state_tag::<P>())
}

// ---------------------------------------------------------------- the gate

const STEM: &str = "gated-transfer";
const STEM_V2: &str = "gated-transfer-v2";

const PINS: Pins = Pins {
    vk: hex!("fae93e662f35b822b43dae3b02942739512d8c561ca57e6fc6fb4b19dacb2872"),
    setup: hex!("6852e32b81f19753ce9547d18536e8302444650a47e98bd920919d75827a09d7"),
    proof: hex!("0a427a688420f4cdd75a265ab7212f538092ebbc485f770e1bc7afea839c61f9"),
    final_state: 0xdd45818a8fb07ea57baf0646cea556bf,
};

#[test]
fn committed_transfer_proof_verifies() {
    let circuit = GatedTransfer::build::<V1>();
    let cs = circuit.circuit.constraint_system().clone();
    let statement = honest_opened().2;
    common::committed_gate_proof(
        cs,
        &statement,
        STEM,
        &PINS,
        &[input::PAYLOAD_COMMITMENT, input::EPOCH],
    );
}

const PINS_V2: Pins = Pins {
    vk: hex!("5afbda4a47378ea9937941a6bd7d65528408b808299d9593260dc87af4f765c8"),
    setup: hex!("df3122ba2d2c30326a608a410fc131f11dec109502f723b4648ad8788db38ff4"),
    proof: hex!("71284f7660bb6740b067c32ec488621a44d7a756b04a67735a5c46fc9949a8f5"),
    final_state: 0x363c10fd7696b4300eaa0d53c0073c6c,
};

#[test]
fn committed_transfer_proof_verifies_v2() {
    let circuit = GatedTransfer::build::<V2>();
    common::committed_gate_proof(
        circuit.circuit.constraint_system().clone(),
        &opened::<V2>(honest_v2).2,
        STEM_V2,
        &PINS_V2,
        &[input::PAYLOAD_COMMITMENT, input::EPOCH],
    );
}

/// `KAT_SEEDS` names exactly the committed proof files, so a re-prove of any of them has its seed.
#[test]
fn kat_seeds_cover_the_committed_proofs() {
    let mut committed: Vec<String> = std::fs::read_dir(kat_dir())
        .expect("tests/kat")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .filter(|name| name.ends_with("-production.proof"))
        .collect();
    committed.sort();
    let mut seeded: Vec<String> = common::KAT_SEEDS
        .iter()
        .map(|(name, _)| name.to_string())
        .collect();
    seeded.sort();
    assert_eq!(committed, seeded);
}

#[test]
#[ignore = "one R10 setup tree"]
fn gate_setup() {
    let circuit = GatedTransfer::build::<V1>();
    common::gate_setup(circuit.circuit.constraint_system().clone(), STEM, &PINS);
}

#[test]
#[ignore = "one R10 proof at production grinds"]
fn gate_production_proof() {
    prove::<V1>(honest, STEM, &PINS);
}

#[test]
#[ignore = "one R10 setup tree"]
fn gate_setup_v2() {
    let circuit = GatedTransfer::build::<V2>();
    common::gate_setup(
        circuit.circuit.constraint_system().clone(),
        STEM_V2,
        &PINS_V2,
    );
}

#[test]
#[ignore = "one R10 proof at production grinds"]
fn gate_production_proof_v2() {
    prove::<V2>(honest_v2, STEM_V2, &PINS_V2);
}

fn prove<P: Policy>(scenario: fn() -> (Witness, Public), stem: &str, pins: &Pins) {
    let circuit = GatedTransfer::build::<P>();
    let (w, _, statement) = opened::<P>(scenario);
    let (values, result) = circuit.assign(&statement, &w);
    result.expect("the honest transfer");
    common::gate_production_proof(
        circuit.circuit.constraint_system().clone(),
        &values,
        &statement,
        stem,
        pins,
        input::PAYLOAD_COMMITMENT,
    );
}
