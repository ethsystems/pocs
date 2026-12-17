//! Cross-checks the `KeccakPqspV1` and `Bytes32WordsV1` code against the encoding
//! vectors in `vectors/encodings-v1.json`. A mismatch is a bug on one of the two sides,
//! never a reason to change the SPEC. A missing file fails every test.
//!
//! Cases the public API cannot express are skipped and named in `skip`: commitment
//! amounts at or above 2^64 (a `Note` amount is a `u64`), a nullifier of a commitment
//! no `Note` produces, and `state` with flag bits outside `Flags`.

use std::path::PathBuf;

use serde_json::Value;
use shielded_pool_compliance::{
    NO_COUNTERPARTY,
    NO_EXIT,
    adapters::{
        commitment_tree::RotorMerkleTree,
        revocation_tree::RevocationTree,
    },
    domain::{
        attestation::{
            AttestationLeaf,
            AttesterRevocationLeaf,
            Generation,
        },
        compliance_note::{
            Facts,
            StateCommitment,
            VelocityNullifier,
            compliance_commitment,
        },
        keys::{
            OwnerPubkey,
            SpendingKey,
        },
        note::Note,
        payload::commitment_of_bytes,
        public_inputs::{
            PublicInputEncoding,
            deposit,
            gated_withdraw,
            transfer,
            ungated_withdraw,
        },
    },
    error::PolicyError,
    hash::HashScheme,
    policy::{
        Policy,
        TxFacts,
        commit::{
            commit,
            state_tag,
        },
        source_hash::policy_source_hash,
    },
    ports::{
        merkle::{
            MerkleStore,
            Side,
            TreeCap,
        },
        prover::Circuit,
    },
    types::{
        Address,
        Bytes32,
        Epoch,
        Flags,
        Seq,
    },
};

const KECCAK: HashScheme = HashScheme::KeccakPqspV1;
const WORDS: PublicInputEncoding = PublicInputEncoding::Bytes32WordsV1;

fn load() -> Value {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/encodings-v1.json");
    let contents = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("encoding vectors at {}: {e}", path.display()));
    serde_json::from_str(&contents).expect("vector file is JSON")
}

/// Names a skipped case and counts it, so a test can pin how many it skips and a
/// dropped vector fails.
fn skip(case: &Value, why: &str, skipped: &mut usize) {
    eprintln!("skip {}: {why}", case["name"]);
    *skipped += 1;
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("valid hex")
}

fn b32(v: &Value) -> Bytes32 {
    Bytes32::from(<[u8; 32]>::try_from(bytes(v)).expect("32 bytes"))
}

fn arr32(v: &Value) -> [u8; 32] {
    b32(v).into()
}

fn address(v: &Value) -> Address {
    Address::from(<[u8; 20]>::try_from(bytes(v)).expect("20 bytes"))
}

fn u64_of(v: &Value) -> u64 {
    v.as_u64().expect("a u64")
}

fn cases<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key} is an array"))
}

/// A policy of `N` slots, so `state_tag` and `commit` run at every `K` in the file.
struct Slots<const N: usize>;

impl<const N: usize> Policy for Slots<N> {
    const K: usize = N;
    type State = [u64; N];

    fn zero() -> Self::State {
        [0; N]
    }

    fn advance(prev: Self::State, _tx: &TxFacts) -> Result<Self::State, PolicyError> {
        Ok(prev)
    }

    fn evaluate(
        _tx: &TxFacts,
        _prev: Self::State,
        _next: Self::State,
    ) -> Result<Flags, PolicyError> {
        Ok(Flags::NONE)
    }
}

fn state_tag_at(k: usize, source: Bytes32) -> Bytes32 {
    match k {
        0 => state_tag::<Slots<0>>(KECCAK, source),
        1 => state_tag::<Slots<1>>(KECCAK, source),
        9 => state_tag::<Slots<9>>(KECCAK, source),
        10 => state_tag::<Slots<10>>(KECCAK, source),
        11 => state_tag::<Slots<11>>(KECCAK, source),
        21 => state_tag::<Slots<21>>(KECCAK, source),
        other => panic!("add Slots<{other}> to the test"),
    }
    .expect("any word under Keccak")
}

fn commit_at(k: usize, tag: Bytes32, slots: &[u64]) -> Bytes32 {
    fn run<const N: usize>(tag: Bytes32, slots: &[u64]) -> Bytes32 {
        let state: [u64; N] = slots.try_into().expect("K slots");
        commit::<Slots<N>>(KECCAK, tag, &state).expect("any tag under Keccak")
    }
    match k {
        1 => run::<1>(tag, slots),
        9 => run::<9>(tag, slots),
        10 => run::<10>(tag, slots),
        11 => run::<11>(tag, slots),
        21 => run::<21>(tag, slots),
        other => panic!("add Slots<{other}> to the test"),
    }
}

fn facts_of(case: &Value) -> Facts {
    Facts {
        counterparty: [b32(&case["cp_0"]), b32(&case["cp_1"])],
        amount_out: [u64_of(&case["amount_out_0"]), u64_of(&case["amount_out_1"])],
        exit: b32(&case["exit"]),
    }
}

#[test]
fn sentinels_match() {
    let v = load();
    assert_eq!(*NO_COUNTERPARTY, b32(&v["no_counterparty"]));
    assert_eq!(*NO_EXIT, b32(&v["no_exit"]));
}

#[test]
fn note_hashes_match() {
    let v = load();
    let mut skipped = 0;
    for case in cases(&v, "owner_pubkey") {
        let sk = SpendingKey::from_bytes(KECCAK, arr32(&case["spending_key"]))
            .expect("any key under Keccak");
        assert_eq!(
            sk.derive_owner_pubkey(KECCAK)
                .expect("any key under Keccak")
                .as_bytes32(),
            b32(&case["digest"]),
            "owner_pubkey {}",
            case["name"]
        );
    }

    let mut notes = Vec::new();
    for case in cases(&v, "commitment") {
        let Some(amount) = case["amount"].as_u64() else {
            skip(case, "amount does not fit a u64 Note amount", &mut skipped);
            continue;
        };
        let note = Note::with_salt(
            address(&case["token"]),
            amount,
            OwnerPubkey::from_bytes32(b32(&case["owner_pubkey"])),
            b32(&case["salt"]),
        );
        let commitment = note.commitment(KECCAK).expect("Keccak never rejects");
        assert_eq!(
            commitment,
            b32(&case["digest"]),
            "commitment {}",
            case["name"]
        );
        notes.push((commitment, note));
    }

    for case in cases(&v, "nullifier") {
        let Some((_, note)) = notes.iter().find(|(c, _)| *c == b32(&case["commitment"]))
        else {
            skip(
                case,
                "its commitment is not one a Note in the file produces",
                &mut skipped,
            );
            continue;
        };
        let sk = SpendingKey::from_bytes(KECCAK, arr32(&case["spending_key"]))
            .expect("any key under Keccak");
        assert_eq!(
            note.nullifier(KECCAK, &sk).expect("Keccak never rejects"),
            b32(&case["digest"]),
            "nullifier {}",
            case["name"]
        );
    }

    for case in cases(&v, "node") {
        assert_eq!(
            KECCAK.hash_node(b32(&case["l"]), b32(&case["r"])),
            b32(&case["digest"]),
            "node {}",
            case["name"]
        );
    }
    assert_eq!(skipped, 3, "skipped note cases");
}

#[test]
fn attestation_and_revocation_leaves_match() {
    let v = load();
    for case in cases(&v, "att_leaf") {
        let leaf = AttestationLeaf {
            owner_pubkey: OwnerPubkey::from_bytes32(b32(&case["owner_pubkey"])),
            attester: address(&case["attester"]),
            generation: Generation(u64_of(&case["generation"])),
            issued_at: u64_of(&case["issued_at"]),
            expires_at: u64_of(&case["expires_at"]),
        };
        assert_eq!(
            leaf.hash(KECCAK).expect("Keccak never rejects"),
            b32(&case["digest"]),
            "att_leaf {}",
            case["name"]
        );
    }
    for case in cases(&v, "rev_leaf") {
        let leaf = AttesterRevocationLeaf {
            attester: address(&case["attester"]),
            revoked_at_epoch: u64_of(&case["revoked_at"]),
        };
        assert_eq!(
            leaf.hash(KECCAK),
            b32(&case["digest"]),
            "rev_leaf {}",
            case["name"]
        );
    }
}

#[test]
fn compliance_hashes_match() {
    let v = load();
    let mut skipped = 0;
    for case in cases(&v, "facts") {
        assert_eq!(
            facts_of(case).hash(KECCAK).expect("Keccak never rejects"),
            b32(&case["digest"]),
            "facts {}",
            case["name"]
        );
    }

    for case in cases(&v, "state_tag") {
        let k = case["K"].as_u64().expect("K") as usize;
        assert_eq!(
            state_tag_at(k, b32(&case["policy_source_hash"])),
            b32(&case["digest"]),
            "state_tag {}",
            case["name"]
        );
    }
    let k_zero = std::panic::catch_unwind(|| state_tag_at(0, Bytes32::from([0u8; 32])));
    assert!(k_zero.is_err(), "{}", v["policy_k_zero"]["expect"]);

    for case in cases(&v, "commit") {
        let k = case["K"].as_u64().expect("K") as usize;
        let slots: Vec<u64> = case["slots"]
            .as_array()
            .expect("slots")
            .iter()
            .map(u64_of)
            .collect();
        assert_eq!(
            commit_at(k, b32(&case["STATE_TAG"]), &slots),
            b32(&case["digest"]),
            "commit {}",
            case["name"]
        );
    }

    // Each `state` case chains the K = 9 `commit` case and one `facts` case.
    let commit9 = cases(&v, "commit")
        .iter()
        .find(|c| c["K"] == 9)
        .expect("a K = 9 commit case");
    let slots9: [u64; 9] = commit9["slots"]
        .as_array()
        .expect("slots")
        .iter()
        .map(u64_of)
        .collect::<Vec<_>>()
        .try_into()
        .expect("9 slots");
    for case in cases(&v, "state") {
        assert_eq!(
            case["commit_s"], commit9["digest"],
            "state chains commit K9"
        );
        let flags = match u64_of(&case["flags"]) {
            0 => Flags::NONE,
            1 => Flags::FLAG_SINGLE_TX,
            2 => Flags::FLAG_AGGREGATE,
            3 => Flags::FLAG_SINGLE_TX.union(Flags::FLAG_AGGREGATE),
            _ => {
                skip(case, "flag bits outside `Flags`", &mut skipped);
                continue;
            }
        };
        let facts = cases(&v, "facts")
            .iter()
            .find(|f| f["digest"] == case["facts"])
            .map(facts_of)
            .expect("state chains a facts case");
        let state = StateCommitment {
            epoch: Epoch(u64_of(&case["epoch"])),
            seq: Seq(u64_of(&case["seq"])),
            flags,
            facts,
        };
        assert_eq!(
            state
                .hash::<Slots<9>>(KECCAK, b32(&commit9["STATE_TAG"]), &slots9)
                .expect("Keccak never rejects"),
            b32(&case["digest"]),
            "state {}",
            case["name"]
        );
    }

    for case in cases(&v, "cn") {
        assert_eq!(
            compliance_commitment(
                KECCAK,
                OwnerPubkey::from_bytes32(b32(&case["owner_pubkey"])),
                b32(&case["state"]),
                b32(&case["salt"]),
            )
            .expect("Keccak never rejects"),
            b32(&case["digest"]),
            "cn {}",
            case["name"]
        );
    }

    for case in cases(&v, "vn") {
        let sk = SpendingKey::from_bytes(KECCAK, arr32(&case["spending_key"]))
            .expect("any key under Keccak");
        let vn = VelocityNullifier::derive(
            KECCAK,
            &sk,
            Epoch(u64_of(&case["epoch"])),
            Seq(u64_of(&case["seq"])),
        )
        .expect("any key under Keccak");
        assert_eq!(vn.0, b32(&case["digest"]), "vn {}", case["name"]);
    }
    assert_eq!(skipped, 1, "skipped compliance cases");
}

#[test]
fn off_circuit_hashes_match() {
    let v = load();
    for case in cases(&v, "policy_source_hash") {
        let file = tempfile::NamedTempFile::new().expect("create tmp file");
        std::fs::write(file.path(), bytes(&case["source"])).expect("write source");
        let result = policy_source_hash(KECCAK, file.path());
        match case.get("digest") {
            Some(digest) => assert_eq!(
                result.expect("a non-empty source"),
                b32(digest),
                "policy_source_hash {}",
                case["name"]
            ),
            None => assert!(result.is_err(), "{}: {}", case["name"], case["expect"]),
        }
    }

    for case in cases(&v, "payload_commitment") {
        assert_eq!(
            commitment_of_bytes(KECCAK, &bytes(&case["encrypted_notes"])),
            b32(&case["digest"]),
            "payload_commitment {}",
            case["name"]
        );
    }
}

#[test]
fn lean_imt_roots_match() {
    let v = load();
    for case in cases(&v, "lean_imt") {
        let dir = tempfile::tempdir().expect("create tmp dir");
        let tree =
            RotorMerkleTree::<20>::open(KECCAK, TreeCap::CircuitDepthV1, dir.path())
                .expect("open tree");
        for leaf in case["leaves"].as_array().expect("leaves") {
            tree.insert(b32(leaf)).expect("insert");
        }
        // SPEC "Trees": the root of an empty tree is 32 zero bytes.
        let root = tree.root().unwrap_or(Bytes32::from([0u8; 32]));
        assert_eq!(root, b32(&case["root"]), "lean_imt size {}", case["size"]);
    }
}

#[test]
fn revocation_tree_matches() {
    let v = load();
    let r = &v["revocation_tree"];
    let mut tree = RevocationTree::new(KECCAK);
    assert_eq!(tree.root(), b32(&r["empty_tree_root"]));
    let empty = AttesterRevocationLeaf {
        attester: Address::from([0u8; 20]),
        revoked_at_epoch: 0,
    }
    .hash(KECCAK);
    assert_eq!(empty, b32(&r["empty_leaf"]));

    let attesters = r["attesters"].as_array().expect("attesters");
    for a in attesters {
        let attester = address(&a["attester"]);
        tree.add_attester(attester).expect("add attester");
        let revoked_at = u64_of(&a["revoked_at"]);
        if revoked_at != u64::MAX {
            tree.lower_revocation(attester, revoked_at)
                .expect("lower revocation");
        }
    }
    let root = tree.root();
    assert_eq!(root, b32(&r["root"]));

    for opening in r["openings"].as_array().expect("openings") {
        let slot = opening["slot"].as_u64().expect("slot") as usize;
        let siblings: Vec<Bytes32> = opening["siblings"]
            .as_array()
            .expect("siblings")
            .iter()
            .map(b32)
            .collect();
        match attesters.get(slot) {
            Some(a) => {
                let path = tree.proof(address(&a["attester"])).expect("proof");
                let ours: Vec<Bytes32> = path.steps().iter().map(|s| s.sibling).collect();
                assert_eq!(ours, siblings, "revocation opening slot {slot}");
                for (level, step) in path.steps().iter().enumerate() {
                    let right = (slot >> level) & 1 == 1;
                    assert_eq!(
                        step.side == Side::Right,
                        right,
                        "slot {slot} level {level}"
                    );
                }
            }
            // An empty slot has no attester to ask for a path: fold the empty leaf
            // with the file's siblings, level 0 first, and land on our root.
            None => {
                let mut acc = empty;
                for (level, sibling) in siblings.iter().enumerate() {
                    acc = if (slot >> level) & 1 == 1 {
                        KECCAK.hash_node(*sibling, acc)
                    } else {
                        KECCAK.hash_node(acc, *sibling)
                    };
                }
                assert_eq!(acc, root, "revocation opening of empty slot {slot}");
            }
        }
    }
}

/// Name in the vectors file, circuit, input count, `Address` inputs, `U64` inputs.
type CircuitInputs = (
    &'static str,
    Circuit,
    usize,
    &'static [usize],
    &'static [usize],
);

#[test]
fn public_input_types_and_canonicality_match() {
    let v = load();
    let circuits: [CircuitInputs; 4] = [
        (
            "deposit",
            Circuit::Deposit,
            deposit::LENGTH,
            deposit::ADDRESS_INPUTS,
            deposit::U64_INPUTS,
        ),
        (
            "transfer",
            Circuit::Transfer,
            transfer::LENGTH,
            transfer::ADDRESS_INPUTS,
            transfer::U64_INPUTS,
        ),
        (
            "gated_withdraw",
            Circuit::Withdraw,
            gated_withdraw::LENGTH,
            gated_withdraw::ADDRESS_INPUTS,
            gated_withdraw::U64_INPUTS,
        ),
        (
            "withdraw_ungated",
            Circuit::WithdrawBlocked,
            ungated_withdraw::LENGTH,
            ungated_withdraw::ADDRESS_INPUTS,
            ungated_withdraw::U64_INPUTS,
        ),
    ];
    for (name, circuit, length, addresses, u64s) in circuits {
        let table = &v["public_inputs"][name];
        assert_eq!(
            table["n"].as_u64(),
            Some(length as u64),
            "{name} input count"
        );
        let inputs = table["inputs"].as_array().expect("inputs");
        let mut words = Vec::with_capacity(inputs.len());
        for (i, input) in inputs.iter().enumerate() {
            assert_eq!(input["index"].as_u64(), Some(i as u64));
            let ours = if addresses.contains(&i) {
                "Address"
            } else if u64s.contains(&i) {
                "U64"
            } else {
                "Bytes32"
            };
            assert_eq!(input["type"], ours, "{name} input {i} ({})", input["name"]);
            words.push(b32(&input["P"]));
        }
        WORDS
            .require_canonical(circuit, &words)
            .unwrap_or_else(|e| panic!("{name} example inputs are canonical: {e}"));
        assert_eq!(
            bytes(&table["statement"]),
            words
                .iter()
                .flat_map(|w| w.as_ref().to_vec())
                .collect::<Vec<_>>(),
            "{name}: the statement is abi.encodePacked(inputs)"
        );
    }

    let valid = deposit::Fields {
        commitment: Bytes32::from([0u8; 32]),
        token: Bytes32::from([0u8; 32]),
        amount: 0,
        attestation_root: Bytes32::from([0u8; 32]),
        velocity_nullifier: Bytes32::from([0u8; 32]),
        compliance_commitment_out: Bytes32::from([0u8; 32]),
        epoch: Epoch(0),
        epoch_seconds: 0,
        policy_source_hash: Bytes32::from([0u8; 32]),
        commitment_root: Bytes32::from([0u8; 32]),
        attester_revocation_root: Bytes32::from([0u8; 32]),
        min_accepted_generation: 0,
        payload_commitment: Bytes32::from([0u8; 32]),
    }
    .ordered();
    for case in cases(&v, "public_input_canonicality") {
        let index = match case["type"].as_str().expect("type") {
            "Bytes32" => deposit::COMMITMENT,
            "Address" => deposit::TOKEN,
            "U64" => deposit::AMOUNT,
            other => panic!("unknown input type {other}"),
        };
        let mut inputs = valid;
        inputs[index] = b32(&case["P"]);
        let accepted = WORDS.require_canonical(Circuit::Deposit, &inputs).is_ok();
        let expect_accept = case["expect"] == "accept";
        assert_eq!(
            accepted, expect_accept,
            "{}: {}",
            case["name"], case["expect"]
        );
    }
}
