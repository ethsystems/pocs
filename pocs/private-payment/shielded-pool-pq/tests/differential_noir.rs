//! Differential test of the Binius64 circuits against SPC's Noir circuits, for the seven builds:
//! deposit, transfer and withdraw under policy v1 and v2, and the ungated withdraw.
//!
//! The hash schemes differ, so the two sides are compared on the same logical request. SPC's
//! wallet plays the same moves twice, with the same seed, keys, amounts and salts: under
//! `ULTRAHONK_POSEIDON_V1` for the Noir side and under `BINIUS64_KECCAK_V1` for the Binius64
//! side. A case may then apply one mutation to the same field of both requests. The Noir side
//! accepts when `nargo execute` does, on the request's `Prover.toml` in a scratch copy of SPC's
//! `circuits/`, with `circuits/upgrade/policy.nr` swapped in for the v2 builds as SPC's
//! `scripts/export.sh` does. The Binius64 side is judged twice:
//! - by the constraint system: `witness::assign_forced` puts the request's public inputs, mutated
//!   or not, on the statement wires, assigns the request's private witness, and
//!   `ConstraintSystem::verify` judges the value vector. Every case Noir rejects, the constraint
//!   system must reject, except for `EXPECTED` and `NO_WIRE`.
//! - by the reference: `witness::assign`, which first refuses a witness whose statement is not
//!   the request's public inputs. Every case Noir accepts, the reference must accept, and the
//!   reference must agree with Noir on every case, except for `EXPECTED`.
//!
//! The classes of case:
//! - `valid`: the wallet's request for seeded random amounts.
//! - `amount` and `threshold`: the wallet builds the request from other amounts or moves (zero,
//!   one, `u64::MAX`, conservation off by one, u64 overflow, each side of the single-tx and
//!   aggregate thresholds), so every derived public input is re-derived on both sides. Where
//!   policy v2 makes the wallet refuse a move, the wallet builds it under v1's rules for v2's
//!   source hash.
//! - `public`: one public input changed. Nothing is re-derived on either side.
//! - `witness`: one private field changed (keys, salts, amounts, attestations, compliance inputs,
//!   Merkle paths). The public inputs derived from it are left as built on both sides.
//!
//! A mutation that leaves the Noir inputs unchanged (a sibling flip on an empty path) is not
//! counted. A Merkle path never grows past its circuit depth: `circuit::inputs` cannot encode
//! that, so the revocation path, which is always at its depth, is never lengthened.

use std::{
    future::Future,
    path::{
        Path,
        PathBuf,
    },
    pin::pin,
    process::Command,
    sync::atomic::{
        AtomicUsize,
        Ordering,
    },
    task::{
        Context,
        Poll,
        Waker,
    },
    time::Instant,
};

use pq_gated_circuit::{
    V1,
    V2,
};
use rand::{
    RngExt,
    SeedableRng,
    rngs::ChaCha20Rng,
};
use shielded_pool_compliance_core::{
    EPOCH_SECONDS,
    MAX_ATTESTATION_EPOCHS,
    adapters::{
        ecies_audit::EciesAuditEncryptor,
        lean_tree::{
            AttestationTree,
            CommitmentTree,
        },
        revocation_tree::RevocationTree,
    },
    circuit,
    domain::{
        attestation::{
            AttestationLeaf,
            Generation,
        },
        keys::{
            OwnerPubkey,
            SpendingKey,
        },
        note::Note,
        witness::{
            AttestationWitness,
            BlockedWithdrawWitness,
            ComplianceWitness,
            DepositWitness,
            InputNoteWitness,
            OutputNoteWitness,
            TransferWitness,
            WithdrawWitness,
        },
    },
    error::ChainError,
    hash::HashScheme,
    policy::{
        KnownPolicies,
        PolicyVersion,
        commit::state_tag,
        reference::{
            ReferencePolicy,
            SINGLE_TX_THRESHOLD as S,
        },
        source_hash::policy_source_hash,
        tag_file::render,
    },
    ports::{
        chain::{
            BlockPin,
            ChainReader,
            PolicyPair,
            RegistrySnapshot,
        },
        clock::Clock,
        merkle::{
            LeafIndex,
            MerklePath,
            MerkleStore,
            PathStep,
            Side,
        },
        prover::ProofRequest,
        registry::{
            AttestationRecord,
            AttestationSource,
        },
    },
    profile::Profile,
    scenario::{
        ALICE,
        BASE_EPOCH,
        BOB,
        audit_key,
    },
    types::{
        Address,
        Bytes32,
        Epoch,
    },
    wallet::{
        self,
        DepositRequest,
        OwnedNote,
        TransferOutput,
        TransferRequest,
        Wallet,
        WalletKeys,
        WithdrawRequest,
    },
};
use shielded_pool_pq::witness::{
    self,
    check as harness_request_check,
};

/// SPC's prover selection, for its `tool_path`; its `TestProver` calls `harness_request_check`.
#[allow(dead_code)]
#[rustfmt::skip]
#[path = "../../shielded-pool-compliance/tests/common/proof_backend.rs"]
mod proof_backend;

const POSEIDON: Profile = Profile::ULTRAHONK_POSEIDON_V1;
const KECCAK: Profile = Profile::BINIUS64_KECCAK_V1;
const MAX: u64 = u64::MAX;
/// Each build gets at least this many cases, before no-op mutations are dropped.
const TARGET: usize = 210;
/// Each build gets at least this many `valid` cases.
const MIN_VALID: u64 = 48;
/// Concurrent cases, each with its own two Noir workspaces.
const WORKERS: usize = 4;
const TOKEN: [u8; 20] = [0x11; 20];
const RECIPIENT: [u8; 20] = [0xbb; 20];
const ATTESTER: [u8; 20] = [0xaa; 20];
/// A third attested subject, so each attestation path has two steps.
const CAROL: [u8; 32] = [0x0c; 32];

/// One of the seven circuit builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Build {
    Deposit(PolicyVersion),
    Transfer(PolicyVersion),
    Withdraw(PolicyVersion),
    Ungated,
}

impl Build {
    const ALL: [Self; 7] = [
        Self::Deposit(PolicyVersion::V1),
        Self::Deposit(PolicyVersion::V2),
        Self::Transfer(PolicyVersion::V1),
        Self::Transfer(PolicyVersion::V2),
        Self::Withdraw(PolicyVersion::V1),
        Self::Withdraw(PolicyVersion::V2),
        Self::Ungated,
    ];

    /// The policy the build carries; the ungated withdraw has none and is checked in the v1
    /// workspace.
    fn version(self) -> PolicyVersion {
        match self {
            Self::Deposit(v) | Self::Transfer(v) | Self::Withdraw(v) => v,
            Self::Ungated => PolicyVersion::V1,
        }
    }

    /// The Noir package and its folder in `circuits/`.
    fn package(self) -> (&'static str, &'static str) {
        match self {
            Self::Deposit(_) => ("spc_deposit", "deposit"),
            Self::Transfer(_) => ("spc_transfer", "transfer"),
            Self::Withdraw(_) => ("spc_withdraw", "withdraw"),
            Self::Ungated => ("spc_withdraw_ungated", "withdraw_ungated"),
        }
    }
}

/// One move of Alice's wallet.
#[derive(Debug, Clone, Copy)]
enum Op {
    Deposit(u64),
    /// Pays Bob `pay` from Alice's oldest note, or her two oldest when `two`, and keeps the
    /// rest less `short` as change. The sums wrap, as the wallet's do.
    Transfer {
        pay: u64,
        two: bool,
        short: u64,
    },
    /// Withdraws Alice's newest note, for its amount plus `delta`.
    Withdraw(i64),
    /// The ungated withdraw of Alice's newest note, for its amount plus `delta`.
    WithdrawBlocked(i64),
}

type Mutation = Box<dyn Fn(&mut ProofRequest) + Send + Sync>;

/// A named edit of one field.
type Edit<T> = (&'static str, fn(&mut T));

/// One logical request: Alice's moves, the last of which is proved, and the mutation applied to
/// its request under both profiles.
struct Case {
    build: Build,
    class: &'static str,
    label: String,
    seed: u64,
    moves: Vec<Op>,
    mutation: Option<Mutation>,
}

/// What each side made of a case.
struct Outcome {
    /// A move was built under v1's rules after v2's made the wallet refuse it.
    v1_rules: bool,
    /// The constraint system's verdict on the request's witness and public inputs.
    cs: Forced,
    /// `witness::assign`: the statement check, then the constraint check.
    reference: Result<(), String>,
    noir: Result<(), String>,
}

/// The constraint system's verdict on a request's private witness with its public inputs on the
/// statement wires.
#[derive(Debug)]
enum Forced {
    Accepts,
    /// The names of the assertions that fail, as many as population keeps.
    Rejects(Vec<String>),
    /// The mutation reaches no wire, so the circuit sees the request before it; or the circuit
    /// has no room for the witness.
    NoWire(String),
}

impl Forced {
    fn accepts(&self) -> bool {
        matches!(self, Self::Accepts)
    }
}

/// The gated builds, each with a `payload_commitment` input.
const GATED: [Build; 6] = [
    Build::Deposit(PolicyVersion::V1),
    Build::Deposit(PolicyVersion::V2),
    Build::Transfer(PolicyVersion::V1),
    Build::Transfer(PolicyVersion::V2),
    Build::Withdraw(PolicyVersion::V1),
    Build::Withdraw(PolicyVersion::V2),
];

/// The disagreements the profiles intend: the builds, the case label, and whether Binius64 and
/// Noir accept. Both come from shielded-pool-pq SPEC.md Canonicalization, which replaces SPC's
/// reject of an input at or above the BN254 modulus with width checks on `Address` and `U64`
/// inputs:
/// - any 32-byte word is a `Bytes32` input under Keccak, while a Noir `Field` input must be
///   below the modulus;
/// - an `Address` input with a nonzero byte in `P[0..12]` is not the statement, while SPC's
///   ungated withdraw leaves its `recipient` field unconstrained.
///
/// Each one must occur for each of its builds.
const EXPECTED: &[(&[Build], &str, bool, bool)] = &[
    (
        &GATED,
        "payload_commitment above the BN254 modulus",
        true,
        false,
    ),
    (&[Build::Ungated], "recipient high byte", false, true),
];

/// The mutations Noir rejects that reach no wire of the circuit, which then sees the valid
/// request from before the mutation: the gated circuits have no `epoch_in` wire and take the
/// predecessor's epoch from the public `epoch`, which is how they encode SPC `compliance.nr`'s
/// `assert(epoch_in == epoch)`.
const NO_WIRE: &[&str] = &["compliance epoch_in + 1"];

fn spc() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../shielded-pool-compliance")
}

/// The source hash a pool of `profile` names for `version`.
fn source_hash(profile: Profile, version: PolicyVersion) -> Bytes32 {
    match (profile.hash, version) {
        (HashScheme::KeccakPqspV1, PolicyVersion::V1) => {
            pq_gated_circuit::policy_source_hash::<V1>()
        }
        (HashScheme::KeccakPqspV1, PolicyVersion::V2) => {
            pq_gated_circuit::policy_source_hash::<V2>()
        }
        (scheme, version) => {
            policy_source_hash(scheme, &spc().join(version.source_path()))
                .expect("hash the policy source")
        }
    }
}

/// The chain as Alice's wallet reads it: one epoch, one attester, three attested subjects.
struct Chain {
    epoch: Epoch,
    registry: RegistrySnapshot,
    policy: PolicyPair,
    records: Vec<(OwnerPubkey, AttestationRecord)>,
    audit: EciesAuditEncryptor,
}

impl ChainReader for Chain {
    async fn current_epoch(&self) -> Result<Epoch, ChainError> {
        Ok(self.epoch)
    }

    async fn commitment_root(&self) -> Result<Bytes32, ChainError> {
        Ok(Bytes32::from([0; 32]))
    }

    async fn is_known_commitment_root(&self, _root: Bytes32) -> Result<bool, ChainError> {
        Ok(true)
    }

    async fn registry_values(&self) -> Result<RegistrySnapshot, ChainError> {
        Ok(self.registry)
    }

    async fn effective_policy(&self) -> Result<PolicyPair, ChainError> {
        Ok(self.policy)
    }

    async fn is_nullifier_spent(&self, _nullifier: Bytes32) -> Result<bool, ChainError> {
        Ok(false)
    }
}

impl Clock for Chain {
    fn now_unix(&self) -> u64 {
        self.epoch.0 * EPOCH_SECONDS
    }
}

impl AttestationSource for Chain {
    async fn current_attestation(
        &self,
        owner: OwnerPubkey,
        _at: Option<BlockPin>,
    ) -> Result<Option<AttestationRecord>, ChainError> {
        Ok(self
            .records
            .iter()
            .find(|(o, _)| *o == owner)
            .map(|(_, r)| r.clone()))
    }
}

/// The chain's futures never wait.
fn ready<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => unreachable!("the chain never waits"),
    }
}

type AliceWallet = Wallet<CommitmentTree, AttestationTree>;

/// Alice's wallet plays `case.moves` under `profile`. Returns the last move's request, and
/// whether a move was built under v1's rules.
fn play(profile: Profile, case: &Case) -> (ProofRequest, bool) {
    let scheme = profile.hash;
    let version = case.build.version();
    let source_hash = source_hash(profile, version);
    let start = BASE_EPOCH * EPOCH_SECONDS;
    let attester = Address::from(ATTESTER);
    let mut revocations = RevocationTree::new(scheme);
    revocations
        .add_attester(attester)
        .expect("a revocation slot");
    let attestations = AttestationTree::new(scheme, profile.tree_cap);
    let subjects = [
        ALICE.owner(profile),
        BOB.owner(profile),
        SpendingKey::from_canonical_bytes(CAROL)
            .expect("a canonical key")
            .derive_owner_pubkey(scheme)
            .expect("a canonical key derives under every scheme"),
    ];
    let records = subjects
        .map(|owner| {
            let leaf = AttestationLeaf {
                owner_pubkey: owner,
                attester,
                generation: Generation(1),
                issued_at: start,
                expires_at: start + MAX_ATTESTATION_EPOCHS * EPOCH_SECONDS,
            };
            let record = AttestationRecord {
                attester,
                generation: leaf.generation,
                issued_at: leaf.issued_at,
                expires_at: leaf.expires_at,
                leaf_index: attestations
                    .insert(leaf.hash(scheme).expect("an attestation leaf"))
                    .expect("room"),
                revoked_at: revocations.revoked_at_epoch_of(attester).expect("added"),
                revocation_proof: revocations.proof(attester).expect("added"),
            };
            (owner, record)
        })
        .to_vec();
    let chain = Chain {
        epoch: Epoch(BASE_EPOCH),
        registry: RegistrySnapshot {
            attestation_root: attestations.root().expect("three leaves"),
            attester_revocation_root: revocations.root(),
            min_accepted_generation: 1,
        },
        policy: PolicyPair {
            verifier: Address::from([0; 20]),
            policy_source_hash: source_hash,
        },
        records,
        audit: EciesAuditEncryptor::new(audit_key(profile).public_key(), 0),
    };
    let mut wallet = Wallet::new(
        CommitmentTree::new(scheme, profile.tree_cap),
        attestations,
        WalletKeys {
            spending_key: ALICE.spending_key(),
            compliance_viewing_key: ALICE.compliance_viewing_key(profile),
            viewing_key: ALICE.viewing_key(profile),
        },
        profile,
        KnownPolicies::new([(source_hash, version)]),
    )
    .expect("the keys and trees are of the profile");

    let mut notes = Vec::new();
    let mut v1_rules = false;
    let mut last = None;
    for (i, &op) in case.moves.iter().enumerate() {
        let seed = case.seed << 8 | i as u64;
        let (request, held) =
            match step(&mut wallet, &chain, &notes, profile, op, seed) {
                Err(wallet::Error::PolicyBlocked(_)) if version == PolicyVersion::V2 => {
                    wallet.know_policy(source_hash, PolicyVersion::V1);
                    v1_rules = true;
                    let built = step(&mut wallet, &chain, &notes, profile, op, seed);
                    wallet.know_policy(source_hash, PolicyVersion::V2);
                    built
                }
                built => built,
            }
            .unwrap_or_else(|e| panic!("{:?} {}: move {i}: {e}", case.build, case.label));
        notes = held;
        last = Some(request);
    }
    (last.expect("at least one move"), v1_rules)
}

/// One move: its request, and the notes Alice holds after it.
fn step(
    wallet: &mut AliceWallet,
    chain: &Chain,
    notes: &[OwnedNote],
    profile: Profile,
    op: Op,
    seed: u64,
) -> Result<(ProofRequest, Vec<OwnedNote>), wallet::Error> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut notes = notes.to_vec();
    let token = Address::from(TOKEN);
    let recipient = Address::from(RECIPIENT);
    let request = match op {
        Op::Deposit(amount) => {
            let built = ready(wallet.build_deposit(
                chain,
                chain,
                &chain.audit,
                chain,
                DepositRequest { token, amount },
                &mut rng,
            ))?;
            notes.push(OwnedNote {
                note: built.note,
                leaf_index: built.output_index,
            });
            built.request
        }
        Op::Transfer { pay, two, short } => {
            let first = notes.remove(0);
            let second = match two {
                true => notes.remove(0),
                false => OwnedNote {
                    note: Note::zero(token, ALICE.owner(profile), &mut rng),
                    leaf_index: LeafIndex(0),
                },
            };
            let change = first
                .note
                .amount
                .wrapping_add(second.note.amount)
                .wrapping_sub(pay)
                .wrapping_sub(short);
            let built = ready(wallet.build_transfer(
                chain,
                chain,
                &chain.audit,
                chain,
                TransferRequest {
                    token,
                    inputs: [first, second],
                    outputs: [
                        TransferOutput {
                            owner: BOB.owner(profile),
                            amount: pay,
                            viewing_pubkey: BOB.viewing_key(profile).public_key(),
                        },
                        TransferOutput {
                            owner: ALICE.owner(profile),
                            amount: change,
                            viewing_pubkey: ALICE.viewing_key(profile).public_key(),
                        },
                    ],
                },
                &mut rng,
            ))?;
            notes.push(OwnedNote {
                note: built.outputs[1],
                leaf_index: built.output_indices[1],
            });
            built.request
        }
        Op::Withdraw(delta) => {
            let input = notes.pop().expect("a note to withdraw");
            ready(wallet.build_withdraw(
                chain,
                chain,
                &chain.audit,
                chain,
                WithdrawRequest {
                    input,
                    token,
                    amount: input.note.amount.wrapping_add_signed(delta),
                    recipient,
                },
                &mut rng,
            ))?
            .request
        }
        Op::WithdrawBlocked(delta) => {
            let input = notes.pop().expect("a note to withdraw");
            ready(wallet.build_withdraw_blocked(
                chain,
                WithdrawRequest {
                    input,
                    token,
                    amount: input.note.amount.wrapping_add_signed(delta),
                    recipient,
                },
            ))?
            .request
        }
    };
    Ok((request, notes))
}

fn pay(pay: u64) -> Op {
    Op::Transfer {
        pay,
        two: false,
        short: 0,
    }
}

fn pay_two(pay: u64, short: u64) -> Op {
    Op::Transfer {
        pay,
        two: true,
        short,
    }
}

/// A 10S deposit, then Bob paid `S` four times and then each of `tail`: `4S + sum(tail)` of the
/// epoch's aggregate spent, with Alice's change as her only note.
fn spent(tail: &[u64]) -> Vec<Op> {
    let mut moves = vec![Op::Deposit(10 * S), pay(S), pay(S), pay(S), pay(S)];
    moves.extend(tail.iter().map(|&p| pay(p)));
    moves
}

/// The `amount` and `threshold` cases of `build`.
fn scenarios(build: Build) -> Vec<(&'static str, String, Vec<Op>)> {
    use Op::*;
    let mut list: Vec<(&'static str, String, Vec<Op>)> = Vec::new();
    let mut add = |class, label: &str, moves| list.push((class, label.to_owned(), moves));
    let edges = [("S-1", S - 1), ("S", S), ("S+1", S + 1)];
    match build {
        Build::Deposit(_) => {
            add("amount", "deposit 0", vec![Deposit(0)]);
            add("amount", "deposit 1", vec![Deposit(1)]);
            add("amount", "deposit u64::MAX", vec![Deposit(MAX)]);
            add(
                "amount",
                "deposit u64::MAX after u64::MAX",
                vec![Deposit(MAX), Deposit(MAX)],
            );
            for (name, e) in edges {
                add("threshold", &format!("deposit {name}"), vec![Deposit(e)]);
            }
            for (name, tail) in
                [("A-1", &[S - 1][..]), ("A", &[S][..]), ("A+1", &[S, 1][..])]
            {
                let mut moves = spent(tail);
                moves.push(Deposit(1));
                add("threshold", &format!("deposit after {name} spent"), moves);
            }
        }
        Build::Transfer(_) => {
            add("amount", "pay 0", vec![Deposit(S), pay(0)]);
            add("amount", "pay 1", vec![Deposit(S), pay(1)]);
            add("amount", "pay the whole note", vec![Deposit(S), pay(S)]);
            add("amount", "pay u64::MAX", vec![Deposit(MAX), pay(MAX)]);
            add("amount", "pay 1 from u64::MAX", vec![Deposit(MAX), pay(1)]);
            add(
                "amount",
                "spend a zero note as input 0",
                vec![Deposit(0), pay(0)],
            );
            add(
                "amount",
                "inputs summing to u64::MAX",
                vec![Deposit(MAX - 1), Deposit(1), pay_two(1, 0)],
            );
            add(
                "amount",
                "inputs summing past u64::MAX",
                vec![Deposit(MAX), Deposit(1), pay_two(1, 0)],
            );
            add(
                "amount",
                "outputs one short of the input",
                vec![
                    Deposit(S),
                    Transfer {
                        pay: 1,
                        two: false,
                        short: 1,
                    },
                ],
            );
            add(
                "amount",
                "outputs one short of two inputs",
                vec![Deposit(S), Deposit(S), pay_two(S, 1)],
            );
            for (name, e) in edges {
                add(
                    "threshold",
                    &format!("pay {name}"),
                    vec![Deposit(2 * S), pay(e)],
                );
            }
            for (name, p) in [("A-1", S - 2), ("A", S - 1), ("A+1", S)] {
                let mut moves = spent(&[1]);
                moves.push(pay(p));
                add("threshold", &format!("pay to {name} spent"), moves);
            }
        }
        Build::Withdraw(_) => {
            add("amount", "withdraw 0", vec![Deposit(0), Withdraw(0)]);
            add("amount", "withdraw 1", vec![Deposit(1), Withdraw(0)]);
            add(
                "amount",
                "withdraw u64::MAX",
                vec![Deposit(MAX), Withdraw(0)],
            );
            add(
                "amount",
                "withdraw one less than the note",
                vec![Deposit(S), Withdraw(-1)],
            );
            add(
                "amount",
                "withdraw one more than the note",
                vec![Deposit(S), Withdraw(1)],
            );
            for (name, e) in edges {
                add(
                    "threshold",
                    &format!("withdraw {name}"),
                    vec![Deposit(e), Withdraw(0)],
                );
            }
            for (name, w) in [("A-1", S - 2), ("A", S - 1), ("A+1", S)] {
                let mut moves = spent(&[1]);
                moves.extend([Deposit(w), Withdraw(0)]);
                add("threshold", &format!("withdraw to {name} spent"), moves);
            }
        }
        Build::Ungated => {
            add("amount", "withdraw 0", vec![Deposit(0), WithdrawBlocked(0)]);
            add("amount", "withdraw 1", vec![Deposit(1), WithdrawBlocked(0)]);
            add(
                "amount",
                "withdraw u64::MAX",
                vec![Deposit(MAX), WithdrawBlocked(0)],
            );
            add(
                "amount",
                "withdraw one less than the note",
                vec![Deposit(S), WithdrawBlocked(-1)],
            );
            add(
                "amount",
                "withdraw one more than the note",
                vec![Deposit(S), WithdrawBlocked(1)],
            );
        }
    }
    list
}

/// The valid requests the `public` and `witness` mutations start from.
fn bases(build: Build) -> Vec<Vec<Op>> {
    use Op::*;
    match build {
        Build::Deposit(_) => vec![
            vec![Deposit(3 * S)],
            vec![Deposit(2 * S), Deposit(3 * S)],
            vec![Deposit(S), Deposit(2 * S), Deposit(3 * S)],
        ],
        Build::Transfer(_) => vec![
            vec![Deposit(3 * S), pay(S / 2)],
            vec![Deposit(2 * S), Deposit(S), pay_two(S, 0)],
        ],
        Build::Withdraw(_) => vec![
            vec![Deposit(S / 2), Withdraw(0)],
            vec![Deposit(S + S / 2), pay(S), Withdraw(0)],
            vec![Deposit(S), Deposit(S / 3), Withdraw(0)],
        ],
        Build::Ungated => (1..=5)
            .map(|n| {
                let mut moves: Vec<Op> = (1..=n).map(|k| Deposit(k * S / 3)).collect();
                moves.push(WithdrawBlocked(0));
                moves
            })
            .collect(),
    }
}

/// A valid request with amounts drawn from `seed`, every value at most `S`.
fn valid(build: Build, seed: u64) -> Vec<Op> {
    use Op::*;
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut amount = || rng.random_range(1..=S);
    let two = seed % 2 == 1;
    match build {
        Build::Deposit(_) if two => vec![Deposit(amount()), Deposit(amount())],
        Build::Deposit(_) => vec![Deposit(amount())],
        Build::Transfer(_) if two => {
            let p = amount();
            vec![Deposit(p), Deposit(amount()), pay_two(p, 0)]
        }
        Build::Transfer(_) => {
            let p = amount();
            vec![Deposit(p + amount()), pay(p)]
        }
        Build::Withdraw(_) if two => {
            let p = amount();
            vec![Deposit(p + amount()), pay(p), Withdraw(0)]
        }
        Build::Withdraw(_) => vec![Deposit(amount()), Withdraw(0)],
        Build::Ungated if two => {
            vec![Deposit(amount()), Deposit(amount()), WithdrawBlocked(0)]
        }
        Build::Ungated => vec![Deposit(amount()), WithdrawBlocked(0)],
    }
}

fn flip(word: &mut Bytes32) {
    let mut bytes: [u8; 32] = (*word).into();
    bytes[31] ^= 1;
    *word = Bytes32::from(bytes);
}

/// Sets a bit in the zero prefix of an `Address` or `U64` input.
fn flip_high(word: &mut Bytes32) {
    let mut bytes: [u8; 32] = (*word).into();
    bytes[0] ^= 1;
    *word = Bytes32::from(bytes);
}

fn flip_address(address: &mut Address) {
    let mut bytes: [u8; 20] = address.as_ref().try_into().expect("20 bytes");
    bytes[19] ^= 1;
    *address = Address::from(bytes);
}

fn flip_owner(owner: &mut OwnerPubkey) {
    let mut word = owner.as_bytes32();
    flip(&mut word);
    *owner = OwnerPubkey::from_bytes32(word);
}

fn edit_path(path: &mut MerklePath, edit: impl FnOnce(&mut Vec<PathStep>)) {
    let mut steps = path.steps().to_vec();
    edit(&mut steps);
    *path = MerklePath::new(steps);
}

fn path_edits() -> [Edit<MerklePath>; 4] {
    [
        ("sibling flip", |p| {
            edit_path(p, |s| {
                if let Some(step) = s.first_mut() {
                    flip(&mut step.sibling);
                }
            })
        }),
        ("side flip", |p| {
            edit_path(p, |s| {
                if let Some(step) = s.first_mut() {
                    step.side = match step.side {
                        Side::Left => Side::Right,
                        Side::Right => Side::Left,
                    };
                }
            })
        }),
        ("one step shorter", |p| {
            edit_path(p, |s| {
                s.pop();
            })
        }),
        ("one step longer", |p| {
            edit_path(p, |s| {
                s.push(PathStep {
                    sibling: Bytes32::from([0; 32]),
                    side: Side::Left,
                })
            })
        }),
    ]
}

fn deposit(r: &mut ProofRequest) -> &mut DepositWitness {
    let ProofRequest::Deposit(w) = r else {
        unreachable!("a deposit request")
    };
    w
}

fn transfer(r: &mut ProofRequest) -> &mut TransferWitness {
    let ProofRequest::Transfer(w) = r else {
        unreachable!("a transfer request")
    };
    w
}

fn withdraw(r: &mut ProofRequest) -> &mut WithdrawWitness {
    let ProofRequest::Withdraw(w) = r else {
        unreachable!("a withdraw request")
    };
    w
}

fn ungated(r: &mut ProofRequest) -> &mut BlockedWithdrawWitness {
    let ProofRequest::WithdrawBlocked(w) = r else {
        unreachable!("an ungated withdraw request")
    };
    w
}

fn spending_key(r: &mut ProofRequest) -> &mut SpendingKey {
    match r {
        ProofRequest::Deposit(w) => &mut w.spending_key,
        ProofRequest::Transfer(w) => &mut w.spending_key,
        ProofRequest::Withdraw(w) => &mut w.spending_key,
        ProofRequest::WithdrawBlocked(w) => &mut w.spending_key,
    }
}

/// Attestation `i`: the subject's, then for a transfer each output owner's.
fn attestation(r: &mut ProofRequest, i: usize) -> &mut AttestationWitness {
    match r {
        ProofRequest::Deposit(w) => &mut w.attestation,
        ProofRequest::Transfer(w) => match i {
            0 => &mut w.subject_attestation,
            _ => &mut w.output_attestations[i - 1],
        },
        ProofRequest::Withdraw(w) => &mut w.attestation,
        ProofRequest::WithdrawBlocked(_) => unreachable!("no attestation"),
    }
}

fn compliance(r: &mut ProofRequest) -> &mut ComplianceWitness {
    match r {
        ProofRequest::Deposit(w) => &mut w.compliance,
        ProofRequest::Transfer(w) => &mut w.compliance,
        ProofRequest::Withdraw(w) => &mut w.compliance,
        ProofRequest::WithdrawBlocked(_) => unreachable!("no compliance note"),
    }
}

fn input(r: &mut ProofRequest, i: usize) -> &mut InputNoteWitness {
    &mut transfer(r).inputs[i]
}

fn output(r: &mut ProofRequest, i: usize) -> &mut OutputNoteWitness {
    &mut transfer(r).outputs[i]
}

/// The note path of a withdraw, gated or not.
fn note_path(r: &mut ProofRequest) -> &mut MerklePath {
    match r {
        ProofRequest::WithdrawBlocked(w) => &mut w.note_proof,
        r => &mut withdraw(r).note_proof,
    }
}

/// The `public` and `witness` mutations of `build`, by class and label.
fn mutations(build: Build) -> Vec<(&'static str, String, Mutation)> {
    let mut list: Vec<(&'static str, String, Mutation)> = Vec::new();
    let mut add =
        |class, label: String, mutation: Mutation| list.push((class, label, mutation));
    let edits: Vec<Edit<ProofRequest>> = match build {
        Build::Deposit(_) => vec![
            ("commitment", |r| flip(&mut deposit(r).public.commitment)),
            ("token", |r| flip(&mut deposit(r).public.token)),
            ("token high byte", |r| {
                flip_high(&mut deposit(r).public.token)
            }),
            ("amount + 1", |r| {
                let a = &mut deposit(r).public.amount;
                *a = a.wrapping_add(1);
            }),
            ("amount = 0", |r| deposit(r).public.amount = 0),
            ("amount = 1", |r| deposit(r).public.amount = 1),
            ("amount = u64::MAX", |r| deposit(r).public.amount = MAX),
            ("attestation_root", |r| {
                flip(&mut deposit(r).public.attestation_root)
            }),
            ("velocity_nullifier", |r| {
                flip(&mut deposit(r).public.velocity_nullifier)
            }),
            ("compliance_commitment_out", |r| {
                flip(&mut deposit(r).public.compliance_commitment_out)
            }),
            ("epoch + 1", |r| deposit(r).public.epoch.0 += 1),
            ("epoch_seconds + 1", |r| {
                deposit(r).public.epoch_seconds += 1
            }),
            ("policy_source_hash", |r| {
                flip(&mut deposit(r).public.policy_source_hash)
            }),
            ("commitment_root", |r| {
                flip(&mut deposit(r).public.commitment_root)
            }),
            ("attester_revocation_root", |r| {
                flip(&mut deposit(r).public.attester_revocation_root)
            }),
            ("min_accepted_generation + 1", |r| {
                deposit(r).public.min_accepted_generation += 1
            }),
            ("min_accepted_generation - 1", |r| {
                deposit(r).public.min_accepted_generation -= 1
            }),
            ("payload_commitment", |r| {
                flip(&mut deposit(r).public.payload_commitment)
            }),
            ("payload_commitment above the BN254 modulus", |r| {
                deposit(r).public.payload_commitment = Bytes32::from([0xff; 32])
            }),
        ],
        Build::Transfer(_) => vec![
            ("nullifier_0", |r| flip(&mut transfer(r).public.nullifier_0)),
            ("nullifier_1", |r| flip(&mut transfer(r).public.nullifier_1)),
            ("commitment_out_0", |r| {
                flip(&mut transfer(r).public.commitment_out_0)
            }),
            ("commitment_out_1", |r| {
                flip(&mut transfer(r).public.commitment_out_1)
            }),
            ("commitment_root", |r| {
                flip(&mut transfer(r).public.commitment_root)
            }),
            ("velocity_nullifier", |r| {
                flip(&mut transfer(r).public.velocity_nullifier)
            }),
            ("compliance_commitment_out", |r| {
                flip(&mut transfer(r).public.compliance_commitment_out)
            }),
            ("epoch + 1", |r| transfer(r).public.epoch.0 += 1),
            ("epoch_seconds + 1", |r| {
                transfer(r).public.epoch_seconds += 1
            }),
            ("policy_source_hash", |r| {
                flip(&mut transfer(r).public.policy_source_hash)
            }),
            ("attestation_root", |r| {
                flip(&mut transfer(r).public.attestation_root)
            }),
            ("attester_revocation_root", |r| {
                flip(&mut transfer(r).public.attester_revocation_root)
            }),
            ("min_accepted_generation + 1", |r| {
                transfer(r).public.min_accepted_generation += 1
            }),
            ("min_accepted_generation - 1", |r| {
                transfer(r).public.min_accepted_generation -= 1
            }),
            ("payload_commitment", |r| {
                flip(&mut transfer(r).public.payload_commitment)
            }),
            ("payload_commitment above the BN254 modulus", |r| {
                transfer(r).public.payload_commitment = Bytes32::from([0xff; 32])
            }),
        ],
        Build::Withdraw(_) => vec![
            ("nullifier", |r| flip(&mut withdraw(r).public.nullifier)),
            ("token", |r| flip(&mut withdraw(r).public.token)),
            ("token high byte", |r| {
                flip_high(&mut withdraw(r).public.token)
            }),
            ("amount + 1", |r| {
                let a = &mut withdraw(r).public.amount;
                *a = a.wrapping_add(1);
            }),
            ("amount = 0", |r| withdraw(r).public.amount = 0),
            ("amount = 1", |r| withdraw(r).public.amount = 1),
            ("amount = u64::MAX", |r| withdraw(r).public.amount = MAX),
            ("recipient", |r| flip(&mut withdraw(r).public.recipient)),
            ("recipient high byte", |r| {
                flip_high(&mut withdraw(r).public.recipient)
            }),
            ("commitment_root", |r| {
                flip(&mut withdraw(r).public.commitment_root)
            }),
            ("velocity_nullifier", |r| {
                flip(&mut withdraw(r).public.velocity_nullifier)
            }),
            ("compliance_commitment_out", |r| {
                flip(&mut withdraw(r).public.compliance_commitment_out)
            }),
            ("epoch + 1", |r| withdraw(r).public.epoch.0 += 1),
            ("epoch_seconds + 1", |r| {
                withdraw(r).public.epoch_seconds += 1
            }),
            ("policy_source_hash", |r| {
                flip(&mut withdraw(r).public.policy_source_hash)
            }),
            ("attestation_root", |r| {
                flip(&mut withdraw(r).public.attestation_root)
            }),
            ("attester_revocation_root", |r| {
                flip(&mut withdraw(r).public.attester_revocation_root)
            }),
            ("min_accepted_generation + 1", |r| {
                withdraw(r).public.min_accepted_generation += 1
            }),
            ("min_accepted_generation - 1", |r| {
                withdraw(r).public.min_accepted_generation -= 1
            }),
            ("payload_commitment", |r| {
                flip(&mut withdraw(r).public.payload_commitment)
            }),
            ("payload_commitment above the BN254 modulus", |r| {
                withdraw(r).public.payload_commitment = Bytes32::from([0xff; 32])
            }),
        ],
        Build::Ungated => vec![
            ("nullifier", |r| flip(&mut ungated(r).public.nullifier)),
            ("token", |r| flip(&mut ungated(r).public.token)),
            ("token high byte", |r| {
                flip_high(&mut ungated(r).public.token)
            }),
            ("amount low bit", |r| flip(&mut ungated(r).public.amount)),
            ("amount = 0", |r| {
                ungated(r).public.amount = Bytes32::from(0u64)
            }),
            ("amount = 1", |r| {
                ungated(r).public.amount = Bytes32::from(1u64)
            }),
            ("amount = u64::MAX", |r| {
                ungated(r).public.amount = Bytes32::from(MAX)
            }),
            ("amount + 2^64", |r| {
                let mut bytes: [u8; 32] = ungated(r).public.amount.into();
                bytes[23] ^= 1;
                ungated(r).public.amount = Bytes32::from(bytes);
            }),
            ("amount above the BN254 modulus", |r| {
                ungated(r).public.amount = Bytes32::from([0xff; 32])
            }),
            ("recipient", |r| flip(&mut ungated(r).public.recipient)),
            ("recipient high byte", |r| {
                flip_high(&mut ungated(r).public.recipient)
            }),
            ("commitment_root", |r| {
                flip(&mut ungated(r).public.commitment_root)
            }),
        ],
    };
    for (label, f) in edits {
        add("public", label.to_owned(), Box::new(f));
    }

    add(
        "witness",
        "spending key".into(),
        Box::new(|r| {
            let key = spending_key(r);
            let mut bytes = key.to_bytes();
            bytes[31] ^= 1;
            *key = SpendingKey::from_canonical_bytes(bytes).expect("a canonical key");
        }),
    );
    match build {
        Build::Deposit(_) => {
            add(
                "witness",
                "note salt".into(),
                Box::new(|r| flip(&mut deposit(r).note_salt)),
            );
        }
        Build::Transfer(_) => {
            add(
                "witness",
                "token".into(),
                Box::new(|r| flip_address(&mut transfer(r).token)),
            );
            let amounts: [Edit<u64>; 5] = [
                ("+ 1", |a| *a = a.wrapping_add(1)),
                ("- 1", |a| *a = a.wrapping_sub(1)),
                ("= 0", |a| *a = 0),
                ("= 1", |a| *a = 1),
                ("= u64::MAX", |a| *a = MAX),
            ];
            for i in 0..2 {
                for (name, f) in amounts {
                    add(
                        "witness",
                        format!("input {i} amount {name}"),
                        Box::new(move |r| f(&mut input(r, i).amount)),
                    );
                    add(
                        "witness",
                        format!("output {i} amount {name}"),
                        Box::new(move |r| f(&mut output(r, i).amount)),
                    );
                }
                add(
                    "witness",
                    format!("input {i} salt"),
                    Box::new(move |r| flip(&mut input(r, i).salt)),
                );
                for (name, edit) in path_edits() {
                    add(
                        "witness",
                        format!("input {i} path {name}"),
                        Box::new(move |r| edit(&mut input(r, i).proof)),
                    );
                }
                add(
                    "witness",
                    format!("output {i} owner"),
                    Box::new(move |r| flip_owner(&mut output(r, i).owner)),
                );
                add(
                    "witness",
                    format!("output {i} salt"),
                    Box::new(move |r| flip(&mut output(r, i).salt)),
                );
            }
        }
        Build::Withdraw(_) | Build::Ungated => {
            add(
                "witness",
                "note salt".into(),
                Box::new(|r| match r {
                    ProofRequest::WithdrawBlocked(w) => flip(&mut w.note_salt),
                    r => flip(&mut withdraw(r).note_salt),
                }),
            );
            for (name, edit) in path_edits() {
                add(
                    "witness",
                    format!("note path {name}"),
                    Box::new(move |r| edit(note_path(r))),
                );
            }
        }
    }
    if build == Build::Ungated {
        return list;
    }

    let attestations: &[&str] = match build {
        Build::Transfer(_) => &["subject", "output 0", "output 1"],
        _ => &["subject"],
    };
    let attestation_edits: [Edit<AttestationWitness>; 6] = [
        ("attester", |a| flip_address(&mut a.attester)),
        ("generation - 1", |a| a.generation.0 -= 1),
        ("generation + 1", |a| a.generation.0 += 1),
        ("issued_at + 1", |a| a.issued_at += 1),
        ("expires_at + 1", |a| a.expires_at += 1),
        ("revoked_at - 1", |a| a.revoked_at -= 1),
    ];
    for (i, who) in attestations.iter().enumerate() {
        for (name, edit) in attestation_edits {
            add(
                "witness",
                format!("{who} attestation {name}"),
                Box::new(move |r| edit(attestation(r, i))),
            );
        }
        for (name, edit) in path_edits() {
            add(
                "witness",
                format!("{who} attestation path {name}"),
                Box::new(move |r| edit(&mut attestation(r, i).attestation_proof)),
            );
        }
        for (name, edit) in &path_edits()[..3] {
            let edit = *edit;
            add(
                "witness",
                format!("{who} revocation path {name}"),
                Box::new(move |r| edit(&mut attestation(r, i).revocation_proof)),
            );
        }
    }

    let compliance_edits: [Edit<ComplianceWitness>; 9] = [
        ("seq + 1", |c| c.seq.0 += 1),
        ("epoch_in + 1", |c| c.epoch_in.0 += 1),
        ("prev + 1", |c| c.prev[0] += 1),
        ("flags_in", |c| c.flags_in ^= 1),
        ("cp_in", |c| flip(&mut c.cp_in[0])),
        ("amt_in + 1", |c| c.amt_in[0] += 1),
        ("exit_in", |c| flip(&mut c.exit_in)),
        ("salt_in", |c| flip(&mut c.salt_in)),
        ("salt_out", |c| flip(&mut c.salt_out)),
    ];
    for (name, edit) in compliance_edits {
        add(
            "witness",
            format!("compliance {name}"),
            Box::new(move |r| edit(compliance(r))),
        );
    }
    for (name, edit) in path_edits() {
        add(
            "witness",
            format!("compliance path {name}"),
            Box::new(move |r| edit(&mut compliance(r).cn_proof)),
        );
    }
    list
}

/// Every case of `build`: the scenarios, each mutation on each base, then seeded valid
/// requests up to `TARGET`.
fn cases(build: Build) -> Vec<Case> {
    let mut cases = Vec::new();
    let mut push = |class, label, moves, mutation| {
        let seed = cases.len() as u64;
        cases.push(Case {
            build,
            class,
            label,
            seed,
            moves,
            mutation,
        });
        cases.len()
    };
    for (class, label, moves) in scenarios(build) {
        push(class, label, moves, None);
    }
    let mut len = 0;
    for (b, moves) in bases(build).into_iter().enumerate() {
        for (class, label, mutation) in mutations(build) {
            len = push(
                class,
                format!("{label} (base {b})"),
                moves.clone(),
                Some(mutation),
            );
        }
    }
    let mut seed = 0;
    while seed < MIN_VALID || len < TARGET {
        len = push("valid", format!("seed {seed}"), valid(build, seed), None);
        seed += 1;
    }
    cases
}

/// Copies SPC's `circuits/` to `dir`, with `version`'s policy and tag file, and compiles it.
fn workspace(nargo: &Path, dir: &Path, version: PolicyVersion) {
    let _ = std::fs::remove_dir_all(dir);
    copy_dir(&spc().join("circuits"), dir);
    if version == PolicyVersion::V2 {
        let policy = dir.join("lib/src/policy.nr");
        std::fs::copy(spc().join(version.source_path()), &policy).expect("swap in v2");
        let scheme = POSEIDON.hash;
        let hash = policy_source_hash(scheme, &policy).expect("hash v2");
        let tag = state_tag::<ReferencePolicy>(scheme, hash).expect("a canonical hash");
        std::fs::write(dir.join("lib/src/policy_tag.nr"), render(hash, tag))
            .expect("write the v2 tag file");
    }
    let output = Command::new(nargo)
        .args(["compile", "--workspace"])
        .current_dir(dir)
        .output()
        .expect("run nargo");
    assert!(
        output.status.success(),
        "nargo compile in {}: {}",
        dir.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for entry in std::fs::read_dir(from).expect("read_dir") {
        let entry = entry.expect("a directory entry");
        let path = entry.path();
        if entry.file_name() == "target" {
            continue;
        }
        if path.is_dir() {
            copy_dir(&path, &to.join(entry.file_name()));
        } else {
            std::fs::copy(&path, to.join(entry.file_name())).expect("copy");
        }
    }
}

/// `witness::assign_forced` under the build's policy.
fn assign_forced(build: Build, request: &ProofRequest) -> witness::Assignment {
    match build.version() {
        PolicyVersion::V1 => witness::assign_forced::<V1>(request),
        PolicyVersion::V2 => witness::assign_forced::<V2>(request),
    }
}

/// `witness::assign_forced` judged by `ConstraintSystem::verify`.
fn forced(build: Build, request: &ProofRequest) -> Forced {
    let (assigned, populated) = match assign_forced(build, request) {
        Ok(assigned) => assigned,
        Err(e) => return Forced::NoWire(e.to_string()),
    };
    let verified = assigned.constraint_system.verify(&assigned.values);
    match (verified, populated) {
        (Ok(()), Ok(())) => Forced::Accepts,
        (Err(_), Err(e)) => Forced::Rejects(
            e.failures
                .iter()
                .map(|f| f.path.trim_start_matches('.').to_owned())
                .collect(),
        ),
        (verified, populated) => panic!(
            "population ({populated:?}) and ConstraintSystem::verify ({verified:?}) disagree"
        ),
    }
}

/// `witness::assign` under the build's policy.
fn reference(build: Build, request: &ProofRequest) -> Result<(), String> {
    let assigned = match build.version() {
        PolicyVersion::V1 => witness::assign::<V1>(request).map(drop),
        PolicyVersion::V2 => witness::assign::<V2>(request).map(drop),
    };
    assigned.map_err(|e| {
        let mut message = e.to_string();
        let mut source = std::error::Error::source(&e);
        while let Some(cause) = source {
            message += &format!(": {cause}");
            source = cause.source();
        }
        message
    })
}

/// `nargo execute` of the request's `Prover.toml` in the workspace `dir`.
fn noir(
    nargo: &Path,
    dir: &Path,
    build: Build,
    request: &ProofRequest,
) -> Result<(), String> {
    let (package, folder) = build.package();
    let inputs = toml::to_string(&circuit::inputs(request)).expect("a Prover.toml");
    std::fs::write(dir.join(folder).join("Prover.toml"), inputs)
        .expect("write Prover.toml");
    let output = Command::new(nargo)
        .args(["execute", "--package", package])
        .current_dir(dir)
        .output()
        .expect("run nargo");
    match output.status.success() {
        true => Ok(()),
        false => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let line = stderr
                .lines()
                .map(str::trim)
                .find(|l| l.starts_with("error"))
                .or_else(|| stderr.lines().rfind(|l| !l.trim().is_empty()))
                .unwrap_or("no output");
            Err(line.to_owned())
        }
    }
}

/// Builds the case under both profiles, applies its mutation to both, and checks both sides.
/// `None` when the mutation changes nothing.
fn evaluate(nargo: &Path, dirs: &[PathBuf; 2], case: &Case) -> Option<Outcome> {
    let (mut poseidon, v1_rules) = play(POSEIDON, case);
    let (mut keccak, keccak_v1_rules) = play(KECCAK, case);
    assert_eq!(
        v1_rules, keccak_v1_rules,
        "{:?} {}: the profiles' wallets applied different rules",
        case.build, case.label
    );
    if let Some(mutation) = &case.mutation {
        let before = circuit::inputs(&poseidon);
        mutation(&mut poseidon);
        mutation(&mut keccak);
        if circuit::inputs(&poseidon) == before {
            return None;
        }
    }
    let dir = &dirs[(case.build.version() == PolicyVersion::V2) as usize];
    let noir = noir(nargo, dir, case.build, &poseidon);
    let mut cs = forced(case.build, &keccak);
    if cs.accepts() && noir.is_err() && case.mutation.is_some() {
        let values = |request: &ProofRequest| {
            let (assigned, _) = assign_forced(case.build, request).ok()?;
            Some(assigned.values.combined_witness().to_vec())
        };
        if values(&play(KECCAK, case).0) == values(&keccak) {
            cs =
                Forced::NoWire("the circuit sees the request before the mutation".into());
        }
    }
    Some(Outcome {
        v1_rules,
        cs,
        reference: reference(case.build, &keccak),
        noir,
    })
}

fn verdict(result: &Result<(), String>) -> String {
    match result {
        Ok(()) => "accepts".into(),
        Err(e) => format!("rejects ({e})"),
    }
}

fn cs_verdict(forced: &Forced) -> String {
    match forced {
        Forced::Accepts => "accepts".into(),
        Forced::Rejects(names) => {
            format!("rejects ({})", names[..names.len().min(3)].join(", "))
        }
        Forced::NoWire(e) => format!("has no wires ({e})"),
    }
}

/// The documented difference a case of `build` labelled `label` falls under, when Binius64
/// accepts `binius` and Noir `noir`.
fn expected(build: Build, label: &str, binius: bool, noir: bool) -> Option<&'static str> {
    EXPECTED
        .iter()
        .find(|(builds, l, b, n)| {
            builds.contains(&build) && label.starts_with(l) && *b == binius && *n == noir
        })
        .map(|(_, l, ..)| *l)
}

#[test]
#[ignore = "about four minutes: 1,610 `nargo execute` runs and Binius64 witness builds"]
fn binius64_and_noir_agree_on_every_witness() {
    let started = Instant::now();
    let nargo = proof_backend::tool_path("NARGO_PATH", ".nargo/bin/nargo");
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("differential-noir");
    let cases: Vec<Case> = Build::ALL.into_iter().flat_map(cases).collect();
    let next = AtomicUsize::new(0);
    let mut outcomes: Vec<(usize, Option<Outcome>)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|w| {
                let (nargo, root, cases, next) = (&nargo, &root, &cases, &next);
                scope.spawn(move || {
                    let dirs = [PolicyVersion::V1, PolicyVersion::V2].map(|v| {
                        let dir = root.join(format!("{v:?}-{w}"));
                        workspace(nargo, &dir, v);
                        dir
                    });
                    let mut done = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(case) = cases.get(i) else {
                            return done;
                        };
                        done.push((i, evaluate(nargo, &dirs, case)));
                    }
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().expect("a worker"))
            .collect()
    });
    outcomes.sort_by_key(|(i, _)| *i);

    // Noir rejects, the constraint system does not.
    let mut soundness = Vec::new();
    // Noir accepts, the reference or the constraint system does not.
    let mut completeness = Vec::new();
    // The reference accepts, the constraint system does not.
    let mut inconsistent = Vec::new();
    // The reference and Noir disagree.
    let mut disagreements = Vec::new();
    let mut seen = Vec::new();
    let mut rejected_valid = Vec::new();
    for build in Build::ALL {
        let evaluated: Vec<(&Case, &Outcome)> = outcomes
            .iter()
            .filter_map(|(i, o)| Some((&cases[*i], o.as_ref()?)))
            .filter(|(case, _)| case.build == build)
            .collect();
        let count = |f: &dyn Fn(&(&Case, &Outcome)) -> bool| {
            evaluated.iter().filter(|c| f(c)).count()
        };
        let valid = count(&|(c, _)| c.class == "valid");
        let mut documented = 0;
        assert!(
            evaluated.len() >= 200,
            "{build:?}: {} witnesses",
            evaluated.len()
        );
        for (case, outcome) in &evaluated {
            let (cs, reference, noir) =
                (&outcome.cs, outcome.reference.is_ok(), outcome.noir.is_ok());
            let line = format!(
                "{build:?} [{}] {}: constraint system {}; reference {}; Noir {}",
                case.class,
                case.label,
                cs_verdict(cs),
                verdict(&outcome.reference),
                verdict(&outcome.noir)
            );
            let mut notable = matches!(case.class, "amount" | "threshold");
            if case.class == "valid" && !(cs.accepts() && reference && noir) {
                rejected_valid.push(line.clone());
            }
            if reference && !cs.accepts() {
                inconsistent.push(line.clone());
            }
            let agrees = matches!(
                (cs, noir),
                (Forced::Rejects(_), false) | (Forced::Accepts, true)
            );
            let documented_as = match cs {
                Forced::NoWire(_) => NO_WIRE
                    .iter()
                    .find(|l| !noir && case.label.starts_with(*l))
                    .copied(),
                cs => expected(build, &case.label, cs.accepts(), noir),
            };
            if !agrees {
                notable = true;
                match (documented_as, noir) {
                    (Some(label), _) => {
                        seen.push((build, label));
                        documented += 1;
                    }
                    (None, false) => soundness.push(line.clone()),
                    (None, true) => completeness.push(line.clone()),
                }
            }
            if noir
                && cs.accepts()
                && !reference
                && expected(build, &case.label, false, true).is_none()
            {
                completeness.push(line.clone());
            }
            if reference != noir {
                notable = true;
                if expected(build, &case.label, reference, noir).is_none() {
                    disagreements.push(line.clone());
                }
            }
            if notable {
                println!("  {line}");
            }
        }
        println!(
            "{build:?}: {} witnesses ({valid} valid, {} mutated), {} built under v1's rules; \
             Noir rejects {}; constraint system rejects {}, has no wires for {}, agrees with \
             Noir on {}; reference rejects {}, agrees with Noir on {}; documented differences \
             {documented}",
            evaluated.len(),
            evaluated.len() - valid,
            count(&|(_, o)| o.v1_rules),
            count(&|(_, o)| o.noir.is_err()),
            count(&|(_, o)| matches!(o.cs, Forced::Rejects(_))),
            count(&|(_, o)| matches!(o.cs, Forced::NoWire(_))),
            count(&|(_, o)| o.cs.accepts() == o.noir.is_ok()),
            count(&|(_, o)| o.reference.is_err()),
            count(&|(_, o)| o.reference.is_ok() == o.noir.is_ok()),
        );
    }
    println!("{:?} for {} cases", started.elapsed(), cases.len());
    for (builds, label, ..) in EXPECTED {
        for build in *builds {
            assert!(
                seen.contains(&(*build, *label)),
                "the documented difference `{label}` did not occur for {build:?}"
            );
        }
    }
    for label in NO_WIRE {
        assert!(
            seen.iter().any(|(_, l)| l == label),
            "the documented difference `{label}` did not occur"
        );
    }
    let report = |what: &str, lines: &[String]| {
        assert!(
            lines.is_empty(),
            "{} {what}:\n{}",
            lines.len(),
            lines.join("\n")
        )
    };
    report(
        "witnesses Noir rejects and the constraint system does not (soundness findings)",
        &soundness,
    );
    report(
        "witnesses Noir accepts and Binius64 does not",
        &completeness,
    );
    report(
        "witnesses the reference accepts and the constraint system does not",
        &inconsistent,
    );
    report("valid requests rejected", &rejected_valid);
    report("disagreements of the reference with Noir", &disagreements);
}

/// The constraint system's verdict on the last request of Alice's `moves` under the Keccak
/// profile, after `mutation`.
fn forced_on(
    build: Build,
    moves: Vec<Op>,
    mutation: impl Fn(&mut ProofRequest),
) -> (ProofRequest, Forced) {
    let case = Case {
        build,
        class: "forced",
        label: "forced".into(),
        seed: 0,
        moves,
        mutation: None,
    };
    let (mut request, _) = play(KECCAK, &case);
    mutation(&mut request);
    let forced = forced(build, &request);
    (request, forced)
}

/// The constraint system rejects the mutated request, and `name` is among the failing assertions.
fn assert_rejects(
    build: Build,
    moves: Vec<Op>,
    mutation: impl Fn(&mut ProofRequest),
    name: &str,
) {
    assert!(
        forced_on(build, moves.clone(), |_| {}).1.accepts(),
        "{build:?}: the control is rejected"
    );
    match forced_on(build, moves, mutation).1 {
        Forced::Rejects(names) if names.iter().any(|n| n.starts_with(name)) => {}
        other => panic!("{build:?}: no failing `{name}` assertion: {other:?}"),
    }
}

#[test]
fn constraint_system_blocks_a_v2_single_transaction_over_the_threshold() {
    let moves = vec![Op::Deposit(2 * S), pay(S + 1)];
    assert!(
        forced_on(Build::Transfer(PolicyVersion::V1), moves.clone(), |_| {})
            .1
            .accepts()
    );
    match forced_on(Build::Transfer(PolicyVersion::V2), moves, |_| {}).1 {
        Forced::Rejects(names)
            if names.iter().any(|n| n == "policy_single_tx_over_threshold") => {}
        other => panic!("v2 does not block the payment: {other:?}"),
    }
}

#[test]
fn constraint_system_rejects_a_commitment_root_the_note_is_not_in() {
    assert_rejects(
        Build::Transfer(PolicyVersion::V1),
        vec![Op::Deposit(2 * S), Op::Deposit(S), pay_two(S, 0)],
        |r| flip(&mut transfer(r).public.commitment_root),
        "membership_0",
    );
}

#[test]
fn constraint_system_rejects_one_nullifier_for_both_inputs() {
    assert_rejects(
        Build::Transfer(PolicyVersion::V1),
        vec![Op::Deposit(2 * S), Op::Deposit(S), pay_two(S, 0)],
        |r| {
            let w = transfer(r);
            w.public.nullifier_1 = w.public.nullifier_0;
        },
        "nullifier_1",
    );
}

#[test]
fn constraint_system_rejects_another_epoch() {
    assert_rejects(
        Build::Withdraw(PolicyVersion::V1),
        vec![Op::Deposit(S / 2), Op::Withdraw(0)],
        |r| withdraw(r).public.epoch.0 += 1,
        "predecessor_membership",
    );
}

#[test]
fn constraint_system_rejects_inputs_summing_past_u64_max() {
    let moves = vec![Op::Deposit(MAX), Op::Deposit(1), pay_two(1, 0)];
    match forced_on(Build::Transfer(PolicyVersion::V1), moves, |_| {}).1 {
        Forced::Rejects(names) if names.iter().any(|n| n == "sum_in_overflow") => {}
        other => panic!("the sum wraps: {other:?}"),
    }
}

/// Neither circuit constrains `payload_commitment` (SPEC.md: the pool recomputes it from
/// `encryptedNotes`). It is bound as statement words: another value is another statement.
#[test]
fn payload_commitment_is_bound_as_statement_words() {
    let build = Build::Transfer(PolicyVersion::V1);
    let moves = vec![Op::Deposit(3 * S), pay(S / 2)];
    let inout = |request: &ProofRequest| -> Vec<u64> {
        let assigned = assign_forced(build, request).expect("wires").0;
        assert!(assigned.constraint_system.verify(&assigned.values).is_ok());
        assigned.values.inout().iter().map(|w| w.as_u64()).collect()
    };
    let (honest, _) = forced_on(build, moves.clone(), |_| {});
    let (mutated, cs) = forced_on(build, moves, |r| {
        flip(&mut transfer(r).public.payload_commitment)
    });
    assert!(cs.accepts(), "{cs:?}");
    let (honest, mutated) = (inout(&honest), inout(&mutated));
    let p = 4 * pq_gated_circuit::input::PAYLOAD_COMMITMENT;
    assert_eq!(honest.len(), p + 4);
    assert_eq!(honest[..p], mutated[..p]);
    assert_ne!(honest[p..], mutated[p..]);
}
