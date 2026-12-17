//! The circuits of shielded-pool-pq (`SPEC.md`, a profile of shielded-pool-compliance) as Binius64
//! circuits, and their witness builders: the gated transfer here, the gated deposit
//! ([`deposit`]), the gated withdraw ([`withdraw`]) and the ungated withdraw ([`ungated`]). Each
//! gated circuit builds under policy v1 ([`policy`], [`V1`]) or policy v2 ([`policy_v2`], [`V2`]).
//!
//! What is checked is SPC's circuit (`circuits/{transfer,deposit,withdraw}/src/main.nr`) with its
//! attestation gadget (`lib/src/attestation.nr`, unconditional instances) and compliance-note
//! gadget (`lib/src/compliance.nr`). How it is encoded is SPEC.md's: tagged one-block Keccak for
//! every hash ([`reference`] off-circuit), `Bytes32WordsV1` public inputs (4 inout wires per input,
//! created first and in order), zero-byte constraints on every `U64` and `Address` input,
//! `le16(amount)` with the high 8 bytes fixed to zero, and u64 arithmetic that cannot wrap (SPEC.md
//! Amounts). Assertion names follow the Noir asserts they replace.
//!
//! Every circuit shares the value-note gadgets of `gadgets`: `commitment`, `merkle_root` (LeanIMT
//! with a witnessed length), `tagged`.

pub mod deposit;
mod gadgets;
// The policy sources are hashed byte for byte (`POLICY_SOURCE_HASH`): never reformat them.
#[rustfmt::skip]
pub mod policy;
#[rustfmt::skip]
pub mod policy_v2;
pub mod reference;
pub mod ungated;
pub mod withdraw;

use std::array;

use binius_circuits::bytes::swap_bytes;
use binius_core::{
    constraint_system::ValueVec,
    word::Word,
};
use binius_frontend::{
    Circuit,
    CircuitBuilder,
    PopulateError,
    Wire,
    WitnessFiller,
};
pub use gadgets::MAX_DEPTH;
use gadgets::{
    commitment,
    merkle_root,
    set,
    tagged,
    u64_le,
    words4,
};
pub use reference::REV_DEPTH;
use reference::be32;
use shielded_pool_compliance_core::{
    NO_EXIT,
    domain::{
        compliance_note::{
            self,
            ComplianceNote,
        },
        keys::OwnerPubkey,
    },
    policy::{
        Policy as MirrorPolicy,
        reference::{
            ReferencePolicy,
            UpgradePolicy,
        },
    },
    types::{
        Address,
        Bytes32,
        Epoch,
        Flags,
        Seq,
    },
};
use zeroize::Zeroize;

/// The attestation tree's depth (SPC `MAX_ATTESTATION_TREE_DEPTH`).
pub const ATT_DEPTH: usize = 20;
/// SPC `EPOCH_SECONDS`.
pub const EPOCH_SECONDS: u64 = 86_400;
/// Public inputs of the transfer (SPEC.md Public inputs).
pub const N_INPUTS: usize = 14;
/// Statement words: four per public input.
pub const N_INOUT: usize = 4 * N_INPUTS;

/// The public-input indices of the transfer column of SPEC.md Public inputs.
pub mod input {
    pub const NULLIFIER_0: usize = 0;
    pub const NULLIFIER_1: usize = 1;
    pub const COMMITMENT_OUT_0: usize = 2;
    pub const COMMITMENT_OUT_1: usize = 3;
    pub const COMMITMENT_ROOT: usize = 4;
    pub const VELOCITY_NULLIFIER: usize = 5;
    pub const COMPLIANCE_COMMITMENT_OUT: usize = 6;
    /// `U64`.
    pub const EPOCH: usize = 7;
    /// `U64`.
    pub const EPOCH_SECONDS: usize = 8;
    pub const POLICY_SOURCE_HASH: usize = 9;
    pub const ATTESTATION_ROOT: usize = 10;
    pub const ATTESTER_REVOCATION_ROOT: usize = 11;
    /// `U64`.
    pub const MIN_ACCEPTED_GENERATION: usize = 12;
    /// Not constrained in the circuit; the pool checks it against `encryptedNotes`.
    pub const PAYLOAD_COMMITMENT: usize = 13;
}

/// `ascii` right-padded with zero bytes to `N` bytes.
const fn pad<const N: usize>(ascii: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < ascii.len() {
        out[i] = ascii[i];
        i += 1;
    }
    out
}

/// The tags of SPEC.md Tags that the circuits and their witness builders hash with, each at the
/// length the table fixes. `TAG_ENC_PAYLOAD` is not here: no circuit hashes the payload.
pub const TAG_PK: [u8; 32] = pad(b"pqsp/v1/spending-pubkey");
pub const TAG_CM: [u8; 12] = pad(b"pqsp/v1/note");
pub const TAG_NF: [u8; 32] = pad(b"pqsp/v1/nullifier");
pub const TAG_NODE: [u8; 32] = pad(b"pqsp/v1/leanimt-node");
pub const TAG_ATT: [u8; 16] = pad(b"pqsp/v1/att-leaf");
pub const TAG_REV: [u8; 16] = pad(b"pqsp/v1/att-rev");
pub const TAG_FACTS: [u8; 16] = pad(b"pqsp/v1/cn-facts");
pub const TAG_STATE: [u8; 16] = pad(b"pqsp/v1/cn-state");
pub const TAG_CN: [u8; 16] = pad(b"pqsp/v1/cn-note");
pub const TAG_SDOM: [u8; 16] = pad(b"pqsp/v1/cn-sdom");
pub const TAG_SLOTS: [u8; 16] = pad(b"pqsp/v1/cn-slots");
pub const TAG_VN: [u8; 16] = pad(b"pqsp/v1/velocity");
pub const TAG_POLSRC: [u8; 32] = pad(b"pqsp/v1/policy-source");

const _: () = assert!(policy::K >= 1, "SPEC.md: slots MUST be at least 1");
// TODO: one slot count for every policy; make K a const parameter of `Policy` when a policy
// with another K lands.
const _: () = assert!(policy_v2::K == policy::K, "the policies share policy::K");

/// A u64 operation of the policy overflowed, so no witness satisfies the circuit. `wrapped` is
/// the next state under wrapping arithmetic, which the off-circuit statement still uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a u64 operation of the policy overflowed")]
pub struct Overflow {
    pub wrapped: policy::State,
}

/// The policy's verdict on a transaction: the flags, and whether it blocks the transaction (then
/// no witness satisfies the circuit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass { flags: Flags },
    Block { flags: Flags },
}

/// A u64 flag word as `Flags`, bit by bit against the two named flags. The policies emit no
/// other bit, so no gated circuit outputs a note with another bit set.
///
/// # Panics
///
/// Panics if `bits` has a bit that no flag names.
fn named_flags(bits: u64) -> Flags {
    let flags = [Flags::FLAG_SINGLE_TX, Flags::FLAG_AGGREGATE]
        .into_iter()
        .filter(|f| bits & f.as_u64() != 0)
        .fold(Flags::NONE, Flags::union);
    assert_eq!(flags.as_u64(), bits, "a flag word with an unnamed bit");
    flags
}

impl Verdict {
    fn new(flags: u64, blocked: bool) -> Self {
        let flags = named_flags(flags);
        if blocked {
            Self::Block { flags }
        } else {
            Self::Pass { flags }
        }
    }

    pub fn flags(self) -> Flags {
        match self {
            Self::Pass { flags } | Self::Block { flags } => flags,
        }
    }

    pub fn blocks(self) -> bool {
        matches!(self, Self::Block { .. })
    }
}

fn checked(next: policy::State, overflow: bool) -> Result<policy::State, Overflow> {
    if overflow {
        Err(Overflow { wrapped: next })
    } else {
        Ok(next)
    }
}

/// A policy module a gated circuit compiles in (SPEC.md Policy interface): its source file and its
/// rules, as plain u64 arithmetic and as gates.
pub trait Policy {
    /// The policy source file `POLICY_SOURCE_HASH` hashes (SPEC.md Off-circuit hashes).
    const SOURCE: &'static [u8];
    /// SPC core's Rust mirror of the same rules, whose slot count and state the off-circuit
    /// `STATE_TAG` and compliance-note hashes take.
    type Mirror: MirrorPolicy<State = policy::State>;
    fn zero() -> policy::State;
    /// The next state.
    fn advance(
        prev: &policy::State,
        tx: &policy::Facts,
    ) -> Result<policy::State, Overflow>;
    fn evaluate(
        tx: &policy::Facts,
        prev: &policy::State,
        next: &policy::State,
    ) -> Verdict;
    fn zero_wires(b: &CircuitBuilder) -> [Wire; policy::K];
    fn advance_wires(
        b: &CircuitBuilder,
        prev: &[Wire; policy::K],
        tx: &policy::FactsWires,
    ) -> [Wire; policy::K];
    fn evaluate_wires(
        b: &CircuitBuilder,
        tx: &policy::FactsWires,
        prev: &[Wire; policy::K],
        next: &[Wire; policy::K],
    ) -> Wire;
}

/// Policy v1, [`policy`]: flags only.
pub struct V1;
/// Policy v2, [`policy_v2`]: a single transaction over the threshold is blocked.
pub struct V2;

impl Policy for V1 {
    const SOURCE: &'static [u8] = include_bytes!("policy.rs");
    type Mirror = ReferencePolicy;
    fn zero() -> policy::State {
        policy::zero()
    }
    fn advance(
        prev: &policy::State,
        tx: &policy::Facts,
    ) -> Result<policy::State, Overflow> {
        let (next, overflow) = policy::advance(prev, tx);
        checked(next, overflow)
    }
    fn evaluate(
        tx: &policy::Facts,
        prev: &policy::State,
        next: &policy::State,
    ) -> Verdict {
        Verdict::Pass {
            flags: named_flags(policy::evaluate(tx, prev, next)),
        }
    }
    fn zero_wires(b: &CircuitBuilder) -> [Wire; policy::K] {
        policy::zero_wires(b)
    }
    fn advance_wires(
        b: &CircuitBuilder,
        prev: &[Wire; policy::K],
        tx: &policy::FactsWires,
    ) -> [Wire; policy::K] {
        policy::advance_wires(b, prev, tx)
    }
    fn evaluate_wires(
        b: &CircuitBuilder,
        tx: &policy::FactsWires,
        prev: &[Wire; policy::K],
        next: &[Wire; policy::K],
    ) -> Wire {
        policy::evaluate_wires(b, tx, prev, next)
    }
}

impl Policy for V2 {
    const SOURCE: &'static [u8] = include_bytes!("policy_v2.rs");
    type Mirror = UpgradePolicy;
    fn zero() -> policy::State {
        policy_v2::zero()
    }
    fn advance(
        prev: &policy::State,
        tx: &policy::Facts,
    ) -> Result<policy::State, Overflow> {
        let (next, overflow) = policy_v2::advance(prev, tx);
        checked(next, overflow)
    }
    fn evaluate(
        tx: &policy::Facts,
        prev: &policy::State,
        next: &policy::State,
    ) -> Verdict {
        let (flags, blocked) = policy_v2::evaluate(tx, prev, next);
        Verdict::new(flags, blocked)
    }
    fn zero_wires(b: &CircuitBuilder) -> [Wire; policy::K] {
        policy_v2::zero_wires(b)
    }
    fn advance_wires(
        b: &CircuitBuilder,
        prev: &[Wire; policy::K],
        tx: &policy::FactsWires,
    ) -> [Wire; policy::K] {
        policy_v2::advance_wires(b, prev, tx)
    }
    fn evaluate_wires(
        b: &CircuitBuilder,
        tx: &policy::FactsWires,
        prev: &[Wire; policy::K],
        next: &[Wire; policy::K],
    ) -> Wire {
        policy_v2::evaluate_wires(b, tx, prev, next)
    }
}

/// `POLICY_SOURCE_HASH`: `policy_source_hash` over `P`'s source file, the source the circuit
/// compiles from.
pub fn policy_source_hash<P: Policy>() -> Bytes32 {
    reference::policy_source_hash(P::SOURCE).expect("a policy source is not empty")
}

/// `STATE_TAG` of `P`.
pub fn state_tag<P: Policy>() -> Bytes32 {
    reference::state_tag::<P::Mirror>(&policy_source_hash::<P>())
}

/// A 20-byte address as three words: `a[0..4]` in the low half of word 0, then `a[4..12]` and
/// `a[12..20]` (the token layout of the note `commitment` gadget).
fn address_words(a: &Address) -> [Word; 3] {
    let a = a.as_ref();
    [
        Word(u64::from(u32::from_le_bytes(
            a[..4].try_into().expect("4 bytes"),
        ))),
        Word(u64_le(&a[4..])),
        Word(u64_le(&a[12..])),
    ]
}

/// The `N` public inputs `P` of a circuit (SPEC.md Public inputs), in order; 14 for the transfer.
pub struct Statement<const N: usize = N_INPUTS>(pub [Bytes32; N]);

impl<const N: usize> Statement<N> {
    /// The `4N` statement words: word `4i + j` is `u64_le(P_i[8j..8j+8])`.
    pub fn words(&self) -> Vec<Word> {
        self.0.iter().flat_map(words4).collect()
    }
}

/// The public inputs of a gated circuit that do not follow from the witness.
pub struct Public {
    pub epoch: u64,
    pub min_accepted_generation: u64,
    pub payload_commitment: Bytes32,
}

/// An input note and its commitment-tree opening. Zeroized on drop.
pub struct Input {
    pub amount: u64,
    pub salt: Bytes32,
    pub proof_length: u64,
    pub index_bits: u64,
    pub path: [Bytes32; MAX_DEPTH],
}

/// An output note. Zeroized on drop.
pub struct Output {
    pub amount: u64,
    pub owner: Bytes32,
    pub salt: Bytes32,
}

/// SPC `AttestationWitness`: one screened key's leaf, its attestation-tree opening, and its
/// attester's revocation slot. Zeroized on drop.
pub struct Attestation {
    pub attester: Address,
    pub generation: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub proof_length: u64,
    pub index_bits: u64,
    pub path: [Bytes32; ATT_DEPTH],
    pub revoked_at: u64,
    /// The revocation slot: bit `l` is 1 when the level-`l` ancestor is a right child.
    pub rev_slot: u64,
    pub rev_path: [Bytes32; REV_DEPTH],
}

/// The compliance-note gadget's private inputs (SPC `ComplianceInputs`, without the copies of
/// public inputs and of `owner_pubkey`, which the circuit wires directly). Zeroized on drop.
pub struct Compliance {
    pub seq: u64,
    pub prev: policy::State,
    pub flags_in: u64,
    pub cp_in: [Bytes32; 2],
    pub amt_in: [u64; 2],
    pub exit_in: Bytes32,
    pub salt_in: Bytes32,
    pub salt_out: Bytes32,
    pub proof_length: u64,
    pub index_bits: u64,
    pub path: [Bytes32; MAX_DEPTH],
}

/// The witness of the gated transfer. Every field of it and of its parts is zeroized on drop.
pub struct Witness {
    pub spending_key: Bytes32,
    pub token: Address,
    pub inputs: [Input; 2],
    pub outputs: [Output; 2],
    /// The subject's, then `owner_out_0`'s, then `owner_out_1`'s.
    pub attestations: [Attestation; 3],
    pub compliance: Compliance,
}

impl Drop for Input {
    fn drop(&mut self) {
        self.amount.zeroize();
        self.salt.zeroize();
        self.proof_length.zeroize();
        self.index_bits.zeroize();
        self.path.zeroize();
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.amount.zeroize();
        self.owner.zeroize();
        self.salt.zeroize();
    }
}

impl Drop for Attestation {
    fn drop(&mut self) {
        self.attester.zeroize();
        self.generation.zeroize();
        self.issued_at.zeroize();
        self.expires_at.zeroize();
        self.proof_length.zeroize();
        self.index_bits.zeroize();
        self.path.zeroize();
        self.revoked_at.zeroize();
        self.rev_slot.zeroize();
        self.rev_path.zeroize();
    }
}

impl Drop for Compliance {
    fn drop(&mut self) {
        self.seq.zeroize();
        self.prev.zeroize();
        self.flags_in.zeroize();
        self.cp_in.zeroize();
        self.amt_in.zeroize();
        self.exit_in.zeroize();
        self.salt_in.zeroize();
        self.salt_out.zeroize();
        self.proof_length.zeroize();
        self.index_bits.zeroize();
        self.path.zeroize();
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.spending_key.zeroize();
        self.token.zeroize();
    }
}

impl Attestation {
    pub fn leaf(&self, owner: &Bytes32) -> Bytes32 {
        reference::att_leaf(
            owner,
            &self.attester,
            self.generation,
            self.issued_at,
            self.expires_at,
        )
    }

    pub fn rev_leaf(&self) -> Bytes32 {
        reference::rev_leaf(&self.attester, self.revoked_at)
    }

    /// `(attestation_root, attester_revocation_root)` from the openings of `owner`'s leaf and of
    /// its attester's revocation slot.
    pub fn roots(&self, owner: &Bytes32) -> (Bytes32, Bytes32) {
        (
            reference::merkle_root(
                self.leaf(owner),
                self.proof_length,
                self.index_bits,
                &self.path,
            ),
            reference::merkle_root(
                self.rev_leaf(),
                REV_DEPTH as u64,
                self.rev_slot,
                &self.rev_path,
            ),
        )
    }
}

impl Compliance {
    /// The predecessor compliance note `cn_in` of `owner` at `epoch` under `P` (a leaf of the
    /// commitment tree when `seq > 0`).
    ///
    /// # Panics
    ///
    /// Panics if `flags_in` has a bit that no flag names: no gated circuit outputs such a note.
    pub fn predecessor<P: Policy>(&self, owner: &Bytes32, epoch: u64) -> Bytes32 {
        let note = ComplianceNote::<P::Mirror> {
            owner_pubkey: OwnerPubkey::from_bytes32(*owner),
            epoch: Epoch(epoch),
            seq: Seq(self.seq),
            salt: self.salt_in,
            flags: named_flags(self.flags_in),
            state: self.prev,
            facts: compliance_note::Facts {
                counterparty: self.cp_in,
                amount_out: self.amt_in,
                exit: self.exit_in,
            },
        };
        reference::cn(&note, &state_tag::<P>())
    }

    /// `(velocity_nullifier, compliance_commitment_out)` of `tx` with `amount_out` under `P`. u64
    /// results wrap here; the circuit rejects a witness where one would.
    pub fn outputs<P: Policy>(
        &self,
        spending_key: &Bytes32,
        tx: &policy::Facts,
        amount_out: &[u64; 2],
    ) -> (Bytes32, Bytes32) {
        let next = P::advance(&self.prev, tx).unwrap_or_else(|o| o.wrapped);
        let note = ComplianceNote::<P::Mirror> {
            owner_pubkey: OwnerPubkey::from_bytes32(tx.subject.into()),
            epoch: Epoch(tx.epoch),
            seq: Seq(self.seq.wrapping_add(1)),
            salt: self.salt_out,
            flags: P::evaluate(tx, &self.prev, &next).flags(),
            state: next,
            facts: compliance_note::Facts {
                counterparty: tx.counterparty.map(Into::into),
                amount_out: *amount_out,
                exit: tx.exit.into(),
            },
        };
        (
            reference::vn(spending_key, tx.epoch, self.seq),
            reference::cn(&note, &state_tag::<P>()),
        )
    }
}

impl Witness {
    pub fn owner_pubkey(&self) -> Bytes32 {
        reference::owner_pubkey(&self.spending_key)
    }

    /// The predecessor compliance note `cn_in` at `epoch` under `P`.
    pub fn predecessor<P: Policy>(&self, epoch: u64) -> Bytes32 {
        self.compliance
            .predecessor::<P>(&self.owner_pubkey(), epoch)
    }

    /// The statement the witness's hashes give under `P`: roots from input 0's, the subject's and
    /// its attester's openings. u64 results wrap here; the circuit rejects a witness where one
    /// would.
    pub fn statement<P: Policy>(&self, public: &Public) -> Statement {
        let pk = self.owner_pubkey();
        let note = |amount: u64, owner: &Bytes32, salt: &Bytes32| {
            reference::note(&self.token, amount, owner, salt)
        };
        let [in0, in1] = self.inputs.each_ref().map(|i| note(i.amount, &pk, &i.salt));
        let [out0, out1] = self
            .outputs
            .each_ref()
            .map(|o| reference::commitment(&note(o.amount, &o.owner, &o.salt)));
        let i0 = &self.inputs[0];
        let commitment_root = reference::merkle_root(
            reference::commitment(&in0),
            i0.proof_length,
            i0.index_bits,
            &i0.path,
        );
        let (attestation_root, revocation_root) = self.attestations[0].roots(&pk);
        let (vn, cn_out) = self.compliance.outputs::<P>(
            &self.spending_key,
            &self.tx_facts(public.epoch),
            &self.outputs.each_ref().map(|o| o.amount),
        );
        Statement([
            reference::nullifier(&in0, &self.spending_key),
            reference::nullifier(&in1, &self.spending_key),
            out0,
            out1,
            commitment_root,
            vn,
            cn_out,
            be32(public.epoch),
            be32(EPOCH_SECONDS),
            policy_source_hash::<P>(),
            attestation_root,
            revocation_root,
            be32(public.min_accepted_generation),
            public.payload_commitment,
        ])
    }

    /// `TxFacts` of the transfer (SPC TxFacts construction).
    pub fn tx_facts(&self, epoch: u64) -> policy::Facts {
        let pk = self.owner_pubkey();
        let value_out = self
            .outputs
            .iter()
            .filter(|o| o.owner != pk)
            .fold(0u64, |acc, o| acc.saturating_add(o.amount));
        policy::Facts {
            epoch,
            seq: self.compliance.seq,
            token: reference::aw(&self.token).into(),
            subject: pk.into(),
            counterparty: self.outputs.each_ref().map(|o| o.owner.into()),
            value_in: 0,
            value_out,
            exit: (*NO_EXIT).into(),
        }
    }
}

struct InputWires {
    amount: Wire,
    salt: [Wire; 4],
    proof_length: Wire,
    index_bits: Wire,
    path: [[Wire; 4]; MAX_DEPTH],
}

struct OutputWires {
    amount: Wire,
    owner: [Wire; 4],
    salt: [Wire; 4],
}

struct AttestationWires {
    attester: [Wire; 3],
    generation: Wire,
    issued_at: Wire,
    expires_at: Wire,
    proof_length: Wire,
    index_bits: Wire,
    path: [[Wire; 4]; ATT_DEPTH],
    revoked_at: Wire,
    rev_slot: Wire,
    rev_path: [[Wire; 4]; REV_DEPTH],
}

struct ComplianceWires {
    seq: Wire,
    prev: [Wire; policy::K],
    flags_in: Wire,
    cp_in: [[Wire; 4]; 2],
    amt_in: [Wire; 2],
    exit_in: [Wire; 4],
    salt_in: [Wire; 4],
    salt_out: [Wire; 4],
    proof_length: Wire,
    index_bits: Wire,
    path: [[Wire; 4]; MAX_DEPTH],
}

fn witness4(b: &CircuitBuilder) -> [Wire; 4] {
    array::from_fn(|_| b.add_witness())
}

impl InputWires {
    /// The witness wires of a value note's amount, salt and opening; `amount` is the given wire
    /// (a witness, or a public input's value).
    fn new(b: &CircuitBuilder, amount: Wire) -> Self {
        Self {
            amount,
            salt: witness4(b),
            proof_length: b.add_witness(),
            index_bits: b.add_witness(),
            path: array::from_fn(|_| witness4(b)),
        }
    }

    /// Sets every wire but `amount`.
    fn assign(&self, f: &mut WitnessFiller<'_>, input: &Input) {
        set(f, &self.salt, &words4(input.salt));
        f[self.proof_length] = Word(input.proof_length);
        f[self.index_bits] = Word(input.index_bits);
        set_path(f, &self.path, &input.path);
    }
}

impl AttestationWires {
    fn new(b: &CircuitBuilder) -> Self {
        Self {
            attester: array::from_fn(|_| b.add_witness()),
            generation: b.add_witness(),
            issued_at: b.add_witness(),
            expires_at: b.add_witness(),
            proof_length: b.add_witness(),
            index_bits: b.add_witness(),
            path: array::from_fn(|_| witness4(b)),
            revoked_at: b.add_witness(),
            rev_slot: b.add_witness(),
            rev_path: array::from_fn(|_| witness4(b)),
        }
    }

    fn assign(&self, f: &mut WitnessFiller<'_>, a: &Attestation) {
        set(f, &self.attester, &address_words(&a.attester));
        f[self.generation] = Word(a.generation);
        f[self.issued_at] = Word(a.issued_at);
        f[self.expires_at] = Word(a.expires_at);
        f[self.proof_length] = Word(a.proof_length);
        f[self.index_bits] = Word(a.index_bits);
        set_path(f, &self.path, &a.path);
        f[self.revoked_at] = Word(a.revoked_at);
        f[self.rev_slot] = Word(a.rev_slot);
        set_path(f, &self.rev_path, &a.rev_path);
    }
}

impl ComplianceWires {
    fn new(b: &CircuitBuilder) -> Self {
        Self {
            seq: b.add_witness(),
            prev: array::from_fn(|_| b.add_witness()),
            flags_in: b.add_witness(),
            cp_in: array::from_fn(|_| witness4(b)),
            amt_in: array::from_fn(|_| b.add_witness()),
            exit_in: witness4(b),
            salt_in: witness4(b),
            salt_out: witness4(b),
            proof_length: b.add_witness(),
            index_bits: b.add_witness(),
            path: array::from_fn(|_| witness4(b)),
        }
    }

    fn assign(&self, f: &mut WitnessFiller<'_>, c: &Compliance) {
        f[self.seq] = Word(c.seq);
        set(f, &self.prev, &c.prev.map(Word));
        f[self.flags_in] = Word(c.flags_in);
        for (wires, cp) in self.cp_in.iter().zip(&c.cp_in) {
            set(f, wires, &words4(cp));
        }
        set(f, &self.amt_in, &c.amt_in.map(Word));
        set(f, &self.exit_in, &words4(c.exit_in));
        set(f, &self.salt_in, &words4(c.salt_in));
        set(f, &self.salt_out, &words4(c.salt_out));
        f[self.proof_length] = Word(c.proof_length);
        f[self.index_bits] = Word(c.index_bits);
        set_path(f, &self.path, &c.path);
    }
}

/// The public values the attestation instances share.
struct Screen {
    epoch: Wire,
    /// `(epoch + 1) × EPOCH_SECONDS`, checked not to wrap.
    epoch_end: Wire,
    min_accepted_generation: Wire,
    attestation_root: [Wire; 4],
    revocation_root: [Wire; 4],
}

impl Screen {
    fn new(
        b: &CircuitBuilder,
        epoch: Wire,
        min_accepted_generation: Wire,
        attestation_root: [Wire; 4],
        revocation_root: [Wire; 4],
    ) -> Self {
        let epoch_plus_one =
            add_u64(b, "epoch_plus_one_overflow", epoch, b.add_constant_64(1));
        b.assert_false(
            "epoch_end_overflow",
            b.icmp_ult(b.add_constant_64(u64::MAX / EPOCH_SECONDS), epoch_plus_one),
        );
        Self {
            epoch,
            epoch_end: times_epoch_seconds(b, epoch_plus_one),
            min_accepted_generation,
            attestation_root,
            revocation_root,
        }
    }
}

/// The public inputs of a gated circuit's compliance-note gadget.
struct ComplianceIo {
    commitment_root: [Wire; 4],
    velocity_nullifier: [Wire; 4],
    compliance_commitment_out: [Wire; 4],
}

/// The gated transfer circuit and its input wires.
pub struct GatedTransfer {
    pub circuit: Circuit,
    statement: [Wire; N_INOUT],
    spending_key: [Wire; 4],
    token: [Wire; 3],
    inputs: [InputWires; 2],
    outputs: [OutputWires; 2],
    attestations: [AttestationWires; 3],
    compliance: ComplianceWires,
}

/// `bytes` (a multiple of 8 long) as constant words.
fn constants<const N: usize>(b: &CircuitBuilder, bytes: impl AsRef<[u8]>) -> [Wire; N] {
    let bytes = bytes.as_ref();
    assert_eq!(bytes.len(), 8 * N);
    array::from_fn(|i| b.add_constant_64(u64_le(&bytes[8 * i..])))
}

/// `K` of the concatenated words (every preimage of SPEC.md is whole words, one block).
fn hash(b: &CircuitBuilder, parts: &[&[Wire]]) -> [Wire; 4] {
    let message: Vec<Wire> = parts.concat();
    assert!(8 * message.len() <= 135, "one Keccak block");
    gadgets::keccak(b, &message, 8 * message.len())
}

/// `aw(a)` from the three address words: 12 zero bytes, then `a`.
fn address_word(b: &CircuitBuilder, a: &[Wire; 3]) -> [Wire; 4] {
    [b.add_constant(Word::ZERO), b.shl(a[0], 32), a[1], a[2]]
}

/// `x == y` on 32-byte values, as an MSB-bool.
fn eq4(b: &CircuitBuilder, x: &[Wire; 4], y: &[Wire; 4]) -> Wire {
    (0..4)
        .map(|j| b.icmp_eq(x[j], y[j]))
        .reduce(|acc, e| b.band(acc, e))
        .expect("4 words")
}

/// A `U64` public input: asserts `P[0..24]` zero (words 0–2) and returns the big-endian integer
/// of `P[24..32]`.
fn u64_input(b: &CircuitBuilder, name: &str, p: [Wire; 4]) -> Wire {
    for (j, &word) in p[..3].iter().enumerate() {
        b.assert_zero(format!("{name}_high[{j}]"), word);
    }
    swap_bytes(b, p[3])
}

/// An `Address` public input: asserts `P[0..12]` zero (word 0 and the low half of word 1) and
/// returns the 20 address bytes `P[12..32]` as three address words, so that [`address_word`] of
/// them is `P`.
fn address_input(b: &CircuitBuilder, name: &str, p: [Wire; 4]) -> [Wire; 3] {
    b.assert_zero(format!("{name}_high[0]"), p[0]);
    b.assert_zero(format!("{name}_high[1]"), b.shl(p[1], 32));
    [b.shr(p[1], 32), p[2], p[3]]
}

/// The public inputs every gated circuit has beyond its roots and outputs: `epoch` and
/// `min_accepted_generation` (`U64`, returned), `epoch_seconds` and `policy_source_hash` (fixed
/// to the compiled-in constants).
fn gated_inputs(
    b: &CircuitBuilder,
    psh: &Bytes32,
    epoch: [Wire; 4],
    epoch_seconds: [Wire; 4],
    policy_source_hash: [Wire; 4],
    min_accepted_generation: [Wire; 4],
) -> (Wire, Wire) {
    let epoch = u64_input(b, "epoch", epoch);
    let min_accepted_generation =
        u64_input(b, "min_accepted_generation", min_accepted_generation);
    b.assert_eq_v(
        "epoch_seconds",
        epoch_seconds,
        constants(b, be32(EPOCH_SECONDS)),
    );
    b.assert_eq_v("policy_source_hash", policy_source_hash, constants(b, psh));
    (epoch, min_accepted_generation)
}

/// `x + y`; asserts that it does not wrap.
fn add_u64(b: &CircuitBuilder, name: &str, x: Wire, y: Wire) -> Wire {
    let (sum, carry) = b.iadd(x, y);
    b.assert_false(name, carry);
    sum
}

/// `x × EPOCH_SECONDS` by shifts and adds; the caller bounds `x` so that no term or sum wraps.
fn times_epoch_seconds(b: &CircuitBuilder, x: Wire) -> Wire {
    (0..64)
        .filter(|i| (EPOCH_SECONDS >> i) & 1 == 1)
        .map(|i| b.shl(x, i))
        .reduce(|acc, term| b.iadd(acc, term).0)
        .expect("EPOCH_SECONDS > 0")
}

/// Spends one value note of `token` and `pubkey` (SPC withdraw lines with `merkle::verify`):
/// asserts its opening against `root` and its nullifier.
fn spend(
    b: &CircuitBuilder,
    token: &[Wire; 3],
    pubkey: &[Wire; 4],
    spending_key: &[Wire; 4],
    note: &InputWires,
    root: [Wire; 4],
    nullifier: [Wire; 4],
) {
    let max_depth = b.add_constant_64(MAX_DEPTH as u64);
    b.assert_false("proof_length", b.icmp_ult(max_depth, note.proof_length));
    let zero = b.add_constant(Word::ZERO);
    let cm = commitment(b, token, &[note.amount, zero], pubkey, &note.salt);
    let r = merkle_root(b, cm, Some(note.proof_length), note.index_bits, &note.path);
    b.assert_eq_v("membership", r, root);
    b.assert_eq_v(
        "nullifier",
        tagged(b, &TAG_NF, &[cm, *spending_key]),
        nullifier,
    );
}

/// SPC `attestation::verify_instance` on `pubkey`.
fn attestation(
    b: &CircuitBuilder,
    name: &str,
    pubkey: &[Wire; 4],
    w: &AttestationWires,
    screen: &Screen,
) {
    let max_depth = b.add_constant_64(ATT_DEPTH as u64);
    b.assert_false(
        format!("{name}_att_proof_length"),
        b.icmp_ult(max_depth, w.proof_length),
    );
    let attester = address_word(b, &w.attester);
    let leaf = hash(
        b,
        &[
            &constants::<2>(b, &TAG_ATT),
            pubkey,
            &attester,
            &[w.generation, w.issued_at, w.expires_at],
        ],
    );
    let root = merkle_root(b, leaf, Some(w.proof_length), w.index_bits, &w.path);
    b.assert_eq_v(format!("{name}_membership"), root, screen.attestation_root);
    b.assert_false(
        format!("{name}_expired"),
        b.icmp_ult(w.expires_at, screen.epoch_end),
    );
    b.assert_false(
        format!("{name}_generation_retired"),
        b.icmp_ult(w.generation, screen.min_accepted_generation),
    );
    let rev = hash(
        b,
        &[&constants::<2>(b, &TAG_REV), &attester, &[w.revoked_at]],
    );
    let root = merkle_root(b, rev, None, w.rev_slot, &w.rev_path);
    b.assert_eq_v(
        format!("{name}_revocation_membership"),
        root,
        screen.revocation_root,
    );
    b.assert_true(
        format!("{name}_attester_revoked"),
        b.icmp_ult(screen.epoch, w.revoked_at),
    );
}

/// `facts` of SPEC.md Hashes.
fn facts(
    b: &CircuitBuilder,
    cp: &[[Wire; 4]; 2],
    amount: &[Wire; 2],
    exit: &[Wire; 4],
) -> [Wire; 4] {
    hash(
        b,
        &[
            &constants::<2>(b, &TAG_FACTS),
            &cp[0],
            &[amount[0]],
            &cp[1],
            &[amount[1]],
            exit,
        ],
    )
}

/// `cn(owner, state(epoch, seq, commit(slots), flags, facts), salt)` of SPEC.md Hashes.
#[allow(
    clippy::too_many_arguments,
    reason = "the fields of the state preimage"
)]
fn compliance_note(
    b: &CircuitBuilder,
    state_tag: &[Wire; 4],
    owner: &[Wire; 4],
    epoch: Wire,
    seq: Wire,
    slots: &[Wire; policy::K],
    flags: Wire,
    facts: &[Wire; 4],
    salt: &[Wire; 4],
) -> [Wire; 4] {
    let zero = b.add_constant(Word::ZERO);
    let mut commit = *state_tag;
    for chunk in slots.chunks(10) {
        let mut p = [zero; 10];
        p[..chunk.len()].copy_from_slice(chunk);
        commit = hash(b, &[&constants::<2>(b, &TAG_SLOTS), &commit, &p]);
    }
    let state = hash(
        b,
        &[
            &constants::<2>(b, &TAG_STATE),
            &[epoch, seq],
            &commit,
            &[flags],
            facts,
        ],
    );
    hash(b, &[&constants::<2>(b, &TAG_CN), owner, &state, salt])
}

/// The compliance-note gadget (SPC `compliance::run`) under `P` for `tx`, whose `subject` is the
/// owner key derived from `spending_key`, and the output amounts `amount_out` of `facts_out`.
/// STATE_TAG is computed here from the compiled-in POLICY_SOURCE_HASH and K; there is no literal
/// to go stale.
fn compliance_gadget<P: Policy>(
    b: &CircuitBuilder,
    psh: &Bytes32,
    spending_key: &[Wire; 4],
    c: &ComplianceWires,
    tx: &policy::FactsWires,
    amount_out: &[Wire; 2],
    io: &ComplianceIo,
) {
    let zero = b.add_constant(Word::ZERO);
    let (pk, epoch, root) = (&tx.subject, tx.epoch, io.commitment_root);
    let max_depth = b.add_constant_64(MAX_DEPTH as u64);
    let state_tag = hash(
        b,
        &[
            &constants::<2>(b, &TAG_SDOM),
            &constants::<4>(b, psh),
            &[b.add_constant_64(policy::K as u64)],
        ],
    );
    b.assert_false("cn_proof_length", b.icmp_ult(max_depth, c.proof_length));
    let facts_in = facts(b, &c.cp_in, &c.amt_in, &c.exit_in);
    let cn_in = compliance_note(
        b, &state_tag, pk, epoch, c.seq, &c.prev, c.flags_in, &facts_in, &c.salt_in,
    );
    let origin = b.icmp_eq(c.seq, zero);
    for (i, (&slot, &zero_slot)) in c.prev.iter().zip(&P::zero_wires(b)).enumerate() {
        b.assert_eq_cond(format!("origin_prev[{i}]"), slot, zero_slot, origin);
    }
    b.assert_eq_cond("origin_flags", c.flags_in, zero, origin);
    let r = merkle_root(b, cn_in, Some(c.proof_length), c.index_bits, &c.path);
    let predecessor = b.bnot(origin);
    for j in 0..4 {
        b.assert_eq_cond(
            format!("predecessor_membership[{j}]"),
            r[j],
            root[j],
            predecessor,
        );
    }
    b.assert_eq_v(
        "velocity_nullifier",
        hash(
            b,
            &[&constants::<2>(b, &TAG_VN), spending_key, &[epoch, c.seq]],
        ),
        io.velocity_nullifier,
    );
    let next = P::advance_wires(b, &c.prev, tx);
    let flags_out = P::evaluate_wires(b, tx, &c.prev, &next);
    let seq_next = add_u64(b, "seq_overflow", c.seq, b.add_constant_64(1));
    let facts_out = facts(b, &tx.counterparty, amount_out, &tx.exit);
    b.assert_eq_v(
        "compliance_commitment_out",
        compliance_note(
            b,
            &state_tag,
            pk,
            epoch,
            seq_next,
            &next,
            flags_out,
            &facts_out,
            &c.salt_out,
        ),
        io.compliance_commitment_out,
    );
}

impl GatedTransfer {
    pub fn build<P: Policy>() -> Self {
        let b = CircuitBuilder::new();
        let statement: [Wire; N_INOUT] = array::from_fn(|_| b.add_inout());
        let public = |p: usize| -> [Wire; 4] { array::from_fn(|j| statement[4 * p + j]) };
        let spending_key = witness4(&b);
        let token: [Wire; 3] = array::from_fn(|_| b.add_witness());
        let inputs: [InputWires; 2] =
            array::from_fn(|_| InputWires::new(&b, b.add_witness()));
        let outputs: [OutputWires; 2] = array::from_fn(|_| OutputWires {
            amount: b.add_witness(),
            owner: witness4(&b),
            salt: witness4(&b),
        });
        let attestations: [AttestationWires; 3] =
            array::from_fn(|_| AttestationWires::new(&b));
        let compliance = ComplianceWires::new(&b);

        let zero = b.add_constant(Word::ZERO);
        // Creates the constant 1 here so that its wire index is the one the committed gated
        // transfer VKs bind. Moving or removing this line changes the VK, the setup and the
        // proofs.
        b.add_constant_64(1);
        let psh = policy_source_hash::<P>();

        // Public inputs: the U64 widths, and the compiled-in constants.
        let (epoch, min_accepted_generation) = gated_inputs(
            &b,
            &psh,
            public(input::EPOCH),
            public(input::EPOCH_SECONDS),
            public(input::POLICY_SOURCE_HASH),
            public(input::MIN_ACCEPTED_GENERATION),
        );

        // Value notes: SPC `circuits/transfer/src/main.nr` lines 72–120. One spending key, one
        // token.
        let pk = tagged(&b, &TAG_PK, &[spending_key]);
        let root = public(input::COMMITMENT_ROOT);
        let max_depth = b.add_constant_64(MAX_DEPTH as u64);
        let amount = |a: Wire| [a, zero];
        // Input 1 is a zero note, not opened in the tree, iff amount_in_1 = 0.
        let member_1 = b.bnot(b.icmp_eq(inputs[1].amount, zero));
        for (k, input) in inputs.iter().enumerate() {
            let cm = commitment(&b, &token, &amount(input.amount), &pk, &input.salt);
            b.assert_false(
                format!("proof_length_{k}"),
                b.icmp_ult(max_depth, input.proof_length),
            );
            b.assert_eq_v(
                format!("nullifier_{k}"),
                tagged(&b, &TAG_NF, &[cm, spending_key]),
                public(input::NULLIFIER_0 + k),
            );
            let r = merkle_root(
                &b,
                cm,
                Some(input.proof_length),
                input.index_bits,
                &input.path,
            );
            for j in 0..4 {
                let name = format!("membership_{k}[{j}]");
                if k == 0 {
                    b.assert_eq(name, r[j], root[j]);
                } else {
                    b.assert_eq_cond(name, r[j], root[j], member_1);
                }
            }
        }
        for (j, output) in outputs.iter().enumerate() {
            b.assert_eq_v(
                format!("commitment_out_{j}"),
                commitment(
                    &b,
                    &token,
                    &amount(output.amount),
                    &output.owner,
                    &output.salt,
                ),
                public(input::COMMITMENT_OUT_0 + j),
            );
        }
        let sum_in = add_u64(&b, "sum_in_overflow", inputs[0].amount, inputs[1].amount);
        let sum_out =
            add_u64(&b, "sum_out_overflow", outputs[0].amount, outputs[1].amount);
        b.assert_eq("conservation", sum_in, sum_out);

        // Three unconditional attestation instances: the subject and both output owners.
        let screen = Screen::new(
            &b,
            epoch,
            min_accepted_generation,
            public(input::ATTESTATION_ROOT),
            public(input::ATTESTER_REVOCATION_ROOT),
        );
        for ((name, pubkey), w) in [
            ("subject_attestation", &pk),
            ("out0_attestation", &outputs[0].owner),
            ("out1_attestation", &outputs[1].owner),
        ]
        .into_iter()
        .zip(&attestations)
        {
            attestation(&b, name, pubkey, w, &screen);
        }

        // TxFacts: value_out saturates over the outputs the subject does not own.
        let sent = outputs
            .each_ref()
            .map(|o| b.select(b.bnot(eq4(&b, &o.owner, &pk)), o.amount, zero));
        let (sum, carry) = b.iadd(sent[0], sent[1]);
        let value_out = b.select(carry, b.add_constant_64(u64::MAX), sum);
        let tx = policy::FactsWires {
            epoch,
            seq: compliance.seq,
            token: address_word(&b, &token),
            subject: pk,
            counterparty: outputs.each_ref().map(|o| o.owner),
            value_in: zero,
            value_out,
            exit: constants(&b, *NO_EXIT),
        };
        compliance_gadget::<P>(
            &b,
            &psh,
            &spending_key,
            &compliance,
            &tx,
            &outputs.each_ref().map(|o| o.amount),
            &ComplianceIo {
                commitment_root: root,
                velocity_nullifier: public(input::VELOCITY_NULLIFIER),
                compliance_commitment_out: public(input::COMPLIANCE_COMMITMENT_OUT),
            },
        );

        Self {
            circuit: b.build(),
            statement,
            spending_key,
            token,
            inputs,
            outputs,
            attestations,
            compliance,
        }
    }

    /// The value vector of `(statement, witness)` and whether every assertion holds. The vector is
    /// evaluated in full either way, so an unsatisfying one can be checked against the constraint
    /// system. It holds the witness in the clear; drop it once proven.
    pub fn assign(
        &self,
        statement: &Statement,
        witness: &Witness,
    ) -> (ValueVec, Result<(), PopulateError>) {
        let mut filler = self.circuit.new_witness_filler();
        let f = &mut filler;
        set(f, &self.statement, &statement.words());
        set(f, &self.spending_key, &words4(witness.spending_key));
        set(f, &self.token, &address_words(&witness.token));
        for (wires, input) in self.inputs.iter().zip(&witness.inputs) {
            f[wires.amount] = Word(input.amount);
            wires.assign(f, input);
        }
        for (wires, output) in self.outputs.iter().zip(&witness.outputs) {
            f[wires.amount] = Word(output.amount);
            set(f, &wires.owner, &words4(output.owner));
            set(f, &wires.salt, &words4(output.salt));
        }
        for (wires, a) in self.attestations.iter().zip(&witness.attestations) {
            wires.assign(f, a);
        }
        self.compliance.assign(f, &witness.compliance);
        let result = self.circuit.populate_wire_witness(&mut filler);
        (filler.into_value_vec(), result)
    }
}

fn set_path(filler: &mut WitnessFiller<'_>, wires: &[[Wire; 4]], path: &[Bytes32]) {
    assert_eq!(wires.len(), path.len());
    for (wires, sibling) in wires.iter().zip(path) {
        set(filler, wires, &words4(sibling));
    }
}
