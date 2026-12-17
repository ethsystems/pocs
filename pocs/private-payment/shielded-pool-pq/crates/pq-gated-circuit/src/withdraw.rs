//! The gated withdraw (SPC `circuits/withdraw/src/main.nr`): spends one value note of `amount` to
//! `recipient` and advances the subject's compliance chain, with one attestation instance on the
//! subject and `TxFacts` `value_out = amount`, `exit = aw(recipient)`.

use std::array;

use binius_core::{
    constraint_system::ValueVec,
    word::Word,
};
use binius_frontend::{
    Circuit,
    CircuitBuilder,
    PopulateError,
    Wire,
};
use shielded_pool_compliance_core::{
    NO_COUNTERPARTY,
    types::{
        Address,
        Bytes32,
    },
};
use zeroize::Zeroize;

use crate::{
    Attestation,
    AttestationWires,
    Compliance,
    ComplianceIo,
    ComplianceWires,
    EPOCH_SECONDS,
    Input,
    InputWires,
    Policy,
    Public,
    Screen,
    Statement,
    TAG_PK,
    address_input,
    address_word,
    attestation,
    compliance_gadget,
    constants,
    gadgets::{
        set,
        tagged,
        words4,
    },
    gated_inputs,
    policy,
    policy_source_hash,
    reference::{
        self,
        be32,
    },
    spend,
    u64_input,
    witness4,
};

/// Public inputs of the gated withdraw (SPEC.md Public inputs).
pub const N_INPUTS: usize = 14;
/// Statement words: four per public input.
pub const N_INOUT: usize = 4 * N_INPUTS;

/// The public-input indices of the gated-withdraw column of SPEC.md Public inputs.
pub mod input {
    pub const NULLIFIER: usize = 0;
    /// `Address`.
    pub const TOKEN: usize = 1;
    /// `U64`.
    pub const AMOUNT: usize = 2;
    /// `Address`.
    pub const RECIPIENT: usize = 3;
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

/// The witness of the gated withdraw. Every field of it and of its parts is zeroized on drop.
pub struct Witness {
    pub spending_key: Bytes32,
    pub token: Address,
    pub recipient: Address,
    /// The spent note; its amount is the `amount` input.
    pub note: Input,
    /// The subject's.
    pub attestation: Attestation,
    pub compliance: Compliance,
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.spending_key.zeroize();
        self.token.zeroize();
        self.recipient.zeroize();
    }
}

impl Witness {
    pub fn owner_pubkey(&self) -> Bytes32 {
        reference::owner_pubkey(&self.spending_key)
    }

    /// `TxFacts` of the gated withdraw.
    pub fn tx_facts(&self, epoch: u64) -> policy::Facts {
        policy::Facts {
            epoch,
            seq: self.compliance.seq,
            token: reference::aw(&self.token).into(),
            subject: self.owner_pubkey().into(),
            counterparty: [(*NO_COUNTERPARTY).into(); 2],
            value_in: 0,
            value_out: self.note.amount,
            exit: reference::aw(&self.recipient).into(),
        }
    }

    /// The statement the witness's hashes give under `P`: `commitment_root` from the note's
    /// opening, the attestation roots from the subject's. u64 results wrap here.
    pub fn statement<P: Policy>(&self, public: &Public) -> Statement<N_INPUTS> {
        let pk = self.owner_pubkey();
        let n = &self.note;
        let note = reference::note(&self.token, n.amount, &pk, &n.salt);
        let cm = reference::commitment(&note);
        let (attestation_root, revocation_root) = self.attestation.roots(&pk);
        let (vn, cn_out) = self.compliance.outputs::<P>(
            &self.spending_key,
            &self.tx_facts(public.epoch),
            &[n.amount, 0],
        );
        Statement([
            reference::nullifier(&note, &self.spending_key),
            reference::aw(&self.token),
            be32(n.amount),
            reference::aw(&self.recipient),
            reference::merkle_root(cm, n.proof_length, n.index_bits, &n.path),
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
}

/// The gated withdraw circuit and its input wires.
pub struct GatedWithdraw {
    pub circuit: Circuit,
    statement: [Wire; N_INOUT],
    spending_key: [Wire; 4],
    note: InputWires,
    attestation: AttestationWires,
    compliance: ComplianceWires,
}

impl GatedWithdraw {
    pub fn build<P: Policy>() -> Self {
        let b = CircuitBuilder::new();
        let statement: [Wire; N_INOUT] = array::from_fn(|_| b.add_inout());
        let public = |p: usize| -> [Wire; 4] { array::from_fn(|j| statement[4 * p + j]) };
        let spending_key = witness4(&b);
        let zero = b.add_constant(Word::ZERO);
        let token = address_input(&b, "token", public(input::TOKEN));
        let amount = u64_input(&b, "amount", public(input::AMOUNT));
        let recipient = address_input(&b, "recipient", public(input::RECIPIENT));
        let note = InputWires::new(&b, amount);
        let attestation_wires = AttestationWires::new(&b);
        let compliance = ComplianceWires::new(&b);
        let psh = policy_source_hash::<P>();

        let (epoch, min_accepted_generation) = gated_inputs(
            &b,
            &psh,
            public(input::EPOCH),
            public(input::EPOCH_SECONDS),
            public(input::POLICY_SOURCE_HASH),
            public(input::MIN_ACCEPTED_GENERATION),
        );

        let pk = tagged(&b, &TAG_PK, &[spending_key]);
        let root = public(input::COMMITMENT_ROOT);
        spend(
            &b,
            &token,
            &pk,
            &spending_key,
            &note,
            root,
            public(input::NULLIFIER),
        );

        let screen = Screen::new(
            &b,
            epoch,
            min_accepted_generation,
            public(input::ATTESTATION_ROOT),
            public(input::ATTESTER_REVOCATION_ROOT),
        );
        attestation(&b, "subject_attestation", &pk, &attestation_wires, &screen);

        let no_counterparty = constants(&b, *NO_COUNTERPARTY);
        let tx = policy::FactsWires {
            epoch,
            seq: compliance.seq,
            token: address_word(&b, &token),
            subject: pk,
            counterparty: [no_counterparty; 2],
            value_in: zero,
            value_out: amount,
            exit: address_word(&b, &recipient),
        };
        compliance_gadget::<P>(
            &b,
            &psh,
            &spending_key,
            &compliance,
            &tx,
            &[amount, zero],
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
            note,
            attestation: attestation_wires,
            compliance,
        }
    }

    /// The value vector of `(statement, witness)` and whether every assertion holds (as
    /// [`crate::GatedTransfer::assign`]).
    pub fn assign(
        &self,
        statement: &Statement<N_INPUTS>,
        witness: &Witness,
    ) -> (ValueVec, Result<(), PopulateError>) {
        let mut filler = self.circuit.new_witness_filler();
        let f = &mut filler;
        set(f, &self.statement, &statement.words());
        set(f, &self.spending_key, &words4(witness.spending_key));
        self.note.assign(f, &witness.note);
        self.attestation.assign(f, &witness.attestation);
        self.compliance.assign(f, &witness.compliance);
        let result = self.circuit.populate_wire_witness(&mut filler);
        (filler.into_value_vec(), result)
    }
}
