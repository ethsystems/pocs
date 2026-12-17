//! The gated deposit (SPC `circuits/deposit/src/main.nr`): mints one value note of `amount` to the
//! depositor and advances the depositor's compliance chain, with one attestation instance on the
//! depositor and `TxFacts` `value_in = amount`, `value_out = 0`, `exit = NO_EXIT`.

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
    NO_EXIT,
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
        commitment,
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
    u64_input,
    witness4,
};

/// Public inputs of the deposit (SPEC.md Public inputs).
pub const N_INPUTS: usize = 13;
/// Statement words: four per public input.
pub const N_INOUT: usize = 4 * N_INPUTS;

/// The public-input indices of the deposit column of SPEC.md Public inputs.
pub mod input {
    pub const COMMITMENT: usize = 0;
    /// `Address`.
    pub const TOKEN: usize = 1;
    /// `U64`.
    pub const AMOUNT: usize = 2;
    pub const ATTESTATION_ROOT: usize = 3;
    pub const VELOCITY_NULLIFIER: usize = 4;
    pub const COMPLIANCE_COMMITMENT_OUT: usize = 5;
    /// `U64`.
    pub const EPOCH: usize = 6;
    /// `U64`.
    pub const EPOCH_SECONDS: usize = 7;
    pub const POLICY_SOURCE_HASH: usize = 8;
    /// Checked only when `seq > 0` (the predecessor's tree).
    pub const COMMITMENT_ROOT: usize = 9;
    pub const ATTESTER_REVOCATION_ROOT: usize = 10;
    /// `U64`.
    pub const MIN_ACCEPTED_GENERATION: usize = 11;
    /// Not constrained in the circuit; the pool checks it against `encryptedNotes`.
    pub const PAYLOAD_COMMITMENT: usize = 12;
}

/// The witness of the gated deposit. Every field of it and of its parts is zeroized on drop.
pub struct Witness {
    pub spending_key: Bytes32,
    pub token: Address,
    pub amount: u64,
    pub salt: Bytes32,
    /// The depositor's.
    pub attestation: Attestation,
    pub compliance: Compliance,
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.spending_key.zeroize();
        self.token.zeroize();
        self.amount.zeroize();
        self.salt.zeroize();
    }
}

impl Witness {
    pub fn owner_pubkey(&self) -> Bytes32 {
        reference::owner_pubkey(&self.spending_key)
    }

    /// `TxFacts` of the deposit.
    pub fn tx_facts(&self, epoch: u64) -> policy::Facts {
        policy::Facts {
            epoch,
            seq: self.compliance.seq,
            token: reference::aw(&self.token).into(),
            subject: self.owner_pubkey().into(),
            counterparty: [(*NO_COUNTERPARTY).into(); 2],
            value_in: self.amount,
            value_out: 0,
            exit: (*NO_EXIT).into(),
        }
    }

    /// The statement the witness's hashes give under `P`, with the pool's current
    /// `commitment_root` (SPEC.md Trees: on every branch, `seq = 0` included); the attestation
    /// roots from the depositor's openings. u64 results wrap here.
    pub fn statement<P: Policy>(
        &self,
        public: &Public,
        commitment_root: Bytes32,
    ) -> Statement<N_INPUTS> {
        let pk = self.owner_pubkey();
        let (attestation_root, revocation_root) = self.attestation.roots(&pk);
        let (vn, cn_out) = self.compliance.outputs::<P>(
            &self.spending_key,
            &self.tx_facts(public.epoch),
            &[self.amount, 0],
        );
        Statement([
            reference::commitment(&reference::note(
                &self.token,
                self.amount,
                &pk,
                &self.salt,
            )),
            reference::aw(&self.token),
            be32(self.amount),
            attestation_root,
            vn,
            cn_out,
            be32(public.epoch),
            be32(EPOCH_SECONDS),
            policy_source_hash::<P>(),
            commitment_root,
            revocation_root,
            be32(public.min_accepted_generation),
            public.payload_commitment,
        ])
    }
}

/// The gated deposit circuit and its input wires.
pub struct GatedDeposit {
    pub circuit: Circuit,
    statement: [Wire; N_INOUT],
    spending_key: [Wire; 4],
    salt: [Wire; 4],
    attestation: AttestationWires,
    compliance: ComplianceWires,
}

impl GatedDeposit {
    pub fn build<P: Policy>() -> Self {
        let b = CircuitBuilder::new();
        let statement: [Wire; N_INOUT] = array::from_fn(|_| b.add_inout());
        let public = |p: usize| -> [Wire; 4] { array::from_fn(|j| statement[4 * p + j]) };
        let spending_key = witness4(&b);
        let salt = witness4(&b);
        let attestation_wires = AttestationWires::new(&b);
        let compliance = ComplianceWires::new(&b);
        let zero = b.add_constant(Word::ZERO);
        let psh = policy_source_hash::<P>();

        let (epoch, min_accepted_generation) = gated_inputs(
            &b,
            &psh,
            public(input::EPOCH),
            public(input::EPOCH_SECONDS),
            public(input::POLICY_SOURCE_HASH),
            public(input::MIN_ACCEPTED_GENERATION),
        );
        let token = address_input(&b, "token", public(input::TOKEN));
        let amount = u64_input(&b, "amount", public(input::AMOUNT));

        let pk = tagged(&b, &TAG_PK, &[spending_key]);
        b.assert_eq_v(
            "commitment",
            commitment(&b, &token, &[amount, zero], &pk, &salt),
            public(input::COMMITMENT),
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
            value_in: amount,
            value_out: zero,
            exit: constants(&b, *NO_EXIT),
        };
        compliance_gadget::<P>(
            &b,
            &psh,
            &spending_key,
            &compliance,
            &tx,
            &[amount, zero],
            &ComplianceIo {
                commitment_root: public(input::COMMITMENT_ROOT),
                velocity_nullifier: public(input::VELOCITY_NULLIFIER),
                compliance_commitment_out: public(input::COMPLIANCE_COMMITMENT_OUT),
            },
        );

        Self {
            circuit: b.build(),
            statement,
            spending_key,
            salt,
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
        set(f, &self.salt, &words4(witness.salt));
        self.attestation.assign(f, &witness.attestation);
        self.compliance.assign(f, &witness.compliance);
        let result = self.circuit.populate_wire_witness(&mut filler);
        (filler.into_value_vec(), result)
    }
}
