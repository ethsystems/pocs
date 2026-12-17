//! The ungated withdraw (SPC `circuits/withdraw_ungated/src/main.nr`, the parent's withdraw):
//! spends one value note of `amount`; no attestation, no compliance note. SPEC.md adds the `U64`
//! width of `amount` and the `Address` zero bytes of `token` and `recipient`; the circuit reads
//! `recipient` for nothing else.

use std::array;

use binius_core::constraint_system::ValueVec;
use binius_frontend::{
    Circuit,
    CircuitBuilder,
    PopulateError,
    Wire,
};
use shielded_pool_compliance_core::types::{
    Address,
    Bytes32,
};
use zeroize::Zeroize;

use crate::{
    Input,
    InputWires,
    Statement,
    TAG_PK,
    address_input,
    gadgets::{
        set,
        tagged,
        words4,
    },
    reference::{
        self,
        be32,
    },
    spend,
    u64_input,
    witness4,
};

/// Public inputs of the ungated withdraw (SPEC.md Public inputs).
pub const N_INPUTS: usize = 5;
/// Statement words: four per public input.
pub const N_INOUT: usize = 4 * N_INPUTS;

/// The public-input indices of the ungated-withdraw column of SPEC.md Public inputs.
pub mod input {
    pub const NULLIFIER: usize = 0;
    /// `Address`.
    pub const TOKEN: usize = 1;
    /// `U64`.
    pub const AMOUNT: usize = 2;
    /// `Address`.
    pub const RECIPIENT: usize = 3;
    pub const COMMITMENT_ROOT: usize = 4;
}

/// The witness of the ungated withdraw. Every field of it and of its parts is zeroized on drop.
pub struct Witness {
    pub spending_key: Bytes32,
    pub token: Address,
    pub recipient: Address,
    /// The spent note; its amount is the `amount` input.
    pub note: Input,
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.spending_key.zeroize();
        self.token.zeroize();
        self.recipient.zeroize();
    }
}

impl Witness {
    /// The statement the witness's hashes give: `commitment_root` from the note's opening.
    pub fn statement(&self) -> Statement<N_INPUTS> {
        let pk = reference::owner_pubkey(&self.spending_key);
        let n = &self.note;
        let note = reference::note(&self.token, n.amount, &pk, &n.salt);
        let cm = reference::commitment(&note);
        Statement([
            reference::nullifier(&note, &self.spending_key),
            reference::aw(&self.token),
            be32(n.amount),
            reference::aw(&self.recipient),
            reference::merkle_root(cm, n.proof_length, n.index_bits, &n.path),
        ])
    }
}

/// The ungated withdraw circuit and its input wires.
pub struct UngatedWithdraw {
    pub circuit: Circuit,
    statement: [Wire; N_INOUT],
    spending_key: [Wire; 4],
    note: InputWires,
}

impl UngatedWithdraw {
    pub fn build() -> Self {
        let b = CircuitBuilder::new();
        let statement: [Wire; N_INOUT] = array::from_fn(|_| b.add_inout());
        let public = |p: usize| -> [Wire; 4] { array::from_fn(|j| statement[4 * p + j]) };
        let spending_key = witness4(&b);
        let token = address_input(&b, "token", public(input::TOKEN));
        let amount = u64_input(&b, "amount", public(input::AMOUNT));
        address_input(&b, "recipient", public(input::RECIPIENT));
        let note = InputWires::new(&b, amount);
        let pk = tagged(&b, &TAG_PK, &[spending_key]);
        spend(
            &b,
            &token,
            &pk,
            &spending_key,
            &note,
            public(input::COMMITMENT_ROOT),
            public(input::NULLIFIER),
        );
        Self {
            circuit: b.build(),
            statement,
            spending_key,
            note,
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
        let result = self.circuit.populate_wire_witness(&mut filler);
        (filler.into_value_vec(), result)
    }
}
