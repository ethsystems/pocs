//! The setup rows S1–S4: the inner wiring columns (S1, packed as S2), the outer matrix columns
//! (S3) and the constants row (S4), each a message of `2^D0` elements.

use binius_field::{
    Field,
    Ghash128b as B128,
};
use binius_spartan_frontend::constraint_system::{
    WitnessIndex,
    WitnessSegment,
};
use binius_spartan_verifier::constraint_system::ConstraintSystemPadded;
use binius_utils::checked_arithmetics::log2_ceil_usize;
use binius_verifier::{
    holography::{
        LOG_PACKING,
        LOG_SLOTS,
    },
    protocols::shift::WiringInfo,
};

/// The inner term table (row S1): the joined wiring addresses, ascending, then `2^τ − T`
/// copies of address 0.
pub struct InnerTerms {
    /// `n_I = 1 + log_len(hidden)`: bit 0 is the segment, bits `1..` the hidden-layout address.
    pub n_vars: usize,
    /// `T`, the terms before padding.
    pub n_terms: usize,
    /// `τ`.
    pub log_terms: usize,
    /// The `2^τ` addresses.
    pub addresses: Vec<u64>,
}

impl InnerTerms {
    /// The addresses of `wiring`: a public term gets segment bit 0 and its word index
    /// zero-extended from `log_public_words` to `log_segment_words` bits, a hidden term gets
    /// segment bit 1.
    ///
    /// ## Preconditions
    ///
    /// * `log_terms >= ⌈log2 T⌉`
    pub fn new(wiring: &WiringInfo, log_terms: usize) -> Self {
        let hidden = wiring.hidden_segment();
        let public = wiring.public_segment();
        let lp = wiring.log_public_words();
        let lw = wiring.log_segment_words();
        let lc = wiring.log_constraint_point();
        let term_bits = hidden.log_len() - lw - lc;
        debug_assert_eq!(public.log_len(), term_bits + lp + lc);

        let low_mask = (1u64 << (term_bits + lp)) - 1;
        let mut addresses = public
            .indices()
            .iter()
            .map(|&index| {
                let joined =
                    (index & low_mask) | (index >> (term_bits + lp)) << (term_bits + lw);
                joined << 1
            })
            .chain(hidden.indices().iter().map(|&index| (index << 1) | 1))
            .collect::<Vec<_>>();
        addresses.sort_unstable();
        let n_terms = addresses.len();
        assert!(
            n_terms <= 1 << log_terms,
            "precondition: τ covers the terms"
        );
        addresses.resize(1 << log_terms, 0);
        Self {
            n_vars: 1 + hidden.log_len(),
            n_terms,
            log_terms,
            addresses,
        }
    }

    /// `par = (2^τ − T) mod 2`: the padded sum is `W(r) + par·eq(r, 0)`.
    pub fn parity(&self) -> u8 {
        (((1usize << self.log_terms) - self.n_terms) & 1) as u8
    }

    /// `m_in = max(1, ⌈n_I·2^(τ−7−D0)⌉)` rows of `2^D0`.
    pub fn n_rows(&self, log_dim: usize) -> usize {
        (self.n_vars << (self.log_terms - LOG_PACKING))
            .div_ceil(1 << log_dim)
            .max(1)
    }

    /// `P_in`: `2^(τ−1)` elements, element `(β << (τ−7)) | (t >> 7)` holds the bit `β` of terms
    /// `t & !127 ..`, term `t` at bit `t & 127` (row S2).
    pub fn packed(&self) -> Vec<B128> {
        let log_column = self.log_terms - LOG_PACKING;
        let mut packed = vec![0u128; 1 << (self.log_terms - 1)];
        for (t, &address) in self.addresses.iter().enumerate() {
            let mut bits = address;
            while bits != 0 {
                let slot = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                packed[(slot << log_column) | (t >> LOG_PACKING)] ^= 1 << (t & 127);
            }
        }
        packed.into_iter().map(B128::new).collect()
    }

    /// The first `m_in` rows of `P_in`, row-major, zero-padded when `P_in` is shorter than a row.
    /// The rows above them hold no address slot and are zero.
    pub fn rows(&self, log_dim: usize) -> Vec<B128> {
        let mut rows = self.packed();
        rows.resize(self.n_rows(log_dim) << log_dim, B128::ZERO);
        rows
    }
}

/// Segment index of an outer term (row S3).
const SEG_PRE: u64 = 0;
const SEG_PRIV: u64 = 1;
const SEG_DYN: u64 = 2;

/// The outer term table (row S3) and the constants row (S4).
pub struct OuterTerms {
    /// `ℓM`.
    pub log_rows: usize,
    /// `ℓpre`, `ℓpriv`, `ℓdyn`.
    pub log_pre: usize,
    pub log_priv: usize,
    pub log_dyn: usize,
    /// `ℓcol = max(ℓpre, ℓpriv, ℓdyn)`.
    pub log_col: usize,
    /// `n_out = ℓM + ℓcol + 5`: row, column, segment (2), operand (2), flag.
    pub n_vars: usize,
    /// `T_out`, the terms before padding.
    pub n_terms: usize,
    /// `τ_out = ⌈log2(T_out + 1)⌉`.
    pub log_terms: usize,
    /// The `2^τ_out` addresses, ascending; the padding terms carry only the flag bit.
    pub addresses: Vec<u64>,
    /// `K(x, op)` over `ℓM + 2` variables: the sum of the constants operand `op` of row `x` names.
    pub constants_row: Vec<B128>,
}

impl OuterTerms {
    /// The terms of the outer R1CS `cs`, whose public segment is `[constants | z_dyn]` with
    /// `n_dyn` inout wires.
    ///
    /// Returns the address width `n_out` as the error when it exceeds the `2^6` slots.
    pub fn new(cs: &ConstraintSystemPadded<B128>, n_dyn: usize) -> Result<Self, usize> {
        let rows = cs.mul_constraints();
        let log_rows = rows.len().ilog2() as usize;
        debug_assert_eq!(rows.len(), 1 << log_rows);
        let log_pre = cs.log_precommit() as usize;
        let log_priv = cs.log_private() as usize;
        let log_dyn = log2_ceil_usize(n_dyn);
        let log_col = log_pre.max(log_priv).max(log_dyn);
        let n_vars = log_rows + log_col + 5;
        if n_vars > 1 << LOG_SLOTS {
            return Err(n_vars);
        }

        let constants = cs.constants();
        let n_const = u32::try_from(constants.len())
            .expect("a constraint system has fewer than 2^32 constants");
        let mut constants_row = vec![B128::ZERO; 4 << log_rows];
        let mut addresses = Vec::new();
        for (x, constraint) in rows.iter().enumerate() {
            for (op, operand) in [&constraint.a, &constraint.b, &constraint.c]
                .into_iter()
                .enumerate()
            {
                for &WitnessIndex { segment, index } in operand.wires() {
                    let (seg, column) = match segment {
                        WitnessSegment::Public if index < n_const => {
                            constants_row[x | op << log_rows] +=
                                constants[index as usize];
                            continue;
                        }
                        WitnessSegment::Public => (SEG_DYN, index - n_const),
                        WitnessSegment::Precommit => (SEG_PRE, index),
                        WitnessSegment::Private => (SEG_PRIV, index),
                    };
                    addresses.push(
                        x as u64
                            | (column as u64) << log_rows
                            | seg << (log_rows + log_col)
                            | (op as u64) << (log_rows + log_col + 2),
                    );
                }
            }
        }
        addresses.sort_unstable();
        let n_terms = addresses.len();
        let log_terms = log2_ceil_usize(n_terms + 1);
        addresses.resize(1 << log_terms, 1 << (n_vars - 1));
        Ok(Self {
            log_rows,
            log_pre,
            log_priv,
            log_dyn,
            log_col,
            n_vars,
            n_terms,
            log_terms,
            addresses,
            constants_row,
        })
    }

    /// `m_out = ⌈n_out·2^(τ_out − D0)⌉` rows of `2^D0`.
    pub fn n_rows(&self, log_dim: usize) -> usize {
        (self.n_vars << self.log_terms).div_ceil(1 << log_dim)
    }

    /// The first `m_out` rows of `D_out(t, β) ∈ {0, 1}`, unpacked, element `t + 2^τ_out·β`.
    pub fn rows(&self, log_dim: usize) -> Vec<B128> {
        let mut rows = vec![B128::ZERO; self.n_rows(log_dim) << log_dim];
        for (t, &address) in self.addresses.iter().enumerate() {
            let mut bits = address;
            while bits != 0 {
                let slot = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                rows[t | slot << self.log_terms] = B128::ONE;
            }
        }
        rows
    }
}
