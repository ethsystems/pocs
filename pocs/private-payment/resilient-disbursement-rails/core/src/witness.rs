//! The relay's claim and pool-withdraw witnesses for an opened voucher, and the
//! circuit inputs they map to, as `nargo` (Prover.toml) and noir_js take them.

use ark_bn254::Fr;
use ark_ff::{
    BigInteger,
    PrimeField,
};
use serde::Serialize;

use crate::{
    COHORT_DEPTH,
    POOL_DEPTH,
    poseidon::{
        fr_from_be_bytes,
        hash_claim_nullifier,
        hash_derived_pubkey_packed,
        hash_m_packed,
        hash_pool_commitment,
        pack_chain_id,
        pack_round_id,
    },
    types::{
        Address,
        Bytes32,
        ClaimWitness,
        CohortMerklePath,
        PoolMerklePath,
        PoolWithdrawWitness,
        SignedVoucher,
    },
};

/// Where the voucher's card sits in the cohort tree and its entitlement in the
/// pool sub-tree.
pub struct Paths {
    pub cohort_root: Bytes32,
    pub cohort: CohortMerklePath,
    pub pool_root: Bytes32,
    pub pool: PoolMerklePath,
}

/// Both witnesses a claim proves.
#[derive(Debug, Clone)]
pub struct Witnesses {
    pub claim: ClaimWitness,
    pub pool: PoolWithdrawWitness,
}

/// The pool commitment the voucher's entitlement sits under.
pub fn entitlement(voucher: &SignedVoucher, token: &Address) -> Bytes32 {
    let m_packed = hash_m_packed(
        fr_from_be_bytes(&voucher.m.x[..16]),
        fr_from_be_bytes(&voucher.m.x[16..32]),
        fr_from_be_bytes(&voucher.m.y[..16]),
        fr_from_be_bytes(&voucher.m.y[16..32]),
    );
    let r_packed = pack_round_id(
        fr_from_be_bytes(&voucher.context.round_id[..16]),
        fr_from_be_bytes(&voucher.context.round_id[16..32]),
    );
    let amount_fr =
        Fr::from_be_bytes_mod_order(voucher.context.per_recipient_amount.as_bytes());
    fr_to_be_bytes(&hash_pool_commitment(
        address_fr(token),
        amount_fr,
        m_packed,
        r_packed,
    ))
}

/// The claim witness binds `relay_submitter`, the only account that may send the
/// claim; the pool witness spends the entitlement at `paths.pool`.
pub fn witnesses(
    voucher: &SignedVoucher,
    token: &Address,
    paths: Paths,
    relay_submitter: &Address,
) -> Witnesses {
    let m_x_hi = fr_from_be_bytes(&voucher.m.x[..16]);
    let m_x_lo = fr_from_be_bytes(&voucher.m.x[16..32]);
    let m_y_hi = fr_from_be_bytes(&voucher.m.y[..16]);
    let m_y_lo = fr_from_be_bytes(&voucher.m.y[16..32]);
    let m_packed = hash_m_packed(m_x_hi, m_x_lo, m_y_hi, m_y_lo);
    let r_packed = pack_round_id(
        fr_from_be_bytes(&voucher.context.round_id[..16]),
        fr_from_be_bytes(&voucher.context.round_id[16..32]),
    );
    let c_packed = pack_chain_id(
        fr_from_be_bytes(&voucher.context.chain_id.as_bytes()[..16]),
        fr_from_be_bytes(&voucher.context.chain_id.as_bytes()[16..32]),
    );
    let amount_fr =
        Fr::from_be_bytes_mod_order(voucher.context.per_recipient_amount.as_bytes());
    let derived_x = &voucher.derived_pubkey.x;
    let derived_y = &voucher.derived_pubkey.y;
    let derived_pubkey_x_hi = fr_from_be_bytes(&derived_x[..16]);
    let derived_pubkey_x_lo = fr_from_be_bytes(&derived_x[16..32]);
    let derived_pubkey_y_hi = fr_from_be_bytes(&derived_y[..16]);
    let derived_pubkey_y_lo = fr_from_be_bytes(&derived_y[16..32]);
    let derived_pubkey_packed = hash_derived_pubkey_packed(
        derived_pubkey_x_hi,
        derived_pubkey_x_lo,
        derived_pubkey_y_hi,
        derived_pubkey_y_lo,
    );
    let claim_contract_fr = address_fr(&voucher.context.claim_contract);
    let nullifier = hash_claim_nullifier(
        m_packed,
        derived_pubkey_packed,
        r_packed,
        claim_contract_fr,
        c_packed,
    );
    let destination_fr = address_fr(&voucher.destination);

    let claim = ClaimWitness {
        round_id_hi: fr_from_be_bytes(&voucher.context.round_id[..16]),
        round_id_lo: fr_from_be_bytes(&voucher.context.round_id[16..32]),
        cohort_root: fr_from_be_bytes(&paths.cohort_root),
        chain_id_hi: fr_from_be_bytes(&voucher.context.chain_id.as_bytes()[..16]),
        chain_id_lo: fr_from_be_bytes(&voucher.context.chain_id.as_bytes()[16..32]),
        destination: destination_fr,
        amount: amount_fr,
        nullifier,
        claim_contract_address: claim_contract_fr,
        relay_submitter: address_fr(relay_submitter),
        derived_pubkey_x_hi,
        derived_pubkey_x_lo,
        derived_pubkey_y_hi,
        derived_pubkey_y_lo,
        m_x_hi,
        m_x_lo,
        m_y_hi,
        m_y_lo,
        signature_r: voucher.signature.r,
        signature_s: voucher.signature.s,
        merkle_path: paths.cohort,
    };
    let pool = PoolWithdrawWitness {
        pool_root: fr_from_be_bytes(&paths.pool_root),
        claim_nullifier: nullifier,
        token: address_fr(token),
        amount: amount_fr,
        recipient: destination_fr,
        m_x_hi,
        m_x_lo,
        m_y_hi,
        m_y_lo,
        derived_pubkey_x_hi,
        derived_pubkey_x_lo,
        derived_pubkey_y_hi,
        derived_pubkey_y_lo,
        round_id_hi: claim.round_id_hi,
        round_id_lo: claim.round_id_lo,
        chain_id_hi: claim.chain_id_hi,
        chain_id_lo: claim.chain_id_lo,
        claim_contract: claim.claim_contract_address,
        merkle_path: paths.pool,
    };
    Witnesses { claim, pool }
}

/// The claim circuit's public inputs, in the order the claim contract takes them.
pub fn claim_public_inputs(w: &ClaimWitness) -> [Bytes32; 10] {
    [
        w.round_id_hi,
        w.round_id_lo,
        w.cohort_root,
        w.chain_id_hi,
        w.chain_id_lo,
        w.destination,
        w.amount,
        w.nullifier,
        w.claim_contract_address,
        w.relay_submitter,
    ]
    .map(|f| fr_to_be_bytes(&f))
}

/// The pool-withdraw circuit's public inputs, in the order the pool takes them.
pub fn pool_public_inputs(w: &PoolWithdrawWitness) -> [Bytes32; 5] {
    [
        w.pool_root,
        w.claim_nullifier,
        w.token,
        w.amount,
        w.recipient,
    ]
    .map(|f| fr_to_be_bytes(&f))
}

/// The claim circuit's inputs, named as in `circuits/claim/src/main.nr`.
#[derive(Debug, Serialize)]
pub struct ClaimProverInput {
    round_id_hi: String,
    round_id_lo: String,
    cohort_root: String,
    chain_id_hi: String,
    chain_id_lo: String,
    destination: String,
    amount: String,
    nullifier: String,
    claim_contract_address: String,
    relay_submitter: String,
    derived_pubkey_x_hi: String,
    derived_pubkey_x_lo: String,
    derived_pubkey_y_hi: String,
    derived_pubkey_y_lo: String,
    m_x_hi: String,
    m_x_lo: String,
    m_y_hi: String,
    m_y_lo: String,
    signature_r: Vec<String>,
    signature_s: Vec<String>,
    proof_length: String,
    leaf_index_bits: Vec<bool>,
    merkle_path: Vec<String>,
}

impl From<&ClaimWitness> for ClaimProverInput {
    fn from(w: &ClaimWitness) -> Self {
        let path =
            pad_path::<COHORT_DEPTH>(&w.merkle_path.siblings, &w.merkle_path.indices);
        Self {
            round_id_hi: fr_to_decimal(w.round_id_hi),
            round_id_lo: fr_to_decimal(w.round_id_lo),
            cohort_root: fr_to_decimal(w.cohort_root),
            chain_id_hi: fr_to_decimal(w.chain_id_hi),
            chain_id_lo: fr_to_decimal(w.chain_id_lo),
            destination: fr_to_decimal(w.destination),
            amount: fr_to_decimal(w.amount),
            nullifier: fr_to_decimal(w.nullifier),
            claim_contract_address: fr_to_decimal(w.claim_contract_address),
            relay_submitter: fr_to_decimal(w.relay_submitter),
            derived_pubkey_x_hi: fr_to_decimal(w.derived_pubkey_x_hi),
            derived_pubkey_x_lo: fr_to_decimal(w.derived_pubkey_x_lo),
            derived_pubkey_y_hi: fr_to_decimal(w.derived_pubkey_y_hi),
            derived_pubkey_y_lo: fr_to_decimal(w.derived_pubkey_y_lo),
            m_x_hi: fr_to_decimal(w.m_x_hi),
            m_x_lo: fr_to_decimal(w.m_x_lo),
            m_y_hi: fr_to_decimal(w.m_y_hi),
            m_y_lo: fr_to_decimal(w.m_y_lo),
            signature_r: bytes_to_decimal_array(&w.signature_r),
            signature_s: bytes_to_decimal_array(&w.signature_s),
            proof_length: path.proof_length.to_string(),
            leaf_index_bits: path.leaf_index_bits,
            merkle_path: path.merkle_path,
        }
    }
}

/// The pool-withdraw circuit's inputs, named as in `circuits/withdraw/src/main.nr`.
#[derive(Debug, Serialize)]
pub struct PoolWithdrawProverInput {
    pool_root: String,
    claim_nullifier: String,
    token: String,
    amount: String,
    recipient: String,
    m_x_hi: String,
    m_x_lo: String,
    m_y_hi: String,
    m_y_lo: String,
    derived_pubkey_x_hi: String,
    derived_pubkey_x_lo: String,
    derived_pubkey_y_hi: String,
    derived_pubkey_y_lo: String,
    round_id_hi: String,
    round_id_lo: String,
    chain_id_hi: String,
    chain_id_lo: String,
    claim_contract: String,
    proof_length: String,
    leaf_index_bits: Vec<bool>,
    merkle_path: Vec<String>,
}

impl From<&PoolWithdrawWitness> for PoolWithdrawProverInput {
    fn from(w: &PoolWithdrawWitness) -> Self {
        let path =
            pad_path::<POOL_DEPTH>(&w.merkle_path.siblings, &w.merkle_path.indices);
        Self {
            pool_root: fr_to_decimal(w.pool_root),
            claim_nullifier: fr_to_decimal(w.claim_nullifier),
            token: fr_to_decimal(w.token),
            amount: fr_to_decimal(w.amount),
            recipient: fr_to_decimal(w.recipient),
            m_x_hi: fr_to_decimal(w.m_x_hi),
            m_x_lo: fr_to_decimal(w.m_x_lo),
            m_y_hi: fr_to_decimal(w.m_y_hi),
            m_y_lo: fr_to_decimal(w.m_y_lo),
            derived_pubkey_x_hi: fr_to_decimal(w.derived_pubkey_x_hi),
            derived_pubkey_x_lo: fr_to_decimal(w.derived_pubkey_x_lo),
            derived_pubkey_y_hi: fr_to_decimal(w.derived_pubkey_y_hi),
            derived_pubkey_y_lo: fr_to_decimal(w.derived_pubkey_y_lo),
            round_id_hi: fr_to_decimal(w.round_id_hi),
            round_id_lo: fr_to_decimal(w.round_id_lo),
            chain_id_hi: fr_to_decimal(w.chain_id_hi),
            chain_id_lo: fr_to_decimal(w.chain_id_lo),
            claim_contract: fr_to_decimal(w.claim_contract),
            proof_length: path.proof_length.to_string(),
            leaf_index_bits: path.leaf_index_bits,
            merkle_path: path.merkle_path,
        }
    }
}

/// A LeanIMT path padded to the circuit's fixed depth.
struct PaddedPath {
    merkle_path: Vec<String>,
    leaf_index_bits: Vec<bool>,
    proof_length: usize,
}

fn pad_path<const D: usize>(siblings: &[Bytes32], indices: &[u8]) -> PaddedPath {
    let mut padded_siblings: Vec<Fr> =
        siblings.iter().map(|b| fr_from_be_bytes(b)).collect();
    padded_siblings.resize(D, Fr::from(0u64));
    let mut padded_bits: Vec<u8> = indices.to_vec();
    padded_bits.resize(D, 0u8);
    PaddedPath {
        merkle_path: padded_siblings.into_iter().map(fr_to_decimal).collect(),
        // The circuits take `[bool; D]`; nargo's TOML reader wants bare
        // `true`/`false`, not "0"/"1" strings.
        leaf_index_bits: padded_bits.iter().map(|b| *b != 0).collect(),
        proof_length: siblings.len(),
    }
}

fn fr_to_decimal(f: Fr) -> String {
    f.into_bigint().to_string()
}

fn bytes_to_decimal_array(b: &[u8; 32]) -> Vec<String> {
    b.iter().map(|x| x.to_string()).collect()
}

fn address_fr(address: &Address) -> Fr {
    let mut padded = [0u8; 32];
    padded[12..].copy_from_slice(address);
    fr_from_be_bytes(&padded)
}

/// A field element as 32 big-endian bytes.
pub fn fr_to_be_bytes(fr: &Fr) -> Bytes32 {
    let mut be = [0u8; 32];
    be.copy_from_slice(&fr.into_bigint().to_bytes_be());
    be
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fr_to_decimal_smoke() {
        assert_eq!(fr_to_decimal(Fr::from(0u64)), "0");
        assert_eq!(fr_to_decimal(Fr::from(42u64)), "42");
    }

    #[test]
    fn test_empty_path_pads_to_cohort_depth() {
        let path = pad_path::<COHORT_DEPTH>(&[], &[]);
        assert_eq!(path.proof_length, 0);
        assert_eq!(path.merkle_path.len(), COHORT_DEPTH);
        assert_eq!(path.leaf_index_bits.len(), COHORT_DEPTH);
    }

    #[test]
    fn test_pool_withdraw_path_pads_to_pool_depth() {
        let mut sibling = [0u8; 32];
        sibling[31] = 99;
        let path = pad_path::<POOL_DEPTH>(&[sibling], &[1u8]);
        assert_eq!(path.merkle_path.len(), POOL_DEPTH);
        assert_eq!(path.leaf_index_bits.len(), POOL_DEPTH);
        assert_eq!(path.merkle_path[0], "99");
        assert!(path.leaf_index_bits[0]);
    }
}
