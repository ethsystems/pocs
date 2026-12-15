//! What the actors read from the chain, rebuilt from its events (`ChainView`),
//! the values every proof is built against (`PoolEnv`), and the calls the
//! actors send, encoded. No I/O: a shell fetches the logs and sends the calls.

use std::collections::HashSet;

use alloy_primitives::{
    Address as AlloyAddress,
    B256,
    Bytes,
    Log,
    U256,
};
use alloy_sol_types::{
    SolCall,
    SolEvent,
};
use ark_bn254::Fr;
use serde::{
    Deserialize,
    Serialize,
};

use crate::{
    domain::{
        feed::FEED_FIELDS,
        grumpkin::Point,
        tree::LeanTree,
        witness::{
            DepositWitness,
            TransferWitness,
            WithdrawWitness,
        },
    },
    error::ViewError,
    poseidon::fr_to_be_bytes,
    types::{
        Address,
        Bytes32,
    },
};

/// A hand-written subset of the pool's, the registry's and the token's ABI:
/// what the actors send and decode. Keep it in step with `contracts/src`.
pub mod abi {
    alloy_sol_types::sol! {
        #[sol(all_derives)]
        interface IShieldedPool {
            struct DepositParams {
                bytes proof;
                bytes32 commitment;
                uint64 units;
                bytes32 attestationRoot;
                uint256 epoch;
                uint256[2] feedR;
                uint256[8] feedCt;
                bytes recipientPayload;
            }

            struct TransferParams {
                bytes proof;
                bytes32 nullifier0;
                bytes32 nullifier1;
                bytes32 commitmentOut0;
                bytes32 commitmentOut1;
                bytes32 commitmentRoot;
                bytes32 attestationRoot;
                uint256 epoch;
                uint256[2] feedR;
                uint256[16] feedCt;
                bytes recipientPayload;
            }

            struct WithdrawParams {
                bytes proof;
                bytes32 nullifier;
                uint64 units;
                address recipient;
                bytes32 commitmentRoot;
                bytes32 attestationRoot;
                uint256 epoch;
            }

            function deposit(DepositParams calldata p) external;
            function transfer(TransferParams calldata p) external;
            function withdraw(WithdrawParams calldata p) external;
            function checkpoint(uint256 epoch, bytes32 registerHash, uint256 expectedUnits) external;

            event Deposit(bytes32 indexed commitment, uint64 units, uint256 shares, uint256[2] feedR, uint256[8] feedCt, bytes recipientPayload);
            event Transfer(bytes32 indexed nullifier0, bytes32 indexed nullifier1, bytes32 commitment0, bytes32 commitment1, uint256[2] feedR, uint256[16] feedCt, bytes recipientPayload);
            event Withdraw(bytes32 indexed nullifier, address indexed recipient, uint64 units, uint256 shares);
            event Checkpoint(uint256 epoch, uint256 balance, uint256 totalUnits, uint256 multiplier, bytes32 registerHash);
            event RegisterKeyRotated(uint64 version, uint256 x, uint256 y);
        }

        interface IAttestationRegistry {
            function addAttestations(bytes32[] calldata owners, uint64 expiresAt, uint64 generation) external;

            event AttestationAdded(bytes32 indexed leaf, bytes32 indexed owner, address indexed attester, uint64 generation, uint64 issuedAt, uint64 expiresAt);
        }

        interface IFundToken {
            function mint(address to, uint256 amount) external;
            function burn(address from, uint256 amount) external;
            function approve(address spender, uint256 amount) external returns (bool);
            function setAllowlisted(address holder, bool value) external;
            function reinvest(address[] calldata holders, uint256 rateWad) external;

            event Transfer(address indexed from, address indexed to, uint256 value);
        }
    }
}

use abi::{
    IAttestationRegistry,
    IFundToken,
    IShieldedPool,
};

/// The owners one `addAttestations` call carries: exactly the registry's
/// minimum batch. An owner costs from about 0.35M to about 0.8M gas, depending
/// on where its leaf falls in the tree, since LeanIMT hashes at every level
/// where the leaf's index has a 1 bit; 16 owners stay under EIP-7825's
/// per-transaction cap of 2^24 gas even at the tree's last leaves (about
/// 12.8M), where 32 would not.
pub const ATTESTATION_PART: usize = 16;

/// An attestation batch as the transfer agent builds it
/// (`TransferAgent::attestation_batch`): owner values the cap check admitted,
/// with the period's renewals and padding, shuffled, in parts of exactly
/// `ATTESTATION_PART`, under the period's uniform expiry. Only the crate
/// builds one, so a shell cannot attest a list that skipped those rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationBatch {
    parts: Vec<Vec<Fr>>,
    expires_at: u64,
    generation: u64,
}

impl AttestationBatch {
    pub(crate) fn new(parts: Vec<Vec<Fr>>, expires_at: u64, generation: u64) -> Self {
        debug_assert!(parts.iter().all(|p| p.len() == ATTESTATION_PART));
        Self {
            parts,
            expires_at,
            generation,
        }
    }

    /// One `addAttestations` call each.
    pub fn parts(&self) -> &[Vec<Fr>] {
        &self.parts
    }

    pub fn owners(&self) -> impl Iterator<Item = &Fr> {
        self.parts.iter().flatten()
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Nothing was due: no transaction to send.
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    /// Part `i`'s `addAttestations` calldata.
    pub fn calldata(&self, i: usize) -> Bytes {
        IAttestationRegistry::addAttestationsCall {
            owners: self.parts[i].iter().map(|o| b256(*o)).collect(),
            expiresAt: self.expires_at,
            generation: self.generation,
        }
        .abi_encode()
        .into()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deployment {
    pub pool: AlloyAddress,
    pub registry: AlloyAddress,
    pub token: AlloyAddress,
    pub chain_id: u64,
}

// ========== Conversions ==========

pub fn to_address(a: AlloyAddress) -> Address {
    Address::from(a.into_array())
}

pub fn to_alloy(a: Address) -> AlloyAddress {
    AlloyAddress::from_slice(a.as_ref())
}

pub fn b256(f: Fr) -> B256 {
    B256::from(fr_to_be_bytes(&f))
}

pub fn u256(f: Fr) -> U256 {
    U256::from_be_bytes(fr_to_be_bytes(&f))
}

/// A field element read from the chain. The pool canonicalizes its own public
/// inputs, but values such as attested owners come from other parties.
pub fn fr_of_b256(b: B256) -> Result<Fr, ViewError> {
    Fr::try_from(Bytes32::from(b.0)).map_err(|_| ViewError::NonCanonical(b))
}

pub fn fr_of_u256(u: U256) -> Result<Fr, ViewError> {
    fr_of_b256(B256::from(u.to_be_bytes::<32>()))
}

fn point_of(r: &[U256; 2]) -> Result<Point, ViewError> {
    Ok(Point::new(fr_of_u256(r[0])?, fr_of_u256(r[1])?))
}

// ========== Reading ==========

/// The values every proof is built against, read fresh before each operation.
#[derive(Debug, Clone, Copy)]
pub struct PoolEnv {
    pub chain_id: u64,
    pub pool: Address,
    pub token: Address,
    pub register_key: Point,
    pub claim_key_hash: Fr,
    pub min_accepted_generation: u64,
    pub epoch: u64,
    pub timestamp: u64,
}

impl PoolEnv {
    /// A plan expiry at a midnight UTC, as the SPEC recommends: the end of the
    /// next epoch, so a signature stays usable today and tomorrow, generous
    /// for an MPC approval in tests.
    pub fn expiry(&self) -> u64 {
        (self.epoch + 2) * crate::EPOCH_SECONDS
    }
}

/// One note the pool created: its leaf, its slice of the register feed, and the
/// recipient payload of the operation that created it.
#[derive(Debug, Clone)]
pub struct NoteRecord {
    pub commitment: Fr,
    pub leaf_index: usize,
    /// Output position in its operation, which selects the keystream and the payload element.
    pub output: usize,
    pub feed_r: Point,
    pub feed_ct: [Fr; FEED_FIELDS],
    pub payload: Vec<u8>,
    /// The pool's register-key version when the note was created, which picks
    /// the agent's `tk` (0 is the key set at deployment).
    pub key_version: u64,
}

/// Shares the public token moved out of the pool.
#[derive(Debug, Clone)]
pub struct Outflow {
    pub to: Address,
    pub shares: U256,
    pub tx: B256,
    /// Whether a withdrawal paid exactly this transfer: same transaction,
    /// recipient and amount, one transfer per withdrawal. Any other outflow is
    /// a forced transfer, burn or recovery the pool cannot tell from yield
    /// (SPEC, Multiplier Rules), which the agent flags at reconciliation, even
    /// in a transaction that also withdrew.
    pub by_withdrawal: bool,
}

/// A withdrawal's payment as its `Withdraw` event states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Payment {
    tx: B256,
    to: Address,
    shares: U256,
}

/// Marks the outflows a withdrawal paid: each `Withdraw` pays one token
/// transfer out of the pool, and every transfer left over stays unexplained.
fn match_withdrawals(outflows: &mut [Outflow], withdrawals: &[Payment]) {
    let mut unpaid = withdrawals.to_vec();
    for o in outflows.iter_mut() {
        let paid = Payment {
            tx: o.tx,
            to: o.to,
            shares: o.shares,
        };
        if let Some(i) = unpaid.iter().position(|w| *w == paid) {
            unpaid.swap_remove(i);
            o.by_withdrawal = true;
        }
    }
}

/// One attestation leaf, as the registry built it.
#[derive(Debug, Clone)]
pub struct AttestationRecord {
    pub owner: Fr,
    pub attester: Address,
    pub generation: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub leaf_index: usize,
}

/// A spend the pool recorded: one transfer's or withdrawal's nullifiers.
#[derive(Debug, Clone)]
pub struct SpendRecord {
    pub nullifiers: Vec<Fr>,
    /// The commitments the same transfer created; empty for a withdrawal.
    pub output_commitments: Vec<Fr>,
    pub withdrawn_units: Option<u64>,
}

/// A log the chain emitted, with the transaction that emitted it.
#[derive(Debug, Clone)]
pub struct Logged {
    pub log: Log,
    pub tx: B256,
}

/// Everything the wallet and the agent read from chain, rebuilt from events.
#[derive(Debug, Clone, Default)]
pub struct ChainView {
    pub commitments: LeanTree,
    pub notes: Vec<NoteRecord>,
    pub nullifiers: HashSet<Fr>,
    pub spends: Vec<SpendRecord>,
    pub attestations: LeanTree,
    pub attestation_records: Vec<AttestationRecord>,
    /// Leaves whose owner value is not a canonical field element. The registry
    /// refuses such owners, so only an older registry produces one. The leaf
    /// stays in `attestations`, which must match the registry's tree, but it
    /// attests nobody a wallet can name.
    pub unreadable_attestations: Vec<B256>,
    pub outflows: Vec<Outflow>,
}

fn ct_slice<const N: usize>(
    ct: &[U256; N],
    j: usize,
) -> Result<[Fr; FEED_FIELDS], ViewError> {
    let mut out = [Fr::from(0u64); FEED_FIELDS];
    for i in 0..FEED_FIELDS {
        out[i] = fr_of_u256(ct[FEED_FIELDS * j + i])?;
    }
    Ok(out)
}

impl ChainView {
    /// Rebuilds the view from `logs`, in the order the chain emitted them: the
    /// pool's events, the token's transfers out of the pool and the registry's
    /// attestations. Logs of other contracts are skipped.
    pub fn from_logs<'a>(
        d: &Deployment,
        logs: impl IntoIterator<Item = &'a Logged>,
    ) -> Result<Self, ViewError> {
        let mut view = Self::default();
        // The trees are built once, in one batch, from all their leaves.
        let mut commitments = Vec::new();
        let mut attestations = Vec::new();
        let mut key_version = 0u64;
        let mut withdrawals = Vec::new();
        for Logged { log, tx } in logs {
            let Some(topic) = log.topics().first() else {
                continue;
            };
            if log.address == d.pool {
                if *topic == IShieldedPool::Deposit::SIGNATURE_HASH {
                    let e = IShieldedPool::Deposit::decode_log_data(&log.data)?;
                    let commitment = fr_of_b256(e.commitment)?;
                    commitments.push(commitment);
                    view.notes.push(NoteRecord {
                        commitment,
                        leaf_index: commitments.len() - 1,
                        output: 0,
                        feed_r: point_of(&e.feedR)?,
                        feed_ct: ct_slice(&e.feedCt, 0)?,
                        payload: e.recipientPayload.to_vec(),
                        key_version,
                    });
                } else if *topic == IShieldedPool::Transfer::SIGNATURE_HASH {
                    let e = IShieldedPool::Transfer::decode_log_data(&log.data)?;
                    let nullifiers =
                        vec![fr_of_b256(e.nullifier0)?, fr_of_b256(e.nullifier1)?];
                    view.nullifiers.extend(nullifiers.iter().copied());
                    let outputs =
                        vec![fr_of_b256(e.commitment0)?, fr_of_b256(e.commitment1)?];
                    for (j, commitment) in outputs.iter().enumerate() {
                        commitments.push(*commitment);
                        view.notes.push(NoteRecord {
                            commitment: *commitment,
                            leaf_index: commitments.len() - 1,
                            output: j,
                            feed_r: point_of(&e.feedR)?,
                            feed_ct: ct_slice(&e.feedCt, j)?,
                            payload: e.recipientPayload.to_vec(),
                            key_version,
                        });
                    }
                    view.spends.push(SpendRecord {
                        nullifiers,
                        output_commitments: outputs,
                        withdrawn_units: None,
                    });
                } else if *topic == IShieldedPool::Withdraw::SIGNATURE_HASH {
                    let e = IShieldedPool::Withdraw::decode_log_data(&log.data)?;
                    let nullifier = fr_of_b256(e.nullifier)?;
                    view.nullifiers.insert(nullifier);
                    withdrawals.push(Payment {
                        tx: *tx,
                        to: to_address(e.recipient),
                        shares: e.shares,
                    });
                    view.spends.push(SpendRecord {
                        nullifiers: vec![nullifier],
                        output_commitments: vec![],
                        withdrawn_units: Some(e.units),
                    });
                } else if *topic == IShieldedPool::RegisterKeyRotated::SIGNATURE_HASH {
                    key_version =
                        IShieldedPool::RegisterKeyRotated::decode_log_data(&log.data)?
                            .version;
                }
            } else if log.address == d.token
                && *topic == IFundToken::Transfer::SIGNATURE_HASH
                && log.topics().get(1) == Some(&d.pool.into_word())
            {
                let e = IFundToken::Transfer::decode_log_data(&log.data)?;
                view.outflows.push(Outflow {
                    to: to_address(e.to),
                    shares: e.value,
                    tx: *tx,
                    by_withdrawal: false,
                });
            } else if log.address == d.registry
                && *topic == IAttestationRegistry::AttestationAdded::SIGNATURE_HASH
            {
                let e =
                    IAttestationRegistry::AttestationAdded::decode_log_data(&log.data)?;
                attestations.push(fr_of_b256(e.leaf)?);
                let leaf_index = attestations.len() - 1;
                let Ok(owner) = fr_of_b256(e.owner) else {
                    view.unreadable_attestations.push(e.leaf);
                    continue;
                };
                view.attestation_records.push(AttestationRecord {
                    owner,
                    attester: to_address(e.attester),
                    generation: e.generation,
                    issued_at: e.issuedAt,
                    expires_at: e.expiresAt,
                    leaf_index,
                });
            }
        }
        match_withdrawals(&mut view.outflows, &withdrawals);
        view.commitments = LeanTree::from_leaves(&commitments);
        view.attestations = LeanTree::from_leaves(&attestations);
        Ok(view)
    }

    /// The newest attestation of `owner` that is still current at `epoch`.
    pub fn attestation_of(
        &self,
        owner: Fr,
        epoch: u64,
        min_generation: u64,
    ) -> Option<&AttestationRecord> {
        self.attestation_records.iter().rev().find(|r| {
            r.owner == owner
                && (epoch + 1) * crate::EPOCH_SECONDS <= r.expires_at
                && r.generation >= min_generation
        })
    }
}

/// What the agent reconciles against (SPEC, Reconciliation): `U`, the pool's
/// share balance `B`, and `m`.
#[derive(Debug, Clone, Copy)]
pub struct PoolTotals {
    pub units: u128,
    pub balance: U256,
    pub multiplier: U256,
}

// ========== Calls ==========

fn feed_r(p: &Point) -> [U256; 2] {
    [u256(p.x), u256(p.y)]
}

fn u256_array<const N: usize>(fields: &[Fr; N]) -> [U256; N] {
    fields.map(u256)
}

/// The pool's `deposit` calldata for a proved deposit.
pub fn deposit_calldata(w: &DepositWitness, proof: &[u8], payload: &[u8]) -> Bytes {
    IShieldedPool::depositCall {
        p: IShieldedPool::DepositParams {
            proof: Bytes::copy_from_slice(proof),
            commitment: b256(w.commitment),
            units: w.units,
            attestationRoot: b256(w.attestation_root),
            epoch: U256::from(w.epoch),
            feedR: feed_r(&w.feed_r),
            feedCt: u256_array(&w.feed_ct),
            recipientPayload: Bytes::copy_from_slice(payload),
        },
    }
    .abi_encode()
    .into()
}

/// The pool's `transfer` calldata for a proved transfer.
pub fn transfer_calldata(w: &TransferWitness, proof: &[u8], payload: &[u8]) -> Bytes {
    IShieldedPool::transferCall {
        p: IShieldedPool::TransferParams {
            proof: Bytes::copy_from_slice(proof),
            nullifier0: b256(w.nullifiers[0]),
            nullifier1: b256(w.nullifiers[1]),
            commitmentOut0: b256(w.commitments_out[0]),
            commitmentOut1: b256(w.commitments_out[1]),
            commitmentRoot: b256(w.commitment_root),
            attestationRoot: b256(w.attestation_root),
            epoch: U256::from(w.epoch),
            feedR: feed_r(&w.feed_r),
            feedCt: u256_array(&w.feed_ct),
            recipientPayload: Bytes::copy_from_slice(payload),
        },
    }
    .abi_encode()
    .into()
}

/// The pool's `withdraw` calldata for a proved withdrawal.
pub fn withdraw_calldata(w: &WithdrawWitness, proof: &[u8]) -> Bytes {
    IShieldedPool::withdrawCall {
        p: IShieldedPool::WithdrawParams {
            proof: Bytes::copy_from_slice(proof),
            nullifier: b256(w.nullifier),
            units: w.units,
            recipient: to_alloy(w.recipient),
            commitmentRoot: b256(w.commitment_root),
            attestationRoot: b256(w.attestation_root),
            epoch: U256::from(w.epoch),
        },
    }
    .abi_encode()
    .into()
}
