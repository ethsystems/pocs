//! The chain adapter: bindings to the pool, the registry and the fund token,
//! the RPC reads behind a `ChainView` and a `PoolEnv`, and submission of
//! proved operations. The view, the environment and the calldata are the
//! core's (`shielded_notes_core::chain`).

use alloy::{
    primitives::{
        B256,
        Bytes as AlloyBytes,
        U256,
    },
    providers::{
        DynProvider,
        Provider,
    },
    rpc::types::{
        Filter,
        TransactionReceipt,
    },
    sol,
    sol_types::SolEvent,
};
use ark_bn254::Fr;
pub use shielded_notes_core::chain::{
    ATTESTATION_PART,
    AttestationBatch,
    AttestationRecord,
    ChainView,
    Deployment,
    Logged,
    NoteRecord,
    Outflow,
    PoolEnv,
    PoolTotals,
    SpendRecord,
    b256,
    fr_of_b256,
    fr_of_u256,
    to_address,
    to_alloy,
    u256,
};

use crate::{
    domain::{
        grumpkin::Point,
        witness::{
            DepositWitness,
            TransferWitness,
            WithdrawWitness,
        },
    },
    error::ChainError,
    ports::prover::CircuitProof,
    types::Bytes32,
};

// A hand-written subset of the pool's and the registry's ABI, with only what the
// library calls and decodes: keep it in step with `contracts/src`.
sol! {
    #[sol(rpc, all_derives)]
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
        function clearHalt() external;
        function recordGrant(bytes32 scopeCommitment) external;
        function setRegisterKey(uint256 x, uint256 y, uint64 version) external;

        function commitmentRoot() external view returns (bytes32);
        function totalUnits() external view returns (uint256);
        function multiplier() external view returns (uint256);
        function lastMultiplier() external view returns (uint256);
        function halted() external view returns (bool);
        function claimKeyHash() external view returns (bytes32);
        function registerKeyX() external view returns (uint256);
        function registerKeyY() external view returns (uint256);
        function registerKeyVersion() external view returns (uint64);
        function currentEpoch() external view returns (uint256);
        function nullifiers(bytes32 nullifier) external view returns (bool);

        event Deposit(bytes32 indexed commitment, uint64 units, uint256 shares, uint256[2] feedR, uint256[8] feedCt, bytes recipientPayload);
        event Transfer(bytes32 indexed nullifier0, bytes32 indexed nullifier1, bytes32 commitment0, bytes32 commitment1, uint256[2] feedR, uint256[16] feedCt, bytes recipientPayload);
        event Withdraw(bytes32 indexed nullifier, address indexed recipient, uint64 units, uint256 shares);
        event Checkpoint(uint256 epoch, uint256 balance, uint256 totalUnits, uint256 multiplier, bytes32 registerHash);
        event Halted(uint256 multiplier, uint256 lastMultiplier);
        event HaltCleared(uint256 multiplier);
        event RegisterKeyRotated(uint64 version, uint256 x, uint256 y);

        error ContractPaused();
        error WrongEpoch();
        error InvalidFeedPoint();
        error UnknownRoot();
        error NullifierSpent();
        error DuplicateNullifier();
        error InvalidProof();
        error ZeroUnits();
        error EmptyPool();
        error ZeroAddress();
        error RecipientIsPool();
        error MultiplierDecreased();
        error MultiplierNotRestored();
        error UnitsChanged();
        error PoolHalted();
        error NotHalted();
        error NotTransferAgent();
        error InvalidRegisterKey();
        error WrongRegisterKeyVersion();
        error NonCanonicalInput();
    }

    #[sol(rpc)]
    interface IAttestationRegistry {
        function addAttestations(bytes32[] calldata owners, uint64 expiresAt, uint64 generation) external;
        function attestationRoot() external view returns (bytes32);
        function minAcceptedGeneration() external view returns (uint256);
        function MIN_BATCH_SIZE() external view returns (uint256);

        event AttestationAdded(bytes32 indexed leaf, bytes32 indexed owner, address indexed attester, uint64 generation, uint64 issuedAt, uint64 expiresAt);
    }

    #[sol(rpc, all_derives)]
    interface IFundToken {
        function mint(address to, uint256 amount) external;
        function burn(address from, uint256 amount) external;
        function approve(address spender, uint256 amount) external returns (bool);
        function transfer(address to, uint256 amount) external returns (bool);
        function balanceOf(address account) external view returns (uint256);
        function setAllowlisted(address holder, bool value) external;
        function reinvest(address[] calldata holders, uint256 rateWad) external;
        function forceTransfer(address from, address to, uint256 amount) external;

        event Transfer(address indexed from, address indexed to, uint256 value);

        error NotIssuer();
        error NotAllowlisted(address holder);
        error BalanceLimitExceeded(address holder);
        error AdminExempt(address holder);
    }

    /// The generated UltraHonk verifiers revert with one of these on a proof
    /// that does not verify, instead of returning false, so the pool's own
    /// `InvalidProof` is not reached. These are the optimized verifiers'
    /// selectors; `MODEXP_FAILED` is spelled as Barretenberg's `Errors.sol`
    /// spells it, which its selector depends on.
    #[sol(all_derives)]
    interface IHonkVerifier {
        error ConsistencyCheckFailed();
        error GeminiChallengeInSubgroup();
        error MODEXP_FAILED();
        error ProofLengthWrongWithLogN(uint256 logN, uint256 actualLength, uint256 expectedLength);
        error PublicInputsLengthWrong();
        error ShpleminiFailed();
        error SumcheckFailed();
        error ValueGeFieldOrder();
        error ValueGeGroupOrder();
        error ValueGeLimbMax();
    }
}

/// A fixed limit on every submission. Each one is simulated first, with this
/// same limit, which reports a rejection with the pool's reason and fails a
/// call that needs more gas before anything is sent; the limit saves a
/// second, redundant estimation.
const SUBMIT_GAS_LIMIT: u64 = 12_000_000;

/// EIP-7825's per-transaction gas cap.
const MAX_TRANSACTION_GAS: u64 = 1 << 24;

/// The margin over a gas estimate, in percent, for a cost that moves with the
/// tree between estimate and inclusion.
const GAS_MARGIN_PERCENT: u64 = 20;

// ========== Reading ==========

/// The pool's environment now: the deployment's constants, the register key
/// and generation floor in force, and the latest block's epoch.
pub async fn pool_env(
    provider: &DynProvider,
    d: &Deployment,
) -> Result<PoolEnv, ChainError> {
    let pool = IShieldedPool::new(d.pool, provider.clone());
    let registry = IAttestationRegistry::new(d.registry, provider.clone());
    let block = provider
        .get_block(alloy::eips::BlockId::latest())
        .await?
        .ok_or(ChainError::NoLatestBlock)?;
    let x = pool.registerKeyX().call().await?;
    let y = pool.registerKeyY().call().await?;
    Ok(PoolEnv {
        chain_id: d.chain_id,
        pool: to_address(d.pool),
        token: to_address(d.token),
        register_key: Point::new(fr_of_u256(x)?, fr_of_u256(y)?),
        claim_key_hash: fr_of_b256(pool.claimKeyHash().call().await?)?,
        min_accepted_generation: registry
            .minAcceptedGeneration()
            .call()
            .await?
            .to::<u64>(),
        epoch: block.header.timestamp / crate::EPOCH_SECONDS,
        timestamp: block.header.timestamp,
    })
}

/// Rebuilds the view from every event up to the latest block. The three log
/// queries are pinned to that block, so a withdrawal mined between them cannot
/// show up as a token transfer without its `Withdraw`.
pub async fn sync(
    provider: &DynProvider,
    d: &Deployment,
) -> Result<ChainView, ChainError> {
    let to_block = provider.get_block_number().await?;
    let filters = [
        Filter::new().address(d.pool),
        Filter::new()
            .address(d.token)
            .event_signature(IFundToken::Transfer::SIGNATURE_HASH)
            .topic1(d.pool.into_word()),
        Filter::new()
            .address(d.registry)
            .event_signature(IAttestationRegistry::AttestationAdded::SIGNATURE_HASH),
    ];
    let mut logs = Vec::new();
    for filter in filters {
        for log in provider
            .get_logs(&filter.from_block(0).to_block(to_block))
            .await?
        {
            logs.push(Logged {
                tx: log.transaction_hash.unwrap_or_default(),
                log: log.inner,
            });
        }
    }
    Ok(ChainView::from_logs(d, &logs)?)
}

pub async fn pool_totals(
    provider: &DynProvider,
    d: &Deployment,
) -> Result<PoolTotals, ChainError> {
    let pool = IShieldedPool::new(d.pool, provider.clone());
    let token = IFundToken::new(d.token, provider.clone());
    Ok(PoolTotals {
        units: pool.totalUnits().call().await?.to::<u128>(),
        balance: token.balanceOf(d.pool).call().await?,
        multiplier: pool.multiplier().call().await?,
    })
}

pub async fn pool_state(
    provider: &DynProvider,
    d: &Deployment,
) -> Result<(u128, u128, Fr), ChainError> {
    let pool = IShieldedPool::new(d.pool, provider.clone());
    let units = pool.totalUnits().call().await?;
    let m = pool.multiplier().call().await?;
    let root = pool.commitmentRoot().call().await?;
    Ok((units.to::<u128>(), m.to::<u128>(), fr_of_b256(root)?))
}

// ========== Submitting ==========

/// Waits for the receipt of a sent transaction. One that passed simulation
/// but reverted when mined, because the state changed in between, is reported
/// with its hash.
async fn confirm(
    pending: alloy::providers::PendingTransactionBuilder<alloy::network::Ethereum>,
) -> Result<TransactionReceipt, ChainError> {
    let receipt = pending.get_receipt().await?;
    if !receipt.status() {
        return Err(ChainError::RevertedOnChain(receipt.transaction_hash));
    }
    Ok(receipt)
}

/// The prover port's contract: a proof's public inputs are the witness's.
/// A mismatch is a bug in the prover adapter, not a runtime condition.
fn checked_public_inputs(proof: &CircuitProof, expected: &[Bytes32]) {
    assert!(
        proof.public_inputs.len() >= expected.len()
            && proof.public_inputs[..expected.len()] == *expected,
        "the proof's public inputs disagree with the witness"
    );
}

fn feed_r(p: &Point) -> [U256; 2] {
    [u256(p.x), u256(p.y)]
}

fn u256_array<const N: usize>(fields: &[Fr; N]) -> [U256; N] {
    fields.map(u256)
}

/// A proved operation as a relayer receives it: the pool call's parameters,
/// which go on-chain anyway. The owner proves and builds it; the witness, with
/// `nk`, the plan signature, the openings, the Merkle paths and the feed
/// secret, never leaves the owner's side (SPEC, Participants and Roles,
/// Relayer). A deposit must be sent by its funding address, which the pool
/// fills in as a public input.
#[derive(Debug, Clone)]
pub enum Submission {
    Deposit(Box<IShieldedPool::DepositParams>),
    Transfer(Box<IShieldedPool::TransferParams>),
    Withdraw(Box<IShieldedPool::WithdrawParams>),
}

impl Submission {
    pub fn deposit(w: &DepositWitness, proof: &CircuitProof, payload: &[u8]) -> Self {
        checked_public_inputs(proof, &w.public_inputs());
        Self::Deposit(Box::new(IShieldedPool::DepositParams {
            proof: AlloyBytes::from(proof.proof.clone()),
            commitment: b256(w.commitment),
            units: w.units,
            attestationRoot: b256(w.attestation_root),
            epoch: U256::from(w.epoch),
            feedR: feed_r(&w.feed_r),
            feedCt: u256_array(&w.feed_ct),
            recipientPayload: AlloyBytes::from(payload.to_vec()),
        }))
    }

    pub fn transfer(w: &TransferWitness, proof: &CircuitProof, payload: &[u8]) -> Self {
        checked_public_inputs(proof, &w.public_inputs());
        Self::Transfer(Box::new(IShieldedPool::TransferParams {
            proof: AlloyBytes::from(proof.proof.clone()),
            nullifier0: b256(w.nullifiers[0]),
            nullifier1: b256(w.nullifiers[1]),
            commitmentOut0: b256(w.commitments_out[0]),
            commitmentOut1: b256(w.commitments_out[1]),
            commitmentRoot: b256(w.commitment_root),
            attestationRoot: b256(w.attestation_root),
            epoch: U256::from(w.epoch),
            feedR: feed_r(&w.feed_r),
            feedCt: u256_array(&w.feed_ct),
            recipientPayload: AlloyBytes::from(payload.to_vec()),
        }))
    }

    pub fn withdraw(w: &WithdrawWitness, proof: &CircuitProof) -> Self {
        checked_public_inputs(proof, &w.public_inputs());
        Self::Withdraw(Box::new(IShieldedPool::WithdrawParams {
            proof: AlloyBytes::from(proof.proof.clone()),
            nullifier: b256(w.nullifier),
            units: w.units,
            recipient: to_alloy(w.recipient),
            commitmentRoot: b256(w.commitment_root),
            attestationRoot: b256(w.attestation_root),
            epoch: U256::from(w.epoch),
        }))
    }
}

/// Simulates the submission, then sends it, both through `provider`. A claim
/// SHOULD go through the agent's own node or a private channel to a builder
/// (SPEC, Claims): a simulation on a public RPC would show the claim's
/// nullifier before it is sent. The PoC sends claims like any transfer.
pub async fn submit(
    provider: &DynProvider,
    d: &Deployment,
    submission: &Submission,
) -> Result<TransactionReceipt, ChainError> {
    let pool = IShieldedPool::new(d.pool, provider.clone());
    match submission {
        Submission::Deposit(params) => {
            let call = pool.deposit(params.as_ref().clone());
            let call = call.gas(SUBMIT_GAS_LIMIT);
            call.call().await?;
            confirm(call.send().await?).await
        }
        Submission::Transfer(params) => {
            let call = pool.transfer(params.as_ref().clone());
            let call = call.gas(SUBMIT_GAS_LIMIT);
            call.call().await?;
            confirm(call.send().await?).await
        }
        Submission::Withdraw(params) => {
            let call = pool.withdraw(params.as_ref().clone());
            let call = call.gas(SUBMIT_GAS_LIMIT);
            call.call().await?;
            confirm(call.send().await?).await
        }
    }
}

/// Sends an attestation batch, one transaction per part. Returns each part's
/// receipt; none for an empty batch.
pub async fn add_attestations(
    provider: &DynProvider,
    d: &Deployment,
    batch: &AttestationBatch,
) -> Result<Vec<TransactionReceipt>, ChainError> {
    let registry = IAttestationRegistry::new(d.registry, provider.clone());
    let mut receipts = Vec::new();
    for part in batch.parts() {
        let part: Vec<B256> = part.iter().map(|o| b256(*o)).collect();
        let call = registry.addAttestations(part, batch.expires_at(), batch.generation());
        // A part's cost varies too much for `SUBMIT_GAS_LIMIT`: estimate it,
        // with a margin, within the per-transaction cap.
        let gas = (call.estimate_gas().await? * (100 + GAS_MARGIN_PERCENT) / 100)
            .min(MAX_TRANSACTION_GAS);
        let call = call.gas(gas);
        call.call().await?;
        receipts.push(confirm(call.send().await?).await?);
    }
    Ok(receipts)
}

/// The daily checkpoint, with `U` as the agent's snapshot counted it: the pool
/// refuses it (`UnitsChanged`) if a deposit or withdrawal landed in between.
/// `epoch` is the one the register hash is salted for, which the pool requires
/// to be the current one (`WrongEpoch`).
pub async fn checkpoint(
    provider: &DynProvider,
    d: &Deployment,
    epoch: u64,
    register_hash: B256,
    units: u128,
) -> Result<TransactionReceipt, ChainError> {
    let pool = IShieldedPool::new(d.pool, provider.clone());
    let call = pool.checkpoint(U256::from(epoch), register_hash, U256::from(units));
    let call = call.gas(SUBMIT_GAS_LIMIT);
    call.call().await?;
    confirm(call.send().await?).await
}

pub async fn set_register_key(
    provider: &DynProvider,
    d: &Deployment,
    key: &Point,
    version: u64,
) -> Result<TransactionReceipt, ChainError> {
    let pool = IShieldedPool::new(d.pool, provider.clone());
    let call = pool.setRegisterKey(u256(key.x), u256(key.y), version);
    let call = call.gas(SUBMIT_GAS_LIMIT);
    call.call().await?;
    confirm(call.send().await?).await
}

/// Governance lifts a halt (timelocked in production; the PoC's timelock
/// controller is an account).
pub async fn clear_halt(
    provider: &DynProvider,
    d: &Deployment,
) -> Result<TransactionReceipt, ChainError> {
    let pool = IShieldedPool::new(d.pool, provider.clone());
    let call = pool.clearHalt();
    let call = call.gas(SUBMIT_GAS_LIMIT);
    call.call().await?;
    confirm(call.send().await?).await
}

pub async fn halted(provider: &DynProvider, d: &Deployment) -> Result<bool, ChainError> {
    Ok(IShieldedPool::new(d.pool, provider.clone())
        .halted()
        .call()
        .await?)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use alloy::primitives::Address as AlloyAddress;

    use alloy::{
        primitives::{
            Log as PrimitiveLog,
            LogData,
        },
        providers::ProviderBuilder,
        rpc::types::Log,
        transports::mock::Asserter,
    };

    use super::*;

    fn deployment() -> Deployment {
        Deployment {
            pool: AlloyAddress::repeat_byte(0x11),
            registry: AlloyAddress::repeat_byte(0x22),
            token: AlloyAddress::repeat_byte(0x33),
            chain_id: 31337,
        }
    }

    fn rpc_log(address: AlloyAddress, data: LogData, tx: B256, index: u64) -> Log {
        Log {
            inner: PrimitiveLog { address, data },
            block_hash: Some(B256::repeat_byte(1)),
            block_number: Some(1),
            block_timestamp: None,
            transaction_hash: Some(tx),
            transaction_index: Some(0),
            log_index: Some(index),
            removed: false,
        }
    }

    /// A node that answers `sync`'s four requests in order: the latest block
    /// number, then the pool's, the token's and the registry's logs.
    async fn sync_against(
        pool: Vec<Log>,
        token: Vec<Log>,
        registry: Vec<Log>,
    ) -> ChainView {
        let asserter = Asserter::new();
        asserter.push_success(&"0x10");
        asserter.push_success(&pool);
        asserter.push_success(&token);
        asserter.push_success(&registry);
        let provider = ProviderBuilder::new()
            .connect_mocked_client(asserter)
            .erased();
        sync(&provider, &deployment()).await.expect("sync")
    }

    fn withdraw(recipient: AlloyAddress, shares: u64) -> LogData {
        IShieldedPool::Withdraw {
            nullifier: B256::repeat_byte(7),
            recipient,
            units: shares,
            shares: U256::from(shares),
        }
        .encode_log_data()
    }

    fn transfer_out(to: AlloyAddress, value: u64) -> LogData {
        IFundToken::Transfer {
            from: deployment().pool,
            to,
            value: U256::from(value),
        }
        .encode_log_data()
    }

    /// A withdrawal no longer explains every other transfer out of the pool in
    /// its transaction. Each `Withdraw` pays exactly one transfer, with its
    /// recipient and amount.
    #[tokio::test]
    async fn a_withdrawal_explains_only_its_own_transfer() {
        let d = deployment();
        let (alice, issuer) = (
            AlloyAddress::repeat_byte(0x44),
            AlloyAddress::repeat_byte(0x55),
        );
        let tx = B256::repeat_byte(0xaa);
        let view = sync_against(
            vec![rpc_log(d.pool, withdraw(alice, 100), tx, 0)],
            vec![
                rpc_log(d.token, transfer_out(alice, 100), tx, 1),
                rpc_log(d.token, transfer_out(issuer, 5), tx, 2),
                // The same recipient and amount again: one withdrawal pays one.
                rpc_log(d.token, transfer_out(alice, 100), tx, 3),
                // A transfer in another transaction than its withdrawal.
                rpc_log(
                    d.token,
                    transfer_out(alice, 100),
                    B256::repeat_byte(0xbb),
                    0,
                ),
            ],
            vec![],
        )
        .await;
        let explained: Vec<bool> =
            view.outflows.iter().map(|o| o.by_withdrawal).collect();
        assert_eq!(explained, [true, false, false, false]);
    }

    /// An attestation of an owner value outside the field does not stop the
    /// sync. Its leaf stays in the tree, which must match the registry's, and
    /// it is reported.
    #[tokio::test]
    async fn an_unreadable_attestation_is_reported_not_fatal() {
        let d = deployment();
        let attestation = |owner: B256, leaf: u8| {
            IAttestationRegistry::AttestationAdded {
                leaf: B256::repeat_byte(leaf),
                owner,
                attester: AlloyAddress::repeat_byte(9),
                generation: 0,
                issuedAt: 1,
                expiresAt: 2,
            }
            .encode_log_data()
        };
        let tx = B256::repeat_byte(0xcc);
        let view = sync_against(
            vec![],
            vec![],
            vec![
                rpc_log(d.registry, attestation(B256::repeat_byte(0xff), 1), tx, 0),
                rpc_log(d.registry, attestation(B256::with_last_byte(5), 2), tx, 1),
            ],
        )
        .await;
        assert_eq!(view.attestations.len(), 2);
        assert_eq!(view.unreadable_attestations, [B256::repeat_byte(1)]);
        assert_eq!(view.attestation_records.len(), 1);
        assert_eq!(view.attestation_records[0].leaf_index, 1);
    }

    /// The binding decodes exactly the errors each generated verifier can
    /// revert with. The verifiers revert from assembly with selector
    /// constants and declare no Solidity errors, so a Barretenberg upgrade
    /// that renames, adds or drops one shows only in those constants, which
    /// this test compares with the binding.
    #[test]
    fn verifier_error_binding_matches_the_generated_verifiers() {
        let ours: HashSet<[u8; 4]> = IHonkVerifier::IHonkVerifierErrors::SELECTORS
            .iter()
            .copied()
            .collect();
        for circuit in ["Deposit", "Transfer", "Withdraw"] {
            let path = format!(
                "{}/contracts/src/verifiers/{circuit}Verifier.sol",
                env!("CARGO_MANIFEST_DIR")
            );
            let source = std::fs::read_to_string(&path).expect("read the verifier");
            let theirs: HashSet<[u8; 4]> = source
                .lines()
                .filter_map(|line| {
                    let (name, value) = line
                        .trim()
                        .strip_prefix("bytes4 internal constant ")?
                        .split_once(" = 0x")?;
                    name.ends_with("_SELECTOR")
                        .then_some(value.strip_suffix(';')?)
                })
                .map(|hex| {
                    let bytes = alloy::hex::decode(hex).expect("a hex selector");
                    bytes.try_into().expect("four bytes")
                })
                .collect();
            assert!(!theirs.is_empty(), "no selector constants in {path}");
            assert_eq!(ours, theirs, "{circuit}Verifier's errors");
        }
    }
}
