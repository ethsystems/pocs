//! A build's epoch, registry and policy reads go through `ChainReader::snapshot`, which
//! `EthereumRpc` pins to one block, and its attestation read is pinned to the same
//! block. Every pinned value moves on after that block, so a read that leaks to the
//! head fails here.

mod common;

use std::borrow::Cow;

use alloy::{
    eips::BlockId,
    primitives::{
        B256,
        U256,
    },
    providers::Provider,
    sol,
};
use common::*;
use shielded_pool_compliance::{
    error::ChainError,
    ports::{
        chain::ChainReader,
        registry::AttestationSource,
    },
    types::Bytes32,
};

sol! {
    #[sol(rpc)]
    interface IRegistryGovernance {
        function lowerRevocation(address attester, uint64 newRevokedAtEpoch) external;
        function raiseMinAcceptedGeneration(uint64 newValue, uint256 activationEpoch) external;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_reads_every_value_at_one_block() {
    let stage = Stage::open(base_epoch()).await;
    let rpc = &stage.ctx.rpc;
    let provider = stage.harness.provider(DEPLOYER);
    let wallet = TestWallet::new(&stage.ctx);
    enroll(&stage, &[&wallet]).await;

    let block = provider.get_block_number().await.expect("block number");
    let at_block = rpc.snapshot_at(block).await.expect("snapshot at block");
    assert_eq!(rpc.snapshot().await.expect("snapshot"), at_block);
    let record_at_block = rpc
        .current_attestation(wallet.owner, at_block.block)
        .await
        .expect("attestation at block")
        .expect("the cohort covers the wallet");

    // After `block`: a second cohort (attestation root), a policy queued and a
    // generation floor raised for an epoch three ahead (effective policy, minimum
    // generation, epoch), then the attester's revocation lowered (revocation root).
    enroll(&stage, &[&wallet]).await;
    let activation = base_epoch() + 3;
    let pool = IShieldedPool::new(stage.deployment.pool, &provider);
    pool.setPolicy(
        stage.deployment.composite_verifier,
        B256::with_last_byte(7),
        U256::from(activation),
        String::new(),
        B256::ZERO,
    )
    .send()
    .await
    .expect("setPolicy send")
    .get_receipt()
    .await
    .expect("setPolicy receipt");
    let governance = IRegistryGovernance::new(stage.deployment.registry, &provider);
    let next_generation = at_block.registry.min_accepted_generation + 1;
    governance
        .raiseMinAcceptedGeneration(next_generation, U256::from(activation))
        .send()
        .await
        .expect("raiseMinAcceptedGeneration send")
        .get_receipt()
        .await
        .expect("raiseMinAcceptedGeneration receipt");
    stage.harness.warp_to_epoch(activation).await;
    governance
        .lowerRevocation(stage.harness.deployer(), activation + 10)
        .send()
        .await
        .expect("lowerRevocation send")
        .get_receipt()
        .await
        .expect("lowerRevocation receipt");

    let head = rpc.snapshot().await.expect("snapshot at the head");
    assert_ne!(head.block, at_block.block);
    assert_ne!(head.epoch, at_block.epoch);
    assert_ne!(
        head.registry.attestation_root,
        at_block.registry.attestation_root
    );
    assert_ne!(
        head.registry.attester_revocation_root,
        at_block.registry.attester_revocation_root
    );
    assert_ne!(
        head.registry.min_accepted_generation,
        at_block.registry.min_accepted_generation
    );
    assert_ne!(head.policy, at_block.policy);
    assert_eq!(
        rpc.snapshot_at(block).await.expect("snapshot at block"),
        at_block,
        "a read at `block` saw state mined after it"
    );

    let record_at_head = rpc
        .current_attestation(wallet.owner, None)
        .await
        .expect("attestation at the head")
        .expect("the second cohort covers the wallet");
    assert_ne!(record_at_head.leaf_index, record_at_block.leaf_index);
    assert_ne!(record_at_head.revoked_at, record_at_block.revoked_at);
    assert_eq!(
        rpc.current_attestation(wallet.owner, at_block.block)
            .await
            .expect("attestation at block"),
        Some(record_at_block),
        "an attestation read at `block` saw registry events mined after it"
    );
}

/// A reorg that replaces the pinned block fails the attestation read pinned to it,
/// rather than answering from the block that replaced it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attestation_read_pinned_to_a_reorged_block_fails() {
    let stage = Stage::open(base_epoch()).await;
    let rpc = &stage.ctx.rpc;
    let provider = stage.harness.provider(DEPLOYER);
    let wallet = TestWallet::new(&stage.ctx);
    enroll(&stage, &[&wallet]).await;

    let snapshot: U256 = provider
        .raw_request(Cow::Borrowed("evm_snapshot"), ())
        .await
        .expect("evm_snapshot");
    let _: serde_json::Value = provider
        .raw_request(Cow::Borrowed("evm_mine"), ())
        .await
        .expect("evm_mine");
    let pin = rpc.snapshot().await.expect("snapshot").block;
    let pinned = pin.expect("a pinned block");
    rpc.current_attestation(wallet.owner, pin)
        .await
        .expect("the read succeeds before the reorg");

    // Replace the pinned block with one mined at another timestamp, so its hash
    // differs.
    let reverted: bool = provider
        .raw_request(Cow::Borrowed("evm_revert"), (snapshot,))
        .await
        .expect("evm_revert");
    assert!(reverted);
    let head = provider
        .get_block(BlockId::latest())
        .await
        .expect("get latest block")
        .expect("latest block exists");
    let _: serde_json::Value = provider
        .raw_request(
            Cow::Borrowed("evm_setNextBlockTimestamp"),
            (head.header.timestamp + 100,),
        )
        .await
        .expect("evm_setNextBlockTimestamp");
    let _: serde_json::Value = provider
        .raw_request(Cow::Borrowed("evm_mine"), ())
        .await
        .expect("evm_mine");
    let replaced = provider
        .get_block(pinned.number.into())
        .await
        .expect("get block")
        .expect("the replacing block exists");
    assert_ne!(Bytes32::from(replaced.header.hash.0), pinned.hash);

    let err = rpc
        .current_attestation(wallet.owner, pin)
        .await
        .expect_err("the pinned block was reorged away");
    assert!(
        matches!(err, ChainError::Reorged { block } if block == pinned.number),
        "{err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_after_the_registry_is_replaced_fails() {
    let stage = Stage::open(base_epoch()).await;
    let provider = stage.harness.provider(DEPLOYER);
    let before = provider.get_block_number().await.expect("block number");
    // The copy keeps the registry's immutables, which `setAttestationRegistry` checks.
    let next = alloy::primitives::Address::repeat_byte(0x42);
    let code = provider
        .get_code_at(stage.deployment.registry)
        .await
        .expect("code");
    let _: serde_json::Value = provider
        .raw_request(Cow::Borrowed("anvil_setCode"), (next, code))
        .await
        .expect("anvil_setCode");
    let pool = IShieldedPool::new(stage.deployment.pool, &provider);
    let pending = pool
        .setAttestationRegistry(next)
        .send()
        .await
        .expect("send");
    pending.get_receipt().await.expect("receipt");

    let err = stage
        .ctx
        .rpc
        .snapshot()
        .await
        .expect_err("the registry moved");
    assert!(matches!(err, ChainError::RegistryReplaced), "{err:?}");
    stage
        .ctx
        .rpc
        .snapshot_at(before)
        .await
        .expect("the old registry at `before`");
}
