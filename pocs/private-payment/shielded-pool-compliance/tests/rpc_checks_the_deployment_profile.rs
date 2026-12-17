//! `EthereumRpc::new` reads the pool's `DEPLOYMENT_PROFILE`, and refuses a client
//! profile that is not the pool's and a code this build does not know.

mod common;

use std::borrow::Cow;

use alloy::{
    primitives::{
        Address as AlloyAddress,
        Bytes,
    },
    providers::Provider,
};
use common::*;
use shielded_pool_compliance::{
    adapters::ethereum_rpc::EthereumRpc,
    error::ChainError,
    profile::{
        Profile,
        UnknownDeploymentProfile,
    },
};

/// Runtime code that returns the word 3 for any call: `PUSH1 3 PUSH1 0 MSTORE
/// PUSH1 32 PUSH1 0 RETURN`.
const RETURNS_THREE: [u8; 10] =
    [0x60, 0x03, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rpc_refuses_another_profile_and_an_unknown_code() {
    let stage = Stage::open(base_epoch()).await;
    let provider = stage.harness.provider(DEPLOYER);
    let ours = stage.profile();
    let other = match ours == Profile::ULTRAHONK_POSEIDON_V1 {
        true => Profile::BINIUS64_KECCAK_V1,
        false => Profile::ULTRAHONK_POSEIDON_V1,
    };

    let refused = EthereumRpc::new(provider.clone(), stage.deployment.pool, other)
        .await
        .err()
        .expect("a client on another profile");
    assert!(
        matches!(
            refused,
            ChainError::WrongDeploymentProfile(deployed) if deployed.profile() == ours
        ),
        "{refused:?}"
    );

    let unknown = AlloyAddress::repeat_byte(0x77);
    let _: serde_json::Value = provider
        .raw_request(
            Cow::Borrowed("anvil_setCode"),
            (unknown, Bytes::from(RETURNS_THREE.to_vec())),
        )
        .await
        .expect("anvil_setCode");
    let refused = EthereumRpc::new(provider, unknown, ours)
        .await
        .err()
        .expect("a pool that names code 3");
    assert!(
        matches!(
            refused,
            ChainError::UnknownDeploymentProfile(UnknownDeploymentProfile(3))
        ),
        "{refused:?}"
    );
}
