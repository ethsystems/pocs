//! Governance swaps the compliance policy for a stricter one. A 15,000
//! payment that landed under v1 is refused after activation: a proof built under v1
//! fails `WrongPolicySourceHash`, a wallet on v2 refuses to build it at v2's rule, and
//! the v2 circuit cannot prove it at all. A payment under the new limit still lands.
//!
//! v2 is `circuits/upgrade/policy.nr`. With real proofs, the run builds its circuits and
//! verifiers in a copy of the workspace under `CARGO_TARGET_TMPDIR`, so nothing generated
//! is committed. On the mock prover, the deployed mock verifiers stand in for v2's.
#![cfg(feature = "bb-prover")]

mod common;

use std::{
    path::{
        Path,
        PathBuf,
    },
    process::Command,
};

use alloy::primitives::Address as AlloyAddress;
use common::{
    proof_backend::{
        prover,
        tool_path,
        use_mock_proofs,
    },
    *,
};
use shielded_pool_compliance::{
    adapters::bb_prover::BbProver,
    error::PolicyError,
    policy::{
        PolicyVersion,
        commit::state_tag,
        reference::ReferencePolicy,
        source_hash::policy_source_hash,
        tag_file::render,
    },
    ports::{
        chain::ChainReader,
        prover::{
            ProofSystem,
            Prover,
        },
    },
    types::Bytes32,
    wallet,
};
use shielded_pool_compliance_core::{
    run::{
        MoveError,
        Prepared,
        Upgrade,
    },
    scenario::{
        COMPLIANCE_UPGRADE_REFUSES_OLD_TRANSFER as SCENARIO,
        MUSDC,
        Move,
    },
};

/// The v2 build is this crate's Noir circuits, whose policy tag file is Poseidon.
const SCHEME: shielded_pool_compliance::hash::HashScheme =
    shielded_pool_compliance_core::scenario::PROFILE.hash;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_upgrade_refuses_a_payment_the_old_policy_let_through() {
    let v2 = match use_mock_proofs() {
        true => None,
        false => Some(
            tokio::task::spawn_blocking(build_v2)
                .await
                .expect("the v2 build does not panic"),
        ),
    };

    let stage = Stage::open(base_epoch()).await;
    let mut run = stage.setup(&SCENARIO).await;
    let (verifier, source_hash) = match &v2 {
        Some(v2) => (deploy_v2_verifiers(&stage, &v2.root), v2.source_hash),
        None => (
            stage.deployment.composite_verifier,
            policy_source_hash(
                SCHEME,
                &project_root().join(PolicyVersion::V2.source_path()),
            )
            .expect("hash v2"),
        ),
    };
    run.upgrade(Upgrade {
        verifier,
        source_hash,
        version: PolicyVersion::V2,
    });

    // Under v1 the large payment lands. After activation a wallet still on v1 proves
    // it again and the pool refuses it, and a payment under the new limit lands.
    let mut upgraded = false;
    for step in SCENARIO.moves {
        let prover: &dyn Prover = match step {
            Move::StaleTransfer { .. } => prover(stage.profile()),
            _ if upgraded => match &v2 {
                Some(v2) => &v2.prover,
                None => prover(stage.profile()),
            },
            _ => prover(stage.profile()),
        };
        stage.step(&mut run, step, prover).await;
        upgraded |= matches!(step, Move::SetPolicy { .. });
    }
    assert_eq!(
        stage
            .ctx
            .rpc
            .effective_policy()
            .await
            .expect("effectivePolicy")
            .policy_source_hash,
        source_hash
    );

    // A wallet on v2 refuses to build the large payment: v2's rule blocks it before
    // any proof exists.
    let large = Move::Transfer {
        actor: "alice",
        to: "bob",
        amount: 15_000 * MUSDC,
    };
    let Err(refused) = run.prepare(&large) else {
        panic!("the wallet must refuse the payment");
    };
    assert!(
        matches!(
            refused,
            MoveError::Wallet(wallet::Error::PolicyBlocked(PolicyError::Blocked))
        ),
        "v2 refuses for another reason: {refused:?}"
    );

    // The v2 circuit enforces the rule on its own. A wallet that holds v2 under v1's
    // rules builds the payment, and v2 cannot prove it. The mock prover evaluates no
    // policy, so this check needs real proofs.
    if let Some(v2) = &v2 {
        run.upgrade(Upgrade {
            verifier,
            source_hash,
            version: PolicyVersion::V1,
        });
        let Prepared::Prove(request) = run
            .prepare(&large)
            .expect("v1's rules let the payment through")
        else {
            panic!("a transfer proves");
        };
        let refused = v2
            .prover
            .prove(request)
            .expect_err("v2 must refuse to prove");
        assert!(
            format!("{refused:?}").contains("single transaction over the threshold"),
            "v2 fails for another reason: {refused:?}"
        );
    }

    finish(run);
}

struct PolicyV2 {
    root: PathBuf,
    source_hash: Bytes32,
    prover: BbProver,
}

/// Copies `circuits/` with v2 swapped in for `lib/src/policy.nr`, regenerates its tag
/// file, compiles it, and writes the three gated verifiers plus `CompositeVerifier`
/// into a forge project beside it.
fn build_v2() -> PolicyV2 {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("policy-v2");
    let _ = std::fs::remove_dir_all(&root);
    let circuits = root.join("circuits");
    copy_dir(&project_root().join("circuits"), &circuits);

    let policy = root.join(PolicyVersion::V1.source_path());
    std::fs::copy(root.join(PolicyVersion::V2.source_path()), &policy)
        .expect("swap in v2");
    let hash = policy_source_hash(SCHEME, &policy).expect("hash v2");
    let tag = state_tag::<ReferencePolicy>(SCHEME, hash).expect("canonical v2 hash");
    std::fs::write(circuits.join("lib/src/policy_tag.nr"), render(hash, tag))
        .expect("write v2 policy_tag.nr");

    let nargo = tool_path("NARGO_PATH", ".nargo/bin/nargo");
    run(Command::new(&nargo)
        .args(["compile", "--workspace"])
        .current_dir(&circuits));

    let src = root.join("src");
    std::fs::create_dir_all(src.join("interfaces")).expect("mkdir src");
    for circuit in ["deposit", "transfer", "withdraw"] {
        let vk = root.join("vk").join(circuit);
        let artifact = circuits.join(format!("target/spc_{circuit}.json"));
        run(Command::new("bb")
            .args(["write_vk", "-t", "evm", "-b"])
            .arg(&artifact)
            .arg("-o")
            .arg(&vk));
        run(Command::new("bb")
            .args(["write_solidity_verifier", "-t", "evm", "--optimized", "-k"])
            .arg(vk.join("vk"))
            .arg("-o")
            .arg(src.join(format!("{circuit}.sol"))));
    }
    let contracts = project_root().join("contracts/src");
    for file in [
        "CompositeVerifier.sol",
        "DeploymentProfile.sol",
        "interfaces/IVerifier.sol",
        "interfaces/IUltraVerifier.sol",
    ] {
        std::fs::copy(contracts.join(file), src.join(file)).expect("copy contract");
    }
    std::fs::write(
        root.join("foundry.toml"),
        "[profile.default]\nsrc = \"src\"\nout = \"out\"\noptimizer = true\noptimizer_runs = 100\n",
    )
    .expect("write foundry.toml");
    run(Command::new("forge").arg("build").current_dir(&root));

    let prover = BbProver::new(nargo, root.clone()).expect("start the v2 backend");
    PolicyV2 {
        root,
        source_hash: hash,
        prover,
    }
}

/// Deploys v2's three verifiers and the `CompositeVerifier` that `setPolicy` takes.
fn deploy_v2_verifiers(stage: &Stage, root: &Path) -> AlloyAddress {
    let create = |contract: &str, args: &[String]| -> AlloyAddress {
        let mut command = Command::new("forge");
        command
            .args(["create", "--broadcast", contract, "--rpc-url"])
            .arg(&stage.harness.endpoint)
            .arg("--private-key")
            .arg(&stage.harness.deployer_pk)
            .current_dir(root);
        if !args.is_empty() {
            command.arg("--constructor-args").args(args);
        }
        let stdout = run(&mut command);
        stdout
            .lines()
            .find_map(|line| line.trim().strip_prefix("Deployed to:"))
            .and_then(|rest| rest.trim().parse().ok())
            .unwrap_or_else(|| panic!("no `Deployed to:` line for {contract}:\n{stdout}"))
    };
    let mut args: Vec<String> = ["deposit", "transfer", "withdraw"]
        .iter()
        .map(|circuit| {
            create(&format!("src/{circuit}.sol:HonkVerifier"), &[]).to_string()
        })
        .collect();
    // `setPolicy` refuses a composite whose `PROOF_SYSTEM` is not the pool's.
    args.push((ProofSystem::UltraHonkV1 as u8).to_string());
    create("src/CompositeVerifier.sol:CompositeVerifier", &args)
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for entry in std::fs::read_dir(from).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if entry.file_name() == "target" {
            continue;
        }
        if path.is_dir() {
            copy_dir(&path, &to.join(entry.file_name()));
        } else {
            std::fs::copy(&path, to.join(entry.file_name())).expect("copy");
        }
    }
}

#[track_caller]
fn run(command: &mut Command) -> String {
    let output = command.output().expect("spawn");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{command:?} failed\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}
