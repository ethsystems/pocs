//! Integration test for the Resilient Private Identity PoC.
//!
//! This test demonstrates the full enrollment and verification flow:
//! 1. Deploy contracts via `forge script`
//! 2. Enroll a user (Alice) via the IdentityClient
//! 3. Submit enrollment on-chain
//! 4. Generate a membership proof
//! 5. Verify the membership proof on-chain
//!
//! ## Prerequisites
//!
//! - `anvil` (Foundry's local Ethereum node)
//! - `forge` (Foundry's build tool)
//! - `nargo` (Noir compiler) -- only if running with real proofs
//! - `bb` (Barretenberg CLI) -- only if running with real proofs
//!
//! ## Running
//!
//! ```bash
//! cargo test --test integration -- --nocapture
//! ```

use std::{
    path::{
        Path,
        PathBuf,
    },
    process::Command,
    time::Duration,
};

use alloy::{
    network::{
        EthereumWallet,
        TransactionBuilder,
    },
    node_bindings::{
        Anvil,
        AnvilInstance,
    },
    primitives::{
        Address,
        Bytes,
        U256,
    },
    providers::{
        DynProvider,
        Provider,
        ProviderBuilder,
    },
    rpc::types::TransactionRequest,
    signers::local::PrivateKeySigner,
    sol,
};
use ark_bn254::Fr;
use ark_ff::{
    BigInteger,
    PrimeField,
};

use resilient_private_identity::{
    adapters::{
        bb_prover::BBProver,
        lean_imt_merkle::LeanImtMerkleStore,
        mock_mpc::MockMpcNetwork,
        mock_proof::MockProofBackend,
    },
    client::IdentityClient,
    ports::{
        mpc::MpcNetwork,
        proof::LinkProofVerifier,
    },
    poseidon::hash_external_nullifier,
    types::Predicate,
};
use resilient_private_identity_core::{
    circuit::Witness,
    run::{
        Call,
        Deployment,
        Prepared,
        Receipt,
        Run,
    },
    scenario::{
        GENESIS_TIMESTAMP,
        Move,
        Scenario,
    },
    trace::no_notes,
};
use trace_recorder::{
    Header,
    Recorder,
    Step,
};

// Contract interfaces via alloy::sol!

sol! {
    #[sol(rpc)]
    interface IIdentityTree {
        function insertLeaf(uint256 leaf, uint256 enrollmentNullifier) external;
        function isRecentRoot(uint256 root) external view returns (bool);
        function addAuthorized(address addr) external;
        function governance() external view returns (address);
        function recentRoots(uint256 index) external view returns (uint256);
        function rootIndex() external view returns (uint256);

        event LeafInserted(uint256 indexed index, uint256 leaf, uint256 enrollmentNullifier, uint256 newRoot);
        event LeafRemoved(uint256 leaf, uint256 newRoot);

        error DuplicateEnrollmentNullifier();
    }

    #[sol(rpc)]
    interface IEnrollment {
        function enroll(
            uint256 leaf,
            uint256 enrollmentNullifier,
            uint256 gIdX,
            uint256 gIdY,
            bytes calldata proof
        ) external payable;

        function unstake(uint256 leaf, uint256[] calldata siblingNodes) external;
        function proposeMPCPublicKey(uint256 x, uint256 y) external;
        function finalizeMPCPublicKey() external;
        function vetoPendingKey() external;

        function mpcPublicKey() external view returns (uint256 x, uint256 y);
        function stakeAmount() external view returns (uint256);

        event Enrolled(uint256 indexed leaf, uint256 enrollmentNullifier);
        event Unstaked(uint256 indexed leaf, address staker, uint256 amount);
        event MPCKeyProposed(uint256 x, uint256 y, uint256 activationBlock);
        event MPCKeyFinalized(uint256 x, uint256 y);
        event PendingKeyVetoed();

        error NotStaker();
        error TimelockNotExpired();
    }

    #[sol(rpc)]
    interface IIdentityVerifier {
        function verifyProof(
            bytes calldata proof,
            uint256 root,
            uint256 nullifier,
            uint256 externalNullifier,
            uint256 version,
            uint256 predicateType,
            uint256 predicateAttrIndex,
            uint256 predicateValue,
            uint256 predicateResult
        ) external;

        function usedNullifiers(uint256 nullifier) external view returns (bool);

        event ProofVerified(
            uint256 indexed nullifier,
            uint256 root,
            uint256 externalNullifier,
            uint256 version,
            uint256 predicateType,
            uint256 predicateAttrIndex,
            uint256 predicateValue,
            uint256 predicateResult
        );

        error NullifierUsed();
    }
}

// Helpers

/// Convert an Fr field element to a U256 for on-chain submission.
fn fr_to_u256(f: Fr) -> U256 {
    let bigint = f.into_bigint();
    let le_bytes = bigint.to_bytes_le();
    U256::from_le_slice(&le_bytes)
}

/// Convert a BN254 base field Fq coordinate to U256.
fn fq_to_u256(fq: ark_bn254::Fq) -> U256 {
    let bigint = fq.into_bigint();
    let le_bytes = bigint.to_bytes_le();
    U256::from_le_slice(&le_bytes)
}

enum VerifierVariant {
    Mock,
    Real,
}

/// Deploy contracts using `forge script` with Deploy.s.sol.
///
/// Returns (identity_tree_address, enrollment_address, identity_verifier_address).
fn deploy_contracts(
    anvil_endpoint: &str,
    deployer_private_key: &str,
    mpc_key_x: &U256,
    mpc_key_y: &U256,
    guardian: Address,
    verifiers: VerifierVariant,
) -> (Address, Address, Address) {
    let project_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let deployer_address = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

    // Every test deploys to chain id 31337, and concurrent `forge script` runs share
    // its broadcast recovery file and `deployments.toml`, so deploys take turns.
    static DEPLOY: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = DEPLOY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let use_mock = match verifiers {
        VerifierVariant::Mock => "true",
        VerifierVariant::Real => "false",
    };

    // Save deployments.toml before forge script (Config writes back to it)
    let deployments_path = project_root.join("deployments.toml");
    let original_deployments = std::fs::read_to_string(&deployments_path)
        .expect("Failed to read deployments.toml");

    let output = Command::new("forge")
        .args([
            "script",
            "contracts/script/Deploy.s.sol:Deploy",
            "--rpc-url",
            anvil_endpoint,
            "--private-key",
            deployer_private_key,
            "--broadcast",
            // One transaction per block, so the deploy takes the same blocks on
            // every run.
            "--slow",
        ])
        .env("USE_MOCK_VERIFIER", use_mock)
        .env("GOVERNANCE", deployer_address)
        .env("MULTISIG", deployer_address)
        .env("GUARDIAN", guardian.to_string())
        .env("MPC_KEY_X", &format!("{mpc_key_x}"))
        .env("MPC_KEY_Y", &format!("{mpc_key_y}"))
        // Dummy values for Config env var resolution (not used when deploying fresh)
        .env("IDENTITY_TREE_ADDRESS", Address::ZERO.to_string())
        .env("ENROLLMENT_ADDRESS", Address::ZERO.to_string())
        .env("IDENTITY_VERIFIER_ADDRESS", Address::ZERO.to_string())
        .env("ENROLLMENT_VERIFIER_ADDRESS", Address::ZERO.to_string())
        .env("MEMBERSHIP_VERIFIER_ADDRESS", Address::ZERO.to_string())
        .env("SEPOLIA_RPC_URL", "http://localhost:8545")
        .current_dir(&project_root)
        .output()
        .expect("Failed to run forge script");

    // Restore original deployments.toml
    std::fs::write(&deployments_path, &original_deployments)
        .expect("Failed to restore deployments.toml");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if !output.status.success() {
        panic!("forge script failed!\nstdout:\n{stdout}\nstderr:\n{stderr}");
    }

    let full_output = format!("{stdout}\n{stderr}");

    fn find_address(output: &str, label: &str) -> Address {
        for line in output.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix(label) {
                let addr_str = rest.trim();
                if let Ok(addr) = addr_str.parse::<Address>() {
                    return addr;
                }
            }
        }
        panic!("Could not find address for '{label}' in forge output:\n{output}");
    }

    let identity_tree = find_address(&full_output, "IdentityTree:");
    let enrollment = find_address(&full_output, "Enrollment:");
    let identity_verifier = find_address(&full_output, "IdentityVerifier:");

    (identity_tree, enrollment, identity_verifier)
}

// Test

#[tokio::test]
async fn test_full_enrollment_and_verification() {
    println!("=== Starting Integration Test ===\n");

    // 1. Start Anvil
    println!("Starting Anvil...");
    let anvil = Anvil::new().spawn();
    let endpoint = anvil.endpoint();
    println!("  Anvil running at: {endpoint}");

    // Anvil default private key (account 0)
    let private_key =
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    let signer: PrivateKeySigner = private_key.parse().unwrap();
    let wallet = EthereumWallet::from(signer.clone());

    let provider = ProviderBuilder::new()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url());

    // 2. Create MockMpcNetwork and get public key coordinates
    println!("Creating mock MPC network...");
    let mpc = MockMpcNetwork::new(4, 7, MockProofBackend);
    let mpc_pk = mpc.public_key();
    let mpc_key_x = fq_to_u256(mpc_pk.x);
    let mpc_key_y = fq_to_u256(mpc_pk.y);
    println!("  MPC public key x: {mpc_key_x}");
    println!("  MPC public key y: {mpc_key_y}");

    // 3. Deploy contracts via forge script
    println!("\nDeploying contracts via forge script...");
    let (identity_tree_addr, enrollment_addr, identity_verifier_addr) = deploy_contracts(
        &endpoint,
        private_key,
        &mpc_key_x,
        &mpc_key_y,
        signer.address(),
        VerifierVariant::Mock,
    );
    println!("  IdentityTree:    {identity_tree_addr}");
    println!("  Enrollment:      {enrollment_addr}");
    println!("  IdentityVerifier: {identity_verifier_addr}");

    // 4. Create contract instances
    let identity_tree = IIdentityTree::new(identity_tree_addr, &provider);
    let enrollment_contract = IEnrollment::new(enrollment_addr, &provider);
    let identity_verifier = IIdentityVerifier::new(identity_verifier_addr, &provider);

    // 5. Create IdentityClient with mock proof backend
    //    (Mock verifier on-chain accepts any proof bytes)
    println!("\nCreating IdentityClient...");
    let prover = MockProofBackend;
    let merkle = LeanImtMerkleStore::new();
    let mut client = IdentityClient::new(prover, mpc, merkle);

    // 6. Enroll Alice
    println!("\n=== Enrolling Alice ===");
    let attrs = [
        Fr::from(1u64),     // age_over_18 = true
        Fr::from(840u64),   // nationality = 840 (US)
        Fr::from(0u64),     // name_hash placeholder
        Fr::from(20178u64), // enrollment_day
    ];

    let (identity, enrollment_data, enrollment_proof_bytes) = client
        .enroll("email:alice@example.com", attrs, 1)
        .expect("Enrollment failed");

    println!(
        "  leaf:                {}",
        fr_to_u256(enrollment_data.leaf)
    );
    println!(
        "  enrollment_nullifier: {}",
        fr_to_u256(enrollment_data.enrollment_nullifier)
    );
    println!("  leaf_index:          {}", identity.leaf_index);

    // 7. Submit enrollment transaction
    println!("\nSubmitting enrollment on-chain...");
    let g_id_x = fq_to_u256(enrollment_data.g_id.x);
    let g_id_y = fq_to_u256(enrollment_data.g_id.y);

    let stake_amount = U256::from(100_000_000_000_000_000u128); // 0.1 ether
    let enroll_tx = enrollment_contract
        .enroll(
            fr_to_u256(enrollment_data.leaf),
            fr_to_u256(enrollment_data.enrollment_nullifier),
            g_id_x,
            g_id_y,
            Bytes::from(enrollment_proof_bytes),
        )
        .value(stake_amount)
        .send()
        .await
        .expect("Failed to send enrollment tx");

    let enroll_receipt = enroll_tx
        .get_receipt()
        .await
        .expect("Failed to get enrollment receipt");
    println!("  Enrollment tx: {:?}", enroll_receipt.transaction_hash);
    assert!(enroll_receipt.status(), "Enrollment transaction reverted");

    // 8. Verify the root was updated on-chain
    let root_index = identity_tree
        .rootIndex()
        .call()
        .await
        .expect("Failed to read rootIndex");
    let on_chain_root = identity_tree
        .recentRoots(root_index)
        .call()
        .await
        .expect("Failed to read recent root");
    println!("  On-chain root index: {root_index}");
    println!("  On-chain root:       {on_chain_root}");
    assert_ne!(
        on_chain_root,
        U256::ZERO,
        "Root should be nonzero after enrollment"
    );

    // 9. Generate membership proof
    println!("\n=== Generating Membership Proof ===");
    let chain_id = Fr::from(31337u64);
    let verifier_addr_fr = Fr::from(0u64); // simplified for test
    let scope = Fr::from(1u64);
    let external_nullifier = hash_external_nullifier(chain_id, verifier_addr_fr, scope);

    let predicate = Predicate {
        predicate_type: 1, // boolean
        attr_index: 0,     // age_over_18
        value: Fr::from(0u64),
    };

    let proof_data = client
        .generate_membership_proof(&identity, external_nullifier, &predicate)
        .expect("Membership proof generation failed");

    println!("  root:              {}", fr_to_u256(proof_data.root));
    println!("  nullifier:         {}", fr_to_u256(proof_data.nullifier));
    println!(
        "  external_nullifier: {}",
        fr_to_u256(proof_data.external_nullifier)
    );
    println!(
        "  predicate_result:  {}",
        fr_to_u256(proof_data.predicate_result)
    );

    // 10. Verify the local root is recognized on-chain
    let local_root_u256 = fr_to_u256(proof_data.root);
    let is_recent = identity_tree
        .isRecentRoot(local_root_u256)
        .call()
        .await
        .expect("Failed to call isRecentRoot");
    println!("  Root recognized on-chain: {is_recent}");
    assert!(is_recent, "Local Merkle root should match on-chain root");

    // 11. Submit verification on-chain
    println!("\nSubmitting verification on-chain...");
    let verify_tx = identity_verifier
        .verifyProof(
            Bytes::from(proof_data.proof_bytes.clone()),
            fr_to_u256(proof_data.root),
            fr_to_u256(proof_data.nullifier),
            fr_to_u256(proof_data.external_nullifier),
            U256::from(proof_data.version),
            U256::from(proof_data.predicate_type),
            U256::from(proof_data.predicate_attr_index),
            fr_to_u256(proof_data.predicate_value),
            fr_to_u256(proof_data.predicate_result),
        )
        .send()
        .await
        .expect("Failed to send verify tx");

    let verify_receipt = verify_tx
        .get_receipt()
        .await
        .expect("Failed to get verification receipt");
    println!("  Verification tx: {:?}", verify_receipt.transaction_hash);
    assert!(verify_receipt.status(), "Verification transaction reverted");

    // 12. Verify nullifier is spent
    let nullifier_spent = identity_verifier
        .usedNullifiers(fr_to_u256(proof_data.nullifier))
        .call()
        .await
        .expect("Failed to check nullifier");
    assert!(nullifier_spent, "Nullifier should be marked as used");
    println!("  Nullifier marked as used: true");

    // 13. Verify double-spend prevention: same proof should fail
    println!("\nVerifying double-spend prevention...");
    let double_spend_result = identity_verifier
        .verifyProof(
            Bytes::from(proof_data.proof_bytes),
            fr_to_u256(proof_data.root),
            fr_to_u256(proof_data.nullifier),
            fr_to_u256(proof_data.external_nullifier),
            U256::from(proof_data.version),
            U256::from(proof_data.predicate_type),
            U256::from(proof_data.predicate_attr_index),
            fr_to_u256(proof_data.predicate_value),
            fr_to_u256(proof_data.predicate_result),
        )
        .send()
        .await;

    // The transaction should fail (revert with NullifierUsed)
    assert!(
        double_spend_result.is_err(),
        "Double-spend should be rejected"
    );
    println!("  Double-spend correctly rejected");

    println!("\n=== Integration Test Passed ===");
    println!("Summary:");
    println!(
        "  - Deployed IdentityTree, Enrollment, IdentityVerifier (with mock verifiers)"
    );
    println!("  - Enrolled Alice with identity attributes");
    println!("  - Verified Merkle root matches between local and on-chain trees");
    println!("  - Generated and verified membership proof on-chain");
    println!("  - Confirmed double-spend protection works");
}

/// Restores files on drop that the run rewrites and git tracks: `BBProver` writes
/// each circuit's `Prover.toml`.
struct RestoreOnDrop(Vec<(PathBuf, String)>);

impl RestoreOnDrop {
    fn snapshot(paths: impl IntoIterator<Item = PathBuf>) -> Self {
        Self(
            paths
                .into_iter()
                .map(|path| {
                    let text = std::fs::read_to_string(&path)
                        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                    (path, text)
                })
                .collect(),
        )
    }
}

impl Drop for RestoreOnDrop {
    fn drop(&mut self) {
        for (path, text) in &self.0 {
            if let Err(e) = std::fs::write(path, text) {
                eprintln!("could not restore {}: {e}", path.display());
            }
        }
    }
}

/// When set, `Stage::play` writes the deployment and the chain state after the
/// deployment under this directory, for the wasm runner (`scripts/export.sh`).
const EXPORTS: &str = "RESILIENT_PRIVATE_IDENTITY_EXPORTS";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// One real-proof run: a fresh Anvil node with the contracts deployed against the
/// run's first MPC key, and the core's `Run`, which plays every party: each move is
/// proved with `BBProver` and sent from its party's account. Blocks start at
/// `GENESIS_TIMESTAMP` and come one second apart, so every run builds the same chain.
/// Real-proof tests take turns, because `BBProver` shares each circuit's `Prover.toml`
/// and `target/` files; the turn ends after the files are restored.
struct Stage {
    anvil: AnvilInstance,
    prover: BBProver,
    run: Run,
    _prover_tomls: RestoreOnDrop,
    _turn: tokio::sync::MutexGuard<'static, ()>,
}

impl Stage {
    /// Deploys, records the deployment, exports the state it left when
    /// `RESILIENT_PRIVATE_IDENTITY_EXPORTS` is set, then plays every move.
    async fn play(scenario: Scenario) -> Self {
        static PROVING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let turn = PROVING.lock().await;
        let prover_tomls = RestoreOnDrop::snapshot(
            ["enrollment", "link_proof", "membership"]
                .map(|circuit| root().join("circuits").join(circuit).join("Prover.toml")),
        );
        let anvil = Anvil::new()
            .args(["--timestamp", &GENESIS_TIMESTAMP.to_string()])
            .spawn();
        let provider =
            DynProvider::new(ProviderBuilder::new().connect_http(anvil.endpoint_url()));
        provider
            .raw_request::<_, ()>("anvil_setBlockTimestampInterval".into(), (1,))
            .await
            .expect("fixed block times");
        let key = Run::first_mpc_key();
        let governance = format!("0x{}", alloy::hex::encode(anvil.keys()[0].to_bytes()));
        let guardian = scenario
            .guardian
            .account
            .expect("the guardian has an account");
        let (identity_tree, enrollment, identity_verifier) = deploy_contracts(
            &anvil.endpoint(),
            &governance,
            &fq_to_u256(key.x),
            &fq_to_u256(key.y),
            anvil.addresses()[guardian],
            VerifierVariant::Real,
        );
        let mut run = Run::new(
            scenario,
            Deployment {
                identity_tree,
                enrollment,
                identity_verifier,
                accounts: anvil.addresses().to_vec(),
            },
        );
        let stake = IEnrollment::new(enrollment, &provider)
            .stakeAmount()
            .call()
            .await
            .expect("Enrollment.stakeAmount");
        let mut balances = Vec::new();
        for &address in anvil.addresses() {
            balances.push(provider.get_balance(address).await.expect("eth_getBalance"));
        }
        run.deploy(stake, &balances);
        let mut stage = Self {
            anvil,
            prover: BBProver::new(root()),
            run,
            _prover_tomls: prover_tomls,
            _turn: turn,
        };
        stage.export().await;
        for step in stage.run.scenario().moves.clone() {
            stage.step(&step).await;
        }
        stage
    }

    fn provider(&self) -> DynProvider {
        DynProvider::new(ProviderBuilder::new().connect_http(self.anvil.endpoint_url()))
    }

    /// Writes `state/<scenario>.json`, the chain as the deployment left it, which the
    /// wasm runner loads before it plays the moves; `deployment.json`, which `Run::resume`
    /// takes; and each called contract's ABI and code.
    async fn export(&self) {
        let Some(dir) = std::env::var_os(EXPORTS).map(PathBuf::from) else {
            return;
        };
        let provider = self.provider();
        let deployment = self.run.deployment();
        let contracts = dir.join("contracts");
        std::fs::create_dir_all(&contracts).expect("create the contracts directory");
        for (name, address) in [
            ("IdentityTree", deployment.identity_tree),
            ("Enrollment", deployment.enrollment),
            ("IdentityVerifier", deployment.identity_verifier),
        ] {
            let artifact = root().join(format!("contracts/out/{name}.sol/{name}.json"));
            let artifact: serde_json::Value = serde_json::from_slice(
                &std::fs::read(artifact).expect("a forge artifact"),
            )
            .expect("JSON");
            let code = provider.get_code_at(address).await.expect("eth_getCode");
            let exported = serde_json::json!({
                "abi": artifact["abi"],
                "deployedBytecode": code,
            });
            std::fs::write(contracts.join(format!("{name}.json")), exported.to_string())
                .expect("write the contract");
        }
        let dump: String = provider
            .raw_request("anvil_dumpState".into(), ())
            .await
            .expect("anvil_dumpState");
        let gzip = alloy::hex::decode(dump.trim_start_matches("0x")).expect("hex");
        let mut state: serde_json::Map<String, serde_json::Value> =
            serde_json::from_reader(flate2::read::GzDecoder::new(&gzip[..]))
                .expect("gzipped JSON");
        // The wasm runner loads the accounts; the block and transaction history is most of
        // the dump.
        state.retain(|key, _| {
            matches!(key.as_str(), "block" | "accounts" | "best_block_number")
        });
        let states = dir.join("state");
        std::fs::create_dir_all(&states).expect("create the state directory");
        std::fs::write(
            states.join(format!("{}.json", self.run.scenario().name)),
            serde_json::to_string(&state).expect("serialize"),
        )
        .expect("write the state");
        std::fs::write(
            dir.join("deployment.json"),
            serde_json::to_string_pretty(deployment).expect("serialize"),
        )
        .expect("write the deployment");
    }

    /// Proves and sends or hands over one move, records its outcome, and checks the
    /// balances the run folded against the chain's.
    async fn step(&mut self, step: &Move<'_>) {
        match self.run.prepare(step).expect("the move prepares") {
            Prepared::Prove(witness) => {
                let proof = self.prove(&witness);
                let call = self.run.call(&proof).expect("a prepared move");
                self.send(call).await;
            }
            Prepared::Present { witness, .. } => {
                let proof = self.prove(&witness);
                // The MPC network's nodes check the link proof before they answer.
                if let Witness::Link(w) = &witness {
                    let valid = self
                        .prover
                        .verify_link_proof(
                            &proof,
                            w.identity_commitment,
                            w.blinded_request,
                            w.g_id,
                        )
                        .expect("bb verifies");
                    assert!(valid, "the MPC network refuses the link proof");
                }
                self.run
                    .message(&proof)
                    .expect("the trace has copy for the message");
            }
            Prepared::Send(call) => self.send(call).await,
        }
        let provider = self.provider();
        for (address, folded) in self.run.balances() {
            let balance = provider.get_balance(address).await.expect("eth_getBalance");
            assert_eq!(folded, balance, "the run's balance of {address}");
        }
    }

    fn prove(&self, witness: &Witness) -> Vec<u8> {
        println!("Generating {} proof...", witness.circuit());
        self.prover
            .prove(witness.circuit(), &witness.inputs())
            .expect("the witness proves")
    }

    /// Sends `call` from its sender's wallet, after mining the blocks it waits for. The
    /// wallet simulates it first and does not send a call the contracts would refuse;
    /// the revert data goes to the run.
    async fn send(&mut self, call: Call) {
        if call.mine > 0 {
            self.provider()
                .raw_request::<_, ()>("anvil_mine".into(), (U256::from(call.mine),))
                .await
                .expect("anvil mines");
        }
        let account = self
            .anvil
            .addresses()
            .iter()
            .position(|a| *a == call.from)
            .expect("an account of the node");
        let wallet = ProviderBuilder::new()
            .wallet(PrivateKeySigner::from(self.anvil.keys()[account].clone()))
            .connect_http(self.anvil.endpoint_url());
        let request = TransactionRequest::default()
            .with_from(call.from)
            .with_to(call.to)
            .with_input(call.data.clone())
            .with_value(call.value);
        match wallet.send_transaction(request).await {
            Ok(pending) => {
                let landed = pending
                    .with_timeout(Some(Duration::from_secs(120)))
                    .get_receipt()
                    .await
                    .expect("a receipt");
                assert!(landed.status(), "the transaction reverted");
                let receipt = Receipt {
                    tx_hash: landed.transaction_hash,
                    block_number: landed.block_number.expect("a mined receipt"),
                    gas_used: landed.gas_used,
                    effective_gas_price: landed.effective_gas_price,
                    from: landed.from,
                    to: landed.to.expect("a call, not a deployment"),
                    input: call.data,
                    logs: landed
                        .inner
                        .logs()
                        .iter()
                        .map(|log| log.inner.clone())
                        .collect(),
                };
                self.run.landed(&receipt).map(drop)
            }
            Err(error) => {
                let revert = error
                    .as_error_resp()
                    .and_then(|e| e.as_revert_data())
                    .unwrap_or_else(|| panic!("not a revert: {error}"));
                self.run.refused(&revert).map(drop)
            }
        }
        .expect("the trace has copy for the outcome");
    }

    /// Checks the trace as a consumer would. Under `--features trace` it then writes
    /// it; otherwise it fails if the words differ from the committed trace.
    fn finish(self) {
        let path = root()
            .join("traces")
            .join(format!("{}.jsonl", self.run.scenario().name));
        let recorder = self.run.into_recorder();
        if cfg!(feature = "trace") {
            recorder
                .finish(&path, no_notes)
                .expect("the trace checks and writes");
        } else {
            recorder.check(no_notes).expect("the trace checks");
            assert_same_words(&recorder, &path);
        }
    }
}

/// The words a re-record would change: titles, the summary, the simplifications, the
/// terms, each step's phase and plain copy, and every cell. The data around them
/// changes on every run.
fn words(header: &Header<'_>, steps: &[Step<'_>]) -> Vec<String> {
    let mut words = vec![header.title.to_string(), header.summary.to_string()];
    words.extend(header.simplifications.iter().map(ToString::to_string));
    words.extend(
        header
            .terms
            .iter()
            .map(|t| format!("{}: {}", t.term, t.means)),
    );
    words.extend(header.chapters.iter().map(|c| {
        format!(
            "{} {}: {} | {} | {:?}",
            c.id, c.title, c.preview, c.recap, c.steps
        )
    }));
    for step in steps {
        words.push(step.title.to_string());
        words.push(format!("{:?}", step.phase));
        if let Some(plain) = &step.plain {
            words.push(plain.title.to_string());
            words.push(plain.body.to_string());
            words.push(format!("{:?} {:?}", plain.label, plain.command));
            words.extend(plain.sees.iter().map(|(o, s)| format!("{o} sees: {s}")));
        }
        for (observer, row) in &step.observations {
            for (field, cell) in row {
                words.push(format!("{observer}.{field}: {:?} {}", cell.level, cell.why));
            }
        }
    }
    words
}

/// Fails when the core no longer says what the committed trace says.
fn assert_same_words(recorder: &Recorder<'_>, path: &Path) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let committed = trace_recorder::parse(&text).expect("the committed trace parses");
    assert_eq!(
        words(recorder.header(), recorder.steps()),
        words(&committed.header, &committed.steps),
        "{} is stale: re-record it with --features trace",
        path.display()
    );
}

/// Integration tests with real ZK proofs generated by nargo + bb (Barretenberg),
/// verified on-chain by the generated HonkVerifier contracts. Each records its demo
/// trace under `traces/` (see the core's `trace.rs`). Run with:
/// ```bash
/// cargo test --test integration test_real_proofs -- --nocapture
/// ```
#[tokio::test]
async fn test_real_proofs_enrollment_and_verification() {
    Stage::play(Scenario::age_check()).await.finish();
}

/// Alice and Carol enroll; Alice proves the same predicate to two relying parties,
/// each under an external nullifier built from its own address.
#[tokio::test]
async fn test_real_proofs_two_relying_parties() {
    Stage::play(Scenario::two_relying_parties()).await.finish();
}

/// Alice enrolls, another account fails to unstake her leaf, and Alice unstakes and
/// gets her stake back.
#[tokio::test]
async fn test_real_proofs_unstake() {
    Stage::play(Scenario::unstake()).await.finish();
}

/// Governance rotates the MPC key after the timelock, Alice enrolls under the new
/// key, and the guardian vetoes a second proposal.
#[tokio::test]
async fn test_real_proofs_mpc_key_rotation() {
    Stage::play(Scenario::key_rotation()).await.finish();
}
