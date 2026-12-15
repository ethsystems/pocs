//! Shared end-to-end harness: an anvil node the test spawns itself, the contracts
//! deployed into it with the forge scripts, and `Stage`, which plays a scenario through
//! the core's `Run`: it records the setup, proves each move with `BBProver` and sends
//! it from the operator's wallet.

// Not every test asserts a balance.
#![allow(dead_code)]

use std::{
    fs,
    path::{
        Path,
        PathBuf,
    },
    process::Command,
};

use alloy::{
    consensus::Transaction as _,
    network::TransactionBuilder,
    node_bindings::{
        Anvil,
        AnvilInstance,
    },
    primitives::{
        Address,
        B256,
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
};
use private_payment_shielded_pool::{
    adapters::{
        bb_prover::BBProver,
        ethereum_rpc::EthereumRpc,
    },
    ports::{
        on_chain::OnChain,
        prover::Prover,
    },
};
use shielded_pool_core::{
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
        MUSDC,
        Move,
        Scenario,
    },
    trace::open,
};
use trace_recorder::{
    Header,
    Recorder,
    Step,
};

/// Anvil's first default account. It deploys the contracts and sends every call.
pub const DEPLOYER_KEY: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// When set, `Stage::play` writes the deployment and the post-setup chain state under
/// this directory, for the wasm runner (`scripts/export.sh`).
const EXPORTS: &str = "SHIELDED_POOL_EXPORTS";

pub fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn musdc(whole: u64) -> U256 {
    U256::from(whole * MUSDC)
}

/// A fresh anvil node on a free port with the real verifiers, the registry, the pool
/// and the mock token deployed into it. Blocks start at `GENESIS_TIMESTAMP` and come one
/// second apart, so every run builds the same chain.
pub struct Chain {
    anvil: AnvilInstance,
    pub pool: Address,
    pub registry: Address,
    pub token: Address,
}

impl Chain {
    /// Runs `DeployVerifiers.s.sol` then `Deploy.s.sol`. They hand the verifier
    /// addresses over through the tracked `deployments.toml`, which is restored
    /// afterwards, also on panic.
    pub async fn spawn() -> Self {
        let anvil = Anvil::new()
            .args(["--timestamp", &GENESIS_TIMESTAMP.to_string()])
            .spawn();
        DynProvider::new(ProviderBuilder::new().connect_http(anvil.endpoint_url()))
            .raw_request::<_, ()>("anvil_setBlockTimestampInterval".into(), (1,))
            .await
            .expect("fixed block times");
        let endpoint = anvil.endpoint();
        let root = project_root();
        let config = root.join("deployments.toml");
        let _restore = Restore::new(config.clone());
        fs::write(
            &config,
            format!(
                "[31337]\nendpoint_url = \"{endpoint}\"\n\n[31337.bool]\nuse_mock_verifier = false\n"
            ),
        )
        .expect("write the deployments.toml skeleton");

        for script in [
            "contracts/script/DeployVerifiers.s.sol:Deploy",
            "contracts/script/Deploy.s.sol:Deploy",
        ] {
            let status = Command::new("forge")
                .args([
                    "script",
                    script,
                    "--rpc-url",
                    &endpoint,
                    "--broadcast",
                    // One transaction per block, so the deploy takes the same blocks
                    // on every run.
                    "--slow",
                    "--private-key",
                    DEPLOYER_KEY,
                ])
                .current_dir(&root)
                .status()
                .expect("run forge script");
            assert!(status.success(), "{script} failed");
        }

        let deployed: toml::Value = fs::read_to_string(&config)
            .expect("read deployments.toml")
            .parse()
            .expect("parse deployments.toml");
        let address = |key: &str| -> Address {
            deployed["31337"]["address"][key]
                .as_str()
                .unwrap_or_else(|| panic!("{key} missing after deploy"))
                .parse()
                .expect("an address")
        };
        Self {
            pool: address("shielded_pool_address"),
            registry: address("attestation_registry_address"),
            token: address("mock_token_address"),
            anvil,
        }
    }

    pub fn endpoint(&self) -> String {
        self.anvil.endpoint()
    }

    /// A read-only provider, for receipts, calldata and state.
    pub fn provider(&self) -> DynProvider {
        DynProvider::new(ProviderBuilder::new().connect_http(self.anvil.endpoint_url()))
    }

    /// A mined, successful transaction with its calldata, as the core takes it.
    pub async fn receipt(&self, hash: B256) -> Receipt {
        let provider = self.provider();
        let receipt = provider
            .get_transaction_receipt(hash)
            .await
            .expect("eth_getTransactionReceipt")
            .expect("a mined transaction");
        assert!(receipt.status(), "{hash} reverted");
        let input = provider
            .get_transaction_by_hash(hash)
            .await
            .expect("eth_getTransactionByHash")
            .expect("a mined transaction")
            .input()
            .clone();
        Receipt {
            tx_hash: hash,
            block_number: receipt.block_number.expect("a mined receipt"),
            gas_used: receipt.gas_used,
            from: receipt.from,
            to: receipt.to.expect("a call, not a deployment"),
            input,
            logs: receipt
                .inner
                .logs()
                .iter()
                .map(|log| log.inner.clone())
                .collect(),
        }
    }
}

/// Puts back a file the deploy scripts rewrite.
struct Restore {
    path: PathBuf,
    original: Vec<u8>,
}

impl Restore {
    fn new(path: PathBuf) -> Self {
        let original = fs::read(&path).expect("read deployments.toml");
        Self { path, original }
    }
}

impl Drop for Restore {
    fn drop(&mut self) {
        if let Err(e) = fs::write(&self.path, &self.original) {
            eprintln!("could not restore {}: {e}", self.path.display());
        }
    }
}

/// A deployed pool, the operator's RPC, a prover and the run every call is recorded
/// into. The operator funds every deposit and sends every pool call.
pub struct Stage {
    pub chain: Chain,
    rpc: EthereumRpc,
    prover: BBProver,
    pub run: Run,
}

impl Stage {
    /// Deploys, records the scenario's setup, exports the state it left when
    /// `SHIELDED_POOL_EXPORTS` is set, then plays every move.
    pub async fn play(scenario: &'static Scenario) -> Self {
        let mut stage = Self::setup(scenario).await;
        stage.export().await;
        for step in scenario.moves {
            stage.step(step).await;
        }
        stage
    }

    async fn setup(scenario: &'static Scenario) -> Self {
        let chain = Chain::spawn().await;
        let rpc =
            EthereumRpc::new(&chain.endpoint(), DEPLOYER_KEY, chain.pool, chain.registry)
                .await
                .expect("connect the operator");
        let operator = rpc.signer_address();
        let mut run = Run::new(
            scenario,
            Deployment {
                pool: chain.pool,
                registry: chain.registry,
                token: chain.token,
                operator,
            },
        );

        let add_attester = rpc.add_attester(operator).await.expect("add the attester");
        let add_token = rpc
            .add_supported_token(chain.token)
            .await
            .expect("add the token");
        run.configure(
            &chain.receipt(add_attester.tx_hash).await,
            &chain.receipt(add_token.tx_hash).await,
        );

        let mut attested = Vec::new();
        for persona in scenario.attested {
            let (_, landed) = rpc
                .add_attestation(persona.owner().0, 0)
                .await
                .expect("attest");
            attested.push(chain.receipt(landed.tx_hash).await);
        }
        run.onboard(&attested.try_into().expect("two attestations"));

        let total = U256::from(scenario.funding);
        let mint = rpc
            .mint_mock_token(chain.token, operator, total)
            .await
            .expect("mint");
        let approve = rpc
            .approve_token(chain.token, total)
            .await
            .expect("approve");
        run.fund(
            &chain.receipt(mint.tx_hash).await,
            &chain.receipt(approve.tx_hash).await,
        );

        Self {
            chain,
            rpc,
            prover: BBProver::new(project_root().join("circuits")),
            run,
        }
    }

    /// Writes `state/<scenario>.json`, the chain as setup left it, which the wasm
    /// runner loads before it plays the moves; `deployment.json`, which `Run::resume` takes;
    /// and each called contract's ABI and linked code.
    async fn export(&self) {
        let Some(dir) = std::env::var_os(EXPORTS).map(PathBuf::from) else {
            return;
        };
        let provider = self.chain.provider();
        let contracts = dir.join("contracts");
        fs::create_dir_all(&contracts).expect("create the contracts directory");
        for (name, address) in [
            ("ShieldedPool", self.chain.pool),
            ("AttestationRegistry", self.chain.registry),
            ("MockERC20", self.chain.token),
        ] {
            let artifact =
                project_root().join(format!("contracts/out/{name}.sol/{name}.json"));
            let artifact: serde_json::Value =
                serde_json::from_slice(&fs::read(artifact).expect("a forge artifact"))
                    .expect("JSON");
            let code = provider.get_code_at(address).await.expect("eth_getCode");
            let exported = serde_json::json!({
                "abi": artifact["abi"],
                "deployedBytecode": code,
            });
            fs::write(contracts.join(format!("{name}.json")), exported.to_string())
                .expect("write the contract");
        }
        let dump: String = provider
            .raw_request("anvil_dumpState".into(), ())
            .await
            .expect("anvil_dumpState");
        let gzip = hex::decode(dump.trim_start_matches("0x")).expect("hex");
        let mut state: serde_json::Map<String, serde_json::Value> =
            serde_json::from_reader(flate2::read::GzDecoder::new(&gzip[..]))
                .expect("gzipped JSON");
        // The wasm runner loads the accounts; the block and transaction history is most of
        // the dump.
        state.retain(|key, _| {
            matches!(key.as_str(), "block" | "accounts" | "best_block_number")
        });
        let states = dir.join("state");
        fs::create_dir_all(&states).expect("create the state directory");
        fs::write(
            states.join(format!("{}.json", self.run.scenario().name)),
            serde_json::to_string(&state).expect("serialize"),
        )
        .expect("write the state");
        let deployment = Deployment {
            pool: self.chain.pool,
            registry: self.chain.registry,
            token: self.chain.token,
            operator: self.rpc.signer_address(),
        };
        fs::write(
            dir.join("deployment.json"),
            serde_json::to_string_pretty(&deployment).expect("serialize"),
        )
        .expect("write the deployment");
    }

    /// Proves and sends one move, and records its receipt or its refusal.
    async fn step(&mut self, step: &Move<'_>) {
        let call = match self.run.prepare(step).expect("the move prepares") {
            Prepared::Prove(witness) => {
                println!("Generating {} proof...", witness.circuit());
                let proof = self.prove(&witness).await;
                self.run.call(&proof).expect("a prepared move")
            }
            Prepared::Send(call) => call,
        };
        match self.send(&call).await {
            Ok(receipt) => self.run.landed(&receipt).map(drop),
            Err(revert) => self.run.refused(&revert).map(drop),
        }
        .expect("the trace has copy for the outcome");
    }

    async fn prove(&self, witness: &Witness) -> Bytes {
        match witness {
            Witness::Deposit(w) => self.prover.prove_deposit(w).await.map(|p| p.proof),
            Witness::Transfer(w) => self.prover.prove_transfer(w).await.map(|p| p.proof),
            Witness::Withdraw(w) => self.prover.prove_withdraw(w).await.map(|p| p.proof),
        }
        .expect("the witness proves")
    }

    /// Sends `call` from the operator's wallet. The wallet simulates it first and does
    /// not send a call the pool would refuse; that returns the revert data.
    async fn send(&self, call: &Call) -> Result<Receipt, Bytes> {
        let signer: PrivateKeySigner = DEPLOYER_KEY.parse().expect("a key");
        let wallet = ProviderBuilder::new()
            .wallet(signer)
            .connect_http(self.chain.anvil.endpoint_url());
        let request = TransactionRequest::default()
            .with_from(call.from)
            .with_to(call.to)
            .with_input(call.data.clone());
        match wallet.send_transaction(request).await {
            Ok(pending) => {
                let landed = pending.get_receipt().await.expect("a receipt");
                Ok(self.chain.receipt(landed.transaction_hash).await)
            }
            Err(error) => Err(error
                .as_error_resp()
                .and_then(|e| e.as_revert_data())
                .unwrap_or_else(|| panic!("not a revert: {error}"))),
        }
    }

    pub async fn balance(&self, account: Address) -> U256 {
        self.rpc
            .get_token_balance(self.chain.token, account)
            .await
            .expect("balanceOf")
    }

    /// Checks the trace. With `--features trace` it writes the file; without it, it
    /// compares the copy with the committed file and fails on any drift. The harness
    /// always deploys the real verifiers and `BBProver` has no mock mode, so there is
    /// no mock trace to refuse.
    pub fn finish(self) {
        let path = project_root()
            .join("traces")
            .join(format!("{}.jsonl", self.run.scenario().name));
        let recorder = self.run.into_recorder();
        if cfg!(feature = "trace") {
            recorder
                .finish(&path, open)
                .expect("the trace checks and writes");
        } else {
            recorder.check(open).expect("the trace checks");
            assert_same_words(&recorder, &path);
        }
    }
}

/// Every human-written string in the trace: header copy, step titles and phases,
/// plain copy and cell reasons. Hashes and proofs differ on each run, so the drift
/// check skips them.
fn words(header: &Header<'_>, steps: &[Step<'_>]) -> Vec<String> {
    let mut words = vec![header.title.to_string(), header.summary.to_string()];
    words.extend(header.simplifications.iter().map(ToString::to_string));
    words.extend(
        header
            .terms
            .iter()
            .map(|t| format!("{}: {}", t.term, t.means)),
    );
    for step in steps {
        words.push(step.title.to_string());
        words.push(format!("{:?}", step.phase));
        if let Some(plain) = &step.plain {
            words.push(plain.title.to_string());
            words.push(plain.body.to_string());
            words.extend(plain.label.iter().map(ToString::to_string));
            words.extend(plain.command.iter().map(ToString::to_string));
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

/// Panics when the copy has drifted from the committed trace.
fn assert_same_words(recorder: &Recorder<'_>, path: &Path) {
    let Ok(text) = fs::read_to_string(path) else {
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
