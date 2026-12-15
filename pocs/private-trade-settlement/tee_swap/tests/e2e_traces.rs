//! The four recorded scenarios, played through the core's `Run` on two anvil nodes the
//! test spawns. The harness deploys both chains, records the setup, proves each move
//! with `BBProver`, sends it on the chain the move names, asks the mock TEE, and moves
//! both clocks for a warp. Every run checks its trace; `--features trace` writes it to
//! `traces/<scenario>.jsonl`.

use std::{
    collections::HashMap,
    fs,
    path::{
        Path,
        PathBuf,
    },
    process::Command,
    sync::Arc,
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
    },
    providers::{
        DynProvider,
        Provider,
        ProviderBuilder,
    },
    rpc::types::TransactionRequest,
    signers::local::PrivateKeySigner,
};
use tee_swap::{
    adapters::{
        bb_prover::BBProver,
        memory_store::InMemorySwapStore,
        mock_chain::MockChainPort,
        mock_tee::MockTeeRuntime,
    },
    coordinator::SwapCoordinator,
    ports::{
        prover::Prover,
        tee::AttestationReport,
    },
    server::{
        start_server,
        verifier::build_ra_tls_client,
    },
};
use tee_swap_core::{
    run::{
        Call,
        Contracts,
        Deployment,
        Prepared,
        Receipt,
        Run,
        TeeRequest,
    },
    scenario::{
        CHAIN_A,
        CHAIN_B,
        EARLY_REFUND_REFUSED,
        GENESIS_TIMESTAMP,
        Move,
        Party,
        REFUND_AFTER_CLAIM_REFUSED,
        REFUND_AFTER_TEE_CRASH,
        SETTLES,
        Scenario,
    },
    trace::open,
};
use tokio::sync::Mutex;
use trace_recorder::{
    Header,
    Recorder,
    Step,
};

/// All four scenarios deploy through the same forge cache paths, so they run one at a
/// time.
static CHAINS: Mutex<()> = Mutex::const_new(());

/// Anvil's first default account. It deploys the contracts and sends every call, the
/// TEE's announcement included.
const DEPLOYER_KEY: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// When set, `Stage::play` writes the deployment and the post-setup chain states under
/// this directory, for the wasm runner (`scripts/export.sh`).
const EXPORTS: &str = "TEE_SWAP_EXPORTS";

/// The RA-TLS server's throwaway P-256 key, fixed so that the attestation report, which
/// binds the key's hash, repeats across runs.
const TLS_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgmv2TvdT90BlByDl6
ITB9F8f6u+a5KMf86VO1rrxCxaahRANCAASY8HcWIC8Jb9OEDOEEjroSxrYnq3nf
hmRrb5eX2+8q0BLZ7xO37VOjYAQMcFTjp2nAwnt8mri2yrVbJCmUnUc7
-----END PRIVATE KEY-----";

#[tokio::test(flavor = "multi_thread")]
async fn tee_swap_settles() {
    let _chains = CHAINS.lock().await;
    Stage::play(&SETTLES).await.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn tee_swap_refund_after_tee_crash() {
    let _chains = CHAINS.lock().await;
    Stage::play(&REFUND_AFTER_TEE_CRASH).await.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn tee_swap_early_refund_refused() {
    let _chains = CHAINS.lock().await;
    Stage::play(&EARLY_REFUND_REFUSED).await.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn tee_swap_refund_after_claim_refused() {
    let _chains = CHAINS.lock().await;
    Stage::play(&REFUND_AFTER_CLAIM_REFUSED).await.finish();
}

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// An anvil node on a free port with the real verifier, `PrivateUTXO` and `TeeLock`
/// deployed into it. Blocks start at `GENESIS_TIMESTAMP` and come one second apart, so
/// every run builds the same chain.
struct Node {
    anvil: AnvilInstance,
    contracts: Contracts,
}

impl Node {
    async fn spawn(chain_id: u64) -> Self {
        let anvil = tokio::task::spawn_blocking(move || {
            Anvil::new()
                .chain_id(chain_id)
                .args(["--timestamp", &GENESIS_TIMESTAMP.to_string()])
                .spawn()
        })
        .await
        .expect("spawn anvil");
        DynProvider::new(ProviderBuilder::new().connect_http(anvil.endpoint_url()))
            .raw_request::<_, ()>("anvil_setBlockTimestampInterval".into(), (1,))
            .await
            .expect("fixed block times");
        let contracts = deploy(chain_id, &anvil).await;
        Self { anvil, contracts }
    }

    fn provider(&self) -> DynProvider {
        DynProvider::new(ProviderBuilder::new().connect_http(self.anvil.endpoint_url()))
    }

    /// A mined transaction with its calldata, as the core takes it.
    async fn receipt(&self, hash: B256, revert: Option<Bytes>) -> Receipt {
        let provider = self.provider();
        let receipt = provider
            .get_transaction_receipt(hash)
            .await
            .expect("eth_getTransactionReceipt")
            .expect("a mined transaction");
        assert_eq!(
            receipt.status(),
            revert.is_none(),
            "{hash} mined as simulated"
        );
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
            revert,
        }
    }
}

/// Runs `Deploy.s.sol` with a per-chain config, which the script writes the addresses
/// back into. The config sits inside the project, where forge may write.
async fn deploy(chain_id: u64, anvil: &AnvilInstance) -> Contracts {
    let sender = anvil.addresses()[0];
    let endpoint = anvil.endpoint();
    let dir = tempfile::tempdir_in(project_root()).expect("a config directory");
    let config = dir.path().join("deploy.toml");
    fs::write(
        &config,
        format!(
            "[{chain_id}]\nendpoint_url = \"{endpoint}\"\n\n[{chain_id}.address]\ntee_address = \"{sender}\"\n\n[{chain_id}.bool]\nuse_mock_verifier = false\n"
        ),
    )
    .expect("write the deploy config");
    let script = Command::new("forge")
        .args([
            "script",
            "contracts/script/Deploy.s.sol",
            "--rpc-url",
            &endpoint,
            "--broadcast",
            "--sender",
            &sender.to_string(),
            "--unlocked",
            // One transaction per block, so the deploy takes the same blocks on every
            // run.
            "--slow",
        ])
        .env("DEPLOY_CONFIG", &config)
        .current_dir(project_root())
        .stdout(std::process::Stdio::null())
        .status();
    let status = tokio::task::spawn_blocking(move || script)
        .await
        .expect("forge does not panic")
        .expect("run forge script");
    assert!(status.success(), "Deploy.s.sol failed on chain {chain_id}");
    let deployed: toml::Value = fs::read_to_string(&config)
        .expect("read the deploy config")
        .parse()
        .expect("parse the deploy config");
    let address = |key: &str| -> Address {
        deployed[&chain_id.to_string()]["address"][key]
            .as_str()
            .unwrap_or_else(|| panic!("{key} missing after deploy"))
            .parse()
            .expect("an address")
    };
    Contracts {
        private_utxo: address("private_utxo_address"),
        tee_lock: address("tee_lock_address"),
    }
}

/// Both chains, the RA-TLS server that serves the mock attestation, a prover, and the
/// run every step is recorded into.
struct Stage {
    a: Node,
    b: Node,
    server: axum_server::Handle,
    prover: BBProver,
    run: Run,
}

impl Stage {
    /// Deploys, records the setup, exports the state it left when `TEE_SWAP_EXPORTS` is
    /// set, then plays every move.
    async fn play(scenario: &'static Scenario) -> Self {
        let mut stage = Self::setup(scenario).await;
        stage.export().await;
        for step in scenario.moves {
            stage.step(step).await;
        }
        stage
    }

    async fn setup(scenario: &'static Scenario) -> Self {
        let a = Node::spawn(CHAIN_A).await;
        let b = Node::spawn(CHAIN_B).await;
        let operator = a.anvil.addresses()[0];
        let coordinator = Arc::new(SwapCoordinator::new(
            InMemorySwapStore::new(),
            HashMap::<B256, MockChainPort>::new(),
            B256::ZERO,
        ));
        let (server, bound) = start_server(
            coordinator,
            &MockTeeRuntime::new(operator),
            "127.0.0.1:0".parse().expect("a socket address"),
            rcgen::KeyPair::from_pem(TLS_KEY).expect("the TLS key parses"),
        )
        .await
        .expect("the RA-TLS server starts");
        let mut stage = Self {
            run: Run::new(
                scenario,
                Deployment {
                    chain_a: a.contracts,
                    chain_b: b.contracts,
                    operator,
                },
            ),
            a,
            b,
            server,
            prover: BBProver::new(project_root().join("circuits")),
        };
        for party in Party::BOTH {
            let receipt = stage.send(&stage.run.fund(party)).await;
            stage.run.funded(party, &receipt);
        }
        let report: AttestationReport = build_ra_tls_client(true)
            .get(format!("https://127.0.0.1:{}/attestation", bound.port()))
            .send()
            .await
            .expect("GET /attestation over RA-TLS")
            .json()
            .await
            .expect("an attestation report");
        stage.run.attested(&report);
        stage
    }

    fn node(&self, chain: u64) -> &Node {
        match chain {
            CHAIN_A => &self.a,
            CHAIN_B => &self.b,
            other => panic!("chain {other} is not in this run"),
        }
    }

    /// Writes `state/<scenario>/<chain id>.json`, each chain as setup left it, which the
    /// wasm runner loads before it plays the moves; `deployment.json`, which `Run::resume`
    /// takes; and each called contract's ABI and code, the same on both chains.
    async fn export(&self) {
        let Some(dir) = std::env::var_os(EXPORTS).map(PathBuf::from) else {
            return;
        };
        let contracts = dir.join("contracts");
        fs::create_dir_all(&contracts).expect("create the contracts directory");
        for (name, address) in [
            ("PrivateUTXO", self.a.contracts.private_utxo),
            ("TeeLock", self.a.contracts.tee_lock),
        ] {
            let artifact =
                project_root().join(format!("contracts/out/{name}.sol/{name}.json"));
            let artifact: serde_json::Value =
                serde_json::from_slice(&fs::read(artifact).expect("a forge artifact"))
                    .expect("JSON");
            let code = self
                .a
                .provider()
                .get_code_at(address)
                .await
                .expect("eth_getCode");
            let exported = serde_json::json!({
                "abi": artifact["abi"],
                "deployedBytecode": code,
            });
            fs::write(contracts.join(format!("{name}.json")), exported.to_string())
                .expect("write the contract");
        }
        let states = dir.join("state").join(self.run.scenario().name);
        fs::create_dir_all(&states).expect("create the state directory");
        for (chain, node) in [(CHAIN_A, &self.a), (CHAIN_B, &self.b)] {
            let dump: String = node
                .provider()
                .raw_request("anvil_dumpState".into(), ())
                .await
                .expect("anvil_dumpState");
            let gzip = hex::decode(dump.trim_start_matches("0x")).expect("hex");
            let mut state: serde_json::Map<String, serde_json::Value> =
                serde_json::from_reader(flate2::read::GzDecoder::new(&gzip[..]))
                    .expect("gzipped JSON");
            // The wasm runner loads the accounts; the block and transaction history is most
            // of the dump.
            state.retain(|key, _| {
                matches!(key.as_str(), "block" | "accounts" | "best_block_number")
            });
            fs::write(
                states.join(format!("{chain}.json")),
                serde_json::to_string(&state).expect("serialize"),
            )
            .expect("write the state");
        }
        let deployment = Deployment {
            chain_a: self.a.contracts,
            chain_b: self.b.contracts,
            operator: self.a.anvil.addresses()[0],
        };
        fs::write(
            dir.join("deployment.json"),
            serde_json::to_string_pretty(&deployment).expect("serialize"),
        )
        .expect("write the deployment");
    }

    /// Plays one move: proves and sends it, asks the TEE, or moves both clocks.
    async fn step(&mut self, step: &Move) {
        let call = match self.run.prepare(step).expect("the move prepares") {
            Prepared::Prove(witness) => {
                println!("Proving {step:?}...");
                let proof = self
                    .prover
                    .prove_transfer(&witness)
                    .await
                    .expect("the witness proves");
                self.run.call(&proof.proof).expect("a prepared move")
            }
            Prepared::Send(call) => call,
            Prepared::Service(request) => {
                if let TeeRequest::Halt = request {
                    self.server.shutdown();
                }
                self.run.serve().expect("the TEE answers");
                return;
            }
            Prepared::Warp { timestamp } => {
                for node in [&self.a, &self.b] {
                    let provider = node.provider();
                    provider
                        .raw_request::<_, serde_json::Value>(
                            "evm_setNextBlockTimestamp".into(),
                            (timestamp,),
                        )
                        .await
                        .expect("evm_setNextBlockTimestamp");
                    provider
                        .raw_request::<_, serde_json::Value>("evm_mine".into(), ())
                        .await
                        .expect("evm_mine");
                }
                return;
            }
        };
        let receipt = self.send(&call).await;
        self.run
            .landed(&receipt)
            .expect("the trace has copy for the outcome");
    }

    /// Sends `call` from the deployer's wallet on its chain. A call with a fixed gas
    /// limit is simulated first, for its revert data, and is sent even if it reverts.
    async fn send(&self, call: &Call) -> Receipt {
        let node = self.node(call.chain);
        let signer: PrivateKeySigner = DEPLOYER_KEY.parse().expect("a key");
        let wallet = ProviderBuilder::new()
            .wallet(signer)
            .connect_http(node.anvil.endpoint_url());
        let mut request = TransactionRequest::default()
            .with_from(call.from)
            .with_to(call.to)
            .with_input(call.data.clone());
        let mut revert = None;
        if let Some(gas) = call.gas {
            request = request.with_gas_limit(gas);
            if let Err(error) = wallet.call(request.clone()).await {
                revert = Some(
                    error
                        .as_error_resp()
                        .and_then(|e| e.as_revert_data())
                        .unwrap_or_else(|| panic!("not a revert: {error}")),
                );
            }
        }
        let landed = wallet
            .send_transaction(request)
            .await
            .expect("the call is sent")
            .get_receipt()
            .await
            .expect("a receipt");
        node.receipt(landed.transaction_hash, revert).await
    }

    /// Checks the trace. With `--features trace` it writes the file; without it, it
    /// compares the copy with the committed file and fails on any drift.
    fn finish(self) {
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

/// The words a re-record would change: titles, the summary, the simplifications, the
/// chapters, the terms, each step's phase and plain copy, and every cell. Hashes,
/// proofs and blocks stay out.
fn words(header: &Header<'_>, steps: &[Step<'_>]) -> Vec<String> {
    let mut words = vec![header.title.to_string(), header.summary.to_string()];
    words.extend(header.simplifications.iter().map(ToString::to_string));
    words.extend(header.chapters.iter().map(|c| {
        format!(
            "{} {}: {} {} {:?}",
            c.id, c.title, c.preview, c.recap, c.steps
        )
    }));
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

/// Fails when the run no longer says what the committed trace says.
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
