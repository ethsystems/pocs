//! Shared end-to-end harness: an anvil node the test spawns itself, the contracts
//! deployed into it with the forge script, and `Stage`, which plays a scenario through
//! the core's `Run`: it sends the setup and records it, proves each claim with the
//! test backend, sends it from the relay's account and records its receipt, its
//! revert or the prover's refusal.
//!
//! `RDR_USE_MOCK_PROOFS=1` deploys mock verifiers and proves with empty bytes
//! (`proof_backend.rs`).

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
    sol,
    sol_types::SolCall,
    transports::{
        RpcError,
        TransportErrorKind,
    },
};
use resilient_disbursement_rails::ports::proof::ProofBackend;
use resilient_disbursement_rails_core::{
    run::{
        Call,
        Deployment,
        Prepared,
        RESIDUAL_DESTINATION,
        Receipt,
        Run,
        Witness,
        owner_addresses,
    },
    scenario::{
        ANVIL_OWNER_KEYS,
        FUNDER_THRESHOLD,
        GENESIS_TIMESTAMP,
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

pub mod proof_backend;

use proof_backend::{
    TestBackend,
    is_mock_mode,
};

sol! {
    interface IRegistry {
        function publishCohort(uint256 root, uint256 size) external;
    }

    interface IRoundFactory {
        struct RoundHeader {
            uint256 roundId;
            uint64 cohortVersion;
            uint256 cohortRoot;
            uint256 perRecipientAmount;
            uint256 cohortSize;
            address token;
            uint64 closeTime;
            address claimContractAddress;
            uint256 chainId;
        }
        function publishRound(RoundHeader calldata header, uint256[] calldata commitments) external;
    }

    interface IClaimContract {
        function funderUnshieldResidual(uint256 roundId) external;
    }

    interface IShieldedPool {
        function balance(address claimContract) external view returns (uint256);
    }

    interface IMockERC20 {
        function mint(address to, uint256 amount) external;
        function approve(address spender, uint256 amount) external returns (bool);
        function balanceOf(address account) external view returns (uint256);
    }

    interface IMultisig {
        function propose(address target, bytes calldata data) external returns (uint256);
        function confirm(uint256 proposalId) external;
        function execute(uint256 proposalId) external;
        function proposalCount() external view returns (uint256);
    }
}

/// When set, `Stage::play` writes the deployment and the post-setup chain state under
/// this directory, for the wasm runner (`scripts/export.sh`).
const EXPORTS: &str = "RDR_EXPORTS";

/// The round's residual becomes recoverable this long after its close time
/// (`ClaimContract.RESIDUAL_TIMELOCK_SECONDS`).
const RESIDUAL_TIMELOCK: u64 = 30 * 86_400;

pub fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A fresh anvil node on a free port with the contracts deployed into it. Blocks
/// start at `GENESIS_TIMESTAMP` and come one second apart, so every run builds the
/// same chain.
pub struct Chain {
    anvil: AnvilInstance,
    pub deployment: Deployment,
}

impl Chain {
    /// Runs `Deploy.s.sol` from anvil account 0, which also governs and operates the
    /// registry, with real or mock verifiers. The script rewrites the tracked
    /// `deployments.toml`, which is restored afterwards, also on panic.
    pub async fn spawn(mock: bool) -> Self {
        let anvil = Anvil::new()
            .args(["--timestamp", &GENESIS_TIMESTAMP.to_string()])
            .spawn();
        DynProvider::new(ProviderBuilder::new().connect_http(anvil.endpoint_url()))
            .raw_request::<_, ()>("anvil_setBlockTimestampInterval".into(), (1,))
            .await
            .expect("fixed block times");
        let root = project_root();
        let _restore = Restore::new(root.join("deployments.toml"));
        let operator = owner_addresses()[0];
        let output = Command::new("forge")
            .args([
                "script",
                "contracts/script/Deploy.s.sol:Deploy",
                "--rpc-url",
                &anvil.endpoint(),
                "--private-key",
                ANVIL_OWNER_KEYS[0],
                "--broadcast",
                // One transaction per block, so the deploy takes the same blocks on
                // every run.
                "--slow",
            ])
            .env("USE_MOCK_VERIFIER", mock.to_string())
            .env("GOVERNANCE", operator.to_string())
            .env("OPERATOR_KEY", operator.to_string())
            .env("FUNDER_RESIDUAL_DESTINATION", RESIDUAL_DESTINATION.to_string())
            // Config resolves every chain's variables eagerly.
            .env("SEPOLIA_RPC_URL", "http://localhost:8545")
            .env("CLAIM_VERIFIER_ADDRESS", Address::ZERO.to_string())
            .env("WITHDRAW_VERIFIER_ADDRESS", Address::ZERO.to_string())
            .current_dir(&root)
            .output()
            .expect("spawn forge script");
        let printed = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "forge script failed:\n{printed}");
        let address = |label: &str| -> Address {
            printed
                .lines()
                .find_map(|line| line.trim().strip_prefix(label)?.trim().parse().ok())
                .unwrap_or_else(|| panic!("no `{label}` in the forge output:\n{printed}"))
        };
        Self {
            deployment: Deployment {
                registry: address("Registry:"),
                multisig: address("Multisig (funder):"),
                pool: address("ShieldedPool:"),
                claim_contract: address("ClaimContract:"),
                factory: address("RoundFactory:"),
                token: address("MockERC20:"),
                operator,
            },
            anvil,
        }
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

    /// Sends `call` from its anvil owner account. The wallet simulates it first and
    /// does not send a call that would revert; that returns the revert data.
    pub async fn send(&self, call: &Call) -> Result<Receipt, Bytes> {
        let owner = owner_addresses()
            .iter()
            .position(|a| *a == call.from)
            .expect("an anvil owner account");
        let signer: PrivateKeySigner = ANVIL_OWNER_KEYS[owner].parse().expect("a key");
        let wallet = ProviderBuilder::new()
            .wallet(signer)
            .connect_http(self.anvil.endpoint_url());
        match wallet.send_transaction(request(call)).await {
            Ok(pending) => {
                let landed = pending.get_receipt().await.expect("a receipt");
                Ok(self.receipt(landed.transaction_hash).await)
            }
            Err(error) => Err(revert(error)),
        }
    }

    /// What `call` returns, or its revert data.
    async fn read(&self, call: &Call) -> Result<Bytes, Bytes> {
        self.provider().call(request(call)).await.map_err(revert)
    }

    /// Runs the funder multisig's propose, 4 confirmations and execute for a call to
    /// `to`. Returns the mined receipts, and the revert data of `execute` when its
    /// simulation refused it, in which case it is never sent.
    async fn multisig(
        &self,
        to: Address,
        data: Vec<u8>,
    ) -> (Vec<Receipt>, Option<Bytes>) {
        let owners = owner_addresses();
        let call = |from: Address, data: Vec<u8>| Call {
            from,
            to: self.deployment.multisig,
            data: data.into(),
        };
        let proposal = U256::from_be_slice(
            &self
                .read(&call(
                    owners[0],
                    IMultisig::proposalCountCall {}.abi_encode(),
                ))
                .await
                .expect("proposalCount"),
        );
        let mut mined = Vec::new();
        let propose = IMultisig::proposeCall {
            target: to,
            data: data.into(),
        };
        let confirm = IMultisig::confirmCall {
            proposalId: proposal,
        };
        for (from, data) in std::iter::once((owners[0], propose.abi_encode())).chain(
            owners[..FUNDER_THRESHOLD]
                .iter()
                .map(|owner| (*owner, confirm.abi_encode())),
        ) {
            mined.push(
                self.send(&call(from, data))
                    .await
                    .expect("the owners propose and confirm"),
            );
        }
        let execute = IMultisig::executeCall {
            proposalId: proposal,
        };
        match self.send(&call(owners[0], execute.abi_encode())).await {
            Ok(receipt) => {
                mined.push(receipt);
                (mined, None)
            }
            Err(revert) => (mined, Some(revert)),
        }
    }
}

fn request(call: &Call) -> TransactionRequest {
    TransactionRequest::default()
        .with_from(call.from)
        .with_to(call.to)
        .with_input(call.data.clone())
}

fn revert(error: RpcError<TransportErrorKind>) -> Bytes {
    error
        .as_error_resp()
        .and_then(|e| e.as_revert_data())
        .unwrap_or_else(|| panic!("not a revert: {error}"))
}

/// Puts back a file the deploy script rewrites.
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

/// A deployed stack, a prover and the run every call is recorded into.
pub struct Stage {
    pub chain: Chain,
    prover: TestBackend,
    pub run: Run,
}

impl Stage {
    /// Deploys, records the scenario's setup, exports the state it left when
    /// `RDR_EXPORTS` is set, then plays every move. Under mock proofs a scenario
    /// whose refusal comes from the real prover is not played: `None`.
    pub async fn play(scenario: &'static Scenario) -> Option<Self> {
        let mock = is_mock_mode();
        if mock && scenario.differs_under_mock {
            println!("{}: needs the real prover, skipped", scenario.name);
            return None;
        }
        let mut stage = Self::setup(scenario, mock).await;
        stage.export().await;
        for step in scenario.moves {
            stage.step(step).await;
        }
        Some(stage)
    }

    /// The registry operator publishes the cohort; the operator mints the round's
    /// money to the funder multisig, which approves the factory; the multisig
    /// publishes the round.
    async fn setup(scenario: &'static Scenario, mock: bool) -> Self {
        let chain = Chain::spawn(mock).await;
        let dep = chain.deployment;
        let mut run = Run::new(scenario, dep, mock);
        let header = run.round_header().clone();
        let per_recipient = U256::from_be_bytes(*header.per_recipient_amount.as_bytes());

        let publish = IRegistry::publishCohortCall {
            root: U256::from_be_bytes(header.cohort_root),
            size: U256::from(header.cohort_size),
        };
        let published = chain
            .send(&Call {
                from: dep.operator,
                to: dep.registry,
                data: publish.abi_encode().into(),
            })
            .await
            .expect("publishCohort");
        run.publish_cohort(&[published]);

        let total = per_recipient * U256::from(header.cohort_size);
        let mint = IMockERC20::mintCall {
            to: dep.multisig,
            amount: total,
        };
        let minted = chain
            .send(&Call {
                from: dep.operator,
                to: dep.token,
                data: mint.abi_encode().into(),
            })
            .await
            .expect("mint");
        let approve = IMockERC20::approveCall {
            spender: dep.factory,
            amount: total,
        };
        let (approved, refused) = chain.multisig(dep.token, approve.abi_encode()).await;
        assert!(refused.is_none(), "the multisig approves the factory");
        run.fund(&[vec![minted], approved].concat());

        let round = IRoundFactory::publishRoundCall {
            header: IRoundFactory::RoundHeader {
                roundId: U256::from_be_bytes(header.round_id),
                cohortVersion: header.cohort_version,
                cohortRoot: U256::from_be_bytes(header.cohort_root),
                perRecipientAmount: per_recipient,
                cohortSize: U256::from(header.cohort_size),
                token: header.token.into(),
                closeTime: header.close_time,
                claimContractAddress: header.claim_contract_address.into(),
                chainId: U256::from_be_bytes(*header.chain_id.as_bytes()),
            },
            commitments: run
                .commitments()
                .iter()
                .map(|c| U256::from_be_bytes(*c))
                .collect(),
        };
        let (published, refused) = chain.multisig(dep.factory, round.abi_encode()).await;
        assert!(refused.is_none(), "the multisig publishes the round");
        run.publish_round(&published);

        Self {
            chain,
            prover: TestBackend::from_env(),
            run,
        }
    }

    /// Writes `state/<scenario>.json`, the chain as setup left it, which the wasm
    /// runner loads before it plays the moves; `deployment.json`, which `Run::resume` takes;
    /// and each contract's ABI and linked code.
    async fn export(&self) {
        let Some(dir) = std::env::var_os(EXPORTS).map(PathBuf::from) else {
            return;
        };
        let provider = self.chain.provider();
        let dep = self.chain.deployment;
        let contracts = dir.join("contracts");
        fs::create_dir_all(&contracts).expect("create the contracts directory");
        for (name, address) in [
            ("ClaimContract", dep.claim_contract),
            ("ShieldedPool", dep.pool),
            ("Registry", dep.registry),
            ("RoundFactory", dep.factory),
            ("Multisig", dep.multisig),
            ("MockERC20", dep.token),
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
        fs::write(
            dir.join("deployment.json"),
            serde_json::to_string_pretty(&dep).expect("serialize"),
        )
        .expect("write the deployment");
    }

    /// Plays one move: hands a voucher over, or proves and sends a claim, and records
    /// the outcome.
    async fn step(&mut self, step: &Move<'_>) {
        if let Move::Recover { late } = *step {
            return self.recover(late).await;
        }
        let mut next = self.run.prepare(step).expect("the move prepares");
        let call = loop {
            match next {
                Prepared::Message(_) => {
                    self.run.delivered().expect("the relay opens the voucher");
                    return;
                }
                Prepared::Send(call) => break call,
                Prepared::Prove(witness) => {
                    println!("Generating {} proof...", witness.circuit());
                    match self.prove(&witness) {
                        Ok(proof) => {
                            next = self.run.call(&proof).expect("a pending claim")
                        }
                        Err(error) => {
                            self.run
                                .unprovable(&error)
                                .expect("the trace has copy for the refusal");
                            return;
                        }
                    }
                }
            }
        };
        match self.chain.send(&call).await {
            Ok(receipt) => self.run.landed(&receipt).map(drop),
            Err(revert) => self.run.refused(&revert).map(drop),
        }
        .expect("the trace has copy for the outcome");
    }

    fn prove(&self, witness: &Witness) -> Result<Vec<u8>, String> {
        match witness {
            Witness::Claim(w) => self.prover.generate_claim_proof(w),
            Witness::Withdraw(w) => self.prover.generate_pool_withdraw_proof(w),
        }
        .map_err(|e| e.to_string())
    }

    /// The funder multisig's owners ask for the round's residual. `late` first moves
    /// the next block past the close time plus the timelock, when it is not there yet.
    async fn recover(&mut self, late: bool) {
        let header = self.run.round_header().clone();
        let provider = self.chain.provider();
        let target = header.close_time + RESIDUAL_TIMELOCK + 60;
        let latest = provider
            .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
            .await
            .expect("eth_getBlockByNumber")
            .expect("a latest block");
        if late && latest.header.timestamp < target {
            provider
                .raw_request::<_, serde_json::Value>(
                    "evm_setNextBlockTimestamp".into(),
                    (target,),
                )
                .await
                .expect("evm_setNextBlockTimestamp");
        }
        let dep = self.chain.deployment;
        let recover = IClaimContract::funderUnshieldResidualCall {
            roundId: U256::from_be_bytes(header.round_id),
        }
        .abi_encode();
        let (mined, execute) = self
            .chain
            .multisig(dep.claim_contract, recover.clone())
            .await;
        match execute {
            None => self.run.recovered(&mined),
            Some(execute) => {
                // `Multisig.execute` reverts with `ExecutionFailed()` whatever the inner
                // call's reason; the multisig's own call names it.
                let inner = self
                    .chain
                    .read(&Call {
                        from: dep.multisig,
                        to: dep.claim_contract,
                        data: recover.into(),
                    })
                    .await
                    .expect_err("the residual call reverts");
                self.run.recovery_refused(&mined, &execute, &inner);
            }
        }
    }

    pub async fn balance(&self, account: Address) -> U256 {
        let balance_of = IMockERC20::balanceOfCall { account };
        let out = self
            .chain
            .read(&Call {
                from: Address::ZERO,
                to: self.chain.deployment.token,
                data: balance_of.abi_encode().into(),
            })
            .await
            .expect("balanceOf");
        U256::from_be_slice(&out)
    }

    /// The claim contract's balance in the pool.
    pub async fn pool_balance(&self) -> U256 {
        let dep = self.chain.deployment;
        let balance = IShieldedPool::balanceCall {
            claimContract: dep.claim_contract,
        };
        let out = self
            .chain
            .read(&Call {
                from: Address::ZERO,
                to: dep.pool,
                data: balance.abi_encode().into(),
            })
            .await
            .expect("balance");
        U256::from_be_slice(&out)
    }

    /// Checks the trace. With `--features trace` it writes the file; without it, it
    /// compares the copy with the committed file and fails on any drift.
    pub fn finish(self) {
        let path = project_root()
            .join("traces")
            .join(format!("{}.jsonl", self.run.scenario().name));
        let mock = self.run.mock();
        let recorder = self.run.into_recorder();
        if cfg!(feature = "trace") {
            assert!(
                !mock,
                "traces/ takes real proofs only; unset RDR_USE_MOCK_PROOFS to record"
            );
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
