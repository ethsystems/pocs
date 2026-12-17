# Changelog

All notable changes to this repository are documented in this file.

Format based on [Keep a Changelog](https://keepachangelog.com/). Since this is a PoC repository (not versioned releases), entries are organized by date.

## How to Update

When making changes, add an entry under the appropriate date heading:

```markdown
## YYYY-MM-DD

### [poc-name] or [repo]
- **Added**: New features or files
- **Changed**: Modifications to existing functionality
- **Fixed**: Bug fixes
- **Removed**: Deleted features or files
```

Use `[repo]` for repository-wide changes (CI, templates, docs).

---

## Unreleased

### [shielded-pool-compliance]
- **Fixed**: after `setAttestationRegistry`, a running client fails before proving instead of having its proof reverted after it.

### [trace-recorder]
- **Added**: optional `slot` and `context` on a sealed note, for sealring 0.4 suite v2 envelopes with several readers. Existing traces are unchanged.
- **Added**: an optional `contracts` list in the trace header, so a trace can name each contract it calls by chain and address. Consumers show the label instead of a bare address. Header literals in the PoCs that record traces declare it empty for now.
- **Added**: trace format v2 adds header `chapters` with a preview and recap, and `plain.label` and `plain.command`; a new `trace-consumer` wasm crate checks traces and opens sealed notes.
- **Changed**: the six live kits move their domain and trace code into a `core/` crate that builds for wasm32, resumes a committed trace and records deterministically; their traces are recorded again, and `scripts/export.sh` builds what a consumer needs.

### [private-broadcasting]
- **Changed**: the encrypted mempool PoC is paused. The group README and the scope in `encrypted-mempool/SPEC.md` say so; its protocol design is not published.
- **Added**: `README.md` and `REQUIREMENTS.md` for private transaction broadcasting. The first PoC is an encrypted mempool on a permissioned chain, with a private relay and a plaintext mempool as baselines; its scope is in `encrypted-mempool/SPEC.md`, whose protocol sections are still to come.

### [private-mmf]
- **Added**: six shielded-notes stories recorded as demo traces in `shielded-notes/traces/`, in trace format version 2: day one's three subscriptions, a transfer with custody approval, a redemption, a freeze then a release, a freeze then a seizure, and a lock-up. Every step has `plain` copy, and `state` artifacts carry what the format has no place for: the pool's totals and multiplier, each holding valued in shares, the transfer agent's register, and the day's orders, closed at a 14:00 UTC cut-off. Every run of `tests/stories.rs` checks its trace, and fails when `tests/common/trace.rs` no longer says what the committed trace says. The `trace` feature writes the traces, and refuses to under mock proofs. `tests/committed_traces.rs` checks every committed trace without a chain or a prover.
- **Added**: `ViewingKey::from_secret`, so a trace can use the fixed keys its header prints.
- **Breaking**: `checkpoint(epoch, registerHash, expectedUnits)` takes the epoch, refuses any but the current one (`WrongEpoch`) and emits it, so the event names the epoch whose salt opens the register hash. It is also `nonReentrant`, so a call from inside the pool's token call cannot read `m` mid-operation and latch a false halt.
- **Changed**: the custody keys sit behind a `DigestSigner` port, which an HSM or MPC adapter implements, and `CustodySigner` is the policy in front of it. The policy rebuilds each plan and registration before signing, signs only its role's path, refuses an `nk` already registered for another pool, makes each signature's `s` low and verifies it, and can hold a payee list of owner values and withdrawal addresses. `PlanSigner` is removed. The transfer agent takes its own key and claim key through `TransferAgent::with_keys`, keeps its register keys in a `RegisterKeyring`, and makes claims in two steps (`prepare_claim`, `finish_claim`) for an approval that takes time. It keeps only `pk`, `nk` and `vpk` for its padding owner values, witnesses print their public inputs only, and the register key and the feed's per-proof secret are distinct types.
- **Changed**: the constructor and `setVerifier` require code at the verifier address (`NoCode`), and a withdrawal to the pool itself reverts (`RecipientIsPool`); the wallet refuses one before it signs or proves.
- **Changed**: the test chain runs the Osaka hardfork, mainnet's since Fusaka, which reprices the MODEXP precompile the optimized verifiers call; the SPEC's Measured Costs and the README name it. The Rust binding of the verifiers' errors matches the optimized verifiers, and a unit test checks it against their selector constants.
- **Changed**: SPEC: a fresh `nk` and `vk` per pool; the transfer's ordering, with the recipient payload before the signature and the register feed after it; the 64-byte low-`s` signature format; the recipient payload's `sealring` suite and tag; governance powers and events; the register hash's reserved IDs; the register feed's scalars as two range-checked 128-bit limbs below Grumpkin's group order, with the secp256k1 and Grumpkin generators named apart; and a Limitations entry on revoking one holder at once.
- **Added**: REQUIREMENTS 5.8, Liveness: each configuration states what holders can do while the transfer agent is not operating, and how operation resumes.
- **Fixed**: the end-to-end flows start the chain at a fixed time, so a run across midnight UTC no longer fails, and the freeze flow's assertion checks the freeze's own output. A signature that does not verify fails before a witness is built, a failed `finish_claim` can be retried, and the investor ID `unknown` is refused, since it would merge with the notes of unknown owners.

### [private-repo]
- **Added**: `eez-member` implementation of the SPEC, on RISC Zero 3.1 and anvil:
  - the leg statement, a GBP-for-EUR swap rule and the batch statement as guests;
  - the policy contract and the proof adapter, deployed with EEZ;
  - every party with its own keys and a chainfold follower;
  - a demo of every SPEC 6 phase.

  The demo runs natively with mock seals, in dev mode with each guest's journal checked against the native output, or with real proofs and Groth16 batch seals verified on chain.
- **Added**: `eez-member` demo traces of three storylines: a trading day across two zones, a loan default with a collateral claim, and a stress run with forced inclusion, a halt and an adapter switch. The traces also show refused actions: a swap without its rule proof, a draw over the credit limit and an early claim. Every run of `tests/traces.rs` checks its trace.
- **Changed**: `eez-member` seals note and leg ciphertexts with sealring 0.4 suite v2 through its own k256 0.13 adapter, which the guest accelerates. The ciphertexts and the leg data grow; SPEC 4.9 and the README's cycle counts are updated.
- **Added**: the three `eez-member` traces in `traces/`, with real Groth16 proofs and sealed notes, and `tests/committed_traces.rs`, which checks them.

### [private-payment]
- **Changed**: shielded-pool-compliance routes its swap points through versioned enums in `core/`: `HashScheme`, `PublicInputEncoding`, `PayloadFormat`, `NoteCipher`, `AuditCipher` and `ProofSystem`, each with only its classical variant (`PoseidonBn254V1`, `Bn254FieldV1`, `V1`, `SealringK256V1` for both ciphers, `UltraHonkV1`), and `PolicyVersion::{V1, V2}`. A `Profile` bundles them, and `DeploymentProfile::UltraHonkPoseidonV1` (code `0x01`) names it; `Wallet`, `Auditor`, `EthereumRpc` and the scenario runner (`scenario::PROFILE`) take one, and the in-memory and persistent trees hash nodes through one `lean_tree::NodeHasher`. The contracts hash the commitment and attestation trees through their own copy of the zk-kit LeanIMT, and check the payload commitment and public inputs, by the matching Solidity enums, whose code 0 is `Invalid`; the revocation tree and the attestation leaf stay Poseidon-only. The pool adds two public constant getters, `PROOF_SYSTEM` (`UltraHonkV1`, `0x01`) and `DEPLOYMENT_PROFILE` (`UltraHonkPoseidonV1`, `0x01`): an additive ABI change, with the storage layout of the pool and the registry unchanged. `adapters::bb_prover` builds only with the `bb-prover` feature, on by default, and sealring is 0.4.0 from crates.io; its k256 envelopes are byte-identical to 0.3.0's. The Rust API breaks for a caller: every derivation and constructor takes the `HashScheme`, cipher or `PayloadFormat` it uses (among them `Payload::new` and `Payload::decode`, `RotorMerkleTree::open`, and the viewing keys' `random` and `from_bytes`); `TxFacts`, `policy_source_hash`, `state_tag`, `commit` and `tag_file::{render, parse}` use `Bytes32` instead of `Fr`, with `state_tag` and `commit` returning `Result<Bytes32>`; the viewing pubkeys' `from_sec1_bytes` and `to_sec1_bytes` become `from_bytes(cipher, ..)` and `to_bytes`; `Poseidon1Hasher` becomes `NodeHasher` and `bytes32_to_hash` is removed; `crypto::encryption::{encrypt, decrypt}` become `pub(crate)`; `require_canonical` becomes a method of `PublicInputEncoding`; `LeanTree`, `RevocationTree` and `Payload` lose their `Default` impls; and a `--no-default-features` build has no barretenberg prover. No hash, commitment, calldata byte or proof changes; pool and registry gas moves slightly, so the `gas_used` figures in `traces/` are stale until the traces are recorded again.
- **Added**: shielded-pool-compliance carries the post-quantum variants (`HashScheme::KeccakPqspV1`, `PublicInputEncoding::Bytes32WordsV1`, the `SealringXWingV1` note and audit ciphers, `ProofSystem::Binius64R10V1`, `TreeCap` and `DeploymentProfile::Binius64KeccakV1`), checks its deployment profile and its verifiers' proof system on chain, and mirrors policy v2 in the wallet; `vectors/encodings-v1.json` holds the Keccak profile's encoding test vectors. On the client, `EthereumRpc` refuses a pool whose `DEPLOYMENT_PROFILE` is not the caller's profile, and `Wallet::new` refuses keys and trees of another profile. The registry now refuses `NO_COUNTERPARTY` and `NO_EXIT` as attestation subjects under Poseidon too, and both profiles cap the trees at their circuit depth (`TreeCap::CircuitDepthV1`, code 1), so a Poseidon registry stops issuing at 2^20 attestations and a Poseidon pool at 2^32 commitments: behaviour changes for Poseidon deployments. The timelock can switch the pool's attestation registry (`setAttestationRegistry`), and `EthereumRpc::new` reads the registry from the pool instead of taking it. The pool and registry constructors change (`ConstructorParams` and the profile arguments), and the pool appends an `attestationRegistry` storage slot.
- **Added**: shielded-pool-pq, the compliance pool with tagged Keccak-256 hashes, Binius64 (profile R10) proofs verified on chain, and X-Wing note encryption. Its SPEC is a profile of the shielded-pool-compliance SPEC, with a soundness figure conditional on three results proved in-house. All seven circuit builds deploy as split verifiers under the EIP-170 limit, with VKs, setup files and proofs pinned by SHA-256. 14 of the compliance pool's scenario tests run against its contracts on the mock prover, and an anvil end-to-end test runs a policy upgrade with mock or live proofs. A pool call costs 5.3M to 5.8M gas, and a proof takes 7 to 48 minutes on 4 threads. shielded-pool-compliance's `traces/` are re-recorded with real proofs, since its gas figures moved.
- **Added**: shielded-pool-compliance trace `compliance_upgrade_refuses_old_transfer`: governance swaps in a policy that hard-blocks single payments over the threshold, and a payment the old policy let through is refused afterwards. The test builds the v2 circuits and verifiers from `circuits/upgrade/policy.nr` at run time.

### [repo]
- **Added**: demo traces from real proofs for shielded-pool (3), shielded-pool-extension (5), resilient-disbursement-rails (8), resilient-private-identity (4), resilient-civic-participation (6), tee_swap (4) and diy-validium (7). Each test run re-checks its trace; `--features trace` re-records it.
- **Fixed**: diy-validium's membership guest serialized its journal word by word, so it never matched the 64 bytes the bridge checks; `e2e_escape_hatch` deposited for one account only.
- **Changed**: diy-validium deploys the real `RiscZeroGroth16Verifier` when `REAL_VERIFIER=true`.

### [private-payment]
- **Fixed**: README transfer gas matches BENCHMARK.md (~181K + ~730K verification, was ~2.6M).

### [repo]
- **Changed**: every Noir PoC moves to nargo 1.0.0 and bb 6.0.0, and to `barretenberg-rs` 6.0.0 where it proves in-process (shielded-pool, shielded-pool-compliance, shielded-notes). Every `bb` call uses `-t evm`, and every `generate-verifiers.sh` passes `write_solidity_verifier -t evm --optimized`: the assembly verifier for the same zero-knowledge flavor. The proofs do not change, and `verify()` costs 71-81% less gas. A shielded-pool-compliance deposit goes from 4.31M to 1.26M gas, a transfer from 4.50M to 1.37M.
- **Changed**: Noir libraries move to versions that compile on 1.0.0, which removed `u1`: `poseidon` v0.4.0, `binary_merkle_root` v0.0.2, `noir_bigcurve` v0.15.0, `bignum` v0.11.0 and `bb_proof_verification` v6.0.0. Hash outputs are unchanged: the committed Prover.toml files and the Rust and Solidity parity tests pass as before.
- **Changed**: the proof fixtures, the shielded-pool-compliance traces and the shielded-notes cost tables are regenerated or re-measured. The custom-utxo CI workflow pins the new versions and the renamed `noir-x86_64-unknown-linux-gnu.tar.gz` asset. The template pins the same toolchain.
- **Fixed**: the custom-utxo wallet passed the witness to `bb prove` without its `.gz` extension, so proving always failed. The tee_swap verifier script ran `nargo check`, which writes no artifact. The shielded-pool-compliance `RealVerifier.t.sol` fixture no longer matched its verifier.

### [private-bond]
- **Fixed**: `custom-utxo`'s committed `Verifier.sol` took 5 public inputs while the circuit has 8, so no real proof could pass `transfer`, `burn` or `atomicSwap` (reported by @Himess in ethsystems/pocs#79). The verifier is regenerated, and all three functions send the 8 inputs in circuit order, with positions named by a `BondPublicInputs` library. `burn` builds the maturity date and the redeem flag into the inputs it verifies, so the maturity gate checks the proven date and a transfer proof cannot redeem; its `isRedeem` parameter is removed. `transfer` takes the maturity date and, like `atomicSwap`, rejects a bond at or past it. `atomicSwap` rejects a leg whose redeem flag is 1, and checks and records both nullifiers of each leg.
- **Changed**: the circuit checks Merkle membership only for inputs with non-zero value, and the wallet pads a single-note spend with a zero-value note under a fresh salt instead of a per-owner tree leaf. The fixed padding note repeated its nullifier: recording both nullifiers rejected its second use, and recording only the first let a real note in the second slot be spent again. Input 0 must carry value, since two padding inputs would check nothing against the tree. As a result `burn` accepts no proof: its redeem flag needs all outputs, and so all inputs, to be zero. Redemption needs its own circuit rule.
- **Added**: `scripts/generate-verifiers.sh`, which pins nargo 1.0.0-beta.19 and bb 4.0.0-nightly.20260120 and regenerates the verifier together with a real-proof fixture proved from `circuits/Fixture.toml`. `contracts/test/RealVerifier.t.sol` runs that proof through the real verifier and `PrivateBond`.
- **Added**: CI for `custom-utxo` (`.github/workflows/private-bond-custom-utxo.yml`): `nargo test`, `forge test` including the real-proof suite, and a check that rerunning `scripts/generate-verifiers.sh` leaves `Verifier.sol` unchanged. It pins nargo 1.0.0-beta.19, bb 4.0.0-nightly.20260120 and Foundry v1.3.6.

### [repo]
- **Removed**: `trace-recorder` reads schema 2 only. A schema 1 trace fails rule 12.
- **Changed**: the trace format is version 2. A step can carry `plain` copy (a business title, a description, and what each observer sees, in words) and a `phase` that marks setup steps, which come before the scenario's flow. The header can declare `terms`, protocol words with what they mean. Rule 14 checks the copy, and SPEC Section 5.7 says how to write it and how a consumer presents it.
- **Added**: `crates/trace-recorder`, which writes and validates JSONL demo traces, each one recorded run of a PoC scenario. `SPEC.md` defines the format and its validation rules; `README.md` explains how to add a PoC. Before it writes, a producer runs every check a consumer runs: the rules, then each note opening under its key and each balance summing to its notes. A trace names what its run simplifies, whether its proofs are mocks, and each circuit's public inputs, and a verified proof must sit in its transaction's calldata.

### [shielded-pool-compliance]
- **Changed**: the five traces are re-recorded as schema 2. Every step has `plain` copy for business readers, the cohort and funding steps are setup steps, and the header explains "shielded pool" and "compliance records". The public observer is labelled "The public". The stale-trace check also covers each step's phase and copy, and the terms.
- **Added**: five recorded end-to-end scenarios in `traces/` (deposit, transfer with change, gated withdraw with a blocked destination, the blocked-funds claim, and the audit committee's reconstruction). Every run of those tests records and checks its trace, and fails when `tests/common/trace.rs` no longer says what the committed trace says. The `trace` feature writes the traces, and refuses to under mock proofs. `tests/committed_traces.rs` checks every committed trace without a chain or a prover.
- **Fixed**: SPEC frontmatter names the private-payments use case, matching the README.
- **Fixed**: an attestation read made with no new block since the last one asked the node for logs over `from > to`, which geth and current anvil reject with "invalid block range params". The registry fold now skips the query when no block has landed. `cohort_issued` failed on this.

### [shielded-pool]
- **Changed**: verifier changes go through a two-day timelock (2/SHIELDED-POOL section 6.1). `setVerifier` is replaced by `proposeVerifier`, `applyVerifier` and `cancelVerifier`, all owner-only. `proposeVerifier` rejects an address with no code and pins its code hash; `applyVerifier` succeeds from maturity (`VERIFIER_DELAY`, 2 days after the proposal) through `VERIFIER_APPLY_WINDOW` (1 day) after it, both ends inclusive, and rejects a proposal whose code changed. A matured proposal that misses its window lapses. `applyVerifier` still emits `VerifierUpdated`; `VerifierProposed` (with the pinned code hash) and `VerifierCancelled` are new. Three storage slots are appended after `owner`.
- **Fixed**: `withdraw` no longer checks `supportedTokens`, so removing a token does not freeze existing notes in that token (2/SHIELDED-POOL section 4.4). Deposits still require a supported token.
- **Added**: owner powers table and deployment conditions in `SPEC.md` and `README.md`.

### [private-mmf]
- **Added**: the shielded-notes implementation in `shielded-notes/`: Noir circuits for deposit, transfer and withdraw; the pool and attestation registry contracts with their generated verifiers; and a Rust library with the investor's wallet, the transfer agent and the chain client. End-to-end flows run on anvil with mock and real proofs, and `tests/bench.rs` measures proving time and gas.
- **Added**: `shielded-notes/SPEC.md`: notes in an omnibus pool on shielded-pool-compliance, a multiplier derived on-chain from the pool's balance and units, the transfer agent as the single attester with a register feed bound in-circuit and a claim path for freeze and seizure, and ECDSA secp256k1 plan signatures checked in-circuit, so spend keys can stay in HSM or MPC custody.
- **Added**: approach folder for the private money market fund PoC: `REQUIREMENTS.md` (shared requirements), `README.md` (scope, PoC list, assumptions, threat model) and a stub `shielded-notes/SPEC.md`.

### [tee_swap]
- **Changed**: the testnet chain indexer folds through `chainfold` 0.3 instead of a hand-rolled poll loop. Total order over (block, log index) and positional dedup are now engine-enforced, and a reorg bisects the observed-block ring to roll back to a retained checkpoint. A watch channel carries fold snapshots in place of the `Notify`/`AtomicBool` signalling; the alloy log source and the poll thread live in the PoC. `ChainIndexer`'s public API is unchanged.
- **Changed**: toolchain moved to 1.95.0, matching `chainfold`'s `rust-version`.

### [shielded-pool-compliance]
- **Changed**: proving links `libbarretenberg` in-process through `barretenberg-rs`'s `ffi` backend instead of spawning the `bb` binary and piping msgpack to it. The `bb` binary is now a prerequisite only for `scripts/generate-verifiers.sh`. Linking the library skips `bb`'s startup, so `BbProver::new` installs the BN254 SRS itself, fetching the prefix it needs into `~/.bb-crs` (the cache `bb` keeps, `BB_CRS_PATH` overrides) when that cache is short. `BbProver::new` no longer takes a `bb` path.
- **Changed**: attestation registry reads fold incrementally through a `chainfold` 0.3 engine, replacing the full event-log rescan that ran on every `current_attestation` call. Each read applies a batch carrying the cursor block's current header, so a reorg is caught by the boundary check and rebuilds from genesis only then.

### [binius-mayo]
- **Breaking**: moved to [ethsystems/mono](https://github.com/ethsystems/mono/pull/17)

### [custom-utxo]
- **Breaking**: the envelope format and the serde shape changed, so any notes/memos/vouchers encrypted or stored on-chain previously are undecryptable by the new code. 

### [resilient-disbursement-rails]
- **Breaking**: the envelope format and the serde shape changed, so any notes/memos/vouchers encrypted or stored on-chain previously are undecryptable by the new code. 

### [shielded-pool-compliance]
- **Breaking**: the envelope format and the serde shape changed, so any notes/memos/vouchers encrypted or stored on-chain previously are undecryptable by the new code. 

### [shielded-pool-extension]
- **Breaking**: the envelope format and the serde shape changed, so any notes/memos/vouchers encrypted or stored on-chain previously are undecryptable by the new code. 

### [shielded-pool]
- **Fixed**: the transfer circuit range-checks the ballast input's proof length. A zero-amount input 1 skipped the whole Merkle helper, including the `proof_length <= MAX_DEPTH` assert, so an out-of-range length was accepted for ballast; spec 2/SHIELDED-POOL 5.3 requires the check unconditionally and permits skipping only the inclusion equation. TransferVerifier regenerated (N and LOG_N unchanged).
- **Fixed**: `ChannelRegistry` clones share the routing map. The manual `Clone` returned an empty registry and `register` stored that clone in the returned `Channel`, so every send through a registered channel failed with `RecipientNotFound`. The map now lives in an `Arc` and `Clone` is derived; method signatures are unchanged.
- **Breaking**: the envelope format and the serde shape changed, so any notes/memos/vouchers encrypted or stored on-chain previously are undecryptable by the new code. 
- **Fixed**: `deposit`, `transfer`, and `withdraw` are `nonReentrant` (OpenZeppelin `ReentrancyGuard`), and `Deposit` is emitted before the ERC-20 pull so a hook-bearing token cannot interleave an insertion ahead of the event (spec 2/SHIELDED-POOL 4.6).
- **Fixed**: the transfer circuit gives each input its own Merkle proof length (`proof_length_0`, `proof_length_1`), and all three circuits range-check the proof length against the tree depth (spec 2/SHIELDED-POOL 5.3).
- **Breaking**: the deposit circuit binds the spending key (`owner_pubkey == poseidon1(spending_key)`) and takes a `funding_address` public input; `ShieldedPool.deposit` gains an `address fundingAddress` parameter, requires `msg.sender == fundingAddress`, and pulls tokens from it. The guard is needed because the circuit does not constrain the funding address: without it any attested key holder could deposit against another address's outstanding approval. Relayed deposits need a funding-address authorisation signature (not implemented). Before, `owner_pubkey` was a free witness and anyone could build a deposit proof for any attested key from public registry data (spec 2/SHIELDED-POOL 5.3, deposit constraint 1). `DepositWitness::new` takes the spending key and funding address. Verifier regenerated.
- **Fixed**: the encrypted payload is bound to the proof. Deposit and transfer circuits take a `payload_hash` public input (`keccak256(payload) mod p`); `ShieldedPool` recomputes it from the submitted bytes (`payloadCommitment`) and passes it to the verifier, so a relayer that garbles the payload cannot land the operation (spec 2/SHIELDED-POOL 4.6). `DepositWitness::new` and `TransferWitness::new` take the encrypted payload. Verifiers regenerated.
- **Fixed**: circuit amounts are now u128 (transfer witnesses, overflow-checked addition) and the public `amount` of deposit and withdraw is range-checked in-circuit to `< 2^128`. Before, transfer amounts were u64 and the deposit amount was an unchecked field element (spec 2/SHIELDED-POOL 5.3). Verifiers regenerated.
- **Added**: a Noir fixture for the ungated deposit statement of 2/SHIELDED-POOL, in `tests/core_deposit/`. Eight tests cover the commitment relation, the u128 amount bound, and five rejection cases, against a free owner public key. The circuit joins the Nargo workspace, so `nargo test --workspace` runs it. `cargo test --test core_deposit_fixture` proves both deposit statements with Barretenberg FFI and checks that each of the five core public inputs is bound, and that neither deposit mode verifies under the other's key. The attested PoC is unchanged, and the fixture does not establish core-only conformance.

### [repo]
- **Changed**: README PoC table synced with current `pocs/` (added `private-identity`, linked published writeups, updated statuses)

### [shielded-pool-compliance]
- **Added**: Compliance extension to the shielded pool: attested-issuer velocity screening compiled into the gated circuits, a per-account per-epoch compliance note chained through the commitment tree, attestation expiry as the revocation mechanism, and a blocked-funds exit for lapsed or policy-blocked accounts. Noir circuits, Solidity contracts, and a Rust wallet/auditor client.

### [diy-validium]
- **Fixed**: `escapeWithdraw` replay at non-canonical leaf indices. `_verifyMerkleProof` consumed only `proof.length` bits of `leafIndex` while `claimed` was keyed on the full `uint256`, so one valid `(leaf, proof)` pair re-verified at `leafIndex + k * 2^depth` and drained the bridge. The verifier now requires the index to be fully consumed. Reported by Semih Civelek.
- **Changed**: IMAGE_IDs from hardcoded `bytes32(0)` constants to immutable constructor params in all contracts
- **Added**: `risc0-ethereum-contracts` for real seal encoding in E2E test
- **Added**: E2E test passes real IMAGE_IDs and encoded seals when guest ELFs are compiled

### [private-bond]
- **Added**: `privacy-l2` — Stablecoin contract (minimal private ERC20 for DvP payment leg)
- **Added**: `privacy-l2` — DvP contract (atomic bond↔stablecoin swap via authwit)
- **Added**: `privacy-l2` — Noir-native tests using Aztec `TestEnvironment` (8 tests)
- **Changed**: `privacy-l2` — Restructured `contracts/` into Nargo workspace
- Pending: `fhe` approach

---

## 2025-01-26

### [private-bond]
- **Added**: `custom-utxo` approach — EVM-based UTXO model with Noir ZK circuits
- **Added**: `privacy-l2` approach — Aztec L2 native privacy implementation
- **Added**: Shared `REQUIREMENTS.md` derived from ethsystems/map use case

### [repo]
- **Added**: Project documentation (`CLAUDE.md`, `CONTRIBUTING.md`)
- **Added**: PoC template structure in `pocs/_template/`
- **Added**: CI workflow for structure validation
