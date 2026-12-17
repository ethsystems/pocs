# Shielded Pool PQ: Post-Quantum Proofs for the Compliance Pool

> **Status:** Complete
> **Privacy primitive:** the [compliance pool](../shielded-pool-compliance/) with tagged Keccak-256 hashes, Binius64 proofs and X-Wing note encryption.

[SPEC.md](SPEC.md), a profile of the compliance pool's spec, is the authoritative document.

These implementations are proofs of concept for research and evaluation only. Do not use them in production.

The proofs' soundness bound is conditional on three results proved in-house and checked by internal review only, as [SPEC.md](SPEC.md#security-model) states.

## What is here

The compliance pool's contracts under `DeploymentProfile.Binius64KeccakV1`, with Binius64 (profile R10) verifiers behind `BiniusVerifierAdapter`, and the compliance pool's wallet, authority and auditor under `Profile::BINIUS64_KECCAK_V1`. [SPEC.md](SPEC.md#versioned-enums) lists every enum and its code.

- `src/binius_prover.rs`: `BiniusProver`, the `Prover` for `ProofSystem::Binius64R10V1`. `prove` maps the request to a `pq-gated-circuit` witness (`src/witness.rs`), proves it with the build's committed setup and returns the proof field. `verify` runs the Rust verifier on that field (`src/transcript.rs`).
- `contracts/script/Deploy.s.sol`: deploys the Keccak registry and pool, a `MockERC20`, and per circuit a mock verifier (chain 31337 only) or the split verifier: one shared `GMTables_0`/`GMTables_1` pair, then per build `VerifierFE`, `SetupCap`, `Verifier` and the adapter, after checking the creation code against `contracts/script/BiniusBuildPins.sol`. It also deploys the policy v2 `CompositeVerifier` for the upgrade.
- `contracts/script/CheckBiniusAdapter.s.sol`: the pool owner's check of a deployed adapter against its build's generated `.hex` files and `BiniusBuildPins.sol`, before `setPolicy` or `setUngatedWithdrawVerifier` names it, as [SPEC.md](SPEC.md#verifier-split) requires.
- `contracts/verifiers/<stem>/build.toml`: each build's pins. The split verifier's creation code, the committed proof field and its inputs are generated next to it as `.hex` files, which git ignores.
- `crates/`: the VK generator (`pq-setup`), the Yul verifier generators (`pq-yulgen`, `pq-yulgen-fe`, which support only `D0 = 20` with fold arity 4 and refuse any other VK), the VK and calldata format (`pq-calldata`), the assembler of the verifier's EVM blobs (`pq-asm`, which pins each blob's SHA-256 and runs it on an EVM interpreter against a Rust reference), the Keccak hash suite (`pq-keccak-suite`) and the circuits with each build's committed VK, setup and proof (`pq-gated-circuit`). They build against [`ethsystems/binius64`](https://github.com/ethsystems/binius64/tree/eb1c6c7201a93f9e2943695cfb501fe42566c64b) at `eb1c6c7`.
- Encoding vectors: the compliance pool's [`vectors/encodings-v1.json`](../shielded-pool-compliance/vectors/encodings-v1.json), pinned by SHA-256 in `pq-gated-circuit`'s KAT.

### The cross-PoC import

This PoC imports the compliance pool: Rust depends on `shielded-pool-compliance-core` (no barretenberg), the tests use the root crate with default features off, and Foundry imports its contracts and test suites through the `spc/` remapping.

These compliance pool scenario tests run against this PoC's contracts: `aggregate_threshold_flag`, `attestation_lapse_rollover`, `attestation_overlap_rollover`, `audit_payload_tamper_detected`, `auditor_reconstructs_chain`, `chain_writer_confirms_receipts`, `claim_blocked_funds`, `cohort_issued`, `deposit_mints_compliance_note`, `gated_withdraw_and_blocked_destination`, `payload_substitution_rejected`, `stale_epoch_proof_rejected`, `transfer_two_inputs_unequal_depth` and `transfer_with_change`. `compliance_upgrade_refuses_old_transfer` is this PoC's own version, with policy v2 of `pq-gated-circuit`. `chain_reads_pinned_to_one_block` is not included.

## Cryptographic assumptions and threat model

[SPEC.md](SPEC.md#security-model) is authoritative. It keeps the compliance pool's [Security Model](../shielded-pool-compliance/SPEC.md#security-model) and changes the primitives:

| Primitive | Instantiation | Assumption |
|---|---|---|
| Hashes (notes, nullifiers, trees, compliance state, policy source, payload) | Keccak-256 with a distinct tag per use | Collision and preimage resistance |
| Proving system | Binius64, profile R10, from the [`ethsystems/binius64`](https://github.com/ethsystems/binius64/tree/eb1c6c7201a93f9e2943695cfb501fe42566c64b) fork | Soundness of `t·2^-100` for `t ≤ 2^100` classical random-oracle queries, conditional on three results proved in-house (Theorems A and G, Lemma 1). It is a classical figure, and no quantum (QROM) bound is derived: a generic quadratic quantum speed-up applies to the whole search for an accepting proof, not only the grinds, so expect about 50 bits against a quantum adversary. Knowledge soundness has no derived bound. Statistical zero knowledge with advantage at most `t·2^-117.91`, derived in-house. No trusted setup |
| Fiat–Shamir | Keccak-256 challenger over the transcript, with proof-of-work grinds | Keccak-256 modelled as a random oracle |
| Note encryption | X-Wing (ML-KEM-768 with X25519) | A note stays confidential while either ML-KEM-768 or X25519 holds |
| Audit channel | X-Wing to a single key, standing in for the compliance pool's threshold committee | One key holder, or anyone who obtains the key, reads every compliance note in every epoch |
| Verifier contracts | Generated Yul, internal review only | A `Verifier` bug that accepts a false proof lets a prover withdraw tokens that no note holds, until the pool owner replaces the adapter through the timelock |

Trusted parties keep their compliance pool roles. Governance, the pool owner behind the timelock, also rebuilds each verifier's creation code from its VK and checks the deployed adapter against it on chain before it names the adapter, as [SPEC.md](SPEC.md#verifier-split) requires. A compromised attester admits keys it controls until it is revoked.

Only the proofs, the hashes and the note encryption are post-quantum: governance, the timelock controller, the guardian, the curator, the committee, the attesters, the users and the token still authenticate with secp256k1 ECDSA. A quantum adversary that recovers the timelock controller's keys can name its own adapter with `setPolicy` and drain the pool after the delay, and one that recovers an attester's key can admit its own keys.

An observer sees what an observer of the compliance pool sees: each deposit and withdrawal with its token, amount and address, the attested cohort, the nullifiers, velocity nullifier and new commitments of each move, and the ciphertexts. It does not learn the amount, sender or recipient of a transfer. A proof carries no chain identifier, so after a chain split an observer links a subject's operations across both sides.

## Prerequisites

- Rust 1.98.1 (pinned in `rust-toolchain.toml`)
- [Foundry](https://getfoundry.sh/) with solc 0.8.36 (`forge`, `anvil`)
- [Nargo](https://noir-lang.org/docs/getting_started/noir_installation) 1.0.0, only for the differential test

## Build and test

```bash
cd pocs/private-payment/shielded-pool-pq
forge soldeer install
cargo test --release --test verifier_artifacts -- --ignored write_artifacts   # generates contracts/verifiers/*/*.hex (needs solc 0.8.36)
forge test                                                                    # contract suites under Keccak, canonicalization, the real verifiers, the policy upgrade
VCCM_USE_MOCK_PROOFS=1 cargo test --release --workspace --features test-mocks # the crates, pq-asm's blob pins, the KATs, the adapter, the artifacts, parity, the scenarios
```

Without `--workspace`, `cargo test` runs only the root crate's tests.

The scenarios each spawn their own `anvil` and deploy with `forge script`. They use mock verifiers, and the harness checks each request against its Binius64 circuit, every constraint included, before the mock proves it.

The end-to-end test runs a policy upgrade on one chain. Alice deposits and pays Bob under policy v1. After policy v2 takes over, a payment proved under v1 is refused with `WrongPolicySourceHash` and the same payment under v2 lands, and the v2 circuit refuses a payment over the single-transaction threshold. Bob then withdraws, and Alice exits through the ungated path. The suite above runs it on the mock prover. The live run proves each move (7 to 48 minutes each on 4 threads, about 7 GB peak memory) and verifies each proof on chain:

```bash
RAYON_NUM_THREADS=4 cargo test --release --features test-mocks --test e2e_anvil -- --ignored --nocapture
```

The differential test runs the Binius64 circuits and the compliance pool's Noir circuits on the same valid and mutated requests for the seven builds, and fails when they disagree outside its named exceptions. It runs `~/.nargo/bin/nargo`, or the binary `NARGO_PATH` names:

```bash
cargo test --release --features test-mocks --test differential_noir -- --ignored
```

Committed files:

- `pq-gated-circuit`'s KATs pin each build's VK, setup and proof by SHA-256. The ignored `gate_production_proof*` tests re-prove each proof from its seed in `KAT_SEEDS`, each as long as a live proof. With `KAT_WRITE=1` they rewrite the files.
- `tests/verifier_artifacts.rs` derives each `build.toml` from the committed VK and proof, fails on any difference, and checks each runtime against the EIP-170 limit.

A crate change MUST keep all of them identical unless it changes a circuit or the verifier on purpose. Then regenerate with `cargo test --release --test verifier_artifacts -- --ignored write_artifacts` and commit the changed `build.toml` files and pins.

## Known limitations

- `contracts/test/RealVerifier.t.sol` and `contracts/test/PolicyUpgrade.t.sol` call each verifier as the pool does, not through the pool: the committed proofs have a placeholder payload commitment and their own roots, which the pool would refuse.
- No scenario makes or verifies a Binius64 proof. Only the end-to-end test's live run and the KATs make them, and only that run and the forge suites verify them on chain.
