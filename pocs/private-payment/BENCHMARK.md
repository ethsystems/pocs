# Private Payments Benchmarks

Comparison of two implementation approaches.

> Note: these are not precise benchmarks and should not be seen as a point of reference. These are estimates gathered from documentation and code available, that we could have run. It is recommended that an implementer run their own benchmarks with the surrounding domain specific business logic & configuration surrounding it to obtain accurate measurements.


All benchmarks have been run on an m4 mbp, 14c, 48gig


## Gas Costs

### Shielded pool

Generated with:

```
cd shielded-pool && forge test --gas-report
```

| Contract | Function | Min | Mean | Median | Max |
|---|---|---|---|---|---|
| PoseidonT3 | hash | 29,336 | 29,336 | 29,336 | 29,336 |
| PoseidonT5 | hash | 149,508 | 149,508 | 149,508 | 149,508 |
| ShieldedPool | addSupportedToken | 23,735 | 45,878 | 47,518 | 47,518 |
| ShieldedPool | attestationRegistry | 2,448 | 2,448 | 2,448 | 2,448 |
| ShieldedPool | commitmentRoot | 7,835 | 7,835 | 7,835 | 7,835 |
| ShieldedPool | deposit | 25,387 | 154,920 | 155,793 | 243,250 |
| ShieldedPool | getCommitmentCount | 2,379 | 2,379 | 2,379 | 2,379 |
| ShieldedPool | isKnownRoot | 7,897 | 9,197 | 10,064 | 10,064 |
| ShieldedPool | nullifiers | 2,504 | 2,504 | 2,504 | 2,504 |
| ShieldedPool | owner | 2,404 | 2,404 | 2,404 | 2,404 |
| ShieldedPool | removeSupportedToken | 24,017 | 25,225 | 25,640 | 26,019 |
| ShieldedPool | setAttestationRegistry | 23,724 | 26,040 | 23,744 | 30,653 |
| ShieldedPool | setVerifier | 23,779 | 26,095 | 23,799 | 30,708 |
| ShieldedPool | supportedTokens | 2,628 | 2,628 | 2,628 | 2,628 |
| ShieldedPool | transfer | 24,250 | 180,731 | 44,425 | 385,274 |
| ShieldedPool | transferOwnership | 23,810 | 25,399 | 23,842 | 28,547 |
| ShieldedPool | validRoots | 2,526 | 2,526 | 2,526 | 2,526 |
| ShieldedPool | verifier | 2,383 | 2,383 | 2,383 | 2,383 |
| ShieldedPool | withdraw | 25,274 | 47,357 | 32,436 | 99,382 |
| CompositeVerifier | verifyDeposit | 693,865 | 693,865 | 693,865 | 693,865 |
| CompositeVerifier | verifyTransfer | 730,209 | 730,209 | 730,209 | 730,209 |
| CompositeVerifier | verifyWithdraw | 711,726 | 711,726 | 711,726 | 711,726 |
| AttestationRegistry | addAttestation | 24,324 | 268,233 | 296,833 | 334,453 |
| AttestationRegistry | addAttester | 23,666 | 44,123 | 47,233 | 47,233 |
| AttestationRegistry | attestationLeaves | 2,459 | 2,459 | 2,459 | 2,459 |
| AttestationRegistry | attestationRoot | 7,745 | 7,745 | 7,745 | 7,745 |
| AttestationRegistry | getAttestationCount | 2,290 | 2,290 | 2,290 | 2,290 |
| AttestationRegistry | isAuthorizedAttester | 2,567 | 2,567 | 2,567 | 2,567 |
| AttestationRegistry | leafAtIndex | 2,513 | 2,513 | 2,513 | 2,513 |
| AttestationRegistry | owner | 2,447 | 2,447 | 2,447 | 2,447 |
| AttestationRegistry | removeAttester | 23,731 | 25,011 | 25,354 | 25,949 |
| AttestationRegistry | transferOwnership | 23,775 | 25,364 | 23,807 | 28,512 |

### Plasma

Since the intmax2 contracts are not vendored in, these costs come from the integration test, Generated with (100 runs):

```
cd plasma && cargo test --release -- --nocapture
```

**User costs**

| Contract | Function | Min | Mean | Median | Max |
|---|---|---|---|---|---|
| Liquidity | depositERC20 | 135,412 | 137,547 | 137,547 | 139,682 |

There are also additional configurable deposit and withdrawal fees configurable by the intmax operator.

**Operator / infrastructure costs**

| Contract | Function | Min | Mean | Median | Max |
|---|---|---|---|---|---|
| Rollup | postNonRegistrationBlock | 253,198 | 255,776 | 255,891 | 258,119 |
| Rollup | postRegistrationBlock | 240,105 | 242,298 | 242,298 | 244,491 |
| Rollup | processDeposits (via messenger) | 184,320 | 185,995 | 185,995 | 187,670 |
| BlockBuilderRegistry | emitHeartbeat | 29,229 | 29,229 | 29,229 | 29,229 |

> **Note on transfers:** L2 transfers between users are off-chain from a gas perspective. The block builder batches transfers into `postNonRegistrationBlock` / `postRegistrationBlock` calls, amortizing the cost across all senders in the block. In production with full blocks, the amortized cost per transfer drops.

### Shielded pool PQ

**Pool gas per move**, receipt `gasUsed` on anvil with real proofs. Binius64: median of three live end-to-end runs, range in brackets:

```
cd shielded-pool-pq && RAYON_NUM_THREADS=4 cargo test --release --features test-mocks --test e2e_anvil -- --ignored --nocapture
```

UltraHonk: shielded-pool-compliance's committed traces (`traces/*.jsonl`), recorded with real proofs by:

```
cd shielded-pool-compliance && cargo test --release --tests --features trace
```

| Move | Entry point | Binius64 R10 (PQ) | UltraHonk (compliance) |
|---|---|---|---|
| Deposit (policy v1) | `deposit` | 5,706,577 (5,694,181 to 5,716,376) | 1,257,626 |
| Transfer (policy v1) | `transfer` | 5,807,727 (5,800,927 to 5,816,393) | 1,377,938 |
| Transfer (policy v2) | `transfer` | 5,794,357 (5,789,646 to 5,797,463) | 1,437,856 |
| Gated withdraw (policy v2) | `withdraw` | 5,635,537 (5,625,403 to 5,644,581) | 1,206,244 (policy v1) |
| Blocked-funds exit (ungated) | `withdrawBlocked` | 5,281,433 (5,273,289 to 5,286,773) | 936,851 |

Gas varies between runs because each proof's queried positions are random. `setPolicy` costs 84,324 in every run.

A transfer (policy v1) call carries 101,860 bytes of calldata: the 95,901-byte proof field, padded to 95,904, and 5,956 bytes for the rest of the call. The 5,956 bytes are the `transfer` call of `a_compliance_upgrade_verifies_on_chain` with `VCCM_USE_MOCK_PROOFS=1`, less its 32-byte mock proof field.

**Verifier gas per circuit build**: gas used inside the pool's verifier call frame with the committed proof, excluding intrinsic and calldata cost. "Proof field" is the bytes the pool receives (v1 / v2).

```
cd shielded-pool-pq && cargo test --release --test verifier_artifacts -- --ignored write_artifacts && forge test --match-path contracts/test/RealVerifier.t.sol -vv
```

| Build | Proof field (B) | Policy v1 | Policy v2 |
|---|---|---|---|
| Gated deposit | 95,167 / 95,037 | 3,732,414 | 3,730,790 |
| Gated transfer | 95,901 / 95,901 | 3,784,383 | 3,785,369 |
| Gated withdraw | 95,621 / 94,711 | 3,739,021 | 3,732,963 |
| Ungated withdraw | 95,047 | 3,643,014 | (one build) |

**Contract sizes** (runtime bytes, EIP-170 limit 24,576): `VerifierFE` 4,396 to 4,399, `Verifier` 21,980 to 22,077 (tightest margin 2,499), `GMTables_0` and `GMTables_1` 16,385 each, `SetupCap` 13,313, adapter 1,248.

---

## Computation Latency

Generated with (100 runs):
```
cd shielded-pool && cargo run --example bench_proving --release -- --no-capture
```

### Shielded Pool

| Operation | Min | Mean | Median | Max |
|---|---|---|---|---|
| ProofGen(Deposit) | 410ms | 436ms | 428ms | 563ms |
| ProofGen(Transfer) | 891ms | 918ms | 911ms | 991ms |
| ProofGen(Withdraw) | 545ms | 564ms | 561ms | 600ms |

### Plasma

Generated with (100 runs):
```
cd plasma && cargo test --release -- --nocapture
```

**User**

| Operation | Min | Mean | Median | Max |
|---|---|---|---|---|
| ProofGen(Transfer) | 5.94s | 6.78s | 6.65s | 7.82s |
| ProofGen(Withdrawal) | 7.91s | 8.76s | 8.63s | 9.81s |

**Operator / infrastructure**

| Operation | Min | Mean | Median | Max |
|---|---|---|---|---|
| ProofGen(Deposit) | 43.12s | 45.77s | 45.21s | 49.03s |
| ProofGen(BalanceSync/Transfer) | 42.38s | 45.14s | 44.89s | 48.21s |
| ProofGen(WithdrawalSync) | 38.45s | 41.00s | 40.72s | 43.88s |

> **Note:** Plasma proofs are generated server-side by the `balance_prover` service (plonky2-based), not locally. These timings include HTTP round-trip overhead (but they do not dominate overall timings). The balance sync operations (`sync()`, `sync_withdrawals()`) are notably slower as they involve multiple sequential proof generations (e.g., sender balance proof + receiver balance proof for transfers).

### Shielded pool PQ

One run per build on 4 threads:

```
cd shielded-pool-pq && RAYON_NUM_THREADS=4 nice -n 19 cargo test --release -j 4 -p pq-gated-circuit --test <kat|kat_deposit|kat_withdraw|kat_ungated> -- --ignored <gate_setup|gate_production_proof|gate_setup_v2|gate_production_proof_v2> --exact --test-threads=1
```

| Build | τ / ℓπ | Keccak permutations | AND | BMUL | Setup s (peak RSS) | Prove s (of which query grind s, peak RSS) |
|---|---|---|---|---|---|---|
| Gated transfer, policy v1 | 22 / 16 | 194 | 112,544 | 1,995 | 1,455 (2.4 GB) | 1,757 (1,401, 7.3 GB) |
| Gated transfer, policy v2 | 22 / 16 | 194 | 112,544 | 1,995 | 1,392.5 (2.36 GB) | 1,569.2 (1,208, 7.33 GB) |
| Gated deposit, policy v1 | 21 / 15 | 71 | 41,195 | 664 | 1,354.5 (2.18 GB) | 2,112.7 (1,717, 6.75 GB) |
| Gated deposit, policy v2 | 21 / 15 | 71 | 41,195 | 664 | 1,407.9 (2.20 GB) | 2,902.0 (2,552, 6.76 GB) |
| Gated withdraw, policy v1 | 21 / 15 | 104 | 60,335 | 1,048 | 1,410.4 (2.20 GB) | 1,318.1 (955, 6.82 GB) |
| Gated withdraw, policy v2 | 21 / 15 | 104 | 60,335 | 1,048 | 1,351.8 (2.22 GB) | 1,026.7 (670, 6.82 GB) |
| Ungated withdraw | 20 / 14 | 35 | 20,302 | 384 | 1,326.7 (2.13 GB) | 1,513.6 (1,171, 6.65 GB) |

Most of the spread in prove time comes from the 34-bit query grind, a random search.

Prove time per move in the live end-to-end runs above, median of three (range in brackets): deposit 1,354 s (514 to 1,806), transfer under v1 1,073 s (417 to 1,732), the refused transfer under v1 552 s (503 to 743), transfer under v2 2,430 s (1,325 to 2,794), gated withdraw 1,062 s (572 to 1,193), blocked-funds exit 1,488 s (393 to 2,229). A whole run took 5,502 to 8,401 s, with a peak RSS of 7.15 to 7.17 GB.

**UltraHonk, on the machine of the PQ runs** (shielded-pool-compliance, 10 runs on 4 cores, under other load):

```
cd shielded-pool-compliance && nice -n 19 taskset -c 0-3 cargo run --release --example bench_proving
```

| Operation | Min | Mean | Median | Max |
|---|---|---|---|---|
| ProofGen(Transfer) | 1996ms | 2030ms | 2022ms | 2097ms |
| ProofGen(Deposit) | 905ms | 925ms | 921ms | 979ms |
| ProofGen(Withdraw) | 1188ms | 1211ms | 1204ms | 1246ms |
| ProofGen(Withdraw, ungated) | 542ms | 554ms | 554ms | 564ms |

---

## Interpretation

These two approaches solve the same problem in very different ways, so comparing raw numbers head-to-head can be misleading.

The shielded pool PoC puts everything on-chain. Each user generates their own proof and pays the full verification cost (~0.7M gas per operation). It's self-contained, no operator needed, but every action is expensive for the individual.

The plasma PoC (intmax) splits the work. Users only touch L1 for deposits and withdrawals (~137K gas). Transfers happen entirely off-chain, and an operator batches them into block roots (~255K gas per block), spreading that cost across everyone in the batch. The more users per block, the cheaper it gets per person.

On proof generation, the shielded pool PoC uses UltraHonk via Noir/Barretenberg (sub-second, client-side, KZG over a universal setup rather than a circuit-specific one), while the plasma PoC (intmax) uses Plonky2 (multi-second, server-side, no trusted setup). The plasma timings also include network round-trips and sequential multi-proof steps (e.g., separate sender and receiver balance proofs for a transfer), so they're not directly comparable to the shielded pool's single local proof.

The shielded pool PQ PoC runs the compliance pool with hash-based Binius64 proofs and X-Wing note encryption. Each pool call costs 5.3M to 5.8M gas, about 4 to 6 times the UltraHonk compliance pool, about two thirds of it in the verifier. On 4 threads a proof takes 7 to 48 minutes, mostly the 34-bit query grind, against 0.5 to 2 seconds for UltraHonk on the same machine. The proof field takes about 95 KB of geth's 128 KiB transaction size limit.

Put simply: the shielded pool PoC trades higher per-user cost for fewer trust assumptions, while the plasma PoC (intmax) trades operator infrastructure for lower per-user cost at scale.
