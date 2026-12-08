# EEZ member

> **Status:** Complete
> **Privacy primitive:** Confidential notes and intraday credit between banks, where each bank proves its own legs and Ethereum verifies one proof per batch through the Ethereum Economic Zone (EEZ)

## Overview

This approach connects an interbank network to the EEZ as a zone. [SPEC.md](./SPEC.md) defines the protocol. This directory holds a working implementation of it on a local chain:

- **Statements:** the leg statement and the batch statement, as RISC Zero guests.
- **Rules:** two example external rules in `rules/`, a GBP-for-EUR swap and a time window. Each depends only on `crates/zone-rule` ([Writing a rule](#writing-a-rule)).
- **Contracts:** the policy contract, the proof adapter and a demo token, deployed with EEZ.
- **Parties:** every party of [SPEC 2.3](./SPEC.md#23-parties) in one process. Each party keeps its own keys and rebuilds the zone state from Ethereum events with [chainfold](https://crates.io/crates/chainfold).

The demo runs these [SPEC 6](./SPEC.md#6-phases) phases end to end on anvil:

- deployment;
- registry setup (assets, members, owners, rules);
- issues;
- a swap;
- a deposit and a shield;
- a draw and its repay;
- an unshield and its payout on Ethereum;
- forced inclusion by a member while the sequencer posts nothing;
- a halt and a resume;
- a disclosure grant, after which the regulator reads one member's leg plaintexts for a day;
- a lender's claim of the collateral after a missed repayment;
- a match from the inbox that is void, because its note was spent first;
- a switch to a new proof adapter after the adapter timelock.

## Cryptographic assumptions

- **Primitives** ([SPEC 4.1](./SPEC.md#41-primitives)):
  - SHA-256 tagged hashing;
  - secp256k1 with BIP-340 Schnorr signatures and ECDH;
  - HKDF-SHA256;
  - ChaCha20-Poly1305;
  - HMAC-SHA256;
  - lean Merkle trees and depth-256 sparse Merkle trees.
- **Proof system:** RISC Zero zkVM 3.1. Legs and rules are proved as succinct STARK receipts. The leg guest checks the rule receipt as an assumption, so the leg receipt names no rule image. A batch is proved as a Groth16 receipt over BN254, and the RISC Zero Groth16 verifier checks it on Ethereum.
- **Trusted setup:** the Groth16 wrap uses RISC Zero's universal ceremony. The STARK layers have no trusted setup.

## Threat model

[SPEC 3](./SPEC.md#3-threat-model) states the security and privacy objectives, the adversaries and what is outside the model. In short, the public and the sequencer see:

- nullifiers;
- commitments;
- ciphertexts;
- withdrawal records;
- the time of each batch.

They do not see amounts, owners or the counterparties of a match. Each asset agent reads the notes of its asset. The committee can open a member's legs for a day only when two of its three parties approve a grant.

## Prerequisites

- **Rust 1.95**, from `rust-toolchain.toml`.
- **The RISC Zero toolchain, installed with [rzup](https://dev.risczero.com/api/zkvm/install):** `curl -L https://risczero.com/install | bash`, then `rzup install`. The guests build with the local `risc0` Rust toolchain (`rzup show` lists it).
- **[Foundry](https://getfoundry.sh/introduction/installation)**, with solc 0.8.34 from `foundry.toml`.
- **Docker, for the Groth16 wrap only:** `--mode prove` without `RISC0_DEV_MODE` runs the wrap in the `risczero/risc0-groth16-prover` image, which is amd64; an arm64 host runs it under emulation.

## Installation

```bash
cd pocs/private-repo/eez-member
# Install Solidity dependencies
forge soldeer install
```

## Building

```bash
forge build            # the host reads its bindings from contracts/out
cargo build --release  # builds the guests, then the host
```

The guest image IDs are fixed when the guests build. The demo deploys with the IDs of the guests it was built with, so a rebuild needs no other change.

The demo deploys the contracts with `forge script contracts/script/Deploy.s.sol` (inputs in `deployments.toml`), so `forge` must be on `PATH`. The script deploys one zone per run. The host gives it the zone, the EEZ to register with (zero for a new EEZ), the program keys, the genesis root and `USE_MOCK_VERIFIER` through the environment. It then checks that the policy contract the script logs is at the address the guests fix, and reads the other addresses from the script's output.

## Running

```bash
# Every statement runs natively; seals are mock seals for RISC Zero's mock verifier.
./target/release/host

# RISC Zero receipts. RISC0_DEV_MODE=1 makes fake receipts, so each guest's journal is checked
# against the native output byte for byte, with no proving time.
RISC0_DEV_MODE=1 ./target/release/host --mode prove

./target/release/host --mode prove

# The same demo in zone B, after zone A deploys the EEZ that zone B registers with.
# Combines with --mode prove.
./target/release/host --zone b

# Both zones on one EEZ, and a swap with one leg in each zone, settled in one joint post.
# Combines with --mode prove.
./target/release/host --cross-zone

# Cycles of the primitives (--execute), then a succinct and a Groth16 proof.
cargo run --release --example primitive_costs -- --execute
cargo run --release --example primitive_costs
```

Each statement prints its cycle count as it is proved.

## Tests

The Rust integration tests need `forge` and `anvil` on `PATH`; each deploys to its own anvil.

```bash
forge test                               # PolicyContract, ProofAdapter and the EEZ post spike
RISC0_SKIP_BUILD=1 cargo test --lib      # zone-core unit tests: encodings, trees, ciphertexts
cargo test --release -p host --tests     # integration tests, native mode
```

- `crates/host/tests/golden_path.rs` runs every phase of the demo and checks the balances and outcomes it prints.
- `crates/host/tests/rejections.rs` changes one thing in a valid leg or match and checks that the leg statement or the batch transition rejects it with the expected `zone_core::Invalid` variant.
- `crates/host/tests/zones.rs` registers zone B with zone A's EEZ, settles a swap in each zone, and checks that neither zone accepts the other's legs or batch witnesses. A member's partner check accepts each zone's partner and refuses another address, another creation transaction, and a partner whose committee has acted on an adapter choice.
- `crates/host/tests/cross_zone_statement.rs` runs the leg and batch statements of a cross-zone deal natively. It checks that both legs compute one `match_id`, and that a batch rejects a wrong list, a half in a solo post, a joint post from another sender and a bad sequencer signature. The binding unit test checks that the statement builds the partner's call as `withdraw` from the partner's rollup to the partner's policy.
- `crates/host/tests/follow.rs` checks the follower. A party that has no batch data for a post stops at that post, and it continues when a committee party sends the data, also when another committee party sends junk. An append in the post's block lands and the follower's inbox grows by one. The follower records only the legs that a batch settles: a void match of padding legs and a second append of a settled match give no notes. The follower also follows a post whose call data alloy cannot decode, because it reads only receipt logs. Two committee parties halt the zone while a post's data is missing; once it arrives, a party that did not approve the halt resumes it with one that did, and the halt duty leaves a halt with other parameters alone.
- `crates/host/tests/enrolment.rs` checks enrolment. A committee party refuses seeds that `ak` did not sign, seeds of an `(entity, ak)` pair that it did not check, and seeds with its own label. It refuses point lists that their signer cannot hold or that carry another party's name. It signs one `D` for each `ak`. A party keeps the first seeds it gets for an enrolment: junk seeds that another party sends first under the member's signature make it refuse the member's own seeds, so it cannot sign, and the race blocks the enrolment. A member or agent accepts only the day keys that give the registry's `D`.
- `crates/host/tests/cross_zone.rs` posts a cross-zone deal on chain. The deal settles in both zones, and the rebuilds of the sequencer, Alice, Bob and the regulator agree with EEZ. A courier that sends the post itself, not through `JointPost::send`, cannot withhold either zone's batch data. A joint post with a bad zone B proof reverts with EEZ's `InvalidProof()` and leaves both roots as they were. After a withheld joint post, each zone posts its next batch from the same root. Each zone's regulator reads its cross-zone leg.
- `crates/host/tests/rules.rs` turns the window rule on while the zone runs. A leg outside the window fails the rule, a leg with no rule proof fails the leg statement, and a leg inside the window settles.
- Rejections are checked at the statements, not on chain: under the mock verifier the chain accepts any journal with a mock seal. The Solidity tests cover the contracts' own checks.

## Proving time

These are measured on a 13-core arm64 Linux VM on Apple Silicon with RISC Zero's CPU prover:

- One 1M-cycle segment takes about 60 s.
- Lift and join add about 10%.
- A Groth16 wrap adds about 10 s.

| Statement | User cycles | Segments | Estimated proving time |
| --- | --- | --- | --- |
| Swap leg | 2.58M | 3 | ~3 min |
| Swap rule | 0.015M | 1 | ~5 s |
| Issue leg | 1.72–1.74M | 2 | ~2 min |
| Shield or unshield leg | 1.84M | 2 | ~2 min |
| Draw leg | 3.2–3.3M | 4 | ~4 min |
| Repay leg | 3.42M | 4 | ~4 min |
| Padding leg | 0.14M | 1 | ~15 s |
| Batch with one match | 1.09–1.11M | 2 | ~1.5 min + wrap |
| Cross-zone swap leg | 2.59–2.61M | 3 | ~3 min |
| Joint batch with one cross-zone half | 0.93M | 2 | ~1.5 min + wrap |
| Batch of inbox entries only | 0.12M | 1 | ~15 s + wrap |

The proving times are estimates from the segment rate. The cycle counts come from a dev-mode run. A swap settles about 5 minutes after both members start proving: a ~3 min leg, then a ~1.5 min batch. Cycle counts do not depend on the machine.

Where the cycles go, from `primitive_costs`:

- A sparse Merkle path costs about 95k cycles. A swap leg opens about 11 of them, mostly owners and rules.
- A Schnorr verify costs about 267k.
- A leg ciphertext (sealring suite v2, one slot, 2528 bytes) costs about 360k, `e·G` included.

The zone hasher calls RISC Zero's SHA-256 ecall directly, with midstates and empty-subtree roots fixed at compile time. A path through empty subtrees skips the hashes below its first sibling.

## Cross-zone extension

An atomic match with one leg in each of two zones registered with the same EEZ. SPEC lists this as out of scope ([section 1](./SPEC.md#1-scope)), so it is described here, not in SPEC. It changes one SPEC rule: a batch statement fixes "this zone's rollup alone, or this zone and its partner in a joint post" instead of [SPEC 4.14](./SPEC.md#414-ethereum-binding)'s "the zone's rollup alone".

- **One post, one entry.** Both zones' batches land in one EEZ post: one execution entry with both root updates and both withdrawal calls, and one proof for each zone. EEZ checks every proof before any state change, and a single entry runs all or nothing. With one entry per zone, EEZ would skip a failing zone's entry and still land the other (`JointPostSpike.t.sol`).
- **One list of deals.** The post's call data lists the cross-zone deals it settles. Each zone's batch applies exactly the listed deals that name it. Every proof commits to the whole post, so both zones settle the same deals or neither does, given that the code at each zone's policy address is that zone's `PolicyContract` and its current proof adapter verifies its batch program.
- **The partner's call.** Each zone's statement builds the partner's call itself: `withdraw(records, last)` from the partner's rollup to the partner's policy. The partner's roots, custom data, records and `last` are opaque to it; the partner's own proof fixes them. `withdraw` accepts only the partner zone's rollup proxy, so the post must carry the partner's real root update, which EEZ verifies with the partner's proof adapter.
- **Shared batch time and sender.** Both zones get the same `t`, which must fit both zones' time windows. A halt in either zone blocks the joint post.
- **Poster.** Either sequencer can post the joint batch. Each zone's batch carries its own sequencer's signature, which its statement checks, so the poster only decides when the post lands. Each zone's sequencer publishes its part's batch data before it signs, so the poster cannot withhold the other zone's data. A withheld post changes nothing: each zone posts its next batch from the same root. There is no new party, and no sequencer gains power over the other zone. The partner zone's committee does.
- **No inbox.** A cross-zone leg cannot come from the inbox, since an inbox match that fails is void and a leg void in one zone and applied in the other breaks atomicity. A cross-zone deal therefore has no forced inclusion.
- **Leak.** Ethereum sees that two zones posted jointly at `t`. The post's call data shows the exact number of cross-zone deals, which is more than [SPEC 3.3](./SPEC.md#33-anonymity-set) lets a batch show, each deal's `match_id`, and which zone holds leg 0. Each zone's batch data shows the partner zone ID on each half, so each holder of that batch data sees which legs are cross-zone. Amounts and parties stay hidden. Each sequencer publishes its part's batch data before the post is sent, so each zone's parties also see the legs of a joint post that never lands.
- **Anchors.** Each half anchors in its own zone, so a cross-zone deal has two anchors, not the one anchor of [SPEC 4.10](./SPEC.md#410-matches-and-batches).
- **Builds.** Each zone has its own guest build. `crates/deploy` holds only the values a statement fixes, one set per zone.

## Writing a rule

A rule is a RISC Zero program, and its vkey is its image ID ([SPEC 5.2](./SPEC.md#52-external-rule-statement)). Its crate depends only on `crates/zone-rule`, which has typed views of the 2601-byte input ([SPEC 4.8](./SPEC.md#48-legs)) and the guest's `main`:

```rust
// rules/window/src/lib.rs
pub fn holds(input: &RuleInput<'_>, _private: &[u8]) -> bool {
    let (from, rest) = input.body().split_first_chunk::<8>().expect("sized");
    let (to, _) = rest.split_first_chunk::<8>().expect("sized");
    (u64::from_be_bytes(*from)..=u64::from_be_bytes(*to)).contains(&input.batch_time())
}

// rules/methods/guest/src/bin/window.rs
fn main() {
    zone_rule::run(rule_window::holds);
}
```

- `holds` gets the input and the rule's private inputs. `run` commits the input as the journal, which the leg statement requires.
- An asset agent turns the rule on with a Set rule update for its vkey. No contract, proof adapter, leg guest or batch guest changes. `crates/host/tests/rules.rs` does this while the zone runs.
- A member builds the leg with `Member::rule_leg`, or `Member::rule_op` for a one-leg operation. It then calls `Prover::prove_rule` with the rule's `RuleProgram` (its ELF), the leg and the private inputs, and `Prover::prove_leg` with that proof. In native mode, `prove_rule` executes the ELF instead of proving it: about 20 ms for the window rule.
- Rules compose in source: a rule calls another rule crate's `holds`.

The statements get what they need from where they run through two ports, `RuleVerifier` and `LegVerifier` (`zone_core::statement::ports`). The guests implement them with `env::verify`. The host's adapters (`crates/host/src/adapters.rs`) check a rule proof's claim, run a rule from its source, or skip a leg check that the host makes when it receives a match.

## Layout

| Path | Content |
| --- | --- |
| `contracts/src/` | `PolicyContract` ([SPEC 5.4](./SPEC.md#54-policy-contract)), `ProofAdapter` ([5.5](./SPEC.md#55-proof-adapter)) and `DemoToken` |
| `contracts/test/` | Tests of `PolicyContract` and `ProofAdapter`, and the EEZ post spike |
| `contracts/script/Deploy.s.sol` | The deployment of [SPEC 6.1](./SPEC.md#61-deployment), with its inputs in `deployments.toml` |
| `crates/zone-rule` | What a rule sees: views of its input, its sizes, and the rule guest's `main`. No dependencies without the `guest` feature |
| `crates/zone-core` | The statements as plain Rust, shared by host and guests: hashing, trees, notes, ciphertexts, registry updates, the leg statement, the batch transition, the EEZ binding, and the ports the statements need |
| `crates/zone-state` | A party's ledger, and the store that records the hints a batch proof replays |
| `crates/deploy` | The constants the guests of each zone fix: policy address, sequencer and its key, committee keys, parameters, the partner zone and the zone hasher |
| `crates/methods` | Leg guest of each zone (`leg_a`, `leg_b`) and the bench guest of `primitive_costs` |
| `crates/methods-batch` | Batch guest of each zone (`batch_a`, `batch_b`). It builds after the leg guests and fixes its zone's leg program key. |
| `rules/swap`, `rules/window` | The example rules' predicates and body encoders |
| `rules/methods` | The rule guests (`swap`, `window`). One guest of each rule serves every zone |
| `crates/host/src` | Anvil and bindings (`chain`), the zones (`zone`), the provers (`prove`), the port adapters (`adapters`), the follower (`follow`), the parties (`roles/`), and the demo phases (`scenario`); `main.rs` runs the demo |
| `crates/host/tests` | Golden-path, rejection, follower, two-zone, cross-zone and rule integration tests |
| `crates/host/examples/primitive_costs.rs` | Cycles and proving times of the primitives |

## Known limitations and shortcuts

- **Mock verifier outside real proving.** Native mode and dev mode deploy RISC Zero's mock verifier at the verifier address.
- **One process, one chain, controlled time.** Every party runs in one process against anvil. The demo mines every block at a timestamp it picks, so proving time does not move batch times or deadlines. Parties exchange the messages of [SPEC 5.6](./SPEC.md#56-messages-between-parties) as Rust values. Batch data reaches the other parties through a shared in-memory board. The board keeps one candidate for each committed root from each publisher (the sequencer and each committee party), and the publishing function sets the publisher, so the demo does not sign candidates. The board keeps every candidate, so its size has no bound.
- **The follower reads receipt logs only.** For each post, it reads `last` and the record count from the policy contract's `Settled` event, and the new root from EEZ's `L2ExecutionPerformed` event for its rollup. It does not decode the post transaction. It rebuilds the batch from each candidate at the batch time the candidate claims, then from each candidate and from no data at each batch time that EEZ allowed, and keeps the result only when the rebuilt root equals the committed root. It does not try again what it already tried for a post from the same state. When no candidate gives that root, the follower goes back to the block before the post and tries again at the next sync.
- **Finality.** Anvil does not reorg. The follower takes each mined block as final.
- **Customer check is a stub.** [SPEC 4.5](./SPEC.md#45-member-entries-and-day-keys) has each committee party check that the member is its customer before it keeps the seeds. Each party keeps a fixed table of `(entity, ak)` pairs instead, and the scenario puts Alice's and Bob's pairs in it.
- **Enrolment messages.** A committee party keeps the first seeds of an enrolment `(ak, D)` and the first point list from each signer, and never overwrites them. Other seeds for the same enrolment get an error and no lists. A committee party that sends junk seeds under the member's signature first therefore blocks the enrolment, as a party that withholds its lists or signature can ([SPEC 3.4](./SPEC.md#34-adversaries)); the member cannot tell which party did it, and enrols again with new seeds. A committee party drops a point list that arrives before the member's seeds. When the Add member update applies, each party sends its lists of that enrolment again to the other two, so a party whose seeds came last still gets the third list. The parties then send the day keys to each member and asset agent. A party learns of an enrolment only from its own follower, so an enrolment in a post whose batch data has not arrived is unknown to it until the data arrives.
- **Batch data and the halt duty.** All parties share one board, so the demo cannot withhold data from one party only, and there is no `BatchDataRequest` message. `Committee::serve` puts data a party holds on the board under its own slot; a party does not serve each post on its own while the zone is halted, since the shared board never drops a candidate. `Committee::halt_duty` keeps no state and reads the chain and its follower each time. It approves a halt that names the waiting post's root (`u8(0) ‖ root`) when that post's data has not reached the party by `skew` after the post's block. While a halt in that form is live and no post waits for the party, it approves the resume, whether or not it approved the halt. It sends again whenever its approval of that action at the current counter and adapter is not on chain. It leaves a halt with other parameters to the operators, who must name the halt's parameters to resume a halt in that form. A party must load the batch data it keeps before it runs the duty, or it approves halts for posts it holds. Only `tests/follow.rs` calls it; the demo does not.
- **A halt approval stays live.** An approval on chain cannot be withdrawn and counts until the action counter moves. So one other committee party can complete a halt approval for a batch whose data has since arrived. The parties that hold the data then resume at their next poll; while one of them is offline, the zone stays halted until it returns. A lingering approval of an adapter choice can be completed the same way. [SPEC 3.1](./SPEC.md#31-security-objectives) states this.
- **Grant end.** The regulator ends a grant with an End message. Each committee party keeps the End and the grant it names in its grant log, refuses an End that names another grant than the one it approved under that number, releases nothing more under that grant, and treats its number as used even when it never approved the grant. The same grant sent again gets the same approval; a new grant must have a number above every number in the party's log, since a party sees only its own log. A party logs each released share once, and only when every share of the release builds. The regulator accepts shares only under its own live grants.
- **Included updates.** A batch whose included update does not parse is invalid, so a batch's data has one split into updates ([SPEC 4.4](./SPEC.md#44-state-and-zone-root), `data_hash`). The sequencer refuses such an update when it receives it, and drops repeats. An inbox update that does not parse is voided, as before.
- **Sequencer queue.** The sequencer checks each leg receipt of a match when it receives the match. A batch takes the queued updates, then the matches, up to the slots that the due inbox entries leave. What finds no slot, and a match that fails case 1 of [SPEC 6.2](./SPEC.md#62-batching), go back to their sender. On an error before the post is sent, or a reverted post, the queues stay as they were; a post whose transaction did not report back keeps its items until the follower shows its root, or until it can no longer land. There is no limit for each sender ([SPEC 4.12](./SPEC.md#412-time)).
- **Asset agent updates.** An asset agent keeps each update it signs until its follower shows it applied (`Agent::outstanding`), to send it again or to append it to the inbox before a later update it appends there itself. Updates appended to the inbox are public on Ethereum. The demo has no inbox suspension path, and does not replace an asset agent.
- **Release time.** A committee party releases a day's key shares, and the regulator computes a day key, only when the chain head is at least `skew` past the day's end. The disclosure phase posts an empty batch at that time, so run it when no loan is open. A committee party syncs its follower before it releases, so a posted batch whose data has not arrived blocks the release of every day, also of days that ended before that batch. The sequencer alone can cause this by withholding one batch's data, and disclosure stays stopped until a party has that data.
- **Demo keys.** Every demo secret comes from a public one-byte seed: member, committee, sequencer and agent keys, deposit secrets and salts. An asset agent's decryption scalar is below 2^21, so anyone recovers it from `agent_enc`, and anyone can recompute a deposit's secret and shield it first. Use none of them outside the demo.
- **The host sends joint batches with the halves only.** In a joint post, each zone's batch applies the cross-zone halves and the due inbox entries. The batch statement also accepts the sequencer's updates and matches in a joint post, but the host leaves them for its next solo batch. The `data_hash` of a joint batch adds the count of halves and the halves, only when it has halves.
- **Two example rules.** The swap and window rules take no private inputs. A price round has one source key.
- **Tests run natively.** The integration tests use native mode and the mock verifier. The dev-mode and real-proof paths are checked by running the demo, not by `cargo test`.

## References

- [SPEC.md](./SPEC.md), the protocol this implements, and [../REQUIREMENTS.md](../REQUIREMENTS.md).
- [EEZ core protocol](https://github.com/eez-association/eez-core-protocol) at `143d87e`, the rollup contract the zone registers with.
- [RISC Zero zkVM](https://dev.risczero.com/api/zkvm/) 3.1 and [risc0-ethereum](https://github.com/risc0/risc0-ethereum) 3.1, for the guests, receipts and the Groth16 verifier.
- [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) (Schnorr signatures), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) (HKDF), [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) (ChaCha20-Poly1305).
