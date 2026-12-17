---
title: "Encrypted Mempool"
status: Paused
version: 0.1.0
authors: ["David Núñez"]
created: 2026-11-06
ethsystems_use_case: "https://github.com/ethsystems/map/blob/master/use-cases/private-stablecoins.md"
ethsystems_approach: "https://github.com/ethsystems/map/blob/master/approaches/approach-private-broadcasting.md"
---

# Encrypted Mempool on a Permissioned Chain

This file holds the PoC's scope, which applies the shared [REQUIREMENTS.md](../REQUIREMENTS.md).

> **Paused, December 2026.** The protocol sections are not published, and no implementation is planned for now. The design relies on pairing-based threshold encryption. We plan to revisit it when practical post-quantum primitives for encrypted mempools are available.

## Scope

How this PoC applies the shared requirements.

### Setting

- A permissioned chain on [Commonware](https://github.com/commonwarexyz/monorepo): a fixed set of validators running BFT consensus. The validators are the orderer.
- The committee doesn't change during a run, and its size is a parameter.
- A transaction's ordering is fixed when the block that orders it is final.

### Execution layer

An EVM: each validator runs [revm](https://github.com/bluealloy/revm) as a library. Transactions are EVM transactions, so the tickets follow LUCID as written and the results carry over to other EVM chains. The token with its blacklist (REQUIREMENTS 2.4) is a stablecoin-style contract that only the issuer can change.

### Configurations

Three key publishers:
- **Sender:** the sender releases its own key once its transaction is ordered.
- **Single operator:** one party holds the key and releases it.
- **Committee:** the validators hold the key, and 2f+1 of the n = 3f+1 must take part to release it, the same quorum consensus needs. The key comes from a DKG with no trusted dealer, so no party ever holds the whole key.

In the committee configuration the key holders are the validators, and releasing a key takes the same quorum as consensus. A key can be released whenever the chain makes progress, and f validators withholding can't block one. The liveness flow (REQUIREMENTS 6.2) is therefore expected to show a cost only for the sender and the single operator.

The two baselines (REQUIREMENTS 2.5):
- **Plaintext mempool:** transactions gossiped unsealed to every validator.
- **Private relay:** the relay passes the unsealed transaction to the block proposer.

### Who sees what

The table REQUIREMENTS 3.2 asks for:

| Configuration | Sees content before ordering | Can open a sealed transaction early |
|---|---|---|
| Plaintext mempool | every validator | (not sealed) |
| Private relay | the relay, and the proposer it hands to | (not sealed) |
| Sealed, sender publishes | the sender only | no one else |
| Sealed, single operator publishes | the sender only | the operator |
| Sealed, committee publishes | the sender only | any 2f+1 of the validators |

### Harness

- Every validator, sender and baseline runs in Commonware's deterministic network simulator, so each run can be reproduced from a seed.
- One network profile, with per-link latency and per-peer bandwidth set in a config file.
- Committee size is the parameter that varies, up to at least 64 validators.
- One load: a fixed rate of transactions of one size, set in the same config file.
- CPU time for opening and executing transactions is benchmarked separately and added to the results.
- **Cloud runs:** the same nodes are also deployed from a config file to cloud machines, at a few committee sizes, to check the simulator's latency and bandwidth figures on real networks. alto's deploy tool already does this with Commonware's deployer: one command generates the network and deploys it to AWS EC2 across regions, with a metrics dashboard, or runs it locally. Containers (Docker or Kubernetes) are the fallback if another provider is needed.

### Out of scope for this PoC

- Public Ethereum: LUCID on L1, and out-of-protocol paths on a testnet. The map approach covers them, and they could be a later PoC.
- Batched threshold encryption, which avoids per-round keys (REQUIREMENTS 3.4): analysed on paper, not built. It could be a later PoC.
- Other encryption schemes and DKGs.
- Bundles and intents: the sealed unit is one signed transaction.
- Open committees, and committees that change during a run.
- A TEE as key publisher.
- Comparing key release after inclusion with release after finality.
- Simulated network profiles other than the one above.
- An Ethereum client around the EVM: no JSON-RPC and no Ethereum peer-to-peer protocol. The harness submits transactions to the validators directly.
- Post-quantum security: the scheme uses pairings, so it isn't post-quantum secure (REQUIREMENTS 5.2).


## Protocol

To come.
