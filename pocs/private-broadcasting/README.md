# Private Transaction Broadcasting

> **Status:** Draft. The first PoC is paused (December 2026)
> **Privacy Primitive:** Pre-ordering privacy: a transaction stays sealed until its place in the order is fixed

## Overview

This PoC group studies how to keep a pending transaction from those who could act on it before it is ordered, for example by reordering it or censoring it by its content. It follows the map's [Private Transaction Broadcasting](https://github.com/ethsystems/map/blob/master/approaches/approach-private-broadcasting.md) approach, on public Ethereum or on a permissioned chain. The PoCs planned so far build its Encrypted Mempools sub-approach; none is planned yet for its other sub-approaches, OTC or off-chain matching and private rollups. A private relay, the option in production today, is the baseline every PoC in the group is measured against.

What the group aims to show:
- What each design hides beyond a private relay, from whom, and at what cost in latency, bandwidth and liveness, in each setting.
- Whether a pending compliance action, such as a blacklist addition, can be front-run.

What it doesn't show:
- Confidentiality after a transaction executes. That needs privacy at the application layer, such as a shielded pool.

| PoC | Description | Location |
| --- | --- | --- |
| **Encrypted mempool** | Encrypted mempools on a permissioned BFT chain built on [Commonware](https://github.com/commonwarexyz/monorepo), with EVM execution ([revm](https://github.com/bluealloy/revm)). A sender seals a transaction before submitting it, validators order it without reading it, and a key publisher releases the key once the order is fixed. Tickets and envelopes follow LUCID's format. Three key publishers: the sender, a single operator, and a committee whose key comes from a DKG. The plaintext mempool and a private relay are the baselines. Everything runs in Commonware's deterministic network simulator, and cloud runs at a few committee sizes check its figures. | Paused. Scope in [encrypted-mempool/SPEC.md](./encrypted-mempool/SPEC.md) |

The encrypted mempool PoC is paused as of December 2026: its protocol design is not published, and no implementation is planned for now. The design relies on pairing-based threshold encryption, and we plan to revisit it when practical post-quantum primitives for encrypted mempools are available.

Batched threshold encryption, which avoids per-round keys, is analysed on paper in the first PoC, and can be a future extension. Encrypted mempools on public Ethereum (LUCID, and designs outside the protocol) are covered in the map approach for now, and could be another PoC later on.

## Requirements

See [REQUIREMENTS.md](./REQUIREMENTS.md) for the requirements every PoC in the group shares. Each PoC's SPEC states its own scope, and any requirement it departs from.

## Specifications

- [`encrypted-mempool/SPEC.md`](./encrypted-mempool/SPEC.md): the first PoC's scope. The PoC is paused, and its protocol design is not published

## Threat Model

Across the group, the adversary wants to act on a pending transaction before it executes: trade ahead of it, move funds ahead of a compliance action, or censor it by its content. Each SPEC states which parties the adversary may control or collude with.

### Encrypted mempool

The adversary:
- controls up to f of the n validators, with n at least 3f + 1, and so proposes some of the blocks;
- may be the target of a compliance action, and may collude with validators, the operator or the relay;
- sees network metadata: which node sends what, when, and how large it is;
- may withhold its key, or its share of the committee's key, after seeing the order.

What each configuration trusts:
- **Plaintext mempool and private relay:** every validator, or the relay and the proposer, with the content.
- **Single operator:** the operator, with the content before ordering and with releasing the key.
- **Committee:** fewer than the threshold of key holders collude.
- **Sender:** no one with the content. The sender can withhold its own key after seeing the order.

## Cryptographic Assumptions

Set by each SPEC. The encrypted mempool PoC, now paused, planned to use pairings on BLS12-381: threshold BLS signatures from a DKG, and identity-based encryption to a future consensus round, opened by a threshold signature on that round, which the validators release once the order is fixed.

## Known Limitations

Not stated: the first PoC was paused before its protocol design was published.

## Security Disclaimer

This is a proof of concept for research and evaluation only. Do not use it in production without a thorough security audit.

## References

- [Private Transaction Broadcasting Approach (ethsystems/map)](https://github.com/ethsystems/map/blob/master/approaches/approach-private-broadcasting.md)
- [Private Stablecoins Use Case (ethsystems/map)](https://github.com/ethsystems/map/blob/master/use-cases/private-stablecoins.md)
- [Private Stocks Use Case (ethsystems/map)](https://github.com/ethsystems/map/blob/master/use-cases/private-stocks.md)
- [EIP-8184: LUCID encrypted mempool](https://eips.ethereum.org/EIPS/eip-8184)
- [Commonware](https://github.com/commonwarexyz/monorepo)
