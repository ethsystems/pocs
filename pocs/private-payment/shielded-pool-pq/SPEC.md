---
title: "Shielded Pool PQ: Post-Quantum Proofs for the Compliance Pool"
status: Draft
version: 0.1.0
authors: ["Aaryamann"]
created: 2026-12-15
ethsystems_use_case: "https://github.com/ethsystems/map/blob/master/use-cases/private-payments.md"
ethsystems_approach: "https://github.com/ethsystems/map/blob/master/approaches/approach-private-payments.md"
---

# Shielded Pool PQ: Post-Quantum Proofs for the Compliance Pool

## Overview

This document is a profile of [shielded-pool-compliance](../shielded-pool-compliance/SPEC.md) (SPC): hashes are tagged Keccak-256, proofs are Binius64, and note encryption is X-Wing. Every SPC rule this document does not change holds as written.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [[RFC 2119]](https://www.rfc-editor.org/info/rfc2119) [[RFC 8174]](https://www.rfc-editor.org/info/rfc8174) when, and only when, they appear in all capitals, as shown here.

| Notation | Meaning |
|---|---|
| `K(x)` | Keccak-256 with the original padding `0x01` (the EVM `KECCAK256` opcode), not FIPS 202 SHA3-256. |
| `slots` | The policy's slot count, SPC's `K` |
| `a ‖ b` | Byte concatenation |
| `le8(v)`, `le16(v)` | `v` as 8 or 16 bytes, little-endian |
| `be32(v)` | `v` as 32 bytes, big-endian |
| `aw(a)` | Address word: 12 zero bytes, then the 20 address bytes |
| `X[i..j]` | Bytes `i` to `j - 1` of `X`, from 0 |
| `u64_le(B)` | The integer whose 8-byte little-endian encoding is `B` |

## Changes from SPC

| SPC primitive | This profile |
|---|---|
| `Poseidon1` | Tagged Keccak-256, per [Hashes](#hashes). Each hash keeps the field order of its SPC counterpart |
| BN254 field elements (keys, salts, digests, roots) | 32-byte strings. All 2^256 values are valid. `spending_key` and `salt` MUST come from a CSPRNG |
| `CN_TAG`, `VN_TAG`, `STATE_DOMAIN` | Byte tags, per [Tags](#tags) |
| `NO_COUNTERPARTY`, `NO_EXIT` | `be32(2^160 + 4)` and `be32(2^160 + 5)` |
| UltraHonk on BN254 | Binius64, profile R10, per [Proof system](#proof-system). Proof bytes per [Proof field](#proof-field) |
| Public inputs as field elements | `Bytes32WordsV1`, per [Public inputs](#public-inputs) |
| [Public-input canonicalization](../shielded-pool-compliance/SPEC.md#public-input-canonicalization) (reject `≥ p`) | Width checks, per [Canonicalization](#canonicalization) |
| `IUltraVerifier` verifier | An adapter in front of each verifier, per [Adapter](#adapter) |
| `token < 2^160` and `recipient < 2^160` assertions in the gated circuits ([substrate invariant 4](../shielded-pool-compliance/SPEC.md#substrate-invariants)) | Zero-byte constraint on every `Address` input of all four circuits. Value notes and compliance notes are separated by their tags |
| Distinct Poseidon width per arity ([substrate invariant 6](../shielded-pool-compliance/SPEC.md#substrate-invariants)) | A prefix-free tag set and fixed preimage layouts |
| `commit` with 3 slots per permutation | 10 slots per Keccak call, per [State commitment](#state-commitment) |
| `POLICY_SOURCE_HASH` as a Poseidon image | `K` over a byte-level canonical source, per [Off-circuit hashes](#off-circuit-hashes) |
| `payloadCommitment == keccak256(encryptedNotes) mod p` | Tagged Keccak, compared as 32 bytes |
| LeanIMT with Poseidon | LeanIMT with `node`, per [Trees](#trees) |
| Noir trapping `u64` arithmetic | Explicit non-wrapping constraints, per [Amounts](#amounts) |
| Ungated circuit: unchecked field `amount` | `amount` is a `U64` input |
| Note and audit encryption with a secp256k1 KEM | X-Wing, per [Note envelope](#note-envelope). The audit channel stays the single-key stand-in for the threshold scheme of [Audit Channel](../shielded-pool-compliance/SPEC.md#audit-channel) |

## Tags

A tag is ASCII, right-padded with `0x00` to its length. The tag set, new tags included, MUST be prefix-free: any two tags differ at a byte index below the shorter length. Every tag starts with `0x70`, and the verifier's own Keccak inputs start with a byte in `0x00` to `0x07`.

| Name | Length | Bytes (hex) | ASCII |
|---|---|---|---|
| `TAG_PK` | 32 | `707173702f76312f7370656e64696e672d7075626b6579000000000000000000` | `pqsp/v1/spending-pubkey` |
| `TAG_CM` | 12 | `707173702f76312f6e6f7465` | `pqsp/v1/note` |
| `TAG_NF` | 32 | `707173702f76312f6e756c6c6966696572000000000000000000000000000000` | `pqsp/v1/nullifier` |
| `TAG_NODE` | 32 | `707173702f76312f6c65616e696d742d6e6f6465000000000000000000000000` | `pqsp/v1/leanimt-node` |
| `TAG_ATT` | 16 | `707173702f76312f6174742d6c656166` | `pqsp/v1/att-leaf` |
| `TAG_REV` | 16 | `707173702f76312f6174742d72657600` | `pqsp/v1/att-rev` |
| `TAG_FACTS` | 16 | `707173702f76312f636e2d6661637473` | `pqsp/v1/cn-facts` |
| `TAG_STATE` | 16 | `707173702f76312f636e2d7374617465` | `pqsp/v1/cn-state` |
| `TAG_CN` | 16 | `707173702f76312f636e2d6e6f746500` | `pqsp/v1/cn-note` |
| `TAG_SDOM` | 16 | `707173702f76312f636e2d73646f6d00` | `pqsp/v1/cn-sdom` |
| `TAG_SLOTS` | 16 | `707173702f76312f636e2d736c6f7473` | `pqsp/v1/cn-slots` |
| `TAG_VN` | 16 | `707173702f76312f76656c6f63697479` | `pqsp/v1/velocity` |
| `TAG_POLSRC` | 32 | `707173702f76312f706f6c6963792d736f757263650000000000000000000000` | `pqsp/v1/policy-source` |
| `TAG_ENC_PAYLOAD` | 32 | `707173702f76312f656e632d7061796c6f616400000000000000000000000000` | `pqsp/v1/enc-payload` |
| reserved | 32 | `707173702f76312f7472616e736665722d7061796c6f61640000000000000000` | `pqsp/v1/transfer-payload` |

The reserved tag MUST NOT be used.

## Hashes

Fields are 32 bytes unless shown otherwise, and integers are little-endian at the width shown. `token` in `commitment` is the 20 raw address bytes; every other address is `aw(a)`. A fixed-length preimage MUST fit one Keccak block, 135 bytes. Test vectors for the tags, hashes, trees and public inputs are in [`encodings-v1.json`](../shielded-pool-compliance/vectors/encodings-v1.json).

| Hash | SPC name | Preimage | Bytes |
|---|---|---|---|
| `owner_pubkey` | `Poseidon1(spending_key)` | `TAG_PK ‖ spending_key` | 64 |
| `commitment` | value-note commitment | `TAG_CM ‖ token (20) ‖ le16(amount) ‖ owner_pubkey ‖ salt` | 112 |
| `nullifier` | nullifier | `TAG_NF ‖ commitment ‖ spending_key` | 96 |
| `node(l, r)` | LeanIMT node | `TAG_NODE ‖ l ‖ r` | 96 |
| `att_leaf` | `attestation_leaf` | `TAG_ATT ‖ owner_pubkey ‖ aw(attester) ‖ le8(generation) ‖ le8(issued_at) ‖ le8(expires_at)` | 104 |
| `rev_leaf` | revocation leaf | `TAG_REV ‖ aw(attester) ‖ le8(revoked_at)` | 56 |
| `facts` | `facts` | `TAG_FACTS ‖ cp_0 ‖ le8(amount_out_0) ‖ cp_1 ‖ le8(amount_out_1) ‖ exit` | 128 |
| `state` | `state` | `TAG_STATE ‖ le8(epoch) ‖ le8(seq) ‖ commit(s) ‖ le8(flags) ‖ facts` | 104 |
| `cn` | `CN` | `TAG_CN ‖ owner_pubkey ‖ state ‖ salt` | 112 |
| `STATE_TAG` | `STATE_TAG` | `TAG_SDOM ‖ POLICY_SOURCE_HASH ‖ le8(slots)` | 56 |
| `chunk(acc, p)` | one `commit` step | `TAG_SLOTS ‖ acc ‖ le8(p_0) ‖ … ‖ le8(p_9)` | 128 |
| `vn` | `vn` | `TAG_VN ‖ spending_key ‖ le8(epoch) ‖ le8(seq)` | 64 |
| `policy_source_hash` | `POLICY_SOURCE_HASH` | `TAG_POLSRC ‖ canonical_source` | 32 + n |
| `payload_commitment` | `payloadCommitment` | `TAG_ENC_PAYLOAD ‖ encryptedNotes` | 32 + n |

`cp_i` and `exit` hold the 32-byte `TxFacts` values of [Policy interface](#policy-interface).

### State commitment

```
PADDED    = 10 × ceil(slots / 10)
p         = s_0, …, s_(slots − 1), then PADDED − slots zero slots
acc       = STATE_TAG
for i in 0 .. PADDED / 10:  acc = chunk(acc, p[10i .. 10i + 10])
commit(s) = acc
```

The `STATE_TAG` assertion of [State commitment](../shielded-pool-compliance/SPEC.md#state-commitment) applies with this `STATE_TAG`.

### Off-circuit hashes

No circuit computes `policy_source_hash` or `payload_commitment`.

The policy source is the source the circuit build compiles its policy from. `canonical_source` is that source after these steps, in order:

1. Delete every `0x0d` byte.
2. Split at every `0x0a` into lines.
3. Remove trailing `0x20` and `0x09` bytes from each line.
4. Remove empty lines at the end.
5. Join with `0x0a`, then append one `0x0a`.

`slots` MUST be at least 1, and an empty `canonical_source` (the single byte `0x0a`) MUST be rejected. The policy publisher MUST publish `canonical_source` and MUST compile the circuit from it, and passes `policy_source_hash` to `setPolicy`. The pool compares the `policy_source_hash` public input with `activePolicySourceHash` as 32 bytes.

`encryptedNotes` keeps the SPC framing of [On-Chain State](../shielded-pool-compliance/SPEC.md#on-chain-state). The pool MUST reject a call whose `payload_commitment` public input differs from `payload_commitment` of the submitted `encryptedNotes`. The circuits do not constrain that input.

## Trees

The commitment tree (depth 32) and the attestation tree (depth 20) are LeanIMTs with `node` as the only hash. A LeanIMT appends leaves left to right. Its depth is the least `d` with `2^d ≥ size`. A node with a right sibling has parent `node(left, right)`, a node without one is its own parent, and the root is the single node at level `d`. On insert, the pool and the registry MUST reject a zero leaf and a duplicate leaf, and MUST NOT reject a leaf for its numeric value.

- The root of an empty tree is 32 zero bytes. It is a known root only while its tree is empty, and it MUST NOT enter a historical ring.
- The prover MUST set `commitment_root` to the pool's current root on every branch of every gated circuit, including `seq = 0`.

The revocation tree is a complete binary tree of depth 5 with `node` as its hash. Slot `i` holds `rev_leaf` of the `i`-th attester in the registry's attester list. Every other slot holds the empty leaf `K(TAG_REV ‖ aw(0) ‖ le8(0))`. Level 0 holds the 32 slots, node `j` of level `l + 1` is `node(n_l[2j], n_l[2j + 1])`, and empty interior nodes are hashed in full. A circuit opens a slot with exactly 5 siblings, level 0 first.

### Registry

`addAttestations` rejects sentinel subjects as [SPC requires](../shielded-pool-compliance/SPEC.md#attestation-leaf). The registry writes `generation`, `issued_at`, `expires_at` and `revokedAtEpoch` into leaves as `le8`.

## Public inputs

Each public input is the 32-byte value `P` of SPC: a `bytes32` as is, an integer or address as `be32`. Under `Bytes32WordsV1`, a circuit with `n` inputs has exactly `4n` statement words, and word `4i + j` is `u64_le(P_i[8j .. 8j + 8])`, so the statement bytes are `abi.encodePacked(inputs)`.

| Type | Bytes that MUST be zero | Value the circuit reads |
|---|---|---|
| `Bytes32` | none | `P` |
| `Address` | `P[0..12]` | `P[12..32]` as the 20 address bytes, `P` as `aw(a)` |
| `U64` | `P[0..24]` | the big-endian integer of `P[24..32]` |

Each circuit MUST constrain the zero bytes of every `Address` and `U64` input it has.

The order is SPC's ABI order of [Per-circuit diffs](../shielded-pool-compliance/SPEC.md#per-circuit-diffs). The ungated circuit has the five inputs of the parent's [withdraw circuit](../shielded-pool/SPEC.md#withdraw-circuit).

| Input | Type | Deposit | Transfer | Gated withdraw | Ungated withdraw |
|---|---|---|---|---|---|
| `commitment` | `Bytes32` | 0 | | | |
| `nullifier_0` / `nullifier` | `Bytes32` | | 0 | 0 | 0 |
| `nullifier_1` | `Bytes32` | | 1 | | |
| `commitment_out_0` | `Bytes32` | | 2 | | |
| `commitment_out_1` | `Bytes32` | | 3 | | |
| `token` | `Address` | 1 | | 1 | 1 |
| `amount` | `U64` | 2 | | 2 | 2 |
| `recipient` | `Address` | | | 3 | 3 |
| `attestation_root` | `Bytes32` | 3 | 10 | 10 | |
| `commitment_root` | `Bytes32` | 9 | 4 | 4 | 4 |
| `velocity_nullifier` | `Bytes32` | 4 | 5 | 5 | |
| `compliance_commitment_out` | `Bytes32` | 5 | 6 | 6 | |
| `epoch` | `U64` | 6 | 7 | 7 | |
| `epoch_seconds` | `U64` | 7 | 8 | 8 | |
| `policy_source_hash` | `Bytes32` | 8 | 9 | 9 | |
| `attester_revocation_root` | `Bytes32` | 10 | 11 | 11 | |
| `min_accepted_generation` | `U64` | 11 | 12 | 12 | |
| `payload_commitment` | `Bytes32` | 12 | 13 | 13 | |

### Canonicalization

This replaces [Public-input canonicalization](../shielded-pool-compliance/SPEC.md#public-input-canonicalization). On every entry point, right after its pause check and before the adapter call, the pool:

- MUST NOT reject a `Bytes32` input for its value;
- MUST reject with `NonCanonicalInput` an `Address` input with a nonzero byte in `P[0..12]`;
- MUST reject with `NonCanonicalInput` a `U64` input with a nonzero byte in `P[0..24]`.

### Proof field

The proof field of every pool entry point is the `ProofSystem` code of `Binius64R10V1` (one byte), then the verifier calldata: the statement bytes, then the proof, with no trailing byte. The pool routes by verifier address, as SPC does, and does not read the version byte.

### Adapter

Each build's adapter holds, as constructor-set immutables, the verifier address, the verifier's runtime code hash and the input count `n`. Its constructor MUST revert unless the verifier address has code whose `EXTCODEHASH` equals that hash. Each build publishes the Keccak-256 of the creation code of `VerifierFE` and of `Verifier`, without constructor arguments. The runtime embeds the addresses of its parts, so each deployment publishes the verifier's runtime code hash. `verify(proof, inputs)` returns `true` when all of these hold, and `false` otherwise, a verifier revert included:

1. `inputs.length == n`.
2. `proof.length ≥ 1 + 32n` and `proof[0]` is the `Binius64R10V1` code.
3. `proof[1 .. 1 + 32n]` is the concatenation of the `n` input words.
4. A `STATICCALL` to the verifier with calldata `proof[1 ..]` succeeds and returns exactly 32 bytes with value 1.

The adapter MUST expose `PROOF_SYSTEM()`, returning `Binius64R10V1`, for SPC's proof-system checks.

The adapter binds only `Verifier`. The `Verifier` constructor MUST check the runtime code hash of its `VerifierFE`, which binds `VerifierFE` and its VK constants.

## Proof system

In this document, Binius64 is the protocol of [ethsystems/binius64 at `eb1c6c7`](https://github.com/ethsystems/binius64/tree/eb1c6c7201a93f9e2943695cfb501fe42566c64b). Every circuit build proves with its zero-knowledge proof: the protocol, transcript order and checks of its `ZKVerifier`, run with profile R10 and the hash suite below.

### Profile R10

A VK names R10 by its rate byte, 10.

| Parameter | Value |
|---|---|
| Field | GF(2^128) with modulus x^128 + x^7 + x^2 + x + 1. An element is 16 bytes, little-endian on the transcript |
| Code rate | 2^-10 |
| Proximity parameter | θ = 185/192, the Johnson radius at multiplicity 3 |
| Queries `q` | 14 |
| Query grind `g_q` | 34 bits |
| Commit grinds | `g_γ = g_r′ = D0 + 6`, then `g_j = D0 + 6 − j` for fold `j = 1 … D0 − 7` |
| Fold arities | `a_0 = 1`, then `n_F = ⌈(D0 − 8)/4⌉` arities that sum to `D0 − 8`, as equal as possible, larger first. The terminal message has 2^7 coefficients |
| Merkle caps | The root for each prover oracle. 2^9 nodes for the setup tree |
| Leaf salt | 16 bytes on every leaf of the oracles T0 and T1 |

The setup derives `D0`, `D1`, `ℓM`, `τ` and `ℓπ` from the circuit and writes them into the VK, per [Build parameters](#build-parameters).

### Verification key

`vk_core` is the fields below in order, with no padding. A field of 2 or 4 bytes is an unsigned little-endian integer. A decoder MUST reject `vk_core` unless every rule holds.

| Field | Bytes | Rule |
|---|---|---|
| `version` | 1 | `VkFormat` of [Versioned enums](#versioned-enums) |
| `build` | 1 | `DigestWidth` |
| `R` | 1 | `BiniusProfile` |
| `q` | 1 | R10's query count, 14 |
| `g_q` | 1 | R10's query grind, 34 |
| `D0` | 1 | `10 ≤ D0 ≤ 22`, and the D0 rule below |
| `D1` | 1 | `max(ℓwit, n_g + 1) + 1`, with `1 ≤ D1 < D0` |
| `n_F` | 1 | `⌈(D0 − 8)/4⌉`, per [Profile R10](#profile-r10) |
| `a_0 … a_(n_F)` | `n_F + 1` | `a_0 = 1`, then R10's fold arities for `D0` |
| `g_γ, g_r′, g_1 … g_(D0−7)` | `D0 − 5` | R10's commit grinds for `D0` |
| `ℓπ` | 1 | `ℓsw − 1` under layout `H`, `ℓsw` under layout `I` |
| `layout` | 1 | `PiLayout` |
| `n_pre` | 1 | Variables of `z_pre` |
| `ℓwit` | 1 | Variables of `z_wit` |
| `n_g` | 1 | `n_g ≥ 2 + ⌈log2 ℓM⌉`, so the mask `g′` of `n_g + 1` variables covers the outer rounds |
| `n_inout` | 4 | Statement words |
| `n_const` | 4 | Constants of the inner circuit |
| `n_enc` | 4 | Ciphertext wires of `z_dyn` |
| `n_runs` | 2 | 1 to 256 |
| runs | `6·n_runs` | Per run, `n_obs`, `n_smp` and `repeat`, 2 bytes each, with `repeat ≥ 1` and `n_obs + n_smp ≥ 1` |
| `stmt_run` | 2 | At most `n_runs` |
| `n_dyn` | 4 | `Σ (n_obs + n_smp)·repeat + ⌈n_inout/2⌉` |
| `ℓdyn` | 1 | `⌈log2 n_dyn⌉ ≤ D0` |
| `τ` | 1 | `7 ≤ τ ≤ 26` |
| `par` | 1 | 0 or 1 |
| `n_I` | 1 | `1 + ℓsw + ℓcons ≤ n_I ≤ 64` |
| `ℓsw` | 1 | `ℓsw ≥ 6` |
| `ℓcons` | 1 | No rule of its own |
| `ℓM` | 1 | No rule of its own |
| `ℓpre` | 1 | `n_pre` |
| `ℓpriv` | 1 | `ℓwit` |
| `ℓcol` | 1 | `max(ℓpre, ℓpriv, ℓdyn)` |
| `n_out` | 1 | `ℓM + ℓcol + 5` |
| `τ_out` | 1 | `1 ≤ τ_out ≤ 63` |
| `m_in` | 2 | `max(1, ⌈n_I·2^(τ−7) / 2^D0⌉)` |
| `m_out` | 2 | `⌈n_out·2^τ_out / 2^D0⌉` |
| `m_const` | 2 | 1 |

The D0 rule is `D0 = max(10, max(ℓπ, n_pre) + 1, τ − 5, D1 + 1, ℓM + 2)`. The runs list the wires of `z_dyn` in order. Each run is `repeat` copies of `n_obs` observed wires then `n_smp` sampled wires, and the `⌈n_inout/2⌉` statement wires come before run `stmt_run`. The observed wires of all runs number `n_enc + 2 + 15τ + 169`. Wire `t = n_dyn − (23τ + 197)` is the trace target: it MUST be an observed wire, and the `3ℓπ` wires before it MUST be `ℓπ` rounds of two observed wires and one sampled wire. The `15τ + 169` messages and `8τ + 27` challenges of the inner holography follow `t`, and the last of them is wire `n_dyn − 1`.

### Setup file

A prover loads its setup from the setup file instead of encoding the whole setup tree. The file is the 20 ASCII bytes `"pq-binius64-setup-v1"`, then `vk_digest`, then the `2^R` coset subtree roots of the setup tree, `root[0]` to `root[2^R − 1]` from the left, 26 bytes each. Under R10 it is 26,676 bytes.

A loader MUST reject a setup file unless:

1. it starts with the magic and has the length above;
2. its `vk_digest` is the `vk_digest` of the VK it is loaded with;
3. the VK's `vk_core` equals the `vk_core` that the setup derives from the circuit;
4. the roots, hashed pairwise as Merkle nodes, give the VK's 512 cap digests;
5. the circuit's setup rows, encoded on coset 0, give the leaves under `root[0]`.

### Hash suite

`rev16(x)` reverses the bytes of each 16-byte block of `x`. `v` is the field elements of one leaf in leaf order, 16 bytes each.

| Use | Output |
|---|---|
| Salted leaf (T0, T1) | `K(0x00 ‖ salt ‖ rev16(v))[0..26]` |
| Other leaf | `K(0x00 ‖ rev16(v))[0..26]` |
| Merkle node | `K(0x01 ‖ left ‖ right)[0..26]` |
| Fiat–Shamir output | `K(0x02 ‖ x)`, in the Binius64 challenger |
| `vk_digest` | `K(0x05 ‖ "pq-binius64-vk-v1" ‖ vk_bytes)`, with the 17 ASCII bytes of the string |
| Prover randomness | `K(0x07 ‖ seed ‖ label ‖ le8(i))`, with `label` one byte as Binius64's prover assigns it |

`vk_bytes` is `vk_core`, then the 512 setup-cap digests. The challenger absorbs `vk_digest`, then the statement words.

The challenger absorbs a proof-of-work nonce `n < 2^40` as `le8(n)`. A `g`-bit grind samples 4 bytes if `g ≤ 32` and 8 bytes otherwise. The verifier MUST reject unless the low `g` bits of the little-endian sample are zero.

The prover MUST draw `seed` as 32 fresh bytes from a CSPRNG for each proof attempt, MUST derive every random value of the proof from it, and MUST NOT use one seed for two proofs.

### Proof body

The proof that follows the statement bytes of the [Proof field](#proof-field) is Part M, then Part A, with no padding and no length prefix.

- **Part M** holds every prover message after the statement words, in the transcript order of the Binius64 verifier, as the challenger absorbs it. A field element is 16 bytes little-endian. A Merkle root is 26 bytes. A nonce is its low 5 bytes.
- **Part A** holds, in order:
  1. the fold hints `ϱ_1 … ϱ_(D0−7)` and `e0⁻¹`, 16 bytes big-endian each;
  2. for each tree in the order T0, T1, F_1 … F_(n_F), S: the opened leaf count `m` (1 byte), the sent value count `v` (2 bytes) and the sibling count `n` (2 bytes), big-endian;
  3. for each tree in the same order: each distinct opened leaf in increasing index, as its salt (T0 and T1 only) and its sent values, 16 bytes big-endian each; then its `n` sibling digests, in the order that Binius64's multiproof walk reads them.

An `F_i` leaf omits each value that the verifier computes from the level below.

### Verifier checks

A verifier of a build MUST accept a proof body exactly when the Binius64 verifier, with the build's VK and setup cap, accepts the transcript the body decodes to, and that transcript encodes back to the body byte for byte. Its checks are:

1. **Decode.** Each count of Part A is within its VK bound before any length uses it: `1 ≤ m ≤ 14`, `v ≤ m·e` for `e` values per leaf, and `n ≤ m·(depth − cap height)`. The body ends exactly at the end of Part A.
2. **Transcript.** The challenger replays every message from `vk_digest`. Every proof-of-work sample meets its R10 grind.
3. **Counts.** Each `m` equals the number of distinct leaves that the query indices select. Each `v` and `n` equals the count those leaves force.
4. **Algebra.** The outer IronSpartan check, the outer holography checks and the A′ check hold. Each hint `ϱ_j` satisfies `ϱ_j·(1 + r_j) = r_j` for its fold challenge `r_j`, and `e0⁻¹` satisfies `e0·e0⁻¹ = 1`. A challenge `r_j = 1` or `e0 = 0` rejects.
5. **Queries.** The verifier folds each query to its terminal position. Each tree's multiproof reconstructs its root. The setup tree's multiproof reconstructs its `SetupCap` entry. Each walk reads every sibling digest of its tree.
6. **Terminal.** The batched terminal check holds over the 14 sampled indices in sampled order, duplicates kept.

The deployed `Verifier` MUST return the 32-byte word 1 on accept and MUST revert on reject.

On reject the `Verifier` reverts with 4 bytes of data: the check ID in ASCII, with `.` and `_` left out, `γ` as `g` and `′` as `'`, padded with zero bytes. The table maps each check ID to its check above.

| Check ID | Revert data | Check | Fails when |
|---|---|---|---|
| `1a` | `0x31610000` | 1 | A count of Part A is out of its bound, or the body does not end at the end of Part A |
| `2.γ` | `0x32670000` | 2 | The grind before `γ` fails |
| `2.r′` | `0x32722700` | 2 | The grind before `r′` fails |
| `2.r_j` | `0x3272` then the ASCII of `j`, zero-padded | 2 | The grind of fold `j`, `1 ≤ j ≤ D0 − 7`, fails |
| `2.q` | `0x32710000` | 2 | The query grind fails |
| `1b` | `0x31620000` | 3 | An `m`, `v` or `n` is not the count the query indices force |
| `3a` | `0x33610000` | 4 | The outer IronSpartan check fails |
| `4a` | `0x34610000` | 4 | The Phase A evaluation claim fails |
| `4b.i` | `0x3462`, the ASCII digit of `i`, `0x00` | 4 | Layer `i`, `0 ≤ i ≤ 5`, of the outer GKR fails |
| `5a` | `0x35610000` | 4 | The A′ check fails |
| `5b` | `0x35620000` | 4 | A hint `ϱ_j` or `e0⁻¹` fails its equation |
| `7.T0`, `7.T1` | `0x37543000`, `0x37543100` | 5 | The T0 or T1 multiproof does not reconstruct its root |
| `7.F_k` | `0x3746`, the ASCII digit of `k`, `0x00` | 5 | The `F_k` multiproof does not reconstruct its root |
| `7.S` | `0x37530000` | 5 | The setup multiproof does not reconstruct its `SetupCap` entry |
| `8a` | `0x38610000` | 6 | The batched terminal check fails |

A proof that fails several checks reverts with the first in this order: `1a`; the grinds `2.γ`, `2.r′`, `2.r_1` … `2.r_(D0−7)`, `2.q` in transcript order; `1b`; `3a`; `4a`; the first failing layer `4b.i`; `5a`; `5b`; the multiproofs of T0, T1, `F_1` … `F_(n_F)` and S in that order, where a walk that reads more or fewer sibling digests than its tree's stream holds reverts with `1b` before its root check; `8a`. A failed `VerifierFE` call and every constructor check revert with empty data.

### Verifier split

A build deploys its verifier as five contracts. Each runtime MUST be at most 24,576 bytes, the [EIP-170](https://eips.ethereum.org/EIPS/eip-170) limit.

| Contract | Runtime code | Constructor arguments | Bound by |
|---|---|---|---|
| `VerifierFE` | The replay of Part M through the outer IronSpartan messages | none | `Verifier`, through the `VerifierFE` runtime code hash |
| `GMTables_0` | `0x00 ‖ T_0 ‖ T_1`, 16,385 bytes | none | `Verifier`, through code hash `c47846bf5ed5a7cbe652718bc9a53a46dba94a486572d354641a392e3dedb534` |
| `GMTables_1` | `0x00 ‖ T_2 ‖ T_3`, 16,385 bytes | none | `Verifier`, through code hash `9cc59ae577824891aa7185ddd99fc7c5ad12281a5a95054adedd337759790738` |
| `SetupCap` | `0x00 ‖ cap[0] ‖ … ‖ cap[511]`, 13,313 bytes | none | `Verifier`, through `vk_digest` |
| `Verifier` | Every other check, with `vk_core` as its last bytes | The addresses of `GMTables_0`, `GMTables_1`, `SetupCap` and `VerifierFE`, one ABI word each, after the creation code | The adapter, through the `Verifier` runtime code hash |

`T_w[x]`, for `w < 4` and `x < 256`, is the u128 of `S(x << 8w)` as a 32-byte big-endian word. `S(n)` is the field sum of `β_t` over the set bits `t` of `n`, where `β_127` is the element with u128 `1 << 121` and `β_(i−1) = β_i² + β_i`. `cap[i]` is the 26-byte node `i`, from the left, of level `D0` of the setup tree. The leading `0x00` (`STOP`) keeps each data contract from running.

The `Verifier` constructor MUST revert unless these hold, together with the `VerifierFE` check of [Adapter](#adapter):

1. `EXTCODEHASH` of `GMTables_0` and of `GMTables_1` equal the code hashes above;
2. the code of `SetupCap` is 13,313 bytes and starts with `0x00`;
3. `K(0x05 ‖ "pq-binius64-vk-v1" ‖ vk_core ‖ cap)` equals the `vk_digest` the runtime absorbs, with `cap` read from `SetupCap`.

`VerifierFE` and the three data contracts MUST therefore deploy before `Verifier`, and `Verifier` before its adapter.

On each call, after its length checks, `Verifier` MUST `STATICCALL` `VerifierFE` with the calldata prefix through the outer IronSpartan messages, and MUST revert when that call fails. `VerifierFE` returns the front-end state in the memory layout of its build, and `Verifier` continues the checks from that state. `VerifierFE` holds no storage and makes no call.

`Verifier` holds VK values as immediates, which the constructor checks do not cover. Before `setPolicy` or `setUngatedWithdrawVerifier` names an adapter, the pool owner MUST do both of these:

1. Rebuild the creation code of `VerifierFE` and of `Verifier` from the build's VK, and compare their Keccak-256 with the published values.
2. On chain, run the rebuilt `Verifier` creation code with the four part addresses that the deployment logged, and check that the resulting runtime code hash equals the adapter's `verifierCodeHash()` and the `EXTCODEHASH` of the adapter's `verifier()`. Then check that the adapter's own code is the adapter of [Adapter](#adapter) with the build's `n`, for example by deploying that adapter with the same constructor arguments and comparing `EXTCODEHASH`.

An outside auditor MAY repeat both within the timelock delay.

## Build parameters

Every build uses [profile R10](#profile-r10) with `D0 = 20`, which gives the fold arities (1, 4, 4, 4) and the commit grinds (26, 26, 25, 24, …, 13). The soundness bits depend on `D0` and `D1` alone.

| Build | Policy | Inputs `n` | `D0` | `D1` | `ℓM` | `τ` | `ℓπ` | Soundness | BCIKS20 only |
|---|---|---|---|---|---|---|---|---|---|
| gated deposit | `V1` | 13 | 20 | 19 | 18 | 21 | 15 | 100.531 | 67.933 |
| gated deposit | `V2` | 13 | 20 | 19 | 18 | 21 | 15 | 100.531 | 67.933 |
| gated transfer | `V1` | 14 | 20 | 19 | 18 | 22 | 16 | 100.531 | 67.933 |
| gated transfer | `V2` | 14 | 20 | 19 | 18 | 22 | 16 | 100.531 | 67.933 |
| gated withdraw | `V1` | 14 | 20 | 19 | 18 | 21 | 15 | 100.531 | 67.933 |
| gated withdraw | `V2` | 14 | 20 | 19 | 18 | 21 | 15 | 100.531 | 67.933 |
| ungated withdraw | none | 5 | 20 | 19 | 18 | 20 | 14 | 100.531 | 67.933 |

"Soundness" is the weakest round of the round-by-round soundness ledger, in bits. "BCIKS20 only" is that round with Theorem A replaced by [BCIKS20](https://eprint.iacr.org/2020/654). [Security model](#security-model) states what each figure rests on.

## Amounts

A note commitment encodes its amount as `le16(amount)`, and each of the four circuits MUST constrain its high 8 bytes to zero. `amount` public inputs are `U64`.

Binius64 words wrap modulo 2^64. Each circuit MUST realize every u64 addition, subtraction and multiplication of the SPC relation and of the compiled policy so that, on a branch that runs, a result outside `[0, 2^64)` leaves no satisfying witness:

1. in transfer, `amount_in_0 + amount_in_1` and `amount_out_0 + amount_out_1`;
2. `seq + 1`;
3. `epoch + 1` and `(epoch + 1) × EPOCH_SECONDS`;
4. every u64 operation in the policy's `advance` and `evaluate`.

`sat_add` keeps its SPC definition. A u64 comparison is unsigned.

## Policy interface

The [Policy Module Interface](../shielded-pool-compliance/SPEC.md#policy-module-interface) holds, with these `TxFacts` members typed as 32 bytes:

| Member | Value |
|---|---|
| `token` | `aw(token)` |
| `subject` | `owner_pubkey` |
| `counterparty[i]` | `owner_out_i` on transfer, `NO_COUNTERPARTY` otherwise |
| `exit` | `aw(recipient)` on gated withdraw, `NO_EXIT` otherwise |

A policy MUST compare these members only for equality, MUST NOT narrow them into a u64 slot, and MUST compare `token` or `exit` with an address `a` as `aw(a)`.

## Note plaintexts

The value-note and compliance-note plaintexts keep the SPC layouts and their big-endian integers. A 32-byte slot that held a field element holds a 32-byte string, and any value is valid. The value-note `token` slot holds `aw(token)`, and a decoder MUST reject the plaintext when its first 12 bytes are not zero. `PayloadFormat` `V1` MUST NOT be used with a policy whose `slots` is not 1.

## Note envelope

Each `encryptedNotes` element seals its plaintext `m` to one 1,216-byte [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/) public key `pk`:

```
envelope = 0x01 ‖ 0x04 ‖ ct (1,120) ‖ commit (32) ‖ ChaCha20-Poly1305(key, nonce, m, aad)
```

`(ct, ss)` is X-Wing `Encaps(pk)`. `key (32) ‖ nonce (12) ‖ commit (32)` is HKDF-SHA256 with salt `"sealring/v1"`, input key `ss` and info `lp(0x01) ‖ lp(0x04) ‖ lp("shielded-pool-compliance-ecies-v1") ‖ lp(ct) ‖ lp(pk)`, where `lp(x)` is the 2-byte big-endian length of `x`, then `x`. `aad` is the element's discriminator byte, then for `0x03` its `committeeVersion` as 8 bytes big-endian.

## Wallet keys

A wallet MUST derive the spending key, the viewing key and the compliance-viewing key it uses in one pool from a seed it uses for that pool alone.

## Versioned enums

SPC's **Profile codes** rules in [On-Chain State](../shielded-pool-compliance/SPEC.md#on-chain-state) hold. The pool's constructor reverts with `ProfileMismatch` unless its hash scheme, public-input encoding and proof system, and the registry's hash scheme and tree cap, are the codes the profile fixes. `NoteCipher`, `AuditCipher` and `PayloadFormat` are off-chain `Profile` choices, and `PolicyVersion` is not a profile field.

| Enum | SPC variant (code) | This profile (code) |
|---|---|---|
| `DeploymentProfile` | `UltraHonkPoseidonV1` (1) | `Binius64KeccakV1` (2) |
| `HashScheme` | `PoseidonBn254V1` (1) | `KeccakPqspV1` (2) |
| `ProofSystem` | `UltraHonkV1` (1) | `Binius64R10V1` (2) |
| `TreeCap` | `CircuitDepthV1` (1) | `CircuitDepthV1` (1) |
| `NoteCipher` | `SealringK256V1` (1) | `SealringXWingV1` (2) |
| `AuditCipher` | `SealringK256V1` (1) | `SealringXWingV1` (2) |
| `PublicInputEncoding` | `Bn254FieldV1` (1) | `Bytes32WordsV1` (2) |
| `PolicyVersion` | `V1` (1), `V2` (2) | `V1` (1), `V2` (2) |
| `PayloadFormat` | `V1` (1) | `V1` (1) |

The Binius64 files carry their own enums, with no SPC counterpart. Each code is the bytes that a committed file already holds: one byte, except the 20-byte magic of `SetupFileFormat`. The rule that code 0 is invalid does not apply to them, and a new variant MUST NOT change the bytes of a committed VK, setup file or proof. A decoder MUST refuse a code that is not in the table.

| Enum | Where the byte is | Variant (code) |
|---|---|---|
| `VkFormat` | `vk_core[0]` | `V1` (1) |
| `DigestWidth` | `vk_core[1]`, the Merkle digest of [Hash suite](#hash-suite) | `Keccak208V1` (0) |
| `BiniusProfile` | `vk_core[2]`, `log_inv_rate` | `R10V1` (10) |
| `PiLayout` | `layout` of [Verification key](#verification-key): `H` has `ℓπ = ℓsw − 1`, `I` has `ℓπ = ℓsw` | `H` (0), `I` (1) |
| `SetupFileFormat` | the first 20 bytes of the [setup file](#setup-file) | `V1` (`"pq-binius64-setup-v1"`) |

A format that exists in SPC MUST keep its bytes: UltraHonk proofs, note envelopes, the `encryptedNotes` framing and the note plaintexts carry no added version byte. The Binius64 proof is the one new format, and it carries the byte of [Proof field](#proof-field).

## Security model

The [Security Model](../shielded-pool-compliance/SPEC.md#security-model) of SPC holds with the primitives of [Changes from SPC](#changes-from-spc), and with these additions.

**Proof soundness.** Conditional on Theorem A, Lemma 1 and Theorem G below, an adversary that makes `t ≤ 2^100` classical random-oracle queries makes a verifier of [Verifier checks](#verifier-checks) accept a false statement with probability at most `t·2^-100`. The weakest round of the round-by-round soundness ledger has 100.531 bits at `D0 = 20`, and Theorem G needs 100.0148 bits for that bound. All three results were proved in-house and have had internal review only; their proofs are in [`proofs/`](proofs/):

- **[Theorem A](proofs/theorem-a.md)**, with its Corollary B: the count of bad challenges of [BCHKS25](https://eprint.iacr.org/2025/2055) Theorem 1.5 at `M = 1`, plus a term worth at most `4·10^-9` bits per round, holds for the Reed–Solomon codes of R10 in characteristic 2 at Johnson multiplicity 3, inseparable case included. It is the only result that moves the figure: with [BCIKS20](https://eprint.iacr.org/2020/654) in its place, the weakest round has 67.933 bits, still counting the grind bits and still needing Theorem G.
- **[Lemma 1](proofs/lemma-1.md)**: a `g`-bit grind before a round divides that round's error by `2^g`. [Sta23](https://eprint.iacr.org/2021/582) Theorem 6 states it; the proof here differs from Sta23's, which we could not follow at one step.
- **[Theorem G](proofs/theorem-g.md)**: the Fiat–Shamir bound for the Binius64 challenger with a grind in each round. No published theorem covers this challenger, so no figure rests on published results alone.

A statement of this profile's soundness MUST name this dependency. The soundness figure and Theorem G are classical random-oracle results, and no quantum random-oracle (QROM) bound is derived for this challenger. A generic quadratic quantum speed-up applies to the whole search for an accepting proof, not only to the grinds, so against a quantum adversary expect about 50 bits, half the classical figure; [CMS19](https://eprint.iacr.org/2019/834) proves this square-of-the-queries loss for the standard BCS compilation in the QROM, which this challenger is not. Knowledge soundness has no derived bound.

**Zero knowledge.** For `1 ≤ t ≤ 2^100`, a distinguisher that makes `t` random-oracle queries tells a proof from a simulated one with advantage `ε_ZK(t) ≤ t·2^-117.91`. The bound is statistical, in the explicitly programmable random-oracle model, and needs the seed rule of [Hash suite](#hash-suite). It rests on the honest-verifier zero knowledge of Binius64's interactive proof and on its Fiat–Shamir compilation with salted T0 and T1 leaves, after [Dia25](https://eprint.iacr.org/2025/1015), derived in-house with internal review only.

**Verifier assurance.** The generated `VerifierFE` and `Verifier` and the adapter have had internal review only. A `Verifier` bug that accepts a false proof lets a prover withdraw tokens that no note holds, until the pool owner replaces the adapter through the timelock.

**Note confidentiality.** A note stays confidential while either ML-KEM-768 or X25519 holds, so an adversary that records ciphertexts now and gains a quantum computer later must still break ML-KEM-768. Ciphertexts under `NoteCipher` code 1, such as an SPC deployment's, rest on secp256k1 ECDH alone and fall to that adversary.

**Audit access.** The audit channel uses X-Wing with one key. The holder of that key, or any party that obtains it, decrypts every compliance note in every epoch. This replaces the `t`-of-`n` **Audit access control** of SPC with a single-party guarantee.

**Transaction size.** Geth's transaction pool rejects a transaction larger than 131,072 bytes ([`txMaxSize`](https://github.com/ethereum/go-ethereum/blob/91bc0a9482cbab7c2f05696eb73dd4b9a0fea5b1/core/txpool/legacypool/legacypool.go#L52-L56)), counting the proof field, the rest of the ABI encoding and `encryptedNotes`. A larger transaction reaches a block only through direct submission to a block builder.

## Limitations

- Tags separate uses, not deployments. A proof carries no chain identifier and no pool address, so a proof one pool accepts is valid on another pool whose roots and spent sets admit it, such as both sides of a chain split.
- After a chain split, `vn` and the note nullifiers are equal on both sides, so an observer links a subject's operations across them.
- The attestation cap bounds one registry's service life: renewals append leaves, leaves are never reclaimed, and one attester can fill the tree. Governance then moves the pool to a new registry with `setAttestationRegistry`, and holders re-attest.
- Only the proofs, the hashes and the note encryption are post-quantum. Every account still authenticates with secp256k1 ECDSA: governance, the timelock controller, the guardian, the curator, the committee, the attesters, the users' own transactions and the token's transfers and approvals. A quantum adversary that recovers the timelock controller's keys names an adapter of its choice with `setPolicy` and drains the pool after the delay, and one that recovers an attester's key admits keys it controls.

## References

- [shielded-pool-compliance SPEC](../shielded-pool-compliance/SPEC.md), version 0.1.0.
- [RFC 2119](https://www.rfc-editor.org/info/rfc2119), [RFC 8174](https://www.rfc-editor.org/info/rfc8174).
- [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final), for Keccak-f[1600].
- Binius64: [ethsystems/binius64](https://github.com/ethsystems/binius64/tree/eb1c6c7201a93f9e2943695cfb501fe42566c64b), commit `eb1c6c7` (upstream Binius64 `4428e75` with patches). Defines the protocol, its verifier, its challenger and profile R10.
- [draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/), for X-Wing.
- [EIP-170](https://eips.ethereum.org/EIPS/eip-170), for the code size limit.
- [BCIKS20](https://eprint.iacr.org/2020/654), [BCHKS25](https://eprint.iacr.org/2025/2055) and [Sta23](https://eprint.iacr.org/2021/582) (ethSTARK documentation), for the soundness results.
- [CMS19](https://eprint.iacr.org/2019/834), for the soundness of the BCS compilation in the quantum random-oracle model.
- [Dia25](https://eprint.iacr.org/2025/1015), for zero knowledge in the explicitly programmable random-oracle model.
