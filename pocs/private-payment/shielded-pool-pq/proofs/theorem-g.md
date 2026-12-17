# Theorem G: Fiat–Shamir soundness of the Binius64 challenger with a grind in each round

Theorem G bounds the soundness error of the non-interactive proof of [Proof system](../SPEC.md#proof-system), given the round-by-round errors of the interactive proof, for the challenger of [Hash suite](../SPEC.md#hash-suite). The proof is in the classical random-oracle model.

BGKTTZ23 Theorem 3.15 ([ePrint 2023/1071](https://eprint.iacr.org/2023/1071)) and [Sta23](https://eprint.iacr.org/2021/582) Theorem 8 cover the BCS16 transformation ([ePrint 2016/116](https://eprint.iacr.org/2016/116)), not this challenger. In particular the proof carries no final chain hash, so the verifier evaluates the end of the chain itself: that is the term `ε_tail`.

## Model

**Oracles.** `K` is a random oracle. The first input byte separates its uses ([Hash suite](../SPEC.md#hash-suite)): leaves `0x00` and nodes `0x01` (26-byte outputs), Fiat–Shamir `0x02` (32 bytes), `vk_digest` `0x05`. So the uses are independent random oracles. Write `H(u) := K(0x02 ‖ u)`.

**Challenger.** It keeps a pending input `B`, at first `B = d0 = H("")`. A refill outputs `d := H(B)` and sets `B := d`. Switching from sampling to observing appends `le8(o)`, `o` the bytes read from the current output. An observation appends its bytes. Switching from observing to sampling forces a refill before the next read.

**Rounds.** Round `i` is a maximal segment "observe `a_i`, then sample `s_i`".

- Its **round-start input** is `x_i = c_{i−1} ‖ le8(o_{i−1}) ‖ enc_i(a_i)`, with `c_{i−1}` the last refill output of round `i − 1` and `o_{i−1}` the bytes read from it (`c_0 = d0`, `o_0 = 0`).
- Its **stream** is `S(x_i) = d_1 ‖ d_2 ‖ …`, `d_1 = H(x_i)`, `d_{j+1} = H(d_j)`, and `s_i` is its first `ℓ_i` bytes, at most `M` blocks.
- Refill inputs are 32 bytes and round-start inputs at least 40, so they never coincide.
- `enc_i` and `ℓ_i` depend only on the VK and `i`, and `enc_i` is fixed-length and injective: a field element is 16 bytes, a root 26, a statement word 8, a nonce 8. The first round absorbs `vk_digest` and the statement words.

**Grinds.** In a round with `g_i > 0`, `enc_i(a_i)` ends with `le8(n_i)`, `n_i < 2^40`, and `s_i = p_i ‖ σ_i`: `p_i` is the first 4 bytes of `d_1` if `g_i ≤ 32`, else 8, and passes iff its low `g_i` bits (little-endian) are zero. `σ_i` is the rest. Limiting `n_i` only shrinks the prover's message space.

## Hypotheses

- **(H1)** The interactive proof Π is public-coin with `k` rounds, doomed set `D` and round errors `ε_i` (BGKTTZ23 Definition 3.12). A prover oracle may be any function from leaf indices to leaf strings, and the setup oracle is part of the index. `D^g` and `ε′_i = ε_i·2^-g_i` are those of [Lemma 1](lemma-1.md).
- **(H2)** The verifier accepts iff every Merkle multiproof verifies against its root or the setup cap, every proof of work passes, and Π's verifier accepts the transcript with each oracle query answered by the opened leaf value ([Verifier checks](../SPEC.md#verifier-checks)).
- **(H3)** The encoding is as above, and each proof-of-work sample is read right after the refill that the nonce forces.
- **(H4)** `K` is a random oracle and the adversary is classical.

The honest setup makes `N_S ≤ 2^(D0+10)` Merkle queries, then the adversary `A` makes `Q` queries and outputs a statement and a proof `π`, then the verifier makes `Q_V` queries.

## Statement

**Theorem G.** For every false statement, the verifier accepts with probability at most

```
ε(Q) ≤ Σ_q ε′_{i(q)} + ε_tail(Q) + (1.5·N² + 6·N)/2^208 + 1.5·(P_T + 1)²/2^256,
ε_tail(Q) = max over 1 ≤ i0 ≤ min(Q + 1, k) of 2^(−G_{i0})·Σ_{j ≥ i0} ε_j,   G_{i0} = Σ_{j ≥ i0} g_j,
N = N_S + Q + Q_V,   P_T = (M + 1)·(Q + Q_V),
```

where `q` runs over `A`'s round-start queries and `i(q)` is the round of `q`. So `Σ_q ε′_{i(q)} ≤ Q·max_i ε′_i`: rounds compose by the maximum, not the sum.

## Definitions

- **Appears.** A 26-byte value appears at time `t` if, before `t`, it was a child field of a node query, a root field of a round-start query, a root in `π` (once `π` is output), or a cap node.
- **Extraction.** `Ext_t(rt)[p]` walks down from `rt` along the bits of `p`, at each level through the unique node query before `t` with the current value as output, and returns the value field of the unique leaf query at the bottom (parsed by the leaf format, salt then values). If the walk fails, it returns a fixed default.
- **Transcript points.** `S_T` is the set of all Fiat–Shamir inputs queried by anyone, the chain values `d_j(x)`, `j ≤ M`, of every round-start query `x`, and `""` (the verifier never queries `d0 = H("")`, so a collision with `d0` must be covered). `|S_T| ≤ P_T + 1`.
- **Round-start query.** A query `x` is a round-start query for `(i, τ, a)` if `x = c ‖ le8(o) ‖ enc_i(a)`, where `τ` is an `(i−1)`-round partial transcript with its stream values, `(c, o)` its last chain value and offset, **and every round-start input and every read chain value of `τ` was queried before `x`**.
- **Bad events.** The analysis stops at the first query that triggers one of these, so each count uses the parses and "appears" sets fixed by the earlier queries.
  - **B1:** two distinct Merkle queries have equal outputs. `Pr ≤ N²/2^209`.
  - **B2:** a Merkle query outputs a value that appeared before it. Each query has at most one round-start parse (Claim T) and a round absorbs at most one root, so at most 2 values appear per query, plus at most 6 roots of `π`. `Pr ≤ Σ_q (2(q − 1) + 6)/2^208 ≤ (N² + 6N)/2^208`.
  - **B3:** (i) `H(u) = H(u′)` for distinct `u, u′ ∈ S_T`, or (ii) a query at time `t` has an input that equals or begins with `H(u)` for some `u ∈ S_T` not queried before `t`. Up to the first violation each such `H(u)` is the oracle at a fresh point (or is `d0`, compared once with each later output), so `Pr ≤ (P_T + 1)²/2^257 + (P_T + 1)²/2^256`.
  - `B = B1 ∪ B2 ∪ B3`. The three bounds sum to the last two terms of the theorem.

## Claims

**Claim A (stable extraction).** On `¬B1 ∧ ¬B2`, if `rt` appears by time `t`, then `Ext_{t′}(rt) = Ext_t(rt)` for all `t′ ≥ t`.

*Proof.* Let `q_l` be the highest query on the walk at `t′` that was not in the table at `t`. Its output is `rt` or a child field of `q_{l+1}`, so it appeared by `t`: that is B2. By `¬B1` the walk is otherwise unique. ∎

**Claim B (openings match extraction).** On `¬B1 ∧ ¬B2`, if the verifier accepts an opening `(p, salt, v, siblings)` against a root `rt` that appeared before its queries, then `Ext(rt)[p] = v`.

*Proof.* By `¬B1` each of the verifier's path queries has exactly one preimage query, so the walk from `rt` follows them to `v`. Claim A makes this the extraction at the time `rt` appeared. Cap nodes are honest setup outputs, so by `¬B1` an accepted setup opening is the honest value. ∎

**Claim T (unique parse).** On `¬B3`, each query `x` is a round-start query for at most one `(i, τ, a)`.

*Proof.* All round-start inputs and chain points of a parse were queried, so they lie in `S_T`. Two parses with the prefix `c = H(u) = H(u′)` have `u = u′` by `¬B3(i)`. Repeating this back to `d0 = H("")`, with `"" ∈ S_T`, makes the parent transcripts equal, which fixes `i`, and `enc_i` is injective, which fixes `a`. ∎

**Escape.** For a round-start query `q = x` of `A` for `(i, τ, a)`, let `τ̂` and `â` be `τ` and `a` with each oracle replaced by its extraction at the time of `q`. `Esc(q)` is the event `τ̂ ∈ D^g` and `τ̂ ‖ â ‖ s_i(S(x)) ∉ D^g`.

**Claim C (one query, one chance).** `Pr[Esc(q) ∧ ¬B3] ≤ ε′_i`.

*Proof.* Condition on the table before `q`. On `¬B3`, `x` is new, `d_1, …, d_M` were not queried before `q` (B3(ii)), they are distinct (B3(i)), and none equals `x` (32 bytes against at least 40). So `s_i` is uniform, and by [Lemma 1](lemma-1.md) the escape probability is at most `ε_i·2^-g_i`, as `p_i` and `σ_i` are disjoint parts of `s_i`. Each nonce tried, and each change to `a`, is a new query with its own chance. ∎

## Proof of Theorem G

Fix a false statement and an accepting `π`, and assume `¬B`. Let `x_1, …, x_k` be the verifier's round-start inputs and `τ_V` its transcript, with each oracle replaced by the extraction of its root.

1. **`τ_V` is not doomed.** The roots of `π` appeared when `π` was output, so by `¬B2` no new verifier query outputs one: the top query of each accepted path is one that `A` made. By Claims A and B every opened value is the extraction. By (H2) the verifier of `Π^g` accepts `τ_V`, so `τ_V ∉ D^g`. The empty transcript is in `D^g`, so there is a first round `i*` where the prefix leaves `D^g`.
2. **Case 1: `A` queried `x_{i*}`.** The verifier queries its whole chain `x_1, d_1(x_1), …, x_{i*}`, so it lies in `S_T`, and each point begins with `H` of the previous one. If `A` had queried `x_{i*}` before an ancestor point `u`, some input would begin with `H(u)` for an unqueried `u ∈ S_T`, which is B3(ii). Back to `d0`, every ancestor was queried before `x_{i*}`, so `A`'s query is a round-start query for `τ_V`'s prefix, its only parse (Claim T). By Claim A its extracted parent is `τ_V`'s prefix with the same stream, so `Esc` holds. By Claim C this case is bounded by `Σ_q ε′_{i(q)}`.
3. **Case 2: `A` did not query `x_{i*}`.** Let `i0 ≤ i*` be the first round whose input `A` did not query. `x_1, …, x_{i0−1}` are distinct queries (Claim T), so `i0 ≤ Q + 1`, and the prefix through round `i0 − 1` is in `D^g`. Condition on `A`'s table `T_A`, which fixes `π`, the statement, every extraction, and `i0` up to B3. The stream bytes of round `i0 − 1` that `A` did not query are fresh given `T_A`, and so is `c_{i0−1}`, which `x_{i0}` contains. An escape in round `i0 − 1` is Case 1, since Claim C covers the whole stream of `x_{i0−1}`. By `¬B3(ii)` no query of `A` equals or begins with a chain value of a round `≥ i0`, so the streams of rounds `i0, …, k` are uniform given `T_A` and the fresh bytes. Acceptance needs every proof of work from round `i0` on to pass and an escape at some `j ≥ i0`. By the chain rule and Lemma 1 this has probability at most `2^(−G_{i0})·Σ_{j≥i0} ε_j ≤ ε_tail(Q)`.
4. **Union bound.** `Pr[accept] ≤ Pr[B] + Σ_q Pr[Esc(q) ∧ ¬B3] + ε_tail(Q)`. ∎

## Figures at D0 = 20

Inputs: the round errors of the soundness ledger with the grinds of [Profile R10](../SPEC.md#profile-r10), and the bounds `N_S = 2^30`, `Q_V ≤ 2^13`, `M ≤ 32`, `k ≤ 2^11`.

- Every grinded round has `ε′_i ≤ 2^-100.531`. The weakest is the last fold `r_13`, 87.531 bits plus 13 ([Theorem A](theorem-a.md)). The query round has `(1 − θ)^14 = 2^-66.887` and `g_q = 34`: 100.887 bits.
- Every round without a grind has `ε_i ≤ 2^-110.06`.
- Let the window `W` be the rounds after the last ground fold `r_(D0−7)` through the query round. Besides the query phase, at most 22 events from `W` on (Phase B rounds after the terminal message, the terminal challenge, the terminal sumcheck rounds) have errors of at most `2^-117.39` each.

**Tail.** For `i0 ∈ W`, `G_{i0} = 34` and the query round dominates the sum: `ε_tail = 2^-100.887`. Before `W`, `G_{i0} ≥ 13 + 34 = 47` and the tail is at most `2^-113.89`. After the query round it is below `2^-115`. The `D0` Phase A rounds, the `D0` A′ rounds and the `D0 − 7` ground folds precede `W`, so `i0 ∈ W` needs `Q ≥ 3·D0 − 7 = 53`.

**Requirement.** With these terms, `ε(t) ≤ t·2^-100` for every `1 ≤ t ≤ 2^100` as soon as `max_i ε′_i ≤ 2^-100.0148`. The binding point is `t = 53`, where the window tail first applies. The weakest round, `2^-100.531`, meets it.
