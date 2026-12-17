# Lemma 1: grinding divides a round's error by 2^g

Lemma 1 is [Sta23](https://eprint.iacr.org/2021/582) Theorem 6 (ethSTARK Documentation v1.2, Sec. 6.3): adding a `g_i`-bit proof of work to round `i` of an IOP changes that round's round-by-round error from `ε_i` to `ε_i·2^-g_i`. The statement is Sta23's. The proof below differs from Sta23's, which we could not follow at one step.

**The step we could not follow.** As we read it, Sta23 defines the new state function from the current round's proof-of-work string only, so a partial transcript that is doomed only because an earlier proof of work failed can escape in the next round with probability up to `2^-g_i`, not `ε_i·2^-g_i`.

The proof below makes the doomed set cumulative: a transcript stays doomed once any proof of work in it has failed.

## Setting

Round-by-round soundness is in the doomed-set form of BGKTTZ23 Definition 3.12 ([ePrint 2023/1071](https://eprint.iacr.org/2023/1071)). Π is a public-coin IOP with `k` rounds, doomed set `D` and round errors `ε_1, …, ε_k`:

- `(x, ∅) ∈ D` for every false statement `x`;
- the verifier rejects every complete transcript in `D`;
- for every `(i−1)`-round transcript `τ ∈ D` and every prover message `a_i`, a uniform challenge `σ_i` gives `τ ‖ a_i ‖ σ_i ∉ D` with probability at most `ε_i`.

The **grinded IOP** `Π^g` with grinds `g_1, …, g_k` changes Π as follows:

- in round `i` the prover also sends a nonce `n_i`;
- the verifier message is `(p_i, σ_i)`, uniform, with `p_i` a string of at least `g_i` bits disjoint from `σ_i`;
- `p_i` **passes** if its low `g_i` bits are zero;
- `V^g` accepts iff `V` accepts and every `p_i` passes.

Let `strip(τ)` delete every `n_j` and `p_j` from a transcript `τ` of `Π^g`.

## Statement

**Lemma 1.** The set

```
D^g = { τ : strip(τ) ∈ D, or some p_j in τ fails }
```

is a doomed set for `Π^g` with round errors `ε_i·2^-g_i`.

## Proof

1. **Start.** For a false `x`, `(x, ∅) ∈ D ⊆ D^g`.
2. **Complete transcripts.** If a complete `τ ∈ D^g` has `strip(τ) ∈ D`, then `V` rejects, so `V^g` rejects. Otherwise some `p_j` fails, and `V^g` rejects.
3. **Transitions.** Let `τ ∈ D^g` have `i − 1` rounds, and fix any `(a_i, n_i)`.
   - If some earlier `p_j` fails, every extension is in `D^g`, so the escape probability is 0.
   - Otherwise `strip(τ) ∈ D`. The extension leaves `D^g` iff `p_i` passes **and** `strip(τ) ‖ a_i ‖ σ_i ∉ D`.
   - `p_i` and `σ_i` are independent and uniform, because they are disjoint bits of the verifier message. The first event has probability exactly `2^-g_i`. The second has probability at most `ε_i`, because `strip(τ) ∈ D` and the bound holds for every `a_i`.
   - So the escape probability is at most `ε_i·2^-g_i`. ∎

The bound holds for every nonce. In the compiled argument each nonce tried is one random-oracle query ([Theorem G](theorem-g.md)).

**Rounds that bundle several challenges.** When one round's verifier message carries several challenges with no prover message between them, the round's error is at most the sum of their errors (a union bound over the sub-rounds). The grind multiplies the whole sum.
