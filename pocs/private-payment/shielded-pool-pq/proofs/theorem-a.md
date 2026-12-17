# Theorem A and Corollary B: line correlated agreement up to the Johnson radius in every characteristic

Theorem A is the line (`M = 1`) case of correlated agreement up to the Johnson radius for Reed–Solomon codes over any finite field, inseparable factors included. Corollary B gives the given-set, weighted and subcode forms. The [Security model](../SPEC.md#security-model) rests on both.

References:

- BCHKS25: Ben-Sasson, Carmon, Haböck, Kopparty, Saraf, "On Proximity Gaps for Reed–Solomon Codes", [ePrint 2025/2055](https://eprint.iacr.org/2025/2055).
- BCIKS20: Ben-Sasson, Carmon, Ishai, Kopparty, Saraf, "Proximity Gaps for Reed–Solomon Codes", [ePrint 2020/654](https://eprint.iacr.org/2020/654) (full version).
- Hab24: Haböck, "Basefold in the List Decoding Regime", [ePrint 2024/1571](https://eprint.iacr.org/2024/1571).

## Notation

- `F_q` is any finite field, of any characteristic `p` (2 with `p < D_Y` included). `C = RS[F_q, D, k]` is the evaluations on `D ⊆ F_q` (`n` distinct points) of polynomials of degree `≤ k`, and `ρ = k/n`.
- `θ ∈ (0, 1 − √ρ)` is the proximity parameter, `η = 1 − √ρ − θ`, and `m` is an integer with `m ≥ max(⌈√ρ/(2η)⌉, 3)`. This is the hypothesis of BCHKS25 Theorem 1.5.
- `D_X = (m + ½)√(nk)`, `D_Y = (m + ½)√(n/k)` and `D_Z = (m + ½)²·n/(3k)`, as in BCHKS25 (7)–(9).
- `Δ` is relative Hamming distance; for pairs it counts the `x` where `(u₀, u₁)(x) ≠ (v₀, v₁)(x)`.

## Statements

**Theorem A.** Let `u₀, u₁ : D → F_q`. For each `z` in a set `S ⊆ F_q`, let `P_z ∈ F_q[X]` have degree `≤ k` and `Δ(u₀ + z·u₁, P_z) ≤ θ`. If

```
|S| ≥ a* := 2·D_X·D_Y²·D_Z + (θn + 1)·D_Y + D_Z,
```

then there are `v₀, v₁` of degree `≤ k` and a set `S′ ⊆ S` with `|S′| > θn + 1` such that `P_z = v₀ + z·v₁` for every `z ∈ S′`. Hence `Δ([u₀, u₁], [v₀, v₁]) ≤ θ`.

The first two terms of `a*` are BCHKS25 eq. (13), equal to its eq. (1) at `M = 1`. The `D_Z` term pays for the content roots (Step 4).

**Corollary B** (the `M = 1` forms of BCHKS25 Theorem 4.3, Corollary 4.4 and Theorem 4.5). Let `C′ ⊆ C` be a linear subcode, and let `µ` be a measure on `D` with `µ({x}) = w(x)/n`, `w(x) ∈ [0, 1]`. Suppose that for every `z` in a set `S` with `|S| ≥ a*`, some `P_z ∈ C′` has `µ(A_z) ≥ 1 − θ`, where `A_z = {x : u₀(x) + z·u₁(x) = P_z(x)}`. Then there are `p₀, p₁ ∈ C′` and some `z₀ ∈ S` such that `[u₀, u₁] = [p₀, p₁]` on `A_{z₀}`, and `µ(A_{z₀}) ≥ 1 − θ`.

## Proof of Theorem A

Steps 1, 2 and 6 are cited. Steps 3 to 5 follow BCIKS20 Sec. 5.2 and Appendices A and C with the accounting of BCHKS25 Sec. 3.2, and write out what is new: the content-root count, inseparable factors in the per-factor accounting, the Hensel weights for every `𝔭 ≥ 1`, and the rounding of the X-degree horizon.

### Step 1. Interpolant (BCHKS25 Lemma 3.1)

There is a nonzero `Q ∈ F_q[X, Y, Z]` with (1, k, 0)-weighted degree `< D_X`, `deg_Y Q < D_Y`, total (Y, Z)-degree `< D_Z`, and multiplicity `≥ m` at `(x, u₀(x) + Z·u₁(x))` for every `x ∈ D`. The proof counts equations against unknowns, with multiplicity defined by Hasse derivatives, so it holds in every characteristic.

### Step 2. Every proximate is a root (BCIKS20 Sec. 5.2.2)

For `z ∈ S`, `Q(X, P_z(X), z)` has degree `< D_X`. It vanishes with multiplicity `m` at the `≥ (1 − θ)n` agreement points, because Hasse-derivative multiplicity survives the substitution in every characteristic. `D_X ≤ (1 − θ)·m·n` is equivalent to `m ≥ √ρ/(2η)`. So `Q(X, P_z(X), z) ≡ 0`.

### Step 3. Factors, inseparable factors and the point x₀

Factor `Q = C(X, Z)·∏_i G_i^{e_i}` in `F_q[X, Z][Y]`, with `C` the Y-content and `G_i` distinct irreducibles of positive Y-degree.

- For each `i`, let `𝔭_i = p^{f_i}` be maximal with `G_i(X, Y, Z) = R_i(X, Y^{𝔭_i}, Z)`. Then `R_i` is irreducible and `∂_Ỹ R_i ≠ 0`, so `R_i` is separable in `Ỹ` (BCIKS20 (5.12)). In characteristic 2, `𝔭_i ≥ 2` can occur: `Y² + X·Z` is irreducible over `F_{2^128}` and has derivative 0 in Y.
- Let `d_i = deg_Ỹ R_i` (so `deg_Y G_i = 𝔭_i·d_i`) and `Δ_i` the total (Y, Z)-degree of `G_i`. The (Y, Z)-degree is additive (`F_q[X]` is a domain), so `deg_Z C + Σ_i Δ_i ≤ ⌈D_Z⌉ − 1 < D_Z`. Also `Σ_i 𝔭_i·d_i < D_Y`.
- **Choice of x₀.** Pick `x₀ ∈ F_q` such that, for every `i`, the leading Ỹ-coefficient of `R_i` and `Res_Ỹ(R_i, ∂_Ỹ R_i)` do not vanish at `X = x₀` (as elements of `F_q[Z]`). Both are nonzero in X (the second as `R_i` is separable), of X-degrees `< D_X` and `≤ (2d_i − 1)(D_X − 1)` (Sylvester matrix). Summed over `i`, fewer than `2·D_X·D_Y < q` values are excluded. Then `R_i(x₀, Ỹ, Z)` has full Ỹ-degree `d_i` and is separable. Unlike BCIKS20 Claim 5.6, this uses no formal discriminant.
- Write `R_i(x₀, Ỹ, Z) = C_i(Z)·∏_j H_ij(Ỹ, Z)` with `H_ij` irreducible, separable, of positive Ỹ-degree `d_ij`, and `Σ_j d_ij = d_i`. Since `G_i(x₀, ·)` has (Y, Z)-degree `≤ Δ_i`, `deg C_i ≤ Δ_i`, and `H_ij` has (𝔭_i, 1)-weighted (Ỹ, Z)-degree `≤ Δ_i`.

### Step 4. Content roots and the pigeonhole

For `z ∈ S`, `Q(X, P_z, z) ≡ 0`, so either `C(X, z) ≡ 0` or `G_i(X, P_z, z) ≡ 0` for some `i`.

- The first case holds for at most `deg_Z C` values of `z`.
- In the second case, `R_i(x₀, P_z(x₀)^{𝔭_i}, z) = 0`. So either `C_i(z) = 0` (at most `Σ_i deg C_i ≤ Σ_i Δ_i` values over all `i`), or `z ∈ S_ij` for some `j`, where `S_ij = {z ∈ S : R_i(X, P_z(X)^{𝔭_i}, z) ≡ 0 and H_ij(P_z(x₀)^{𝔭_i}, z) = 0}`.
- Put `Π_ij = (𝔭_i·d_i)·(𝔭_i·d_ij)·Δ_i`. Call `(i, j)` **good** if
  - (14′) `|S_ij| > 2·D_X·Π_ij`, and
  - (15′) `|S_ij| > Π_ij + θn + 1`.

  These are BCHKS25 (14) and (15), with (14) made strict.
- If no pair is good, every `|S_ij| ≤ 2·D_X·Π_ij + θn + 1`. Since `Σ_j Π_ij = (𝔭_i·d_i)²·Δ_i ≤ D_Y²·Δ_i` and there are at most `Σ_i d_i < D_Y` pairs,

  ```
  |S| ≤ deg_Z C + Σ_i Δ_i + 2·D_X·D_Y²·Σ_i Δ_i + (θn + 1)·D_Y
      ≤ (2·D_X·D_Y² + 1)·(deg_Z C + Σ_i Δ_i) + (θn + 1)·D_Y
      < (2·D_X·D_Y² + 1)·D_Z + (θn + 1)·D_Y = a*.
  ```

  So `|S| ≥ a*` gives a good pair. Fix one and drop the indices: `G = R(X, Y^𝔭, Z)`, `H`, `d`, `d_H`, `Δ`, `𝔭`.

BCHKS25 (Sec. 3.2, after step 5) avoids this count with a content-free degree of `R(x₀, Y, Z)`, which the weights of Step 5 do not support (`ζ` carries the factor `C_i(Z)`). Counting the content roots costs the `D_Z` term.

### Step 5. The Hensel lift for one good pair, any 𝔭 ≥ 1

After BCIKS20 Sec. 5.2.5–5.2.7, Appendix A (`𝔭 = 1`) and Appendix C (`𝔭 > 1`), with weights for the actual degree of `W`.

**Field and weights.**

- Let `W = lc_Ỹ(H)`, with `w := deg W ≤ Δ − 𝔭·d_H`. Let `H̃(T, Z) = W^{d_H − 1}·H(T/W, Z)`, `L = F_q(Z)[T]/(H̃)`, and `O` its ring of regular elements.
- Weights: `Λ(Z) = 1` and `Λ(T) = Λ_T := Δ − (d_H − 1)·𝔭`. Then `Λ_T ≥ w + 𝔭`.
- Every monomial `h_i·W^{i−1}·T^{d_H − i}` of `H̃` has weight `≤ d_H·Λ_T`, so reduction modulo `H̃` never increases weight, even when `w < Δ − 𝔭·d_H`.
- **Lemma A.1 under this weight.** BCIKS20 Lemma A.1 (a nonzero `β ∈ O` vanishes under at most `d_H·Λ(β)` substitutions `π_z`) is stated for another weight of `T`. For `Λ_T`: write `H̃ = T^{d_H} + Σ_{i≥1} c_i(Z)·T^{d_H − i}`. By the monomial bound, `deg c_i ≤ i·Λ_T`. Over the algebraic closure of `F_q((1/Z))`, the Newton polygon of `H̃` at `Z = ∞` puts every root `τ_1, …, τ_{d_H}` at Z-degree `≤ Λ_T`. A monomial `T^a Z^b` of `β` has `a·Λ_T + b ≤ Λ(β)`, so `deg_Z β(τ_l) ≤ Λ(β)`. The norm `Res_T(β, H̃) = ∏_l β(τ_l)` is a polynomial in `Z` of degree `≤ d_H·Λ(β)`, and it is nonzero because `β ≠ 0` in the field `L`. Each `z` with `π_z(β) = 0` is a root of it. The same argument holds in `L̂` below, because `σ̂` preserves weights.
- `α₀ = T/W` is a simple root of `R̃ := R(X, Ỹ, Z)` at `x₀`. Put `ζ = ∂_Ỹ R̃(x₀, α₀, Z) ≠ 0` and `ξ = W^{d−2}·ζ ∈ O` (the leading coefficient of `R̃(x₀, ·)` is divisible by `W`). Let `φ = Σ_t α_t·(X − x₀)^t ∈ L[[X − x₀]]` be the Hensel lift of `α₀`: the unique power series with `R̃(X, φ, Z) = 0` and `φ(x₀) = α₀` (BCIKS20 Sec. 5.2.5).

**Weight bounds.**

- `Λ(ξ) ≤ Λ_ξ := Δ − 𝔭d − w + (d − 1)·Λ_T ≤ dΔ − 𝔭d − w`. In `ξ = Σ_j j·R̃_j(x₀, Z)·T^{j−1}·W^{d−1−j}`, the j-th term has weight `≤ (Δ − 𝔭j) + (j − 1)·Λ_T + (d − 1 − j)·w`. It increases with `j` because `Λ_T − 𝔭 − w ≥ 0`, so the maximum is at `j = d`.
- Write the Hensel coefficients as `α_t = β_t/(W^{t+1}·ξ^{e_t})` with `e_t = max(0, 2t − 1)`. Then `Λ(β_t) ≤ Λ_T + t·w + e_t·Λ_ξ`. Proof by induction on recursion (A.1), with `Λ(B_{i₁,λ}) ≤ Δ − 𝔭d + (d − Σλ)·Λ_T − δ_{i₁,0}·w`. In each term of the recursion the exponent sums are `t − 1` for `W` and `2t − 2` for `ξ`, and the `B` and `β` parts contribute `Δ − 𝔭d + d·Λ_T = Λ_T + w + Λ_ξ`. So every term has weight exactly `Λ_T + t·w + (2t − 1)·Λ_ξ`. The base case `β₀ = T` has weight `Λ_T`.
- Hence, for `t ≥ 1` (using `Λ_T ≤ Δ ≤ dΔ`):
  - (W1) `E := w + d_H·Λ_ξ ≤ d_H·(dΔ − 𝔭d)`. This bounds the number of `z` with `W(z) = 0` or `π_z(ξ) = 0`.
  - (W2) `Λ(β_t) ≤ Δ + (2t − 1)·(dΔ − 𝔭d)`.

**X-degree step.**

- Let `S′` be `S_ij` without the `z` with `W(z) = 0` or `π_z(ξ) = 0`, so `|S′| ≥ |S_ij| − E`.
- For `z ∈ S′`, `π_z` is defined with `t_z = W(z)·P_z(x₀)^𝔭`. Both `π_z(φ)` and `P_z(X)^𝔭` are power-series roots of `R̃(X, Ỹ, z)` with the same simple constant term `P_z(x₀)^𝔭` (`π_z(ζ) ≠ 0`). Hensel uniqueness gives `π_z(φ) = P_z^𝔭`.
- `P_z^𝔭 = Σ_s c_s^𝔭·(X − x₀)^{𝔭s}` in characteristic `p`. So `π_z(β_t) = 0` for every `t ≤ ⌈D_X⌉ − 1` that is not of the form `𝔭s` with `s ≤ k`.
- Lemma A.1 gives `β_t = 0` once `|S′| > d_H·Λ(β_t)`. By (14′) and (W1), `|S′| > 2·D_X·𝔭²·d_H·dΔ − d_H·(dΔ − 𝔭d)`. By (W2) it suffices that `(2·D_X·𝔭² − 2t)·dΔ + 2t·𝔭d ≥ Δ` for every `t < D_X`:
  - if `D_X − t ≥ ½`, the first term alone is `≥ dΔ ≥ Δ`;
  - otherwise `2t·𝔭d > 2·D_X − 1 ≥ D_Z > Δ`.

  The condition `2·D_X − 1 ≥ D_Z` (S5 below) also settles the rounding of the horizon `t ≤ ⌈D_X⌉ − 1`.
- Hence `φ ≡ Σ_{s≤k} α_{𝔭s}·(X − x₀)^{𝔭s} mod (X − x₀)^{⌈D_X⌉}`.

**𝔭-th root step** (BCIKS20 Appendix C; trivial when `𝔭 = 1`).

- A finite field is perfect, so `σ = (·)^{1/𝔭}` is an automorphism of `F_q`. It extends to `σ̂ : L → L̂ = F_q(Ẑ)[T̂]/(Ĥ)` with `Ĥ = σ(H̃)` irreducible, `Ẑ^𝔭 = Z` and `T̂^𝔭 = T`. `σ̂` preserves weights. The substitutions extend by `π_z(Ẑ) = z^{1/𝔭}` and `π_z(T̂) = t_z^{1/𝔭}`, and distinct `z` give distinct `z^{1/𝔭}`, so Lemma A.1 holds in `L̂` with the same factor `d_H`.
- Put `φ̂ = Σ_{s≤k} σ̂(α_{𝔭s})·(X − x₀)^s`. Then `φ̂^𝔭 ≡ φ mod (X − x₀)^{⌈D_X⌉}`, because p-th powers are additive.
- `π_z(φ̂)^𝔭 = P_z^𝔭`, because `deg P_z^𝔭 = 𝔭k < D_X`. Frobenius is injective on `F_q[X]`, so `π_z(φ̂) = P_z` for every `z ∈ S′`.

**Z-degree step** (BCIKS20 Claims 5.10 and 5.11, run in `L̂`).

- Clear the denominators of `φ̂(x) − (u₀(x) + Z·u₁(x))` with `Ŵ^{𝔭k+1}·ξ̂^{e_{𝔭k}}`. The numerator has weight `≤ Λ_T + 𝔭k·w + e_{𝔭k}·Λ_ξ ≤ Δ + (2𝔭k − 1)·dΔ ≤ 2𝔭k·dΔ`. Here `Z = Ẑ^𝔭` has weight `𝔭 ≤ Λ_T − w`.
- Claim 5.11 (a double count, valid in every characteristic) gives `k + 1` points `x_j` with `|S′_{x_j}| ≥ c·|S′|` (`S′_{x_j}`: the `z ∈ S′` whose agreement set contains `x_j`), where `c = (n − k − 1 − ⌊θn⌋)/(n − k − 1)`.
- From (14′), `|S′| > (2·D_X·𝔭² − 1)·d_H·dΔ ≥ 𝔭²·(2·D_X − 1)·d_H·dΔ`. So `|S′_{x_j}| > d_H·2𝔭k·dΔ` holds as soon as `c·(2·D_X − 1) ≥ 2k` (S4 below).
- Lemma A.1 in `L̂` gives `φ̂(x_j) = u₀(x_j) + Z·u₁(x_j)`. Interpolation over the `x_j` gives `φ̂ = v₀ + Z·v₁` with `v₀, v₁ ∈ F_q[X]` of degree `≤ k`. Hence `P_z = π_z(φ̂) = v₀ + z·v₁` for every `z ∈ S′`.

**Size of S′.** `|S′| ≥ |S_ij| − E > Π_ij + θn + 1 − d_H·dΔ ≥ θn + 1` by (15′), since `Π_ij = 𝔭²·d·d_H·Δ ≥ E`.

### Step 6. Collinearity (BCHKS25 Lemma 2.4)

Lemma 2.4 with `|S′| > ⌊θn⌋ + 1` gives `Δ([u₀, u₁], [v₀, v₁]) ≤ θ`. ∎

**Side conditions.** Steps 1 to 5 use (S1) unknowns exceed equations in BCHKS25 Lemma 3.1, (10)–(12); (S2) `⌈D_X⌉ − 1 < m·(n − ⌊θn⌋)`; (S3) `3·⌈D_X⌉·⌈D_Y⌉ < 2^128`; (S4) `c·(2·D_X − 1) ≥ 2k`; (S5) `2·D_X − 1 ≥ D_Z`. Each holds in exact arithmetic, with the ceilings `⌈D_X⌉`, `⌈D_Y⌉`, `⌈D_Z⌉`, at every R10 round below with `m = 3`.

## Proof of Corollary B

- **Given sets** (BCHKS25 Theorem 4.3). Apply Theorem A. Let `E′` be the set where `[u₀, u₁] ≠ [v₀, v₁]`, so `|E′| ≤ ⌊θn⌋`. For `z ∈ S′`, `x ∈ A_z ∩ E′` means that `z` is the unique root of `(v₀ − u₀)(x) + z·(v₁ − u₁)(x)`, so distinct `z` have disjoint `A_z ∩ E′`. At most `|E′| < |S′|` of the `z ∈ S′` meet `E′`. Pick `z₀` with `A_{z₀} ∩ E′ = ∅`. Then `[u₀, u₁] = [v₀, v₁]` on `A_{z₀}`.
- **Weights** (BCHKS25 Corollary 4.4). `µ(A_z) ≥ 1 − θ` implies `|A_z| ≥ (1 − θ)n`, because `w ≤ 1`. So Theorem A applies, and `µ(A_{z₀}) ≥ 1 − θ`.
- **Subcode** (BCHKS25 Theorem 4.5, by the argument of Hab24 Sec. 4.1). Take every `P_z ∈ C′`, which Theorem A allows. Two distinct `z₁, z₂ ∈ S′` give `v₀ + z_i·v₁ ∈ C′`, so `v₀, v₁ ∈ C′` by linearity. Put `p_i = v_i`. ∎

## Figures for profile R10 at D0 = 20

[Profile R10](../SPEC.md#profile-r10) has `|F| = 2^128`, rate `2^-10` and `θ = 185/192 = 1 − (7/6)·2^-5`. With `k + 1 = n·2^-10`, `ρ` is just below `2^-10` and the rule gives `m = 3` (Johnson multiplicity 3) at every round. A commit round's correlated-agreement error is below `a*/|F|` (Theorem A for `γ` and `r′`; Corollary B, through Hab24 Theorem 1, for the folds), counted as `128 − log2(a* + 1)` bits. The `D_Z` term costs at most `4·10^-9` bits per round.

The commit rounds are `γ` and `r′` (`n = 2^30`) and the folds `r_j` (`n = 2^(30−j)`, `j = 1 … 13`), with grinds `26, 26, 25, …, 13`. Halving `n` adds 1 bit, less a rate drift of at most 0.017 bits, and removes 1 grind bit. So:

- **With Theorem A**, the weakest round is the last fold `r_13` (`n = 2^17`, dimension `2^7`): 87.531 bits plus the 13-bit grind, **100.531 bits**.
- **With BCIKS20 in place of Theorem A**, BCIKS20 Theorem 5.1 bounds the bad challenges by `(m + ½)^7·n²/(3ρ^{3/2})`, with `ρ = 2^-10` and `m = 3` (the smallest `m ≥ 3` with `θ ≤ 1 − √ρ − √ρ/(2m)`). That count grows with `n²`, so the weakest rounds are `γ` and `r′`: 41.933 bits plus the 26-bit grind, **67.933 bits**.
