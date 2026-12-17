      function fail(c) {
        mstore(0, c)
        revert(0, 4)
      }

      // The 4-byte code of check 2.r_j (`2r` and the decimal j, j < 20).
      function code_rj(j) -> c {
        switch lt(j, 10)
        case 1 { c := shl(224, or({{C_2R}}, shl(8, add(0x30, j)))) }
        default { c := shl(224, or({{C_2R1}}, add(0x30, sub(j, 10)))) }
      }

      // GF(2^128) product, hand assembly (the product body, then SWAP1 POP).
      function gmul(a, b) -> c {
        c := verbatim_2i_1o(hex"{{GMUL}}", a, b)
      }

      // Reverses the bytes inside each 16-byte half of a word.
      function rev16w(w) -> r {
        r := or(and(shr(8, w), {{M8}}), shl(8, and(w, {{M8}})))
        r := or(and(shr(16, r), {{M16}}), shl(16, and(r, {{M16}})))
        r := or(and(shr(32, r), {{M32}}), shl(32, and(r, {{M32}})))
        r := or(and(shr(64, r), {{M64}}), shl(64, and(r, {{M64}})))
      }

      // A Part M element (16 bytes little-endian) and a Part A element (16 bytes big-endian).
      function cd_elem(off) -> e { e := shr(128, rev16w(calldataload(off))) }
      function cd_be(off) -> e { e := shr(128, calldataload(off)) }

      // S(n) for n < 2^32 (SPEC.md Verifier split): XOR of the byte-table entries.
      function gm(n) -> s {
        s := xor(xor(mload(add({{GM}}, shl(5, and(n, 255)))), mload(add({{GM_T1}}, shl(5, and(shr(8, n), 255))))), mload(add({{GM2}}, shl(5, and(shr(16, n), 255)))))
        s := xor(s, mload(add({{GM_T3}}, shl(5, shr(24, n)))))
      }

      // HasherChallenger<KeccakFs> (SPEC.md Hash suite). B = the pending input after the tag byte
      // 0x02 at FS.
      // Sampler → observer appends u64_le(index); observer → sampler hashes B on the next read.
      function obs(off, len) {
        let bl := mload({{ST_BLEN}})
        if iszero(mload({{ST_MODE}})) {
          mstore(add({{FS_B}}, bl), shl(248, mload({{ST_SIDX}})))
          bl := add(bl, 8)
          mstore({{ST_MODE}}, 1)
        }
        calldatacopy(add({{FS_B}}, bl), off, len)
        mstore({{ST_BLEN}}, add(bl, len))
      }

      // A nonce: its 5 calldata bytes, then 3 zero bytes (SPEC.md Hash suite: le8(n)).
      function obs_nonce(off) {
        obs(off, 5)
        let bl := mload({{ST_BLEN}})
        mstore(add({{FS_B}}, bl), 0)
        mstore({{ST_BLEN}}, add(bl, 3))
      }

      function refill() -> d {
        d := keccak256({{FS}}, add(1, mload({{ST_BLEN}})))
        mstore({{FS_B}}, d)
        mstore({{ST_BLEN}}, 32)
        mstore({{ST_SIDX}}, 0)
        mstore({{ST_MODE}}, 0)
        mstore({{ST_SBUF}}, d)
      }

      // The next n ≤ 16 sampled bytes as a big-endian integer.
      function smp(n) -> v {
        let s := mload({{ST_SIDX}})
        let buf := mload({{ST_SBUF}})
        if or(mload({{ST_MODE}}), eq(s, 32)) {
          buf := refill()
          s := 0
        }
        let avail := sub(32, s)
        switch lt(avail, n)
        case 0 {
          v := shr(sub(256, shl(3, n)), shl(shl(3, s), buf))
          mstore({{ST_SIDX}}, add(s, n))
        }
        default {
          let rest := sub(n, avail)
          let hi := shr(sub(256, shl(3, avail)), shl(shl(3, s), buf))
          buf := refill()
          v := or(shl(shl(3, rest), hi), shr(sub(256, shl(3, rest)), buf))
          mstore({{ST_SIDX}}, rest)
        }
      }

      // A field challenge: 16 sampled bytes as a u128, little-endian.
      function smp_elem() -> e { e := rev16w(smp(16)) }

      // n = 4 or 8 sampled bytes as a little-endian integer.
      function smp_le(n) -> x { x := rev16w(shl(shl(3, sub(16, n)), smp(n))) }

      // A proof of work of g bits: 4 sampled bytes for g ≤ 32, 8 above, as the fork's verifier
      // samples them.
      function grind(g, code) {
        let x
        switch gt(g, 32)
        case 0 { x := smp_le(4) }
        default { x := smp_le(8) }
        if and(x, sub(shl(g, 1), 1)) { fail(code) }
      }

      // D0 degree-2 rounds: absorb (c0, c1), sample ψ_k into dst[k], s := R(ψ_k) with
      // R = c0 + c1 X + (s + c1) X². Hand assembly (the `sc` blob): the pending
      // input stays at the fixed buffer and the digest on the stack, one KECCAK256 per round.
      function sumcheck(off, s, dst) -> out {
        out := verbatim_5i_1o(hex"{{SC_BODY}}", dataoffset("lib"), off, {{D0}}, dst, s)
      }

      // Phase B round j + 1 (j from 0): absorb c, the F-root, the terminal message and the nonce
      // the VK schedules there, then r and s := s + c·(a′_{D0−j−1} + r), a′_{D0−j−1} = ψ′_j.
      // Hand assembly (the `pb` blob). PLAN byte j = flags | grind bits << 3
      // (flags 1: F-root, 2: terminal message, 4: nonce and grind); R = PSIP + 32·D0 + 96.
      // Returns j + 1 for a failed grind.
      function phase_b(s0) -> s {
        let st
        s, st := verbatim_6i_2o(hex"{{PB_BODY}}", {{PLAN}}, {{PSIP}}, {{D0}}, dataoffset("lib"), {{O_PB}}, s0)
        if st { fail(code_rj(st)) }
      }

      // a_i = ψ_{D0−1−i} and a′_i = ψ′_{D0−1−i}.
      function a_at(i) -> v { v := mload(add({{PSI}}, shl(5, sub({{D0M1}}, i)))) }
      function ap_at(i) -> v { v := mload(add({{PSIP}}, shl(5, sub({{D0M1}}, i)))) }

      // eq(a[..n], a′[..n])·eq(a′[n..], 0).
      function eq_aap(n) -> e {
        e := 1
        for { let i := 0 } lt(i, {{D0}}) { i := add(i, 1) } {
          let x := xor(1, ap_at(i))
          if lt(i, n) { x := xor(x, a_at(i)) }
          switch i
          case 0 { e := x }
          default { e := gmul(e, x) }
        }
      }

      // Π_{t<n} (bit t of b ? a_{lo+t} : 1 + a_{lo+t}); 1 for n = 0.
      function eq_bits(lo, n, b) -> e {
        e := 1
        for { let t := 0 } lt(t, n) { t := add(t, 1) } {
          let x := a_at(add(lo, t))
          if iszero(and(shr(t, b), 1)) { x := xor(1, x) }
          switch t
          case 0 { e := x }
          default { e := gmul(e, x) }
        }
      }

      // Sorts the q indices into SORTED, then fills every tree's list of distinct leaf indices.
      function sort_indices() {
        for { let k := 0 } lt(k, {{Q}}) { k := add(k, 1) } {
          let v := mload(add({{IDX}}, shl(5, k)))
          let j := k
          for { } gt(j, 0) { } {
            let u := mload(add({{SORTED}}, shl(5, sub(j, 1))))
            if iszero(gt(u, v)) { break }
            mstore(add({{SORTED}}, shl(5, j)), u)
            j := sub(j, 1)
          }
          mstore(add({{SORTED}}, shl(5, j)), v)
        }
{{LISTS}}
      }

      // dst := the distinct values of SORTED >> sh, increasing; returns their count.
      function shr_dedup(sh, dst) -> m {
        let last := not(0)
        for { let k := 0 } lt(k, {{Q}}) { k := add(k, 1) } {
          let v := shr(sh, mload(add({{SORTED}}, shl(5, k))))
          if iszero(eq(v, last)) {
            mstore(add(dst, shl(5, m)), v)
            m := add(m, 1)
            last := v
          }
        }
      }

      // m + γ(m + ω) for the big-endian (m, ω) at off.
      function masked(off, gamma) -> r {
        let m := cd_be(off)
        r := xor(m, gmul(gamma, xor(m, cd_be(add(off, 16)))))
      }

      // T1 leaves: U1[z] = (e1/e0)·(m + γ(m + ω)) and the salted leaf digests.
      function leaves_t1() {
        let gamma := mload({{GAMMA}})
        let eps := gmul(mload({{E1}}), mload({{E0INV}}))
        let p := mload({{REG_T1}})
        for { let k := 0 } lt(k, mload({{M_T1}})) { k := add(k, 1) } {
          mstore(add({{U1}}, shl(5, k)), gmul(eps, masked(add(p, 16), gamma)))
          calldatacopy({{LEAF1}}, p, 48)
          mstore(add({{DG_T1}}, shl(5, k)), and(keccak256({{LEAF}}, 49), {{MASK}}))
          p := add(p, 48)
        }
      }

{{FTREE_FUNCS}}
      function fold_run_a4() {
        verbatim_1i_0o(hex"{{FOLD_BODY}}", dataoffset("lib"))
      }

      // Setup leaves: all 2·m values of the coset, unsalted.
      function leaves_s() {
        let p := mload({{REG_S}})
        for { let k := 0 } lt(k, mload({{M_T0}})) { k := add(k, 1) } {
          calldatacopy({{LEAF1}}, p, {{S_LEAF}})
          mstore(add({{DG_S}}, shl(5, k)), and(keccak256({{LEAF}}, {{S_LEAF1}}), {{MASK}}))
          p := add(p, {{S_LEAF}})
        }
      }

      // The multiproof walk of tree t over its distinct leaves ia (digests da), climbing to level
      // s, where entry j of the cap at capb (stride G) must equal the node. Sibling digests come
      // from the tree's calldata stream. Hand assembly: it counts the siblings the leaf indices
      // need and fails 1b unless the stream has exactly that many; a node that differs from its
      // cap entry returns 2.
      function walk(t, ia, da, s, capb, code) {
        let sp := mload(add({{SIB}}, shl(5, t)))
        let send := mload(add({{SEND}}, shl(5, t)))
        let m := mload(add({{CNT_M}}, shl(5, t)))
        switch verbatim_8i_1o(hex"{{WALK_BODY}}", ia, da, m, s, capb, sp, send, {{MPSTACK}})
        case 0 { }
        case 1 { fail({{C_1B}}) }
        default { fail(code) }
      }

      // The batched terminal check: T = Σ_k γ_t^k·y_k + γ_t^q·s_{D0}; 7 rounds; then
      // T = C(ϱ′)·E(ϱ′). Hand assembly; fails 8a. y_k is the level-(D0 − 7) value folded at
      // terminal index x_k (the last F-tree's list POS_LAST holds every x_k).
      function terminal() {
        mstore(0xC0, {{O_TERM}})
        mstore(0xE0, {{O_TSC}})
        mstore(0x100, {{RHO}})
        mstore(0x120, {{RHO1}})
        mstore(0x140, {{CF}})
        mstore(0x160, {{IDX}})
        mstore(0x180, {{Q}})
        mstore(0x1A0, {{NFOLD}})
        mstore(0x1C0, {{POS_LAST}})
        mstore(0x1E0, {{VAL_LAST}})
        mstore(0x200, {{GAMT}})
        mstore(0x220, {{SUMB}})
        mstore(0x240, {{R_NFOLD}})
        mstore(0x260, {{GM}})
        if verbatim_1i_1o(hex"{{TERM_BODY}}", dataoffset("lib")) { fail({{C_8A}}) }
      }
