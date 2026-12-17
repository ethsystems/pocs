//! The two verifier contracts (SPEC.md Verifier split), each under EIP-170.
//!
//! - `VerifierFE` ([`Verifier::front_end_yul`]) runs the front end (`pq-yulgen-fe`, transcript
//!   rows 0–7, `fe_replay()`) on the calldata up to the end of M6 and returns its whole memory
//!   from 0x80 to the end of B. It has no immutables, so its code hash is fixed by the VK.
//! - `Verifier` ([`Verifier::yul`]) STATICCALLs `VerifierFE`, copies the returndata to its own
//!   front-end base, then runs the opening (rows 8–16) with the holography (the public summand,
//!   the deferred values, the outer GKR, the setup oracles `S_in`, `S_out`, `S_const` in A′, the
//!   r′ tensor and the query positions) and the checks of SPEC.md Verifier checks. The revert
//!   codes and their order are in that section's table.
//!
//! The `Verifier`'s constructor binds the data contracts: the code hashes of `GMTables_0`,
//! `GMTables_1` and `VerifierFE`, and `SetupCap` through `vk_digest = K256(0x05 ‖ domain ‖
//! vk_core ‖ cap)`. The runtime runs on VK immediates and never reads its `vk_core` tail, which
//! only the constructor hashes. The PoC's `tests/verifier_artifacts.rs` pins the build.

use binius_iop::channel::{
    OracleSchedule,
    OracleSpec,
    merge::place_oracles,
};

use crate::{
    D0,
    DIGEST,
    ELEM,
    GmTable,
    Memory,
    PcsSpec,
    Roots,
    SubBlock,
    cap_code,
    code_hash,
    code_word,
    gm_code,
    hex,
};
use pq_asm::Blob;
use pq_calldata::VkCore;
use pq_yulgen_fe::{
    FeError,
    FrontEnd,
    Layout,
};

const TEMPLATE: &str = include_str!("verifier.yul");

/// A VK the generator cannot build a verifier for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifierError {
    #[error("vk_bytes")]
    Vk(#[from] pq_calldata::VkError),
    /// The assembly blobs and the generator support `D0 = 20` only.
    #[error("D0 = {0}: the generator supports D0 = 20 only")]
    D0(u8),
    #[error("front end")]
    Fe(#[from] FeError),
}

/// The memory above the opening's regions that the holography uses, then the front end's.
#[derive(Clone, Debug)]
struct Holo {
    /// a, a_0 first (D0 words).
    avec: usize,
    /// σ_seg (2 words).
    seg: usize,
    /// The outer GKR's point in point order (τ_out + 6 words) and the slot vector (64 words).
    gkrp: usize,
    slots: usize,
    gkr_eval: usize,
    gfail: usize,
    /// q′ of S_in (τ − 1 words) and the point (r_x, o) of S_const (ℓM + 2 words).
    inpt: usize,
    cpt: usize,
    /// The setup claims: z (3 × D0 words), κ (m words), evals (e_in, d_out, k_c).
    cz: usize,
    ck: usize,
    ce: usize,
    /// eq(r′, 2), eq(r′, 3), eq(r′, 4).
    ow2: usize,
    /// The weight of each setup row in W (m words).
    roww: usize,
    /// eq tensors of the z_dyn evaluation.
    eqlo: usize,
    eqhi: usize,
    end: usize,
}

/// How the verifier is laid out on chain (SPEC.md Verifier split).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierLayout {
    /// `VerifierFE` runs rows 0–7 and `Verifier` the rest; `Verifier`'s constructor binds the
    /// code hash of `VerifierFE`'s runtime, `fe_code_hash`.
    SplitFeV1 { fe_code_hash: [u8; 32] },
}

pub struct Verifier {
    spec: PcsSpec,
    fe: FrontEnd,
    /// The same front end at base 0x80: the `VerifierFE` contract of the split build.
    fe_part: FrontEnd,
    holo: Holo,
    vk_core: Vec<u8>,
    cap: Vec<[u8; DIGEST]>,
    /// The digest of the file: row 1 of the transcript, and what the constructor binds.
    vk_digest: [u8; 32],
}

impl Verifier {
    /// The verifier of `vk_bytes` = vk_core ‖ cap, the file `pq-setup` writes. The cap holds
    /// 2^(R − 1) nodes, R being vk_core's third byte.
    pub fn new(vk_bytes: &[u8]) -> Result<Self, VerifierError> {
        let (vk, cap) = VkCore::split(vk_bytes)?;
        let f = vk.fields().clone();
        if vk.d0() != D0 {
            return Err(VerifierError::D0(f.d0));
        }
        let cap = cap.to_vec();
        let vk_core = vk.to_bytes();
        let d0 = vk.d0();

        // The sub-oracles in queue order: T0 = [π, z_pre], T1 = [z_wit, g′]. They arrive as
        // [z_pre, π] and [z_wit, g′], which fixes the blocks.
        let mut schedule = OracleSchedule::new();
        for log_len in [f.n_pre, f.ell_pi] {
            schedule.push(OracleSpec::new(usize::from(log_len)));
        }
        schedule.end_round();
        for log_len in [f.ell_wit, f.n_g + 1] {
            schedule.push(OracleSpec::new(usize::from(log_len)));
        }
        schedule.end_round();
        let block: Vec<usize> = place_oracles(&schedule)
            .into_iter()
            .map(|p| p.block_index)
            .collect();
        let sub = |oracle, log_len: u8, block| SubBlock {
            oracle,
            log_len: usize::from(log_len),
            block,
        };
        let subs = vec![
            sub(0, f.ell_pi, block[1]),
            sub(0, f.n_pre, block[0]),
            sub(1, f.ell_wit, block[2]),
            sub(1, f.n_g + 1, block[3]),
        ];
        let spec = PcsSpec {
            vk: vk.clone(),
            subs,
        };

        let tau = usize::from(f.tau);
        let tau_out = usize::from(f.tau_out);
        let ell_m = usize::from(f.ell_m);
        // The memory above the opening's regions.
        let rg = spec.regions();
        let mut mem = Memory { next: rg.end };
        let m = vk.setup_rows();
        let n_dyn_words = usize::try_from(f.n_dyn).expect("u32 fits usize");
        let zlb = usize::from(f.ell_dyn).div_ceil(2);
        let zh = n_dyn_words.div_ceil(1 << zlb);
        let holo = Holo {
            avec: mem.words(d0),
            seg: mem.words(2),
            gkrp: mem.words(tau_out + 6),
            slots: mem.words(64),
            gkr_eval: mem.words(1),
            gfail: mem.words(1),
            inpt: mem.words(tau - 1),
            cpt: mem.words(ell_m + 2),
            cz: mem.words(3 * d0),
            ck: mem.words(m),
            ce: mem.words(3),
            ow2: mem.words(3),
            roww: mem.words(m),
            eqlo: mem.words(1 << zlb),
            eqhi: mem.words(zh),
            end: mem.next,
        };

        let vk_digest = pq_keccak_suite::vk_digest(vk_bytes);
        // The regions below hold O(D0 + τ + 2^D0) words: far below 4 GiB.
        let mem_base = u32::try_from(holo.end).expect("the memory map is below 4 GiB");
        let fe = FrontEnd::new(&vk, vk_digest, mem_base)?;
        let fe_part = FrontEnd::new(&vk, vk_digest, 0x80)?;
        // The `Verifier` copies the calldata up to M6 into the front end's region: 16 bytes per
        // observed element and 8 per statement word, against 32 per z_dyn wire.
        assert!(
            fe_part.sections().end <= fe_part.layout().end - 0x80,
            "the calldata up to M6 fits the front end's memory"
        );
        Ok(Self {
            spec,
            fe,
            fe_part,
            holo,
            vk_core,
            cap,
            vk_digest,
        })
    }

    /// The code of `GMTables_0`, `GMTables_1` and `SetupCap`, in constructor-argument order.
    pub fn data_contracts(&self) -> [Vec<u8>; 3] {
        [
            gm_code(GmTable::Low),
            gm_code(GmTable::High),
            cap_code(&self.cap),
        ]
    }

    /// The split build's `VerifierFE` (module docs): rows 0–7, no constructor arguments, no
    /// immutables. Its runtime's code hash goes into [`VerifierLayout::SplitFeV1`].
    pub fn front_end_yul(&self) -> String {
        let l = self.fe_part.layout();
        let (replay, _) = self.fe_part.yul_functions_split();
        format!(
            "/// VerifierFE: transcript rows 0–7 of the split Verifier.
/// Generated by pq-yulgen; do not edit.
/// Calldata: the proof up to the end of M6, which the Verifier has length-checked (check 1a).
/// Returns its memory [{base}, {end}): the front-end state, the challenger's buffer B included.
object \"VerifierFE\" {{
  code {{
    let n := datasize(\"VerifierFE_deployed\")
    datacopy(0, dataoffset(\"VerifierFE_deployed\"), n)
    return(0, n)
  }}
  object \"VerifierFE_deployed\" {{
    code {{
      fe_replay()
      return({base}, {len})
{replay}
    }}
    {data}  }}
}}
",
            base = 0x80,
            end = l.end,
            len = l.end - 0x80,
            data = self.fe_part.yul_data(),
        )
    }

    /// The `Verifier` contract of `layout` (module docs). Under [`VerifierLayout::SplitFeV1`] its
    /// constructor arguments are GMTables_0, GMTables_1, SetupCap and VerifierFE.
    pub fn yul(&self, layout: VerifierLayout) -> String {
        let vk = self.spec.vk();
        let f = vk.fields();
        let d0 = vk.d0();
        let d1 = vk.d1();
        let rg = self.spec.regions();
        let l = self.spec.layout();
        let m_off = vk.m_offsets();
        let off = |i: usize| usize::try_from(m_off[i]).expect("a calldata offset fits");
        let roots = Roots {
            t0: off(1),
            t1: off(4),
            f: &l.f_roots,
        };
        let sh = self.spec.shared(&rg, &l, &roots);
        let h = &self.holo;
        let fe = self.fe.layout();
        let (tau, tau_out, ell_m) = (
            usize::from(f.tau),
            usize::from(f.tau_out),
            usize::from(f.ell_m),
        );
        let (ell_pre, ell_priv, ell_col, ell_dyn) = (
            usize::from(f.n_pre),
            usize::from(f.ell_wit),
            usize::from(f.ell_col),
            usize::from(f.ell_dyn),
        );
        let (m_in, m_out) = (usize::from(f.m_in), usize::from(f.m_out));
        let m_rows = vk.setup_rows();
        let n_dyn = usize::try_from(f.n_dyn).expect("u32 fits usize");
        // The sampled wire of round j of the inner holography's τ − 1 rounds, and the last wire e.
        let zlb = ell_dyn.div_ceil(2);
        let zh = n_dyn.div_ceil(1 << zlb);
        let in_base = n_dyn - 1 - 3 * (tau - 1);
        let zdyn_in = usize::try_from(fe.z_dyn).expect("fits") + 32 * (in_base + 2);
        let zdyn_last = usize::try_from(fe.z_dyn).expect("fits") + 32 * (n_dyn - 1);

        let c = |id: &str| code_word(id);
        let sub = &self.spec.subs;
        let eq_bits = |lo: usize, n: usize, b: usize| format!("eq_bits({lo}, {n}, {b})");
        // Every sub-oracle is smaller than its oracle: two of them share each.
        let in_oracle = |s: &SubBlock, n_o: usize, value: String| {
            format!(
                "gmul({value}, {})",
                eq_bits(s.log_len, n_o - s.log_len, s.block)
            )
        };
        let o_alpha = l.alpha;
        let v_pre = format!("cd_elem({})", o_alpha + 2 * ELEM);
        let v_priv = format!("cd_elem({})", o_alpha + 3 * ELEM);
        let v_dyn = format!("cd_elem({})", o_alpha + 4 * ELEM);
        let avec = h.avec;
        let t0_pi = in_oracle(&sub[0], d0, format!("fe_pi_transparent({avec})"));
        let t0_pre = in_oracle(&sub[1], d0, v_pre);
        let t1_wit = in_oracle(&sub[2], d1, v_priv);
        let t1_g = in_oracle(&sub[3], d1, format!("fe_libra_eval({avec})"));
        let check_4a = format!(
            "      // Check 4a: α_o·T_o(a[..n_o])·eq(a[n_o..], 0) per oracle, T_o the Horner sum \
                in λ over
      // its relations (queue order) with their merge patterns, then the public summand
      // v_dyn·z̃_dyn(a[..ℓdyn])·eq(a[ℓdyn..], 0); Horner in the batching coefficient.
      {{
        let lam := mload({{{{LAMBDA}}}})
        let w := rev16w(calldataload({{{{O_ALPHA}}}}))
        let t0 := xor({t0_pi}, gmul(lam, {t0_pre}))
        t0 := gmul(shr(128, w), t0)
        let t1 := xor({t1_wit}, gmul(lam, {t1_g}))
        t1 := gmul(gmul(and(w, {{{{M128}}}}), t1), {pad_t1})
        let zz := zdyn_eval({avec})
        let t2 := gmul(zz, {pad_dyn})
        t2 := gmul({v_dyn}, t2)
        let b := mload({{{{BCA}}}})
        if iszero(eq(mload({{{{EVAL_A}}}}), xor(t0, gmul(b, xor(t1, gmul(b, t2)))))) {{ \
            fail({{{{C_4A}}}}) }}
      }}
",
            pad_t1 = eq_bits(d1, d0 - d1, 0),
            pad_dyn = eq_bits(ell_dyn, d0 - ell_dyn, 0),
        );
        let mut check_4b = String::from("        switch f\n");
        for i in 0..6 {
            check_4b += &format!(
                "        case {} {{ fail({}) }}\n",
                i + 1,
                c(&format!("4b.{i}"))
            );
        }
        check_4b += "        default { }\n";
        let o_ap = l.alpha_prime;
        let check_5a = format!(
            "      // Check 5a: α′_o·eq(a[..n_o], a′[..n_o])·eq(a′[n_o..], 0) for T0, T1 and \
                α′_c·eq(z_c, a′)
      // for the setup claims; Horner in ξ.
      {{
        let w := rev16w(calldataload({{{{O_ALPHAP}}}}))
        let s := gmul(cd_elem({}), eq_za({}))
        s := xor(gmul(cd_elem({}), eq_za({})), gmul(mload({{{{BCAP}}}}), s))
        s := xor(gmul(cd_elem({}), eq_za({})), gmul(mload({{{{BCAP}}}}), s))
        s := xor(gmul(and(w, {{{{M128}}}}), eq_aap({d1})), gmul(mload({{{{BCAP}}}}), s))
        s := xor(gmul(shr(128, w), eq_aap({d0})), gmul(mload({{{{BCAP}}}}), s))
        if iszero(eq(mload({{{{EVAL_AP}}}}), s)) {{ fail({{{{C_5A}}}}) }}
      }}
",
            o_ap + 4 * ELEM,
            h.cz + 64 * d0,
            o_ap + 3 * ELEM,
            h.cz + 32 * d0,
            o_ap + 2 * ELEM,
            h.cz,
        );
        let mut row_weights = String::new();
        for (c_idx, (lo, hi)) in [(0, m_in), (m_in, m_in + m_out), (m_in + m_out, m_rows)]
            .into_iter()
            .enumerate()
        {
            row_weights += &format!(
                "        {{
          let f := gmul(mload({}), e0inv)
          for {{ let k := {lo} }} lt(k, {hi}) {{ k := add(k, 1) }} {{
            mstore(add({}, shl(5, k)), gmul(f, mload(add({}, shl(5, k)))))
          }}
        }}
",
                h.ow2 + 32 * c_idx,
                h.roww,
                h.ck
            );
        }

        let hexw = |x: &[u8]| hex(x);
        let mut prefix = vec![0x05u8];
        prefix.extend_from_slice(pq_keccak_suite::VK_DOMAIN);
        prefix.resize(32, 0);
        let u = |x: usize| x.to_string();
        let mut extra: Vec<(&str, String)> = vec![
            ("CHECK_4A", check_4a),
            ("CHECK_4B", check_4b),
            ("CHECK_5A", check_5a),
            ("ROW_WEIGHTS", row_weights),
            (
                "GM0_HASH",
                format!("0x{}", hexw(&code_hash(&gm_code(GmTable::Low)))),
            ),
            (
                "GM1_HASH",
                format!("0x{}", hexw(&code_hash(&gm_code(GmTable::High)))),
            ),
            ("CAP_CODE_LEN", u(1 + (DIGEST << vk.cap_bits()))),
            ("VK_PREFIX", format!("0x{}", hexw(&prefix))),
            ("CTOR_DIGEST", format!("0x{}", hexw(&self.vk_digest))),
            ("CORE_LEN", u(self.vk_core.len())),
            ("VK_CORE", hexw(&self.vk_core)),
            ("FE_LEN", u(fe.fs_len.try_into().expect("fits"))),
            ("FE_B1", u(usize::try_from(fe.fs_buf).expect("fits") + 1)),
            ("FE_PV", u(fe.p as usize)),
            ("FE_T", u(fe.t as usize)),
            ("FE_SPRE", u(fe.s_pre as usize)),
            ("FE_SWIT", u(fe.s_wit as usize)),
            ("FE_MOUT", u(fe.mask_out as usize)),
            ("FE_KC", u(fe.k_c as usize)),
            ("FE_RX", u(fe.r_x as usize)),
            ("FE_O", u(fe.o as usize)),
            ("AVEC", u(avec)),
            ("SEG", u(h.seg)),
            ("ELL_PRE", u(ell_pre)),
            ("PAD_PRE", u(ell_col - ell_pre)),
            ("ELL_PRIV", u(ell_priv)),
            ("PAD_PRIV", u(ell_col - ell_priv)),
            ("ELL_DYN", u(ell_dyn)),
            ("PAD_DYN", u(ell_col - ell_dyn)),
            ("SLOTS", u(h.slots)),
            ("ELL_M32_32", u(32 * ell_m + 32)),
            ("ELL_M32", u(32 * ell_m)),
            ("ELL_M2", u(ell_m + 2)),
            ("ELL_M", u(ell_m)),
            ("ELL_COL32", u(32 * ell_col)),
            ("ELL_COL", u(ell_col)),
            ("N_SLOTS", u(ell_m + ell_col + 4)),
            ("GKRP", u(h.gkrp)),
            ("TAU_OUT32", u(32 * tau_out)),
            ("TAU_OUT_M1", u(tau_out - 1)),
            ("TAU_OUT", u(tau_out)),
            ("N_OUT_PT", u(tau_out + 6)),
            ("CE", u(h.ce)),
            ("GKR_EVAL", u(h.gkr_eval)),
            ("GFAIL", u(h.gfail)),
            ("TAU_M1", u(tau - 1)),
            ("TAU_M2", u(tau - 2)),
            ("INPT", u(h.inpt)),
            ("ZDYN_IN", u(zdyn_in)),
            ("ZDYN_LAST", u(zdyn_last)),
            ("CPT", u(h.cpt)),
            ("M_IN32", u(32 * m_in)),
            ("M_IN_OUT32", u(32 * (m_in + m_out))),
            ("M_IN", u(m_in)),
            ("M_OUT", u(m_out)),
            ("M_ROWS", u(m_rows)),
            ("CZ", u(h.cz)),
            ("CK", u(h.ck)),
            ("D0_32", u(32 * d0)),
            ("D0_64", u(64 * d0)),
            ("OW2", u(h.ow2)),
            ("ROWW", u(h.roww)),
            ("O_GKR", u(off(9))),
            ("GKR_ML", Blob::RoundsMl.hex()),
            ("GKR_D1", Blob::RoundsD1.hex()),
            ("TAU_OUT_M1_32", u(32 * (tau_out - 1))),
            ("TAU_OUT_16", u(16 * tau_out)),
            ("DOT_CD", Blob::DotCd.hex()),
            ("DOT_MEM", Blob::DotMem.hex()),
            ("EQLO", u(h.eqlo)),
            ("EQHI", u(h.eqhi)),
            ("ZDYN", u(fe.z_dyn as usize)),
            ("ZLB32", u(32 * zlb)),
            ("ZLB", u(zlb)),
            ("ZL32", u(32 << zlb)),
            ("ZL", u(1 << zlb)),
            ("ZHB", u(ell_dyn - zlb)),
            ("ZH_M1", u(zh - 1)),
            ("ZH", u(zh)),
            ("ZLAST", u(n_dyn - (zh - 1) * (1 << zlb))),
            ("M_ROWS16", u(16 * m_rows)),
        ];
        extra.extend(match layout {
            VerifierLayout::SplitFeV1 { fe_code_hash } => self.split_parts(&fe_code_hash),
        });
        PcsSpec::fill(TEMPLATE, &sh, &extra)
    }
}

impl Verifier {
    /// The template parts of the split build (module docs).
    fn split_parts(&self, fe_hash: &[u8; 32]) -> [(&'static str, String); 5] {
        let (low, high): (&Layout, &Layout) = (self.fe_part.layout(), self.fe.layout());
        let len = low.end - 0x80;
        debug_assert_eq!(high.end - high.fs_len, len, "one layout at two bases");
        let cd = self.fe_part.sections().end;
        let base = high.fs_len;
        let (_, rest) = self.fe.yul_functions_split();
        [
            ("CTOR_ARGS", "    // Constructor arguments, one word each: GMTables_0, GMTables_1, \
                SetupCap, VerifierFE.
    codecopy(0, sub(codesize(), 128), 128)
    let gm0 := mload(0)
    let gm1 := mload(32)
    let cap := mload(64)
    let fe := mload(96)
".into()),
            ("CTOR_FE", format!("    // VerifierFE (rows 0–7) has no immutables: its code hash is \
                fixed by the VK.
    if iszero(eq(extcodehash(fe), 0x{})) {{ revert(0, 0) }}
", hex(fe_hash))),
            ("SET_FE", "    setimmutable(0, \"fe\", fe)\n".into()),
            ("FE_REPLAY", format!("      // VerifierFE runs fe_replay() on the calldata up to the \
                end of M6 and returns its memory
      // [0x80, 0x80 + {len}); copied to the front-end base, it is what fe_replay() leaves here.
      // fe_replay() never reverts, so a failed call is out of gas.
      calldatacopy({base}, 0, {cd})
      if iszero(staticcall(gas(), loadimmutable(\"fe\"), {base}, {cd}, 0, 0)) {{ revert(0, 0) }}
      returndatacopy({base}, 0, {len})
")),
            ("FE_FUNCTIONS", rest),
        ]
    }
}
