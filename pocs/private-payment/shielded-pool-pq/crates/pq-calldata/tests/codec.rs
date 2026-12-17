//! The VK codec on the committed builds: round trips and every rejection. The proof codec's
//! tests are in the PoC's `tests/binius_prover.rs`, which builds the proof field from the committed
//! KAT proof.

use std::{
    fs,
    path::PathBuf,
};

use pq_calldata::{
    PiLayout,
    Run,
    VkCore,
    VkError,
    VkFields,
};

const BUILDS: [&str; 7] = [
    "gated-deposit",
    "gated-transfer",
    "gated-withdraw",
    "gated-deposit-v2",
    "gated-transfer-v2",
    "gated-withdraw-v2",
    "withdraw-ungated",
];

fn poc_file(path: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path);
    fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn vk_bytes(build: &str) -> Vec<u8> {
    poc_file(&format!("crates/pq-gated-circuit/tests/kat/{build}.vk"))
}

/// vk_core of `build`: vk_bytes without the cap.
fn vk_core(build: &str) -> Vec<u8> {
    let bytes = vk_bytes(build);
    let (vk, cap) = VkCore::split(&bytes).expect("a committed VK decodes");
    let core = bytes[..bytes.len() - cap.len() * pq_calldata::DIGEST_LEN].to_vec();
    assert_eq!(core, vk.to_bytes(), "{build}: vk_core re-encodes");
    core
}

#[test]
fn every_committed_vk_re_encodes_byte_for_byte() {
    for build in BUILDS {
        let core = vk_core(build);
        let vk = VkCore::try_from(core.as_slice()).expect("vk_core decodes");
        assert_eq!(vk.to_bytes(), core, "{build}");
        assert_eq!(
            VkCore::try_from(vk.fields().clone()),
            Ok(vk),
            "{build}: the fields pass the validator"
        );
    }
}

#[test]
fn a_truncated_vk_core_is_rejected() {
    let core = vk_core("gated-transfer");
    for len in 0..core.len() {
        assert_eq!(
            VkCore::try_from(&core[..len]),
            Err(VkError::Truncated),
            "{len} bytes"
        );
    }
}

#[test]
fn a_byte_after_vk_core_is_rejected() {
    let mut core = vk_core("gated-transfer");
    core.push(0);
    assert_eq!(VkCore::try_from(core.as_slice()), Err(VkError::Trailing));
}

#[test]
fn an_unknown_version_digest_or_profile_byte_is_rejected() {
    let core = vk_core("gated-transfer");
    for (at, byte, error) in [
        (0, 2, VkError::Format(2)),
        (1, 1, VkError::Digest(1)),
        (2, 6, VkError::Profile(6)),
    ] {
        let mut bad = core.clone();
        bad[at] = byte;
        assert_eq!(VkCore::try_from(bad.as_slice()), Err(error));
    }
}

#[test]
fn the_cap_must_be_two_to_the_r_minus_one_digests() {
    let bytes = vk_bytes("gated-transfer");
    assert_eq!(
        VkCore::split(&bytes[..bytes.len() - 1]).map(|_| ()),
        Err(VkError::Cap)
    );
    let mut long = bytes;
    long.extend([0; pq_calldata::DIGEST_LEN]);
    assert_eq!(VkCore::split(&long).map(|_| ()), Err(VkError::Cap));
}

fn transfer_fields() -> VkFields {
    VkCore::try_from(vk_core("gated-transfer").as_slice())
        .expect("decodes")
        .fields()
        .clone()
}

/// The transfer VK moved to D0 = 21, every rule but the D0 rule kept: ℓM = 18 still gives
/// D0 = 20. The profile's grinds and arities for D0 = 21 and the setup rows of n_out = 41.
fn d0_21(f: &mut VkFields) {
    f.d0 = 21;
    f.arities = vec![4, 3, 3, 3];
    f.grinds = [27, 27].into_iter().chain((13..=26).rev()).collect();
    f.m_in = 1;
    f.m_out = 11;
}

/// A change to the fields that breaks one rule.
type Breaks = fn(&mut VkFields);

/// Each rule of the validator, broken alone on the transfer VK's fields.
#[test]
fn every_validator_rule_rejects_its_field() {
    let cases: Vec<(&str, Breaks, VkError)> = vec![
        ("D0 below 10", |f| f.d0 = 9, VkError::D0Range),
        ("D0 above 22", |f| f.d0 = 23, VkError::D0Range),
        ("D1 off its rule", |f| f.d1 = 18, VkError::D1),
        ("D1 = 0", |f| f.d1 = 0, VkError::D1),
        ("q", |f| f.q = 13, VkError::Queries),
        ("g_q", |f| f.g_q = 33, VkError::QueryGrind),
        ("a commit grind", |f| f.grinds[2] -= 1, VkError::Grind),
        (
            "a missing grind",
            |f| f.grinds.truncate(f.grinds.len() - 1),
            VkError::Grind,
        ),
        ("an arity", |f| f.arities[0] = 3, VkError::Arities),
        (
            "a missing arity",
            |f| f.arities.truncate(f.arities.len() - 1),
            VkError::Arities,
        ),
        ("the π layout", |f| f.layout = PiLayout::I, VkError::Layout),
        ("τ above 26", |f| f.tau = 27, VkError::Tau),
        ("τ below 7", |f| f.tau = 6, VkError::Tau),
        ("D0 off the D0 rule", d0_21, VkError::RuleD0),
        ("no run", |f| f.runs.clear(), VkError::Runs),
        ("repeat 0", |f| f.runs[0].repeat = 0, VkError::Runs),
        (
            "stmt_run after the last run",
            |f| f.stmt_run = f.runs.len() as u16 + 1,
            VkError::Runs,
        ),
        ("n_dyn", |f| f.n_dyn += 1, VkError::NDyn),
        ("ℓdyn", |f| f.ell_dyn += 1, VkError::LogDyn),
        ("n_enc", |f| f.n_enc += 1, VkError::Observed),
        (
            "the trace wire",
            |f| f.runs.swap(10, 11),
            VkError::TraceWire,
        ),
        (
            "z_dyn shorter than the inner holography",
            |f| {
                // 501 observed wires: n_enc + 2 + 15τ + 169 at τ = 22.
                f.runs = vec![Run {
                    n_obs: 501,
                    n_smp: 1,
                    repeat: 1,
                }];
                f.stmt_run = 0;
                (f.n_inout, f.n_enc, f.n_dyn, f.ell_dyn) = (0, 0, 502, 9);
            },
            VkError::TraceWire,
        ),
        ("ℓcol", |f| f.ell_col += 1, VkError::ColumnWidth),
        ("n_out", |f| f.n_out += 1, VkError::OuterShape),
        ("τ_out = 0", |f| f.tau_out = 0, VkError::OuterShape),
        ("n_g below the mask's", |f| f.n_g = 6, VkError::MaskDims),
        ("par", |f| f.par = 2, VkError::InnerShape),
        ("n_I above 64", |f| f.n_i = 65, VkError::InnerShape),
        (
            "n_I below 1 + ℓsw + ℓcons",
            |f| f.n_i = f.ell_sw + f.ell_cons,
            VkError::InnerShape,
        ),
        ("m_in", |f| f.m_in += 1, VkError::SetupRows),
        ("m_out", |f| f.m_out -= 1, VkError::SetupRows),
    ];
    for (name, break_rule, error) in cases {
        let mut f = transfer_fields();
        break_rule(&mut f);
        assert_eq!(VkCore::try_from(f), Err(error), "{name}");
    }
}

/// The decoder's own checks: the fields it does not store, and the counts that size its reads.
#[test]
fn the_decoder_rejects_what_it_does_not_store() {
    let core = vk_core("gated-transfer");
    let f = transfer_fields();
    let n_runs_at = 9 + f.arities.len() + f.grinds.len() + 5 + 12;
    let ell_pre_at = core.len() - 6 - 5;
    for (name, at, bytes, error) in [
        ("D0", 5, vec![9], VkError::D0Range),
        ("a_0", 8, vec![2], VkError::Arities),
        ("n_runs", n_runs_at, vec![1, 1], VkError::Runs),
        ("ℓpre", ell_pre_at, vec![f.n_pre + 1], VkError::Repeated),
        ("m_const", core.len() - 2, vec![2, 0], VkError::SetupRows),
    ] {
        let mut bad = core.clone();
        bad[at..at + bytes.len()].copy_from_slice(&bytes);
        assert_eq!(VkCore::try_from(bad.as_slice()), Err(error), "{name}");
    }
}
