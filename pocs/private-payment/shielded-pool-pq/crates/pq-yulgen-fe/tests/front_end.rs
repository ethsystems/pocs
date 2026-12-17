//! The front end's limits and its split, on the committed transfer VK.

use std::{
    fs,
    path::PathBuf,
};

use pq_calldata::{
    VkCore,
    VkFields,
};
use pq_yulgen_fe::{
    FeError,
    FrontEnd,
};

fn transfer_vk() -> VkCore {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../pq-gated-circuit/tests/kat/gated-transfer.vk");
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    VkCore::split(&bytes).expect("a committed VK").0
}

/// The transfer VK with `ℓM` and `n_g` changed and the outer shape that follows: `n_out = ℓM +
/// ℓcol + 5` and `m_out = ⌈n_out·2^(τ_out − D0)⌉`.
fn with_mask(ell_m: u8, n_g: u8) -> VkCore {
    let mut f: VkFields = transfer_vk().fields().clone();
    f.ell_m = ell_m;
    f.n_g = n_g;
    f.n_out = ell_m + f.ell_col + 5;
    f.m_out = u16::from(f.n_out).div_ceil(1 << (f.d0 - f.tau_out));
    VkCore::try_from(f).expect("a valid VK")
}

#[test]
fn the_split_puts_the_replay_in_one_part_and_check_3a_in_the_other() {
    let fe = FrontEnd::new(&transfer_vk(), [0; 32], 0x80).expect("a front end");
    let (replay, rest) = fe.yul_functions_split();
    let has = |part: &str, f: &str| part.contains(&format!("\nfunction {f}("));
    for f in ["fe_replay", "fs_init", "fs_sample", "fe_rev", "fe_elem"] {
        assert!(has(&replay, f) && !has(&rest, f), "{f}");
    }
    for f in [
        "fe_check_3a",
        "fe_mle_fold",
        "fe_pi_transparent",
        "fe_libra_eval",
    ] {
        assert!(has(&rest, f) && !has(&replay, f), "{f}");
    }
    for f in ["fe_gmul", "fe_revert"] {
        assert!(has(&replay, f) && has(&rest, f), "{f}");
    }
    for f in fe.yul_functions().split("\nfunction ").skip(1) {
        let name = &f[..f.find('(').expect("name(")];
        assert!(
            has(&replay, name) || has(&rest, name),
            "{name} is in a part"
        );
    }
}

#[test]
fn a_memory_base_below_0x80_is_rejected() {
    assert_eq!(
        FrontEnd::new(&transfer_vk(), [0; 32], 0x40).map(|_| ()),
        Err(FeError::MemBase)
    );
}

#[test]
fn a_memory_base_past_the_limit_is_rejected() {
    assert_eq!(
        FrontEnd::new(&transfer_vk(), [0; 32], u32::MAX).map(|_| ()),
        Err(FeError::TooLarge)
    );
}

#[test]
fn a_vk_without_outer_rounds_or_mask_variables_is_rejected() {
    assert_eq!(
        FrontEnd::new(&with_mask(0, 7), [0; 32], 0x80).map(|_| ()),
        Err(FeError::LM)
    );
    assert_eq!(
        FrontEnd::new(&with_mask(1, 2), [0; 32], 0x80).map(|_| ()),
        Err(FeError::NG)
    );
}
