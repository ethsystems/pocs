//! The generator's typed errors and data contracts. The pinned creation code of every build is
//! checked by the root crate's `verifier_artifacts`.

use std::{
    fs,
    path::{
        Path,
        PathBuf,
    },
};

use pq_calldata::{
    DIGEST_LEN,
    VkCore,
    VkError,
    VkFields,
};
use pq_yulgen::{
    CompileError,
    GmTable,
    Verifier,
    VerifierError,
    VerifierLayout,
    cap_code,
    compile_runtime,
    data_contract_initcode,
    gm_code,
};
use pq_yulgen_fe::FeError;

fn transfer_vk() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../pq-gated-circuit/tests/kat/gated-transfer.vk");
    fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The transfer VK's bytes with its fields changed by `change`, the cap kept.
fn transfer_vk_with(change: impl FnOnce(&mut VkFields)) -> Vec<u8> {
    let bytes = transfer_vk();
    let (vk, cap) = VkCore::split(&bytes).expect("a committed VK");
    let mut f = vk.fields().clone();
    change(&mut f);
    let mut out = VkCore::try_from(f).expect("a valid VK").to_bytes();
    out.extend(cap.concat());
    out
}

#[test]
fn a_committed_vk_gives_both_contracts_of_the_split_layout() {
    let verifier = Verifier::new(&transfer_vk()).expect("a committed VK");
    assert!(verifier.front_end_yul().contains("object \"VerifierFE\""));
    let layout = VerifierLayout::SplitFeV1 {
        fe_code_hash: [0xab; 32],
    };
    assert!(verifier.yul(layout).contains(&"ab".repeat(32)));
}

#[test]
fn malformed_vk_bytes_are_a_typed_error() {
    let vk = transfer_vk();
    assert!(matches!(
        Verifier::new(&vk[..vk.len() - 1]),
        Err(VerifierError::Vk(VkError::Cap))
    ));
    assert!(matches!(
        Verifier::new(&vk[..3]),
        Err(VerifierError::Vk(VkError::Truncated))
    ));
}

/// A valid VK at D0 = 21: ℓM = 19 sets D0 by its rule, with the profile's arities and grinds for
/// D0 = 21 and the setup rows of n_out = 42.
#[test]
fn a_vk_at_another_d0_is_a_typed_error() {
    let vk = transfer_vk_with(|f| {
        (f.d0, f.ell_m, f.n_out, f.m_in, f.m_out) = (21, 19, 42, 1, 11);
        f.arities = vec![4, 3, 3, 3];
        f.grinds = [27, 27].into_iter().chain((13..=26).rev()).collect();
    });
    assert!(matches!(Verifier::new(&vk), Err(VerifierError::D0(21))));
}

/// A valid VK with n_g = 2 (and ℓM = 1, so the mask fits): the front end needs n_g ≥ 3.
#[test]
fn a_vk_the_front_end_cannot_serve_is_a_typed_error() {
    let vk = transfer_vk_with(|f| (f.ell_m, f.n_g, f.n_out, f.m_out) = (1, 2, 24, 12));
    assert!(matches!(
        Verifier::new(&vk),
        Err(VerifierError::Fe(FeError::NG))
    ));
}

#[test]
fn the_gm_tables_are_stop_then_two_tables_of_256_words() {
    let [low, high] = [GmTable::Low, GmTable::High].map(gm_code);
    for code in [&low, &high] {
        assert_eq!(code.len(), 1 + 2 * 256 * 32);
        assert_eq!(code[0], 0x00);
    }
    assert_ne!(low, high);
}

#[test]
fn the_cap_contract_is_stop_then_the_digests() {
    let cap = [[1u8; DIGEST_LEN], [2; DIGEST_LEN]];
    let code = cap_code(&cap);
    assert_eq!(code[0], 0x00);
    assert_eq!(&code[1..], cap.concat());
}

#[test]
fn data_contract_initcode_returns_the_code_as_is() {
    // PUSH2 2, DUP1, PUSH1 10, PUSH0, CODECOPY, PUSH0, RETURN, then the code.
    assert_eq!(
        data_contract_initcode(&[0xaa, 0xbb]),
        [
            0x61, 0x00, 0x02, 0x80, 0x60, 10, 0x5f, 0x39, 0x5f, 0xf3, 0xaa, 0xbb
        ]
    );
}

#[test]
fn yul_with_a_control_character_is_rejected_before_solc_runs() {
    assert!(matches!(
        compile_runtime(
            "object \"x\" { code { } }\u{7}",
            Path::new("/nonexistent-solc")
        ),
        Err(CompileError::ControlCharacter('\u{7}'))
    ));
}

#[test]
fn a_missing_compiler_is_a_spawn_error() {
    assert!(matches!(
        compile_runtime("object \"x\" { code { } }", Path::new("/nonexistent-solc")),
        Err(CompileError::Spawn { .. })
    ));
}
