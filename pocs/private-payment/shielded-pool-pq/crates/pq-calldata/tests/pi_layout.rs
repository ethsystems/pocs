//! SPEC.md Versioned enums: the VK decoder refuses a `PiLayout` byte that is not in the table.

use pq_calldata::{
    VkCore,
    VkError,
};

#[test]
fn an_unknown_pi_layout_byte_is_rejected() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pq-gated-circuit/tests/kat/gated-transfer.vk"
    );
    let vk_bytes = std::fs::read(path).expect("the committed VK");
    let (vk, _) = VkCore::split(&vk_bytes).expect("a committed VK decodes");
    let core = vk.to_bytes();
    // Format, digest, profile, q, g_q, D0, D1, K; then K + 1 arities, D0 − 5 grinds, ℓπ and
    // the layout byte.
    let (d0, k) = (usize::from(core[5]), usize::from(core[7]));
    let at = 8 + (k + 1) + (d0 - 5) + 1;
    assert_eq!(
        core[at - 1],
        vk.fields().ell_pi,
        "ℓπ precedes the layout byte"
    );
    assert_eq!(core[at], vk.fields().layout as u8, "the layout byte");

    for byte in [2, 0xff] {
        let mut bad = core.clone();
        bad[at] = byte;
        assert_eq!(VkCore::try_from(bad.as_slice()), Err(VkError::Layout));
        let mut bad = vk_bytes.clone();
        bad[at] = byte;
        assert_eq!(
            VkCore::split(&bad).map(|_| ()),
            Err(VkError::Layout),
            "the whole VK"
        );
    }
}
