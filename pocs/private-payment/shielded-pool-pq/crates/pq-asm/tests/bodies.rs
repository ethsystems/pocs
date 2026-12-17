//! Every generated blob has the pinned SHA-256, and the assembler rejects malformed listings with
//! a typed error.

use pq_asm::{
    Blob,
    Error,
    assemble,
};
use sha2::{
    Digest,
    Sha256,
};

/// `(name, SHA-256 of the body)` of every blob.
const PINS: [(&str, &str); 13] = [
    (
        "dot_cd",
        "51aaa78d5ce94e35f3bed64825d6644812cc79df3a5b030d7769781d73fc2310",
    ),
    (
        "dot_mem",
        "b3b32199d4eba684b568618e4b6d705d4c85c51880ae5edeb88a0cdb628d9f4b",
    ),
    (
        "fold_a4_t4",
        "89e2e7b09ddc9a092ce2cb77a46ebf3a34d6af055a5a82f86f91a179f3ac7f1e",
    ),
    (
        "gf128mul",
        "1e44886d655d8cfc5dfb10d2a7f4b2366f3482658e2d804b178f0fe5d5a99700",
    ),
    (
        "lib",
        "b2fa90d7442eaab7b0a4d71fc1a8f7e7c79109cd5e9125407e21e185321ecce4",
    ),
    (
        "replay_t32",
        "33481aefa0065a6eb13cf8b17c6da5fed3f3fe1e4bc6c5d2bd43526fa08ccb74",
    ),
    (
        "rounds_d1",
        "80153834449b27166fc67787566e98bca73c29455fdbed0874859add9f03e4b4",
    ),
    (
        "rounds_ml",
        "a387d43d3837612c9c1520f758fc1adb6f55559c4511958a5e62ae1f97290264",
    ),
    (
        "rounds_pb",
        "d9756fd655b654e2ebef17df18c8f076cdc56b2e29c447e7d38bf659cefdbb79",
    ),
    (
        "rounds_sc",
        "75d0edc8f73a6e43cc63f0353f3ab3316aad5a035fd4369ce9c366b7cb7beff7",
    ),
    (
        "rounds_tr",
        "7fdb801e4761e2e8bafc5cc82d00f8392029aae34a96df38f6b27df89eaaace5",
    ),
    (
        "terminal_t4",
        "eaf13446e478d8aec3800efa51367cba812d718890d9f25d2205fc4315217ab9",
    ),
    (
        "walk",
        "32580ce4369d8a922e49955c11f5f2cc3fc5e4275d61862b523923ae4c248bba",
    ),
];

#[test]
fn every_blob_has_its_pinned_sha256() {
    let mut got: Vec<(String, String)> = Blob::all()
        .into_iter()
        .map(|b| {
            let digest = Sha256::digest(b.body());
            (
                b.name(),
                digest.iter().map(|x| format!("{x:02x}")).collect(),
            )
        })
        .collect();
    got.sort();
    let want: Vec<(String, String)> = PINS
        .iter()
        .map(|(n, h)| ((*n).to_string(), (*h).to_string()))
        .collect();
    assert_eq!(got.len(), want.len(), "the blob set changed");
    for (g, w) in got.iter().zip(&want) {
        assert_eq!(g, w, "blob {} differs from its pin", w.0);
    }
}

fn range(src: &str) -> Result<Vec<u8>, Error> {
    assemble(src)?.pic_range("begin", "end")
}

#[test]
fn unknown_mnemonic_is_rejected() {
    assert!(matches!(
        assemble("FROB"),
        Err(Error::UnknownMnemonic { line: 1, ref token }) if token == "FROB"
    ));
    assert!(matches!(
        assemble("PUSH33 1"),
        Err(Error::UnknownMnemonic { .. })
    ));
}

#[test]
fn bad_operand_is_rejected() {
    assert!(matches!(
        assemble("\nPUSH1 0xzz"),
        Err(Error::BadOperand { line: 2, ref token }) if token == "0xzz"
    ));
    assert!(matches!(
        assemble("PUSH1 @x"),
        Err(Error::BadOperand { .. })
    ));
}

#[test]
fn oversized_operand_is_rejected() {
    assert!(matches!(
        assemble("PUSH1 256"),
        Err(Error::OperandTooLarge { line: 1, .. })
    ));
    assert!(matches!(
        assemble(&format!("PUSH 0x1{}", "0".repeat(64))),
        Err(Error::OperandTooLarge { .. })
    ));
}

#[test]
fn wrong_operand_count_is_rejected() {
    assert!(matches!(assemble("ADD 1"), Err(Error::OperandCount { .. })));
    assert!(matches!(assemble("PUSH1"), Err(Error::OperandCount { .. })));
}

#[test]
fn duplicate_label_is_rejected() {
    assert!(matches!(
        assemble("a:\na:"),
        Err(Error::DuplicateLabel { line: 2, ref name }) if name == "a"
    ));
}

#[test]
fn undefined_label_is_rejected() {
    assert!(matches!(
        assemble("PUSH2 @nowhere"),
        Err(Error::UndefinedLabel { line: 1, ref name }) if name == "nowhere"
    ));
    assert!(matches!(
        assemble("PCREL @nowhere"),
        Err(Error::UndefinedLabel { .. })
    ));
}

#[test]
fn missing_mark_is_rejected() {
    assert!(matches!(
        range(".mark begin\nPOP"),
        Err(Error::MissingMark { ref name }) if name == "end"
    ));
}

#[test]
fn marks_out_of_order_are_rejected() {
    assert!(matches!(
        range(".mark end\nPOP\n.mark begin"),
        Err(Error::MarksOutOfOrder { .. })
    ));
}

#[test]
fn absolute_label_push_in_pic_range_is_rejected() {
    let src = ".mark begin\nPUSH2 @l\nl:\n.mark end";
    assert!(
        matches!(range(src), Err(Error::AbsoluteLabelInRange { ref label, pc: 0 }) if label == "l")
    );
}

#[test]
fn pcrel_leaving_pic_range_is_rejected() {
    let src = "l:\n.mark begin\nPCREL @l\n.mark end";
    assert!(matches!(range(src), Err(Error::PcRelLeavesRange { .. })));
}

#[test]
fn push_width_and_pcrel_match_the_reference_encoding() {
    let p = assemble("PUSH 0\nPUSH 256\nPUSH4 7\nl:\nPCREL @l").expect("assembles");
    let want = [
        0x5F, 0x61, 1, 0, 0x63, 0, 0, 0, 7, 0x5B, 0x61, 0, 4, 0x58, 0x03,
    ];
    assert_eq!(p.code(), want);
}
