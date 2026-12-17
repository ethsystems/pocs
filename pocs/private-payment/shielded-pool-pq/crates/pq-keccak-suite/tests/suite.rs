//! The tagged K256 uses of SPEC.md Hash suite against a plain Keccak-256.

use std::{
    fs,
    path::PathBuf,
};

use binius_hash::CompressionFunction;
use digest::{
    Digest,
    Output,
};
use pq_keccak_suite::{
    Keccak26Leaf,
    Keccak26Node,
    Keccak26SaltedLeaf,
    KeccakFs,
    VK_DOMAIN,
    vk_digest,
};
use sha3::Keccak256;

fn k256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

#[test]
fn vk_digest_is_k256_of_tag_5_domain_and_vk_bytes() {
    assert_eq!(vk_digest(b"vk"), k256(&[&[0x05], VK_DOMAIN, b"vk"]));
}

/// Every build with a committed VK has a committed setup file and the reverse; each setup file
/// names its VK's digest.
#[test]
fn every_committed_setup_file_names_its_vk_digest() {
    let kat =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../pq-gated-circuit/tests/kat");
    let builds = |extension: &str| -> Vec<String> {
        let mut stems: Vec<String> = fs::read_dir(&kat)
            .expect("tests/kat")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| path.extension().is_some_and(|e| e == extension))
            .map(|path| {
                let stem = path.file_stem().expect("a stem");
                stem.to_str().expect("UTF-8").to_owned()
            })
            .collect();
        stems.sort();
        stems
    };
    let builds_with_vk = builds("vk");
    assert!(!builds_with_vk.is_empty(), "no committed VK");
    assert_eq!(builds_with_vk, builds("setup"));
    for build in builds_with_vk {
        let vk = fs::read(kat.join(format!("{build}.vk"))).expect("the VK");
        let setup = fs::read(kat.join(format!("{build}.setup"))).expect("the setup file");
        assert_eq!(setup[20..52], vk_digest(&vk), "{build}");
    }
}

#[test]
fn a_node_is_k256_of_tag_1_and_both_children_truncated_to_26_bytes() {
    let left = Output::<Keccak26Leaf>::from([1; 26]);
    let right = Output::<Keccak26Leaf>::from([2; 26]);
    let node = Keccak26Node.compress([left, right]);
    assert_eq!(node[..], k256(&[&[0x01], &[1; 26], &[2; 26]])[..26]);
}

#[test]
fn the_challenger_hash_is_k256_of_tag_2_and_resets_to_the_tag() {
    let mut fs = KeccakFs::default();
    Digest::update(&mut fs, b"x");
    assert_eq!(fs.finalize_reset()[..], k256(&[&[0x02], b"x"]));
    Digest::update(&mut fs, b"y");
    assert_eq!(fs.finalize()[..], k256(&[&[0x02], b"y"]));
}

fn element() -> [u8; 16] {
    std::array::from_fn(|i| u8::try_from(i).expect("i < 16"))
}

fn reversed() -> [u8; 16] {
    let mut e = element();
    e.reverse();
    e
}

#[test]
fn an_unsalted_leaf_is_k256_of_tag_0_and_its_elements_byte_reversed() {
    let mut leaf = Keccak26Leaf::default();
    // Split mid-element: the hasher buffers a partial element.
    Digest::update(&mut leaf, &element()[..5]);
    Digest::update(&mut leaf, &element()[5..]);
    assert_eq!(leaf.finalize()[..], k256(&[&[0x00], &reversed()])[..26]);
}

#[test]
fn a_salted_leaf_absorbs_the_salt_as_is_then_the_reversed_elements() {
    let mut leaf = Keccak26SaltedLeaf::default();
    Digest::update(&mut leaf, [9u8; 16]);
    Digest::update(&mut leaf, element());
    assert_eq!(
        leaf.finalize()[..],
        k256(&[&[0x00], &[9; 16], &reversed()])[..26]
    );
}

#[test]
#[should_panic(expected = "whole 16-byte elements")]
fn a_partial_element_is_a_programmer_error() {
    let mut leaf = Keccak26Leaf::default();
    Digest::update(&mut leaf, [1u8; 3]);
    let _ = leaf.finalize();
}
