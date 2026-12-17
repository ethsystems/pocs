use std::path::Path;

use ark_bn254::Fr;

use crate::{
    hash::{
        HashScheme,
        keccak_tagged,
        tags,
    },
    poseidon::{
        fr_from_be_bytes,
        poseidon2,
    },
    types::Bytes32,
};

/// Normalizes CRLF to LF, strips trailing whitespace per line, and ensures exactly one
/// trailing newline. The canonicalization rule for `POLICY_SOURCE_HASH`, applied once.
fn canonicalize(source: &str) -> Vec<u8> {
    let normalized = source.replace("\r\n", "\n");
    let mut lines: Vec<&str> = normalized.split('\n').collect();
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    let mut canonical = lines
        .iter()
        .map(|line| line.trim_end())
        .collect::<Vec<_>>()
        .join("\n");
    canonical.push('\n');
    canonical.into_bytes()
}

const EMPTY_CANONICAL_SOURCE: &[u8] = b"\n";

/// shielded-pool-pq SPEC "Off-circuit hashes", steps 1 to 5, on bytes. Differs from
/// [`canonicalize`] on purpose: it deletes a lone `0x0d`, trims only `0x20` and `0x09`,
/// and drops trailing lines that trimming empties.
fn canonicalize_bytes(source: &[u8]) -> Vec<u8> {
    let without_cr: Vec<u8> = source.iter().copied().filter(|&b| b != b'\r').collect();
    let mut lines: Vec<&[u8]> = without_cr
        .split(|&b| b == b'\n')
        .map(|line| {
            let end = line
                .iter()
                .rposition(|&b| b != b' ' && b != b'\t')
                .map_or(0, |i| i + 1);
            &line[..end]
        })
        .collect();
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    let mut canonical = lines.join(&b'\n');
    canonical.push(b'\n');
    canonical
}

/// Under `PoseidonBn254V1`, a `Poseidon1` image over the canonicalized bytes of the
/// policy source at `path`, so the in-circuit `POLICY_SOURCE_HASH` constant and this
/// value compare as field elements. Under `KeccakPqspV1`, `K(TAG_POLSRC ‖
/// canonical_source)`.
pub fn policy_source_hash(scheme: HashScheme, path: &Path) -> std::io::Result<Bytes32> {
    match scheme {
        HashScheme::PoseidonBn254V1 => {
            let canonical = canonicalize(&std::fs::read_to_string(path)?);
            let mut acc = Fr::from(0u64);
            // 31, not 32: keeps every big-endian-padded chunk below the BN254 modulus,
            // so interpreting it as an Fr is infallible by construction.
            for chunk in canonical.chunks(31) {
                let mut padded = [0u8; 32];
                padded[32 - chunk.len()..].copy_from_slice(chunk);
                acc = poseidon2(acc, fr_from_be_bytes(&padded));
            }
            Ok(Bytes32::from(acc))
        }
        HashScheme::KeccakPqspV1 => {
            let canonical = canonicalize_bytes(&std::fs::read(path)?);
            // shielded-pool-pq SPEC "Off-circuit hashes": an empty canonical source,
            // the single byte `0x0a`, MUST be rejected.
            if canonical == EMPTY_CANONICAL_SOURCE {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "policy source is empty after canonicalization",
                ));
            }
            Ok(keccak_tagged(&tags::POLSRC, &[&canonical]))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::NamedTempFile;

    use super::*;

    const SCHEME: HashScheme = HashScheme::PoseidonBn254V1;

    fn write_fixture(contents: &str) -> NamedTempFile {
        let mut file = NamedTempFile::new().expect("create tmp fixture");
        file.write_all(contents.as_bytes()).expect("write fixture");
        file
    }

    #[test]
    fn hash_is_stable_across_crlf_and_trailing_whitespace_variants() {
        let lf = write_fixture("pub global K: u32 = 1;\nfn foo() {}\n");
        let crlf = write_fixture("pub global K: u32 = 1;\r\nfn foo() {}\r\n");
        let trailing_ws = write_fixture("pub global K: u32 = 1;   \nfn foo() {}  \n");
        let no_trailing_newline = write_fixture("pub global K: u32 = 1;\nfn foo() {}");

        let hash_lf = policy_source_hash(SCHEME, lf.path()).expect("read lf fixture");
        let hash_crlf =
            policy_source_hash(SCHEME, crlf.path()).expect("read crlf fixture");
        let hash_ws = policy_source_hash(SCHEME, trailing_ws.path())
            .expect("read trailing-ws fixture");
        let hash_no_nl = policy_source_hash(SCHEME, no_trailing_newline.path())
            .expect("read no-newline fixture");

        assert_eq!(hash_lf, hash_crlf);
        assert_eq!(hash_lf, hash_ws);
        assert_eq!(hash_lf, hash_no_nl);
    }

    #[test]
    fn different_content_hashes_differently() {
        let a = write_fixture("pub global K: u32 = 1;\n");
        let b = write_fixture("pub global K: u32 = 2;\n");
        assert_ne!(
            policy_source_hash(SCHEME, a.path()).expect("read fixture a"),
            policy_source_hash(SCHEME, b.path()).expect("read fixture b")
        );
    }

    /// shielded-pool-pq SPEC "Off-circuit hashes": every lone `0x0d` goes, only `0x20`
    /// and `0x09` are trimmed, and lines that trimming empties drop off the end.
    #[test]
    fn keccak_canonicalization_follows_the_spec_steps() {
        assert_eq!(
            canonicalize_bytes(b"a\r\rb \t\n\x0bc\x0c  \r\n  \t\n\n"),
            b"ab\n\x0bc\x0c\n"
        );
        assert_eq!(canonicalize_bytes(b""), b"\n");

        let file = write_fixture("fn f() {}  \r\n \n");
        assert_eq!(
            policy_source_hash(HashScheme::KeccakPqspV1, file.path()).expect("read"),
            crate::hash::spec_keccak(&[&tags::POLSRC, b"fn f() {}\n"], 42)
        );
    }

    #[test]
    fn hash_spans_multiple_31_byte_chunks() {
        let long = write_fixture(&"x".repeat(100));
        assert!(policy_source_hash(SCHEME, long.path()).is_ok());
    }
}
