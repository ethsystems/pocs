//! Post-compile check of the assembly blobs inside the compiled runtime.
//!
//! A blob's `PCREL` jumps (`PC PUSH2 d ADD` forward, `PUSH2 d PC SUB` backward) rely on the blob
//! being copied byte for byte, and every blob that calls the product subroutine relies on
//! `dataoffset("lib")`. The blobs are found in the Yul text: every `hex"…"` literal of a
//! `verbatim_*` call, and the literal of `data "lib"`. For each blob this finds its bytes in the
//! code, checks that it is there at least once, and that each PC-relative target lands on a
//! JUMPDEST that is an instruction start of the runtime (the runtime is the compiler's deployed
//! object, found inside the creation code). If
//! the Yul has a `data "lib"` section it checks that it ends the runtime, starts with a JUMPDEST,
//! and that its offset occurs as a PUSH2 immediate of the runtime.

use std::collections::BTreeSet;

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// The hex literal that follows `marker` in `yul`, for every occurrence of `marker`.
fn literals_after(yul: &str, marker: &str) -> Result<Vec<Vec<u8>>, Error> {
    let mut out = Vec::new();
    let mut rest = yul;
    while let Some(at) = rest.find(marker) {
        rest = &rest[at + marker.len()..];
        if let Some(lit) = rest.strip_prefix("hex\"").or_else(|| {
            // verbatim_Ni_Mo(hex"…": the literal follows the opening parenthesis.
            rest.find("(hex\"")
                .filter(|&p| p < 12)
                .map(|p| &rest[p + 1 + 4..])
        }) {
            let lit = lit.strip_prefix("hex\"").unwrap_or(lit);
            let b = lit
                .find('"')
                .and_then(|end| unhex(&lit[..end]))
                .ok_or(Error::BadLiteral)?;
            out.push(b);
        }
    }
    Ok(out)
}

/// (start offset, opcode, PUSH immediate) of every instruction.
fn disassemble(code: &[u8]) -> Vec<(usize, u8, Option<u128>)> {
    let mut out = Vec::new();
    let mut pc = 0;
    while pc < code.len() {
        let op = code[pc];
        if (0x60..=0x7f).contains(&op) {
            let n = usize::from(op - 0x5f);
            let end = (pc + 1 + n).min(code.len());
            let imm = code[pc + 1..end]
                .iter()
                .fold(0u128, |a, &b| a.wrapping_shl(8) | u128::from(b));
            out.push((pc, op, (n <= 16).then_some(imm)));
            pc = end;
        } else {
            out.push((pc, op, None));
            pc += 1;
        }
    }
    out
}

/// The PC-relative targets (blob offsets) of a blob.
fn pcrel_targets(blob: &[u8]) -> Vec<usize> {
    let ins = disassemble(blob);
    let mut targets = Vec::new();
    for w in ins.windows(3) {
        match (w[0], w[1], w[2]) {
            ((p, 0x58, _), (_, 0x61, Some(d)), (_, 0x01, _)) => {
                targets.push(p + d as usize)
            }
            ((_, 0x61, Some(d)), (p, 0x58, _), (_, 0x03, _)) => {
                targets.push(p.wrapping_sub(d as usize))
            }
            _ => {}
        }
    }
    targets
}

/// Checks the blobs the Yul text embeds against the compiled runtime. The JUMPDEST analysis is the
/// one the EVM runs: over the runtime alone.
///
/// `runtime` is the runtime solc reports for an object whose runtime is named `<name>_deployed`;
/// the creation code `code` embeds it byte for byte (immutables are zero in both).
pub(crate) fn check(yul: &str, code: &[u8], runtime: &[u8]) -> Result<(), Error> {
    if !code.windows(runtime.len()).any(|w| w == runtime) {
        return Err(Error::RuntimeNotInCreationCode);
    }
    let lib = literals_after(yul, "data \"lib\" ")?;
    let ins = disassemble(runtime);
    let starts: BTreeSet<usize> = ins.iter().map(|&(p, _, _)| p).collect();
    let is_dest = |at: usize| runtime.get(at) == Some(&0x5b) && starts.contains(&at);
    let mut blobs: Vec<Vec<u8>> = literals_after(yul, "verbatim_")?;
    blobs.extend(lib.iter().cloned());
    blobs.sort();
    blobs.dedup();
    for blob in blobs.iter().filter(|b| !b.is_empty()) {
        let targets = pcrel_targets(blob);
        let mut found = 0;
        for at in (0..runtime.len().saturating_sub(blob.len() - 1))
            .filter(|&i| runtime[i..].starts_with(blob))
        {
            found += 1;
            if !starts.contains(&at) {
                return Err(Error::CopyNotAtInstruction { at });
            }
            for &target in &targets {
                if target >= blob.len() || blob[target] != 0x5b || !is_dest(at + target) {
                    return Err(Error::TargetNotJumpdest { at, target });
                }
            }
        }
        if found == 0 {
            return Err(Error::BlobMissing);
        }
    }
    let Some(lib) = lib.first() else {
        return Ok(());
    };
    let lib_at = runtime
        .len()
        .checked_sub(lib.len())
        .ok_or(Error::LibNotAtEnd)?;
    if !runtime.ends_with(lib) || !is_dest(lib_at) {
        return Err(Error::LibNotAtEnd);
    }
    // dataoffset("lib") is a PUSH2 or PUSH3 immediate of the runtime.
    let referenced = ins.iter().any(|&(_, op, v)| {
        matches!(op, 0x61 | 0x62)
            && v.and_then(|v| usize::try_from(v).ok()) == Some(lib_at)
    });
    if !referenced {
        return Err(Error::LibUnreferenced { lib_at });
    }
    Ok(())
}

/// A blob the compiled code does not carry intact.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("a verbatim or data \"lib\" literal is not an even run of hex digits")]
    BadLiteral,
    #[error("the runtime solc reports is not in the creation code")]
    RuntimeNotInCreationCode,
    #[error("blob copy at {at:#x} is not an instruction start")]
    CopyNotAtInstruction { at: usize },
    #[error("blob copy at {at:#x}: PC-relative target {target:#x} is not a JUMPDEST")]
    TargetNotJumpdest { at: usize, target: usize },
    #[error("a blob is embedded in the Yul but not in the compiled code")]
    BlobMissing,
    #[error("data \"lib\" does not end the runtime or does not start with a JUMPDEST")]
    LibNotAtEnd,
    #[error("no PUSH2 or PUSH3 {lib_at:#x} (dataoffset(\"lib\")) in the runtime")]
    LibUnreferenced { lib_at: usize },
}

#[cfg(test)]
mod tests {
    use super::{
        Error,
        check,
    };

    /// `PC PUSH2 5 ADD` then `STOP`: a forward PC-relative target at blob offset 5.
    const PCREL_TO_STOP: &str = "5861000501 00";

    fn yul_with(blob: &str) -> String {
        format!("verbatim_0i_0o(hex\"{}\")", blob.replace(' ', ""))
    }

    #[test]
    fn a_literal_that_is_not_hex_is_rejected() {
        assert_eq!(check(&yul_with("zz"), &[0], &[0]), Err(Error::BadLiteral));
        assert_eq!(check(&yul_with("abc"), &[0], &[0]), Err(Error::BadLiteral));
    }

    #[test]
    fn a_runtime_outside_the_creation_code_is_rejected() {
        assert_eq!(
            check("", &[1, 2], &[3]),
            Err(Error::RuntimeNotInCreationCode)
        );
    }

    #[test]
    fn a_blob_absent_from_the_runtime_is_rejected() {
        assert_eq!(
            check(&yul_with("aabb"), &[0], &[0]),
            Err(Error::BlobMissing)
        );
    }

    #[test]
    fn a_blob_inside_a_push_immediate_is_rejected() {
        let runtime = [0x61, 0xaa, 0xbb];
        assert_eq!(
            check(&yul_with("aabb"), &runtime, &runtime),
            Err(Error::CopyNotAtInstruction { at: 1 })
        );
    }

    #[test]
    fn a_pc_relative_target_that_is_not_a_jumpdest_is_rejected() {
        let runtime = [0x58, 0x61, 0x00, 0x05, 0x01, 0x00];
        assert_eq!(
            check(&yul_with(PCREL_TO_STOP), &runtime, &runtime),
            Err(Error::TargetNotJumpdest { at: 0, target: 5 })
        );
    }

    #[test]
    fn the_lib_section_must_end_the_runtime_and_be_referenced() {
        let yul = "data \"lib\" hex\"5b00\"";
        let runtime = [0x5b, 0x00, 0x00];
        assert_eq!(check(yul, &runtime, &runtime), Err(Error::LibNotAtEnd));
        let runtime = [0x00, 0x5b, 0x00];
        assert_eq!(
            check(yul, &runtime, &runtime),
            Err(Error::LibUnreferenced { lib_at: 1 })
        );
        let runtime = [0x61, 0x00, 0x04, 0x00, 0x5b, 0x00];
        assert_eq!(check(yul, &runtime, &runtime), Ok(()));
    }
}
