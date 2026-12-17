//! The position-independent blobs of `pq-yulgen` and the small, total EVM assembler that builds
//! them.
//!
//! The generators of [`Blob`] write each blob's assembly listing, and the assembler turns it into
//! the bytes that `pq-yulgen` embeds into Yul verbatim. The assembler supports only what the
//! listings use.
//!
//! Syntax, one item per line, `;` starts a comment:
//! - `MNEMONIC`: any opcode name (`DUPn`, `SWAPn`, `PUSHn`, `LOGn` included);
//! - `PUSHn 0xHEX|DEC`: explicit width, the value must fit `n` bytes;
//! - `PUSH 0xHEX|DEC`: minimal width (`PUSH0` for zero);
//! - `PUSH2 @label`: absolute 2-byte label address;
//! - `label:`: defines the label and emits `JUMPDEST`;
//! - `PCREL @label`: label address relative to the program counter (5 bytes), so that code
//!   copied to an unknown address still jumps correctly;
//! - `.mark name`: zero-size marker that delimits a range.

mod blob;

use std::collections::HashMap;

pub use blob::Blob;

/// Why a source did not assemble, or a range could not be extracted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The mnemonic is not an opcode.
    #[error("line {line}: unknown mnemonic {token:?}")]
    UnknownMnemonic { line: usize, token: String },
    /// The operand is not a number (or a label where only a number fits).
    #[error("line {line}: bad operand {token:?}")]
    BadOperand { line: usize, token: String },
    /// The operand does not fit 256 bits or the explicit `PUSHn` width.
    #[error("line {line}: operand {token:?} does not fit {mnemonic}")]
    OperandTooLarge {
        line: usize,
        token: String,
        mnemonic: String,
    },
    /// The item has too many or too few operands.
    #[error("line {line}: wrong operand count for {token:?}")]
    OperandCount { line: usize, token: String },
    /// The label name is empty, has other than alphanumerics and `_`, or is an opcode name.
    #[error("line {line}: bad label {name:?}")]
    BadLabel { line: usize, name: String },
    /// Two labels share a name.
    #[error("line {line}: duplicate label {name}")]
    DuplicateLabel { line: usize, name: String },
    /// Two marks share a name.
    #[error("line {line}: duplicate mark {name}")]
    DuplicateMark { line: usize, name: String },
    /// A jump names a label that is never defined.
    #[error("line {line}: undefined label {name}")]
    UndefinedLabel { line: usize, name: String },
    /// Labels are `PUSH2` operands, so the code must stay below 64 KiB.
    #[error("code too large for PUSH2 labels")]
    CodeTooLarge,
    /// A requested range names a mark the source does not define.
    #[error("missing mark {name:?}")]
    MissingMark { name: String },
    /// The begin mark is after the end mark.
    #[error("marks {begin:?} and {end:?} are out of order")]
    MarksOutOfOrder { begin: String, end: String },
    /// A fixed label address inside a range breaks once the range moves.
    #[error("absolute label @{label} at {pc:#x} inside a relocatable range")]
    AbsoluteLabelInRange { label: String, pc: usize },
    /// A `PCREL` target outside the range breaks once the range moves.
    #[error("PCREL @{label} at {pc:#x} leaves the range")]
    PcRelLeavesRange { label: String, pc: usize },
}

/// An assembled source: the bytes plus what range extraction needs to check them.
#[derive(Debug)]
pub struct Program {
    code: Vec<u8>,
    labels: HashMap<String, usize>,
    marks: HashMap<String, usize>,
    /// `(pc, label, is_pcrel)` of every label reference.
    refs: Vec<(usize, String, bool)>,
}

enum Item {
    Label(String),
    Mark(String),
    Op(u8),
    Push(Vec<u8>),
    PushLabel(String),
    PcRel(String),
}

const BASE: &[(&str, u8)] = &[
    ("STOP", 0x00),
    ("ADD", 0x01),
    ("MUL", 0x02),
    ("SUB", 0x03),
    ("DIV", 0x04),
    ("SDIV", 0x05),
    ("MOD", 0x06),
    ("SMOD", 0x07),
    ("ADDMOD", 0x08),
    ("MULMOD", 0x09),
    ("EXP", 0x0A),
    ("SIGNEXTEND", 0x0B),
    ("LT", 0x10),
    ("GT", 0x11),
    ("SLT", 0x12),
    ("SGT", 0x13),
    ("EQ", 0x14),
    ("ISZERO", 0x15),
    ("AND", 0x16),
    ("OR", 0x17),
    ("XOR", 0x18),
    ("NOT", 0x19),
    ("BYTE", 0x1A),
    ("SHL", 0x1B),
    ("SHR", 0x1C),
    ("SAR", 0x1D),
    ("CLZ", 0x1E),
    ("KECCAK256", 0x20),
    ("ADDRESS", 0x30),
    ("BALANCE", 0x31),
    ("ORIGIN", 0x32),
    ("CALLER", 0x33),
    ("CALLVALUE", 0x34),
    ("CALLDATALOAD", 0x35),
    ("CALLDATASIZE", 0x36),
    ("CALLDATACOPY", 0x37),
    ("CODESIZE", 0x38),
    ("CODECOPY", 0x39),
    ("GASPRICE", 0x3A),
    ("EXTCODESIZE", 0x3B),
    ("EXTCODECOPY", 0x3C),
    ("RETURNDATASIZE", 0x3D),
    ("RETURNDATACOPY", 0x3E),
    ("EXTCODEHASH", 0x3F),
    ("BLOCKHASH", 0x40),
    ("COINBASE", 0x41),
    ("TIMESTAMP", 0x42),
    ("NUMBER", 0x43),
    ("DIFFICULTY", 0x44),
    ("PREVRANDAO", 0x44),
    ("GASLIMIT", 0x45),
    ("CHAINID", 0x46),
    ("SELFBALANCE", 0x47),
    ("BASEFEE", 0x48),
    ("BLOBHASH", 0x49),
    ("BLOBBASEFEE", 0x4A),
    ("POP", 0x50),
    ("MLOAD", 0x51),
    ("MSTORE", 0x52),
    ("MSTORE8", 0x53),
    ("SLOAD", 0x54),
    ("SSTORE", 0x55),
    ("JUMP", 0x56),
    ("JUMPI", 0x57),
    ("PC", 0x58),
    ("MSIZE", 0x59),
    ("GAS", 0x5A),
    ("JUMPDEST", 0x5B),
    ("TLOAD", 0x5C),
    ("TSTORE", 0x5D),
    ("MCOPY", 0x5E),
    ("PUSH0", 0x5F),
    ("CREATE", 0xF0),
    ("CALL", 0xF1),
    ("CALLCODE", 0xF2),
    ("RETURN", 0xF3),
    ("DELEGATECALL", 0xF4),
    ("CREATE2", 0xF5),
    ("STATICCALL", 0xFA),
    ("REVERT", 0xFD),
    ("INVALID", 0xFE),
    ("SELFDESTRUCT", 0xFF),
];

/// `n` of a `<prefix>n` mnemonic, in `lo..=hi`, written in plain decimal.
fn indexed(m: &str, prefix: &str, lo: u8, hi: u8) -> Option<u8> {
    let d = m.strip_prefix(prefix)?;
    let plain =
        d.bytes().all(|b| b.is_ascii_digit()) && (d.len() == 1 || !d.starts_with('0'));
    d.parse().ok().filter(|n| plain && (lo..=hi).contains(n))
}

/// The opcode of an upper-case mnemonic.
fn opcode(m: &str) -> Option<u8> {
    if let Some((_, op)) = BASE.iter().find(|(name, _)| *name == m) {
        return Some(*op);
    }
    indexed(m, "PUSH", 1, 32)
        .map(|n| 0x5F + n)
        .or_else(|| indexed(m, "DUP", 1, 16).map(|n| 0x7F + n))
        .or_else(|| indexed(m, "SWAP", 1, 16).map(|n| 0x8F + n))
        .or_else(|| indexed(m, "LOG", 0, 4).map(|n| 0xA0 + n))
}

/// Big-endian bytes without leading zeros of a `0x` hex or decimal literal of at most 256 bits.
fn parse_value(tok: &str, line: usize, mnemonic: &str) -> Result<Vec<u8>, Error> {
    let bad = || Error::BadOperand {
        line,
        token: tok.to_string(),
    };
    let mut bytes =
        if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
            let mut nibbles = hex
                .chars()
                .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
                .collect::<Option<Vec<u8>>>()
                .filter(|n| !n.is_empty())
                .ok_or_else(bad)?;
            if nibbles.len() % 2 == 1 {
                nibbles.insert(0, 0);
            }
            nibbles
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[h, l]| h << 4 | l)
                .collect()
        } else {
            if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            let mut acc: Vec<u8> = Vec::new();
            for d in tok.bytes().map(|b| b - b'0') {
                let mut carry = u16::from(d);
                for byte in acc.iter_mut().rev() {
                    let [lo, hi] = (u16::from(*byte) * 10 + carry).to_le_bytes();
                    *byte = lo;
                    carry = u16::from(hi);
                }
                if carry > 0 {
                    acc.insert(0, u8::try_from(carry).map_err(|_| bad())?);
                }
            }
            acc
        };
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    bytes.drain(..zeros);
    if bytes.len() > 32 {
        let (token, mnemonic) = (tok.to_string(), mnemonic.to_string());
        return Err(Error::OperandTooLarge {
            line,
            token,
            mnemonic,
        });
    }
    Ok(bytes)
}

fn parse_line(s: &str, line: usize) -> Result<Option<Item>, Error> {
    let s = s.split(';').next().unwrap_or_default().trim();
    let t: Vec<&str> = s.split_whitespace().collect();
    let Some(&head) = t.first() else {
        return Ok(None)
    };
    let count = || Error::OperandCount {
        line,
        token: head.to_string(),
    };
    let label_ref = |tok: &str| tok.strip_prefix('@').map(str::to_string);
    if let (Some(name), true) = (s.strip_suffix(':'), t.len() == 1) {
        let ok = !name.replace('_', "").is_empty()
            && name.chars().all(|c| c == '_' || c.is_alphanumeric())
            && opcode(&name.to_ascii_uppercase()).is_none();
        return if ok {
            Ok(Some(Item::Label(name.to_string())))
        } else {
            Err(Error::BadLabel {
                line,
                name: name.to_string(),
            })
        };
    }
    let [_, args @ ..] = t.as_slice() else {
        return Ok(None)
    };
    let m = head.to_ascii_uppercase();
    if m == "PCREL" {
        return match args {
            [tok] => label_ref(tok)
                .map(|l| Some(Item::PcRel(l)))
                .ok_or_else(count),
            _ => Err(count()),
        };
    }
    if head == ".mark" {
        return match args {
            [name] => Ok(Some(Item::Mark((*name).to_string()))),
            _ => Err(count()),
        };
    }
    let op = opcode(&m);
    let is_push = m == "PUSH" || (m.starts_with("PUSH") && op.is_some() && m != "PUSH0");
    if is_push {
        let [tok] = args else { return Err(count()) };
        let bad = || Error::BadOperand {
            line,
            token: (*tok).to_string(),
        };
        if let Some(label) = label_ref(tok) {
            return if m == "PUSH" || m == "PUSH2" {
                Ok(Some(Item::PushLabel(label)))
            } else {
                Err(bad())
            };
        }
        let mut value = parse_value(tok, line, &m)?;
        if m == "PUSH" {
            return Ok(Some(match value.is_empty() {
                true => Item::Op(0x5F),
                false => Item::Push(value),
            }));
        }
        let width = indexed(&m, "PUSH", 1, 32).ok_or_else(bad)?;
        let pad = usize::from(width).checked_sub(value.len()).ok_or_else(|| {
            let (token, mnemonic) = ((*tok).to_string(), m.clone());
            Error::OperandTooLarge {
                line,
                token,
                mnemonic,
            }
        })?;
        value.splice(..0, std::iter::repeat_n(0, pad));
        Ok(Some(Item::Push(value)))
    } else if let (Some(op), false) = (op, m.starts_with("PUSH") && m != "PUSH0") {
        if args.is_empty() {
            Ok(Some(Item::Op(op)))
        } else {
            Err(count())
        }
    } else {
        Err(Error::UnknownMnemonic {
            line,
            token: head.to_string(),
        })
    }
}

fn size(item: &Item) -> usize {
    match item {
        Item::Label(_) | Item::Op(_) => 1,
        Item::Mark(_) => 0,
        Item::Push(v) => 1 + v.len(),
        Item::PcRel(_) => 5,
        Item::PushLabel(_) => 3,
    }
}

/// Assembles `src`; every failure names the line and the offending token.
pub fn assemble(src: &str) -> Result<Program, Error> {
    let mut items = Vec::new();
    for (i, raw) in src.lines().enumerate() {
        if let Some(item) = parse_line(raw, i + 1)? {
            items.push((item, i + 1));
        }
    }
    let (mut pc, mut labels, mut marks) = (0, HashMap::new(), HashMap::new());
    for (item, line) in &items {
        match item {
            Item::Label(n) if labels.insert(n.clone(), pc).is_some() => {
                return Err(Error::DuplicateLabel {
                    line: *line,
                    name: n.clone(),
                });
            }
            Item::Mark(n) if marks.insert(n.clone(), pc).is_some() => {
                return Err(Error::DuplicateMark {
                    line: *line,
                    name: n.clone(),
                });
            }
            _ => {}
        }
        pc += size(item);
    }
    if pc > 0xFFFF {
        return Err(Error::CodeTooLarge);
    }
    let (mut code, mut refs) = (Vec::new(), Vec::new());
    for (item, line) in &items {
        let here = code.len();
        let target = |name: &String| {
            labels
                .get(name)
                .copied()
                .ok_or_else(|| Error::UndefinedLabel {
                    line: *line,
                    name: name.clone(),
                })
        };
        let be16 = |v: usize| {
            u16::try_from(v)
                .map(u16::to_be_bytes)
                .map_err(|_| Error::CodeTooLarge)
        };
        match item {
            Item::Label(_) => code.push(0x5B),
            Item::Mark(_) => {}
            Item::Op(op) => code.push(*op),
            Item::Push(v) => {
                code.push(0x5F + u8::try_from(v.len()).map_err(|_| Error::CodeTooLarge)?);
                code.extend_from_slice(v);
            }
            Item::PushLabel(n) => {
                code.push(0x61);
                code.extend_from_slice(&be16(target(n)?)?);
                refs.push((here, n.clone(), false));
            }
            Item::PcRel(n) => {
                let t = target(n)?;
                if t >= here {
                    // PC PUSH2 d ADD: PC reads `here`, so d = t - here.
                    code.extend_from_slice(&[0x58, 0x61]);
                    code.extend_from_slice(&be16(t - here)?);
                    code.push(0x01);
                } else {
                    // PUSH2 d PC SUB: PC reads `here + 3`, so d = here + 3 - t.
                    code.push(0x61);
                    code.extend_from_slice(&be16(here + 3 - t)?);
                    code.extend_from_slice(&[0x58, 0x03]);
                }
                refs.push((here, n.clone(), true));
            }
        }
    }
    Ok(Program {
        code,
        labels,
        marks,
        refs,
    })
}

impl Program {
    /// All assembled bytes.
    pub fn code(&self) -> &[u8] {
        &self.code
    }

    /// The bytes between marks `begin` and `end`. The range is meant to be copied elsewhere, so
    /// it may hold no absolute label push and every `PCREL` target must lie inside it.
    pub fn pic_range(&self, begin: &str, end: &str) -> Result<Vec<u8>, Error> {
        let mark = |name: &str| {
            self.marks
                .get(name)
                .copied()
                .ok_or_else(|| Error::MissingMark {
                    name: name.to_string(),
                })
        };
        let (lo, hi) = (mark(begin)?, mark(end)?);
        if lo > hi {
            return Err(Error::MarksOutOfOrder {
                begin: begin.to_string(),
                end: end.to_string(),
            });
        }
        for (pc, label, pcrel) in &self.refs {
            if !(lo..hi).contains(pc) {
                continue;
            }
            if !pcrel {
                return Err(Error::AbsoluteLabelInRange {
                    label: label.clone(),
                    pc: *pc,
                });
            }
            if !self.labels.get(label).is_some_and(|t| (lo..hi).contains(t)) {
                return Err(Error::PcRelLeavesRange {
                    label: label.clone(),
                    pc: *pc,
                });
            }
        }
        Ok(self.code.get(lo..hi).unwrap_or_default().to_vec())
    }
}
