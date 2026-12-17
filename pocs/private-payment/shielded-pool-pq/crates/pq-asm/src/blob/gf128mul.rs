//! The GF(2^128) product (GHASH basis) and the blobs built from its schedule: `gf128mul`, `lib`,
//! `dot_cd` and `dot_mem`.
//!
//! The product body maps the stack `[Q P]` (P on top) to `[Q c]`, `c = P·Q`, for `P, Q < 2^128`.
//! Each operand is split into the 5 residue classes of its bit positions mod 5; 25 integer `MUL`s
//! give exact carry-less class sums, because every 5-bit field holds a count of at most 26 < 32.
//! The 255-bit product is then reduced to 128 bits by `x^128 + x^7 + x^2 + x + 1`. The reduction
//! is linear, so the dot products XOR the unreduced products and reduce once, after the last term.

use super::stk::word_from_bits;

/// The residue-class mask `M_k`: bit `p` set for `p = k mod 5`, as a `PUSH32` line.
fn mask_line(k: usize) -> String {
    let w = word_from_bits(|p| p % 5 == k);
    let hex: String = w.iter().map(|b| format!("{b:02x}")).collect();
    format!("PUSH32 0x{hex}")
}

/// A stack tracker for the product schedule. Unlike [`super::stk::Stk`], a name may occur more
/// than once and resolves to its lowest slot.
struct Prog {
    lines: Vec<String>,
    st: Vec<String>,
}

impl Prog {
    fn e(&mut self, line: &str) {
        self.lines.push(line.to_string());
    }

    /// 1 for the top slot.
    fn depth(&self, name: &str) -> usize {
        let i = self
            .st
            .iter()
            .position(|n| n == name)
            .unwrap_or_else(|| panic!("{name} not live: {:?}", self.st));
        self.st.len() - i
    }

    fn dup(&mut self, name: &str, to: &str) {
        let d = self.depth(name);
        self.e(&format!("DUP{d}"));
        self.st.push(to.to_string());
    }

    fn push(&mut self, line: &str, name: &str) {
        self.e(line);
        self.st.push(name.to_string());
    }

    /// A binary operation: pops two, pushes `name`.
    fn op2(&mut self, op: &str, name: &str) {
        self.e(op);
        self.st.truncate(self.st.len() - 2);
        self.st.push(name.to_string());
    }

    fn swap(&mut self, n: usize) {
        self.e(&format!("SWAP{n}"));
        let len = self.st.len();
        self.st.swap(len - 1, len - 1 - n);
    }

    fn pop(&mut self) {
        self.e("POP");
        self.st.pop();
    }

    fn top_is(&self, names: [&str; 2]) -> bool {
        self.st.ends_with(&names.map(str::to_string))
    }
}

/// The product body, unindented, comments included: `[Q P] -> [Q c]`.
pub(crate) fn body() -> Vec<String> {
    let mut p = Prog {
        lines: Vec::new(),
        st: vec!["Q".to_string(), "P".to_string()],
    };
    // Operand layout, bottom to top: x0 y4 x1 y3 x2 y2 x3 y1 x4 y0 (x from P, y from Q), so the
    // last class's pairs are adjacent.
    for i in 0..5 {
        for (src, k, nm) in [
            ("P", i, format!("x{i}")),
            ("Q", 4 - i, format!("y{}", 4 - i)),
        ] {
            p.dup(src, &nm);
            p.push(&mask_line(k), "m");
            p.op2("AND", &nm);
        }
    }
    p.e("; classes 0..3: z accumulates masked class sums above the operands");
    for c in 0..4 {
        for i in 0..5 {
            p.dup(&format!("x{i}"), "t");
            p.dup(&format!("y{}", (c + 5 - i) % 5), "t");
            p.op2("MUL", "t");
            if i > 0 {
                p.op2("XOR", "t");
            }
        }
        p.push(&mask_line(c), "m");
        p.op2("AND", "t");
        if c > 0 {
            p.op2("XOR", "z");
        } else if let Some(top) = p.st.last_mut() {
            *top = "z".to_string();
        }
    }
    p.e("; sink z under the operands into P's slot");
    let d = p.depth("P");
    p.swap(d - 1);
    p.pop();
    p.e("; class 4: operand pairs consumed in place");
    p.op2("MUL", "acc");
    for i in [3, 2, 1, 0] {
        let (x, y) = (format!("x{i}"), format!("y{}", 4 - i));
        let len = p.st.len();
        let below = &p.st[len - 3..len - 1];
        assert!(
            below == [x.clone(), y.clone()] || below == [y, x],
            "{:?}",
            p.st
        );
        p.swap(2);
        p.op2("MUL", "t");
        p.op2("XOR", "acc");
    }
    p.push(&mask_line(4), "m");
    p.op2("AND", "acc");
    p.op2("XOR", "Z");
    assert!(p.st == ["Q", "Z"], "{:?}", p.st);
    p.e(
        "; reduction 255 -> 128 bits: hi = z>>128, g = hi^hi>>127^hi>>126^hi>>121, r = \
         (z^g^g<<1^g<<2^g<<7) & (2^128-1)",
    );
    p.dup("Z", "z0");
    p.push("PUSH1 0x80", "k");
    p.op2("SHR", "hi");
    // Explicit stack: [z hi].
    for (sh, src) in [(127, 1), (126, 2), (121, 3)] {
        p.push(&format!("DUP{src}"), "t");
        p.push(&format!("PUSH1 {sh}"), "k");
        p.op2("SHR", "t");
    }
    for _ in 0..3 {
        p.op2("XOR", "g");
    }
    for (sh, src) in [(1, 1), (2, 2), (7, 3)] {
        p.push(&format!("DUP{src}"), "t");
        p.push(&format!("PUSH1 {sh}"), "k");
        p.op2("SHL", "t");
    }
    for _ in 0..4 {
        p.op2("XOR", "r");
    }
    p.push(&format!("PUSH16 0x{:032x}", u128::MAX), "m");
    p.op2("AND", "c");
    assert!(p.st.len() == 2 && p.top_is(["Q", "c"]), "{:?}", p.st);
    p.lines
}

/// The body indented and wrapped in the marks `<prefix>_begin` and `<prefix>_end`.
fn marked_body(prefix: &str) -> String {
    let mut out = vec![format!("  .mark {prefix}_begin")];
    out.extend(body().iter().map(|l| format!("  {l}")));
    out.push(format!("  .mark {prefix}_end"));
    out.join("\n")
}

/// The standalone product contract; its blob is the `body_begin..body_end` range.
pub(crate) fn gf128mul(header: &str) -> String {
    let b = marked_body("body");
    let b2 = marked_body("body2");
    format!(
        "; GF(2^128) multiplication, GHASH basis (x^128 + x^7 + x^2 + x + 1, bit i = coefficient \
         of x^i), pure EVM assembly.
{header}
; Calldata 64 B  = a || b           -> returns a*b (32 B).
; Calldata 96 B  = a || b || n      -> benchmark: n >= 1 chained products (x, y) := (y, x*y), \
         returns the last y.
; Any other length, any input >= 2^128, or n = 0 reverts.
; Product body: stack [Q P] (P on top) -> [Q c]. Each operand is split into the 5 residue \
         classes mod 5 (masks M0..M4,
; bits p = k mod 5); 25 MULs give exact carry-less class sums because every 5-bit field holds \
         a count <= 26 < 32.
; Class sums are masked with M_c, XORed into z; the last class consumes the operands in place.
  CALLDATASIZE
  PUSH1 0x40
  EQ
  PUSH2 @single
  JUMPI
  CALLDATASIZE
  PUSH1 0x60
  EQ
  PUSH2 @bench
  JUMPI
fail:
  PUSH0
  PUSH0
  REVERT
single:
  PUSH1 0x20
  CALLDATALOAD
  PUSH0
  CALLDATALOAD
; stack [b a]
  DUP2
  DUP2
  OR
  PUSH1 0x80
  SHR
  PUSH2 @fail
  JUMPI
{b}
  PUSH0
  MSTORE
  PUSH1 0x20
  PUSH0
  RETURN
bench:
  PUSH0
  CALLDATALOAD
  PUSH1 0x20
  CALLDATALOAD
  PUSH1 0x40
  CALLDATALOAD
; stack [a b n]
  DUP1
  ISZERO
  PUSH2 @fail
  JUMPI
  PUSH0
  SUB
; stack [a b k], k = -n mod 2^256
  DUP2
  DUP4
  OR
  PUSH1 0x80
  SHR
  PUSH2 @fail
  JUMPI
loop:
; stack [P Q k]
  SWAP2
.mark loop_begin
{b2}
.mark loop_end
; stack [k Q c] -> [Q c k]
  SWAP1
  SWAP2
  PUSH1 0x01
  ADD
  DUP1
  PUSH2 @loop
  JUMPI
  POP
  PUSH0
  MSTORE
  PUSH1 0x20
  PUSH0
  RETURN
"
    )
}

/// The product subroutine: callers push a return address, Q and P and jump to `libentry`; it
/// returns with Q on top and P·Q below.
pub(crate) fn lib(header: &str) -> String {
    let mut out = vec![
        header.to_string(),
        ".mark begin".to_string(),
        "libentry:".to_string(),
    ];
    out.extend(body().iter().map(|l| format!("  {l}")));
    out.extend(["  SWAP2", "  JUMP", ".mark end"].map(str::to_string));
    out.join("\n") + "\n"
}

/// `sum_i a_i·b_i` with one reduction. Inputs (top first): `n`, `pb`, `pa`; `n >= 1`. `b_i` is
/// the word at memory `pb + 32 i`; `a_i` is the big-endian 16-byte value at calldata
/// `pa + 16 i` when `calldata`, else the word at memory `pa + 32 i`.
pub(crate) fn dot(header: &str, calldata: bool) -> String {
    let lines = body();
    let cut = lines
        .iter()
        .position(|l| l.starts_with("; reduction 255"))
        .expect("the body has a reduction");
    let (prod, red) = lines.split_at(cut);
    let mut out: Vec<String> = ["PUSH0", "LOOP:", "DUP3", "MLOAD", "DUP5"]
        .map(str::to_string)
        .to_vec();
    let load: &[&str] = if calldata {
        &["CALLDATALOAD", "PUSH1 128", "SHR"]
    } else {
        &["MLOAD"]
    };
    out.extend(load.iter().map(|l| (*l).to_string()));
    out.extend_from_slice(prod);
    let step = if calldata { "PUSH1 16" } else { "PUSH1 32" };
    out.extend(
        [
            "SWAP1",
            "POP",
            "XOR",
            "DUP4",
            step,
            "ADD",
            "SWAP4",
            "POP",
            "DUP3",
            "PUSH1 32",
            "ADD",
            "SWAP3",
            "POP",
            "PUSH1 1",
            "DUP3",
            "SUB",
            "SWAP2",
            "POP",
            "DUP2",
            "PCREL @LOOP",
            "JUMPI",
        ]
        .map(str::to_string),
    );
    out.extend_from_slice(red);
    out.extend(["SWAP3", "POP", "POP", "POP"].map(str::to_string));
    let mut text = vec![header.to_string(), ".mark begin".to_string()];
    text.extend(out.into_iter().map(|l| {
        if l.ends_with(':') {
            l
        } else {
            format!("  {l}")
        }
    }));
    text.push(".mark end".to_string());
    text.join("\n") + "\n"
}
