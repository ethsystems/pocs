//! A symbolic stack tracker that emits assembly text.
//!
//! Every `DUPn` and `SWAPn` index is computed from the names of the live stack slots, so a
//! schedule cannot reach the wrong slot. Labels and jumps check that the stack names agree on
//! every edge, and the reach of `DUP` and `SWAP` (16) is checked. Binary operations take `a` =
//! top and `b` = second (`SUB` is `a - b`, `SHL` shifts `b` by `a`). A violated check is a bug in
//! a generator, so it panics; the blob tests run every generator.

use std::collections::HashMap;

/// A big-endian 256-bit immediate.
pub(crate) type Word = [u8; 32];

/// The word whose bit `p` is set exactly when `bit(p)`.
pub(crate) fn word_from_bits(bit: impl Fn(usize) -> bool) -> Word {
    let mut w = [0u8; 32];
    for p in (0..256).filter(|&p| bit(p)) {
        w[31 - p / 8] |= 1 << (p % 8);
    }
    w
}

/// The word with byte `i` (0 = most significant) set to `f(i)`.
pub(crate) fn word_from_bytes(f: impl Fn(usize) -> u8) -> Word {
    std::array::from_fn(f)
}

/// The decimal digits of `w`.
fn decimal(w: &Word) -> String {
    let mut n = w.to_vec();
    let mut digits = Vec::new();
    while n.iter().any(|&b| b != 0) {
        let mut rem = 0u16;
        for b in &mut n {
            let cur = rem << 8 | u16::from(*b);
            *b = u8::try_from(cur / 10)
                .expect("a quotient digit of a byte by 10 fits a byte");
            rem = cur % 10;
        }
        digits.push(char::from(
            b'0' + u8::try_from(rem).expect("a remainder below 10"),
        ));
    }
    digits.iter().rev().collect()
}

/// `(popped, pushed)` of an opcode the generators apply with [`Stk::op`].
fn arity(mnemonic: &str) -> (usize, usize) {
    match mnemonic {
        "ADD" | "SUB" | "MUL" | "AND" | "OR" | "XOR" | "EQ" | "LT" | "GT" | "SHL"
        | "SHR" | "BYTE" | "KECCAK256" => (2, 1),
        "ISZERO" | "NOT" | "CLZ" | "MLOAD" | "CALLDATALOAD" => (1, 1),
        "CALLDATACOPY" => (3, 0),
        "MSTORE" | "MSTORE8" => (2, 0),
        "POP" => (1, 0),
        _ => panic!("no stack arity for {mnemonic}"),
    }
}

/// The emitted lines and the names of the live stack slots, bottom first (`_` for unnamed).
pub(crate) struct Stk {
    pub(crate) st: Vec<String>,
    pub(crate) out: Vec<String>,
    sig: HashMap<String, Vec<String>>,
    dead: bool,
}

impl Stk {
    /// A tracker whose entry stack holds `names`, bottom first.
    pub(crate) fn new(names: &[&str]) -> Self {
        Self {
            st: names.iter().map(|n| (*n).to_string()).collect(),
            out: Vec::new(),
            sig: HashMap::new(),
            dead: false,
        }
    }

    /// Appends `line` as is (headers, marks).
    pub(crate) fn line(&mut self, line: &str) {
        self.out.push(line.to_string());
    }

    fn raw(&mut self, line: &str) {
        self.out.push(format!("  {line}"));
    }

    fn push_unnamed(&mut self) {
        self.st.push("_".to_string());
    }

    /// 1 for the top slot.
    fn depth(&self, name: &str) -> usize {
        let mut at = self.st.iter().enumerate().filter(|(_, n)| *n == name);
        let (i, _) = at
            .next()
            .unwrap_or_else(|| panic!("{name} not live: {:?}", self.st));
        assert!(at.next().is_none(), "{name} ambiguous: {:?}", self.st);
        self.st.len() - i
    }

    fn pop_names(&mut self, n: usize) {
        assert!(self.st.len() >= n, "stack underflow: {:?}", self.st);
        self.st.truncate(self.st.len() - n);
    }

    /// Pushes `v` (`PUSH0` for zero, else the minimal-width `PUSH`).
    pub(crate) fn p(&mut self, v: u128) {
        if v == 0 {
            self.raw("PUSH0");
        } else {
            self.raw(&format!("PUSH {v}"));
        }
        self.push_unnamed();
    }

    /// Pushes the 256-bit `w`.
    pub(crate) fn p_word(&mut self, w: &Word) {
        if w.iter().all(|&b| b == 0) {
            self.raw("PUSH0");
        } else {
            self.raw(&format!("PUSH {}", decimal(w)));
        }
        self.push_unnamed();
    }

    /// Duplicates the slot `name`.
    pub(crate) fn d(&mut self, name: &str) {
        let n = self.depth(name);
        assert!(n <= 16, "DUP{n} of {name}: {:?}", self.st);
        self.raw(&format!("DUP{n}"));
        self.push_unnamed();
    }

    pub(crate) fn dup1(&mut self) {
        self.raw("DUP1");
        self.push_unnamed();
    }

    pub(crate) fn op(&mut self, mnemonic: &str) {
        let (a, b) = arity(mnemonic);
        self.pop_names(a);
        self.raw(mnemonic);
        self.st.extend(std::iter::repeat_n("_".to_string(), b));
    }

    /// `SWAPk` on the raw stack.
    pub(crate) fn swap(&mut self, k: usize) {
        assert!(
            (1..=16).contains(&k) && self.st.len() > k,
            "SWAP{k}: {:?}",
            self.st
        );
        self.raw(&format!("SWAP{k}"));
        let len = self.st.len();
        self.st.swap(len - 1, len - 1 - k);
    }

    /// Names the top slot.
    pub(crate) fn n(&mut self, name: &str) {
        assert!(!self.st.iter().any(|n| n == name), "{name} already live");
        let top = self.st.last_mut().expect("a named slot needs a live top");
        *top = name.to_string();
    }

    /// `name := top`; pops the top.
    pub(crate) fn set(&mut self, name: &str) {
        let k = self.depth(name) - 1;
        assert!(k >= 1, "SET of the top slot {name}");
        self.swap(k);
        self.raw("POP");
        self.st.pop();
        let len = self.st.len();
        self.st[len - k] = name.to_string();
    }

    /// In place `name := name op v`, with the slot `name` below the top: `SWAPk PUSH v op SWAPk`.
    pub(crate) fn upd(&mut self, name: &str, v: u128, mnemonic: &str) {
        let k = self.depth(name) - 1;
        if k == 0 {
            self.p(v);
            self.op(mnemonic);
            return;
        }
        self.swap(k);
        self.p(v);
        self.op(mnemonic);
        self.swap(k);
        let len = self.st.len();
        self.st[len - 1 - k] = name.to_string();
    }

    /// Pushes the address of `label`, position independent.
    pub(crate) fn pc(&mut self, label: &str) {
        self.raw(&format!("PCREL @{label}"));
        self.push_unnamed();
    }

    pub(crate) fn popn(&mut self, n: usize) {
        for _ in 0..n {
            self.raw("POP");
            self.st.pop();
        }
    }

    /// Defines `name`; the stack must agree with every jump to it and with the fallthrough.
    pub(crate) fn label(&mut self, name: &str) {
        if let Some(sig) = self.sig.get(name) {
            if !self.dead {
                assert!(
                    self.st == *sig,
                    "label {name}: fallthrough {:?} vs jumps {sig:?}",
                    self.st
                );
            }
            self.st = sig.clone();
        } else {
            assert!(
                !self.dead,
                "label {name} reached by neither fallthrough nor jump"
            );
            self.sig.insert(name.to_string(), self.st.clone());
        }
        self.dead = false;
        self.out.push(format!("{name}:"));
    }

    /// The stack at a label that only jumps placed later in the code reach.
    pub(crate) fn declare(&mut self, name: &str, names: &[&str]) {
        let names = names.iter().map(|n| (*n).to_string()).collect();
        assert!(
            self.sig.insert(name.to_string(), names).is_none(),
            "{name} declared twice"
        );
    }

    fn edge(&mut self, name: &str) {
        if let Some(sig) = self.sig.get(name) {
            assert!(*sig == self.st, "jump to {name}: {:?} vs {sig:?}", self.st);
        } else {
            self.sig.insert(name.to_string(), self.st.clone());
        }
    }

    /// Unconditional relative jump.
    pub(crate) fn pj(&mut self, name: &str) {
        self.edge(name);
        self.raw(&format!("PCREL @{name}"));
        self.raw("JUMP");
        self.dead = true;
    }

    /// Relative jump if the top is nonzero.
    pub(crate) fn pji(&mut self, name: &str) {
        self.raw(&format!("PCREL @{name}"));
        self.push_unnamed();
        self.pop_names(2);
        self.edge(name);
        self.raw("JUMPI");
    }

    /// `JUMPI` (condition on top) to the address kept in the live slot `addr`.
    pub(crate) fn ji_dup(&mut self, addr: &str, target: &str) {
        self.d(addr);
        self.pop_names(2);
        self.edge(target);
        self.raw("JUMPI");
    }

    /// Calls the product subroutine at the address in slot `lib`: `pushes` pushes Q then P (P
    /// on top); the subroutine returns with Q on top and the product below it.
    pub(crate) fn call(&mut self, lib: &str, ret: &str, pushes: impl FnOnce(&mut Self)) {
        self.pc(ret);
        pushes(self);
        assert!(
            self.st.len() >= 3 && self.st[self.st.len() - 3] == "_",
            "call {ret}: {:?}",
            self.st
        );
        self.d(lib);
        self.raw("JUMP");
        self.return_from_call(ret);
    }

    /// `[.. a b]` -> the product subroutine on `(a, b)`; returns `[.. a·b Q]` with Q on top.
    pub(crate) fn call_top2(&mut self, lib: &str, ret: &str) {
        self.pc(ret);
        self.swap(2);
        self.d(lib);
        self.raw("JUMP");
        self.return_from_call(ret);
    }

    fn return_from_call(&mut self, ret: &str) {
        self.pop_names(4);
        self.push_unnamed();
        self.push_unnamed();
        self.out.push(format!("{ret}:"));
    }

    pub(crate) fn text(&self) -> String {
        self.out.join("\n") + "\n"
    }
}
