//! Calldata wire format of the Binius64 EVM proof (SPEC.md Proof body).
//!
//! All counts derive from [`VkCore`]; the only untrusted counts are the A2 counts, which are
//! bounded by the VK before any length is computed from them. Each `v` must be the exact count
//! the `m` counts force, so a proof cannot move bytes between a tree's values and its siblings.
//! The `m` and `n` counts depend on the query indices, which only the transcript gives: the
//! decoder bounds them, and a verifier that decodes must check them (SPEC.md Verifier checks,
//! check 3). Nothing is allocated while decoding.

mod vk;

use std::fmt;

pub use vk::{
    BiniusProfile,
    DigestWidth,
    MAX_RUNS,
    PiLayout,
    RoundFlags,
    Run,
    TreeShape,
    VkCore,
    VkError,
    VkFields,
    VkFormat,
};

/// Bytes of a field element.
pub const ELEM: usize = 16;
/// Bytes of a T0 or T1 leaf salt.
pub const SALT: usize = 16;
/// Bytes of a nonce on calldata.
pub const NONCE: usize = 5;
/// Bytes of a digest ([`DigestWidth::Keccak208V1`]).
pub const DIGEST_LEN: usize = 26;
/// Trees in stream order: T0, T1, F1..F4, S.
pub const MAX_TREES: usize = 7;
/// Elements of Phase B's terminal message.
pub const TERMINAL: usize = 128;
/// Rounds of the batched terminal check (row 16).
pub const TERMINAL_ROUNDS: usize = 7;
/// Bytes of one A2 entry: m (u8), v (u16), n (u16).
pub const A2_ENTRY: usize = 5;

pub type Elem = [u8; ELEM];
pub type Digest = [u8; DIGEST_LEN];

/// A tree by its index in stream order (T0, T1, F1..F_K, S).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeId(u8);

impl TreeId {
    fn new(t: usize) -> Self {
        Self(u8::try_from(t).expect("a tree index is below MAX_TREES"))
    }

    /// The index in stream order.
    pub fn index(self) -> usize {
        usize::from(self.0)
    }
}

impl fmt::Display for TreeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tree {}", self.0)
    }
}

/// A proof the decoder rejects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("the proof ends inside a section")]
    Truncated,
    #[error("bytes after the proof")]
    Trailing,
    #[error("{0}: m_t is outside 1..=q")]
    BadM(TreeId),
    #[error("{0}: v_t is not the count the m counts force")]
    BadV(TreeId),
    #[error("{0}: n_t exceeds m_t times the sibling levels")]
    BadN(TreeId),
}

/// A section of the proof, as [`EncodeError::Section`] names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Statement,
    InnerF3,
    HoloInner,
    Outer,
    Sigma,
    PhaseA,
    Claims,
    OuterGkr,
    APrime,
    PhaseB,
    TerminalSc,
    Hints,
    Trees,
    Leaves,
}

/// Proof parts the encoder rejects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EncodeError {
    #[error("section {0:?} has the wrong length for the VK")]
    Section(Section),
    #[error("a nonce does not fit the 5-byte wire form")]
    NonceTooLarge,
    #[error("tree counts: {0}")]
    Counts(#[source] DecodeError),
}

/// The `m` of the level below tree `t`, whose values an `F_k` leaf omits (SPEC.md Proof body):
/// T0's for F_1, F_(k−1)'s for F_k, and none for T0, T1 and S. `ms` holds the `m` of the trees
/// before `t`.
fn below(vk: &VkCore, t: usize, ms: &[u8]) -> u8 {
    match t {
        2 => ms[0],
        t if t > 2 && t < 2 + vk.k() => ms[t - 1],
        _ => 0,
    }
}

/// The bounds of tree `t`'s A2 counts, with `below` as [`below`] gives it: `1 ≤ m ≤ q`, `v` the
/// exact value count the `m` counts force, and `n` at most `m` times the sibling levels.
fn check_counts(
    vk: &VkCore,
    t: usize,
    (m, v, n): (u8, u16, u16),
    below: u8,
) -> Result<(), DecodeError> {
    let tr = vk.tree_shapes()[t];
    if m == 0 || usize::from(m) > vk.queries() {
        return Err(DecodeError::BadM(TreeId::new(t)));
    }
    // Every opened leaf sends all its values, but an F-tree leaf omits one per leaf below.
    if (u64::from(m) * tr.values).checked_sub(u64::from(below)) != Some(u64::from(v)) {
        return Err(DecodeError::BadV(TreeId::new(t)));
    }
    if u64::from(n) > u64::from(m) * tr.levels {
        return Err(DecodeError::BadN(TreeId::new(t)));
    }
    Ok(())
}

/// One tree's opening: A2 counts and A3 bytes. `leaves` is, per distinct leaf in increasing
/// index, the salt (T0, T1 only) then the sent values, big-endian, exactly as on the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeOpening<'a> {
    pub m: u8,
    pub v: u16,
    pub leaves: &'a [u8],
    /// n_t digests of DIGEST_LEN bytes, in the order the multiproof walk reads them.
    pub siblings: &'a [u8],
}

/// Borrowed view of a decoded proof. Sections are raw wire bytes (Part M elements little-endian,
/// Part A big-endian).
#[derive(Clone, Debug)]
pub struct Proof<'a> {
    pub statement: &'a [u8],
    pub t0_root: &'a [u8],
    pub inner_f3: &'a [u8],
    pub holo_inner: &'a [u8],
    pub t1_root: &'a [u8],
    pub outer: &'a [u8],
    pub sigma: &'a [u8],
    pub nonce_gamma: u64,
    pub phase_a: &'a [u8],
    pub claims: &'a [u8],
    pub outer_gkr: &'a [u8],
    pub a_prime: &'a [u8],
    pub nonce_r: u64,
    /// M13; walk it with [`Proof::phase_b_rounds`].
    pub phase_b: &'a [u8],
    pub nonce_q: u64,
    pub terminal_sc: &'a [u8],
    pub hints: &'a [u8],
    trees: [TreeOpening<'a>; MAX_TREES],
    tree_count: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct PhaseBRound<'a> {
    pub c: &'a [u8],
    pub root: Option<&'a [u8]>,
    pub terminal: Option<&'a [u8]>,
    pub nonce: Option<u64>,
}

fn take<'a>(s: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (h, t) = s.split_at_checked(n)?;
    *s = t;
    Some(h)
}

/// 5-byte little-endian wire nonce; the verifier absorbs these 5 bytes then 3 zero bytes.
fn nonce_from(b: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w[..NONCE].copy_from_slice(b);
    u64::from_le_bytes(w)
}

fn round<'a>(vk: &VkCore, j: usize, s: &mut &'a [u8]) -> Option<PhaseBRound<'a>> {
    let flags = vk.round_flags(j);
    Some(PhaseBRound {
        c: take(s, ELEM)?,
        root: if flags.root {
            Some(take(s, DIGEST_LEN)?)
        } else {
            None
        },
        terminal: if flags.terminal {
            Some(take(s, ELEM * TERMINAL)?)
        } else {
            None
        },
        nonce: if flags.nonce {
            Some(nonce_from(take(s, NONCE)?))
        } else {
            None
        },
    })
}

fn arr<const N: usize>(c: &[u8]) -> [u8; N] {
    let mut a = [0; N];
    a.copy_from_slice(c);
    a
}

fn elems(b: &[u8]) -> impl Iterator<Item = Elem> {
    b.as_chunks::<ELEM>().0.iter().copied()
}

impl<'a> Proof<'a> {
    /// Rounds j = 1..=D0 of Phase B.
    pub fn phase_b_rounds(&self, vk: &VkCore) -> impl Iterator<Item = PhaseBRound<'a>> {
        let mut s = self.phase_b;
        (1..=vk.d0()).map_while(move |j| round(vk, j, &mut s))
    }

    pub fn trees(&self) -> &[TreeOpening<'a>] {
        &self.trees[..self.tree_count]
    }

    /// Owned copy: `encode(vk, &p.to_parts(vk))` reproduces the decoded bytes.
    pub fn to_parts(&self, vk: &VkCore) -> ProofParts {
        let mut pb = PhaseBParts::default();
        for r in self.phase_b_rounds(vk) {
            pb.c.extend(elems(r.c));
            pb.roots.extend(r.root.map(arr));
            pb.terminal.extend(r.terminal.into_iter().flat_map(elems));
            pb.nonces.extend(r.nonce);
        }
        ProofParts {
            statement: self
                .statement
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| u64::from_le_bytes(*c))
                .collect(),
            t0_root: arr(self.t0_root),
            inner_f3: elems(self.inner_f3).collect(),
            holo_inner: elems(self.holo_inner).collect(),
            t1_root: arr(self.t1_root),
            outer: elems(self.outer).collect(),
            sigma: elems(self.sigma).collect(),
            nonce_gamma: self.nonce_gamma,
            phase_a: elems(self.phase_a).collect(),
            claims: elems(self.claims).collect(),
            outer_gkr: elems(self.outer_gkr).collect(),
            a_prime: elems(self.a_prime).collect(),
            nonce_r: self.nonce_r,
            phase_b: pb,
            nonce_q: self.nonce_q,
            terminal_sc: elems(self.terminal_sc).collect(),
            hints: elems(self.hints).collect(),
            trees: self
                .trees()
                .iter()
                .map(|t| TreeParts {
                    m: t.m,
                    v: t.v,
                    leaves: t.leaves.to_vec(),
                    siblings: t.siblings.as_chunks::<DIGEST_LEN>().0.to_vec(),
                })
                .collect(),
        }
    }
}

impl<'v, 'a> TryFrom<(&'v VkCore, &'a [u8])> for Proof<'a> {
    type Error = DecodeError;

    fn try_from((vk, bytes): (&'v VkCore, &'a [u8])) -> Result<Self, DecodeError> {
        let len = bytes.len() as u64;
        let a2 = vk.a2_offset();
        let nt = vk.tree_count();
        let a3 = vk.a3_offset();
        if len < a3 {
            return Err(DecodeError::Truncated);
        }
        // Every count is bounded by the VK before it sizes anything.
        let trees = vk.tree_shapes();
        let mut counts = [(0u8, 0u16, 0u16); MAX_TREES];
        let mut ms = [0u8; MAX_TREES];
        let mut end = a3;
        let a2 = usize::try_from(a2).map_err(|_| DecodeError::Truncated)?;
        let mut h = bytes.get(a2..).ok_or(DecodeError::Truncated)?;
        for (t, c) in counts.iter_mut().enumerate().take(nt) {
            let e = take(&mut h, A2_ENTRY).ok_or(DecodeError::Truncated)?;
            let (m, v, n) = (
                e[0],
                u16::from_be_bytes([e[1], e[2]]),
                u16::from_be_bytes([e[3], e[4]]),
            );
            check_counts(vk, t, (m, v, n), below(vk, t, &ms))?;
            *c = (m, v, n);
            ms[t] = m;
            end += if trees[t].salted {
                u64::from(m) * SALT as u64
            } else {
                0
            } + u64::from(v) * ELEM as u64
                + u64::from(n) * DIGEST_LEN as u64;
        }
        // The proof ends exactly at the end of A3.
        if len < end {
            return Err(DecodeError::Truncated);
        }
        if len > end {
            return Err(DecodeError::Trailing);
        }

        let mut s = bytes;
        let mut sec: [&[u8]; 15] = [&[]; 15];
        for (d, l) in sec.iter_mut().zip(vk.m_lens()) {
            let l = usize::try_from(l).map_err(|_| DecodeError::Truncated)?;
            *d = take(&mut s, l).ok_or(DecodeError::Truncated)?;
        }
        let hints = take(&mut s, ELEM * (vk.d0() - 6)).ok_or(DecodeError::Truncated)?;
        take(&mut s, A2_ENTRY * nt).ok_or(DecodeError::Truncated)?;
        let mut tr = [TreeOpening::default(); MAX_TREES];
        for t in 0..nt {
            let (m, v, n) = counts[t];
            let sl = if trees[t].salted {
                usize::from(m) * SALT
            } else {
                0
            } + usize::from(v) * ELEM;
            tr[t] = TreeOpening {
                m,
                v,
                leaves: take(&mut s, sl).ok_or(DecodeError::Truncated)?,
                siblings: take(&mut s, usize::from(n) * DIGEST_LEN)
                    .ok_or(DecodeError::Truncated)?,
            };
        }
        if !s.is_empty() {
            return Err(DecodeError::Trailing);
        }
        let (sigma, nonce_gamma) = sec[6].split_at(2 * ELEM);
        Ok(Proof {
            statement: sec[0],
            t0_root: sec[1],
            inner_f3: sec[2],
            holo_inner: sec[3],
            t1_root: sec[4],
            outer: sec[5],
            sigma,
            nonce_gamma: nonce_from(nonce_gamma),
            phase_a: sec[7],
            claims: sec[8],
            outer_gkr: sec[9],
            a_prime: sec[10],
            nonce_r: nonce_from(sec[11]),
            phase_b: sec[12],
            nonce_q: nonce_from(sec[13]),
            terminal_sc: sec[14],
            hints,
            trees: tr,
            tree_count: nt,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PhaseBParts {
    /// D0 values c_1..c_D0.
    pub c: Vec<Elem>,
    /// K roots of F_1..F_K.
    pub roots: Vec<Digest>,
    /// 128 terminal values.
    pub terminal: Vec<Elem>,
    /// D0 - 7 nonces for j = 1..=D0-7.
    pub nonces: Vec<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreeParts {
    pub m: u8,
    pub v: u16,
    /// As [`TreeOpening::leaves`].
    pub leaves: Vec<u8>,
    pub siblings: Vec<Digest>,
}

/// Owned proof content in wire order. Part M elements are the 16 little-endian bytes the
/// challenger absorbs, Part A elements the 16 big-endian bytes the EVM loads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofParts {
    pub statement: Vec<u64>,
    pub t0_root: Digest,
    pub inner_f3: Vec<Elem>,
    pub holo_inner: Vec<Elem>,
    pub t1_root: Digest,
    pub outer: Vec<Elem>,
    /// sigma_T0, sigma_T1.
    pub sigma: Vec<Elem>,
    pub nonce_gamma: u64,
    pub phase_a: Vec<Elem>,
    /// alpha_T0, alpha_T1, v_pre, v_priv, v_dyn.
    pub claims: Vec<Elem>,
    pub outer_gkr: Vec<Elem>,
    pub a_prime: Vec<Elem>,
    pub nonce_r: u64,
    pub phase_b: PhaseBParts,
    pub nonce_q: u64,
    pub terminal_sc: Vec<Elem>,
    /// A1: D0 - 6 elements (rho_1..rho_{D0-7}, e0inv, BE).
    pub hints: Vec<Elem>,
    /// T0, T1, F1..F_K, S.
    pub trees: Vec<TreeParts>,
}

fn put_elems(
    o: &mut Vec<u8>,
    v: &[Elem],
    n: u64,
    name: Section,
) -> Result<(), EncodeError> {
    if v.len() as u64 != n {
        return Err(EncodeError::Section(name));
    }
    v.iter().for_each(|e| o.extend_from_slice(e));
    Ok(())
}

fn put_nonce(o: &mut Vec<u8>, n: u64) -> Result<(), EncodeError> {
    if n >> (8 * NONCE) != 0 {
        return Err(EncodeError::NonceTooLarge);
    }
    o.extend_from_slice(&n.to_le_bytes()[..NONCE]);
    Ok(())
}

/// Writes Part M, A1, A2, A3. The output always decodes with the same `vk`.
pub fn encode(vk: &VkCore, p: &ProofParts) -> Result<Vec<u8>, EncodeError> {
    let l = vk.m_lens();
    let e = ELEM as u64;
    let mut o = Vec::new();
    if p.statement.len() as u64 * 8 != l[0] {
        return Err(EncodeError::Section(Section::Statement));
    }
    p.statement
        .iter()
        .for_each(|w| o.extend_from_slice(&w.to_le_bytes()));
    o.extend_from_slice(&p.t0_root);
    put_elems(&mut o, &p.inner_f3, l[2] / e, Section::InnerF3)?;
    put_elems(&mut o, &p.holo_inner, l[3] / e, Section::HoloInner)?;
    o.extend_from_slice(&p.t1_root);
    put_elems(&mut o, &p.outer, l[5] / e, Section::Outer)?;
    put_elems(&mut o, &p.sigma, 2, Section::Sigma)?;
    put_nonce(&mut o, p.nonce_gamma)?;
    put_elems(&mut o, &p.phase_a, l[7] / e, Section::PhaseA)?;
    put_elems(&mut o, &p.claims, 5, Section::Claims)?;
    put_elems(&mut o, &p.outer_gkr, l[9] / e, Section::OuterGkr)?;
    put_elems(&mut o, &p.a_prime, l[10] / e, Section::APrime)?;
    put_nonce(&mut o, p.nonce_r)?;
    let b = &p.phase_b;
    let d0 = vk.d0();
    if b.c.len() != d0
        || b.roots.len() != vk.k()
        || b.terminal.len() != TERMINAL
        || b.nonces.len() != d0 - 7
    {
        return Err(EncodeError::Section(Section::PhaseB));
    }
    let (mut ri, mut ni) = (0, 0);
    for j in 1..=d0 {
        let flags = vk.round_flags(j);
        o.extend_from_slice(&b.c[j - 1]);
        if flags.root {
            o.extend_from_slice(&b.roots[ri]);
            ri += 1;
        }
        if flags.terminal {
            b.terminal.iter().for_each(|x| o.extend_from_slice(x));
        }
        if flags.nonce {
            put_nonce(&mut o, b.nonces[ni])?;
            ni += 1;
        }
    }
    put_nonce(&mut o, p.nonce_q)?;
    put_elems(&mut o, &p.terminal_sc, 14, Section::TerminalSc)?;
    put_elems(&mut o, &p.hints, vk.d0() as u64 - 6, Section::Hints)?;
    let shape = vk.tree_shapes();
    if p.trees.len() != vk.tree_count() {
        return Err(EncodeError::Section(Section::Trees));
    }
    let ms: Vec<u8> = p.trees.iter().map(|tp| tp.m).collect();
    for (t, tp) in p.trees.iter().enumerate() {
        let n = u16::try_from(tp.siblings.len())
            .map_err(|_| EncodeError::Counts(DecodeError::BadN(TreeId::new(t))))?;
        check_counts(vk, t, (tp.m, tp.v, n), below(vk, t, &ms))
            .map_err(EncodeError::Counts)?;
        let want = if shape[t].salted {
            usize::from(tp.m) * SALT
        } else {
            0
        } + usize::from(tp.v) * ELEM;
        if tp.leaves.len() != want {
            return Err(EncodeError::Section(Section::Leaves));
        }
        o.push(tp.m);
        o.extend_from_slice(&tp.v.to_be_bytes());
        o.extend_from_slice(&n.to_be_bytes());
    }
    for tp in &p.trees {
        o.extend_from_slice(&tp.leaves);
        tp.siblings.iter().for_each(|d| o.extend_from_slice(d));
    }
    Ok(o)
}

/// The 4-byte revert code of a verifier check ID: the ID's ASCII with `.` and `_`
/// dropped, `γ` written `g` and `′` written `'`, NUL-padded on the right. `2.r′` → `2r'`,
/// `2.r_12` → `2r12`, `7.F1` → `7F1`, `1a` → `1a`.
pub fn check_code(id: &str) -> Option<[u8; 4]> {
    let mut code = [0u8; 4];
    let mut n = 0;
    for c in id.chars() {
        let b = match c {
            '.' | '_' => continue,
            'γ' => b'g',
            '′' => b'\'',
            c if c.is_ascii_alphanumeric() => c as u8,
            _ => return None,
        };
        *code.get_mut(n)? = b;
        n += 1;
    }
    (n > 0).then_some(code)
}
