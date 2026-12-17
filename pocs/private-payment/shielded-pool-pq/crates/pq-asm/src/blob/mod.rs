//! The generators of the verifier's position-independent blobs.
//!
//! Each [`Blob`] has a generator that writes its assembly listing; [`Blob::body`] assembles the
//! listing and extracts the blob between its marks. The blobs share fixed memory addresses, which
//! `pq-yulgen` reserves:
//!
//! | address  | name    | contents |
//! |----------|---------|----------|
//! | `0x080`  | `NODE`  | hash input of a Merkle node (64 B; tag byte 0x01 at `NODE`) |
//! | `0x0C0`  | `FRAME` | 16 words: the walk's frame, Phase B's frame, the fold's descriptor |
//! | `0x2C0`  | `ST`    | challenger state: `ST_BLEN`, `ST_SIDX`, `ST_MODE`, `ST_SBUF` |
//! | `0x340`  | `W`     | 16 scratch words of the coset fold |
//! | `0x540`  | `S2T`   | 8 words: `s(2t)` of the Gao–Mateer basis, `t < 2^(a-1)` |
//! | `0x640`  | `FS`    | challenger buffer: tag byte 0x02, then the pending input (0x1000 B in all) |
//! | `0x1640` | `LEAF`  | leaf hash buffer: tag byte 0x00, then the values |

mod fold;
mod gf128mul;
mod replay;
mod rounds;
mod stk;
mod terminal;
mod walk;

use crate::assemble;

const NODE: u128 = 0x80;
const FRAME: u128 = 0xC0;
const ST_BLEN: u128 = 0x2C0;
const ST_SIDX: u128 = 0x2E0;
const ST_MODE: u128 = 0x300;
const ST_SBUF: u128 = 0x320;
const W: u128 = 0x340;
const S2T: u128 = 0x540;
const FS: u128 = 0x640;
const FS_SIZE: u128 = 0x1000;
const LEAF: u128 = FS + FS_SIZE;
const M128: u128 = u128::MAX;

/// The Gao–Mateer byte tables the fold and terminal blobs read: `⌈(D0 + R) / 8⌉ = 4` at
/// `D0 = 20`, the one `D0` of the generator.
const GM_TABLES: u128 = 4;

/// A position-independent blob of the verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blob {
    /// The GF(2^128) product (GHASH basis), stack `[Q P] -> [Q P·Q]`, 544 gas: the
    /// `body_begin..body_end` range of a standalone product contract.
    Gf128Mul,
    /// The product as a subroutine: push a return address, Q and P, jump; it returns with Q on
    /// top and P·Q below.
    Lib,
    /// The sorted stack multiproof walk.
    Walk,
    /// Sumcheck rounds of the opening.
    RoundsSc,
    /// Transcript-only rounds (the terminal rounds).
    RoundsTr,
    /// Phase B rounds with grinds.
    RoundsPb,
    /// MLE-check rounds of the outer GKR.
    RoundsMl,
    /// Degree-1 sumcheck rounds of the outer GKR.
    RoundsD1,
    /// A dot product over GF(2^128) of calldata and memory elements, reduced once.
    DotCd,
    /// A dot product over GF(2^128) of memory elements, reduced once.
    DotMem,
    /// The coset fold of an F-tree: arity 4, four GM tables.
    Fold,
    /// The batched terminal check: four GM tables.
    Terminal,
    /// The front end's run-table replay interpreter for a 32-byte `KeccakFs`.
    ReplayT32,
}

impl Blob {
    /// Every blob.
    pub fn all() -> [Self; 13] {
        [
            Self::Gf128Mul,
            Self::Lib,
            Self::Walk,
            Self::RoundsSc,
            Self::RoundsTr,
            Self::RoundsPb,
            Self::RoundsMl,
            Self::RoundsD1,
            Self::DotCd,
            Self::DotMem,
            Self::Fold,
            Self::Terminal,
            Self::ReplayT32,
        ]
    }

    /// The blob's name, e.g. `fold_a4_t4`.
    pub fn name(self) -> String {
        match self {
            Self::Gf128Mul => "gf128mul".into(),
            Self::Lib => "lib".into(),
            Self::Walk => "walk".into(),
            Self::RoundsSc => "rounds_sc".into(),
            Self::RoundsTr => "rounds_tr".into(),
            Self::RoundsPb => "rounds_pb".into(),
            Self::RoundsMl => "rounds_ml".into(),
            Self::RoundsD1 => "rounds_d1".into(),
            Self::DotCd => "dot_cd".into(),
            Self::DotMem => "dot_mem".into(),
            Self::Fold => "fold_a4_t4".into(),
            Self::Terminal => "terminal_t4".into(),
            Self::ReplayT32 => "replay_t32".into(),
        }
    }

    /// The marks that delimit the blob in its listing.
    fn marks(self) -> (&'static str, &'static str) {
        match self {
            Self::Gf128Mul => ("body_begin", "body_end"),
            _ => ("begin", "end"),
        }
    }

    /// The assembly listing.
    fn listing(self) -> String {
        let (begin, end) = self.marks();
        let header = format!("; pq-asm blob {}, the {begin}..{end} range.", self.name());
        match self {
            Self::Gf128Mul => gf128mul::gf128mul(&header),
            Self::Lib => gf128mul::lib(&header),
            Self::Walk => walk::walk(&header),
            Self::RoundsSc => rounds::sc(&header, true),
            Self::RoundsTr => rounds::sc(&header, false),
            Self::RoundsPb => rounds::pb(&header),
            Self::RoundsMl => rounds::gkr(&header, true),
            Self::RoundsD1 => rounds::gkr(&header, false),
            Self::DotCd => gf128mul::dot(&header, true),
            Self::DotMem => gf128mul::dot(&header, false),
            Self::Fold => fold::fold(&header),
            Self::Terminal => terminal::terminal(&header),
            Self::ReplayT32 => replay::replay(&header),
        }
    }

    /// The blob's bytes: its listing assembled, between its marks.
    pub fn body(self) -> Vec<u8> {
        let (begin, end) = self.marks();
        assemble(&self.listing())
            .and_then(|p| p.pic_range(begin, end))
            .expect("every generated listing assembles; the blob tests pin each body")
    }

    /// [`Self::body`] as lowercase hex, for a Yul `hex"…"` literal.
    pub fn hex(self) -> String {
        self.body().iter().map(|b| format!("{b:02x}")).collect()
    }
}
