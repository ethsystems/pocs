//! `H(tag, x) = SHA-256(T ‖ T ‖ x)` with `T = SHA-256(zone_id ‖ tag)` (SPEC 4.1).

pub type Hash = [u8; 32];

/// `u64(chain id) ‖ policy contract address`.
pub type ZoneId = [u8; 28];

pub const fn zone_id(chain_id: u64, policy: [u8; 20]) -> ZoneId {
    let mut id = [0u8; 28];
    let c = chain_id.to_be_bytes();
    let mut i = 0;
    while i < 28 {
        id[i] = if i < 8 { c[i] } else { policy[i - 8] };
        i += 1;
    }
    id
}

macro_rules! tags {
    ($($v:ident = $s:literal),+ $(,)?) => {
        /// The labels of SPEC 4.3.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        pub enum Tag { $($v),+ }
        impl Tag {
            pub const ALL: &'static [Tag] = &[$(Tag::$v),+];
            pub const fn label(self) -> &'static str {
                match self { $(Tag::$v => $s),+ }
            }
        }
    };
}

tags! {
    Node = "zone/node",
    Nk = "zone/nk",
    Lock = "zone/lock",
    Deposit = "zone/deposit",
    Owner = "zone/owner",
    Joint = "zone/joint",
    Note = "zone/note",
    Nf = "zone/nf",
    Pad = "zone/pad",
    Match = "zone/match",
    Auth = "zone/auth",
    Day = "zone/day",
    DayKey = "zone/daykey",
    Points = "zone/points",
    Member = "zone/member",
    Listing = "zone/listing",
    Asset = "zone/asset",
    Update = "zone/update",
    Inbox = "zone/inbox",
    Price = "zone/price",
    Data = "zone/data",
    History = "zone/history",
    Root = "zone/root",
    Grant = "zone/grant",
}

/// Tagged hasher for one zone: the state after `T ‖ T` for each tag, and the roots of
/// empty sparse Merkle subtrees. `new` is a `const fn`, so a guest gets both as constants;
/// at run time every block goes through `sha2::compress256`, which RISC Zero accelerates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneHasher {
    zone_id: ZoneId,
    /// Midstates as `sha2` keeps them (native words), and as RISC Zero's accelerator takes
    /// them (words whose memory bytes are big-endian).
    mid: [[u32; 8]; TAGS],
    mid_be: [[u32; 8]; TAGS],
    empty: [Hash; SMT_DEPTH + 1],
}

const TAGS: usize = Tag::ALL.len();
const SMT_DEPTH: usize = 256;

/// The state after `T ‖ T`, with `T = SHA-256(msg[..len])`.
const fn midstate(msg: &[u8; 55], len: usize) -> [u32; 8] {
    let t = digest(&sha::compress(sha::IV, &sha::pad_short(msg, len)));
    let mut tt = [0u8; 64];
    let mut k = 0;
    while k < 32 {
        tt[k] = t[k];
        tt[32 + k] = t[k];
        k += 1;
    }
    sha::compress(sha::IV, &tt)
}

/// `mid` in the accelerator's layout: words whose memory bytes are big-endian.
const fn to_be(mid: [u32; 8]) -> [u32; 8] {
    let mut out = [0u32; 8];
    let mut k = 0;
    while k < 8 {
        out[k] = mid[k].to_be();
        k += 1;
    }
    out
}

/// The label of the cross-zone match identifier. It names no zone, so both zones of a deal
/// compute one value (README, "Cross-zone extension").
pub const CROSS_LABEL: &str = "eez-member/xmatch";

/// The midstate of `T ‖ T` with `T = SHA-256(CROSS_LABEL)`, in each layout.
const CROSS_MID: [u32; 8] = {
    let label = CROSS_LABEL.as_bytes();
    let mut msg = [0u8; 55];
    let mut k = 0;
    while k < label.len() {
        msg[k] = label[k];
        k += 1;
    }
    midstate(&msg, k)
};
const CROSS_MID_BE: [u32; 8] = to_be(CROSS_MID);

/// `H_x(x) = SHA-256(T ‖ T ‖ x)` with `T = SHA-256("eez-member/xmatch")`: a tagged hash
/// bound to no zone, for the `match_id` of a cross-zone deal.
pub fn cross_hash(parts: &[&[u8]]) -> Hash {
    let mut s = Stream {
        state: if ACCEL { CROSS_MID_BE } else { CROSS_MID },
        buf: Blocks([[0; 64]]),
        buffered: 0,
        len: 64,
    };
    for p in parts {
        s.update(p);
    }
    s.finalize()
}

impl ZoneHasher {
    pub const fn new(zone_id: ZoneId) -> Self {
        let mut mid = [[0u32; 8]; TAGS];
        let mut i = 0;
        while i < TAGS {
            let label = Tag::ALL[i].label().as_bytes();
            let mut msg = [0u8; 55];
            let mut k = 0;
            while k < 28 {
                msg[k] = zone_id[k];
                k += 1;
            }
            while k < 28 + label.len() {
                msg[k] = label[k - 28];
                k += 1;
            }
            mid[i] = midstate(&msg, k);
            i += 1;
        }
        let mut empty = [[0u8; 32]; SMT_DEPTH + 1];
        let node = mid[Tag::Node as usize];
        let mut h = 0;
        while h < SMT_DEPTH {
            let mut b = [0u8; 64];
            let mut k = 0;
            while k < 32 {
                b[k] = empty[h][k];
                b[32 + k] = empty[h][k];
                k += 1;
            }
            empty[h + 1] = digest(&sha::compress(sha::compress(node, &b), &sha::PAD_128));
            h += 1;
        }
        let mut mid_be = [[0u32; 8]; TAGS];
        i = 0;
        while i < TAGS {
            mid_be[i] = to_be(mid[i]);
            i += 1;
        }
        Self {
            zone_id,
            mid,
            mid_be,
            empty,
        }
    }

    pub fn zone_id(&self) -> &ZoneId {
        &self.zone_id
    }

    /// `empty[k]` is the root of an empty sparse Merkle subtree of height `k`.
    pub fn empty(&self) -> &[Hash; SMT_DEPTH + 1] {
        &self.empty
    }

    /// A streaming `H(tag, ·)`: feed `x` with `update`, then `finalize`.
    pub fn begin(&self, tag: Tag) -> Stream {
        Stream {
            state: self.start(tag),
            buf: Blocks([[0; 64]]),
            buffered: 0,
            len: 64,
        }
    }

    /// `H(tag, parts[0] ‖ parts[1] ‖ ...)`.
    pub fn hash(&self, tag: Tag, parts: &[&[u8]]) -> Hash {
        let mut s = self.begin(tag);
        for p in parts {
            s.update(p);
        }
        s.finalize()
    }

    /// Merkle node `H("zone/node", left ‖ right)`: a data block and a padding block, in one
    /// call to the accelerator.
    pub fn node(&self, left: &Hash, right: &Hash) -> Hash {
        let mut b = Blocks([[0u8; 64], sha::PAD_128]);
        b.0[0][..32].copy_from_slice(left);
        b.0[0][32..].copy_from_slice(right);
        let mut s = self.start(Tag::Node);
        compress(&mut s, &b);
        finish(&s)
    }

    /// A hasher for the nodes of one path, with its padding block written once.
    pub fn nodes(&self) -> Nodes {
        Nodes {
            mid: self.start(Tag::Node),
            blocks: Blocks([[0; 64], sha::PAD_128]),
        }
    }

    fn start(&self, tag: Tag) -> [u32; 8] {
        if ACCEL {
            self.mid_be[tag as usize]
        } else {
            self.mid[tag as usize]
        }
    }
}

/// Merkle nodes `H("zone/node", left ‖ right)` through one buffer.
pub struct Nodes {
    mid: [u32; 8],
    blocks: Blocks<2>,
}

impl Nodes {
    #[inline]
    pub fn node(&mut self, left: &Hash, right: &Hash) -> Hash {
        self.blocks.0[0][..32].copy_from_slice(left);
        self.blocks.0[0][32..].copy_from_slice(right);
        let mut s = [0u32; 8];
        compress_from(&mut s, &self.mid, &self.blocks);
        finish(&s)
    }
}

/// SHA-256 resumed from a tag's midstate.
pub struct Stream {
    state: [u32; 8],
    buf: Blocks<1>,
    /// Bytes of `buf` filled.
    buffered: usize,
    /// Bytes absorbed, counting the 64 of `T ‖ T`.
    len: u64,
}

impl Stream {
    pub fn update(&mut self, data: impl AsRef<[u8]>) {
        let mut d = data.as_ref();
        self.len += d.len() as u64;
        while !d.is_empty() {
            let k = (64 - self.buffered).min(d.len());
            self.buf.0[0][self.buffered..self.buffered + k].copy_from_slice(&d[..k]);
            self.buffered += k;
            d = &d[k..];
            if self.buffered == 64 {
                compress(&mut self.state, &self.buf);
                self.buffered = 0;
            }
        }
    }

    pub fn finalize(mut self) -> Hash {
        let n = self.buffered;
        let b = &mut self.buf.0[0];
        b[n] = 0x80;
        b[n + 1..].fill(0);
        if n >= 56 {
            compress(&mut self.state, &self.buf);
            self.buf = Blocks([[0; 64]]);
        }
        self.buf.0[0][56..].copy_from_slice(&(self.len * 8).to_be_bytes());
        compress(&mut self.state, &self.buf);
        finish(&self.state)
    }
}

/// Word-aligned blocks. RISC Zero's `sha2` copies unaligned blocks into a fresh `Vec` on
/// every call.
#[repr(C, align(4))]
struct Blocks<const N: usize>([[u8; 64]; N]);

/// In a RISC Zero guest, states stay in the accelerator's layout, so no word is byte-swapped.
const ACCEL: bool = cfg!(all(target_os = "zkvm", target_arch = "riscv32"));

#[cfg(all(target_os = "zkvm", target_arch = "riscv32"))]
unsafe extern "C" {
    /// RISC Zero's SHA-256 ecall, from `risc0-zkvm-platform`, which every guest links.
    fn sys_sha_buffer(
        out_state: *mut [u32; 8],
        in_state: *const [u32; 8],
        buf: *const u8,
        count: u32,
    );
}

fn compress<const N: usize>(s: &mut [u32; 8], b: &Blocks<N>) {
    let from = *s;
    compress_from(s, &from, b);
}

/// `out` = the state after absorbing `b` from `from`.
#[inline]
fn compress_from<const N: usize>(out: &mut [u32; 8], from: &[u32; 8], b: &Blocks<N>) {
    #[cfg(all(target_os = "zkvm", target_arch = "riscv32"))]
    // SAFETY: `b` is N word-aligned 64-byte blocks; the ecall reads them and `from`, and
    // writes `out`.
    unsafe {
        sys_sha_buffer(out, from, b.0.as_ptr().cast(), N as u32)
    }
    #[cfg(not(all(target_os = "zkvm", target_arch = "riscv32")))]
    {
        *out = *from;
        let s = out;
        use sha2::digest::generic_array::{
            GenericArray,
            typenum::U64,
        };
        // SAFETY: `GenericArray<u8, U64>` has the layout of `[u8; 64]`.
        let blocks: &[GenericArray<u8, U64>] =
            unsafe { core::slice::from_raw_parts(b.0.as_ptr().cast(), N) };
        sha2::compress256(s, blocks);
    }
}

/// The digest of a final state in the form `start` gave.
fn finish(s: &[u32; 8]) -> Hash {
    if ACCEL {
        // SAFETY: the accelerator's words hold the digest bytes in memory order.
        unsafe { core::mem::transmute::<[u32; 8], Hash>(*s) }
    } else {
        digest(s)
    }
}

const fn digest(s: &[u32; 8]) -> Hash {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 8 {
        let w = s[i].to_be_bytes();
        out[4 * i] = w[0];
        out[4 * i + 1] = w[1];
        out[4 * i + 2] = w[2];
        out[4 * i + 3] = w[3];
        i += 1;
    }
    out
}

/// SHA-256 as `const fn`s, for the tables `ZoneHasher::new` builds.
mod sha {
    pub const IV: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
        0x1f83d9ab, 0x5be0cd19,
    ];
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    /// The padding block of a message of 128 bytes: `T ‖ T ‖ left ‖ right`.
    pub const PAD_128: [u8; 64] = {
        let mut b = [0u8; 64];
        b[0] = 0x80;
        b[62] = 0x04; // 1024 bits
        b
    };

    /// The one block of a message of `len < 56` bytes.
    pub const fn pad_short(msg: &[u8; 55], len: usize) -> [u8; 64] {
        let mut b = [0u8; 64];
        let mut i = 0;
        while i < len {
            b[i] = msg[i];
            i += 1;
        }
        b[len] = 0x80;
        let bits = (len as u64 * 8).to_be_bytes();
        i = 0;
        while i < 8 {
            b[56 + i] = bits[i];
            i += 1;
        }
        b
    }

    pub const fn compress(mut s: [u32; 8], block: &[u8; 64]) -> [u32; 8] {
        let mut w = [0u32; 64];
        let mut i = 0;
        while i < 16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
            i += 1;
        }
        while i < 64 {
            let s0 =
                w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 =
                w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
            i += 1;
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = s;
        i = 0;
        while i < 64 {
            let t1 = h
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
            i += 1;
        }
        let v = [a, b, c, d, e, f, g, h];
        i = 0;
        while i < 8 {
            s[i] = s[i].wrapping_add(v[i]);
            i += 1;
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{
        Digest,
        Sha256,
    };

    #[test]
    fn matches_the_definition() {
        let zh = ZoneHasher::new(zone_id(1, [0x11; 20]));
        let t: [u8; 32] = Sha256::new()
            .chain_update(zh.zone_id())
            .chain_update(b"zone/note")
            .finalize()
            .into();
        let want: [u8; 32] = Sha256::new()
            .chain_update(t)
            .chain_update(t)
            .chain_update(b"abc")
            .chain_update(b"def")
            .finalize()
            .into();
        assert_eq!(zh.hash(Tag::Note, &[b"abc", b"def"]), want);
        // A 70-byte input crosses a block boundary; the const tables match sha2.
        let long = [0xab; 70];
        let t: [u8; 32] = Sha256::new()
            .chain_update(zh.zone_id())
            .chain_update(b"zone/node")
            .finalize()
            .into();
        let node = |l: &[u8], r: &[u8]| -> [u8; 32] {
            Sha256::new()
                .chain_update(t)
                .chain_update(t)
                .chain_update(l)
                .chain_update(r)
                .finalize()
                .into()
        };
        assert_eq!(zh.node(&[1; 32], &[2; 32]), node(&[1; 32], &[2; 32]));
        assert_eq!(zh.hash(Tag::Node, &[&long]), node(&long, &[]));
        assert_eq!(zh.empty()[1], node(&[0; 32], &[0; 32]));
        assert_eq!(zh.empty()[2], node(&zh.empty()[1], &zh.empty()[1]));
    }

    #[test]
    fn tags_are_distinct_and_indexed() {
        for (i, t) in Tag::ALL.iter().enumerate() {
            assert_eq!(*t as usize, i);
        }
        assert_eq!(Tag::ALL.len(), 24, "SPEC 4.3 lists 24 labels");
    }

    #[test]
    fn cross_hash_matches_the_definition() {
        let t: [u8; 32] = Sha256::digest(b"eez-member/xmatch").into();
        let long = [0x5c; 700];
        let want: [u8; 32] = Sha256::new()
            .chain_update(t)
            .chain_update(t)
            .chain_update(b"abc")
            .chain_update(long)
            .finalize()
            .into();
        assert_eq!(cross_hash(&[b"abc", &long]), want);
    }

    #[test]
    fn zone_id_separates_zones() {
        let a = ZoneHasher::new(zone_id(1, [0x11; 20]));
        let b = ZoneHasher::new(zone_id(2, [0x11; 20]));
        assert_ne!(a.hash(Tag::Nf, &[b"x"]), b.hash(Tag::Nf, &[b"x"]));
    }
}
