//! Cycles of the primitives the leg and batch statements repeat.
use k256::{
    Scalar,
    elliptic_curve::PrimeField,
};
use risc0_zkvm::guest::env;
use zone_core::{
    ZoneHasher,
    crypto::sig,
    model::ciphertext,
    tree::{
        lean,
        sparse,
    },
};

fn main() {
    let i: Vec<u8> = env::read();
    let mut out: Vec<(&str, u64)> = Vec::new();
    let mut lap = {
        let mut t = env::cycle_count();
        move |name: &'static str, out: &mut Vec<(&str, u64)>| {
            let n = env::cycle_count();
            out.push((name, n - t));
            t = env::cycle_count();
        }
    };
    let zh: ZoneHasher = deploy::A.leg.zh;
    lap("zone hasher (tag midstates)", &mut out);
    let empty = sparse::empty_hashes(&zh);
    lap("smt empty hashes (256 nodes)", &mut out);
    let full = sparse::Proof {
        present: [0xff; 32],
        siblings: vec![[3; 32]; 256],
    };
    full.root(&zh, empty, &[0x5a; 32], &[1; 32])
        .expect("256 present bits and 256 siblings");
    lap("smt path, 256 siblings", &mut out);
    let sparse = sparse::Proof {
        present: [0; 32],
        siblings: vec![],
    };
    sparse
        .root(&zh, empty, &[0x5a; 32], &[1; 32])
        .expect("no present bits and no siblings");
    lap("smt path, all empty", &mut out);
    lean::root_from_path(&zh, &[1; 32], 5, 1 << 20, &[[2; 32]; 20])
        .expect("a full tree of 2^20 leaves has 20 siblings on each path");
    lap("lean path, depth 20", &mut out);
    let field = |range: std::ops::Range<usize>| &i[range];
    let key = field(0..32).try_into().expect("32-byte key");
    let digest = field(32..64).try_into().expect("32-byte digest");
    let signature = field(64..128).try_into().expect("64-byte signature");
    assert!(
        sig::verify(key, digest, signature),
        "the host signs the digest"
    );
    lap("schnorr verify", &mut out);
    let secret: [u8; 32] = field(128..160).try_into().expect("32-byte scalar");
    let e = Scalar::from_repr(secret.into()).expect("the host sends a scalar below n");
    let p: [u8; 33] = field(160..193).try_into().expect("33-byte point");
    ciphertext::leg_ct(&zh, &e, &[9; 32], &p, &[0u8; 2528], &[4; 32], 0)
        .expect("the host sends a curve point");
    lap("leg ciphertext (sealring v2, one slot, 2528 bytes)", &mut out);
    env::commit(
        &out.iter()
            .map(|(n, c)| (n.to_string(), *c))
            .collect::<Vec<_>>(),
    );
}
