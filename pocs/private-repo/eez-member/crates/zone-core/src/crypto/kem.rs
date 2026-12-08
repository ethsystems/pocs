//! The secp256k1 KEM of the ciphertexts (SPEC 4.9) on k256 0.13, the version the RISC Zero
//! 3.1 guest accelerates. sealring's own `K256` is on k256 0.14, which no guest fork covers.
//! Envelopes match it byte for byte: the same KEM ID, a 33-byte compressed `epk`, and the
//! x-coordinate of the shared point as the shared secret.
use alloc::vec::Vec;
use k256::{
    AffinePoint,
    ProjectivePoint,
    PublicKey,
    SecretKey,
    elliptic_curve::{
        BatchNormalize,
        point::AffineCoordinates,
        sec1::ToEncodedPoint,
    },
};
use rand_core::CryptoRng;
use sealring::{
    DeterministicKem,
    Kem,
};
use zeroize::Zeroize;

const EPK: usize = 33;

pub struct K256;

pub struct Shared([u8; 32]);

impl AsRef<[u8]> for Shared {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Zeroize for Shared {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn encode(pk: &PublicKey) -> [u8; EPK] {
    let mut b = [0u8; EPK];
    b.copy_from_slice(pk.to_encoded_point(true).as_bytes());
    b
}

impl Kem for K256 {
    type PublicKey = PublicKey;
    type SecretKey = SecretKey;
    type Epk = [u8; EPK];
    type EncodedPk = [u8; EPK];
    type SharedSecret = Shared;

    const KEM_ID: u8 = 0x01;
    const EPK_LEN: usize = EPK;
    const ENCODED_PK_LEN: usize = EPK;

    fn encap(rng: &mut impl CryptoRng, to: &PublicKey) -> ([u8; EPK], Shared) {
        let (epk, [shared]) = Self::encap_multi(&Self::generate_sk(rng), &[Some(to)]);
        (epk, shared.expect("one recipient, one shared secret"))
    }

    fn decap(sk: &SecretKey, epk: &[u8]) -> Option<Shared> {
        let pk = PublicKey::from_sec1_bytes(epk).ok()?;
        let shared = k256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
        Some(Shared((*shared.raw_secret_bytes()).into()))
    }

    fn derive_pk(sk: &SecretKey) -> PublicKey {
        sk.public_key()
    }

    fn encode_pk(pk: &PublicKey) -> [u8; EPK] {
        encode(pk)
    }
}

impl DeterministicKem for K256 {
    fn generate_sk(rng: &mut impl CryptoRng) -> SecretKey {
        let mut bytes = k256::FieldBytes::default();
        let sk = loop {
            rng.fill_bytes(&mut bytes);
            if let Ok(sk) = SecretKey::from_bytes(&bytes) {
                break sk;
            }
        };
        bytes.as_mut_slice().zeroize();
        sk
    }

    /// Point 0 is `epk` and the rest are the shared points, so one field inversion
    /// normalizes all of them.
    fn encap_multi<const N: usize>(
        esk: &SecretKey,
        recipients: &[Option<&PublicKey>; N],
    ) -> ([u8; EPK], [Option<Shared>; N]) {
        let e = esk.to_nonzero_scalar();
        let mut points = Scratch(Vec::with_capacity(N + 1));
        points.0.push(ProjectivePoint::GENERATOR * e.as_ref());
        for pk in recipients.iter().flatten() {
            points
                .0
                .push(ProjectivePoint::from(*pk.as_affine()) * e.as_ref());
        }
        let affines = Scratch(ProjectivePoint::batch_normalize(points.0.as_slice()));
        let mut epk = [0u8; EPK];
        epk.copy_from_slice(affines.0[0].to_encoded_point(true).as_bytes());
        let mut shared = affines.0[1..].iter();
        let out = core::array::from_fn(|i| {
            recipients[i]
                .map(|_| shared_from(shared.next().expect("one point per recipient")))
        });
        (epk, out)
    }
}

fn shared_from(p: &AffinePoint) -> Shared {
    let mut x = p.x();
    let shared = Shared(x.into());
    x.as_mut_slice().zeroize();
    shared
}

/// Points derived from a secret, overwritten with the identity on drop.
struct Scratch<P: Copy + Default>(Vec<P>);

impl<P: Copy + Default> Drop for Scratch<P> {
    fn drop(&mut self) {
        self.0.fill(P::default());
        core::hint::black_box(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealring::{
        Domain,
        SLOT_LEN,
        seal_multi,
    };

    /// sealring's `TestDomain`.
    struct TestDomain;

    impl Domain for TestDomain {
        type Note = Vec<u8>;
        type Error = ();
        const DOMAIN_TAG: &'static str = "sealring-test";

        fn encode_note(n: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), ()> {
            out.extend_from_slice(n);
            Ok(())
        }

        fn decode_note(b: &[u8]) -> Result<Vec<u8>, ()> {
            Ok(b.to_vec())
        }
    }

    /// sealring 0.4.0 `tests/golden/v2_k256.hex`, from the inputs `tests/golden.rs` lists.
    const GOLDEN: &str = "020103034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa888c08092253326237d8c55ecae1ecb2a0a8949d2a28a59d3ef01773cda8d2fdf7e7021c578fa2a32d80947858a69cc4763bc4c5b65829af72414103d54321c53502293d72af3bab8e5be1c806e505a070ef086ecb8c74d09cd5e2feaa2d9997d7bb952d42b239e793c1b43e1f4dced2485e5813fb871ac37dba6633e7ac8b790cf84b24ab78dc67a7908dd34567474cb2ab377a96ac7f5abc49efaf858c00bbe2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e22701536da7dd744fb0872c58575a9d3976faf8721e07b5afd305b39a8b31c98c6d01c8f79a5b7d06856cd5f4e52454496d0939ea";

    #[test]
    fn reproduces_sealrings_v2_k256_vector() {
        let sk = |b| SecretKey::from_slice(&[b; 32]).unwrap();
        let readers = [sk(0x42).public_key(), sk(0x43).public_key()];
        let envelope = seal_multi::<K256, TestDomain, 3>(
            &sk(0x11),
            &[0x5a; 32],
            &[[0xe0; SLOT_LEN], [0xe1; SLOT_LEN], [0xe2; SLOT_LEN]],
            &[Some(&readers[0]), Some(&readers[1]), None],
            &alloc::vec![1, 2, 3, 4],
            b"sealring-golden-zone-context",
            b"golden-aad",
        )
        .unwrap();
        let hex: alloc::string::String = envelope
            .as_bytes()
            .iter()
            .map(|b| alloc::format!("{b:02x}"))
            .collect();
        assert_eq!(hex, GOLDEN);
    }
}
