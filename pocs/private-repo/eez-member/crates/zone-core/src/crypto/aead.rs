//! Point decoding for the keys of the ciphertexts (SPEC 4.9). Sealing is `sealring` suite v2.
use crate::crypto::daykey::Point33;
use k256::{
    AffinePoint,
    EncodedPoint,
    ProjectivePoint,
    elliptic_curve::sec1::FromEncodedPoint,
};

pub fn decompress(b: &Point33) -> Option<ProjectivePoint> {
    let ep = EncodedPoint::from_bytes(b).ok()?;
    Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&ep))
        .map(ProjectivePoint::from)
}
