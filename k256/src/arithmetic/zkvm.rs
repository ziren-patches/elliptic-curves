//! secp256k1 arithmetic through the precompiles of the Ziren zkVM.
//!
//! Point additions and doublings are system calls of the zkVM, and field
//! inversions and square roots are hinted by the host and checked here by one
//! multiplication. Everything else is the arithmetic of this crate.

use super::{AffinePoint, FieldElement, ProjectivePoint, Scalar};
use alloc::vec::Vec;
use elliptic_curve::{
    ff::PrimeField,
    group::Group,
    subtle::{Choice, CtOption},
};
use zkm_lib::{secp256k1::Secp256k1Point, utils::AffinePoint as ZkmAffinePoint};

/// The field modulus `p`, big endian.
const FIELD_MODULUS: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
];

/// The group order `n`, big endian.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// 3 is not a square modulo `p`.
const FIELD_NON_RESIDUE: u64 = 3;

/// `Σ kᵢ·Pᵢ`. Terms with a zero scalar or the identity as point are skipped.
pub(super) fn lincomb(terms: &[(ProjectivePoint, Scalar)]) -> ProjectivePoint {
    let mut sum = Secp256k1Point::identity();
    let mut held: Option<(Secp256k1Point, [bool; 256])> = None;

    for (point, scalar) in terms {
        if bool::from(scalar.is_zero()) {
            continue;
        }
        let Some(point) = to_zkm(point) else {
            continue;
        };
        let bits = bits_le(scalar);
        match held.take() {
            None => held = Some((point, bits)),
            Some((other, other_bits)) => {
                let pair =
                    Secp256k1Point::multi_scalar_multiplication(&other_bits, other, &bits, point);
                sum.complete_add_assign(&pair);
            }
        }
    }

    if let Some((mut point, bits)) = held {
        point.mul_assign(&words_le(&bits));
        sum.complete_add_assign(&point);
    }

    from_zkm(&sum)
}

/// The scalar's bits, least significant first.
fn bits_le(scalar: &Scalar) -> [bool; 256] {
    let bytes = scalar.to_bytes();
    core::array::from_fn(|i| (bytes[31 - i / 8] >> (i % 8)) & 1 == 1)
}

/// The bits as 32-bit words, least significant first.
fn words_le(bits: &[bool; 256]) -> [u32; 8] {
    core::array::from_fn(|word| {
        (0..32).fold(0, |acc, bit| {
            acc | (u32::from(bits[word * 32 + bit]) << bit)
        })
    })
}

/// The point in the zkVM's affine form, or `None` for the identity.
fn to_zkm(point: &ProjectivePoint) -> Option<Secp256k1Point> {
    if bool::from(point.is_identity()) {
        return None;
    }
    let affine = point.to_affine();
    let mut x: [u8; 32] = affine.x.to_bytes().into();
    let mut y: [u8; 32] = affine.y.to_bytes().into();
    x.reverse();
    y.reverse();
    Some(<Secp256k1Point as ZkmAffinePoint<16>>::from(&x, &y))
}

fn from_zkm(point: &Secp256k1Point) -> ProjectivePoint {
    if point.is_identity() {
        return ProjectivePoint::IDENTITY;
    }
    let bytes = point.to_le_bytes();
    let coordinate = |le: &[u8]| {
        let mut be = [0u8; 32];
        be.copy_from_slice(le);
        be.reverse();
        FieldElement::from_bytes(&be.into()).expect("the zkVM returns reduced coordinates")
    };
    AffinePoint::new(coordinate(&bytes[..32]), coordinate(&bytes[32..])).into()
}

/// `1/x mod p`, or `None` for zero.
pub(super) fn field_invert(x: &FieldElement) -> CtOption<FieldElement> {
    let x = x.normalize();
    if bool::from(x.is_zero()) {
        return CtOption::new(FieldElement::ZERO, Choice::from(0));
    }
    let hint = hinted_inverse(&x.to_bytes().into(), &FIELD_MODULUS);
    let inverse = FieldElement::from_bytes(&hint.into()).expect("the hint is a field element");
    assert!(
        bool::from((inverse.mul(&x).negate(1) + FieldElement::ONE).normalizes_to_zero()),
        "the hinted inverse is wrong"
    );
    CtOption::new(inverse, Choice::from(1))
}

/// A square root of `x` modulo `p`, or `None` when `x` is not a square.
///
/// For a non-square the host hints a root of `3·x`, which is a square exactly
/// then because 3 is not.
pub(super) fn field_sqrt(x: &FieldElement) -> CtOption<FieldElement> {
    let x = x.normalize();
    if bool::from(x.is_zero()) {
        return CtOption::new(FieldElement::ZERO, Choice::from(1));
    }
    let non_residue = FieldElement::from_u64(FIELD_NON_RESIDUE);
    let (is_square, hint) = hinted_sqrt(
        &x.to_bytes().into(),
        &FIELD_MODULUS,
        &non_residue.to_bytes().into(),
    );
    let root = FieldElement::from_bytes(&hint.into()).expect("the hint is a field element");
    let square = if is_square { x } else { x.mul(&non_residue) };
    assert!(
        bool::from((root.mul(&root).negate(1) + square).normalizes_to_zero()),
        "the hinted square root is wrong"
    );
    CtOption::new(root, Choice::from(u8::from(is_square)))
}

/// `1/x mod n`, or `None` for zero.
pub(super) fn scalar_invert(x: &Scalar) -> CtOption<Scalar> {
    if bool::from(x.is_zero()) {
        return CtOption::new(Scalar::ZERO, Choice::from(0));
    }
    let hint = hinted_inverse(&x.to_bytes().into(), &ORDER);
    let inverse =
        Option::<Scalar>::from(Scalar::from_repr(hint.into())).expect("the hint is a scalar");
    assert!(inverse * x == Scalar::ONE, "the hinted inverse is wrong");
    CtOption::new(inverse, Choice::from(1))
}

/// Asks the host for `1/x mod modulus`. The answer is not constrained.
fn hinted_inverse(x: &[u8; 32], modulus: &[u8; 32]) -> [u8; 32] {
    zkm_lib::unconstrained! {
        let mut request = Vec::with_capacity(4 + 64);
        request.extend_from_slice(&32_u32.to_be_bytes());
        request.extend_from_slice(x);
        request.extend_from_slice(modulus);
        zkm_lib::io::write(zkm_lib::io::FD_FP_INV, &request);
    }
    zkm_lib::io::read_vec()
        .try_into()
        .expect("the hint is 32 bytes")
}

/// Asks the host for a square root of `x`, or of `non_residue·x` when `x` is
/// not a square, and which of the two it is. The answer is not constrained.
fn hinted_sqrt(x: &[u8; 32], modulus: &[u8; 32], non_residue: &[u8; 32]) -> (bool, [u8; 32]) {
    zkm_lib::unconstrained! {
        let mut request = Vec::with_capacity(4 + 96);
        request.extend_from_slice(&32_u32.to_be_bytes());
        request.extend_from_slice(x);
        request.extend_from_slice(modulus);
        request.extend_from_slice(non_residue);
        zkm_lib::io::write(zkm_lib::io::FD_FP_SQRT, &request);
    }
    let status = zkm_lib::io::read_vec();
    let root = zkm_lib::io::read_vec()
        .try_into()
        .expect("the hint is 32 bytes");
    (status.first() == Some(&1), root)
}
