//! P-256 arithmetic through the precompiles of the Ziren zkVM.
//!
//! Point additions and doublings are system calls of the zkVM, and inversions
//! are hinted by the host and checked here by one multiplication. They serve
//! the multiplications by the generator and `a·G + b·P`, which is what ECDSA
//! takes; `P·k` and linear combinations stay the arithmetic of `primeorder`.

use super::{AffinePoint, FieldElement, ProjectivePoint, Scalar};
use crate::NistP256;

extern crate alloc;
use alloc::vec::Vec;
use elliptic_curve::{
    ff::{Field, PrimeField},
    group::Group,
    point::AffineCoordinates,
    subtle::{Choice, CtOption},
};
use primeorder::MulBackend;
use zkm_lib::{secp256r1::Secp256r1Point, utils::AffinePoint as ZkmAffinePoint};

/// The field modulus `p`, big endian.
const FIELD_MODULUS: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// The group order `n`, big endian.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// Multiplication backend on the zkVM's P-256 precompiles.
#[derive(Clone, Copy, Debug)]
pub struct Precompiles;

impl MulBackend<NistP256> for Precompiles {
    fn mul_by_generator(k: &Scalar) -> ProjectivePoint {
        mul(&ProjectivePoint::GENERATOR, k)
    }

    fn mul_by_generator_vartime(k: &Scalar) -> ProjectivePoint {
        mul(&ProjectivePoint::GENERATOR, k)
    }

    fn mul_by_generator_and_mul_add_vartime(
        a: &Scalar,
        b_scalar: &Scalar,
        b_point: &ProjectivePoint,
    ) -> ProjectivePoint {
        // A term with a zero scalar or the identity as point adds nothing.
        let generator = to_zkm(&ProjectivePoint::GENERATOR).filter(|_| !is_zero(a));
        let point = to_zkm(b_point).filter(|_| !is_zero(b_scalar));
        let sum = match (generator, point) {
            (Some(g), Some(p)) => {
                Secp256r1Point::multi_scalar_multiplication(&bits_le(a), g, &bits_le(b_scalar), p)
            }
            (Some(mut g), None) => {
                g.mul_assign(&words_le(a));
                g
            }
            (None, Some(mut p)) => {
                p.mul_assign(&words_le(b_scalar));
                p
            }
            (None, None) => Secp256r1Point::identity(),
        };
        from_zkm(&sum)
    }
}

fn mul(point: &ProjectivePoint, k: &Scalar) -> ProjectivePoint {
    match to_zkm(point).filter(|_| !is_zero(k)) {
        Some(mut point) => {
            point.mul_assign(&words_le(k));
            from_zkm(&point)
        }
        None => ProjectivePoint::IDENTITY,
    }
}

fn is_zero(k: &Scalar) -> bool {
    bool::from(Field::is_zero(k))
}

/// The scalar's bits, least significant first.
fn bits_le(scalar: &Scalar) -> [bool; 256] {
    let bytes = scalar.to_bytes();
    core::array::from_fn(|i| (bytes[31 - i / 8] >> (i % 8)) & 1 == 1)
}

/// The scalar as 32-bit words, least significant first.
fn words_le(scalar: &Scalar) -> [u32; 8] {
    let bytes = scalar.to_bytes();
    core::array::from_fn(|word| {
        let at = 28 - word * 4;
        u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    })
}

/// The point in the zkVM's affine form, or `None` for the identity.
fn to_zkm(point: &ProjectivePoint) -> Option<Secp256r1Point> {
    if bool::from(point.is_identity()) {
        return None;
    }
    let affine = point.to_affine();
    let mut x: [u8; 32] = affine.x().into();
    let mut y: [u8; 32] = affine.y().into();
    x.reverse();
    y.reverse();
    Some(<Secp256r1Point as ZkmAffinePoint<16>>::from(&x, &y))
}

fn from_zkm(point: &Secp256r1Point) -> ProjectivePoint {
    if point.is_identity() {
        return ProjectivePoint::IDENTITY;
    }
    let bytes = point.to_le_bytes();
    let coordinate = |le: &[u8]| {
        let mut be = [0u8; 32];
        be.copy_from_slice(le);
        be.reverse();
        be
    };
    let (x, y) = (coordinate(&bytes[..32]), coordinate(&bytes[32..]));
    Option::<AffinePoint>::from(AffinePoint::from_coordinates(&x.into(), &y.into()))
        .expect("the zkVM returns a point of the curve")
        .into()
}

/// `1/x mod p`, or `None` for zero.
pub(super) fn field_invert(x: &FieldElement) -> CtOption<FieldElement> {
    if bool::from(Field::is_zero(x)) {
        return CtOption::new(FieldElement::ZERO, Choice::from(0));
    }
    let hint = hinted_inverse(&x.to_repr().into(), &FIELD_MODULUS);
    let inverse = Option::<FieldElement>::from(FieldElement::from_repr(hint.into()))
        .expect("the hint is a field element");
    assert!(
        inverse * x == FieldElement::ONE,
        "the hinted inverse is wrong"
    );
    CtOption::new(inverse, Choice::from(1))
}

/// `1/x mod n`, or `None` for zero.
pub(super) fn scalar_invert(x: &Scalar) -> CtOption<Scalar> {
    if is_zero(x) {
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
