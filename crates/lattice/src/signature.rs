use std::{
    iter,
    sync::{LazyLock, OnceLock},
};

use curve25519_dalek::{EdwardsPoint, Scalar, constants::ED25519_BASEPOINT_POINT};
use ed25519_dalek::Signature;
use sha2::{Digest, Sha512};

/// An Ed25519 public key.
pub struct VerifyingKey {
    key: ed25519_dalek::VerifyingKey,
    /// Multiples of the negative key. They need 5 KiB, so a key that is not in use does not have
    /// them.
    multiples: OnceLock<Multiples>,
}

impl VerifyingKey {
    /// Returns the key with this encoding, if it is a point that does not have a small order.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(bytes).ok()?;
        (!key.is_weak()).then(|| Self {
            key,
            multiples: OnceLock::new(),
        })
    }

    /// Verifies a signature with the rules of `VerifyStrict` in Go: the scalar and the commitment
    /// are canonical, and the commitment does not have a small order.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        static BASE: LazyLock<Multiples> =
            LazyLock::new(|| Multiples::new(ED25519_BASEPOINT_POINT, BASE_WIDTH));

        let Ok(signature) = Signature::from_slice(signature) else {
            return false;
        };
        let commitment = signature.r_bytes();
        let scalar = Scalar::from_canonical_bytes(*signature.s_bytes()).into_option();
        let Some(scalar) = scalar.filter(|_| !is_small_order(*commitment)) else {
            return false;
        };
        let challenge = Sha512::new()
            .chain_update(commitment)
            .chain_update(self.key.as_bytes())
            .chain_update(message);
        let multiples = self
            .multiples
            .get_or_init(|| Multiples::new(-self.key.to_edwards(), KEY_WIDTH));
        let sum = sum([
            (&*BASE, &scalar),
            (multiples, &Scalar::from_hash(challenge)),
        ]);
        sum.compress().as_bytes() == commitment
    }
}

/// Reports whether `point` is the encoding of a point of small order. `verify` accepts only
/// canonical encodings of the commitment, so this does not need a slow decompression.
fn is_small_order(mut point: [u8; 32]) -> bool {
    /// The y coordinates of the 8 points.
    const Y: [&[u8; 32]; 5] = [
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x26\xe8\x95\x8f\xc2\xb2\x27\xb0\x45\xc3\xf4\x89\xf2\xef\x98\xf0\xd5\xdf\xac\x05\xd3\xc6\x33\x39\xb1\x38\x02\x88\x6d\x53\xfc\x05",
        b"\xc7\x17\x6a\x70\x3d\x4d\xd8\x4f\xba\x3c\x0b\x76\x0d\x10\x67\x0f\x2a\x20\x53\xfa\x2c\x39\xcc\xc6\x4e\xc7\xfd\x77\x92\xac\x03\x7a",
        b"\xec\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f",
    ];
    // The sign of x does not change the order.
    point[31] &= 0x7f;
    Y.contains(&&point)
}

const KEY_WIDTH: usize = 4;
const BASE_WIDTH: usize = 7;

/// The number of bits in one of the 8 parts of a scalar.
const PART: usize = 32;

/// For each part of a scalar, the odd multiples below `2^(width - 1)` of the point and of the value
/// of the lowest bit in that part. A product thus needs 32 and not 256 doublings.
struct Multiples {
    width: usize,
    points: Vec<EdwardsPoint>,
}

impl Multiples {
    fn new(mut point: EdwardsPoint, width: usize) -> Self {
        let count = 1 << (width - 2);
        let mut points = Vec::with_capacity(256 / PART * count);
        for _ in 0..256 / PART {
            let double = point + point;
            points.extend(iter::successors(Some(point), |p| Some(p + double)).take(count));
            point = (1..PART).fold(double, |p, _| p + p);
        }
        Self { width, points }
    }
}

/// Returns the sum of the products. The time depends on the scalars, so they must not be secret.
fn sum(products: [(&Multiples, &Scalar); 2]) -> EdwardsPoint {
    let products = products.map(|(m, scalar)| (m, digits(scalar, m.width)));
    let mut sum = EdwardsPoint::default();
    for bit in (0..PART).rev() {
        sum += sum;
        for (Multiples { width, points }, digits) in &products {
            for (points, digits) in points.chunks(1 << (width - 2)).zip(digits.chunks(PART)) {
                let digit = digits[bit];
                let point = &points[usize::from(digit.unsigned_abs() / 2)];
                match digit.signum() {
                    1 => sum += point,
                    -1 => sum -= point,
                    _ => {}
                }
            }
        }
    }
    sum
}

/// Returns the digits of the non-adjacent form: each is 0, or odd and below `2^(width - 1)`, and
/// from `width` digits, one at most is not 0.
fn digits(scalar: &Scalar, width: usize) -> [i8; 256] {
    let bytes = scalar.as_bytes();
    let mut digits = [0; 256];
    let (mut bit, mut carry) = (0, 0);
    while bit < digits.len() {
        let next = bytes.get(bit / 8 + 1).copied().unwrap_or_default();
        let window = u16::from_le_bytes([bytes[bit / 8], next]) >> (bit % 8);
        let digit = (window & ((1 << width) - 1)) + carry;
        if digit.is_multiple_of(2) {
            bit += 1;
            continue;
        }
        carry = digit >> (width - 1);
        digits[bit] = (digit as i16 - ((carry as i16) << width)) as i8;
        bit += width;
    }
    digits
}
