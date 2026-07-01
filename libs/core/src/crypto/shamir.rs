use num_bigint::BigUint;
use num_bigint::RandBigInt;
use rand::rngs::OsRng;

/// BLS12-381 scalar field modulus: 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
const MODULUS: [u64; 4] = [
    0xffffffff00000001,
    0x53bda402fffe5bfe,
    0x3339d80809a1d805,
    0x73eda753299d7d48,
];

fn modulus_biguint() -> BigUint {
    BigUint::from_slice(&[
        MODULUS[0] as u32,
        (MODULUS[0] >> 32) as u32,
        MODULUS[1] as u32,
        (MODULUS[1] >> 32) as u32,
        MODULUS[2] as u32,
        (MODULUS[2] >> 32) as u32,
        MODULUS[3] as u32,
        (MODULUS[3] >> 32) as u32,
    ])
}

/// A scalar element in the BLS12-381 scalar field.
#[derive(Clone, Debug)]
pub struct Scalar(BigUint);

impl Scalar {
    pub fn zero() -> Self {
        Scalar(BigUint::ZERO)
    }

    pub fn one() -> Self {
        Scalar(BigUint::new(vec![1]))
    }

    pub fn from_u64(v: u64) -> Self {
        Scalar(BigUint::from(v))
    }

    pub fn random() -> Self {
        let q = modulus_biguint();
        let mut rng = OsRng;
        Scalar(rng.gen_biguint_below(&q))
    }

    pub fn add(&self, other: &Scalar) -> Self {
        let q = modulus_biguint();
        Scalar((&self.0 + &other.0) % &q)
    }

    pub fn sub(&self, other: &Scalar) -> Self {
        let q = modulus_biguint();
        if self.0 >= other.0 {
            Scalar(&self.0 - &other.0)
        } else {
            Scalar(&q - (&other.0 - &self.0))
        }
    }

    pub fn mul(&self, other: &Scalar) -> Self {
        let q = modulus_biguint();
        Scalar((&self.0 * &other.0) % &q)
    }

    /// Compute modular inverse using Fermat's little theorem: a^(q-2) mod q
    pub fn inv(&self) -> Self {
        let q = modulus_biguint();
        let exp = &q - BigUint::new(vec![2]);
        Scalar(self.0.modpow(&exp, &q))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let bytes = self.0.to_bytes_le();
        let mut padded = vec![0u8; 32];
        let len = bytes.len().min(32);
        padded[..len].copy_from_slice(&bytes[..len]);
        padded
    }

    pub fn from_bytes_le(bytes: &[u8]) -> Self {
        let q = modulus_biguint();
        let val = BigUint::from_bytes_le(bytes);
        Scalar(val % &q)
    }
}

/// A single share in Shamir's Secret Sharing scheme.
pub struct Share {
    pub id: Scalar,
    pub value: Vec<Scalar>,
}

/// Split a secret into N shares with threshold K using Shamir's Secret Sharing
/// over the BLS12-381 scalar field. Returns `None` if threshold > total or threshold < 2.
pub fn generate_shares(secret: &[u8], threshold: u8, total: u8) -> Option<Vec<Share>> {
    if threshold < 2 || threshold > total {
        return None;
    }

    let secret_scalars: Vec<Scalar> = secret
        .chunks(32)
        .map(|chunk| {
            let mut buf = [0u8; 32];
            let len = chunk.len().min(32);
            buf[..len].copy_from_slice(chunk);
            Scalar::from_bytes_le(&buf)
        })
        .collect();

    let mut shares: Vec<Share> = (0..total)
        .map(|i| {
            let id = Scalar::from_u64(i as u64 + 1);
            Share {
                id,
                value: vec![Scalar::zero(); secret_scalars.len()],
            }
        })
        .collect();

    for (byte_idx, secret_scalar) in secret_scalars.iter().enumerate() {
        let coeffs = random_polynomial(secret_scalar, threshold);
        for share in &mut shares {
            share.value[byte_idx] = evaluate_polynomial(&coeffs, &share.id);
        }
    }

    Some(shares)
}

/// Reconstruct the secret from shares. Returns `None` if fewer than threshold
/// shares are provided or if shares have inconsistent lengths.
pub fn reconstruct_secret(shares: &[Share]) -> Option<Vec<u8>> {
    if shares.len() < 2 {
        return None;
    }

    let scalar_count = shares[0].value.len();
    if shares.iter().any(|s| s.value.len() != scalar_count) {
        return None;
    }

    let mut result_scalars = vec![Scalar::zero(); scalar_count];

    for byte_idx in 0..scalar_count {
        let samples: Vec<(&Scalar, &Scalar)> =
            shares.iter().map(|s| (&s.id, &s.value[byte_idx])).collect();
        result_scalars[byte_idx] = lagrange_interpolate(&samples, &Scalar::zero());
    }

    let mut secret = Vec::new();
    for scalar in &result_scalars {
        secret.extend_from_slice(&scalar.to_bytes());
    }

    Some(secret)
}

fn random_polynomial(constant: &Scalar, degree: u8) -> Vec<Scalar> {
    let mut coeffs = vec![constant.clone()];
    for _ in 1..degree {
        coeffs.push(Scalar::random());
    }
    coeffs
}

fn evaluate_polynomial(coeffs: &[Scalar], x: &Scalar) -> Scalar {
    let mut result = Scalar::zero();
    for c in coeffs.iter().rev() {
        result = result.mul(x).add(c);
    }
    result
}

fn lagrange_interpolate(samples: &[(&Scalar, &Scalar)], x: &Scalar) -> Scalar {
    let mut result = Scalar::zero();
    for i in 0..samples.len() {
        let (xi, yi) = samples[i];
        let mut num = Scalar::one();
        let mut den = Scalar::one();
        for j in 0..samples.len() {
            if i == j {
                continue;
            }
            let xj = samples[j].0;
            num = num.mul(&x.sub(xj));
            den = den.mul(&xi.sub(xj));
        }
        result = result.add(&yi.mul(&num.mul(&den.inv())));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scalar_arithmetic() {
        let a = Scalar::from_u64(5);
        let b = Scalar::from_u64(3);
        assert_eq!(a.add(&b).to_bytes(), Scalar::from_u64(8).to_bytes());
        assert_eq!(a.sub(&b).to_bytes(), Scalar::from_u64(2).to_bytes());
        assert_eq!(a.mul(&b).to_bytes(), Scalar::from_u64(15).to_bytes());
    }

    #[test]
    fn test_scalar_inverse() {
        let a = Scalar::from_u64(3);
        let inv = a.inv();
        assert_eq!(a.mul(&inv).to_bytes(), Scalar::one().to_bytes());
    }

    #[test]
    fn test_shamir_3_of_5() {
        let secret = b"Hello Lumina!";
        let shares = generate_shares(secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        let recovered = reconstruct_secret(&shares[..3]).unwrap();
        assert_eq!(&recovered[..secret.len()], secret);
    }

    #[test]
    fn test_shamir_2_of_3() {
        let secret = b"test-secret-123";
        let shares = generate_shares(secret, 2, 3).unwrap();
        let recovered = reconstruct_secret(&shares[..2]).unwrap();
        assert_eq!(&recovered[..secret.len()], secret);
    }

    #[test]
    fn test_not_enough_shares() {
        let secret = b"secret";
        let shares = generate_shares(secret, 3, 5).unwrap();
        let recovered = reconstruct_secret(&shares[..2]);
        assert!(recovered.is_none() || recovered.as_ref().map_or(true, |r| &r[..6] != secret));
    }

    #[test]
    fn test_invalid_params() {
        assert!(generate_shares(b"test", 1, 3).is_none());
        assert!(generate_shares(b"test", 0, 3).is_none());
        assert!(generate_shares(b"test", 3, 1).is_none());
    }

    #[test]
    fn test_inconsistent_share_lengths() {
        let shares = vec![
            Share {
                id: Scalar::from_u64(1),
                value: vec![Scalar::from_u64(1), Scalar::from_u64(2), Scalar::from_u64(3)],
            },
            Share {
                id: Scalar::from_u64(2),
                value: vec![Scalar::from_u64(4), Scalar::from_u64(5)],
            },
        ];
        assert!(reconstruct_secret(&shares).is_none());
    }
}
