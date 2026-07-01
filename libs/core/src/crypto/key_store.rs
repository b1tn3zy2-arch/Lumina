use core::fmt;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Extension trait restoring `SigningKey::generate()` for spec compliance
/// (CRYPTO.md §3.4). ed25519-dalek v2 removed this method; users must
/// supply entropy and call `from_bytes()` directly.
pub trait SigningKeyGenerate: Sized {
    fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> Self;
}

impl SigningKeyGenerate for SigningKey {
    fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        SigningKey::from_bytes(&seed)
    }
}

pub struct IdentityKeyPair {
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
}

/// Marker: `IdentityKeyPair` zeroizes on drop because `SigningKey`
/// (with ed25519-dalek's `zeroize` feature) clears its inner secret key.
impl ZeroizeOnDrop for IdentityKeyPair {}

impl fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("verifying_key", &self.verifying_key)
            .finish_non_exhaustive()
    }
}

impl IdentityKeyPair {
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let signing_key = SigningKey::generate(&mut rng);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }
}

/// Spec-compliant wrapper for identity key generation (CRYPTO.md §3.4).
pub fn generate_identity() -> IdentityKeyPair {
    IdentityKeyPair::generate()
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PreKeyPair {
    pub public_key: PublicKey,
    pub private_key: StaticSecret,
    #[zeroize(skip)]
    pub key_id: u32,
    #[zeroize(skip)]
    pub created_at: i64,
}

impl PreKeyPair {
    pub fn generate<T: RngCore + CryptoRng>(rng: &mut T, key_id: u32) -> Self {
        let private_key = StaticSecret::random_from_rng(rng);
        let public_key = PublicKey::from(&private_key);
        Self {
            public_key,
            private_key,
            key_id,
            created_at: chrono::Utc::now().timestamp(),
        }
    }

    pub fn generate_default(key_id: u32) -> Self {
        Self::generate(&mut OsRng, key_id)
    }
}

/// Convert an Ed25519 signing key (private key) to an X25519 static secret.
/// Uses the standard Ed25519→X25519 private key conversion:
/// SHA-512(seed)[..32] with X25519 clamping.
pub fn ed25519_sk_to_x25519(sk: &SigningKey) -> StaticSecret {
    let seed = sk.to_bytes();
    let hash = Sha512::digest(&seed);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&hash[..32]);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    StaticSecret::from(scalar)
}

/// Convert an Ed25519 verifying key (public key) to an X25519 public key.
/// Uses the Montgomery conversion provided by ed25519-dalek.
pub fn ed25519_pk_to_x25519(vk: &VerifyingKey) -> PublicKey {
    let mont = vk.to_montgomery();
    PublicKey::from(mont.as_bytes().to_owned())
}

/// Convert an entire IdentityKeyPair to X25519 keys.
pub fn identity_to_x25519(id: &IdentityKeyPair) -> (StaticSecret, PublicKey) {
    let x_sk = ed25519_sk_to_x25519(&id.signing_key);
    let x_pk = ed25519_pk_to_x25519(&id.verifying_key);
    (x_sk, x_pk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ed25519_to_x25519_conversion() {
        let ikp = IdentityKeyPair::generate();
        let (x_sk, x_pk) = identity_to_x25519(&ikp);
        // Verify that the X25519 keypair is consistent
        let derived_pk = PublicKey::from(&x_sk);
        assert_eq!(x_pk, derived_pk, "X25519 public key must match derived");
        assert_eq!(x_pk.as_bytes().len(), 32);
    }

    #[test]
    fn test_ed25519_sk_to_x25519_deterministic() {
        let seed = [42u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let x_sk = ed25519_sk_to_x25519(&sk);
        let x_sk2 = ed25519_sk_to_x25519(&sk);
        assert_eq!(x_sk.to_bytes(), x_sk2.to_bytes(), "must be deterministic");
    }
}

#[derive(Serialize, Deserialize)]
pub struct SignedPreKeyBundle {
    pub identity_key: Vec<u8>,
    pub signed_pre_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub key_id: u32,
}

#[derive(Serialize, Deserialize)]
pub struct PreKeyBundle {
    pub identity_key: Vec<u8>,
    pub signed_pre_key: SignedPreKeyBundle,
    pub one_time_pre_key: Option<PreKeyPublic>,
}

#[derive(Serialize, Deserialize)]
pub struct PreKeyPublic {
    pub key_id: u32,
    pub public_key: Vec<u8>,
}

/// Abstraction for persistent pre-key storage (CRYPTO.md §3.9).
pub trait PreKeyStore {
    fn store_one_time_keys(&mut self, keys: Vec<PreKeyPair>) -> Result<(), Box<dyn std::error::Error>>;
    fn take_one_time_key(&mut self, device_id: &[u8]) -> Result<Option<PreKeyPair>, Box<dyn std::error::Error>>;
    fn store_signed_pre_key(&mut self, key: PreKeyPair, signature: Vec<u8>) -> Result<(), Box<dyn std::error::Error>>;
    fn current_signed_pre_key(&self) -> Result<Option<&(PreKeyPair, Vec<u8>)>, Box<dyn std::error::Error>>;
    fn one_time_key_count(&self) -> Result<usize, Box<dyn std::error::Error>>;
}

#[derive(Default)]
pub struct InMemoryPreKeyStore {
    one_time: Vec<PreKeyPair>,
    signed: Option<(PreKeyPair, Vec<u8>)>,
}

impl InMemoryPreKeyStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl PreKeyStore for InMemoryPreKeyStore {
    fn store_one_time_keys(&mut self, keys: Vec<PreKeyPair>) -> Result<(), Box<dyn std::error::Error>> {
        self.one_time.extend(keys);
        Ok(())
    }

    fn take_one_time_key(&mut self, _device_id: &[u8]) -> Result<Option<PreKeyPair>, Box<dyn std::error::Error>> {
        Ok(self.one_time.pop())
    }

    fn store_signed_pre_key(&mut self, key: PreKeyPair, signature: Vec<u8>) -> Result<(), Box<dyn std::error::Error>> {
        self.signed = Some((key, signature));
        Ok(())
    }

    fn current_signed_pre_key(&self) -> Result<Option<&(PreKeyPair, Vec<u8>)>, Box<dyn std::error::Error>> {
        Ok(self.signed.as_ref())
    }

    fn one_time_key_count(&self) -> Result<usize, Box<dyn std::error::Error>> {
        Ok(self.one_time.len())
    }
}
