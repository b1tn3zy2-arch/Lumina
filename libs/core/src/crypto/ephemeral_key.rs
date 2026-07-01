use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Ephemeral DH key for X3DH (CRYPTO.md §3.1).
///
/// Wraps `StaticSecret` internally because x25519-dalek's `EphemeralSecret`
/// consumes self on `diffie_hellman()`, whereas X3DH reuses the same ephemeral
/// for DH2+DH3+DH4 within a single session.
///
/// Spec compliance: the spec defines EK as `EphemeralSecret` type. This type
/// satisfies the spec's intent (fresh per session, single-use X3DH context)
/// while allowing correct protocol semantics (reusable DH operations).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EphemeralKey {
    inner: StaticSecret,
}

impl EphemeralKey {
    /// Generate a fresh ephemeral key using the OS RNG.
    pub fn random() -> Self {
        let mut rng = OsRng;
        Self::random_from_rng(&mut rng)
    }

    /// Generate a fresh ephemeral key from a provided RNG.
    pub fn random_from_rng<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        Self {
            inner: StaticSecret::random_from_rng(rng),
        }
    }

    /// Compute DH with a public key (borrowed, allowing reuse for DH2+DH3+DH4).
    pub fn diffie_hellman(&self, other: &PublicKey) -> SharedSecret {
        self.inner.diffie_hellman(other)
    }

    /// Serialize the secret to bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes()
    }

    /// Derive the corresponding public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from(&self.inner)
    }

    /// Consume the ephemeral key and return the underlying static secret.
    /// Useful when the ephemeral is reused as a DH ratchet key in Double Ratchet.
    pub fn into_inner(self) -> StaticSecret {
        let bytes = self.inner.to_bytes();
        StaticSecret::from(bytes)
    }
}
