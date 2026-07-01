use ed25519_dalek::{SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha512;

type HmacSha512 = Hmac<Sha512>;

const PBKDF2_ROUNDS: u32 = 2048;

/// A BIP39 mnemonic seed phrase (12 words, 128-bit entropy).
pub struct SeedPhrase {
    inner: bip39::Mnemonic,
}

impl SeedPhrase {
    /// Generate a new random 12-word BIP39 seed phrase.
    pub fn generate() -> Self {
        let inner = bip39::Mnemonic::generate(12).expect("12 words is valid");
        Self { inner }
    }

    /// Restore from an existing 12-word phrase. Returns `None` if invalid.
    pub fn from_phrase(phrase: &str) -> Option<Self> {
        let inner = phrase.parse::<bip39::Mnemonic>().ok()?;
        if inner.word_count() != 12 {
            return None;
        }
        Some(Self { inner })
    }

    /// Get the words as a vector.
    pub fn words(&self) -> Vec<&str> {
        self.inner.words().collect()
    }

    /// Get the phrase as a space-separated string.
    pub fn phrase(&self) -> String {
        self.inner.to_string()
    }

    /// Derive a 64-byte seed using PBKDF2-HMAC-SHA512 (BIP39).
    pub fn to_seed(&self, passphrase: &str) -> [u8; 64] {
        let mut seed = [0u8; 64];
        let salt = format!("mnemonic{passphrase}");
        pbkdf2_hmac::<Sha512>(
            self.phrase().as_bytes(),
            salt.as_bytes(),
            PBKDF2_ROUNDS,
            &mut seed,
        );
        seed
    }

    /// Derive an Ed25519 keypair from a BIP39 seed using SLIP-0010
    /// with path m/44'/1729'/0'/0'.
    pub fn derive_ed25519(&self, passphrase: &str) -> (SigningKey, VerifyingKey) {
        let seed = self.to_seed(passphrase);
        let (sk_bytes, _chain_code) = slip10_derive_ed25519(&seed, &[
            44 | 0x80000000,
            1729 | 0x80000000,
            0 | 0x80000000,
            0 | 0x80000000,
        ]);
        let signing_key = SigningKey::from_bytes(&sk_bytes);
        let verifying_key = signing_key.verifying_key();
        (signing_key, verifying_key)
    }
}

/// SLIP-0010 Ed25519 key derivation.
fn slip10_derive_ed25519(seed: &[u8], path: &[u32]) -> ([u8; 32], [u8; 32]) {
    let mut mac = HmacSha512::new_from_slice(b"ed25519 seed").expect("HMAC key");
    mac.update(seed);
    let i = mac.finalize().into_bytes();
    let mut sk = [0u8; 32];
    let mut chain_code = [0u8; 32];
    sk.copy_from_slice(&i[..32]);
    chain_code.copy_from_slice(&i[32..]);

    for &idx in path {
        let mut mac = HmacSha512::new_from_slice(&chain_code).expect("HMAC key");
        mac.update(&[0x01]);
        mac.update(&sk);
        mac.update(&idx.to_be_bytes());
        let i = mac.finalize().into_bytes();
        sk.copy_from_slice(&i[..32]);
        chain_code.copy_from_slice(&i[32..]);
    }

    clamp_ed25519_scalar(&mut sk);
    (sk, chain_code)
}

fn clamp_ed25519_scalar(scalar: &mut [u8; 32]) {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_restore() {
        let sp = SeedPhrase::generate();
        let phrase = sp.phrase();
        let restored = SeedPhrase::from_phrase(&phrase).expect("valid phrase");
        assert_eq!(sp.words(), restored.words());
    }

    #[test]
    fn test_invalid_phrase() {
        assert!(SeedPhrase::from_phrase("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon wrong").is_none());
        assert!(SeedPhrase::from_phrase("too short").is_none());
    }

    #[test]
    fn test_phrase_format() {
        let sp = SeedPhrase::generate();
        let words = sp.words();
        assert_eq!(words.len(), 12);
    }

    #[test]
    fn test_to_seed_deterministic() {
        let sp = SeedPhrase::generate();
        let s1 = sp.to_seed("");
        let s2 = sp.to_seed("");
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), 64);

        let s3 = sp.to_seed("passphrase");
        assert_ne!(s1, s3);
    }

    #[test]
    fn test_derive_ed25519() {
        let sp = SeedPhrase::generate();
        let (sk, vk) = sp.derive_ed25519("");
        assert_eq!(sk.to_bytes().len(), 32);
        assert_eq!(vk.to_bytes().len(), 32);
        assert_eq!(sk.verifying_key(), vk);
    }
}
