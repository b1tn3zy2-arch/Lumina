use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CoreError;

const MAX_SKIP: u32 = 2000;

fn dh_public_seed(pk: &PublicKey) -> u64 {
    let hash = Sha256::digest(pk.as_bytes());
    u64::from_le_bytes(hash[..8].try_into().unwrap())
}

fn decrypt_with_key(key: [u8; 32], ciphertext: &[u8], message_number: u64, aad: &[u8]) -> Result<Vec<u8>, CoreError> {
    let nonce_bytes = message_number.to_be_bytes();
    let mut nonce_arr = [0u8; 12];
    nonce_arr[4..].copy_from_slice(&nonce_bytes);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    cipher
        .decrypt(&Nonce::from(nonce_arr), Payload { msg: ciphertext, aad })
        .map_err(|_| CoreError::DecryptionFailed)
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DoubleRatchet {
    pub root_key: [u8; 32],
    pub send_chain_key: [u8; 32],
    pub recv_chain_key: [u8; 32],
    pub send_message_number: u64,
    pub recv_message_number: u64,
    pub previous_send_number: u64,
    #[zeroize(skip)]
    pub skipped_message_keys: BTreeMap<(u64, u64), [u8; 32]>,
    #[zeroize(skip)]
    pub dh_ratchet_key: StaticSecret,
    pub dh_ratchet_public: PublicKey,
    pub their_dh_public: Option<PublicKey>,
}

impl DoubleRatchet {
    pub fn new_initiator(
        shared_secret: [u8; 32],
        dh_ratchet_key: StaticSecret,
        their_dh_public: PublicKey,
    ) -> Self {
        let dh_ratchet_public = PublicKey::from(&dh_ratchet_key);
        let dh_out = dh_ratchet_key.diffie_hellman(&their_dh_public);
        let (root_key, send_chain_key) =
            Self::kdf_root(shared_secret, dh_out.as_bytes());

        Self {
            root_key,
            send_chain_key,
            recv_chain_key: [0u8; 32],
            send_message_number: 0,
            recv_message_number: 0,
            previous_send_number: 0,
            skipped_message_keys: BTreeMap::new(),
            dh_ratchet_key,
            dh_ratchet_public,
            their_dh_public: Some(their_dh_public),
        }
    }

    pub fn new_receiver(
        shared_secret: [u8; 32],
        dh_ratchet_key: StaticSecret,
        their_dh_public: PublicKey,
    ) -> Self {
        let dh_ratchet_public = PublicKey::from(&dh_ratchet_key);
        let dh_out = dh_ratchet_key.diffie_hellman(&their_dh_public);
        let (root_key, recv_chain_key) =
            Self::kdf_root(shared_secret, dh_out.as_bytes());

        Self {
            root_key,
            send_chain_key: [0u8; 32],
            recv_chain_key,
            send_message_number: 0,
            recv_message_number: 0,
            previous_send_number: 0,
            skipped_message_keys: BTreeMap::new(),
            dh_ratchet_key,
            dh_ratchet_public,
            their_dh_public: Some(their_dh_public),
        }
    }

    fn kdf_root(rk: [u8; 32], dh_shared_secret: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let hkdf = Hkdf::<Sha256>::new(Some(&rk), dh_shared_secret);
        let mut out = [0u8; 64];
        hkdf.expand(b"Lumina-DR-Root", &mut out).unwrap();
        let mut root_key = [0u8; 32];
        let mut chain_key = [0u8; 32];
        root_key.copy_from_slice(&out[..32]);
        chain_key.copy_from_slice(&out[32..]);
        (root_key, chain_key)
    }

    fn kdf_chain(ck: [u8; 32]) -> ([u8; 32], [u8; 32]) {
        let hkdf = Hkdf::<Sha256>::new(None, &ck);
        let mut out = [0u8; 64];
        hkdf.expand(b"Lumina-DR-Chain", &mut out).unwrap();
        let mut chain_key = [0u8; 32];
        let mut message_key = [0u8; 32];
        chain_key.copy_from_slice(&out[..32]);
        message_key.copy_from_slice(&out[32..]);
        (chain_key, message_key)
    }

    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CoreError> {
        let (chain_key, message_key) = Self::kdf_chain(self.send_chain_key);
        self.send_chain_key = chain_key;

        let nonce_bytes = self.send_message_number.to_be_bytes();
        let mut nonce_arr = [0u8; 12];
        nonce_arr[4..].copy_from_slice(&nonce_bytes);

        let key = Key::from_slice(&message_key);
        let cipher = ChaCha20Poly1305::new(key);
        let ciphertext = cipher
            .encrypt(&Nonce::from(nonce_arr), Payload { msg: plaintext, aad })
            .map_err(|_| CoreError::EncryptionFailed)?;

        self.send_message_number += 1;
        Ok(ciphertext)
    }

    pub fn decrypt(
        &mut self,
        ciphertext: &[u8],
        message_number: u64,
        their_dh_public: Option<PublicKey>,
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let their_pk_seed = self.their_dh_public.map(|pk| dh_public_seed(&pk)).unwrap_or(0);
        if let Some(key) = self.skipped_message_keys.remove(&(their_pk_seed, message_number)) {
            return decrypt_with_key(key, ciphertext, message_number, aad);
        }

        if let Some(dh_pub) = their_dh_public {
            if self.their_dh_public != Some(dh_pub) {
                self.dh_ratchet(dh_pub);
            }
        }

        while self.recv_message_number < message_number {
            let (chain_key, message_key) = Self::kdf_chain(self.recv_chain_key);
            self.recv_chain_key = chain_key;

            if message_number.saturating_sub(self.recv_message_number) > MAX_SKIP as u64 {
                return Err(CoreError::DecryptionFailed);
            }

            if self.recv_message_number < message_number {
                let seed = self.their_dh_public.map(|pk| dh_public_seed(&pk)).unwrap_or(0);
                self.skipped_message_keys.insert((seed, self.recv_message_number), message_key);
            }
            self.recv_message_number += 1;
        }

        self.recv_message_number += 1;
        let (_chain_key, message_key) = Self::kdf_chain(self.recv_chain_key);
        self.recv_chain_key = _chain_key;

        decrypt_with_key(message_key, ciphertext, message_number, aad)
    }

    fn dh_ratchet(&mut self, their_dh_pub: PublicKey) {
        let dh_out = self.dh_ratchet_key.diffie_hellman(&their_dh_pub);
        let (root_key, _chain_key) =
            Self::kdf_root(self.root_key, dh_out.as_bytes());

        let mut rng = OsRng;
        let new_priv = StaticSecret::random_from_rng(&mut rng);
        let new_pub = PublicKey::from(&new_priv);

        let dh_out2 = new_priv.diffie_hellman(&their_dh_pub);
        let (new_root, recv_chain) =
            Self::kdf_root(root_key, dh_out2.as_bytes());

        self.root_key = new_root;
        self.recv_chain_key = recv_chain;
        self.dh_ratchet_key = new_priv;
        self.dh_ratchet_public = new_pub;
        self.their_dh_public = Some(their_dh_pub);
        self.previous_send_number = self.send_message_number;
        self.send_message_number = 0;
        self.recv_message_number = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let mut rng = OsRng;
        let shared_secret = [0xABu8; 32];
        let alice_dh = StaticSecret::random_from_rng(&mut rng);
        let bob_dh = StaticSecret::random_from_rng(&mut rng);
        let bob_dh_pub = PublicKey::from(&bob_dh);

        let mut alice = DoubleRatchet::new_initiator(shared_secret, alice_dh, bob_dh_pub);
        let mut bob = DoubleRatchet::new_receiver(shared_secret, bob_dh, alice.dh_ratchet_public);

        let aad = b"Lumina-DR";
        let plaintext = b"Hello, Bob!";
        let ciphertext = alice.encrypt(plaintext, aad).unwrap();
        let decrypted = bob.decrypt(ciphertext.as_slice(), 0, None, aad).unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_multiple_messages() {
        let mut rng = OsRng;
        let shared_secret = [0xCDu8; 32];
        let alice_dh = StaticSecret::random_from_rng(&mut rng);
        let bob_dh = StaticSecret::random_from_rng(&mut rng);
        let bob_dh_pub = PublicKey::from(&bob_dh);

        let mut alice = DoubleRatchet::new_initiator(shared_secret, alice_dh, bob_dh_pub);
        let mut bob = DoubleRatchet::new_receiver(shared_secret, bob_dh, alice.dh_ratchet_public);

        let aad = b"Lumina-DR";
        for i in 0..10 {
            let msg = format!("Message {}", i);
            let ct = alice.encrypt(msg.as_bytes(), aad).unwrap();
            let pt = bob.decrypt(&ct, i as u64, None, aad).unwrap();
            assert_eq!(msg.as_bytes(), pt.as_slice());
        }
    }
}
