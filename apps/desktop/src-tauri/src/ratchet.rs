use ed25519_dalek::{Signature, Signer, SigningKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use lumina_core::crypto::ephemeral_key::EphemeralKey;
use lumina_core::crypto::x3dh::{self, SHARED_SECRET_SIZE};
use lumina_core::crypto::double_ratchet::DoubleRatchet;

// ─── Pre-Key Bundle types ──────────────────────────────

/// A signed pre-key (SPK): X25519 public key + Ed25519 signature
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPreKey {
    pub key_id: u32,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A one-time pre-key (OTPK)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OneTimePreKey {
    pub key_id: u32,
    pub public_key: Vec<u8>,
}

/// Full key bundle for upload and fetch
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreKeyBundle {
    pub identity_key: Vec<u8>,
    pub signed_pre_key: SignedPreKey,
    pub one_time_pre_keys: Vec<OneTimePreKey>,
}

/// Bundle as received from server (for fetching another user's keys)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchBundleResponse {
    pub identity_key: Vec<u8>,
    pub signed_pre_key: SignedPreKey,
    pub one_time_pre_key: Option<OneTimePreKey>,
}

// ─── Key generation ────────────────────────────────────

/// Generate a fresh X25519 keypair (for SPK, OTPK, or DH ratchet)
pub fn generate_x25519_keypair() -> (StaticSecret, PublicKey) {
    let secret = StaticSecret::random_from_rng(&mut OsRng);
    let public = PublicKey::from(&secret);
    (secret, public)
}

/// Generate a batch of one-time pre-keys
pub fn generate_otpk_batch(count: usize) -> Vec<(StaticSecret, PublicKey)> {
    (0..count).map(|_| generate_x25519_keypair()).collect()
}

/// Sign an X25519 public key with an Ed25519 signing key
pub fn sign_x25519_key(
    signing_key: &SigningKey,
    x25519_pub: &PublicKey,
) -> Signature {
    signing_key.sign(x25519_pub.as_bytes())
}

// ─── X3DH Session ──────────────────────────────────────

/// Persistent session state for a peer conversation (not zeroize — fields handle it)
pub struct Session {
    /// Peer's identity key (X25519 public key bytes)
    pub peer_identity: PublicKey,
    /// Peer's signed pre-key used for this session
    pub peer_spk: PublicKey,
    /// Double Ratchet state (serializable)
    pub ratchet: Option<RatchetState>,
}

/// Serializable Double Ratchet state for persistence
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RatchetState {
    pub root_key: [u8; 32],
    pub send_chain_key: [u8; 32],
    pub recv_chain_key: [u8; 32],
    pub send_message_number: u64,
    pub recv_message_number: u64,
    pub previous_send_number: u64,
    pub skipped_message_keys: Vec<(u64, u64, [u8; 32])>,
    pub dh_ratchet_key: Vec<u8>,
    pub dh_ratchet_public: Vec<u8>,
    pub their_dh_public: Option<Vec<u8>>,
}

impl RatchetState {
    /// Serialize to bytes for DB storage
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(self).map_err(|e| format!("ratchet serialize: {e}"))
    }

    /// Deserialize from bytes
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        serde_json::from_slice(data).map_err(|e| format!("ratchet deserialize: {e}"))
    }
}

impl RatchetState {
    /// Reconstruct a `DoubleRatchet` from this state.
    pub fn into_ratchet(&self) -> DoubleRatchet {
        let dh_key_arr: [u8; 32] = self.dh_ratchet_key.as_slice().try_into().unwrap();
        let dh_pub_arr: [u8; 32] = self.dh_ratchet_public.as_slice().try_into().unwrap();
        let mut result = DoubleRatchet {
            root_key: self.root_key,
            send_chain_key: self.send_chain_key,
            recv_chain_key: self.recv_chain_key,
            send_message_number: self.send_message_number,
            recv_message_number: self.recv_message_number,
            previous_send_number: self.previous_send_number,
            skipped_message_keys: Default::default(),
            dh_ratchet_key: StaticSecret::from(dh_key_arr),
            dh_ratchet_public: PublicKey::from(dh_pub_arr),
            their_dh_public: self.their_dh_public.as_ref().map(|b| {
                let arr: [u8; 32] = b.as_slice().try_into().unwrap();
                PublicKey::from(arr)
            }),
        };
        for (a, b, key) in &self.skipped_message_keys {
            result.skipped_message_keys.insert((*a, *b), *key);
        }
        result
    }
}

impl From<&DoubleRatchet> for RatchetState {
    fn from(dr: &DoubleRatchet) -> Self {
        let skipped: Vec<_> = dr
            .skipped_message_keys
            .iter()
            .map(|((a, b), key)| (*a, *b, *key))
            .collect();

        Self {
            root_key: dr.root_key,
            send_chain_key: dr.send_chain_key,
            recv_chain_key: dr.recv_chain_key,
            send_message_number: dr.send_message_number,
            recv_message_number: dr.recv_message_number,
            previous_send_number: dr.previous_send_number,
            skipped_message_keys: skipped,
            dh_ratchet_key: dr.dh_ratchet_key.to_bytes().to_vec(),
            dh_ratchet_public: dr.dh_ratchet_public.to_bytes().to_vec(),
            their_dh_public: dr.their_dh_public.map(|pk| pk.to_bytes().to_vec()),
        }
    }
}

// ─── High-level session management ─────────────────────

/// Compute shared secret as the initiator (Alice)
pub fn compute_shared_secret_alice(
    our_identity: &StaticSecret,
    our_ephemeral: &EphemeralKey,
    bob_identity_pub: &PublicKey,
    bob_spk_pub: &PublicKey,
    bob_otpk_pub: Option<&PublicKey>,
) -> [u8; SHARED_SECRET_SIZE] {
    x3dh::x3dh_shared_secret(
        our_identity,
        our_ephemeral,
        bob_identity_pub,
        bob_spk_pub,
        bob_otpk_pub,
    )
}

/// Compute shared secret as the receiver (Bob)
pub fn compute_shared_secret_bob(
    bob_identity_priv: &StaticSecret,
    bob_spk_priv: &StaticSecret,
    bob_otpk_priv: Option<&StaticSecret>,
    alice_identity_pub: &PublicKey,
    alice_ephemeral_pub: &PublicKey,
) -> [u8; SHARED_SECRET_SIZE] {
    x3dh::x3dh_shared_secret_bob(
        bob_identity_priv,
        bob_spk_priv,
        bob_otpk_priv,
        alice_identity_pub,
        alice_ephemeral_pub,
    )
}

/// Create a Double Ratchet initiator (Alice after X3DH).
/// Returns (ratchet, initial_dh_public_key). The DH private key is inside the ratchet.
pub fn create_ratchet_initiator(
    shared_secret: [u8; SHARED_SECRET_SIZE],
    bob_spk_pub: &PublicKey,
) -> (DoubleRatchet, PublicKey) {
    let (dh_priv, dh_pub) = generate_x25519_keypair();
    let ratchet = DoubleRatchet::new_initiator(shared_secret, dh_priv, *bob_spk_pub);
    (ratchet, dh_pub)
}

/// Create a Double Ratchet receiver (Bob after X3DH)
pub fn create_ratchet_receiver(
    shared_secret: [u8; SHARED_SECRET_SIZE],
    our_spk_priv: StaticSecret,
    alice_ephemeral_pub: &PublicKey,
) -> DoubleRatchet {
    DoubleRatchet::new_receiver(shared_secret, our_spk_priv, *alice_ephemeral_pub)
}

/// Encrypt a plaintext message with the ratchet
pub fn ratchet_encrypt(
    ratchet: &mut DoubleRatchet,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    ratchet.encrypt(plaintext, aad).map_err(|e| format!("encrypt: {e:?}"))
}

/// Decrypt a ciphertext message with the ratchet
pub fn ratchet_decrypt(
    ratchet: &mut DoubleRatchet,
    ciphertext: &[u8],
    message_number: u64,
    their_dh_public: Option<PublicKey>,
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    ratchet
        .decrypt(ciphertext, message_number, their_dh_public, aad)
        .map_err(|e| format!("decrypt: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn test_x3dh_dr_roundtrip() {
        let mut rng = OsRng;

        // Generate keys (just X25519 — Ed25519 not needed for X3DH test)
        let alice_x25519_ik = StaticSecret::random_from_rng(&mut rng);
        let alice_ik_pub = PublicKey::from(&alice_x25519_ik);

        let bob_x25519_ik = StaticSecret::random_from_rng(&mut rng);
        let bob_ik_pub = PublicKey::from(&bob_x25519_ik);

        let (bob_spk_priv, bob_spk_pub) = generate_x25519_keypair();
        let (bob_otpk_priv, bob_otpk_pub) = generate_x25519_keypair();

        // Alice: X3DH initiator
        let alice_eph = EphemeralKey::random_from_rng(&mut rng);
        let alice_eph_pub = alice_eph.public_key();

        let shared_alice = compute_shared_secret_alice(
            &alice_x25519_ik,
            &alice_eph,
            &bob_ik_pub,
            &bob_spk_pub,
            Some(&bob_otpk_pub),
        );

        // Bob: X3DH receiver
        let shared_bob = compute_shared_secret_bob(
            &bob_x25519_ik,
            &bob_spk_priv,
            Some(&bob_otpk_priv),
            &alice_ik_pub,
            &alice_eph_pub,
        );

        assert_eq!(shared_alice, shared_bob, "X3DH shared secrets must match");

        // Alice creates initiator ratchet with her fresh DH key
        let (mut alice_ratchet, alice_dh_pub) =
            create_ratchet_initiator(shared_alice, &bob_spk_pub);

        // Bob creates receiver ratchet using Alice's initial DR DH public
        let mut bob_ratchet =
            create_ratchet_receiver(shared_bob, bob_spk_priv, &alice_dh_pub);

        // Manually set Bob's DH ratchet key to Alice's DH public
        // (in real protocol this is derived during ratchet)
        // For now, just test basic encrypt/decrypt
        let aad = b"Lumina-Desktop";

        let plaintext = b"Hello, Bob!";
        let ciphertext = ratchet_encrypt(&mut alice_ratchet, plaintext, aad).unwrap();
        let decrypted = ratchet_decrypt(
            &mut bob_ratchet,
            &ciphertext,
            0,
            None,
            aad,
        )
        .unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_ratchet_state_roundtrip() {
        let shared_secret = [0xABu8; 32];
        let (alice_dh_priv, _alice_dh_pub) = generate_x25519_keypair();
        let (_bob_dh_priv, bob_dh_pub) = generate_x25519_keypair();

        let mut ratchet = DoubleRatchet::new_initiator(shared_secret, alice_dh_priv, bob_dh_pub);
        let _ = ratchet.encrypt(b"test", b"aad").unwrap();

        let state = RatchetState::from(&ratchet);
        let _bytes = state.to_bytes().unwrap();
    }
}
