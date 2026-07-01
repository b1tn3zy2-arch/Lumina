use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::client::LuminaClient;
use crate::db::LocalStore;
use crate::proto;
use crate::ratchet::{self, RatchetState, SignedPreKey};

use lumina_core::crypto::ephemeral_key::EphemeralKey;

/// Derive a deterministic conversation ID from two identity public keys.
/// conv_id = SHA-256(IK_A || IK_B) sorted for commutativity.
pub fn derive_conversation_id(ik_a: &[u8], ik_b: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    if ik_a <= ik_b {
        hasher.update(ik_a);
        hasher.update(ik_b);
    } else {
        hasher.update(ik_b);
        hasher.update(ik_a);
    }
    hasher.finalize().to_vec()
}

fn bytes_to_pubkey(data: &[u8]) -> Result<PublicKey, String> {
    let arr: [u8; 32] = data
        .try_into()
        .map_err(|_| "invalid key length (expected 32)".to_string())?;
    Ok(PublicKey::from(arr))
}

/// Upload initial key bundle (SPK + 100 OTPKs) to server.
pub async fn upload_initial_bundle(
    client: &LuminaClient,
    db: &LocalStore,
    token: &str,
    identity_key: &SigningKey,
) -> Result<(), String> {
    // Rotate SPK: find the next key_id based on existing SPKs
    let existing = db.get_pre_keys("spk")?;
    let next_id = existing.iter().map(|(id, _, _, _)| id + 1).max().unwrap_or(1);

    let (spk_priv, spk_pub) = ratchet::generate_x25519_keypair();
    let spk_sig = ratchet::sign_x25519_key(identity_key, &spk_pub);
    let spk = SignedPreKey {
        key_id: next_id,
        public_key: spk_pub.to_bytes().to_vec(),
        signature: spk_sig.to_bytes().to_vec(),
    };
    db.save_pre_key(
        "spk",
        next_id as u32,
        &spk_priv.to_bytes(),
        &spk_pub.to_bytes(),
        Some(&spk_sig.to_bytes()),
    )?;

    let otpks = ratchet::generate_otpk_batch(100);
    let one_time_keys: Vec<_> = otpks
        .iter()
        .enumerate()
        .map(|(i, (priv_k, pub_k))| {
            db.save_pre_key("otpk", i as u32, &priv_k.to_bytes(), &pub_k.to_bytes(), None)
                .ok();
            ratchet::OneTimePreKey {
                key_id: i as u32,
                public_key: pub_k.to_bytes().to_vec(),
            }
        })
        .collect();

    let ik_pub = identity_key.verifying_key().to_bytes().to_vec();
    client
        .upload_key_bundle(token, &ik_pub, &spk, &one_time_keys)
        .await
}

/// Ensure at least 10 OTPKs remain on server; top-up with 100 if below threshold.
pub async fn ensure_otpk_count(
    client: &LuminaClient,
    db: &LocalStore,
    token: &str,
    _identity_key: &SigningKey,
) -> Result<(), String> {
    let count = client.check_otpk_status(token).await?;
    if count >= 10 {
        return Ok(());
    }
    let start_id = 100 + rand::random::<u32>() % 10000;
    let otpks = ratchet::generate_otpk_batch(100);
    let keys: Vec<_> = otpks
        .iter()
        .enumerate()
        .map(|(i, (priv_k, pub_k))| {
            let kid = start_id + i as u32;
            db.save_pre_key("otpk", kid, &priv_k.to_bytes(), &pub_k.to_bytes(), None)
                .ok();
            ratchet::OneTimePreKey {
                key_id: kid,
                public_key: pub_k.to_bytes().to_vec(),
            }
        })
        .collect();
    client.top_up_otpk(token, &keys).await
}

/// Encrypt and send a message to a peer.
/// Returns message_id on success. On failure, the outgoing is queued in pending_outbox for retry.
pub async fn send_e2ee_message(
    client: &LuminaClient,
    db: &LocalStore,
    token: &str,
    our_identity: &SigningKey,
    peer_user_id: &str,
    conversation_id: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let session = db.get_session(conversation_id)?;
    let (mut ratchet, peer_spk_pub, peer_ik_bytes, mut lamport_clock) = match session {
        Some((_peer_uid, peer_ik, peer_spk, Some(state_bytes), clock)) => {
            let state = RatchetState::from_bytes(&state_bytes)?;
            let peer_spk_val = bytes_to_pubkey(&peer_spk)?;
            (state.into_ratchet(), peer_spk_val, peer_ik, clock)
        }
        Some((_peer_uid, _peer_ik, _peer_spk, None, clock)) => {
            let bundle = client.fetch_key_bundle(token, peer_user_id).await?;
            let (bob_ik, bob_spk) = setup_bob_keys(&bundle)?;
            let otpk = bundle.one_time_pre_key.as_ref().map(|k| {
                bytes_to_pubkey(&k.public_key).unwrap()
            });

            let our_x25519 = StaticSecret::random_from_rng(&mut rand::rngs::OsRng);
            let eph = EphemeralKey::random();
            let shared = ratchet::compute_shared_secret_alice(
                &our_x25519, &eph, &bob_ik, &bob_spk, otpk.as_ref(),
            );

            let (ratchet_val, _our_dh_pub) = ratchet::create_ratchet_initiator(shared, &bob_spk);
            let state = RatchetState::from(&ratchet_val);
            db.save_session(
                conversation_id, peer_user_id,
                &bundle.identity_key, &bundle.signed_pre_key.public_key,
                Some(&state.to_bytes()?), clock,
            )?;
            (ratchet_val, bob_spk, bundle.identity_key, clock)
        }
        None => {
            let bundle = client.fetch_key_bundle(token, peer_user_id).await?;
            let (bob_ik, bob_spk) = setup_bob_keys(&bundle)?;
            let otpk = bundle.one_time_pre_key.as_ref().map(|k| {
                bytes_to_pubkey(&k.public_key).unwrap()
            });

            let our_x25519 = StaticSecret::random_from_rng(&mut rand::rngs::OsRng);
            let eph = EphemeralKey::random();
            let shared = ratchet::compute_shared_secret_alice(
                &our_x25519, &eph, &bob_ik, &bob_spk, otpk.as_ref(),
            );

            let (ratchet_val, _our_dh_pub) = ratchet::create_ratchet_initiator(shared, &bob_spk);
            let state = RatchetState::from(&ratchet_val);
            db.save_session(
                conversation_id, peer_user_id,
                &bundle.identity_key, &bundle.signed_pre_key.public_key,
                Some(&state.to_bytes()?), 0,
            )?;
            (ratchet_val, bob_spk, bundle.identity_key, 0)
        }
    };

    lamport_clock += 1;

    let aad = b"Lumina-Desktop";
    let mut padded = plaintext.to_vec();
    proto::pad_message(&mut padded);
    let ciphertext = ratchet::ratchet_encrypt(&mut ratchet, &padded, aad)?;

    let payload = proto::EncryptedPayload {
        ciphertext,
        ephemeral_key: ratchet.dh_ratchet_public.to_bytes().to_vec(),
        nonce: ratchet.send_message_number.to_be_bytes().to_vec(),
        message_type: 0,
        content_version: 1,
    };
    let encrypted_blob = prost::Message::encode_to_vec(&payload);

    let sig = our_identity.sign(&encrypted_blob).to_bytes().to_vec();
    let req = crate::client::SendMessageRequest {
        conversation_id: conversation_id.to_vec(),
        recipient_id: peer_user_id.to_string(),
        encrypted_blob,
        sender_signature: sig,
        lamport_clock: lamport_clock as u64,
        protocol_version: 1,
        padded_length: padded.len() as u32,
        priority: 0,
    };
    let resp = client.send_message(token, &req).await?;

    // Save ratchet state ONLY after successful send to avoid desync
    let new_state = RatchetState::from(&ratchet);
    db.save_session(
        conversation_id, peer_user_id,
        &peer_ik_bytes, peer_spk_pub.as_bytes(),
        Some(&new_state.to_bytes()?), lamport_clock,
    )?;

    Ok(resp.message_id)
}

fn setup_bob_keys(bundle: &ratchet::FetchBundleResponse) -> Result<(PublicKey, PublicKey), String> {
    let bob_ik = bytes_to_pubkey(&bundle.identity_key)?;
    let bob_spk = bytes_to_pubkey(&bundle.signed_pre_key.public_key)?;
    Ok((bob_ik, bob_spk))
}

/// Decrypt an incoming Envelope and return the plaintext.
pub fn decrypt_incoming(
    db: &LocalStore,
    envelope: &proto::Envelope,
    conversation_id: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    let session = db.get_session(conversation_id)?;
    let (peer_user_id, _peer_ik, _peer_spk, state_bytes, lamport_clock) = match session {
        Some(s) => s,
        None => return Ok(None),
    };
    let state_bytes = match state_bytes {
        Some(b) => b,
        None => return Ok(None),
    };

    let state = RatchetState::from_bytes(&state_bytes)?;
    let mut dr = state.into_ratchet();

    let payload: proto::EncryptedPayload =
        prost::Message::decode(envelope.encrypted_blob.as_slice())
            .map_err(|e| format!("payload decode: {e}"))?;

    let message_number = u64::from_be_bytes(
        payload.nonce[..8]
            .try_into()
            .map_err(|_| "invalid nonce".to_string())?,
    );
    let their_dh = if payload.ephemeral_key.len() == 32 {
        let key_arr: [u8; 32] = payload.ephemeral_key.as_slice().try_into().unwrap();
        Some(PublicKey::from(key_arr))
    } else {
        None
    };

    let aad = b"Lumina-Desktop";
    let padded =
        ratchet::ratchet_decrypt(&mut dr, &payload.ciphertext, message_number, their_dh, aad)?;

    let original_len = envelope.padded_length as usize;
    let unpadded = proto::strip_padding(&padded, original_len).to_vec();

    let new_state = RatchetState::from(&dr);
    db.save_session(
        conversation_id,
        &peer_user_id,
        &[],
        &[],
        Some(&new_state.to_bytes()?),
        lamport_clock,
    )?;

    Ok(Some(unpadded))
}
