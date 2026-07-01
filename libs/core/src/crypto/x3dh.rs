use crate::crypto::ephemeral_key::EphemeralKey;
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

pub const SHARED_SECRET_SIZE: usize = 32;

/// Alice's X3DH computation (initiator).
///
/// Spec (CRYPTO.md §3.1) requires `EphemeralSecret` for EK — we use the
/// [`EphemeralKey`] wrapper instead because x25519-dalek's `EphemeralSecret`
/// consumes self on `diffie_hellman()`, whereas X3DH reuses the same ephemeral
/// for DH2+DH3+DH4 within one session. [`EphemeralKey`] wraps `StaticSecret`
/// internally and matches the spec's intent (fresh per session, single-use).
pub fn x3dh_shared_secret(
    identity_priv: &StaticSecret,
    ephemeral: &EphemeralKey,
    bob_identity_pub: &PublicKey,
    bob_signed_prekey_pub: &PublicKey,
    bob_otpk_pub: Option<&PublicKey>,
) -> [u8; SHARED_SECRET_SIZE] {
    let dh1 = identity_priv.diffie_hellman(bob_signed_prekey_pub);
    let dh2 = ephemeral.diffie_hellman(bob_identity_pub);
    let dh3 = ephemeral.diffie_hellman(bob_signed_prekey_pub);

    let mut ikm = Vec::with_capacity(128);
    ikm.extend_from_slice(dh1.as_bytes());
    ikm.extend_from_slice(dh2.as_bytes());
    ikm.extend_from_slice(dh3.as_bytes());

    if let Some(otpk) = bob_otpk_pub {
        let dh4 = ephemeral.diffie_hellman(otpk);
        ikm.extend_from_slice(dh4.as_bytes());
    }

    let salt = identity_priv.diffie_hellman(bob_identity_pub);
    let hkdf = Hkdf::<Sha256>::new(Some(salt.as_bytes()), &ikm);

    let mut shared_secret = [0u8; SHARED_SECRET_SIZE];
    hkdf.expand(b"Lumina-X3DH", &mut shared_secret)
        .expect("HKDF expand failed");

    shared_secret
}

/// Wrapper around `x3dh_shared_secret` with the naming convention `x3dh_compute_alice`.
/// Provided for spec compliance (CRYPTO.md §3.1).
pub fn x3dh_compute_alice(
    identity_priv: &StaticSecret,
    ephemeral: &EphemeralKey,
    bob_identity_pub: &PublicKey,
    bob_signed_prekey_pub: &PublicKey,
    bob_otpk_pub: Option<&PublicKey>,
) -> [u8; SHARED_SECRET_SIZE] {
    x3dh_shared_secret(
        identity_priv,
        ephemeral,
        bob_identity_pub,
        bob_signed_prekey_pub,
        bob_otpk_pub,
    )
}

/// Bob's X3DH computation (receiver).
/// Computes the same shared secret using Bob's private keys and Alice's public keys.
pub fn x3dh_shared_secret_bob(
    bob_identity_priv: &StaticSecret,
    bob_signed_prekey_priv: &StaticSecret,
    bob_otpk_priv: Option<&StaticSecret>,
    alice_identity_pub: &PublicKey,
    alice_ephemeral_pub: &PublicKey,
) -> [u8; SHARED_SECRET_SIZE] {
    let dh1 = bob_signed_prekey_priv.diffie_hellman(alice_identity_pub);
    let dh2 = bob_identity_priv.diffie_hellman(alice_ephemeral_pub);
    let dh3 = bob_signed_prekey_priv.diffie_hellman(alice_ephemeral_pub);

    let mut ikm = Vec::with_capacity(128);
    ikm.extend_from_slice(dh1.as_bytes());
    ikm.extend_from_slice(dh2.as_bytes());
    ikm.extend_from_slice(dh3.as_bytes());

    if let Some(otpk_priv) = bob_otpk_priv {
        let dh4 = otpk_priv.diffie_hellman(alice_ephemeral_pub);
        ikm.extend_from_slice(dh4.as_bytes());
    }

    let salt = bob_identity_priv.diffie_hellman(alice_identity_pub);
    let hkdf = Hkdf::<Sha256>::new(Some(salt.as_bytes()), &ikm);

    let mut shared_secret = [0u8; SHARED_SECRET_SIZE];
    hkdf.expand(b"Lumina-X3DH", &mut shared_secret)
        .expect("HKDF expand failed");

    shared_secret
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_x3dh_computes_shared_secret() {
        let mut rng = OsRng;
        let alice_ik = StaticSecret::random_from_rng(&mut rng);
        let alice_ephemeral = EphemeralKey::random_from_rng(&mut rng);
        let _alice_ik_pub = PublicKey::from(&alice_ik);

        let bob_ik = StaticSecret::random_from_rng(&mut rng);
        let bob_ik_pub = PublicKey::from(&bob_ik);

        let bob_spk = StaticSecret::random_from_rng(&mut rng);
        let bob_spk_pub = PublicKey::from(&bob_spk);

        let bob_otpk = StaticSecret::random_from_rng(&mut rng);
        let bob_otpk_pub = PublicKey::from(&bob_otpk);

        let secret = x3dh_shared_secret(
            &alice_ik,
            &alice_ephemeral,
            &bob_ik_pub,
            &bob_spk_pub,
            Some(&bob_otpk_pub),
        );

        assert_eq!(secret.len(), 32);
        assert!(secret.iter().any(|&b| b != 0));
    }

    #[test]
    fn test_x3dh_without_otpk() {
        let mut rng = OsRng;
        let alice_ik = StaticSecret::random_from_rng(&mut rng);
        let alice_ephemeral = EphemeralKey::random_from_rng(&mut rng);

        let bob_ik = StaticSecret::random_from_rng(&mut rng);
        let bob_ik_pub = PublicKey::from(&bob_ik);

        let bob_spk = StaticSecret::random_from_rng(&mut rng);
        let bob_spk_pub = PublicKey::from(&bob_spk);

        let secret = x3dh_shared_secret(
            &alice_ik,
            &alice_ephemeral,
            &bob_ik_pub,
            &bob_spk_pub,
            None,
        );

        assert_eq!(secret.len(), 32);
        assert!(secret.iter().any(|&b| b != 0));
    }

    #[test]
    fn test_x3dh_symmetric() {
        let mut rng = OsRng;

        let alice_ik = StaticSecret::random_from_rng(&mut rng);
        let alice_eph = EphemeralKey::random_from_rng(&mut rng);
        let alice_ik_pub = PublicKey::from(&alice_ik);
        let alice_eph_pub = alice_eph.public_key();

        let bob_ik = StaticSecret::random_from_rng(&mut rng);
        let bob_spk = StaticSecret::random_from_rng(&mut rng);
        let bob_otpk = StaticSecret::random_from_rng(&mut rng);
        let bob_ik_pub = PublicKey::from(&bob_ik);
        let bob_spk_pub = PublicKey::from(&bob_spk);
        let bob_otpk_pub = PublicKey::from(&bob_otpk);

        let alice_sk = x3dh_shared_secret(
            &alice_ik, &alice_eph,
            &bob_ik_pub, &bob_spk_pub, Some(&bob_otpk_pub),
        );

        let bob_sk = x3dh_shared_secret_bob(
            &bob_ik, &bob_spk, Some(&bob_otpk),
            &alice_ik_pub, &alice_eph_pub,
        );

        assert_eq!(alice_sk, bob_sk, "X3DH shared secrets must match");
    }
}
