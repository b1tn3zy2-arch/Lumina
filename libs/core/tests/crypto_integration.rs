use lumina_core::crypto::double_ratchet::DoubleRatchet;
use lumina_core::crypto::ephemeral_key::EphemeralKey;
use lumina_core::crypto::x3dh::{x3dh_shared_secret, x3dh_shared_secret_bob};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

/// Полный протокольный цикл:
/// 1. Alice и Bob генерируют ключи
/// 2. X3DH key agreement
/// 3. Double Ratchet инициализация
/// 4. Alice → Bob: 1 сообщение
/// 5. Bob → Alice: ответ (DH ratchet)
/// 6. Множественные сообщения в обе стороны
#[test]
fn test_full_x3dh_double_ratchet_cycle() {
    let mut rng = OsRng;

    // ── 1. Key Generation ──

    let alice_x_ik = StaticSecret::random_from_rng(&mut rng);
    let alice_eph = EphemeralKey::random_from_rng(&mut rng);
    let alice_x_ik_pub = PublicKey::from(&alice_x_ik);
    let alice_eph_pub = alice_eph.public_key();

    let bob_x_ik = StaticSecret::random_from_rng(&mut rng);
    let bob_x_spk = StaticSecret::random_from_rng(&mut rng);
    let bob_x_otpk = StaticSecret::random_from_rng(&mut rng);
    let bob_x_ik_pub = PublicKey::from(&bob_x_ik);
    let bob_x_spk_pub = PublicKey::from(&bob_x_spk);
    let bob_x_otpk_pub = PublicKey::from(&bob_x_otpk);

    // Alice: SK = X3DH(IK_A, EK_A, IK_B, SPK_B, OTPK_B)
    let alice_sk = x3dh_shared_secret(
        &alice_x_ik,
        &alice_eph,
        &bob_x_ik_pub,
        &bob_x_spk_pub,
        Some(&bob_x_otpk_pub),
    );

    // Bob: SK = X3DH(IK_B, SPK_B, OTPK_B, IK_A, EK_A)
    let bob_sk = x3dh_shared_secret_bob(
        &bob_x_ik,
        &bob_x_spk,
        Some(&bob_x_otpk),
        &alice_x_ik_pub,
        &alice_eph_pub,
    );

    assert_eq!(alice_sk, bob_sk, "X3DH shared secrets must match");

    // ── 3. Double Ratchet Initialization ──

    // Alice: initiator with ephemeral key as DH ratchet key
    let mut alice_dr = DoubleRatchet::new_initiator(
        alice_sk,
        alice_eph.into_inner(),
        bob_x_spk_pub,
    );

    // Bob: receiver with his SPK and Alice's ephemeral public
    let mut bob_dr = DoubleRatchet::new_receiver(
        bob_sk,
        bob_x_spk,
        alice_eph_pub,
    );

    // ── 4. Alice sends first message ──

    let msg1 = b"Hello Bob, this is Alice!";
    let ct1 = alice_dr.encrypt(msg1, b"Lumina-DR").expect("Alice encrypt failed");
    let pt1 = bob_dr.decrypt(&ct1, 0, None, b"Lumina-DR").expect("Bob decrypt failed");
    assert_eq!(msg1.to_vec(), pt1, "Message 1 mismatch");

    // ── 5. Bi-directional: Bob sends reply (DH ratchet triggered) ──

    let msg2 = b"Hi Alice, Bob here!";
    let ct2 = bob_dr.encrypt(msg2, b"Lumina-DR").expect("Bob encrypt failed");

    // Alice receives Bob's message with Bob's DH public key
    let pt2 = alice_dr.decrypt(&ct2, 0, Some(bob_dr.dh_ratchet_public), b"Lumina-DR")
        .expect("Alice decrypt failed");
    assert_eq!(msg2.to_vec(), pt2, "Message 2 mismatch");

    // ── 6. Multiple messages in both directions ──

    for i in 0..5 {
        let a_msg = format!("Alice msg {}", i);
        let ct = alice_dr.encrypt(a_msg.as_bytes(), b"Lumina-DR").expect("Alice encrypt");
        let pt = bob_dr.decrypt(&ct, (i + 1) as u64, None, b"Lumina-DR").expect("Bob decrypt");
        assert_eq!(a_msg.as_bytes(), pt.as_slice(), "Alice msg {}", i);

        let b_msg = format!("Bob msg {}", i);
        let ct = bob_dr.encrypt(b_msg.as_bytes(), b"Lumina-DR").expect("Bob encrypt");
        let pt = alice_dr.decrypt(&ct, (i + 1) as u64, Some(bob_dr.dh_ratchet_public), b"Lumina-DR")
            .expect("Alice decrypt");
        assert_eq!(b_msg.as_bytes(), pt.as_slice(), "Bob msg {}", i);
    }
}

/// X3DH без OTPK + Double Ratchet полный цикл
#[test]
fn test_x3dh_without_otpk_full_cycle() {
    let mut rng = OsRng;

    let alice_ik = StaticSecret::random_from_rng(&mut rng);
    let alice_eph = EphemeralKey::random_from_rng(&mut rng);
    let alice_ik_pub = PublicKey::from(&alice_ik);
    let alice_eph_pub = alice_eph.public_key();

    let bob_ik = StaticSecret::random_from_rng(&mut rng);
    let bob_spk = StaticSecret::random_from_rng(&mut rng);
    let bob_ik_pub = PublicKey::from(&bob_ik);
    let bob_spk_pub = PublicKey::from(&bob_spk);

    let alice_sk = x3dh_shared_secret(
        &alice_ik, &alice_eph,
        &bob_ik_pub, &bob_spk_pub, None,
    );

    let bob_sk = x3dh_shared_secret_bob(
        &bob_ik, &bob_spk, None,
        &alice_ik_pub, &alice_eph_pub,
    );

    assert_eq!(alice_sk, bob_sk);

    let mut alice_dr = DoubleRatchet::new_initiator(alice_sk, alice_eph.into_inner(), bob_spk_pub);
    let mut bob_dr = DoubleRatchet::new_receiver(bob_sk, bob_spk, alice_eph_pub);

    let msg = b"X3DH without OTPK works!";
    let ct = alice_dr.encrypt(msg, b"Lumina-DR").unwrap();
    let pt = bob_dr.decrypt(&ct, 0, None, b"Lumina-DR").unwrap();
    assert_eq!(msg.to_vec(), pt);
}

/// Out-of-order messages (skip up to MAX_SKIP)
#[test]
fn test_out_of_order_messages() {
    let mut rng = OsRng;

    let alice_ik = StaticSecret::random_from_rng(&mut rng);
    let alice_eph = EphemeralKey::random_from_rng(&mut rng);
    let alice_ik_pub = PublicKey::from(&alice_ik);
    let alice_eph_pub = alice_eph.public_key();

    let bob_ik = StaticSecret::random_from_rng(&mut rng);
    let bob_spk = StaticSecret::random_from_rng(&mut rng);
    let bob_ik_pub = PublicKey::from(&bob_ik);
    let bob_spk_pub = PublicKey::from(&bob_spk);

    let alice_sk = x3dh_shared_secret(
        &alice_ik, &alice_eph,
        &bob_ik_pub, &bob_spk_pub, None,
    );
    let bob_sk = x3dh_shared_secret_bob(
        &bob_ik, &bob_spk, None,
        &alice_ik_pub, &alice_eph_pub,
    );

    let mut alice_dr = DoubleRatchet::new_initiator(alice_sk, alice_eph.into_inner(), bob_spk_pub);
    let mut bob_dr = DoubleRatchet::new_receiver(bob_sk, bob_spk, alice_eph_pub);

    // Send 5 messages
    let msgs: Vec<_> = (0..5).map(|i| format!("Msg {}", i)).collect();
    let cts: Vec<_> = msgs.iter().map(|m| alice_dr.encrypt(m.as_bytes(), b"Lumina-DR").unwrap()).collect();

    // Receive out of order: msg 4, msg 2, msg 0, msg 3, msg 1
    let order = [4usize, 2, 0, 3, 1];
    for &idx in &order {
        let pt = bob_dr.decrypt(&cts[idx], idx as u64, None, b"Lumina-DR").unwrap();
        assert_eq!(msgs[idx].as_bytes(), pt.as_slice(), "Out-of-order msg {}", idx);
    }
}
