use criterion::{criterion_group, criterion_main, Criterion, BenchmarkId};
use lumina_core::crypto::double_ratchet::DoubleRatchet;
use lumina_core::crypto::ephemeral_key::EphemeralKey;
use lumina_core::crypto::x3dh;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

fn bench_x3dh(c: &mut Criterion) {
    let mut group = c.benchmark_group("x3dh");

    let mut rng = OsRng;
    let alice_ik = StaticSecret::random_from_rng(&mut rng);
    let alice_ek = EphemeralKey::random_from_rng(&mut rng);
    let bob_ik = StaticSecret::random_from_rng(&mut rng);
    let bob_spk = StaticSecret::random_from_rng(&mut rng);
    let bob_otpk = StaticSecret::random_from_rng(&mut rng);

    let bob_ik_pub = PublicKey::from(&bob_ik);
    let bob_spk_pub = PublicKey::from(&bob_spk);
    let bob_otpk_pub = PublicKey::from(&bob_otpk);

    group.bench_function("x3dh_3dh", |b| {
        b.iter(|| {
            x3dh::x3dh_shared_secret(
                &alice_ik, &alice_ek, &bob_ik_pub, &bob_spk_pub, None,
            )
        })
    });

    group.bench_function("x3dh_4dh", |b| {
        b.iter(|| {
            x3dh::x3dh_shared_secret(
                &alice_ik, &alice_ek, &bob_ik_pub, &bob_spk_pub, Some(&bob_otpk_pub),
            )
        })
    });

    group.bench_function("x3dh_bob_3dh", |b| {
        b.iter(|| {
            x3dh::x3dh_shared_secret_bob(
                &bob_ik, &bob_spk, None,
                &PublicKey::from(&alice_ik), &alice_ek.public_key(),
            )
        })
    });

    group.bench_function("x3dh_bob_4dh", |b| {
        b.iter(|| {
            x3dh::x3dh_shared_secret_bob(
                &bob_ik, &bob_spk, Some(&bob_otpk),
                &PublicKey::from(&alice_ik), &alice_ek.public_key(),
            )
        })
    });

    group.finish();
}

fn bench_double_ratchet(c: &mut Criterion) {
    let mut rng = OsRng;

    // Setup: create two ratchet instances
    let alice_dh = StaticSecret::random_from_rng(&mut rng);
    let bob_dh = StaticSecret::random_from_rng(&mut rng);
    let bob_dh_pub = PublicKey::from(&bob_dh);

    let shared_secret: [u8; 32] = rand::random();
    let alice_ratchet = DoubleRatchet::new_initiator(shared_secret, alice_dh, bob_dh_pub);

    let mut group = c.benchmark_group("double_ratchet");

    group.bench_function("ratchet_encrypt_1kb", |b| {
        let mut ratchet = alice_ratchet.clone();
        let plaintext = vec![0u8; 1024];
        b.iter(|| {
            let result = ratchet.encrypt(plaintext.clone());
            criterion::black_box(result)
        })
    });

    group.bench_function("ratchet_encrypt_10kb", |b| {
        let mut ratchet = alice_ratchet.clone();
        let plaintext = vec![0u8; 10240];
        b.iter(|| {
            let result = ratchet.encrypt(plaintext.clone());
            criterion::black_box(result)
        })
    });

    group.finish();
}

criterion_group!(benches, bench_x3dh, bench_double_ratchet);
criterion_main!(benches);
