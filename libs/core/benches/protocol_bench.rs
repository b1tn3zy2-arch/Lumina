// L3: Automated benchmarks for protocol serialization (§9c)

use criterion::{criterion_group, criterion_main, Criterion, BenchmarkId};
use lumina_core::protocol::envelope::{Envelope, EncryptedPayload, TextContent, MediaContent};

fn bench_envelope_ser(c: &mut Criterion) {
    let mut group = c.benchmark_group("envelope_serialization");

    let envelope = Envelope {
        message_id: vec![0u8; 16],
        conversation_id: vec![0u8; 16],
        recipient_id: "user_abc123".to_string(),
        sender_id: Some("user_def456".to_string()),
        device_id: "device_xyz".to_string(),
        priority: 1,
        padded_length: 1024,
        lamport_clock: 42,
        created_at_rounded: 1234567890,
        encrypted_blob: vec![0u8; 512],
        sender_signature: vec![0u8; 64],
        protocol_version: 1,
    };

    group.bench_with_input(BenchmarkId::new("serde_json", "envelope"), &envelope, |b, e| {
        b.iter(|| serde_json::to_vec(criterion::black_box(e)))
    });

    group.bench_with_input(BenchmarkId::new("serde_json", "envelope_minimal"), &envelope, |b, e| {
        let mut minimal = e.clone();
        minimal.sender_id = None;
        minimal.encrypted_blob = vec![0u8; 64];
        b.iter(|| serde_json::to_vec(criterion::black_box(&minimal)))
    });

    group.finish();
}

fn bench_payload_ser(c: &mut Criterion) {
    let mut group = c.benchmark_group("payload_serialization");

    let payload = EncryptedPayload {
        ciphertext: vec![0u8; 256],
        ephemeral_key: vec![0u8; 32],
        nonce: vec![0u8; 12],
        message_type: 1,
        content_version: 1,
    };

    group.bench_with_input(BenchmarkId::new("serde_json", "encrypted_payload"), &payload, |b, p| {
        b.iter(|| serde_json::to_vec(criterion::black_box(p)))
    });

    let text = TextContent {
        encrypted_text: vec![0u8; 128],
        content_hint: 0,
    };

    group.bench_with_input(BenchmarkId::new("serde_json", "text_content"), &text, |b, t| {
        b.iter(|| serde_json::to_vec(criterion::black_box(t)))
    });

    let media = MediaContent {
        media_key: vec![0u8; 32],
        media_id: vec![0u8; 16],
        mime_type: "image/jpeg".to_string(),
        file_size: 1024000,
        duration_sec: None,
        thumbnail_hash: None,
    };

    group.bench_with_input(BenchmarkId::new("serde_json", "media_content"), &media, |b, m| {
        b.iter(|| serde_json::to_vec(criterion::black_box(m)))
    });

    group.finish();
}

criterion_group!(benches, bench_envelope_ser, bench_payload_ser);
criterion_main!(benches);
