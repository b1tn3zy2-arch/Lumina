use lumina_core::protocol::{Envelope, EncryptedPayload, TextContent, MediaContent};

#[test]
fn test_envelope_serialize_deserialize() {
    let env = Envelope {
        message_id: b"msg_001".to_vec(),
        conversation_id: b"conv_001".to_vec(),
        recipient_id: "bob".to_string(),
        sender_id: Some("alice".to_string()),
        device_id: "device_a1".to_string(),
        priority: 1,
        padded_length: 256,
        lamport_clock: 42,
        created_at_rounded: 1000,
        encrypted_blob: b"encrypted_data".to_vec(),
        sender_signature: b"signature".to_vec(),
        protocol_version: 1,
        sender_devices: vec![],
        content_type: 0,
    };

    let json = serde_json::to_string(&env).expect("Serialize Envelope");
    let deser: Envelope = serde_json::from_str(&json).expect("Deserialize Envelope");

    assert_eq!(deser.message_id, env.message_id);
    assert_eq!(deser.conversation_id, env.conversation_id);
    assert_eq!(deser.sender_id, env.sender_id);
    assert_eq!(deser.lamport_clock, 42);
}

#[test]
fn test_envelope_minimal_fields() {
    let env = Envelope {
        message_id: vec![0u8; 16],
        conversation_id: vec![1u8; 16],
        recipient_id: "user".to_string(),
        sender_id: None,
        device_id: "d1".to_string(),
        priority: 0,
        padded_length: 0,
        lamport_clock: 0,
        created_at_rounded: 0,
        encrypted_blob: vec![],
        sender_signature: vec![],
        protocol_version: 1,
        sender_devices: vec![],
        content_type: 0,
    };

    let json = serde_json::to_string(&env).unwrap();
    let deser: Envelope = serde_json::from_str(&json).unwrap();

    assert!(deser.sender_id.is_none());
}

#[test]
fn test_encrypted_payload_roundtrip() {
    let payload = EncryptedPayload {
        ciphertext: b"secret".to_vec(),
        ephemeral_key: b"eph_key_32_bytes____".to_vec(),
        nonce: b"nonce12byte".to_vec(),
        message_type: 42,
        content_version: 1,
    };

    let json = serde_json::to_string(&payload).unwrap();
    let deser: EncryptedPayload = serde_json::from_str(&json).unwrap();

    assert_eq!(deser.ciphertext, payload.ciphertext);
    assert_eq!(deser.message_type, 42);
}

#[test]
fn test_text_content_roundtrip() {
    let content = TextContent {
        encrypted_text: b"encrypted".to_vec(),
        content_hint: 0,
    };

    let json = serde_json::to_string(&content).unwrap();
    let deser: TextContent = serde_json::from_str(&json).unwrap();

    assert_eq!(deser.encrypted_text, b"encrypted".to_vec());
}

#[test]
fn test_media_content_roundtrip() {
    let content = MediaContent {
        media_key: b"key_here_32_bytes____".to_vec(),
        media_id: b"media_id".to_vec(),
        mime_type: "image/png".to_string(),
        file_size: 1024,
        duration_sec: Some(30),
        thumbnail_hash: Some(b"hash".to_vec()),
    };

    let json = serde_json::to_string(&content).unwrap();
    let deser: MediaContent = serde_json::from_str(&json).unwrap();

    assert_eq!(deser.mime_type, "image/png");
    assert_eq!(deser.file_size, 1024);
    assert_eq!(deser.duration_sec, Some(30));

    // Serialize with None duration
    let content2 = MediaContent {
        thumbnail_hash: None,
        ..content
    };
    let json2 = serde_json::to_string(&content2).unwrap();
    let deser2: MediaContent = serde_json::from_str(&json2).unwrap();
    assert!(deser2.thumbnail_hash.is_none());
}

#[test]
fn test_envelope_json_structure() {
    let env = Envelope {
        message_id: b"1234".to_vec(),
        conversation_id: b"abcd".to_vec(),
        recipient_id: "recip".to_string(),
        sender_id: Some("sender".to_string()),
        device_id: "dev".to_string(),
        priority: 5,
        padded_length: 100,
        lamport_clock: 999,
        created_at_rounded: 5000,
        encrypted_blob: vec![1, 2, 3],
        sender_signature: vec![4, 5, 6],
        protocol_version: 2,
        sender_devices: vec![],
        content_type: 0,
    };

    let json = serde_json::to_string_pretty(&env).unwrap();

    // Verify key fields exist in JSON
    assert!(json.contains("\"message_id\""));
    assert!(json.contains("\"conversation_id\""));
    assert!(json.contains("\"sender_id\""));
    assert!(json.contains("\"protocol_version\""));
    assert!(json.contains("\"priority\""));

    // Round-trip
    let deser: Envelope = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.protocol_version, 2);
    assert_eq!(deser.priority, 5);
}
