use lumina_core::storage::schema::create_all_tables;
use lumina_core::storage::session::SessionStore;
use lumina_core::storage::message::MessageStore;
use lumina_core::protocol::Envelope;
use rusqlite::Connection;

/// Создаёт in-memory SQLite БД со всеми таблицами
fn setup_db() -> Connection {
    let conn = Connection::open_in_memory().expect("Failed to create in-memory DB");
    conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
    create_all_tables(&conn).expect("Failed to create tables");
    conn
}

#[test]
fn test_schema_creation() {
    let conn = Connection::open_in_memory().unwrap();
    create_all_tables(&conn).unwrap();

    // Verify tables exist
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    assert!(tables.contains(&"conversations".to_string()));
    assert!(tables.contains(&"messages".to_string()));
    assert!(tables.contains(&"sessions".to_string()));
    assert!(tables.contains(&"keys".to_string()));
    assert!(tables.contains(&"pending_messages".to_string()));
}

#[test]
fn test_schema_idempotent() {
    let conn = Connection::open_in_memory().unwrap();
    // Run twice — must not error
    create_all_tables(&conn).unwrap();
    create_all_tables(&conn).unwrap();
}

#[test]
fn test_session_save_and_get() {
    let conn = setup_db();
    let store = SessionStore::new(&conn);

    let conv_id = b"conv_123";
    let root_key = [0x42u8; 32];

    store.save_session(conv_id, "alice", b"my_device", &root_key).unwrap();

    let loaded = store.get_session(conv_id, b"my_device").unwrap();
    assert!(loaded.is_some(), "Session should exist");
    assert_eq!(loaded.unwrap(), root_key.to_vec());
}

#[test]
fn test_session_get_nonexistent() {
    let conn = setup_db();
    let store = SessionStore::new(&conn);

    let result = store.get_session(b"nonexistent", b"device").unwrap();
    assert!(result.is_none(), "Non-existent session should return None");
}

#[test]
fn test_message_insert_incoming() {
    let conn = setup_db();
    let store = MessageStore::new(&conn);

    let envelope = Envelope {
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
        sender_signature: b"sig".to_vec(),
        protocol_version: 1,
        sender_devices: vec![],
        content_type: 0,
    };

    store.insert_incoming(&envelope, b"Hello Bob").unwrap();

    let messages = store.get_messages(b"conv_001", 10, 0).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].sender_user_id, "alice");
    assert_eq!(messages[0].plaintext, Some(b"Hello Bob".to_vec()));
    assert_eq!(messages[0].lamport_clock, 42);
}

#[test]
fn test_message_insert_outgoing() {
    let conn = setup_db();
    let store = MessageStore::new(&conn);

    let msg_id = store.insert_outgoing(
        b"conv_002",
        "bob",
        b"Hello from me!",
        b"encrypted_blob",
        100,
    ).unwrap();

    assert!(!msg_id.is_empty(), "Message ID should not be empty");

    let messages = store.get_messages(b"conv_002", 10, 0).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].lamport_clock, 100);
}

#[test]
fn test_message_get_pagination() {
    let conn = setup_db();
    let store = MessageStore::new(&conn);

    // Insert 5 messages
    for i in 0..5 {
        let envelope = Envelope {
            message_id: format!("msg_{}", i).into_bytes(),
            conversation_id: b"conv_003".to_vec(),
            recipient_id: "bob".to_string(),
            sender_id: Some("alice".to_string()),
            device_id: "device_a1".to_string(),
            priority: 1,
            padded_length: 256,
            lamport_clock: i as u64,
            created_at_rounded: 1000 + i,
            encrypted_blob: vec![],
            sender_signature: vec![],
            protocol_version: 1,
            sender_devices: vec![],
            content_type: 0,
        };
        store.insert_incoming(&envelope, &[i as u8]).unwrap();
    }

    // Get first 2 messages
    let page1 = store.get_messages(b"conv_003", 2, 0).unwrap();
    assert_eq!(page1.len(), 2);
    assert_eq!(page1[0].lamport_clock, 0);
    assert_eq!(page1[1].lamport_clock, 1);

    // Get next 2 with offset
    let page2 = store.get_messages(b"conv_003", 2, 2).unwrap();
    assert_eq!(page2.len(), 2);
    assert_eq!(page2[0].lamport_clock, 2);
    assert_eq!(page2[1].lamport_clock, 3);
}

#[test]
fn test_multiple_conversations() {
    let conn = setup_db();
    let store = MessageStore::new(&conn);

    // Messages in two conversations
    for i in 0..3 {
        let env = Envelope {
            message_id: format!("a_{}", i).into_bytes(),
            conversation_id: b"conv_a".to_vec(),
            recipient_id: "bob".to_string(),
            sender_id: Some("alice".to_string()),
            device_id: "d1".to_string(),
            priority: 1,
            padded_length: 256,
            lamport_clock: i,
            created_at_rounded: i,
            encrypted_blob: vec![],
            sender_signature: vec![],
            protocol_version: 1,
            sender_devices: vec![],
            content_type: 0,
        };
        store.insert_incoming(&env, &[i as u8]).unwrap();
    }

    for i in 0..2 {
        let env = Envelope {
            message_id: format!("b_{}", i).into_bytes(),
            conversation_id: b"conv_b".to_vec(),
            recipient_id: "bob".to_string(),
            sender_id: Some("alice".to_string()),
            device_id: "d1".to_string(),
            priority: 1,
            padded_length: 256,
            lamport_clock: 10 + i,
            created_at_rounded: 10 + i,
            encrypted_blob: vec![],
            sender_signature: vec![],
            protocol_version: 1,
            sender_devices: vec![],
            content_type: 0,
        };
        store.insert_incoming(&env, &[(10 + i) as u8]).unwrap();
    }

    assert_eq!(store.get_messages(b"conv_a", 10, 0).unwrap().len(), 3);
    assert_eq!(store.get_messages(b"conv_b", 10, 0).unwrap().len(), 2);
}
