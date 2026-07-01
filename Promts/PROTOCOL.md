# Lumina — Спецификация протокола и API

---

## 1. ВЫБОР И ОБОСНОВАНИЕ ФОРМАТА СООБЩЕНИЙ

### Решение: Protobuf

| Критерий | Protobuf | FlatBuffers | CBOR | MessagePack |
|----------|----------|-------------|------|-------------|
| Размер | ⭐⭐⭐ (компактный) | ⭐⭐ (без сжатия) | ⭐⭐⭐ | ⭐⭐ |
| Скорость парсинга в Rust | ⭐⭐ (prost) | ⭐⭐⭐ (zero-copy) | ⭐⭐⭐ | ⭐⭐ |
| Code generation | ⭐⭐⭐ (prost+protoc) | ⭐⭐ (flatc) | ⭐ (ручной) | ⭐ (ручной) |
| Schema evolution | ⭐⭐⭐ (field numbers) | ⭐⭐ (union) | ⭐⭐ | ⭐⭐ |
| WASM target | ⭐⭐⭐ (prost) | ⭐⭐⭐ | ⭐⭐⭐ | ⭐⭐⭐ |
| Rust ecosystem | ⭐⭐⭐ (prost, tonic) | ⭐⭐ | ⭐⭐ | ⭐⭐ |
| Billion-laughs защита | ⭐⭐⭐ | ⭐⭐ | ⭐ | ⭐ |
| Zero-copy | ❌ | ✅ | ❌ | ❌ |

**Обоснование:**
- Schema evolution критичен для долгоживущего протокола. Protobuf с field numbers позволяет добавлять поля без ломки.
- Code generation ускоряет разработку в 3-4 раза: .proto файл -> типы Rust + де/сериализация automagic.
- Экосистема Rust: `prost` — стандарт де-факто, работает с `tonic` (gRPC) для будущих расширений.
- Zero-copy FlatBuffers не даёт преимущества: сообщения <1KB, копирование тривиально.
- WASM: `prost` успешно компилируется в wasm32-unknown-unknown с `wasm-pack`.

### Envelope (Protobuf)

```protobuf
syntax = "proto3";
package lumina.envelope;
option optimize_for = LITE_RUNTIME;

message Envelope {
  MessageId message_id = 1;
  MessageId conversation_id = 2;
  RecipientId recipient_id = 3;
  SenderId sender_id = 4;
  DeviceId device_id = 5;
  repeated DeviceId sender_devices = 6;
  uint32 priority = 7;
  uint32 padded_length = 8;
  uint64 lamport_clock = 9;
  uint64 created_at_rounded = 10;
  bytes encrypted_blob = 11;
  bytes sender_signature = 12;
  uint32 protocol_version = 13;
  reserved 14 to 20;
  uint32 content_type = 21;
}

message MessageId {
  bytes uuid = 1;
}

message RecipientId {
  string domain = 1;
  bytes user_uuid = 2;
}

message SenderId {
  string username = 1;
  string domain = 2;
  bytes user_uuid = 3;
}

message DeviceId {
  bytes device_uuid = 1;
}
```

### Payload (клиент -> клиент, E2EE)

```protobuf
message EncryptedPayload {
  bytes ciphertext = 1;
  bytes ephemeral_key = 2;
  bytes nonce = 3;
  uint32 message_type = 4;
  uint32 content_version = 5;
}

message TextMessage {
  bytes encrypted_text = 1;
  uint32 content_hint = 2;
}

message MediaMessage {
  bytes media_key = 1;
  bytes media_id = 2;
  string mime_type = 3;
  uint32 file_size = 4;
  optional uint32 duration_sec = 5;
  optional bytes thumbnail_hash = 6;
}

message ReactionMessage {
  bytes target_message_id = 1;
  string emoji = 2;
}

message DeleteMessage {
  bytes target_message_id = 1;
  bool for_everyone = 2;
}
```

### Padding strategy

```
Фиксированный размер: 256 байт
  - Все сообщения <= 256 байт -> pad до 256
  - Сообщения > 256 байт -> фрагментация с шагом 256

Фрагментация:
  - Каждый фрагмент — отдельный Envelope
  - fragment_index + total_fragments в encrypted_blob
  - Клиент собирает по fragment_index, расшифровывает собранное

Rate limiting:
  - Считается padded размер (кратен 256)
  - 100 req/s = 100 x 256 = 25.6 KB/s пропускная способность per user
  - Для файлов: ограничение по суммарному padded size, не по количеству
```

---

## 2. CLIENT-SERVER API

### Layer 1: Auth & Identity (HTTPS/REST)

Base URL: https://{domain}/api/v1/auth
TLS: 1.3 minimum, HTTP/2 preferred
Content-Type: application/json (REST)

#### POST /api/v1/auth/register

Request:
{
  "username": "alice",
  "public_key_ed25519": "base64...",
  "seed_phrase_hash": "base64...",
  "device_name": "iPhone 15 Pro",
  "device_platform": "ios"
}

-> 201 Created
{
  "user_id": "uuid-v7",
  "device_id": "uuid-v7",
  "token": "v4.local.eyJ...",
  "token_expires_at": 1718086400,
  "server_public_key": "base64..."
}

-> 409 Conflict (username_taken)
-> 429 Too Many Requests (retry_after: 30)

#### POST /api/v1/auth/login

Request:
{
  "username": "alice",
  "signature": "base64...",
  "nonce": "base64...",
  "timestamp": 1718000000,
  "device_name": "Desktop",
  "device_platform": "desktop"
}

-> 200 OK
{
  "device_id": "uuid-v7",
  "token": "v4.local.eyJ...",
  "token_expires_at": 1718086400
}

#### POST /api/v1/auth/recover

Request:
{
  "username": "alice",
  "signature": "base64...",
  "new_public_key": "base64...",
  "seed_phrase_hash": "base64...",
  "device_name": "Pixel 9",
  "device_platform": "android"
}

-> 200 OK
{
  "device_id": "uuid-v7",
  "token": "v4.local.eyJ...",
  "token_expires_at": 1718086400,
  "revoked_devices": ["uuid-v7", "uuid-v7"]
}

#### POST /api/v1/auth/recover/social

Request:
{
  "username": "alice",
  "recovery_shares": [
    { "share": "base64...", "from_contact": "bob" },
    { "share": "base64...", "from_contact": "carol" }
  ],
  "new_public_key": "base64...",
  "device_name": "Pixel 9",
  "device_platform": "android"
}

-> 200 OK (аналогично RecoverResponse)

#### WebAuthn flows

POST /api/v1/auth/webauthn/register/challenge
Request: { "username": "alice" }
-> 200: { "challenge": "base64...", "rp_id": "lumina.io", "rp_name": "Lumina", "user_id": "uuid-v7", "timeout": 60000 }

POST /api/v1/auth/webauthn/register/complete
Request: { "username": "alice", "credential_id": "base64...", "attestation_object": "base64...", "client_data_json": "base64..." }
-> 200: { "success": true }

POST /api/v1/auth/webauthn/authenticate/challenge
Request: { "username": "alice" }
-> 200: { "challenge": "base64...", "rp_id": "lumina.io", "timeout": 60000 }

POST /api/v1/auth/webauthn/authenticate/complete
Request: { "username": "alice", "signature": "base64...", "authenticator_data": "base64...", "client_data_json": "base64..." }
-> 200: { "token": "v4.local.eyJ...", "token_expires_at": 1718086400 }

#### Device management

POST /api/v1/auth/device/register
Request: { "push_token": "base64...", "platform": "ios", "app_version": "1.0.0" }
-> 200: { "success": true }

DELETE /api/v1/auth/device/{device_id}
-> 200: { "revoked": true }

GET /api/v1/auth/devices
-> 200: { "devices": [{ "device_id": "uuid-v7", "device_name": "iPhone 15 Pro", "platform": "ios", "last_active": 1718000000, "current_session": true }] }

#### Rate limits per endpoint (Auth)

| Endpoint | Limit | Burst | Ban |
|----------|-------|-------|-----|
| POST /register | 3 / hour / IP | - | 24h after 10 attempts |
| POST /login | 5 / min / user | - | 1h after 15 attempts |
| POST /recover | 3 / day / user | - | 7 days after 5 attempts |
| POST /webauthn/* | 10 / min / user | - | - |
| DELETE /device/{id} | 5 / hour / user | - | - |
| GET /devices | 60 / hour / user | - | - |

---

### Layer 2: Key Exchange & E2EE Setup

WebTransport: /wt/keys
REST fallback: /api/v1/keys

#### POST /api/v1/keys/bundle (upload)

Request:
{
  "identity_key": "base64...",
  "signed_pre_key": {
    "public_key": "base64...",
    "signature": "base64...",
    "key_id": 1,
    "created_at": 1718000000
  },
  "one_time_pre_keys": [
    { "public_key": "base64...", "key_id": 100, "is_one_time": true }
  ]
}

-> 201 Created
{
  "accepted": 50,
  "remaining_otpk_slots": 50
}

#### GET /api/v1/keys/bundle/{user_id}

-> 200 OK
{
  "identity_key": "base64...",
  "signed_pre_key": { "public_key": "base64...", "signature": "base64...", "key_id": 1, "created_at": 1718000000 },
  "one_time_pre_key": { "public_key": "base64...", "key_id": 100, "is_one_time": true },
  "key_id": 100
}

#### POST /api/v1/keys/one-time (top up)

Request: { "one_time_pre_keys": [...] }
-> 200: { "total": 75, "threshold": 10, "needs_top_up": false }

#### GET /api/v1/keys/one-time/status

-> 200: { "total": 3, "threshold": 10, "needs_top_up": true }

#### Rate limits per endpoint (Keys)

| Endpoint | Limit | Notes |
|----------|-------|-------|
| POST /keys/bundle | 10 / hour / user | Full bundle upload |
| GET /keys/bundle/{id} | 1000 / hour / user | Normal traffic |
| POST /keys/one-time | 60 / hour / user | Top ups |
| GET /keys/one-time/status | 60 / hour / user | Check |
| DELETE /keys/device/{id} | 5 / hour / user | |

---

### Layer 3: Real-time Sync (WebTransport)

#### Connection URL

wt://{domain}:9443/wt/sync?token={paseto}&device_id={uuid}
wss://{domain}:9444/ws/sync?token={paseto}&device_id={uuid}  (fallback)

#### Stream structure

Stream 0: Control (bidirectional)
  Client -> Server: AuthFrame, Heartbeat, AckFrame
  Server -> Client: KeepAlive, ReceiptFrame

Stream 2: Sync Data (bidirectional)
  Client -> Server: SyncRequest
  Server -> Client: SyncResponse (messages batch)

Stream 4: Media Upload (bidirectional)
  Client -> Server: ChunkedUpload
  Server -> Client: ChunkStatus

Stream 6: Server Push (server-initiated, unidirectional)
Stream 8: Urgent Push (server-initiated, unidirectional, priority >= 1)

#### Auth and Handshake

1. Client opens WebTransport session with token in URL
2. Server verifies PASETO token, extracts user_id + device_id
3. Client sends AuthFrame on Stream 0:
   { frame_type: 0, device_id: "uuid-v7", session_version: 1, supported_features: ["batch_ack"] }
4. Server responds:
   { frame_type: 1, session_id: "uuid-v7", heartbeat_interval_ms: 30000, server_features: [], protocol_version: 1 }

Frame types:
  0 = Auth, 1 = AuthResponse, 2 = Heartbeat, 3 = KeepAlive
  4 = Ack, 5 = Receipt, 6 = SyncRequest, 7 = SyncResponse
  8 = UrgentMessage, 9 = MediaChunk, 10 = MediaChunkAck
  11 = Error, 12 = GoAway

#### Sync flow

Client -> Server (Stream 2):
  SyncRequest { request_id, last_message_id, last_lamport_clock, filter, timeout_ms: 30000 }

Server -> Client (Stream 2):
  SyncResponse { request_id, messages: [Envelope...], has_more: false, next_cursor: null, server_time }

#### Ack flow

Client -> Server (Stream 0):
  AckFrame { message_ids: ["uuid-v7", "uuid-v7"] }
  -> Server удаляет подтверждённые сообщения из очереди

#### Heartbeat

Client -> Server (Stream 0): Heartbeat {} (каждые 30s)
Server -> Client (Stream 0): KeepAlive {} (если 60s тишины)
Timeout: 120s без активности -> session closed

#### WebSocket fallback

Причины fallback:
  - QUIC заблокирован корпоративным firewall
  - Клиент использует WebSocket API (Service Worker)
  - Сеть не поддерживает UDP

Синхронизация: одно устройство может держать ТОЛЬКО ОДНО соединение
  (WT или WS, не оба). При reconnect старое соединение закрывается.

---

### Layer 4: Media & Files (HTTP/2)

#### POST /api/v1/media/upload

Request:
  Content-Type: multipart/form-data
  Body: { file: binary, encrypted_key: base64... }
  (файл уже зашифрован на клиенте XChaCha20-Poly1305)

-> 201 Created
  { "media_id": "sha256-hash", "upload_url": "https://minio.domain/bucket/media_id" }

#### GET /api/v1/media/{media_id}

-> 302 Redirect to MinIO presigned URL (ttl: 1 hour)
  Client скачивает файл, расшифровывает media_key'ом из MediaMessage

#### DELETE /api/v1/media/{media_id}

-> 200: { "deleted": true }
  (soft delete: ключ шифрования удаляется, файл становится недоступен)

#### Rate limits (Media)

| Endpoint | Limit |
|----------|-------|
| POST /media/upload | 100 MB / hour / user |
| GET /media/{id} | 1000 / hour / user |
| DELETE /media/{id} | 60 / hour / user |

---

## 3. SERVER-SERVER (FEDERATION) PROTOCOL

### Выбор: Собственный протокол поверх QUIC (lumina-federation)

| Критерий | Matrix S2S | Свой (lumina-federation) |
|----------|-----------|-------------------------|
| Сложность имплементации | Высокая (state resolution, rooms) | Средняя (только доставка) |
| Аудит безопасности | Был, но поверх HTTPS | Свежий дизайн, QUIC-native |
| Совместимость | С Matrix клиентами | Только Lumina |
| Размер сообщений | JSON -> большой overhead | Protobuf -> компактный |
| Задержка | HTTPS/TCP -> выше | QUIC -> ниже |
| Metadata leak | HTTP headers | Минимум (Protobuf binary) |
| Flow control | HTTP level | QUIC stream level |

**Решение:** собственный протокол поверх QUIC. Причина:
- Matrix S2S слишком тяжёл для наших целей (rooms, state resolution, event graph)
- Мы не строим Matrix-клиент — нам не нужна обратная совместимость
- QUIC даёт встроенное мультиплексирование, TLS 1.3, 0-RTT, connection migration
- Protobuf компактнее JSON в разы (важно для federation трафика)
- Matrix S2S на HTTP/2 — мы можем добавить bridge позже (Phase 3)

### Протокол federation

`
Сервер A (lumina.io)                Сервер B (custom.org)
       |                                  |
       | 1. DNS SRV _lumina._tcp          |
       |    -> custom.org:9443            |
       |                                  |
       | 2. QUIC + mTLS handshake         |
       |<================================>|
       |                                  |
       | 3. FederationHandshake           |
       |    { domain: "lumina.io",        |
       |      public_key: "base64...",    |
       |      capabilities: [...] }       |
       |--------------------------------->|
       |    { accepted: true,             |
       |      public_key: "base64..." }   |
       |<---------------------------------|
       |                                  |
       | 4. FederationMessage             |
       |    { message_id,                 |
       |      from: "@alice:lumina.io",   |
       |      to: "@bob:custom.org",      |
       |      encrypted_blob: bytes,      |
       |      timestamp,                  |
       |      ttl: 86400 }                |
       |--------------------------------->|
       |    FederationAck                 |
       |    { status: "delivered",        |
       |      server_message_id }         |
       |<---------------------------------|
       |                                  |
`

### Federation API endpoints

POST /federation/v1/invite
Request: { "domain": "custom.org", "public_key": "base64...", "admins": ["@admin:custom.org"] }
-> 200: { "invite_id": "uuid-v7", "status": "pending" }

POST /federation/v1/message
Request: { "from": "@alice:lumina.io", "to": "@bob:custom.org", "encrypted_blob": "base64...", "timestamp": 1718000000 }
-> 200: { "status": "delivered", "server_message_id": "uuid-v7" }
-> 429: { "status": "rate_limited", "retry_after": 30 }
-> 404: { "status": "user_not_found" }

POST /federation/v1/message/ack
Request: { "original_message_id": "uuid-v7", "delivered_to_device": true, "timestamp": 1718000100 }
-> 200: { "status": "acknowledged" }

GET /federation/v1/keys/server
-> 200: { "public_key": "base64...", "fingerprint": "sha256...", "expires_at": 1718686400 }

POST /federation/v1/keys/query
Request: { "users": ["@bob:custom.org", "@carol:custom.org"] }
-> 200: { "results": { "@bob:custom.org": { "identity_key": "base64...", "signed_pre_key": {...} }, ... } }

GET /federation/v1/discovery
-> 200: { "uri": "lumina://custom.org:9443", "public_key": "base64...", "version": "1.0", "federation_capabilities": ["message", "key_query"] }

### Retry strategy

| Attempt | Delay | Jitter |
|---------|-------|--------|
| 1 | 1s | +/- 500ms |
| 2 | 5s | +/- 1s |
| 3 | 30s | +/- 5s |
| 4 | 5min | +/- 30s |
| 5 | 1h | +/- 5min |
| 6+ | 4h | +/- 30min |
| Dead letter queue after 24h | | |

### Backpressure

Token bucket per remote domain:
  - Incoming: 100 msg/s (capacity: 1000 burst)
  - Outgoing: 50 msg/s (capacity: 500 burst)

Circuit breaker:
  - 50% errors over 5min -> open circuit (stop sending, retry after 5min)
  - 10 consecutive timeouts -> open circuit
  - Half-open after 2min: 1 test message

---

## 4. PUSH-NOTIFICATION PROTOCOL

### Zero-knowledge push payload

Push Relay видит:
  { "encrypted_payload": "base64...", "priority": 0, "device_id": "uuid-v7" }

encrypted_payload (зашифрован ключом, известным ТОЛЬКО клиенту и Push Relay):
  { "conversation_hash": "sha256...",
    "sender_preview": "base64...",    (encrypted username)
    "badge_count": 3,
    "needs_fetch": true }

Клиент расшифровывает при получении push, показывает preview.
Если не может расшифровать (ключ не загружен) -> "New message from unknown".

### Payload structure (client-decrypted)

`json
{
  "conversation_hash": "a1b2c3...",     // для группировки уведомлений
  "sender_username": "alice",           // plaintext после расшифровки
  "sender_domain": "lumina.io",
  "message_preview": "...",              // первые 80 символов (plain)
  "priority": 0,
  "badge_count": 3,
  "has_media": false,
  "conversation_name": "Alice"           // display name, encrypted
}
`

### Batch optimization

Normal priority (0): collect 2s -> batch
Important priority (1): collect 500ms -> batch
Urgent priority (2): send immediately

Соalescing: 3 сообщения из одного чата -> 1 push "3 new messages from Alice"

Silent push (тихие чаты): push с needs_fetch: true, без preview
  - Клиент получает silent push, делает fetch, но НЕ показывает уведомление
  - Пользователь видит badge при открытии приложения

### Platform differences

iOS:
  - APNs payload limit: 4KB
  - background fetch: можно раз в ~15 минут
  - notification service extension для расшифровки preview
  - app badge count

Android:
  - FCM high priority: доставка в считанные секунды
  - FCM normal priority: задержка до 5 минут (Doze mode)
  - Notification channels: "Messages", "Important", "Urgent", "Quiet"
  - data-only messages (больше FCM restrictions)

Web (Push API):
  - Web Push (RFC 8030) + VAPID
  - Payload encryption (RFC 8292, AES-GCM)
  - Service Worker расшифровывает, показывает Notification API
  - Максимальный payload: 4KB (браузерный лимит)

---

## 5. MEDIA PROTOCOL

### Выбор: Client -> Server -> MinIO (Вариант 2)

| Критерий | Client -> MinIO (presigned) | Client -> Server -> MinIO |
|----------|---------------------------|--------------------------|
| Сервер видит содержимое | Нет | Нет (уже зашифровано) |
| Безопасность | Ниже (открытый endpoint) | Выше (проверка токена) |
| Задержка | Ниже (один hop) | Выше (+1 hop) |
| Rate limiting | Сложно (MinIO rate limits) | Просто (Axum middleware) |
| Server-side validation | Невозможно | Проверка размера, типа |
| CDN integration | Легко (S3 compatible) | Легко (proxy) |

**Решение:** Client -> Server -> MinIO. ПОЧЕМУ:
- Файл уже зашифрован на клиенте — сервер всё равно не видит содержимое
- Media upload требует authentication (PASETO) — только через сервер
- Rate limiting на уровне Axum проще, чем на MinIO
- Server-side check: max file size (50MB), MIME type validation
- Presigned URL добавим в Phase 2 как опцию для self-hosted

### Upload flow

1. Client шифрует файл: XChaCha20-Poly1305, случайный ключ
2. Client -> Server: POST /api/v1/media/upload
   { encrypted_file: binary, encrypted_key: base64..., mime_type: "image/jpeg" }
3. Server -> MinIO: PUT /bucket/{media_id}
   (todo: streaming, чтобы не держать весь файл в памяти)
4. Server -> Client: { media_id: "sha256-hash", size: 12345 }
5. Client вкладывает media_id + encrypted_key в MediaMessage

### Download flow

1. Client получает MediaMessage с media_id + encrypted_key
2. Client -> Server: GET /api/v1/media/{media_id}
3. Server -> MinIO: GET /bucket/{media_id}
4. Server stream -> Client (проверка авторизации + rate limit)
5. Client расшифровывает файл encrypted_key'ом

### Thumbnails

Проблема: сервер не видит содержимое -> не может сгенерировать preview.
Решение:
  - Вариант A (MVP): Client генерирует thumbnail, шифрует отдельным ключом
    загружает как отдельный файл: media_id + ".thumb"
  - Вариант B: Client отдаёт preview как part of TextMessage (base64)
  - Вариант C (Phase 2): Server-side blind thumbnail (Secure enclave)

Для MVP: Вариант A. Client создаёт preview, шифрует, загружает рядом.

### Media metadata (server-visible)

| Поле | Видит сервер | Причина |
|------|-------------|---------|
| SHA-256 hash | Да | Дедупликация на сервере |
| Padded size (кратен 1MB) | Да | Rate limiting |
| MIME type | Да | Content-Type для CDN |
| Duration (аудио/видео) | Нет | E2EE -- только в encrypted payload |
| Real file size | Нет | Padding скрывает |
| Encryption key | Нет | Только у клиента |

File padding: кратен 1MB (для файлов), кратен 256 байт (для сообщений).
  - Реальный размер 1.2MB -> padded до 2MB
  - Реальный размер 3.7MB -> padded до 4MB

---

## 6. ERROR HANDLING & RESILIENCE

### Error codes

HTTP status codes (REST layer):
  200 OK
  201 Created
  400 Bad Request     { "code": "invalid_username", "message": "Username must be 3-32 chars" }
  401 Unauthorized    { "code": "invalid_token", "message": "PASETO expired or invalid" }
  403 Forbidden       { "code": "not_authorized", "message": "Cannot access this resource" }
  404 Not Found       { "code": "user_not_found", "message": "User does not exist" }
  409 Conflict        { "code": "username_taken" }
  429 Too Many Requests { "code": "rate_limited", "retry_after": 30 }
  500 Internal Server Error

WebTransport application error codes:
  0x0001 AUTH_FAILED         - PASETO invalid/expired
  0x0002 DEVICE_MISMATCH     - device_id не совпадает с токеном
  0x0003 RATE_LIMITED        - превышение лимита
  0x0004 SESSION_EXPIRED     - сессия закрыта
  0x0005 PROTOCOL_VERSION    - неподдерживаемая версия
  0x0101 QUEUE_FULL          - очередь получателя переполнена
  0x0102 MESSAGE_TOO_LARGE   - превышение padded size
  0x0103 INVALID_RECIPIENT   - получатель не существует
  0x0201 FEDERATION_FAILED   - не удалось доставить на другой домен
  0x0202 FEDERATION_BLOCKED  - remote server в blacklist

Federation retry codes:
  temporary:   rate_limited, server_busy, timeout, internal_error
  permanent:   user_not_found, domain_not_found, invalid_signature, protocol_mismatch
  circuit_open: temporary, retry after circuit half-open

### Idempotency

| Operation | Idempotency key | Strategy |
|-----------|----------------|----------|
| POST /register | username | Natural key (unique) |
| POST /login | nonce | Nonce одноразовый |
| POST /keys/bundle | - | Replace on conflict |
| POST /keys/one-time | key_id | Dedup by key_id |
| Sync (WebTransport) | message_id (UUIDv7) | Сервер dedup по message_id |
| POST /media/upload | SHA-256 hash | Return existing media_id |
| Federation message | message_id | Dedup по message_id |
| Device register | device_id | Replace on conflict |
| Ack | message_id | Idempotent (если уже удалено) |

### Circuit breakers

Federation circuit breaker:
  - state: closed | open | half_open
  - closed: normal operation
  - open: >50% errors in 5min -> stop sending, start retry timer
  - half_open: after retry timer -> send 1 test message
  - Если success -> close; если fail -> open (longer timer)

Push relay circuit breaker:
  - FCM: если 5 consecutive failures -> switch to APNs-only
  - APNs: если 5 consecutive failures -> switch to FCM-only
  - Both failed -> store notifications, retry after 5min
  - Queue size alert when > 10,000 pending notifications

Sync queue backpressure:
  - Per-device queue limit: 10,000 messages
  - При превышении: reject new messages for this device
  - Client receives error: 0x0101 QUEUE_FULL
  - Client must ack old messages before sending new ones

---

## 7. VERSIONING & EVOLUTION

### API versioning

Решение: URL path versioning (/api/v1/, /api/v2/)

Почему не header-based:
  - URL versioning проще для кэширования (CDN)
  - Легче дебажить (видно в URL)
  - Все API client libraries явно указывают версию
  - Sunset header: Warning: 299 api.lumina.io "Deprecated. Use /api/v2/"

Migration period:
  - v1 -> v2 announcement: 6 months before deprecation
  - v1 deprecated: 3 months after v2 release (return Warning header)
  - v1 sunset: 9 months after v2 release (return 410 Gone)

Feature negotiation (WebTransport handshake):
  - Client: supported_features: ["batch_ack", "lamport_clock_v2", "message_delete"]
  - Server: server_features: ["batch_ack", "message_delete"]
  - Protocol: min(server_version, client_version) = agreed_version
  - Если критическая фича не поддерживается -> server closes connection

### Schema evolution (Protobuf)

Rules:
  - Never change field numbers (use reserved)
  - New fields = next field number
  - Deprecation: reserved + [previous_field] (не удалять поле!)
  - Unknown fields: сохраняются клиентом (prost: retain_unknown_fields)
  - Enum: always include UNKNOWN = 0 for forward compatibility

E2EE protocol versioning:
  - protocol_version in Envelope header
  - Double Ratchet v1 = protocol_version 1
  - Double Ratchet v2 + PQC = protocol_version 2
  - Client: refuse protocol_version < min_supported
  - Server: relay any protocol_version (не расшифровывает)
  - Conversation: оба клиента согласуют max_version при X3DH handshake

Backward compatibility:
  - Новый клиент получает message_type = 0xFF (unknown)
    -> отображает "[Unsupported message type]"
  - Старый клиент получает сообщение с неизвестным encrypted_blob форматом
    -> не может расшифровать, показывает "[New message format - update app]"

---

## 8. SEALED SENDER (РЕШЕНИЕ ОТКРЫТОГО ВОПРОСА)

### Решение: Option B -- Partial Sealed Sender (Phase 1) -> Full (Phase 2)

| Критерий | A: Full (как Signal) | B: Partial (выбрано) | C: None |
|----------|---------------------|---------------------|---------|
| Rate limiting | Сложно (кумулятивные лимиты) | Средне (auth per session) | Просто |
| Anti-spam | Сложно (proof of work) | Средне (per-user limits) | Просто |
| Privacy | Максимум | Сервер знает sender, не хранит | Минимум |
| Federation | Сложно (анонимная маршрутизация) | Просто (явный from/to) | Просто |
| Complexity MVP | Высокая | Средняя | Низкая |

**Решение Phase 1 (MVP):** Сервер знает отправителя для rate limiting и маршрутизации,
но НЕ ХРАНИТ sender_id в базе (поле NULLABLE, заполняется только для federation).
Сервер НЕ ЛОГИРУЕТ sender_id.

**Решение Phase 2:** Full Sealed Sender по желанию пользователя
(опция в настройках приватности).

### Имплементация Phase 1

`
1. Alice отправляет сообщение Bob'у:
   Client -> Server: { encrypted_blob, recipient: @bob, sender: @alice }

2. Сервер проверяет:
   - PASETO -> Alice (sender)
   - Rate limit: Alice has 97/100 req/s remaining
   - Recipient: Bob exists на этом сервере

3. Сервер КЛАДЁТ в очередь Bob'а:
   - sender_id: NULL (не храним!)
   - encrypted_blob: bytes (сервер не смотрит)
   - recipient_id: bob

4. Сервер НЕ ЛОГИРУЕТ:
   - "Alice sent message to Bob" (access log)
   ERROR level only: "Rate limit exceeded for user {hashed_user_id}"

5. Federation:
   - Server A -> Server B: { from: @alice, to: @bob, encrypted_blob }
   - Server B: routing (знает отправителя), storage (не хранит)
`

### Rate limiting без full Sealed Sender

Просто: у нас есть sender в PASETO, лимиты per-user.
При превышении: 429 + поле retry_after.

Anti-spam: при 429 с одного аккаунта -> увеличиваем penalty.
После 10 violations за час -> soft ban (1 час, все запросы 429).

---

## 9. SECURITY CONSIDERATIONS

### Replay protection

Message ID (UUIDv7):
  - Времясодержащий (timestamp + random)
  - Сервер хранит processed_ids последние 5 минут
  - Дубликат message_id в этом окне -> reject

Timestamp window:
  - Сообщение с created_at +/- 5 минут от server time
  - Вне окна -> reject (защита от replay старых сообщений)
  - Погрешность часов: клиент синхронизирует с сервером при handshake

Nonce uniqueness:
  - X3DH: эфемерный ключ гарантирует уникальность
  - Double Ratchet: ratchet гарантирует уникальность nonce
  - При reuse nonce с тем же ключом -> catastrophic failure (AEAD)

### Downgrade attacks

HTTPS downgrade:
  - HSTS preload: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  - HTTP -> HTTPS redirect: 301 Moved Permanently
  - HTTP/2 required, HTTP/1.1 as fallback only (с предупреждением)

WebTransport -> HTTP downgrade:
  - WebTransport endpoint refuses non-QUIC connections
  - WS доступен ТОЛЬКО через WSS (wss://), WS (ws://) reject
  - Client: если WSS не доступен -> fail, не fallback на HTTP

E2EE protocol downgrade:
  - protocol_version в handshake: min(client, server) = agreed
  - Client: "I support version 2", Server: "I support version 1"
  - Agreed: 1 -> Double Ratchet v1
  - Server не может сказать "I support version 0" (no E2EE) -> error

Version pinning:
  - Client отказывается от protocol_version если она ниже min_supported
  - Server: если протокол < 1 -> reject (не существует)
  - Future: client refuses version < max(agreed - 1) (защита от forced downgrade)

### Metadata leakage

Timing analysis:
  - Сервер НЕ отправляет "message delivered" событие отправителю
  - Отправитель не знает, когда получатель получил сообщение
  - Нет correlation между online status и доставкой
  - Dummy traffic: опционально (Phase 3) -- random padding messages

Size analysis:
  - Padding: кратен 256 байт для сообщений
  - Padding: кратен 1MB для файлов
  - Все пакеты одинакового размера неэффективны (bandwidth overhead)

Traffic analysis:
  - Нет: always-on connection не скрывает активность
  - Phase 3: опциональные cover traffic (dummy messages) для маскировки
  - Phase 3: схема "poison pill" для защиты от глобального наблюдателя

---

## 10. ПОЛНЫЙ ПОТОК: ОТПРАВКА СООБЩЕНИЯ (Sequence Diagram)

```
Alice's Device              Lumina Server                Bob's Device
     |                            |                            |
     | 1. X3DH Key Agreement      |                            |
     |---- GET /keys/bundle/bob ->|                            |
     |<- { identity_key, SPK,    |                            |
     |     OTPK }                |                            |
     |                            |                            |
     | 2. Compute shared secret   |                            |
     |    X3DH(IK_A, SPK_B,       |                            |
     |           OTPK_B, EK_A)    |                            |
     |                            |                            |
     | 3. Init Double Ratchet     |                            |
     |    (chain key, message key)|                            |
     |                            |                            |
     | 4. Send encrypted message  |                            |
     |---- WT /sync (Stream 2) -->|                            |
     |    { Envelope {            |                            |
     |      message_id,           |                            |
     |      encrypted_blob,       |                            |
     |      priority: 0           |                            |
     |    }}                      |                            |
     |                            |                            |
     | 5. Server:                 |                            |
     |    - Validate PASETO       |                            |
     |    - Rate limit check      |                            |
     |    - Store in Bob's queue  |                            |
     |    - Ack to Alice          |                            |
     |<--- Receipt (queued) ------|                            |
     |                            |                            |
     | 6. Server -> Push Relay    |                            |
     |    (if Bob not connected)  |                            |
     |                            |---- FCM/APNs push ------->|
     |                            |    { encrypted_preview }  |
     |                            |                            |
     | 7. Bob receives push       |                            |
     |    (or has open WT)        |                            |
     |                            |<--- WT SyncRequest -------|
     |                            |    { last_id }            |
     |                            |                            |
     | 8. Server delivers         |                            |
     |                            |---- SyncResponse -------->|
     |                            |    { messages[0] }        |
     |                            |                            |
     | 9. Bob decrypts:           |                            |
     |    - Double Ratchet step   |                            |
     |    - Verify sender sig     |                            |
     |    - Display message       |                            |
     |                            |                            |
     | 10. Bob acks               |                            |
     |                            |<--- AckFrame -------------|
     |                            |    { message_id }         |
     |                            |                            |
     | 11. Server removes from    |                            |
     |     queue, notifies Alice  |                            |
     |     (no, because no        |                            |
     |      delivery status)      |                            |
     |                            |                            |
```

---

## RUST TYPE DEFINITIONS (ключевые структуры)

```rust
// === Envelope ===
#[derive(Serialize, Deserialize, Message)]
pub struct Envelope {
    #[prost(message, tag = 1)]
    pub message_id: Option<MessageId>,
    #[prost(message, tag = 2)]
    pub conversation_id: Option<MessageId>,
    #[prost(message, tag = 3)]
    pub recipient_id: Option<RecipientId>,
    #[prost(message, tag = 4)]
    pub sender_id: Option<SenderId>,
    #[prost(message, tag = 5)]
    pub device_id: Option<DeviceId>,
    #[prost(message, repeated, tag = 6)]
    pub sender_devices: Vec<DeviceId>,
    #[prost(uint32, tag = 7)]
    pub priority: u32,
    #[prost(uint32, tag = 8)]
    pub padded_length: u32,
    #[prost(uint64, tag = 9)]
    pub lamport_clock: u64,
    #[prost(uint64, tag = 10)]
    pub created_at_rounded: u64,
    #[prost(bytes, tag = 11)]
    pub encrypted_blob: Vec<u8>,
    #[prost(bytes, tag = 12)]
    pub sender_signature: Vec<u8>,
    #[prost(uint32, tag = 13)]
    pub protocol_version: u32,
}

// === Auth ===
#[derive(Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub public_key_ed25519: Vec<u8>,
    pub seed_phrase_hash: Vec<u8>,
    pub device_name: String,
    pub device_platform: String,
}

#[derive(Serialize)]
pub struct RegisterResponse {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub token: String,
    pub token_expires_at: i64,
    pub server_public_key: Vec<u8>,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub signature: Vec<u8>,
    pub nonce: Vec<u8>,
    pub timestamp: i64,
    pub device_name: String,
    pub device_platform: String,
}

// === Key Exchange ===
#[derive(Serialize, Deserialize)]
pub struct SignedPreKey {
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub key_id: u32,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize)]
pub struct PreKey {
    pub public_key: Vec<u8>,
    pub key_id: u32,
    pub is_one_time: bool,
}

// === Sync (WebTransport) ===
#[derive(Serialize, Deserialize)]
pub struct SyncRequest {
    pub request_id: u32,
    pub last_message_id: Option<Uuid>,
    pub last_lamport_clock: u64,
    pub timeout_ms: u32,
}

#[derive(Serialize, Deserialize)]
pub struct SyncResponse {
    pub request_id: u32,
    pub messages: Vec<Envelope>,
    pub has_more: bool,
    pub next_cursor: Option<Uuid>,
    pub server_time: i64,
}

// === Federation ===
#[derive(Serialize, Deserialize)]
pub struct FederationMessage {
    pub message_id: Uuid,
    pub from: String,
    pub to: String,
    pub encrypted_blob: Vec<u8>,
    pub timestamp: i64,
    pub ttl: u32,
}

#[derive(Serialize, Deserialize)]
pub struct FederationAck {
    pub status: String,
    pub server_message_id: Uuid,
}
```

---

## OPEN QUESTIONS (для Prompt #3: Безопасность и криптография)

1. **Post-quantum extension:** CRYSTALS-Kyber на каком уровне?
   - Hybrid (Kyber + X25519) для согласования ключей?
   - Отдельный PQ-протокол (Kyber only) для новых сессий?

2. **Key rotation:** Как часто ротировать Signed Pre-Key?
   - Signal: 7 дней
   - Lumina: 7 дней или event-driven (при подозрении на compromise)?

3. **Secure enclave:** Использовать Apple Secure Enclave / Android TEE
   для хранения Identity Key на клиенте?

4. **Deleted message proof:** Как доказать, что сообщение удалено
   (crypto-contract)? Нужна ли серверная верификация удаления?

5. **Metadata protection:** Стоит ли добавлять cover traffic
   (dummy messages) в Phase 1 или только Phase 3?

6. **Federation trust model:** PKI с community CA vs PGP Web of Trust?
   Как обрабатывать split-brain (два сервера claim один domain)?

7. **WebRTC для звонков:** Использовать Insertable Streams (E2EE)
   или отдельный протокол поверх QUIC? (отложено до Phase 2)

8. **Side channel attacks:** Защита от timing attacks на сравнение
   подписей (constant-time сравнение)?

9. **Full Sealed Sender:** Proof of Work (как Signal) или
   кумулятивные rate limits (как Session)?

10. **Audit:** Кто проводит аудит протокола? Internal vs external (NCC Group,
    Cure53)? Какой budget на аудит?
