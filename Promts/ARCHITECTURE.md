# Lumina — Серверная архитектура (детальная спецификация)

---

## 1. МОНОЛИТ vs МИКРОСЕРВИСЫ vs МОДУЛЬНЫЙ МОНОЛИТ

### Решение: Модульный монолит (Phase 1) → Микросервисы (Phase 2)

| Критерий | Монолит | Микросервисы | Модульный монолит |
|----------|---------|--------------|-------------------|
| Скорость разработки (3–4 dev) | ⭐⭐⭐ | ⭐ | ⭐⭐⭐ |
| Rust compile times | ⭐⭐⭐ | ⭐⭐ (каждый сервис собирается отдельно, но быстрее) | ⭐⭐⭐ |
| Изоляция ошибок | ⭐ | ⭐⭐⭐ | ⭐⭐ (Rust's borrow checker + модули) |
| Federation deployment | ⭐⭐⭐ | ⭐⭐ | ⭐⭐⭐ |
| Операционная сложность | ⭐⭐⭐ | ⭐ | ⭐⭐ |
| Переход к микросервисам | — | — | ⭐⭐ (известные границы) |

**Почему модульный монолит для Rust MVP:**
- Rust не Go — вы не получаете бесплатной лёгкой обёртки для микросервиса. Каждый binary — отдельный tokio runtime, TLS stack, connection pool. Для 3–4 dev это оверхед без выгоды.
- Модульные границы в Rust через `mod` + `pub(crate)` + trait-интерфейсы. Каждый "сервис" — свой `crate` в workspace, но собирается в один binary.
- Federation в MVP — один сервер. Разделение на микросервисы нужно, только когда один домен > 100K пользователей.

**Стратегия перехода (Phase 2):**
```
// Phase 1: монолит
lumina-server
├── src/                 # 1 binary
│   ├── api_gateway/
│   ├── auth_service/
│   ├── sync_service/
│   ├── federation/      # зачаток, встроен
│   └── push_relay/      # отдельный binary
└── Cargo.toml

// Phase 2: workspace микросервисов
lumina-workspace/
├── lumina-gateway/      # отдельный binary
├── lumina-auth/         # отдельный binary
├── lumina-sync/         # отдельный binary
├── lumina-federation/   # отдельный binary
├── lumina-push/         # отдельный binary
├── lumina-core/         # shared library (криптография, типы, протоколы)
└── Cargo.toml
```

Переход безболезненный, потому что `lumina-core` содержит общие типы и trait'ы, а каждый сервис — свою имплементацию. В Phase 1 все trait'ы вызываются через `Arc<dyn Trait>` — в Phase 2 те же trait'ы вызываются через gRPC-клиент.

**Обязательно отдельно даже в MVP:**
- **lumina-push-relay** — отдельный процесс/контейнер. Причина: требует FCM/APNs credentials (разные уровни безопасности), разный lifecycle (может падать без влияния на core), разный network boundary (должен иметь доступ к внешним push-сервисам).
- **PostgreSQL + Redis + MinIO** — внешние сервисы, не часть приложения.

---

## 2. КОМПОНЕНТЫ СИСТЕМЫ

### a) API Gateway

```
Клиент ──QUIC──► [TLS termination (rustls)]
                │
                ├── WebTransport ──► Session Handler
                ├── WebSocket ─────► Session Handler (fallback)
                ├── HTTP/2 ───────► REST Handlers
                │
                ▼
          Rate Limiter (token bucket per user + GCRA per IP)
                │
                ▼
          Router ──► Path: /api/v1/auth/*       → Auth Service
                  │       /api/v1/sync/*       → Sync Service
                  │       /api/v1/keys/*       → Key Exchange
                  │       /api/v1/media/*      → MinIO presigned
                  │       /wt/*                → WebTransport session
                  │       /ws/*                → WebSocket upgrade
```

**Rate limiting strategy:**
```
Per-user:  100 req/s (burst: 200)
Per-IP:    1000 req/s (burst: 2000)
Auth:      5 req/min (brute-force protection)
Sync:      60 req/min (polling clients)
Key upload: 10 req/hour (prevent key exhaustion attacks)
```

**Метаданные и логирование:**
- IP адреса хешируются (SHA-256 с солью, ротация соли каждые 24h)
- Username логируется только в structured logs с уровнем DEBUG (не INFO)
- Размер сообщений не логируется (даже padded — метрики aggregate, не per-message)
- Timing логов: aggregate (p99 latency), не per-request
- Все access logs идут в отдельный buffer (не смешиваются с application logs)
- Retention: 7 дней для access logs, 30 дней для error logs

```
// Crate: tracing + tracing-subscriber + opentelemetry
// Пример конфигурации логирования:
// - INFO: только health checks, старт/стоп, ошибки
// - DEBUG: username, endpoint, status code (без payload)
// - TRACE: полный request/response (только в dev)
```

### b) Auth Service

**Регистрация:**
```
Клиент:
  1. Генерирует Ed25519 keypair (libsodium или ed25519-dalek)
  2. Выбирает username (3-32 chars, [a-z0-9._-])
  3. Генерирует seed-фразу (12 слов BIP39)
  4. Создаёт запрос: { username, public_key, seed_phrase_hash, device_info }
  5. Отправляет на сервер по HTTPS

Сервер:
  1. Проверяет уникальность username (в рамках домена)
  2. Валидирует seed_phrase_hash (SHA-256 от seed)
  3. Создаёт запись: users(id, username, domain, public_key, seed_hash, created_at)
  4. Возвращает: PASETO token + device_id
```

**Уникальность username в федерации:** username уникален в рамках домена. Полный идентификатор: `@user:domain.lumina`. При регистрации сервер проверяет только свой домен.

**PASETO v4.local:**
```
// Токен
{
  "user_id":        "uuid-v7",
  "device_id":      "uuid-v7",
  "public_key_hash": "base64(sha256(ed25519_pk))",
  "iat":            1718000000,
  "exp":            1718086400
}
// Зашифрован ключом сервера (XChaCha20-Poly1305)
// Формат: v4.local.{encrypted}.{footer (optional)}
```

**WebAuthn flow:**
```
1. Клиент: POST /auth/webauthn/register/challenge
   ← Сервер: { challenge (base64), rp_id, rp_name, user_id, user_name }
2. Клиент: navigator.credentials.create({ challenge, rp, user, pubKeyCredParams })
   ← Браузер: PublicKeyCredential (credential_id, client_data_json, attestation_object)
3. Клиент: POST /auth/webauthn/register/complete
           { credential_id, client_data_json, attestation_object }
   ← Сервер: { verified: true } — хранит credential_id + public_key_cose
```

**Seed-фраза и восстановление:**
```
Генерация (клиент):
  - 128 бит энтропии → SHA-256 ← первые 4 бита = checksum
  - 132 бита → 12 слов по BIP-39 wordlist (English)
  - Из seed → Ed25519 keypair (BIP32-Ed25519)

Восстановление:
  1. Клиент вводит seed-фразу
  2. Восстанавливает Ed25519 keypair
  3. Отправляет { username, signature(seed_hash) }
  4. Сервер верифицирует подпись против сохранённого public_key
  5. Выпускает новый PASETO (старые устройства деактивируются)
```

**Social Recovery:**
```
Инициализация:
  - Пользователь выбирает M из N контактов
  - Seed делится на N shares через Shamir's Secret Sharing (threshold = M)
  - Каждый share шифруется публичным ключом соответствующего контакта
  - Зашифрованные shares хранятся на сервере

Восстановление:
  - Пользователь запрашивает recovery у M контактов
  - Каждый контакт расшифровывает share (своим приватным ключом)
  - Пересылает обратно пользователю (E2EE)
  - Пользователь восстанавливает seed из M shares
  - Меняет ключи (старые ключи аннулируются)
```

### c) Sync Service

**Архитектура очередей:**
```
┌─────────────────────────────────────────────────┐
│                  Sync Service                     │
│                                                   │
│  ┌────────┐   ┌────────┐   ┌────────┐            │
│  │Device A│   │Device B│   │Device C│            │
│  │ Queue  │   │ Queue  │   │ Queue  │            │
│  └────────┘   └────────┘   └────────┘            │
│        ▲            ▲            ▲                │
│        │            │            │                │
│  ┌─────┴────────────┴────────────┴──────┐         │
│  │         Message Router               │         │
│  └─────┬────────────┬───────────────────┘         │
│        │            │                             │
│  ┌─────┴────┐  ┌────┴─────┐                      │
│  │ Client A │  │ Client B │                      │
│  │ Ingest   │  │ Ingest   │                      │
│  └──────────┘  └──────────┘                      │
└─────────────────────────────────────────────────┘
```

**Структура хранения (PostgreSQL):**
```sql
CREATE TABLE message_queue (
    id              BIGSERIAL PRIMARY KEY,       -- monotonic, для ordering
    message_id      UUID NOT NULL,               -- UUIDv7 (времясодержащий)
    recipient_id    UUID NOT NULL,               -- навигация, не раскрытие
    sender_id       UUID,                        -- NULL для Sealed Sender
    device_id       UUID NOT NULL,               -- конкретный device-получатель
    encrypted_blob  BYTEA NOT NULL,              -- XChaCha20-Poly1305 (контент)
    priority        SMALLINT DEFAULT 0,          -- 0=normal, 1=important, 2=urgent
    conversation_id UUID NOT NULL,               -- для группировки на клиенте
    lamport_clock   BIGINT NOT NULL,             -- порядок сообщений
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Индексы
    PRIMARY KEY (device_id, id),
    INDEX idx_recipient_device (recipient_id, device_id),
    UNIQUE INDEX idx_message_id (message_id)     -- дедупликация
) PARTITION BY HASH (device_id);
```

**Почему sender_id может быть NULL:** Если используем Sealed Sender (как Signal), сервер не знает отправителя. Sender аутентифицирован для rate limiting, но не сохраняется. Получатель расшифровывает blob и проверяет подпись отправителя.

**Multi-device sync:**
```
1. Когда Device A отправляет сообщение:
   → Message Router кладёт blob в:
      - All recipient devices' queues (доставка)
      - All sender's other devices' queues (sync)

2. Когда Device B подключается:
   → Send: { last_known_message_id, device_id }
   ← Server: [messages from last_known to now]

3. Deduplication:
   - Клиент проверяет message_id (UUIDv7) — дубликаты игнорируются
   - Сервер возвращает сообщения только если id > last_known
   - При reconnect клиент повторяет тот же запрос
```

**Ordering (Lamport clock):**
```rust
// Каждое сообщение в conversation имеет Lamport timestamp
// Отправитель увеличивает свой счётчик и включает его в сообщение
// Получатель обновляет свой счётчик: max(local, received) + 1
//
// Сервер обеспечивает FIFO per-device (id sequence)
// Но не global ordering — он не нужен для E2EE чатов
// Клиент сортирует локально по (conversation_id, lamport_clock)
```

**Handling reconnections:**
```rust
// WebTransport: QUIC built-in connection migration
// При reconnect: client sends SyncRequest { last_id, device_id }
// Server: long-poll (30s) + delta response
// Если сообщений нет → wait и retry
// Если есть → immediate response

// Безопасность:
// - Connection pinned to device_id (проверка PASETO)
// - Device может читать только свою очередь
// - Cross-device чтение блокировано
```

### d) Federation Gateway

**Server-to-server протокол:**
```
┌──────────┐         ┌──────────┐
│ Server A │         │ Server B │
│ @user:a  │         │ @user:b  │
└────┬─────┘         └────┬─────┘
     │                     │
     │ Disclosure:         │
     │   Подключается к     │
     │   server_b.lumina.io│
     │   :9443 (QUIC)      │
     │                     │
     │── mTLS handshake ──►│
     │◄─── mTLS OK ────────│
     │                     │
     │── FederationReq ──► │
     │   { from: @alice:a  │
     │     to: @bob:b      │
     │     blob: [enc]     │
     │     timestamp }     │
     │                     │
     │◄── FederationAck ───│
     │   { status: ok,     │
     │     message_id }    │
     │                     │
     │── DeliveryReport ──►│ (опционально, async)
     │   { message_id,     │
     │     delivered: true │
     │     timestamp }     │
     │                     │
```

**Discovery:**
```
// DNS-based
$ dig _lumina._tcp.server_b.lumina.io SRV
→ 0 0 9443 server_b.lumina.io

// .well-known (fallback)
GET https://server_b.lumina.io/.well-known/lumina-server
→ { "uri": "lumina://server_b.lumina.io:9443", "public_key": "base64" }

// Matrix-style routing
@user:lumina.io  →  lumina.io  →  SRV: 9443
@user:custom.org →  custom.org →  SRV: 9443
```

**mTLS и trust:**
```
Phase 1 (MVP):
  - TOFU (Trust On First Use): сохраняем публичный ключ сервера
  - Certificate pinning: при первом соединении
  - При расхождении ключа: alert пользователю

Phase 2:
  - PKI с community CA
  - Federation trust list (подписанные списки доверенных серверов)
  - Revocation: CRL + OCSP
```

**Backpressure и anti-spam:**
```rust
// Token bucket per remote server
// Каждый сервер-отправитель имеет bucket:
//   capacity: 100 msg/s
//   refill: 1 token/10ms
//
// При превышении:
//   Response: 429 TOO_MANY_REQUESTS
//   Retry-After: 30 (seconds)
//   Сервер-отправитель должен exponential backoff

// Global rate limit:
//   10 000 msg/s total incoming federation traffic
//   Per-source: max 1000 msg/s

// Spam detection:
//   - Ratio messages/connections
//   - Unknown recipients ratio (>10% = suspicious)
//   - No E2E decryption attempts (client reports "undecryptable")
```

**Передача зашифрованных сообщений:**
```
1. Alice (@alice:server_a) отправляет Bob'у (@bob:server_b)
   ─ Клиент → Server A: зашифрованный blob
   ─ Server A → Server B: зашифрованный blob (сервер не расшифровывает)
   ─ Server B → Bob's device: зашифрованный blob
   ─ Bob's device расшифровывает через Double Ratchet

Server A видит: от @alice:a, кому @bob:b (для маршрутизации)
Server B видит: от @alice:a (только username), кому @bob:b

Даже серверы не могут сговориться: blob расшифровывается только
на клиенте с приватным ключом Double Ratchet.
```

### e) Push Relay

**Архитектура zero-knowledge:**
```
Sync Service ──► Push Relay ──► FCM / APNs ──► Device
     │              │
     │ [encrypted   │ [encrypted_notification]
     │  payload]    │
     │              │ Encrypted payload содержит:
     │              │   - conversation_id (hash)
     │              │   - sender_username (encrypted)
     │              │   - preview (encrypted)
     │              │   - priority (plaintext, только 0/1)
     │              │
     │              │ Push Relay НЕ МОЖЕТ расшифровать
     │              │ и НЕ ХРАНИТ содержимое
     ▼              ▼
```

**Device push token registration:**
```
1. Клиент получает push token от ОС (FCM/APNs)
2. Клиент шифрует token публичным ключом Push Relay
3. Отправляет: POST /push/register
   { encrypted_token, device_id, platform (ios/android/web) }
4. Push Relay хранит: { device_id, encrypted_token, platform }
   — не может расшифровать (ключ только у relay)

// Ожидание:
// Push token — PII. Если relay compromised, token бесполезен
// без device key, который есть только на клиенте.
```

**Batch processing:**
```
FCM batch: HTTP/2 multiplexed, до 500 сообщений в batch
APNs batch: HTTP/2 multiplexed, до 100 сообщений в batch

Collect interval: 500ms (normal), 100ms (priority messages)

┌─────────────┐    ┌─────────────┐    ┌─────────────┐
│  Batch 1    │    │  Batch 2    │    │  Batch 3    │
│ t=0..500ms  │    │ t=500..1000 │    │ t=1000..1500│
│ msg 1       │    │ msg 4       │    │ msg 6       │
│ msg 2       │    │ msg 5       │    │ msg 7       │
│ msg 3       │    │             │    │             │
└──────┬──────┘    └──────┬──────┘    └──────┬──────┘
       │                  │                  │
       ▼                  ▼                  ▼
  FCM/APNs            FCM/APNs            FCM/APNs
```

**Приоритизация:**
```
Priority 0 (normal): collect 2s, send to FCM normal priority
Priority 1 (important): collect 500ms, send to FCM high priority
Priority 2 (urgent): send immediately, FCM high + alert sound

// "Тихие чаты" → Priority 0, без sound, без badge
// "Важные контакты" → Priority 1-2

Пользователь на клиенте настраивает:
  - Кто входит в "близкий круг" (encrypted, хранится только на клиенте)
  - Приоритет по умолчанию для новых контактов
```

---

## 3. ВЗАИМОДЕЙСТВИЕ КОМПОНЕНТОВ

### Phase 1 (модульный монолит): внутренние вызовы

```
                    ┌──────────────────────────────────────┐
                    │           lumina-server               │
                    │                                       │
  ┌────────┐        │  ┌────────────┐  ┌────────────┐      │  ┌──────────────┐
  │ Client │──QUIC──┼─►│API Gateway │─►│Auth Service│      │  │  PostgreSQL  │
  │        │──WS────┼─►│(Router)    │  │(Arc<dyn    │◄─────┼──┤  + Redis     │
  │        │──HTTP──┼─►│            │  │ AuthImpl)  │      │  │              │
  └────────┘        │  └─────┬──────┘  └────────────┘      │  └──────────────┘
                    │        │                              │
                    │  ┌─────▼──────┐  ┌────────────────┐  │
                    │  │Sync Service│─►│Push Relay (     │  │
                    │  │(Arc<dyn    │  │ Arc<dyn Push> ) │  │
                    │  │SyncImpl)   │  └───────┬────────┘  │
                    │  └────────────┘          │           │
                    │         │                │           │
                    │  ┌──────▼───────┐        │           │
                    │  │Federation    │        │           │
                    │  │Gateway (     │        │           │
                    │  │Arc<dyn       │        │           │
                    │  │Federation>   │        │           │
                    │  └──────────────┘        │           │
                    └──────────────────────────┼───────────┘
                                               │
                          ┌────────────────────▼──────────┐
                          │  FCM / APNs (external)        │
                          └───────────────────────────────┘
```

**Communication patterns в Phase 1:**
```
API Gateway → Auth:    sync function call (validate PASETO)
API Gateway → Sync:    sync function call (send message, poll)
Sync → Push Relay:     async channel (tokio::mpsc) — неблокирующая отправка
Sync → Federation:     sync (outgoing) / async channel (incoming)
Federation ↔ remote:   QUIC (quinn), async I/O
```

**Phase 2 (микросервисы): NATS event bus**
```
                    ┌──────────────────────────────┐
                    │       NATS JetStream          │
                    └──┬───────┬───────┬───────────┘
                       │       │       │
                  ┌────▼──┐ ┌──▼───┐ ┌▼────────┐
                  │ Auth  │ │ Sync │ │Federation│
                  │       │ │      │ │          │
                  │<──────┼─┼──────┼─┤          │
                  │ pub   │ │ sub  │ │ pub/sub  │
                  └───────┘ └──────┘ └──────────┘

Subjects:
  message.outgoing.{domain}      — Sync → Federation (отправка на другой домен)
  message.incoming.{domain}      — Federation → Sync (получение с другого домена)
  message.notify.{device_id}     — Sync → Push Relay (уведомление)
  user.presence.{user_id}        — будущее (пока нет)
```

**Нужен ли брокер в MVP? НЕТ.**
- Внутри одного процесса tokio channels быстрее любого network broker
- NATS добавляет operational overhead для MVP
- Переход на NATS: меняем `tokio::mpsc` на `nats::Client` — trait'ы те же

---

## 4. МАСШТАБИРОВАНИЕ И ОТКАЗОУСТОЙЧИВОСТЬ

### Горизонтальное масштабирование

```
                    ┌─────────────┐
                    │  HAProxy /  │
                    │  Caddy      │
                    │  (Layer 4)  │
                    └──────┬──────┘
                           │
              ┌────────────┼────────────┐
              │            │            │
         ┌────▼───┐  ┌────▼───┐  ┌────▼───┐
         │Instance│  │Instance│  │Instance│
         │  A     │  │  B     │  │  C     │
         │(QUIC)  │  │(QUIC)  │  │(QUIC)  │
         └───┬────┘  └───┬────┘  └───┬────┘
             │            │            │
             └────────────┼────────────┘
                          │
                    ┌─────▼──────┐
                    │ PostgreSQL │
                    │ (Primary)  │
                    └─────┬──────┘
                          │
                    ┌─────▼──────┐
                    │ Read       │
                    │ Replica(s) │
                    └────────────┘
```

**Stateful vs Stateless:**
- API Gateway: stateless → горизонтальное масштабирование без ограничений
- Sync Service: per-device queues → sticky routing по device_id
- Federation Gateway: per-domain state → sticky по remote domain

**Sticky routing (Phase 2):**
```rust
// Используем consistent hashing по device_id
// device_id → hash ring → instance
// При падении instance → перераспределение, reconnect

// В Phase 1: всё в одном процессе — sticky не нужен
```

**PostgreSQL масштабирование:**
```
Phase 1 (MVP):
  - 1 primary + 1 read replica (для sync чтения)
  - Connection pooling через PgBouncer (или deadpool внутри приложения)

Phase 2:
  - Citus (распределённый PostgreSQL)
  - Shard по user_id: messages для user_{1-10000} → shard 1, и т.д.
  - Federation data shard по domain

// Почему не Cassandra:
// - Нам нужны ACID для аккаунтов и ключей
// - Нагрузка: 1000 msg/s (Phase 1) — PostgreSQL справляется
// - Операционная сложность Cassandra > PostgreSQL
// - Postgres JSONB для гибкости схемы в будущем
```

### Graceful degradation

| Компонент | Если упал | Что работает |
|-----------|-----------|-------------|
| Push Relay | не критично | Core-функции работают, уведомления задерживаются. Клиент получит сообщения при открытии приложения |
| Federation Gateway | частично | Локальные сообщения работают. Federation retry через N часов |
| PostgreSQL Primary | критично | Read replica для чтения, writes fail. Auto-failover через Patroni |
| Redis | не критично | PASETO validation без Redis (stateless). Rate limiting — консервативные лимиты. Sessions — перевыпуск токенов |
| MinIO | не критично | Отправка медиа недоступна. Текст работает |

---

## 5. КОНТЕЙНЕРИЗАЦИЯ И ДЕПЛОЙ

### Dockerfile (multi-stage)

```dockerfile
# ===== Build stage =====
FROM rust:1.85-slim-bookworm AS builder

RUN apt-get update && apt-get install -y \
    pkg-config libssl-dev protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Кеширование зависимостей (docker layer caching)
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs
RUN cargo build --release 2>/dev/null || true

# Настоящая сборка
COPY . .
RUN cargo build --release --bin lumina-server

# ===== Runtime stage =====
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y \
    ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r lumina && useradd -r -g lumina lumina

COPY --from=builder /app/target/release/lumina-server /usr/local/bin/
COPY --from=builder /app/config /etc/lumina/

USER lumina
EXPOSE 9443  # QUIC/WebTransport
EXPOSE 9444  # WebSocket fallback
EXPOSE 8080  # HTTP management (metrics, health)

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
    CMD ["lumina-server", "health"]

ENTRYPOINT ["lumina-server"]
```

### Docker Compose (development)

```yaml
version: "3.9"
services:
  postgres:
    image: postgres:16-alpine
    environment:
      POSTGRES_DB: lumina
      POSTGRES_USER: lumina
      POSTGRES_PASSWORD: dev_password_only
    ports:
      - "5432:5432"
    volumes:
      - pgdata:/var/lib/postgresql/data
      - ./migrations:/docker-entrypoint-initdb.d

  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"
    volumes:
      - redisdata:/data

  minio:
    image: minio/minio
    ports:
      - "9000:9000"
      - "9001:9001"
    environment:
      MINIO_ROOT_USER: lumina
      MINIO_ROOT_PASSWORD: dev_password_only
    command: server /data --console-address ":9001"
    volumes:
      - miniodata:/data

  lumina-server:
    build:
      context: .
      dockerfile: Dockerfile
    ports:
      - "9443:9443"
      - "9444:9444"
      - "8080:8080"
    environment:
      LUMINA_DB_URL: postgres://lumina:dev_password_only@postgres:5432/lumina
      LUMINA_REDIS_URL: redis://redis:6379
      LUMINA_S3_ENDPOINT: http://minio:9000
      LUMINA_S3_BUCKET: lumina-media
      LUMINA_DOMAIN: localhost
      RUST_LOG: info,lumina_server=debug
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_started
      minio:
        condition: service_started
    volumes:
      - ./config:/etc/lumina

  lumina-push-relay:
    build:
      context: .
      dockerfile: Dockerfile.push
    ports:
      - "9445:9445"
    environment:
      LUMINA_PUSH_RELAY_KEY: dev_key_only
      LUMINA_FCM_KEY: ""
      LUMINA_APNS_KEY: ""
      RUST_LOG: info
    depends_on:
      - lumina-server

volumes:
  pgdata:
  redisdata:
  miniodata:
```

**Health checks:**
```rust
// Readiness:
//   - PostgreSQL connected and migrations applied
//   - Redis connected
//   - MinIO bucket accessible
//   - TLS certificates loaded

// Liveness:
//   - tokio runtime alive
//   - HTTP server accepting connections
//   - No deadlock in internal channels

// Endpoints:
//   GET /healthz       → 200 (liveness)
//   GET /readyz        → 200/503 (readiness)
//   GET /metrics       → prometheus metrics
```

---

## 6. ОГРАНИЧЕНИЯ И КОМПРОМИССЫ

### Почему НЕ Kafka в MVP

| Критерий | PostgreSQL как queue | Kafka | NATS JetStream |
|----------|---------------------|-------|----------------|
| Complexity ops | Низкая (уже используем PG) | Высокая (ZooKeeper/KRaft) | Средняя |
| Latency p99 | ~5ms | ~10ms | ~2ms |
| Message ordering | ✅ FIFO per partition | ✅ per partition | ✅ per subject |
| Retention | Ручная очистка | Встроенная | Встроенная |
| Rust ecosystem | sqlx (отлично) | rdkafka (C bindings) | nats.rs (pure Rust) |
| Когда переходить | — | >10M msg/day | >1M msg/day |

**Решение:** PostgreSQL как queue для MVP. ПОЧЕМУ:
- Уже используем PG для данных — zero дополнительной инфраструктуры
- Нагрузка MVP (< 100K msg/day) — PG справляется
- Миграция на NATS: меняем один trait impl — код не меняется
- Kafka для очередей — premature optimization для MVP

### Почему PostgreSQL, не Cassandra/ScyllaDB

- **ACID для аккаунтов, ключей, sessions** — Cassandra не имеет глобальных транзакций
- **Message ordering** — PostgreSQL `BIGSERIAL` даёт строгий порядок; Cassandra — eventual consistency
- **Query flexibility** — поиск по conversation_id, время, статус доставки — всё через SQL
- **3–4 dev team** — Postgres знают все, Cassandra — niche
- **Когда переходить:** Citus или pgcat для шардирования, когда таблица > 1TB

### Trade-off: задержка vs гарантия доставки

| Режим | Задержка | Гарантия | Использование |
|-------|----------|----------|---------------|
| `best_effort` | ~50ms | нет | Обычные чаты |
| `deliver_once` | ~100ms | дедупликация | По умолчанию |
| `deliver_ack` | ~200ms | подтверждение сервера | Важные контакты |
| `deliver_read` | ~500ms | + read receipt | Опционально |

**Дизайн-решение:** По умолчанию `deliver_once`. Пользователь может повысить для отдельных контактов.

### Метаданные, видимые серверу (и почему это OK)

| Данные | Видит сервер | Почему OK |
|--------|-------------|-----------|
| Username | ✅ | Публичный идентификатор для маршрутизации. Как email. |
| Device push tokens | ✅ (encrypted relay) | Технически необходимы для доставки. Хранятся зашифрованными. |
| Размер сообщения | ✅ (padded) | Padding до 256 байт. Реальный размер сообщения не раскрыт. |
| Timestamp | ✅ (rounded) | Округлён до часа. Для чатов точность не критична. |
| Отправитель → получатель | ❌ (Sealed Sender) | Сервер знает только получателя для маршрутизации. |
| Conversation graph | ❌ | Кто с кем общается — server не знает. Каждое сообщение независимо. |
| IP адреса | ✅ (hashed) | Rate limiting. Хешируются с солью, ротация каждые 24h. |

**Принцип:** "Minimal disclosure for functionality". Сервер видит ровно столько, сколько нужно для маршрутизации, и ни битом больше.

---

## RUST CRATES (DEPENDENCIES)

```toml
[package]
name = "lumina-server"
version = "0.1.0"
edition = "2024"

[dependencies]
# Async runtime
tokio = { version = "1", features = ["full"] }

# Web framework
axum = { version = "0.8", features = ["macros"] }
tower = "0.5"
tower-http = { version = "0.6", features = ["cors", "trace", "limit", "auth"] }

# QUIC / WebTransport
quinn = "0.11"
quinn-proto = "0.11"
rustls = "0.23"
wtransport = "0.3"  # WebTransport поверх quinn

# WebSocket fallback
tokio-tungstenite = "0.24"

# Database
sqlx = { version = "0.8", features = ["runtime-tokio", "postgres", "uuid", "chrono"] }
deadpool-postgres = "0.14"

# Cache / Session
redis = { version = "0.27", features = ["tokio-comp", "connection-manager"] }

# Object storage
aws-sdk-s3 = "1"  # MinIO совместим

# Auth
pasetors = { version = "0.7", features = ["v4"] }
ed25519-dalek = "2"
x25519-dalek = "2"
rand = "0.8"
uuid = { version = "1", features = ["v7", "serde"] }

# Cryptography (E2EE support on server side — only key storage)
aes-gcm = "0.10"
chacha20poly1305 = "0.10"

# Serialization
serde = { version = "1", features = ["derive"] }
serde_json = "1"
prost = "0.13"  # Protobuf for federation

# Rate limiting
governor = "0.7"

# Observability
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "json"] }
opentelemetry = "0.27"
prometheus = "0.14"

# Federation
reqwest = { version = "0.12", features = ["rustls-tls"] }
trust-dns-resolver = "0.25"

# Utilities
chrono = { version = "0.4", features = ["serde"] }
thiserror = "2"
anyhow = "1"
clap = { version = "4", features = ["derive"] }
```

---

## OPEN QUESTIONS (для следующего раунда)

### Протокол и API (нужно решить в Prompt #2)

1. **Sealed Sender:** Полная имплементация (как Signal) или MVP с видимым отправителем для сервера?
   - Pro Sealed Sender: приватность метаданных
   - Contra: сложность rate limiting и anti-spam

2. **Client-to-server API:** REST + WebSocket или полностью WebTransport с Protobuf?
   - REST: простота, совместимость, легче тестировать
   - WebTransport:低 latency, мультиплексирование, встроенная бинарная сериализация
   - Предложение: REST для auth/key exchange, WebTransport для sync

3. **Message format:** Protobuf, FlatBuffers, или CBOR?
   - Protobuf: самый зрелый, code generation, schema evolution
   - FlatBuffers: zero-copy, лучше для больших сообщений
   - CBOR: самодескрибируемый, легче для WebAssembly клиента

4. **Federation protocol:** Расширить Matrix S2S или написать свой?
   - Matrix: существующий, аудированный, но сложный (rooms, state resolution)
   - Свой: легче, чище, но нужно аудировать
   - Предложение: свой поверх QUIC с вдохновением из Matrix

5. **Device management:** Максимум устройств? Как обрабатывать "потерянное" устройство?

6. **Media handling:** Presigned URLs от MinIO (клиент загружает напрямую) или через сервер?

7. **Rate limit strategy:** Что делать с "тихими" пользователями — мягкие или жёсткие лимиты?

8. **Account recovery:** Как отозвать доверие к контакту в social recovery?

9. **Database migrations:** sqlx migrate (compile-time проверка SQL) или diesel?

10. **Metrics:** Push-based (Prometheus Pushgateway) или pull-based (Prometheus scrape)?
    - Для MVP: pull-based scrape на `/metrics`

---

*Документ подготовлен для перехода к Prompt #2 — детальному проектированию протокола и API.*
