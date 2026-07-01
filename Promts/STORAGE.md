# Lumina — Системы хранения данных

---

## 1. POSTGRESQL СХЕМЫ (СЕРВЕР)

### 1a. Пользователи и аутентификация

```sql
-- ========================================
-- SCHEMA: lumina
-- ========================================
CREATE SCHEMA IF NOT EXISTS lumina;

-- ========================================
-- TABLE: users
-- ========================================
CREATE TABLE lumina.users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),  -- UUIDv7 на клиенте
    username        VARCHAR(32) NOT NULL CHECK (username ~ '^[a-z0-9._-]{3,32}$'),
    domain          VARCHAR(255) NOT NULL DEFAULT 'lumina.io',   -- @user:domain
    display_name    VARCHAR(64),                                 -- опционально
    public_key      BYTEA NOT NULL CHECK (octet_length(public_key) = 32),  -- Ed25519

    -- Recovery
    seed_phrase_hash BYTEA CHECK (octet_length(seed_phrase_hash) = 32),    -- SHA-256
    recovery_shares  INTEGER NOT NULL DEFAULT 0,                            -- social recovery
    
    -- Federation
    home_server     UUID,                                           -- ссылка на federation_servers
    
    -- Timestamps
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at      TIMESTAMPTZ,                                    -- soft delete (GDPR)
    anonymized_at   TIMESTAMPTZ,                                    -- GDPR: data erased

    -- Constraints
    CONSTRAINT uq_username_domain UNIQUE (username, domain),
    CONSTRAINT uq_public_key UNIQUE (public_key),
    CONSTRAINT chk_username_format CHECK (username ~ '^[a-z0-9._-]{3,32}$')
);

-- Indexes
CREATE INDEX idx_users_domain ON lumina.users(domain);
CREATE INDEX idx_users_created ON lumina.users(created_at);
CREATE INDEX idx_users_deleted ON lumina.users(deleted_at) WHERE deleted_at IS NOT NULL;

-- ========================================
-- TABLE: user_emails (опционально, Phase 2)
-- ========================================
CREATE TABLE lumina.user_emails (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    email           VARCHAR(255) NOT NULL,
    verified_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    CONSTRAINT uq_email UNIQUE (email)
);

-- ========================================
-- TABLE: user_contacts (список контактов)
-- ========================================
CREATE TABLE lumina.user_contacts (
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    contact_user_id UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    display_name    VARCHAR(64),
    added_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_favorite     BOOLEAN NOT NULL DEFAULT FALSE,
    is_blocked      BOOLEAN NOT NULL DEFAULT FALSE,
    
    PRIMARY KEY (user_id, contact_user_id),
    CHECK (user_id != contact_user_id)  -- нельзя добавить себя
);
```

#### GDPR: right to erasure

```
Hard delete:
  DELETE FROM lumina.users WHERE id = $1;
  -> CASCADE удалит: devices, keys, contacts, sessions
  -> Message queue: message_id остаётся (dedup), recipient_id/sender_id NULL
  -> Media: остаётся зашифрованным (нельзя расшифровать без ключа пользователя)
  
  Проблема: каскадное удаление на таблицах с миллионами записей
  Решение: soft delete (deleted_at = NOW()), async cleanup

Soft delete (рекомендуется):
  UPDATE lumina.users SET deleted_at = NOW(), username = 'deleted_' || id, public_key = NULL
  WHERE id = $1;
  -> username меняется для освобождения (но остаётся уникальным)
  -> Все связанные записи: NULL user references
  -> Сообщения в очереди: sender_id = NULL (Sealed Sender compatible)

Anonymization (GDPR Article 17):
  UPDATE lumina.users SET 
    username = 'anon_' || SUBSTRING(id::text, 1, 8),
    display_name = NULL,
    public_key = NULL,
    seed_phrase_hash = NULL,
    anonymized_at = NOW()
  WHERE id = $1;
```

### 1b. Устройства

```sql
-- ========================================
-- TABLE: devices
-- ========================================
CREATE TABLE lumina.devices (
    id              UUID PRIMARY KEY,                           -- UUIDv7, device_id
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    device_ik       BYTEA NOT NULL CHECK (octet_length(device_ik) = 32), -- Ed25519
    device_name     VARCHAR(128) NOT NULL,
    platform        VARCHAR(16) NOT NULL CHECK (platform IN ('ios','android','desktop','web')),
    app_version     VARCHAR(16),
    
    -- Push
    push_token      BYTEA,                                      -- encrypted
    push_platform   VARCHAR(8),                                 -- 'fcm' | 'apns' | 'webpush'
    
    -- WebAuthn
    webauthn_credential_id  BYTEA,
    webauthn_public_key     BYTEA,
    webauthn_counter        BIGINT DEFAULT 0,
    
    -- Session
    last_active     TIMESTAMPTZ,
    last_ip_hash    BYTEA CHECK (octet_length(last_ip_hash) = 32), -- SHA-256 with salt
    
    -- Lifecycle
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at      TIMESTAMPTZ,                                -- soft revocation
    
    -- Constraints
    CONSTRAINT uq_device_ik UNIQUE (device_ik)
);

CREATE INDEX idx_devices_user ON lumina.devices(user_id) WHERE revoked_at IS NULL;
CREATE INDEX idx_devices_push ON lumina.devices(push_token) WHERE push_token IS NOT NULL;

-- Push token: encrypted with server key (XChaCha20-Poly1305)
-- Server cannot decrypt (key is in Push Relay, not core server)
-- Push Relay stores decryption key in secure HSM (Phase 2) or config file (Phase 1)
```

### 1c. Ключи (E2EE public keys)

```sql
-- ========================================
-- TABLE: identity_keys
-- ========================================
CREATE TABLE lumina.identity_keys (
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    public_key      BYTEA NOT NULL CHECK (octet_length(public_key) = 32), -- Ed25519
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at      TIMESTAMPTZ,
    revocation_cert BYTEA,                                      -- подписанный отзыв
    
    PRIMARY KEY (user_id),
    CONSTRAINT uq_ik_public_key UNIQUE (public_key)
);

-- ========================================
-- TABLE: signed_pre_keys
-- ========================================
CREATE TABLE lumina.signed_pre_keys (
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    key_id          INTEGER NOT NULL,
    public_key      BYTEA NOT NULL CHECK (octet_length(public_key) = 32), -- X25519
    signature       BYTEA NOT NULL CHECK (octet_length(signature) = 64),  -- Ed25519 sig
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL,
    
    status          VARCHAR(16) NOT NULL DEFAULT 'current'
                    CHECK (status IN ('current', 'previous', 'expired', 'revoked')),
    
    PRIMARY KEY (user_id, key_id),
    UNIQUE (user_id, status) WHERE status = 'current',  -- только один current
    UNIQUE (user_id, status) WHERE status = 'previous'   -- только один previous
);

CREATE INDEX idx_spk_expires ON lumina.signed_pre_keys(expires_at) WHERE status = 'current';
CREATE INDEX idx_spk_user_current ON lumina.signed_pre_keys(user_id, public_key) WHERE status = 'current';

-- ========================================
-- TABLE: one_time_pre_keys
-- ========================================
CREATE TABLE lumina.one_time_pre_keys (
    id              BIGSERIAL,
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    key_id          INTEGER NOT NULL,
    public_key      BYTEA NOT NULL CHECK (octet_length(public_key) = 32), -- X25519
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_used         BOOLEAN NOT NULL DEFAULT FALSE,
    used_at         TIMESTAMPTZ,
    used_by         UUID,                                       -- кто использовал (user_id)
    
    PRIMARY KEY (user_id, key_id),
    UNIQUE (public_key)
) PARTITION BY HASH (user_id);

-- Create partitions (4 partitions for MVP)
CREATE TABLE lumina.one_time_pre_keys_0 PARTITION OF lumina.one_time_pre_keys
    FOR VALUES WITH (MODULUS 4, REMAINDER 0);
CREATE TABLE lumina.one_time_pre_keys_1 PARTITION OF lumina.one_time_pre_keys
    FOR VALUES WITH (MODULUS 4, REMAINDER 1);
CREATE TABLE lumina.one_time_pre_keys_2 PARTITION OF lumina.one_time_pre_keys
    FOR VALUES WITH (MODULUS 4, REMAINDER 2);
CREATE TABLE lumina.one_time_pre_keys_3 PARTITION OF lumina.one_time_pre_keys
    FOR VALUES WITH (MODULUS 4, REMAINDER 3);

-- Indexes
CREATE INDEX idx_otpk_unused ON lumina.one_time_pre_keys(user_id, key_id) WHERE NOT is_used;
CREATE INDEX idx_otpk_used ON lumina.one_time_pre_keys(used_at) WHERE is_used;

-- ========================================
-- TABLE: pq_keys (Phase 2)
-- ========================================
CREATE TABLE lumina.pq_identity_keys (
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    public_key      BYTEA NOT NULL CHECK (octet_length(public_key) = 1568), -- Kyber-1024 pub
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at      TIMESTAMPTZ,
    
    PRIMARY KEY (user_id)
);

CREATE TABLE lumina.pq_signed_pre_keys (
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    key_id          INTEGER NOT NULL,
    public_key      BYTEA NOT NULL CHECK (octet_length(public_key) = 1184), -- Kyber-768 pub
    ciphertext      BYTEA NOT NULL CHECK (octet_length(ciphertext) = 1088), -- test vector
    signature       BYTEA NOT NULL,                                         -- Dilithium sig
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL,
    status          VARCHAR(16) NOT NULL DEFAULT 'current',
    
    PRIMARY KEY (user_id, key_id)
);
```

#### OTPK atomicity (SELECT FOR UPDATE)

```sql
-- Transaction: fetch and consume OTPK atomically
BEGIN;

-- Lock unused OTPK, skip expired, FIFO order
SELECT key_id, public_key 
FROM lumina.one_time_pre_keys
WHERE user_id = $1 AND NOT is_used
ORDER BY created_at ASC
LIMIT 1
FOR UPDATE SKIP LOCKED;

UPDATE lumina.one_time_pre_keys
SET is_used = TRUE, used_at = NOW(), used_by = $2
WHERE user_id = $1 AND key_id = $3;

COMMIT;
```

#### TTL и cleanup

```sql
-- SPK cleanup (expired keys)
DELETE FROM lumina.signed_pre_keys
WHERE status IN ('expired', 'previous') AND expires_at < NOW() - INTERVAL '30 days';

-- OTPK cleanup (unused > 30 days, used > 7 days)
DELETE FROM lumina.one_time_pre_keys
WHERE (NOT is_used AND created_at < NOW() - INTERVAL '30 days')
   OR (is_used AND used_at < NOW() - INTERVAL '7 days');

-- Indexed for cron: pg_cron extension
SELECT cron.schedule('spk-cleanup', '0 3 * * *', $$
    DELETE FROM lumina.signed_pre_keys WHERE expires_at < NOW() - INTERVAL '30 days';
$$);
SELECT cron.schedule('otpk-cleanup', '0 4 * * *', $$
    DELETE FROM lumina.one_time_pre_keys 
    WHERE (NOT is_used AND created_at < NOW() - INTERVAL '30 days')
       OR (is_used AND used_at < NOW() - INTERVAL '7 days');
$$);
```

### 1d. Очереди сообщений (Sync Service)

```sql
-- ========================================
-- TABLE: message_queue
-- ========================================
CREATE TABLE lumina.message_queue (
    id              BIGSERIAL,
    message_id      UUID NOT NULL,                              -- UUIDv7
    recipient_id    UUID,                                       -- NULL = Sealed Sender
    sender_id       UUID,                                       -- NULL = Sealed Sender
    device_id       UUID NOT NULL,                              -- target device
    conversation_id UUID NOT NULL,                              -- hash(ik_a || ik_b)
    
    encrypted_blob  BYTEA NOT NULL,                             -- Protobuf envelope
    padded_length   INTEGER NOT NULL CHECK (padded_length % 256 = 0),
    priority        SMALLINT NOT NULL DEFAULT 0 CHECK (priority IN (0, 1, 2)),
    lamport_clock   BIGINT NOT NULL,
    
    -- Delivery tracking
    status          VARCHAR(16) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'delivered', 'read', 'failed', 'deleted')),
    delivered_at    TIMESTAMPTZ,
    delivery_attempts INTEGER NOT NULL DEFAULT 0,
    
    -- Timestamps
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '30 days',
    
    PRIMARY KEY (device_id, id),
    UNIQUE (message_id)
) PARTITION BY HASH (device_id);

-- Partitions (8 partitions for MVP, scalable to 64)
CREATE TABLE lumina.message_queue_p0 PARTITION OF lumina.message_queue
    FOR VALUES WITH (MODULUS 8, REMAINDER 0);
CREATE TABLE lumina.message_queue_p1 PARTITION OF lumina.message_queue
    FOR VALUES WITH (MODULUS 8, REMAINDER 1);
CREATE TABLE lumina.message_queue_p2 PARTITION OF lumina.message_queue
    FOR VALUES WITH (MODULUS 8, REMAINDER 2);
CREATE TABLE lumina.message_queue_p3 PARTITION OF lumina.message_queue
    FOR VALUES WITH (MODULUS 8, REMAINDER 3);
CREATE TABLE lumina.message_queue_p4 PARTITION OF lumina.message_queue
    FOR VALUES WITH (MODULUS 8, REMAINDER 4);
CREATE TABLE lumina.message_queue_p5 PARTITION OF lumina.message_queue
    FOR VALUES WITH (MODULUS 8, REMAINDER 5);
CREATE TABLE lumina.message_queue_p6 PARTITION OF lumina.message_queue
    FOR VALUES WITH (MODULUS 8, REMAINDER 6);
CREATE TABLE lumina.message_queue_p7 PARTITION OF lumina.message_queue
    FOR VALUES WITH (MODULUS 8, REMAINDER 7);

-- Critical indexes per partition (automatically created on parent)
CREATE INDEX idx_mq_device_status ON lumina.message_queue(device_id, status) 
    WHERE status = 'pending';
CREATE INDEX idx_mq_created ON lumina.message_queue(created_at);
CREATE INDEX idx_mq_status ON lumina.message_queue(status);
CREATE INDEX idx_mq_sender ON lumina.message_queue(sender_id) WHERE sender_id IS NOT NULL;

-- ========================================
-- TABLE: message_ack (для idempotency)
-- ========================================
CREATE TABLE lumina.message_acks (
    message_id      UUID PRIMARY KEY,
    device_id       UUID NOT NULL,
    acked_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    CONSTRAINT fk_message FOREIGN KEY (message_id) 
        REFERENCES lumina.message_queue(message_id) ON DELETE CASCADE
);

CREATE INDEX idx_acks_device ON lumina.message_acks(device_id);
```

#### Retention policy

```
Solution: 30 days TTL + асинхронный cleanup

Active messages (pending/delivered):
  - Хранятся до подтверждения (ack) или до expiry
  - После ack: удалить из очереди немедленно
  
Delivered messages:
  - Хранятся 30 дней после created_at
  - После 30 дней: async DELETE или archive to cold storage

Retention cron (nightly):
  DELETE FROM lumina.message_queue
  WHERE expires_at < NOW()
  AND status IN ('pending', 'delivered', 'failed');

Archive (Phase 2):
  - Старые сообщения (>30 days) → archive table (same schema)
  - Archive table на другом tablespace (HDD vs SSD)
  - Ручной или автоматический restore (rare)
```

#### Query patterns (optimized)

```sql
-- 1. Fetch pending messages for device (hot path)
SELECT mq.id, mq.message_id, mq.encrypted_blob, mq.priority, 
       mq.lamport_clock, mq.conversation_id
FROM lumina.message_queue mq
WHERE mq.device_id = $1 
  AND mq.id > $2                                         -- cursor-based pagination
  AND mq.status = 'pending'
ORDER BY mq.id ASC
LIMIT 100;

-- 2. Ack (remove from queue)
WITH deleted AS (
    DELETE FROM lumina.message_queue
    WHERE message_id = $1 AND device_id = $2
    RETURNING message_id
)
INSERT INTO lumina.message_acks (message_id, device_id)
SELECT message_id, $2 FROM deleted;

-- 3. Queue depth (for push priority)
SELECT COUNT(*) as depth, MIN(priority) as max_priority
FROM lumina.message_queue
WHERE device_id = $1 AND status = 'pending';

-- 4. Multi-device delivery (send to all devices)
INSERT INTO lumina.message_queue (message_id, recipient_id, device_id, 
    encrypted_blob, padded_length, priority, lamport_clock, conversation_id)
SELECT gen_random_uuid(), $1, d.id, $2, $3, $4, $5, $6
FROM lumina.devices d 
WHERE d.user_id = $1 AND d.revoked_at IS NULL;
```

### 1e. Federation

```sql
-- ========================================
-- TABLE: federation_servers
-- ========================================
CREATE TABLE lumina.federation_servers (
    domain          VARCHAR(255) PRIMARY KEY,
    public_key      BYTEA NOT NULL CHECK (octet_length(public_key) = 32), -- server Ed25519
    fingerprint     BYTEA NOT NULL CHECK (octet_length(fingerprint) = 32), -- SHA-256(pub)
    
    trust_status    VARCHAR(16) NOT NULL DEFAULT 'tofu'
                    CHECK (trust_status IN ('tofu', 'verified', 'blocked', 'pending_review')),
    
    -- Connection
    host            VARCHAR(255),                               -- resolved from DNS
    port            INTEGER DEFAULT 9443,
    
    -- Stats
    first_seen      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen       TIMESTAMPTZ,
    messages_sent   BIGINT NOT NULL DEFAULT 0,
    messages_failed BIGINT NOT NULL DEFAULT 0,
    
    -- TLS
    tls_certificate TEXT,                                       -- mTLS cert (PEM)
    tls_fingerprint BYTEA,                                      -- SHA-256 of cert
    
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_fs_status ON lumina.federation_servers(trust_status);
CREATE INDEX idx_fs_last_seen ON lumina.federation_servers(last_seen);

-- ========================================
-- TABLE: federation_messages
-- ========================================
CREATE TABLE lumina.federation_messages (
    id              BIGSERIAL PRIMARY KEY,
    message_id      UUID NOT NULL,
    from_domain     VARCHAR(255) NOT NULL,
    to_domain       VARCHAR(255) NOT NULL,
    
    encrypted_blob  BYTEA NOT NULL,
    status          VARCHAR(16) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'delivered', 'failed', 'expired')),
    
    retry_count     INTEGER NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    last_error      TEXT,
    
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at    TIMESTAMPTZ,
    
    UNIQUE (message_id, to_domain)
);

CREATE INDEX idx_fm_status ON lumina.federation_messages(status, next_retry_at);
CREATE INDEX idx_fm_domain ON lumina.federation_messages(to_domain, status);

-- ========================================
-- TABLE: federation_circuit_breakers
-- ========================================
CREATE TABLE lumina.federation_circuit_breakers (
    domain          VARCHAR(255) PRIMARY KEY REFERENCES lumina.federation_servers(domain),
    state           VARCHAR(16) NOT NULL DEFAULT 'closed'
                    CHECK (state IN ('closed', 'open', 'half_open')),
    failure_count   INTEGER NOT NULL DEFAULT 0,
    success_count   INTEGER NOT NULL DEFAULT 0,
    last_failure_at TIMESTAMPTZ,
    opened_at       TIMESTAMPTZ,
    half_open_after TIMESTAMPTZ,                                -- когда перейти в half_open
    last_test_at    TIMESTAMPTZ,
    
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

### 1f. Rate limiting и audit

```sql
-- ========================================
-- TABLE: rate_limit_buckets
-- ========================================
CREATE TABLE lumina.rate_limit_buckets (
    user_id         UUID NOT NULL,
    endpoint        VARCHAR(64) NOT NULL,                       -- 'auth:login', 'sync:poll'
    tokens          REAL NOT NULL DEFAULT 100.0,
    last_refill     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    window_start    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    PRIMARY KEY (user_id, endpoint),
    CHECK (tokens >= 0.0)
);

-- Retention: auto-expire via TTL (Redis preferred)
-- PostgreSQL: cleanup old buckets daily
CREATE INDEX idx_rlb_old ON lumina.rate_limit_buckets(last_refill)
    WHERE last_refill < NOW() - INTERVAL '24 hours';

-- ========================================
-- TABLE: audit_log
-- ========================================
CREATE TABLE lumina.audit_log (
    id              BIGSERIAL,
    event_type      VARCHAR(32) NOT NULL,                       -- см. список ниже
    user_id_hash    BYTEA NOT NULL CHECK (octet_length(user_id_hash) = 32), -- SHA-256+salt
    device_id_hash  BYTEA CHECK (octet_length(device_id_hash) = 32),
    ip_hash         BYTEA CHECK (octet_length(ip_hash) = 32),
    timestamp       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    details         JSONB                                       -- дополнительный контекст
    
) PARTITION BY RANGE (timestamp);

-- Monthly partitions
CREATE TABLE lumina.audit_log_2026_01 PARTITION OF lumina.audit_log
    FOR VALUES FROM ('2026-01-01') TO ('2026-02-01');
CREATE TABLE lumina.audit_log_2026_02 PARTITION OF lumina.audit_log
    FOR VALUES FROM ('2026-02-01') TO ('2026-03-01');
-- ... etc

CREATE INDEX idx_audit_event ON lumina.audit_log(event_type, timestamp);
CREATE INDEX idx_audit_user ON lumina.audit_log(user_id_hash, timestamp);

-- Retention: 90 days
-- Auto-delete old partitions (pg_partman or cron)
SELECT cron.schedule('audit-cleanup', '0 2 * * *', $$
    DROP TABLE IF EXISTS lumina.audit_log_2025_10;
    -- или: DELETE FROM audit_log WHERE timestamp < NOW() - INTERVAL '90 days';
$$);
```

#### Audit events

```
LOGIN_SUCCESS          — успешный вход
LOGIN_FAILURE          — неудачная попытка входа (неверная подпись)
LOGOUT                 — выход
TOKEN_REFRESH          — обновление PASETO
TOKEN_REVOKE           — принудительный отзыв токена

DEVICE_REGISTER        — новое устройство
DEVICE_REVOKE          — отзыв устройства
DEVICE_DEACTIVATE      — устройство отключилось

KEY_ROTATION_SPK       — ротация Signed Pre-Key
KEY_TOPUP_OTPK         — пополнение OTPK pool
KEY_EXHAUSTION_OTPK    — OTPK закончились (threshold < 10)
KEY_REVOCATION         — отзыв Identity Key

RECOVERY_INITIATED     — начат процесс восстановления
RECOVERY_COMPLETED     — успешное восстановление (seed-фраза)
RECOVERY_SOCIAL        — social recovery попытка
RECOVERY_FAILED        — неудачная попытка восстановления

FEDERATION_INVITE      — приглашение к федерации
FEDERATION_ACCEPT      — федерация принята
FEDERATION_REJECT      — федерация отклонена
FEDERATION_BLOCK       — сервер заблокирован
FEDERATION_TIMEOUT     — таймаут федерации
FEDERATION_FAILURE     — ошибка доставки

RATE_LIMIT_EXCEEDED    — превышение rate limit
RATE_LIMIT_BAN         — временная блокировка

ACCOUNT_DELETE         — удаление аккаунта
ACCOUNT_ANONYMIZE      — анонимизация (GDPR)
```

### 1g. Миграции

```sql
-- ========================================
-- TABLE: schema_version
-- ========================================
CREATE TABLE lumina.schema_version (
    version         INTEGER PRIMARY KEY,
    applied_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    checksum        VARCHAR(64),                                -- SHA-256 of migration SQL
    description     VARCHAR(255)
);

-- Insert initial version
INSERT INTO lumina.schema_version (version, description) VALUES (1, 'Initial schema');

-- Migration example (sqlx):
-- 20260101000001_create_users.sql
-- 20260101000002_create_devices.sql
-- 20260101000003_create_keys.sql
-- ...

-- sqlx migrate run
-- sqlx migrate revert (если нужно)
```

#### sqlx vs diesel

| Критерий | sqlx | diesel |
|----------|------|--------|
| Compile-time SQL check | ✅ | ✅ |
| Async (tokio) | ✅ native | ⚠️ (diesel-async) |
| Migration | ✅ built-in | ✅ built-in |
| Query builder | Dynamic SQL | Type-safe DSL |
| Learning curve | Низкая (просто SQL) | Высокая (DSL) |
| Postgres features | ✅ (partition, JSONB, arrays) | ⚠️ (через raw SQL) |
| Runtime errors | Меньше (compile-time) | Меньше (type-safe) |
| Team skill | Все знают SQL | Надо учить DSL |

**Решение: sqlx.**

Обоснование:
- Команда из 4 бэкенд-разработчиков пишет SQL, а не DSL
- sqlx.prost() даёт compile-time верификацию + editor autocomplete
- Миграции — простые .sql файлы (все знают SQL)
- Partitioning, JSONB, recursive CTEs — всё через raw SQL
- С sqlx легче перейти на другие языки (Python, Go) в будущем

### 1h. Push & Sessions

```sql
-- ========================================
-- TABLE: push_log (audit trail for push deliveries)
-- ========================================
CREATE TABLE lumina.push_log (
    id              BIGSERIAL PRIMARY KEY,
    device_id       UUID NOT NULL REFERENCES lumina.devices(id) ON DELETE CASCADE,
    push_service    TEXT NOT NULL,                          -- 'fcm', 'apns', 'webpush'
    success         BOOLEAN NOT NULL,
    error_message   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_push_log_device ON lumina.push_log(device_id);
CREATE INDEX idx_push_log_created ON lumina.push_log(created_at);

-- ========================================
-- TABLE: sessions (server-side token tracking)
-- ========================================
CREATE TABLE lumina.sessions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_id       UUID NOT NULL REFERENCES lumina.devices(id) ON DELETE CASCADE,
    token_hash      BYTEA NOT NULL UNIQUE,
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_sessions_device ON lumina.sessions(device_id);
CREATE INDEX idx_sessions_expires ON lumina.sessions(expires_at);
```

### 1i. Messages & Conversations

```sql
-- ========================================
-- TABLE: messages (E2EE message store)
-- ========================================
CREATE TABLE lumina.messages (
    message_id          BYTEA PRIMARY KEY,
    conversation_id     BYTEA NOT NULL,
    sender_id           TEXT NOT NULL,
    recipient_id        TEXT NOT NULL,
    encrypted_blob      BYTEA NOT NULL,
    sender_signature    BYTEA NOT NULL,
    lamport_clock       BIGINT NOT NULL DEFAULT 0,
    protocol_version    INTEGER NOT NULL DEFAULT 1,
    padded_length       INTEGER NOT NULL DEFAULT 0,
    priority            INTEGER NOT NULL DEFAULT 0,
    expires_at          TIMESTAMPTZ,
    reply_to_message_id BYTEA,
    updated_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_messages_conv ON lumina.messages(conversation_id, created_at ASC);
CREATE INDEX idx_messages_recipient ON lumina.messages(recipient_id, created_at DESC);
CREATE INDEX idx_messages_expires ON lumina.messages(expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX idx_messages_reply_to ON lumina.messages(reply_to_message_id);

-- ========================================
-- TABLE: conversations (chat rooms)
-- ========================================
CREATE TABLE lumina.conversations (
    id              BYTEA PRIMARY KEY,
    creator_id      UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    title           TEXT NOT NULL DEFAULT '',
    is_group        BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ========================================
-- TABLE: conversation_members
-- ========================================
CREATE TABLE lumina.conversation_members (
    conversation_id BYTEA NOT NULL REFERENCES lumina.conversations(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    role            TEXT NOT NULL DEFAULT 'member',       -- 'owner' | 'admin' | 'member'
    joined_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (conversation_id, user_id)
);

CREATE INDEX idx_conv_members_user ON lumina.conversation_members(user_id);
```

### 1j. Federation extras

```sql
-- ========================================
-- TABLE: federation_queue (outbound federation messages)
-- ========================================
CREATE TABLE lumina.federation_queue (
    id              BIGSERIAL PRIMARY KEY,
    target_domain   TEXT NOT NULL REFERENCES lumina.federation_servers(domain),
    envelope        BYTEA NOT NULL,
    is_delivered    BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_fed_q_domain ON lumina.federation_queue(target_domain, created_at);

-- ========================================
-- TABLE: dead_letter_queue (undeliverable federation messages)
-- ========================================
CREATE TABLE lumina.dead_letter_queue (
    id              BIGSERIAL PRIMARY KEY,
    target_domain   TEXT NOT NULL,
    message_blob    BYTEA NOT NULL,
    error           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

### 1k. Recovery & Credentials

```sql
-- ========================================
-- TABLE: recovery_shares (Shamir's SSS guardian shares)
-- ========================================
CREATE TABLE lumina.recovery_shares (
    id              BIGSERIAL PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    guardian_id     UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    share_index     INT4 NOT NULL,
    encrypted_share BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, guardian_id, share_index)
);

CREATE INDEX idx_recovery_shares_user ON lumina.recovery_shares(user_id);
CREATE INDEX idx_recovery_shares_guardian ON lumina.recovery_shares(guardian_id);

-- ========================================
-- TABLE: webauthn_credentials
-- ========================================
CREATE TABLE lumina.webauthn_credentials (
    id              TEXT PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    credential_id   BYTEA NOT NULL UNIQUE,
    public_key_cose BYTEA NOT NULL,
    counter         BIGINT NOT NULL DEFAULT 0,
    rp_id           TEXT NOT NULL,
    transport_hints TEXT[] NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at    TIMESTAMPTZ
);

CREATE INDEX idx_webauthn_user ON lumina.webauthn_credentials(user_id);

-- ========================================
-- TABLE: revocation_certificates (key transfer proof)
-- ========================================
CREATE TABLE lumina.revocation_certificates (
    id              BIGSERIAL PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    old_public_key  BYTEA NOT NULL,
    new_public_key  BYTEA NOT NULL,
    certificate     BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_revocation_certs_user ON lumina.revocation_certificates(user_id);

-- ========================================
-- TABLE: message_deletions (deletion certificates)
-- ========================================
CREATE TABLE lumina.message_deletions (
    target_message_id BYTEA NOT NULL,
    deleted_by_user_id UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    delete_cert       BYTEA NOT NULL,
    for_everyone      BOOLEAN NOT NULL DEFAULT true,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (target_message_id, deleted_by_user_id)
);

CREATE INDEX idx_message_deletions_target ON lumina.message_deletions(target_message_id);
```

### 1l. Privacy & Focus

```sql
-- ========================================
-- TABLE: user_privacy_settings
-- ========================================
CREATE TABLE lumina.user_privacy_settings (
    user_id                     UUID PRIMARY KEY REFERENCES lumina.users(id) ON DELETE CASCADE,
    online_status_visibility    TEXT NOT NULL DEFAULT 'everybody'
                                CHECK (online_status_visibility IN ('everybody', 'my_contacts', 'nobody')),
    read_receipts               BOOLEAN NOT NULL DEFAULT true,
    typing_indicator            BOOLEAN NOT NULL DEFAULT true,
    profile_photo_visibility    TEXT NOT NULL DEFAULT 'everybody'
                                CHECK (profile_photo_visibility IN ('everybody', 'my_contacts', 'nobody')),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ========================================
-- TABLE: user_focus_mode
-- ========================================
CREATE TABLE lumina.user_focus_mode (
    user_id          UUID PRIMARY KEY REFERENCES lumina.users(id) ON DELETE CASCADE,
    is_active        BOOLEAN NOT NULL DEFAULT false,
    started_at       TIMESTAMPTZ,
    duration_minutes INTEGER NOT NULL DEFAULT 0,
    allow_urgent     BOOLEAN NOT NULL DEFAULT true,
    expires_at       TIMESTAMPTZ,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ========================================
-- TABLE: conversation_mutes
-- ========================================
CREATE TABLE lumina.conversation_mutes (
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    conversation_id BYTEA NOT NULL,
    muted_until     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, conversation_id)
);

CREATE INDEX idx_conversation_mutes_user ON lumina.conversation_mutes(user_id);
```

### 1m. Call Rooms

```sql
-- ========================================
-- TABLE: call_rooms (WebRTC signaling)
-- ========================================
CREATE TABLE lumina.call_rooms (
    id              UUID PRIMARY KEY,
    conversation_id BYTEA NOT NULL,
    creator_id      UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    is_video        BOOLEAN NOT NULL DEFAULT true,
    call_type       INTEGER NOT NULL DEFAULT 0,           -- 0=P2P, 1=SFU
    media_profiles  INTEGER NOT NULL DEFAULT 0,
    state           TEXT NOT NULL DEFAULT 'ringing'
                    CHECK (state IN ('ringing', 'connecting', 'connected', 'ended')),
    sfu_router_id   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ended_at        TIMESTAMPTZ
);

CREATE INDEX idx_call_rooms_conv ON lumina.call_rooms(conversation_id);
CREATE INDEX idx_call_rooms_creator ON lumina.call_rooms(creator_id);
CREATE INDEX idx_call_rooms_state ON lumina.call_rooms(state);

-- ========================================
-- TABLE: call_participants
-- ========================================
CREATE TABLE lumina.call_participants (
    room_id          UUID NOT NULL REFERENCES lumina.call_rooms(id) ON DELETE CASCADE,
    user_id          UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    device_id        UUID NOT NULL REFERENCES lumina.devices(id) ON DELETE CASCADE,
    joined_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    left_at          TIMESTAMPTZ,
    is_speaking      BOOLEAN NOT NULL DEFAULT false,
    is_video_enabled BOOLEAN NOT NULL DEFAULT true,
    is_audio_enabled BOOLEAN NOT NULL DEFAULT true,
    PRIMARY KEY (room_id, user_id, device_id)
);

CREATE INDEX idx_call_participants_user ON lumina.call_participants(user_id);

-- ========================================
-- TABLE: call_events (signaling event log)
-- ========================================
CREATE TABLE lumina.call_events (
    id          BIGSERIAL PRIMARY KEY,
    room_id     UUID NOT NULL REFERENCES lumina.call_rooms(id) ON DELETE CASCADE,
    event_type  TEXT NOT NULL
                CHECK (event_type IN ('offer', 'answer', 'ice', 'hangup', 'ring', 'join', 'leave', 'reconnect')),
    user_id     UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    payload     JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_call_events_room ON lumina.call_events(room_id, created_at);
```

### 1n. Phase 3 Features — Reactions, Mentions, Replies, Polls, Edits

```sql
-- ========================================
-- TABLE: message_reactions
-- ========================================
CREATE TABLE lumina.message_reactions (
    id                BYTEA PRIMARY KEY,
    message_id        BYTEA NOT NULL REFERENCES lumina.messages(message_id) ON DELETE CASCADE,
    user_id           BYTEA NOT NULL,
    emoji             TEXT NOT NULL,
    encrypted_payload BYTEA NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (message_id, user_id)
);

CREATE INDEX idx_reactions_message ON lumina.message_reactions(message_id);

-- ========================================
-- TABLE: message_mentions
-- ========================================
CREATE TABLE lumina.message_mentions (
    id                  BIGSERIAL PRIMARY KEY,
    message_id          BYTEA NOT NULL REFERENCES lumina.messages(message_id) ON DELETE CASCADE,
    conversation_id     BYTEA NOT NULL,
    mentioned_user_id   BYTEA NOT NULL,
    mentioned_by_user_id BYTEA NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_mentions_user ON lumina.message_mentions(mentioned_user_id, created_at);
CREATE INDEX idx_mentions_message ON lumina.message_mentions(message_id);
CREATE UNIQUE INDEX idx_mentions_unique ON lumina.message_mentions(message_id, mentioned_user_id);

-- ========================================
-- TABLE: message_replies
-- ========================================
CREATE TABLE lumina.message_replies (
    id                  BIGSERIAL PRIMARY KEY,
    message_id          BYTEA NOT NULL REFERENCES lumina.messages(message_id) ON DELETE CASCADE,
    reply_to_message_id BYTEA NOT NULL,
    reply_to_user_id    TEXT NOT NULL,
    snippet             TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (message_id)
);

-- ========================================
-- TABLE: poll_votes
-- ========================================
CREATE TABLE lumina.poll_votes (
    id              BIGSERIAL PRIMARY KEY,
    poll_message_id BYTEA NOT NULL REFERENCES lumina.messages(message_id) ON DELETE CASCADE,
    user_id         BYTEA NOT NULL,
    option_index    INTEGER NOT NULL,
    encrypted_vote  BYTEA NOT NULL,
    vote_signature  BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (poll_message_id, user_id)
);

CREATE INDEX idx_poll_votes_poll ON lumina.poll_votes(poll_message_id);

-- ========================================
-- TABLE: message_edit_history
-- ========================================
CREATE TABLE lumina.message_edit_history (
    id                      BIGSERIAL PRIMARY KEY,
    message_id              BYTEA NOT NULL REFERENCES lumina.messages(message_id) ON DELETE CASCADE,
    previous_encrypted_blob BYTEA NOT NULL,
    edit_count              INTEGER NOT NULL,
    edited_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_edit_history_message ON lumina.message_edit_history(message_id);
```

### 1o. Internal — Access Logs, Server State, Message Expirations

```sql
-- ========================================
-- TABLE: access_logs (HTTP access audit trail)
-- ========================================
CREATE TABLE lumina.access_logs (
    id          BIGSERIAL PRIMARY KEY,
    timestamp   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    method      TEXT NOT NULL,
    path        TEXT NOT NULL,
    status      INT2 NOT NULL,
    latency_ms  INT4 NOT NULL,
    user_id     UUID,
    device_id   UUID,
    ip_hash     TEXT NOT NULL,
    user_agent  TEXT
);

CREATE INDEX idx_access_logs_ts ON lumina.access_logs(timestamp);
CREATE INDEX idx_access_logs_user ON lumina.access_logs(user_id);

-- ========================================
-- TABLE: server_state (key-value state store)
-- ========================================
CREATE TABLE lumina.server_state (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed IP salt on first deploy
INSERT INTO lumina.server_state (key, value)
VALUES ('ip_salt', encode(gen_random_bytes(16), 'hex'))
ON CONFLICT (key) DO NOTHING;

-- ========================================
-- TABLE: message_expirations (disappearing messages tracker)
-- ========================================
CREATE TABLE lumina.message_expirations (
    id              BIGSERIAL PRIMARY KEY,
    message_id      BYTEA NOT NULL REFERENCES lumina.messages(message_id) ON DELETE CASCADE,
    conversation_id BYTEA NOT NULL,
    sender_id       TEXT NOT NULL,
    recipient_id    TEXT NOT NULL,
    expired_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    notified        BOOLEAN NOT NULL DEFAULT false
);

CREATE INDEX idx_msg_expirations_notified ON lumina.message_expirations(notified, expired_at);
```

---

## 2. REDIS СХЕМЫ (КЭШ И СЕССИИ)

### 2a. Сессии

```redis
# ========================================
# Session tokens
# ========================================

# Key pattern: session:{token_hash}
# Type: HASH
# TTL: 24 hours (configurable)
# Fields:
#   user_id       - UUID string
#   device_id     - UUID string  
#   public_key    - hex (для верификации без обращения к БД)
#   issued_at     - unix timestamp
#   expires_at    - unix timestamp
#   version       - session version (для forced rotation)

SET session:a1b2c3d4... '{
  "user_id": "0190f5b2-...",
  "device_id": "0190f5b3-...",
  "public_key": "a1b2...",
  "issued_at": 1718000000,
  "expires_at": 1718086400,
  "version": 1
}' EX 86400

# ========================================
# Revoked tokens (blacklist)
# ========================================

# Key pattern: revoked:{token_hash}
# Type: STRING (with timestamp)
# TTL: max token lifetime (7 days — safety margin)
# Причина: token может быть отозван до expiry

SET revoked:a1b2c3d4... '1718000000' EX 604800

# Check on every request:
# EXISTS session:{token_hash} -> valid
# EXISTS revoked:{token_hash} -> force re-login
```

### 2b. Rate limiting

```redis
# ========================================
# Token bucket per user per endpoint
# ========================================

# Strategy: Sliding Window (Redis sorted set)
# Key pattern: ratelimit:{user_id}:{endpoint}
# Member: request_id (UUID)
# Score: timestamp

# Add request:
ZADD ratelimit:0190f5b2:auth:login 1718000000 req_uuid_1
EXPIRE ratelimit:0190f5b2:auth:login 60

# Count requests in window:
ZCOUNT ratelimit:0190f5b2:auth:login 1718000000 1718000060

# Remove old:
ZREMRANGEBYSCORE ratelimit:0190f5b2:auth:login -inf 1717999940

# ========================================
# GCRA (Generic Cell Rate Algorithm) — альтернатива
# ========================================

# Redis module: RedisCell (redismod)
# CL.THROTTLE user:0190f5b2:auth 100 200 60 1
#               capacity  burst  window  cost
# Response: 1) allowed (0/1)
#            2) total capacity
#            3) remaining tokens
#            4) retry_after (seconds)
#            5) reset_after (seconds)

# Fallback (no RedisCell): Lua script with sorted sets
# -- ratelimit.lua
local key = KEYS[1]
local limit = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local count = redis.call('ZCARD', key)
if count < limit then
    redis.call('ZADD', key, now, now .. ':' .. math.random())
    redis.call('EXPIRE', key, window)
    return {1, limit - count - 1}
else
    return {0, 0}
end
```

#### Burst allowance

```redis
# Token bucket with burst
# Key: ratelimit_bucket:{user_id}:{endpoint}
# Type: HASH
# Fields:
#   tokens        - float (current)
#   last_refill   - unix timestamp
#   capacity      - float (max tokens)
#   refill_rate   - tokens/second
#   burst         - float (initial burst for new users)

HMSET ratelimit_bucket:0190f5b2:auth:login \
    tokens 100.0 \
    last_refill 1718000000 \
    capacity 100.0 \
    refill_rate 1.67 \
    burst 200.0

# Lua script for atomic refill + consume:
# -- refill_bucket.lua
local key = KEYS[1]
local now = tonumber(ARGV[1])
local cost = tonumber(ARGV[2])

local bucket = redis.call('HGETALL', key)
local tokens = tonumber(bucket[2] or 100)
local last_refill = tonumber(bucket[4] or now)
local capacity = tonumber(bucket[6] or 100)
local refill_rate = tonumber(bucket[8] or 1.67)

local delta = now - last_refill
tokens = math.min(capacity, tokens + delta * refill_rate)
redis.call('HSET', key, 'tokens', tokens, 'last_refill', now)

if tokens >= cost then
    redis.call('HINCRBYFLOAT', key, 'tokens', -cost)
    return {1, tokens - cost}
else
    local wait = math.ceil((cost - tokens) / refill_rate)
    return {0, wait}
end
```

### 2c. Sync state

```redis
# ========================================
# Online status (heartbeat)
# ========================================

# Key pattern: online:{device_id}
# Type: STRING (timestamp as value)
# TTL: 2x heartbeat interval (60s default)

# Client sends heartbeat every 30s via WebTransport Stream 0
# Server updates:
SET online:0190f5b3 1718000030 EX 60

# Check if device is online:
EXISTS online:0190f5b3 -> 1 (online) | 0 (offline)

# ========================================
# Queue depth (for push priority)
# ========================================

# Key pattern: queue_depth:{device_id}
# Type: STRING (count)
# Updated on every enqueue/dequeue

SET queue_depth:0190f5b3 5
INCR queue_depth:0190f5b3
DECR queue_depth:0190f5b3

# ========================================
# Last message cursor (для быстрого re-sync)
# ========================================

# Key pattern: cursor:{device_id}:last
# Type: STRING (last message_id delivered)

SET cursor:0190f5b3:last 1718000050
```

### 2d. Federation

```redis
# ========================================
# Circuit breaker per domain
# ========================================

# Key pattern: cb:{domain}
# Type: HASH
# Fields:
#   state         - "closed" | "open" | "half_open"
#   failures      - count
#   successes     - count
#   last_failure  - unix ts
#   opened_at     - unix ts

HMSET cb:evil-server.lumina \
    state open \
    failures 25 \
    successes 0 \
    last_failure 1718000020 \
    opened_at 1718000000

EXPIRE cb:evil-server.lumina 86400  # auto-cleanup

# ========================================
# Retry schedule for federation messages
# ========================================

# Key pattern: retry:{message_id}
# Type: ZSET (sorted by next_retry_at)
# Score: next_retry_at timestamp

ZADD federation:retry_queue 1718000100 "msg_uuid_1"
ZADD federation:retry_queue 1718000300 "msg_uuid_2"

# Fetch due messages:
ZRANGEBYSCORE federation:retry_queue -inf 1718000050 WITHSCORES
```

### 2e. Push

```redis
# ========================================
# Push tokens cache
# ========================================

# Key pattern: push:{device_id}
# Type: STRING (encrypted push token)
# TTL: 30 days (refresh on each app open)

SET push:0190f5b3 'base64_encrypted_token' EX 2592000

# ========================================
# Push batch queue per platform
# ========================================

# Key pattern: push_batch:{platform}
# Type: LIST (left push, right pop)
# Elements: JSON { device_id, payload, priority }

LPUSH push_batch:fcm '{ "device_id": "0190f5b3", "priority": 0 }'
LPUSH push_batch:fcm '{ "device_id": "0190f5b4", "priority": 1 }'

# Worker pops batch every 500ms:
RPOP push_batch:fcm 100  # pop up to 100

# ========================================
# Urgent push queue
# ========================================

# Key pattern: push_urgent
# Type: LIST (processed immediately)
# Not batched, sent right away

LPUSH push_urgent '{ "device_id": "0190f5b3", "priority": 2 }'
# Worker checks every 100ms
```

### 2f. Redis persistence

```
Phase 1 (MVP):
  - RDB snapshots every 15 min (save 900 1)
  - AOF disabled (recover from PostgreSQL on restart)
  - maxmemory 2GB + allkeys-lru eviction
  - Сессии — not critical (re-issue from PASETO)
  - Rate limits — not critical (conservative limits on restart)

Phase 2:
  - AOF every 1 second (appendfsync everysec)
  - Redis Sentinel for HA (3 sentinels)
  - maxmemory 8GB + allkeys-lru

Trade-off analysis:
┌────────────┬─────────────────┬──────────────────┐
│            │ Redis only (RDB) │ Redis + AOF      │
├────────────┼─────────────────┼──────────────────┤
│ Performance│ ⭐⭐⭐           │ ⭐⭐              │
│ Durability │ ⭐ (15 min loss) │ ⭐⭐⭐ (1 sec)    │
│ Recovery   │ ⭐⭐⭐ (fast)    │ ⭐⭐ (slower)    │
│ Complexity │ Низкая          │ Средняя           │
└────────────┴─────────────────┴──────────────────┘

Решение:
  Phase 1: RDB only (loss of rate limits acceptable)
  Phase 2: RDB + AOF (everysec) + Sentinel
```

---

## 3. MINIO / S3-ХРАНИЛИЩЕ (МЕДИА)

### 3a. Bucket structure

```
// === Bucket naming ===
lumina-media           // production
lumina-media-dev       // development
lumina-media-staging   // staging

// === Path structure ===
// Flat structure: {media_id}
// media_id = SHA-256(encrypted_file)[:32] (hex)

// Пример:
lumina-media/
├── a1b2c3d4e5f6...     // media_id (32 hex chars)
├── f7e8d9c0b1a2...
├── ... (flat, no directories)
└── a1b2c3d4e5f6.thumb  // thumbnail (same hash + .thumb)

// Почему flat?
// - S3 не имеет directory overhead
// - Нет ограничения на количество объектов в bucket
// - Нет race conditions с mkdir
// - media_id уже содержит entropy -> равномерное распределение

// Префикс domain для федерации (Phase 2):
// {domain_hash}:{media_id}
// lumina-media/
// ├── a1b2.../a1b2c3d4...   // lumina.io domain
// └── c3d4.../f7e8d9c0...   // custom.org domain

// prefix = SHA-256(domain)[:8]  // первые 8 hex chars
```

### 3b. Encryption

```
Client-side encryption:
  - File encrypted with XChaCha20-Poly1305 (random key)
  - Key: 256-bit random, generated per file
  - Nonce: 192-bit random (12 bytes)
  - Encrypted format: nonce(12) || ciphertext || tag(16)
  - MediaMessage в DR содержит: { media_key, media_id, mime_type, file_size }

Server-side encryption (MinIO SSE-S3):
  - AES-256-GCM (automatically applied by MinIO)
  - Each object encrypted with unique key
  - Key wrapped by MinIO master key
  - Дополнительный слой защиты для compliance (GDPR, SOC2)

Почему SSE-S3, если уже E2EE?
  - Physical access to MinIO server: без SSE-S3 можно прочитать encrypted file
  - E2EE: attacker не может расшифровать без media_key
  - SSE-S3: attacker не может прочитать encrypted file (AES-256)
  - Defense in depth: даже если E2EE сломан, SSE-S3 защищает
  - Compliance: data at rest encryption required by regulations

KMS (Phase 2):
  - HashiCorp Vault или AWS KMS
  - MinIO KMS integration
  - Automatic key rotation (90 days)
  - Audit: every decryption logged
```

### 3c. Metadata

```sql
-- ========================================
-- TABLE: media_metadata
-- ========================================
CREATE TABLE lumina.media_metadata (
    media_id        BYTEA PRIMARY KEY CHECK (octet_length(media_id) = 16), -- SHA-256[:16]
    user_id         UUID NOT NULL REFERENCES lumina.users(id) ON DELETE CASCADE,
    
    -- Server-visible metadata
    mime_type       VARCHAR(64) NOT NULL,
    padded_size     BIGINT NOT NULL CHECK (padded_size % 1048576 = 0), -- кратен 1MB
    hash_sha256     BYTEA NOT NULL CHECK (octet_length(hash_sha256) = 32),
    
    -- Optional (for thumbnails, audio, video)
    thumbnail_id    BYTEA,                                          -- media_id of thumbnail
    duration_sec    INTEGER,                                        -- для аудио/видео
    width           INTEGER,                                        -- для изображений
    height          INTEGER,
    
    -- Lifecycle
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),             -- rounded to hour?
    expires_at      TIMESTAMPTZ,                                    -- для disappearing messages
    is_expired      BOOLEAN NOT NULL DEFAULT FALSE,
    
    CONSTRAINT uq_hash UNIQUE (hash_sha256)
);

CREATE INDEX idx_media_user ON lumina.media_metadata(user_id);
CREATE INDEX idx_media_expired ON lumina.media_metadata(expires_at) WHERE expires_at IS NOT NULL;
```

### 3d. Access control

```
// === Phase 1: Direct access через API Gateway ===

Client -> API Gateway (GET /api/v1/media/{media_id}) -> MinIO

Authentication:
  1. Client sends PASETO token (Authorization header)
  2. API Gateway validates token
  3. API Gateway streams file from MinIO to client
  4. Rate limit: 1000 downloads/hour/user

// === Phase 2: Presigned URLs ===

Client -> API Gateway -> MinIO presigned URL -> Client -> MinIO

Presigned URL generation:
  1. Client requests: POST /api/v1/media/upload (начинает загрузку)
  2. Server generates presigned URL (PUT) with TTL 15 min
  3. Client uploads directly to MinIO via presigned URL
  4. Server verifies upload: checks hash, size

Presigned URL for download:
  1. Client requests: GET /api/v1/media/{media_id}/download
  2. Server checks: ownership, rate limit
  3. Server generates presigned URL (GET) with TTL 1 hour
  4. Client downloads directly from MinIO

// === Phase 3: Public CDN для каналов ===

// Channel media: public read, no auth
// CDN: CloudFront / CloudFlare
// Cache control: max-age=31536000 (immutable)
// Signed URLs for private channels
```

### 3e. Lifecycle

```
Lifecycle rules (MinIO bucket lifecycle):

1. Expiry for disappearing messages:
   - Media with expires_at set
   - MinIO auto-deletes object after expires_at + 24h

2. GDPR deletion:
   - On user delete: all media objects marked for deletion
   - Async cleanup: scan media_metadata WHERE user_id = deleted
   - Delete from MinIO + delete from media_metadata

3. Orphan cleanup:
   - Media uploaded but never referenced in a message
   - Check: media_metadata with created_at > 24h and no message_ref
   - Delete after 24h (failed uploads, aborted messages)

4. Cold storage (Phase 3):
   - Media older than 1 year -> transition to Glacier / S3 Glacier
   - Restore on access (takes minutes)
   - Not applicable for self-hosted MinIO
```

---

## 4. КЛИЕНТСКИЕ БАЗЫ ДАННЫХ

### 4a. SQLite (iOS/Android/Desktop)

```sql
-- ========================================
-- CLIENT SCHEMA: lumina_client.db
-- ========================================

PRAGMA journal_mode = WAL;              -- Write-Ahead Logging for concurrency
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;            -- balance speed/safety (WAL mode)
PRAGMA page_size = 4096;                -- 4KB pages (SQLite default is fine)
PRAGMA cache_size = -64000;             -- 64MB cache

-- ========================================
-- TABLE: conversations
-- ========================================
CREATE TABLE IF NOT EXISTS conversations (
    conversation_id     BLOB NOT NULL PRIMARY KEY,               -- SHA-256(ik_a || ik_b)[:16]
    peer_user_id        TEXT NOT NULL,                            -- @user:domain
    peer_public_key     BLOB,                                     -- IK собеседника (cached)
    display_name        TEXT,                                     -- из контактов или local
    last_message_id     BLOB,
    last_message_text   TEXT,                                     -- decrypted (plaintext)
    last_timestamp      INTEGER NOT NULL,                         -- unix ms
    unread_count        INTEGER NOT NULL DEFAULT 0,
    priority            INTEGER NOT NULL DEFAULT 0,               -- 0=normal, 1=important
    is_quiet            INTEGER NOT NULL DEFAULT 0,               -- тихий чат
    is_pinned           INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL,                         -- unix ms
    updated_at          INTEGER NOT NULL
);

CREATE INDEX idx_conv_updated ON conversations(updated_at DESC);

-- ========================================
-- TABLE: messages
-- ========================================
CREATE TABLE IF NOT EXISTS messages (
    message_id          BLOB NOT NULL PRIMARY KEY,                -- UUIDv7 (16 bytes)
    conversation_id     BLOB NOT NULL REFERENCES conversations(conversation_id),
    sender_user_id      TEXT NOT NULL,                            -- @user:domain
    sender_device_id    BLOB,                                      -- device_id

    -- Content (decrypted)
    message_type        INTEGER NOT NULL DEFAULT 0,               -- 0=text, 1=media, 2=voice,
                                                                   -- 3=file, 4=reaction, 5=delete
    plaintext           BLOB,                                      -- decrypted text (AES-GCM key)
    media_id            BLOB,                                      -- ссылка на media_refs
    media_key           BLOB,                                      -- ключ для расшифровки media
    mime_type           TEXT,
    file_size           INTEGER,

    -- E2EE state
    encrypted_payload   BLOB,                                      -- raw encrypted blob (from server)
    protocol_version    INTEGER NOT NULL DEFAULT 1,
    sender_chain_index  INTEGER,                                    -- Double Ratchet counter

    -- Delivery
    status              INTEGER NOT NULL DEFAULT 0,                -- 0=sending, 1=sent, 2=delivered,
                                                                   -- 3=read, 4=failed, 5=deleted
    lamport_clock       INTEGER NOT NULL,
    created_at          INTEGER NOT NULL,                           -- unix ms
    delivered_at        INTEGER,
    read_at             INTEGER,

    -- Self-destruct (Phase 3)
    expires_at          INTEGER
);

CREATE INDEX idx_msg_conversation ON messages(conversation_id, created_at);
CREATE INDEX idx_msg_status ON messages(status);
CREATE INDEX idx_msg_lamport ON messages(conversation_id, lamport_clock);
CREATE INDEX idx_msg_pending ON messages(status) WHERE status = 0;  -- pending send

-- ========================================
-- TABLE: sessions (Double Ratchet state)
-- ========================================
CREATE TABLE IF NOT EXISTS sessions (
    session_id          BLOB NOT NULL PRIMARY KEY,                -- conversation_id + device_id hash
    conversation_id     BLOB NOT NULL,
    peer_user_id        TEXT NOT NULL,
    peer_device_id      BLOB,
    our_device_id       BLOB,

    -- X3DH state
    shared_secret       BLOB,                                      -- SK (root key seed)

    -- Double Ratchet state
    root_key            BLOB NOT NULL CHECK (length(root_key) = 32),
    send_chain_key      BLOB CHECK (length(send_chain_key) = 32),
    recv_chain_key      BLOB CHECK (length(recv_chain_key) = 32),
    send_message_number INTEGER NOT NULL DEFAULT 0,
    recv_message_number INTEGER NOT NULL DEFAULT 0,
    prev_send_number    INTEGER NOT NULL DEFAULT 0,

    -- DH ratchet
    dh_ratchet_private  BLOB,                                      -- encrypted
    dh_ratchet_public   BLOB,
    their_dh_public     BLOB,

    -- Metadata
    protocol_version    INTEGER NOT NULL DEFAULT 1,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    is_active           INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX idx_sessions_conv ON sessions(conversation_id);

-- ========================================
-- TABLE: session_skipped_keys
-- ========================================
CREATE TABLE IF NOT EXISTS session_skipped_keys (
    session_id          BLOB NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    message_number      INTEGER NOT NULL,                          -- missing message number
    chain_key_num       INTEGER NOT NULL,                          -- which chain
    message_key         BLOB NOT NULL CHECK (length(message_key) = 32),
    created_at          INTEGER NOT NULL,

    PRIMARY KEY (session_id, message_number, chain_key_num)
);

-- ========================================
-- TABLE: keys (Pre-Key store)
-- ========================================
CREATE TABLE IF NOT EXISTS keys (
    key_id              TEXT NOT NULL PRIMARY KEY,                 -- 'ik' | 'spk:{id}' | 'otpk:{id}'
    key_type            TEXT NOT NULL CHECK (key_type IN ('ik', 'spk', 'otpk')),
    public_key          BLOB NOT NULL,
    private_key         BLOB NOT NULL,                             -- encrypted at rest
    signature           BLOB,                                      -- for SPK only (Ed25519 sig)
    is_uploaded         INTEGER NOT NULL DEFAULT 0,                -- synced to server?
    created_at          INTEGER NOT NULL,
    expires_at          INTEGER
);

CREATE INDEX idx_keys_type ON keys(key_type);

-- ========================================
-- TABLE: media_refs (локальный кэш медиа)
-- ========================================
CREATE TABLE IF NOT EXISTS media_refs (
    media_id            BLOB NOT NULL PRIMARY KEY,
    conversation_id     BLOB NOT NULL,
    local_path          TEXT,                                      -- путь к файлу на диске
    mime_type           TEXT,
    file_size           INTEGER,
    is_downloaded       INTEGER NOT NULL DEFAULT 0,
    is_thumbnail        INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL
);

CREATE INDEX idx_media_conv ON media_refs(conversation_id);

-- ========================================
-- TABLE: contacts (локальная адресная книга)
-- ========================================
CREATE TABLE IF NOT EXISTS contacts (
    user_id             TEXT NOT NULL PRIMARY KEY,                 -- @user:domain
    display_name        TEXT,
    public_key          BLOB,                                      -- cached IK
    fingerprint         TEXT,                                      -- hex отпечаток
    is_trusted          INTEGER NOT NULL DEFAULT 0,
    is_favorite         INTEGER NOT NULL DEFAULT 0,
    priority            INTEGER NOT NULL DEFAULT 0,
    added_at            INTEGER NOT NULL
);

-- ========================================
-- TABLE: pending_messages (offline send queue)
-- ========================================
CREATE TABLE IF NOT EXISTS pending_messages (
    message_id          BLOB NOT NULL PRIMARY KEY,
    conversation_id     BLOB NOT NULL,
    recipient_id        TEXT NOT NULL,
    encrypted_blob      BLOB NOT NULL,
    padded_length       INTEGER NOT NULL,
    lamport_clock       INTEGER NOT NULL,
    priority            INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL,
    retry_count         INTEGER NOT NULL DEFAULT 0,
    next_retry_at       INTEGER
);

CREATE INDEX idx_pending_retry ON pending_messages(next_retry_at);
```

#### SQLCipher vs OS-level encryption

| Критерий | SQLCipher | OS file protection | Keychain only |
|----------|-----------|-------------------|---------------|
| Прозрачность | ✅ | ✅ (FileProtectionType) | ❌ (ручной) |
| Cross-platform | ✅ | ❌ (каждая OS своя) | ❌ |
| Производительность | ⭐⭐ (шифрование страниц) | ⭐⭐⭐ (OS level) | ⭐⭐⭐ |
| Ключ из биометрии | ❌ | ✅ (iOS FileProtection) | ✅ |
| Audit | ✅ (открытый код) | ⚠️ (проприетарный) | ⚠️ |
| Сложность | Средняя | Низкая | Высокая |

**Решение (Phase 1):** OS-level file protection + encrypted key fields.

```
iOS:
  - SQLite файл: NSFileProtectionCompleteUntilFirstUserAuthentication
  - Приватные ключи: Keychain (kSecAttrAccessibleWhenUnlockedThisDeviceOnly)
  - SQLite содержит: encrypted_blob (уже зашифрован), sessions (только public data)
  - Double Ratchet chain keys: Keychain (как приватные ключи)

Android:
  - SQLite файл: Context.MODE_PRIVATE (изолированное хранилище)
  - EncryptedSharedPreferences для метаданных
  - Приватные ключи: Android Keystore
  - SQLite: EncryptedRoom (AES-256, key from Keystore) или manual AES-GCM

Desktop:
  - SQLite файл: OS permissions (600, only owner)
  - Приватные ключи: OS keyring (wincred, mac keychain, libsecret)
  - SQLite: без дополнительного шифрования (полагаемся на OS)

**Phase 2 решение:** SQLCipher
  - Единый cross-platform encryption
  - Key derived from user's password (если есть) + device key
  - На всех платформах одинаковый код
```

### 4b. IndexedDB (Web)

```javascript
// ========================================
// Web client database (IndexedDB)
// ========================================

const DB_NAME = 'lumina';
const DB_VERSION = 1;

// Object stores:
const stores = {
    conversations: { keyPath: 'conversationId' },
    messages: { keyPath: 'messageId' },
    sessions: { keyPath: 'sessionId' },
    keys: { keyPath: 'keyId' },
    contacts: { keyPath: 'userId' },
};

// Indexes:
// messages: [conversationId + timestamp]
// sessions: [conversationId]
// keys: [keyType]

// Web Crypto API for key storage:
// - Private keys: IndexedDB (encrypted with AES-GCM)
// - Encryption key: derived from session password (PBKDF2)
// - No persistent private keys (session-only)
// - On page close: zeroize in-memory keys
// - On page refresh: re-derive from session token (PASETO)

// Storage quotas:
// - Chrome: ~60% of disk (up to 1GB per origin)
// - Firefox: ~50% of disk (up to 2GB)
// - Safari: ~500MB by default
// - Handle QuotaExceededError: oldest messages first eviction
```

### 4c. Key storage на клиенте

```
Trade-off analysis:

┌────────────────┬────────────────────┬────────────────────┐
│                │  In-memory (RAM)    │  Persisted (SQLite)  │
├────────────────┼────────────────────┼────────────────────┤
│ Безопасность   │ ⭐⭐⭐ (zeroize    │ ⭐⭐ (encrypted)   │
│                │  on app close)     │                    │
├────────────────┼────────────────────┼────────────────────┤
│ Удобство       │ ⭐ (need X3DH     │ ⭐⭐⭐ (open app,  │
│                │  on every open)    │  immediately chat) │
├────────────────┼────────────────────┼────────────────────┤
│ Multi-device   │ ⭐ (need re-X3DH) │ ⭐⭐⭐ (no change) │
├────────────────┼────────────────────┼────────────────────┤
│ Offline        │ ⭐ (если закрыл   │ ⭐⭐⭐ (открыл,    │
│                │  app, нет ключей)  │  ключи на месте)  │
└────────────────┴────────────────────┴────────────────────┘

Решение (гибрид):

  Identity Key (IK private):
    → OS keyring (Keychain/Keystore/libsecret)
    → NEVER in SQLite
    → Loaded to RAM on app start, zeroized on background/lock

  Root Key (X3DH session):
    → In-memory only (loaded from Keychain)
    → Zeroized on app background/minimize
    → Re-loaded from Keychain on foreground

  Chain Keys (Double Ratchet):
    → Persisted in SQLite (encrypted with AES-GCM)
    → Key for encryption derived from Root Key (stored in Keychain)
    → On load: decrypt chain keys from SQLite using derived key

  Skipped Message Keys:
    → SQLite (session_skipped_keys table)
    → No additional encryption (needed for decrypt)
    → MAX_SKIP = 2000, auto-cleanup on ratchet

  OTPK Pool:
    → SQLite (keys table, key_type='otpk')
    → Encrypted at rest with device-specific key
```

### 4d. Offline sync

```
Sync strategy:

1. App opens (online):
   - Load sessions from SQLite
   - Open WebTransport connection
   - SyncRequest { last_message_id: last from SQLite }
   - Receive delta messages
   - Decrypt with session keys from SQLite/RAM
   - Insert into SQLite

2. App opens (offline):
   - Load sessions from SQLite
   - Show cached conversations/messages
   - Pending sends in pending_messages table
   - Queue depth indicator

3. Send while offline:
   - Encrypt with Double Ratchet (persisted chain keys in SQLite)
   - Store in pending_messages table
   - On reconnect: send all pending, update status

4. Conflict resolution:
   - Lamport clock determines order
   - Offline send has local lamport_clock (from last synced + 1)
   - Server may re-order: client uses lamport_clock for display
   - No conflicts possible (E2EE — не редактируем сообщения)

5. Cache size management:
   - Keep last 1000 messages per conversation
   - Older messages: summary only (from, timestamp, "[older message]")
   - Full message fetch on scroll up (request from server)
```

### 4e. Backup и restore

```
Encrypted backup format (Phase 2):

  Backup structure:
    {
      "version": 1,
      "created_at": 1718000000,
      "device_id": "uuid",
      "encrypted_conversations": "base64...",
      "encrypted_session_keys": "base64...",
      "encrypted_messages": "base64...",  // summary, not full history
    }

  Encryption:
    - AES-256-GCM with key = HKDF(seed_phrase, "Lumina-Backup")
    - Nonce stored alongside encrypted data
    - MAC: HMAC-SHA256(encrypted_data, derived_key)

  Storage:
    - User's choice: iCloud Drive / Google Drive / local file
    - Server-hosted (encrypted): POST /account/backup
    - Server NEVER has decryption key

  Content:
    - Conversations list (not full history — E2EE!)
    - Session keys (for multi-device without re-X3DH)
    - Contact IK fingerprints (for verification)
    - Last message per conversation (for preview)

  NOT included:
    - Full message history (impossible without compromised E2EE)
    - Identity Key (restored from seed phrase separately)
    - Media files (too large, media_key stored in messages)
```

---

## 5. ДУБЛИРОВАНИЕ И ОТКАЗОУСТОЙЧИВОСТЬ

### 5a. PostgreSQL

```
Phase 1 (MVP):
  1 primary node (1 CPU, 4GB RAM)
  PgBouncer for connection pooling
  pg_dump daily + WAL archiving (continuous)
  RPO: ~1 hour (hourly WAL archive)
  RTO: ~30 min (restore from backup)

Phase 2:
  Primary + 1 read replica (streaming replication)
  Patroni for auto-failover
  pgBackRest for backup management
  RPO: ~1 minute (WAL streaming to replica)
  RTO: ~5 minutes (auto-failover)

Async replication:
  pg_basebackup -> replica setup
  Streaming replication (synchronous_commit = on, 1 replica)
  WAL archiving to S3-compatible storage (MinIO)

Backup script:
  #!/bin/bash
  # Daily full backup at 3 AM
  pg_dump -Fc -Z 9 -f /backup/lumina_$(date +%Y%m%d).dump lumina
  
  # Continuous WAL archiving
  archive_command = 'cp %p /wal_archive/%f'
  
  # Point-in-time recovery
  pg_restore -Fc -d lumina /backup/lumina_20260101.dump
  # + replay WAL to desired timestamp
```

### 5b. Redis

```
Phase 1 (MVP):
  Single instance (1 CPU, 2GB RAM)
  RDB snapshots every 15 minutes
  No AOF (acceptable data loss)
  No persistence for rate limits (re-filled on restart)

Phase 2:
  Redis Sentinel (3 sentinel nodes, 1 master + 2 replicas)
  AOF every 1 second (appendfsync everysec)
  RDB + AOF for durability
  Auto-failover on master loss

Redis conf:
  # Phase 1 (MVP)
  save 900 1         # RDB after 1 change in 15 min
  save 300 10        # RDB after 10 changes in 5 min
  save 60 10000      # RDB after 10000 changes in 1 min
  
  maxmemory 2gb
  maxmemory-policy allkeys-lru
  appendonly no
  
  # Phase 2
  appendonly yes
  appendfsync everysec
  save ""           # disable RDB (AOF only)
  auto-aof-rewrite-percentage 100
  auto-aof-rewrite-min-size 64mb
```

### 5c. MinIO

```
Phase 1 (MVP):
  Single MinIO instance (standalone mode)
  Local storage on Docker volume
  No replication
  Backup: rsync to external storage

Phase 2:
  MinIO in distributed mode (4 nodes, 16 drives)
  Erasure coding: 8+4 (tolerate 4 drive failures)
  Cross-region replication (active-passive)
  MinIO Console for management

Self-hosted vs managed:
  ┌────────────┬────────────────┬──────────────────┐
  │            │ Self-hosted    │ Managed (AWS S3) │
  ├────────────┼────────────────┼──────────────────┤
  │ Cost       │ Низкая         │ Средняя          │
  │ Complexity │ Средняя        │ Низкая           │
  │ Latency    │ Низкая (LAN)   │ Средняя (WAN)    │
  │ S3 API     │ ✅ (совместим) │ ✅              │
  │ E2EE       │ ✅              │ ✅ (SSE-C/SSE-S3)│
  └────────────┴────────────────┴──────────────────┘

  Решение (Phase 1): Self-hosted MinIO (Docker)
  Решение (Phase 2): Managed S3 (Backblaze B2) для compliance + MinIO for cache
```

### 5d. Disaster recovery

```
DR Plan:

RPO (Recovery Point Objective):
  - Messages: RPO = 0 (E2EE, server doesn't have plaintext, 
    client has all messages in SQLite)
  - Keys: RPO = 0 (public keys can be re-uploaded)
  - Accounts: RPO = 1 hour (daily pg_dump)
  - Media: RPO = 24 hours (daily backup to cold storage)

RTO (Recovery Time Objective):
  - PostgreSQL: 30 minutes (Phase 1) / 5 min (Phase 2, Patroni)
  - Redis: 15 minutes (restore from RDB) / 1 min (Phase 2, Sentinel)
  - MinIO: 1 hour (re-download from backup) / 5 min (Phase 2, erasure)
  - Full system: 2 hours (Phase 1) / 30 min (Phase 2)

Backup encryption:
  - PostgreSQL dump: AES-256 (gpg symmetric encryption)
  - WAL archive: AES-256 (gpg symmetric encryption)
  - Key management: separate from app (Vault / 1Password / paper backup)
  
Testing:
  - Monthly restore test in staging environment
  - Quarterly full DR drill
  - Automated backup validation (checksum verification)
```

---

## 6. МАСШТАБИРОВАНИЕ И ПРОИЗВОДИТЕЛЬНОСТЬ

### 6a. PostgreSQL

```
Connection pooling:
  ┌────────────┬──────────────────┬──────────────────┐
  │            │ PgBouncer        │ deadpool (app)   │
  ├────────────┼──────────────────┼──────────────────┤
  │ Деградация │ Нет (отдельный) │ Да (если app)    │
  │ Latency    │ +0.3ms (network) │ 0 (in-process)   │
  │ Config     │ Внешняя          │ Rust code         │
  │ SSL/TLS    │ ✅               │ ✅                │
  │ Prepared   │ ⚠️ (transaction)│ ✅                │
  │ stmts      │                  │                   │
  └────────────┴──────────────────┴──────────────────┘

  Решение: deadpool (in-process) для Phase 1.
  Причина:
    - Меньше движущихся частей (один процесс)
    - Нет дополнительных network hops
    - deadpool-postgres: tokio-native, async
    - При масштабировании (Phase 2): PgBouncer

Query optimization (hot paths):
  -- Path 1: Fetch pending messages for device (most frequent)
  -- Index: (device_id, status, id) WHERE status = 'pending'
  -- Used by: SyncService on every client poll
  SELECT id, message_id, encrypted_blob, priority, lamport_clock
  FROM lumina.message_queue
  WHERE device_id = $1 AND id > $2 AND status = 'pending'
  ORDER BY id ASC LIMIT 100;

  -- Path 2: Insert message to all devices
  -- Used by: MessageRouter on every send
  INSERT INTO lumina.message_queue (device_id, ...) 
  SELECT d.id, $1, $2, ...
  FROM lumina.devices d WHERE d.user_id = $3 AND revoked_at IS NULL;

  -- Path 3: Fetch key bundle for X3DH
  -- Used by: KeyExchange on every new conversation
  SELECT ik.public_key, spk.public_key, spk.signature, 
         otpk.public_key, otpk.key_id
  FROM lumina.identity_keys ik
  JOIN lumina.signed_pre_keys spk ON spk.user_id = ik.user_id AND spk.status = 'current'
  LEFT JOIN lumina.one_time_pre_keys otpk 
      ON otpk.user_id = ik.user_id AND NOT otpk.is_used
  WHERE ik.user_id = $1;

Partitioning triggers:
  - message_queue: partition when > 100GB or > 100M rows
  - one_time_pre_keys: partition from start (HASH, 4 partitions)
  - audit_log: monthly partitions (by timestamp)
  - federation_messages: partition when > 10GB

  pg_partman extension for automated partition management
```

### 6b. Redis

```
Memory budget (Phase 1, 2GB maxmemory):
  - Sessions: 500MB (~500K sessions, 1KB each)
  - Rate limits: 500MB (~500K users, 1KB each)
  - Federation CB: 50MB (~5000 servers)
  - Push queues: 500MB (temporary)
  - Sync cursors: 100MB
  - Free: 350MB (for burst)

Eviction policy: allkeys-lru
  - Old sessions evicted first (re-issue from PASETO)
  - Rate limits evicted -> conservative limits on next request
  - Push queues: protect with volatile-lru (don't evict unprocessed pushes)

Large keys NOT in Redis:
  - Skipped message keys (BTreeMap on client, SQLite)
  - OTPK pool (PostgreSQL)
  - Full message blobs (PostgreSQL queue)
  - Media files (MinIO)
```

### 6c. MinIO

```
Chunk size: 5MB (recommended for multipart upload)
  - Files < 5MB: single PUT
  - Files 5MB-50MB: multipart, 5MB chunks
  - Files > 50MB: multipart, 10MB chunks

Streaming through server:
  - Server acts as proxy (Client -> Server -> MinIO)
  - Use streaming body (not buffered in RAM)
  - Axum: StreamingBody + tokio::io::copy

Compression:
  - Do NOT compress media (already encrypted)
  - Do NOT compress before encryption (waste of CPU)
  - Compression AFTER encryption is meaningless
  - Text content is small (<1KB, padding dominates)

Monitoring:
  - Prometheus metrics: /minio/v2/metrics/cluster
  - Grafana dashboard: bucket sizes, request rates, errors
  - Alerts: disk space < 20%, 5xx errors > 1%
```

### 6d. Monitoring

```sql
-- PostgreSQL monitoring queries
-- Slow queries (>100ms)
SELECT query, calls, total_exec_time, mean_exec_time
FROM pg_stat_statements
WHERE mean_exec_time > 100
ORDER BY total_exec_time DESC
LIMIT 20;

-- Table sizes
SELECT relname, pg_size_pretty(pg_total_relation_size(relid))
FROM pg_catalog.pg_statio_user_tables
ORDER BY pg_total_relation_size(relid) DESC;

-- Index usage
SELECT schemaname, tablename, indexname, idx_scan, idx_tup_read
FROM pg_stat_user_indexes
WHERE idx_scan = 0;  -- unused indexes
```

---

## 7. GDPR И КОМПЛАЙНС

### 7a. Data classification

```
┌──────────────────┬────────────────┬──────────────────┐
│ Data type        │ Classification │ Server access    │
├──────────────────┼────────────────┼──────────────────┤
│ Username         │ Personal       │ Plaintext        │
│ Domain           │ Personal       │ Plaintext        │
│ Display name     │ Personal       │ Plaintext        │
│ Email (Phase 2)  │ Sensitive      │ Hashed           │
│ Device name      │ Personal       │ Plaintext        │
│ IP address       │ Technical      │ Hashed + salt    │
│ Push token       │ Technical      │ Encrypted        │
│ Public keys (IK) │ Cryptographic  │ Plaintext        │
│ Public keys (SPK)│ Cryptographic  │ Plaintext        │
│ Message content  │ Content        │ E2EE (invisible) │
│ Media content    │ Content        │ E2EE + SSE-S3    │
│ Metadata (timing)│ Technical      │ Rounded (1h)     │
│ Audit logs       │ Technical      │ Hashed user refs │
└──────────────────┴────────────────┴──────────────────┘
```

### 7b. Right to erasure

```
Immediate deletion:
  DELETE FROM lumina.users WHERE id = $1;
  -> Triggers CASCADE:
    -> lumina.devices: все устройства удалены
    -> lumina.identity_keys: IK удалён
    -> lumina.signed_pre_keys: SPK удалены
    -> lumina.one_time_pre_keys: OTPK удалены
    -> lumina.user_contacts: контакты удалены
    -> lumina.media_metadata: метаданные удалены

  Non-CASCADE (manual):
    -> lumina.message_queue: sender_id = NULL (keep for delivery)
    -> lumina.message_acks: keep (dedup)
    -> lumina.audit_log: user_id_hash stays (нельзя удалить анонимный хеш)

  Media:
    -> MinIO: delete objects for user's media
    -> Mark: media_metadata.anonymized_at = NOW()

  Federation:
    -> federation_messages: keep (belongs to conversation)
    -> federation_servers: keep (shared resource)

Soft delete (рекомендовано):
  UPDATE lumina.users SET 
    deleted_at = NOW(),
    username = 'deleted_' || SUBSTRING(encode(sha256(id::text::bytea), 'hex'), 1, 8),
    public_key = NULL
  WHERE id = $1;
  
  Преимущество: можно восстановить (если пользователь передумал)
  Ограничение: хранить данные 30 дней, затем hard delete
```

### 7c. Data portability

```
Export format (JSON):
  {
    "exported_at": "2026-01-01T00:00:00Z",
    "user": {
      "username": "@alice:lumina.io",
      "created_at": "2025-06-01T00:00:00Z"
    },
    "contacts": [
      { "user_id": "@bob:lumina.io", "added_at": "2025-06-15T00:00:00Z" }
    ],
    "conversations": [
      {
        "conversation_id": "a1b2c3...",
        "with": "@bob:lumina.io",
        "message_count": 150,
        "last_message": "2025-12-31T23:00:00Z"
        // NO message content (E2EE — cannot export plaintext)
        // User can decrypt locally with own keys
      }
    ],
    "keys": {
      "identity_key_public": "base64...",
      "fingerprint": "sha256..."
    }
  }
```

### 7d. Retention policies

```
┌──────────────────┬────────────┬─────────────┬──────────┐
│ Data             │ Duration   │ Auto-delete │ Archive  │
├──────────────────┼────────────┼─────────────┼──────────┤
│ Users            │ Forever    │ Never       │ No       │
│ (until deleted)  │            │             │          │
├──────────────────┼────────────┼─────────────┼──────────┤
│ Devices          │ Forever    │ 90d inactive│ No       │
│                  │            │ -> soft rev │          │
├──────────────────┼────────────┼─────────────┼──────────┤
│ Message queue    │ 30 days    │ After ack + │ Phase 2  │
│                  │            │ 30d         │          │
├──────────────────┼────────────┼─────────────┼──────────┤
│ OTPK (used)      │ 7 days     │ After use + │ No       │
│                  │            │ 7d          │          │
├──────────────────┼────────────┼─────────────┼──────────┤
│ OTPK (unused)    │ 30 days    │ After 30d   │ No       │
├──────────────────┼────────────┼─────────────┼──────────┤
│ SPK (expired)    │ 30 days    │ After exp + │ No       │
│                  │            │ 30d         │          │
├──────────────────┼────────────┼─────────────┼──────────┤
│ Audit log        │ 90 days    │ 90 days     │ Phase 3  │
├──────────────────┼────────────┼─────────────┼──────────┤
│ Rate limit       │ 24 hours   │ After 24h   │ No       │
│ buckets          │            │             │          │
├──────────────────┼────────────┼─────────────┼──────────┤
│ Session tokens   │ Token TTL  │ On expiry   │ No       │
│ (Redis)          │ (24h)      │             │          │
├──────────────────┼────────────┼─────────────┼──────────┤
│ Federation msgs  │ 7 days     │ After deliv │ No       │
│                  │            │ + 7d        │          │
├──────────────────┼────────────┼─────────────┼──────────┤
│ Media (MinIO)    │ Forever    │ On user del │ Cold     │
│                  │            │             │ Phase 3  │
└──────────────────┴────────────┴─────────────┴──────────┘
```

---

## DOCKER COMPOSE ДОПОЛНЕНИЯ

```yaml
# docker-compose.storage.yml
version: "3.9"
services:
  postgres:
    image: postgres:16-alpine
    volumes:
      - pgdata:/var/lib/postgresql/data
      - pgbackup:/backup
      - pgwal:/wal_archive
    environment:
      POSTGRES_DB: lumina
      POSTGRES_USER: lumina
      POSTGRES_PASSWORD: dev_password_only
      POSTGRES_INITDB_ARGS: "--data-checksums"
    ports:
      - "5432:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U lumina"]
      interval: 10s
      timeout: 5s
      retries: 5
    deploy:
      resources:
        limits:
          memory: 4G

  pgbouncer:
    image: edoburu/pgbouncer:latest
    environment:
      DATABASE_URL: postgres://lumina:dev_password_only@postgres:5432/lumina
      POOL_MODE: transaction
      MAX_CLIENT_CONN: 200
      DEFAULT_POOL_SIZE: 20
    ports:
      - "5432:5432"
    depends_on:
      postgres:
        condition: service_healthy

  redis:
    image: redis:7-alpine
    command: >
      redis-server --save 900 1 --save 300 10 
      --maxmemory 2gb --maxmemory-policy allkeys-lru
    volumes:
      - redisdata:/data
    ports:
      - "6379:6379"
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 10s
      timeout: 3s
      retries: 5

  minio:
    image: minio/minio
    command: server /data --console-address ":9001"
    volumes:
      - miniodata:/data
    environment:
      MINIO_ROOT_USER: lumina
      MINIO_ROOT_PASSWORD: dev_password_only
      MINIO_BROWSER: off
    ports:
      - "9000:9000"
      - "9001:9001"
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:9000/minio/health/live"]
      interval: 30s
      timeout: 10s
      retries: 3

  # Backup service (Phase 2)
  pgbackup:
    image: prodrigestivill/postgres-backup-local:16-alpine
    environment:
      POSTGRES_HOST: postgres
      POSTGRES_DB: lumina
      POSTGRES_USER: lumina
      POSTGRES_PASSWORD: dev_password_only
      BACKUP_DIR: /backup
      BACKUP_SUFFIX: .sql.gz
      SCHEDULE: "@daily"
      BACKUP_KEEP_DAYS: 30
      BACKUP_KEEP_WEEKS: 4
      BACKUP_KEEP_MONTHS: 6
    volumes:
      - pgbackup:/backup
    depends_on:
      postgres:
        condition: service_healthy

volumes:
  pgdata:
  pgbackup:
  pgwal:
  redisdata:
  miniodata:
```

---

## ER-ДИАГРАММА (связи между таблицами)

```
┌─────────────┐       ┌──────────────┐       ┌──────────────────┐
│    users    │1───*  │   devices    │1───*  │  message_queue   │
│─────────────│       │──────────────│       │──────────────────│
│ id (PK)     │       │ id (PK)      │       │ device_id (FK)   │
│ username    │       │ user_id (FK) │       │ message_id       │
│ domain      │       │ device_ik    │       │ encrypted_blob   │
│ public_key  │       │ push_token   │       │ status           │
│ seed_hash   │       │ revoked_at   │       │ created_at       │
│ deleted_at  │       └──────────────┘       │ expires_at       │
└─────────────┘                              └──────────────────┘
       │
       │1
       │
       ├───────────────────────────────────────────────────┐
       │                                                   │
┌──────┴──────────┐       ┌──────────────────┐       ┌────┴──────────────┐
│  identity_keys  │       │ signed_pre_keys  │       │ one_time_pre_keys │
│─────────────────│       │──────────────────│       │───────────────────│
│ user_id (PK,FK) │       │ user_id (PK,FK)  │       │ user_id (PK,FK)   │
│ public_key      │       │ key_id (PK)      │       │ key_id (PK)       │
│ revoked_at      │       │ public_key       │       │ public_key        │
└─────────────────┘       │ expires_at       │       │ is_used           │
                          │ status           │       │ used_at           │
                          └──────────────────┘       │ used_by           │
                              │                      └───────────────────┘
                              │
                        ┌─────┴─────────────┐
                        │  federation_msgs  │
                        │───────────────────│
                        │ message_id (PK)   │
                        │ from_domain       │
                        │ to_domain         │
                        │ status            │
                        │ retry_count       │
                        │ next_retry_at     │
                        └───────────────────┘

        ┌─────────────────────┐
        │   federation_servers │
        │─────────────────────│
        │ domain (PK)         │
        │ public_key          │
        │ trust_status        │
        │ last_seen           │
        └─────────────────────┘

Внешние:
  - PostgreSQL: таблицы выше + redis (in-memory) + minio (s3)
  - SQLite (клиент): conversations, messages, sessions, keys
    (независимые БД, нет FK связей с сервером)
```

---

## OPEN QUESTIONS (для Prompt #5: Клиентские приложения)

1. **Client SQLite schema stability:** Как управлять миграциями схемы
   на клиенте (версионирование, rollback)? Достаточно ли PRAGMA user_version?

2. **Media cache:** Как долго хранить расшифрованные медиа-файлы
   на клиенте? LRU cache? Размер кэша (500MB? 2GB?)?

3. **Conversation creation flow:** Где и когда создаётся conversation_id?
   На клиенте (при первом сообщении)? На сервере (при invite)?
   Как conversation_id распределяется между устройствами?

4. **Contact discovery:** Как найти пользователя по username?
   Серверный поиск (GET /users/search?q=alice)?
   Только точный @user:domain?

5. **Multi-device message sync:** При отправке с телефона, как Desktop
   получает сообщение? Через свой device queue (как peer)?
   Или через shared conversation queue?

6. **Push notification reliability:** Как гарантировать доставку push
   при переполнении брокера? Push retry queue?

7. **Backup frequency:** Автоматический backup раз в день?
   Только manual (по запросу)? Оптимальный balance UX/security?

8. **Offline message limit:** Сколько сообщений можно отправить офлайн?
   Ограничение по количеству (100?) или по времени (24h)?

9. **GDPR export performance:** Как экспортировать данные пользователя
   (conversations, devices, keys) без блокировки других запросов?

10. **Client-side full-text search:** Аналоги Signal — зашифрованный
    FTS5 индекс? Или search только на сервере (невозможно для E2EE)?
    Client-side FTS5 through SQLite?
