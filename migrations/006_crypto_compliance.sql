-- Lumina CRYPTO.md compliance — Phase 1 server-side gaps
-- §2a: Revocation certificate storage
-- §2c: Device IK chain (device_ik signed by account_ik)
-- §2c: Device revoked push notification tracking
-- §6b: No delivery receipts (delivery_events already removed)

-- ─── §2a: Revocation certificates ──────────────────────
-- Stores proof of key ownership transfer
CREATE TABLE IF NOT EXISTS revocation_certificates (
    id              BIGSERIAL PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    old_public_key  BYTEA NOT NULL,
    new_public_key  BYTEA NOT NULL,
    certificate     BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_revocation_certs_user ON revocation_certificates (user_id);

-- ─── §2c: Device IK chain ──────────────────────────────
-- Each device has its own Ed25519 IK, signed by the account IK
ALTER TABLE devices ADD COLUMN IF NOT EXISTS device_ik BYTEA;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS device_ik_signature BYTEA;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS app_version TEXT;

-- ─── §2c: Revoked device push tracking ─────────────────
ALTER TABLE devices ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS revocation_notified BOOLEAN NOT NULL DEFAULT false;

-- ─── §6b: Round last_seen_at is handled by application code
-- (no schema change needed)

-- ─── §2d: Key use tracking for auto-revoke ─────────────
ALTER TABLE devices ADD COLUMN IF NOT EXISTS last_key_upload_at TIMESTAMPTZ;
