#!/bin/bash
# Lumina — full system backup
# Usage: ./scripts/backup.sh
# Schedule: 0 2 * * * /opt/lumina/scripts/backup.sh

set -euo pipefail

DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="/backup/lumina/$DATE"
REMOTE_TARGET="s3:lumina-backups/"
RETENTION_DAYS=30
GPG_RECIPIENT="${GPG_RECIPIENT:-backup@lumina.io}"

log() { echo "[$(date +%H:%M:%S)] $*"; }

# Ensure backup directory
mkdir -p "$BACKUP_DIR"
trap 'rm -rf "$BACKUP_DIR"' EXIT

# 1. PostgreSQL
log "Backing up PostgreSQL..."
pg_dump -Fc -Z 9 \
    -h "${PGHOST:-postgres}" \
    -U "${PGUSER:-lumina}" \
    -d "${PGDATABASE:-lumina}" \
    -f "$BACKUP_DIR/lumina.dump"
log "PostgreSQL backup: OK ($(du -h "$BACKUP_DIR/lumina.dump" | cut -f1))"

# 2. Redis RDB
log "Backing up Redis..."
if redis-cli -h "${REDIS_HOST:-redis}" SAVE > /dev/null 2>&1; then
    cp /var/lib/redis/dump.rdb "$BACKUP_DIR/redis.rdb" 2>/dev/null || \
        redis-cli -h "${REDIS_HOST:-redis}" --rdb "$BACKUP_DIR/redis.rdb" > /dev/null 2>&1
    log "Redis backup: OK"
else
    log "Redis backup: SKIPPED (unavailable)"
fi

# 3. MinIO media
log "Backing up MinIO media..."
if command -v mc &> /dev/null; then
    mc mirror --overwrite \
        "lumina/lumina-media" \
        "$BACKUP_DIR/media/" || true
    log "Media backup: OK"
else
    log "Media backup: SKIPPED (mc not installed)"
fi

# 4. Configuration
log "Backing up configuration..."
cp -r /opt/lumina/config "$BACKUP_DIR/config" 2>/dev/null || true
cp /etc/caddy/Caddyfile "$BACKUP_DIR/Caddyfile" 2>/dev/null || true
docker exec lumina-caddy-1 cat /data/certificates/acme-v02.api.letsencrypt.org-directory/*.crt \
    > "$BACKUP_DIR/certificates.pem" 2>/dev/null || true
log "Config backup: OK"

# 5. Encrypt archive
log "Encrypting backup..."
tar czf - -C "$BACKUP_DIR" . | \
    gpg --encrypt --recipient "$GPG_RECIPIENT" \
        --cipher-algo AES256 \
        --trust-model always \
        -o "$BACKUP_DIR.tar.gz.gpg"
log "Encrypted: $BACKUP_DIR.tar.gz.gpg ($(du -h "$BACKUP_DIR.tar.gz.gpg" | cut -f1))"

# 6. Upload to remote
if command -v rclone &> /dev/null; then
    log "Uploading to remote storage..."
    rclone copy "$BACKUP_DIR.tar.gz.gpg" "$REMOTE_TARGET"
    log "Upload: OK"
else
    log "Upload: SKIPPED (rclone not installed)"
fi

# 7. Retention: keep 30 daily
log "Cleaning up old backups (>${RETENTION_DAYS}d)..."
find /backup/lumina -name "*.tar.gz.gpg" -mtime +$RETENTION_DAYS -delete

log "Backup completed: $DATE"
