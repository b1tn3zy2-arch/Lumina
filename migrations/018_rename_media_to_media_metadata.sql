-- STORAGE.md compliance: rename `media` → `media_metadata`
BEGIN;

ALTER TABLE IF EXISTS media RENAME TO media_metadata;

ALTER INDEX IF EXISTS idx_media_user RENAME TO idx_media_metadata_user;
ALTER INDEX IF EXISTS idx_media_media_id RENAME TO idx_media_metadata_media_id;

COMMENT ON TABLE media_metadata IS 'Media file metadata (STORAGE.md §4.1: media_metadata)';

COMMIT;
