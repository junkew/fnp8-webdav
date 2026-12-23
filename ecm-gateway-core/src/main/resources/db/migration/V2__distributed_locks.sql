CREATE TABLE IF NOT EXISTS ecm_webdav_locks (
    lock_token VARCHAR(255) PRIMARY KEY,
    node_path TEXT NOT NULL,
    lock_scope VARCHAR(32) NOT NULL,
    lock_type VARCHAR(32) NOT NULL,
    lock_depth VARCHAR(32) NOT NULL,
    lock_owner VARCHAR(512) NOT NULL,
    timeout_seconds BIGINT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_by VARCHAR(255) NOT NULL,
    modified BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_ecm_locks_path ON ecm_webdav_locks (node_path);
CREATE INDEX IF NOT EXISTS idx_ecm_locks_expires ON ecm_webdav_locks (expires_at);
CREATE INDEX IF NOT EXISTS idx_ecm_locks_infinity ON ecm_webdav_locks (node_path) WHERE LOWER(lock_depth) = 'infinity';
