-- Multi-pod OpenShift Phantom Token store for short-lived, revocable opaque WebDAV tokens
-- (compatible with Windows 11 Explorer & net use password length limits; stores SHA-256 hash only).
CREATE TABLE IF NOT EXISTS ecm_webdav_tokens (
    token_hash    CHAR(64) PRIMARY KEY,
    session_id    VARCHAR(128),
    user_id       VARCHAR(255) NOT NULL,
    display_name  VARCHAR(255) NOT NULL,
    roles_json    TEXT NOT NULL DEFAULT '[]',
    groups_json   TEXT NOT NULL DEFAULT '[]',
    access_token  TEXT,
    expires_at    TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ecm_webdav_tokens_user ON ecm_webdav_tokens (user_id);
CREATE INDEX IF NOT EXISTS idx_ecm_webdav_tokens_session ON ecm_webdav_tokens (session_id);
CREATE INDEX IF NOT EXISTS idx_ecm_webdav_tokens_expires ON ecm_webdav_tokens (expires_at);
