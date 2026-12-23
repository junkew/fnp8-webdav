-- Multi-pod WOPI editing sessions (prevents lost FileNet check-ins/promotions on pod switch or restart)
CREATE TABLE IF NOT EXISTS ecm_wopi_sessions (
    node_path TEXT PRIMARY KEY,
    wopi_lock_id VARCHAR(255) NOT NULL,
    reservation_dirty BOOLEAN NOT NULL DEFAULT FALSE,
    any_minor_committed BOOLEAN NOT NULL DEFAULT FALSE,
    last_checkpoint_at TIMESTAMPTZ,
    save_count INT NOT NULL DEFAULT 0,
    contributors_json TEXT NOT NULL DEFAULT '[]',
    updated_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ecm_wopi_sessions_expires ON ecm_wopi_sessions (expires_at);

-- Multi-pod short-lived smart-folder path aliases for Windows Explorer
CREATE TABLE IF NOT EXISTS ecm_path_aliases (
    alias_path TEXT PRIMARY KEY,
    canonical_path TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ecm_path_aliases_expires ON ecm_path_aliases (expires_at);

-- Ensure legacy databases migrated from custom runner receive PKCE/nonce columns and infinity-lock index
ALTER TABLE ecm_oidc_states ADD COLUMN IF NOT EXISTS code_verifier VARCHAR(256);
ALTER TABLE ecm_oidc_states ADD COLUMN IF NOT EXISTS nonce VARCHAR(256);
ALTER TABLE ecm_oidc_states ADD COLUMN IF NOT EXISTS binding_hash VARCHAR(128);
CREATE INDEX IF NOT EXISTS idx_ecm_locks_infinity ON ecm_webdav_locks (node_path) WHERE LOWER(lock_depth) = 'infinity';
CREATE INDEX IF NOT EXISTS idx_ecm_fav_user_created ON ecm_user_favorites (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ecm_sub_user_created ON ecm_user_subscriptions (user_id, created_at DESC);
