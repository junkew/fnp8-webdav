CREATE TABLE IF NOT EXISTS ecm_oidc_sessions (
    session_id VARCHAR(128) PRIMARY KEY,
    user_id VARCHAR(255) NOT NULL,
    display_name VARCHAR(512) NOT NULL,
    auth_type VARCHAR(64) NOT NULL,
    roles_json TEXT NOT NULL,
    groups_json TEXT NOT NULL,
    access_token TEXT NOT NULL,
    id_token TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    raw_claims_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ecm_oidc_sess_exp ON ecm_oidc_sessions (expires_at);

CREATE TABLE IF NOT EXISTS ecm_oidc_states (
    state_token VARCHAR(128) PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL,
    code_verifier VARCHAR(256),
    nonce VARCHAR(256),
    binding_hash VARCHAR(128)
);

CREATE INDEX IF NOT EXISTS idx_ecm_oidc_state_exp ON ecm_oidc_states (expires_at);
