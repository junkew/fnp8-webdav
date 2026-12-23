CREATE TABLE IF NOT EXISTS ecm_node_metadata (
    node_path TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS ecm_department_scopes (
    scope_id VARCHAR(128) PRIMARY KEY,
    root_path TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ecm_scopes_root ON ecm_department_scopes (root_path);

CREATE TABLE IF NOT EXISTS ecm_acl_audit_log (
    audit_id VARCHAR(64) PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL,
    actor VARCHAR(256) NOT NULL,
    action VARCHAR(64) NOT NULL,
    node_path TEXT NOT NULL,
    scope_id VARCHAR(128),
    reason TEXT,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ecm_acl_audit_created ON ecm_acl_audit_log (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ecm_acl_audit_path ON ecm_acl_audit_log (node_path);
CREATE INDEX IF NOT EXISTS idx_ecm_acl_audit_actor ON ecm_acl_audit_log (actor);

CREATE TABLE IF NOT EXISTS ecm_temp_staging (
    node_path TEXT PRIMARY KEY,
    owner_user VARCHAR(256) NOT NULL,
    content_type VARCHAR(256) NOT NULL,
    content_bytes BYTEA NOT NULL,
    backup_of_path TEXT,
    etag VARCHAR(128) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ecm_temp_staging_expires ON ecm_temp_staging (expires_at);
