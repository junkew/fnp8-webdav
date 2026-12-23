CREATE TABLE IF NOT EXISTS ecm_roles (
    role_id VARCHAR(128) PRIMARY KEY,
    payload_json TEXT NOT NULL,
    sort_order INT NOT NULL DEFAULT 100,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS ecm_node_acls (
    node_path TEXT PRIMARY KEY,
    inherit_from_parent BOOLEAN NOT NULL DEFAULT TRUE,
    payload_json TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    updated_by VARCHAR(255) NOT NULL
);

CREATE TABLE IF NOT EXISTS ecm_user_favorites (
    user_id VARCHAR(255) NOT NULL,
    node_path TEXT NOT NULL,
    node_id VARCHAR(255) NOT NULL,
    label VARCHAR(512) NOT NULL,
    is_collection BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, node_path)
);

CREATE INDEX IF NOT EXISTS idx_ecm_fav_user_created ON ecm_user_favorites (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ecm_user_subscriptions (
    user_id VARCHAR(255) NOT NULL,
    node_path TEXT NOT NULL,
    node_id VARCHAR(255) NOT NULL,
    event_types_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, node_path)
);

CREATE INDEX IF NOT EXISTS idx_ecm_sub_user_created ON ecm_user_subscriptions (user_id, created_at DESC);
