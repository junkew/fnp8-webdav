-- Multi-pod OpenShift resumable Microsoft Graph upload sessions (no sticky sessions or shared PVC required).
CREATE TABLE IF NOT EXISTS ecm_upload_sessions (
    session_id            VARCHAR(64) PRIMARY KEY,
    drive_id              VARCHAR(128) NOT NULL,
    target_path           TEXT NOT NULL,
    owner_user            VARCHAR(255) NOT NULL,
    content_type          VARCHAR(255),
    conflict_behavior     VARCHAR(32) NOT NULL DEFAULT 'replace',
    expected_total_length BIGINT NOT NULL DEFAULT -1,
    bytes_written         BIGINT NOT NULL DEFAULT 0,
    expires_at            TIMESTAMPTZ NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ecm_upload_session_chunks (
    session_id  VARCHAR(64) NOT NULL REFERENCES ecm_upload_sessions(session_id) ON DELETE CASCADE,
    range_start BIGINT NOT NULL,
    range_end   BIGINT NOT NULL,
    chunk_data  BYTEA NOT NULL,
    PRIMARY KEY (session_id, range_start)
);

CREATE INDEX IF NOT EXISTS idx_ecm_upload_sessions_expires ON ecm_upload_sessions (expires_at);
