CREATE TABLE IF NOT EXISTS ecm_search_outbox (
    outbox_id BIGSERIAL PRIMARY KEY,
    operation VARCHAR(16) NOT NULL,
    doc_id VARCHAR(128),
    node_path VARCHAR(1024) NOT NULL,
    payload_json TEXT,
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ecm_search_outbox_due
    ON ecm_search_outbox (next_attempt_at ASC, outbox_id ASC);
CREATE INDEX IF NOT EXISTS idx_ecm_search_outbox_path
    ON ecm_search_outbox (node_path);
