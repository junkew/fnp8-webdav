-- Persist OIDC refresh tokens and separate access_token expiry from overall session expiry
-- so short-lived IdP access tokens (e.g. Keycloak master realm 60s default) refresh transparently
-- across all pods without prematurely logging users out.
ALTER TABLE ecm_oidc_sessions
    ADD COLUMN IF NOT EXISTS refresh_token TEXT,
    ADD COLUMN IF NOT EXISTS access_token_expires_at TIMESTAMPTZ;

UPDATE ecm_oidc_sessions
SET access_token_expires_at = expires_at
WHERE access_token_expires_at IS NULL;
