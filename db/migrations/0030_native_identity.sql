-- Native OIDC authorization. Unmapped users and ungranted tasks fail closed.
ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_role TEXT NOT NULL DEFAULT 'none'
    CONSTRAINT users_auth_role CHECK (auth_role IN ('none', 'viewer', 'operator', 'reviewer', 'admin'));
UPDATE users SET auth_role='admin', password_hash=(SELECT NULLIF(value, '') FROM settings WHERE key='auth.password_hash')
WHERE is_break_glass AND lower(username)='artex';

CREATE TABLE IF NOT EXISTS user_task_access (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    PRIMARY KEY(user_id, task_id)
);

-- Immutable actor IDs survive username changes and user disablement. No token,
-- password, authorization code or provider response belongs in this ledger.
CREATE TABLE IF NOT EXISTS identity_audit (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT REFERENCES users(id),
    action TEXT NOT NULL,
    resource TEXT NOT NULL DEFAULT '',
    break_glass BOOLEAN NOT NULL DEFAULT FALSE,
    client_ip TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Login transactions are short lived, single use, and browser bound. Only
-- digests of the state and browser secret are stored; PKCE stays server side.
CREATE TABLE IF NOT EXISTS oidc_login_requests (
    state_hash TEXT PRIMARY KEY,
    browser_hash TEXT NOT NULL,
    nonce TEXT NOT NULL,
    verifier TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
