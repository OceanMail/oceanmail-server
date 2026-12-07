-- Accounts domain (provisional, pending oceanmail-project #35/#7 and #47 D3).
-- One namespace for person and vessel accounts (ADR-011 section 3).
CREATE TABLE accounts (
    id          UUID PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9]([a-z0-9._-]{0,30}[a-z0-9])?$'),
    kind        TEXT NOT NULL CHECK (kind IN ('person', 'vessel')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    disabled_at TIMESTAMPTZ
);

-- Argon2id PHC strings only. Never a plaintext or reversible secret.
CREATE TABLE account_passwords (
    account_id  UUID PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    phc         TEXT NOT NULL CHECK (phc LIKE '$argon2id$%'),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Bearer sessions. Only the SHA-256 of the token is stored.
CREATE TABLE account_sessions (
    token_sha256 BYTEA PRIMARY KEY CHECK (length(token_sha256) = 32),
    account_id   UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX account_sessions_account ON account_sessions (account_id);

-- Failed logins for throttling; pruned by age.
CREATE TABLE account_login_failures (
    account_id UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    failed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX account_login_failures_account_time ON account_login_failures (account_id, failed_at);
