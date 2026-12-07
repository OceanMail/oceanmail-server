-- TOTP second factor (RFC 6238). The shared secret must be readable to
-- verify codes; it is stored as-is here (lab), like other lab secrets.
-- Production protection of this column is part of the storage/key gate.
CREATE TABLE account_totp (
    account_id     UUID PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    secret         BYTEA NOT NULL CHECK (length(secret) = 20),
    confirmed_at   TIMESTAMPTZ,
    -- Highest time step accepted, so a code cannot be replayed.
    last_used_step BIGINT NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
