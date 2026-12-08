-- One-time recovery codes for accounts with TOTP. Only the SHA-256 of
-- each code is stored (codes carry 50 random bits, so a plain digest is
-- enough). Codes belong to the TOTP enrollment: turning TOTP off deletes
-- them.
CREATE TABLE account_recovery_codes (
    account_id  UUID NOT NULL REFERENCES account_totp (account_id) ON DELETE CASCADE,
    code_sha256 BYTEA NOT NULL CHECK (length(code_sha256) = 32),
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, code_sha256)
);
