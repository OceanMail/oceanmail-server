-- Key records v2 (server #163, ADR-022 decision 4): a Station submits its
-- Ed25519 signing key with its sealing key, and `keys sign` publishes it in a
-- v2 record. Without a signing key, submissions and records stay v1.

ALTER TABLE station_key_submissions
    ADD COLUMN signing_alg TEXT CHECK (signing_alg IN ('ed25519')),
    ADD COLUMN signing_key BYTEA CHECK (length(signing_key) = 32),
    ADD CHECK ((signing_alg IS NULL) = (signing_key IS NULL));

ALTER TABLE station_key_records
    ADD COLUMN v INTEGER NOT NULL DEFAULT 1 CHECK (v IN (1, 2)),
    ADD COLUMN signing_key BYTEA CHECK (length(signing_key) = 32),
    ADD COLUMN signing_key_id TEXT,
    ADD CHECK ((signing_key IS NULL) = (signing_key_id IS NULL)),
    -- A v2 key record has a signing key; a v1 record or a revocation has none.
    ADD CHECK ((signing_key IS NOT NULL) = (v = 2 AND kind = 'key'));

COMMENT ON COLUMN station_key_records.v IS
    'Record version: 1 (sealing key only) or 2 (also the Station signing key). Revocations are v1.';
