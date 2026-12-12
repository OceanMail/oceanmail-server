-- Station key directory (ADR-016 §2, oceanmail-server #21). Built on ADR-027,
-- which is PROPOSED: the Wharf serves the directory, and the directory signing
-- key is a Server key on disk, lab only (Q25).

-- A Station's sealing public key waiting for an operator to sign it. At most
-- one per Station: a newer submission replaces the older one.
CREATE TABLE station_key_submissions (
    station_id   UUID PRIMARY KEY REFERENCES stations (id),
    alg          TEXT NOT NULL CHECK (alg IN ('x25519')),
    public_key   BYTEA NOT NULL CHECK (length(public_key) = 32),
    submitted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Signed records, append-only by convention. Per Station the record with the
-- highest serial is current; a 'revocation' record withdraws every lower one.
CREATE TABLE station_key_records (
    station_id       UUID NOT NULL REFERENCES stations (id),
    serial           BIGINT NOT NULL CHECK (serial > 0),
    kind             TEXT NOT NULL CHECK (kind IN ('key', 'revocation')),
    sealing_alg      TEXT CHECK (sealing_alg IN ('x25519')),
    sealing_key      BYTEA CHECK (length(sealing_key) = 32),
    key_id           TEXT,
    not_after        TIMESTAMPTZ,
    -- The exact signed bytes (UTF-8 JSON) and the Ed25519 signature over them.
    record           BYTEA NOT NULL,
    signature        BYTEA NOT NULL CHECK (length(signature) = 64),
    directory_key_id TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (station_id, serial),
    CHECK ((kind = 'key') = (sealing_key IS NOT NULL AND sealing_alg IS NOT NULL
                             AND key_id IS NOT NULL AND not_after IS NOT NULL))
);
