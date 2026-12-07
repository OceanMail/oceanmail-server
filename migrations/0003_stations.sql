-- Station registry (provisional, oceanmail-project #35 option A / #47 D1-D2).
-- A Station is identified by its Grid name (call sign, ADR-011). Hardware may
-- change; the station row stays and its certificates rotate.

CREATE TABLE stations (
    id          UUID PRIMARY KEY,
    call_sign   TEXT NOT NULL UNIQUE CHECK (call_sign ~ '^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$'),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    disabled_at TIMESTAMPTZ
);

CREATE TABLE station_registrations (
    id                UUID PRIMARY KEY,
    call_sign         TEXT NOT NULL,
    csr_pem           TEXT NOT NULL,
    csr_sha256        BYTEA NOT NULL CHECK (length(csr_sha256) = 32),
    poll_token_sha256 BYTEA NOT NULL UNIQUE CHECK (length(poll_token_sha256) = 32),
    status            TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at        TIMESTAMPTZ,
    station_id        UUID REFERENCES stations (id),
    certificate_pem   TEXT
);
CREATE INDEX station_registrations_pending ON station_registrations (created_at) WHERE status = 'pending';

CREATE TABLE station_certificates (
    sha256          BYTEA PRIMARY KEY CHECK (length(sha256) = 32),
    station_id      UUID NOT NULL REFERENCES stations (id),
    registration_id UUID NOT NULL REFERENCES station_registrations (id),
    serial_hex      TEXT NOT NULL UNIQUE,
    not_before      TIMESTAMPTZ NOT NULL,
    not_after       TIMESTAMPTZ NOT NULL,
    issued_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at      TIMESTAMPTZ
);
CREATE INDEX station_certificates_station ON station_certificates (station_id);
