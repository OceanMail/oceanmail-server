-- Structured Station telemetry (provisional; the contract is outstanding
-- work in workstreams/server.md). Stations number events 1, 2, 3, ... and
-- keep them until the Server acknowledges them (backend decomposition,
-- "Telemetry/logging boundary"). Retention is not decided.
CREATE TABLE station_telemetry (
    station_id  UUID NOT NULL REFERENCES stations (id),
    seq         BIGINT NOT NULL CHECK (seq > 0),
    occurred_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind        TEXT NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_.]{0,63}$'),
    data        JSONB NOT NULL,
    PRIMARY KEY (station_id, seq)
);
CREATE INDEX station_telemetry_kind_time ON station_telemetry (kind, occurred_at);

-- Highest seq such that every event 1..=acked_through has been stored.
CREATE TABLE station_telemetry_cursor (
    station_id    UUID PRIMARY KEY REFERENCES stations (id),
    acked_through BIGINT NOT NULL DEFAULT 0
);

ALTER TABLE stations ADD COLUMN last_seen_at TIMESTAMPTZ;
