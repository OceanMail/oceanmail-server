-- Account-home grant set (ADR-015 owner answer 4). Which Stations receive an
-- account's inbound mail. Provisional verification rule: oceanmail-server #11
-- option A (a Station's join notice is pending until the holder confirms).
CREATE TABLE account_station_grants (
    account_id    UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    station_id    UUID NOT NULL REFERENCES stations (id),
    status        TEXT NOT NULL CHECK (status IN ('pending', 'active', 'departed')),
    claimed_at    TIMESTAMPTZ,
    confirmed_at  TIMESTAMPTZ,
    departed_at   TIMESTAMPTZ,
    -- Time of the latest Station event applied; older events are ignored.
    last_event_at TIMESTAMPTZ NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, station_id)
);
CREATE INDEX account_station_grants_station ON account_station_grants (station_id);

-- Idempotency for Station notices sent over unreliable links.
CREATE TABLE station_grant_events (
    event_id    UUID PRIMARY KEY,
    station_id  UUID NOT NULL REFERENCES stations (id),
    account_id  UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('joined', 'departed')),
    occurred_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    result      TEXT NOT NULL
);
