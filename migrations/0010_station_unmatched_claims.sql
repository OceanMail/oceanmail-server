-- Join/departure state for notices whose name matches no enabled account.
-- It follows the same rules as account_station_grants (pending, departed,
-- stale ordering, expiry, the per-Station cap) so a Station gets the same
-- answers whether or not a name is an account. Keyed by the subject hash
-- from migration 0009; the name itself is not stored.
CREATE TABLE station_unmatched_claims (
    station_id     UUID NOT NULL REFERENCES stations (id),
    subject_sha256 BYTEA NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('pending', 'departed')),
    claimed_at     TIMESTAMPTZ NOT NULL,
    last_event_at  TIMESTAMPTZ NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (station_id, subject_sha256)
);
CREATE INDEX station_unmatched_claims_pending
    ON station_unmatched_claims (station_id, claimed_at) WHERE status = 'pending';
