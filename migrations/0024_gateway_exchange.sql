-- The Wharf's side of the manifest exchange (gateway API 0.1, PROPOSED,
-- docs/GATEWAY_API.md sections 4 and 8, server #148). Lab only.
--
-- What the Wharf has to tell a Station waits in `gateway_log`, numbered per
-- Station, until the Station acknowledges it. The numbers come from the
-- Station's row in `gateway_stations`, which every writer locks: a number is
-- never seen before a lower one is committed.

CREATE TABLE gateway_stations (
    station_id UUID PRIMARY KEY REFERENCES stations (id) ON DELETE CASCADE,
    last_seq   BIGINT NOT NULL DEFAULT 0,
    -- Every entry up to this one is forgotten: acknowledged, or too old.
    floor_seq  BIGINT NOT NULL DEFAULT 0,
    CHECK (0 <= floor_seq AND floor_seq <= last_seq)
);

CREATE TABLE gateway_log (
    station_id    UUID NOT NULL REFERENCES gateway_stations (station_id) ON DELETE CASCADE,
    seq           BIGINT NOT NULL CHECK (seq > 0),
    account_id    UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('status')),
    -- The entry as the answer carries it.
    entry         JSONB NOT NULL,
    recorded_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    first_sent_at TIMESTAMPTZ,
    PRIMARY KEY (station_id, seq)
);

-- Answers given, to give them again when they were lost on the way.
CREATE TABLE gateway_exchanges (
    station_id     UUID NOT NULL REFERENCES gateway_stations (station_id) ON DELETE CASCADE,
    exchange_id    UUID NOT NULL,
    request_sha256 BYTEA NOT NULL CHECK (length(request_sha256) = 32),
    -- The exact bytes.
    answer         BYTEA NOT NULL,
    answered_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (station_id, exchange_id)
);
CREATE INDEX gateway_exchanges_age ON gateway_exchanges (station_id, answered_at);

-- What Stations reported. Each row is kept once; acting on it is separate.

CREATE TABLE gateway_confirmations (
    station_id  UUID NOT NULL REFERENCES stations (id),
    account_id  UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    msg_id      TEXT NOT NULL,
    content_id  BYTEA NOT NULL CHECK (length(content_id) = 16),
    status      TEXT NOT NULL CHECK (status IN ('destination_station_stored')),
    item_id     BYTEA NOT NULL CHECK (length(item_id) = 16),
    at          TIMESTAMPTZ NOT NULL,
    -- As sent. Its signature is not checked yet.
    receipt     BYTEA NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (station_id, account_id, msg_id, content_id, status)
);

CREATE TABLE gateway_deletes (
    station_id  UUID NOT NULL REFERENCES stations (id),
    delete_id   UUID NOT NULL,
    account_id  UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    msg_id      TEXT NOT NULL,
    at          TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (station_id, delete_id)
);

CREATE TABLE gateway_flags (
    station_id  UUID NOT NULL REFERENCES stations (id),
    flag_id     UUID NOT NULL,
    account_id  UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    msg_id      TEXT NOT NULL,
    seen        BOOLEAN NOT NULL,
    flagged     BOOLEAN NOT NULL,
    at          TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (station_id, flag_id)
);

-- A Station's running totals of radio bytes; the highest `seq` holds.
CREATE TABLE gateway_usage (
    station_id          UUID NOT NULL REFERENCES stations (id),
    account_id          UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    period              TEXT NOT NULL CHECK (period ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
    seq                 BIGINT NOT NULL CHECK (seq >= 0),
    radio_send_bytes    BIGINT NOT NULL CHECK (radio_send_bytes >= 0),
    radio_receive_bytes BIGINT NOT NULL CHECK (radio_receive_bytes >= 0),
    at                  TIMESTAMPTZ NOT NULL,
    received_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (station_id, account_id, period)
);

-- Items a Station carries toward the Wharf, or dropped unconfirmed.
CREATE TABLE gateway_relays (
    station_id  UUID NOT NULL REFERENCES stations (id),
    item_id     BYTEA NOT NULL CHECK (length(item_id) = 16),
    state       TEXT NOT NULL CHECK (state IN ('held', 'deleted_unconfirmed')),
    at          TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (station_id, item_id)
);

-- When an account's mail went to a Station, for each grant that has ended.
-- `account_station_grants` has one row for each pair, which joining again
-- starts over, but usage from before is still taken for a while.
CREATE TABLE account_station_past_grants (
    account_id   UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    station_id   UUID NOT NULL REFERENCES stations (id) ON DELETE CASCADE,
    confirmed_at TIMESTAMPTZ NOT NULL,
    departed_at  TIMESTAMPTZ NOT NULL,
    CHECK (confirmed_at <= departed_at),
    PRIMARY KEY (station_id, account_id, confirmed_at)
);
INSERT INTO account_station_past_grants (account_id, station_id, confirmed_at, departed_at)
SELECT account_id, station_id, confirmed_at, GREATEST(confirmed_at, departed_at)
FROM account_station_grants
WHERE status = 'departed' AND confirmed_at IS NOT NULL AND departed_at IS NOT NULL;
