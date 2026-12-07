-- Account-home mailbox and Station delivery queue (lab only).
-- Message bodies are stored as received, without encryption at rest. This is
-- laboratory storage, not production security readiness (project AGENTS.md).

CREATE TABLE mailbox_messages (
    id            UUID PRIMARY KEY,
    account_id    UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    received_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    source        TEXT NOT NULL CHECK (source IN ('internet')),
    envelope_from TEXT NOT NULL,
    envelope_rcpt TEXT NOT NULL,
    size_bytes    INTEGER NOT NULL CHECK (size_bytes >= 0),
    sha256        BYTEA NOT NULL CHECK (length(sha256) = 32),
    raw           BYTEA NOT NULL
);
CREATE INDEX mailbox_messages_account_time ON mailbox_messages (account_id, received_at DESC);

-- One row per (message, Station in the account's delivery set at receipt).
-- Transfer to Stations is not implemented yet; rows stay 'queued'.
CREATE TABLE station_delivery_queue (
    message_id UUID NOT NULL REFERENCES mailbox_messages (id) ON DELETE CASCADE,
    station_id UUID NOT NULL REFERENCES stations (id),
    status     TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued')),
    queued_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (message_id, station_id)
);
CREATE INDEX station_delivery_queue_station ON station_delivery_queue (station_id, queued_at);
