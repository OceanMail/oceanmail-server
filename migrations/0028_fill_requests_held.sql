-- A fill request that mailcow keeps refusing stops being retried and waits
-- for the operator (server #142). `refusals` counts the reads that mailcow
-- answered with a refusal; an outage of mailcow or of the network is counted
-- in `attempts` only and never holds a request. `last_error` is the short
-- error name of the log, never text from mailcow.
ALTER TABLE station_fill_requests
    ADD COLUMN refusals   INTEGER NOT NULL DEFAULT 0 CHECK (refusals >= 0),
    ADD COLUMN last_error TEXT,
    ADD COLUMN held_at    TIMESTAMPTZ;
DROP INDEX station_fill_requests_due;
CREATE INDEX station_fill_requests_due ON station_fill_requests (next_attempt_at)
    WHERE held_at IS NULL;
