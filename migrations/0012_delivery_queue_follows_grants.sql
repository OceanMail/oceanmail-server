-- The Station delivery queue follows grant changes (oceanmail-server #26,
-- ADR-015 sections 2, 4 and 5).
--
-- A departure or a certificate revocation cancels that Station's queued
-- rows (kept, with the reason, rather than deleted). A confirmed grant
-- queues the account's recent mail for the Station, back to the Station's
-- fill window. Numbered 0012: 0009 to 0011 are taken by open pull requests.

ALTER TABLE station_delivery_queue
    DROP CONSTRAINT station_delivery_queue_status_check,
    ADD CONSTRAINT station_delivery_queue_status_check
        CHECK (status IN ('queued', 'cancelled')),
    ADD COLUMN cancelled_at  TIMESTAMPTZ,
    ADD COLUMN cancel_reason TEXT CHECK (cancel_reason IN ('departed', 'revoked', 'disabled')),
    ADD CONSTRAINT station_delivery_queue_cancel_consistent CHECK (
        (status = 'cancelled') = (cancelled_at IS NOT NULL AND cancel_reason IS NOT NULL)
    );

-- ADR-015 section 2: the window is configurable per Station; the default is
-- tuning, not a decision. 14 days is a lab placeholder.
ALTER TABLE stations
    ADD COLUMN fill_window_days INTEGER NOT NULL DEFAULT 14
        CHECK (fill_window_days BETWEEN 0 AND 365);
