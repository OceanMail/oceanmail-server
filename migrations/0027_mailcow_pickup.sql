-- IMAP pickup of new mailcow mail (server #107, SYNC.md open question 3).
--
-- What the Wharf has seen of each account's folder. `mail::pickup` keeps a
-- row for every account with an active grant on an enabled Station, and
-- queues the messages with a UID above `highest_uid`. Without a
-- `uid_validity` the folder was not read yet.
CREATE TABLE mailcow_folder_state (
    account_id      UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    folder          TEXT NOT NULL CHECK (folder <> ''),
    uid_validity    BIGINT CHECK (uid_validity BETWEEN 1 AND 4294967295),
    highest_uid     BIGINT NOT NULL DEFAULT 0 CHECK (highest_uid BETWEEN 0 AND 4294967295),
    attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, folder)
);

-- A row whose UIDVALIDITY is no longer the folder's names a message that
-- cannot be fetched any more.
ALTER TABLE station_delivery_queue
    DROP CONSTRAINT station_delivery_queue_cancel_reason_check,
    ADD CONSTRAINT station_delivery_queue_cancel_reason_check
        CHECK (cancel_reason IN ('departed', 'revoked', 'disabled', 'renumbered'));
