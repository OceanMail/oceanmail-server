-- Station delivery queue rows reference the mailcow message (server #106,
-- SYNC.md open question 7, ADR-029 decision 10: the Wharf stores no mail).
--
-- A row now names its message in one of two ways:
--   * mailcow: (account, folder, UIDVALIDITY, UID), the message in the
--     account's mailcow mailbox. This is the production form.
--   * message_id: a row of the lab table `mailbox_messages`, as before.
--     Nothing writes that table in the service since #120; the form stays
--     only until the table goes.
-- Existing lab rows are migrated (each gets its message's account), not
-- dropped.
--
-- Every row carries its account, and a lab row's message must belong to that
-- account (composite foreign key), so no row can reference a message in
-- another account.
--
-- An activation fill can no longer read the mailbox inside the grant
-- transaction: reading mailcow is network I/O. The transaction records a
-- fill request instead, and `mail::fill` reads the mailbox over IMAP and
-- queues the rows in a transaction of its own.

ALTER TABLE mailbox_messages
    ADD CONSTRAINT mailbox_messages_id_account UNIQUE (id, account_id);

ALTER TABLE station_delivery_queue ADD COLUMN account_id UUID REFERENCES accounts (id);
UPDATE station_delivery_queue q SET account_id = m.account_id
    FROM mailbox_messages m WHERE m.id = q.message_id;
ALTER TABLE station_delivery_queue
    ALTER COLUMN account_id SET NOT NULL,
    DROP CONSTRAINT station_delivery_queue_pkey,
    ADD COLUMN id BIGSERIAL PRIMARY KEY,
    ALTER COLUMN message_id DROP NOT NULL,
    DROP CONSTRAINT station_delivery_queue_message_id_fkey,
    ADD CONSTRAINT station_delivery_queue_message_account
        FOREIGN KEY (message_id, account_id)
        REFERENCES mailbox_messages (id, account_id) ON DELETE CASCADE,
    ADD COLUMN mailcow_folder       TEXT,
    ADD COLUMN mailcow_uid_validity BIGINT,
    ADD COLUMN mailcow_uid          BIGINT,
    ADD CONSTRAINT station_delivery_queue_one_reference CHECK (
        (message_id IS NOT NULL
            AND mailcow_folder IS NULL AND mailcow_uid_validity IS NULL AND mailcow_uid IS NULL)
        OR
        (message_id IS NULL
            AND mailcow_folder IS NOT NULL AND mailcow_folder <> ''
            AND mailcow_uid_validity IS NOT NULL AND mailcow_uid IS NOT NULL
            AND mailcow_uid_validity BETWEEN 1 AND 4294967295
            AND mailcow_uid BETWEEN 1 AND 4294967295)
    );

CREATE UNIQUE INDEX station_delivery_queue_lab_message
    ON station_delivery_queue (message_id, station_id) WHERE message_id IS NOT NULL;
CREATE UNIQUE INDEX station_delivery_queue_mailcow_message
    ON station_delivery_queue (station_id, account_id, mailcow_folder, mailcow_uid_validity, mailcow_uid)
    WHERE message_id IS NULL;
CREATE INDEX station_delivery_queue_account ON station_delivery_queue (account_id, station_id);

-- A grant became active (or a Station was enabled or got new hardware) and
-- the account's recent mailcow mail must be queued for the Station. One row
-- per (account, Station); a newer request replaces an older one. `mail::fill`
-- takes it, reads the mailbox and deletes it in the transaction that queues
-- the rows. A cancel (departure, revocation) deletes the requests it covers.
CREATE TABLE station_fill_requests (
    account_id      UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    station_id      UUID NOT NULL REFERENCES stations (id) ON DELETE CASCADE,
    requested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, station_id)
);
CREATE INDEX station_fill_requests_due ON station_fill_requests (next_attempt_at);
