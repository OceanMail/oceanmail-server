-- At-rest encryption of the Wharf's stored mail (oceanmail-server #22,
-- ADR-019, ADR-009). The body and envelope are sealed with a per-account
-- content key, stored here only wrapped by the Wharf mail key (a key file
-- outside the database; lab only under Q25). See src/mail/crypto.rs.
--
-- Existing rows were stored in clear. They are lab data only and are
-- dropped rather than converted (owner decision 2026-12-11: lab data only;
-- the never-delete rule for real user mail is unchanged), so no plaintext copy is kept in the live
-- tables (deleted rows can remain in table pages until vacuum, in WAL and in
-- existing backups).

DELETE FROM station_delivery_queue;
DELETE FROM mailbox_messages;

CREATE TABLE account_mail_keys (
    account_id  UUID PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    wrapped_key BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE mailbox_messages
    DROP COLUMN envelope_from,
    DROP COLUMN envelope_rcpt,
    DROP COLUMN raw,
    ADD COLUMN envelope_from_sealed BYTEA NOT NULL,
    ADD COLUMN envelope_rcpt_sealed BYTEA NOT NULL,
    ADD COLUMN raw_sealed           BYTEA NOT NULL;

COMMENT ON TABLE mailbox_messages IS
    'Wharf copy of inbound mail. Body and envelope are sealed (src/mail/crypto.rs).';
