-- ADR-015: nothing is removed from the Server mailbox until the user flags
-- that item for deletion (server #25).
--
-- 1. Deleting an account row must not silently delete its mail. The account
--    FK becomes RESTRICT, so an account with mail cannot be deleted.
-- 2. A user's delete flag. Only `mail::store::purge_flagged` removes rows,
--    and only rows flagged longer than the configured delay.

ALTER TABLE mailbox_messages
    DROP CONSTRAINT mailbox_messages_account_id_fkey,
    ADD CONSTRAINT mailbox_messages_account_id_fkey
        FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE RESTRICT;

ALTER TABLE mailbox_messages ADD COLUMN delete_flagged_at TIMESTAMPTZ;

CREATE INDEX mailbox_messages_delete_flagged
    ON mailbox_messages (delete_flagged_at) WHERE delete_flagged_at IS NOT NULL;
