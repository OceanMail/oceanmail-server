-- Record which mail key wrapped each account content key (oceanmail-server
-- #51). `mail_key_id` is `MailKey::key_id()` (src/mail/crypto.rs): the first
-- 8 bytes of the SHA-256 of a key-check value, never the key itself. A
-- rotation, or a move to other custody after Q25, can then tell which key
-- opens which row, and a row wrapped under another key is refused by name.
--
-- Rows written before this migration have no id. The id cannot be computed
-- here (the key is outside the database), so it stays NULL until the Server
-- next unwraps that row successfully, and is filled in then.

ALTER TABLE account_mail_keys
    ADD COLUMN mail_key_id BYTEA
        CHECK (mail_key_id IS NULL OR octet_length(mail_key_id) = 8);

COMMENT ON COLUMN account_mail_keys.mail_key_id IS
    'Id of the mail key that wrapped wrapped_key (src/mail/crypto.rs MailKey::key_id). NULL only for rows from before migration 0017, until first use.';
