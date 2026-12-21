-- The mail key id is now HMAC-SHA256 keyed with the mail key over a fixed
-- label, cut to 8 bytes (oceanmail-server #114), not the SHA-256 of a
-- fixed-nonce AES-GCM key-check seal (#51, migration 0017). Ids stored in
-- the old form no longer match, so they are cleared: the Server fills each
-- one in again the next time the loaded mail key opens that row, as it does
-- for rows from before 0017. No backwards compatibility before 1.0 (fleet
-- #26).

UPDATE account_mail_keys SET mail_key_id = NULL;

COMMENT ON COLUMN account_mail_keys.mail_key_id IS
    'Id of the mail key that wrapped wrapped_key (src/mail/crypto.rs MailKey::key_id: HMAC-SHA256 over a fixed label, first 8 bytes). NULL for rows not opened since migration 0021 (or from before 0017), until first use.';
