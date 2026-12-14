-- Outbound queue: Internet-bound mail waiting for SMTP submission to mailcow
-- (oceanmail-server #19 on Forgejo, ADR-027). See src/mail/outbound.rs.
--
-- The body, the sender and each recipient are sealed with the account's
-- content key, as stored inbound mail is (0015, src/mail/crypto.rs). Size,
-- digest, counts and SMTP reply codes stay in clear for the worker and the
-- operator. Numbered 0019: 0017 is taken by an open pull request.

CREATE TABLE outbound_messages (
    id                   UUID PRIMARY KEY,
    -- RESTRICT: an account with mail still queued cannot be deleted.
    account_id           UUID NOT NULL REFERENCES accounts (id) ON DELETE RESTRICT,
    queued_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    size_bytes           INTEGER NOT NULL CHECK (size_bytes >= 0),
    sha256               BYTEA NOT NULL CHECK (length(sha256) = 32),
    envelope_from_sealed BYTEA NOT NULL,
    raw_sealed           BYTEA NOT NULL,
    -- Submission attempts made for this message.
    attempts             INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    -- When a worker may next try the recipients still waiting.
    next_attempt_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Set while a worker holds the message; another worker skips it until
    -- this passes.
    lease_until          TIMESTAMPTZ,
    -- Set once no recipient is waiting for another attempt.
    finished_at          TIMESTAMPTZ
);
CREATE INDEX outbound_messages_due ON outbound_messages (next_attempt_at)
    WHERE finished_at IS NULL;
CREATE INDEX outbound_messages_account ON outbound_messages (account_id, queued_at DESC);

-- One row per envelope recipient.
--
--   pending    not tried yet
--   deferred   refused for now (4xx) or the session broke before the end of
--              the data: tried again after the backoff
--   sending    a worker is submitting it now. A row still here when its
--              message's lease has passed belongs to a worker that stopped
--              mid-send: mailcow may have the message, so it becomes
--              'unknown' and is never resent automatically
--   delivered  mailcow took the message for it (final)
--   rejected   refused for good (5xx) (final)
--   expired    still deferred after the last allowed attempt (final)
--   unknown    sent, but no reply to the end of the data: held for the
--              operator, never resent automatically
--   setup      the Server's own set-up failed (relay login, TLS, missing
--              extension), or the message cannot be opened: held for the
--              operator
--   cancelled  the account was disabled while it was waiting (final)
CREATE TABLE outbound_recipients (
    message_id    UUID NOT NULL REFERENCES outbound_messages (id) ON DELETE CASCADE,
    idx           SMALLINT NOT NULL CHECK (idx >= 0),
    rcpt_sealed   BYTEA NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending' CHECK (status IN (
                      'pending', 'deferred', 'sending', 'delivered', 'rejected',
                      'expired', 'unknown', 'setup', 'cancelled')),
    attempts      INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    -- The last SMTP reply code for this recipient, if the last failure was
    -- a reply.
    reply_code    SMALLINT,
    -- The last failure text, sealed: a reply can quote the address.
    detail_sealed BYTEA,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (message_id, idx)
);

COMMENT ON TABLE outbound_messages IS
    'Outbound mail queued for SMTP submission to mailcow. Body and envelope are sealed (src/mail/crypto.rs).';
