-- Outbound lease token (Forgejo server #25, review of GitHub server #97).
--
-- A worker that claims a message writes a fresh token; finishing the
-- message, rescheduling it, or an operator's release or give-up clears it.
-- A worker stores its results and touches the message only while the token
-- is still its own, so a worker that overran its lease cannot finish a
-- message that another worker took over or the operator released.
ALTER TABLE outbound_messages ADD COLUMN lease_token UUID;
