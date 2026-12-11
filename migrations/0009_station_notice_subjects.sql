-- Station notices are kept for event-id idempotency whether or not they name
-- an enabled account. `subject_sha256` identifies the name the notice gave:
-- SHA-256 of 'oceanmail-station-notice-subject-v1', a newline, and the name in
-- lookup form (the raw text when it is not a valid name). `account_id` is set
-- only when the name matched an enabled account.
ALTER TABLE station_grant_events ALTER COLUMN account_id DROP NOT NULL;
ALTER TABLE station_grant_events ADD COLUMN subject_sha256 BYTEA;
UPDATE station_grant_events e
   SET subject_sha256 = sha256(convert_to(
         'oceanmail-station-notice-subject-v1' || chr(10) || a.name, 'UTF8'))
  FROM accounts a
 WHERE a.id = e.account_id;
ALTER TABLE station_grant_events ALTER COLUMN subject_sha256 SET NOT NULL;
