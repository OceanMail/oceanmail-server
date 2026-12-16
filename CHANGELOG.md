# Changelog — OceanMail Server

All notable changes to this repository. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: [SemVer 2.0.0](https://semver.org/) per [OceanMail ADR-021](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-021-versioning-and-compatibility.md) (`MAJOR.MINOR.PATCH+BUILD`; 0.x = prototype).

Rules: every PR that changes behaviour adds a line under **Unreleased** (Added / Changed / Fixed / Removed / Security). A release moves those lines under a new version heading, tags `vX.Y.Z`, publishes a GitHub Release with that section, and updates the compatibility table in `oceanmail-project` `docs/compatibility/COMPATIBILITY.md`.

## [Unreleased]

### Added

- mailcow provisioning client (server #40, Forgejo server #9; ADR-027, PROPOSED): `mailcow::api` creates a mailbox (random password, never stored; mailcow's domain defaults for TLS enforcement), disables one (never deletes) and reads its quota through the mailcow REST API. No message access and no delete call. HTTPS with an explicit CA file, plain HTTP only to a literal loopback IP; API key from an owner-only file, sent only as `X-API-Key` and kept out of logs and errors. One connection per call, a timeout on the whole call and a 256 KiB response limit. `OCEANMAIL_MAILCOW_API_*` settings, off by default. Not called by `serve` or account commands yet (Forgejo server #21).
- LMTP intake on a private network (#13, ADR-027, PROPOSED): `OCEANMAIL_LMTP_LISTEN` also accepts a private address (RFC 1918 or IPv6 ULA), so mailcow's Postfix container can reach the intake without sharing the Wharf's network namespace. A non-loopback listener requires `OCEANMAIL_LMTP_ALLOW` (client addresses or CIDR blocks, each wholly inside loopback or private space); other clients are closed before the greeting and logged once per source, at most 256 sources. Public, unspecified and link-local addresses are still refused at start. Cross-host intake with TLS is #18.
- mailcow IMAP read as the Dovecot master user (#36, ADR-027 decision 6, first slice, read only): `mailcow::imap` opens a mailbox owner's mailbox with `EXAMINE`, lists its UIDs and fetches one message with `BODY.PEEK[]`. Implicit TLS with an explicit CA file, plaintext only to a literal loopback IP; a session that hits a timeout or protocol error is closed; master password from an owner-only file. `OCEANMAIL_MAILCOW_IMAP_*` settings. Not called by `serve` yet.
- SMTP submission of Internet-bound mail to mailcow (#39, ADR-027, PROPOSED): `mail::submit` logs in as one relay account with `AUTH PLAIN` over STARTTLS (required) or implicit TLS, with an explicit CA file; plaintext only to a literal loopback IP. Each recipient is reported accepted, rejected (5xx) or deferred (4xx), and a DATA failure covers only the recipients RCPT took; `submit_with_retry` retries temporary failures with exponential backoff and separates permanent (sender's) from set-up (operator's) failures. The reply to the end of the data gets at least 10 minutes (RFC 5321); if it never comes the recipients are reported as unknown and the message is not resent. `SIZE` counts the message, not the dot-stuffed data. Relay password from an owner-only file. `OCEANMAIL_MAILCOW_SMTP_*` settings. Called by the outbound queue (next line).
- Outbound queue to mailcow (Forgejo server #19, ADR-027, PROPOSED): `mail::outbound::enqueue` stores a message for an account whose own address (or a `+tag` sub-address) is the sender, sealed with the account's content key (migration `0019`). `mail::outbound::Worker`, started by `serve` when mailcow SMTP is configured, makes one submission attempt per pass and stores each recipient as delivered, rejected, deferred (retried with backoff in the database, 12 attempts, then expired), unknown or setup (held for the operator), or cancelled when the account is disabled. A message that cannot be opened is held, not retried. A worker that stops mid-send never causes a resend: rows left `sending` become unknown, and `serve` waits up to 60 seconds for a send in progress at shutdown. `enqueue` takes a size limit. Audit `outbound.*` events carry size, SHA-256 and counts only. Nothing enqueues yet: the Station-facing transport is a later step.
- Retention for finished outbound mail (Forgejo server #26): the retention pass deletes an outbound message and its recipient rows `OCEANMAIL_RETENTION_OUTBOUND_DAYS` (default 7, lab placeholder) after it finished. A message with a recipient still held for the operator (`unknown` or `setup`) is kept. `retention run` and the `retention cleanup` log line report the count as `outbound`, and the `retention.run` audit event carries counts only.
- Station certificate renewal refuses a CSR for the current certificate's key (#59): `422`, audited as `certificate.renewal_refused` with `reason: key_reused`. Refusals count toward the 5-a-day renewal limit, so a Station repeating the CSR gets `429` instead of an audit row each time. Each certificate records the SHA-256 of its subjectPublicKey bits at registration approval and at renewal (migration `0018` adds `station_certificates.public_key_sha256`). Certificates from before `0018` have no hash, so their first renewal is not checked. Retrying a renewal with the same new key after a lost response still works.
- Station key directory (#21, lab only; built on ADR-027, PROPOSED): signed Station key records (Ed25519 directory key, X25519 sealing key, client certificate hash, reserved OCP link key slot, validity, serial, revocation). `PUT /v0/station/keys/sealing` and `GET /v0/station/key-directory` on the Station listener; operator commands `key-directory init|show` and `keys pending|sign|revoke`; `OCEANMAIL_KEY_DIRECTORY_DIR`; migration `0016`. Contract in `docs/KEY_DIRECTORY.md`.
- `oceanmail-server station reject-all-pending` rejects every pending Station registration in one audited step.
- Station client-certificate renewal without operator action: `POST /v0/station/certificate/renew` on the Station listener, with the current certificate and a new CSR, within 90 days of expiry. The old certificate is revoked when the new one is first used. Migration `0011` adds `station_certificates.renewed_from`.
- TOTP recovery codes: 10 one-time codes returned when TOTP is confirmed, accepted in place of a TOTP code, `POST /v0/me/mfa/recovery-codes` to replace them. `POST /v0/me/mfa/totp/confirm` now answers `200` with `recovery_codes` instead of `204`.
- `GET /statusz` (client listener): the Station listener's Server certificate expiry, its last rotation attempt and success, and failures in a row, with a `state` of `ok`, `rotation_failing` or `expired`, so monitoring can alert before Stations refuse the Server.
- Server copy protection (ADR-015, #25): `POST` and `DELETE /v0/me/messages/{id}/delete-flag` flag and unflag a message for deletion; the retention pass purges only flagged messages, after `OCEANMAIL_RETENTION_FLAGGED_MAIL_DAYS` (default 30). Message lists show `delete_flagged_at`.
- The Station delivery queue follows grant changes. A departure or `station revoke` cancels the queued rows (status `cancelled`, with the reason). A confirmed grant, or new hardware for a known Station, queues the account's mail from the Station's fill window (`stations.fill_window_days`, default 14). Migration 0012.
- `station disable CALL_SIGN` and `station enable CALL_SIGN` operator commands (audited). A disabled Station cannot identify on the Station listener and gets no new inbound mail.
- `tests/no_ocp.rs`: `cargo test` (and so CI) fails if `Cargo.lock` contains an OCP crate or a package from the Station repository (project ADR-025).

### Changed

- Server key files on disk (lab only, Q25) share one loader, `keyfile.rs` (#37): the Station CA, the key directory signing key and the mail key file are all created `0600` in `0700` directories and refused at start if group or others can access them. The refusal now names the mode and the `chmod` that fixes it.
- `mailbox_messages.account_id` is now `ON DELETE RESTRICT` instead of `CASCADE` (migration 0014), so deleting an account with mail is refused instead of silently deleting the mail.

### Changed

- Station registration: each source address may file at most 10 requests an hour (IPv6 counted per /64); more get `429`. Retention removes requests still pending after `OCEANMAIL_RETENTION_REGISTRATIONS_DAYS` (default 7), and `retention run` reports them as `registrations`.

- Account re-checks share the login failure limit: wrong codes on `DELETE /v0/me/mfa/totp` and `POST /v0/me/mfa/recovery-codes`, and wrong current passwords on `POST /v0/me/password`, count as failures, and each attempt is recorded before it is counted, so a parallel burst cannot get past the limit; while throttled these routes answer `429 {"error":"too many failed attempts"}`. Refusals are audited as `reauth.refused`.

### Fixed

- Login and account re-check attempts on one account are now recorded one after another under a per-account advisory lock (Forgejo server #30). Before, every insert in a burst could land before any count, so every attempt was throttled and the `mfa` parallel-burst tests were flaky. Now exactly `MAX_FAILURES` attempts in a burst are checked. Attempts on other accounts don't wait.
- Retention: registration cleanup re-checks `status = 'pending'` and the age cutoff on each row it deletes (Forgejo server #28, from the GH #66 review). An approval that committed while cleanup waited on the row's lock was deleted, or, once its certificate existed, failed the whole batch on the certificate's foreign key.
- `GET /statusz` reads the Server certificate and the rotation record under one lock, in the order a rotation takes them, so one response always describes one certificate generation (Forgejo server #29).
- Key directory: a Station's key submission takes the Station row lock, as signing and revocation do, so a revoke or sign that commits meanwhile is not missed and a no-longer-current key is not answered `current` (Forgejo server #27).
- Station key directory (#35): a `revocation` record must now have `key_id`, `tls_cert_sha256` and `not_after` `null` as well as `sealing_key`, or readers refuse it. `docs/KEY_DIRECTORY.md` adds two reader rules: two records with one serial and different bytes are both distrusted, and `station disable` (like `station revoke`) does not revoke the key record.
- Docs: `docs/ARCHITECTURE.md` and `docs/SYNC.md` no longer say transfer to Stations waits on OCP (ADR-025: the Server never speaks OCP); the route tables list the grant and message routes; the domain table shows Station telemetry ingest as provisional; ADR-027's Wharf framing is noted.
- `POST /v0/me/mfa/totp/confirm` switches TOTP on with a compare-and-set in one transaction with the recovery codes, so concurrent confirmations enable it once and leave one set of codes.
- A panic in the retention task is now logged at `error` when it happens instead of being discarded at shutdown.
- Station listener: the Server certificate (90 days) is now reissued in memory 30 days before it expires instead of only at start, so a long-running Server no longer serves an expired certificate. Failed accepts and TLS handshakes are logged at `warn` with peer address and reason, rate-limited to 10 lines a minute.
- Station join notices (`POST /v0/station/grant-events`): an unknown, disabled or invalid account name now gets the same answer as a real account (`pending_confirmation` for a join, `not_on_station` for a departure) instead of `404`. A Station may have at most 50 unconfirmed joins open (then `429`). An unconfirmed join expires after 7 days: it is no longer listed or confirmable. `claimed_at` is now the time the Server received the notice. `GET /v0/station/grants` now lists only grants the holder has confirmed. A reused `event_id` gets `409` for an unknown name as for a real one. Notices for unknown names follow the same pending, departure, ordering, expiry and cap rules as for real accounts.
- Station listener logging: accept errors have their own rate limit, so a flood of failed TLS handshakes no longer hides them, and lines left out are summarised once their minute is over instead of only with the next failure.

### Security

- mailcow IMAP master password (Forgejo server #24, follow-up to GH #79): the password, the file buffer it is read from and the `AUTHENTICATE PLAIN` line built from it are zeroized when dropped, on every path, including a timeout or error before the login finishes. The buffers are sized exactly, so no reallocation leaves an unwiped copy. Copies made by the TLS library or the kernel are not covered.
- `OCEANMAIL_LISTEN` must now be a loopback address. The client API is plaintext HTTP, so configuration refuses a non-loopback address (the same rule as `OCEANMAIL_LMTP_LISTEN`) instead of serving passwords, tokens and mail in clear.

### Security

- Login throttling: each attempt is recorded before the password is checked, so concurrent attempts count against the same 10-per-15-minutes limit. A login refused for a missing TOTP code is audited as `login.mfa_required`.

### Security

- Stored mail is encrypted at rest with a per-account key wrapped by a mail key file (`OCEANMAIL_MAIL_KEY_FILE`, created by `oceanmail-server mail-key init`). `serve` now refuses to start without it. Migration 0015 deletes mail stored in clear before this change (lab data). Lab-only key custody (#22).

## [0.2.0] — baseline, 2026-12-07 (not tagged)

Version history starts here. Earlier changes are recorded in the git log and merged pull requests.
