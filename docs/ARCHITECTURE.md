# OceanMail Server architecture (implementation)

Status: bootstrap. Organization-level authority is in
[`OceanMail/oceanmail-project`](https://github.com/OceanMail/oceanmail-project);
this file describes how this repository implements it and must not redefine it.

Under project ADR-027 (proposed), the Server is split into mailcow (the Internet mailbox),
the Wharf (the service gateway Stations talk to), a web server and a database. This
repository is the Wharf. Under ADR-025 (accepted) it never speaks OCP: OCP is
Station-to-Station over radio and stops at the gateway Station. `cargo test` fails if
`Cargo.lock` contains an OCP crate, a Station-repository package or a path crate from outside
the workspace (`tests/no_ocp.rs`).

## Stack

Rust, axum and PostgreSQL (owner decision 2026-12-07, oceanmail-project issue #34).
The Rust toolchain is pinned in `rust-toolchain.toml` to the same version as the Station.
Database access uses `sqlx` with runtime-checked queries (no database needed to build).

## Layout

```text
Cargo.toml                     workspace
crates/oceanmail-server/       the Server binary and library
migrations/                    PostgreSQL migrations, embedded in the binary
```

The project's backend decomposition names six logical service domains. They start as
modules of one binary on one host. Each domain owns its own tables and its own router,
and talks to other domains only through their Rust API, so that a domain can later move
into its own crate and process without a rewrite.

| Logical domain (project spine) | Module | State |
|---|---|---|
| Internet mail conversion and handoff | `mail` | lab: IMAP pickup from mailcow into the Station queue (nothing collects it yet), outbound queue to mailcow |
| Accounts, identity, authentication | `accounts`, `home` | provisional: names, passwords, sessions, TOTP; account home Station grants (ADR-015) |
| Telemetry, reputation, abuse | `stations::telemetry` | provisional: Station telemetry ingest only; reputation and abuse not started |
| Station registry and Station ↔ Server mutual TLS | `stations` | provisional |
| Grid coordination and publishing | `grid` | not started |
| Station key directory (ADR-016 §2; ADR-027 PROPOSED) | `keys` | provisional, lab only |
| Mail between Stations and the Wharf (gateway API, PROPOSED) | `gateway`, `omail` | lab only: Stations push mail for the Internet; they cannot fetch any yet |
| Software, config and dataset distribution | `distribution` | not started |
| Internal admin plane | `admin` | not started |
| Shared: config, database, HTTP, audit, `check` | `config`, `db`, `http`, `audit`, `check` | bootstrap |

## Configuration

Environment variables only. Nothing security-relevant has a default.

| Variable | Default | Meaning |
|---|---|---|
| `OCEANMAIL_DATABASE_URL` | none, required | PostgreSQL URL |
| `OCEANMAIL_LISTEN` | `127.0.0.1:8080` | HTTP listen address; loopback only (plaintext HTTP) |
| `OCEANMAIL_DB_MAX_CONNECTIONS` | `10` | pool size, 1 to 1000 |
| `OCEANMAIL_LOG` | `info` | `tracing` filter |
| `OCEANMAIL_STATION_CA_DIR` | none | owner-only directory holding the Station CA (`ca.key`, `ca.pem`) |
| `OCEANMAIL_STATION_LISTEN` | none (listener off) | Station mutual-TLS listener address |
| `OCEANMAIL_STATION_TLS_NAMES` | none | comma-separated DNS names/IPs for the Server certificate; required with the listener |
| `OCEANMAIL_MAIL_KEY_FILE` | none, required by `serve` | owner-only file holding the mail key (64 hex digits) that wraps each account's mail key; create it with `oceanmail-server mail-key init` |
| `OCEANMAIL_HOSTNAME` | `localhost` | name in `EHLO` to mailcow |
| `OCEANMAIL_RETENTION_INTERVAL_SECS` | `3600` | how often `serve` runs cleanup, 60 to 86400 |
| `OCEANMAIL_RETENTION_SESSIONS_DAYS` | `30` | keep expired or revoked sessions this long, 1 to 3650 |
| `OCEANMAIL_RETENTION_LOGIN_FAILURES_DAYS` | `1` | keep failed-login rows this long (never less than the 15-minute throttle window) |
| `OCEANMAIL_RETENTION_REGISTRATIONS_DAYS` | `7` | remove Station registration requests still pending after this many days, 1 to 365 |
| `OCEANMAIL_RETENTION_TELEMETRY_DAYS` | unset (keep) | delete acknowledged Station telemetry older than this; `0` or unset keeps it |
| `OCEANMAIL_MAILCOW_IMAP_HOST` | none (off) | mailcow Dovecot host the Wharf reads as the master user (#36); host name or IP, also the TLS name |
| `OCEANMAIL_MAILCOW_IMAP_TLS` | `on` | implicit TLS; `off` is accepted only for a literal loopback IP (not `localhost`). No STARTTLS |
| `OCEANMAIL_MAILCOW_IMAP_PORT` | `993` (`143` with TLS off) | IMAP port |
| `OCEANMAIL_MAILCOW_IMAP_CA_FILE` | none, required with TLS | PEM CA certificates trusted for mailcow's IMAP certificate (the system bundle for a public certificate) |
| `OCEANMAIL_MAILCOW_IMAP_MASTER_USER` | none, required with the host | Dovecot master user name |
| `OCEANMAIL_MAILCOW_IMAP_MASTER_PASSWORD_FILE` | none, required with the host | owner-only file holding the master password (Server key, lab only under Q25) |
| `OCEANMAIL_MAILCOW_IMAP_TIMEOUT_SECS` | `30` | limit on each connect, login and command, 1 to 600 |
| `OCEANMAIL_MAILCOW_POLL_SECS` | none (off) | seconds between two looks for new mail in the mailcow mailboxes (#107), 5 to 3600; 60 in the lab. Needs the IMAP settings and the mail domain |
| `OCEANMAIL_MAIL_DOMAIN` | none, required with the poll and with the Wharf keys | mail domain of the accounts: the mailbox and the public address of an account are `name@` this |
| `OCEANMAIL_KEY_DIRECTORY_DIR` | none | owner-only directory holding the key directory signing key (`directory.key`); operator `keys` and `wharf-keys` commands only, lab only |
| `OCEANMAIL_WHARF_KEYS_DIR` | none (off) | owner-only directory holding the Wharf's own sealing and signing keys and their record (`wharf-keys init`), lab only; with it, Stations can push mail (#178) |
| `OCEANMAIL_RETENTION_FLAGGED_MAIL_DAYS` | `30` | purge a message this long after its user flagged it for deletion, 1 to 3650 |
| `OCEANMAIL_RETENTION_OUTBOUND_DAYS` | `7` | delete a finished outbound message (sealed body and recipient results) this long after it finished, 1 to 3650; mail held for the operator is kept |
| `OCEANMAIL_MAILCOW_SMTP_HOST` | none (off) | mailcow host the Wharf submits Internet-bound mail to (#39); host name or IP (no port: a colon only in an IPv6 address), also the TLS name |
| `OCEANMAIL_MAILCOW_SMTP_TLS` | `starttls` | `starttls` (required: a server that does not offer it is refused), `tls` (implicit), or `off` for a literal loopback IP only (not `localhost`) |
| `OCEANMAIL_MAILCOW_SMTP_PORT` | `587` (`465` with `tls`) | submission port |
| `OCEANMAIL_MAILCOW_SMTP_CA_FILE` | none, required with TLS | PEM CA certificates trusted for mailcow's certificate (the system bundle for a public certificate) |
| `OCEANMAIL_MAILCOW_SMTP_USER` | none, required with the host | dedicated mailcow relay account |
| `OCEANMAIL_MAILCOW_SMTP_PASSWORD_FILE` | none, required with the host | owner-only file holding the relay password (Server key, lab only under Q25) |
| `OCEANMAIL_MAILCOW_SMTP_TIMEOUT_SECS` | `30` | limit on each connect, handshake and command, 1 to 600; the reply to the end of the data waits at least 10 minutes (RFC 5321) |
| `OCEANMAIL_MAILCOW_API_URL` | none (off) | mailcow REST API for provisioning only (server #40): `https://host[:port]`, no path; `http` only to a literal loopback IP (not `localhost`) |
| `OCEANMAIL_MAILCOW_API_CA_FILE` | none, required with `https` | PEM CA certificates trusted for mailcow's certificate |
| `OCEANMAIL_MAILCOW_API_KEY_FILE` | none, required with the URL | owner-only file holding the mailcow API key, sent only as `X-API-Key` (Server key, lab only under Q25) |
| `OCEANMAIL_MAILCOW_API_TIMEOUT_SECS` | `30` | limit on each API call, 1 to 600 |

The binary applies pending migrations on start, except `check`.

### Checking a Wharf before it serves (#146)

`oceanmail-server check [--imap-mailbox ADDRESS]` (module `check`) reads the same
configuration as `serve` and prints one line per check: `ok`, `warn`, `fail`, or `off` for a
part that is not configured, with what to do. The exit code is 0 unless a line is `fail`. It
checks:

- **database:** it answers, and the migrations: pending ones are a `warn` and are **not run**
  (`serve` runs them). A migration that failed part-way, one this build does not know, or one
  whose checksum differs is a `fail`;
- **mail key:** set, loads and owner-only (`serve` refuses to start without it, so unset is a
  `fail`);
- **Station CA** and **Station listener:** they load, and the remaining life: `warn` under
  `CA_WARN_DAYS` (90) for the CA, and under `LISTENER_WARN_DAYS` (14) for the listener
  certificate `serve` would issue now. That certificate is never valid past the CA's end;
- **key directory key:** loads and is owner-only, when set;
- **Wharf keys**, when set: they load, are owner-only and fit their record, and the record's
  remaining life: `warn` under `WHARF_KEYS_WARN_DAYS` (30). Where the key directory key is set
  too, it must have signed the record;
- **mailcow IMAP, SMTP and API**, each when configured, with a login that changes nothing.
  SMTP logs in and quits without sending. The API is asked for mailcow's version. IMAP connects
  and logs out. Dovecot's master login always acts for a mailbox, so the login itself is tried
  only with `--imap-mailbox` (any existing mailbox); without it the line is a `warn`.

The output names no secret, mailbox address or relay login, and leaves out mailcow's reply
texts: it prints only codes, stages, paths and setting names.

## HTTP

| Path | Purpose |
|---|---|
| `GET /healthz` | liveness; never touches the database |
| `GET /readyz` | readiness; 503 when the database does not answer within 2 s |
| `GET /statusz` | operator status: the Station listener's Server certificate and its rotations (`null` when that listener is off) |
| `GET /v0/version` | name, version, API generation |
| `POST /v0/sessions` | password login; returns a 1-hour bearer token |
| `DELETE /v0/sessions/current` | log out the presented token |
| `GET /v0/me` | the authenticated account |
| `POST /v0/me/password` | change password (revokes the account's other sessions) |
| `POST /v0/me/mfa/totp`, `POST /v0/me/mfa/totp/confirm`, `DELETE /v0/me/mfa/totp` | TOTP enroll, confirm (returns recovery codes), disable |
| `POST /v0/me/mfa/recovery-codes` | replace recovery codes (needs a TOTP or recovery code) |
| `GET /v0/me/stations` | the account's Station grants |
| `POST /v0/me/stations/{call_sign}/confirm` | confirm a pending grant from a Station's join notice |
| `POST /v0/me/stations/{call_sign}/depart` | leave that Station; takes effect at once |
| `POST`, `DELETE /v0/me/messages/{id}/delete-flag` | flag or unflag one of the account's own lab mailbox messages for deletion (ADR-015) |

No route serves stored mail to clients (ADR-029; owner Q63 removed `GET /v0/me/messages`
and `GET /v0/me/messages/{id}/raw`, #120).

Plain HTTP on loopback is for development and for a TLS-terminating proxy on the same
host. Every Station, gateway and client link to the Server must be authenticated and
encrypted (project ADR-009); no non-loopback plaintext listener will be supported for
those APIs. Configuration refuses a non-loopback `OCEANMAIL_LISTEN`.

Operator notes for `OCEANMAIL_LISTEN` (the loopback-only client API):
- Only `127.0.0.0/8` and `[::1]` are accepted. An IPv4-mapped loopback address
  (`[::ffff:127.0.0.1]`) is refused on purpose: one rule, no special cases.
- A reverse proxy in a separate container reaches the Server through a bridge address,
  which is not loopback, so that setup is refused. How the Wharf is fronted (proxy on the
  same host or network namespace, or the web/TLS front end) is a deployment choice under
  project ADR-027.

## Accounts (provisional)

Implements option A of oceanmail-project #47 D3 until the owner decides #35 and #7:

- **Names** follow ADR-011: lowercase `[a-z0-9._-]`, 1 to 32 characters, one namespace for
  persons and vessels, reserved local parts (`postmaster`, `abuse`, `ship`, ...). Call signs
  containing a digit are refused for persons; vessels may use a call sign or the interim
  `boatname-xxxx` Grid name. The exact call-sign shape is open (oceanmail-server#8).
- **Passwords** are Argon2id PHC strings (default parameters), minimum 12 characters.
  An unknown name costs the same hashing work as a wrong password.
- **Sessions** are random 256-bit bearer tokens (`oms_...`); only their SHA-256 is stored.
  They expire after one hour (the ADR-013 Station token lifetime) and are revoked on logout
  or when the account is disabled.
- **Throttling**: 10 failed logins in 15 minutes refuses further logins for that account,
  including with the right password, until failures age out. Each attempt is recorded before
  the password is checked, so concurrent attempts count against the same limit. A wrong code on
  TOTP disable or recovery-code regeneration, or a wrong current password on password change,
  counts as a failure too, recorded before it is counted as for login; while the account is throttled those routes return
  `429 {"error":"too many failed attempts"}` without checking the code or password. Each
  refusal is audited as `reauth.refused` with the route and reason.
- Every login failure returns the same `401 {"error":"login refused"}`, except that a right
  password on an account with TOTP and no code returns `401 {"error":"totp required"}` so the
  client can ask for one (audited as `login.mfa_required`). A wrong code counts as a failed
  login.
- **TOTP** (RFC 6238: HMAC-SHA1, 6 digits, 30 s, ±1 step) is optional per account. Enrollment
  returns an `otpauth://` URI and needs one valid code to activate; a used time step cannot be
  replayed (compare-and-set); disabling needs a fresh code. The shared secret is stored as-is
  (lab), pending the storage/key-separation gate.
- **Recovery codes**: confirming TOTP returns 10 one-time codes (`xxxxx-xxxxx`, 50 random bits
  each, case/spaces/hyphens ignored), shown once with `Cache-Control: no-store`. Only their
  SHA-256 is stored. A recovery code is accepted wherever a TOTP code is (login `totp` field,
  disable, regenerate), once; use is audited with the remaining count. Regenerating retires all
  old codes; disabling TOTP deletes them.
- **Password change** checks the current password and revokes every other session.
- **No public sign-up.** Operators create and disable accounts with
  `oceanmail-server account create (person|vessel) NAME` (password on stdin) and
  `oceanmail-server account disable NAME`.

Not implemented: passkeys, device keys, Station-mediated login.


## Station registry and the Station listener (provisional)

Implements option A of oceanmail-project #35 and D1/D2 of #47 until the owner decides:
mutual TLS with a Server-issued Station client certificate, operator-approved registration.

```text
Station                                   Server (Station listener, TLS 1.3)
  generate key, CSR  --POST /v0/stations/registrations {call_sign, csr_pem}-->  pending
                     <-- 202 {registration_id, poll_token, csr_sha256, server_ca_pem}
  pin server CA; read csr_sha256 to the operator out of band
                                          operator: station pending / station approve ID
  --GET /v0/stations/registrations/ID (Bearer poll_token)-->
                     <-- {status: approved, certificate_pem}
  --any Station request, client certificate-->  certificate looked up on every request
```

- **The Station CA** (`station-ca init`) is an ECDSA P-256 CA kept as two owner-only files.
  It signs Station client certificates (1 year, `ClientAuth`, random 128-bit serial, subject
  CN = call sign) and the Server's own certificate for this listener (issued in memory at
  start for `OCEANMAIL_STATION_TLS_NAMES`). Stations pin its SHA-256 fingerprint.
  Production custody of this key is open (oceanmail-server #5).
- **The Server certificate** lasts 90 days and is reissued in memory 30 days before it
  expires, without a restart: new handshakes get the new certificate, open connections keep
  the old one. Each rotation is logged at `info` with the new certificate's SHA-256 and
  expiry; a failed rotation is logged at `error` and retried every minute. `GET /statusz` on
  the client listener shows the served certificate's SHA-256, `not_after` and `renew_at`, the
  last rotation attempt and success, failures in a row and since when, and a `state` of `ok`,
  `rotation_failing` (the old certificate is still served) or `expired`. Alert on `state`, or
  on `renew_at` passing without a new success, well before `not_after`; Stations refuse an
  expired certificate. `/statusz` has no authentication: it shows only the public certificate
  fingerprint and timestamps, and the client listener stays on loopback (`OCEANMAIL_LISTEN`).
- **Failed accepts and TLS handshakes** (wrong CA, timeout after 10 s, not TLS) are logged at
  `warn` with the peer address and reason, at most 10 lines a minute for each of the two
  kinds, so a flood of bad handshakes cannot hide accept errors (such as running out of file
  descriptors). The next line of a kind says how many were left out (`suppressed`); if none
  comes, a summary line gives the count within 15 seconds of the minute ending.
  A TCP-only probe (a load balancer or port check that connects and closes) is one of these:
  it logs `TLS handshake failed` with `reason="tls handshake eof"`. Point health checks at
  `GET /healthz` over TLS instead, or expect these lines.
- **Handshake limits:** at most 64 TLS handshakes run at once, each for at most 10 s, and
  at most 8 of them from one source (an IPv4 address or an IPv6 /64). A connection over the
  per-source limit is closed at once and logged as `TLS handshake failed` with
  `reason="too many handshakes in progress from this source"`.
- **Registration** needs no client certificate. The call sign must be a valid Station name
  (call sign or ADR-011 interim Grid name). The CSR's self-signature is verified; only its
  public key is used. At most 1000 requests may be pending (then `503`). Each source address
  may file at most 10 requests an hour (IPv6 counted per /64), then `429`; the count is kept
  in memory and starts over when `serve` restarts. Requests still pending after
  `OCEANMAIL_RETENTION_REGISTRATIONS_DAYS` are removed by retention, and their poll returns
  404. The poll token is stored hashed; an unknown id and a wrong token both return 404.
- **Approval** is an operator command. Approving a call sign that already has a Station
  (replaced hardware) keeps the Station and revokes its old certificates; `station pending`
  warns about this.
- **Every request** that needs a Station requires a client certificate that chains to the CA
  (checked in the TLS handshake) and is registered, unrevoked, unexpired and belongs to an
  enabled Station (checked in the database). Revocation therefore takes effect on the next
  request; no CRL is published yet.
- **Renewal** needs no operator. A Station with a current certificate (registered,
  unrevoked, unexpired, Station enabled) sends a new CSR to `POST /v0/station/certificate/renew`
  within 90 days of that certificate's expiry and gets a new 365-day certificate for the same
  Station and call sign; earlier it gets `409` with `renewable_from`. The old certificate keeps
  working until the Station first connects with the new one, when it is revoked, or until it
  expires, so a lost response does not lock the Station out. Renewing again from the old
  certificate revokes an earlier renewal that was never used; at most 5 renewals or
  reused-key refusals per certificate a day (`429`, not audited). An expired or revoked certificate cannot renew (`403`): the
  Station registers again. Both steps are audited (`certificate.renewed`,
  `certificate.renewal_completed`). During the overlap `station status` counts two live
  certificates. A renewal needs a new key pair (#59): each certificate records the SHA-256 of
  its subjectPublicKey bits (`station_certificates.public_key_sha256`, migration `0018`), and a
  CSR for the current certificate's key gets `422` and an audited
  `certificate.renewal_refused` (`reason: key_reused`). A certificate issued before `0018` has
  no hash, so its first renewal is not checked; the certificate that renewal issues is.
- Operator commands: `station pending`, `station approve ID`, `station reject ID`,
  `station reject-all-pending`, `station revoke CALL_SIGN`, `station disable CALL_SIGN`,
  `station enable CALL_SIGN`. All decisions are audited. A disabled Station keeps its
  certificates and grants, but cannot identify on this listener and is skipped when inbound
  mail is queued, until it is enabled. Enabling it queues each active account's mail from the
  fill window, so mail received while it was disabled reaches it (#130).

| Path (Station listener) | Auth | Purpose |
|---|---|---|
| `GET /healthz` | none | liveness |
| `POST /v0/stations/registrations` | none | request registration |
| `GET /v0/stations/registrations/{id}` | poll token | status and certificate |
| `GET /v0/station/whoami` | Station certificate | the Station's identity |
| `POST /v0/station/certificate/renew` | Station certificate | renew that certificate (new CSR) |
| `POST /v0/station/telemetry` | Station certificate | structured telemetry batch (provisional) |
| `POST /v0/station/grant-events` | Station certificate | a crew join or departure notice (ADR-015) |
| `GET /v0/station/grants` | Station certificate | this Station's grants, for reconciliation |
| `GET /v0/station/api-versions` | Station certificate | the gateway API versions spoken here |
| `POST /v0/station/exchange` | Station certificate, gateway version | the manifest exchange (below) |
| `PUT`, `HEAD /v0/station/items/{item_id}` | Station certificate, gateway version | push a mail item, and ask whether the Wharf has it (below) |
| `GET /v0/station/wharf-keys` | Station certificate | the signed record of the Wharf's own keys ([KEY_DIRECTORY.md](KEY_DIRECTORY.md)) |
| `PUT /v0/station/keys/sealing` | Station certificate | submit the Station's sealing key, and optionally its Ed25519 signing key, for a key record ([KEY_DIRECTORY.md](KEY_DIRECTORY.md)) |
| `GET /v0/station/key-directory` | Station certificate | every Station's newest signed key record ([KEY_DIRECTORY.md](KEY_DIRECTORY.md)) |

Every error answer on this listener has a body `{"error": "<text>", "code": "<code>"}`
(gateway API 0.1, PROPOSED). Stations act on the status and the code, never on the text.

| Status | Codes |
|---|---|
| `400` | `malformed`, `version_unsupported` (with `supported`) |
| `401` | `no_certificate`, `no_poll_token` |
| `403` | `station_refused` |
| `404`, `405` | `not_found`, `method_not_allowed` |
| `409` | `conflict`, `not_due` (with `renewable_from`) |
| `413` | `too_large` (with `limit_bytes`) |
| `422` | `refused`, with a `reason`: `bad_call_sign`, `bad_csr`, `key_reused`, `bad_event`, `future_event`, `bad_key`, `cursor_expired`, and those of an item push (below) |
| `429` | `rate_limited`, with a `Retry-After` header: the longest the Station may have to wait |
| `503` | `unavailable` |

### The manifest exchange (gateway API 0.1, PROPOSED in server PR #136)

`POST /v0/station/exchange` with `OceanMail-Gateway-Version: 0.1` carries what a Station and the
Wharf have to tell each other. One transaction takes the Station's entries, its acknowledgement
and builds the answer.

- **From the Station:** confirmations of stored mail, users' deletes and flag changes, radio
  usage totals, and the relayed items it holds. Each entry gets its own result: `applied`,
  `duplicate`, or `no_grant` for an account without an active grant on that Station. Usage is
  still taken for 30 days after a grant ended, for a month the grant was active in, also when the
  account has joined again since (`account_station_past_grants`). Of the reports on a relayed item
  the latest by the Station's time holds. `applied` means the Wharf has the entry. Nothing acts on the entries yet, and receipts are not checked.
- **To the Station:** entries are numbered per Station in `gateway_log` and wait for its
  acknowledgement (`ack_cursor`), at most 30 days after they were first sent. A cursor from
  before what is kept gets `422 cursor_expired`, and the Station begins again without one. An
  answer has at most 500 entries, and `more` when others wait.
- **Repeats:** the same `exchange_id` gets the same bytes for 24 hours. With another request it
  is `409 conflict`.
- **Directory:** its version is the number of key records. A Station with another version is told
  to read the whole directory.

Not implemented, each waiting for a decision: `available` entries (the format of the sealed
summary), `limits` (Harbormaster), signed directory deltas, and pulling items.

### Mail that Stations push (gateway API 0.1, PROPOSED, #178)

`PUT /v0/station/items/{item_id}` takes one sealed OMail object, at most 25 MiB, when
`OCEANMAIL_WHARF_KEYS_DIR` is set (`503` otherwise). `gateway::items` does this:

1. The item ID must be the first 16 bytes of the SHA-256 of the body.
2. The signature must be from a Station whose current key record has that signing key, that is
   not disabled and that has a live certificate: the **origin Station**. The Station that pushes
   can be another one.
3. The Wharf opens the object with its own key (`omail`, lab format 0.1). The object must be
   addressed to this Wharf, and its sender must be `name@<origin call sign>.<grid>` with an active
   grant there. `<grid>` is what follows the first dot of the Wharf's own name.
4. A recipient on the grid, `name@<call sign>.<grid>`, must have an active grant on that Station.
   The mail goes to their mailcow mailbox. Any other recipient is an Internet address.
5. `gateway::headers` makes the sender's and the recipients' grid addresses public
   (`name@<mail domain>`) in `From`, `To`, `Cc`, `Reply-To` and the receipt requests, and takes out
   `Received`, `Return-Path`, `Delivered-To`, `X-Original-To`, `Sender` and `Bcc`. `From` must be
   one address, the sender's own. The body is not touched.
6. One transaction queues the message (`mail::outbound`) and records the item with its receipt
   (`gateway_items`, migration `0029`). The answer is `201` with the receipt, sealed to the origin
   Station and signed with the Wharf's signing key.

- **Once only.** The same item again gets `200` and the same receipt. The same message in a new
  seal (same message ID, recipients and content) gets a receipt of its own but is not queued
  again. Items are remembered for a year.
- **Refusals** are `422` with a `reason`. The origin Station gets `no_grant`, `account_state`,
  `bad_sender`, `unknown_recipient`, `not_for_wharf` or `bad_message`. Every other Station gets
  `not_accepted` for the same item, and so does everyone when the signature does not count. A
  Station without a signing key in the directory then gets `no_signing_key`: an operator has to
  sign its key, and the item is good as it is. A body with another fingerprint is
  `fingerprint_mismatch`.
- **Evidence.** `wharf_stored` says that the Wharf holds the message. It says nothing of
  delivery. When mailcow refuses a recipient for good, or the attempts run out, the sender's
  Stations get an `amended` status in their next exchange (`reason` `rejected` or `expired`).
  What an operator gives up by hand is not reported.
- **Not here:** budgets and blocks (Harbormaster), the copy in the Sent folder, Bcc, and full
  copies of ship-to-ship mail.

Station key records are served on this listener (section "Station key directory").

Not implemented: mail toward Stations over this listener. Like the push it will use a
standard Internet protocol over the ADR-023 mutual-TLS identity (ADR-025 point 4), never OCP.
[GATEWAY_API.md](GATEWAY_API.md) proposes HTTPS on this listener (gateway API 0.1.0, #2):
manifest exchange, item pull by account and content ID, push by item ID (relays too), Wharf
receipts, budgets and directory deltas. [HARBORMASTER_API.md](HARBORMASTER_API.md) proposes
the internal API between Harbormaster and the Wharf. Both are PROPOSED.

## Account-home grant set (provisional)

Which Stations receive an account's inbound mail (ADR-015). A Station reports that an account
joined or departed; a join stays `pending` until the account holder confirms it with their own
login (provisional rule, option A of #11).

- Notices are idempotent by `event_id`, and a notice older than the last one applied is `stale`.
  Event times more than 10 minutes ahead of the Server clock are refused (`422`).
- A notice naming an unknown, disabled or invalid account follows the same rules as one naming
  a real account: `pending_confirmation` for a join, `departed` or `not_on_station` for a
  departure, `stale` ordering, expiry and the cap below. Its state is kept as an unmatched claim,
  keyed by a hash of the name, so the answers do not depend on whether the name is an account.
- Event ids are kept for every notice and matched to the name as given (in lookup form), not
  to the account, so reusing an id for a different notice gets `409` for any name.
- A Station may have at most 50 unconfirmed joins open, unmatched claims included; further
  joins get `429` until holders confirm, the Station reports departures, or claims expire.
- An unconfirmed join expires after 7 days: it is no longer listed or confirmable and no longer
  counts against the Station. A new notice starts a new claim.
- `GET /v0/station/grants` lists only grants the holder has confirmed (`active`, or `departed`
  after confirmation). Unconfirmed joins are listed to the holder, not to the Station.
- `claimed_at` is the time the Server received the join, shown to the holder with the
  Station's call sign in `GET /v0/me/stations`.

| Path | Auth | Purpose |
|---|---|---|
| `POST /v0/station/grant-events` | Station certificate | join or departure notice |
| `GET /v0/station/grants` | Station certificate | grants confirmed by their holders on this Station, each with the `account_id` the gateway API names accounts by |
| `GET /v0/me/stations` | account session | the holder's grants |
| `POST /v0/me/stations/{call_sign}/confirm` | account session | confirm a pending join |
| `POST /v0/me/stations/{call_sign}/depart` | account session | leave a Station |

The operator command `oceanmail-server home depart ACCOUNT CALL_SIGN` (#161) ends a grant the
same way as the holder's departure: at once, with the account's queue at that Station
cancelled. It works for a disabled account too, and it refuses an unknown account, an unknown
Station, or a grant that has already ended. Audit `home` / `grant.departed_by_operator`
(`grant.departed_by_holder` for the holder). It is meant for after a restore
([BACKUP_RESTORE.md](BACKUP_RESTORE.md) section 4).

Not implemented: holder-signed joins (ADR-023 point 7).

## Sync between mailcow and Stations (design note)

Under project ADR-027 (proposed), the never-deleted mail copy is the user's mailcow
mailbox, Stations hold synced replicas, and this service (the Wharf) is the sync conduit,
reading mailcow over IMAP as a Dovecot master user. New user mail reaches the Wharf only
over that IMAP connection, after mailcow has filed it (project `DECISIONS.md`, 2026-12-17),
and under ADR-029 (proposed) the Wharf stores no mail of its own. [SYNC.md](SYNC.md)
describes that design, what is still open and the follow-up code issues. The read-only side
is implemented: `mailcow::imap` (#36) logs in as the master user on behalf of one mailbox
owner (`AUTHENTICATE PLAIN`, owner as authorization identity), opens a mailbox with
`EXAMINE`, lists its UIDs, searches them by filing date (`UID SEARCH SINCE`) and fetches
one message with `BODY.PEEK[]`. Activation fills (#106) and the pickup of new mail (#107) use it,
in the next two paragraphs; nothing fetches a message for a Station yet. The section below describes today's lab mailbox, which that design
replaces: `mailbox_messages` is lab code, not the production path.

**Queue rows reference the mailcow message (#106).** A `station_delivery_queue` row names
its message as (account, folder, `UIDVALIDITY`, UID) in the account's mailcow mailbox, or,
for the lab table only, by `mailbox_messages` id; a check allows exactly one of the two.
Every row carries its account, and a lab row's message must belong to it (composite foreign
key), so no row can reference another account's message. Migration 0022 kept the existing
lab rows and gave each its message's account. Reading mailcow is network I/O, so a fill no
longer reads the mailbox inside the grant transaction: it records a request in
`station_fill_requests` (one per account and Station, a newer one replacing an older one).
`mail::fill::run_due` then reads the account's INBOX as the master user (owner
`name@<mail domain>`), finds the messages filed within the Station's fill window, and queues
them in a transaction of its own. That transaction locks the Station row `FOR KEY SHARE`,
then the grant `FOR SHARE`, then the request `FOR UPDATE`: the Station first, as revocation,
disabling and Station notices take it `FOR UPDATE`, and grant before request, as a departure
does, so none of them can deadlock with a fill. It queues nothing if the grant is no
longer active, the Station is disabled, or the request was cancelled. A newer request is left
for the next pass. It records `mail` / `fill.queued` with ids and counts only. A cancel
(departure, revocation) deletes the requests it covers before it cancels rows, so a fill it
overtakes queues nothing, and one it waits for has its rows cancelled. A failed read keeps
the request and retries it after 1 minute, doubling to at most 1 hour; the log gives ids and
an error kind, never the mailbox address. When mailcow itself refused a request's read 12 times
(`MAX_REFUSALS`, about 7 hours: no such mailbox, login refused), the request is held (#142):
it is not retried, `mail` / `fill.held` is recorded with ids and the error kind, and the operator
sees it with `oceanmail-server fill held`. `fill retry ACCOUNT CALL_SIGN`, or `fill retry --all`,
starts it again after the cause is fixed; so does a new activation. A mailcow that is down or
unreachable, closes the session (`* BYE`) or answers `NO [UNAVAILABLE]` refuses nothing, so an outage never holds a request. INBOX only for now. IMAP `SINCE` compares dates
only, in mailcow's own time zone, so the search starts one day before the UTC date of the
window's start: the window can hold up to two days more than `fill_window_days`, never less,
whatever mailcow's time zone. The search runs in slices of 4,096 messages (by sequence number,
up to the count `EXAMINE` reported), so its one-line answer stays under the client's 64 KiB
line limit however large the mailbox; mail filed after the `EXAMINE` is left to the pickup.
An expunge by another session renumbers the messages after it, but only as the server reports
it to this session, so each reported `EXPUNGE` moves the next slice down and nothing is skipped.
A reference row needs the folder and both UIDs: the check refuses a row with any of them
missing.

**Pickup of new mail (#107).** With `OCEANMAIL_MAILCOW_POLL_SECS` set, `serve` runs
`mail::pickup`: every interval it reads the INBOX of each account that has an active grant on
an enabled Station, queues the messages above the highest UID it saw, one row per such
Station, and then does the due fills. `mailcow_folder_state` (migration 0027) holds the
`UIDVALIDITY` and the highest UID per account and folder. The IMAP read runs outside any
transaction; one transaction then queues the rows and moves the highest UID, so a crash
repeats the read and never skips mail. It locks the Station rows, then the grants, as a fill
does. On the first read of an account, and when `UIDVALIDITY` changed, there is nothing to
compare with: the pass takes the folder as it is and asks for a fill for each Station, so
only the fill window is queued. Queued rows with the former `UIDVALIDITY` can't be fetched any
more and are cancelled as `renumbered`; the change is logged at `warn` with ids only. Mail
older than the window that was still queued then stays in mailcow and is not queued again. The
state of an account without such a grant is dropped, so a later grant starts from its fill. A
failed read is retried as a fill is, and if mailcow doesn't answer at all, the pass ends
there and does no fills; a fill pass stops the same way. It records `mail` / `pickup.queued` and `pickup.renumbered` with ids and counts only.
The accounts are read one after the other, INBOX only, and changes of flags are not seen.

## The mailcow mailbox at rest (owner decision Q60, #22)

The never-deleted Server copy in mailcow is protected at rest with Dovecot `mail_crypt` as
mailcow ships it. mailcow stays unmodified, and there is no host disk encryption. mailcow
loads the plugin for every mail process and makes one global P-256 key pair at first start,
in the Docker volume `crypt-vol-1`. New mail and stored attachments are saved encrypted
(`mail_crypt_save_version = 2`). Nothing in this repository configures it. The key is on the
same host as the mail, which is lab-only custody under Q25, and it moves to the HSM at Server
0.5. Indexes and the full-text index are not covered. Back up `crypt-vol-1` with the mail,
because without it the mailbox cannot be read. After each mailcow update, check that
`mail_crypt` is still loaded. The checked source lines, what this protects and what it does
not, and the operating rules are in [examples/mailcow/MAIL_CRYPT.md](examples/mailcow/MAIL_CRYPT.md).

## mailcow credentials: custody and rotation (owner decision Q62, #5)

The owner's answer of 2026-12-21 (Q62, recorded on [#5](https://github.com/OceanMail/oceanmail-server/issues/5)).
It names who holds each mailcow credential and who rotates it. Nothing here is automated, and
rotation tooling is not part of this repository.

| Credential | Held by | Setting | Rotated by |
|---|---|---|---|
| DKIM signing key | mailcow, which signs outbound mail (ADR-027 decision 8). Never in the Wharf or this repository | mailcow's own | Operator |
| SMTP relay account password | the Wharf (#39) | `OCEANMAIL_MAILCOW_SMTP_PASSWORD_FILE` | Operator |
| Dovecot master user password | the Wharf (#36) | `OCEANMAIL_MAILCOW_IMAP_MASTER_PASSWORD_FILE` | Operator |
| mailcow API key | the Wharf for now (#40). It moves to Harbormaster with mailbox provisioning (ADR-029 decision 11, #104) | `OCEANMAIL_MAILCOW_API_KEY_FILE` | Operator |

- **When:** yearly, and on any staff change. Both are named defaults, tunable, and lab
  placeholders until the owner sets them.
- **Custody:** the three Wharf credentials are Server keys in owner-only files. They are lab
  only on disk (Q25, ADR-027 decision 3) until HSM custody at Server 0.5 (ADR-027 decision 9).
  The loader is `keyfile.rs`, and #101 wipes them in memory after use.
- **Changing one:** change it in mailcow first, then replace the file and restart `serve`. Each
  file is read once, when its client is built: the SMTP relay password when `serve` starts the
  outbound worker, and the Dovecot master password when it starts the mail pickup. `serve` does
  not build the API client yet. Between the change in
  mailcow and the restart, submissions fail at the relay login. The outbound queue holds those
  recipients as `setup` for the operator (see "Outbound Internet mail"), and
  `outbound release` sends them once the restart is done.
- **Backups** follow ADR-029 decision 16.15: nightly encrypted backups to a second provider
  and site, a monthly restore test, and backup keys also kept offline. A credential file is
  backed up under the same Q25 handling as any other Server key. What to back up, the restore
  order and what a restore loses are in [BACKUP_RESTORE.md](BACKUP_RESTORE.md) (#145).
- Examples and docs use placeholders only, never a real credential, host or inventory.

## Inbound Internet mail (lab only)

```text
Internet --SMTP--> mailcow (public MX edge, filtering)
                     `-- mailcow mailbox (Dovecot) = never-deleted Server copy
                                                       |
                         IMAP pickup after filing (#107)
                                                       v
                                                    oceanmail-server
```

- mailcow is the public SMTP/MX edge (ADR-027, proposed; it replaces the Postfix edge of
  oceanmail-project #47 D8 option A). mailcow files every message it accepts in the user's
  mailbox, which is the never-deleted Server copy (ADR-027 decision 5, Q26b). New user mail
  reaches the Wharf only by IMAP after filing (2026-12-17 ruling). The owner removed the
  lab intake that took a copy from mailcow, and the client message API (Q63, #120), so
  nothing in the service files mail in `mailbox_messages` now. mailcow runs unmodified,
  with update-safe override files only. Example and setup:
  [examples/mailcow/](examples/mailcow/README.md).
- `mail::store::deliver_inbound` still files one message and queues it for every active
  Station of the account in one transaction. Only tests call it.
- The Station queue follows grant changes (ADR-015, #26). A departure, by the Station or the
  holder, cancels that account's queued rows at that Station. `station revoke` cancels the
  Station's queued rows for every account. Cancelled rows stay, with `cancel_reason` and
  `cancelled_at`. A grant that becomes active (holder confirmation) queues the account's mail
  received within the Station's fill window, and so does approving new hardware for a known
  Station, for each account active on it. Rows cancelled earlier are queued again. A disabled
  Station is never filled; `station enable` fills it for each account active on it, and the
  `station.enabled` audit event gives `queued`, the number of rows queued (#130). The enable
  locks the account rows of the Station's active and pending grants first, as a holder
  confirmation does for its account (#98), so a delivery or confirmation in flight is queued by
  one side or the other. Every fill of a whole Station (enable, new hardware) locks the active
  grants it fills `FOR SHARE`, so a holder departure in flight is waited for and not refilled,
  and one that starts later waits and cancels what the fill queued. Each of these fills also
  records a mailcow fill request (#106, above), so enable and new hardware fill the window
  from mailcow too. The window is `stations.fill_window_days`: 14 days by default, a
  lab placeholder (ADR-015 leaves the default to tuning). No command sets it yet.
- Stored mail is sealed at rest (#22). Each account has its own random 256-bit content key,
  stored in `account_mail_keys` only wrapped (AES-256-GCM) by the mail key in
  `OCEANMAIL_MAIL_KEY_FILE`. The raw message and both envelope addresses are sealed with
  AES-256-GCM under the account key; the additional data binds each value to its field,
  account and message, so a sealed value moved to another row does not open. Size and
  SHA-256 stay in clear for audit and quotas. `serve` refuses to start without the key file,
  and the file must be owner-only. `oceanmail-server mail-key init` writes a new key and never
  overwrites one. Losing the key loses the stored mail.
- Each wrapped account key is stored with `mail_key_id`, the id of the mail key that wrapped
  it (#51): the first 8 bytes of HMAC-SHA256 keyed with the mail key over a fixed label
  (#114), never the key itself, and the AES-GCM key has no other role. The id is checked
  before every unwrap, so a row wrapped under another mail key is refused with an error and
  log line naming both ids, and a later rotation or move to other custody (Q25) can tell
  which key opens which row. Rows from before migration 0017 have no id, and 0021 cleared
  the ids of the earlier form; either is filled in the first time the loaded key unwraps the row. Rotation itself is not implemented.
- `mail::store::list` leaves out a message whose sealed envelope does not open (damaged,
  or sealed under another key) and logs it at `error` with the account and message ids
  only, so one bad row cannot hide the rest of the mailbox. `mail::store::raw` for that
  message keeps failing. If the account key itself does not open, the whole list still
  fails, since no message could be read.
- **The mail key on disk is lab-only key custody** (Q25, ADR-027 decision 3). It is not
  production security readiness; production custody waits on the key-management decision.
  Migration 0015 deleted the rows stored in clear before this change.
- No client route reads stored mail (#120).
- Audit rows record size and SHA-256 only, never addresses or content.

### Keeping the Server copy (ADR-015)

Nothing is removed from the mailbox until the user flags that message for deletion.

- `POST /v0/me/messages/{id}/delete-flag` flags a message (own messages only, else `404`)
  and answers `200` with `delete_flagged_at`. Flagging again keeps the first time.
  `DELETE` on the same path clears the flag (`204`). A flagged message stays stored, with
  its `delete_flagged_at`.
- The retention pass purges messages flagged at least `OCEANMAIL_RETENTION_FLAGGED_MAIL_DAYS`
  ago, with their Station queue rows. This is the only code that deletes mailbox rows.
  Delivery, Station departures, certificate revocation and telemetry cleanup never do.
- `mailbox_messages.account_id` is `ON DELETE RESTRICT`: an account cannot be deleted while
  it still has mail.
- Audit events `message.delete_flagged`, `message.delete_unflagged` and `message.purged`
  carry the message id and account id. `message.purged` also keeps the Station queue rows
  that the delete removes (`deliveries`: Station id, status, and the cancel reason and time
  of a cancelled row), read under lock before the delete.
- The queue fill on a grant confirmation locks the mailbox rows it selects `FOR KEY SHARE`,
  so a purge of the same message either waits for the confirmation or makes the fill skip
  the deleted message. It never fails the confirmation.

Not implemented: transfer from the queue to Stations (the gateway API over the ADR-023
mutual-TLS identity, ADR-025 point 4, as [SYNC.md](SYNC.md) says; never OCP), conversion for HF
(#47 D12), spam filtering, bounces, DKIM/SPF/DMARC. Outbound mail has its own section below.

## Outbound Internet mail (lab only)

Internet-bound mail leaves through mailcow, which signs and relays it (ADR-027,
PROPOSED). The Wharf only submits: `mail::submit` (#39) logs in to mailcow as one relay
account. `mail::outbound` (Forgejo server #19) is the queue in front of it:

- `outbound::enqueue` stores one message for an account (migration `0019`). The sender
  must be the account's own address, `name@<mail domain>` or a `name+tag@` sub-address,
  and the account must not be disabled. Recipients are deduplicated, 1 to 1000; the
  message is at most the size limit the caller passes (`OCEANMAIL_MAX_MESSAGE_BYTES`). The body,
  the sender and each recipient are sealed with the account's content key, like stored
  inbound mail; the size, SHA-256 and SMTP reply codes stay in clear. Mail
  that Stations push is queued this way (`gateway::items`).
- `outbound::Worker` (started by `serve` when `OCEANMAIL_MAILCOW_SMTP_HOST` is set)
  takes one due message at a time and makes **one** submission attempt for the
  recipients still waiting. Each recipient's result is stored before the next attempt, so
  retries survive a restart and a delivered recipient is never sent to again.
- Per recipient: `delivered` and `rejected` (5xx) are final. `deferred` (4xx, or the
  session broke before the end of the data) is tried again after a backoff of 1 minute
  doubling to 1 hour, for 12 attempts in all, then `expired` (lab placeholders).
  `unknown` (no reply to the end of the data) and `setup` (relay login, TLS, missing
  extension) are held for the operator and never retried automatically. A message that
  cannot be opened is held as `setup` too. `cancelled` (final): the account was disabled
  while the recipient was waiting, so a disable also stops mail already queued.
- Before it connects, the worker marks the recipients `sending` and leases the message
  for 30 minutes, renewed every 10 minutes while the attempt runs (an attempt can be
  longer than any fixed lease). If it stops mid-send, the next worker to
  take the message after the lease finds rows still `sending` and records them as
  `unknown`: mailcow may already have the message, and a resend could deliver it twice.
  At shutdown `serve` waits up to 60 seconds for a send in progress to finish.
- Each claim writes a fresh lease token (migration `0020`); finishing or rescheduling the
  message, and an operator's `release` or `give-up`, clear it. A worker renews its lease,
  stores its results and touches the message only while the token is still its own, so a
  worker that overran its lease and comes back later cannot finish a message that was
  taken over or released in the meantime: its results count as `superseded`.
  A renewal that finds the token gone stops the send at once and stores nothing (Forgejo
  server #32): the connection is closed, so a message whose data has not ended is not
  taken by mailcow.
- Operator commands (Forgejo server #25) act on held recipients:
  - `outbound held` prints one JSON line per `unknown` or `setup` recipient: message id,
    account name, status, attempts, reply code and time. `--show-addresses` opens the
    address, last failure text and the message's `Message-ID` header with the mail key
    and adds them. A field that cannot be opened (its sealed value, or the account key,
    fails authentication) is left out and the row gets `"unreadable": true`; the other
    rows are listed in full (#100). `outbound.held_listed` counts them as
    `unreadable_messages`.
  - `outbound release MESSAGE_ID` puts its `setup` recipients back to `deferred`, due now,
    once the set-up is fixed. `outbound release --unknown MESSAGE_ID` releases `unknown`
    ones too, only after the operator types `not in mailcow`: mailcow may already have
    the message, and a resend can deliver it twice. The queue id is never sent to
    mailcow; look the message up in mailcow's Postfix log by its `Message-ID` header
    and recipients. The message keeps its attempt count,
    so a message released after its last allowed attempt gets one more.
  - `outbound give-up MESSAGE_ID` marks every recipient without a final result
    `expired` (final).
  - `release` and `give-up` refuse a message a worker holds (unexpired lease, or rows
    still `sending`); try again after the attempt.
  - `outbound give-up MESSAGE_ID --recipient IDX ...` (#162) marks only the chosen
    recipients `expired`, by the `idx` that `outbound held` prints (`outbound held --waiting`
    also lists recipients still `pending` or `deferred`; its audit event says so). It refuses the whole
    call if a chosen recipient does not exist, is `sending` or already has a final result,
    and refuses a message with an unexpired lease. Another recipient that is `sending`
    does not block it. When nothing is left waiting or sending, the message counts as
    finished from that decision.
  - `outbound reconcile` (#162) records as `unknown` every `sending` recipient of a message
    whose lease has passed, without SMTP: the rule a worker applies when it takes such a
    message over. It is safe next to a running worker, and it is meant for after a restore,
    with mailcow SMTP off. Like a takeover, it clears the message's lease token, so a worker
    that was only paused fails its next renewal and stops. `give-up --recipient` does the same
    for a message whose lease has passed.
- Audit events `outbound.queued`, `outbound.attempt`, `outbound.interrupted`,
  `outbound.cancelled`, `outbound.unreadable`, `outbound.held_listed`,
  `outbound.released`, `outbound.given_up` (with `chosen` for named recipients) and
  `outbound.reconciled` carry the size, SHA-256, attempt number and recipient counts
  only.
- The retention pass (`outbound::purge_finished`, Forgejo server #26) deletes a message
  and its recipient rows `OCEANMAIL_RETENTION_OUTBOUND_DAYS` after it finished. The copy
  that is kept is mailcow's (ADR-027 decision 5): the Wharf keeps state only. A message
  with a recipient still `unknown` or `setup` is kept until the operator acts on it, so a
  command that changes a held recipient must lock its message row first (`release` and
  `give-up` do). `give-up` restarts the retention period from the operator's decision.

Not implemented: bounces to the sender as mail. A sender on a Station gets a status instead.
Decided and not built: the Wharf files a copy in the user's mailcow Sent folder (ADR-029
decision 16.3, `docs/SYNC.md` open question 6).

## Station telemetry (provisional)

The telemetry contract is outstanding project work; this is a placeholder shape. Stations
number events 1, 2, 3, ... and send batches of up to 500 (`{seq, occurred_at, kind, data}`,
`data` a JSON object of at most 4 KiB, `kind` like `link.up`). Ingest is idempotent per
(Station, seq) and a batch is all-or-nothing. The reply's `acked_through` is the highest seq
with every earlier event stored, so a Station may delete local copies up to it. Telemetry
must never carry message content or credentials. Retention is not decided.

`oceanmail-server station status` lists each Station's live certificates, last contact
(updated at most once a minute on authenticated requests), telemetry cursor and number of
active accounts.

## Station key directory (provisional, lab only)

The Server signs Station key records (ADR-016 §2): call sign, sealing public key, the SHA-256
of the Station's client certificate, a reserved OCP link key slot, validity and serial. Record v2
(#163, ADR-022 decision 4) adds the Station's Ed25519 signing key when the Station submits one;
revocations stay v1, and readers keep the highest serial whatever its version. Stations
submit their sealing key with `PUT /v0/station/keys/sealing` and read every Station's newest
record with `GET /v0/station/key-directory`, both on the Station listener. An operator signs,
renews and revokes with `oceanmail-server keys ...`; the Ed25519 signing key is used only by
those commands, never by `serve`. Built on ADR-027, which is PROPOSED. The signing key on disk
is lab only (Q25). Contract: [KEY_DIRECTORY.md](KEY_DIRECTORY.md).

The same key signs **Band 1 promotion records** for urgent public updates, under a separate
signing prefix (#3, owner decision 2026-12-21). `keys::promotion` holds the reference
Station-side checks: signature, shape, expiry, scope and replay. A promotion is only ever
Band 1. The operator command `oceanmail-server promotion sign` (#153) stands in for
Harbormaster: it checks the scope (the Grid, or registered Stations that are not disabled),
signs a record valid for at most `MAX_PROMOTION_LIFETIME`, records `keys` /
`promotion.signed` with the Operator's name, and prints the record. `promotion withdraw`
(#171) signs a withdrawal with the promotion's item, scope and `expires_at`, kept in
`band1_promotions` (migration `0026`), and records `promotion.withdrawn`. Nothing serves records
to Stations yet. Contract: [BAND1_PROMOTION.md](BAND1_PROMOTION.md).

## Retention and cleanup (provisional)

`retention` deletes short-lived operational rows in batches of 5000: ended sessions,
old failed-login rows, Station registration requests still pending after
`OCEANMAIL_RETENTION_REGISTRATIONS_DAYS` and, only when `OCEANMAIL_RETENTION_TELEMETRY_DAYS` is set, Station
telemetry the Server has already acknowledged (`seq <= acked_through`), so a gap is never
lost, mail its user flagged for deletion more than `OCEANMAIL_RETENTION_FLAGGED_MAIL_DAYS`
ago, and outbound mail that finished more than `OCEANMAIL_RETENTION_OUTBOUND_DAYS` ago and
has no recipient held for the operator, and the rows of items that Stations pushed more than a
year ago. `serve` runs it every `OCEANMAIL_RETENTION_INTERVAL_SECS`; `oceanmail-server
retention run` runs one pass and prints the counts. A pass that deletes anything records
one `retention.run` audit event with the counts. The periods are policy (oceanmail-project
#47); the defaults are placeholders. Audit events and unflagged mail are never deleted here.

## Deleting mail and tombstones (owner rules; mostly not implemented)

These are the owner's rules from oceanmail-project #112 (2026-12-09, 06:24Z to 06:36Z);
sentences that came from Primary rather than the owner are marked. Where an earlier rule there conflicts with a later one, the later one wins. They apply
under ADR-027 (proposed). There, the never-deleted copy is the user's mailcow mailbox
(decision 5), and the Wharf, which is this service, is the sync conduit between mailcow and
the Stations; under ADR-029 (proposed) the Wharf stores no mail of its own. Writing deletes
to mailcow is #103.

1. **Only the user changes processed mail.** Once the Wharf has processed a message and
   readied it for the user, only the user can change or delete it. Delivery, retention and
   Station departure or purge never delete it.
2. **Unsend is narrow.** A user can unsend outbound mail only while it is still on their own
   Station and they are actively synced with it. After it leaves the Station, a delete removes
   it only from the sender's own Outbox and Sent. Mail in a recipient's inbox cannot be
   unsent. A delete that reaches the Wharf before the mail does is still only a Sent/Outbox
   delete: the mail is delivered, and no tombstone is sent.
3. **Deleting received mail.** Offline, the client flags the message and acts at its next
   sync with its Station. Online, the client tells the Wharf the message is flagged. The Wharf
   acknowledges and deletes it from the inbox. The client drops its own copy only after the
   Wharf's receipt. At its next sync the client tells its Station, which deletes its copy or
   adds a tombstone to its next grid session.
4. **Tombstones are grid housekeeping, not recall.** A tombstone tells relays to purge their
   copies of mail that has already been delivered and confirmed. It never recalls mail that was
   delivered or sent to the Internet. Evidence must not claim that it does (ADR-005); that
   sentence is Primary's addition at 06:24Z, consistent with ADR-005.
5. **Wharf agreement first.** A tombstone exists only after the user and the Wharf agree on
   the delete, over the Internet. The Wharf then hands the tombstone to the user's Station for
   the grid (06:25Z, 06:29Z). A Station that cannot reach the Wharf keeps the delete as a pending
   flag and sends no tombstone (Primary's reconciliation at 06:25Z, implied by 06:29Z).
   Relays must be able to check that a tombstone carries the Wharf's agreement, so they
   cannot mint one themselves (Primary's reading; signing is not designed yet).
6. **Ship-to-ship bodies stay allowed** (Q27 closed). A tombstone stops relays forwarding a
   copy; it does not stop a copy already in transit.

Later owner rules that the Wharf follows (project `DECISIONS.md` 2026-12-18 entry, Trash
line of 2026-12-20; ADR-029 decisions 6 and 16, proposed):

7. **Trash cannot be emptied by the user.** Deleted mail is restorable until its delete
   notice leaves the Station, then locked, and it vanishes when the Server confirms. The
   Server's confirmation is the Wharf's agreement of rule 5 (Primary's reading).
8. **Delete notices ride the manifest exchange by radio**; read and star flags wait for the
   next Internet sync (ADR-029 decision 16.3).
9. **A delete or a folder move wins over flag changes** made elsewhere before a sync; between
   two deletes or two moves, the one that reaches mailcow last wins (ADR-029 decision 6).
10. **Account closure is the only deletion not flagged per message.** On close, an mbox
    export is offered and the mail is deleted after 30 days. On non-payment the account is
    receive-only for 90 days, then suspended, its mail kept 1 year with notices, then
    deleted. GDPR erasure on request. No staff role browses mail; a lawful order gets an
    Admin-only, permanently logged export of one account for a date range (ADR-029
    decisions 16.11 and 16.12). All periods are tunable named defaults.

What this code does today:

| Rule | State in this repository |
|---|---|
| 1, no deletion by delivery, retention or Station changes | Enforced, apart from the one-time lab-data drop in migration 0015 (owner decision; it must never run against real mail). Delivery, Station departures, certificate revocation and telemetry cleanup never delete `mailbox_messages`. The retention pass deletes only messages the user flagged (next row). `mailbox_messages.account_id` is `ON DELETE RESTRICT` (migration 0014), so an account with mail cannot be deleted. |
| 1, user-flagged deletion | Implemented for the Wharf's own copy (ADR-015, #25): `POST /v0/me/messages/{id}/delete-flag` flags, `DELETE` on the same path unflags, and the retention pass purges a message flagged at least `OCEANMAIL_RETENTION_FLAGGED_MAIL_DAYS` ago (see "Keeping the Server copy"). Under ADR-027 the delete also has to reach the mailcow mailbox over Dovecot master-user IMAP (#36); that part is not implemented. |
| 2, unsend and Sent/Outbox deletes | Mail a Station has pushed is on its way: there is no route to take it back. An unsend has to happen before the push, on the Station. |
| 3, flag and receipt | Server side only: the flag answer (`200` with `delete_flagged_at`) is the Wharf's receipt for a flag it holds. The client and Station steps (drop the local copy after the receipt, tell the Station at the next sync) are not implemented. |
| 4 to 6, tombstones | Not implemented. Tombstones travel over OCP between Stations; the Wharf never speaks OCP (ADR-025). The Wharf's part is recording the agreement and handing the tombstone to the Station. |
| 7 to 9, Trash, delete notices, conflicts | Not implemented. They need the Station-facing transport and the IMAP write path to mailcow (#103). |
| 10, closure and erasure | Not implemented. Closure and billing belong to Harbormaster (ADR-029 decision 11); the deletion itself happens in mailcow, never by Wharf retention. |

## Audit events

`audit_events` is an append-only table shared by all domains: who did what, when, to
which subject. It never holds message content, credentials or tokens. A database trigger
refuses `UPDATE` and `DELETE`. Retention rules are not decided yet (see oceanmail-project
issue #47, D10).

## Validation

- STATIC / UNIT: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, unit tests.
- INTEGRATION: `cargo test` with `DATABASE_URL` pointing at a PostgreSQL server; each
  `#[sqlx::test]` gets a fresh database with migrations applied. CI runs PostgreSQL 16.
- Fakes: `tests/support/` holds in-process stand-ins for mailcow (an IMAP server with a
  Dovecot master-user login, an SMTP submission sink, an HTTP stub for the provisioning API).
  They are loopback, plaintext and deliberately partial; `tests/fakes.rs` tests them. Code
  checked against them has INTEGRATION evidence against a fake, not against mailcow.
- DOCS: `python3 scripts/check-docs.py` checks JSON, local links, and that every method and
  path given to `.route(...)` in crate sources (`get(...)`, `post(a).delete(b)`, ...) is in a
  route table here, and every method and path in those tables is served (test code and
  comments are left out; `{id}` matches by name; a route whose path is not a string literal,
  or whose methods it cannot read, is an error).
- LIVE / PRODUCT: none. Nothing is deployed.

Run locally:

```sh
export DATABASE_URL=postgres://USER@127.0.0.1:5432/postgres
cargo test
OCEANMAIL_DATABASE_URL=postgres://USER@127.0.0.1:5432/oceanmail cargo run
```
