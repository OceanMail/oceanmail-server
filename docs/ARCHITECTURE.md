# OceanMail Server architecture (implementation)

Status: bootstrap. Organization-level authority is in
[`OceanMail/oceanmail-project`](https://github.com/OceanMail/oceanmail-project);
this file describes how this repository implements it and must not redefine it.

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
| Internet mail conversion and handoff | `mail` | lab: inbound LMTP, mailbox, Station queue |
| Accounts, identity, authentication | `accounts` | provisional: names, passwords, sessions |
| Telemetry, reputation, abuse | `telemetry` | not started |
| Station registry and Station ↔ Server mutual TLS | `stations` | provisional |
| Grid coordination and publishing (incl. Station key directory) | `grid` | not started |
| Software, config and dataset distribution | `distribution` | not started |
| Internal admin plane | `admin` | not started |
| Shared: config, database, HTTP, audit | `config`, `db`, `http`, `audit` | bootstrap |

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
| `OCEANMAIL_LMTP_LISTEN` | none (off) | LMTP listener for the Postfix edge; loopback only |
| `OCEANMAIL_MAIL_DOMAIN` | none | public mail domain (ADR-011); required with LMTP |
| `OCEANMAIL_MAX_MESSAGE_BYTES` | 10485760 | largest inbound message |
| `OCEANMAIL_HOSTNAME` | `localhost` | name in the LMTP greeting |
| `OCEANMAIL_RETENTION_INTERVAL_SECS` | `3600` | how often `serve` runs cleanup, 60 to 86400 |
| `OCEANMAIL_RETENTION_SESSIONS_DAYS` | `30` | keep expired or revoked sessions this long, 1 to 3650 |
| `OCEANMAIL_RETENTION_LOGIN_FAILURES_DAYS` | `1` | keep failed-login rows this long (never less than the 15-minute throttle window) |
| `OCEANMAIL_RETENTION_TELEMETRY_DAYS` | unset (keep) | delete acknowledged Station telemetry older than this; `0` or unset keeps it |

The binary applies pending migrations on start.

## HTTP

| Path | Purpose |
|---|---|
| `GET /healthz` | liveness; never touches the database |
| `GET /readyz` | readiness; 503 when the database does not answer within 2 s |
| `GET /v0/version` | name, version, API generation |
| `POST /v0/sessions` | password login; returns a 1-hour bearer token |
| `DELETE /v0/sessions/current` | log out the presented token |
| `GET /v0/me` | the authenticated account |
| `POST /v0/me/password` | change password (revokes the account's other sessions) |
| `POST /v0/me/mfa/totp`, `POST /v0/me/mfa/totp/confirm`, `DELETE /v0/me/mfa/totp` | TOTP enroll, confirm (returns recovery codes), disable |
| `POST /v0/me/mfa/recovery-codes` | replace recovery codes (needs a TOTP or recovery code) |

Plain HTTP on loopback is for development and for a TLS-terminating proxy on the same
host. Every Station, gateway and client link to the Server must be authenticated and
encrypted (project ADR-009); no non-loopback plaintext listener will be supported for
those APIs. Configuration refuses a non-loopback `OCEANMAIL_LISTEN`.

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
  the password is checked, so concurrent attempts count against the same limit.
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
  expiry; a failed rotation is logged at `error` and retried every minute.
- **Failed accepts and TLS handshakes** (wrong CA, timeout after 10 s, not TLS) are logged at
  `warn` with the peer address and reason, at most 10 lines a minute for each of the two
  kinds, so a flood of bad handshakes cannot hide accept errors (such as running out of file
  descriptors). The next line of a kind says how many were left out (`suppressed`); if none
  comes, a summary line gives the count within 15 seconds of the minute ending.
- **Registration** needs no client certificate. The call sign must be a valid Station name
  (call sign or ADR-011 interim Grid name). The CSR's self-signature is verified; only its
  public key is used. At most 1000 requests may be pending. The poll token is stored hashed;
  an unknown id and a wrong token both return 404.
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
  certificate revokes an earlier renewal that was never used; at most 5 renewals per
  certificate a day (`429`). An expired or revoked certificate cannot renew (`403`): the
  Station registers again. Both steps are audited (`certificate.renewed`,
  `certificate.renewal_completed`). During the overlap `station status` counts two live
  certificates.
- Operator commands: `station pending`, `station approve ID`, `station reject ID`,
  `station revoke CALL_SIGN`, `station disable CALL_SIGN`, `station enable CALL_SIGN`. All
  decisions are audited. A disabled Station keeps its certificates and grants, but cannot
  identify on this listener and is skipped when inbound mail is queued, until it is enabled.

| Path (Station listener) | Auth | Purpose |
|---|---|---|
| `GET /healthz` | none | liveness |
| `POST /v0/stations/registrations` | none | request registration |
| `GET /v0/stations/registrations/{id}` | poll token | status and certificate |
| `GET /v0/station/whoami` | Station certificate | the Station's identity |
| `POST /v0/station/certificate/renew` | Station certificate | renew that certificate (new CSR) |
| `POST /v0/station/telemetry` | Station certificate | structured telemetry batch (provisional) |

Not implemented: Station key records (ADR-016, waits on
oceanmail-project #36), the item channel over this listener (a standard Internet protocol, not
OCP: ADR-025; to be chosen, #27).

## Sync between mailcow and Stations (design note)

Under project ADR-027 (proposed), the never-deleted mail copy is the user's mailcow
mailbox, Stations hold synced replicas, and this service (the Wharf) is the sync conduit,
reading mailcow over IMAP as a Dovecot master user. [SYNC.md](SYNC.md) describes that
design, what is still open and the follow-up code issues. Nothing in it is implemented;
the section below describes today's lab mailbox.

## Inbound Internet mail (lab only)

```text
Internet --SMTP--> Postfix (public MX edge) --LMTP, loopback--> oceanmail-server
                                                     -> account-home mailbox (PostgreSQL)
                                                     -> station_delivery_queue, one row per
                                                        active Station of the account
```

- Postfix stays the public SMTP/MX edge (oceanmail-project #47 D8 option A). Example settings:
  [examples/postfix-main.cf.snippet](examples/postfix-main.cf.snippet).
- The LMTP server (RFC 2033) supports LHLO, MAIL, RCPT, DATA, RSET, NOOP, QUIT with
  PIPELINING, ENHANCEDSTATUSCODES, 8BITMIME and SIZE, and answers once per recipient after
  DATA. It is plaintext and unauthenticated, so configuration refuses a non-loopback address.
- Recipients: `name[+tag]@OCEANMAIL_MAIL_DOMAIN` goes to account `name` (ADR-011 section 4);
  other domains, unknown and disabled accounts get `550 5.1.1`. At most 100 recipients.
- Messages over `OCEANMAIL_MAX_MESSAGE_BYTES` are refused (`552 5.3.4`) at MAIL (declared
  SIZE) or after DATA; nothing is stored. Dot-stuffing is undone and line ends become CRLF.
- Each message is stored and queued in one transaction, so a database failure returns
  `451` and Postfix retries; nothing half-delivered is acknowledged.
- The Station queue follows grant changes (ADR-015, #26). A departure, by the Station or the
  holder, cancels that account's queued rows at that Station. `station revoke` cancels the
  Station's queued rows for every account. Cancelled rows stay, with `cancel_reason` and
  `cancelled_at`. A grant that becomes active (holder confirmation) queues the account's mail
  received within the Station's fill window, and so does approving new hardware for a known
  Station, for each account active on it. Rows cancelled earlier are queued again. A disabled
  Station is never filled. The window is `stations.fill_window_days`: 14 days by default, a
  lab placeholder (ADR-015 leaves the default to tuning). No command sets it yet. Under
  ADR-027 (proposed) the fill will read the mailcow mailbox instead of this table.
- **Bodies are stored unencrypted.** This is lab storage, not production security readiness.
- Client API: `GET /v0/me/messages`, `GET /v0/me/messages/{id}/raw` (own messages only).
- Audit rows record size and SHA-256 only, never addresses or content.

Not implemented: transfer from the queue to Stations (a standard protocol, not OCP: ADR-025),
conversion for HF
(#47 D12), spam filtering, outbound mail, bounces, DKIM/SPF/DMARC.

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

## Retention and cleanup (provisional)

`retention` deletes short-lived operational rows in batches of 5000: ended sessions,
old failed-login rows and, only when `OCEANMAIL_RETENTION_TELEMETRY_DAYS` is set, Station
telemetry the Server has already acknowledged (`seq <= acked_through`), so a gap is never
lost. `serve` runs it every `OCEANMAIL_RETENTION_INTERVAL_SECS`; `oceanmail-server
retention run` runs one pass and prints the counts. A pass that deletes anything records
one `retention.run` audit event with the counts. The periods are policy (oceanmail-project
#47); the defaults are placeholders. Audit events and mail are never deleted here.

## Deleting mail and tombstones (owner rules; mostly not implemented)

These are the owner's rules from oceanmail-project #112 (2026-12-09, 06:24Z to 06:36Z);
sentences that came from Primary rather than the owner are marked. Where an earlier rule there conflicts with a later one, the later one wins. They apply
under ADR-027 (proposed, oceanmail-project PR #116). There, the never-deleted copy is the
user's mailcow mailbox (decision 5), and the Wharf, which is this service, is the sync
conduit between mailcow and the Stations. The rest of the work is in #25.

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

What this code does today:

| Rule | State in this repository |
|---|---|
| 1, no deletion by delivery, retention or Station changes | Enforced: retention never touches mail, and nothing deletes `mailbox_messages` on delivery or Station changes. Exception: deleting an account row would cascade to its mail, but nothing deletes accounts (#25). |
| 1, user-flagged deletion | Not implemented (#25). Under ADR-027 it acts on the mailcow mailbox over Dovecot master-user IMAP (#36). |
| 2, unsend and Sent/Outbox deletes | Not applicable yet: there is no outbound mail (#39). |
| 3, flag and receipt | Not implemented (#25, with the client and Station sync). |
| 4 to 6, tombstones | Not implemented. Tombstones travel over OCP between Stations; the Wharf never speaks OCP (ADR-025). The Wharf's part is recording the agreement and handing the tombstone to the Station. |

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
- LIVE / PRODUCT: none. Nothing is deployed.

Run locally:

```sh
export DATABASE_URL=postgres://USER@127.0.0.1:5432/postgres
cargo test
OCEANMAIL_DATABASE_URL=postgres://USER@127.0.0.1:5432/oceanmail cargo run
```
