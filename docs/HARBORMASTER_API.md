# Harbormaster ↔ Wharf internal API (spec 0.1.0, proposed)

Status: **PROPOSED**. Nothing here is implemented, and Harbormaster does not exist yet.
Issue: #2 (Server Q9, retargeted by the owner 2026-12-21).

Harbormaster is the user portal and customer database: the source of truth for users,
usernames, plans and options, budgets, vessels and Station grants
([ADR-029](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-029-internet-station-and-wharf-translator.md)
decision 11). The Wharf talks to gateway Stations ([GATEWAY_API.md](GATEWAY_API.md)). This
spec is the API between the two.

**Decided:**

- Versioned HTTPS + JSON, MAJOR.MINOR, with mutual TLS between Harbormaster, the Wharf and the
  Internet Station; changes pushed through local retry queues (decision 16.14).
- Harbormaster pushes changes to the Wharf (decision 11). It sends "Station approved" or
  "Station revoked"; the Station CA key lives in the Wharf (decision 13).
- Harbormaster holds budgets and pushes limits to the Wharf when they change. The Wharf keeps
  a live tally per user, works from the last limits it received if Harbormaster is
  unreachable, and reports usage back for the dashboard and billing (decision 13).
- Stations never talk to Harbormaster (decision 13).
- No shared filesystem, socket or database: network APIs only, so each can move to its own
  machine (decisions 5 and 11).
- Entitlements are separate from payments; the rest of the system reads entitlements only
  (decision 12). This API carries entitlements, never payment data.
- **mailcow stays the only public SMTP/MX boundary.** Harbormaster provisions mailcow through
  the mailcow API (decision 11); that is not part of this API.

Everything else is **working design**. Open points: [section 8](#8-open).

## 1. Transport and identity

- **TLS 1.3, mutual.** Each side has a client certificate from an internal CA used only
  between Harbormaster, the Wharf and the Internet Station. It is not the Station CA: a
  Station certificate is never accepted here, and an internal certificate is never accepted
  on the Station listener.
- Each side serves its routes on its own **internal listener**, separate from the Station
  listener and from Harbormaster's public website.
- The certificate's subject names the role (`harbormaster` or `wharf`). Each route takes
  calls from one role only; any other is `403 role_refused`.
- Bodies are JSON (`application/json`, UTF-8), at most 256 KiB.

## 2. Versions (ADR-021 §3)

- This spec is **internal API 0.1.0**. Only MAJOR.MINOR is negotiated.
- `GET /v0/api-versions` on each side returns `{"internal": ["0.1"]}`, newest first.
- The caller picks the highest common version and sends `OceanMail-Internal-Version: 0.1` on
  every request; the answer carries the same header.
- 0.x versions are compatible only at the exact MINOR. No backward compatibility before 1.0
  (fleet broadcast #26).
- Unknown or missing version: `400 version_unsupported` with `supported`.
  `GET /v0/api-versions` itself needs no version header: it is how the caller finds one, on
  first contact and after `version_unsupported` (section 6).

## 3. Errors

Same body as the gateway API: `{"error": "<text>", "code": "<code>"}`.

| Status | Code | Meaning |
|---|---|---|
| `400` | `version_unsupported`, `malformed` | As in GATEWAY_API.md 2.4 |
| `403` | `role_refused` | Wrong role for this route |
| `404` | `not_found` | Unknown object on a `GET` |
| `409` | `conflict` | Same idempotency key or revision, different content |
| `422` | `refused` | Well-formed but not acceptable; `reason` says why |
| `503` | `unavailable` | Cannot answer now; retry |

## 4. Harbormaster → Wharf (served by the Wharf)

Every push is a `PUT` of the **whole current state** of one object, with a `revision`.
Revisions come from Harbormaster, one counter per object, and only increase.

| Answer | When |
|---|---|
| `200 {"result": "applied", "revision": N}` | `revision` is newer than the Wharf's; the state replaces it |
| `200 {"result": "unchanged", "revision": N}` | Same revision, same state (a retry) |
| `200 {"result": "stale", "revision": M}` | Older than what the Wharf holds (`M`); nothing changes |
| `409 conflict` | Same revision, different state |

Because a push carries the whole state, a lost or reordered push is harmless: the newest
revision wins, and a retry changes nothing.

### 4.1 Accounts: `PUT /v0/hm/accounts/{account_id}`

```json
{
  "revision": 9,
  "username": "alice.hansen",
  "addresses": ["alice.hansen@oceanmail.fyi"],
  "old_addresses": [{"address": "alice@oceanmail.fyi", "until": "<rfc3339>"}],
  "kind": "person" | "vessel",
  "state": "active" | "receive_only" | "suspended" | "closed",
  "directory": "listed" | "hidden",
  "mailbox": "<mailcow mailbox name>"
}
```

- `account_id` is Harbormaster's durable account ID (a UUID), never the username, which can
  change (decision 16.9: the old address keeps working for 1 year, `old_addresses`).
- `state` follows decision 16.11: `receive_only` on non-payment, then `suspended`; `closed`
  on close. The Wharf refuses item pushes from a `receive_only`, `suspended` or `closed`
  account with `422` reason `account_state` (GATEWAY_API.md 2.4), and serves a `suspended` or
  `closed` account no new Available entries.
- `directory: hidden` keeps the user's personal address out of the directory, so they are
  reachable only through the Wharf (decision 14).
- `mailbox` is the mailcow mailbox the Wharf reads as the master user (ADR-027 decision 6).

### 4.2 Limits: `PUT /v0/hm/accounts/{account_id}/limits`

```json
{"revision": 17, "period": "2026-12", "send_bytes": 5000000, "receive_bytes": 20000000, "sponsor": "<account_id or null>", "warn_at": [80, 95]}
```

The Wharf passes these to the account's Stations in the gateway exchange. `sponsor` names the
account whose budget pays (decision 16.8); the Wharf charges that account's tally.

### 4.3 Stations: `PUT /v0/hm/stations/{station_uid}`

```json
{"revision": 4, "call_sign": "wkrp", "state": "approved" | "revoked" | "released", "hardware": "ours" | "not_ours", "identity_key": "<base64url public key>", "attestation": "<base64url or null>"}
```

- `station_uid` is the ADR-024 hardware UID.
- `approved` lets the Wharf issue the Station a certificate at registration or first contact
  (decision 15). The Station CA key never leaves the Wharf (decision 13).
- `revoked`: the Wharf revokes the Station's certificates and marks its directory entry
  revoked; the next request is refused. A stolen Station (decision 15).
- `released`: the owner released it for the next owner to claim; the Wharf revokes its
  certificates and keeps its call sign locked to the UID (ADR-024).

### 4.4 Grants: `PUT /v0/hm/grants/{account_id}/{station_uid}`

```json
{"revision": 3, "state": "active" | "ended", "since": "<rfc3339>"}
```

Which Stations serve an account. This replaces the Wharf's own grant confirmation (server #11
option A) once Harbormaster exists: the Wharf's queue and Available rules follow these
grants (server #70).

### 4.5 Blocks: `PUT /v0/hm/accounts/{account_id}/blocks`

```json
{"revision": 6, "blocked": ["<address>", "..."]}
```

The whole master list (decision 14). The Wharf enforces it for everything passing through it.

### 4.6 Where Harbormaster resumes: `GET /v0/hm/revisions`

`200 {"accounts": {"<account_id>": 9}, "limits": {...}, "stations": {...}, "grants": {...}, "blocks": {...}}`,
optionally filtered with `?kind=accounts`. Harbormaster calls it after the Wharf comes back
from a restore, and pushes every object whose revision the Wharf lacks.

## 5. Wharf → Harbormaster (served by Harbormaster)

### 5.1 Usage: `POST /v0/wharf/usage`

```json
{
  "report_id": "<uuid>",
  "reports": [
    {"account_id": "<uuid>", "period": "2026-12", "limits_revision": 17, "used_send_bytes": 1200450, "used_receive_bytes": 3002210, "as_of": "<rfc3339>"}
  ]
}
```

- Running totals per account and period, not increments, so a repeated or reordered report
  never double counts. A total within one period never goes down, so Harbormaster keeps the
  larger of its value and the report's for each of `used_send_bytes` and
  `used_receive_bytes`, and the newest `as_of`. A Wharf restored from an older dump
  therefore cannot lower usage Harbormaster has already recorded.
- Idempotent by `report_id`. `200 {"result": "applied" | "duplicate", "totals": [...]}`.
  `totals` holds Harbormaster's totals after the report, one entry per reported account and
  period, in the same shape as a report entry. The Wharf raises each of its tallies to the
  matching total. After a restore, that brings its tallies, and so its limits, back up to what
  was used before the dump, with no separate reconciliation step.
- Sent when a tally crosses `warn_at`, and at least every `usage_interval` (default
  15 minutes) for accounts that changed.

### 5.2 Station contact: `POST /v0/wharf/station-contact`

```json
{"report_id": "<uuid>", "stations": [{"station_uid": "<uid>", "last_contact": "<rfc3339>"}]}
```

For the user dashboard's "my Stations (status, last contact)" (decision 16.13). Newest
`last_contact` wins.

### 5.3 Crew notices: `POST /v0/wharf/grant-notices`

```json
{"event_id": "<uuid>", "station_uid": "<uid>", "account": "<name as typed on the Station>", "kind": "joined" | "departed", "occurred_at": "<rfc3339>"}
```

The Wharf passes on a Station's `grant-events` notice. Harbormaster decides the grant and
pushes it back (4.4). Idempotent by `event_id`.

## 6. Retry queues and offline behaviour

- Each side keeps a durable **outgoing queue** for its pushes and reports (decision 16.14).
  An entry leaves the queue **only on a `200`**. Nothing is dropped:
  - `503`, network errors and timeouts: retry with exponential backoff from 5 seconds up to
    10 minutes.
  - `400 version_unsupported` (one side upgraded first): ask `GET /v0/api-versions` again,
    pick the highest common version, and resend. If there is none, raise an alert and keep
    retrying every 10 minutes.
  - `409`, `403 role_refused`, `422` and any other `4xx`: raise an alert, keep the entry and
    retry every 10 minutes until an operator fixes the cause.
  - Station and grant pushes (4.3, 4.4) carry revocations, so they are sent ahead of other
    pending entries.
- The queue keeps only the newest pending state per object (4.x) and every usage report
  until sent.
- **Harbormaster unreachable:** the Wharf keeps working from the last accounts, limits,
  Stations, grants and blocks it received (decision 13). Usage reports wait in its queue.
  Stations notice nothing.
- **Wharf unreachable:** Harbormaster queues pushes. The dashboard shows usage as of the last
  report.
- Neither side stores the other's data beyond what this API gives it.

## 7. Fixtures

Example requests and answers in [fixtures/harbormaster/](fixtures/harbormaster/), in the same
shape as the gateway fixtures (GATEWAY_API.md section 9).

| Fixture | Shows |
|---|---|
| [api-versions.json](fixtures/harbormaster/api-versions.json) | Version discovery |
| [account-push.json](fixtures/harbormaster/account-push.json) | Account state pushed and applied |
| [account-push-stale.json](fixtures/harbormaster/account-push-stale.json) | An older revision arrives late |
| [limits-push.json](fixtures/harbormaster/limits-push.json) | New limits |
| [station-revoked.json](fixtures/harbormaster/station-revoked.json) | A stolen Station revoked |
| [grant-push.json](fixtures/harbormaster/grant-push.json) | A grant ends |
| [usage-report.json](fixtures/harbormaster/usage-report.json) | Usage totals to Harbormaster |
| [usage-after-restore.json](fixtures/harbormaster/usage-after-restore.json) | A restored Wharf reports lower totals and is raised to Harbormaster's |
| [role-refused.json](fixtures/harbormaster/role-refused.json) | The Wharf calling a Harbormaster-only route |

## 8. Open

1. **Split of roles and tasks** between Harbormaster and the Wharf is still to be discussed
   (decision 11). This spec covers only what decisions 11 to 14 already place.
2. **Internet Station login check** through the Wharf to Harbormaster (decision 13): a
   `POST /v0/wharf/logins` route for internal 0.2, with the Internet Station.
3. **Address book backup** to Harbormaster through the Wharf, and **spam strikes** from the
   report-spam button (decisions 14, 16.7).
4. **The internal CA**: who runs it and where its key lives; under Q25 lab only on disk until
   HSM custody (ADR-027 decisions 3 and 9).
5. **Claim and first contact** (decision 15): Harbormaster records "built, unclaimed" and the
   claim; the Wharf learns only `approved` (4.3). The first-contact route is the gateway API's.
6. **Billing periods** (`period`): monthly is assumed here. Plans are not priced yet
   (decision 12).
