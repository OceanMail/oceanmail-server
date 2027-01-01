# Gateway API: Station ↔ Wharf (spec 0.1.0, proposed)

Status: **PROPOSED**, for review by the Station ship. Implemented, lab only: the control routes
(section 3), the exchange without `available`, `limits` and deltas (section 4, #148), and the
push (section 5.2, #178). [ARCHITECTURE.md](ARCHITECTURE.md) has the details. Issue: #2 (Server Q9, retargeted by the
owner 2026-12-21).

This is the API that gateway Stations, the Internet Station and boat Stations in gateway mode
use to talk to the Wharf. It carries the item channel and the control channel of
[ADR-023](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-023-station-server-contract-and-crew-trust.md)
decision 2 on one mutual-TLS identity. The Wharf never speaks OCP
([ADR-025](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-025-ocp-scope-rf-only-and-encrypted-gateway-server-leg.md)
decision 2). Every connection is encrypted (ADR-025 decision 3).

**mailcow stays the only public SMTP/MX boundary.** No route here accepts or sends Internet
mail. Internet-bound mail a Station pushes is submitted by the Wharf to mailcow (ADR-027
decision 8), and Internet mail reaches the Wharf only from the mailcow mailbox over IMAP
(`DECISIONS.md`, 2026-12-17).

The Station side pins what the Wharf serves today in `oceanmail-station`
`docs/STATION_WHARF_CONTRACT.md` (v0). This spec takes over that contract's open parts: item
hand-off, the Wharf receipt and balance sync.

Points marked **Decided** come from accepted ADRs or owner decisions. Everything else is
**working design** for review. Open points are listed in [section 10](#10-open).

## 1. Scope

| Area | Section | State |
|---|---|---|
| Transport, identity, versions, errors | 2 | Working design on the served listener |
| Control routes served today | 3 | Served; unchanged by this spec |
| Manifest exchange (Available, statuses, confirmations, deletes) | 4 | Working design |
| Item pull and push by item ID | 5 | Working design |
| Budgets and usage | 6 | Working design on ADR-029 decision 13 |
| Directory deltas | 7 | Working design on ADR-029 decision 14 |
| Idempotency and offline behaviour | 8 | Working design |
| Fixtures and milestones | 9, 9a | Examples, not test vectors yet |

## 2. Transport, identity, versions and errors

### 2.1 Transport (working design, answers ADR-025 decision 4)

- **HTTPS (HTTP/1.1 or HTTP/2) over TLS 1.3** on the Wharf's existing Station listener, with
  the Station's client certificate (ADR-023 decision 1). Items and control share that one
  identity. This is the "standard Internet protocol" ADR-025 decision 4 leaves to be chosen.
  It is proposed here and becomes a decision only when the owner accepts this spec.
- Why HTTPS rather than SMTP or IMAP toward Stations: the Station is not a mail client of the
  Wharf. It exchanges manifests, sealed OMail objects by item ID, receipts and budget tallies.
  HTTPS carries those as they are, needs no mail-header mapping, and reuses the listener,
  certificate checks and rate limits that already exist.
- Bodies are JSON (`application/json`, UTF-8) except item bytes (section 5), which are
  `application/octet-stream`.

### 2.2 Identity

As served today (ARCHITECTURE.md, "Station registry and the Station listener"): every route
except registration and `/healthz` needs a client certificate that chains to the Station CA
and is registered, unrevoked, unexpired and of an enabled Station. Revocation takes effect on
the next request. The Station is the certificate's Station; no route takes a Station name
from the request.

Accounts named in requests must have an active grant on that Station (section 4.4). A pushed
item names no account in the request; who may push what is in section 5.2. The Internet Station
is a gateway-class Station (ADR-029 decision 2) and uses the same rules.

### 2.3 Versions (ADR-021 §3)

- This spec is **gateway API 0.1.0**. Only MAJOR.MINOR is negotiated; PATCH is wording only.
- The path prefix `/v0/` is the route generation and does not change with MINOR versions.
- `GET /v0/station/api-versions` (client certificate required) returns the versions the Wharf
  speaks, newest first:

  ```json
  {"gateway": ["0.1"]}
  ```

- The Station picks the highest version both sides speak and sends it on **every** request of
  sections 4 to 7 as `OceanMail-Gateway-Version: 0.1`. The Wharf answers with the same header.
- While MAJOR is 0, versions are compatible only at the exact MINOR (ADR-021 §5 rule of
  thumb). There is no backward compatibility before 1.0 (fleet broadcast #26): a new MINOR may
  drop an old one.
- A missing header or a version the Wharf does not speak is `400` with code
  `version_unsupported` and the `supported` list. The Station then asks `api-versions` again.
  The control routes of section 3 do not need the header in 0.1.

### 2.4 Errors

Every error body is:

```json
{"error": "<text for people>", "code": "<code>"}
```

The served routes send only `error` today; 0.1 adds `code` to them too. Stations act on the
status and the code, never on the text.

| Status | Code | Meaning | Station does |
|---|---|---|---|
| `400` | `version_unsupported` | No common version; body has `supported` | Re-negotiate (2.3) |
| `400` | `malformed` | Not valid JSON or wrong shape | Fix; do not retry as is |
| `401` | `no_certificate` | No client certificate | Fix set-up |
| `403` | `station_refused` | Certificate not registered, revoked, or Station disabled | Stop; register again if revoked |
| `404` | `not_found` | No such item **for this Station**; never says whether it exists elsewhere | Drop the reference |
| `409` | `conflict` | Same idempotency key, different request | Bug: log it, use a new key |
| `410` | `gone` | The item existed for this Station and was deleted by its owner | Drop it and its manifest entry |
| `413` | `too_large` | Item or body over the named limit; body has `limit_bytes` | Do not retry |
| `422` | `refused` | Well-formed but not acceptable; `reason` names it (below) | Do not retry as is |
| `429` | `rate_limited` | Rate limit; `Retry-After` header in seconds | Retry after it |
| `503` | `unavailable` | The Wharf or mailcow cannot answer now; may have no body | Retry with backoff (8.2) |

`422` reasons in 0.1: `no_signing_key`, `bad_sender`, `unknown_recipient`, `not_for_wharf` and
`bad_message` (all section 5.2), `fingerprint_mismatch`, `no_grant` (an account without an active grant on
this Station), `not_accepted` (a relayed item, section 5.2), `over_budget`, `blocked`,
`account_state` (the account is receive-only, suspended or closed, HARBORMASTER_API.md 4.1) and
`cursor_expired` (section 8.3). An account the Wharf does not know and an account with no grant
here are the same answer, `no_grant`, to a Station that could not otherwise know the account
exists.

## 3. Control routes served today

Unchanged by this spec and pinned by the Station's v0 contract:
`POST /v0/stations/registrations`, `GET /v0/stations/registrations/{id}`,
`GET /v0/station/whoami`, `POST /v0/station/certificate/renew`, `POST /v0/station/telemetry`,
`POST /v0/station/grant-events`, `GET /v0/station/grants`, `PUT /v0/station/keys/sealing` and
`GET /v0/station/key-directory`. See [ARCHITECTURE.md](ARCHITECTURE.md) and
[KEY_DIRECTORY.md](KEY_DIRECTORY.md).

Changes that later work brings, listed so they are not missed:

- Registration by claim and first contact (ADR-029 decision 15) replaces operator approval
  for factory units. That flow is Harbormaster's ([HARBORMASTER_API.md](HARBORMASTER_API.md)
  section 4.3) and a first-contact route here; not in 0.1.
- Grants come from Harbormaster (ADR-029 decision 11). `grant-events` stays the Station's
  notice that a crew member joined or left; the Wharf passes it on to Harbormaster.
- `key-directory` serves the full directory at registration; deltas ride the exchange
  (section 7).

## 4. Manifest exchange

**Decided:** Stations exchange manifests with the Wharf. The manifest lists both versions of a
message, Original and OMail, each its own item with its own content-fingerprint item ID and
size (ADR-029 decision 8). Station tallies ride the manifest exchange (decision 13), and so do
directory deltas (decision 14) and delete notices (decision 16.3).

**Working design:** one route, called whenever the Station has Internet and at least every
named interval (`exchange_interval`, default 5 minutes) while it is connected.

`POST /v0/station/exchange`

### 4.1 Request

**Accounts are named by account ID** everywhere in this API: Harbormaster's durable account
ID, a UUID (HARBORMASTER_API.md 4.1), never the username, which can change (ADR-029 decision
16.9). `GET /v0/station/grants` gains `account_id` in 0.1, so a Station learns the ID for each
crew member it reported by name. A rename changes nothing the Station keys on: queued entries
and grants keep their account ID, and the new username reaches the Station in the answer's
`account_names` (4.2). Examples below write `<account id>` or a name such as `alice` for
readability; the value is always the ID.

```json
{
  "exchange_id": "<uuid, new for each exchange, reused on retry>",
  "ack_cursor": "<the next_cursor of the last answer this Station stored, or null>",
  "directory_version": 41,
  "accounts": ["<account id>", "<account id>"],
  "confirmations": [ ... ],
  "deletes": [ ... ],
  "flags": [ ... ],
  "usage": [ ... ],
  "relay": [ ... ]
}
```

| Field | Meaning |
|---|---|
| `exchange_id` | Idempotency key (8.1). |
| `ack_cursor` | The Station has durably stored everything up to this cursor. The Wharf may then forget entries before it. `null` on first contact or after a reset. |
| `directory_version` | The newest directory version the Station holds (section 7). |
| `accounts` | The account IDs this exchange is for: the Station's active grants. An account without an active grant is refused per entry, not for the whole exchange (4.4). |
| `confirmations` | Receipts the Station issues: `destination_station_stored` for each item it now holds complete (omail-object §6 flow 2). |
| `deletes` | Users' delete notices: the user's delete flag on a message (Trash rules, sender-mail-status spec). |
| `flags` | Read and star flag changes, sent only on an Internet link (ADR-029 decision 16.3). |
| `usage` | Station tallies of radio bytes per account (section 6). |
| `relay` | Relay reconciliation of items carried toward the Wharf (omail-object §7): `held`, `deleted_unconfirmed`. |

Entry shapes:

```json
{"content_id": "<hex32>", "item_id": "<hex32>", "msg_id": "<msg id>", "status": "destination_station_stored", "account": "alice", "at": "<rfc3339>", "receipt": "<base64url signed receipt object>"}
{"delete_id": "<uuid>", "account": "alice", "msg_id": "<msg id>", "at": "<rfc3339>"}
{"flag_id": "<uuid>", "account": "alice", "msg_id": "<msg id>", "seen": true, "flagged": false, "at": "<rfc3339>"}
{"item_id": "<hex32>", "state": "held" | "deleted_unconfirmed", "at": "<rfc3339>"}
```

### 4.2 Answer

`200`:

```json
{
  "exchange_id": "<as sent>",
  "next_cursor": "<opaque>",
  "more": false,
  "available": [ ... ],
  "statuses": [ ... ],
  "results": [ ... ],
  "limits": [ ... ],
  "directory": { ... },
  "wharf_holds": ["<hex32>", ...]
}
```

| Field | Meaning |
|---|---|
| `next_cursor` | Opaque. The Station stores it with everything in this answer, then sends it as `ack_cursor` next time. |
| `more` | `true`: there are more entries after this answer's limit (`exchange_max_entries`, default 500). Exchange again at once. |
| `available` | Manifest entries: mail waiting for the Station's accounts, both versions with sizes, plus removals. |
| `statuses` | Status notices for mail the Station's accounts sent: `wharf_stored` receipts, Left Outbox, Received, and amendments. |
| `results` | One per request entry, by its key (8.1: `delete_id`, `flag_id`, `(account, msg_id, content_id, status)` for a confirmation, `(account, period, seq)` for usage, `item_id` for a relay report): `applied`, `duplicate`, or a refusal reason from 2.4. |
| `limits` | Each account's current limits as the Wharf last received them from Harbormaster (section 6). |
| `directory` | A signed delta from the Station's `directory_version`, or `{"full": true}` (section 7). |
| `account_names` | Current usernames for the Station's account IDs, sent when one changed: `[{"account": "<account id>", "username": "<name>"}]`. |
| `wharf_holds` | For `relay` entries: the item IDs the Wharf holds, as the Wharf confirmation a relay may act on (omail-object OPEN-11). |

An `available` entry:

```json
{
  "entry": "add",
  "account": "alice",
  "msg_id": "<msg id>",
  "class": "ordinary",
  "received_at": "<rfc3339>",
  "versions": [
    {"kind": "original", "content_id": "<hex32>", "size": 48211},
    {"kind": "omail",    "content_id": "<hex32>", "size": 1874}
  ],
  "summary": "<base64url, sealed to the Station: sender, subject, attachment list>"
}
```

- `entry` is `add` or `remove`. `remove` (with `account`, `msg_id` and `reason`: `deleted`,
  `moved`, `no_grant`) withdraws an entry the Station had.
- Where both versions are the same bytes there is one version, `original` (ADR-029
  Consequences: "two item IDs per message where the versions differ").
- Attachments are their own items (ADR-029 decision 7): each has a `versions` list of its own
  under `parts`, with a reduced version where one applies. 0.1 carries `parts` as
  `[{"part": "<n>", "versions": [...]}]`.
- `summary` is private recipient metadata (Available contract): sealed to the Station's key,
  never in the clear in the JSON beyond what is above. Its inner format is the OMail `notice`
  object (omail-object §2).
- **Content IDs, not item IDs, in Available.** A version's `content_id` is the first 16 bytes
  of SHA-256 over the version's **unsealed** bytes, lowercase hex (`hex32`): for the Original,
  the message as mailcow holds it; for the OMail version, the output of the trimming rules.
  Both are repeatable (decision 8), so a content ID is stable for a given rulebook version. A
  rulebook change makes new OMail content IDs; the Wharf then sends `remove` and `add` for
  entries the Station still lists. This is ADR-029 decision 8's "content-fingerprint item ID".
- **Why not the OCP item ID.** The bytes a Station receives are a sealed OMail object, and its
  OCP item ID is the fingerprint over those exact bytes (ocp-draft §2). Sealing (ADR-022)
  uses a fresh HPKE ephemeral key and nonce each time, so two seals of the same version differ
  and the Wharf, which keeps no copy (decision 10), cannot list an item ID in advance. The
  item ID of what a Station received comes with the pull (5.1) and is what the Station uses
  for OCP custody onward.

A `statuses` entry:

```json
{"account": "bob", "msg_id": "<msg id>", "status": "wharf_stored", "at": "<rfc3339>", "receipt": "<base64url signed receipt object>"}
{"account": "bob", "msg_id": "<msg id>", "status": "left_outbox", "recipient": "<address>", "at": "<rfc3339>"}
{"account": "bob", "msg_id": "<msg id>", "status": "received", "recipient": "<address>", "at": "<rfc3339>"}
{"account": "bob", "msg_id": "<msg id>", "status": "amended", "reason": "mailbox_full", "code": "4.2.2", "until": "<rfc3339>", "recipient": "<address>", "at": "<rfc3339>"}
```

Statuses follow the accepted labels of the sender-mail-status spec: `wharf_stored` is
Delivered to Outbox, `left_outbox` is Left Outbox, `received` is Received (grid recipients
only), and `amended` adds a hover amendment without changing the label. The Wharf sends them
to whichever Station serves the sender next, not necessarily the one that carried the mail in
(Return path rule).

### 4.3 Order and atomicity

- The Wharf applies request entries in the order given, each on its own. One refused entry does
  not refuse the exchange.
- Answer entries are in the order the Wharf recorded them. `next_cursor` covers exactly the
  entries in this answer.
- The Wharf keeps answer entries until the Station acknowledges them (8.3). A lost answer is
  answered again, the same, by exchanging with the same `exchange_id` (8.1).

### 4.4 Grants

Request entries for an account without an active grant on this Station get `no_grant` in
`results`, with one exception: `usage` (section 6) for a period that overlaps the time the
account's grant on this Station was active is still accepted for `usage_after_grant_keep` (8.4)
after the grant ends, so radio traffic the Wharf could not see reaches the tally and
Harbormaster. It allows nothing else: no pulls or other account entries, and no pushes of the
account's own mail from this Station. This section is about entries that name an account; a
relayed push acts for no account on the relay and follows section 5.2. Answer entries only ever
name accounts with an active grant on this Station when the answer is built, with one
exception: when a grant ends, the Wharf sends `remove` with `reason: no_grant` for every
`available` entry of that account (the queue rules of server #70 apply). Those `remove` entries
are sent although the grant is no longer active; no other answer entry names that account.
This rule is about answer entries, not `results`. Every request entry gets its result, keyed
as in 4.2, even when that names an account whose grant has ended: a `usage` entry
accepted under the exception above, a refused confirmation, or a `no_grant` refusal. A result
carries the request entry's own key and an outcome (`applied`, `duplicate` or a reason), so it
tells the Station nothing new about the account.

## 5. Items

Items are sealed OMail objects (omail-object), opaque to this API apart from their
fingerprint and size.

### 5.1 Pull: `GET /v0/station/accounts/{account_id}/available/{content_id}`

- `200` with a sealed OMail object holding that version, sealed to this Station,
  `Content-Type: application/octet-stream`, `Content-Length`, and
  `OceanMail-Item-Id: <hex32>`, the OCP fingerprint of exactly these bytes.
- **Checks on the Station:** the first 16 bytes of the SHA-256 of the body equal
  `OceanMail-Item-Id`, and once unsealed, the first 16 bytes of the SHA-256 of the content
  equal `content_id`. Either mismatch: discard and pull again.
- **No resume in 0.1.** Each pull is sealed afresh, so bytes from two pulls never fit
  together, and the Wharf keeps no sealed copy to resume from (decision 10). An interrupted
  pull starts over. Resume is open (section 10).
- **The account is in the path** because a content ID is not enough: two accounts on one Station
  can have the same attachment, with one content ID. The account is the one whose user approved
  the receive. The checks below, the budget and the tally (section 6) are that account's alone.
- **Who may pull:** the content ID must be in a current `available` entry the Wharf sent this
  Station for that account, and the account must have an active grant here. Receipts and
  statuses never make anything pullable. Otherwise `404`, the same answer as for content or an
  account that does not exist, also when another account here has an entry with that content.
- **Version choice** is the content ID (ADR-029 decision 8): there is no trim flag.
- **The Wharf stores no mail** (ADR-029 decision 10): it reads the Original from mailcow on
  request and builds the OMail version from it. `503` when mailcow does not answer. `410` when
  the message was deleted in mailcow by its owner since the entry was sent.
- **Upgrade** (ADR-029 decision 9): a Station that holds the OMail version and now has
  Internet pulls the Original by its content ID from the same entry.
- **Budget:** a pull is the user's approved receive. The Wharf refuses it with
  `422 over_budget` only when Harbormaster's limits say that account may not receive. Mail
  stays Available when over budget (ADR-029 decision 16.5), so the entry is not removed.

### 5.2 Push: `PUT /v0/station/items/{item_id}`

- Body: the item bytes. `Content-Length` required, at most `item_max_bytes` (named default
  25 MiB, tunable; over it is `413`).
- The Wharf checks that the first 16 bytes of the SHA-256 of the body equal `item_id`. A
  mismatch is `422 fingerprint_mismatch`.
- **Idempotent by item ID:** pushing an item the Wharf already holds is `200` with the same
  receipt as the first time; nothing is filed twice.
- `201` the first time. The answer is the Wharf receipt:

  ```json
  {"item_id": "<hex32>", "status": "wharf_stored", "at": "<rfc3339>", "receipt": "<base64url signed receipt object>"}
  ```

  `wharf_stored` means the Wharf durably holds the object (omail-object §6 flow 1). The Wharf
  issues it only after the item is safe: handed to mailcow and accepted, or held in the
  Wharf's sealed outbound queue (`mail::outbound`). It is the Wharf confirmation that lets a
  relay delete its copy (omail-object §7) and what the sender sees as Delivered to Outbox.
- **Evidence step (ADR-025 Consequences):** the Station records the receipt as the hand-off
  evidence for this leg, and claims no more than it says.
- `HEAD /v0/station/items/{item_id}` answers `200` with `OceanMail-Status: wharf_stored` when
  the Wharf already holds it and `404` otherwise, so a Station can skip a push.
- **Who may push.** Any registered Station that is not revoked or disabled may push, for itself
  or as a relay: carrying an item needs no grant for its sender, and gives none. The push
  gives the pushing Station no access to the sender's account or mailbox. What the Wharf
  accepts depends on the object, not on who carried it. The Wharf opens the object and accepts
  it only when:
  1. its sender signature (omail-object §2, ADR-022 decision 3) verifies with the signing key the
     directory has for a Station that is not revoked or disabled: the **origin Station**.
     That key is the `signing_key` of the Station's current key record, which only a v2
     record carries (`KEY_DIRECTORY.md`, "Record v2", #163). An origin Station whose current
     record is v1, revoked or expired has no signing key, so the Wharf accepts no item
     signed by it. And
  2. the sending account named inside has an active grant on the **origin Station**.
- **Refusals.** When the pushing Station is the origin Station, the answer names the reason:
  `no_grant`, `over_budget`, `blocked`, `account_state`, `bad_sender` (the message is not from
  the sender the item names), `unknown_recipient` (a grid address nobody has), `not_for_wharf`
  (addressed or sealed to another) or `bad_message` (it cannot be read). To any other Station every one of
  these is `422 not_accepted`: the sender is sealed from a relay, and the answer must not tell
  it. The relay does not push that item again. The origin Station gets the reason in
  `statuses` (4.2) when the signature verified; an item whose signature does not verify is
  recorded at the Wharf and tells nobody.
- **No signing key yet.** When the signature does not count and the pushing Station has no signing
  key in the directory, the answer is `422 no_signing_key` in place of `not_accepted`. It speaks
  only of the pushing Station. The item can be good: the Station keeps it, and pushes it again
  when the directory has its v2 record.
- **The Wharf's keys.** A Station seals to the Wharf and checks receipts with the keys in the
  record from `GET /v0/station/wharf-keys` ([KEY_DIRECTORY.md](KEY_DIRECTORY.md)). The receipt is
  an OMail `receipt` object sealed to the **origin** Station: a relay goes by `status`.
- **The same message in a new seal** (same message ID, recipients and content) is a new item with
  its own receipt, and is not sent again.
- **Budget and blocks** (ADR-029 decision 13, 14): refused pushes are
  `422 over_budget` or `422 blocked`. Mail to safety and emergency addresses is never refused
  for budget (decision 16.5). The sending account is inside the sealed object, so the Wharf
  checks after it opens it and answers in the same request.
- Pushed items are relayed mail as well as the Station's own; a relay pushes what it carries
  toward the Wharf. Budget is charged to the sending account, never to the relay (grid
  accounting spec).

### 5.3 Whole items, no partial push in 0.1

0.1 has no resumable push. Items over radio are small (the radio maximum is 256 KiB), and
Internet links resend a whole item. A resumable push for large Original attachments is open
(section 10).

## 6. Budgets and usage

**Decided (ADR-029 decision 13):** Harbormaster holds budgets and pushes limits to the Wharf.
The Wharf keeps a live tally per user, enforces budgets directly for mail it sends and
through Station tallies for mail Stations send, works from the last limits it received if
Harbormaster is unreachable, and reports usage back. Warnings at 80% and 95% (16.5).

**Working design:**

- **Limits down:** each exchange answer carries `limits` for the Station's accounts:

  ```json
  {"account": "alice", "limits_revision": 17, "period": "2026-12", "send_bytes": 5000000, "receive_bytes": 20000000, "used_send_bytes": 1200450, "used_receive_bytes": 3002210, "as_of": "<rfc3339>"}
  ```

  `used_*` is the Wharf's tally, Station reports included. The Station enforces from the
  newest `limits_revision` it has, offline too (grid accounting spec: a Station cannot mint
  balances; the Wharf's tally is authoritative).
- **Usage up:** the Station reports what its accounts sent and received over radio, per
  period, as a running total with a report sequence number:

  ```json
  {"account": "alice", "period": "2026-12", "seq": 52, "radio_send_bytes": 81234, "radio_receive_bytes": 220511, "at": "<rfc3339>"}
  ```

  The Wharf keeps the highest `seq` per (Station, account, period) and ignores lower ones, so
  totals never double count. Relay and Station airtime are not user usage and are not
  reported here (grid accounting spec).
- What crosses the Wharf directly (pushes and pulls) the Wharf counts itself; the Station
  reports only radio traffic the Wharf cannot see.

## 7. Directory deltas

**Decided (ADR-029 decision 14):** the Wharf owns and signs the directory. A full copy at
registration, then signed, versioned deltas in the manifest exchange.

**Working design:**

- The directory has a version that increases by one with each change. The exchange request
  says which version the Station holds.
- The answer's `directory` is one of:

  ```json
  {"from": 41, "to": 43, "delta": "<base64url signed delta>", "signature": "<base64url, 64 bytes>", "directory_key_id": "<hex32>"}
  {"full": true, "version": 120}
  {"current": 43}
  ```

- `delta` is the list of Station and address entries changed from `from` to `to`, signed with
  the directory key as KEY_DIRECTORY.md signs records. `full` means the gap is longer than the
  Wharf keeps (`directory_delta_keep`, default 30 days); the Station then reads the full
  directory from `GET /v0/station/key-directory`.
- The delta format replaces KEY_DIRECTORY.md v1's per-record list when the directory gains the
  address entries of decision 14. Its exact record format is open (section 10).

## 8. Idempotency and offline behaviour

### 8.1 Idempotency

| Request | Key | Repeat |
|---|---|---|
| Exchange | `exchange_id` | Same answer, for `exchange_replay_keep` (default 24 hours). The same id with a different body is `409 conflict`. |
| Exchange entries | `delete_id`, `flag_id`, `(account, msg_id, content_id, status)` for confirmations, `(account, period, seq)` | `duplicate` in `results`, no second effect. |
| Push | `item_id` | Same receipt; nothing filed twice. |
| Pull | `(account_id, content_id)` | Safe to repeat; each answer is a new seal with its own item ID. |
| Control routes | as served (`event_id`, telemetry `seq`) | as served |

### 8.2 Retries

Stations retry `503`, `429` and network errors with exponential backoff, from 5 seconds up to
10 minutes, with jitter. They never retry `4xx` other than `429` without a change.

### 8.3 Offline

**Decided (ADR-029 decision 16.6):** when the Wharf is unreachable, gateways and Stations
queue locally, ship-to-ship mail continues, and users see "Server unreachable" after 1 hour.

**Working design:**

- **Station side:** confirmations, deletes, flags and usage stay queued on the Station until
  an exchange answer lists them in `results`. Pushes wait. The last limits stay in force.
- **Wharf side:** answer entries stay until acknowledged by `ack_cursor`. They are kept for
  `cursor_keep` (default 30 days) after they were first sent. A Station that comes back with
  an older `ack_cursor` gets `422 cursor_expired`; it then exchanges with `ack_cursor: null`
  and the Wharf sends a full manifest of current Available entries and limits, with no
  statuses older than `cursor_keep`.
- **mailcow unreachable:** pulls and pushes are `503`. The exchange still answers what the
  Wharf holds.
- **Harbormaster unreachable:** nothing here changes; the Wharf uses the last limits and
  grants it received ([HARBORMASTER_API.md](HARBORMASTER_API.md) section 6).

### 8.4 Named defaults

| Name | Default |
|---|---|
| `exchange_interval` | 5 minutes |
| `exchange_max_entries` | 500 |
| `exchange_replay_keep` | 24 hours |
| `cursor_keep` | 30 days |
| `directory_delta_keep` | 30 days |
| `usage_after_grant_keep` | 30 days |
| `item_max_bytes` | 25 MiB |

All are tunable and lab placeholders until the owner sets them.

## 9. Fixtures

Example requests and answers, one file each, in [fixtures/gateway/](fixtures/gateway/). Each
file is `{"description", "request": {"method", "path", "headers", "body"}, "response":
{"status", "headers", "body"}}`; placeholder values use the `<kind>` style of the Station's
Wharf vectors. They become Station test vectors when the routes exist.

| Fixture | Shows |
|---|---|
| [api-versions.json](fixtures/gateway/api-versions.json) | Version discovery (2.3) |
| [version-unsupported.json](fixtures/gateway/version-unsupported.json) | A version the Wharf does not speak |
| [exchange-first.json](fixtures/gateway/exchange-first.json) | First exchange: Available with both versions, limits, full directory |
| [exchange-ack.json](fixtures/gateway/exchange-ack.json) | Next exchange: ack, confirmation, delete, usage, a status, a delta |
| [exchange-cursor-expired.json](fixtures/gateway/exchange-cursor-expired.json) | Back after `cursor_keep` |
| [item-pull.json](fixtures/gateway/item-pull.json) | Pull the OMail version by account and content ID |
| [item-pull-unlisted.json](fixtures/gateway/item-pull-unlisted.json) | Content not listed for this account on this Station |
| [item-push.json](fixtures/gateway/item-push.json) | Push and the Wharf receipt |
| [item-push-repeat.json](fixtures/gateway/item-push-repeat.json) | Same push again |
| [item-push-relay-refused.json](fixtures/gateway/item-push-relay-refused.json) | A relayed item the Wharf does not accept: the relay learns no reason |
| [item-push-mismatch.json](fixtures/gateway/item-push-mismatch.json) | Body does not match the item ID |
| [item-push-over-budget.json](fixtures/gateway/item-push-over-budget.json) | Budget used up |

## 9a. Implementation milestones

Bounded steps, each its own issue, in the order of the owner's version plan (ADR-029
decision 16.16):

| Step | Wharf version | Needs |
|---|---|---|
| `api-versions`, the version header and error codes on every Station route | 0.1 | nothing |
| Item push with the Wharf receipt, into the outbound queue to mailcow | 0.1 | done (#178), without budgets |
| Exchange with `available` and `statuses`, cursors and replay | 0.1 | IMAP pickup (#107), queue rows by mailcow reference (#106) |
| Item pull by content ID, Original and OMail versions | 0.1 | trimming rules (ADR-029 Open) |
| Directory deltas in the exchange | 0.2 | delta format (Open 3) |
| First contact and Internet Station login check | 0.2 | Open 4 |
| Limits and usage in the exchange; usage to Harbormaster | 0.3 | Harbormaster |

The Station side turns the fixtures into vectors for its mock Wharf
(`oceanmail-station` `tests/vectors/wharf/`) as each step lands.

## 10. Open

1. **The transport choice** (2.1) is proposed, not decided, until the owner accepts this spec.
2. **Receipt signing key** (omail-object OPEN-10): proposed in #178. The Wharf has one Ed25519
   key for receipts, published in the Wharf key record that the directory key signs.
3. **Directory delta record format** (section 7), with address entries and hidden users.
4. **First contact by claim** (ADR-029 decision 15), the Internet Station's login check
   through the Wharf (decision 13), and the **first sign-in from a boat Station** through the
   Wharf with its result and revocation reaching the Station (#134, ADR-013 owner amendments,
   section C): to be added to these specs by #134, for gateway 0.2.
5. **Resumable push** for large Original attachments (5.3), and **resumable pull** (5.1). Pull
   resume needs either a sealed build the Wharf keeps for a while, which needs an owner answer
   against ADR-029 decision 10, or deterministic sealing toward a Station, which is an ADR-022
   change with a crypto review.
6. **Flag sync from mailcow to Stations** (SYNC.md open question 4): 0.1 sends flags only from
   Stations to the Wharf.
7. **Address book backup, spam reports and blocks** from Stations (decision 14, 16.7): routes
   not in 0.1.
8. **The `summary` inner format** follows omail-object `notice`, still PROPOSED.
9. **Relayed mail whose sender left meanwhile.** An item signed while the sender's grant on the
   origin Station was active can reach the Wharf through relays after the grant ended. 0.1
   refuses it (5.2); a time inside the object is the origin Station's own word. Whether to
   accept it for a while, as `usage_after_grant_keep` does for usage, is open.
10. **Station-side change**: the Station's v0 contract reads `{"error": text}` and acts on
   status only; 0.1 adds `code`. No backward compatibility is needed before 1.0.
11. **Station signing key in the key record.** Settled: key record v2 (`KEY_DIRECTORY.md`,
   #163) carries the Station's Ed25519 signing key. Push (5.2) checks sender signatures
   against it; a Station must submit a signing key before items it signs are accepted.
