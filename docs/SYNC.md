# The Wharf as the sync conduit (design note)

Status: **design note, not implemented.** Written against project
[ADR-027](https://github.com/OceanMail/oceanmail-project/pull/116) as **PROPOSED**
(project PR #116, head `4ba2a64`). Nothing here takes effect until ADR-027 is accepted;
if acceptance changes a decided point, this note changes with it. Issue: #41.

This note does not decide anything. Points marked **Decided** come from ADR-027.
Points marked **Working design** are ADR-027's own proposals for review. Everything
else is listed under [Open questions](#open-questions).

## Decided (ADR-027, proposed)

1. **The never-deleted copy lives in the mailcow mailbox** (decision 5). ADR-015's Server
   copy of each user's mail is that user's mailcow mailbox, not a table in the Wharf's
   database.
2. **Stations hold synced replicas** of that mailbox (decision 5).
3. **The Wharf is the sync conduit** between the mailcow mailbox and the Stations
   (decision 5). The Wharf never speaks OCP (ADR-025). ADR-027 does not say in so many
   words that Stations never talk to mailcow; this note reads that from decisions 2 and 5.
4. **The Wharf reads mailcow over IMAP as a Dovecot master user** (decision 6), with TLS
   whenever the connection leaves the host. mailcow runs unmodified; OceanMail settings go
   only in update-safe override files. The credential is a Server key under Q25 (lab only
   on disk until the custody decision). Whether the Wharf should authenticate per user
   instead is to be revisited near Wharf 1.0.

```text
Internet <--SMTP--> mailcow (filtering, mailbox = never-deleted copy)
                       |  ^
     IMAP, master user |  |  SMTP submission (working design, #39)
     (decided, #36)    v  |
                     the Wharf (sync state, delivery queue; no second mail copy)
                       |  ^
     Station listener  v  |  mutual TLS (ADR-023)
                     Stations (synced replicas)
```

## What the Wharf reads from mailcow, and when

- **What:** the messages, UIDs and flags of each account's mailcow mailbox, over IMAP as
  the master user. #36 is the first slice: list a mailbox's UIDs and fetch one message,
  read only.
- **When:** open. Candidates are a poll per account, IMAP IDLE or NOTIFY on a held
  connection, or a trigger from the mail intake below. None is chosen.
- **Which folders:** open. At least the inbox; whether Sent, user folders or Junk are
  synced to Stations is not decided.

## How new mail and flag changes reach Stations

- **Working design (ADR-027):** mailcow hands grid-bound mail to the Wharf mail intake
  after its filtering (decision 4), by a Postfix transport to the LMTP intake (same host or
  private network; SMTP with TLS across hosts). #38's lab example
  ([examples/mailcow/](examples/mailcow/README.md)) does this with a per-account
  recipient BCC map and a transport for the intake domain only.
- **Open:** how that hand-off relates to the copy in the mailbox. Either mailcow files the
  message in the mailbox and the Wharf learns of it over IMAP, or mailcow both files it
  and passes it to the intake. Under decision 5 the mailbox copy must exist either way;
  the intake must not become the only copy. #38's example takes the second option, and
  it does not meet that: mailcow's BCC is sent by Rspamd during the milter scan,
  independently of Dovecot delivery, so a full quota, a Sieve discard or a failure after
  the milter leaves the intake copy as the only one
  ([the example's gaps](examples/mailcow/README.md#what-this-example-does-not-do)). The
  first option, an IMAP hand-off after the mailbox has filed the message, does not have
  that gap. Which option production uses, and how the two copies are kept from
  disagreeing, stays open.
- **Queue:** the Wharf turns a new message into `station_delivery_queue` rows, one per
  active Station of the account, as `mail::store::deliver_inbound` does today. #55 makes
  the queue follow grant changes (cancel on departure or revocation, fill on activation
  within a per-Station window); under ADR-027 its fill reads the mailcow mailbox (#36)
  instead of `mailbox_messages`. This note does not restate those rules.
- **Transfer to Stations** is not implemented. It will use a standard Internet protocol
  over the ADR-023 mutual-TLS identity, to be chosen (ADR-025 point 4); it is never OCP.
- **Flag changes** (seen, flagged, deleted-flag) made in mailcow: open. The queue holds
  whole messages today; whether flag changes travel as queue rows of their own kind, or as
  a per-Station sync cursor, is not decided.

## How Station-side changes go back

- **Open.** Station-side changes are flags, the user's delete flag and moves between
  folders. The Wharf would write them to mailcow over the same IMAP connection, but no
  write path is designed: #36 is read only.
- **Conflicts:** open. When the same message changes on a Station and in mailcow (or on two
  Stations) before a sync, no rule picks the winner.
- **Delete and tombstone rules** are the owner's rules from project #112, recorded in
  `docs/ARCHITECTURE.md` by #71 (from #56): only the user changes processed mail, unsend is narrow,
  tombstones are housekeeping and need Wharf agreement. This note does not restate them.
- **Mail sent from a Station** to the Internet goes to mailcow by authenticated SMTP
  submission (working design, #39). Whether a copy is also filed in the user's mailcow
  Sent folder, and by whom, is open.

## What the Wharf stores itself

**State only, not a second mail copy.** Under decision 5 the Wharf keeps what it needs to
run the sync, for example:

- per account and folder: the mailcow `UIDVALIDITY` and the highest UID seen, which only
  finds new mail; and the highest `MODSEQ` seen if flags sync, since detecting flag
  changes made in mailcow needs CONDSTORE/QRESYNC on Dovecot (open question 4);
- per Station: the delivery queue (#55) and, if flag sync needs one, a sync cursor;
- audit rows with size and SHA-256 only, as today.

Bodies may still pass through the Wharf on their way to a Station. #49 makes that copy
**transient**: kept only until every active Station of the account has the message, plus
a grace period, and picked up again from mailcow when a Station is added or re-enabled.
The exact state schema is open and belongs to the code issues below.

## What happens to today's `mail/store.rs` mailbox

Today `mail::store::deliver_inbound` files each inbound message in `mailbox_messages`
(PostgreSQL) and the client API reads it from there. Under decision 5 that table stops
being the never-deleted copy:

- it becomes the transient Wharf copy of #49, or goes away if Stations can be served
  straight from mailcow;
- #25 (protect the copy; delete only user-flagged items) moves to the mailcow mailbox,
  as #49 already notes;
- #45 (PR; encrypt stored mail at rest) then protects a short-lived cache. Whether the
  copy in mailcow is encrypted, and how, is still open under #22;
- the client API `GET /v0/me/messages` reads from here today. Where clients read mail
  under ADR-027 is the open **client access** point in ADR-027 (options A and B from
  project #112).

## Open questions

1. When the Wharf reads mailcow: poll, IDLE/NOTIFY, or triggered by the intake.
2. Which mailcow folders are synced to Stations.
3. Whether new mail reaches the Wharf through the LMTP intake, through IMAP, or both, and
   how the two are kept from disagreeing.
4. How flag changes travel to Stations: queue rows or a sync cursor. Either way, finding
   them in mailcow needs `MODSEQ` (CONDSTORE/QRESYNC), not only the highest UID.
5. The write path for Station-side changes back to mailcow, and the conflict rule.
6. Whether Station-sent mail is filed in the user's mailcow Sent folder.
7. Whether `mailbox_messages` stays as the transient copy (#49) or is removed. Either
   way, `station_delivery_queue.message_id` references `mailbox_messages (id)` with
   `ON DELETE CASCADE` (migration 0005). If the table goes, or #55's fill reads mailcow
   directly, queue rows need a reference to the mailcow message instead (account,
   folder, `UIDVALIDITY`, UID).
8. Client access (ADR-027 open point) and per-user IMAP auth near Wharf 1.0.

## Follow-up code issues

Existing, covering part of this note:

| Issue / PR | Covers |
|---|---|
| #36 | read mailcow over IMAP as the master user (first slice, read only) |
| #38 | mailcow as the mail edge, transport to the Wharf intake |
| #39 | Internet-bound mail to mailcow by SMTP submission |
| Forgejo #19 | outbound queue in front of #39: sealed storage, per-recipient results, retries in the database |
| #43 | in-process IMAP, SMTP and HTTP fakes for tests |
| #49 | make the Wharf's stored mail copy transient |
| #45 (PR) | encrypt stored mail at rest (then a short-lived cache) |
| #55 (PR) | delivery queue follows grant changes |
| #71 (PR, merged) | delete and tombstone rules (docs), replacing #56 |
| #25, #22 | protect and encrypt the never-deleted copy, now in mailcow |

Proposed, to be opened once ADR-027 is accepted and the open questions above are
answered:

- **Sync state:** tables for per-account, per-folder IMAP sync state (`UIDVALIDITY`,
  highest UID, and `MODSEQ` if flags sync) and the change-detection loop that fills the
  delivery queue from mailcow. This includes re-keying `station_delivery_queue` (see open
  question 7).
- **Flag sync to Stations:** carry mailcow flag changes to each Station (after question 4).
- **Station changes to mailcow:** an IMAP write path for flags, delete flags and moves,
  with the conflict rule (after question 5).
- **Client API source:** point `GET /v0/me/messages` at the chosen source, or retire it
  (after the client access decision).
