# The Wharf as the sync conduit (design note)

Status: **design note, not implemented.** Written against project
[ADR-027](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-027-server-split-mailcow-wharf-web-database.md)
and [ADR-029](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-029-internet-station-and-wharf-translator.md),
both **PROPOSED**, and the product ruling of 2026-12-17 in the project's `DECISIONS.md`.
Nothing here takes effect until those ADRs are accepted; if acceptance changes a decided
point, this note changes with it. Issue: #41.

This note does not decide anything. Points marked **Decided** come from ADR-027, ADR-029
or `DECISIONS.md`. Points marked **Working design** are proposals for review. Everything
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
   on disk until the custody decision, deferred to Server 0.5 by decision 9). The master
   user stays; per-user authentication is revisited only if a need appears (decision 10).
5. **New mail reaches the Wharf only over IMAP, after mailcow has filed it**
   (`DECISIONS.md`, 2026-12-17, answering open question 3). The lab intake that took a copy
   of user mail from mailcow is removed (owner Q63, #120). Queue rows from IMAP pickup carry the mailcow reference (account, folder,
   `UIDVALIDITY`, UID).
6. **The Wharf stores no mail** (ADR-029 decision 10 and Consequences, answering open
   question 7): no transient body copy; it reads from mailcow on request. The OMail
   (trimmed) version of a message is built on request from the Original (decision 8).
7. **Clients only talk to Stations** (ADR-029 decision 1). Users ashore use an Internet
   Station, which reaches mailcow through the Wharf over the gateway protocol (decision 2).

```text
Internet <--SMTP--> mailcow (filtering, mailbox = never-deleted copy)
                       |  ^
     IMAP, master user |  |  SMTP submission (decided, ADR-027 decision 8, #39)
     (decided, #36)    v  |
                     the Wharf (sync state, delivery queue; stores no mail)
                       |  ^
     Station listener  v  |  mutual TLS (ADR-023)
                     Stations (synced replicas)
```

## What the Wharf reads from mailcow, and when

- **What:** the messages, UIDs and flags of each account's mailcow mailbox, over IMAP as
  the master user. #36 is the first slice: list a mailbox's UIDs and fetch one message,
  read only.
- **When:** open. Candidates are a poll per account or IMAP IDLE or NOTIFY on a held
  connection. The 2026-12-17 ruling allows starting with a per-account poll whose interval
  is a named, tunable default.
- **Which folders:** Inbox, Sent and Trash; no user folders in 1.0 (ADR-029 decision 16.2).
  Over radio nothing is folder-synced; Inbox and Sent sync with mailcow only when the
  client or the Station has Internet. Whether Junk reaches Stations is not decided.

## How new mail and flag changes reach Stations

- **Decided (2026-12-17):** mailcow files the message in the mailbox after its filtering
  (decision 4), and the Wharf learns of it only by reading the mailbox over IMAP. The
  earlier working design, a Postfix transport or BCC to the LMTP intake, is rejected for
  user mail: mailcow's BCC is sent by Rspamd during the milter scan, independently of
  Dovecot delivery, so a full quota, a Sieve discard or a failure after the milter would
  leave the intake copy as the only one. The owner then removed the intake and its lab
  example (Q63, #120).
- **Queue:** the Wharf turns a new message into `station_delivery_queue` rows, one per
  active Station of the account, as `mail::store::deliver_inbound` does today. #70 made
  the queue follow grant changes (cancel on departure or revocation, fill on activation
  within a per-Station window). Since #106 a row references the mailcow message (account,
  folder, `UIDVALIDITY`, UID), and the activation fill reads the mailcow mailbox over IMAP,
  outside the grant transaction (ARCHITECTURE.md, "Queue rows reference the mailcow
  message"). This note does not restate those rules. The IMAP pickup into the queue is
  `mail::pickup` (#107): a poll, INBOX only.
- **Transfer to Stations** is not implemented. It will use the encrypted gateway API
  over the ADR-023 mutual-TLS identity (ADR-025); it is never OCP. The proposed spec is
  [GATEWAY_API.md](GATEWAY_API.md) (#2). A Station asks for the
  Original or the OMail version of a message by its item ID (ADR-029 decisions 8 and 9).
- **Flag changes** (seen, flagged, deleted-flag) made in mailcow: open. The queue holds
  whole messages today; whether flag changes travel as queue rows of their own kind, or as
  a per-Station sync cursor, is not decided.

## How Station-side changes go back

- Station-side changes are flags, the user's delete flag and moves between folders.
  Delete notices ride the manifest exchange by radio; read and star flags wait for the
  next Internet sync (ADR-029 decision 16.3). The Wharf writes them to mailcow over the
  same IMAP connection; that write path is #103 and is not implemented (#36 is read only).
- **Conflicts (ADR-029 decision 6):** a delete or a folder move wins over flag changes.
  Between two changes of the same kind, the one that reaches mailcow last wins. Flags
  merge where possible (read anywhere means read).
- **Delete and tombstone rules** are the owner's rules from project #112, recorded in
  `docs/ARCHITECTURE.md` by #71 (from #56): only the user changes processed mail, unsend is narrow,
  tombstones are housekeeping and need Wharf agreement. This note does not restate them.
- **Mail sent from a Station** goes to mailcow by authenticated SMTP submission as a
  dedicated relay account (ADR-027 decision 8, #39), grid-to-grid mail included (ADR-029
  decision 10). The Wharf files Station-sent mail in the user's mailcow Sent folder
  (ADR-029 decision 16.3); that filing is not implemented.

## What the Wharf stores itself

**State only, not a second mail copy.** Under decision 5 the Wharf keeps what it needs to
run the sync, for example:

- per account and folder: the mailcow `UIDVALIDITY` and the highest UID seen, which only
  finds new mail; and the highest `MODSEQ` seen if flags sync, since detecting flag
  changes made in mailcow needs CONDSTORE/QRESYNC on Dovecot (open question 4);
- per Station: the delivery queue (#70) and, if flag sync needs one, a sync cursor;
- audit rows with size and SHA-256 only, as today.

Bodies pass through the Wharf on their way to a Station but are not stored: the Wharf
reads them from mailcow on request (ADR-029). The exact state schema is open and belongs
to the code issues below.

## What happens to today's `mail/store.rs` mailbox

`mail::store::deliver_inbound` files a message in `mailbox_messages` (PostgreSQL). Since
#120 (owner Q63) nothing in the service calls it, and no client route reads the table. Under decision 5 that table stops
being the never-deleted copy:

- it goes away: the Wharf stores no mail (ADR-029), so Stations are served straight
  from mailcow (#106, #107);
- the "delete only user-flagged items" rule of #25 applies to the mailcow mailbox (#103);
- the at-rest sealing from #62 protects lab rows only. Whether the copy in mailcow is
  encrypted at rest, and how, is open under #22;
- the client message API (`GET /v0/me/messages` and `.../raw`) is removed (owner Q63,
  #120): under ADR-029 decision 1 clients never talk to the Wharf.

## Open questions

Numbers are kept so earlier references stay valid; answered questions say where.

1. When the Wharf reads mailcow: poll or IDLE/NOTIFY. Open; a per-account poll with a
   named, tunable interval may come first (2026-12-17 ruling).
2. Which mailcow folders are synced to Stations. **Answered:** Inbox, Sent and Trash, no
   user folders in 1.0 (ADR-029 decision 16.2). Still open: Junk, and whether Sent and
   other folders reach the Internet Station (ADR-029 "Open").
3. LMTP intake, IMAP, or both. **Answered:** IMAP only, after filing (2026-12-17).
4. How flag changes travel to Stations: queue rows or a sync cursor. Either way, finding
   them in mailcow needs `MODSEQ` (CONDSTORE/QRESYNC), not only the highest UID. Open.
5. The write path and the conflict rule. **Conflict rule answered** (ADR-029 decision 6);
   the write path is #103.
6. Whether Station-sent mail is filed in the user's mailcow Sent folder. **Answered:** the
   Wharf files it (ADR-029 decision 16.3).
7. Whether `mailbox_messages` stays as a transient copy. **Answered:** no, the Wharf
   stores no mail (ADR-029). `station_delivery_queue.message_id` references
   `mailbox_messages (id)` with `ON DELETE CASCADE` (migration 0005), so queue rows need
   the mailcow reference instead (account, folder, `UIDVALIDITY`, UID). Done in #106:
   rows carry it, and the `message_id` form stays for lab rows only.
8. Client access and per-user IMAP auth. **Answered:** clients only talk to Stations
   (ADR-029 decision 1); the master user stays (ADR-027 decision 10).

## Follow-up code issues

Existing, covering part of this note:

| Issue / PR | Covers |
|---|---|
| #36 | read mailcow over IMAP as the master user (first slice, read only) |
| #38 | mailcow as the mail edge (its lab intake example removed by #120) |
| #39 | Internet-bound mail to mailcow by SMTP submission |
| Forgejo #19 | outbound queue in front of #39: sealed storage, per-recipient results, retries in the database |
| #43 | in-process IMAP, SMTP and HTTP fakes for tests |
| #62 (merged) | encrypt the lab mailbox at rest (lab rows only; the table goes with #106) |
| #70 (merged) | delivery queue follows grant changes |
| #71 (PR, merged) | delete and tombstone rules (docs), replacing #56 |
| #25 (closed), #22 | protect (#103 for mailcow) and encrypt (open, #22) the never-deleted copy, now in mailcow |
| #103, #106, #107 | write-back to mailcow, queue rows that reference mailcow, IMAP pickup |

Proposed, to be opened once ADR-027 is accepted and the open questions above are
answered:

- **Sync state:** tables for per-account, per-folder IMAP sync state (`UIDVALIDITY`,
  highest UID, and `MODSEQ` if flags sync) and the change-detection loop that fills the
  delivery queue from mailcow. Now filed as #107, with the queue re-keying as #106.
- **Flag sync to Stations:** carry mailcow flag changes to each Station (after question 4).
- **Station changes to mailcow:** now filed as #103.
- **Client API:** removed by #120 (owner Q63).
