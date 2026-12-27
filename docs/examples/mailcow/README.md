# mailcow as the mail edge (lab example)

Lab example only, for issue #38. Written against project
[ADR-027](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-027-server-split-mailcow-wharf-web-database.md)
and [ADR-029](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-029-internet-station-and-wharf-translator.md),
both **PROPOSED**. Not a production configuration.

mailcow is the public SMTP/MX edge and the Internet mailbox. It runs **unmodified**:
every OceanMail setting below is in an update-safe file or in mailcow's own settings,
never in mailcow's tracked files (ADR-027 decision 6).

```text
Internet --SMTP--> mailcow Postfix + Rspamd (filtering)
                     `-- Dovecot: alice@oceanmail.test mailbox = never-deleted Server copy
                                   |
                                   `-- read by the Wharf over IMAP, after filing (#107)
```

New user mail reaches the Wharf only by reading the user's mailcow mailbox over IMAP
after Dovecot has filed it (the 2026-12-17 ruling in the project's `DECISIONS.md`,
answering [SYNC.md](../../SYNC.md) open question 3). mailcow does not send user mail to
the Wharf in any other way. The earlier lab intake, which took a BCC copy from mailcow,
is removed (owner Q63, #120). The IMAP pickup is #107.

## Files

| File here | Goes to (mailcow) | What it does |
|---|---|---|
| [extra.cf](extra.cf) | `data/conf/postfix/extra.cf` | message size limit; it is mailcow's global limit, so it caps **every** mailbox on that mailcow (mailcow's default is 100 MiB) |

## Setup

1. In mailcow, add `oceanmail.test` as a mail domain and one mailbox per OceanMail
   account (UI, or the mailcow API, which ADR-027 keeps for provisioning only).
2. Copy `extra.cf` into mailcow, then `docker compose restart postfix-mailcow`.

## Notes

- **Filtering order.** Rspamd runs as a milter before Postfix queues the message, so a
  rejected message never reaches the mailbox. Mail that mailcow accepts but files as Junk
  is in the mailbox; whether Junk reaches Stations is open ([SYNC.md](../../SYNC.md)
  question 2).
- **Reading the mailbox.** The Wharf reads the mailbox over IMAP as a Dovecot master user
  (#36). mailcow's static master user is set in `mailcow.conf`
  (`DOVECOT_MASTER_USER`, `DOVECOT_MASTER_PASS`); that credential is a Server key under
  Q25, lab only until the HSM custody decision (ADR-027 decisions 3 and 9). The master
  user stays the access method (decision 10).
- **Outbound mail** to the Internet goes to mailcow by authenticated SMTP submission (#39, ADR-027 decision 8).
- **Credentials.** Who holds and who rotates the DKIM key, the relay password, the master
  password and the mailcow API key (owner decision Q62: the Operator, yearly and on any staff
  change; the API key moves to Harbormaster) is in
  [ARCHITECTURE.md](../../ARCHITECTURE.md#mailcow-credentials-custody-and-rotation-owner-decision-q62-5).
  No file in this example holds a credential.
