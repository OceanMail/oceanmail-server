# mailcow as the mail edge (lab example)

Lab example only, for issue #38. Written against project
[ADR-027](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-027-server-split-mailcow-wharf-web-database.md)
and [ADR-029](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-029-internet-station-and-wharf-translator.md),
both **PROPOSED**. Not a production configuration.

**The BCC map below is lab only and is not a path for user mail.** The 2026-12-17 ruling
in the project's `DECISIONS.md` (answering [SYNC.md](../../SYNC.md) open question 3) says new
user mail reaches the Wharf only by reading the user's mailcow mailbox over IMAP after
Dovecot has filed it. Production mailcow config does not BCC or transport user mail to the
Wharf intake, and nothing in production fills the Station delivery queue from the intake.
The IMAP pickup is #107. The parts of this example that stay valid for production are the
mailcow domain and mailboxes (step 1), the size limit in `extra.cf` and the master-user
note below.

mailcow is the public SMTP/MX edge and the Internet mailbox. It runs **unmodified**:
every OceanMail setting below is in an update-safe file or in mailcow's own settings,
never in mailcow's tracked files (ADR-027 decision 6).

```text
Internet --SMTP--> mailcow Postfix + Rspamd (filtering)
                     |-- Dovecot: alice@oceanmail.test mailbox = never-deleted Server copy
                     `-- BCC copy alice@wharf.oceanmail.test --LMTP--> the Wharf intake
                                                                 -> station_delivery_queue
```

**What this guarantees, and what it does not (ADR-027 decision 5, Q26b).** The public
domain is never routed away from Dovecot: every message mailcow accepts goes to the
user's mailbox exactly as for any mailcow domain, and the Wharf intake only ever gets a
**copy**. That does **not** make the intake copy depend on the mailbox copy. mailcow's
BCC map is not a Postfix `recipient_bcc_maps` entry; it is an Rspamd postfilter
(`BCC` in `data/conf/rspamd/lua/rspamd.local.lua`) that submits a separate message to
Postfix port 591 during the milter scan, before Postfix has accepted the original and
before Dovecot delivers it. So the intake can hold a message the mailbox does not have
(see [the gaps below](#what-this-example-does-not-do)), which decision 5 rules out for
production. That gap is why the 2026-12-17 ruling picks IMAP after filing and rejects
the intake for user mail; this lab example keeps the intake only to exercise the LMTP code
until a separate issue retires or repurposes it.

## Files

| File here | Goes to (mailcow) | What it does |
|---|---|---|
| [custom_transport.pcre](custom_transport.pcre) | `data/conf/postfix/custom_transport.pcre` | routes the intake domain `wharf.oceanmail.test` to the Wharf LMTP intake |
| [extra.cf](extra.cf) | `data/conf/postfix/extra.cf` | message size limit in step with `OCEANMAIL_MAX_MESSAGE_BYTES`; it is mailcow's global limit, so it caps **every** mailbox on that mailcow (mailcow's default is 100 MiB) |
| [docker-compose.override.yml](docker-compose.override.yml) | `docker-compose.override.yml` | lab only: runs the Wharf where Postfix can reach its loopback intake |

## Setup

1. In mailcow, add `oceanmail.test` as a mail domain and one mailbox per OceanMail
   account (UI, or the mailcow API, which ADR-027 keeps for provisioning only). Do **not**
   add `wharf.oceanmail.test` as a mailcow domain: it exists only as a transport target.
2. For each account, add a recipient BCC map from the mailbox address to the intake
   address with the same local part, in the admin UI (Configuration > Mail setup > BCC)
   or the API:

   ```sh
   curl -sS -X POST https://mail.oceanmail.test/api/v1/add/bcc \
     -H "X-API-Key: $MAILCOW_API_KEY" -H 'Content-Type: application/json' \
     -d '{"local_dest":"alice@oceanmail.test","bcc_dest":"alice@wharf.oceanmail.test","type":"rcpt","active":"1"}'
   ```

   The intake maps `alice@wharf.oceanmail.test` to account `alice` (and
   `name+tag@` to `name`), because `OCEANMAIL_MAIL_DOMAIN` is set to the intake domain.
   Add the map only for an account that exists and is enabled in the Wharf, and remove it
   when the account goes: the intake answers `550 5.1.1` for unknown or disabled
   accounts, and mailcow would bounce that copy to the original sender. The BCC goes out
   with the original envelope sender, so that bounce also shows the external sender the
   intake address (`alice@wharf.oceanmail.test`).
3. Copy the three files above into mailcow, then `docker compose up -d`
   (or `docker compose restart postfix-mailcow` after changing only the Postfix files).

## What this example does not do

- **Keep the intake from holding the only copy.** The BCC is sent from Rspamd during
  the milter scan, independently of Dovecot delivery (above). The intake copy exists
  without a mailbox copy when Dovecot refuses the original (quota full), when a user
  Sieve rule discards it, or when the original fails after the milter (the client drops
  before the end-of-DATA reply, or a later Postfix stage refuses it). Decision 5 needs
  this ruled out, so production does not use this hand-off (2026-12-17 ruling, above).
- **An intake copy of every filed message.** mailcow sends the BCC only when Rspamd's
  action is `no action`, `add header` or `rewrite subject`, or on a pre-result accept.
  A message Rspamd scores higher but that the user's settings still deliver reaches the
  mailbox with no intake copy: the opposite gap.
- **Filtering order.** Rspamd runs as a milter before Postfix queues the message, so a
  rejected message reaches neither the mailbox nor the intake. Mail that mailcow accepts
  but files as Junk still gets an intake copy; whether Junk reaches Stations is open
  ([SYNC.md](../../SYNC.md) question 2).
- **Private network or another host.** The intake is plaintext and binds to loopback
  only. ADR-027's working design allows LMTP on a private network and SMTP with TLS
  across hosts; both need a Wharf listener change that is not part of #38.
- **Reading the mailbox.** The Wharf reads the mailbox over IMAP as a Dovecot master user
  (#36). mailcow's static master user is set in `mailcow.conf`
  (`DOVECOT_MASTER_USER`, `DOVECOT_MASTER_PASS`); that credential is a Server key under
  Q25, lab only until the HSM custody decision (ADR-027 decisions 3 and 9). The master
  user stays the access method (decision 10).
- **Outbound mail** to the Internet goes to mailcow by authenticated SMTP submission (#39, ADR-027 decision 8).
