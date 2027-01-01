# Backup and restore of a Wharf

Status: runbook for the lab Wharf (#145). The policy is ADR-029 decision 16.15: nightly
encrypted backups to a second provider and site, a monthly restore test, and backup keys also
kept offline. **Where** backups go is not covered here. All names, paths and hosts below are
placeholders.

`tests/backup_restore.rs` restores a Wharf with `pg_dump` and `pg_restore` and checks that it
still works. It runs in CI, in the job that has PostgreSQL.

## 1. What makes up a Wharf

| Part | Where (setting) | Holds |
|---|---|---|
| PostgreSQL database | `OCEANMAIL_DATABASE_URL` | accounts, Stations and their certificates, grants, the delivery and outbound queues, sealed mail rows, wrapped account content keys, key-directory records, the audit trail, the migration history |
| Mail key | `OCEANMAIL_MAIL_KEY_FILE` | the key that wraps every account's content key (`account_mail_keys.mail_key_id` names it) |
| Station CA directory | `OCEANMAIL_STATION_CA_DIR` (`ca.key`, `ca.pem`) | the CA that issued every Station certificate and that signs the Station listener's Server certificate |
| Key-directory key directory | `OCEANMAIL_KEY_DIRECTORY_DIR` | the Ed25519 key that signs the key directory and Band 1 promotion records |
| Wharf key directory | `OCEANMAIL_WHARF_KEYS_DIR` (`sealing.key`, `signing.key`, `record.json`) | the keys that Stations seal mail to and that sign the Wharf's receipts |
| mailcow credential files | `OCEANMAIL_MAILCOW_SMTP_PASSWORD_FILE`, `OCEANMAIL_MAILCOW_IMAP_MASTER_PASSWORD_FILE`, `OCEANMAIL_MAILCOW_API_KEY_FILE`, and their `*_CA_FILE` | the Wharf's mailcow logins (see ARCHITECTURE.md, "mailcow credentials") |
| Environment | the service unit or env file | every `OCEANMAIL_*` setting |

The Wharf stores no mail of record. Under ADR-027 the never-deleted copy is in mailcow, and
mailcow is backed up with mailcow's own tools, not here. The Station listener's Server
certificate is not backed up: `serve` issues a new one from the CA at start.

### Which parts are useless without which

- **Database without the mail key:** the sealed mail rows and the outbound queue cannot be
  opened. The test shows this: with another mail key, the restored message does not open. Keep
  every mail key that any kept backup was made under, for as long as that backup is kept.
- **Database without the CA directory:** every Station certificate is still on record but
  nothing can verify it. A new CA means every Station registers again.
- **CA directory without the database:** the Wharf knows no Station; certificates it issued are
  refused (the database record decides, not the certificate).
- **Key-directory key without the database:** the key still signs, but the records it signed
  are gone. Without the key, the records cannot be extended and Stations that pinned it refuse a
  new one.
- **Wharf keys:** if they are lost, mail that Stations have sealed but not yet pushed cannot be
  opened. New keys need `wharf-keys init`, and their first record has serial 1, which Stations
  that hold a higher serial do not take. Keep the backup.
- **Credential files:** can be issued again in mailcow (ARCHITECTURE.md, "Changing one"). They
  are not needed to read the backup.

The mail key, the CA key, the key-directory key and the Wharf keys are Server keys (Q25). Back them up
encrypted and separately from the database dump, and keep the backup keys offline (decision
16.15).

## 2. Backup

1. Copy the key files and directories (mail key, CA directory, key-directory directory,
   credential files) when they change. They are small and rarely change. The database is what
   is backed up nightly.
2. Dump the database while `serve` runs. `pg_dump` takes a consistent snapshot, so the
   Wharf does not need to stop:

   ```sh
   pg_dump --format=custom --no-owner --no-privileges \
     --file wharf-YYYYMMDD.dump --dbname "$OCEANMAIL_DATABASE_URL"
   ```

3. Encrypt the dump and the key copies before they leave the host. Record the time of the dump
   with the file: section 4 needs it.

## 3. Restore

Order matters: the Wharf must not talk to users, Stations or mailcow before the steps in
section 4 are done.

1. Stop `serve` if it runs. Create an empty database and an owner for it.
2. Restore the dump:

   ```sh
   pg_restore --no-owner --no-privileges --exit-on-error \
     --dbname "postgres://<owner>@<host>/<database>" wharf-YYYYMMDD.dump
   ```

3. Put back the mail key, the CA directory and the key-directory directory, owner-only (the
   loaders refuse loose permissions). They must be the ones the dump was made with.
4. Keep **client ingress closed**: `OCEANMAIL_LISTEN` is loopback only, so close the reverse
   proxy or firewall rule that forwards users to it. `serve` mounts the account and mail routes
   whenever it runs, and a restored database can hold accounts and sessions that were shut off
   after the dump.
5. Do the operator steps of section 4 that need no running `serve`: the `account`, `station`,
   `home`, `keys` and `outbound` commands work on the database directly.
6. Start `serve` with the **Station listener off** (leave `OCEANMAIL_STATION_LISTEN` unset) and
   **mailcow SMTP off** (leave `OCEANMAIL_MAILCOW_SMTP_HOST` unset). The migrations are already
   recorded in the restored database, so none run again.
7. Finish section 4, then restart `serve` with the full configuration and open client ingress.

## 4. State that moved on after the dump

Everything after the dump time is gone from the restored database. For each kind:

| After the dump | After the restore | What the operator does |
|---|---|---|
| A Station was **revoked** | It is live again: its old certificate works | **Before opening the Station listener**, run `oceanmail-server station revoke <call sign>` again for every Station revoked since the dump time. The test shows the revoked Station connecting to a restored Wharf until it is revoked again. The list comes from records kept outside the Wharf (the operator's log of revocations, or Harbormaster once it pushes Station state). |
| A Station was **disabled** or enabled | The earlier state is back | Set it again with `station disable` or `station enable` before opening the listener. |
| An **account was disabled** | It is enabled again, with the sessions it had at the dump | **Before opening client ingress**, run `oceanmail-server account disable NAME` again for every account disabled since the dump time, from the operator's log. It also revokes the restored sessions. |
| A **password** or second factor was changed, or recovery codes were made again | The old ones work again | Tell the user; for a change made because of a compromise, disable the account until the user resets it. |
| A **grant ended** (a user left a Station, or the Station sent a departure) | It is `active` again, its cancelled queue rows are `queued` again, and new mail goes to that Station. The Station does not send the departure again | The Wharf cannot undo it on its own. List those grants from the Stations' own records and from the users. **Before opening the Station listener**, run `oceanmail-server home depart ACCOUNT CALL_SIGN` for each of them. That ends the grant and cancels its queue, the same as the user's own departure. It also works for a disabled account. |
| A Station **renewed** its certificate | The new certificate is unknown, so that Station is refused. Its old certificate may still be on record, but a Station that switched no longer uses it | The Station registers again and the operator approves it. The test shows the renewed certificate missing from the restored database. |
| A Station **registered** or was approved | Unknown, or still pending | It registers again. |
| A message was **delivered to or confirmed by a Station** | Its queue row is `queued` again | Nothing: the Station gets it again, and it must drop an item it already holds. |
| **Outbound mail** was sent | Its recipients are back to `pending`, `deferred` or `sending` | Keep mailcow SMTP off until checked. First run `oceanmail-server outbound reconcile`: it records every recipient left `sending` as `unknown`, held for the operator, without SMTP. Then list the recipients with `outbound held --waiting --show-addresses`, which shows the held ones and those still waiting to be sent, and check each against mailcow's log. For recipients mailcow already has, run `outbound give-up MESSAGE_ID --recipient IDX ...` with the `idx` from that list, so only they are expired. `outbound give-up MESSAGE_ID` without `--recipient` expires **every** recipient of the message without a final result. Release `unknown` recipients mailcow does not have with `outbound release --unknown`. |
| A **mail key** was made or rotated | Rows from after the dump are gone. Rows in the dump are wrapped under the key named in `mail_key_id` | Restore with the mail key the dump was made under. A row wrapped under another key is refused with both ids named. |
| An **account**, grant or content key was created | Gone | Recreate the account. The user and the Stations confirm grants again. |
| **Audit events** were written | Gone. The restored trail is intact, new events follow it, and it stays append-only (the test checks all three) | Note the gap (dump time to restore time) in the operator's log. |
| A **key-directory record** was signed or **revoked** (`keys revoke`), or a promotion signed | Gone from the database. The restored directory serves the record from before, so a key revoked after the dump is served again. Stations may hold the newer record | Before opening the Station listener, sign again with `keys sign` or `keys revoke --min-serial N` as [KEY_DIRECTORY.md, "After a restore"](KEY_DIRECTORY.md#after-a-restore) says (#149): N above any serial a Station may hold. A revocation after the dump must be signed again. Senders use the newest valid record they hold. A promotion signed after the dump is not in the restored `band1_promotions`, so `promotion withdraw` cannot cancel it: it expires by itself within `MAX_PROMOTION_LIFETIME` (24 hours). |

## 5. Monthly restore test

Restore the newest backup into an empty database on a separate host, then check what the CI
test checks:

1. a known Station's certificate is accepted (`/v0/station/whoami` answers with its call sign);
2. a known queued message opens with the backed-up mail key;
3. the audit trail's count and highest id match the source at the dump time, and a new event
   gets a higher id.

Record the result in the operator's log.
