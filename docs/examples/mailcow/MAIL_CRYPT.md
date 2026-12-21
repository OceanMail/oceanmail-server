# The mailcow mailbox at rest: Dovecot mail_crypt (lab)

Lab note for issue #22. It applies the owner decision of 2026-12-21 (Q60), which reads:
the mailcow mailbox copy, the never-deleted Server copy under ADR-027 decision 5, is
protected at rest with Dovecot `mail_crypt` **as mailcow ships it**. mailcow stays
unmodified (ADR-027 decision 6). The key stays on disk under the Q25 interim rule, so
this is lab only, and it moves to the HSM at Server 0.5. Host disk encryption is not
used.

**Nothing has to be configured.** mailcow turns `mail_crypt` on by default, as the
source shows below. The OceanMail job here is to keep that default, to keep the key
with the mail in backups, and to treat the key as a Server key.

## What mailcow ships (checked against `2026-12a`)

This was checked on mailcow-dockerized `master` at
`2dbcac6c142f57ee4f2e1ebb7f8fade0b1900be4`, which is release tag `2026-12a`, with the
Dovecot image `ghcr.io/mailcow/dovecot:2.3.21.1-6`. The checks:

- **The plugin is loaded for every mail process.** `data/Dockerfiles/dovecot/docker-entrypoint.sh`
  lines 112-122 write `/etc/dovecot/mail_plugins`, `mail_plugins_imap` and
  `mail_plugins_lmtp`. All three lists contain `mail_crypt` and `mail_crypt_acl`, both
  with `SKIP_FTS=y` and without it. Neither list depends on any `mailcow.conf` setting.
  `data/conf/dovecot/dovecot.conf` reads them (line 24 `mail_plugins = </etc/dovecot/mail_plugins`;
  lines 179 and 184 for IMAP and LMTP). Mail that Dovecot files over LMTP, saves over
  IMAP or copies is therefore written through `mail_crypt`.
- **One global key pair, made at first start.** `dovecot.conf` lines 236-238 set
  `mail_crypt_global_private_key = </mail_crypt/ecprivkey.pem`,
  `mail_crypt_global_public_key = </mail_crypt/ecpubkey.pem` and
  `mail_crypt_save_version = 2`. Save version 2 means new mail is saved encrypted.
  The entrypoint, at lines 258-264, makes the pair when either file is missing or empty:
  a P-256 (`prime256v1`) EC key from `openssl ecparam -genkey`, owned by uid 401
  (dovecot). There is one pair per mailcow install, not one per user, and it has no
  passphrase.
- **Attachments too.** `dovecot.conf` line 25 sets
  `mail_attachment_fs = crypt:set_prefix=mail_crypt_global:posix:`, so attachments of
  128 KiB and more that Dovecot stores apart from the message (`/var/attachments`) are
  encrypted with the same global key.
- **Where the key lives.** The key files are in the Docker volume `crypt-vol-1`
  (`docker-compose.yml` line 698). It is mounted at `/mail_crypt/` in
  `dovecot-mailcow` (line 279) and also at `/var/lib/zeyple` in `postfix-mailcow`
  (line 364). The mail itself is in `vmail-vol-1` (`/var/vmail`, maildir). Both volumes
  are on the same host disk, without encryption.
- **The key's fingerprint is the install's GUID.** The entrypoint, at lines 345-350,
  stores `sha256(MAILCOW_HOSTNAME + ecpubkey.pem)` as the `GUID` row in mailcow's
  `versions` table, so a new key pair also changes that id.

## What this protects, and what it does not

- **It protects** the message files in `vmail-vol-1`, and copies of them, when the key
  volume is not with them. Examples are a backup of the mail volume alone, a disk or
  volume snapshot taken without `crypt-vol-1`, or a mail directory copied off the host.
- **It does not protect** against anyone who can read both volumes, which on one host
  means root on that host or a full-host backup. It also does not protect against the
  running Dovecot, which decrypts for every IMAP read. That includes the Wharf's
  master-user IMAP session (#36), which gets plaintext as intended. The key is on the
  same disk as the mail. This is the accepted Q25 interim, lab only.
- **The key is not only in Dovecot's container.** `postfix-mailcow` mounts the same
  volume for zeyple, so a compromised Postfix container can read the mail_crypt
  private key. This is mailcow's default layout, and the decision keeps mailcow
  unmodified. It is one more reason the interim is lab only. The HSM move at Server 0.5
  should take it into account.
- **Indexes are not covered.** `mail_crypt` encrypts message bodies and attachments.
  Dovecot's index and cache files (`vmail-index-vol-1`, `/var/vmail_index`) and the
  full-text index (Flatcurve, unless `SKIP_FTS=y`) are not encrypted by it, and they can
  hold headers and words from the messages.

## Lab and operations rules

1. **Keep the default.** Do not change the `mail_crypt` lines in mailcow's
   `dovecot.conf`, and do not add an `extra.conf` that unloads the plugin or sets
   `mail_crypt_save_version = 0`. Either one would store new mail in plaintext without
   any error.
2. **Back up the key with the mail.** Without `crypt-vol-1`, every message in
   `vmail-vol-1` that was saved encrypted cannot be read. A Server copy that cannot be
   read is lost, which breaks ADR-027 decision 5. mailcow's own backup script
   (`helper-scripts/backup_and_restore.sh`, lines 14-15 and 153-157) has a separate `crypt` item that saves `crypt-vol-1`, so a backup
   must name both `vmail` and `crypt` (or `all`). Keep the backup copy of the key apart
   from the mail backup and under the same Q25 handling as any other Server key.
3. **Never make the key again on a live install.** The entrypoint makes a new pair
   whenever a key file is missing or empty. Losing `crypt-vol-1` and restarting
   therefore gives a working mailcow that cannot read the old mail, and the GUID
   changes with it. Restore the volume first.
4. **Check after each mailcow update.** Run
   `docker compose exec dovecot-mailcow doveconf -P | grep -E '^mail_plugins|mail_crypt_save_version'`.
   It should list `mail_crypt` and `mail_crypt_save_version = 2`. A new mailcow release
   could change these defaults. If it does, this note and the Q60 decision need another
   look.
5. **Mail saved before mail_crypt is not rewritten.** Every mailcow version this note
   covers ships with the plugin on, so a mailcow set up for OceanMail has no plaintext
   mail. A mailbox imported from elsewhere is encrypted as Dovecot saves it. A raw
   maildir copied into the volume is not.

## Later (not in this note)

- Moving the key to the HSM at Server 0.5 (Q60, ADR-027 decisions 3 and 9).
- Per-user keys (`mail_crypt` with user key pairs and a passphrase) are not mailcow's
  default, so the decision to keep mailcow unmodified rules them out for now.
