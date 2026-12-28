# Station key directory — contract (v1, provisional)

Status: **provisional**. Implements [oceanmail-server #21](https://github.com/OceanMail/oceanmail-server/issues/21)
on [ADR-016](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-016-station-keys-and-boat-to-boat-delivery.md) §2 and §7.
It is built on ADR-027 (Server split: mailcow, the Wharf, web server and database), which is
**PROPOSED** in [oceanmail-project PR #116](https://github.com/OceanMail/oceanmail-project/pull/116):
the Wharf (this service) serves the directory. If ADR-027 changes where the directory lives, this
contract moves with it.

**Lab only.** The directory signing key is a Server key on disk: an owner-only `0600` file in a
`0700` directory, checked when loaded (ADR-027 decision 3, owner question Q25). No production
Server until the HSM custody decision.

## What a record says

The Server signs one **Station key record** per change. A record is public: no personal data and
no secret. Stations cache the records they have seen and may pass them on over any path, because
a record is trusted only if its signature checks out against the directory key the Station was
provisioned with.

The signed bytes are UTF-8 JSON:

```json
{
  "format": "oceanmail-station-key-record",
  "v": 1,
  "kind": "key",
  "call_sign": "wdx1234",
  "serial": 2,
  "key_id": "5f0c…(32 hex)",
  "sealing_key": { "alg": "x25519", "public_key": "(base64url, 32 bytes)" },
  "tls_cert_sha256": "(64 hex)",
  "ocp_link_key": null,
  "issued_at": "2026-12-09T22:40:00Z",
  "not_before": "2026-12-09T22:40:00Z",
  "not_after": "2027-12-09T22:40:00Z",
  "directory_key_id": "(32 hex)"
}
```

| Field | Meaning |
|---|---|
| `format`, `v` | Always `oceanmail-station-key-record` and `1`. Readers refuse anything else. |
| `kind` | `key` publishes the Station's keys; `revocation` withdraws every lower serial of that Station. |
| `call_sign` | The Station's Grid name (ADR-011), as registered. |
| `serial` | Per Station, starts at 1 and only increases. It may skip numbers (after a restore, see below); it never repeats. |
| `key_id` | First 16 bytes of SHA-256 of the raw sealing public key, hex. `null` on a revocation. |
| `sealing_key` | The key senders wrap content keys to (ADR-016 §3). v1 accepts only `x25519`, 32 raw bytes, base64url without padding. `null` on a revocation. |
| `tls_cert_sha256` | SHA-256 of the Station's client certificate (DER) when the record was signed: the Station's TLS key, as the Server knows it. `null` on a revocation. |
| `ocp_link_key` | Reserved for the OCP link key (ADR-026, PROPOSED). Always `null` in v1. |
| `issued_at`, `not_before` | When the Server signed it. |
| `not_after` | End of validity: at most 365 days, and never after the named client certificate expires. `null` on a revocation, which stands until a higher serial replaces it. |
| `directory_key_id` | Which directory key signed it. |

The sealing key algorithm is a working choice: ADR-016 selects no library or format. A later
format is a new `v`.

## Signature

- The directory key is **Ed25519**. Its id is the first 16 bytes of SHA-256 of the raw 32-byte
  public key, hex.
- The signature is Ed25519 over `"OceanMail station key record v1\0"` (32 bytes, the last a zero
  byte) followed by the record bytes exactly as served. The prefix keeps the key from signing
  anything that could be read as something else.
- Readers verify the signature over the bytes **before** parsing them, so no JSON
  canonicalization is involved. Never re-serialize a record to check it.

## How a Station uses records

1. Check `directory_key_id` against the provisioned directory key, verify the signature, then
   parse. Refuse the record on any failure, and refuse a `key` record whose `key_id` does not
   match its `sealing_key`. The shape is strict both ways: a `key` record must carry `key_id`,
   `sealing_key`, `tls_cert_sha256` and `not_after`, and a `revocation` must have all four
   `null`. Refuse either kind otherwise.
2. Keep, per call sign, the record with the **highest serial**. A lower serial never replaces a
   higher one, whatever order records arrive in.
3. That record gives a sealing key only if it is `kind: key` and `not_before <= now < not_after`.
   Otherwise (revoked, expired, or no record) there is no valid key: seal to the Server only and
   let the Server deliver (ADR-016 §3). Never fall back to an older serial.
4. Two verified records for one call sign with the **same serial but different bytes** mean the
   directory is broken or its key is misused. Distrust both: treat the Station as having no valid
   key at that serial, seal to the Server only, and keep both records as evidence. Only a record
   with a higher serial clears this. The same bytes received twice are one record, not a
   conflict.

The reference implementation of rules 1 to 3 is `SignedRecord::verify` and `select_current` in
`crates/oceanmail-server/src/keys/record.rs`. Rule 4 needs the raw bytes a reader received, so it
belongs to the Station's record cache; the Server never signs two records with one serial. Station-side fetch and cache are a separate Station
issue, filed after this contract lands.

## Station listener endpoints

Both are on the Station mutual-TLS listener and need a registered, unrevoked client certificate
(the same check as `GET /v0/station/whoami`).

### `PUT /v0/station/keys/sealing`

Submit this Station's sealing public key for signing.

```json
{ "alg": "x25519", "public_key": "(base64url, 32 bytes)" }
```

- `202 {"status": "pending"}`: stored for an operator to sign. It replaces an earlier pending
  submission from this Station.
- `200 {"status": "current"}`: this key is already in the Station's newest record; any pending
  submission is dropped.
- `422`: unsupported `alg`, not base64url, wrong length, or all zeros.
- `401` / `403`: no client certificate, or one that is not registered or is revoked.

### `GET /v0/station/key-directory`

The newest record of every Station that has one, revocations and expired records included,
ordered by call sign. Sent with `Cache-Control: no-cache`.

```json
{ "records": [ { "record": "(base64url bytes)", "signature": "(base64url, 64 bytes)", "directory_key_id": "(32 hex)" } ] }
```

The directory key itself is not served here. Stations get it at setup, out of band, like the
Station CA fingerprint.

## Operator commands

The signing key is used only by these commands. The serving process never loads it.
`OCEANMAIL_KEY_DIRECTORY_DIR` names its directory.

| Command | Does |
|---|---|
| `oceanmail-server key-directory init` | Create the Ed25519 signing key (`directory.key`, `0600`, in a `0700` directory). Refuses to overwrite one. Prints the key id and public key to provision on Stations. |
| `oceanmail-server key-directory show` | Print the key id and public key again. |
| `oceanmail-server keys pending` | List submitted sealing keys waiting to be signed. |
| `oceanmail-server keys sign CALL_SIGN [--min-serial N]` | Sign the pending submission (**rotation**), or, if none is pending, re-sign the current key with a new validity (**renewal**). Needs an unrevoked, unexpired client certificate and a Station that is not disabled. |
| `oceanmail-server keys revoke CALL_SIGN [--min-serial N]` | Sign a revocation (ADR-016 §7) and drop any pending submission. After this only a new submission can be signed. |

`--min-serial N` gives the new record a serial of at least N. It is for the first signing after a database
restore (see [After a restore](#after-a-restore)). N must be above the newest stored serial and at most 2^52
(4503599627370496), or the command refuses it and signs nothing. The cap leaves room for later records:
the Server signs serials up to 2^53 - 1. With `--min-serial`, `keys revoke` also signs when the newest stored
record is a revocation or there is none, because the database may have lost a key that Stations hold. When N raises the serial, the audit event records the serial the record would
otherwise have had (`serial_raised_from`).

Each step records an audit event (`keys.submitted`, `keys.record_signed`, `keys.record_revoked`)
with the call sign or Station id, serial and key id, never key material beyond the id.

Rotation and renewal:

- The Station rotates its sealing key on its own schedule and submits the new public key; the
  operator signs it with a higher serial. Senders use the newest valid record they hold.
- A record never outlives the client certificate it names. After a certificate is reissued, run
  `keys sign` again so the record names the new certificate and gets its full validity.
- `station revoke` (certificates) does not revoke the key record, and neither does
  `station disable`. The directory keeps serving the Station's last record, and senders keep
  using its key, until an operator runs `keys revoke`. For a lost, replaced or compromised
  Station, run `keys revoke` as well as `station revoke` or `station disable`.

## After a restore

A restored database has no record that was signed after the dump, but Stations and senders may
hold one. `keys sign` and `keys revoke` take the newest stored serial plus one, which would give
a second, different record a serial that Stations already have (rule 4 above; server #149).
So the first `keys sign` or `keys revoke` for each Station after a restore uses
`--min-serial N`, with N above the highest serial any Station may hold for it. Read that serial
from a copy of `GET /v0/station/key-directory` saved after the dump, or from a Station's record
cache. If neither is at hand, pick N well above the stored serial: gaps in serials are allowed,
and only repeats are not.

## Open

- Which component owns the directory endpoint and its storage is an open point in ADR-027
  ("Web server scope"). This contract assumes the Wharf.
- Production custody of the directory key waits for the HSM decision (Q25).
- Automatic signing without an operator step, and the OCP link key slot, wait for their decisions.
