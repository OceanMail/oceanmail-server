# Station key directory — contract (v1 and v2, provisional)

Status: **provisional**. Implements [oceanmail-server #21](https://github.com/OceanMail/oceanmail-server/issues/21)
and, for record v2, #163 ([ADR-022](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-022-sealed-object-cryptography-and-format.md) decision 4)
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
| `format`, `v` | Always `oceanmail-station-key-record`, and `1` or `2` ([v2](#record-v2-the-station-signing-key)). Readers refuse anything else. |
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

### Record v2: the Station signing key

ADR-022 decision 4 publishes each Station's Ed25519 signing key in the same signed records as
its X25519 encryption key. A sender's signature on an object is checked against it (the gateway
API's push, `GATEWAY_API.md` 5.2). v2 is v1 plus two fields:

```json
{
  "format": "oceanmail-station-key-record",
  "v": 2,
  "kind": "key",
  "…": "every v1 field, with the same meaning",
  "signing_key_id": "9a41…(32 hex)",
  "signing_key": { "alg": "ed25519", "public_key": "(base64url, 32 bytes)" }
}
```

| Field | Meaning |
|---|---|
| `signing_key_id` | First 16 bytes of SHA-256 of the raw signing public key, hex: the same derivation as `key_id`. `null` on a revocation. |
| `signing_key` | The Station's Ed25519 public key: `ed25519`, 32 raw bytes, not all zero, base64url without padding. `null` on a revocation. The Server checks only that, and that it is not the same bytes as the sealing key: it does not check that the bytes are a valid curve point of large order. A Station that uses the key to check signatures refuses a key that does not decompress or has small order. |

- `key_id` stays the id of the sealing key.
- The record's validity (`not_before` to `not_after`, at most 365 days) covers the signing key
  as well as the sealing key.
- A v2 record always has both fields, `null` or not. A v1 record has neither: v1 is exactly as
  before, and no field changes meaning.
- A v2 `key` record must carry a signing key whose id matches. A v2 `revocation` has both
  fields `null`, like the other key fields.
- **The serial decides, not the version.** Per call sign a reader keeps the record with the
  highest serial, v1 or v2. A v1 record with a higher serial replaces a v2 record, and its
  Station then has no published signing key.
- The Server signs a v2 record only when the Station has submitted a signing key, and signs
  every revocation as v1, so a reader that knows only v1 still honours it. Readers accept a
  v2 revocation all the same.

## Signature

- The directory key is **Ed25519**. Its id is the first 16 bytes of SHA-256 of the raw 32-byte
  public key, hex.
- The signature is Ed25519 over `"OceanMail station key record v1\0"` (32 bytes, the last a zero
  byte) followed by the record bytes exactly as served. The prefix keeps the key from signing
  anything that could be read as something else. v1 and v2 records use the same prefix; the
  version is in the signed bytes.
- Readers verify the signature over the bytes **before** parsing them, so no JSON
  canonicalization is involved. Never re-serialize a record to check it.

## How a Station uses records

1. Check `directory_key_id` against the provisioned directory key, verify the signature, then
   parse. Refuse the record on any failure, and refuse a `key` record whose `key_id` does not
   match its `sealing_key`. The shape is strict both ways: a `key` record must carry `key_id`,
   `sealing_key`, `tls_cert_sha256` and `not_after`, and a `revocation` must have all four
   `null`. Refuse either kind otherwise. For `v: 2`, also refuse a record without both
   `signing_key_id` and `signing_key`, a `key` record whose signing key is not a valid
   Ed25519 key (above) or whose `signing_key_id` does not match it, and a `revocation` with
   either not `null`. For `v: 1`, refuse a record with either field.
   **A record of a version the reader does not know still counts in rule 2.** If its signature
   verifies, its `format` is this one and it has a `call_sign` and a positive integer `serial`,
   keep that call sign and serial. When it has the highest serial for the call sign, the reader
   has no key it can use for that Station: seal to the Server only. Never keep using an older
   record the Station has replaced. (A reader that knows only v1 thus stops using a sealing key
   the Station rotated away from in a v2 record.)
2. Keep, per call sign, the record with the **highest serial**, counting the unknown versions of
   rule 1. A lower serial never replaces a
   higher one, whatever order records arrive in or which version either is.
3. That record gives a sealing key (and, if v2, a signing key) only if it is `kind: key` and `not_before <= now < not_after`.
   Otherwise (revoked, expired, or no record) there is no valid key: seal to the Server only and
   let the Server deliver (ADR-016 §3). Never fall back to an older serial.
4. Two verified records for one call sign with the **same serial but different bytes** mean the
   directory is broken or its key is misused. Distrust both: treat the Station as having no valid
   key at that serial, seal to the Server only, and keep both records as evidence. Only a record
   with a higher serial clears this. The same bytes received twice are one record, not a
   conflict.

The reference implementation of rules 1 to 3 is `SignedRecord::verify` and `select_current_among`
(`select_current` when no record of an unknown version was seen) in
`crates/oceanmail-server/src/keys/record.rs`. Rule 4 needs the raw bytes a reader received, so it
belongs to the Station's record cache; the Server never signs two records with one serial. Station-side fetch and cache are a separate Station
issue, filed after this contract lands.

## Station listener endpoints

Both are on the Station mutual-TLS listener and need a registered, unrevoked client certificate
(the same check as `GET /v0/station/whoami`).

### `PUT /v0/station/keys/sealing`

Submit this Station's sealing public key for signing, and with it, optionally, its Ed25519
signing public key (#163). With a signing key the next record is v2; without one it is v1.

```json
{
  "alg": "x25519",
  "public_key": "(base64url, 32 bytes)",
  "signing_key": { "alg": "ed25519", "public_key": "(base64url, 32 bytes)" }
}
```

- `202 {"status": "pending"}`: stored for an operator to sign. It replaces an earlier pending
  submission from this Station.
- `200 {"status": "current"}`: these keys are already in the Station's newest record; any pending
  submission is dropped. Both must match: a submission without a signing key to a record with
  one, or with another signing key, is a new submission (`202`).
- `422` with `reason: bad_key`: an unsupported `alg`, a key that is not base64url, of the wrong
  length, or all zeros, for either key, or a signing key with the same bytes as the sealing key.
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
| `oceanmail-server keys pending` | List submitted keys waiting to be signed, with `signing_key_id` when a signing key came with them. |
| `oceanmail-server keys sign CALL_SIGN [--min-serial N]` | Sign the pending submission (**rotation**), or, if none is pending, re-sign the current keys with a new validity (**renewal**). The record is v2 when it carries a signing key and v1 otherwise, so a renewal of a v1 record stays v1 until the Station submits a signing key. Needs an unrevoked, unexpired client certificate and a Station that is not disabled. |
| `oceanmail-server keys revoke CALL_SIGN [--min-serial N]` | Sign a revocation (ADR-016 §7), always as v1, and drop any pending submission. After this only a new submission can be signed. |

`--min-serial N` gives the new record a serial of at least N. It is for the first signing after a database
restore (see [After a restore](#after-a-restore)). N must be above the newest stored serial and at most 2^52
(4503599627370496), or the command refuses it and signs nothing. The cap leaves room for later records:
the Server signs serials up to 2^53 - 1. With `--min-serial`, `keys revoke` also signs when the newest stored
record is a revocation or there is none, because the database may have lost a key that Stations hold. When N raises the serial, the audit event records the serial the record would
otherwise have had (`serial_raised_from`).

Each step records an audit event (`keys.submitted`, `keys.record_signed`, `keys.record_revoked`)
with the call sign or Station id, serial, key id and `signing_key_id` (`null` without one),
and for a signed record its version `v`, never key material beyond the ids.

Rotation and renewal:

- The Station rotates its sealing key on its own schedule and submits the new public key; the
  operator signs it with a higher serial. Senders use the newest valid record they hold.
- A record never outlives the client certificate it names. After a certificate is reissued, run
  `keys sign` again so the record names the new certificate and gets its full validity.
- `station revoke` (certificates) does not revoke the key record, and neither does
  `station disable`. The directory keeps serving the Station's last record, and senders keep
  using its key, until an operator runs `keys revoke`. For a lost, replaced or compromised
  Station, run `keys revoke` as well as `station revoke` or `station disable`.

## The Wharf's own keys

Stations seal mail to the Wharf and check its receipts (gateway API 0.1, #178). Both need the
Wharf's public keys, which `GET /v0/station/wharf-keys` serves as one signed record:
`{ "record", "signature", "directory_key_id" }`, as above. Without Wharf keys it is `404`.

The signature is by the **directory key**, over the prefix `OceanMail wharf key record v1` and a
zero byte, then the record bytes. So a Wharf record never verifies as a Station record, or the
other way round. The record bytes are this JSON:

```json
{
  "format": "oceanmail-wharf-key-record",
  "v": 1,
  "name": "wharf.grid.example",
  "serial": 1,
  "sealing_key_id": "(32 hex)",
  "sealing_key": { "alg": "x25519", "public_key": "(base64url, 32 bytes)" },
  "signing_key_id": "(32 hex)",
  "signing_key": { "alg": "ed25519", "public_key": "(base64url, 32 bytes)" },
  "issued_at": "(RFC 3339)", "not_before": "(RFC 3339)", "not_after": "(RFC 3339)",
  "directory_key_id": "(32 hex)"
}
```

- `name` is the Wharf's Grid name, which mail for the Internet is addressed to. What follows its
  first dot is the domain of the grid: a Station is `<call sign>.<that domain>`.
- The key ids are derived as in the Station records. The ids inside OMail objects are others
  (ADR-022).
- A reader checks the signature, the form and the ids, then takes the highest serial it holds if
  it is valid now. There is no revocation in v1.
- The keys are lab only (Q25). Which key signs receipts was open (omail-object OPEN-10); this is
  the proposal.

`OCEANMAIL_WHARF_KEYS_DIR` names an owner-only directory for the keys and the record. The
commands also need `OCEANMAIL_KEY_DIRECTORY_DIR`; the serving process does not.

| Command | Does |
|---|---|
| `oceanmail-server wharf-keys init NAME` | Create both keys and sign their first record, valid 365 days. Refuses to overwrite any. |
| `oceanmail-server wharf-keys sign` | Sign a new record for the same keys with the next serial. Restart the Wharf to serve it. |
| `oceanmail-server wharf-keys show` | Print the name, serial, key ids and end of the record. |

## After a restore

A restored database has no record that was signed after the dump, but Stations and senders may
hold one. `keys sign` and `keys revoke` take the newest stored serial plus one, which would give
a second, different record a serial that Stations already have (rule 4 above; server #149).
So the first `keys sign` or `keys revoke` for each Station after a restore uses
`--min-serial N`, with N above the highest serial any Station may hold for it. Read that serial
from a copy of `GET /v0/station/key-directory` saved after the dump, or from a Station's record
cache. If neither is at hand, pick N well above the stored serial: gaps in serials are allowed,
and only repeats are not.

## Fixtures

[fixtures/key-record/](fixtures/key-record/) holds 21 files for readers of v1 and v2. Each has
the `directory_public_key` (base64url), the `call_sign`, a `now`, the `records` to check in
order, each `{"signed", "expect"}` with `expect` one of `v1:key`, `v1:revocation`, `v2:key`,
`v2:revocation` or `refused:<code>` (`format`, or `unsupported_version` for a version the reader
does not know), and `current`: the serial of the record that gives keys
at `now` (rules 2 and 3), or `null`.

| Fixture | Shows |
|---|---|
| `v1-key`, `v1-revocation`, `v2-key`, `v2-revocation`, `v1-revokes-v2` | accepted records and revocations |
| `v1-then-v2`, `v2-then-v1` | the serial decides, not the version |
| `v2-signing-alg`, `v2-signing-key-short`, `v2-signing-key-zero`, `v2-signing-key-encoding`, `v2-signing-key-id`, `v2-signing-key-null`, `v2-signing-key-id-missing`, `v2-without-signing-fields`, `v2-signing-key-extra-type`, `v2-revocation-with-signing-key`, `v2-revocation-signing-key-empty` | v2 records with a field wrong, `refused:format` |
| `v1-with-signing-key` | a v1 record with v2 fields, `refused:format` |
| `v3`, `v3-then-v1` | an unknown version is refused but its serial counts: it replaces a lower serial, and a higher known serial replaces it |

The keys are fixed test keys and Ed25519 signatures are deterministic, so the files are
reproducible. Two tests in `keys/record/fixtures.rs` keep them honest: one checks the files are
what the builders make (rewrite with `OCEANMAIL_WRITE_FIXTURES=1 cargo test -p oceanmail-server
key_record`), and one runs every file from disk as a Station would.

## Open

- Which component owns the directory endpoint and its storage is an open point in ADR-027
  ("Web server scope"). This contract assumes the Wharf.
- Production custody of the directory key waits for the HSM decision (Q25).
- Automatic signing without an operator step, and the OCP link key slot, wait for their decisions.
