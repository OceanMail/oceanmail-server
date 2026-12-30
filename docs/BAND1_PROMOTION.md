# Band 1 promotion records (v1, proposed)

Status: **PROPOSED** contract. The reference verifier is implemented, along with the
signing function and the fixtures. Until Harbormaster exists, the operator command
`oceanmail-server promotion sign` stands in for the request flow (see [Signing a record on
the Wharf](#signing-a-record-on-the-wharf)). The route that carries records to Stations is
not implemented (see [Open](#open)). Issues: #3 (Server Q10), #153, #171.

[ADR-008](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-008-four-band-scheduling-and-channel-use.md)
and ADR-009 let only an authenticated, authorized Server designation move eligible public
shared data, such as a security update or a piracy notice, from Band 3 to Band 1. A client
flag is not enough.

**Decided (owner, 2026-12-21, on #3):**

- A Harbormaster **Operator** requests a Band 1 promotion.
- The **Wharf signs** a promotion record with its directory signing key, the key Stations
  already trust (ADR-029 decision 14).
- The record binds:
  - the scope;
  - the item ID (the content fingerprint);
  - the issue time;
  - a short expiry;
  - a unique ID, so a replay can be refused.
- Stations verify records offline. They refuse a record that is expired, replayed,
  unsigned or of the wrong scope.
- A promotion never becomes Emergency or the route-establishment exception.

Everything else here is working design.

## Record

The signed bytes are UTF-8 JSON:

```json
{
  "format": "oceanmail-band1-promotion",
  "v": 1,
  "kind": "promotion",
  "promotion_id": "6c1f4e2a-8d3b-4f5a-9e7c-1b2d3f4a5c6e",
  "item_id": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
  "item_size": 18432,
  "scope": {"grid": true, "call_signs": []},
  "issued_at": "2027-01-15T12:00:00Z",
  "expires_at": "2027-01-15T18:00:00Z",
  "directory_key_id": "(32 hex)"
}
```

| Field | Meaning |
|---|---|
| `format`, `v` | Always `oceanmail-band1-promotion` and `1`. Readers refuse anything else. |
| `kind` | `promotion` carries the item in Band 1. `withdrawal` cancels the promotion with the same `promotion_id`. |
| `promotion_id` | A UUID, unique per promotion. It is the replay key. A withdrawal carries the ID it cancels. |
| `item_id` | The OCP fingerprint of the public update: the first 16 bytes of the SHA-256 of the item as sent, in lowercase hex. Public items (Bands 1 and 3) are not sealed (ADR-009), so the fingerprint is stable. |
| `item_size` | The item's size in bytes, more than 0, so a Station can judge it against its Band 1 cap before it fetches the item. |
| `scope` | Either the whole Grid (`grid: true` with an empty `call_signs`) or the listed Stations (`grid: false` with at least one call sign). Any other combination is refused. |
| `issued_at`, `expires_at` | The validity period. It must not be empty, and it may be at most `MAX_PROMOTION_LIFETIME`, a named default of 24 hours. |
| `directory_key_id` | Which directory key signed the record. |

The record has **no band field**, and readers refuse unknown fields. So a record can never
ask for Band 0, nor for the full-lease route-establishment exception. Accepting it means
exactly one thing: carry this item in Band 1, under the normal Band 1 cap, until
`expires_at`.

A record is carried as:

```json
{"record": "(base64url bytes)", "signature": "(base64url, 64 bytes)", "directory_key_id": "(32 hex)"}
```

## Signature

- The record is signed with the **directory key** (Ed25519,
  [KEY_DIRECTORY.md](KEY_DIRECTORY.md)), under its own prefix:
  `"OceanMail band 1 promotion v1\0"`, followed by the record bytes exactly as carried.
- The prefix differs from the key-record prefix (`"OceanMail station key record v1\0"`). So a
  key-record signature never verifies as a promotion, and a promotion signature never
  verifies as a key record (fixture `key-record-context`).
- Readers verify the signature over the bytes before they parse them, and never
  re-serialize a record.
- Under Q25 the directory key is lab only on disk until HSM custody (ADR-027 decisions 3
  and 9).

## What a Station does with a record

All of this works offline: it needs only the provisioned directory public key and the
Station's clock. The checks run in this order, and the first failure decides the result.

1. **Key:** `directory_key_id` must be the provisioned key's ID. If not: `wrong_directory_key`.
2. **Encoding:** `record` and `signature` must be base64url. If not: `encoding`.
3. **Signature:** it must verify under the promotion prefix. If not: `bad_signature`. That
   covers an unsigned record, tampered bytes and another key claiming the right ID.
4. **Shape:** the strict JSON and field rules above. If not: `format`. The lifetime rule's
   failure is `lifetime`.
5. **Clock:** `now + 5 minutes` must not be before `issued_at` (`not_yet_valid`), and `now`
   must be before `expires_at` (`expired`). Five minutes is `CLOCK_SKEW`, a named default.
6. **Scope:** the Station's own call sign must be covered. If not: `wrong_scope`.
7. **Replay:** the Station keeps every `promotion_id` it has acted on, until the latest
   `expires_at` of any record it accepted for that ID. A withdrawn ID is kept at least until
   the withdrawal's `issued_at` plus `MAX_PROMOTION_LIFETIME`. Any promotion it cancels was
   issued earlier, so it has expired by then.
   - The Station keeps this store **durably**, across restarts, until those times. It writes
     the entry before it acts on the record. A reboot must never undo a withdrawal: that
     would let a relayed copy of the promotion put the item back in Band 1.
   - A `promotion` whose ID was already promoted is refused as `replayed`, whatever its bytes.
   - A `promotion` whose ID was already withdrawn is refused as `withdrawn`.
   - A second `withdrawal` for an ID is refused as `replayed`.
   - A `withdrawal` is acted on even when the Station never saw the promotion, so a promotion
     that arrives later is refused.
   - Refused records are not remembered. So a forged or replayed record can never make the
     Station keep an ID longer.

When all checks pass, a promotion makes the item Band 1 until `expires_at`, and a withdrawal
returns it to Band 3. The Station promotes only an item it holds, or one it fetches as an
ordinary public item, whose fingerprint equals `item_id`.

**Every failure fails closed:** the item stays where it was (Band 3), the Station logs the
reason code, and nothing is escalated. A record that fails one Station's check can still be
passed on to other Stations, because each Station checks its own scope.

**The Wharf's duty:** a withdrawal carries the same `expires_at` as the promotion it cancels.
A Station cannot check that, since it may never have seen the promotion. The Station's rule
in step 7 still blocks the promotion when a withdrawal is shorter, and also when the
withdrawal arrives first (fixture `withdrawn-first-short`). Over store-and-forward, a late
copy of the promotion is the normal case.

The reference implementation is `SignedPromotion::verify`, `Promotion::check` and
`ReplayGuard::admit` in
[`crates/oceanmail-server/src/keys/promotion.rs`](../crates/oceanmail-server/src/keys/promotion.rs).

## Fixtures

[fixtures/promotion/](fixtures/promotion/) holds 20 files. Each has:

- `directory_public_key` (base64url);
- the Station's call sign;
- `steps` to run in order against one fresh replay store. Each step is
  `{"now", "signed", "expect"}`, and `expect` is `band1`, `withdrawn` or
  `refused:<code>`.

The keys are fixed test keys, and Ed25519 signatures are deterministic, so the files are
reproducible. Two tests in `promotion/fixtures.rs` keep them honest. One checks that the
files are exactly what the builders make: rewrite them with
`OCEANMAIL_WRITE_FIXTURES=1 cargo test -p oceanmail-server promotion`. The other runs every
file from disk as a Station would.

| Fixture | Expect |
|---|---|
| `grid`, `scoped`, `clock-skew`, `independent` | accepted |
| `wrong-scope`, `expired`, `not-yet-valid`, `lifetime` | refused by clock, scope or lifetime |
| `replayed`, `replayed-other-bytes`, `withdrawn`, `withdrawn-first`, `withdrawn-first-short` | replay and withdrawal rules |
| `bad-signature`, `unsigned`, `tampered`, `wrong-key`, `key-id-spoof`, `key-record-context` | refused by key or signature |
| `band-field` | a record naming Band 0 is refused as `format` |

The Station runs these as negative tests of its own verifier (#3, criterion 4: a Station
issue, filed once this contract lands).

## Signing a record on the Wharf

Until Harbormaster exists (Open 1), an operator on the Wharf signs a promotion record with:

```
oceanmail-server promotion sign --item-id HEX --item-size BYTES --operator NAME \
    (--grid | --call-sign CALL_SIGN ...) [--lifetime MINUTES]
```

- Like `keys sign`, the command loads the directory key from `OCEANMAIL_KEY_DIRECTORY_DIR`
  itself. The serving process never loads it.
- `--item-id` is the item's fingerprint, 32 hex digits (written in lowercase). `--item-size`
  is its size in bytes, more than 0.
- `--operator` is the name of the Harbormaster Operator who asked: 1 to 64 characters, no
  control characters.
- The scope is `--grid`, or one or more `--call-sign`. Each named Station must be registered
  and not disabled. Call signs are normalized like Station names, and a repeated one is
  listed once.
- `--lifetime` is 1 minute to `MAX_PROMOTION_LIFETIME` (1440 minutes), and that maximum is
  the default. The record has a new random `promotion_id`, `issued_at` now, and
  `expires_at` `issued_at` plus the lifetime.
- The command prints the record in its carried form (`record`, `signature`,
  `directory_key_id`) on one line of standard output. Until carriage exists (Open 2), the
  operator hands that on.
- It records the audit event `keys` / `promotion.signed`. The event's subject is the
  `promotion_id`, and its detail holds the Operator's name, `promotion_id`, `item_id`, the
  scope kind (`grid` or `call_signs`), the number of call signs and `expires_at` (Unix
  seconds). It holds no record bytes. The record is printed only after the event is
  committed.
- The record is valid from `issued_at`, in whole seconds. What was signed (but not the record
  bytes) is kept in `band1_promotions` for `promotion withdraw`.

To cancel a promotion signed there (#171):

```
oceanmail-server promotion withdraw PROMOTION_ID --operator NAME
```

- It signs a `withdrawal` with the same `promotion_id`, `item_id`, `item_size`, scope and
  `expires_at` as the promotion (the Wharf's duty above), with `issued_at` now, but never
  earlier than the promotion's own. It prints it like `promotion sign`.
- It refuses an id this Wharf did not sign, a promotion already withdrawn, and one that has
  expired, since nothing is left to cancel.
- Audit `keys` / `promotion.withdrawn`, with the Operator's name, `promotion_id`, `item_id` and
  `expires_at`, and no record bytes.

## Open

1. **The request flow.** A Harbormaster Operator's request reaches the Wharf through the
   internal API ([HARBORMASTER_API.md](HARBORMASTER_API.md); not in its 0.1), and the Wharf
   signs it. Until Harbormaster exists, `oceanmail-server promotion sign` stands in for
   it, and its audit event names the Operator (#153). `promotion withdraw` signs a
   withdrawal (#171).
2. **Carriage to Stations.** Records ride the gateway exchange ([GATEWAY_API.md](GATEWAY_API.md))
   and Band 1 broadcasts. Records are public and signed, so any path is safe. The route and
   the OCP item kind are not specified yet.
3. **Limits.** These are lab placeholders until the owner sets them:
   - `MAX_PROMOTION_LIFETIME`: 24 hours;
   - `CLOCK_SKEW`: 5 minutes;
   - whether a Station caps how many promotions it holds at once.
4. **Clock trust.** A Station whose clock is far wrong refuses valid records or keeps
   expired ones. How a Station without GPS or NTP sets its clock is Station work.
