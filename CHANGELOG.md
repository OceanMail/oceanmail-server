# Changelog — OceanMail Server

All notable changes to this repository. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: [SemVer 2.0.0](https://semver.org/) per [OceanMail ADR-021](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-021-versioning-and-compatibility.md) (`MAJOR.MINOR.PATCH+BUILD`; 0.x = prototype).

Rules: every PR that changes behaviour adds a line under **Unreleased** (Added / Changed / Fixed / Removed / Security). A release moves those lines under a new version heading, tags `vX.Y.Z`, publishes a GitHub Release with that section, and updates the compatibility table in `oceanmail-project` `docs/compatibility/COMPATIBILITY.md`.

## [Unreleased]

### Added

- TOTP recovery codes: 10 one-time codes returned when TOTP is confirmed, accepted in place of a TOTP code, `POST /v0/me/mfa/recovery-codes` to replace them. `POST /v0/me/mfa/totp/confirm` now answers `200` with `recovery_codes` instead of `204`.
- `station disable CALL_SIGN` and `station enable CALL_SIGN` operator commands (audited). A disabled Station cannot identify on the Station listener and gets no new inbound mail.

### Fixed

- `POST /v0/me/mfa/totp/confirm` switches TOTP on with a compare-and-set in one transaction with the recovery codes, so concurrent confirmations enable it once and leave one set of codes.
- A panic in the retention task is now logged at `error` when it happens instead of being discarded at shutdown.

### Fixed

- Station listener: the Server certificate (90 days) is now reissued in memory 30 days before it expires instead of only at start, so a long-running Server no longer serves an expired certificate. Failed accepts and TLS handshakes are logged at `warn` with peer address and reason, rate-limited to 10 lines a minute.

## [0.2.0] — baseline, 2026-12-07 (not tagged)

Version history starts here. Earlier changes are recorded in the git log and merged pull requests.
