# Changelog — OceanMail Server

All notable changes to this repository. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: [SemVer 2.0.0](https://semver.org/) per [OceanMail ADR-021](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-021-versioning-and-compatibility.md) (`MAJOR.MINOR.PATCH+BUILD`; 0.x = prototype).

Rules: every PR that changes behaviour adds a line under **Unreleased** (Added / Changed / Fixed / Removed / Security). A release moves those lines under a new version heading, tags `vX.Y.Z`, publishes a GitHub Release with that section, and updates the compatibility table in `oceanmail-project` `docs/compatibility/COMPATIBILITY.md`.

## [Unreleased]

### Added

- TOTP recovery codes: 10 one-time codes returned when TOTP is confirmed, accepted in place of a TOTP code, `POST /v0/me/mfa/recovery-codes` to replace them. `POST /v0/me/mfa/totp/confirm` now answers `200` with `recovery_codes` instead of `204`.
- The Station delivery queue follows grant changes. A departure or `station revoke` cancels the queued rows (status `cancelled`, with the reason). A confirmed grant, or new hardware for a known Station, queues the account's mail from the Station's fill window (`stations.fill_window_days`, default 14). Migration 0012.

### Fixed

- Station listener: the Server certificate (90 days) is now reissued in memory 30 days before it expires instead of only at start, so a long-running Server no longer serves an expired certificate. Failed accepts and TLS handshakes are logged at `warn` with peer address and reason, rate-limited to 10 lines a minute.

## [0.2.0] — baseline, 2026-12-07 (not tagged)

Version history starts here. Earlier changes are recorded in the git log and merged pull requests.
