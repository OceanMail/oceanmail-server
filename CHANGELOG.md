# Changelog — OceanMail Server

All notable changes to this repository. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: [SemVer 2.0.0](https://semver.org/) per [OceanMail ADR-021](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-021-versioning-and-compatibility.md) (`MAJOR.MINOR.PATCH+BUILD`; 0.x = prototype).

Rules: every PR that changes behaviour adds a line under **Unreleased** (Added / Changed / Fixed / Removed / Security). A release moves those lines under a new version heading, tags `vX.Y.Z`, publishes a GitHub Release with that section, and updates the compatibility table in `oceanmail-project` `docs/compatibility/COMPATIBILITY.md`.

## [Unreleased]

### Added

- `oceanmail-server station reject-all-pending` rejects every pending Station registration in one audited step.
- TOTP recovery codes: 10 one-time codes returned when TOTP is confirmed, accepted in place of a TOTP code, `POST /v0/me/mfa/recovery-codes` to replace them. `POST /v0/me/mfa/totp/confirm` now answers `200` with `recovery_codes` instead of `204`.

### Changed

- Station registration: each source address may file at most 10 requests an hour (IPv6 counted per /64); more get `429`. Retention removes requests still pending after `OCEANMAIL_RETENTION_REGISTRATIONS_DAYS` (default 7), and `retention run` reports them as `registrations`.

### Fixed

- Station listener: the Server certificate (90 days) is now reissued in memory 30 days before it expires instead of only at start, so a long-running Server no longer serves an expired certificate. Failed accepts and TLS handshakes are logged at `warn` with peer address and reason, rate-limited to 10 lines a minute.

## [0.2.0] — baseline, 2026-12-07 (not tagged)

Version history starts here. Earlier changes are recorded in the git log and merged pull requests.
