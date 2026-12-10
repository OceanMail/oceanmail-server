# Changelog — OceanMail Server

All notable changes to this repository. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: [SemVer 2.0.0](https://semver.org/) per [OceanMail ADR-021](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-021-versioning-and-compatibility.md) (`MAJOR.MINOR.PATCH+BUILD`; 0.x = prototype).

Rules: every PR that changes behaviour adds a line under **Unreleased** (Added / Changed / Fixed / Removed / Security). A release moves those lines under a new version heading, tags `vX.Y.Z`, publishes a GitHub Release with that section, and updates the compatibility table in `oceanmail-project` `docs/compatibility/COMPATIBILITY.md`.

## [Unreleased]

### Added

- Station key directory (#21, lab only; built on ADR-027, PROPOSED): signed Station key records (Ed25519 directory key, X25519 sealing key, client certificate hash, reserved OCP link key slot, validity, serial, revocation). `PUT /v0/station/keys/sealing` and `GET /v0/station/key-directory` on the Station listener; operator commands `key-directory init|show` and `keys pending|sign|revoke`; `OCEANMAIL_KEY_DIRECTORY_DIR`; migration `0009`. Contract in `docs/KEY_DIRECTORY.md`.
- TOTP recovery codes: 10 one-time codes returned when TOTP is confirmed, accepted in place of a TOTP code, `POST /v0/me/mfa/recovery-codes` to replace them. `POST /v0/me/mfa/totp/confirm` now answers `200` with `recovery_codes` instead of `204`.

### Fixed

- Station listener: the Server certificate (90 days) is now reissued in memory 30 days before it expires instead of only at start, so a long-running Server no longer serves an expired certificate. Failed accepts and TLS handshakes are logged at `warn` with peer address and reason, rate-limited to 10 lines a minute.

## [0.2.0] — baseline, 2026-12-07 (not tagged)

Version history starts here. Earlier changes are recorded in the git log and merged pull requests.
