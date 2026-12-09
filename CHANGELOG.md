# Changelog — OceanMail Server

All notable changes to this repository. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: [SemVer 2.0.0](https://semver.org/) per [OceanMail ADR-021](https://github.com/OceanMail/oceanmail-project/blob/main/docs/decisions/ADR-021-versioning-and-compatibility.md) (`MAJOR.MINOR.PATCH+BUILD`; 0.x = prototype).

Rules: every PR that changes behaviour adds a line under **Unreleased** (Added / Changed / Fixed / Removed / Security). A release moves those lines under a new version heading, tags `vX.Y.Z`, publishes a GitHub Release with that section, and updates the compatibility table in `oceanmail-project` `docs/compatibility/COMPATIBILITY.md`.

## [Unreleased]

### Added

- TOTP recovery codes: 10 one-time codes returned when TOTP is confirmed, accepted in place of a TOTP code, `POST /v0/me/mfa/recovery-codes` to replace them. `POST /v0/me/mfa/totp/confirm` now answers `200` with `recovery_codes` instead of `204`.

### Changed

- Account re-checks share the login failure limit: wrong codes on `DELETE /v0/me/mfa/totp` and `POST /v0/me/mfa/recovery-codes`, and wrong current passwords on `POST /v0/me/password`, count as failures; while throttled these routes answer `429 {"error":"too many failed attempts"}`. Refusals are audited as `reauth.refused`.

## [0.2.0] — baseline, 2026-12-07 (not tagged)

Version history starts here. Earlier changes are recorded in the git log and merged pull requests.
