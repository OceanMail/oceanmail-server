# OceanMail Server architecture (implementation)

Status: bootstrap. Organization-level authority is in
[`OceanMail/oceanmail-project`](https://github.com/OceanMail/oceanmail-project);
this file describes how this repository implements it and must not redefine it.

## Stack

Rust, axum and PostgreSQL (owner decision 2026-12-07, oceanmail-project issue #34).
The Rust toolchain is pinned in `rust-toolchain.toml` to the same version as the Station.
Database access uses `sqlx` with runtime-checked queries (no database needed to build).

## Layout

```text
Cargo.toml                     workspace
crates/oceanmail-server/       the Server binary and library
migrations/                    PostgreSQL migrations, embedded in the binary
```

The project's backend decomposition names six logical service domains. They start as
modules of one binary on one host. Each domain owns its own tables and its own router,
and talks to other domains only through their Rust API, so that a domain can later move
into its own crate and process without a rewrite.

| Logical domain (project spine) | Module | State |
|---|---|---|
| Internet mail conversion and handoff | `mail` | not started |
| Accounts, identity, authentication | `accounts` | provisional: names, passwords, sessions |
| Telemetry, reputation, abuse | `telemetry` | not started |
| Grid coordination and publishing (incl. Station key directory) | `grid` | not started |
| Software, config and dataset distribution | `distribution` | not started |
| Internal admin plane | `admin` | not started |
| Shared: config, database, HTTP, audit | `config`, `db`, `http`, `audit` | bootstrap |

## Configuration

Environment variables only. Nothing security-relevant has a default.

| Variable | Default | Meaning |
|---|---|---|
| `OCEANMAIL_DATABASE_URL` | none, required | PostgreSQL URL |
| `OCEANMAIL_LISTEN` | `127.0.0.1:8080` | HTTP listen address (loopback by default) |
| `OCEANMAIL_DB_MAX_CONNECTIONS` | `10` | pool size, 1 to 1000 |
| `OCEANMAIL_LOG` | `info` | `tracing` filter |

The binary applies pending migrations on start.

## HTTP

| Path | Purpose |
|---|---|
| `GET /healthz` | liveness; never touches the database |
| `GET /readyz` | readiness; 503 when the database does not answer within 2 s |
| `GET /v0/version` | name, version, API generation |
| `POST /v0/sessions` | password login; returns a 1-hour bearer token |
| `DELETE /v0/sessions/current` | log out the presented token |
| `GET /v0/me` | the authenticated account |

Plain HTTP on loopback is for development and for a TLS-terminating proxy on the same
host. Every Station, gateway and client link to the Server must be authenticated and
encrypted (project ADR-009); no non-loopback plaintext listener will be supported for
those APIs.

## Accounts (provisional)

Implements option A of oceanmail-project #47 D3 until the owner decides #35 and #7:

- **Names** follow ADR-011: lowercase `[a-z0-9._-]`, 1 to 32 characters, one namespace for
  persons and vessels, reserved local parts (`postmaster`, `abuse`, `ship`, ...). Call signs
  containing a digit are refused for persons; vessels may use a call sign or the interim
  `boatname-xxxx` Grid name. The exact call-sign shape is open (oceanmail-server#8).
- **Passwords** are Argon2id PHC strings (default parameters), minimum 12 characters.
  An unknown name costs the same hashing work as a wrong password.
- **Sessions** are random 256-bit bearer tokens (`oms_...`); only their SHA-256 is stored.
  They expire after one hour (the ADR-013 Station token lifetime) and are revoked on logout
  or when the account is disabled.
- **Throttling**: 10 failed logins in 15 minutes refuses further logins for that account,
  including with the right password, until failures age out.
- Every login failure returns the same `401 {"error":"login refused"}`.
- **No public sign-up.** Operators create and disable accounts with
  `oceanmail-server account create (person|vessel) NAME` (password on stdin) and
  `oceanmail-server account disable NAME`.

Not implemented: MFA, recovery, password change, device keys, Station-mediated login.

## Audit events

`audit_events` is an append-only table shared by all domains: who did what, when, to
which subject. It never holds message content, credentials or tokens. A database trigger
refuses `UPDATE` and `DELETE`. Retention rules are not decided yet (see oceanmail-project
issue #47, D10).

## Validation

- STATIC / UNIT: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, unit tests.
- INTEGRATION: `cargo test` with `DATABASE_URL` pointing at a PostgreSQL server; each
  `#[sqlx::test]` gets a fresh database with migrations applied. CI runs PostgreSQL 16.
- LIVE / PRODUCT: none. Nothing is deployed.

Run locally:

```sh
export DATABASE_URL=postgres://USER@127.0.0.1:5432/postgres
cargo test
OCEANMAIL_DATABASE_URL=postgres://USER@127.0.0.1:5432/oceanmail cargo run
```
