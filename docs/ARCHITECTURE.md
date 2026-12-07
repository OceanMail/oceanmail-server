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
| Accounts, identity, authentication | `accounts` | not started |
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

Plain HTTP on loopback is for development and for a TLS-terminating proxy on the same
host. Every Station, gateway and client link to the Server must be authenticated and
encrypted (project ADR-009); no non-loopback plaintext listener will be supported for
those APIs.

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
