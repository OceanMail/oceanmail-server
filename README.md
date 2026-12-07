# OceanMail Server

OceanMail Server is the hosted-service and authoritative public Internet-mail application boundary for OceanMail 0.2.

## Authority and scope

Organization-level OceanMail definition, architecture, cross-repository decisions, terminology, repository inventory, and current project state are authoritative in [`OceanMail/oceanmail-project`](https://github.com/OceanMail/oceanmail-project).

This repository owns hosted accounts/authentication, mailbox/service integration, outgoing/incoming public Internet-mail handoff, quotas/accounting implementation, abuse controls, billing boundaries, and Server-side APIs/jobs.

It does **not** own Desktop UI, onboard Station/radio integration, modem behavior, HERMES internals, or deployment infrastructure.

Start with root [`AGENTS.md`](AGENTS.md), [`docs/README.md`](docs/README.md), central [`workstreams/server.md`](https://github.com/OceanMail/oceanmail-project/blob/main/workstreams/server.md), and project ADR-006.

## 0.2 boundary

```text
native OMail / OceanMail Desktop / Station / authorized Gateway
    -> authenticated OceanMail service boundary
    -> OceanMail Server
    -> centralized public SMTP/MX boundary
    -> conventional Internet mail/services
```

OceanMail-operated Server/infrastructure is the only public Internet SMTP/MX boundary. Internet-connected Stations and gateway Stations do not independently deliver to arbitrary public SMTP systems and are not public MTAs merely because they have Internet connectivity or local Postfix capability. They exchange eligible OMail traffic with Server through the accepted authenticated OceanMail service boundary.

Native boat-to-boat/store-carry-forward OMail remains decentralized and does not require Server or Internet availability. If Server is temporarily unreachable, Internet-boundary work may be delayed and retried while viable native OMail paths continue.

Station-side HERMES/Mercury integration belongs in `OceanMail/oceanmail-station`. Server should remain transport-neutral enough that an authorized OceanMail request may arrive through HF-derived gateways, IP, cellular, satellite, or other supported paths without embedding modem/radio behavior here.

The architectural SMTP/MX authority is settled; exact production provider, host count, geographic placement, IP allocation, reputation operations, and scale-out/HA design remain implementation/deployment decisions.

## Implementation baseline

Server implementation must follow current 0.2 contracts. Reused authentication, queue, persistence and security patterns require review and revalidation.

The stack is Rust, axum and PostgreSQL (owner decision 2026-12-07). The current code is a bootstrap skeleton: configuration, database migrations, health endpoints and an append-only audit log. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Immediate milestone

Define and implement the narrow authenticated service contracts required for real 0.2 end-to-end operation, including Station/Server and direct-client/Server paths, while coordinating account/identity semantics with the Station and preserving truthful external-mail evidence.

Public-mail implementation must eventually cover durable SMTP/MX ingress/egress, destination retry, bounce handling, DKIM/SPF/DMARC alignment, reputation, abuse/rate controls, and operational evidence without distributing public-MTA responsibility to Stations.

Security, licensing, provider, and deployment decisions must remain explicit before production/public release.

## Public source status

This is an experimental bootstrap, not a production-ready implementation. See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md). The approved source/documentation licenses are installed. See [LICENSING.md](LICENSING.md) and [PUBLICATION.md](PUBLICATION.md). No additional inbound agreement is adopted. The public main branch is protected and hosted checks validate proposed changes; external-fork acceptance remains unverified.

## Licenses

OceanMail-owned code and validation tooling: [AGPL-3.0-only](LICENSE). Documentation: [CC-BY-SA-4.0](LICENSE-DOCS). See [scope](LICENSING.md) and the [fresh-history boundary](PUBLICATION.md).
