# Licensing

OceanMail-owned source code, scripts, tests, build configuration and workflows
are licensed under the GNU Affero General Public License, version 3 only
(SPDX: AGPL-3.0-only). See LICENSE.

OceanMail-owned prose documentation, including Markdown documents at the root
and under documentation directories, is licensed under Creative Commons
Attribution-ShareAlike 4.0 International (SPDX: CC-BY-SA-4.0). See LICENSE-DOCS.
Code examples in documentation use AGPL-3.0-only unless otherwise identified.
Attribute OceanMail documentation to the OceanMail contributors and link to
the source repository, retaining existing attribution and change notices.

Third-party material, vendored notices, quoted material, upstream patches and
dependencies retain their own licenses and attribution. These grants do not
relicense upstream components or grant rights in third-party names or marks.
Existing file-specific notices take precedence over this default scope.
No additional trademark permission is granted.

Rust dependencies must be under a licence in the allowed set of
oceanmail-project ADR-028, rule 1. The set is the `allow` list in
[`deny.toml`](deny.toml), and CI fails on a dependency outside it. An
exception needs the owner and is written there with its reason.

This is a source release; it does not certify production readiness or clear
separate third-party binary redistribution obligations.
