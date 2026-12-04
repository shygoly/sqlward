# ADR-002: Public package names and registry availability (`SqlWard` R1 resolution)

- **Status**: Accepted for repository rename (`SqlWard` / `sqlward` owner-approved 2026-12-03; public registry upload & legal trademark filing still gated on M4 release sign-off)
- **Date**: 2026-12-03 (updates 2026-11-30 availability audit)
- **Supersedes**: the M4 naming deferral in [ADR-001](adr-001-package-naming-and-versioning.md) and retires the collided `LineageKit` / `lineagekit` working name.
- **Governing constraints**: Constitution C7 (versioned contracts), C8 (offline core), C10 (no public grant or upload before rights, supply chain, history and release gates pass).

## Context

ADR-001 deferred the public distribution name and npm scope to the M4 availability gate. Registry checks identified a P0 naming collision (`R1`) on the working name `LineageKit` (`lineagekit` on PyPI is occupied by an unrelated `v1.0.19` genealogy package, and `lineagekit` repositories already exist on GitHub). Live registry and RDAP verification on 2026-12-03 confirmed clean availability for **`SqlWard`** (`sqlward`):

| Registry / Namespace | Candidate | Result (2026-12-03) | Interpretation |
|---|---|---|---|
| PyPI | `lineagekit` | **HTTP 200** (`v1.0.19`, genealogy library) | Occupied by an unrelated project; retired |
| PyPI | `sqlward` | HTTP 404 | Available; selected as unified Python distribution & import name |
| npm | `@sqlward/*` (`@sqlward/sdk`, `@sqlward/glue`, `@sqlward/native-contract`) | HTTP 404 | Available; selected as unified npm scope |
| Crates.io | `sqlward` / `sqlward-*` | HTTP 404 | Available; selected for all 9 native Rust workspace crates |
| GitHub Organization | `sqlward` | HTTP 404 | Available for clean orphan-history public repository |
| Domains (RDAP) | `sqlward.com`, `sqlward.dev` | HTTP 404 | Available at verification time |

Package and domain availability is a point-in-time observation, not a reservation. External registration and trademark checks remain required prior to public M4 upload.

## Decision

1. **Unified public brand & identifier**: adopt **`SqlWard`** (`sqlward`) across all public surfaces, retiring `LineageKit` / `lineagekit`.
2. **Rust native workspace (`native/crates/*`)**: rename all 9 workspace crates to `sqlward-ir`, `sqlward-binding`, `sqlward-lineage`, `sqlward-adapter-polyglot`, `sqlward-policy`, `sqlward-worker`, `sqlward-cli` (binary `sqlward`), `sqlward-py` (`sqlward-native` / PyO3 module `sqlward_native`), and `sqlward-wasm` (`sqlward_wasm_version` / `sw_wasm_*`).
3. **Python distribution & import**: target **`sqlward`** on PyPI (`import sqlward`, CLI `sqlward`), replacing the provisional `lineagekit` namespace while preserving `lineage-agent`, `lineage_agent`, and `app.main:app` compatibility shims during `0.x` per ADR-001.
4. **npm scope**: target **`@sqlward/sdk`**, **`@sqlward/glue`**, and **`@sqlward/native-contract`** (keeping `"private": true` until M4 release sign-off).
5. **No upload before M4 sign-off**: repository code refactoring proceeds in sequenced batches (`Batch 0`–`Batch 5`), while PyPI/npm/Crates upload, repository visibility change, and `LICENSE` grant remain gated on explicit M4 release authorization.

## Consequences

- Distribution name (`sqlward`), Python import (`sqlward`), native CLI (`sqlward`), Rust crate prefix (`sqlward-*`), and npm scope (`@sqlward/*`) align on a single collision-free identifier without needing a `-core` suffix workaround.
- Existing private M1 sidecar consumers (`DataGovernance` via `app.main:app` / `lineage_agent` / `LineageAgentClient`) remain unbroken throughout the `0.x` transition.

## Open decisions

- Owner/legal: complete Class 9 / Class 42 trademark clearance and claim `sqlward` accounts/domains.
- Owner/legal: finalize `LICENSE` file placement and authorize public M4 publication timing.

## 2026-12-04 npm Registry Publication Addendum

- Public npm packages are published under Suzhou DataTalk Information Technology's verified `@szdatatalk` organization scope alongside the unscoped `sqlward` convenience entry point:
  - `@szdatatalk/sqlward` (core zero-Python WASM runtime for Node.js and `./browser`)
  - `sqlward` (unscoped convenience re-export of `@szdatatalk/sqlward`)
  - `@szdatatalk/sqlward-sdk` (typed zero-dependency TypeScript HTTP client)
  - `@szdatatalk/sqlward-glue` (bounded Node.js CLI & dbt glue layer)
