# Third-Party Notices

SqlWard is licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)).

Third-party dependencies are resolved from official registries (`crates.io` via
`native/Cargo.lock` and `npmjs.org` via package lockfiles) and are not vendored
into this repository.

## Core Runtime Dependencies

| Ecosystem | Package | Version | License | Role |
|---|---|---|---|---|
| cargo | `polyglot-sql` | 0.14.4 | MIT | 8-dialect offline SQL parser & AST |
| cargo | `serde` / `serde_json` | 1.0.x | MIT OR Apache-2.0 | Deterministic JSON serialization |
| cargo | `sha2` | 0.10.9 | MIT OR Apache-2.0 | SHA-256 digests & HMAC-SHA256 receipts |
| cargo | `thiserror` | 2.0.x | MIT OR Apache-2.0 | Typed error surfaces |
| cargo | `libc` | 0.2.x | MIT OR Apache-2.0 | Unix `RLIMIT` resource bounds (native only) |
| cargo | `stacker` | 0.1.x | MIT OR Apache-2.0 | Deep AST stack growth (native only, excluded on `wasm32`) |
| npm | `ajv` | 8.20.0 | MIT | JSON Schema validation in `@szdatatalk/sqlward-glue` |
| npm | `typescript` | 5.7.3 | Apache-2.0 | Dev-only build tool for `@szdatatalk/sqlward-sdk` |

A complete, machine-readable CycloneDX 1.5 SBOM of every transitive crate in
`native/Cargo.lock` is generated on every release via:

```bash
node scripts/generate-sbom.mjs
```
