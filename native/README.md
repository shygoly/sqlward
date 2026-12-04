# SqlWard native core (Phase 2)

Cargo workspace for the portable Rust semantic core. **Not production.**

- `crates/sqlward-ir` — versioned IR / graph contracts + golden fixtures
- `crates/sqlward-binding` — dialect fold + catalog/scope binding
- `crates/sqlward-lineage` — canonical graph compare vs phase-1 fixtures
- `crates/sqlward-adapter-polyglot` — pinned `polyglot-sql` 0.14.4 AST→lineage
- `crates/sqlward-policy` — local PASS/BLOCK/INCONCLUSIVE + evidence seal
- `crates/sqlward-worker` — bounded analysis facade
- `crates/sqlward-cli` — native CLI (**NOT_PROMOTED**)

Production SqlWard remains the Python engine under `../engine` (SQLGlot) until polyglot promotion and native parity gates pass.

```bash
cd native
cargo test --workspace --locked
cargo run -p sqlward-cli -- version
cargo run -p sqlward-cli -- analyze --dialect postgres --sql-file /path/to.sql
../scripts/phase2/package-native-cli.sh
```

Evidence: `../evidence/phase2/`.
