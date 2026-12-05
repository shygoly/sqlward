# Change: Typed Schema Catalog

## Why

PhysicalSchema is currently a map of relation names to column name lists; target write validation needs types, keys, constraints and completeness.

## What Changes

Introduce versioned catalog with source/system ID, dialect and case policy, qualified names, column types and parameters, nullability, defaults/generated columns, primary/unique/foreign keys and completeness at table and field levels. Retain legacy names-only catalog as explicitly incomplete. Distinguish unknown metadata from false. Use conservative type compatibility and explicit casts; no live discovery in core.

## Dependencies

Priority: P0. Prerequisites: `extract-shared-semantic-core`

## Impact

- New capability delta: `specs/add-typed-schema-catalog/spec.md` (unique capability; integrate with existing semantic-compiler specifications at implementation/archive time).
- Existing public v1 Rust, CLI, npm and WASM behavior remains compatible unless a separately documented safety fix requires a versioned change.
- This proposal does not authorize implementation, external deployment, package publication or database access.
