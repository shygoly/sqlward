# SqlWard (`sqlward`) — Column-Level SQL Lineage & Security Engine (Apache-2.0)

> **Release**: `v0.2.0` (`SqlWard` / `sqlward` per ADR-002; `lineage-agent` / `lineagekit` / `app.main:app` preserved as `0.x` compatibility shims).

Evidence-aware, deterministic column-level SQL lineage parser built on SQLGlot.
Completely stateless and offline: it never executes SQL and never connects to any database.

## Quickstart (Local Isolated Environment)

```bash
python3 -m venv .venv
.venv/bin/pip install --no-deps -r requirements-dev.lock
.venv/bin/pip install --no-deps -e .

# CLI (shares the exact same core as the HTTP service; `lineage-agent` and `lineagekit` remain 0.x aliases)
.venv/bin/sqlward parse \
  --dialect postgres \
  --sql "INSERT INTO dws.t (a, b) SELECT x, SUM(y) FROM ods.s GROUP BY x" \
  --pretty

# Versioned schema grounding report (binding-report/v1; no lineage edges)
.venv/bin/lineage-agent bind \
  --dialect postgres \
  --sql "SELECT t.id FROM ods.t t WHERE t.status = 'PAID'" \
  --catalog-schema '{"ods.t": ["id", "status"]}' \
  --pretty

# AST security policy decision (policy-decision/v1; ALLOW/DENY/NEED_CONTEXT)
.venv/bin/lineage-agent policy evaluate \
  --dialect postgres \
  --sql "SELECT t.id FROM ods.t t WHERE t.status = 'PAID'" \
  --policy-json '{"policyId":"local-read-only","policyVersion":"1.0.0","relations":{"ods.t":{"kind":"table","sensitivityLabels":[]}}}' \
  --principal-json '{"principalId":"local-dev","roles":["analyst"]}' \
  --pretty

# Signed, replayable decision evidence (decision-receipt/v1; HMAC local integrity only)
.venv/bin/lineage-agent receipt issue \
  --dialect postgres \
  --sql "SELECT t.id FROM ods.t t WHERE t.status = 'PAID'" \
  --policy-json '{"policyId":"local-read-only","policyVersion":"1.0.0","relations":{"ods.t":{"kind":"table","sensitivityLabels":[]}}}' \
  --principal-json '{"principalId":"local-dev","tenantId":"local","roles":["analyst"]}' \
  --tenant local --target warehouse \
  --keys-json '{"keys":[{"keyId":"local-1","secret":"local-integrity-key-material-0001","state":"active"}]}' \
  --key-id local-1 \
  --pretty

# HTTP service (backward-compatible sidecar entrypoint, private profile)
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8091

# Run full test suite
.venv/bin/pytest -v
```

## Docker Quickstart (Hardened Non-Root)

> **Important**: Build-time `docker build` requires registry/PyPI access to fetch the pinned base image digest and locked wheels; **runtime** is completely offline. Do **not** combine `-p` host port publishing with `--network none`.

### 1. Offline Isolated Container Verification (`--network none` + `docker exec` loopback)

```bash
docker build -t lineage-agent:local .

docker run -d --name lineage-agent-smoke \
  --network none \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --pids-limit=64 \
  --memory=256m \
  --cpus=1 \
  -e LINEAGE_PROFILE=public \
  lineage-agent:local

# Verify /health and /v1/parse/column via container loopback (zero outbound network)
docker exec lineage-agent-smoke python -c \
  "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8091/health', timeout=2).read().decode())"

docker rm -f lineage-agent-smoke
```

### 2. Private Mother-Repo Sidecar Mode (Local Loopback Only — NOT Public-Safe)

```bash
docker run --rm \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -e LINEAGE_PROFILE=private \
  -p 127.0.0.1:8091:8091 \
  lineage-agent:local
```

## Binding Report Contract (`binding-report/v1`, CLI only in this change)

`lineage-agent bind` exposes the deterministic grounding report over the same
`Catalog`/binder used by lineage parsing. The report contains one entry per column
reference (plus explicit write-target columns) and deliberately contains **no lineage
edges**. Each reference carries `reference` (verbatim SQL text, quoting preserved),
`state`, resolved `table`/`column` display identity, `statementIndex`, sanitized
`reason`, and the evidence `completeness` used for that decision. The source snapshot
records the catalog SHA-256, default schema, dialect context, identifier policy and
statement count.

| State | Meaning |
|---|---|
| `BOUND` | The reference resolves to one source under the available identifier policy. Binding is not an authorization grant. |
| `AMBIGUOUS_COLUMN` | An unqualified (or derived) column cannot be attributed to exactly one source. |
| `UNKNOWN_TABLE` | A catalog was supplied and the referenced table is absent from it. |
| `UNKNOWN_COLUMN` | The catalog entry is complete and the column is absent from it. |
| `INCONCLUSIVE_SCHEMA` | The catalog is partial/absent or a star cannot be expanded, so absence is not proven. |
| `INCONCLUSIVE_DIALECT` | The dialect is outside the supported identifier-policy set; no identity is claimed. |

HTTP `POST /v1/bind/column` and the TypeScript SDK method are explicitly deferred to
an additive follow-up; the existing HTTP OpenAPI contract and SDK are unchanged.

## Metadata Context Contract (`metadata-provider/v1`, CLI only in this change)

`lineage-agent metadata resolve` resolves tenant/target/version-scoped metadata context
through the versioned provider:

```bash
.venv/bin/lineage-agent metadata resolve \
  --tenant acme --target warehouse \
  --catalog-json '{"ods.t": ["id", "status"]}' \
  --pretty
```

The resolution carries a deterministic `status` (`RESOLVED` = protected-safe,
`NEED_CONTEXT` = display/diagnose only), a stable `reasonCode`, provenance
(`sourceSystem`, `revision`, `generatedAt`), `completeness`
(`complete`/`partial`/`absent`), provider-evaluated `freshness`, the
quote/case/order-preserving `catalogDigest`, `snapshotDigest`, identifier settings and
any supplied sensitivity/function/view metadata. Offline `--catalog-json` context is
caller-supplied, so it is always `NEED_CONTEXT` (`METADATA_NOT_AUTHORITATIVE`); only a
host-authorized catalog adapter can ground protected checks. Partial, absent, stale,
unauthorized and forged context never resolves as protected-fresh.

HTTP/OpenAPI and the TypeScript SDK remain unchanged; a metadata endpoint/SDK method is
explicitly deferred to an additive follow-up.
## Policy Decision Contract (`policy-decision/v1`, CLI only in this change)

`lineage-agent policy evaluate` evaluates the **typed SQLGlot AST** under the existing
bounded static-analysis path (preparse bounds, statement count, AST node limit, identifier
normalization). It never executes SQL, never connects to a database and never calls the
network. There is no regex-based authorization: regex checks only reject input (dynamic
templates, lexical bounds) before analysis.

The result is an authorization decision, deliberately separate from
`ParseColumnResponse.status` and from `binding-report/v1` states such as `BOUND`:

| Decision | Meaning |
|---|---|
| `ALLOW` | Every statement is permitted by the trusted policy snapshot. |
| `DENY` | A statement is denied (write/DDL/side effect, unsupported AST, unresolved function/relation, missing context that the policy requires, parse/bounds failure, principal mismatch). |
| `NEED_CONTEXT` | The policy cannot be decided from trusted inputs (trusted principal absent, required sensitivity labels missing, dialect identifier settings unknown). Never treated as allow. |

Deny precedence applies per statement and per report (`DENY` > `NEED_CONTEXT` > `ALLOW`).
Defaults are fail-closed: read-only profile, single statement, unknown functions and
relations denied, no implicit policy. The trusted inputs are the `PolicySnapshot` and the
authenticated `TrustedPrincipal`; they are operator/session inputs. The evaluation request
forbids extra fields, so a payload cannot smuggle a principal, policy, label or decision
claim into authorization.

Versioned fields: `contractVersion` (`policy-decision/v1`), `reasonCodeVersion`
(`policy-reasons/v1`), `functionRegistryVersion` (`policy-functions/v1`), the canonical
policy snapshot digest, per-statement operation/decision/reason codes and the SQL SHA-256.
Reason details are static text; raw SQL and relation identifiers are never echoed.

CLI exit codes: `0` = `ALLOW`, `1` = `DENY` or invalid input, `2` = `NEED_CONTEXT` or a
missing required flag. HTTP and TypeScript SDK policy surfaces are explicitly deferred to
an additive follow-up; the accepted HTTP OpenAPI contract and SDK are unchanged.

## Decision Receipt Contract (`decision-receipt/v1`, CLI only in this change)

`lineage-agent receipt issue|verify|replay` implements the replayable decision evidence
contract over the existing `ParseEvidence` and `policy-decision/v1` contracts.

A receipt **references** the existing `ParseEvidence` envelope (`parseEvidence` plus its
canonical `parseEvidenceSha256`); it does not re-declare evidence fields. It binds:

| Field | Meaning |
|---|---|
| `requestDigest` | canonical SHA-256 of the exact request parameters (SQL is bound by `inputSha256`, never stored) |
| `subject` | `tenant`, `target` and the trusted `principal` (principal id, tenant, roles) |
| `versions` | receipt/digest/IR versions plus parser, parse-contract, evidence and policy versions read from the evidence |
| `policy` | `policyId`, `policyVersion`, `profile`, canonical policy snapshot SHA-256 |
| `parseEvidenceSha256` | canonical SHA-256 of the referenced evidence envelope (schema/parser/build binding) |
| `decision` / `reasonCodes` / `statements` | `policy-decision/v1` outcome, never raw SQL or identifiers |
| `sqlHash` / `parseStatus` / `statementCount` | accepted parse-contract identity |
| `graphDigest` | canonical lineage graph digest (targets, edges, transform text, warning counts, parse status) |
| `decisionDigest` | deterministic digest over every field above; excludes `issuedAt` and `nonce` |
| `signature` | `HMAC-SHA256` value over `decisionDigest` + `issuedAt` + `nonce` + `keyId` |
| `issuedAt` / `nonce` / `keyId` | time, uniqueness and key identity outside the deterministic digest |

The same pinned inputs and policy snapshot reproduce the same `decisionDigest`; only the
signature changes with time/nonce. `assurance` records explicitly that HMAC-SHA256 with a
caller-supplied key registry is **local integrity evidence only**, not production PKI
signing; Ed25519/PKI signing and key custody are a follow-up. Digests are reproducibility
fingerprints, not anonymization.

Verification is offline and distinguishes three outcomes:

| Outcome | Meaning |
|---|---|
| `VERIFIED` | signature, deterministic content digest, evidence reference and authorized tenant all match |
| `REJECTED` | tampered decision/context/signature/timestamp, wrong or unknown key, wrong tenant/target/principal, or unsupported contract version |
| `NOT_REPLAYABLE` | the authorized original request, policy snapshot, principal or target was not supplied |

Replay never invents inputs: `lineage-agent receipt replay` requires the same authorized
`ParseColumnRequest`, `PolicySnapshot`, `TrustedPrincipal` and target, re-runs the bounded
parse core and the `policy-decision/v1` evaluation, and compares request/evidence/policy/
decision/graph digests. Key rotation keeps retired keys in the registry for historical
verification while only `active` keys may issue. Receipts never contain raw SQL, catalog
identifiers or key material; reason text is static.

CLI exit codes: `verify` returns `0` for `VERIFIED` and `1` for `REJECTED`; `replay`
returns `0` for `REPLAY_MATCH`, `1` for `REJECTED` and `2` for `NOT_REPLAYABLE`. The
optional encrypted replay-material store with retention and tenant access is a
host/DataGovernance concern and is not implemented in core. HTTP/OpenAPI and the TypeScript
SDK receipt surfaces are explicitly deferred to an additive follow-up; the accepted HTTP
contract and SDK are unchanged.

## Execution Permit Contract (`execution-permit/v1`, CLI + MCP issue surface in this change)

`lineage-agent permit issue|verify|consume` implements short-lived, single-use
authorization evidence. LineageKit **never executes SQL**; the permit is honoured only by
an external executor that owns database privileges and a transaction-bound recheck.

A permit binds:

| Field | Meaning |
|---|---|
| `sqlDigest` | SHA-256 of the exact SQL bytes (raw SQL is never stored) |
| `parameterDigest` / `parameterCount` | canonical digest of ordered typed parameters (`null`, `boolean`, `integer`, `number`, `string`); raw values are never stored |
| `subject` | authorized `tenant`, `target` and trusted `principal` |
| `policy` | trusted `policyId`, `policyVersion` and snapshot digest |
| `schemaIdentity` | trusted `MetadataSnapshot.version` and snapshot digest |
| `session` | `sessionId`, `single-statement` or `read-only-transaction`, read-only enforced |
| `audience` | explicit executor audiences (no wildcard) |
| `issuedAt` / `expiresAt` | lifetime; default 60 s, hard maximum 300 s |
| `keyId` / `nonce` / `signature` | HMAC-SHA256 key identity, single-use nonce and detached signature |

Issuance requires a `policy-decision/v1` `ALLOW` for a read-only statement, a trusted
principal, and an **authoritative, complete, fresh** `metadata-provider/v1` snapshot in
the exact tenant/target scope. `DENY`, `NEED_CONTEXT`, parse errors, dynamic SQL, write
statements, unsupported sessions and stale/partial/absent/untrusted metadata never yield
a permit.

Verification checks the signature, audience, tenant/principal/target binding, exact
SQL/parameter substitution, session semantics, expiry/not-yet-valid, policy and schema
currency, and revoked keys/nonces. `permit consume` atomically claims the nonce through
`InMemoryNonceStore` (single process) or `FileNonceStore` (`O_CREAT|O_EXCL`, cross-process);
a replay, concurrent replay, or unavailable nonce store fails closed. Key rotation keeps
`retired` keys for historical verification while only `active` keys issue; `revoked` keys
verify nothing.

`engine/lineage_agent/mock_executor.py` is a **reference harness**, not a database client.
It verifies and consumes the permit inside its own transaction, rechecks policy/schema/
revocation, reports `ACCEPTED`/`REJECTED`, and refuses any direct path. It counts direct
attempts so the frozen negative suite can prove zero successful bypasses. No claim of
enforcement is made without that exclusive external path.

```bash
# Trusted inputs are operator/adapter supplied; only sqlDigest is recorded.
lineage-agent permit issue --dialect postgres --sql "SELECT id FROM analytics.orders" \
  --policy-json policy.json --principal-json principal.json \
  --metadata-snapshot-json metadata.json --tenant tenant-a --target warehouse \
  --audience executor-prod --session-json '{"sessionId":"s1","mode":"read-only-transaction"}' \
  --keys-json keys.json --key-id k1

lineage-agent permit verify --permit-json permit.json --dialect postgres \
  --sql "SELECT id FROM analytics.orders" --keys-json keys.json \
  --audience executor-prod --tenant tenant-a --target warehouse \
  --principal-json principal.json --session-json '{"sessionId":"s1"}' \
  --policy-json policy.json --schema-json '{"version":"snapshot-1","digest":"<64 hex>"}'

lineage-agent permit consume ... --nonce-store /var/lib/lineagekit/nonces
```

MCP `request_execution_permit` routes through the same issuer and is still fail-closed:
without host-configured permit keys, signing key, audience, trusted policy/principal and
an authoritative metadata provider it returns the legacy denial. A returned permit is an
authorization artifact only; the MCP surface never executes SQL or claims enforcement.

HMAC-SHA256 with locally held keys is **local-integrity authorization only**, not PKI
signing; Ed25519/PKI signing and key custody are a follow-up. Digests are reproducibility
fingerprints, not anonymization. HTTP/OpenAPI and TypeScript SDK permit surfaces are
explicitly deferred; the accepted HTTP contract and SDK are unchanged.

## MCP Server Contract (`mcp-tools/v1`, stdio only in this change)

`lineage-agent mcp serve --stdio` is a thin JSON-RPC 2.0 adapter over the same engines
used by the CLI/HTTP/library. The MCP protocol version is pinned to **`2024-11-05`**;
`initialize`, `tools/list`, `tools/call` and `ping` are implemented over
newline-delimited JSON on stdio. Authenticated remote transport is explicitly deferred.

```bash
# Trusted context is supplied by the host, never by tool arguments.
.venv/bin/lineage-agent mcp serve --stdio \
  --tenant acme --principal-id analyst \
  --policy-json policy.json \
  --receipt-keys-json keys.json \
  --metadata-json metadata.json \
  --quota 100
```

| Tool | Reused engine | Advisory action |
|---|---|---|
| `resolve_sql_lineage` | `worker.execute_parse` (`ParseColumnResponse`) | `CONTINUE` only for `status: OK` |
| `inspect_column_provenance` | lineage edges filtered by target column | `HALT_AND_ASK` when no edge/evidence |
| `check_schema_binding` | `grounding.build_binding_report` (`binding-report/v1`) | `CONTINUE` only for `status: OK` |
| `validate_sql_security` | `policy.evaluate_policy` (`policy-decision/v1`) | `CONTINUE` only for `ALLOW` |
| `analyze_sql_impact` | `workflow.impact.decide_policy` | `CONTINUE` only for `PASS` |
| `check_sensitive_lineage` | `metadata.MetadataProvider` + lineage | `UNKNOWN`/`HALT_AND_ASK` when labels are absent; exact labels only |
| `verify_guardrail_receipt` | `receipt.verify_decision_receipt` | `CONTINUE` only for `VERIFIED` |
| `request_execution_permit` | `permit.issue_execution_permit` (`execution-permit/v1`) | `CONTINUE` only when issuance succeeds; external executor must verify + consume |

The prior names `analyze_sql`, `trace_column` and `assess_change` are advertised as
deprecated aliases and dispatch to the same handlers; no second parser or policy engine
exists. Every result carries a structured `action` (`CONTINUE` or `HALT_AND_ASK`) plus
sanitized `status`/`reasonCodes`; unknown or missing evidence never yields `CONTINUE`.

Trust and limits:

- Tenant, principal, policy snapshot, receipt keys and metadata context are host
  configuration. A `tenant`/`tenantId` value inside tool arguments is only a claim and is
  rejected unless it equals the trusted tenant (cross-tenant calls fail before analysis).
- Request lines are bounded by the execution profile's request bound (private 4 MiB,
  public 128 KiB), SQL by `max_sql_bytes`, results by `max_ipc_result_bytes`, and tool
  calls by `--quota`. Sessions are sequential; `notifications/cancelled` is best effort
  (a pre-cancelled request is never dispatched, an in-flight cancellation returns
  `-32800`) and pending-cancellation state is capped.
- Errors are typed: JSON-RPC `-32700/-32600/-32601/-32602/-32603`, adapter codes
  `-32001` (`REQUEST_TOO_LARGE`), `-32002` (`QUOTA_EXCEEDED`), `-32003`
  (`UNAUTHORIZED`), `-32004` (`TENANT_SCOPE_VIOLATION`), `-32005`
  (`CAPACITY_EXHAUSTED`) and `-32800` (`CANCELLED`). Rejected arguments never echo SQL or
  identifiers; the adapter writes no request/SQL content to stderr or logs.
- `request_execution_permit` routes through the same `execution-permit/v1` issuer as the
  CLI. Without host-configured permit keys/signing key/audience, trusted policy/principal
  and an authoritative metadata provider it returns the legacy fail-closed denial. A
  returned permit is an authorization artifact only; the MCP surface never executes SQL
  and never claims enforcement.
- Sensitivity labels are looked up exactly (column, then table-level). Missing labels are
  reported as `UNKNOWN`; target-column propagation is **not** evaluated in this version
  (`SENSITIVITY_PROPAGATION_NOT_EVALUATED`). Offline caller-supplied metadata is never
  authoritative, so `check_sensitive_lineage` stays `UNKNOWN` with
  `METADATA_NOT_AUTHORITATIVE`.

No SQL is executed, no database or network is contacted, and the accepted HTTP/OpenAPI
and TypeScript SDK contracts are unchanged. HTTP and SDK MCP integration is deferred.

## HTTP API Contract (`v1.0.0`, Evidence `v1.2`)

- `GET /health` → `{"ok": true}`
- `POST /v1/parse/column` → Documented statuses:
  - `200`: `ParseColumnResponse` (`status: OK | INCONCLUSIVE | ERROR`, `sqlHash`, `statements`, `diagnostics`, optional `evidence`)
  - `413`: `ErrorResponse` (`PAYLOAD_TOO_LARGE`, rejected before JSON decoding)
  - `422`: `SanitizedValidationErrorResponse` (`VALIDATION_ERROR`, never echoes raw SQL `input`)
  - `429`: `ErrorResponse` (`CONCURRENCY_LIMIT_EXCEEDED`)
  - `500`: `ErrorResponse` (`INTERNAL_ERROR`)

Catalog arrays preserve the original Java contract and assert a complete ordered column list.
Use `{"columns":["id"],"complete":false}` for a partial table entry. Missing table or column
metadata supplies no negative evidence. Star expansion and positional target inserts require
complete column lists.

Evidence v1.2 binds the effective dialect settings, schema completeness, limits, dependency lock
digest, and a SHA-256 identity over the shipped runtime source files. The identity can be verified
against a wheel's source files. An external build record maps that identity to the wheel and image
digests without embedding an artifact's own digest inside it. `unverified` indicates that the
runtime source and dependency lock could not be verified. The digests are reproducibility inputs
and should be treated as sensitive metadata. The TypeScript SDK requires all resource
limit fields in a supplied v1.1 or v1.2 envelope. It represents a legacy response
without an envelope as `evidence: null`, so no provenance is available for that result.
Set `requireEvidence: true` when constructing the SDK client to reject responses without
an envelope. This validates the envelope structure. Artifact identity still requires
comparison with an independently trusted build record.

## Resource Isolation and Quotas (M6)

- **Bounds before decode**: HTTP rejects bodies over `max_http_body_bytes` (including chunked
  requests) before JSON decoding. The CLI reads files and stdin with a bounded read
  (`max_sql_bytes` for SQL, `max_http_body_bytes` for request/catalog JSON) and rejects oversized
  input without loading it. SQL byte, schema, token, parenthesis-nesting and statement caps are
  checked before any AST is built.
- **Hard ceilings**: every operator-configurable limit has an absolute ceiling
  (`lineage_agent.limits.HARD_CEILINGS`, for example 16 MiB SQL, 256 MiB IPC result, 300 s timeout,
  1024 concurrent parses). Environment overrides above a ceiling, non-numeric values, `0`, negative
  values, non-finite timeouts and unrecognized booleans raise `ValueError` at startup instead of
  being silently clamped. Invalid configuration fails closed.
- **Bounded admission**: admission is non-blocking with a zero-length queue. A saturated caller
  receives HTTP `429` / `ConcurrencyLimitError` immediately instead of waiting in an unbounded
  queue. Capacity is held until process teardown is confirmed; if cleanup cannot be confirmed,
  `WORKER_CLEANUP_FAILED` keeps the slot occupied while a reaper retries.
- **Reserved tenant headroom**: one tenant can hold at most
  `max_concurrency - max(1, max_concurrency // 8)` slots, so at least one slot remains for another
  tenant whenever `max_concurrency > 1`. A single-slot deployment cannot partition capacity.
  `execute_parse(..., tenant_id=...)` accepts a tenant identity, and
  `create_app(..., tenant_resolver=...)` lets a trusted adapter map an authenticated request to
  that identity. The engine does not authenticate requests itself; do not pass an unverified
  client header as a tenant identity.
- **Isolation failure**: when the public profile cannot start an isolated worker, it returns
  `WORKER_SPAWN_FAILED` rather than parsing in-process. The public profile also refuses
  `isolate_process=False` and missing enforceable memory limits.
- **Cold vs warm**: there is no warm worker pool. Each isolated parse pays a fresh spawn. The
  measurement harness `scripts/bench_isolation.py` records observed cold-worker and warm
  in-process percentiles; pool work is `NOT_RUN` until isolation parity is demonstrated.

## Dialect Identifier Semantics

| Dialect | Identifier Policy | Ambiguity / Setting-Dependent Behavior |
|---|---|---|
| `postgres` | Unquoted folds to lowercase; double-quoted (`"..."`) preserves exact case | Distinct quoted columns/tables (`"UserId"` vs `userid`) are preserved; never merged |
| `oracle` | Unquoted folds to uppercase; double-quoted (`"..."`) preserves exact case | Unambiguous uppercase emits canonical lowercase; quoted `"id"` vs unquoted `id`/`"ID"` remain distinct |
| `mysql` | Columns are case-insensitive. Set `dialectContext.lowerCaseTableNames` to the observed database setting, 0, 1 or 2. | Candidates that depend on an unknown setting return `INCONCLUSIVE`. |
| `doris`, `starrocks` | Columns are case-insensitive. Table case semantics can depend on the deployment. | Case collisions or catalog matches that depend on unknown settings return `INCONCLUSIVE`. |
| `tsql` | `dialectContext.collation` accepts `Latin1_General_100_BIN2` or `Latin1_General_100_CI_AS`. The case-insensitive implementation is restricted to ASCII. | Declared collation must apply to the referenced namespaces. If the binding depends on an unknown setting, the result is `INCONCLUSIVE`. |
| `spark`, `hive` | Case-insensitive default (`spark.sql.caseSensitive` / metastore) | Case-colliding identifiers return explicit `INCONCLUSIVE` (`DIALECT_SETTING_REQUIRED` / `CATALOG_CASE_COLLISION`) |

T-SQL preserves unambiguous `catalog.schema.table` paths and accepts `catalog.schema` as its
default namespace. Ambiguous dotted table or schema identifier segments and unsupported multi-part
references return `INCONCLUSIVE`. For CLI parsing, pass the same settings as a JSON object using
`--dialect-context`.

## Trust Boundary & Privacy Notice

- **Fail-closed public isolation**: `LINEAGE_PROFILE=public` requires process isolation (`isolate_process=True`) and enforceable CPU + memory limits (`RLIMIT_AS` or verified Linux cgroup `memory.max`). On hosts without enforceable memory limits, `public` mode fails closed (`LIMIT_ENFORCEMENT_FAILED`) rather than silently falling back.
- **Unconfirmed worker cleanup**: `WORKER_CLEANUP_FAILED` keeps the worker's concurrency slot occupied while background cleanup retries. Its slot becomes available once the process has exited and the handle closes.
- **No persistence / no training**: Inputs and outputs are never persisted or used for model training by default.
- **Private diagnostics**: Use the local private profile for detailed diagnostics, statement warnings and expression text. The private HTTP profile is intended for the trusted Java sidecar boundary.
- **Public diagnostics**: Public CLI and HTTP responses use fixed diagnostic text. HTTP validation returns only known request field paths. Service logs record outcomes and diagnostic codes. The SDK treats server diagnostic text as untrusted and uses local templates.
- **Authorized lineage output**: Source and target table/column names are the result and remain sensitive. Public responses omit expression text, which can include SQL literals. A result requires authorization to be shared.
- **Public demo restriction**: Any future public demo is restricted to synthetic SQL only; arbitrary customer SQL ingestion requires a separate privacy review.
- **`maskingApplied` caveat**: Syntactic function-name token match only (`MASK*`, `MD5`, `SHA*`, `HASH`, `ENCRYPT`, `DESENSITIZE`); NOT proof of compliance or irreversible de-identification.
