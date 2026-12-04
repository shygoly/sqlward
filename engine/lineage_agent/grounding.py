"""Versioned, read-only schema grounding report (``binding-report/v1``).

The report answers one question per SQL reference: which physical (or derived) table
and column does this reference bind to, and on what authoritative evidence?

Design constraints (constitution C1-C10):

* Reuses the existing :class:`lineage_agent.parser.Catalog` and SQLGlot scopes; it does
  not implement a second SQL parser.
* Never executes SQL, never connects to a database and never invents a binding.
* ``UNKNOWN_COLUMN`` / ``UNKNOWN_TABLE`` are only emitted when the supplied catalog
  actually proves absence (``complete=True`` table entry or a catalog that contains
  no such table). Partial or absent catalogs degrade to ``INCONCLUSIVE_SCHEMA``.
* Identifier folding and quoted-case preservation come from the existing parser
  helpers, so ``binding-report/v1`` and ``ParseColumnResponse`` cannot disagree about
  displayed identity.
* The report deliberately contains no lineage edges. Edge extraction keeps its
  existing contract in :func:`lineage_agent.parser.parse_column_lineage`.
"""

from __future__ import annotations

from typing import Literal

import sqlglot
from pydantic import BaseModel, ConfigDict, Field
from sqlglot import exp
from sqlglot.errors import ParseError, SqlglotError, TokenError
from sqlglot.optimizer.scope import Scope, build_scope

from .dialects import identifier_policy, normalize_dialect, to_sqlglot_dialect
from .limits import ExecutionLimits, check_preparse_bounds
from .models import CatalogSchema, Diagnostic, DialectContext
from .parser import (
    _DYNAMIC_SQL,
    _attach_with,
    _check_ast_nodes,
    _default_namespace,
    _display_ident,
    _display_table_name,
    _effective_dialect_context,
    _normalize_identifiers,
    _target_from,
    _unwrap_query,
    _validate_sql_namespaces,
    Catalog,
    Inconclusive,
    ResourceLimitExceeded,
    StatementAnalyzer,
    default_schema_context,
    schema_context,
    sql_hash,
)

BINDING_REPORT_VERSION = "binding-report/v1"

BindingState = Literal[
    "BOUND",
    "AMBIGUOUS_COLUMN",
    "UNKNOWN_TABLE",
    "UNKNOWN_COLUMN",
    "INCONCLUSIVE_SCHEMA",
    "INCONCLUSIVE_DIALECT",
]
Completeness = Literal["complete", "partial", "absent"]


class BindingReportRequest(BaseModel):
    """Input for the versioned binding report.

    ``dialect`` is intentionally not validated here: an unsupported dialect must be
    reported as ``INCONCLUSIVE_DIALECT`` instead of being rejected by validation.
    """

    model_config = ConfigDict(extra="forbid")

    dialect: str = Field(description="SQL dialect name, including unsupported names which report INCONCLUSIVE_DIALECT.")
    sql: str = Field(min_length=1, max_length=2_000_000, description="SQL text analyzed statically; never executed.")
    defaultSchema: str | None = Field(default=None, description="Optional default schema for unqualified tables.")
    catalogSchema: CatalogSchema | None = Field(
        default=None,
        description="Ordered complete column lists or explicit complete/partial table entries.",
    )
    dialectContext: DialectContext | None = Field(
        default=None,
        description="Explicit database identifier settings, when known.",
    )


class BindingSourceSnapshot(BaseModel):
    """Immutable description of the evidence the report was computed against."""

    catalogState: Literal["absent", "empty", "provided"]
    catalogSha256: str | None = Field(
        default=None,
        description=(
            "Canonical quote/case/order-preserving SHA-256 of catalogSchema "
            "(reproducibility, not anonymization)."
        ),
    )
    defaultSchema: str | None = None
    defaultSchemaSha256: str | None = Field(
        default=None,
        description="Canonical SHA-256 of the effective default schema (not anonymization).",
    )
    dialect: str
    dialectContext: DialectContext | None = None
    identifierPolicy: str | None = None
    statementCount: int = Field(default=0, ge=0)


class BindingReference(BaseModel):
    """One SQL column reference and its authoritative binding state."""

    reference: str = Field(description="Reference text exactly as written, including quoting.")
    state: BindingState
    table: str | None = Field(default=None, description="Resolved table display identity, if established.")
    column: str | None = Field(default=None, description="Resolved column display identity, if established.")
    statementIndex: int = Field(ge=0)
    reason: str | None = Field(default=None, description="Sanitized reason; never contains raw SQL.")
    completeness: Completeness = Field(
        description="Completeness of the catalog evidence used for this reference.",
    )


class BindingReport(BaseModel):
    """Versioned binding report. Deliberately has no lineage edge field."""

    contractVersion: str = BINDING_REPORT_VERSION
    status: Literal["OK", "INCONCLUSIVE", "ERROR"]
    sqlHash: str
    source: BindingSourceSnapshot
    references: list[BindingReference] = Field(default_factory=list)
    diagnostics: list[Diagnostic] = Field(default_factory=list)


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------


def _empty_source(
    *,
    catalog_state: str,
    catalog_sha: str | None,
    default_schema: str | None,
    default_sha: str | None,
    dialect: str,
    context: DialectContext | None,
    policy: str | None,
    statement_count: int = 0,
) -> BindingSourceSnapshot:
    return BindingSourceSnapshot(
        catalogState=catalog_state,  # type: ignore[arg-type]
        catalogSha256=catalog_sha,
        defaultSchema=default_schema,
        defaultSchemaSha256=default_sha,
        dialect=dialect,
        dialectContext=context,
        identifierPolicy=policy,
        statementCount=statement_count,
    )


def _status(
    diagnostics: list[Diagnostic], references: list[BindingReference],
) -> Literal["OK", "INCONCLUSIVE", "ERROR"]:
    if any(d.severity == "ERROR" for d in diagnostics):
        return "ERROR"
    if any(d.severity == "INCONCLUSIVE" for d in diagnostics):
        return "INCONCLUSIVE"
    if any(ref.state != "BOUND" for ref in references):
        return "INCONCLUSIVE"
    return "OK"


def _diag(code: str, message: str, *, severity: Literal["INFO", "INCONCLUSIVE", "ERROR"] = "INCONCLUSIVE",
          statement_index: int | None = None) -> Diagnostic:
    return Diagnostic(code=code, severity=severity, message=message, statementIndex=statement_index)


def _node_span(node: exp.Expression) -> tuple[int, int] | None:
    starts: list[int] = []
    ends: list[int] = []
    for sub in node.walk():
        start = sub.meta.get("start")
        end = sub.meta.get("end")
        if isinstance(start, int) and isinstance(end, int):
            starts.append(start)
            ends.append(end)
    if not starts or not ends:
        return None
    return min(starts), max(ends)


def _original_ident(ident: exp.Identifier) -> tuple[str, bool]:
    raw = ident.meta.get("grounding_original")
    quoted = bool(ident.meta.get("grounding_quoted")) or bool(ident.quoted)
    return (raw if isinstance(raw, str) else str(ident.this)), quoted


def _fallback_text(parts: list[exp.Identifier]) -> str:
    rendered: list[str] = []
    for ident in parts:
        raw, quoted = _original_ident(ident)
        rendered.append(f'"{raw}"' if quoted else raw)
    return ".".join(rendered)


def _reference_text(sql: str, node: exp.Expression, parts: list[exp.Identifier]) -> str:
    """Slice the original SQL token span so quoting and case are preserved verbatim."""
    span = _node_span(node)
    if span is not None:
        start, end = span
        if 0 <= start <= end < len(sql):
            return sql[start:end + 1]
    return _fallback_text(parts)


def _capture_original_identifiers(tree: exp.Expression) -> None:
    """Record quoting before the parser normalizes identifiers in place."""
    for ident in tree.find_all(exp.Identifier):
        ident.meta["grounding_original"] = str(ident.this)
        ident.meta["grounding_quoted"] = bool(ident.quoted)


def _query_and_target(
    statement: exp.Expression, dialect: str, colliding: set[str],
) -> tuple[exp.Expression | None, exp.Table | None, list[exp.Identifier], str | None]:
    """Return (query, target table, target column nodes, unsupported reason)."""
    if isinstance(statement, (exp.Select, exp.Union, exp.Subquery)) or (
        hasattr(exp, "SetOperation") and isinstance(statement, exp.SetOperation)
    ):
        return statement, None, [], None
    if isinstance(statement, exp.Insert):
        query = _unwrap_query(statement.expression)
        target, _ = _target_from(statement.this, dialect, colliding)
        if query is None:
            return None, target, [], "INSERT without a SELECT source has no bindable references"
        return _attach_with(statement, query), target, _target_column_nodes(statement.this), None
    if isinstance(statement, exp.Create) and statement.args.get("expression") is not None:
        kind = str(statement.args.get("kind") or "").upper()
        query = _unwrap_query(statement.expression)
        target, _ = _target_from(statement.this, dialect, colliding)
        if query is None or kind not in {"TABLE", "VIEW"}:
            return None, target, [], f"CREATE {kind} has no bindable query"
        return _attach_with(statement, query), target, _target_column_nodes(statement.this), None
    return None, None, [], f"{statement.key.upper()} statements are not supported by the binding report"


def _target_column_nodes(node: exp.Expression | None) -> list[exp.Identifier]:
    if isinstance(node, exp.Schema):
        return [item for item in node.expressions if isinstance(item, exp.Identifier)]
    return []


def _find_source(scope: Scope, alias: str, analyzer: StatementAnalyzer) -> Scope | exp.Expression | None:
    cursor: Scope | None = scope
    while cursor is not None:
        source = analyzer._candidate_sources(cursor).get(alias)
        if source is not None:
            return source
        cursor = cursor.parent
    return None


def _visible_candidates(scope: Scope, analyzer: StatementAnalyzer) -> dict[str, Scope | exp.Expression]:
    cursor: Scope | None = scope
    while cursor is not None:
        candidates = analyzer._candidate_sources(cursor)
        if candidates:
            return candidates
        cursor = cursor.parent
    return {}


def _presence(analyzer: StatementAnalyzer, source: Scope | exp.Expression, name: str) -> bool | None:
    return analyzer._column_presence(source, name)


def _source_completeness(
    analyzer: StatementAnalyzer, catalog: Catalog, source: Scope | exp.Expression,
) -> Completeness:
    if isinstance(source, Scope):
        names = analyzer._derived_names(source)
        return "absent" if ("*" in names or "" in names) else "complete"
    entry = catalog.lookup(catalog.table_key(source))
    if entry is None:
        return "absent"
    return "complete" if entry.complete else "partial"


def _candidates_completeness(
    analyzer: StatementAnalyzer,
    catalog: Catalog,
    candidates: dict[str, Scope | exp.Expression],
    catalog_state: str,
) -> Completeness:
    if catalog_state != "provided":
        return "absent"
    completeness = {_source_completeness(analyzer, catalog, source) for source in candidates.values()}
    if "absent" in completeness:
        return "absent"
    if "partial" in completeness:
        return "partial"
    return "complete"


def _trace_physical_column(
    analyzer: StatementAnalyzer, scope: Scope, column: exp.Column,
) -> tuple[str, str] | None:
    """Resolve a derived-source reference to one physical column when unambiguous.

    This is an enrichment only: a failed trace keeps the derived alias/name, never a
    fabricated physical identity.
    """
    try:
        leaves = analyzer.resolve_column(column, scope)
    except (Inconclusive, SqlglotError, KeyError, IndexError):
        return None
    if len(leaves) != 1 or leaves[0].expr is not None:
        return None
    return leaves[0].table, leaves[0].column


def _resolve_source(
    *,
    analyzer: StatementAnalyzer,
    catalog: Catalog,
    catalog_state: str,
    dialect: str,
    colliding: set[str],
    scope: Scope,
    column: exp.Column,
    source: Scope | exp.Expression,
    alias: str,
    name: str,
    statement_index: int,
) -> tuple[BindingState, str | None, str, Completeness, str | None]:
    column_display = _display_ident(name, dialect, colliding)
    if isinstance(source, Scope):
        names = analyzer._derived_names(source)
        occurrences = names.count(name)
        if occurrences == 1:
            table_display = _display_ident(alias, dialect, colliding)
            physical = _trace_physical_column(analyzer, scope, column)
            if physical is not None:
                table_display, column_display = physical
            return "BOUND", table_display, column_display, "complete", None
        if occurrences > 1:
            return (
                "AMBIGUOUS_COLUMN",
                None,
                column_display,
                _source_completeness(analyzer, catalog, source),
                "derived source exposes the column more than once",
            )
        if "*" in names or "" in names:
            return (
                "INCONCLUSIVE_SCHEMA",
                _display_ident(alias, dialect, colliding),
                column_display,
                "absent",
                "derived source exposes an unexpanded star projection",
            )
        return (
            "UNKNOWN_COLUMN",
            _display_ident(alias, dialect, colliding),
            column_display,
            "complete",
            "column is absent from the derived source projection",
        )

    entry = catalog.lookup(catalog.table_key(source))
    table_display = _display_table_name(catalog.table_key(source), dialect, colliding)
    if entry is None:
        if catalog_state == "provided":
            return (
                "UNKNOWN_TABLE",
                table_display,
                column_display,
                "absent",
                "referenced table is not present in the supplied catalog",
            )
        return (
            "INCONCLUSIVE_SCHEMA",
            table_display,
            column_display,
            "absent",
            "catalog was not supplied for the referenced table",
        )
    if name in entry.columns:
        completeness: Completeness = "complete" if entry.complete else "partial"
        return "BOUND", table_display, column_display, completeness, None
    if entry.complete:
        return (
            "UNKNOWN_COLUMN",
            table_display,
            column_display,
            "complete",
            "column is absent from the complete catalog entry",
        )
    return (
        "INCONCLUSIVE_SCHEMA",
        table_display,
        column_display,
        "partial",
        "column is absent from a partial catalog entry",
    )


def _resolve_column(
    *,
    analyzer: StatementAnalyzer,
    catalog: Catalog,
    catalog_state: str,
    dialect: str,
    colliding: set[str],
    scope: Scope,
    column: exp.Column,
    statement_index: int,
) -> tuple[BindingState, str | None, str, Completeness, str | None]:
    name = column.name
    column_display = _display_ident(name, dialect, colliding)

    if column.table:
        source = _find_source(scope, column.table, analyzer)
        if source is None:
            return (
                "UNKNOWN_TABLE",
                _display_ident(column.table, dialect, colliding),
                column_display,
                "absent",
                "reference qualifier does not match any visible source",
            )
        return _resolve_source(
            analyzer=analyzer,
            catalog=catalog,
            catalog_state=catalog_state,
            dialect=dialect,
            colliding=colliding,
            scope=scope,
            column=column,
            source=source,
            alias=column.table,
            name=name,
            statement_index=statement_index,
        )

    candidates = _visible_candidates(scope, analyzer)
    if not candidates:
        return (
            "INCONCLUSIVE_SCHEMA",
            None,
            column_display,
            "absent",
            "column has no visible source relation",
        )

    presence = {alias: _presence(analyzer, source, name) for alias, source in candidates.items()}
    present = [alias for alias, flag in presence.items() if flag is True]
    unknown = [alias for alias, flag in presence.items() if flag is None]

    if len(present) == 1 and not unknown:
        return _resolve_source(
            analyzer=analyzer,
            catalog=catalog,
            catalog_state=catalog_state,
            dialect=dialect,
            colliding=colliding,
            scope=scope,
            column=column,
            source=candidates[present[0]],
            alias=present[0],
            name=name,
            statement_index=statement_index,
        )
    if present:
        return (
            "AMBIGUOUS_COLUMN",
            None,
            column_display,
            _candidates_completeness(analyzer, catalog, candidates, catalog_state),
            "column cannot be attributed to exactly one source",
        )
    if len(candidates) == 1:
        alias, source = next(iter(candidates.items()))
        return _resolve_source(
            analyzer=analyzer,
            catalog=catalog,
            catalog_state=catalog_state,
            dialect=dialect,
            colliding=colliding,
            scope=scope,
            column=column,
            source=source,
            alias=alias,
            name=name,
            statement_index=statement_index,
        )
    if catalog_state != "provided" or unknown:
        return (
            "INCONCLUSIVE_SCHEMA",
            None,
            column_display,
            _candidates_completeness(analyzer, catalog, candidates, catalog_state),
            "catalog completeness does not prove column absence across candidate sources",
        )
    return (
        "UNKNOWN_COLUMN",
        None,
        column_display,
        "complete",
        "column is absent from every complete candidate source",
    )


def _resolve_star(
    *,
    analyzer: StatementAnalyzer,
    catalog: Catalog,
    catalog_state: str,
    dialect: str,
    colliding: set[str],
    scope: Scope,
    projection: exp.Expression,
    statement_index: int,
) -> tuple[BindingState, str | None, str, Completeness, str | None]:
    qualifier = projection.table if isinstance(projection, exp.Column) else ""
    if qualifier:
        source = _find_source(scope, qualifier, analyzer)
        if source is None:
            return (
                "UNKNOWN_TABLE",
                _display_ident(qualifier, dialect, colliding),
                "*",
                "absent",
                "reference qualifier does not match any visible source",
            )
        targets = {qualifier: source}
    else:
        targets = _visible_candidates(scope, analyzer)

    if not targets:
        return ("INCONCLUSIVE_SCHEMA", None, "*", "absent", "star has no visible source relation")

    states: list[BindingState] = []
    tables: list[str] = []
    for alias, source in targets.items():
        if isinstance(source, Scope):
            names = analyzer._derived_names(source)
            tables.append(_display_ident(alias, dialect, colliding))
            states.append("INCONCLUSIVE_SCHEMA" if ("*" in names or "" in names) else "BOUND")
            continue
        key = catalog.table_key(source)
        tables.append(_display_table_name(key, dialect, colliding))
        entry = catalog.lookup(key)
        if entry is None:
            states.append("UNKNOWN_TABLE" if catalog_state == "provided" else "INCONCLUSIVE_SCHEMA")
        elif entry.complete:
            states.append("BOUND")
        else:
            states.append("INCONCLUSIVE_SCHEMA")

    completeness = _candidates_completeness(analyzer, catalog, targets, catalog_state)
    table_display = tables[0] if len(tables) == 1 else None
    if "UNKNOWN_TABLE" in states:
        return ("UNKNOWN_TABLE", table_display, "*", completeness,
                "star references a table that is not present in the supplied catalog")
    if "INCONCLUSIVE_SCHEMA" in states:
        reason = (
            "star cannot be expanded without a complete catalog entry"
            if catalog_state == "provided"
            else "star cannot be expanded because no catalog was supplied"
        )
        return ("INCONCLUSIVE_SCHEMA", table_display, "*", completeness, reason)
    return ("BOUND", table_display, "*", completeness, None)


def _target_references(
    *,
    catalog: Catalog,
    catalog_state: str,
    dialect: str,
    colliding: set[str],
    target: exp.Table | None,
    columns: list[exp.Identifier],
    sql: str,
    statement_index: int,
) -> list[BindingReference]:
    if target is None or not columns:
        return []
    table_display = _display_table_name(catalog.table_key(target), dialect, colliding)
    entry = catalog.lookup(catalog.table_key(target))
    references: list[BindingReference] = []
    for node in columns:
        name = str(node.name)
        column_display = _display_ident(name, dialect, colliding)
        reference = _reference_text(sql, node, [node])
        if entry is None:
            if catalog_state == "provided":
                state: BindingState = "UNKNOWN_TABLE"
                completeness: Completeness = "absent"
                reason = "write target is not present in the supplied catalog"
            else:
                state = "INCONCLUSIVE_SCHEMA"
                completeness = "absent"
                reason = "catalog was not supplied for the write target"
        elif name in entry.columns:
            state = "BOUND"
            completeness = "complete" if entry.complete else "partial"
            reason = None
        elif entry.complete:
            state = "UNKNOWN_COLUMN"
            completeness = "complete"
            reason = "write target column is absent from the complete catalog entry"
        else:
            state = "INCONCLUSIVE_SCHEMA"
            completeness = "partial"
            reason = "write target column is absent from a partial catalog entry"
        references.append(
            BindingReference(
                reference=reference,
                state=state,
                table=table_display,
                column=column_display,
                statementIndex=statement_index,
                reason=reason,
                completeness=completeness,
            )
        )
    return references


def _is_output_alias_reference(scope: Scope, column: exp.Column) -> bool:
    """True when a clause reference names a projection alias rather than a schema column."""
    if column.table:
        return False
    aliases = [projection.alias_or_name for projection in scope.expression.selects]
    if aliases.count(column.name) != 1:
        return False
    for ancestor in (exp.Group, exp.Having, exp.Order, exp.Qualify):
        clause = column.find_ancestor(ancestor)
        if clause is not None and clause.parent is scope.expression:
            return True
    return False


def _collect_references(
    *,
    query: exp.Expression,
    analyzer: StatementAnalyzer,
    catalog: Catalog,
    catalog_state: str,
    dialect: str,
    colliding: set[str],
    sql: str,
    statement_index: int,
) -> tuple[list[BindingReference], list[Diagnostic]]:
    references: list[BindingReference] = []
    diagnostics: list[Diagnostic] = []
    root = build_scope(query)
    if root is None:
        return [], [
            _diag(
                "NO_QUERY_SCOPE",
                "statement does not contain an analysable query",
                statement_index=statement_index,
            )
        ]

    for scope in root.traverse():
        for column in scope.columns:
            if _is_output_alias_reference(scope, column):
                continue
            parts = [
                part for key in ("catalog", "db", "table")
                if isinstance((part := column.args.get(key)), exp.Identifier)
            ]
            if isinstance(column.this, exp.Identifier):
                parts.append(column.this)
            reference = _reference_text(sql, column, parts)
            state, table, column_display, completeness, reason = _resolve_column(
                analyzer=analyzer,
                catalog=catalog,
                catalog_state=catalog_state,
                dialect=dialect,
                colliding=colliding,
                scope=scope,
                column=column,
                statement_index=statement_index,
            )
            references.append(
                BindingReference(
                    reference=reference,
                    state=state,
                    table=table,
                    column=column_display,
                    statementIndex=statement_index,
                    reason=reason,
                    completeness=completeness,
                )
            )
        for projection in scope.expression.selects:
            if not StatementAnalyzer._is_star(projection):
                continue
            reference = _reference_text(sql, projection, [])
            state, table, column_display, completeness, reason = _resolve_star(
                analyzer=analyzer,
                catalog=catalog,
                catalog_state=catalog_state,
                dialect=dialect,
                colliding=colliding,
                scope=scope,
                projection=projection,
                statement_index=statement_index,
            )
            references.append(
                BindingReference(
                    reference=reference,
                    state=state,
                    table=table,
                    column=column_display,
                    statementIndex=statement_index,
                    reason=reason,
                    completeness=completeness,
                )
            )
    return references, diagnostics


def _unsupported_dialect_references(
    statement: exp.Expression, sql: str, statement_index: int,
) -> tuple[list[BindingReference], list[Diagnostic]]:
    """Enumerate references for a SQLGlot-known dialect outside our identifier policy.

    No identity is resolved: every reference is explicitly ``INCONCLUSIVE_DIALECT``.
    """
    references: list[BindingReference] = []
    diagnostics: list[Diagnostic] = []
    query, _target, _columns, _reason = _query_and_target(statement, "", set())
    if query is None:
        return [], [_diag("UNSUPPORTED_STATEMENT", "statement kind cannot be enumerated for an unsupported dialect",
                          statement_index=statement_index)]
    root = build_scope(query)
    if root is None:
        return [], [_diag("NO_QUERY_SCOPE", "statement does not contain an analysable query",
                          statement_index=statement_index)]
    for scope in root.traverse():
        for column in scope.columns:
            parts = [
                part for key in ("catalog", "db", "table")
                if isinstance((part := column.args.get(key)), exp.Identifier)
            ]
            if isinstance(column.this, exp.Identifier):
                parts.append(column.this)
            references.append(
                BindingReference(
                    reference=_reference_text(sql, column, parts),
                    state="INCONCLUSIVE_DIALECT",
                    table=None,
                    column=None,
                    statementIndex=statement_index,
                    reason="dialect is not supported by the identifier policy",
                    completeness="absent",
                )
            )
        for projection in scope.expression.selects:
            if StatementAnalyzer._is_star(projection):
                references.append(
                    BindingReference(
                        reference=_reference_text(sql, projection, []),
                        state="INCONCLUSIVE_DIALECT",
                        table=None,
                        column=None,
                        statementIndex=statement_index,
                        reason="dialect is not supported by the identifier policy",
                        completeness="absent",
                    )
                )
    return references, diagnostics


# --------------------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------------------


def build_binding_report(
    request: BindingReportRequest,
    limits: ExecutionLimits | None = None,
) -> BindingReport:
    """Build a deterministic, versioned schema binding report.

    The function is stateless and offline. It never executes the supplied SQL.
    """
    active = limits or ExecutionLimits.for_profile("private")
    raw_dialect = (request.dialect or "").strip()
    digest = sql_hash(request.sql)
    catalog_state, catalog_sha = schema_context(request.catalogSchema)

    normalized = normalize_dialect(raw_dialect)
    if normalized is not None:
        dialect = to_sqlglot_dialect(normalized)
        context = _effective_dialect_context(dialect, request.dialectContext)
        policy: str | None = identifier_policy(dialect)
        _, default_sha = default_schema_context(request.defaultSchema, dialect, context)
    else:
        dialect = raw_dialect
        context = request.dialectContext
        policy = None
        default_sha = None

    def _source(statement_count: int) -> BindingSourceSnapshot:
        return _empty_source(
            catalog_state=catalog_state,
            catalog_sha=catalog_sha,
            default_schema=request.defaultSchema,
            default_sha=default_sha,
            dialect=dialect,
            context=context,
            policy=policy,
            statement_count=statement_count,
        )

    diagnostics: list[Diagnostic] = []
    references: list[BindingReference] = []

    if not request.sql.strip():
        diagnostics.append(_diag("EMPTY_SQL", "sql is empty", severity="ERROR"))
        return BindingReport(
            status="ERROR", sqlHash=digest, source=_source(0), references=[], diagnostics=diagnostics,
        )

    violation = check_preparse_bounds(request.sql, request.catalogSchema, active)
    if violation is not None:
        code, message = violation
        diagnostics.append(_diag(code, message, severity="ERROR"))
        return BindingReport(
            status="ERROR", sqlHash=digest, source=_source(0), references=[], diagnostics=diagnostics,
        )

    if _DYNAMIC_SQL.search(request.sql):
        diagnostics.append(
            _diag(
                "DYNAMIC_SQL",
                "SQL contains unresolved template placeholders; binding cannot be determined statically",
            )
        )
        return BindingReport(
            status="INCONCLUSIVE", sqlHash=digest, source=_source(0), references=[], diagnostics=diagnostics,
        )

    if normalized is None:
        statements: list[exp.Expression] = []
        try:
            statements = [s for s in sqlglot.parse(request.sql, dialect=raw_dialect) if s is not None]
        except (ValueError, ParseError, TokenError, SqlglotError):
            statements = []
        if len(statements) > active.max_statements:
            diagnostics.append(
                _diag(
                    "STATEMENT_LIMIT_EXCEEDED",
                    f"SQL statement count ({len(statements)}) exceeds limit ({active.max_statements})",
                    severity="ERROR",
                )
            )
            return BindingReport(
                status="ERROR", sqlHash=digest, source=_source(len(statements)), references=[], diagnostics=diagnostics,
            )
        for index, statement in enumerate(statements):
            try:
                _check_ast_nodes(statement, active.max_ast_nodes)
            except ResourceLimitExceeded as limit_err:
                diagnostics.append(_diag(limit_err.code, limit_err.message, severity="ERROR", statement_index=index))
                return BindingReport(
                    status="ERROR", sqlHash=digest, source=_source(len(statements)),
                    references=references, diagnostics=diagnostics,
                )
            statement_refs, statement_diags = _unsupported_dialect_references(statement, request.sql, index)
            references.extend(statement_refs)
            diagnostics.extend(statement_diags)
        diagnostics.insert(
            0,
            _diag(
                "INCONCLUSIVE_DIALECT",
                "dialect is not supported by the identifier policy; no binding identity is claimed",
            ),
        )
        return BindingReport(
            status="INCONCLUSIVE", sqlHash=digest, source=_source(len(statements)),
            references=references, diagnostics=diagnostics,
        )

    try:
        statements = [s for s in sqlglot.parse(request.sql, dialect=dialect) if s is not None]
    except (ParseError, TokenError, SqlglotError) as err:
        diagnostics.append(
            _diag(
                "PARSE_ERROR",
                f"SQL parse error: {type(err).__name__}",
                severity="ERROR",
            )
        )
        return BindingReport(
            status="ERROR", sqlHash=digest, source=_source(0), references=[], diagnostics=diagnostics,
        )

    if len(statements) > active.max_statements:
        diagnostics.append(
            _diag(
                "STATEMENT_LIMIT_EXCEEDED",
                f"SQL statement count ({len(statements)}) exceeds limit ({active.max_statements})",
                severity="ERROR",
            )
        )
        return BindingReport(
            status="ERROR", sqlHash=digest, source=_source(len(statements)), references=[], diagnostics=diagnostics,
        )

    if request.dialectContext is not None and request.dialectContext.model_dump(exclude_none=True) != (
        context.model_dump(exclude_none=True) if context is not None else {}
    ):
        diagnostics.append(
            _diag(
                "DIALECT_SETTING_REQUIRED",
                "identifier settings do not apply to the selected dialect",
            )
        )
        return BindingReport(
            status="INCONCLUSIVE", sqlHash=digest, source=_source(len(statements)),
            references=[], diagnostics=diagnostics,
        )

    try:
        default_namespace = _default_namespace(request.defaultSchema, dialect, context)
        catalog = Catalog(request.catalogSchema, default_namespace, dialect, context)
        catalog.check_global_collisions()
    except Inconclusive as reason:
        diagnostics.append(_diag(reason.code, reason.message))
        return BindingReport(
            status="INCONCLUSIVE", sqlHash=digest, source=_source(len(statements)),
            references=[], diagnostics=diagnostics,
        )

    for index, statement in enumerate(statements):
        try:
            _check_ast_nodes(statement, active.max_ast_nodes)
            _validate_sql_namespaces(statement, dialect)
            _capture_original_identifiers(statement)
            colliding = _normalize_identifiers(statement, dialect, context)
        except ResourceLimitExceeded as limit_err:
            diagnostics.append(_diag(limit_err.code, limit_err.message, severity="ERROR", statement_index=index))
            return BindingReport(
                status="ERROR", sqlHash=digest, source=_source(len(statements)),
                references=references, diagnostics=diagnostics,
            )
        except Inconclusive as reason:
            diagnostics.append(_diag(reason.code, reason.message, statement_index=index))
            continue

        all_colliding = colliding | catalog.colliding_lowers
        query, target, target_nodes, unsupported = _query_and_target(statement, dialect, all_colliding)
        if query is None:
            diagnostics.append(_diag("UNSUPPORTED_STATEMENT", unsupported or "unsupported statement",
                                      statement_index=index))
            continue

        analyzer = StatementAnalyzer(query, dialect, catalog, active, all_colliding)
        statement_refs, statement_diags = _collect_references(
            query=query,
            analyzer=analyzer,
            catalog=catalog,
            catalog_state=catalog_state,
            dialect=dialect,
            colliding=all_colliding,
            sql=request.sql,
            statement_index=index,
        )
        references.extend(statement_refs)
        diagnostics.extend(statement_diags)
        references.extend(
            _target_references(
                catalog=catalog,
                catalog_state=catalog_state,
                dialect=dialect,
                colliding=all_colliding,
                target=target,
                columns=target_nodes,
                sql=request.sql,
                statement_index=index,
            )
        )

    return BindingReport(
        status=_status(diagnostics, references),
        sqlHash=digest,
        source=_source(len(statements)),
        references=references,
        diagnostics=diagnostics,
    )
