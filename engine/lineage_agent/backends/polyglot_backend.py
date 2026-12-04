from __future__ import annotations

from typing import Any

from ..limits import ExecutionLimits
from ..models import (
    Diagnostic,
    ParseColumnRequest,
    ParseColumnResponse,
    ParseEvidence,
    StatementLineage,
)
from ..parser import PARSER_VERSION, build_evidence, preflight_response, sql_hash
from .base import BackendKind, ShadowObservation
from .polyglot_ir import (
    extract_create_lineage_edges,
    extract_insert_lineage_edges,
    insert_target_table,
)

# LineageKit dialect → polyglot-sql dialect token
_DIALECT_MAP = {
    "postgres": "postgres",
    "postgresql": "postgres",
    "mysql": "mysql",
    "tsql": "tsql",
    "oracle": "oracle",
    "hive": "hive",
    "spark": "spark",
    "doris": "doris",
    "starrocks": "starrocks",
}


def to_polyglot_dialect(name: str) -> str:
    key = (name or "").strip().lower()
    if key not in _DIALECT_MAP:
        raise ValueError(f"unsupported dialect for polyglot shadow: {name!r}")
    return _DIALECT_MAP[key]


_SETTING_DEPENDENT = frozenset({"mysql", "doris", "starrocks", "tsql", "spark", "hive"})

_SHAPE_NOTES = (
    "unsupported_insert_shape",
    "unsupported_create_kind",
    "missing_insert_args",
    "missing_select_args",
    "missing_create_args",
    "column_projection_arity_mismatch",
)


def _diagnostics_from_notes(
    notes: list[str],
    *,
    dialect: str,
    has_context: bool,
    statement_index: int,
) -> list[Diagnostic]:
    """Map extractor notes to the production diagnostic vocabulary."""
    diagnostics: list[Diagnostic] = []

    def add(code: str, message: str) -> None:
        if any(d.code == code and d.statementIndex == statement_index for d in diagnostics):
            return
        diagnostics.append(
            Diagnostic(code=code, severity="INCONCLUSIVE", message=message, statementIndex=statement_index)
        )

    for note in notes:
        if note == "catalog_case_collision":
            add("CATALOG_CASE_COLLISION", "catalog contains case-colliding table names")
        elif note.startswith(("ambiguous_folded_table:", "ambiguous_table_case:", "ambiguous_column_case:")):
            if not has_context and dialect in _SETTING_DEPENDENT:
                add(
                    "DIALECT_SETTING_REQUIRED",
                    "identifier settings are required to resolve case-colliding names",
                )
            else:
                add("AMBIGUOUS_IDENTIFIER_CASE", "case-colliding identifiers cannot be resolved uniquely")
        elif note.startswith("star_without_schema:"):
            table = note.split(":", 1)[1]
            add("STAR_WITHOUT_SCHEMA", f"SELECT * requires schema for {table}")
        elif note == "insert_columns_absent":
            add("TARGET_COLUMNS_UNKNOWN", "target column list is unknown and cannot be inferred")
        elif note.startswith(("expression_without_column:", "unresolved_column:")):
            add("UNRESOLVED_COLUMN", "a projected column cannot be resolved uniquely")
        elif note.startswith(_SHAPE_NOTES):
            add("UNSUPPORTED_STATEMENT", "statement shape is not supported by the polyglot backend")
        else:
            add("POLYGLOT_ANALYSIS_INCONCLUSIVE", "analysis could not establish lineage for this statement")

    return diagnostics


def _case_setting(dialect: str, context: Any) -> bool | None:
    """True = case-sensitive, False = case-insensitive, None = unknown (fail closed)."""
    if dialect == "mysql":
        if context is not None and context.lowerCaseTableNames is not None:
            return context.lowerCaseTableNames == 0
        return None
    if dialect == "tsql":
        if context is not None and context.collation:
            return context.collation == "Latin1_General_100_BIN2"
        return None
    return False


def _has_case_collision(trees: list[Any]) -> bool:
    variants: dict[str, set[str]] = {}
    for tree in trees:
        for node in _walk_nodes(tree):
            if isinstance(node, dict):
                name = node.get("name")
                if isinstance(name, str):
                    variants.setdefault(name.lower(), set()).add(name)
    return any(len(values) > 1 for values in variants.values())


def _walk_nodes(node: Any):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk_nodes(value)
    elif isinstance(node, (list, tuple)):
        for value in node:
            yield from _walk_nodes(value)
    else:
        args = getattr(node, "args", None)
        if isinstance(args, dict):
            yield node
            for value in args.values():
                yield from _walk_nodes(value)


def _count_nodes(node: Any, limit: int) -> int:
    count = 0
    for _ in _walk_nodes(node):
        count += 1
        if count > limit:
            break
    return count


def _namespace_violation(
    trees: list[Any],
    dialect: str,
    default_schema: str | None,
    catalog_schema: dict[str, Any] | None = None,
) -> str | None:
    """Reject identifier paths the versioned contract cannot represent losslessly."""
    max_table_parts = 3 if dialect == "tsql" else 2
    for key in catalog_schema or {}:
        if len([part for part in str(key).split(".") if part]) > max_table_parts:
            return "catalog schema key exceeds the supported namespace depth"
    if default_schema:
        parts = [part for part in default_schema.split(".") if part]
        if len(parts) > (2 if dialect == "tsql" else 1):
            return "default schema exceeds the supported namespace depth"
    for tree in trees:
        for node in _walk_nodes(tree):
            if isinstance(node, dict):
                if "schema" in node and "name" in node:
                    if node.get("catalog") is not None and dialect != "tsql":
                        return "catalog-qualified tables are not representable"
                    if dialect == "tsql" and node.get("catalog") is not None and node.get("schema") is None:
                        return "catalog-qualified table is missing its schema"
                    for key in ("name", "schema", "catalog"):
                        ident = node.get(key)
                        name = ident.get("name") if isinstance(ident, dict) else None
                        if isinstance(name, str) and (not name or "." in name):
                            return "identifier cannot be represented losslessly"
    return None


class PolyglotSqlBackend:
    """Shadow/oracle backend using optional polyglot-sql bindings.

    This backend never replaces production lineage. `parse_column_lineage` returns
    an explicit INCONCLUSIVE/ERROR envelope describing that full IR binding is not
    yet promoted. Use `shadow_observe` for differential harnesses.
    """

    kind: BackendKind = "polyglot-sql"

    def __init__(self) -> None:
        self._mod: Any | None = None
        self._import_error: str | None = None
        try:
            import polyglot_sql as mod  # type: ignore

            self._mod = mod
        except Exception as exc:  # pragma: no cover - environment dependent
            self._import_error = f"{type(exc).__name__}: {exc}"

    @property
    def version(self) -> str:
        if self._mod is None:
            return "unavailable"
        return str(getattr(self._mod, "__version__", "unknown"))

    def parse_column_lineage(
        self,
        request: ParseColumnRequest,
        limits: ExecutionLimits | None = None,
    ) -> ParseColumnResponse:
        response = self._parse_lineage(request, limits)
        response._backend = "polyglot-sql"
        return response

    def _parse_lineage(
        self,
        request: ParseColumnRequest,
        limits: ExecutionLimits | None = None,
    ) -> ParseColumnResponse:
        """Lineage through polyglot-sql, limited to provable INSERT shapes.

        Unsupported statements and unprovable bindings stay INCONCLUSIVE with a
        diagnostic; they are never coerced into SQLGlot results. The backend is
        selectable only through explicit promotion (see backend_promotion).
        """
        active = limits or ExecutionLimits.for_profile("private")
        digest = sql_hash(request.sql)

        def _ev(stmt_count: int, diags: list[Diagnostic]) -> ParseEvidence:
            evidence = build_evidence(
                dialect=request.dialect,
                digest=digest,
                default_schema_raw=request.defaultSchema,
                catalog_schema_raw=request.catalogSchema,
                dialect_context=request.dialectContext,
                limits=active,
                statement_count=stmt_count,
                diagnostics=diags,
                include_runtime_env=False,
            )
            return evidence

        preflight = preflight_response(request, active)
        if preflight is not None:
            return preflight

        if self._mod is None:
            diagnostics = [
                Diagnostic(
                    code="POLYGLOT_BACKEND_UNAVAILABLE",
                    severity="INCONCLUSIVE",
                    message="polyglot-sql python bindings are not installed; backend cannot parse",
                )
            ]
            return ParseColumnResponse(
                status="INCONCLUSIVE",
                sqlHash=digest,
                statements=[],
                diagnostics=diagnostics,
                evidence=_ev(0, diagnostics),
            )

        try:
            dialect = to_polyglot_dialect(request.dialect)
        except ValueError:
            diagnostics = [
                Diagnostic(
                    code="UNSUPPORTED_DIALECT",
                    severity="INCONCLUSIVE",
                    message=f"dialect {request.dialect!r} is not mapped to a polyglot-sql dialect",
                )
            ]
            return ParseColumnResponse(
                status="INCONCLUSIVE",
                sqlHash=digest,
                statements=[],
                diagnostics=diagnostics,
                evidence=_ev(0, diagnostics),
            )

        namespace_violation = _namespace_violation([], request.dialect, request.defaultSchema, request.catalogSchema)
        if namespace_violation is not None:
            diagnostics = [
                Diagnostic(
                    code="UNREPRESENTABLE_NAMESPACE",
                    severity="INCONCLUSIVE",
                    message=namespace_violation,
                )
            ]
            return ParseColumnResponse(
                status="INCONCLUSIVE",
                sqlHash=digest,
                statements=[],
                diagnostics=diagnostics,
                evidence=_ev(0, diagnostics),
            )

        try:
            trees = [tree for tree in self._mod.parse(request.sql, dialect) if tree is not None]
        except Exception:  # noqa: BLE001 - sanitized: never echo SQL or parser internals
            diagnostics = [Diagnostic(code="PARSE_ERROR", severity="ERROR", message="SQL parse error")]
            return ParseColumnResponse(
                status="ERROR",
                sqlHash=digest,
                statements=[],
                diagnostics=diagnostics,
                evidence=_ev(0, diagnostics),
            )

        namespace_violation = _namespace_violation(trees, request.dialect, request.defaultSchema, request.catalogSchema)
        if namespace_violation is not None:
            diagnostics = [
                Diagnostic(
                    code="UNREPRESENTABLE_NAMESPACE",
                    severity="INCONCLUSIVE",
                    message=namespace_violation,
                )
            ]
            return ParseColumnResponse(
                status="INCONCLUSIVE",
                sqlHash=digest,
                statements=[],
                diagnostics=diagnostics,
                evidence=_ev(len(trees), diagnostics),
            )

        case_setting = _case_setting(request.dialect, request.dialectContext)
        if case_setting is not False and _has_case_collision(trees):
            diagnostics = [
                Diagnostic(
                    code="DIALECT_SETTING_REQUIRED" if case_setting is None else "AMBIGUOUS_IDENTIFIER_CASE",
                    severity="INCONCLUSIVE",
                    message="identifier case differences cannot be resolved without explicit settings"
                    if case_setting is None
                    else "case-differing identifiers do not bind under the supplied settings",
                )
            ]
            return ParseColumnResponse(
                status="INCONCLUSIVE",
                sqlHash=digest,
                statements=[],
                diagnostics=diagnostics,
                evidence=_ev(len(trees), diagnostics),
            )

        node_count = sum(_count_nodes(tree, active.max_ast_nodes) for tree in trees)
        if node_count > active.max_ast_nodes:
            diagnostics = [
                Diagnostic(
                    code="AST_LIMIT_EXCEEDED",
                    severity="ERROR",
                    message=f"AST node count exceeds limit ({active.max_ast_nodes})",
                )
            ]
            return ParseColumnResponse(
                status="ERROR",
                sqlHash=digest,
                statements=[],
                diagnostics=diagnostics,
                evidence=_ev(len(trees), diagnostics),
            )

        if len(trees) > active.max_statements:
            diagnostics = [
                Diagnostic(
                    code="STATEMENT_LIMIT_EXCEEDED",
                    severity="ERROR",
                    message=f"SQL statement count ({len(trees)}) exceeds limit ({active.max_statements})",
                )
            ]
            return ParseColumnResponse(
                status="ERROR",
                sqlHash=digest,
                statements=[],
                diagnostics=diagnostics,
                evidence=_ev(len(trees), diagnostics),
            )

        statements: list[StatementLineage] = []
        diagnostics: list[Diagnostic] = []
        inconclusive = False
        total_edges = 0
        for index, tree in enumerate(trees):
            statement_kind = type(tree).__name__
            if statement_kind in {"Insert", "CreateTable", "CreateView"}:
                if statement_kind == "Insert":
                    edges, notes = extract_insert_lineage_edges(
                        tree,
                        dialect=request.dialect,
                        catalog=request.catalogSchema,
                        default_schema=request.defaultSchema,
                        render_expr=lambda node: self._render(node, dialect),
                    )
                else:
                    edges, notes = extract_create_lineage_edges(
                        tree,
                        dialect=request.dialect,
                        catalog=request.catalogSchema,
                        default_schema=request.defaultSchema,
                        render_expr=lambda node: self._render(node, dialect),
                    )
            elif statement_kind == "Select":
                diagnostics.append(
                    Diagnostic(
                        code="NO_LINEAGE",
                        severity="INFO",
                        message="statement produced no column lineage",
                        statementIndex=index,
                    )
                )
                continue
            else:
                inconclusive = True
                diagnostics.append(
                    Diagnostic(
                        code="UNSUPPORTED_STATEMENT",
                        severity="INCONCLUSIVE",
                        message=f"{statement_kind} statements are not supported by the polyglot backend",
                        statementIndex=index,
                    )
                )
                continue
            total_edges += len(edges)
            if total_edges > active.max_edges:
                diagnostics.append(
                    Diagnostic(
                        code="EDGE_LIMIT_EXCEEDED",
                        severity="ERROR",
                        message=f"column edge count exceeds limit ({active.max_edges})",
                        statementIndex=index,
                    )
                )
                return ParseColumnResponse(
                    status="ERROR",
                    sqlHash=digest,
                    statements=[],
                    diagnostics=diagnostics,
                    evidence=_ev(len(trees), diagnostics),
                )
            warning_notes = [note for note in notes if note.startswith("expression_without_column:")]
            fatal_notes = [note for note in notes if note not in warning_notes]
            if fatal_notes:
                inconclusive = True
                for diagnostic in _diagnostics_from_notes(
                    fatal_notes,
                    dialect=request.dialect,
                    has_context=request.dialectContext is not None,
                    statement_index=index,
                ):
                    diagnostics.append(diagnostic)
                # An unproven statement is omitted rather than reported with partial edges.
                continue
            statements.append(
                StatementLineage(
                    targetTable=insert_target_table(
                        tree, dialect=request.dialect, default_schema=request.defaultSchema
                    )
                    or "",
                    edges=edges,
                    warnings=list(notes),
                )
            )

        status = "INCONCLUSIVE" if inconclusive else "OK"
        return ParseColumnResponse(
            status=status,
            sqlHash=digest,
            statements=statements,
            diagnostics=diagnostics,
            evidence=_ev(len(trees), diagnostics),
        )

    def _render(self, node: Any, dialect: str) -> str | None:
        """Render an expression back to dialect SQL for transform evidence."""
        if self._mod is None or node is None:
            return None
        try:
            rendered = self._mod.generate(node, dialect)
        except Exception:  # noqa: BLE001 - rendering is best-effort evidence only
            return None
        if isinstance(rendered, (list, tuple)):
            return str(rendered[0]) if rendered else None
        return str(rendered)

    def shadow_observe(
        self,
        request: ParseColumnRequest,
        limits: ExecutionLimits | None = None,
    ) -> ShadowObservation:
        _ = limits
        if self._mod is None:
            return ShadowObservation(
                backend=self.kind,
                backendVersion=self.version,
                parseOk=False,
                errorCode="POLYGLOT_IMPORT_UNAVAILABLE",
                errorMessage=self._import_error or "polyglot_sql not installed",
            )
        try:
            dialect = to_polyglot_dialect(request.dialect)
        except ValueError as exc:
            return ShadowObservation(
                backend=self.kind,
                backendVersion=self.version,
                parseOk=False,
                errorCode="UNSUPPORTED_DIALECT",
                errorMessage=str(exc),
            )
        try:
            trees = self._mod.parse(request.sql, dialect)
            tree_list = trees if isinstance(trees, list) else [trees]
            count = len(tree_list)
            notes: list[str] = []
            extracted_edges = 0
            catalog = request.catalogSchema if isinstance(request.catalogSchema, dict) else None
            for tree in tree_list:
                if type(tree).__name__ == "Insert":
                    edges, edge_notes = extract_insert_lineage_edges(
                        tree,
                        dialect=request.dialect,
                        catalog=catalog,
                    )
                    extracted_edges += len(edges)
                    notes.extend(edge_notes)
                else:
                    notes.append(f"ir_skip:{type(tree).__name__}")
            return ShadowObservation(
                backend=self.kind,
                backendVersion=self.version,
                parseOk=True,
                statementCount=count,
                notes=notes,
                details={"dialect": dialect, "extractedEdges": extracted_edges},
            )
        except Exception as exc:  # noqa: BLE001 - shadow must never raise into production
            return ShadowObservation(
                backend=self.kind,
                backendVersion=self.version,
                parseOk=False,
                errorCode=type(exc).__name__,
                errorMessage=str(exc)[:500],
            )
