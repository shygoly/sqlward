"""Deterministic, dialect-aware column-level SQL lineage extraction on top of SQLGlot.

Core guarantees:
* Stateless and offline: uses only the SQL text, dialect, and caller-supplied ``catalogSchema``.
* Never executes SQL and never connects to a database.
* Dialect-aware identifier resolution: preserves distinct quoted identities in PostgreSQL/Oracle
  and conservatively returns ``INCONCLUSIVE`` when external collation/case settings are required.
* Refuses to invent columns or return truncated partial results as ``OK``.
* Produces versioned, reproducible context evidence (v1.2) without echoing raw SQL or schema names.
"""

from __future__ import annotations

import functools
import hashlib
import json
import logging
import platform
import re
import sys
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError, SqlglotError, TokenError
from sqlglot.optimizer.qualify_columns import qualify_columns
from sqlglot.optimizer.qualify_tables import qualify_tables
from sqlglot.optimizer.scope import Scope, build_scope
from sqlglot.schema import MappingSchema

from .dialects import identifier_policy, to_sqlglot_dialect
from .limits import ExecutionLimits, check_preparse_bounds
from .masking import column_is_masked
from .models import (
    CatalogSchema,
    CatalogTableSchema,
    ColumnEdge,
    DialectContext,
    Diagnostic,
    ParseColumnRequest,
    ParseColumnResponse,
    ParseEvidence,
    StatementLineage,
)

PARSER_VERSION = "0.2.0"
CONTRACT_VERSION = "1.0.0"
EVIDENCE_VERSION = "1.2"

NO_SCHEMA = "__nodb__"
NO_CATALOG = "__nocatalog__"
TableIdentity = tuple[str, str, str]
_WITH_KEY = "with_" if "with_" in exp.Select.arg_types else "with"

_DYNAMIC_SQL = re.compile(r"\$\{|\{\{|#\{|<%")
_UNSUPPORTED_DML = (exp.Merge, exp.Update)
_LINEAGE_COMMANDS = {"INSERT", "CREATE", "MERGE", "UPDATE", "REPLACE", "UPSERT"}
_SETTING_DEPENDENT_DIALECTS = frozenset({"mysql", "doris", "starrocks", "tsql", "spark", "hive"})
_TABLE_SETTING_DIALECTS = frozenset({"mysql", "doris", "starrocks"})


def _set_op_children(scope: Scope) -> list[Scope]:
    children = getattr(scope, "set_operation_scopes", None)
    if children is None:
        children = getattr(scope, "union_scopes", [])
    return list(children)


def _is_set_op(scope: Scope) -> bool:
    set_op = getattr(exp, "SetOperation", exp.Union)
    return isinstance(scope.expression, set_op) or bool(_set_op_children(scope))


class Inconclusive(Exception):
    """Raised when lineage cannot be determined deterministically without guessing."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ResourceLimitExceeded(Exception):
    """Raised when input or derived graph exceeds configured execution safety limits."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


# --------------------------------------------------------------------------------------
# Fingerprinting, provenance & helpers
# --------------------------------------------------------------------------------------


def sql_hash(sql: str) -> str:
    """Return SHA-256 fingerprint of SQL text (reproducibility fingerprint, NOT anonymization)."""
    return hashlib.sha256(sql.encode("utf-8")).hexdigest()


def _canonical_sha256(obj: object) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def default_schema_context(
    raw: str | None, dialect: str, context: DialectContext | None = None,
) -> tuple[str, str | None]:
    if raw is None:
        return "absent", None
    stripped = raw.strip()
    if not stripped:
        return "empty", None
    try:
        effective = _default_namespace(stripped, dialect, context)
    except Inconclusive:
        effective = None
    return "provided", _canonical_sha256({"raw": stripped, "effective": effective, "dialect": dialect})


def schema_context(raw: CatalogSchema | None) -> tuple[str, str | None]:
    """Return ``(state, canonical_sha256_or_none)`` preserving exact case, quotes, and column order."""
    if raw is None:
        return "absent", None
    if len(raw) == 0:
        return "empty", _canonical_sha256([])
    # Sort keys deterministically by exact raw key string; preserve exact key case/quotes and exact column order!
    entries = [[key, _catalog_entry(value).model_dump()] for key, value in sorted(raw.items())]
    return "provided", _canonical_sha256(entries)


def schema_fingerprint(raw: CatalogSchema | None) -> str | None:
    """Compatibility helper returning the quote/case/order-preserving catalogSchema fingerprint."""
    _, digest = schema_context(raw)
    return digest


def _catalog_entry(value: list[str] | CatalogTableSchema) -> CatalogTableSchema:
    return CatalogTableSchema(columns=value, complete=True) if isinstance(value, list) else value


@functools.lru_cache(maxsize=1)
def dependency_lock_digest() -> str:
    """Return SHA-256 digest of bundled ``requirements.lock``, or ``unavailable`` when absent."""
    try:
        lock = Path(__file__).resolve().with_name("requirements.lock")
        return "sha256:" + hashlib.sha256(lock.read_bytes()).hexdigest()
    except OSError:
        return "unavailable"


@functools.lru_cache(maxsize=1)
def build_source_identity() -> str:
    """Hash the actual runtime source files, using the same layout in source and wheels."""
    root = Path(__file__).resolve().parent.parent
    files = {}
    try:
        for package in ("lineage_agent", "app"):
            for file in sorted((root / package).glob("*.py")):
                files[file.relative_to(root).as_posix()] = hashlib.sha256(file.read_bytes()).hexdigest()
        if not {"lineage_agent/parser.py", "lineage_agent/worker.py", "app/main.py"} <= files.keys():
            return "unverified"
        if dependency_lock_digest() == "unavailable":
            return "unverified"
    except OSError:
        return "unverified"
    return "sha256:" + _canonical_sha256(files)


def runtime_environment_info() -> dict[str, str]:
    return {
        "pythonVersion": sys.version.split()[0],
        "platformSystem": platform.system(),
    }


def build_evidence(
    *,
    dialect: str,
    digest: str,
    default_schema_raw: str | None,
    catalog_schema_raw: CatalogSchema | None,
    dialect_context: DialectContext | None = None,
    limits: ExecutionLimits,
    statement_count: int,
    diagnostics: list[Diagnostic],
    include_runtime_env: bool = False,
) -> ParseEvidence:
    context = _effective_dialect_context(dialect, dialect_context)
    ds_state, ds_hash = default_schema_context(default_schema_raw, dialect, context)
    cs_state, cs_hash = schema_context(catalog_schema_raw)
    eff_limits = limits.to_evidence_dict()
    eff_limits_hash = _canonical_sha256(eff_limits)
    id_policy = identifier_policy(dialect)
    if context is None and dialect in _SETTING_DEPENDENT_DIALECTS:
        id_policy += ",settings-unknown"
    elif context is not None:
        if dialect == "mysql":
            case = "case-sensitive" if context.lowerCaseTableNames == 0 else "case-insensitive"
            id_policy = f"mysql:table-and-alias-{case},column-case-insensitive"
        elif dialect == "tsql":
            case = "binary-case-sensitive" if context.collation == "Latin1_General_100_BIN2" else "ascii-case-insensitive"
            id_policy = f"tsql:{case}"
    lock_digest = dependency_lock_digest()
    build_id = build_source_identity()
    sqlglot_ver = getattr(sqlglot, "__version__", "unknown")

    context_payload = {
        "evidenceVersion": EVIDENCE_VERSION,
        "contractVersion": CONTRACT_VERSION,
        "parserVersion": PARSER_VERSION,
        "sqlglotVersion": sqlglot_ver,
        "dependencyLockDigest": lock_digest,
        "buildSourceIdentity": build_id,
        "dialectContext": context.model_dump() if context is not None else None,
        "dialect": dialect,
        "identifierPolicy": id_policy,
        "defaultSchemaState": ds_state,
        "defaultSchemaSha256": ds_hash,
        "catalogSchemaState": cs_state,
        "schemaSha256": cs_hash,
        "effectiveLimitsSha256": eff_limits_hash,
        "inputSha256": digest,
    }
    ctx_hash = _canonical_sha256(context_payload)

    return ParseEvidence(
        evidenceVersion=EVIDENCE_VERSION,
        contractVersion=CONTRACT_VERSION,
        parserVersion=PARSER_VERSION,
        sqlglotVersion=sqlglot_ver,
        dependencyLockDigest=lock_digest,
        buildSourceIdentity=build_id,
        dialect=dialect,
        dialectContext=context,
        identifierPolicy=id_policy,
        profile=limits.profile,
        defaultSchemaState=ds_state,  # type: ignore[arg-type]
        defaultSchemaSha256=ds_hash,
        catalogSchemaState=cs_state,  # type: ignore[arg-type]
        schemaSha256=cs_hash,
        inputSha256=digest,
        effectiveLimits=eff_limits,
        effectiveLimitsSha256=eff_limits_hash,
        contextSha256=ctx_hash,
        statementCount=statement_count,
        diagnosticCodes=[d.code for d in diagnostics],
        runtimeEnvironment=runtime_environment_info() if include_runtime_env else None,
    )


# --------------------------------------------------------------------------------------
# Dialect-aware identifier resolution (R1)
# --------------------------------------------------------------------------------------


_PATH_PART = re.compile(r'"(?:[^"]|"")*"|`(?:[^`]|``)*`|\[(?:[^\]]|\]\])*\]|[^.\s"`\[\]]+')


def _strip_sql_quotes(token: str) -> tuple[str, bool]:
    s = token.strip()
    if len(s) >= 2 and (s[0], s[-1]) in {('"', '"'), ("`", "`"), ("[", "]")}:
        closing = s[-1]
        return s[1:-1].replace(closing * 2, closing), True
    return s, False


def _split_qualified_key(key: str) -> list[tuple[str, bool]]:
    parts = []
    remaining = key.strip()
    while remaining:
        match = _PATH_PART.match(remaining)
        if match is None:
            break
        parts.append(_strip_sql_quotes(match.group()))
        remaining = remaining[match.end():].lstrip()
        if not remaining:
            return parts
        if not remaining.startswith("."):
            break
        remaining = remaining[1:].lstrip()
    raise Inconclusive("UNREPRESENTABLE_NAMESPACE", "identifier path is invalid")


def _validate_namespace_parts(parts: list[tuple[str, bool]], *, max_parts: int) -> None:
    if len(parts) > max_parts or any(not part or "." in part or part.lower() in {NO_SCHEMA, NO_CATALOG} for part, _ in parts):
        raise Inconclusive(
            "UNREPRESENTABLE_NAMESPACE", "identifier path cannot be represented losslessly by the active contract",
        )


def _validate_sql_namespaces(tree: exp.Expression, dialect: str) -> None:
    for node in tree.find_all(exp.Table, exp.Column):
        parts = [node.args.get(key) for key in ("catalog", "db", "table")]
        if isinstance(node, exp.Table):
            parts.append(node.this)
        catalog = node.args.get("catalog")
        if (catalog is not None and (dialect != "tsql" or not node.db)) or any(
            isinstance(part, exp.Identifier)
            and (not part.name or "." in part.name or part.name.lower() in {NO_SCHEMA, NO_CATALOG})
            for part in parts
        ):
            raise Inconclusive(
                "UNREPRESENTABLE_NAMESPACE", "identifier path cannot be represented losslessly by the active contract",
            )
        if isinstance(node.parent, exp.Dot) and node.parent.this is node:
            raise Inconclusive("UNREPRESENTABLE_NAMESPACE", "identifier path exceeds the supported namespace")


def _effective_dialect_context(dialect: str, context: DialectContext | None) -> DialectContext | None:
    if context is None:
        return None
    if dialect == "mysql" and context.lowerCaseTableNames is not None:
        return DialectContext(lowerCaseTableNames=context.lowerCaseTableNames)
    if dialect == "tsql" and context.collation is not None:
        return DialectContext(collation=context.collation)
    return None


def _case_sensitive(context: DialectContext | None, *, table_part: bool) -> bool:
    return context is not None and (
        context.collation == "Latin1_General_100_BIN2" or (table_part and context.lowerCaseTableNames == 0)
    )


def _fold_single_identifier(
    name: str, *, was_quoted: bool, dialect: str,
    context: DialectContext | None = None, table_part: bool = False,
) -> str:
    if dialect == "postgres":
        return name if was_quoted else name.lower()
    if dialect == "oracle":
        return name if was_quoted else name.upper()
    return name if _case_sensitive(context, table_part=table_part) else name.lower()


def _detect_statement_case_collisions(tree: exp.Expression, dialect: str) -> None:
    """Conservatively reject case-colliding identifiers on setting/collation-dependent dialects."""
    if dialect not in _SETTING_DEPENDENT_DIALECTS:
        return

    table_cases: dict[str, set[str]] = {}
    col_cases: dict[str, set[str]] = {}

    for tbl in tree.find_all(exp.Table):
        if isinstance(tbl.this, exp.Identifier):
            raw = str(tbl.this.this)
            table_cases.setdefault(raw.lower(), set()).add(raw)
        if isinstance(tbl.args.get("db"), exp.Identifier):
            raw_db = str(tbl.args["db"].this)
            table_cases.setdefault(raw_db.lower(), set()).add(raw_db)

    for ident in tree.find_all(exp.Identifier):
        parent = ident.parent
        if isinstance(parent, exp.Table):
            continue
        raw = str(ident.this)
        col_cases.setdefault(raw.lower(), set()).add(raw)

    for lower_name, variants in table_cases.items():
        if len(variants) > 1:
            if dialect in _TABLE_SETTING_DIALECTS:
                raise Inconclusive(
                    "DIALECT_SETTING_REQUIRED",
                    f"{dialect} table case sensitivity depends on lower_case_table_names; "
                    "cannot disambiguate case-colliding table names",
                )
            raise Inconclusive(
                "DIALECT_SETTING_REQUIRED",
                f"{dialect} identifier case sensitivity depends on collation/session settings; "
                "cannot disambiguate case-colliding table names",
            )

    for lower_name, variants in col_cases.items():
        if len(variants) > 1:
            raise Inconclusive(
                "DIALECT_SETTING_REQUIRED",
                f"{dialect} identifier case sensitivity depends on collation/session settings; "
                "cannot disambiguate case-colliding column or alias identifiers",
            )


def _normalize_identifiers(tree: exp.Expression, dialect: str, context: DialectContext | None) -> set[str]:
    """Normalize AST identifiers according to dialect folding rules and preserve quoted case.

    Returns the set of lower-cased names that have case-distinct siblings in this statement
    (used for Oracle unambiguous display canonicalization).
    """
    if context is None:
        _detect_statement_case_collisions(tree, dialect)
    variants_by_lower: dict[str, set[str]] = {}

    for ident in tree.find_all(exp.Identifier):
        raw = str(ident.this)
        was_quoted = bool(ident.quoted)
        parent = ident.parent
        table_part = (
            isinstance(parent, exp.Table)
            or isinstance(parent, exp.Column) and ident.arg_key in {"table", "db", "catalog"}
            or isinstance(parent, exp.TableAlias) and ident.arg_key == "this"
        )
        if dialect == "tsql" and not _case_sensitive(context, table_part=table_part) and not raw.isascii():
            raise Inconclusive("DIALECT_SETTING_REQUIRED", "identifier comparison requires a supported collation")
        folded = _fold_single_identifier(
            raw, was_quoted=was_quoted, dialect=dialect, context=context, table_part=table_part,
        )
        ident.meta["lineage_original"] = raw
        ident.set("this", folded)
        ident.set("quoted", True)
        variants_by_lower.setdefault(folded.lower(), set()).add(folded)

    return {k for k, vals in variants_by_lower.items() if len(vals) > 1}


def _display_ident(name: str, dialect: str, colliding_lowers: set[str]) -> str:
    """Format an identifier for output edges without collapsing distinct identities."""
    if dialect == "oracle":
        # Preserve exact case whenever a lowercase/mixed-case sibling exists OR the identifier
        # is non-uppercase (e.g. quoted "id" or "MixedCase"). Pure uppercase unambiguous Oracle
        # identifiers emit lowercase for backwards compatibility with existing callers.
        if name.lower() in colliding_lowers or name != name.upper():
            return name
        return name.lower()
    # Postgres preserves quoted mixed/upper case directly; unquoted identifiers are already lowercase.
    # Other dialects are already canonical lowercase when unambiguous.
    return name


def _display_sql(node: exp.Expression, dialect: str) -> str:
    clone = node.copy()
    for ident in clone.find_all(exp.Identifier):
        ident.set("quoted", False)
    return clone.sql(dialect=dialect)


def _default_namespace(
    raw: str | None, dialect: str, context: DialectContext | None,
) -> tuple[str, str]:
    if raw is None or not raw.strip():
        return NO_CATALOG, NO_SCHEMA
    parts = _split_qualified_key(raw)
    _validate_namespace_parts(parts, max_parts=2 if dialect == "tsql" else 1)
    folded = [
        _fold_single_identifier(name, was_quoted=quoted, dialect=dialect, context=context, table_part=True)
        for name, quoted in parts
    ]
    return (NO_CATALOG, folded[0]) if len(folded) == 1 else (folded[0], folded[1])


def _display_table_name(key: TableIdentity, dialect: str, colliding_lowers: set[str]) -> str:
    return ".".join(
        _display_ident(part, dialect, colliding_lowers) for part in key if part not in {NO_CATALOG, NO_SCHEMA}
    )


def _check_ast_nodes(tree: exp.Expression, max_nodes: int) -> None:
    count = 0
    for _ in tree.walk():
        count += 1
        if count > max_nodes:
            raise ResourceLimitExceeded(
                "AST_LIMIT_EXCEEDED",
                f"parsed SQL AST node count exceeds limit ({max_nodes})",
            )


def _sanitize_sqlglot_error(err: Exception, prefix: str) -> str:
    """Build a diagnostic message without echoing raw SQL text or literal values."""
    if isinstance(err, ParseError):
        errors = getattr(err, "errors", None) or []
        if errors and isinstance(errors[0], dict):
            line = errors[0].get("line")
            col = errors[0].get("col")
            if line is not None and col is not None:
                return f"{prefix} at line {line}, column {col}"
        return f"{prefix}: invalid SQL syntax"
    if isinstance(err, TokenError):
        return f"{prefix}: invalid SQL token"
    return f"{prefix}: {type(err).__name__}"


@dataclass(frozen=True)
class Leaf:
    """A resolved physical source column feeding some output."""

    table: str
    column: str
    masked: bool = False
    transformed: bool = False
    expr: str | None = None


class Catalog:
    """Ordered known columns with an explicit completeness assertion per physical table."""

    def __init__(
        self, raw: CatalogSchema | None, default_namespace: tuple[str, str],
        dialect: str, context: DialectContext | None,
    ) -> None:
        self.default_catalog, self.default_db = default_namespace
        self.dialect = dialect
        self.context = context
        self.entries: dict[TableIdentity, CatalogTableSchema] = {}
        self.original_names: dict[TableIdentity, tuple[str, ...]] = {}
        self.original_columns: dict[TableIdentity, dict[str, str]] = {}
        self.colliding_lowers: set[str] = set()
        self.collision = False
        variants: dict[str, set[str]] = {}

        for key, value in (raw or {}).items():
            parts = _split_qualified_key(key)
            _validate_namespace_parts(parts, max_parts=3 if dialect == "tsql" else 2)
            prefix = [self.default_catalog, self.default_db][:3 - len(parts)]
            normalized = prefix + [self._catalog_ident(*part, table_part=True) for part in parts]
            exact = (normalized[0], normalized[1], normalized[2])
            if exact[0] != NO_CATALOG and exact[1] == NO_SCHEMA:
                raise Inconclusive("UNREPRESENTABLE_NAMESPACE", "catalog requires an explicit schema")
            entry = _catalog_entry(value)
            names = [_strip_sql_quotes(col) for col in entry.columns]
            cols = [self._catalog_ident(*col, table_part=False) for col in names]
            if exact in self.entries or len(set(cols)) != len(cols):
                self.collision = True
            self.entries[exact] = CatalogTableSchema(columns=cols, complete=entry.complete)
            self.original_names[exact] = (*prefix, *(name for name, _ in parts))
            self.original_columns[exact] = dict(zip(cols, (name for name, _ in names)))
            for name in (*exact, *cols):
                variants.setdefault(name.lower(), set()).add(name)

        self.colliding_lowers = {lower for lower, names in variants.items() if len(names) > 1}

    def _catalog_ident(self, name: str, quoted: bool, *, table_part: bool) -> str:
        # PostgreSQL metadata keys are names supplied by the catalog, including their exact case.
        if self.dialect == "postgres":
            return name
        if self.dialect == "tsql" and not _case_sensitive(self.context, table_part=table_part) and not name.isascii():
            raise Inconclusive("DIALECT_SETTING_REQUIRED", "catalog comparison requires a supported collation")
        return _fold_single_identifier(
            name, was_quoted=quoted, dialect=self.dialect, context=self.context, table_part=table_part,
        )

    def check_global_collisions(self) -> None:
        if self.collision:
            raise Inconclusive("CATALOG_CASE_COLLISION", "catalogSchema contains non-unique normalized identifiers")

    def normalize_relation_key(self, key: str) -> TableIdentity:
        """Fold one qualified relation key with the active dialect identity policy.

        Additive helper for callers that must match external metadata keys against the
        same canonical identity the parser uses for SQL references (no second folding rule).
        """
        parts = _split_qualified_key(key)
        if not parts:
            raise Inconclusive("UNREPRESENTABLE_NAMESPACE", "identifier path is empty")
        _validate_namespace_parts(parts, max_parts=3 if self.dialect == "tsql" else 2)
        prefix = [self.default_catalog, self.default_db][:3 - len(parts)]
        identity = (*prefix, *(self._catalog_ident(*part, table_part=True) for part in parts))
        if identity[0] != NO_CATALOG and identity[1] == NO_SCHEMA:
            raise Inconclusive("UNREPRESENTABLE_NAMESPACE", "catalog requires an explicit schema")
        return identity[0], identity[1], identity[2]

    def table_key(self, table: exp.Table) -> TableIdentity:
        return table.catalog or self.default_catalog, table.db or self.default_db, table.name

    def lookup(self, key: TableIdentity) -> CatalogTableSchema | None:
        return self.entries.get(key)

    def check_original_reference(self, source: exp.Table, column: exp.Column | None = None) -> None:
        if self.context is not None or self.dialect not in _SETTING_DEPENDENT_DIALECTS:
            return
        key = self.table_key(source)
        catalog_names = self.original_names.get(key)
        if catalog_names is None:
            return
        raw_table = source.this.meta.get("lineage_original", source.name)
        database = source.args.get("db")
        raw_db = database.meta.get("lineage_original", database.name) if database else catalog_names[1]
        catalog = source.args.get("catalog")
        raw_catalog = catalog.meta.get("lineage_original", catalog.name) if catalog else catalog_names[0]
        mismatch = catalog_names != (raw_catalog, raw_db, raw_table)
        if column is not None and self.dialect in {"tsql", "spark", "hive"}:
            name = self.original_columns[key].get(column.name)
            mismatch |= name is not None and name != column.this.meta.get("lineage_original", column.name)
        if mismatch:
            raise Inconclusive("DIALECT_SETTING_REQUIRED", "catalog binding depends on unknown identifier settings")

    def mapping_schema(self, dialect: str) -> MappingSchema:
        nested: dict[str, dict[str, dict[str, dict[str, str]]]] = {}
        for (catalog, db, table), entry in self.entries.items():
            if entry.complete:
                nested.setdefault(catalog, {}).setdefault(db, {})[table] = {col: "unknown" for col in entry.columns}
        return MappingSchema(nested, dialect=dialect, normalize=False)


# --------------------------------------------------------------------------------------
# Per-statement analyzer
# --------------------------------------------------------------------------------------


class StatementAnalyzer:
    def __init__(
        self,
        query: exp.Expression,
        dialect: str,
        catalog: Catalog,
        limits: ExecutionLimits,
        colliding_lowers: set[str],
    ) -> None:
        self.dialect = dialect
        self.catalog = catalog
        self.limits = limits
        self.colliding_lowers = colliding_lowers | catalog.colliding_lowers
        self.query = query
        self.root: Scope | None = None
        self._scope_by_select: dict[int, Scope] = {}
        self._memo: dict[tuple[int, int], list[Leaf]] = {}

    def prepare(self) -> None:
        try:
            self._prove_input_bindings()
            self._qualify_physical_sources()
            qualified = qualify_tables(self.query, dialect=self.dialect)
            qualified = qualify_columns(qualified, schema=self.catalog.mapping_schema(self.dialect))
        except SqlglotError as err:
            raise Inconclusive(
                "QUALIFY_FAILED",
                _sanitize_sqlglot_error(err, "column resolution failed"),
            ) from err
        _check_ast_nodes(qualified, self.limits.max_ast_nodes)
        root = build_scope(qualified)
        if root is None:
            raise Inconclusive("NO_QUERY_SCOPE", "statement does not contain an analysable query")
        self.query = qualified
        self.root = root
        for scope in root.traverse():
            self._scope_by_select[id(scope.expression)] = scope
        self._check_stars()

    def branches(self, scope: Scope) -> list[Scope]:
        if _is_set_op(scope):
            out: list[Scope] = []
            for child in _set_op_children(scope):
                out.extend(self.branches(child))
            return out
        return [scope]

    def reachable(self) -> list[Scope]:
        assert self.root is not None
        seen: dict[int, Scope] = {}

        def visit(scope: Scope) -> None:
            if id(scope) in seen:
                return
            seen[id(scope)] = scope
            for src in scope.sources.values():
                if isinstance(src, Scope):
                    visit(src)
            for child in scope.subquery_scopes:
                visit(child)
            for child in _set_op_children(scope):
                visit(child)

        visit(self.root)
        return list(seen.values())

    @staticmethod
    def _is_star(proj: exp.Expression) -> bool:
        node = proj.this if isinstance(proj, exp.Alias) else proj
        return isinstance(node, exp.Star) or (isinstance(node, exp.Column) and isinstance(node.this, exp.Star))

    def _check_stars(self) -> None:
        for scope in self.reachable():
            if _is_set_op(scope):
                continue
            for proj in scope.expression.selects:
                if not self._is_star(proj):
                    continue
                qualifier = proj.table if isinstance(proj, exp.Column) else ""
                missing: list[str] = []
                for name, src in scope.sources.items():
                    if qualifier and name != qualifier:
                        continue
                    if isinstance(src, exp.Table) and self.catalog.lookup(self.catalog.table_key(src)) is None:
                        key = self.catalog.table_key(src)
                        missing.append(_display_table_name(key, self.dialect, self.colliding_lowers))
                detail = (
                    f"catalogSchema has no columns for: {', '.join(sorted(set(missing)))}"
                    if missing
                    else "a source of the star could not be expanded"
                )
                raise Inconclusive(
                    "STAR_WITHOUT_SCHEMA",
                    f"SELECT * cannot be expanded ({detail}); refusing to invent columns",
                )

    def _owner(self, column: exp.Column, fallback: Scope) -> Scope:
        select = column.find_ancestor(exp.Select)
        return self._scope_by_select.get(id(select), fallback) if select is not None else fallback

    @staticmethod
    def _derived_names(scope: Scope) -> list[str]:
        names = list(scope.expression.named_selects)
        return scope.outer_columns + names[len(scope.outer_columns):]

    def _candidate_sources(self, scope: Scope) -> dict[str, Scope | exp.Expression]:
        return {alias: source for alias, (_, source) in scope.selected_sources.items()}

    def _column_presence(self, src: Scope | exp.Expression, name: str) -> bool | None:
        if isinstance(src, Scope):
            names = self._derived_names(src)
            return True if name in names else (None if "*" in names or "" in names else False)
        if isinstance(src, exp.Table):
            entry = self.catalog.lookup(self.catalog.table_key(src))
            if entry is None:
                return None
            return True if name in entry.columns else (False if entry.complete else None)
        return None

    def _infer_table(self, column: exp.Column, scope: Scope) -> str:
        candidates = self._candidate_sources(scope)
        possible = [
            (alias, self._column_presence(src, column.name)) for alias, src in candidates.items()
        ]
        possible = [(alias, present) for alias, present in possible if present is not False]
        if len(possible) == 1 and (possible[0][1] is True or len(candidates) == 1):
            return possible[0][0]
        raise Inconclusive(
            "UNRESOLVED_COLUMN",
            f"column '{column.name}' cannot be attributed to a single source table without sufficient schema information",
        )

    def _prove_input_bindings(self) -> None:
        root = build_scope(self.query)
        if root is None:
            return
        self.root = root
        for scope in self.reachable():
            if _is_set_op(scope):
                continue
            sources = self._candidate_sources(scope)
            for projection in scope.expression.selects:
                if not self._is_star(projection):
                    continue
                qualifier = projection.table if isinstance(projection, exp.Column) else ""
                for alias, src in sources.items():
                    if isinstance(src, exp.Table) and (not qualifier or qualifier == alias):
                        self.catalog.check_original_reference(src)
                        entry = self.catalog.lookup(self.catalog.table_key(src))
                        if entry is None or not entry.complete:
                            key = self.catalog.table_key(src)
                            table = _display_table_name(key, self.dialect, self.colliding_lowers)
                            raise Inconclusive("STAR_WITHOUT_SCHEMA", f"SELECT * needs complete schema for {table}")
            for column in scope.columns:
                if column.find_ancestor(exp.Select) is not scope.expression:
                    continue
                if column.table:
                    cursor: Scope | None = scope
                    while cursor is not None:
                        src = self._candidate_sources(cursor).get(column.table)
                        if src is not None:
                            break
                        cursor = cursor.parent
                    if isinstance(src, exp.Table):
                        key = self.catalog.table_key(src)
                        if column.db:
                            if column.db != key[1] or (column.catalog and column.catalog != key[0]) or src.alias:
                                raise Inconclusive("UNRESOLVED_COLUMN", "column namespace differs from its source")
                            column.set("catalog", None)
                            column.set("db", None)
                        self.catalog.check_original_reference(src, column)
                        if self._column_presence(src, column.name) is False:
                            raise Inconclusive("UNRESOLVED_COLUMN", "column is absent from complete source schema")
                    elif column.db:
                        raise Inconclusive("UNRESOLVED_COLUMN", "column namespace cannot identify this source")
                elif sources:
                    # Clause aliases are expanded by SQLGlot, then physical references are verified again.
                    if column.find_ancestor(exp.Group, exp.Having, exp.Order, exp.Qualify):
                        aliases = [p.alias for p in scope.expression.selects]
                        if aliases.count(column.name) > 1:
                            raise Inconclusive("AMBIGUOUS_DERIVED_COLUMN", "projection alias is not unique")
                        if column.name in aliases:
                            continue
                    alias = self._infer_table(column, scope)
                    src = sources[alias]
                    if isinstance(src, exp.Table):
                        self.catalog.check_original_reference(src, column)
                    column.set("table", exp.to_identifier(alias, quoted=True))

    def _qualify_physical_sources(self) -> None:
        if self.root is None:
            return
        for scope in self.root.traverse():
            for src in self._candidate_sources(scope).values():
                if isinstance(src, exp.Table) and isinstance(src.this, exp.Identifier):
                    catalog, db, _ = self.catalog.table_key(src)
                    if src.args.get("db") is None:
                        src.set("db", exp.to_identifier(db, quoted=True))
                    if src.args.get("catalog") is None:
                        src.set("catalog", exp.to_identifier(catalog, quoted=True))
                    if not src.alias:
                        src.set("alias", exp.TableAlias(this=src.this.copy()))

    def resolve_column(self, column: exp.Column, scope: Scope, depth: int = 0) -> list[Leaf]:
        if depth > self.limits.max_scope_depth:
            raise Inconclusive("RECURSION_LIMIT", "query nesting too deep or recursive CTE is not supported")
        if isinstance(column.this, exp.Star):
            raise Inconclusive("STAR_WITHOUT_SCHEMA", "SELECT * cannot be expanded; refusing to invent columns")
        alias = column.table or self._infer_table(column, scope)
        cursor: Scope | None = scope
        src: Scope | exp.Expression | None = None
        while cursor is not None:
            src = self._candidate_sources(cursor).get(alias)
            if src is not None:
                break
            cursor = cursor.parent
        if src is None:
            raise Inconclusive("UNRESOLVED_COLUMN", "column references an unknown source table or alias")
        if isinstance(src, exp.Table):
            if self._column_presence(src, column.name) is False:
                raise Inconclusive("UNRESOLVED_COLUMN", "column is absent from complete source schema")
            key = self.catalog.table_key(src)
            return [
                Leaf(
                    table=_display_table_name(key, self.dialect, self.colliding_lowers),
                    column=_display_ident(column.name, self.dialect, self.colliding_lowers),
                )
            ]
        if isinstance(src, Scope):
            return self._trace_scope_output(src, column.name, depth + 1)
        raise Inconclusive("UNSUPPORTED_SOURCE", "unsupported source type in query scope")

    def _trace_scope_output(self, scope: Scope, name: str, depth: int) -> list[Leaf]:
        names = self._derived_names(scope)
        if names.count(name) > 1:
            raise Inconclusive("AMBIGUOUS_DERIVED_COLUMN", "derived source exposes the column more than once")
        if name not in names:
            raise Inconclusive("UNRESOLVED_COLUMN", "column not found in derived source")
        idx = names.index(name)
        leaves: list[Leaf] = []
        for branch in self.branches(scope):
            projections = branch.expression.selects
            if idx >= len(projections):
                raise Inconclusive("UNION_ARITY_MISMATCH", "UNION branches expose a different number of columns")
            leaves.extend(self.trace_projection(branch, projections[idx], depth))
        return self._merge(leaves)

    @staticmethod
    def _merge(leaves: list[Leaf]) -> list[Leaf]:
        merged: dict[tuple, Leaf] = {}
        for leaf in leaves:
            key = (leaf.table, leaf.column, leaf.transformed, leaf.expr)
            prev = merged.get(key)
            if prev is None:
                merged[key] = leaf
            elif prev.masked and not leaf.masked:
                merged[key] = leaf
        return list(merged.values())

    def trace_projection(self, scope: Scope, projection: exp.Expression, depth: int = 0) -> list[Leaf]:
        memo_key = (id(scope), id(projection))
        if memo_key in self._memo:
            return self._memo[memo_key]
        node = projection.this if isinstance(projection, exp.Alias) else projection
        if self._is_star(projection):
            raise Inconclusive("STAR_WITHOUT_SCHEMA", "SELECT * cannot be expanded; refusing to invent columns")
        leaves: list[Leaf] = []
        if isinstance(node, exp.Column):
            leaves = self.resolve_column(node, self._owner(node, scope), depth)
        else:
            text = _display_sql(node, self.dialect)
            for column in node.find_all(exp.Column):
                masked_here = column_is_masked(column, node)
                for leaf in self.resolve_column(column, self._owner(column, scope), depth):
                    leaves.append(
                        Leaf(
                            table=leaf.table,
                            column=leaf.column,
                            masked=leaf.masked or masked_here,
                            transformed=True,
                            expr=text,
                        )
                    )
        result = self._merge(leaves)
        self._memo[memo_key] = result
        return result

    def indirect_refs(self) -> list[tuple[Leaf, str, str]]:
        refs: list[tuple[Leaf, str, str]] = []
        for scope in self.reachable():
            if _is_set_op(scope):
                continue
            select = scope.expression
            clauses: list[tuple[str, str, exp.Expression]] = []
            where = select.args.get("where")
            if where is not None:
                clauses.append(("FILTER", _display_sql(where, self.dialect), where))
            for join in select.args.get("joins") or []:
                on = join.args.get("on")
                if on is not None:
                    clauses.append(("JOIN", "ON " + _display_sql(on, self.dialect), on))
            group = select.args.get("group")
            if group is not None:
                clauses.append(("GROUP_BY", _display_sql(group, self.dialect), group))
            having = select.args.get("having")
            if having is not None:
                clauses.append(("FILTER", _display_sql(having, self.dialect), having))
            qual = select.args.get("qualify")
            if qual is not None:
                clauses.append(("FILTER", _display_sql(qual, self.dialect), qual))
            for relation, text, clause in clauses:
                for column in clause.find_all(exp.Column):
                    for leaf in self.resolve_column(column, self._owner(column, scope)):
                        refs.append((leaf, relation, text))
        return refs

    def output_names(self) -> list[str]:
        assert self.root is not None
        return [_display_ident(n, self.dialect, self.colliding_lowers) for n in self.root.expression.named_selects]

    def projection_count(self) -> int:
        assert self.root is not None
        return len(self.root.expression.selects)

    def build_edges(
        self,
        target_table: str,
        target_columns: list[str],
        existing_edge_count: int = 0,
    ) -> tuple[list[ColumnEdge], list[str]]:
        assert self.root is not None
        branches = self.branches(self.root)
        if self.projection_count() != len(target_columns):
            raise Inconclusive(
                "COLUMN_COUNT_MISMATCH",
                f"target lists {len(target_columns)} column(s) but the query produces {self.projection_count()}",
            )
        direct: list[ColumnEdge] = []
        warnings: list[str] = []
        seen: set[tuple] = set()
        for idx, target_col in enumerate(target_columns):
            produced = False
            for branch in branches:
                projections = branch.expression.selects
                if idx >= len(projections):
                    raise Inconclusive("UNION_ARITY_MISMATCH", "UNION branches expose a different number of columns")
                for leaf in self.trace_projection(branch, projections[idx]):
                    produced = True
                    key = ("DIRECT", leaf.table, leaf.column, target_col, leaf.transformed, leaf.expr)
                    if key in seen:
                        continue
                    seen.add(key)
                    if existing_edge_count + len(direct) + 1 > self.limits.max_edges:
                        raise ResourceLimitExceeded(
                            "EDGE_LIMIT_EXCEEDED",
                            f"lineage edge count exceeds limit ({self.limits.max_edges}); refusing truncated output",
                        )
                    direct.append(
                        ColumnEdge(
                            sourceTable=leaf.table,
                            sourceColumn=leaf.column,
                            targetTable=target_table,
                            targetColumn=target_col,
                            dependencyType="DIRECT",
                            relation="TRANSFORM" if leaf.transformed else "COPY",
                            transformExpr=leaf.expr if leaf.transformed else None,
                            maskingApplied=leaf.masked,
                        )
                    )
            if not produced:
                warnings.append(f"target column '{target_col}' has no source column (constant or non-column expression)")

        indirect_unique = sorted(
            {(leaf.table, leaf.column, relation, text) for leaf, relation, text in self.indirect_refs()}
        )
        projected_total = existing_edge_count + len(direct) + (len(target_columns) * len(indirect_unique))
        if projected_total > self.limits.max_edges:
            raise ResourceLimitExceeded(
                "EDGE_LIMIT_EXCEEDED",
                f"projected lineage edge count ({projected_total}) exceeds limit ({self.limits.max_edges}); "
                "refusing truncated output",
            )

        indirect: list[ColumnEdge] = []
        for target_col in target_columns:
            for table, column, relation, text in indirect_unique:
                indirect.append(
                    ColumnEdge(
                        sourceTable=table,
                        sourceColumn=column,
                        targetTable=target_table,
                        targetColumn=target_col,
                        dependencyType="INDIRECT",
                        relation=relation,
                        transformExpr=text,
                        maskingApplied=False,
                    )
                )
        return direct + indirect, warnings


# --------------------------------------------------------------------------------------
# Statement dispatch
# --------------------------------------------------------------------------------------


def _unwrap_query(node: exp.Expression | None) -> exp.Expression | None:
    while isinstance(node, exp.Subquery) and not node.args.get("alias"):
        node = node.this
    if isinstance(node, (exp.Select, exp.SetOperation if hasattr(exp, "SetOperation") else exp.Union)):
        return node
    if isinstance(node, exp.Subquery):
        return node.this
    return None


def _attach_with(statement: exp.Expression, query: exp.Expression) -> exp.Expression:
    with_clause = statement.args.get(_WITH_KEY)
    if with_clause is not None and query.args.get(_WITH_KEY) is None:
        query.set(_WITH_KEY, with_clause.copy())
    return query


def _target_from(
    node: exp.Expression | None,
    dialect: str,
    colliding_lowers: set[str],
) -> tuple[exp.Table | None, list[str]]:
    if isinstance(node, exp.Schema):
        table = node.this if isinstance(node.this, exp.Table) else None
        cols = [_display_ident(str(e.name), dialect, colliding_lowers) for e in node.expressions]
        return table, cols
    if isinstance(node, exp.Table):
        return node, []
    return None, []


def analyze_statement(
    statement: exp.Expression,
    dialect: str,
    catalog: Catalog,
    limits: ExecutionLimits,
    colliding_lowers: set[str],
    existing_edge_count: int = 0,
) -> tuple[StatementLineage | None, str | None]:
    if isinstance(statement, _UNSUPPORTED_DML):
        raise Inconclusive("UNSUPPORTED_STATEMENT", f"{statement.key.upper()} statements are not supported")
    if isinstance(statement, exp.Command):
        keyword = str(statement.this).upper()
        if keyword in _LINEAGE_COMMANDS:
            raise Inconclusive("UNSUPPORTED_SYNTAX", f"statement could not be parsed structurally ({keyword} ...)")
        return None, f"skipped {keyword} command (no column lineage)"

    all_colliding = colliding_lowers | catalog.colliding_lowers
    target_table: exp.Table | None = None
    target_columns: list[str] = []
    query: exp.Expression | None = None
    explicit_columns = False

    if isinstance(statement, exp.Insert):
        query = _unwrap_query(statement.expression)
        target_table, target_columns = _target_from(statement.this, dialect, all_colliding)
        explicit_columns = bool(target_columns)
        if query is None:
            return None, "skipped INSERT without SELECT source (no column lineage)"
        query = _attach_with(statement, query)
    elif isinstance(statement, exp.Create) and statement.args.get("expression") is not None:
        query = _unwrap_query(statement.expression)
        kind = str(statement.args.get("kind") or "").upper()
        if query is None or kind not in {"TABLE", "VIEW"}:
            return None, f"skipped CREATE {kind} (no column lineage)"
        target_table, target_columns = _target_from(statement.this, dialect, all_colliding)
        explicit_columns = bool(target_columns)
        query = _attach_with(statement, query)
    else:
        kind = statement.key.upper()
        return None, f"skipped {kind} statement (no write target)"

    if target_table is None:
        raise Inconclusive("NO_TARGET", "write target table could not be determined")

    catalog.check_original_reference(target_table)
    target_key = catalog.table_key(target_table)
    target_name = _display_table_name(target_key, dialect, all_colliding)

    analyzer = StatementAnalyzer(query, dialect, catalog, limits, all_colliding)
    analyzer.prepare()

    if not explicit_columns:
        if isinstance(statement, exp.Insert):
            known = catalog.lookup(target_key)
            if known is None or not known.complete:
                raise Inconclusive(
                    "TARGET_COLUMNS_UNKNOWN",
                    f"INSERT into '{target_name}' has no column list and catalogSchema lacks the target table; "
                    "positional mapping would be a guess",
                )
            target_columns = [_display_ident(c, dialect, all_colliding) for c in known.columns]
        else:
            names = analyzer.output_names()
            if any((not n) or re.fullmatch(r"_col_\d+", n) for n in names):
                raise Inconclusive(
                    "UNNAMED_OUTPUT_COLUMN",
                    f"query for '{target_name}' has unnamed output expressions; add aliases or an explicit column list",
                )
            target_columns = names

    if len(set(target_columns)) != len(target_columns):
        raise Inconclusive("AMBIGUOUS_TARGET_COLUMN", "target column names are not unique")

    edges, warnings = analyzer.build_edges(target_name, target_columns, existing_edge_count=existing_edge_count)
    return StatementLineage(targetTable=target_name, edges=edges, warnings=warnings), None


# --------------------------------------------------------------------------------------
# Public entrypoint
# --------------------------------------------------------------------------------------


_PARSING = ContextVar("lineage_parsing", default=False)


class _SqlglotLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # SQLGlot fallback warnings and errors may contain source excerpts.
        return not _PARSING.get()


logging.getLogger("sqlglot").addFilter(_SqlglotLogFilter())

_PUBLIC_DIAGNOSTICS = {
    "INFO": "statement did not produce column lineage",
    "INCONCLUSIVE": "available evidence does not establish column lineage",
    "ERROR": "column lineage parsing failed",
}


def parse_column_lineage(
    request: ParseColumnRequest,
    limits: ExecutionLimits | None = None,
) -> ParseColumnResponse:
    active = limits or ExecutionLimits.for_profile("private")
    token = _PARSING.set(True)
    try:
        response = _dispatch_backend(request, active)
    finally:
        _PARSING.reset(token)
    _redact_for_profile(response, active)
    return response


def parse_column_lineage_sqlglot(
    request: ParseColumnRequest,
    limits: ExecutionLimits | None = None,
) -> ParseColumnResponse:
    """Production SQLGlot path; bypasses backend selection for explicit callers."""
    active = limits or ExecutionLimits.for_profile("private")
    token = _PARSING.set(True)
    try:
        response = _parse_column_lineage(request, active)
    finally:
        _PARSING.reset(token)
    _redact_for_profile(response, active)
    return response


def _dispatch_backend(
    request: ParseColumnRequest, active_limits: ExecutionLimits,
) -> ParseColumnResponse:
    from .backends.promotion import UnknownBackend, resolve_backend_kind

    try:
        kind = resolve_backend_kind()
    except UnknownBackend as err:
        return ParseColumnResponse(
            status="ERROR",
            sqlHash=sql_hash(request.sql),
            statements=[],
            diagnostics=[Diagnostic(code="PARSER_BACKEND_UNKNOWN", severity="ERROR", message=str(err))],
        )
    if kind == "polyglot-sql":
        from .backends.polyglot_backend import PolyglotSqlBackend

        return PolyglotSqlBackend().parse_column_lineage(request, active_limits)
    return _parse_column_lineage(request, active_limits)


def _redact_for_profile(response: ParseColumnResponse, active_limits: ExecutionLimits) -> None:
    if active_limits.profile != "public":
        return
    for diagnostic in response.diagnostics:
        diagnostic.message = _PUBLIC_DIAGNOSTICS[diagnostic.severity]
    for statement in response.statements:
        statement.warnings = ["a target column has no source column"] * len(statement.warnings)
        for edge in statement.edges:
            edge.transformExpr = None


def preflight_response(
    request: ParseColumnRequest, active_limits: ExecutionLimits,
) -> ParseColumnResponse | None:
    """Backend-neutral rejections applied before any parser sees the SQL.

    Empty input, byte/schema/limit bounds and dynamic-template SQL must produce the
    same envelope for every backend, so promotion cannot change their behavior.
    """
    digest = sql_hash(request.sql)
    dialect = to_sqlglot_dialect(request.dialect)

    def _ev(diags: list[Diagnostic]) -> ParseEvidence:
        return build_evidence(
            dialect=dialect,
            digest=digest,
            default_schema_raw=request.defaultSchema,
            catalog_schema_raw=request.catalogSchema,
            dialect_context=request.dialectContext,
            limits=active_limits,
            statement_count=0,
            diagnostics=diags,
        )

    if not request.sql.strip():
        diagnostics = [Diagnostic(code="EMPTY_SQL", severity="ERROR", message="sql is empty")]
        return ParseColumnResponse(status="ERROR", sqlHash=digest, diagnostics=diagnostics, evidence=_ev(diagnostics))

    bound_violation = check_preparse_bounds(request.sql, request.catalogSchema, active_limits)
    if bound_violation is not None:
        code, message = bound_violation
        diagnostics = [Diagnostic(code=code, severity="ERROR", message=message)]
        return ParseColumnResponse(
            status="ERROR",
            sqlHash=digest,
            statements=[],
            diagnostics=diagnostics,
            evidence=_ev(diagnostics),
        )

    if _DYNAMIC_SQL.search(request.sql):
        diagnostics = [
            Diagnostic(
                code="DYNAMIC_SQL",
                severity="INCONCLUSIVE",
                message="SQL contains unresolved template placeholders (${...}, {{...}}, #{...}); "
                "lineage cannot be determined statically",
            )
        ]
        return ParseColumnResponse(
            status="INCONCLUSIVE",
            sqlHash=digest,
            diagnostics=diagnostics,
            evidence=_ev(diagnostics),
        )

    return None


def _parse_column_lineage(
    request: ParseColumnRequest, active_limits: ExecutionLimits,
) -> ParseColumnResponse:
    digest = sql_hash(request.sql)
    dialect = to_sqlglot_dialect(request.dialect)
    context = _effective_dialect_context(dialect, request.dialectContext)
    diagnostics: list[Diagnostic] = []

    def _ev(stmt_count: int, diags: list[Diagnostic], *, runtime_env: bool = False) -> ParseEvidence:
        return build_evidence(
            dialect=dialect,
            digest=digest,
            default_schema_raw=request.defaultSchema,
            catalog_schema_raw=request.catalogSchema,
            dialect_context=request.dialectContext,
            limits=active_limits,
            statement_count=stmt_count,
            diagnostics=diags,
            include_runtime_env=runtime_env,
        )

    preflight = preflight_response(request, active_limits)
    if preflight is not None:
        return preflight

    try:
        statements = [s for s in sqlglot.parse(request.sql, dialect=dialect) if s is not None]
    except (ParseError, TokenError) as err:
        diagnostics = [
            Diagnostic(
                code="PARSE_ERROR",
                severity="ERROR",
                message=_sanitize_sqlglot_error(err, "SQL parse error"),
            )
        ]
        return ParseColumnResponse(status="ERROR", sqlHash=digest, diagnostics=diagnostics, evidence=_ev(0, diagnostics))

    if len(statements) > active_limits.max_statements:
        diagnostics = [
            Diagnostic(
                code="STATEMENT_LIMIT_EXCEEDED",
                severity="ERROR",
                message=f"SQL statement count ({len(statements)}) exceeds limit ({active_limits.max_statements})",
            )
        ]
        return ParseColumnResponse(
            status="ERROR",
            sqlHash=digest,
            statements=[],
            diagnostics=diagnostics,
            evidence=_ev(len(statements), diagnostics),
        )

    try:
        if request.dialectContext is not None and request.dialectContext.model_dump(exclude_none=True) != (
            context.model_dump(exclude_none=True) if context is not None else {}
        ):
            raise Inconclusive("DIALECT_SETTING_REQUIRED", "identifier settings do not apply to the selected dialect")
        default_namespace = _default_namespace(request.defaultSchema, dialect, context)
        catalog = Catalog(request.catalogSchema, default_namespace, dialect, context)
        catalog.check_global_collisions()
    except Inconclusive as reason:
        diagnostics = [Diagnostic(code=reason.code, severity="INCONCLUSIVE", message=reason.message)]
        return ParseColumnResponse(
            status="INCONCLUSIVE",
            sqlHash=digest,
            statements=[],
            diagnostics=diagnostics,
            evidence=_ev(len(statements), diagnostics),
        )

    results: list[StatementLineage] = []
    inconclusive = False
    total_edges = 0

    for index, statement in enumerate(statements):
        try:
            _check_ast_nodes(statement, active_limits.max_ast_nodes)
            _validate_sql_namespaces(statement, dialect)
            colliding_lowers = _normalize_identifiers(statement, dialect, context)
            lineage, info = analyze_statement(
                statement,
                dialect,
                catalog,
                active_limits,
                colliding_lowers,
                existing_edge_count=total_edges,
            )
        except ResourceLimitExceeded as limit_err:
            diagnostics = [
                Diagnostic(
                    code=limit_err.code,
                    severity="ERROR",
                    message=limit_err.message,
                    statementIndex=index,
                )
            ]
            return ParseColumnResponse(
                status="ERROR",
                sqlHash=digest,
                statements=[],
                diagnostics=diagnostics,
                evidence=_ev(len(statements), diagnostics, runtime_env=True),
            )
        except Inconclusive as reason:
            inconclusive = True
            diagnostics.append(
                Diagnostic(code=reason.code, severity="INCONCLUSIVE", message=reason.message, statementIndex=index)
            )
            continue
        except SqlglotError as err:
            inconclusive = True
            diagnostics.append(
                Diagnostic(
                    code="ANALYSIS_FAILED",
                    severity="INCONCLUSIVE",
                    message=_sanitize_sqlglot_error(err, "SQL analysis failed"),
                    statementIndex=index,
                )
            )
            continue
        if lineage is None:
            diagnostics.append(Diagnostic(code="NO_LINEAGE", severity="INFO", message=info or "", statementIndex=index))
        else:
            total_edges += len(lineage.edges)
            results.append(lineage)

    return ParseColumnResponse(
        status="INCONCLUSIVE" if inconclusive else "OK",
        sqlHash=digest,
        statements=results,
        diagnostics=diagnostics,
        evidence=_ev(len(statements), diagnostics),
    )
