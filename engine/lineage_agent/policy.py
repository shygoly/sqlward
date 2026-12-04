"""Versioned, deterministic AST-based SQL authorization decisions (``policy-decision/v1``).

Design constraints (constitution C1-C10 and the M6 guardrail change graph):

* Never executes SQL, never connects to a database, never calls the network.
* Authorizes from the *typed* SQLGlot AST/IR, reusing the existing bounded parse path
  (``check_preparse_bounds``, ``_check_ast_nodes``, identifier normalization, ``Catalog``).
  Regex checks are used only to reject input *before* analysis (dynamic templates, lexical
  bounds); they never grant authorization.
* ``ALLOW`` / ``DENY`` / ``NEED_CONTEXT`` is a policy decision. It is deliberately separate
  from :class:`lineage_agent.models.ParseColumnResponse` status and from
  ``binding-report/v1`` states such as ``BOUND``; neither status implies permission.
* The trusted policy snapshot and trusted principal are function arguments at a trusted
  adapter boundary. Caller-supplied request fields are data only: the request model forbids
  extra fields, so a payload cannot smuggle a principal, policy, label or decision claim.
* Default deny: unsupported AST, unresolved functions, unresolved relations/views,
  side-effecting constructs and multi-statement scripts are denied unless the policy
  explicitly supports them.
* Deny precedence over need-context over allow, both per statement and per report.
* Sensitivity labels are optional. A policy that depends on labels (``deniedLabels``)
  receives ``NEED_CONTEXT`` whenever trusted metadata does not supply labels; it never
  receives ``ALLOW``.
* Diagnostics and reason details are static text: no raw SQL, no table/column identifiers.
"""

from __future__ import annotations

import hashlib
import json
from typing import Literal

import sqlglot
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlglot import exp
from sqlglot.errors import ParseError, SqlglotError, TokenError

from .dialects import SUPPORTED_DIALECTS, identifier_policy, normalize_dialect, to_sqlglot_dialect
from .limits import ExecutionLimits, check_preparse_bounds
from .models import DialectContext, Diagnostic
from .parser import (
    _DYNAMIC_SQL,
    _PARSING,
    _check_ast_nodes,
    _default_namespace,
    _effective_dialect_context,
    _normalize_identifiers,
    _sanitize_sqlglot_error,
    _validate_sql_namespaces,
    Catalog,
    Inconclusive,
    ResourceLimitExceeded,
    sql_hash,
)

POLICY_CONTRACT_VERSION = "policy-decision/v1"
POLICY_REASON_VERSION = "policy-reasons/v1"
POLICY_FUNCTION_REGISTRY_VERSION = "policy-functions/v1"

Decision = Literal["ALLOW", "DENY", "NEED_CONTEXT"]
PolicyProfile = Literal["read-only", "analysis"]

# Sanitized, versioned reason codes. Every code maps to exactly one decision; a decision
# aggregates its codes with deny precedence (see ``_decision_for``). Messages are static
# on purpose: no SQL text, identifiers or literal values are ever interpolated.
POLICY_REASON_CODES: dict[str, Decision] = {
    "POLICY_ALLOWED_READ": "ALLOW",
    "POLICY_ALLOWED_ANALYSIS_WRITE": "ALLOW",
    "POLICY_DENIED_WRITE_STATEMENT": "DENY",
    "POLICY_DENIED_SIDE_EFFECT": "DENY",
    "POLICY_DENIED_UNSUPPORTED_AST": "DENY",
    "POLICY_DENIED_UNRESOLVED_FUNCTION": "DENY",
    "POLICY_DENIED_FUNCTION": "DENY",
    "POLICY_DENIED_UNRESOLVED_RELATION": "DENY",
    "POLICY_DENIED_SENSITIVITY_LABEL": "DENY",
    "POLICY_DENIED_PRINCIPAL": "DENY",
    "POLICY_DENIED_PARSE_ERROR": "DENY",
    "POLICY_DENIED_DYNAMIC_SQL": "DENY",
    "POLICY_DENIED_INPUT_BOUNDS": "DENY",
    "POLICY_DENIED_AST_LIMIT": "DENY",
    "POLICY_DENIED_UNSUPPORTED_DIALECT": "DENY",
    "POLICY_DENIED_MULTI_STATEMENT": "DENY",
    "POLICY_DENIED_MIXED_STATEMENTS": "DENY",
    "POLICY_CONTEXT_MISSING_PRINCIPAL": "NEED_CONTEXT",
    "POLICY_CONTEXT_MISSING_LABELS": "NEED_CONTEXT",
    "POLICY_CONTEXT_DIALECT_SETTING": "NEED_CONTEXT",
    "POLICY_CONTEXT_UNREPRESENTABLE_IDENTITY": "NEED_CONTEXT",
    "POLICY_CONTEXT_INVALID_SNAPSHOT": "NEED_CONTEXT",
}

_POLICY_REASON_MESSAGES: dict[str, str] = {
    "POLICY_ALLOWED_READ": "read-only statement is permitted by the trusted policy snapshot",
    "POLICY_ALLOWED_ANALYSIS_WRITE": (
        "write-shaped statement is permitted for static analysis only; it is never executed"
    ),
    "POLICY_DENIED_WRITE_STATEMENT": "write statement is denied by the trusted policy snapshot",
    "POLICY_DENIED_SIDE_EFFECT": "side-effecting construct or DDL statement is denied",
    "POLICY_DENIED_UNSUPPORTED_AST": "AST construct is not supported for authorization; denied by default",
    "POLICY_DENIED_UNRESOLVED_FUNCTION": "function is not resolved by the trusted function registry",
    "POLICY_DENIED_FUNCTION": "function is explicitly denied by the trusted policy snapshot",
    "POLICY_DENIED_UNRESOLVED_RELATION": "referenced table or view is not resolved by trusted metadata",
    "POLICY_DENIED_SENSITIVITY_LABEL": "referenced data carries a sensitivity label denied by the policy",
    "POLICY_DENIED_PRINCIPAL": "trusted principal is not authorized by the policy",
    "POLICY_DENIED_PARSE_ERROR": "SQL could not be parsed for authorization; failing closed",
    "POLICY_DENIED_DYNAMIC_SQL": "unresolved template placeholders make static authorization impossible",
    "POLICY_DENIED_INPUT_BOUNDS": "input exceeds the configured static-analysis resource bounds",
    "POLICY_DENIED_AST_LIMIT": "parsed AST exceeds the configured node limit",
    "POLICY_DENIED_UNSUPPORTED_DIALECT": "dialect is not supported by the identifier policy",
    "POLICY_DENIED_MULTI_STATEMENT": "multi-statement scripts are denied unless the policy supports them",
    "POLICY_DENIED_MIXED_STATEMENTS": "mixed read/write scripts are denied by the policy profile",
    "POLICY_CONTEXT_MISSING_PRINCIPAL": "trusted principal was not supplied",
    "POLICY_CONTEXT_MISSING_LABELS": "the policy depends on sensitivity labels that trusted metadata lacks",
    "POLICY_CONTEXT_DIALECT_SETTING": "dialect identifier settings are required to evaluate identifiers",
    "POLICY_CONTEXT_UNREPRESENTABLE_IDENTITY": "an identifier path cannot be represented losslessly",
    "POLICY_CONTEXT_INVALID_SNAPSHOT": "the trusted policy snapshot cannot be applied to this request",
}

_DECISION_RANK: dict[Decision, int] = {"ALLOW": 0, "NEED_CONTEXT": 1, "DENY": 2}

# Deterministic built-in registry of side-effect-free SQL functions, versioned above.
# Name matching is exact against SQLGlot's canonical ``sql_name()`` (or the literal name of
# an unparsed ``Anonymous`` function); it is a resolution allowlist, not a semantic audit.
BUILTIN_SAFE_FUNCTIONS: frozenset[str] = frozenset(
    {
        "ABS", "ADD_MONTHS", "ANY_VALUE", "APPROX_COUNT_DISTINCT", "ARRAY_AGG", "ASCII",
        "AVG", "BOOL_AND", "BOOL_OR", "CEIL", "CEILING", "CHAR_LENGTH", "CHARACTER_LENGTH",
        "COALESCE", "CONCAT", "CONCAT_WS", "CONVERT", "COUNT", "CURRENT_DATE", "CURRENT_TIME",
        "CURRENT_TIMESTAMP", "DATE", "DATE_ADD", "DATE_DIFF", "DATE_PART", "DATE_SUB",
        "DATE_TRUNC", "DATEPART", "DATETRUNC", "DAY", "DECODE", "DENSE_RANK", "ENCODE",
        "EVERY", "EXP", "EXTRACT", "FIRST_VALUE", "FLOOR", "FROM_BASE64", "FROM_UNIXTIME",
        "GET_JSON_OBJECT", "GREATEST", "GROUP_CONCAT", "HASH", "HOUR", "IF", "IFNULL", "IIF",
        "INITCAP", "INSTR", "ISNULL", "JSON_AGG", "JSONB_AGG", "JSON_BUILD_OBJECT",
        "JSON_EXTRACT", "JSON_EXTRACT_SCALAR", "JSON_QUERY", "JSON_VALUE", "LAG", "LAST_DAY",
        "LAST_VALUE", "LEAD", "LEAST", "LEFT", "LENGTH", "LISTAGG", "LN", "LOG", "LOG10",
        "LOG2", "LOWER", "LPAD", "LTRIM", "MAX", "MD5", "MEDIAN", "MIN", "MINUTE", "MOD",
        "MONTH", "MONTHS_BETWEEN", "NOW", "NTILE", "NTH_VALUE", "NULLIF", "NVL",
        "OCTET_LENGTH", "PARSE_JSON", "PERCENTILE_CONT", "PERCENTILE_DISC", "POSITION", "POW",
        "POWER", "RAND", "RANDOM", "RANK", "REGEXP_EXTRACT", "REGEXP_LIKE", "REGEXP_REPLACE",
        "REPLACE", "RIGHT", "ROUND", "ROW_NUMBER", "RPAD", "RTRIM", "SECOND", "SHA", "SHA1",
        "SHA2", "SHA256", "SIGN", "SPLIT", "SPLIT_PART", "SQRT", "STDDEV", "STDDEV_POP",
        "STDDEV_SAMP", "STRFTIME", "STRPOS", "STRPTIME", "STR_TO_TIME", "SUBSTR", "SUBSTRING",
        "SUM", "TIME_TO_STR", "TIMESTAMP_TRUNC", "TIMESTAMPADD", "TIMESTAMPDIFF", "TO_BASE64",
        "TO_CHAR", "TO_DATE", "TO_HEX", "TO_JSON", "TO_NUMBER", "TO_TIMESTAMP", "TO_VARCHAR",
        "TRIM", "TRUNC", "TRY_CAST", "UNIX_TIMESTAMP", "UPPER", "VAR_POP", "VAR_SAMP",
        "VARIANCE", "YEAR",
    }
)

# Function names whose evaluation is a side effect (data mutation, external I/O, process
# control) or an unbounded resource request. Exact-name match; never inferred from regex.
SIDE_EFFECT_FUNCTIONS: frozenset[str] = frozenset(
    {
        "DBLINK", "DBLINK_CONNECT", "DBLINK_EXEC", "DBLINK_SEND_QUERY", "EVAL", "LOAD_FILE",
        "LO_EXPORT", "LO_IMPORT", "LO_UNLINK", "NEXTVAL", "OPENQUERY", "OPENROWSET",
        "OPENDATASOURCE", "PG_CANCEL_BACKEND", "PG_RELOAD_CONF", "PG_ROTATE_LOGFILE",
        "PG_SLEEP", "PG_TERMINATE_BACKEND", "SETVAL", "SP_EXECUTESQL", "XP_CMDSHELL",
    }
)

_SIDE_EFFECT_COMMANDS: frozenset[str] = frozenset(
    {
        "ALTER", "ANALYZE", "ATTACH", "CALL", "COPY", "CREATE", "DETACH", "DROP", "EXEC",
        "EXECUTE", "EXPORT", "GRANT", "IMPORT", "KILL", "LOAD", "MERGE", "PRAGMA", "REPLACE",
        "REVOKE", "SET", "SHUTDOWN", "TRUNCATE", "UNLOAD", "UPDATE", "UPSERT", "USE", "VACUUM",
    }
)

_SET_OPERATION = getattr(exp, "SetOperation", exp.Union)
_MERGE_EXPRESSION = getattr(exp, "Merge", None)
_LOCK_EXPRESSIONS: tuple[type, ...] = tuple(
    getattr(exp, name)
    for name in ("Lock",)
    if isinstance(getattr(exp, name, None), type)
)
_OPTIONAL_EXPRESSIONS: dict[str, tuple[type, ...]] = {
    name: (getattr(exp, name),)
    for name in (
        "Savepoint", "Revoke", "Use", "Copy", "Transaction", "Commit", "Rollback",
        "Analyze", "Pragma", "Attach", "Detach", "Kill", "LoadData", "Cache",
        "Uncache", "Refresh", "Execute", "Export",
    )
    if isinstance(getattr(exp, name, None), type)
}
_SIDE_EFFECT_EXPRESSIONS: tuple[type, ...] = (
    *(getattr(exp, name) for name in ("Drop", "Alter", "TruncateTable", "Grant", "Set") if isinstance(getattr(exp, name, None), type)),
    *(
        node_type
        for types in _OPTIONAL_EXPRESSIONS.values()
        for node_type in types
    ),
)

_OPERATION_BY_EXPRESSION: tuple[tuple[type, str], ...] = (
    (exp.Drop, "DROP"),
    (exp.Alter, "ALTER"),
    (getattr(exp, "TruncateTable", exp.Drop), "TRUNCATE"),
    (exp.Grant, "GRANT"),
    (exp.Set, "SET"),
)

_NESTED_SHAPE_RANK: dict[str, int] = {"write": 1, "unsupported": 2, "side_effect": 3}
_WITH_TABLE_HINT_EXPRESSION = getattr(exp, "WithTableHint", None)
_LOCKING_TABLE_HINTS: frozenset[str] = frozenset({"UPDLOCK", "XLOCK", "TABLOCKX", "HOLDLOCK"})


def _canonical_sha256(obj: object) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _dedupe(codes: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for code in codes:
        if code not in seen:
            seen.add(code)
            ordered.append(code)
    return ordered


def _decision_for(codes: list[str]) -> Decision:
    decision: Decision = "ALLOW"
    for code in codes:
        candidate = POLICY_REASON_CODES[code]
        if _DECISION_RANK[candidate] > _DECISION_RANK[decision]:
            decision = candidate
    return decision


def _details(codes: list[str]) -> list[str]:
    return [_POLICY_REASON_MESSAGES[code] for code in codes]


# --------------------------------------------------------------------------------------
# Trusted inputs
# --------------------------------------------------------------------------------------


class TrustedRelation(BaseModel):
    """Trusted metadata entry for one relation identity (table or view)."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["table", "view"] = "table"
    sensitivityLabels: list[str] | None = Field(
        default=None,
        description=(
            "Trusted sensitivity labels. None means labels are unknown (not supplied); an empty "
            "list asserts that the relation carries no labels."
        ),
    )


class TrustedPrincipal(BaseModel):
    """Authenticated principal supplied by a trusted adapter, never by the SQL request."""

    model_config = ConfigDict(extra="forbid")

    principalId: str = Field(min_length=1, max_length=128)
    tenantId: str | None = Field(default=None, min_length=1, max_length=128)
    roles: list[str] = Field(default_factory=list, max_length=64)


class PolicySnapshot(BaseModel):
    """Versioned trusted policy snapshot. Defaults are fail-closed."""

    model_config = ConfigDict(extra="forbid")

    policyId: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    policyVersion: str = Field(min_length=1, max_length=64)
    profile: PolicyProfile = "read-only"
    allowMultipleStatements: bool = False
    allowWriteStatements: bool = False
    allowedFunctions: list[str] = Field(default_factory=list, max_length=1_024)
    deniedFunctions: list[str] = Field(default_factory=list, max_length=1_024)
    allowUnknownFunctions: bool = False
    allowUnknownRelations: bool = False
    relations: dict[str, TrustedRelation] = Field(default_factory=dict)
    deniedLabels: list[str] = Field(default_factory=list, max_length=64)
    allowedRoles: list[str] = Field(default_factory=list, max_length=64)
    allowedTenants: list[str] = Field(default_factory=list, max_length=64)
    description: str | None = Field(default=None, max_length=280)

    @field_validator("allowedFunctions", "deniedFunctions")
    @classmethod
    def _normalize_functions(cls, value: list[str]) -> list[str]:
        normalized = [item.strip().upper() for item in value]
        if any(not item or len(item) > 128 for item in normalized):
            raise ValueError("function names must be non-empty and at most 128 characters")
        return sorted(set(normalized))

    @field_validator("deniedLabels", "allowedRoles", "allowedTenants")
    @classmethod
    def _normalize_terms(cls, value: list[str]) -> list[str]:
        normalized = [item.strip() for item in value]
        if any(not item or len(item) > 128 for item in normalized):
            raise ValueError("policy terms must be non-empty and at most 128 characters")
        return sorted(set(normalized))

    @model_validator(mode="after")
    def _check_profile_consistency(self) -> PolicySnapshot:
        if self.allowWriteStatements and self.profile != "analysis":
            raise ValueError("allowWriteStatements requires the analysis profile")
        overlap = set(self.allowedFunctions) & set(self.deniedFunctions)
        if overlap:
            raise ValueError("allowedFunctions and deniedFunctions overlap")
        return self

    def digest(self) -> str:
        """Return the canonical trusted-snapshot digest recorded in every decision."""
        return _canonical_sha256(self.model_dump(mode="json"))


class PolicyEvaluationRequest(BaseModel):
    """Untrusted evaluation data. Authorization claims are deliberately not accepted."""

    model_config = ConfigDict(extra="forbid")

    dialect: str = Field(min_length=1, max_length=64)
    sql: str = Field(min_length=1, max_length=2_000_000, description="SQL analyzed statically; never executed.")
    defaultSchema: str | None = Field(default=None, max_length=512)
    dialectContext: DialectContext | None = None


# --------------------------------------------------------------------------------------
# Decision report
# --------------------------------------------------------------------------------------


class PolicySnapshotIdentity(BaseModel):
    policyId: str
    policyVersion: str
    profile: PolicyProfile
    digest: str = Field(description="Canonical SHA-256 of the trusted policy snapshot (not anonymization).")


class StatementPolicyResult(BaseModel):
    statementIndex: int = Field(ge=0)
    operation: str
    decision: Decision
    reasonCodes: list[str] = Field(default_factory=list)
    reasonDetails: list[str] = Field(default_factory=list)
    relationCount: int = Field(default=0, ge=0)
    functionCount: int = Field(default=0, ge=0)


class PolicyDecisionReport(BaseModel):
    """Versioned PolicyDecision v1 envelope (additive; no legacy contract is modified)."""

    contractVersion: str = POLICY_CONTRACT_VERSION
    reasonCodeVersion: str = POLICY_REASON_VERSION
    functionRegistryVersion: str = POLICY_FUNCTION_REGISTRY_VERSION
    decision: Decision
    parseStatus: Literal["OK", "INCONCLUSIVE", "ERROR"] = Field(
        description="Static analysis status only; independent of the authorization decision.",
    )
    sqlHash: str
    statementCount: int = Field(default=0, ge=0)
    policySnapshot: PolicySnapshotIdentity
    principal: TrustedPrincipal | None = None
    statements: list[StatementPolicyResult] = Field(default_factory=list)
    reasonCodes: list[str] = Field(default_factory=list)
    reasonDetails: list[str] = Field(default_factory=list)
    diagnostics: list[Diagnostic] = Field(default_factory=list)


# --------------------------------------------------------------------------------------
# AST classification
# --------------------------------------------------------------------------------------


def _table_node_from(target: exp.Expression | None) -> exp.Table | None:
    if isinstance(target, exp.Schema):
        return target.this if isinstance(target.this, exp.Table) else None
    return target if isinstance(target, exp.Table) else None


def _write_target_ids(statement: exp.Expression) -> set[int]:
    """Return AST node ids of physical write-target tables (which can never bind to a CTE)."""
    ids: set[int] = set()
    for node in statement.walk():
        targets: list[exp.Expression | None] = []
        if isinstance(node, (exp.Insert, exp.Create, exp.Update, exp.Delete)):
            targets.append(node.this)
        elif _MERGE_EXPRESSION is not None and isinstance(node, _MERGE_EXPRESSION):
            targets.append(node.this)
        elif isinstance(node, exp.Select) and node.args.get("into") is not None:
            targets.append(node.args.get("into"))
        elif isinstance(node, exp.Into):
            targets.append(node.this)
        for target in targets:
            if isinstance(target, exp.Into):
                target = target.this
            table = _table_node_from(target)
            if table is not None:
                ids.add(id(table))
    return ids


def _classify_nested_node(node: exp.Expression) -> tuple[str, str, bool] | None:
    """Return a non-read classification if a nested AST node writes, locks, or has side effects."""
    if isinstance(node, exp.Command):
        keyword = str(node.this).strip().upper()
        if keyword in _SIDE_EFFECT_COMMANDS:
            return keyword, "side_effect", False
        return "COMMAND", "unsupported", False
    if (_LOCK_EXPRESSIONS and isinstance(node, _LOCK_EXPRESSIONS)) or bool(node.args.get("locks")):
        return "SELECT", "side_effect", False
    if _WITH_TABLE_HINT_EXPRESSION is not None and isinstance(node, _WITH_TABLE_HINT_EXPRESSION):
        for hint_expr in node.expressions:
            hint_name = (hint_expr.name if hasattr(hint_expr, "name") else str(hint_expr)).strip().upper()
            if hint_name in _LOCKING_TABLE_HINTS:
                return "SELECT", "side_effect", False
    if isinstance(node, exp.Into) or (isinstance(node, exp.Select) and node.args.get("into") is not None):
        return "SELECT_INTO", "write", False
    if isinstance(node, exp.Insert):
        return "INSERT", "write", False
    if isinstance(node, exp.Update):
        return "UPDATE", "write", False
    if isinstance(node, exp.Delete):
        return "DELETE", "write", False
    if _MERGE_EXPRESSION is not None and isinstance(node, _MERGE_EXPRESSION):
        return "MERGE", "write", False
    if isinstance(node, exp.Create):
        kind = str(node.args.get("kind") or "").upper()
        if kind == "VIEW":
            return "CREATE_VIEW", "write", False
        if kind == "TABLE":
            return "CREATE_TABLE", "write", False
        return "CREATE", "side_effect", False
    for node_type, operation in _OPERATION_BY_EXPRESSION:
        if isinstance(node, node_type):
            return operation, "side_effect", False
    if isinstance(node, _SIDE_EFFECT_EXPRESSIONS):
        for name, types in _OPTIONAL_EXPRESSIONS.items():
            if isinstance(node, types):
                return name.upper(), "side_effect", False
        return "SIDE_EFFECT", "side_effect", False
    return None


def _scan_nested_effects(
    statement: exp.Expression, *, skip_root: bool
) -> tuple[str, str, bool] | None:
    """Walk the full statement AST (including CTEs, subqueries, set operations) for hidden effects."""
    worst: tuple[str, str, bool] | None = None
    worst_rank = 0
    for node in statement.walk():
        if skip_root and node is statement:
            continue
        found = _classify_nested_node(node)
        if found is None:
            continue
        rank = _NESTED_SHAPE_RANK.get(found[1], 0)
        if rank > worst_rank:
            worst = found
            worst_rank = rank
            if worst_rank == 3:
                break
    return worst


def _classify(statement: exp.Expression) -> tuple[str, str, bool]:
    """Return ``(operation, shape, analyzable_write)`` for one parsed statement."""
    if isinstance(statement, exp.Command):
        keyword = str(statement.this).strip().upper()
        if keyword in _SIDE_EFFECT_COMMANDS:
            return keyword, "side_effect", False
        return "COMMAND", "unsupported", False
    if isinstance(statement, (exp.Select, exp.Subquery, _SET_OPERATION)):
        nested = _scan_nested_effects(statement, skip_root=False)
        if nested is not None:
            return nested
        return "SELECT", "read", False
    if isinstance(statement, exp.Insert):
        nested = _scan_nested_effects(statement, skip_root=True)
        if nested is not None:
            return nested
        return "INSERT", "write", True
    if isinstance(statement, exp.Update):
        return "UPDATE", "write", False
    if isinstance(statement, exp.Delete):
        return "DELETE", "write", False
    if _MERGE_EXPRESSION is not None and isinstance(statement, _MERGE_EXPRESSION):
        return "MERGE", "write", False
    if isinstance(statement, exp.Create):
        kind = str(statement.args.get("kind") or "").upper()
        analyzable = statement.args.get("expression") is not None and kind in {"TABLE", "VIEW"}
        nested = _scan_nested_effects(statement, skip_root=True)
        if nested is not None:
            return nested
        if kind == "VIEW":
            return "CREATE_VIEW", "write", analyzable
        if kind == "TABLE":
            return "CREATE_TABLE", "write", analyzable
        return "CREATE", "side_effect", False
    for node_type, operation in _OPERATION_BY_EXPRESSION:
        if isinstance(statement, node_type):
            return operation, "side_effect", False
    if isinstance(statement, _SIDE_EFFECT_EXPRESSIONS):
        for name, types in _OPTIONAL_EXPRESSIONS.items():
            if isinstance(statement, types):
                return name.upper(), "side_effect", False
        return "SIDE_EFFECT", "side_effect", False
    return "UNKNOWN", "unsupported", False


def _function_names(statement: exp.Expression) -> list[str]:
    names: list[str] = []
    for node in statement.find_all(exp.Func):
        if isinstance(node, exp.Anonymous):
            name = str(node.name).strip().upper()
        else:
            name = str(node.sql_name()).strip().upper()
        if name and name not in names:
            names.append(name)
    return names


def _cte_names_in_scope(node: exp.Table) -> set[str]:
    """Return dialect-normalized CTE names lexically in scope for an unqualified Table node."""
    names: set[str] = set()
    child: exp.Expression = node
    parent = node.parent
    while parent is not None:
        if isinstance(parent, exp.With):
            recursive = bool(parent.args.get("recursive"))
            for cte in parent.expressions:
                if not isinstance(cte, exp.CTE):
                    continue
                if cte is child:
                    if recursive and cte.alias:
                        names.add(str(cte.alias))
                    break
                if cte.alias:
                    names.add(str(cte.alias))
        else:
            with_clause = parent.args.get("with_")
            if isinstance(with_clause, exp.With) and child is not with_clause:
                for cte in with_clause.expressions:
                    if isinstance(cte, exp.CTE) and cte.alias:
                        names.add(str(cte.alias))
        child = parent
        parent = parent.parent
    return names


def _read_relations(statement: exp.Expression) -> tuple[list[exp.Table], bool]:
    """Return all referenced non-CTE relation nodes (reads and write targets) plus an unsupported-table flag."""
    write_targets = _write_target_ids(statement)
    relations: list[exp.Table] = []
    unsupported = False
    for node in statement.find_all(exp.Table):
        if not isinstance(node.this, exp.Identifier):
            unsupported = True
            continue
        is_qualified = bool(node.args.get("db") or node.args.get("catalog"))
        if not is_qualified and id(node) not in write_targets:
            if str(node.name) in _cte_names_in_scope(node):
                continue
        relations.append(node)
    return relations, unsupported


def _trusted_relations(snapshot: PolicySnapshot, catalog: Catalog) -> dict[tuple[str, str, str], TrustedRelation]:
    """Fold trusted metadata keys with the same identifier policy as SQL references."""
    normalized: dict[tuple[str, str, str], TrustedRelation] = {}
    for raw_key, relation in snapshot.relations.items():
        identity = catalog.normalize_relation_key(raw_key)
        if identity in normalized:
            raise Inconclusive(
                "CATALOG_CASE_COLLISION",
                "trusted policy relations contain non-unique normalized identifiers",
            )
        normalized[identity] = relation
    return normalized


def _trusted_functions(snapshot: PolicySnapshot) -> frozenset[str]:
    return frozenset(BUILTIN_SAFE_FUNCTIONS | set(snapshot.allowedFunctions)) - frozenset(snapshot.deniedFunctions)


# --------------------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------------------


def _principal_codes(snapshot: PolicySnapshot, principal: TrustedPrincipal | None) -> list[str]:
    if principal is None:
        return ["POLICY_CONTEXT_MISSING_PRINCIPAL"]
    codes: list[str] = []
    if snapshot.allowedTenants and (principal.tenantId or "") not in snapshot.allowedTenants:
        codes.append("POLICY_DENIED_PRINCIPAL")
    if snapshot.allowedRoles and not (set(principal.roles) & set(snapshot.allowedRoles)):
        codes.append("POLICY_DENIED_PRINCIPAL")
    return codes


def _relation_codes(
    relations: list[exp.Table],
    *,
    catalog: Catalog,
    trusted: dict[tuple[str, str, str], TrustedRelation],
    snapshot: PolicySnapshot,
    labels_required: bool,
) -> list[str]:
    codes: list[str] = []
    for node in relations:
        identity = catalog.table_key(node)
        relation = trusted.get(identity)
        if relation is None:
            if not snapshot.allowUnknownRelations:
                codes.append("POLICY_DENIED_UNRESOLVED_RELATION")
            elif labels_required:
                # Unknown relation implies unknown labels; the policy cannot be evaluated.
                codes.append("POLICY_CONTEXT_MISSING_LABELS")
            continue
        if not labels_required:
            continue
        labels = relation.sensitivityLabels
        if labels is None:
            codes.append("POLICY_CONTEXT_MISSING_LABELS")
        elif set(labels) & set(snapshot.deniedLabels):
            codes.append("POLICY_DENIED_SENSITIVITY_LABEL")
    return codes


def _evaluate_statement(
    statement: exp.Expression,
    *,
    index: int,
    snapshot: PolicySnapshot,
    trusted_relations: dict[tuple[str, str, str], TrustedRelation],
    trusted_functions: frozenset[str],
    catalog: Catalog,
    principal_codes: list[str],
    script_codes: list[str],
) -> StatementPolicyResult:
    operations = _classify(statement)
    operation, shape, analyzable = operations
    codes: list[str] = []

    functions = _function_names(statement)
    relations, unsupported_relation = _read_relations(statement)
    if unsupported_relation:
        codes.append("POLICY_DENIED_UNSUPPORTED_AST")

    if shape == "read":
        pass
    elif shape == "write":
        if snapshot.profile == "analysis" and snapshot.allowWriteStatements:
            if not analyzable:
                codes.append("POLICY_DENIED_UNSUPPORTED_AST")
        else:
            codes.append("POLICY_DENIED_WRITE_STATEMENT")
    elif shape == "side_effect":
        codes.append("POLICY_DENIED_SIDE_EFFECT")
    else:
        codes.append("POLICY_DENIED_UNSUPPORTED_AST")

    for name in functions:
        if name in SIDE_EFFECT_FUNCTIONS:
            codes.append("POLICY_DENIED_SIDE_EFFECT")
        elif name in snapshot.deniedFunctions:
            codes.append("POLICY_DENIED_FUNCTION")
        elif not snapshot.allowUnknownFunctions and name not in trusted_functions:
            codes.append("POLICY_DENIED_UNRESOLVED_FUNCTION")

    labels_required = bool(snapshot.deniedLabels)
    codes.extend(
        _relation_codes(
            relations,
            catalog=catalog,
            trusted=trusted_relations,
            snapshot=snapshot,
            labels_required=labels_required,
        )
    )
    codes.extend(principal_codes)
    codes.extend(script_codes)

    codes = _dedupe(codes)
    decision = _decision_for(codes) if codes else "ALLOW"
    if decision == "ALLOW":
        codes = ["POLICY_ALLOWED_ANALYSIS_WRITE" if shape == "write" else "POLICY_ALLOWED_READ"]

    return StatementPolicyResult(
        statementIndex=index,
        operation=operation,
        decision=decision,
        reasonCodes=codes,
        reasonDetails=_details(codes),
        relationCount=len(relations),
        functionCount=len(functions),
    )


def evaluate_policy(
    request: PolicyEvaluationRequest,
    snapshot: PolicySnapshot,
    *,
    principal: TrustedPrincipal | None = None,
    limits: ExecutionLimits | None = None,
) -> PolicyDecisionReport:
    """Evaluate a trusted policy snapshot against statement SQL. Never executes SQL.

    ``snapshot`` and ``principal`` must come from a trusted adapter boundary (operator
    configuration, authenticated session). Passing raw caller JSON here would defeat the
    trust model; this function rejects anything that is not a validated model instance.
    """
    if not isinstance(snapshot, PolicySnapshot):
        raise TypeError("policy snapshot must be a validated PolicySnapshot")
    if principal is not None and not isinstance(principal, TrustedPrincipal):
        raise TypeError("principal must be a validated TrustedPrincipal supplied by a trusted adapter")

    active = limits or ExecutionLimits.for_profile("private")
    digest = sql_hash(request.sql)
    identity = PolicySnapshotIdentity(
        policyId=snapshot.policyId,
        policyVersion=snapshot.policyVersion,
        profile=snapshot.profile,
        digest=snapshot.digest(),
    )

    def terminal(
        decision: Decision,
        codes: list[str],
        parse_status: Literal["OK", "INCONCLUSIVE", "ERROR"],
        diagnostics: list[Diagnostic],
        statement_count: int = 0,
    ) -> PolicyDecisionReport:
        ordered = _dedupe(codes)
        return PolicyDecisionReport(
            decision=decision,
            parseStatus=parse_status,
            sqlHash=digest,
            statementCount=statement_count,
            policySnapshot=identity,
            principal=principal,
            statements=[],
            reasonCodes=ordered,
            reasonDetails=_details(ordered),
            diagnostics=diagnostics,
        )

    normalized = normalize_dialect(request.dialect)
    if normalized is None:
        return terminal(
            "DENY",
            ["POLICY_DENIED_UNSUPPORTED_DIALECT"],
            "ERROR",
            [
                Diagnostic(
                    code="POLICY_UNSUPPORTED_DIALECT",
                    severity="ERROR",
                    message=_POLICY_REASON_MESSAGES["POLICY_DENIED_UNSUPPORTED_DIALECT"],
                )
            ],
        )
    dialect = to_sqlglot_dialect(normalized)

    violation = check_preparse_bounds(request.sql, None, active)
    if violation is not None:
        code, message = violation
        return terminal(
            "DENY",
            ["POLICY_DENIED_INPUT_BOUNDS"],
            "ERROR",
            [Diagnostic(code=code, severity="ERROR", message=message)],
        )

    if _DYNAMIC_SQL.search(request.sql):
        return terminal(
            "DENY",
            ["POLICY_DENIED_DYNAMIC_SQL"],
            "INCONCLUSIVE",
            [
                Diagnostic(
                    code="POLICY_DYNAMIC_SQL",
                    severity="INCONCLUSIVE",
                    message=_POLICY_REASON_MESSAGES["POLICY_DENIED_DYNAMIC_SQL"],
                )
            ],
        )

    context = _effective_dialect_context(dialect, request.dialectContext)
    if request.dialectContext is not None and request.dialectContext.model_dump(exclude_none=True) != (
        context.model_dump(exclude_none=True) if context is not None else {}
    ):
        return terminal(
            "NEED_CONTEXT",
            ["POLICY_CONTEXT_DIALECT_SETTING"],
            "INCONCLUSIVE",
            [
                Diagnostic(
                    code="POLICY_DIALECT_SETTING_REQUIRED",
                    severity="INCONCLUSIVE",
                    message=_POLICY_REASON_MESSAGES["POLICY_CONTEXT_DIALECT_SETTING"],
                )
            ],
        )

    statements: list[exp.Expression] = []
    token = _PARSING.set(True)
    try:
        statements = [s for s in sqlglot.parse(request.sql, dialect=dialect) if s is not None]
    except (ParseError, TokenError, SqlglotError) as err:
        return terminal(
            "DENY",
            ["POLICY_DENIED_PARSE_ERROR"],
            "ERROR",
            [
                Diagnostic(
                    code="POLICY_PARSE_ERROR",
                    severity="ERROR",
                    message=_sanitize_sqlglot_error(err, "SQL parse error"),
                )
            ],
        )
    finally:
        _PARSING.reset(token)

    if len(statements) > active.max_statements:
        return terminal(
            "DENY",
            ["POLICY_DENIED_INPUT_BOUNDS"],
            "ERROR",
            [
                Diagnostic(
                    code="STATEMENT_LIMIT_EXCEEDED",
                    severity="ERROR",
                    message=f"SQL statement count ({len(statements)}) exceeds limit ({active.max_statements})",
                )
            ],
            statement_count=len(statements),
        )

    if not statements:
        return terminal(
            "DENY",
            ["POLICY_DENIED_PARSE_ERROR"],
            "ERROR",
            [
                Diagnostic(
                    code="POLICY_PARSE_ERROR",
                    severity="ERROR",
                    message="SQL contains no analysable statement",
                )
            ],
        )

    try:
        default_namespace = _default_namespace(request.defaultSchema, dialect, context)
        catalog = Catalog(None, default_namespace, dialect, context)
        trusted_relations = _trusted_relations(snapshot, catalog)
    except Inconclusive as reason:
        return terminal(
            "NEED_CONTEXT",
            ["POLICY_CONTEXT_INVALID_SNAPSHOT" if reason.code == "CATALOG_CASE_COLLISION"
             else "POLICY_CONTEXT_UNREPRESENTABLE_IDENTITY"],
            "INCONCLUSIVE",
            [
                Diagnostic(
                    code=f"POLICY_{reason.code}",
                    severity="INCONCLUSIVE",
                    message=_POLICY_REASON_MESSAGES[
                        "POLICY_CONTEXT_INVALID_SNAPSHOT" if reason.code == "CATALOG_CASE_COLLISION"
                        else "POLICY_CONTEXT_UNREPRESENTABLE_IDENTITY"
                    ],
                )
            ],
            statement_count=len(statements),
        )

    principal_codes = _principal_codes(snapshot, principal)
    trusted_functions = _trusted_functions(snapshot)

    try:
        plan = []
        for statement in statements:
            _check_ast_nodes(statement, active.max_ast_nodes)
            _validate_sql_namespaces(statement, dialect)
            colliding = _normalize_identifiers(statement, dialect, context)
            plan.append((statement, colliding))
    except ResourceLimitExceeded as limit_err:
        return terminal(
            "DENY",
            ["POLICY_DENIED_AST_LIMIT"],
            "ERROR",
            [Diagnostic(code=limit_err.code, severity="ERROR", message=limit_err.message)],
            statement_count=len(statements),
        )
    except Inconclusive as reason:
        code = "POLICY_CONTEXT_DIALECT_SETTING" if reason.code == "DIALECT_SETTING_REQUIRED" else (
            "POLICY_CONTEXT_UNREPRESENTABLE_IDENTITY"
        )
        return terminal(
            "NEED_CONTEXT",
            [code],
            "INCONCLUSIVE",
            [
                Diagnostic(
                    code=f"POLICY_{reason.code}",
                    severity="INCONCLUSIVE",
                    message=_POLICY_REASON_MESSAGES[code],
                )
            ],
            statement_count=len(statements),
        )

    shapes = {_classify(statement)[1] for statement in statements}
    script_codes: list[str] = []
    if len(statements) > 1 and not snapshot.allowMultipleStatements:
        script_codes.append("POLICY_DENIED_MULTI_STATEMENT")
    mixed = "read" in shapes and bool(shapes & {"write", "side_effect"})
    if mixed and not (snapshot.profile == "analysis" and snapshot.allowWriteStatements):
        script_codes.append("POLICY_DENIED_MIXED_STATEMENTS")

    results = [
        _evaluate_statement(
            statement,
            index=index,
            snapshot=snapshot,
            trusted_relations=trusted_relations,
            trusted_functions=trusted_functions,
            catalog=catalog,
            principal_codes=principal_codes,
            script_codes=script_codes,
        )
        for index, (statement, _colliding) in enumerate(plan)
    ]

    report_decision: Decision = "ALLOW"
    for result in results:
        if _DECISION_RANK[result.decision] > _DECISION_RANK[report_decision]:
            report_decision = result.decision

    reason_codes = _dedupe([*script_codes, *(code for result in results for code in result.reasonCodes)])
    return PolicyDecisionReport(
        decision=report_decision,
        parseStatus="OK",
        sqlHash=digest,
        statementCount=len(statements),
        policySnapshot=identity,
        principal=principal,
        statements=results,
        reasonCodes=reason_codes,
        reasonDetails=_details(reason_codes),
        diagnostics=[],
    )


def describe_policy_contract() -> dict[str, object]:
    """Return deterministic discovery metadata for the additive policy contract."""
    return {
        "contractVersion": POLICY_CONTRACT_VERSION,
        "reasonCodeVersion": POLICY_REASON_VERSION,
        "functionRegistryVersion": POLICY_FUNCTION_REGISTRY_VERSION,
        "decisions": list(_DECISION_RANK),
        "reasonCodes": dict(sorted(POLICY_REASON_CODES.items())),
        "profiles": ["read-only", "analysis"],
        "identifierPolicies": {name: identifier_policy(name) for name in SUPPORTED_DIALECTS},
        "execution": "offline-static-analysis-only",
    }
