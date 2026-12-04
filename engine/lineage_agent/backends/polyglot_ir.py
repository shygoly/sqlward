from __future__ import annotations

import re
from typing import Any, Iterable

from ..models import ColumnEdge

MaskingNames = {"MD5", "SHA", "SHA1", "SHA256", "SHA512", "HASH", "CRYPT", "ENCRYPT", "MASK"}
_SETTING_DEPENDENT = frozenset({"mysql", "doris", "starrocks", "tsql", "spark", "hive"})
_TABLE_SETTING = frozenset({"mysql", "doris", "starrocks"})
_PATH_PART = re.compile(r'"(?:[^"]|"")*"|`(?:[^`]|``)*`|\[(?:[^\]]|\]\])*\]|[^.\s"`\[\]]+')


def _ident(node: Any) -> str | None:
    if node is None:
        return None
    if isinstance(node, dict):
        if "name" in node and isinstance(node["name"], dict):
            return node["name"].get("name")
        return node.get("name") if isinstance(node.get("name"), str) else None
    name = getattr(node, "name", None)
    if isinstance(name, str):
        return name
    if name is not None and hasattr(name, "name"):
        return getattr(name, "name", None)
    return None


def _quoted(node: Any) -> bool:
    if isinstance(node, dict):
        if isinstance(node.get("name"), dict):
            return bool(node["name"].get("quoted"))
        return bool(node.get("quoted"))
    name = getattr(node, "name", None)
    if name is not None and hasattr(name, "quoted"):
        return bool(getattr(name, "quoted"))
    return bool(getattr(node, "quoted", False))


def _strip_sql_quotes(token: str) -> tuple[str, bool]:
    s = token.strip()
    if len(s) >= 2 and (s[0], s[-1]) in {('"', '"'), ("`", "`"), ("[", "]")}:
        closing = s[-1]
        return s[1:-1].replace(closing * 2, closing), True
    return s, False


def _split_qualified_key(key: str) -> list[tuple[str, bool]]:
    parts: list[tuple[str, bool]] = []
    remaining = key.strip()
    while remaining:
        match = _PATH_PART.match(remaining)
        if match is None:
            break
        parts.append(_strip_sql_quotes(match.group()))
        remaining = remaining[match.end() :].lstrip()
        if not remaining:
            return parts
        if not remaining.startswith("."):
            break
        remaining = remaining[1:].lstrip()
    return parts


def fold_ident(name: str | None, dialect: str, *, quoted: bool = False) -> str | None:
    """Fold like engine/lineage_agent/parser._fold_single_identifier (no DialectContext)."""
    if name is None:
        return None
    d = (dialect or "").lower()
    if d in {"postgres", "postgresql"}:
        return name if quoted else name.lower()
    if d == "oracle":
        return name if quoted else name.upper()
    # Setting-dependent dialects fold to lower unless an explicit case-sensitive context is supplied.
    return name.lower()


def display_ident(name: str | None, dialect: str, colliding_lowers: set[str] | None = None) -> str | None:
    if name is None:
        return None
    d = (dialect or "").lower()
    colliding = colliding_lowers or set()
    if d == "oracle":
        if name.lower() in colliding or name != name.upper():
            return name
        return name.lower()
    return name


def fold_table(
    fqn: str | None, dialect: str, *, quoted_parts: tuple[bool, ...] | None = None
) -> str | None:
    if not fqn:
        return None
    parts = fqn.split(".")
    flags = quoted_parts or ()
    folded = [
        fold_ident(part, dialect, quoted=flags[index] if index < len(flags) else False) or part
        for index, part in enumerate(parts)
    ]
    return ".".join(folded)


def display_table(fqn: str | None, dialect: str, colliding_lowers: set[str] | None = None) -> str | None:
    if not fqn:
        return None
    return ".".join(display_ident(p, dialect, colliding_lowers) or p for p in fqn.split("."))


def _table_fqn(table: Any) -> tuple[str | None, tuple[bool, ...]]:
    if table is None:
        return None, ()
    if isinstance(table, dict):
        catalog_node = table.get("catalog")
        schema_node = table.get("schema")
        name_node = table.get("name")
    else:
        catalog_node = getattr(table, "catalog", None)
        schema_node = getattr(table, "schema", None)
        name_node = getattr(table, "name", None)
    name = name_node.get("name") if isinstance(name_node, dict) else _ident(name_node)
    nodes = [catalog_node, schema_node, name_node]
    parts: list[str] = []
    flags: list[bool] = []
    for node in nodes:
        part = node if isinstance(node, str) else _ident(node)
        if part:
            parts.append(part)
            flags.append(_quoted(node))
    if not parts:
        return (name if isinstance(name, str) else None), (False,)
    return ".".join(parts), tuple(flags)


def _iter_nodes(node: Any) -> Iterable[Any]:
    node = _as_column_proxy(_unwrap_proj(node))
    yield node
    args = getattr(node, "args", None)
    if isinstance(args, dict):
        for value in args.values():
            if value is None:
                continue
            if isinstance(value, list):
                for item in value:
                    yield from _iter_nodes(item)
            else:
                yield from _iter_nodes(value)
    elif isinstance(node, dict):
        for value in node.values():
            if value is None:
                continue
            if isinstance(value, list):
                for item in value:
                    yield from _iter_nodes(item)
            else:
                yield from _iter_nodes(value)


def _is_column_args(args: Any) -> bool:
    return isinstance(args, dict) and "join_mark" in args and "name" in args


def _normalize_catalog_column(raw: str, dialect: str) -> tuple[str, bool]:
    name, quoted = _strip_sql_quotes(raw)
    d = (dialect or "").lower()
    if d in {"postgres", "postgresql"}:
        # Postgres catalog keys preserve exact supplied case (quoted markers already stripped).
        return name, True
    return fold_ident(name, dialect, quoted=quoted) or name, quoted


def _normalize_catalog_table_key(key: str, dialect: str) -> str | None:
    parts = _split_qualified_key(key)
    if not parts:
        return None
    folded = [fold_ident(name, dialect, quoted=quoted) or name for name, quoted in parts]
    d = (dialect or "").lower()
    if d in {"postgres", "postgresql"}:
        # Keep catalog-supplied spelling for postgres table keys (quotes stripped).
        return ".".join(name for name, _ in parts)
    if d == "oracle":
        return ".".join(folded)
    return ".".join(folded)


def _catalog_entry(
    catalog: dict[str, Any] | None, table_fqn: str, dialect: str
) -> tuple[list[str], bool] | None:
    """Return (columns, complete) for a table, or None when the catalog has no entry."""
    if not catalog:
        return None
    d = (dialect or "").lower()
    want = fold_table(table_fqn, dialect) or table_fqn
    for key, value in catalog.items():
        norm_key = _normalize_catalog_table_key(key, dialect)
        if norm_key is None:
            continue
        key_folded = fold_table(norm_key, dialect) if d not in {"postgres", "postgresql"} else norm_key
        if d in {"postgres", "postgresql"}:
            matched = norm_key == table_fqn or norm_key == want or key == table_fqn
        else:
            matched = key_folded == want or norm_key == want
        if not matched:
            continue
        if isinstance(value, list):
            return [_normalize_catalog_column(c, dialect)[0] for c in value], True
        if isinstance(value, dict):
            raw_columns = value.get("columns") or []
            complete = bool(value.get("complete", False))
            return [
                _normalize_catalog_column(c, dialect)[0] for c in raw_columns if isinstance(c, str)
            ], complete
        if hasattr(value, "columns"):
            raw_columns = getattr(value, "columns") or []
            complete = bool(getattr(value, "complete", False))
            return [
                _normalize_catalog_column(c, dialect)[0] for c in raw_columns if isinstance(c, str)
            ], complete
        return None
    return None


def _catalog_columns(catalog: dict[str, Any] | None, table_fqn: str, dialect: str) -> list[str] | None:
    """Columns usable for star expansion: only complete entries qualify."""
    entry = _catalog_entry(catalog, table_fqn, dialect)
    if entry is None or not entry[1]:
        return None
    return entry[0]


def _catalog_has_collision(catalog: dict[str, Any] | None, dialect: str) -> bool:
    if not catalog:
        return False
    d = (dialect or "").lower()
    # Duplicate normalized table keys always collide.
    seen_table: dict[str, str] = {}
    for key in catalog:
        norm = _normalize_catalog_table_key(key, dialect)
        if not norm:
            continue
        folded = (fold_table(norm, dialect) or norm).lower() if d not in {"postgres", "postgresql"} else norm
        if d in {"postgres", "postgresql"}:
            folded = norm  # postgres catalog keys are exact
        if folded in seen_table and seen_table[folded] != key:
            return True
        # Also collide when distinct raw keys fold together on setting-dependent dialects.
        if d in _SETTING_DEPENDENT and folded in seen_table:
            return True
        seen_table[folded] = key
    if d not in _SETTING_DEPENDENT:
        return False
    col_variants: dict[str, set[str]] = {}
    for _key, entry in catalog.items():
        if isinstance(entry, list):
            cols = entry
        elif isinstance(entry, dict):
            cols = entry.get("columns") or []
        elif hasattr(entry, "columns"):
            cols = getattr(entry, "columns") or []
        else:
            continue
        for col in cols:
            name, _q = _strip_sql_quotes(str(col))
            col_variants.setdefault(name.lower(), set()).add(name)
    return any(len(v) > 1 for v in col_variants.values())


def _unwrap_proj(node: Any) -> Any:
    """Polyglot subquery/select expressions may be dict-wrapped ({'column': ...}, {'alias': ...})."""
    if isinstance(node, dict):
        if "column" in node and len(node) <= 3:
            return node["column"]
        if "alias" in node and isinstance(node["alias"], dict) and "this" in node["alias"]:
            return node["alias"]
        if "function" in node:
            return node["function"]
        if "star" in node:
            return node["star"]
    return node


def _as_column_proxy(node: Any) -> Any:
    """Adapt dict column shapes to an object-like args container for shared walkers."""
    if isinstance(node, dict) and "join_mark" in node and "name" in node:
        class _Proxy:
            pass

        p = _Proxy()
        p.args = node  # type: ignore[attr-defined]
        return p
    if isinstance(node, dict) and "alias" in node and "this" in node:
        class _Proxy:
            pass

        p = _Proxy()
        # Normalize nested this
        this = node["this"]
        if isinstance(this, dict) and "function" in this:
            this = this["function"]
        elif isinstance(this, dict) and "column" in this:
            this = this["column"]
        p.args = {**node, "this": this}  # type: ignore[attr-defined]
        return p
    if isinstance(node, dict) and "name" in node and "args" in node:
        class _Proxy:
            pass

        p = _Proxy()
        p.args = node  # type: ignore[attr-defined]
        return p
    return node


def _relation_sources_from_select(
    select_args: dict[str, Any],
    dialect: str,
    default_schema: str | None = None,
    cte_map: dict[str, tuple[dict, list[Any]]] | None = None,
    resolving: set[str] | None = None,
    catalog: dict[str, Any] | None = None,
) -> tuple[dict[str, str], dict[str, list[tuple[str, str, str, bool, bool]]], list[str], set[str]]:
    """Return alias->fqn, subquery cols, notes, colliding_lowers."""

    aliases: dict[str, str] = {}
    subquery_cols: dict[str, list[tuple[str, str, str, bool, bool]]] = {}
    notes: list[str] = []
    folded_bases: dict[str, set[str]] = {}
    raw_table_variants: dict[str, set[str]] = {}
    raw_col_variants: dict[str, set[str]] = {}
    colliding_lowers: set[str] = set()

    def track_raw(name: str | None, *, table: bool) -> None:
        if not name:
            return
        bucket = raw_table_variants if table else raw_col_variants
        bucket.setdefault(name.lower(), set()).add(name)

    def add_table(table_obj: Any) -> None:
        fqn, quoted_parts = _table_fqn(table_obj)
        if not fqn:
            return
        if default_schema and "." not in fqn:
            fqn = f"{default_schema}.{fqn}"
        folded = fold_table(fqn, dialect, quoted_parts=quoted_parts) or fqn
        aliases[fqn] = folded
        aliases[folded] = folded
        bare = fqn.split(".")[-1]
        aliases[bare] = folded
        aliases[fold_ident(bare, dialect, quoted=(quoted_parts[-1] if quoted_parts else False)) or bare] = folded
        for part in fqn.split("."):
            track_raw(part, table=True)
        alias = None
        if isinstance(table_obj, dict):
            alias = _ident(table_obj.get("alias"))
            alias_quoted = _quoted(table_obj.get("alias"))
        else:
            alias = _ident(getattr(table_obj, "alias", None))
            alias_quoted = _quoted(getattr(table_obj, "alias", None))
        if alias:
            aliases[alias] = folded
            aliases[fold_ident(alias, dialect, quoted=alias_quoted) or alias] = folded
        folded_bases.setdefault(folded.lower(), set()).add(fqn)

    resolving = resolving or set()

    def add_subquery(alias: str, inner_select: dict, column_aliases: list[Any] | None = None) -> None:
        inner_aliases, inner_sq, inner_notes, inner_collide = _relation_sources_from_select(
            inner_select, dialect, default_schema, cte_map, resolving, catalog
        )
        notes.extend(inner_notes)
        colliding_lowers.update(inner_collide)
        out_cols: list[tuple[str, str, str, bool]] = []
        for proj in inner_select.get("expressions") or []:
            col_name, sources = _projection_sources(
                _as_column_proxy(_unwrap_proj(proj)),
                inner_aliases,
                inner_sq,
                dialect,
                colliding_lowers,
                catalog,
            )
            if not col_name and sources:
                col_name = sources[0][1]
            if not col_name:
                notes.append("subquery_projection_unnamed")
                continue
            if not sources:
                notes.append(f"subquery_projection_unresolved:{col_name}")
                continue
            for src_table, src_col, relation, masking in sources:
                out_cols.append(
                    (col_name, src_table, src_col, masking, masking or relation == "TRANSFORM")
                )
        if column_aliases:
            renamed: list[tuple[str, str, str, bool, bool]] = []
            for position, item in enumerate(out_cols):
                if position < len(column_aliases):
                    name = fold_ident(_ident(column_aliases[position]), dialect) or item[0]
                else:
                    name = item[0]
                renamed.append((name, item[1], item[2], item[3], item[4]))
            out_cols = renamed
        else:
            case_sensitive_dialect = (dialect or "").lower() in {"postgres", "postgresql", "oracle"}
            key = (lambda name: name) if case_sensitive_dialect else (lambda name: name.lower())
            if len({key(item[0]) for item in out_cols}) != len(out_cols):
                notes.append("duplicate_derived_output")
        subquery_cols[alias] = out_cols
        subquery_cols[fold_ident(alias, dialect) or alias] = out_cols

    def _try_add_cte(table_obj: Any) -> bool:
        name = _ident(table_obj)
        if not name or not cte_map:
            return False
        entry = cte_map.get(name.lower())
        if entry is None or name.lower() in resolving:
            return False
        body, column_aliases = entry
        alias = _ident((table_obj or {}).get("alias")) or name
        resolving.add(name.lower())
        try:
            add_subquery(alias, body, column_aliases)
        finally:
            resolving.discard(name.lower())
        resolved_tables = {table for _col, table, _src, _mask, _tr in subquery_cols.get(alias) or []}
        if len(resolved_tables) == 1:
            only = next(iter(resolved_tables))
            aliases[name] = only
            aliases[alias] = only
        return True

    from_clause = select_args.get("from") or {}
    for item in from_clause.get("expressions") or []:
        if isinstance(item, dict) and "table" in item:
            if _try_add_cte(item.get("table")):
                continue
            add_table(item.get("table"))
        elif isinstance(item, dict) and "subquery" in item:
            sq = item["subquery"]
            alias = _ident(sq.get("alias"))
            inner = sq.get("this") or {}
            inner_select = None
            if isinstance(inner, dict) and "select" in inner:
                inner_select = inner["select"]
            elif hasattr(inner, "args"):
                inner_select = inner.args
            if alias and isinstance(inner_select, dict):
                add_subquery(alias, inner_select, sq.get("column_aliases") if isinstance(sq, dict) else None)
        else:
            add_table(item)

    for join in select_args.get("joins") or []:
        this = join.get("this") if isinstance(join, dict) else getattr(join, "args", {}).get("this")
        if isinstance(this, dict) and "table" in this:
            if _try_add_cte(this.get("table")):
                continue
            add_table(this.get("table"))
        else:
            if _try_add_cte(this):
                continue
            add_table(this)

    # Collect column identifier variants from the select for setting-dependent collision checks.
    for item in _iter_nodes(select_args):
        args = getattr(item, "args", None)
        if _is_column_args(args):
            track_raw(_ident(args.get("name")), table=False)

    for _key, originals in folded_bases.items():
        if len(originals) > 1:
            notes.append("ambiguous_folded_table:" + ",".join(sorted(originals)))

    d = (dialect or "").lower()
    if d in _SETTING_DEPENDENT:
        for lower, variants in raw_table_variants.items():
            if len(variants) > 1:
                notes.append(f"ambiguous_table_case:{lower}")
        for lower, variants in raw_col_variants.items():
            if len(variants) > 1:
                notes.append(f"ambiguous_column_case:{lower}")

    for lower, variants in {**raw_table_variants, **raw_col_variants}.items():
        if len(variants) > 1:
            colliding_lowers.add(lower)

    return aliases, subquery_cols, notes, colliding_lowers


def _fn_name(node: Any) -> str | None:
    args = getattr(node, "args", None)
    if isinstance(args, dict):
        raw = args.get("name")
        if isinstance(raw, str):
            return raw
        if isinstance(raw, dict) and isinstance(raw.get("name"), str):
            return raw["name"]
    return _ident(node)


def _qualify_transform_expr(sql: str | None, sources: list[tuple[str, str, str, bool]]) -> str | None:
    """Qualify bare column references with the single source table name."""
    if not sql:
        return sql
    tables = {table for table, _col, _rel, _mask in sources}
    if len(tables) != 1:
        return sql
    table = next(iter(tables))
    qualifier = table.split(".")[-1]
    for _table, column, _relation, _masking in sources:
        if not column:
            continue
        sql = re.sub(
            rf"(?<![\w.]){re.escape(column)}\b",
            f"{qualifier}.{column}",
            sql,
        )
    return sql


def _match_subquery_column(
    cols: list[tuple[str, str, str, bool, bool]],
    col: str | None,
    dialect: str,
    force_transform: bool,
    under_mask: bool,
) -> list[tuple[str, str, str, bool]]:
    """Resolve an inner column against a CTE/subquery projection, exact name first."""
    if not col:
        return []
    candidates = [item for item in cols if item[0] == col]
    if not candidates:
        folded = fold_ident(col, dialect)
        candidates = [item for item in cols if fold_ident(item[0], dialect) == folded]
    return [
        (
            table,
            source_col,
            "TRANSFORM" if force_transform or under_mask or masking or transformed else "COPY",
            under_mask or masking,
        )
        for _name, table, source_col, masking, transformed in candidates
    ]


def _flatten_dot_column(node: Any) -> tuple[str | None, str | None]:
    """Flatten a Dot chain into (table_path, column_name)."""
    fields: list[str] = []
    current = node
    while type(current).__name__ == "Dot":
        args = getattr(current, "args", None) or {}
        field = _ident(args.get("field"))
        if field:
            fields.append(field)
        current = args.get("this")
    prefix: list[str] = []
    if isinstance(current, str):
        prefix = current.split(".")
    else:
        args = getattr(current, "args", None) or {}
        name = _ident(args.get("name"))
        table_path, _quoted_parts = _table_fqn(args.get("table"))
        if table_path:
            prefix = table_path.split(".")
        if name:
            prefix.append(name)
    fields.reverse()
    if not fields:
        return None, None
    column_name = fields[-1]
    table_parts = prefix + fields[:-1]
    return (".".join(table_parts) if table_parts else None), column_name


def _collect_expr_sources(
    node: Any,
    aliases: dict[str, str],
    subquery_cols: dict[str, list[tuple[str, str, str, bool]]],
    dialect: str,
    colliding: set[str],
    *,
    under_mask: bool,
    force_transform: bool,
    catalog: dict[str, Any] | None = None,
) -> list[tuple[str, str, str, bool]]:
    """Return [(table, col, relation, maskingApplied), ...]."""
    node = _as_column_proxy(_unwrap_proj(node))
    args = getattr(node, "args", None)

    if type(node).__name__ == "Dot" and isinstance(args, dict):
        table_path, column_name = _flatten_dot_column(node)
        resolved = None
        if table_path:
            resolved = aliases.get(table_path) or aliases.get(fold_table(table_path, dialect))
        if resolved and column_name:
            return [
                (
                    display_table(resolved, dialect, colliding) or resolved,
                    display_ident(
                        fold_ident(column_name, dialect), dialect, colliding
                    )
                    or column_name,
                    "TRANSFORM" if force_transform or under_mask else "COPY",
                    under_mask,
                )
            ]
        return []

    if _is_column_args(args):
        col = _ident(args.get("name"))
        col_q = _quoted(args.get("name"))
        table_key = _ident(args.get("table"))
        folded_col = fold_ident(col, dialect, quoted=col_q) if col else None
        relation = "TRANSFORM" if force_transform or under_mask else "COPY"
        if table_key and table_key in subquery_cols:
            return _match_subquery_column(
                subquery_cols[table_key], col, dialect, force_transform, under_mask
            )
        if not table_key and subquery_cols and len({id(v) for v in subquery_cols.values()}) == 1:
            # Unqualified column inside a CTE/subquery body resolves through its sole inner source.
            return _match_subquery_column(
                next(iter(subquery_cols.values())), col, dialect, force_transform, under_mask
            )
        table = aliases.get(table_key or "", None)
        if not folded_col:
            return []
        if not table_key:
            tables = sorted({value for value in aliases.values()})
            table = None
            if len(tables) == 1:
                table = tables[0]
            elif catalog and tables:
                candidates: list[str] = []
                incomplete = False
                for candidate in tables:
                    entry = _catalog_entry(catalog, candidate, dialect)
                    if entry is None:
                        incomplete = True
                        continue
                    columns, complete = entry
                    known = {fold_ident(name, dialect) for name in columns} | set(columns)
                    if folded_col in known or folded_col.lower() in {c.lower() for c in columns}:
                        candidates.append(candidate)
                    elif not complete:
                        incomplete = True
                if len(candidates) == 1 and not incomplete:
                    table = candidates[0]
        if not table:
            return []
        return [
            (
                display_table(table, dialect, colliding) or table,
                display_ident(folded_col, dialect, colliding) or folded_col,
                relation,
                under_mask,
            )
        ]

    # Alias
    if isinstance(args, dict) and "alias" in args and "this" in args and (
        "column_aliases" in args or "alias_explicit_as" in args or type(node).__name__ == "Alias"
    ):
        return _collect_expr_sources(
            args.get("this"),
            aliases,
            subquery_cols,
            dialect,
            colliding,
            under_mask=under_mask,
            force_transform=force_transform,
            catalog=catalog,
        )

    fn = _fn_name(node)
    fn_upper = fn.upper() if fn else None
    is_mask_fn = bool(
        fn_upper
        and (
            fn_upper in MaskingNames
            or fn_upper.startswith(("MASK", "HASH", "SHA", "MD5", "CRYPT", "ENCRYPT", "DESENSITIZE"))
        )
    )
    child_mask = under_mask or is_mask_fn
    # Any non-column expression forces TRANSFORM on discovered columns.
    child_transform = force_transform or type(node).__name__ not in {"Column"} or is_mask_fn

    sources: list[tuple[str, str, str, bool]] = []
    if isinstance(args, dict):
        for value in args.values():
            if value is None:
                continue
            children = value if isinstance(value, list) else [value]
            for child in children:
                sources.extend(
                    _collect_expr_sources(
                        child,
                        aliases,
                        subquery_cols,
                        dialect,
                        colliding,
                        under_mask=child_mask,
                        force_transform=True
                        if force_transform or is_mask_fn or type(node).__name__ != "Column"
                        else child_transform,
                        catalog=catalog,
                    )
                )
    elif isinstance(node, dict):
        for value in node.values():
            if value is None:
                continue
            children = value if isinstance(value, list) else [value]
            for child in children:
                sources.extend(
                    _collect_expr_sources(
                        child,
                        aliases,
                        subquery_cols,
                        dialect,
                        colliding,
                        under_mask=child_mask,
                        force_transform=True,
                    )
                )

    seen: set[tuple[str, str, str, bool]] = set()
    uniq: list[tuple[str, str, str, bool]] = []
    for s in sources:
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    return uniq


def _projection_sources(
    proj: Any,
    aliases: dict[str, str],
    subquery_cols: dict[str, list[tuple[str, str, str, bool]]],
    dialect: str,
    colliding_lowers: set[str] | None = None,
    catalog: dict[str, Any] | None = None,
) -> tuple[str | None, list[tuple[str, str, str, bool]]]:
    """Return (output_name, [(table,col,relation,masking), ...])."""

    colliding = colliding_lowers or set()
    proj = _as_column_proxy(_unwrap_proj(proj))

    out_name: str | None = None
    # Alias wrapper output name
    if type(proj).__name__ == "Alias" or (
        isinstance(getattr(proj, "args", None), dict)
        and "alias" in proj.args
        and "this" in proj.args
        and ("column_aliases" in proj.args or "alias_explicit_as" in proj.args)
    ):
        out_name = _ident(proj.args.get("alias"))
        out_q = _quoted(proj.args.get("alias"))
        if out_name:
            out_name = display_ident(fold_ident(out_name, dialect, quoted=out_q) or out_name, dialect, colliding)

    if _is_column_args(getattr(proj, "args", None)) and out_name is None:
        col = _ident(proj.args.get("name"))
        col_q = _quoted(proj.args.get("name"))
        folded = fold_ident(col, dialect, quoted=col_q) if col else None
        out_name = display_ident(folded, dialect, colliding) if folded else col

    sources = _collect_expr_sources(
        proj,
        aliases,
        subquery_cols,
        dialect,
        colliding,
        under_mask=False,
        force_transform=False,
        catalog=catalog,
    )
    return out_name, sources


def _is_star(proj: Any) -> bool:
    if type(proj).__name__ == "Star":
        return True
    if isinstance(proj, dict) and "star" in proj:
        return True
    args = getattr(proj, "args", None)
    if isinstance(args, dict) and args.get("table") is None and "except" in args and "replace" in args:
        return True
    return False


def _star_source_tables(
    branches: list[dict[str, Any]], default_schema: str | None = None
) -> list[str]:
    tables: list[str] = []
    for branch in branches:
        for item in (branch.get("from") or {}).get("expressions") or []:
            if not isinstance(item, dict) or "table" not in item:
                continue
            fqn, _quoted_parts = _table_fqn(item.get("table"))
            if not fqn:
                continue
            if default_schema and "." not in fqn:
                fqn = f"{default_schema}.{fqn}"
            tables.append(fqn)
    return tables


def _has_column_reference(node: Any) -> bool:
    if isinstance(node, dict):
        if isinstance(node.get("name"), dict) and "table" in node:
            return True
        return any(_has_column_reference(value) for value in node.values())
    if isinstance(node, (list, tuple)):
        return any(_has_column_reference(value) for value in node)
    args = getattr(node, "args", None)
    if isinstance(args, dict):
        if isinstance(args.get("name"), dict) and "table" in args:
            return True
        return any(_has_column_reference(value) for value in args.values())
    return False


def _has_star_projection(branches: list[dict[str, Any]]) -> bool:
    for branch in branches:
        for projection in branch.get("expressions") or []:
            if _is_star(_as_column_proxy(_unwrap_proj(projection))):
                return True
    return False


def _select_projection_list(
    select_args: dict[str, Any],
    aliases: dict[str, str],
    subquery_cols: dict[str, list[tuple[str, str, str, bool]]],
    dialect: str,
    catalog: dict[str, Any] | None,
    colliding_lowers: set[str] | None = None,
) -> tuple[list[tuple[str | None, list[tuple[str, str, str, bool]]]], list[str]]:
    notes: list[str] = []
    colliding = colliding_lowers or set()
    out: list[tuple[str | None, list[tuple[str, str, str, bool]]]] = []
    for proj in select_args.get("expressions") or []:
        if _is_star(proj):
            tables = sorted({v for v in aliases.values()})
            if len(tables) != 1:
                notes.append("star_without_unique_table")
                return [], notes
            cols = _catalog_columns(catalog, tables[0], dialect)
            if not cols:
                notes.append("star_without_catalog")
                return [], notes
            table_disp = display_table(tables[0], dialect, colliding) or tables[0]
            for col in cols:
                col_disp = display_ident(col, dialect, colliding) or col
                out.append((col_disp, [(table_disp, col_disp, "COPY", False)]))
            continue
        out.append(_projection_sources(proj, aliases, subquery_cols, dialect, colliding, catalog))
    return out, notes


def _iter_select_branches(query: Any) -> list[dict[str, Any]]:
    if query is None:
        return []
    if type(query).__name__ == "Union" or (
        isinstance(getattr(query, "args", None), dict) and "left" in query.args and "right" in query.args
    ):
        args = query.args
        return _iter_select_branches(args.get("left")) + _iter_select_branches(args.get("right"))
    if hasattr(query, "args") and isinstance(query.args, dict) and "expressions" in query.args:
        return [query.args]
    if isinstance(query, dict) and "expressions" in query:
        return [query]
    return []


def _catalog_bindings_unproven(
    edges: list[ColumnEdge], catalog: dict[str, Any] | None, dialect: str
) -> bool:
    """True when a bound edge cannot be proven against supplied catalog evidence."""
    if not catalog:
        return False
    for edge in edges:
        entry = _catalog_entry(catalog, edge.sourceTable, dialect)
        if edge.relation == "JOIN":
            if entry is None or not entry[1]:
                return True
        if entry is None:
            continue
        columns, _complete = entry
        names = set(columns)
        folded = {fold_ident(name, dialect) for name in columns}
        if edge.sourceColumn not in names and fold_ident(edge.sourceColumn, dialect) not in folded:
            return True
    return False


class _SyntheticStatement:
    """Minimal statement shim so CREATE ... AS SELECT reuses the INSERT extractor."""

    def __init__(self, args: dict[str, Any]) -> None:
        self.args = args


def insert_target_table(
    statement: Any, *, dialect: str = "postgres", default_schema: str | None = None
) -> str | None:
    """Display-form target table of an INSERT/CREATE statement, or None."""
    args = getattr(statement, "args", None)
    if not isinstance(args, dict):
        return None
    table = args.get("table") if "table" in args else args.get("name")
    raw, quoted = _table_fqn(table)
    if raw and default_schema and "." not in raw:
        raw = f"{default_schema}.{raw}"
    folded = fold_table(raw, dialect, quoted_parts=quoted)
    if not folded:
        return None
    return display_table(folded, dialect)


def extract_create_lineage_edges(
    statement: Any,
    *,
    dialect: str = "postgres",
    catalog: dict[str, Any] | None = None,
    default_schema: str | None = None,
    render_expr: Any = None,
) -> tuple[list[ColumnEdge], list[str]]:
    """Column lineage for CREATE TABLE AS / CREATE VIEW ... AS SELECT."""
    args = getattr(statement, "args", None)
    if not isinstance(args, dict):
        return [], ["missing_create_args"]
    kind = type(statement).__name__
    if kind == "CreateTable":
        query = args.get("as_select")
    elif kind == "CreateView":
        query = args.get("query")
    else:
        return [], [f"unsupported_create_kind:{kind}"]
    query_with = None
    if hasattr(query, "args") and isinstance(query.args, dict):
        query_with = query.args.get("with")
    elif isinstance(query, dict):
        query_with = query.get("with")
    return extract_insert_lineage_edges(
        _SyntheticStatement(
            {
                "table": args.get("name"),
                "columns": args.get("columns") or [],
                "query": query,
                "with": args.get("with") or query_with,
            }
        ),
        dialect=dialect,
        catalog=catalog,
        default_schema=default_schema,
        infer_target_from_projection=True,
        render_expr=render_expr,
    )


def extract_insert_lineage_edges(
    statement: Any,
    *,
    dialect: str = "postgres",
    catalog: dict[str, Any] | None = None,
    default_schema: str | None = None,
    infer_target_from_projection: bool = False,
    render_expr: Any = None,
) -> tuple[list[ColumnEdge], list[str]]:
    notes: list[str] = []
    args = getattr(statement, "args", None)
    if not isinstance(args, dict):
        return [], ["missing_insert_args"]

    if _catalog_has_collision(catalog, dialect):
        return [], ["catalog_case_collision"]

    cte_map: dict[str, tuple[dict, list[Any]]] = {}
    query_for_with = args.get("query")
    query_with = None
    if hasattr(query_for_with, "args") and isinstance(query_for_with.args, dict):
        query_with = query_for_with.args.get("with")
    elif isinstance(query_for_with, dict):
        query_with = query_for_with.get("with")
    with_clause = args.get("with") or query_with
    if isinstance(with_clause, dict):
        for cte in with_clause.get("ctes") or []:
            name = _ident(cte.get("alias"))
            body = cte.get("this")
            if isinstance(body, dict) and isinstance(body.get("select"), dict):
                body = body["select"]
            if name and isinstance(body, dict):
                cte_map[name.lower()] = (body, cte.get("columns") or [])

    target_raw, target_quoted = _table_fqn(args.get("table"))
    if target_raw and default_schema and "." not in target_raw:
        target_raw = f"{default_schema}.{target_raw}"
    target_folded = fold_table(target_raw, dialect, quoted_parts=target_quoted)
    columns = args.get("columns") or []
    query = args.get("query")
    if not target_folded or query is None:
        return [], ["unsupported_insert_shape"]

    branches = _iter_select_branches(query)
    if not branches:
        return [], ["missing_select_args"]

    colliding_lowers: set[str] = set()
    target_col_variants: dict[str, set[str]] = {}

    target_cols: list[str] = []
    if columns:
        for col in columns:
            raw = _ident(col)
            folded = fold_ident(raw, dialect, quoted=_quoted(col)) or ""
            target_cols.append(folded)
            if raw:
                target_col_variants.setdefault(raw.lower(), set()).add(folded or raw)
    else:
        if _has_star_projection(branches):
            star_tables = [
                table
                for table in _star_source_tables(branches, default_schema)
                if _catalog_columns(catalog, table, dialect) is None
            ]
            if star_tables:
                return [], [f"star_without_schema:{star_tables[0]}"]
        inferred = _catalog_columns(catalog, target_folded, dialect) or _catalog_columns(
            catalog, target_raw or "", dialect
        )
        if inferred:
            target_cols = list(inferred)
            for c in target_cols:
                target_col_variants.setdefault(c.lower(), set()).add(c)
        elif not infer_target_from_projection:
            return [], ["insert_columns_absent"]

    colliding_lowers = {k for k, vals in target_col_variants.items() if len(vals) > 1}

    edges: list[ColumnEdge] = []
    ambiguous = False

    for select_args in branches:
        aliases, subquery_cols, rel_notes, rel_collide = _relation_sources_from_select(
            select_args, dialect, default_schema, cte_map, None, catalog
        )
        notes.extend(rel_notes)
        colliding_lowers |= rel_collide
        if any(
            n.startswith("ambiguous_folded_table:")
            or n.startswith("ambiguous_table_case:")
            or n.startswith("ambiguous_column_case:")
            for n in rel_notes
        ):
            ambiguous = True
        raw_projs = select_args.get("expressions") or []
        projs, proj_notes = _select_projection_list(
            select_args, aliases, subquery_cols, dialect, catalog, colliding_lowers
        )
        notes.extend(proj_notes)
        rendered_exprs: list[str | None] = [None] * len(projs)
        if render_expr is not None and len(raw_projs) == len(projs):
            for idx, raw in enumerate(raw_projs):
                inner = raw
                raw_args = getattr(raw, "args", None)
                if type(raw).__name__ == "Alias" or (
                    isinstance(raw_args, dict) and "alias" in raw_args and "this" in raw_args
                ):
                    inner = raw_args.get("this")
                try:
                    rendered_exprs[idx] = _qualify_transform_expr(
                        render_expr(inner), projs[idx][1] if idx < len(projs) else []
                    )
                except Exception:  # noqa: BLE001 - rendering is best-effort evidence only
                    rendered_exprs[idx] = None
        if ambiguous:
            continue
        if not projs:
            continue
        if not target_cols and infer_target_from_projection:
            target_cols = [fold_ident(name, dialect) or name for name, _ in projs]
            for c in target_cols:
                target_col_variants.setdefault(c.lower(), set()).add(c)
        if len(projs) != len(target_cols):
            notes.append("column_projection_arity_mismatch")
            continue

        target = display_table(target_folded, dialect, colliding_lowers) or target_folded
        display_targets = [
            display_ident(c, dialect, colliding_lowers) or c for c in target_cols
        ]

        def _collect_refs(exprs: Any) -> list[tuple[str, str]]:
            raw_columns: list[dict] = []

            def walk(node: Any) -> None:
                if isinstance(node, dict):
                    if isinstance(node.get("name"), dict) and "table" in node:
                        raw_columns.append(node)
                        return
                    for value in node.values():
                        walk(value)
                elif isinstance(node, (list, tuple)):
                    for value in node:
                        walk(value)

            walk(exprs)

            refs: list[tuple[str, str]] = []
            for node in raw_columns:
                col = fold_ident(_ident(node.get("name")), dialect, quoted=_quoted(node.get("name")))
                table_key = _ident(node.get("table"))
                if table_key and table_key in subquery_cols:
                    for cname, t, c, _m, _tr in subquery_cols[table_key]:
                        if fold_ident(cname, dialect) == col:
                            refs.append((t, c))
                    continue
                table = aliases.get(table_key or "", None)
                if not table:
                    sole = sorted({v for v in aliases.values()})
                    table = sole[0] if len(sole) == 1 else None
                if col and table:
                    refs.append(
                        (
                            display_table(table, dialect, colliding_lowers) or table,
                            display_ident(col, dialect, colliding_lowers) or col,
                        )
                    )
            return refs

        group_by = select_args.get("group_by") or {}
        where_clause = select_args.get("where_clause")
        where_node = where_clause.get("this") if isinstance(where_clause, dict) else None
        where_rendered = None
        if render_expr is not None and where_node is not None:
            try:
                rendered_where = render_expr(where_node)
                where_rendered = f"WHERE {rendered_where}" if rendered_where else None
            except Exception:  # noqa: BLE001 - rendering is best-effort evidence only
                where_rendered = None
        indirect_refs: list[tuple[list[tuple[str, str]], str, str | None]] = [
            (_collect_refs(where_clause), "FILTER", where_rendered),
            (_collect_refs(select_args.get("having")), "FILTER", None),
            (
                _collect_refs(group_by.get("expressions") if isinstance(group_by, dict) else []),
                "GROUP_BY",
                None,
            ),
            (
                _collect_refs([join.get("on") for join in (select_args.get("joins") or [])]),
                "JOIN",
                None,
            ),
        ]

        for idx, (target_col, (_out_name, sources)) in enumerate(zip(display_targets, projs, strict=True)):
            if not target_col:
                notes.append("missing_target_column")
                continue
            if not sources:
                if idx < len(raw_projs) and _has_column_reference(_unwrap_proj(raw_projs[idx])):
                    notes.append(f"unresolved_column:{target_col}")
                else:
                    notes.append(f"expression_without_column:{target_col}")
            for source_table, source_col, relation, masking in sources:
                is_transform = relation == "TRANSFORM" or masking
                edges.append(
                    ColumnEdge(
                        sourceTable=source_table,
                        sourceColumn=source_col,
                        targetTable=target,
                        targetColumn=target_col,
                        dependencyType="DIRECT",
                        relation="TRANSFORM" if is_transform else "COPY",
                        transformExpr=rendered_exprs[idx] if is_transform else None,
                        maskingApplied=bool(masking),
                    )
                )
            for refs, relation, transform_expr in indirect_refs:
                for source_table, source_col in refs:
                    edges.append(
                        ColumnEdge(
                            sourceTable=source_table,
                            sourceColumn=source_col,
                            targetTable=target,
                            targetColumn=target_col,
                            dependencyType="INDIRECT",
                            relation=relation,
                            transformExpr=transform_expr,
                        )
                    )

    if _catalog_bindings_unproven(edges, catalog, dialect):
        return [], ["catalog_binding_unproven"]

    if ambiguous:
        return [], notes

    seen: set[tuple] = set()
    uniq: list[ColumnEdge] = []
    for e in edges:
        key = (
            e.sourceTable,
            e.sourceColumn,
            e.targetTable,
            e.targetColumn,
            e.dependencyType,
            e.relation,
            e.maskingApplied,
        )
        if key in seen:
            continue
        seen.add(key)
        uniq.append(e)
    return uniq, notes


def extract_simple_insert_copy_edges(statement: Any) -> tuple[list[ColumnEdge], list[str]]:
    edges, notes = extract_insert_lineage_edges(statement)
    return [e for e in edges if e.relation == "COPY"], notes
