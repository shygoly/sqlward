//! Scope / catalog binding helpers ported from phase-1 Python semantics.
//!
//! Reference: `engine/lineage_agent/dialects.py` and
//! `engine/lineage_agent/backends/polyglot_ir.py` (`fold_ident`).
//! Incomplete catalog never invents columns — callers must surface INCONCLUSIVE.

use serde::{Deserialize, Serialize};
use sqlward_ir::{Ident, QualifiedName};
use std::collections::BTreeMap;
use thiserror::Error;

pub mod scope;

pub use scope::{qualified_to_fqn, RelationBinding, ScopeEnv};

pub const BINDING_VERSION: &str = "0.1.0";

const SUPPORTED: &[&str] = &[
    "postgres",
    "duckdb",
    "mysql",
    "doris",
    "starrocks",
    "oracle",
    "spark",
    "hive",
    "tsql",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BindingError {
    #[error("unsupported dialect: {0}")]
    UnsupportedDialect(String),
    #[error("ambiguous identifier after fold: {0}")]
    Ambiguous(String),
    #[error("missing catalog binding for table: {0}")]
    MissingCatalog(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DialectContext {
    pub lower_case_table_names: Option<u8>,
    pub collation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogTable {
    pub columns: Vec<String>,
    pub complete: bool,
}

pub type CatalogSchema = BTreeMap<String, CatalogTable>;

pub fn normalize_dialect(name: &str) -> Option<&'static str> {
    let key = name.trim().to_ascii_lowercase();
    let key = match key.as_str() {
        "postgresql" | "pg" => "postgres",
        "sparksql" => "spark",
        "mssql" | "sqlserver" => "tsql",
        other => other,
    };
    SUPPORTED.iter().copied().find(|d| *d == key)
}

pub fn identifier_policy(dialect: &str) -> Result<&'static str, BindingError> {
    let d = normalize_dialect(dialect)
        .ok_or_else(|| BindingError::UnsupportedDialect(dialect.to_string()))?;
    Ok(match d {
        "postgres" => "postgres:unquoted-lower,quoted-case-sensitive",
        "duckdb" => "duckdb:unquoted-lower,quoted-case-sensitive",
        "oracle" => "oracle:unquoted-upper,quoted-case-sensitive",
        "mysql" => "mysql:table-setting-dependent,column-case-insensitive,reject-case-collision",
        "doris" => "doris:table-setting-dependent,column-case-insensitive,reject-case-collision",
        "starrocks" => {
            "starrocks:table-setting-dependent,column-case-insensitive,reject-case-collision"
        }
        "tsql" => "tsql:collation-dependent,reject-case-collision",
        "spark" => "spark:setting-dependent,reject-case-collision",
        "hive" => "hive:metastore-case-insensitive,reject-case-collision",
        _ => unreachable!(),
    })
}

/// Fold like Python `polyglot_ir.fold_ident` (no DialectContext override yet).
pub fn fold_ident(name: &str, dialect: &str, quoted: bool) -> Result<String, BindingError> {
    let d = normalize_dialect(dialect)
        .ok_or_else(|| BindingError::UnsupportedDialect(dialect.to_string()))?;
    if quoted {
        return Ok(name.to_string());
    }
    Ok(match d {
        "postgres" | "duckdb" => name.to_ascii_lowercase(),
        "oracle" => name.to_ascii_uppercase(),
        _ => name.to_ascii_lowercase(),
    })
}

/// Display identity matching phase-1 `polyglot_ir.display_ident`.
pub fn display_ident(
    name: &str,
    dialect: &str,
    colliding_lowers: &std::collections::BTreeSet<String>,
) -> String {
    let d = normalize_dialect(dialect).unwrap_or(dialect);
    if d == "oracle" {
        if colliding_lowers.contains(&name.to_ascii_lowercase())
            || name != name.to_ascii_uppercase()
        {
            return name.to_string();
        }
        return name.to_ascii_lowercase();
    }
    name.to_string()
}

pub fn display_table(
    fqn: &str,
    dialect: &str,
    colliding_lowers: &std::collections::BTreeSet<String>,
) -> String {
    fqn.split('.')
        .map(|p| display_ident(p, dialect, colliding_lowers))
        .collect::<Vec<_>>()
        .join(".")
}

/// Graph-key fold used when emitting edges for setting-dependent dialects without
/// an explicit DialectContext: bracket/backtick identifiers still lower-fold to
/// match phase-1 golden fixtures (tsql/spark/hive/mysql/doris/starrocks).
pub fn graph_ident(name: &str, dialect: &str, quoted: bool) -> Result<String, BindingError> {
    let d = normalize_dialect(dialect)
        .ok_or_else(|| BindingError::UnsupportedDialect(dialect.to_string()))?;
    match d {
        "postgres" | "duckdb" | "oracle" => fold_ident(name, dialect, quoted),
        _ => Ok(name.to_ascii_lowercase()),
    }
}

pub fn fold_qualified(name: &QualifiedName, dialect: &str) -> Result<String, BindingError> {
    let mut parts = Vec::with_capacity(name.parts.len());
    for part in &name.parts {
        parts.push(fold_ident(&part.name, dialect, part.quoted)?);
    }
    Ok(parts.join("."))
}

/// Resolve a column against a catalog table. Incomplete catalogs return None
/// without inventing names — caller must mark INCONCLUSIVE / UNKNOWN.
pub fn resolve_column<'a>(
    table: &'a CatalogTable,
    column: &Ident,
    dialect: &str,
) -> Result<Option<&'a str>, BindingError> {
    let folded = fold_ident(&column.name, dialect, column.quoted)?;
    let mut matches: Vec<&str> = table
        .columns
        .iter()
        .filter(|c| {
            if column.quoted {
                c.as_str() == column.name
            } else {
                fold_ident(c, dialect, false).ok().as_deref() == Some(folded.as_str())
            }
        })
        .map(|c| c.as_str())
        .collect();
    matches.sort_unstable();
    matches.dedup();
    match matches.as_slice() {
        [] => {
            if table.complete {
                Ok(None)
            } else {
                // Incomplete: do not invent; signal missing without false negative edge.
                Err(BindingError::MissingCatalog(folded))
            }
        }
        [one] => Ok(Some(*one)),
        _ => Err(BindingError::Ambiguous(folded)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlward_ir::Ident;

    #[test]
    fn postgres_unquoted_folds_lower() {
        assert_eq!(fold_ident("Foo", "postgres", false).unwrap(), "foo");
        assert_eq!(fold_ident("Foo", "postgres", true).unwrap(), "Foo");
    }

    #[test]
    fn oracle_unquoted_folds_upper() {
        assert_eq!(fold_ident("Foo", "oracle", false).unwrap(), "FOO");
    }

    #[test]
    fn dialect_aliases() {
        assert_eq!(normalize_dialect("PostgreSQL"), Some("postgres"));
        assert_eq!(normalize_dialect("mssql"), Some("tsql"));
        assert_eq!(normalize_dialect("nope"), None);
    }

    #[test]
    fn incomplete_catalog_does_not_invent_column() {
        let table = CatalogTable {
            columns: vec!["id".into()],
            complete: false,
        };
        let col = Ident {
            name: "missing".into(),
            quoted: false,
        };
        let err = resolve_column(&table, &col, "postgres").unwrap_err();
        assert!(matches!(err, BindingError::MissingCatalog(_)));
    }

    #[test]
    fn complete_catalog_missing_column_is_none() {
        let table = CatalogTable {
            columns: vec!["id".into()],
            complete: true,
        };
        let col = Ident {
            name: "missing".into(),
            quoted: false,
        };
        assert_eq!(resolve_column(&table, &col, "postgres").unwrap(), None);
    }
}
