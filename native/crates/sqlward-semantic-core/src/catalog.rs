//! Versioned Typed Schema Catalog (`add-typed-schema-catalog`).
//!
//! Represents table/column types, precision/scale/timezone parameters, nullability,
//! defaults/generated columns, primary/unique/foreign keys, provenance, and explicit
//! table/field completeness — distinguishing unknown metadata (`None`) from `Some(false)`.

use crate::canonical::{canonical_sha256_digest, normalize_identifier, normalize_qualified_name};
use crate::v1::{PhysicalSchema, SemanticDiagnostic};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub const TYPED_CATALOG_SCHEMA_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CatalogCompleteness {
    Complete,
    Partial,
    #[default]
    IncompleteLegacyNamesOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CanonicalDataType {
    Boolean,
    Integer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bits: Option<u16>,
    },
    Decimal {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        precision: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scale: Option<u16>,
    },
    Float {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bits: Option<u16>,
    },
    String {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_length: Option<u32>,
    },
    Date,
    Timestamp {
        #[serde(default, rename = "withTimezone")]
        with_timezone: Option<bool>,
    },
    Time {
        #[serde(default, rename = "withTimezone")]
        with_timezone: Option<bool>,
    },
    Uuid,
    Json,
    Binary,
    Unknown {
        #[serde(rename = "rawType")]
        raw_type: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogColumn {
    pub name: String,
    #[serde(default)]
    pub quoted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_type: Option<CanonicalDataType>,
    /// `None` = unknown metadata (NEVER treated as nullable or non-null proof).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nullable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_default: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_generated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<CatalogCompleteness>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitivity_labels: Vec<String>,
}

impl CatalogColumn {
    pub fn canonical_name(&self, dialect: &str) -> String {
        normalize_identifier(&self.name, dialect, self.quoted)
    }

    pub fn resolved_type(&self, dialect: &str) -> Option<CanonicalDataType> {
        if let Some(dt) = &self.data_type {
            return Some(dt.clone());
        }
        self.raw_type
            .as_deref()
            .map(|raw| parse_dialect_type(dialect, raw))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForeignKeySpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub columns: Vec<String>,
    pub referenced_table: String,
    pub referenced_columns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogTable {
    pub qualified_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_name: Option<String>,
    #[serde(default)]
    pub quoted: bool,
    #[serde(default)]
    pub completeness: CatalogCompleteness,
    pub columns: Vec<CatalogColumn>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub primary_key: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unique_keys: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub foreign_keys: Vec<ForeignKeySpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitivity_labels: Vec<String>,
}

impl CatalogTable {
    pub fn canonical_qualified_name(&self, dialect: &str) -> String {
        if self.quoted && !self.qualified_name.contains('"') {
            format!("\"{}\"", self.qualified_name)
        } else {
            normalize_qualified_name(&self.qualified_name, dialect)
        }
    }

    pub fn find_column(&self, name: &str, quoted: bool, dialect: &str) -> Option<&CatalogColumn> {
        let needle = normalize_identifier(name, dialect, quoted);
        self.columns
            .iter()
            .find(|c| c.canonical_name(dialect) == needle)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CatalogProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extractor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypedSchemaCatalog {
    pub schema_version: String,
    pub catalog_id: String,
    pub source_system_id: String,
    pub dialect: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_policy: Option<String>,
    #[serde(default)]
    pub completeness: CatalogCompleteness,
    pub tables: Vec<CatalogTable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<CatalogProvenance>,
}

impl TypedSchemaCatalog {
    pub fn canonical_digest(&self) -> Result<String, serde_json::Error> {
        canonical_sha256_digest(self)
    }

    /// Adapt a legacy names-only `PhysicalSchema` without inventing types, nullability, or keys.
    pub fn from_legacy_physical_schema(
        catalog_id: impl Into<String>,
        dialect: impl Into<String>,
        schema: &PhysicalSchema,
    ) -> Self {
        let dialect_str = dialect.into();
        let case_policy = sqlward_binding::identifier_policy(&dialect_str)
            .ok()
            .map(str::to_string);
        let mut tables = Vec::with_capacity(schema.len());
        for (rel, cols) in schema {
            let quoted_table = rel.contains('"') || rel.contains('`');
            let parts: Vec<&str> = rel.split('.').collect();
            let (schema_name, table_name) = if parts.len() >= 2 {
                (
                    Some(parts[..parts.len() - 1].join(".")),
                    Some(parts[parts.len() - 1].to_string()),
                )
            } else {
                (None, Some(rel.clone()))
            };
            let columns = cols
                .iter()
                .map(|c| {
                    let quoted = c.len() >= 2
                        && ((c.starts_with('"') && c.ends_with('"'))
                            || (c.starts_with('`') && c.ends_with('`')));
                    let bare = if quoted {
                        c[1..c.len() - 1].to_string()
                    } else {
                        c.clone()
                    };
                    CatalogColumn {
                        name: bare,
                        quoted,
                        raw_type: None,
                        data_type: None,
                        nullable: None,
                        has_default: None,
                        is_generated: None,
                        completeness: Some(CatalogCompleteness::IncompleteLegacyNamesOnly),
                        sensitivity_labels: Vec::new(),
                    }
                })
                .collect();
            tables.push(CatalogTable {
                qualified_name: rel.clone(),
                schema_name,
                table_name,
                quoted: quoted_table,
                completeness: CatalogCompleteness::IncompleteLegacyNamesOnly,
                columns,
                primary_key: Vec::new(),
                unique_keys: Vec::new(),
                foreign_keys: Vec::new(),
                sensitivity_labels: Vec::new(),
            });
        }
        Self {
            schema_version: TYPED_CATALOG_SCHEMA_VERSION.to_string(),
            catalog_id: catalog_id.into(),
            source_system_id: "legacy-physical-schema".to_string(),
            dialect: dialect_str,
            case_policy,
            completeness: CatalogCompleteness::IncompleteLegacyNamesOnly,
            tables,
            provenance: None,
        }
    }

    /// Down-convert to legacy names-only `PhysicalSchema` for v1 query compatibility.
    pub fn to_legacy_physical_schema(&self) -> PhysicalSchema {
        let mut out = BTreeMap::new();
        for t in &self.tables {
            let key = t.canonical_qualified_name(&self.dialect);
            let cols = t
                .columns
                .iter()
                .map(|c| c.canonical_name(&self.dialect))
                .collect();
            out.insert(key, cols);
        }
        out
    }

    pub fn find_table(&self, qualified_name: &str) -> Option<&CatalogTable> {
        let needle = normalize_qualified_name(qualified_name, &self.dialect);
        self.tables
            .iter()
            .find(|t| t.canonical_qualified_name(&self.dialect) == needle)
    }
}

/// Parse common SQL dialect column type strings into `CanonicalDataType`.
pub fn parse_dialect_type(_dialect: &str, raw: &str) -> CanonicalDataType {
    let trimmed = raw.trim();
    let upper = trimmed.to_ascii_uppercase();
    let base = upper.split('(').next().unwrap_or(&upper).trim().to_string();

    let params: Vec<u32> = trimmed
        .find('(')
        .and_then(|start| {
            trimmed[start + 1..]
                .find(')')
                .map(|end| &trimmed[start + 1..start + 1 + end])
        })
        .map(|inner| {
            inner
                .split(',')
                .filter_map(|p| p.trim().parse::<u32>().ok())
                .collect()
        })
        .unwrap_or_default();

    if matches!(base.as_str(), "BOOL" | "BOOLEAN" | "BIT") {
        return CanonicalDataType::Boolean;
    }
    if matches!(base.as_str(), "TINYINT" | "INT1") {
        return CanonicalDataType::Integer { bits: Some(8) };
    }
    if matches!(base.as_str(), "SMALLINT" | "INT2") {
        return CanonicalDataType::Integer { bits: Some(16) };
    }
    if matches!(
        base.as_str(),
        "INT" | "INTEGER" | "INT4" | "SERIAL" | "MEDIUMINT"
    ) {
        return CanonicalDataType::Integer { bits: Some(32) };
    }
    if matches!(base.as_str(), "BIGINT" | "INT8" | "BIGSERIAL" | "HUGEINT") {
        return CanonicalDataType::Integer { bits: Some(64) };
    }
    if matches!(base.as_str(), "DECIMAL" | "NUMERIC" | "NUMBER" | "DEC") {
        return CanonicalDataType::Decimal {
            precision: params.first().and_then(|v| u16::try_from(*v).ok()),
            scale: params.get(1).and_then(|v| u16::try_from(*v).ok()),
        };
    }
    if matches!(base.as_str(), "REAL" | "FLOAT4" | "FLOAT") {
        return CanonicalDataType::Float { bits: Some(32) };
    }
    if matches!(base.as_str(), "DOUBLE" | "DOUBLE PRECISION" | "FLOAT8") {
        return CanonicalDataType::Float { bits: Some(64) };
    }
    if matches!(
        base.as_str(),
        "VARCHAR"
            | "CHAR"
            | "CHARACTER"
            | "CHARACTER VARYING"
            | "NVARCHAR"
            | "TEXT"
            | "STRING"
            | "CLOB"
    ) {
        return CanonicalDataType::String {
            max_length: params.first().copied(),
        };
    }
    if base == "DATE" {
        return CanonicalDataType::Date;
    }
    if base == "TIMESTAMPTZ"
        || base.starts_with("TIMESTAMP WITH TIME ZONE")
        || base == "TIMESTAMP_TZ"
    {
        return CanonicalDataType::Timestamp {
            with_timezone: Some(true),
        };
    }
    if base == "TIMESTAMP" || base == "DATETIME" || base.starts_with("TIMESTAMP WITHOUT TIME ZONE")
    {
        return CanonicalDataType::Timestamp {
            with_timezone: Some(false),
        };
    }
    if base == "TIMETZ" || base.starts_with("TIME WITH TIME ZONE") {
        return CanonicalDataType::Time {
            with_timezone: Some(true),
        };
    }
    if base == "TIME" || base.starts_with("TIME WITHOUT TIME ZONE") {
        return CanonicalDataType::Time {
            with_timezone: Some(false),
        };
    }
    if base == "UUID" {
        return CanonicalDataType::Uuid;
    }
    if matches!(base.as_str(), "JSON" | "JSONB") {
        return CanonicalDataType::Json;
    }
    if matches!(base.as_str(), "BYTEA" | "BINARY" | "VARBINARY" | "BLOB") {
        return CanonicalDataType::Binary;
    }

    CanonicalDataType::Unknown {
        raw_type: trimmed.to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TypeCompatibility {
    Exact,
    WideningSafe,
    RequiresExplicitCast,
    Incompatible,
    UnknownMetadata,
}

/// Conservative type compatibility check between a source type and target type.
/// Unknown types or unknown precision/timezone never return `Exact` or `WideningSafe`.
pub fn check_type_compatibility(
    source: Option<&CanonicalDataType>,
    target: Option<&CanonicalDataType>,
) -> TypeCompatibility {
    let (Some(src), Some(dst)) = (source, target) else {
        return TypeCompatibility::UnknownMetadata;
    };
    if matches!(src, CanonicalDataType::Unknown { .. })
        || matches!(dst, CanonicalDataType::Unknown { .. })
    {
        return TypeCompatibility::UnknownMetadata;
    }
    if src == dst {
        return TypeCompatibility::Exact;
    }
    match (src, dst) {
        (CanonicalDataType::Integer { bits: sb }, CanonicalDataType::Integer { bits: db }) => {
            match (sb, db) {
                (Some(s), Some(d)) if s <= d => TypeCompatibility::WideningSafe,
                (Some(_), Some(_)) => TypeCompatibility::RequiresExplicitCast,
                _ => TypeCompatibility::UnknownMetadata,
            }
        }
        (
            CanonicalDataType::Integer { bits: Some(sb) },
            CanonicalDataType::Decimal {
                precision: Some(dp),
                scale: Some(ds),
            },
        ) => {
            let max_digits = match sb {
                0..=8 => 3,
                9..=16 => 5,
                17..=32 => 10,
                _ => 19,
            };
            if dp.saturating_sub(*ds) >= max_digits {
                TypeCompatibility::WideningSafe
            } else {
                TypeCompatibility::RequiresExplicitCast
            }
        }
        (
            CanonicalDataType::Decimal {
                precision: sp,
                scale: ss,
            },
            CanonicalDataType::Decimal {
                precision: dp,
                scale: ds,
            },
        ) => match (sp, ss, dp, ds) {
            (Some(sp), Some(ss), Some(dp), Some(ds)) => {
                if *ds >= *ss && dp.saturating_sub(*ds) >= sp.saturating_sub(*ss) {
                    TypeCompatibility::WideningSafe
                } else {
                    TypeCompatibility::RequiresExplicitCast
                }
            }
            _ => TypeCompatibility::UnknownMetadata,
        },
        (
            CanonicalDataType::Float { bits: Some(sb) },
            CanonicalDataType::Float { bits: Some(db) },
        ) => {
            if sb <= db {
                TypeCompatibility::WideningSafe
            } else {
                TypeCompatibility::RequiresExplicitCast
            }
        }
        (
            CanonicalDataType::String { max_length: sl },
            CanonicalDataType::String { max_length: dl },
        ) => match (sl, dl) {
            (_, None) => TypeCompatibility::WideningSafe,
            (Some(s), Some(d)) if s <= d => TypeCompatibility::WideningSafe,
            (Some(_), Some(_)) => TypeCompatibility::RequiresExplicitCast,
            (None, Some(_)) => TypeCompatibility::RequiresExplicitCast,
        },
        (
            CanonicalDataType::Timestamp { with_timezone: stz },
            CanonicalDataType::Timestamp { with_timezone: dtz },
        ) => match (stz, dtz) {
            (Some(s), Some(d)) if s == d => TypeCompatibility::Exact,
            (Some(_), Some(_)) => TypeCompatibility::RequiresExplicitCast,
            _ => TypeCompatibility::UnknownMetadata,
        },
        // Cross-family conversions require explicit validated casts or are incompatible
        (
            CanonicalDataType::String { .. },
            CanonicalDataType::Integer { .. }
            | CanonicalDataType::Decimal { .. }
            | CanonicalDataType::Float { .. }
            | CanonicalDataType::Date
            | CanonicalDataType::Timestamp { .. }
            | CanonicalDataType::Uuid
            | CanonicalDataType::Boolean,
        ) => TypeCompatibility::RequiresExplicitCast,
        (CanonicalDataType::Date, CanonicalDataType::Timestamp { .. }) => {
            TypeCompatibility::RequiresExplicitCast
        }
        (
            CanonicalDataType::Integer { .. }
            | CanonicalDataType::Decimal { .. }
            | CanonicalDataType::Float { .. }
            | CanonicalDataType::Boolean
            | CanonicalDataType::Date
            | CanonicalDataType::Timestamp { .. }
            | CanonicalDataType::Uuid,
            CanonicalDataType::String { .. },
        ) => TypeCompatibility::RequiresExplicitCast,
        _ => TypeCompatibility::Incompatible,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetAssignmentReport {
    pub compatible: bool,
    pub type_compatibility: TypeCompatibility,
    pub diagnostics: Vec<SemanticDiagnostic>,
}

/// Validate writing a source expression/column into a target catalog column.
/// Enforces type compatibility, nullability, generated-column guard, and unknown-metadata fail-closed checks.
pub fn check_target_assignment(
    dialect: &str,
    source_type: Option<&CanonicalDataType>,
    source_nullable: Option<bool>,
    target_col: &CatalogColumn,
    has_validated_cast: bool,
) -> TargetAssignmentReport {
    let mut diagnostics = Vec::new();
    let target_type = target_col.resolved_type(dialect);

    if target_col.is_generated == Some(true) {
        diagnostics.push(
            SemanticDiagnostic::error(
                "TARGET_COLUMN_GENERATED",
                format!(
                    "Target column `{}` is generated and cannot be written directly",
                    target_col.name
                ),
            )
            .with_object(&target_col.name),
        );
    }

    let type_compat = check_type_compatibility(source_type, target_type.as_ref());
    match type_compat {
        TypeCompatibility::Exact | TypeCompatibility::WideningSafe => {}
        TypeCompatibility::RequiresExplicitCast => {
            if !has_validated_cast {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "TARGET_TYPE_CAST_REQUIRED",
                        format!(
                            "Writing into target column `{}` requires a validated explicit cast",
                            target_col.name
                        ),
                    )
                    .with_object(&target_col.name)
                    .with_details(json!({
                        "sourceType": source_type,
                        "targetType": target_type,
                    })),
                );
            }
        }
        TypeCompatibility::Incompatible => {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "TARGET_TYPE_INCOMPATIBLE",
                    format!(
                        "Source type is incompatible with target column `{}`",
                        target_col.name
                    ),
                )
                .with_object(&target_col.name)
                .with_details(json!({
                    "sourceType": source_type,
                    "targetType": target_type,
                })),
            );
        }
        TypeCompatibility::UnknownMetadata => {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "TARGET_TYPE_METADATA_UNKNOWN",
                    format!(
                        "Type metadata for source or target column `{}` is unknown; cannot prove write compatibility",
                        target_col.name
                    ),
                )
                .with_object(&target_col.name),
            );
        }
    }

    // Nullability check: nullable or unknown-nullability source -> NOT NULL target without default
    if target_col.nullable == Some(false) && target_col.has_default != Some(true) {
        match source_nullable {
            Some(true) => diagnostics.push(
                SemanticDiagnostic::error(
                    "TARGET_NULLABILITY_VIOLATION",
                    format!(
                        "Nullable source cannot be written to NOT NULL target column `{}` without non-null handling",
                        target_col.name
                    ),
                )
                .with_object(&target_col.name),
            ),
            None => diagnostics.push(
                SemanticDiagnostic::error(
                    "SOURCE_NULLABILITY_UNKNOWN",
                    format!(
                        "Source nullability is unknown for NOT NULL target column `{}`",
                        target_col.name
                    ),
                )
                .with_object(&target_col.name),
            ),
            Some(false) => {}
        }
    } else if target_col.nullable.is_none() {
        diagnostics.push(
            SemanticDiagnostic::error(
                "TARGET_NULLABILITY_UNKNOWN",
                format!(
                    "Target column `{}` nullability is unknown; unknown metadata is not proof of compatibility",
                    target_col.name
                ),
            )
            .with_object(&target_col.name),
        );
    }

    TargetAssignmentReport {
        compatible: diagnostics.is_empty(),
        type_compatibility: type_compat,
        diagnostics,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypedCatalogValidationReport {
    pub valid: bool,
    pub catalog_digest: String,
    pub completeness: CatalogCompleteness,
    pub table_count: usize,
    pub column_count: usize,
    pub diagnostics: Vec<SemanticDiagnostic>,
}

/// Validate structural integrity, key references, dialect normalization, and uniqueness of a `TypedSchemaCatalog`.
pub fn validate_typed_catalog(catalog: &TypedSchemaCatalog) -> TypedCatalogValidationReport {
    let mut diagnostics = Vec::new();
    if catalog.schema_version != TYPED_CATALOG_SCHEMA_VERSION {
        diagnostics.push(SemanticDiagnostic::error(
            "UNSUPPORTED_CATALOG_SCHEMA_VERSION",
            format!(
                "Unsupported typed catalog schemaVersion `{}` (expected `{}`)",
                catalog.schema_version, TYPED_CATALOG_SCHEMA_VERSION
            ),
        ));
    }
    if catalog.catalog_id.trim().is_empty() {
        diagnostics.push(SemanticDiagnostic::error(
            "EMPTY_CATALOG_ID",
            "TypedSchemaCatalog.catalogId must be non-empty",
        ));
    }
    if sqlward_binding::normalize_dialect(&catalog.dialect).is_none() {
        diagnostics.push(SemanticDiagnostic::error(
            "UNSUPPORTED_DIALECT",
            format!(
                "Unsupported dialect `{}` in TypedSchemaCatalog",
                catalog.dialect
            ),
        ));
    }

    let mut seen_tables = BTreeSet::new();
    let mut table_columns: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut total_cols = 0usize;

    for table in &catalog.tables {
        let tkey = table.canonical_qualified_name(&catalog.dialect);
        if !seen_tables.insert(tkey.clone()) {
            diagnostics.push(SemanticDiagnostic::error(
                "DUPLICATE_CATALOG_TABLE",
                format!("Duplicate canonical table `{tkey}` in TypedSchemaCatalog"),
            ));
            continue;
        }
        let mut seen_cols = BTreeSet::new();
        for col in &table.columns {
            total_cols += 1;
            let ckey = col.canonical_name(&catalog.dialect);
            if !seen_cols.insert(ckey.clone()) {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "DUPLICATE_CATALOG_COLUMN",
                        format!("Duplicate canonical column `{ckey}` on table `{tkey}`"),
                    )
                    .with_object(&ckey),
                );
            }
        }
        for pk in &table.primary_key {
            let pkey = normalize_identifier(pk, &catalog.dialect, pk.starts_with('"'));
            if !seen_cols.contains(&pkey) {
                diagnostics.push(SemanticDiagnostic::error(
                    "INVALID_PRIMARY_KEY_COLUMN",
                    format!("Primary key column `{pk}` does not exist on table `{tkey}`"),
                ));
            }
        }
        for uk in &table.unique_keys {
            for col in uk {
                let ukey = normalize_identifier(col, &catalog.dialect, col.starts_with('"'));
                if !seen_cols.contains(&ukey) {
                    diagnostics.push(SemanticDiagnostic::error(
                        "INVALID_UNIQUE_KEY_COLUMN",
                        format!("Unique key column `{col}` does not exist on table `{tkey}`"),
                    ));
                }
            }
        }
        table_columns.insert(tkey, seen_cols);
    }

    // Validate foreign key targets exist
    for table in &catalog.tables {
        let tkey = table.canonical_qualified_name(&catalog.dialect);
        let src_cols = table_columns.get(&tkey);
        for fk in &table.foreign_keys {
            if fk.columns.is_empty() || fk.columns.len() != fk.referenced_columns.len() {
                diagnostics.push(SemanticDiagnostic::error(
                    "INVALID_FOREIGN_KEY_ARITY",
                    format!("Foreign key on `{tkey}` has mismatched column arity"),
                ));
                continue;
            }
            let ref_table = normalize_qualified_name(&fk.referenced_table, &catalog.dialect);
            let Some(ref_cols) = table_columns.get(&ref_table) else {
                diagnostics.push(SemanticDiagnostic::error(
                    "DANGLING_FOREIGN_KEY_TABLE",
                    format!(
                        "Foreign key on `{tkey}` references unknown table `{}`",
                        fk.referenced_table
                    ),
                ));
                continue;
            };
            for (sc, rc) in fk.columns.iter().zip(&fk.referenced_columns) {
                let sc_norm = normalize_identifier(sc, &catalog.dialect, sc.starts_with('"'));
                let rc_norm = normalize_identifier(rc, &catalog.dialect, rc.starts_with('"'));
                if src_cols.map(|s| !s.contains(&sc_norm)).unwrap_or(true) {
                    diagnostics.push(SemanticDiagnostic::error(
                        "DANGLING_FOREIGN_KEY_COLUMN",
                        format!("Foreign key source column `{sc}` not found on `{tkey}`"),
                    ));
                }
                if !ref_cols.contains(&rc_norm) {
                    diagnostics.push(SemanticDiagnostic::error(
                        "DANGLING_FOREIGN_KEY_COLUMN",
                        format!("Foreign key target column `{rc}` not found on `{ref_table}`"),
                    ));
                }
            }
        }
    }

    let catalog_digest = catalog
        .canonical_digest()
        .unwrap_or_else(|_| "sha256:error".to_string());

    TypedCatalogValidationReport {
        valid: diagnostics.is_empty(),
        catalog_digest,
        completeness: catalog.completeness,
        table_count: catalog.tables.len(),
        column_count: total_cols,
        diagnostics,
    }
}
