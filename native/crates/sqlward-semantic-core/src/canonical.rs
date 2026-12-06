//! Deterministic canonical JSON serialization, SHA-256 identity digests, and identifier helpers.

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Render any `Serialize` value into deterministic canonical JSON (recursively sorted object keys).
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let raw = serde_json::to_value(value)?;
    let mut out = String::new();
    write_canonical_value(&raw, &mut out);
    Ok(out)
}

fn write_canonical_value(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            if let Ok(encoded) = serde_json::to_string(s) {
                out.push_str(&encoded);
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if let Ok(encoded_k) = serde_json::to_string(k) {
                    out.push_str(&encoded_k);
                }
                out.push(':');
                write_canonical_value(&map[*k], out);
            }
            out.push('}');
        }
    }
}

/// Compute lowercase hex SHA-256 digest of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Compute `sha256:<hex>` canonical content digest of any `Serialize` contract.
pub fn canonical_sha256_digest<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let text = canonical_json(value)?;
    Ok(format!("sha256:{}", sha256_hex(text.as_bytes())))
}

/// Normalize a SQL identifier honoring dialect quoting rules via `sqlward-binding`.
pub fn normalize_identifier(name: &str, dialect: &str, quoted: bool) -> String {
    sqlward_binding::fold_ident(name, dialect, quoted).unwrap_or_else(|_| {
        if quoted {
            name.to_string()
        } else {
            name.to_ascii_lowercase()
        }
    })
}

/// Normalize a possibly schema-qualified relation name (e.g. `public."PatientRecords"`),
/// preserving quoted mixed-case segments for dialects such as PostgreSQL and Oracle.
pub fn normalize_qualified_name(qualified: &str, dialect: &str) -> String {
    qualified
        .split('.')
        .map(|part| {
            let trimmed = part.trim();
            if trimmed.len() >= 2
                && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
                    || (trimmed.starts_with('`') && trimmed.ends_with('`')))
            {
                let inner = &trimmed[1..trimmed.len() - 1];
                let folded = normalize_identifier(inner, dialect, true);
                format!("\"{folded}\"")
            } else {
                normalize_identifier(trimmed, dialect, false)
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}
