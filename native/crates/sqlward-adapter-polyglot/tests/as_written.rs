// As-written table names for setting-dependent dialects (mysql, tsql).
// The folded key in `source_table`/`target_table` is unchanged; the `*_as_written`
// fields are present only when `case_sensitive_relations` is given.

use sqlward_adapter_polyglot::{analyze_sql_with_options, AnalyzeOptions, AnalyzeResult};

fn run(sql: &str, dialect: &str, setting: Option<bool>) -> AnalyzeResult {
    analyze_sql_with_options(
        sql,
        dialect,
        AnalyzeOptions {
            catalog: None,
            default_schema: None,
            case_sensitive_relations: setting,
        },
    )
    .expect("analysis succeeds")
}

#[test]
fn mysql_unquoted_names_keep_case_when_setting_is_given() {
    let r = run(
        "INSERT INTO Sch.Tgt (a) SELECT s.a FROM Sch.Orders s",
        "mysql",
        Some(false),
    );
    assert_eq!(r.edges.len(), 1);
    let e = &r.edges[0];
    assert_eq!(e.source_table, "sch.orders");
    assert_eq!(e.target_table, "sch.tgt");
    assert_eq!(e.source_table_as_written.as_deref(), Some("Sch.Orders"));
    assert_eq!(e.target_table_as_written.as_deref(), Some("Sch.Tgt"));
}

#[test]
fn tsql_bracket_names_keep_case_and_drop_delimiters() {
    let r = run(
        "INSERT INTO db.sch.tgt (a) SELECT s.a FROM [DB].[Sch].[Orders] s",
        "tsql",
        Some(true),
    );
    assert_eq!(r.edges.len(), 1);
    let e = &r.edges[0];
    assert_eq!(e.source_table, "db.sch.orders");
    assert_eq!(e.source_table_as_written.as_deref(), Some("DB.Sch.Orders"));
    assert_eq!(e.target_table_as_written.as_deref(), Some("db.sch.tgt"));
}

#[test]
fn as_written_fields_are_absent_without_the_setting() {
    let r = run(
        "INSERT INTO Sch.Tgt (a) SELECT s.a FROM Sch.Orders s",
        "mysql",
        None,
    );
    assert_eq!(r.edges.len(), 1);
    assert_eq!(r.edges[0].source_table_as_written, None);
    assert_eq!(r.edges[0].target_table_as_written, None);
    assert!(r.notes.iter().any(|n| n == "CASE_SETTING_UNSPECIFIED"));
}

#[test]
fn other_dialects_never_get_as_written_fields() {
    let r = run(
        "INSERT INTO db.sch.tgt (a) SELECT s.a FROM DB.Sch.\"Orders\" s",
        "postgres",
        Some(true),
    );
    assert_eq!(r.edges.len(), 1);
    assert_eq!(r.edges[0].source_table_as_written, None);
    assert_eq!(r.edges[0].target_table_as_written, None);
    assert!(!r.notes.iter().any(|n| n == "CASE_SETTING_UNSPECIFIED"));
}

#[test]
fn two_spellings_of_one_folded_table_yield_no_as_written_name() {
    // Sch.Orders (source) and sch.orders (target) fold to the same key with different spellings.
    let r = run(
        "INSERT INTO sch.orders (a) SELECT x.a FROM Sch.Orders x",
        "mysql",
        Some(false),
    );
    assert_eq!(r.edges.len(), 1);
    assert_eq!(r.edges[0].source_table, "sch.orders");
    assert_eq!(r.edges[0].source_table_as_written, None);
    assert_eq!(r.edges[0].target_table_as_written, None);
}

#[test]
fn quoting_does_not_change_the_folded_key_or_the_spelling() {
    let r = run(
        "INSERT INTO sch.tgt (a) SELECT s.a FROM sch.`Orders` s",
        "mysql",
        Some(false),
    );
    assert_eq!(r.edges.len(), 1);
    assert_eq!(r.edges[0].source_table, "sch.orders");
    assert_eq!(
        r.edges[0].source_table_as_written.as_deref(),
        Some("sch.Orders")
    );
}
