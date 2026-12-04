//! Multi-dialect golden lineage regression suite (self-contained, 8 dialects).

use sqlward_adapter_polyglot::{analyze_sql_with_options, AnalyzeOptions};

fn with_large_stack<F, R>(f: F) -> R
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    std::thread::Builder::new()
        .stack_size(32 * 1024 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn eight_dialect_lineage_golden() {
    with_large_stack(|| {
        let cases = [
            (
                "postgres",
                "INSERT INTO dws.t (a, b) SELECT s.x, COALESCE(s.y, 0) FROM ods.s s",
                2usize,
            ),
            (
                "mysql",
                "INSERT INTO `dws`.`t` (`a`) SELECT `s`.`x` FROM `ods`.`s` AS `s`",
                1usize,
            ),
            (
                "oracle",
                "INSERT INTO DWS.T (A) SELECT S.X FROM ODS.S S",
                1usize,
            ),
            (
                "tsql",
                "INSERT INTO [dws].[t] ([a]) SELECT [s].[x] FROM [ods].[s] [s]",
                1usize,
            ),
            (
                "hive",
                "INSERT INTO TABLE dws.t (a) SELECT s.x FROM ods.s s",
                1usize,
            ),
            (
                "spark",
                "CREATE TABLE dws.t AS SELECT s.x AS a, s.y AS b FROM ods.s s",
                2usize,
            ),
            (
                "doris",
                "INSERT INTO dws.t (a) SELECT s.x FROM ods.s s",
                1usize,
            ),
            (
                "starrocks",
                "INSERT INTO dws.t (a) SELECT s.x FROM ods.s s",
                1usize,
            ),
        ];

        for (dialect, sql, min_edges) in cases {
            let res = analyze_sql_with_options(sql, dialect, AnalyzeOptions::default())
                .unwrap_or_else(|e| panic!("dialect={dialect} failed: {e}"));
            assert!(
                res.edges.len() >= min_edges,
                "dialect={dialect} expected >= {min_edges} edges, got {} (notes={:?})",
                res.edges.len(),
                res.notes
            );
        }
    });
}
