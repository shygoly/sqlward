use sqlward_worker::{analyze_process_isolated, WorkerLimits};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sqlward"))
}

#[test]
fn process_isolated_analyze_json_roundtrip() {
    let sql = "INSERT INTO dws.t (a) SELECT b FROM ods.s";
    let out = analyze_process_isolated(
        cli_bin().as_path(),
        sql,
        "postgres",
        &WorkerLimits::default(),
    )
    .expect("process isolated");
    assert!(out.promoted);
    assert!(out.edge_count >= 1);
}

#[test]
fn analyze_graph_digest_matches_evidence_digest() {
    let sql = tempfile_sql("INSERT INTO dws.t (a, b) SELECT x, y FROM ods.s");
    let output = Command::new(cli_bin())
        .args([
            "analyze",
            "--dialect",
            "postgres",
            "--sql-file",
            sql.path.to_str().unwrap(),
        ])
        .output()
        .expect("analyze");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let top = v.get("graphDigest").and_then(|x| x.as_str()).unwrap();
    let ev = v
        .pointer("/evidence/graphDigest")
        .and_then(|x| x.as_str())
        .unwrap();
    assert_eq!(top.len(), 64);
    assert_eq!(top, ev);
}

struct TempSql {
    path: PathBuf,
}

impl Drop for TempSql {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn tempfile_sql(body: &str) -> TempSql {
    let path = std::env::temp_dir().join(format!("sqlward-cli-digest-{}.sql", std::process::id()));
    std::fs::write(&path, body).unwrap();
    TempSql { path }
}

#[test]
fn analyze_json_rejects_bad_json() {
    let mut child = Command::new(cli_bin())
        .arg("analyze-json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"{not-json")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
}
