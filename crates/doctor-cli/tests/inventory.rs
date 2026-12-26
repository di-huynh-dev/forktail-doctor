use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Desk(tempfile::TempDir);

impl Desk {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("app")).unwrap();
        Self(dir)
    }
    fn run(&self, args: &[&str], expected: i32) -> Output {
        let output = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"))
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench"))
            .args(args)
            .arg("--project")
            .arg(self.0.path().join("app"))
            .arg("--data-dir")
            .arg(self.data())
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{args:?} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }
    fn data(&self) -> PathBuf {
        self.0.path().join("data")
    }
    fn json(&self, args: &[&str], code: i32) -> Value {
        serde_json::from_slice(&self.run(args, code).stdout).unwrap()
    }
}

#[test]
fn inventory_alone_never_creates_security_evidence() {
    let desk = Desk::new();
    let args = [
        "inventory",
        "--lockfile",
        "inventory/yarn.lock",
        "--format",
        "json",
    ];
    let first = desk.json(&args, 0);
    assert_eq!(first, desk.json(&args, 0));
    assert_eq!(first["inventory"]["summary"]["components"], 3);
    assert_eq!(first["security_assessment"], "not_performed");
    assert!(first.get("verdict").is_none());
    assert!(!desk.data().exists());
    let text = desk.run(&args[..3], 0);
    let shown = String::from_utf8(text.stdout).unwrap();
    assert!(shown.contains("paper 2.0.1") && shown.contains("No security assessment"));
    desk.run(
        &[
            "inventory",
            "--lockfile",
            "inventory/yarn.lock",
            "--scope",
            " ",
        ],
        2,
    );
}

fn import_args(data: &str) -> Vec<&str> {
    vec![
        "import",
        "--format",
        "yarn-audit",
        "--input",
        "cases/yarn-empty.jsonl",
        "--lockfile",
        "inventory/yarn.lock",
        "--data-info",
        data,
        "--observed-at",
        "2026-01-02T10:00:00Z",
        "--revision",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--confirm-complete",
        "--output",
        "json",
    ]
}

fn describe(desk: &Desk, revision: &str, published: &str) -> PathBuf {
    let path = desk.0.path().join("data-info.json");
    fs::write(&path,serde_json::json!({"source":"synthetic","revision":revision,"published_at":published,"acquired_at":"2026-01-02T09:00:00Z"}).to_string()).unwrap();
    path
}

#[test]
fn inventory_and_data_revision_survive_reopen_and_failed_input() {
    let desk = Desk::new();
    let path = describe(&desk, "v1", "2026-01-01T00:00:00Z");
    let args = import_args(path.to_str().unwrap());
    desk.run(&args, 0);
    let latest = || desk.json(&["export", "--latest"], 0);
    let first = latest();
    let run = &first["run"];
    assert_eq!(run["origin"], "imported");
    assert_eq!(run["data"]["revision"]["text"], "v1");
    let inventory = &run["inventory"];
    assert_eq!(inventory["components"], 3);
    for digest in [
        &inventory["lockfile_sha256"],
        &inventory["manifest_sha256"],
        &run["input_sha256"],
    ] {
        assert_eq!(digest.as_str().unwrap().len(), 64);
    }
    desk.run(&args, 0);
    assert_eq!(latest(), first);
    fs::write(&path, "{").unwrap();
    desk.run(&args, 2);
    assert_eq!(latest(), first);
    describe(&desk, "v2", "2026-01-02T00:00:00Z");
    desk.run(&args, 0);
    let second = latest();
    assert_ne!(second["run"]["id"], run["id"]);
    assert_eq!(second["run"]["observed_at"], run["observed_at"]);
    assert_eq!(
        desk.json(&["export", "--run", run["id"].as_str().unwrap()], 0),
        first
    );
}
