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
