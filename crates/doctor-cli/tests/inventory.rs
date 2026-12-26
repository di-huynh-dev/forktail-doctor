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

#[test]
fn gate_keeps_scope_counts_data_age_and_import_origin_distinct() {
    use jiff::{SignedDuration, Timestamp};
    for (seconds, expected, age) in [
        (86400, 0, "current"),
        (86401, 4, "stale"),
        (0, 4, "unknown"),
    ] {
        let desk = Desk::new();
        desk.run(&["scope", "set", "--unit", "dependencies=project"], 0);
        let at = Timestamp::now();
        let observed = (at - SignedDuration::from_hours(1)).to_string();
        let path = desk.0.path().join("data-info.json");
        let mut metadata = serde_json::json!({"source":"synthetic"});
        if seconds > 0 {
            metadata["revision"] = "edition1".into();
            metadata["published_at"] = (at - SignedDuration::from_secs(seconds)).to_string().into();
            metadata["acquired_at"] = observed.clone().into();
        }
        fs::write(&path, metadata.to_string()).unwrap();
        let mut args = import_args(path.to_str().unwrap());
        let ix = args.iter().position(|a| *a == "--observed-at").unwrap();
        args[ix + 1] = &observed;
        let at = at.to_string();
        desk.run(&args, 0);
        let snapshot = desk.json(&["snapshot", "--format", "json"], 0);
        let words = [
            "gate",
            "--snapshot",
            snapshot["snapshot"]["id"].as_str().unwrap(),
            "--policy",
            "dependencies",
            "--revision",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--at",
            &at,
        ];
        let gate = desk.json(&[&words[..], &["--format", "json"]].concat(), expected);
        let check = &gate["checks"][0];
        assert_eq!(check["origin"], "imported");
        assert_eq!(check["inventory"]["components"], 3);
        assert_eq!(check["data_freshness"], age);
        assert_eq!(check["usable"], expected == 0);
        let unit = &gate["assessment"]["units"][0];
        assert_eq!(unit["freshness"], "current");
        assert_eq!(unit["data_freshness"], age);
        assert_eq!(unit["origin"], "imported");
        let totals = &gate["assessment"]["totals"]["dependencies"];
        assert_eq!(totals["expected"], 1);
        assert_eq!(totals["usable"], u64::from(expected == 0));
        let shown = String::from_utf8(desk.run(&words, expected).stdout).unwrap();
        assert!(
            shown.contains("3 components") && shown.contains(age),
            "{shown}"
        );
        if expected != 0 {
            assert!(shown.contains(gate["gaps"][0]["next_action"].as_str().unwrap()));
        }
    }
}

#[test]
fn stale_data_cannot_hide_a_blocker() {
    let desk = Desk::new();
    let path = describe(&desk, "v1", "2026-01-01T00:00:00Z");
    let mut args = import_args(path.to_str().unwrap());
    args[4] = "cases/yarn-findings.jsonl";
    args[6] = "cases/yarn.lock";
    desk.run(&args, 0);
    let snapshot = desk.json(&["snapshot", "--format", "json"], 0);
    let gate = desk.json(
        &[
            "gate",
            "--snapshot",
            snapshot["snapshot"]["id"].as_str().unwrap(),
            "--policy",
            "dependencies",
            "--revision",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--at",
            "2026-01-02T11:00:00Z",
            "--format",
            "json",
        ],
        3,
    );
    assert!(
        gate["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["code"] == "ADVISORY_DATA_STALE")
    );
    assert_eq!(gate["assessment"]["coverage"], "unknown");
}

#[test]
fn a_report_total_cannot_resolve_an_incomplete_attached_inventory() {
    let desk = Desk::new();
    let path = describe(&desk, "v1", "2026-01-02T00:00:00Z");
    let mut args = import_args(path.to_str().unwrap());
    args[6] = "cases/yarn.lock";
    desk.run(&args, 0);
    let snapshot = desk.json(&["snapshot", "--format", "json"], 0);
    let gate = desk.json(
        &[
            "gate",
            "--snapshot",
            snapshot["snapshot"]["id"].as_str().unwrap(),
            "--policy",
            "dependencies",
            "--revision",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--at",
            "2026-01-02T11:00:00Z",
            "--format",
            "json",
        ],
        4,
    );
    assert_eq!(gate["checks"][0]["usable"], false);
    assert_eq!(gate["gaps"][0]["code"], "INVENTORY_INCOMPLETE");
}

#[test]
fn offline_dashboard_embeds_only_inert_inventory_data() {
    let desk = Desk::new();
    let scope = "worker </script><b>demo</b>&";
    let args = [
        "inventory",
        "--lockfile",
        "inventory/yarn.lock",
        "--scope",
        scope,
        "--format",
        "html",
    ];
    let html = String::from_utf8(desk.run(&args, 0).stdout).unwrap();
    assert!(html.starts_with("<!doctype html>"));
    assert!(!html.contains(scope));
    assert!(html.contains("default-src 'none'"));
    let data = html
        .split_once("id=\"payload\">")
        .unwrap()
        .1
        .split_once("</script>")
        .unwrap()
        .0;
    let parsed: Value = serde_json::from_str(data).unwrap();
    let mut json_args = args;
    json_args[6] = "json";
    assert_eq!(parsed, desk.json(&json_args, 0));
    assert!(!desk.data().exists());
}
