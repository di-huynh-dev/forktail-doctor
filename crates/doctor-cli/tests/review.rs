use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::{Value, json};

const SECRET: &str = "FORKTAIL-FAKE-SECRET-7f3a";

struct Desk {
    dir: tempfile::TempDir,
}

impl Desk {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["app", "other"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run_in(&self, project: &str, words: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"));
        command.args(words).arg("--data-dir").arg(self.path("data"));
        if words[0] != "providers" {
            command.arg("--project").arg(self.path(project));
        }
        command.output().unwrap()
    }

    fn run(&self, words: &[&str]) -> Output {
        self.run_in("app", words)
    }

    fn json(&self, words: &[&str]) -> Value {
        let output = self.run(words);
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{words:?}: {}", String::from_utf8_lossy(&output.stderr)))
    }

    fn write(&self, name: &str, report: &Value) -> String {
        let path = self.path(name);
        fs::write(&path, report.to_string()).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn import(&self, report: &Value, extra: &[&str]) -> Value {
        let path = self.write("report.json", report);
        let words = [
            "import", "--format", "sarif", "--input", &path, "--output", "json",
        ];
        self.json(&[&words[..], extra].concat())
    }

    fn snapshot(&self) -> String {
        let value = self.json(&["snapshot", "--format", "json"]);
        value["snapshot"]["id"].as_str().unwrap().to_string()
    }

    fn gate(&self, snapshot: &str, revision: &str, extra: &[&str]) -> (Option<i32>, Vec<String>) {
        let words = [
            "gate",
            "--snapshot",
            snapshot,
            "--revision",
            revision,
            "--format",
            "json",
        ];
        let output = self.run(&[&words[..], extra].concat());
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        let codes = ["violations", "gaps"]
            .iter()
            .flat_map(|list| value[list].as_array().unwrap())
            .map(|reason| reason["code"].as_str().unwrap().to_string())
            .collect();
        (output.status.code(), codes)
    }
}

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name);
    path.to_str().unwrap().to_string()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn sarif(ended: &str, findings: &[(&str, &str)]) -> Value {
    let results: Vec<_> = findings
        .iter()
        .map(|(rule, score)| {
            json!({"ruleId": rule, "properties": {"security-severity": score},
                "partialFingerprints": {"primary": rule},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.ts"}}}]})
        })
        .collect();
    json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": results,
        "invocations": [{"executionSuccessful": true, "endTimeUtc": ended}]}]})
}

#[test]
fn the_offline_walkthrough_matches_the_contract() {
    let desk = Desk::new();
    let output = desk.run(&[
        "import",
        "--format",
        "sarif",
        "--input",
        &fixture("sample.sarif"),
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let report = desk.json(&["report", "--latest", "--format", "json"]);
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["status"], "partial");
    assert_eq!(report["revision"], Value::Null);
    assert_eq!(
        report["counts"],
        json!({"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0, "unknown": 0})
    );
    assert_eq!(report["coverage"]["checked"], Value::Null);
    assert_eq!(report["coverage"]["skipped"], 1);
    assert_eq!(
        report["warnings"],
        json!(["SKIPPED_INPUT", "REVISION_UNKNOWN"])
    );
    assert_eq!(report["policy"], "not_evaluated");
    assert_eq!(report["freshness"], "stale");
    let history = text(&desk.run(&["history"]).stdout);
    assert!(history.contains(report["run_id"].as_str().unwrap()));
    let id = report["findings"][0]["id"].as_str().unwrap();
    let detail = text(&desk.run(&["finding", "--id", id]).stdout);
    assert!(detail.contains("src/orders.js:42"));
    assert!(detail.contains("https://example.com/rules/sql-injection"));
}

#[test]
fn a_secret_in_a_report_reaches_no_output_and_no_file() {
    let desk = Desk::new();
    let hostile = fixture("hostile.sarif");
    let mut outputs = vec![desk.run(&[
        "import",
        "--format",
        "sarif",
        "--input",
        &hostile,
        "--category",
        "secrets",
    ])];
    outputs.push(desk.run(&["report"]));
    outputs.push(desk.run(&["findings", "--format", "json"]));
    outputs.push(desk.run(&["export"]));
    let bad = desk.write("bad.json", &json!({"version": SECRET, "runs": SECRET}));
    outputs.push(desk.run(&["import", "--format", "sarif", "--input", &bad]));
    for output in &outputs {
        assert!(!text(&output.stdout).contains("FAKE-SECRET"));
        assert!(!text(&output.stderr).contains("FAKE-SECRET"));
    }
    assert_eq!(outputs[4].status.code(), Some(2));
    for entry in fs::read_dir(desk.path("data")).unwrap() {
        let bytes = fs::read(entry.unwrap().path()).unwrap();
        assert!(!bytes.windows(11).any(|window| window == b"FAKE-SECRET"));
    }
    assert!(!Path::new("FORKTAIL_MARKER").exists());
}

#[test]
fn bad_input_exits_with_two_and_changes_nothing() {
    let desk = Desk::new();
    let path = desk.path("cut.sarif");
    fs::write(&path, "{\"version\": \"2.1.0\", \"runs\": [").unwrap();
    let output = desk.run(&[
        "import",
        "--format",
        "sarif",
        "--input",
        path.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(text(&output.stderr).contains("cut.sarif"));
    assert_eq!(
        desk.json(&["history", "--format", "json"])["runs"],
        json!([])
    );
    for words in [
        &["report", "--latest"][..],
        &["import", "--format", "xml", "--input", "x"],
        &["report", "--unknown"],
        &["finding"],
        &["findings", "--severity", "awful"],
        &["gate", "--snapshot", "snap-1", "--revision", "main"],
    ] {
        assert_eq!(desk.run(words).status.code(), Some(2), "{words:?}");
    }
    let missing = desk.path("absent.sarif");
    let output = desk.run(&[
        "import",
        "--format",
        "sarif",
        "--input",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn keeps_its_data_out_of_the_project() {
    let desk = Desk::new();
    let output = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"))
        .args(["history", "--project"])
        .arg(desk.path("app"))
        .arg("--data-dir")
        .arg(desk.path("app/data"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!desk.path("app/data").exists());
}

#[test]
fn a_clean_report_names_its_scope_and_never_claims_safety() {
    let desk = Desk::new();
    desk.import(&sarif("2026-01-01T00:00:00Z", &[]), &["--scope", "web"]);
    let report = text(&desk.run(&["report"]).stdout);
    assert!(report.contains("No findings reported for scope web"));
    assert!(!report.to_lowercase().contains("secure"));
}

#[test]
fn the_gate_replays_a_branch_through_its_life() {
    let desk = Desk::new();
    let (first, second) = ("a".repeat(40), "b".repeat(40));
    let rules = |revision: &str, name: &str| {
        ["--revision", revision, "--ruleset", name].map(str::to_string)
    };
    let import = |report: Value, revision: &str, name: &str| {
        let extra = rules(revision, name);
        let extra: Vec<_> = extra.iter().map(String::as_str).collect();
        desk.import(&report, &extra)
    };
    import(
        sarif("2026-01-01T00:00:00Z", &[("OLD", "9.5")]),
        &first,
        "r1",
    );
    let base = desk.snapshot();
    desk.run(&["baseline", "--snapshot", &base]);
    let at = |time: &'static str| ["--at", time];

    assert_eq!(
        desk.gate(&base, &first, &at("2026-01-01T01:00:00Z")),
        (Some(0), vec![])
    );
    assert_eq!(
        desk.gate(&base, &second, &at("2026-01-01T01:00:00Z")),
        (Some(4), vec!["WRONG_REVISION".into()])
    );
    assert_eq!(
        desk.gate(&base, &first, &at("2026-01-03T01:00:00Z")),
        (Some(4), vec!["STALE".into()])
    );

    import(
        sarif("2026-01-02T00:00:00Z", &[("OLD", "9.5"), ("NEW", "9.1")]),
        &second,
        "r1",
    );
    let head = desk.snapshot();
    let now = at("2026-01-02T01:00:00Z");
    assert_eq!(
        desk.gate(&head, &second, &now),
        (Some(3), vec!["NEW_CRITICAL".into()])
    );
    let once = desk.run(&[
        "gate",
        "--snapshot",
        &head,
        "--revision",
        &second,
        "--at",
        now[1],
        "--format",
        "json",
    ]);
    let twice = desk.run(&[
        "gate",
        "--snapshot",
        &head,
        "--revision",
        &second,
        "--at",
        now[1],
        "--format",
        "json",
    ]);
    assert_eq!(once.stdout, twice.stdout);

    import(sarif("2026-01-02T02:00:00Z", &[]), &second, "r2");
    let changed = desk.snapshot();
    assert_eq!(
        desk.gate(&changed, &second, &at("2026-01-02T03:00:00Z")),
        (
            Some(4),
            vec!["REPORTS_DISAGREE".into(), "RULESET_CHANGED".into()]
        )
    );
    let diff = desk.json(&[
        "diff", "--base", &base, "--head", &changed, "--format", "json",
    ]);
    assert_eq!(diff["findings"][0]["change"], "unverified");
}

#[test]
fn a_decision_needs_a_reason_and_leaves_evidence_alone() {
    let desk = Desk::new();
    desk.import(&sarif("2026-01-01T00:00:00Z", &[("A", "9.5")]), &[]);
    let before = desk.run(&["export"]).stdout;
    let found = desk.json(&["findings", "--format", "json"]);
    let id = found["findings"][0]["finding"]["id"].as_str().unwrap();
    let decide = |extra: &[&str]| {
        let words = ["decide", "--finding", id, "--disposition", "accepted-risk"];
        desk.run(&[&words[..], extra].concat()).status.code()
    };
    assert_eq!(decide(&[]), Some(2));
    assert_eq!(decide(&["--reason", "waiting for the vendor"]), Some(2));
    assert_eq!(
        decide(&["--reason", "waiting", "--expires", "2099-01-01T00:00:00Z"]),
        Some(0)
    );
    let count =
        |name| desk.json(&["findings", "--disposition", name, "--format", "json"])["total"].clone();
    assert_eq!(
        (count("accepted-risk"), count("open")),
        (json!(1), json!(0))
    );
    assert_eq!(desk.run(&["export"]).stdout, before);
}

#[test]
fn a_fix_is_verified_by_a_later_check_and_not_by_a_claim() {
    let desk = Desk::new();
    desk.import(
        &sarif("2026-01-01T00:00:00Z", &[("A", "9.5")]),
        &["--ruleset", "r1"],
    );
    let found = desk.json(&["findings", "--format", "json"]);
    let id = found["findings"][0]["finding"]["id"].as_str().unwrap();
    let words = [
        "decide",
        "--finding",
        id,
        "--disposition",
        "verified-fixed",
        "--reason",
        "Updated",
    ];
    let refused = desk.run(&words);
    assert_eq!(refused.status.code(), Some(2));
    let text = String::from_utf8(refused.stderr).unwrap();
    assert!(text.contains("still lists this finding"), "{text}");
    let status = |extra: &[&str]| {
        let words = [&["finding", "--id", id, "--format", "json"], extra].concat();
        desk.json(&words)["finding"]["disposition"].clone()
    };
    assert_eq!(status(&[]), "open");
    desk.import(&sarif("2026-01-02T00:00:00Z", &[]), &["--ruleset", "r1"]);
    assert_eq!(desk.run(&words).status.code(), Some(0));
    assert_eq!(status(&[]), "verified_fixed");
    let text = String::from_utf8(desk.run(&["finding", "--id", id]).stdout).unwrap();
    assert!(text.contains(", confirmed by run-"), "{text}");
    desk.import(
        &sarif("2026-01-03T00:00:00Z", &[("A", "9.5")]),
        &["--ruleset", "r1"],
    );
    assert_eq!(status(&[]), "open");
}

#[test]
fn shared_advisories_count_projects_once() {
    let desk = Desk::new();
    let bom = |name: &str, severity: &str| {
        json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"timestamp": "2026-01-01T00:00:00Z", "tools": {"components": [{"type": "application", "name": "acme-sbom"}]}},
            "components": [{"type": "library", "name": name, "version": "1", "bom-ref": "x", "purl": format!("pkg:{name}@1")}],
            "vulnerabilities": [{"id": "CVE-1", "ratings": [{"severity": severity}], "affects": [{"ref": "x"}]}]})
    };
    let import = |project: &str, scope: &str, report: &Value| {
        let path = desk.write("bom.json", report);
        let words = [
            "import",
            "--format",
            "cyclonedx",
            "--input",
            &path,
            "--scope",
            scope,
        ];
        let output = desk.run_in(project, &words);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    };
    import("app", "web", &bom("npm/left", "high"));
    import("app", "api", &bom("npm/left", "high"));
    import("other", "web", &bom("npm/left", "medium"));
    import("app", "worker", &bom("cargo/left", "high"));
    import("other", "jobs", &bom("pypi/left", "high"));
    let impact = desk.json(&["impact", "--format", "json"]);
    let groups = impact["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 3);
    assert_eq!(groups[0]["component"], "pkg:npm/left");
    assert_eq!(
        (&groups[0]["projects"], &groups[0]["modules"]),
        (&json!(2), &json!(3))
    );
    assert_eq!(groups[0]["severity_conflict"], true);
}

#[test]
fn deleting_needs_a_confirmation() {
    let desk = Desk::new();
    desk.import(&sarif("2026-01-01T00:00:00Z", &[("A", "9.5")]), &[]);
    let runs = || {
        desk.json(&["history", "--format", "json"])["runs"]
            .as_array()
            .unwrap()
            .len()
    };
    let preview = desk.json(&["forget", "--format", "json"]);
    assert_eq!(
        (preview["deleted"].as_bool(), &preview["affected"]["runs"]),
        (Some(false), &json!(1))
    );
    assert_eq!(runs(), 1);
    desk.run(&["prune", "--yes"]);
    assert_eq!(runs(), 1);
    desk.run(&["forget", "--yes"]);
    assert_eq!(runs(), 0);
}

#[test]
fn a_critical_finding_in_any_run_of_a_file_reaches_the_gate() {
    let desk = Desk::new();
    let revision = "a".repeat(40);
    let mut report = sarif("2026-01-01T00:00:00Z", &[]);
    let second = sarif("2026-01-01T00:00:00Z", &[("A", "9.9")])["runs"][0].clone();
    report["runs"].as_array_mut().unwrap().push(second);
    desk.import(&report, &["--revision", &revision]);
    let found = desk.json(&["findings", "--format", "json"]);
    assert_eq!(found["total"], 1);
    let at = ["--at", "2026-01-01T01:00:00Z"];
    assert_eq!(
        desk.gate(&desk.snapshot(), &revision, &at),
        (Some(3), vec!["NEW_CRITICAL".into()])
    );
    let snapshot = desk.snapshot();
    let words = ["gate", "--snapshot", &snapshot, "--revision", &revision];
    let words = [&words[..], &at].concat();
    assert!(text(&desk.run(&words).stdout).contains("scope project #2 ("));
    let other = "b".repeat(40);
    let words = ["gate", "--snapshot", &snapshot, "--revision", &other];
    let words = [&words[..], &["--policy", "quality"]].concat();
    assert!(text(&desk.run(&words).stdout).contains("  no evidence\n"));
}

#[test]
fn a_second_file_for_the_same_revision_is_flagged() {
    let desk = Desk::new();
    let revision = "a".repeat(40);
    let extra = ["--revision", revision.as_str()];
    desk.import(&sarif("2026-01-01T00:00:00Z", &[("A", "9.9")]), &extra);
    let clean = desk.import(&sarif("2026-01-01T00:00:01Z", &[]), &extra);
    assert_eq!(clean["disagrees_with"].as_array().unwrap().len(), 1);
    let at = ["--at", "2026-01-01T01:00:00Z"];
    assert_eq!(
        desk.gate(&desk.snapshot(), &revision, &at),
        (Some(4), vec!["REPORTS_DISAGREE".into()])
    );
}
