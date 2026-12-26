use std::{
    env, fs,
    panic::catch_unwind,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::{Value, json};

const ANY: &str = "<any>";

struct Desk(tempfile::TempDir);

impl Desk {
    fn new() -> Self {
        let desk = Self(tempfile::tempdir().unwrap());
        fs::create_dir(desk.0.path().join("app")).unwrap();
        desk
    }

    fn run_with(&self, data: &str, words: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"));
        for name in ["GITHUB_ACTIONS", "GITHUB_SHA", "GITLAB_CI", "CI_COMMIT_SHA"] {
            command.env_remove(name);
        }
        command
            .args(words)
            .arg("--data-dir")
            .arg(self.0.path().join(data))
            .arg("--project")
            .arg(self.0.path().join("app"))
            .output()
            .unwrap()
    }

    fn run(&self, words: &[&str]) -> Output {
        self.run_with("data", words)
    }

    fn json(&self, words: &[&str]) -> Value {
        let output = self.run(words);
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{words:?}: {}", String::from_utf8_lossy(&output.stderr)))
    }

    fn import(&self, tool: &str, findings: &[(&str, &str)]) -> Value {
        let path = self.0.path().join("report.sarif");
        fs::write(&path, sarif(tool, findings).to_string()).unwrap();
        self.json(&[
            "import",
            "--format",
            "sarif",
            "--input",
            path.to_str().unwrap(),
            "--revision",
            &revision(),
            "--ruleset",
            "r1",
            "--output",
            "json",
        ])
    }

    fn snapshot(&self) -> String {
        let value = self.json(&["snapshot", "--format", "json"]);
        value["snapshot"]["id"].as_str().unwrap().to_string()
    }

    fn gate(&self) -> Output {
        let snapshot = self.snapshot();
        let revision = revision();
        self.run(&[
            "gate",
            "--snapshot",
            &snapshot,
            "--revision",
            &revision,
            "--format",
            "json",
        ])
    }
}

fn revision() -> String {
    "a".repeat(40)
}

fn sarif(tool: &str, findings: &[(&str, &str)]) -> Value {
    let results: Vec<_> = findings
        .iter()
        .map(|(rule, score)| {
            json!({"ruleId": rule, "properties": {"security-severity": score},
                "partialFingerprints": {"primary": rule},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.ts"},
                    "region": {"startLine": 3}}}]})
        })
        .collect();
    json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "version": "1.0.0"}},
        "results": results, "invocations": [{"executionSuccessful": true,
            "endTimeUtc": jiff::Timestamp::now().to_string()}]}]})
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn scenes() -> Vec<(&'static str, Value)> {
    let parsed = |output: Output| serde_json::from_slice::<Value>(&output.stdout).unwrap();
    let sample = Desk::new();
    let import = sample.json(&[
        "import",
        "--format",
        "sarif",
        "--input",
        fixture("sample.sarif").to_str().unwrap(),
        "--output",
        "json",
    ]);
    let findings = sample.json(&["findings", "--format", "json"]);

    let clean = Desk::new();
    clean.import("Semgrep", &[]);
    let pass = parsed(clean.gate());
    let passport = clean.json(&[
        "passport",
        "--release",
        "v1",
        "--environment",
        "production",
        "--evaluation",
        pass["evaluation"].as_str().unwrap(),
        "--format",
        "json",
    ]);

    let critical = Desk::new();
    critical.import("Semgrep", &[("kept", "5.0"), ("gone", "8.0")]);
    let base = critical.snapshot();
    critical.import("Semgrep", &[("kept", "5.0"), ("added", "9.8")]);
    let head = critical.snapshot();
    let block = parsed(critical.gate());
    let diff = critical.json(&["diff", "--base", &base, "--head", &head, "--format", "json"]);

    let scoped = Desk::new();
    let words = "scope set --unit source-security=project --unit source-security=api";
    let words = format!("{words} --exclude container=image --reason Unused --format json");
    let scope = scoped.json(&words.split(' ').collect::<Vec<_>>());
    scoped.import("Semgrep", &[]);
    let gate_scope = parsed(scoped.gate());

    let quality = Desk::new();
    quality.import("ESLint", &[]);
    let inconclusive = parsed(quality.gate());
    let error = quality.json(&["report", "--run", "run-none", "--format", "json"]);
    vec![
        ("import", import),
        ("findings", findings),
        ("gate-pass", pass),
        ("scope", scope),
        ("gate-scope", gate_scope),
        ("gate-block", block),
        ("gate-inconclusive", inconclusive),
        ("diff", diff),
        ("passport", passport),
        ("error", error),
    ]
}

fn keep_what_repeats(first: &Value, second: &Value) -> Value {
    match (first, second) {
        (Value::Object(first), Value::Object(second)) => first
            .iter()
            .map(|(name, value)| (name.clone(), keep_what_repeats(value, &second[name])))
            .collect(),
        (Value::Array(first), Value::Array(second)) if first.len() == second.len() => first
            .iter()
            .zip(second)
            .map(|(first, second)| keep_what_repeats(first, second))
            .collect(),
        (first, second) if first == second => first.clone(),
        _ => ANY.into(),
    }
}

fn assert_contains(expected: &Value, actual: &Value, path: &str) {
    match (expected, actual) {
        (Value::String(expected), actual) if expected == ANY => {
            assert!(!actual.is_null(), "{path} is empty");
        }
        (Value::Object(expected), Value::Object(actual)) => {
            for (name, value) in expected {
                let place = format!("{path}.{name}");
                let found = actual.get(name);
                assert_contains(
                    value,
                    found.unwrap_or_else(|| panic!("{place} is gone")),
                    &place,
                );
            }
        }
        (Value::Array(expected), Value::Array(actual)) => {
            assert_eq!(expected.len(), actual.len(), "{path}");
            for (index, (expected, actual)) in expected.iter().zip(actual).enumerate() {
                assert_contains(expected, actual, &format!("{path}[{index}]"));
            }
        }
        _ => assert_eq!(expected, actual, "{path}"),
    }
}

#[test]
fn json_v1_only_grows() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/contracts");
    let is_writing = env::var_os("WRITE_CONTRACTS").is_some();
    let again = if is_writing { scenes() } else { Vec::new() };
    for (index, (name, actual)) in scenes().into_iter().enumerate() {
        let path = folder.join(format!("{name}.json"));
        if is_writing {
            let kept = keep_what_repeats(&actual, &again[index].1);
            fs::write(&path, format!("{kept:#}\n")).unwrap();
        }
        let expected: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_contains(&expected, &actual, name);
    }
}

#[test]
fn the_contract_check_notices_a_removed_or_changed_field() {
    let expected = json!({"id": ANY, "runs": [{"status": "partial"}]});
    let grown = json!({"id": "run-1", "extra": 1, "runs": [{"status": "partial", "extra": 1}]});
    assert_contains(&expected, &grown, "");
    for changed in [
        json!({"runs": [{"status": "partial"}]}),
        json!({"id": null, "runs": [{"status": "partial"}]}),
        json!({"id": "run-1", "runs": [{}]}),
        json!({"id": "run-1", "runs": [{"status": "complete"}]}),
        json!({"id": "run-1", "runs": []}),
    ] {
        assert!(catch_unwind(|| assert_contains(&expected, &changed, "")).is_err());
    }
}

#[test]
fn gate_exit_codes_are_fixed() {
    let verdict = |tool: &str, findings: &[(&str, &str)]| {
        let desk = Desk::new();
        desk.import(tool, findings);
        desk.gate().status.code()
    };
    assert_eq!(verdict("Semgrep", &[]), Some(0));
    assert_eq!(verdict("Semgrep", &[("A", "9.8")]), Some(3));
    assert_eq!(verdict("ESLint", &[]), Some(4));
    let desk = Desk::new();
    let missing = ["import", "--format", "sarif", "--input", "absent.sarif"];
    assert_eq!(desk.run(&missing).status.code(), Some(1));
    let empty = desk.0.path().join("empty.sarif");
    fs::write(&empty, "{}").unwrap();
    let words = ["import", "--format", "sarif", "--input"];
    let words = [&words[..], &[empty.to_str().unwrap()]].concat();
    assert_eq!(desk.run(&words).status.code(), Some(2));
    fs::write(desk.0.path().join("blocked"), "x").unwrap();
    assert_eq!(
        desk.run_with("blocked", &["history"]).status.code(),
        Some(1)
    );
}
