use std::{collections::BTreeMap, fs, path::Path, process::Command};

use doctor_core::identity::sha256_hex;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn cases() -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/producers/cases.json");
    let known: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    known["cases"].as_array().unwrap().clone()
}

fn named(name: &str) -> Value {
    let mut cases = cases().into_iter();
    cases.find(|case| case["name"] == name).unwrap()
}

struct Desk {
    app: tempfile::TempDir,
    data: tempfile::TempDir,
}

impl Desk {
    fn run(&self, words: &[&str]) -> (Option<i32>, Value) {
        let output = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"))
            .current_dir(self.app.path())
            .env_clear()
            .args(words)
            .arg("--data-dir")
            .arg(self.data.path())
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8(text).unwrap();
        let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (output.status.code(), value)
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.app.path().join(name), text).unwrap();
    }

    fn assess(&self, case: &Value) {
        let advisories = case["advisories"].to_string();
        let published = Timestamp::now() - SignedDuration::from_hours(2);
        let digest = sha256_hex(advisories.as_bytes());
        self.write("yarn.lock", case["lockfile"].as_str().unwrap());
        self.write("package.json", &case["manifest"].to_string());
        self.write("set.json", &advisories);
        let info = json!({"schema_version": 1, "source": "local", "format": "osv-json",
            "ecosystem": "npm", "sha256": digest, "complete": true, "published_at": published});
        self.write("info.json", &info.to_string());
        let words = [
            "assess",
            "--save",
            "--lockfile",
            "yarn.lock",
            "--advisories",
            "set.json",
            "--info",
            "info.json",
            "--scope",
            "web",
            "--revision",
            SHA,
            "--format",
            "json",
        ];
        let (code, saved) = self.run(&words);
        assert!(matches!(code, Some(0 | 3 | 4)), "{saved}");
        let revision = match case["osv_data"].as_str() {
            Some("same") => digest,
            _ => "0".repeat(64),
        };
        let data = json!({"source": "local", "revision": format!("sha256:{revision}"),
            "published_at": published, "acquired_at": Timestamp::now()});
        self.write("data.json", &data.to_string());
        self.write("osv.json", &case["osv_report"].to_string());
        self.write("run.json", &case["osv_run"].to_string());
    }

    fn import(&self, more: &[&str]) -> (Option<i32>, Value) {
        let words = [
            "import",
            "--format",
            "osv-scanner",
            "--input",
            "osv.json",
            "--data-info",
            "data.json",
            "--scope",
            "web",
            "--revision",
            SHA,
            "--output",
            "json",
        ];
        self.run(&[&words[..], more].concat())
    }
}

fn desk(case: &Value) -> Desk {
    let desk = Desk {
        app: tempfile::tempdir().unwrap(),
        data: tempfile::tempdir().unwrap(),
    };
    desk.assess(case);
    desk
}

const STATED: [&str; 3] = ["--run-info", "run.json", "--confirm-complete"];

fn label(package: &Value) -> String {
    let word = |name: &str| package[name].as_str().unwrap_or("unknown").to_owned();
    let copy = match package["source"].as_str() {
        Some("file") => " (file)",
        _ => "",
    };
    format!("{} {}{copy}", word("name"), word("version"))
}

fn by_label(packages: &Value, pick: impl Fn(&Value) -> Option<Value>) -> BTreeMap<String, Value> {
    let packages = packages.as_array().unwrap().iter();
    packages
        .filter_map(|package| Some((label(package), pick(package)?)))
        .collect()
}

#[test]
fn every_named_disagreement_has_its_expected_state_and_reason() {
    for case in cases() {
        let name = case["name"].as_str().unwrap();
        let expected = &case["expected"];
        let desk = desk(&case);
        let (code, imported) = desk.import(&STATED);
        assert_eq!(code, Some(0), "{name}: {imported}");
        let run = &imported["runs"][0];
        assert_eq!(run["status"], expected["osv_status"], "{name}: {run}");
        assert_eq!(run["tool_run"]["exit_code"], case["osv_run"]["exit_code"]);
        let (code, found) = desk.run(&["crosscheck", "--scope", "web", "--format", "json"]);
        assert_eq!(json!(code), expected["exit_code"], "{name}: {found}");
        let check = &found["crosschecks"][0];
        assert_eq!(check["agreement"], expected["agreement"], "{name}");
        assert_eq!(check["is_comparable"], !expected["agreement"].is_null());
        assert_eq!(
            check["identities"]["out_of_scope"], expected["out_of_scope"],
            "{name}"
        );
        let packages = &check["packages"];
        let states = by_label(packages, |p| {
            (!p["doctor"].is_null()).then(|| p["doctor"].clone())
        });
        assert_eq!(json!(states), expected["doctor"], "{name}");
        let others = by_label(packages, |p| Some(p["other"].clone()));
        assert_eq!(json!(others), expected["other"], "{name}");
        let reasons = by_label(packages, |package| {
            let kinds: Vec<_> = package["differences"]
                .as_array()?
                .iter()
                .map(|difference| difference["kind"].clone())
                .collect();
            (!kinds.is_empty()).then(|| json!(kinds))
        });
        assert_eq!(
            json!(reasons),
            expected["differences"],
            "{name}: {packages}"
        );
        let (_, text) = desk.run(&["crosscheck"]);
        assert!(
            text.as_str()
                .unwrap()
                .contains("Neither tool is taken as right")
        );
    }
}

#[test]
fn a_report_without_a_run_description_is_never_a_checked_negative() {
    let desk = desk(&named("zero-match"));
    let (code, imported) = desk.import(&[]);
    assert_eq!(code, Some(0), "{imported}");
    let run = &imported["runs"][0];
    assert_eq!(run["status"], "partial", "{run}");
    assert_eq!(run["coverage"]["checked"], Value::Null);
    assert_eq!(desk.run(&["crosscheck", "--format", "json"]).0, Some(4));
}

#[test]
fn a_run_that_ended_early_keeps_its_exit_code_even_without_a_report() {
    let desk = desk(&named("missing-git-cache"));
    desk.write("osv.json", "");
    let (_, failed) = desk.import(&STATED);
    assert_eq!(failed["runs"][0]["status"], "partial", "{failed}");
    assert_eq!(failed["runs"][0]["tool_run"]["outcome"], "ended_with_error");
    desk.write("run.json", r#"{"schema_version": 1, "exit_code": 0}"#);
    assert_eq!(desk.import(&STATED).0, Some(2));
}

#[test]
fn a_description_of_another_run_is_refused() {
    let desk = desk(&named("affected"));
    for (info, words) in [
        (r#"{"schema_version": 1, "exit_code": 0}"#, "found nothing"),
        (r#"{"schema_version": 1, "stderr": "x"}"#, "run description"),
    ] {
        desk.write("run.json", info);
        let (code, refused) = desk.import(&STATED);
        assert_eq!(code, Some(2), "{refused}");
        assert!(refused.to_string().contains(words), "{refused}");
    }
}

#[test]
fn each_lockfile_of_one_report_gets_its_own_scope_and_no_private_path() {
    let case = named("affected");
    let desk = desk(&case);
    let mut report = case["osv_report"].clone();
    let root = desk.app.path().canonicalize().unwrap();
    let mut second = report["results"][0].clone();
    report["results"][0]["source"]["path"] = json!(root.join("yarn.lock"));
    second["source"]["path"] = json!("/Users/someone/private-client/yarn.lock");
    report["results"].as_array_mut().unwrap().push(second);
    desk.write("osv.json", &report.to_string());
    let (code, imported) = desk.import(&STATED);
    assert_eq!(code, Some(0), "{imported}");
    let runs = imported["runs"].as_array().unwrap().iter();
    let scopes: Vec<_> = runs
        .map(|run| run["scope"]["text"].as_str().unwrap())
        .collect();
    assert_eq!(scopes, ["web (yarn.lock)", "web (unknown file)"]);
    let run = imported["runs"][1]["run_id"].as_str().unwrap();
    let (_, whole) = desk.run(&["export", "--run", run]);
    assert!(!whole.to_string().contains("private-client"), "{whole}");
}
