use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

use aws_lc_rs::{
    digest::{SHA256, digest},
    signature::{Ed25519KeyPair, KeyPair},
};
use base64::{Engine, prelude::BASE64_STANDARD};
use serde_json::{Value, json};

const REPOSITORY: &str = "acme/shop";
const PAST: &str = "2026-01-02T00:00:00Z";

struct Desk {
    dir: tempfile::TempDir,
    key: Ed25519KeyPair,
}

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn commit(letter: &str) -> String {
    letter.repeat(40)
}

fn now() -> String {
    jiff::Timestamp::now().to_string()
}

fn sarif(tool: &str, findings: &[(&str, &str)]) -> Value {
    let results: Vec<_> = findings
        .iter()
        .map(|(rule, score)| json!({"ruleId": rule, "properties": {"security-severity": score}}))
        .collect();
    json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool}}, "results": results,
        "invocations": [{"executionSuccessful": true, "endTimeUtc": now()}]}]})
}

fn codes(report: &Value) -> Vec<&str> {
    ["violations", "gaps"]
        .iter()
        .flat_map(|list| report[list].as_array().unwrap())
        .map(|reason| reason["code"].as_str().unwrap())
        .collect()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

impl Desk {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["web", "api"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        Self { dir, key: key(7) }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, project: &str, words: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"));
        command
            .args(words)
            .arg("--project")
            .arg(self.path(project))
            .arg("--data-dir")
            .arg(self.path("data"));
        for name in ["GITHUB_ACTIONS", "GITHUB_SHA", "GITLAB_CI", "CI_COMMIT_SHA"] {
            command.env_remove(name);
        }
        command
    }

    fn run(&self, project: &str, words: &[&str]) -> Output {
        self.command(project, words).output().unwrap()
    }

    fn ok(&self, project: &str, words: &[&str]) -> String {
        let output = self.run(project, words);
        assert!(
            output.status.success(),
            "{words:?}: {}",
            text(&output.stderr)
        );
        text(&output.stdout)
    }

    fn json(&self, project: &str, words: &[&str]) -> Value {
        serde_json::from_str(&self.ok(project, &[words, &["--format", "json"]].concat())).unwrap()
    }

    fn write(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.path(name);
        fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn import(&self, project: &str, report: &Value, extra: &[&str]) {
        let path = self.write("report.sarif", report.to_string().as_bytes());
        let words = ["import", "--format", "sarif", "--input", &path];
        self.ok(project, &[&words[..], extra].concat());
    }

    fn sign(&self, statement: &Value) -> [String; 2] {
        let bytes = statement.to_string();
        let signature = self.key.sign(bytes.as_bytes());
        [
            self.write("statement.json", bytes.as_bytes()),
            self.write("statement.sig", signature.as_ref()),
        ]
    }

    fn trust(&self, project: &str) -> String {
        let mut der = vec![0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];
        der.extend(self.key.public_key().as_ref());
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            BASE64_STANDARD.encode(der)
        );
        let path = self.write("key.pem", pem.as_bytes());
        let added = self.json(
            project,
            &[
                "trust",
                "add",
                "--name",
                "release CI",
                "--public-key",
                &path,
                "--repository",
                REPOSITORY,
                "--environment",
                "production",
                "--environment",
                "staging",
            ],
        );
        added["key"]["id"].as_str().unwrap().to_string()
    }

    fn report_statement(&self, report: &Value, revision: &str) -> Value {
        let hash = digest(&SHA256, report.to_string().as_bytes());
        let hash: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        json!({"schema_version": 1, "type": "report", "repository": REPOSITORY,
            "revision": revision, "reports": [{"sha256": hash, "ruleset": "r1"}]})
    }

    fn import_signed(&self, project: &str, report: &Value, statement: &Value) -> Output {
        let input = self.write("report.sarif", report.to_string().as_bytes());
        let [statement, signature] = self.sign(statement);
        self.run(
            project,
            &[
                "import",
                "--format",
                "sarif",
                "--input",
                &input,
                "--statement",
                &statement,
                "--signature",
                &signature,
            ],
        )
    }

    fn deploy_signed(&self, project: &str, environment: &str, revision: &str, at: &str) -> Output {
        let [statement, signature] = self.sign(&json!({"schema_version": 1, "type": "deployment",
            "repository": REPOSITORY, "environment": environment, "revision": revision,
            "status": "succeeded", "occurred_at": at}));
        self.run(
            project,
            &[
                "deployment",
                "--statement",
                &statement,
                "--signature",
                &signature,
            ],
        )
    }

    fn deploy_manually(&self, project: &str, revision: &str, status: &str, at: &str) {
        self.ok(
            project,
            &[
                "deployment",
                "--environment",
                "production",
                "--status",
                status,
                "--revision",
                revision,
                "--provider",
                "release CI",
                "--at",
                at,
            ],
        );
    }

    fn snapshot(&self, project: &str) -> String {
        let value = self.json(project, &["snapshot"]);
        value["snapshot"]["id"].as_str().unwrap().to_string()
    }

    fn gate(&self, revision: &str, extra: &[&str]) -> (Option<i32>, Value) {
        let snapshot = self.snapshot("web");
        let words = [
            "gate",
            "--snapshot",
            &snapshot,
            "--revision",
            revision,
            "--format",
            "json",
        ];
        let output = self.run("web", &[&words[..], extra].concat());
        let report = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{}", text(&output.stderr)));
        (output.status.code(), report)
    }

    fn enforce(&self, sha: &str) -> (Option<i32>, Value) {
        let snapshot = self.snapshot("web");
        let output = self
            .command(
                "web",
                &[
                    "gate",
                    "--snapshot",
                    &snapshot,
                    "--revision-from-ci",
                    "--enforce",
                    "--format",
                    "json",
                ],
            )
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_SHA", sha)
            .output()
            .unwrap();
        let report = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{}", text(&output.stderr)));
        (output.status.code(), report)
    }

    fn passport(&self, extra: &[&str]) -> Value {
        let words = ["passport", "--release", "v1", "--environment", "production"];
        self.json("web", &[&words[..], extra].concat())
    }

    fn evaluation(&self, project: &str, revision: &str, extra: &[&str]) -> String {
        let snapshot = self.snapshot(project);
        let words = [
            "gate",
            "--snapshot",
            &snapshot,
            "--revision",
            revision,
            "--format",
            "json",
        ];
        let output = self.run(project, &[&words[..], extra].concat());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        report["evaluation"].as_str().unwrap().to_string()
    }
}

#[test]
fn quality_unknown_and_empty_evidence_cannot_pass_the_security_policy() {
    for tool in ["ESLint", "HomeGrown"] {
        let desk = Desk::new();
        desk.import("web", &sarif(tool, &[]), &["--revision", &commit("a")]);
        let (code, report) = desk.gate(&commit("a"), &[]);
        assert_eq!(code, Some(4), "{tool}");
        assert_eq!(report["policy"]["name"], "security");
        let missing = report["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|gap| gap["code"] == "REQUIRED_CATEGORY_MISSING")
            .unwrap();
        assert_eq!(missing["detail"], "source_security");
        let snapshot = desk.snapshot("web");
        let words = ["gate", "--snapshot", &snapshot, "--revision", &commit("a")];
        let shown = text(&desk.run("web", &words).stdout);
        assert!(
            shown.contains("required category missing: source_security"),
            "{shown}"
        );
    }
}

#[test]
fn named_policies_say_what_they_cover() {
    let desk = Desk::new();
    desk.import("web", &sarif("ESLint", &[]), &["--revision", &commit("a")]);
    let (code, report) = desk.gate(&commit("a"), &["--policy", "quality"]);
    assert_eq!((code, codes(&report)), (Some(0), vec![]));
    assert_eq!(report["checks"][0]["category"], "code_quality");
    assert!(
        report["not_covered"]
            .as_array()
            .unwrap()
            .contains(&json!("source_security"))
    );
    assert_eq!(
        desk.gate(&commit("a"), &["--policy", "dependencies"]).0,
        Some(4)
    );
    desk.import(
        "web",
        &sarif("OSV-Scanner", &[]),
        &["--revision", &commit("a")],
    );
    assert_eq!(
        desk.gate(&commit("a"), &["--policy", "dependencies"]).0,
        Some(0)
    );
    desk.import("web", &sarif("Semgrep", &[]), &["--revision", &commit("a")]);
    let (code, report) = desk.gate(&commit("a"), &[]);
    assert_eq!((code, codes(&report)), (Some(0), vec![]));
    assert_eq!(report["checks"].as_array().unwrap().len(), 2);
    assert_eq!(
        report["not_covered"],
        json!(["secrets", "container", "infrastructure"])
    );
    let (code, _) = desk.gate(&commit("a"), &["--policy", "lenient"]);
    assert_eq!(code, Some(2));
}

#[test]
fn a_violation_blocks_even_when_another_category_is_missing() {
    let desk = Desk::new();
    desk.import(
        "web",
        &sarif("Semgrep", &[("A", "9.5")]),
        &["--revision", &commit("a")],
    );
    let (code, report) = desk.gate(&commit("a"), &["--require", "secrets"]);
    assert_eq!(code, Some(3));
    assert_eq!(
        codes(&report),
        ["NEW_CRITICAL", "REQUIRED_CATEGORY_MISSING"]
    );
}

#[test]
fn enforcement_needs_a_signed_report_and_a_revision_from_ci() {
    let desk = Desk::new();
    let report = sarif("Semgrep", &[]);
    desk.import("web", &report, &["--revision", &commit("a")]);
    let (code, local) = desk.gate(&commit("a"), &[]);
    assert_eq!(code, Some(0));
    assert_eq!(local["checks"][0]["provenance"], "user_stated");
    assert_eq!(local["expected_revision_source"], "user_stated");
    let (code, stated) = desk.gate(&commit("a"), &["--enforce"]);
    assert_eq!(code, Some(4));
    assert_eq!(
        codes(&stated),
        ["EVIDENCE_NOT_VERIFIED", "EXPECTED_REVISION_NOT_VERIFIED"]
    );
    assert_eq!(
        codes(&desk.enforce(&commit("a")).1),
        ["EVIDENCE_NOT_VERIFIED"]
    );

    let key = desk.trust("web");
    let statement = desk.report_statement(&report, &commit("a"));
    let output = desk.import_signed("web", &report, &statement);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let (code, verified) = desk.enforce(&commit("a"));
    assert_eq!((code, codes(&verified)), (Some(0), vec![]));
    assert_eq!(verified["checks"][0]["provenance"], "verified");
    assert_eq!(verified["expected_revision_source"], "ci_context");
    assert_eq!(codes(&desk.enforce(&commit("b")).1), ["WRONG_REVISION"]);
    let words = ["gate", "--snapshot", "s", "--revision-from-ci"];
    assert_eq!(desk.run("web", &words).status.code(), Some(2));

    desk.ok("web", &["trust", "remove", "--key", &key]);
    let (code, removed) = desk.enforce(&commit("a"));
    assert_eq!(
        (code, codes(&removed)),
        (Some(4), vec!["EVIDENCE_NOT_VERIFIED"])
    );
}

#[test]
fn a_statement_counts_only_for_its_key_repository_report_and_environment() {
    let mut desk = Desk::new();
    let report = sarif("Semgrep", &[]);
    let good = desk.report_statement(&report, &commit("a"));
    let reason = |output: &Output| {
        assert_eq!(output.status.code(), Some(2));
        text(&output.stderr)
    };
    assert!(reason(&desk.import_signed("web", &report, &good)).contains("trust"));
    desk.trust("web");
    let mut elsewhere = good.clone();
    elsewhere["repository"] = "acme/other".into();
    assert!(reason(&desk.import_signed("web", &report, &elsewhere)).contains("repository"));
    let changed = sarif("Semgrep", &[("A", "1")]);
    assert!(reason(&desk.import_signed("web", &changed, &good)).contains("not listed"));
    let mut extended = good.clone();
    extended["expires"] = "never".into();
    reason(&desk.import_signed("web", &report, &extended));
    reason(&desk.import_signed("api", &report, &good));
    reason(&desk.deploy_signed("web", "preview", &commit("a"), PAST));
    reason(&desk.deploy_signed("web", "production", &commit("a"), "2099-01-01T00:00:00Z"));
    let [statement, signature] = desk.sign(&good);
    let input = desk.write("report.sarif", report.to_string().as_bytes());
    let words = [
        "import",
        "--format",
        "sarif",
        "--input",
        &input,
        "--statement",
        &statement,
        "--signature",
        &signature,
        "--revision",
        &commit("b"),
    ];
    reason(&desk.run("web", &words));
    desk.key = key(8);
    assert!(reason(&desk.import_signed("web", &report, &good)).contains("signature"));
    assert_eq!(desk.json("web", &["history"])["runs"], json!([]));
}

#[test]
fn only_verified_evidence_makes_a_release_ready() {
    let desk = Desk::new();
    let (first, second) = (commit("a"), commit("b"));
    let report = sarif("Semgrep", &[]);
    desk.import("web", &report, &["--revision", &first]);
    desk.deploy_manually("web", &first, "succeeded", PAST);
    let evaluation = desk.evaluation("web", &first, &[]);
    let manual = desk.passport(&["--evaluation", &evaluation]);
    assert_eq!(manual["ready"], false);
    let web = &manual["projects"][0];
    assert_eq!(web["decision"]["verdict"], "pass");
    assert_eq!(web["deployment"], "deployed");
    assert_eq!(web["deployment_verified"], false);
    assert_eq!(web["deployment_provider"]["text"], "release CI");
    assert_eq!(
        web["blockers"],
        json!(["EVIDENCE_NOT_VERIFIED", "DEPLOYMENT_NOT_VERIFIED"])
    );

    desk.trust("web");
    let statement = desk.report_statement(&report, &first);
    assert!(
        desk.import_signed("web", &report, &statement)
            .status
            .success()
    );
    let evaluation = desk.evaluation("web", &first, &[]);
    let blockers = |evaluation: &str| {
        let passport = desk.passport(&["--evaluation", evaluation]);
        (
            passport["ready"].as_bool().unwrap(),
            passport["projects"][0]["blockers"].clone(),
        )
    };
    let unverified = (false, json!(["DEPLOYMENT_NOT_VERIFIED"]));
    assert_eq!(blockers(&evaluation), unverified);
    let deploy = |environment: &str, revision: &str, at: &str| {
        let output = desk.deploy_signed("web", environment, revision, at);
        assert!(output.status.success(), "{}", text(&output.stderr));
    };
    deploy("staging", &first, "2026-01-03T00:00:00Z");
    assert_eq!(blockers(&evaluation), unverified);
    deploy("production", &second, "2026-01-04T00:00:00Z");
    assert_eq!(
        blockers(&evaluation),
        (false, json!(["DEPLOYMENT_NOT_CONFIRMED"]))
    );
    deploy("production", &first, "2026-01-05T00:00:00Z");
    let ready = desk.passport(&["--evaluation", &evaluation]);
    assert_eq!(ready["ready"], true, "{ready:#}");
    assert_eq!(ready["projects"][0]["evaluation"], evaluation.as_str());

    let id = ready["id"].as_str().unwrap();
    let stored = desk.ok("web", &["passport", "--id", id]);
    desk.deploy_manually("web", &second, "rolled-back", "2026-01-06T00:00:00Z");
    assert_eq!(
        blockers(&evaluation),
        (false, json!(["DEPLOYMENT_NOT_CONFIRMED"]))
    );
    desk.evaluation("web", &first, &["--require", "secrets"]);
    assert_eq!(desk.json("web", &["passport", "--id", id]), ready);
    assert_eq!(desk.ok("web", &["passport", "--id", id]), stored);
}

#[test]
fn a_passport_keeps_the_policy_of_its_evaluation() {
    let desk = Desk::new();
    let revision = commit("a");
    desk.trust("web");
    let report = sarif("Semgrep", &[]);
    let statement = desk.report_statement(&report, &revision);
    assert!(
        desk.import_signed("web", &report, &statement)
            .status
            .success()
    );
    assert!(
        desk.deploy_signed("web", "production", &revision, PAST)
            .status
            .success()
    );
    let strict = desk.evaluation("web", &revision, &["--require", "secrets"]);
    let lenient = desk.evaluation("web", &revision, &["--max-age-hours", "2"]);
    let passport = desk.passport(&["--evaluation", &strict]);
    let decision = &passport["projects"][0]["decision"];
    assert_eq!(passport["ready"], false);
    assert_eq!(codes(decision), ["REQUIRED_CATEGORY_MISSING"]);
    assert_eq!(
        decision["policy"]["required_categories"],
        json!(["source_security", "secrets"])
    );
    let passport = desk.passport(&["--evaluation", &lenient]);
    assert_eq!(passport["ready"], true);
    assert_eq!(
        passport["projects"][0]["decision"]["policy"]["max_age_hours"],
        2
    );

    let include = format!("{}={revision}", desk.path("web").display());
    let passport = desk.passport(&["--include", &include]);
    assert_eq!(passport["ready"], false);
    assert_eq!(
        codes(&passport["projects"][0]["decision"]),
        ["POLICY_UNAVAILABLE"]
    );
    let named = desk.passport(&["--include", &include, "--policy", "security"]);
    assert_eq!(named["ready"], true);
    let words = [
        "passport",
        "--release",
        "v1",
        "--environment",
        "production",
        "--evaluation",
        "eval-0000000000000000",
    ];
    assert_eq!(desk.run("web", &words).status.code(), Some(2));

    let api = desk.path("api");
    desk.import("api", &sarif("ESLint", &[]), &["--revision", &revision]);
    let blocked = desk.evaluation("api", &revision, &[]);
    let words = ["--evaluation", &lenient, "--evaluation", &blocked];
    let release = desk.passport(&words);
    assert_eq!(release["ready"], false);
    let project = release["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"]["text"] == "api")
        .unwrap();
    assert_eq!(project["blockers"][0], "POLICY_INCONCLUSIVE");
    let id = release["id"].as_str().unwrap();
    let shown = desk.ok("web", &["passport", "--id", id]);
    assert!(shown.contains("## api") && shown.contains("source\\_security"));
    assert!(!shown.contains(api.to_str().unwrap()));
}

#[test]
fn json_mode_reports_errors_as_json() {
    let desk = Desk::new();
    let error = |words: &[&str], exit: i32| {
        let output = desk.run("web", words);
        assert_eq!(output.status.code(), Some(exit), "{words:?}");
        assert!(!output.stderr.is_empty());
        let value: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{words:?}: {}", text(&output.stdout)));
        assert_eq!(value["schema_version"], 1);
        assert!(!value["error"]["message"].as_str().unwrap().is_empty());
        value["error"]["code"].as_str().unwrap().to_string()
    };
    let missing = "run-0000000000000000";
    let json = ["--format", "json"];
    let report = |id| [&["report", "--run", id][..], &json].concat();
    assert_eq!(error(&report(missing), 2), "NOT_FOUND");
    assert_eq!(error(&report("no/such id"), 2), "INVALID_RECORD");
    assert_eq!(error(&["export", "--run", missing], 2), "NOT_FOUND");
    assert_eq!(
        error(&["report", "--format", "json", "--bogus"], 2),
        "INVALID_ARGUMENT"
    );
    assert_eq!(
        error(&["nonsense", "--format", "json"], 2),
        "UNKNOWN_COMMAND"
    );
    let name = if cfg!(windows) {
        "cut.sarif"
    } else {
        "cut\u{1b}[31m.sarif"
    };
    let cut = desk.write(name, b"{\"version\": \"FORKTAIL-FAKE-SECRET\",");
    let import = |path| {
        [
            "import", "--format", "sarif", "--input", path, "--output", "json",
        ]
    };
    assert_eq!(error(&import(&cut), 2), "MALFORMED_JSON");
    let shown = desk.run("web", &import(&cut));
    assert!(!text(&shown.stdout).contains("FAKE-SECRET"));
    assert!(!text(&shown.stdout).contains("u001b"));
    assert_eq!(error(&import("absent.sarif"), 1), "FILE_UNREADABLE");
    let plain = desk.run("web", &["report", "--run", missing]);
    assert!(plain.stdout.is_empty() && !plain.stderr.is_empty());
    fs::write(desk.path("data/doctor.db"), "broken ".repeat(1000)).unwrap();
    assert_eq!(error(&report(missing), 1), "STORAGE_FAILED");
}

#[test]
fn enforced_checks_count_only_verified_evidence() {
    let desk = Desk::new();
    let report = sarif("Semgrep", &[]);
    let web = "source-security=project";
    desk.ok("web", &["scope", "set", "--unit", web]);
    desk.import("web", &report, &["--revision", &commit("a")]);
    let usable = |report: &Value| {
        let missing = report["not_covered"].as_array().unwrap();
        let total = &report["assessment"]["totals"]["source_security"];
        (
            report["checks"][0]["usable"].as_bool().unwrap(),
            !missing.contains(&json!("source_security")),
            total["usable"] == total["expected"],
            report["assessment"]["coverage"] == "complete",
        )
    };
    let text_of = |extra: &[&str]| {
        let snapshot = desk.snapshot("web");
        let revision = commit("a");
        let words = ["gate", "--snapshot", &snapshot, "--revision", &revision];
        text(&desk.run("web", &[&words[..], extra].concat()).stdout)
    };
    let line = |shown: &str, start: &str| {
        let found = shown.lines().find(|line| line.starts_with(start));
        found.unwrap_or_else(|| panic!("{shown}")).to_string()
    };

    let (code, local) = desk.gate(&commit("a"), &[]);
    assert_eq!(code, Some(0));
    assert_eq!(usable(&local), (true, true, true, true));
    assert!(line(&text_of(&[]), "Covers").contains("Semgrep"));

    let (code, unsigned) = desk.enforce(&commit("a"));
    assert_eq!(code, Some(4));
    assert_eq!(usable(&unsigned), (false, false, false, false));
    let shown = text_of(&["--enforce"]);
    assert!(line(&shown, "Covers").contains("nothing"), "{shown}");
    assert!(
        line(&shown, "Does not cover").contains("source security"),
        "{shown}"
    );

    desk.trust("web");
    let mut statement = desk.report_statement(&report, &commit("a"));
    statement["reports"][0]["ruleset"] = "r1".into();
    let output = desk.import_signed("web", &report, &statement);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let (code, signed) = desk.enforce(&commit("a"));
    assert_eq!(code, Some(0));
    assert_eq!(usable(&signed), (true, true, true, true));

    let critical = sarif("Semgrep", &[("A", "9.8")]);
    desk.import("web", &critical, &["--revision", &commit("a")]);
    let (code, blocked) = desk.enforce(&commit("a"));
    assert_eq!(code, Some(3));
    assert!(!usable(&blocked).0);
}
