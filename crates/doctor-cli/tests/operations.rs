use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

use serde_json::{Value, json};

struct Desk {
    dir: tempfile::TempDir,
}

impl Desk {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["web", "api", "worker", "inbox"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, project: &str, words: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_forktail-doctor"))
            .args(words)
            .arg("--project")
            .arg(self.path(project))
            .arg("--data-dir")
            .arg(self.path("data"))
            .output()
            .unwrap()
    }

    fn ok(&self, project: &str, words: &[&str]) -> String {
        let output = self.run(project, words);
        assert!(
            output.status.success(),
            "{words:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, project: &str, words: &[&str]) -> Value {
        serde_json::from_str(&self.ok(project, &[words, &["--format", "json"]].concat())).unwrap()
    }

    fn import(&self, project: &str, commit: &str, scores: &[&str]) {
        let results: Vec<_> = scores
            .iter()
            .map(|score| json!({"ruleId": "R1", "properties": {"security-severity": score}}))
            .collect();
        let now = jiff::Timestamp::now();
        let report = json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep"}},
            "invocations": [{"executionSuccessful": true, "endTimeUtc": now.to_string()}],
            "results": results}]});
        let path = self.path("report.sarif");
        fs::write(&path, report.to_string()).unwrap();
        self.ok(
            project,
            &[
                "import",
                "--format",
                "sarif",
                "--input",
                path.to_str().unwrap(),
                "--revision",
                commit,
                "--ruleset",
                "r",
            ],
        );
    }

    fn finding(&self, project: &str) -> String {
        let found = self.json(project, &["findings"]);
        found["findings"][0]["finding"]["id"]
            .as_str()
            .unwrap()
            .to_string()
    }
}

const PAST: &str = "2026-01-02T00:00:00Z";

#[test]
fn a_release_with_mixed_evidence_is_withheld_and_stays_as_recorded() {
    let desk = Desk::new();
    let commits = ["a".repeat(40), "b".repeat(40), "c".repeat(40)];
    let projects = ["web", "api", "worker"];
    for (project, commit) in projects.iter().zip(&commits) {
        desk.import(project, commit, &["5"]);
    }
    let deploy = |project: &str, commit: &str, status: &str, at: &str| {
        desk.ok(
            project,
            &[
                "deployment",
                "--environment",
                "production",
                "--status",
                status,
                "--revision",
                commit,
                "--provider",
                "https://ci.internal.example/acme",
                "--link",
                "https://ci.example.com/job/1",
                "--at",
                at,
            ],
        );
    };
    deploy("web", &commits[0], "succeeded", PAST);
    let web = desk.finding("web");
    desk.ok(
        "web",
        &[
            "fix",
            "--finding",
            &web,
            "--stage",
            "merged",
            "--revision",
            &commits[0],
            "--at",
            PAST,
        ],
    );
    desk.ok(
        "web",
        &[
            "fix",
            "--finding",
            &web,
            "--stage",
            "verified-in-environment",
            "--environment",
            "production",
        ],
    );
    let api = desk.finding("api");
    desk.ok(
        "api",
        &[
            "fix",
            "--finding",
            &api,
            "--stage",
            "merged",
            "--revision",
            &commits[1],
        ],
    );

    let include: Vec<_> = projects
        .iter()
        .zip(&commits)
        .map(|(project, commit)| format!("{}={commit}", desk.path(project).display()))
        .collect();
    let worker = desk.finding("worker");
    let reason = "see /home/bob/notes and https://wiki.internal.example/x";
    let words = ["decide", "--finding", &worker, "--reason", reason];
    let words = [&words[..], &["--disposition", "false-positive"]].concat();
    desk.ok("worker", &words);
    let passport = |included: &[String]| {
        let mut words = vec!["passport", "--release", "v1", "--environment", "production"];
        words.extend(["--policy", "security"]);
        for item in included {
            words.extend(["--include", item]);
        }
        desk.json("web", &words)
    };
    let early = passport(&include[..1]);
    assert_eq!(early["projects"][0]["fixes"][0]["state"], "deployed");
    assert_eq!(early["projects"][0]["fixes"][0]["still_reported"], true);
    assert!(
        early["projects"][0]["blockers"]
            .as_array()
            .unwrap()
            .contains(&json!("FIX_NOT_VERIFIED"))
    );
    desk.import("web", &commits[0], &[]);
    let first = passport(&include);
    let find = |name: &str| {
        first["projects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"]["text"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(first["ready"], false);
    let unverified = json!(["EVIDENCE_NOT_VERIFIED", "DEPLOYMENT_NOT_VERIFIED"]);
    assert_eq!(find("web")["blockers"], unverified);
    assert_eq!(find("web")["fixes"][0]["state"], "verified_in_environment");
    assert_eq!(find("api")["fixes"][0]["state"], "merged");
    assert_eq!(find("api")["fixes"][0]["waiting_for_deployment"], true);
    assert_eq!(find("worker")["deployment"], "no_data");
    assert_eq!(
        find("worker")["exceptions"][0]["rationale"],
        "see [hidden] and [hidden]"
    );
    let shown = first.to_string();
    assert!(!shown.contains("ci.example.com") && !shown.contains("internal.example"));
    assert!(!shown.contains(desk.dir.path().to_str().unwrap()));

    deploy(
        "web",
        &"0".repeat(40),
        "rolled-back",
        "2026-01-03T00:00:00Z",
    );
    assert_eq!(
        passport(&include[..1])["projects"][0]["deployment"],
        "other_revision"
    );
    let id = first["id"].as_str().unwrap();
    assert_eq!(desk.json("web", &["passport", "--id", id]), first);
    let markdown = desk.ok("web", &["passport", "--id", id]);
    assert!(markdown.contains("Ready: no") && markdown.contains("not a certification"));
}

#[test]
fn a_watched_folder_reports_once_and_hides_details() {
    let desk = Desk::new();
    let inbox = desk.path("inbox");
    let report = json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep"}},
        "invocations": [{"executionSuccessful": true, "endTimeUtc": PAST}],
        "results": [{"ruleId": "R1", "properties": {"security-severity": "9.8"}}]}]});
    fs::write(inbox.join("a.sarif"), report.to_string()).unwrap();
    let added = desk.ok(
        "web",
        &[
            "monitor",
            "add-folder",
            "--folder",
            inbox.to_str().unwrap(),
            "--format",
            "sarif",
            "--output",
            "json",
        ],
    );
    let added: Value = serde_json::from_str(&added).unwrap();
    assert_eq!(added["source"]["schedule"]["enabled"], false);
    let source = added["source"]["id"].as_str().unwrap();
    assert_eq!(desk.json("web", &["monitor", "run"])["jobs"], json!([]));
    desk.ok(
        "web",
        &[
            "monitor",
            "schedule",
            "--source",
            source,
            "--every",
            "day",
            "--time",
            "00:00",
            "--time-zone",
            "Asia/Ho_Chi_Minh",
        ],
    );
    assert_eq!(desk.json("web", &["monitor", "run"])["new_notices"], 1);
    assert_eq!(
        desk.json("web", &["monitor", "run", "--source", source])["new_notices"],
        0
    );
    assert_eq!(
        desk.json("web", &["monitor", "inbox"])["notices"][0]["event"],
        "new_critical"
    );
    let status = desk.json("web", &["status"]);
    assert_eq!(
        (
            &status["projects"][0]["counts"]["critical"],
            &status["projects"][0]["stale"]
        ),
        (&json!(1), &json!(1))
    );
    desk.ok("web", &["monitor", "pause", "--source", source]);
    assert_eq!(
        desk.json("web", &["status"])["projects"][0]["next_refresh_at"],
        Value::Null
    );
    fs::remove_dir_all(&inbox).unwrap();
    assert_eq!(
        desk.json("web", &["monitor", "run", "--source", source])["jobs"][0]["state"],
        "queued"
    );
    assert_eq!(
        desk.json("web", &["history"])["runs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn network_use_is_shown_before_it_is_allowed() {
    let desk = Desk::new();
    let bom = json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [{"type": "library", "name": "acme-internal", "bom-ref": "x", "purl": "pkg:npm/acme-internal@1"}],
        "vulnerabilities": [{"id": "CVE-2020-0001", "affects": [{"ref": "x"}]}, {"id": "ACME-7", "affects": [{"ref": "x"}]}]});
    let path = desk.path("bom.json");
    fs::write(&path, bom.to_string()).unwrap();
    desk.ok(
        "web",
        &[
            "import",
            "--format",
            "cyclonedx",
            "--input",
            path.to_str().unwrap(),
        ],
    );
    let preview = desk.json("web", &["monitor", "add-advisories"]);
    assert_eq!(preview["current_ids"], json!(["CVE-2020-0001"]));
    assert_eq!(preview["enabled"], false);
    assert!(!preview.to_string().contains("acme-internal"));
    assert_eq!(desk.json("web", &["monitor", "list"])["sources"], json!([]));
}
