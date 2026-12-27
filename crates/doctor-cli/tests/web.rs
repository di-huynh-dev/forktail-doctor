#![cfg(feature = "web")]
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::PathBuf,
    process::{Child, Command, Stdio},
};

use doctor_core::{
    context::{ExposedServer, ProjectContext},
    model::Category,
    scan::{ScanCheck, ScanRecord, ScanState},
    store::Store,
};
use serde_json::{Value, json};

const MARKER: &str = "<img src=x onerror=alert(1)>";

struct Desk(tempfile::TempDir);

impl Desk {
    fn new() -> Self {
        let desk = Self(tempfile::tempdir().unwrap());
        fs::create_dir(desk.path("app")).unwrap();
        desk
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn command(&self, words: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"));
        command
            .args(words)
            .arg("--data-dir")
            .arg(self.path("data"))
            .arg("--project")
            .arg(self.path("app"))
            .env("PATH", "");
        command
    }

    fn run(&self, words: &[&str]) -> Value {
        let output = self.command(words).output().unwrap();
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)))
    }

    fn import(&self, rules: &[(&str, &str)], time: &str) {
        let results: Vec<_> = rules
            .iter()
            .map(|(rule, level)| {
                json!({"ruleId": rule, "level": level, "message": {"text": "Synthetic"},
                    "partialFingerprints": {"place": rule},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.js"}, "region": {"startLine": 3}}}]})
            })
            .collect();
        let driver = json!({"name": "Checker", "rules": [{"id": "one", "shortDescription": {"text": MARKER},
            "properties": {"security-severity": "9.5"}}, {"id": "two"}, {"id": "three"}]});
        let report = json!({"version": "2.1.0", "runs": [{"tool": {"driver": driver},
            "invocations": [{"executionSuccessful": true}], "results": results}]});
        let path = self.path("report.sarif");
        fs::write(&path, report.to_string()).unwrap();
        self.run(&[
            "import",
            "--format",
            "sarif",
            "--input",
            path.to_str().unwrap(),
            "--category",
            "source-security",
            "--ruleset",
            "v1",
            "--observed-at",
            time,
            "--output",
            "json",
        ]);
    }

    fn serve(&self) -> Server {
        let mut child = self
            .command(&["web"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let start = line.find("http://127.0.0.1:").expect(&line) + "http://".len();
        let (host, rest) = line[start..].trim().split_once('/').unwrap();
        let (token, place) = rest.split_once('/').unwrap();
        Server {
            child,
            host: host.into(),
            token: token.into(),
            place: place.into(),
        }
    }
}

struct Server {
    child: Child,
    host: String,
    token: String,
    place: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn send(&self, request: &str) -> (u16, String, String) {
        let mut stream = TcpStream::connect(&self.host).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, head.to_lowercase(), body.into())
    }

    fn get(&self, path: &str) -> (u16, String, String) {
        self.send(&format!(
            "GET /{}/{path} HTTP/1.1\r\nHost: {}\r\n\r\n",
            self.token, self.host
        ))
    }

    fn json(&self, path: &str) -> Value {
        let (status, head, body) = self.get(path);
        assert_eq!(status, 200, "{body}");
        assert!(head.contains("application/json"));
        serde_json::from_str(&body).unwrap()
    }

    fn report(&self) -> Value {
        let projects = self.json("api/projects");
        let id = projects["projects"][0]["id"].as_str().unwrap();
        assert!(self.place.contains(id), "{}", self.place);
        self.json(&format!("api/projects/{id}"))
    }
}

fn coverage<'a>(report: &'a Value, category: &str) -> Vec<&'a Value> {
    let rows = report["coverage"].as_array().unwrap().iter();
    rows.filter(|row| row["category"] == category).collect()
}

#[test]
fn only_a_holder_of_the_address_can_read_and_nothing_can_be_written() {
    let desk = Desk::new();
    desk.import(&[("one", "error")], "2026-01-01T00:00:00Z");
    let server = desk.serve();
    let (host, token) = (&server.host, &server.token);
    assert!(token.len() >= 32);
    let (status, head, page) = server.get("");
    assert_eq!(status, 200);
    for part in [
        "default-src 'none'",
        "frame-ancestors 'none'",
        "no-store",
        "nosniff",
        "no-referrer",
    ] {
        assert!(head.contains(part), "{part}: {head}");
    }
    assert!(!head.contains("access-control-allow-origin"));
    assert!(!page.contains("unsafe-inline") && !page.contains("https://"));
    for name in ["app.js", "style.css", "icon.svg"] {
        assert_eq!(server.get(name).0, 200, "{name}");
    }
    for (expected, line, host) in [
        (404, "GET / HTTP/1.1".to_string(), host.as_str()),
        (404, "GET /api/projects HTTP/1.1".into(), host),
        (
            404,
            format!("GET /{}/ HTTP/1.1", "0".repeat(token.len())),
            host,
        ),
        (403, format!("GET /{token}/ HTTP/1.1"), "evil.example"),
        (405, format!("POST /{token}/api/projects HTTP/1.1"), host),
        (404, format!("GET /{token}/../doctor.db HTTP/1.1"), host),
        (
            404,
            format!("GET /{token}/api/projects/prj-0 HTTP/1.1"),
            host,
        ),
        (400, "nonsense".into(), host),
    ] {
        let (status, _, body) = server.send(&format!("{line}\r\nHost: {host}\r\n\r\n"));
        assert_eq!(status, expected, "{line}");
        assert!(!body.contains(token.as_str()));
    }
    let _idle = TcpStream::connect(&server.host).unwrap();
    assert_eq!(server.get("").0, 200);
}

#[test]
fn the_page_shows_the_latest_results_with_their_history() {
    let desk = Desk::new();
    desk.import(
        &[("one", "error"), ("two", "warning")],
        "2026-01-01T00:00:00Z",
    );
    desk.import(&[("two", "warning")], "2026-01-02T00:00:00Z");
    desk.import(
        &[("one", "error"), ("two", "warning"), ("three", "note")],
        "2026-01-03T00:00:00Z",
    );
    let server = desk.serve();
    let report = server.report();
    assert_eq!(report["project"]["name"], "app");
    let sdk = forktail_doctor_sdk::Doctor::open(desk.path("data")).unwrap();
    let direct = sdk.report_for_path(desk.path("app")).unwrap();
    assert_eq!(serde_json::to_value(direct).unwrap(), report);
    assert!(!report.to_string().contains(desk.0.path().to_str().unwrap()));
    assert_eq!(report["summary"]["source_security"]["critical"], 1);
    assert_eq!(report["summary"]["dependencies"], Value::Null);
    assert_eq!(report["steps"][0]["subject"], "one");
    let findings = report["findings"].as_array().unwrap();
    let change = |rule: &str| {
        let found = findings.iter().find(|finding| finding["rule"] == rule);
        found.unwrap()["change"].clone()
    };
    assert_eq!(change("one"), "reopened");
    assert_eq!(change("two"), "persistent");
    assert_eq!(change("three"), "new");
    assert_eq!(findings[0]["title"], MARKER);
    assert_eq!(findings[0]["place"], "src/a.js:3");
    assert_eq!(findings[0]["status"], "open");
    assert_eq!(findings[0]["first_reported"], "2026-01-01T00:00:00Z");

    let history = report["history"].as_array().unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[0]["at"], "2026-01-03T00:00:00Z");
    assert_eq!(
        history[0]["changes"],
        json!({"new": 1, "reopened": 1, "still_reported": 1, "absent_in_comparable": 0,
            "resolved": 0, "no_longer_reported": 0, "data_changed": 0})
    );
    assert_eq!(history[1]["changes"]["absent_in_comparable"], 1);
    assert_eq!(history[1]["changes"]["resolved"], 1);
    assert_eq!(history[1]["reported"]["critical"], 0);
    assert_eq!(history[2]["changes"], Value::Null);
    assert_eq!(coverage(&report, "source_security")[0]["state"], "checked");
    assert_eq!(coverage(&report, "secrets")[0]["state"], "not_scanned");

    let id = findings[0]["id"].as_str().unwrap();
    desk.run(&[
        "decide",
        "--finding",
        id,
        "--disposition",
        "false-positive",
        "--reason",
        "Not used",
        "--format",
        "json",
    ]);
    let report = server.report();
    assert_eq!(report["summary"]["source_security"]["critical"], 0);
    assert_eq!(report["set_aside"], 1);
    let list = server.json("api/projects");
    assert_eq!(list["projects"][0]["reported"]["critical"], 1);
    assert_eq!(
        list["projects"][0]["reported"]["medium"],
        report["summary"]["total"]["medium"]
    );
    let found = report["findings"].as_array().unwrap();
    let found = found.iter().find(|finding| finding["id"] == id).unwrap();
    assert_eq!(found["status"], "false_positive");
}

#[test]
fn a_digest_calls_a_missing_finding_absent_and_keeps_the_old_field() {
    let desk = Desk::new();
    let at = |hours| (jiff::Timestamp::now() - jiff::SignedDuration::from_hours(hours)).to_string();
    desk.import(&[("one", "error")], &at(48));
    desk.import(&[], &at(1));
    let found = desk.run(&["digest", "--days", "1", "--format", "json"]);
    let digest = &found["digest"];
    assert_eq!(digest["absent_in_comparable"].as_array().unwrap().len(), 1);
    assert_eq!(digest["resolved"], digest["absent_in_comparable"]);
    let output = desk.command(&["digest", "--days", "1"]).output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Absent in a comparable report: 1"), "{text}");
    assert!(!text.to_lowercase().contains("resolved"), "{text}");
}

#[test]
fn parts_that_a_scan_could_not_check_stay_visible() {
    let desk = Desk::new();
    fs::write(desk.path("app").join("a.js"), "x").unwrap();
    fs::write(desk.path("app").join("go.sum"), "").unwrap();
    let scan = desk.run(&["scan", "--format", "json"]);
    let server = desk.serve();
    let report = server.report();
    assert_eq!(report["history"].as_array().unwrap().len(), 1);
    assert_eq!(report["history"][0]["is_scan"], true);
    for category in ["dependencies", "secrets", "source_security", "container"] {
        let rows = coverage(&report, category);
        assert_eq!(rows.len(), 1, "{category}");
        assert_eq!(rows[0]["state"], "not_scanned");
        let same = coverage(&scan, category);
        assert_eq!(rows[0]["detail"], same[0]["detail"]);
    }
    assert_eq!(report["summary"]["dependencies"], Value::Null);

    desk.import(&[("one", "error")], "2026-01-01T00:00:00Z");
    let report = server.report();
    let states: Vec<_> = coverage(&report, "source_security")
        .iter()
        .map(|row| row["state"].clone())
        .collect();
    assert_eq!(states, ["not_scanned", "checked"]);
}

#[test]
fn what_a_scan_learned_about_the_project_shapes_the_steps() {
    let desk = Desk::new();
    let path = desk.path("secrets.sarif");
    let import = |rule: &str, time: &str| {
        let report = json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Keys"}},
            "results": [{"ruleId": rule, "message": {"text": "Synthetic"}, "partialFingerprints": {"place": "a"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".env"}}}]}]}]});
        fs::write(&path, report.to_string()).unwrap();
        let path = path.to_str().unwrap();
        desk.run(&[
            "import",
            "--format",
            "sarif",
            "--input",
            path,
            "--category",
            "secrets",
            "--observed-at",
            time,
            "--output",
            "json",
        ])
    };
    import("key", "2026-01-01T00:00:00Z");
    let mut store = Store::open(&desk.path("data")).unwrap();
    let project = store.projects().unwrap().remove(0);
    let run_id = store.latest_runs(&project.id).unwrap().remove(0);
    let run = store.load_run(&project.id, &run_id).unwrap();
    let check = ScanCheck {
        category: Category::Secrets,
        tool: Some("Keys".into()),
        scope: "project".into(),
        state: ScanState::Checked,
        detail: None,
        checked: None,
        skipped: None,
        run_id: Some(run_id),
    };
    let scan = ScanRecord {
        scanned_at: "2026-01-01T00:00:00Z".parse().unwrap(),
        revision: None,
        has_changes: None,
        checks: vec![check],
        context: ProjectContext {
            exposed_servers: vec![ExposedServer {
                package: "vite".into(),
                place: "vite.config.ts:1".into(),
            }],
            public_keys: vec![run.findings()[0].id.clone()],
        },
    };
    store.save_scan(&project, &scan).unwrap();
    drop(store);
    let server = desk.serve();
    assert_eq!(server.report()["steps"][0]["kind"], "check_public_key");

    import("key", "2026-01-02T00:00:00Z");
    assert_eq!(server.report()["steps"][0]["kind"], "remove_secret");
}

#[test]
fn bundled_web_assets_are_relative_to_the_private_address() {
    let desk = Desk::new();
    let server = desk.serve();
    let (_, header, html) = server.get("");
    assert!(!html.contains("DOCTOR_STYLE_NONCE"));
    let nonce = html
        .split_once("nonce=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    assert!(header.contains(&format!("'nonce-{nonce}'")));
    assert!(!header.contains("unsafe-inline"));
    assert!(!server.get("").2.contains(nonce));
    assert_ne!(nonce, server.token);
    for file in ["app.js", "style.css", "icon.svg"] {
        assert!(html.contains(&format!("\"./{file}\"")));
        assert!(!server.get(file).2.is_empty());
    }
    assert_eq!(server.get("assets/unknown.js").0, 404);
}

#[test]
fn live_coverage_uses_declared_parts_and_the_same_data_age_as_gate() {
    let desk = Desk::new();
    let server = desk.serve();
    desk.run(&[
        "scope",
        "set",
        "--unit",
        "dependencies=web",
        "--unit",
        "dependencies=worker",
        "--exclude",
        "dependencies=demo",
        "--reason",
        "Example only",
        "--format",
        "json",
    ]);
    let before = server.report();
    assert!(server.json("api/projects")["projects"][0]["reported"].is_null());
    assert_eq!(
        before["assessment"]["totals"]["dependencies"]["expected"],
        2
    );
    let info = desk.path("info.json");
    let now = jiff::Timestamp::now();
    let observed = now - jiff::SignedDuration::from_hours(1);
    let published = now - jiff::SignedDuration::from_hours(48);
    fs::write(&info,json!({"source":"synthetic","revision":"edition1","published_at":published,"acquired_at":observed}).to_string()).unwrap();
    let input =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/cases/yarn-empty.jsonl");
    let sha = "a".repeat(40);
    desk.run(&[
        "import",
        "--format",
        "yarn-audit",
        "--input",
        input.to_str().unwrap(),
        "--data-info",
        info.to_str().unwrap(),
        "--scope",
        "web",
        "--revision",
        &sha,
        "--observed-at",
        &observed.to_string(),
        "--confirm-complete",
        "--output",
        "json",
    ]);
    let snapshot = desk.run(&["snapshot", "--format", "json"]);
    let gate = |hours| {
        desk.run(&[
            "gate",
            "--snapshot",
            snapshot["snapshot"]["id"].as_str().unwrap(),
            "--policy",
            "dependencies",
            "--revision",
            &sha,
            "--max-age-hours",
            hours,
            "--format",
            "json",
        ])
    };
    let check = |age: &str, usable: u64| {
        let report = server.report();
        let rows = coverage(&report, "dependencies");
        let part = |scope: &str| {
            rows.iter()
                .find(|r| r["scope"] == scope)
                .unwrap()
                .to_owned()
        };
        assert_eq!(rows.len(), 3);
        assert_eq!(part("worker")["state"], "not_scanned");
        assert_eq!(part("demo")["state"], "excluded");
        assert_eq!(part("web")["data_freshness"], age);
        assert_eq!(part("web")["data"]["source"]["text"], "synthetic");
        assert_eq!(
            part("web")["state"],
            if usable == 0 { "incomplete" } else { "checked" }
        );
        assert_eq!(
            report["assessment"]["totals"]["dependencies"]["usable"],
            usable
        );
        report
    };
    check("stale", 0);
    let original = gate("24");
    let stale = check("stale", 0);
    assert_eq!(stale["assessment"], original["assessment"]);
    assert_eq!(stale["gate"]["verdict"], "inconclusive");
    let longer = gate("72");
    assert_eq!(check("current", 1)["assessment"], longer["assessment"]);
    desk.run(&[
        "scope",
        "set",
        "--unit",
        "dependencies=web",
        "--format",
        "json",
    ]);
    let changed = server.report();
    assert!(changed["gate"].is_null());
    assert_eq!(
        changed["assessment"]["totals"]["dependencies"]["expected"],
        1
    );
}

#[test]
fn undeclared_scope_still_shows_unknown_advisory_age() {
    let desk = Desk::new();
    let info = desk.path("unknown.json");
    fs::write(&info, r#"{"source":"synthetic"}"#).unwrap();
    let input =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/cases/yarn-empty.jsonl");
    desk.run(&[
        "import",
        "--format",
        "yarn-audit",
        "--input",
        input.to_str().unwrap(),
        "--data-info",
        info.to_str().unwrap(),
        "--observed-at",
        &jiff::Timestamp::now().to_string(),
        "--confirm-complete",
        "--output",
        "json",
    ]);
    let server = desk.serve();
    let report = server.report();
    assert_eq!(report["assessment"]["coverage"], "unknown");
    assert!(report["gate"].is_null());
    let row = coverage(&report, "dependencies")[0];
    assert_eq!(row["state"], "incomplete");
    assert_eq!(row["data_gaps"], json!(["ADVISORY_DATA_UNKNOWN"]));
    assert_eq!(row["data_freshness"], "unknown");
    assert!(!row["next_actions"][0].as_str().unwrap().is_empty());
}
