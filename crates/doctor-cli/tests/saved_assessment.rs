use std::{fs, path::Path, process::Command};

use doctor_core::identity::sha256_hex;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const LEFT: &str = "left@^1.0.0:\n  version \"1.5.0\"\n\n";
const GIT: &str = "right@git+https://example.com/right.git:\n  version \"1.0.0\"\n  resolved \"git+https://example.com/right.git#abc\"\n\n";

struct Desk {
    app: tempfile::TempDir,
    data: tempfile::TempDir,
}

impl Desk {
    fn new() -> Self {
        let desk = Self {
            app: tempfile::tempdir().unwrap(),
            data: tempfile::tempdir().unwrap(),
        };
        desk.lock(LEFT, json!({"dependencies": {"left": "^1.0.0"}}));
        desk
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.app.path().join(name), text).unwrap();
    }

    fn lock(&self, entries: &str, manifest: Value) {
        self.write("yarn.lock", &format!("# yarn lockfile v1\n\n\n{entries}"));
        self.write("package.json", &manifest.to_string());
    }

    fn snapshot(&self, set: &Value, hours_old: Option<i64>, complete: bool) {
        let text = set.to_string();
        let published = hours_old.map(|hours| Timestamp::now() - SignedDuration::from_hours(hours));
        self.write("set.json", &text);
        let info = json!({"schema_version": 1, "source": "local", "format": "osv-json",
            "ecosystem": "npm", "sha256": sha256_hex(text.as_bytes()), "complete": complete,
            "published_at": published});
        self.write("info.json", &info.to_string());
    }

    fn run(&self, words: &[&str]) -> (Option<i32>, Value) {
        let output = command(self.app.path())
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

    fn save(&self) -> (Option<i32>, Value) {
        self.run(&[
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
        ])
    }

    fn allow(&self) {
        let unit = "dependencies=web";
        let words = ["scope", "set", "--unit", unit, "--allow-assessment", unit];
        assert_eq!(self.run(&words).0, Some(0));
    }

    fn gate(&self) -> (Option<i32>, Value) {
        let (code, made) = self.run(&["snapshot", "--format", "json"]);
        assert_eq!(code, Some(0), "{made}");
        let id = made["snapshot"]["id"].as_str().unwrap();
        self.run(&[
            "gate",
            "--snapshot",
            id,
            "--revision",
            SHA,
            "--policy",
            "dependencies",
            "--format",
            "json",
        ])
    }
}

fn command(folder: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"));
    command.current_dir(folder).env_clear();
    command
}

fn advisory(severity: &str, fixed: &str) -> Value {
    json!({"id": "GHSA-aaaa-bbbb-0001", "aliases": ["CVE-2099-0001"], "summary": "Bad input",
        "database_specific": {"severity": severity},
        "affected": [{"package": {"ecosystem": "npm", "name": "left"}, "ranges": [
            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]})
}

fn codes(report: &Value, list: &str) -> Vec<String> {
    let found = report["gate"][list].as_array().or(report[list].as_array());
    let found = found.unwrap_or_else(|| panic!("{report}")).iter();
    found
        .map(|reason| reason["code"].as_str().unwrap().to_lowercase())
        .collect()
}

#[test]
fn the_gate_uses_saved_assessments_only_where_they_are_enabled() {
    let desk = Desk::new();
    desk.snapshot(&json!([]), Some(1), true);
    let (code, saved) = desk.save();
    assert_eq!(code, Some(0), "{saved}");
    assert_eq!(saved["eligibility"]["eligible"], true);
    let unit = "dependencies=web";
    assert_eq!(desk.run(&["scope", "set", "--unit", unit]).0, Some(0));
    let (code, report) = desk.gate();
    assert_eq!(code, Some(4), "{report}");
    assert_eq!(codes(&report, "notes"), ["assessment_not_allowed"]);
    desk.allow();
    let (code, report) = desk.gate();
    assert_eq!(code, Some(0), "{report}");
    assert!(codes(&report, "gaps").is_empty());
}

#[test]
fn every_kind_of_gap_blocks_a_pass_and_known_problems_still_count() {
    let left = json!({"dependencies": {"left": "^1.0.0"}});
    let both =
        json!({"dependencies": {"left": "^1.0.0", "right": "git+https://example.com/right.git"}});
    let missing = json!({"dependencies": {"left": "^1.0.0", "gone": "^1.0.0"}});
    let workspace =
        json!({"private": true, "workspaces": ["a"], "dependencies": {"left": "^1.0.0"}});
    let with_git = format!("{LEFT}{GIT}");
    let none = json!([]);
    let bad = json!([advisory("CRITICAL", "2.0.0")]);
    let cases = [
        ("affected", LEFT, &left, &bad, Some(1), true, 3, 3, ""),
        (
            "stale",
            LEFT,
            &left,
            &none,
            Some(30),
            true,
            4,
            4,
            "advisory_data_stale",
        ),
        (
            "unknown age",
            LEFT,
            &left,
            &none,
            None,
            true,
            4,
            4,
            "advisory_data_unknown",
        ),
        (
            "incomplete data",
            LEFT,
            &left,
            &none,
            Some(1),
            false,
            4,
            4,
            "coverage_incomplete",
        ),
        (
            "git source",
            &with_git,
            &both,
            &none,
            Some(1),
            true,
            4,
            4,
            "inventory_incomplete",
        ),
        (
            "missing entry",
            LEFT,
            &missing,
            &none,
            Some(1),
            true,
            4,
            4,
            "inventory_incomplete",
        ),
        (
            "workspace",
            LEFT,
            &workspace,
            &none,
            Some(1),
            true,
            4,
            4,
            "inventory_incomplete",
        ),
        (
            "affected with a gap",
            &with_git,
            &both,
            &bad,
            Some(1),
            true,
            3,
            3,
            "inventory_incomplete",
        ),
    ];
    for (name, lock, manifest, set, age, complete, saved, gated, gap) in cases {
        let desk = Desk::new();
        desk.lock(lock, manifest.clone());
        desk.snapshot(set, age, complete);
        desk.allow();
        let (code, found) = desk.save();
        assert_eq!(code, Some(saved), "{name}: {found}");
        assert_eq!(found["eligibility"]["eligible"], gap.is_empty(), "{name}");
        let (code, report) = desk.gate();
        assert_eq!(code, Some(gated), "{name}: {report}");
        let gaps = codes(&report, "gaps");
        assert!(
            gap.is_empty() || gaps.iter().any(|code| code == gap),
            "{name}: {gaps:?}"
        );
    }
}

#[test]
fn a_withdrawn_advisory_is_not_a_verified_fix() {
    let desk = Desk::new();
    desk.allow();
    desk.snapshot(&json!([advisory("CRITICAL", "2.0.0")]), Some(2), true);
    let (_, first) = desk.save();
    let finding = first["assessment"]["rows"][0].clone();
    assert_eq!(finding["state"], "affected");
    let (_, listed) = desk.run(&["findings", "--format", "json"]);
    let id = listed["findings"][0]["finding"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut gone = advisory("CRITICAL", "2.0.0");
    gone["withdrawn"] = json!("2026-01-01T00:00:00Z");
    desk.snapshot(&json!([gone]), Some(1), true);
    let (code, second) = desk.save();
    assert_eq!(code, Some(0), "{second}");
    let change = &second["assessment"]["transitions"][0];
    assert_eq!(change["data_event"], "withdrawn");
    assert_eq!(change["causes"], json!(["advisory_data"]));
    let words = [
        "decide",
        "--finding",
        &id,
        "--disposition",
        "verified-fixed",
        "--reason",
        "Gone",
    ];
    assert_eq!(desk.run(&words).0, Some(2));
    let (_, history) = desk.run(&["history", "--format", "json"]);
    assert_eq!(history["runs"].as_array().unwrap().len(), 2);
    desk.lock(
        "left@^2.0.0:\n  version \"2.0.0\"\n\n",
        json!({"dependencies": {"left": "^2.0.0"}}),
    );
    assert_eq!(desk.save().0, Some(0));
    assert_eq!(desk.run(&words).0, Some(0));
}

#[test]
fn the_preview_writes_nothing_and_saving_needs_a_description() {
    let desk = Desk::new();
    desk.snapshot(&json!([]), Some(1), true);
    let preview = [
        "assess",
        "--lockfile",
        "yarn.lock",
        "--advisories",
        "set.json",
    ];
    assert_eq!(desk.run(&preview).0, Some(0));
    assert_eq!(fs::read_dir(desk.data.path()).unwrap().count(), 0);
    for extra in [
        &["--scope", "web"][..],
        &["--info", "info.json"],
        &["--save"],
    ] {
        assert_eq!(
            desk.run(&[&preview[..], extra].concat()).0,
            Some(2),
            "{extra:?}"
        );
    }
    desk.write("set.json", "[ ]");
    assert_eq!(desk.save().0, Some(2));
    let (_, list) = desk.run(&["advisories", "list", "--format", "json"]);
    assert_eq!(list["sources"][0]["current"], Value::Null);
    assert_eq!(list["attempts"][0]["outcome"], "rejected");
}

#[test]
fn a_later_file_reassesses_the_saved_inventory_without_the_project_files() {
    let desk = Desk::new();
    desk.snapshot(&json!([]), Some(3), true);
    let (_, first) = desk.save();
    let (_, added) = desk.run(&[
        "monitor",
        "add-assessment",
        "--source",
        "local",
        "--format",
        "json",
    ]);
    let id = added["source"]["id"].as_str().unwrap();
    let words = ["monitor", "schedule", "--source", id, "--every", "1h"];
    assert_eq!(desk.run(&words).0, Some(0));
    desk.snapshot(&json!([advisory("CRITICAL", "2.0.0")]), Some(1), true);
    let words = [
        "advisories",
        "add",
        "--file",
        "set.json",
        "--info",
        "info.json",
        "--format",
        "json",
    ];
    let (code, accepted) = desk.run(&words);
    assert_eq!(
        (code, &accepted["queued"]),
        (Some(0), &json!(1)),
        "{accepted}"
    );
    fs::remove_file(desk.app.path().join("yarn.lock")).unwrap();
    fs::remove_file(desk.app.path().join("package.json")).unwrap();
    let (code, ran) = desk.run(&["monitor", "run", "--format", "json"]);
    assert_eq!((code, &ran["new_notices"]), (Some(0), &json!(1)), "{ran}");
    assert_eq!(
        desk.run(&["monitor", "run", "--format", "json"]).1["new_notices"],
        0
    );
    let (_, inbox) = desk.run(&["monitor", "inbox", "--format", "json"]);
    assert_eq!(inbox["notices"][0]["event"], "new_critical");
    let (_, shown) = desk.run(&["assessment", "--scope", "web", "--format", "json"]);
    assert_eq!(shown["assessment"]["is_reassessment"], true);
    assert_eq!(shown["assessment"]["previous"], first["assessment_id"]);
    assert_eq!(
        shown["assessment"]["fingerprint"],
        first["assessment"]["fingerprint"]
    );
    let (_, status) = desk.run(&["status", "--format", "json"]);
    let watch = &status["projects"][0]["monitoring"][0];
    assert_eq!(watch["last_full_scan_at"], Value::Null);
    assert!(watch["last_reassessment_at"].is_string(), "{watch}");
    let (_, text) = desk.run(&["status"]);
    assert!(
        text.as_str().unwrap().contains("Last reassessment"),
        "{text}"
    );
}

fn finding_id(desk: &Desk) -> String {
    let (_, listed) = desk.run(&["findings", "--format", "json"]);
    let id = listed["findings"][0]["finding"]["id"].as_str();
    id.unwrap_or_else(|| panic!("{listed}")).to_owned()
}

#[test]
fn a_fix_is_not_shown_as_verified_when_only_the_data_changed() {
    let desk = Desk::new();
    desk.snapshot(&json!([advisory("CRITICAL", "2.0.0")]), Some(2), true);
    desk.save();
    let id = finding_id(&desk);
    let fix = ["fix", "--finding", &id, "--revision", SHA, "--stage"];
    let place = ["--environment", "prod"];
    assert_eq!(desk.run(&[&fix[..], &["merged"]].concat()).0, Some(0));
    let proof = [&fix[..], &["verified-in-environment"], &place].concat();
    assert_eq!(desk.run(&proof).0, Some(0));
    let deployed = [
        "deployment",
        "--status",
        "succeeded",
        "--at",
        "2026-01-02T00:00:00Z",
        "--revision",
        SHA,
        "--provider",
        "ci",
    ];
    assert_eq!(desk.run(&[&deployed[..], &place].concat()).0, Some(0));
    let show = |desk: &Desk| {
        let (_, found) = desk.run(&["fixes", "--environment", "prod", "--format", "json"]);
        found["fixes"][0].clone()
    };
    assert_eq!(show(&desk)["still_reported"], true);
    desk.snapshot(&json!([]), Some(1), true);
    assert_eq!(desk.save().0, Some(0));
    let fix = show(&desk);
    assert_eq!(fix["state"], "deployed", "{fix}");
    assert_eq!(fix["still_installed"], true);
    desk.lock(
        "left@^2.0.0:\n  version \"2.0.0\"\n\n",
        json!({"dependencies": {"left": "^2.0.0"}}),
    );
    assert_eq!(desk.save().0, Some(0));
    let fix = show(&desk);
    assert_eq!(fix["state"], "verified_in_environment", "{fix}");
    assert_eq!(fix["still_installed"], false);
}

#[test]
fn an_imported_report_does_not_verify_a_fix_while_the_version_stays_installed() {
    let line = |kind: &str, data: Value| format!("{}\n", json!({"type": kind, "data": data}));
    let summary = |high: u32| {
        let counts = json!({"info": 0, "low": 0, "moderate": 0, "high": high, "critical": 0});
        line(
            "auditSummary",
            json!({"vulnerabilities": counts, "totalDependencies": 1}),
        )
    };
    let advisory = json!({"id": 1, "module_name": "left", "severity": "high", "title": "Synthetic",
        "url": "https://github.com/advisories/GHSA-aaaa-bbbb-0001", "vulnerable_versions": "<2.0.0",
        "patched_versions": ">=2.0.0", "findings": [{"version": "1.5.0", "paths": ["left"]}]});
    let found =
        json!({"resolution": {"id": 1, "path": "left", "dev": false}, "advisory": advisory});
    let bad = format!("{}{}", line("auditAdvisory", found), summary(1));
    let import = |desk: &Desk, report: &str, at: &str| {
        desk.write("audit.jsonl", report);
        let (code, found) = desk.run(&[
            "import",
            "--format",
            "yarn-audit",
            "--input",
            "audit.jsonl",
            "--lockfile",
            "yarn.lock",
            "--confirm-complete",
            "--ruleset",
            "audit",
            "--observed-at",
            at,
            "--output",
            "json",
        ]);
        assert_eq!(code, Some(0), "{found}");
    };
    let desk = Desk::new();
    import(&desk, &bad, "2026-01-01T00:00:00Z");
    let id = finding_id(&desk);
    let words = [
        "decide",
        "--finding",
        &id,
        "--reason",
        "Gone",
        "--disposition",
        "verified-fixed",
    ];
    desk.lock(
        LEFT,
        json!({"version": "2.0.0", "dependencies": {"left": "^1.0.0"}}),
    );
    import(&desk, &summary(0), "2026-01-02T00:00:00Z");
    let (code, said) = desk.run(&words);
    assert_eq!(code, Some(2), "{said}");
    desk.lock(
        &format!("{LEFT}other@^1.0.0:\n  version \"1.0.0\"\n\n"),
        json!({"dependencies": {"left": "^1.0.0", "other": "^1.0.0"}}),
    );
    import(
        &desk,
        &summary(0).replace(":1}", ":2}"),
        "2026-01-03T00:00:00Z",
    );
    let (code, said) = desk.run(&words);
    assert_eq!(code, Some(2), "{said}");
    desk.lock(
        "left@^2.0.0:\n  version \"2.0.0\"\n\n",
        json!({"dependencies": {"left": "^2.0.0"}}),
    );
    import(&desk, &summary(0), "2026-01-04T00:00:00Z");
    let (code, said) = desk.run(&words);
    assert_eq!(code, Some(0), "{said}");
}

#[test]
fn a_withdrawal_needs_a_decision_before_the_same_revision_passes() {
    let desk = Desk::new();
    desk.allow();
    desk.snapshot(&json!([advisory("CRITICAL", "2.0.0")]), Some(2), true);
    desk.save();
    let id = finding_id(&desk);
    let mut gone = advisory("CRITICAL", "2.0.0");
    gone["withdrawn"] = json!("2026-01-01T00:00:00Z");
    desk.snapshot(&json!([gone]), Some(1), true);
    assert_eq!(desk.save().0, Some(0));
    let (code, report) = desk.gate();
    assert_eq!(code, Some(4), "{report}");
    assert_eq!(codes(&report, "gaps"), ["reports_disagree"]);
    let words = [
        "decide",
        "--finding",
        &id,
        "--reason",
        "Withdrawn",
        "--disposition",
        "false-positive",
    ];
    assert_eq!(desk.run(&words).0, Some(0));
    let (code, report) = desk.gate();
    assert_eq!(code, Some(0), "{report}");
}

fn unreadable() -> Value {
    let mut bad = advisory("HIGH", "2.x");
    bad["id"] = json!("GHSA-aaaa-bbbb-0002");
    bad["aliases"] = json!([]);
    bad
}

#[test]
fn a_known_problem_does_not_hide_an_advisory_that_could_not_be_read() {
    let desk = Desk::new();
    desk.allow();
    desk.snapshot(
        &json!([advisory("LOW", "2.0.0"), unreadable()]),
        Some(1),
        true,
    );
    let (code, saved) = desk.save();
    assert_eq!(code, Some(3), "{saved}");
    assert_eq!(saved["eligibility"]["eligible"], false);
    let row = &saved["assessment"]["rows"][0];
    assert_eq!(row["state"], "affected");
    assert_eq!(row["is_complete"], false);
    assert_eq!(
        row["issues"][0]["ids"],
        json!(["CVE-2099-0001", "GHSA-aaaa-bbbb-0001"])
    );
    assert_eq!(row["issues"][0]["severity_source"], "advisory_database");
    assert_eq!(
        row["unread"],
        json!([{"ids": ["GHSA-aaaa-bbbb-0002"], "reason": "range_invalid"}])
    );
    let (code, report) = desk.gate();
    assert_eq!(code, Some(4), "{report}");
    let gaps = codes(&report, "gaps");
    assert!(
        gaps.iter().any(|gap| gap == "coverage_incomplete"),
        "{gaps:?}"
    );

    let words = [
        "assess",
        "--lockfile",
        "yarn.lock",
        "--advisories",
        "set.json",
    ];
    let command = |format: &str| {
        let output = command(desk.app.path())
            .args(words)
            .args(["--format", format])
            .output();
        let output = output.unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    let (code, text) = command("json");
    let report: Value = serde_json::from_str(&text).unwrap();
    assert_eq!((code, &report["is_complete"]), (Some(3), &json!(false)));
    assert_eq!(report["detection"]["incomplete"], 1);
    let (_, text) = command("text");
    assert!(
        text.contains("could not read GHSA-aaaa-bbbb-0002: range invalid"),
        "{text}"
    );
}

#[test]
fn copies_of_one_version_from_other_places_keep_their_own_results() {
    let desk = Desk::new();
    desk.allow();
    let local = "\"left@file:../private-place/left\":\n  version \"1.5.0\"\n\n";
    let odd = "odd@^1.0.0:\n  version \"1.02.3\"\n\nbare@^1.0.0:\n  resolved \"https://registry.example/bare.tgz\"\n";
    desk.lock(
        &format!("{LEFT}{local}{odd}"),
        json!({"dependencies": {"left": "^1.0.0", "odd": "^1.0.0", "bare": "^1.0.0"}}),
    );
    desk.snapshot(&json!([advisory("LOW", "2.0.0")]), Some(1), true);
    let (code, saved) = desk.save();
    assert_eq!(code, Some(3), "{saved}");
    let (_, shown) = desk.run(&["assessment", "--scope", "web", "--format", "json"]);
    let rows = shown["assessment"]["rows"].as_array().unwrap();
    let rows: Vec<_> = rows
        .iter()
        .map(|row| {
            json!([
                row["name"],
                row["version"],
                row["raw_version"],
                row["state"],
                row["source"],
                row["gap"],
                row["entries"][0]["line"]
            ])
        })
        .collect();
    assert_eq!(
        json!(rows),
        json!([
            ["left", "1.5.0", "1.5.0", "affected", "registry", null, 4],
            [
                "bare",
                null,
                null,
                "unresolved",
                "registry",
                "version_missing",
                13
            ],
            [
                "left",
                "1.5.0",
                "1.5.0",
                "unresolved",
                "file",
                "other_source",
                7
            ],
            [
                "odd",
                null,
                "1.02.3",
                "unresolved",
                "registry",
                "version_unreadable",
                10
            ]
        ])
    );
    assert!(!shown.to_string().contains("private-place"));
    let (_, text) = desk.run(&["assessment", "--scope", "web"]);
    let text = text.as_str().unwrap();
    assert!(text.contains("unresolved  odd \"1.02.3\""), "{text}");
    assert!(text.contains("from local file, lockfile line 7"), "{text}");
    let (_, findings) = desk.run(&["findings", "--format", "json"]);
    assert_eq!(
        findings["findings"].as_array().unwrap().len(),
        1,
        "{findings}"
    );
}

#[test]
fn a_local_copy_only_blurs_a_result_when_the_registry_copy_is_gone() {
    let local = "\"left@file:../left\":\n  version \"1.5.0\"\n\n";
    let manifest = json!({"dependencies": {"left": "^1.0.0"}});
    let withdrawn = |mut record: Value| {
        record["withdrawn"] = json!("2026-01-01T00:00:00Z");
        json!([record])
    };
    for (after, change) in [
        (format!("{LEFT}{local}"), "no_longer_matched"),
        (local.to_owned(), "unverified"),
        (
            format!("{}{local}", LEFT.replace("1.5.0", "3.0.0")),
            "unverified",
        ),
    ] {
        let desk = Desk::new();
        desk.lock(&format!("{LEFT}{local}"), manifest.clone());
        desk.snapshot(&json!([advisory("LOW", "2.0.0")]), Some(2), true);
        assert_eq!(desk.save().0, Some(3));
        desk.lock(&after, manifest.clone());
        desk.snapshot(&withdrawn(advisory("LOW", "2.0.0")), Some(1), true);
        let (_, saved) = desk.save();
        let transitions = &saved["assessment"]["transitions"];
        assert_eq!(transitions[0]["change"], change, "{after}{transitions}");
    }
}
