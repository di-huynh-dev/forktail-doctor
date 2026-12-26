use std::{
    fs,
    process::{Command, Output},
};

use serde_json::{Value, json};

struct Desk(tempfile::TempDir);

impl Desk {
    fn new() -> Self {
        let desk = Self(tempfile::tempdir().unwrap());
        fs::create_dir(desk.0.path().join("app")).unwrap();
        desk
    }

    fn run(&self, words: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_forktail-doctor"))
            .args(words)
            .arg("--data-dir")
            .arg(self.0.path().join("data"))
            .arg("--project")
            .arg(self.0.path().join("app"))
            .output()
            .unwrap()
    }

    fn json(&self, words: &[&str]) -> Value {
        let output = self.run(&[words, &["--format", "json"]].concat());
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{words:?}: {}", text(&output.stderr)))
    }

    fn text(&self, words: &[&str]) -> String {
        text(&self.run(words).stdout)
    }

    fn declare(&self, units: &[&str], excluded: &[&str]) {
        let mut words = vec!["scope", "set"];
        for unit in units {
            words.extend(["--unit", unit]);
        }
        for unit in excluded {
            words.extend(["--exclude", unit]);
        }
        if !excluded.is_empty() {
            words.extend(["--reason", "Not used"]);
        }
        let output = self.run(&words);
        assert!(output.status.success(), "{}", text(&output.stderr));
    }

    fn import(&self, report: &Report<'_>) {
        let path = self.0.path().join("report.sarif");
        let results: Vec<_> = report
            .critical
            .iter()
            .map(|rule| json!({"ruleId": rule, "properties": {"security-severity": "9.8"}}))
            .collect();
        let ended = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(report.hours_old);
        let sarif = json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": report.tool}},
            "results": results, "invocations": [{"executionSuccessful": report.success,
                "endTimeUtc": ended.to_string()}]}]});
        fs::write(&path, sarif.to_string()).unwrap();
        let revision = report.revision.repeat(40);
        let output = self.run(&[
            "import",
            "--format",
            "sarif",
            "--input",
            path.to_str().unwrap(),
            "--scope",
            report.scope,
            "--revision",
            &revision,
            "--ruleset",
            "r1",
        ]);
        assert!(output.status.success(), "{}", text(&output.stderr));
    }

    fn import_sarif(&self, sarif: &Value, extra: &[&str]) -> Output {
        let path = self.0.path().join("raw.sarif");
        fs::write(&path, sarif.to_string()).unwrap();
        let revision = "a".repeat(40);
        let words = [
            "import",
            "--format",
            "sarif",
            "--input",
            path.to_str().unwrap(),
            "--revision",
            &revision,
        ];
        self.run(&[&words[..], extra].concat())
    }

    fn gate_words(&self) -> [String; 5] {
        let snapshot = self.json(&["snapshot"]);
        let id = snapshot["snapshot"]["id"].as_str().unwrap();
        ["gate", "--snapshot", id, "--revision", &"a".repeat(40)].map(String::from)
    }

    fn gate(&self, extra: &[&str]) -> (Option<i32>, Value) {
        let words = self.gate_words();
        let words: Vec<_> = words.iter().map(String::as_str).collect();
        let output = self.run(&[&words[..], extra, &["--format", "json"]].concat());
        (
            output.status.code(),
            serde_json::from_slice(&output.stdout).unwrap(),
        )
    }

    fn gate_text(&self) -> String {
        let words = self.gate_words();
        let words: Vec<_> = words.iter().map(String::as_str).collect();
        self.text(&words)
    }
}

#[derive(Clone, Copy)]
struct Report<'a> {
    tool: &'a str,
    scope: &'a str,
    revision: &'a str,
    success: bool,
    hours_old: i64,
    critical: &'a [&'a str],
}

const WEB: Report<'static> = Report {
    tool: "Semgrep",
    scope: "web",
    revision: "a",
    success: true,
    hours_old: 0,
    critical: &[],
};

const API: Report<'static> = Report {
    scope: "api",
    ..WEB
};

const SOURCE: [&str; 3] = [
    "source-security=web",
    "source-security=api",
    "source-security=worker",
];

fn codes(report: &Value) -> Vec<&str> {
    let reasons = ["violations", "gaps"].map(|list| report[list].as_array().unwrap());
    let codes = reasons.into_iter().flatten().map(|reason| &reason["code"]);
    codes.map(|code| code.as_str().unwrap()).collect()
}

fn unit<'a>(report: &'a Value, scope: &str) -> &'a Value {
    let units = report["assessment"]["units"].as_array().unwrap();
    let found = units.iter().find(|unit| unit["scope"]["text"] == scope);
    found.unwrap_or_else(|| panic!("{scope}: {report:#}"))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn a_project_can_declare_what_must_be_checked() {
    let desk = Desk::new();
    assert_eq!(desk.json(&["scope", "show"])["scope"], Value::Null);
    assert!(desk.text(&["scope", "show"]).contains("not declared"));
    let words = [
        "scope",
        "set",
        "--unit",
        "dependencies=web",
        "--unit",
        "source-security=packages/a=b",
        "--exclude",
        "container=image",
        "--reason",
        "No image yet",
    ];
    let set = desk.json(&words);
    let shown = desk.json(&["scope", "show"]);
    assert_eq!(set["scope"], shown["scope"]);
    assert_eq!(shown["history"].as_array().unwrap().len(), 1);
    let units: Vec<_> = shown["scope"]["units"]
        .as_array()
        .unwrap()
        .iter()
        .map(|unit| {
            json!([
                unit["category"],
                unit["scope"]["text"],
                unit["excluded"]["text"]
            ])
        })
        .collect();
    assert_eq!(
        units,
        [
            json!(["dependencies", "web", null]),
            json!(["source_security", "packages/a=b", null]),
            json!(["container", "image", "No image yet"]),
        ]
    );
    let shown = desk.text(&["scope", "show"]);
    assert!(shown.contains("dependencies, web"), "{shown}");
    assert!(
        shown.contains("container, image, excluded: No image yet"),
        "{shown}"
    );
    for bad in [
        &["scope", "set"][..],
        &["scope", "set", "--unit", "dependencies"],
        &["scope", "set", "--unit", "everything=web"],
        &["scope", "set", "--exclude", "container=image"],
        &[
            "scope",
            "set",
            "--unit",
            "dependencies=web",
            "--reason",
            "x",
        ],
    ] {
        assert_eq!(desk.run(bad).status.code(), Some(2), "{bad:?}");
    }
    assert_eq!(desk.json(&["scope", "show"])["scope"], set["scope"]);
}

#[test]
fn a_missing_scope_is_named_and_counted() {
    let desk = Desk::new();
    desk.declare(&SOURCE, &[]);
    desk.import(&WEB);
    desk.import(&API);
    let two_of_three = json!({"expected": 3, "completed": 2, "usable": 2, "excluded": 0});
    let (code, report) = desk.gate(&[]);
    assert_eq!(
        (code, codes(&report)),
        (Some(4), vec!["EXPECTED_UNIT_MISSING"])
    );
    let assessment = &report["assessment"];
    assert_eq!(assessment["coverage"], "incomplete");
    assert_eq!(assessment["totals"]["source_security"], two_of_three);
    assert_eq!(unit(&report, "web")["state"], "completed");
    assert_eq!(unit(&report, "worker")["state"], "missing");
    let detail = report["gaps"][0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("worker") && detail.contains("api, web"),
        "{detail}"
    );
    let shown = desk.gate_text();
    assert!(shown.contains("Coverage: Incomplete"), "{shown}");
    assert!(shown.contains("source security 2 of 3 checked"), "{shown}");
    assert!(shown.contains("worker, missing"), "{shown}");

    desk.import(&Report {
        critical: &["bad"],
        ..WEB
    });
    let (code, report) = desk.gate(&[]);
    assert_eq!(code, Some(3));
    assert_eq!(codes(&report), ["NEW_CRITICAL", "EXPECTED_UNIT_MISSING"]);
    assert_eq!(
        report["assessment"]["totals"]["source_security"],
        two_of_three
    );
}

#[test]
fn without_a_declared_scope_coverage_is_unknown_and_the_decision_is_unchanged() {
    let desk = Desk::new();
    desk.import(&WEB);
    let (code, report) = desk.gate(&[]);
    assert_eq!((code, codes(&report)), (Some(0), vec![]));
    assert_eq!(report["assessment"]["coverage"], "unknown");
    assert_eq!(report["assessment"]["scope"], Value::Null);
    let shown = desk.gate_text();
    assert!(shown.starts_with("Decision: pass\n"), "{shown}");
    assert!(shown.contains("Coverage: Unknown"), "{shown}");
    let evaluation = report["evaluation"].as_str().unwrap();
    let words = ["passport", "--release", "v1", "--environment", "production"];
    let passport = desk.text(&[&words[..], &["--evaluation", evaluation]].concat());
    for shown in [
        shown,
        passport,
        desk.text(&["status"]),
        desk.text(&["report"]),
    ] {
        assert!(shown.contains("overage: Unknown"), "{shown}");
        assert!(!shown.to_lowercase().contains("clean"), "{shown}");
    }
}

#[test]
fn every_expected_unit_reaches_one_clear_state() {
    let only_web = &SOURCE[..1];
    let failed = Report {
        success: false,
        ..WEB
    };
    let old = Report {
        hours_old: 48,
        ..WEB
    };
    let other = Report {
        revision: "b",
        ..WEB
    };
    let cases = [
        (WEB, Some(0), "completed", "current", vec![]),
        (
            failed,
            Some(4),
            "failed",
            "current",
            vec!["RUN_FAILED", "EXPECTED_UNIT_INCOMPLETE"],
        ),
        (old, Some(4), "completed", "stale", vec!["STALE"]),
        (
            other,
            Some(4),
            "missing",
            "none",
            vec!["WRONG_REVISION", "EXPECTED_UNIT_MISSING"],
        ),
    ];
    for (report, expected_code, state, freshness, expected_codes) in cases {
        let desk = Desk::new();
        desk.declare(only_web, &[]);
        desk.import(&report);
        let (code, report) = desk.gate(&[]);
        assert_eq!((code, codes(&report)), (expected_code, expected_codes));
        let is_complete = report["assessment"]["coverage"] == "complete";
        assert_eq!(is_complete, code == Some(0));
        let shown = desk.gate_text();
        assert_eq!(
            shown.contains("Coverage: Complete"),
            code == Some(0),
            "{shown}"
        );
        let web = unit(&report, "web");
        assert_eq!(web["state"], state);
        assert_eq!(web["freshness"].as_str().unwrap_or("none"), freshness);
    }
}

#[test]
fn the_best_report_describes_a_unit_and_a_failed_tool_stays_a_gap() {
    let desk = Desk::new();
    desk.declare(&SOURCE[..1], &[]);
    desk.import(&WEB);
    desk.import(&Report {
        tool: "CodeQL",
        success: false,
        ..WEB
    });
    let (code, report) = desk.gate(&[]);
    assert_eq!((code, codes(&report)), (Some(4), vec!["RUN_FAILED"]));
    assert_eq!(unit(&report, "web")["state"], "completed");
    assert_eq!(unit(&report, "web")["runs"].as_array().unwrap().len(), 2);
}

#[test]
fn an_exclusion_is_shown_and_never_replaces_a_required_check() {
    let desk = Desk::new();
    desk.declare(&["source-security=web"], &["container=image"]);
    desk.import(&WEB);
    let (code, report) = desk.gate(&[]);
    assert_eq!(code, Some(0));
    assert_eq!(report["assessment"]["coverage"], "complete");
    assert_eq!(unit(&report, "image")["state"], "excluded");
    assert_eq!(unit(&report, "image")["note"]["text"], "Not used");
    let shown = desk.gate_text();
    assert!(shown.contains("image, excluded: Not used"), "{shown}");
    assert!(shown.contains("1 excluded"), "{shown}");

    let desk = Desk::new();
    desk.declare(&["dependencies=web"], &["source-security=web"]);
    desk.import(&Report {
        tool: "OSV-Scanner",
        ..WEB
    });
    let (code, report) = desk.gate(&[]);
    assert_eq!(code, Some(4));
    assert_eq!(report["assessment"]["coverage"], "incomplete");

    let desk = Desk::new();
    desk.declare(&[], &["source-security=web"]);
    desk.import(&Report {
        tool: "OSV-Scanner",
        ..WEB
    });
    let (code, report) = desk.gate(&[]);
    assert_eq!(
        (code, codes(&report)),
        (
            Some(4),
            vec![
                "REQUIRED_CATEGORY_MISSING",
                "REQUIRED_CATEGORY_NOT_DECLARED"
            ]
        )
    );
    assert_eq!(report["assessment"]["coverage"], "unknown");
}

#[test]
fn a_quality_report_never_completes_a_security_unit() {
    let desk = Desk::new();
    desk.declare(&["source-security=web", "code-quality=web"], &[]);
    desk.import(&Report {
        tool: "ESLint",
        ..WEB
    });
    let (code, report) = desk.gate(&[]);
    assert_eq!(code, Some(4));
    assert!(codes(&report).contains(&"EXPECTED_UNIT_MISSING"));
    let units = report["assessment"]["units"].as_array().unwrap().iter();
    let states: Vec<_> = units.map(|unit| unit["state"].as_str().unwrap()).collect();
    assert_eq!(states, ["missing", "not_evaluated"]);
    let (code, report) = desk.gate(&["--policy", "quality"]);
    assert_eq!((code, codes(&report)), (Some(0), vec![]));
}

#[test]
fn a_smaller_declaration_does_not_rewrite_an_earlier_decision() {
    let desk = Desk::new();
    desk.declare(&SOURCE, &[]);
    desk.import(&WEB);
    desk.import(&API);
    let (_, strict) = desk.gate(&[]);
    desk.declare(&SOURCE[..2], &[]);
    let (code, _) = desk.gate(&[]);
    assert_eq!(code, Some(0));
    let words = ["passport", "--release", "v1", "--environment", "production"];
    let id = strict["evaluation"].as_str().unwrap();
    let passport = desk.json(&[&words[..], &["--evaluation", id]].concat());
    let decision = &passport["projects"][0]["decision"];
    assert_eq!(decision["verdict"], "inconclusive");
    assert_eq!(decision["assessment"], strict["assessment"]);
}

#[test]
fn a_failed_later_run_leaves_the_completed_one_with_its_age() {
    let desk = Desk::new();
    desk.import(&Report {
        hours_old: 2,
        ..WEB
    });
    let before = desk.json(&["history"])["runs"][0].clone();
    desk.import(&Report {
        success: false,
        ..WEB
    });
    let runs = desk.json(&["history"])["runs"].as_array().unwrap().clone();
    assert_eq!(runs.len(), 2);
    assert!(runs.contains(&before));
}

#[test]
fn text_and_json_give_the_same_next_action() {
    let desk = Desk::new();
    desk.declare(&SOURCE, &[]);
    desk.import(&WEB);
    let snapshot = desk.json(&["snapshot"])["snapshot"]["id"].clone();
    let baseline = ["baseline", "--snapshot", snapshot.as_str().unwrap()];
    assert!(desk.run(&baseline).status.success());
    desk.import(&Report {
        success: false,
        ..API
    });
    desk.import(&Report {
        hours_old: 48,
        scope: "worker",
        ..WEB
    });
    let words = desk.gate_words();
    let words: Vec<_> = words.iter().map(String::as_str).collect();
    let words = [&words[..], &["--require", "secrets", "--enforce"]].concat();
    let shown = desk.text(&words);
    let report = desk.json(&words);
    let gaps = report["gaps"].as_array().unwrap();
    for code in [
        "EXPECTED_UNIT_INCOMPLETE",
        "RUN_FAILED",
        "STALE",
        "REQUIRED_CATEGORY_MISSING",
        "EVIDENCE_NOT_VERIFIED",
        "EXPECTED_REVISION_NOT_VERIFIED",
    ] {
        let gap = gaps.iter().find(|gap| gap["code"] == code);
        let action = gap.unwrap_or_else(|| panic!("{code}"))["next_action"].as_str();
        let action = action.unwrap_or_else(|| panic!("{code} has no next action"));
        assert!(
            shown.contains(&format!("Next: {action}")),
            "{code}: {shown}"
        );
    }
    let id = report["evaluation"].as_str().unwrap();
    let passport = ["passport", "--release", "v1", "--environment", "production"];
    let passport = desk.json(&[&passport[..], &["--evaluation", id]].concat());
    let kept = &passport["projects"][0]["decision"]["gaps"][0];
    assert!(kept.get("next_action").is_none());
}

#[test]
fn a_mixed_report_satisfies_no_category() {
    let desk = Desk::new();
    desk.declare(&["dependencies=web"], &[]);
    desk.import(&Report {
        tool: "acme-all",
        ..WEB
    });
    let (code, report) = desk.gate(&["--policy", "dependencies"]);
    assert_eq!(code, Some(4));
    assert_eq!(
        codes(&report),
        ["REQUIRED_CATEGORY_MISSING", "EXPECTED_UNIT_MISSING"]
    );
}

#[test]
fn unsigned_evidence_is_not_complete_coverage_when_enforced() {
    let desk = Desk::new();
    desk.declare(&SOURCE[..1], &[]);
    desk.import(&WEB);
    let (code, report) = desk.gate(&["--enforce"]);
    assert_eq!(code, Some(4));
    assert_eq!(unit(&report, "web")["state"], "completed");
    assert_eq!(report["assessment"]["coverage"], "incomplete");
}

#[test]
fn a_later_declaration_adds_gaps_but_never_completes_an_old_decision() {
    for (units, verdict) in [(&SOURCE[..1], "pass"), (&SOURCE[..2], "inconclusive")] {
        let desk = Desk::new();
        desk.import(&WEB);
        let (_, old) = desk.gate(&[]);
        desk.declare(units, &[]);
        let id = old["evaluation"].as_str().unwrap();
        let words = ["passport", "--release", "v1", "--environment", "production"];
        let words = [&words[..], &["--evaluation", id]].concat();
        let decision = &desk.json(&words)["projects"][0]["decision"];
        assert_eq!(decision["verdict"], verdict);
        assert_eq!(decision["assessment"]["coverage"], "unknown");
        let shown = desk.text(&words);
        assert!(shown.contains("declared after this evaluation"), "{shown}");
    }
}

fn finished_run(tool: &str, part: Option<&str>) -> Value {
    let mut run = json!({"tool": {"driver": {"name": tool}}, "results": [],
        "invocations": [{"executionSuccessful": true,
            "endTimeUtc": jiff::Timestamp::now().to_string()}]});
    if let Some(part) = part {
        run["automationDetails"] = json!({"id": format!("{part}/1")});
    }
    run
}

fn sarif(runs: &[Value]) -> Value {
    json!({"version": "2.1.0", "runs": runs})
}

#[test]
fn a_required_category_without_a_part_to_check_never_passes() {
    let dependencies = Report {
        tool: "OSV-Scanner",
        ..WEB
    };
    let cases = [
        (&[][..], &["source-security=web"][..], &[WEB][..]),
        (&["dependencies=web"], &[], &[dependencies, WEB]),
        (
            &["dependencies=web"],
            &["source-security=web"],
            &[dependencies, WEB],
        ),
    ];
    for (units, excluded, reports) in cases {
        let desk = Desk::new();
        desk.declare(units, excluded);
        for report in reports {
            desk.import(report);
        }
        let (code, report) = desk.gate(&[]);
        assert_eq!(
            (code, codes(&report)),
            (Some(4), vec!["REQUIRED_CATEGORY_NOT_DECLARED"])
        );
        assert_ne!(report["assessment"]["coverage"], "complete");
        let gap = &report["gaps"][0];
        assert!(gap["detail"].as_str().unwrap().contains("source_security"));
        let action = gap["next_action"].as_str().unwrap();
        assert!(action.contains("scope set"), "{action}");
        assert!(desk.gate_text().contains(action));

        desk.import(&Report {
            critical: &["bad"],
            ..WEB
        });
        let (code, report) = desk.gate(&[]);
        assert_eq!(code, Some(3));
        assert_eq!(
            codes(&report),
            ["NEW_CRITICAL", "REQUIRED_CATEGORY_NOT_DECLARED"]
        );
    }
}

#[test]
fn a_scope_name_that_cannot_be_kept_exactly_is_refused_everywhere() {
    let longest = "a".repeat(8192);
    let too_long = format!("{longest}b");
    let two_byte = format!("{}é", "a".repeat(8191));
    let desk = Desk::new();
    let report = sarif(&[finished_run("Semgrep", None)]);
    let folder = desk.0.path().join("app");
    let folder = folder.to_str().unwrap();
    for name in [
        &too_long,
        &two_byte,
        "a\tb",
        "a\nb",
        "a\u{1b}b",
        "a\u{202e}b",
        "https://me:hidden@a.example/x",
        "https://a.example/x?key=hidden",
    ] {
        let unit = format!("source-security={name}");
        let watch = ["monitor", "add-folder", "--format", "sarif", "--folder"];
        for output in [
            desk.run(&["scope", "set", "--unit", &unit]),
            desk.import_sarif(&report, &["--scope", name]),
            desk.run(&[&watch[..], &[folder, "--scope", name]].concat()),
        ] {
            let error = text(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{error}");
            assert!(error.contains("scope name"), "{error}");
            assert!(!error.contains("hidden"), "{error}");
        }
    }
    assert_eq!(desk.json(&["scope", "show"])["scope"], Value::Null);
    assert!(!desk.run(&["snapshot"]).status.success());

    let unit = format!("source-security={longest}");
    desk.declare(&[&unit], &[]);
    let output = desk.import_sarif(&report, &["--scope", &longest]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let (_, report) = desk.gate(&[]);
    assert_eq!(report["assessment"]["coverage"], "complete");
}

#[test]
fn generated_scope_names_are_exact_or_refused() {
    let desk = Desk::new();
    let long = "a".repeat(8190);
    let once = sarif(&[finished_run("Semgrep", None)]);
    let twice = sarif(&[finished_run("Semgrep", None), finished_run("Semgrep", None)]);
    let part = |name| sarif(&[finished_run("Semgrep", Some(name))]);
    assert!(
        desk.import_sarif(&once, &["--scope", &long])
            .status
            .success()
    );
    for (report, scope) in [
        (&twice, long.as_str()),
        (&part("js"), &long),
        (&part("j\ts"), "web"),
    ] {
        let output = desk.import_sarif(report, &["--scope", scope]);
        let error = text(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{error}");
        assert!(error.contains("scope name"), "{error}");
    }

    desk.declare(&["source-security=web (j s)"], &[]);
    let output = desk.import_sarif(&part("j s"), &["--scope", "web"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let runs = desk.json(&["history"])["runs"].as_array().unwrap().len();
    assert_eq!(runs, 2);
    let (_, report) = desk.gate(&[]);
    assert_eq!(unit(&report, "web (j s)")["state"], "completed");
}

#[test]
fn names_that_look_alike_stay_different_scopes() {
    let names = ["a b", "a  b", "a b ", "A b", "a\u{a0}b"];
    let desk = Desk::new();
    let units = names.map(|name| format!("source-security={name}"));
    let units: Vec<_> = units.iter().map(String::as_str).collect();
    desk.declare(&units, &[]);
    desk.import(&Report {
        scope: names[0],
        ..WEB
    });
    let (code, report) = desk.gate(&[]);
    assert_eq!(code, Some(4));
    assert_eq!(unit(&report, names[0])["state"], "completed");
    for name in &names[1..] {
        assert_eq!(unit(&report, name)["state"], "missing", "{name:?}");
    }
}

#[test]
fn a_secret_tag_hides_the_rule_title_whatever_the_category() {
    let marker = "SYNTHETIC-MARKER-7Q";
    let rule = |id: &str, tags: &[&str], title: &str| {
        json!({"id": id, "name": title, "shortDescription": {"text": title},
            "properties": {"tags": tags}})
    };
    let mut run = finished_run("acme-all", None);
    run["tool"]["driver"]["rules"] = json!([
        rule("both", &["secret", "misconfiguration"], marker),
        rule("plural", &["Security/Secrets"], marker),
        rule("tagged-result", &[], marker),
        rule("port", &["misconfiguration"], "Open port"),
        rule("plain", &["secretary"], "Plain title"),
    ]);
    run["results"] = json!([
        {"ruleId": "both"},
        {"ruleId": "plural"},
        {"ruleId": "tagged-result", "properties": {"tags": ["vulnerability", "secret"]}},
        {"ruleId": "port"},
        {"ruleId": "plain"},
    ]);
    let report = sarif(&[run]);
    for extra in [
        &[][..],
        &["--category", "source-security"],
        &["--category", "infrastructure"],
        &["--category", "secrets"],
    ] {
        let desk = Desk::new();
        let output = desk.import_sarif(&report, extra);
        assert!(output.status.success(), "{}", text(&output.stderr));
        let found = desk.json(&["findings"]);
        let shown = [
            text(&output.stdout),
            found.to_string(),
            desk.text(&["findings"]),
            desk.text(&["report"]),
            desk.json(&["report"]).to_string(),
        ];
        for shown in &shown {
            assert!(!shown.contains(marker), "{extra:?}: {shown}");
        }
        for file in fs::read_dir(desk.0.path().join("data")).unwrap() {
            let bytes = fs::read(file.unwrap().path()).unwrap();
            let mut windows = bytes.windows(marker.len());
            assert!(!windows.any(|part| part == marker.as_bytes()), "{extra:?}");
        }
        if extra.last() != Some(&"secrets") {
            assert!(shown[1].contains("Open port"), "{}", shown[1]);
            assert!(shown[1].contains("Plain title"), "{}", shown[1]);
        }
        if extra.is_empty() {
            let kind = |rule: &str| {
                let findings = found["findings"].as_array().unwrap();
                let is_rule = |item: &&Value| item.to_string().contains(&format!("\"{rule}\""));
                findings.iter().find(is_rule).unwrap().to_string()
            };
            assert!(kind("both").contains("\"unknown\""), "{}", kind("both"));
            assert!(kind("port").contains("\"infrastructure\""));
        }
    }
}

#[test]
fn a_blank_scope_name_is_refused_everywhere() {
    let desk = Desk::new();
    let folder = desk.0.path().join("app");
    let watch = ["monitor", "add-folder", "--format", "sarif", "--folder"];
    let watch = [&watch[..], &[folder.to_str().unwrap()]].concat();
    let plain = sarif(&[finished_run("Semgrep", None)]);
    let with_part = sarif(&[finished_run("Semgrep", Some("js"))]);
    for name in ["", " ", " \u{a0} "] {
        let unit = format!("source-security={name}");
        for output in [
            desk.run(&["scope", "set", "--unit", &unit]),
            desk.import_sarif(&plain, &["--scope", name]),
            desk.import_sarif(&with_part, &["--scope", name]),
            desk.run(&[&watch[..], &["--scope", name]].concat()),
        ] {
            let error = text(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{name:?}: {error}");
            assert!(error.contains("scope name cannot be blank"), "{error}");
        }
    }
    assert_eq!(desk.json(&["scope", "show"])["scope"], Value::Null);
    assert!(!desk.run(&["snapshot"]).status.success());
    assert!(!desk.text(&["monitor", "list"]).contains("src-"));

    desk.declare(&["source-security=project", "source-security=my app"], &[]);
    for extra in [&[][..], &["--scope", "my app"]] {
        let output = desk.import_sarif(&plain, extra);
        assert!(output.status.success(), "{}", text(&output.stderr));
    }
    assert!(desk.run(&watch).status.success());
    let (_, report) = desk.gate(&[]);
    assert_eq!(report["assessment"]["coverage"], "complete");
}
