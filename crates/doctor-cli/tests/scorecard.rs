use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::{Value, json};

const REPEATS: usize = 3;
const DOMAINS: [&str; 5] = [
    "container",
    "dependencies",
    "infrastructure",
    "secrets",
    "source_security",
];
const SCORECARDS: [&str; 4] = [
    "import_fidelity",
    "coverage_accounting",
    "reliability",
    "accuracy",
];
const IMPORT_FORMATS: [&str; 4] = ["sarif", "cyclonedx", "bun-audit", "yarn-audit"];

fn bench() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench")
}

fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn cases() -> Vec<Value> {
    read(&bench().join("manifest.json"))["cases"]
        .as_array()
        .unwrap()
        .clone()
}

fn word<'a>(case: &'a Value, name: &str) -> &'a str {
    case[name].as_str().unwrap_or_else(|| panic!("{case}"))
}

fn place(finding: &Value) -> Value {
    let path = finding["location"]["path"].as_str();
    let line = &finding["location"]["line"];
    path.map_or(finding["component"]["text"].clone(), |path| {
        format!("{path}:{line}").into()
    })
}

fn evaluate(case: &Value) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    fs::create_dir(&project).unwrap();
    let run = |words: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_forktail-doctor"))
            .current_dir(bench().join("cases"))
            .args(words)
            .arg("--project")
            .arg(&project)
            .arg("--data-dir")
            .arg(dir.path().join("data"))
            .output()
            .unwrap()
    };
    let options = case["options"].as_array().unwrap();
    let options = options.iter().map(|option| option.as_str().unwrap());
    let mut words = vec!["import", "--format", word(case, "format")];
    words.extend(["--input", word(case, "input")]);
    words.extend(options);
    if !run(&words).status.success() {
        return json!({"status": "refused", "findings": []});
    }
    let exported: Value = serde_json::from_slice(&run(&["export", "--latest"]).stdout).unwrap();
    let mut findings: Vec<_> = exported["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            json!({"rule": finding["rule_id"]["text"], "severity": finding["severity"],
                "place": place(finding), "version": finding["installed_version"]["text"], "category": finding["category"]})
        })
        .collect();
    findings.sort_by_key(Value::to_string);
    json!({"status": exported["run"]["status"], "findings": findings})
}

fn kept_records(expected: &Value, actual: &Value) -> (u64, u64) {
    let mut left = actual["findings"].as_array().unwrap().clone();
    let wanted = expected["findings"].as_array().unwrap();
    let mut kept = 0;
    for finding in wanted {
        if let Some(index) = left.iter().position(|other| other == finding) {
            left.remove(index);
            kept += 1;
        }
    }
    let added = left.len() as u64;
    (kept, wanted.len() as u64 + added)
}

fn score(cases: &[Value]) -> Value {
    let mut totals: BTreeMap<(&str, &str), (u64, u64)> = SCORECARDS
        .iter()
        .flat_map(|card| DOMAINS.iter().map(move |domain| ((*card, *domain), (0, 0))))
        .collect();
    for case in cases {
        let results: Vec<_> = (0..REPEATS).map(|_| evaluate(case)).collect();
        let actual = &results[0];
        let expected = &case["expected"];
        let (won, of) = match word(case, "scorecard") {
            "import_fidelity" => kept_records(expected, actual),
            "coverage_accounting" => (u64::from(expected["status"] == actual["status"]), 1),
            other => panic!("no way to score {other}"),
        };
        if won != of {
            eprintln!("{}: expected {expected}, found {actual}", word(case, "id"));
        }
        let is_stable = results.iter().all(|result| result == actual);
        let domain = word(case, "domain");
        for (card, won, of) in [
            (word(case, "scorecard"), won, of),
            ("reliability", u64::from(is_stable), 1),
        ] {
            let total = totals.get_mut(&(card, domain)).unwrap();
            total.0 += won;
            total.1 += of;
        }
    }
    let mut scorecard = json!({"manifest_version": 1, "repeats": REPEATS});
    for ((card, domain), (won, of)) in totals {
        let is_measured = of > 0;
        scorecard[card][domain] = json!({
            "state": if is_measured { "measured" } else { "unmeasured" },
            "numerator": won,
            "denominator": of,
            "value": is_measured.then(|| won as f64 / of as f64),
        });
    }
    scorecard
}

#[test]
fn the_scorecard_matches_the_committed_one() {
    let path = bench().join("scorecard.json");
    let measured = score(&cases());
    if env::var_os("WRITE_SCORECARD").is_some() {
        fs::write(&path, format!("{measured:#}\n")).unwrap();
    }
    assert_eq!(read(&path), measured, "{measured:#}");
}

#[test]
fn related_cases_share_a_split() {
    let mut splits: BTreeMap<String, String> = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for case in cases() {
        let split = word(&case, "split").to_string();
        assert!(["open", "heldout"].contains(&split.as_str()));
        let known = splits
            .entry(word(&case, "family").into())
            .or_insert(split.clone());
        assert_eq!(*known, split, "{case}");
        assert!(ids.insert(word(&case, "id").to_string()), "{case}");
    }
}

#[test]
fn imports_never_count_as_detection() {
    for case in cases() {
        let is_import = IMPORT_FORMATS.contains(&word(&case, "format"));
        assert!(
            !(is_import && word(&case, "scorecard") == "accuracy"),
            "{case}"
        );
    }
    let scorecard = read(&bench().join("scorecard.json"));
    for domain in DOMAINS {
        assert_eq!(scorecard["accuracy"][domain]["state"], "unmeasured");
        assert_eq!(scorecard["accuracy"][domain]["value"], Value::Null);
    }
}

#[test]
fn invented_and_lost_records_lower_the_score() {
    let row = |rule: &str| json!({"rule": rule});
    let expected = json!({"findings": [row("a"), row("b")]});
    let of = |findings: Value| kept_records(&expected, &json!({"findings": findings}));
    assert_eq!(of(json!([row("b"), row("a")])), (2, 2));
    assert_eq!(of(json!([row("a")])), (1, 2));
    assert_eq!(of(json!([row("a"), row("a"), row("b")])), (2, 3));
}
