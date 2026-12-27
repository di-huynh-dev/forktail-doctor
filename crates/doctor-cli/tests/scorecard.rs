use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

use aws_lc_rs::digest::{Context, SHA256};
use doctor_core::detect::MATCHER;
use serde_json::{Value, json};

const REPEATS: usize = 3;
const SCORING_UNIT: u64 = 2;
const DOMAINS: [&str; 6] = [
    "container",
    "dependencies",
    "infrastructure",
    "secrets",
    "source_security",
    "unknown",
];
const SCORECARDS: [&str; 5] = [
    "import_fidelity",
    "inventory_completeness",
    "coverage_accounting",
    "reliability",
    "accuracy",
];
const IMPORT_FORMATS: [&str; 5] = ["sarif", "cyclonedx", "bun-audit", "yarn-audit", "npm-audit"];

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

fn inventory() -> Value {
    read(&bench().join("inventory/manifest.json"))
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

fn kept_records(expected: &Value, actual: &Value) -> BTreeMap<String, (u64, u64)> {
    let mut left = actual["findings"].as_array().unwrap().clone();
    let mut totals: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for finding in expected["findings"].as_array().unwrap() {
        let total = totals.entry(word(finding, "category").into()).or_default();
        total.1 += 1;
        if let Some(index) = left.iter().position(|other| other == finding) {
            left.remove(index);
            total.0 += 1;
        }
    }
    for invented in left {
        let category = word(&invented, "category").to_string();
        totals.entry(category).or_default().1 += 1;
    }
    totals
}

fn score_import(case: &Value, actual: &Value) -> BTreeMap<String, (u64, u64)> {
    let mut totals = kept_records(&case["expected"], actual);
    let was_read = actual["status"] != "refused";
    let total = totals.entry(word(case, "domain").into()).or_default();
    total.0 += u64::from(was_read);
    total.1 += 1;
    totals
}

fn read_inventory(case: &Value) -> Value {
    let folder = Path::new("inventory").join(word(case, "folder"));
    let output = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"))
        .current_dir(bench())
        .args(["inventory", "--format", "json", "--lockfile"])
        .arg(folder.join("yarn.lock"))
        .output()
        .unwrap();
    if !output.status.success() {
        return json!({"is_refused": true, "missing_edges": false, "components": []});
    }
    let found: Value = serde_json::from_slice(&output.stdout).unwrap();
    let found = &found["inventory"];
    let columns = inventory()["columns"].clone();
    let columns: Vec<_> = columns.as_array().unwrap().iter().collect();
    let components: Vec<_> = found["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|component| {
            let row = columns
                .iter()
                .map(|name| &component[name.as_str().unwrap()]);
            json!(row.collect::<Vec<_>>())
        })
        .collect();
    json!({"is_refused": false, "missing_edges": found["summary"]["missing_edges"], "components": components})
}

fn score_inventory(expected: &Value, actual: &Value) -> (u64, u64) {
    let mut left = actual["components"].as_array().unwrap().clone();
    let is_described = ["is_refused", "missing_edges"]
        .iter()
        .all(|name| expected[name] == actual[name]);
    let mut total = (u64::from(is_described), 1);
    for component in expected["components"].as_array().unwrap() {
        total.1 += 1;
        if let Some(index) = left.iter().position(|other| other == component) {
            left.remove(index);
            total.0 += 1;
        }
    }
    total.1 += left.len() as u64;
    total
}

fn heldout() -> Value {
    read(&bench().join("detection/heldout.json"))
}

fn detect(case: &Value) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: String| fs::write(dir.path().join(name), text).unwrap();
    write("yarn.lock", word(case, "lockfile").into());
    write("package.json", case["manifest"].to_string());
    write("advisories.json", case["advisories"].to_string());
    let output = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"))
        .current_dir(dir.path())
        .args(["assess", "--lockfile", "yarn.lock", "--advisories"])
        .args(["advisories.json", "--format", "json"])
        .env_clear()
        .output()
        .unwrap();
    let found: Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
    let rows = found["detection"]["rows"].as_array();
    let rows: Vec<_> = rows
        .into_iter()
        .flatten()
        .map(|row| json!([row["name"], row["version"], row["state"], row["issues"]]))
        .collect();
    json!({"code": output.status.code(), "rows": rows})
}

#[derive(Debug, Default, PartialEq)]
struct Detected {
    components: u64,
    right: u64,
    accounted: u64,
    affected: u64,
    true_positive: u64,
    false_positive: u64,
    false_negative: u64,
    true_negative: u64,
    unresolved: u64,
    unresolved_right: u64,
    invented: u64,
    false_clear: u64,
}

fn ids(group: &Value) -> BTreeSet<&str> {
    let ids = group.as_array().into_iter().flatten();
    ids.map(|id| id.as_str().unwrap()).collect()
}

fn find_partner(
    group: usize,
    links: &[Vec<usize>],
    taken: &mut [Option<usize>],
    tried: &mut BTreeSet<usize>,
) -> bool {
    for &other in &links[group] {
        if !tried.insert(other) {
            continue;
        }
        let is_free = match taken[other] {
            None => true,
            Some(holder) => find_partner(holder, links, taken, tried),
        };
        if is_free {
            taken[other] = Some(group);
            return true;
        }
    }
    false
}

fn matched_groups(expected: &Value, found: &Value) -> (u64, u64, u64) {
    let groups = |row: &Value| row.as_array().cloned().unwrap_or_default();
    let (expected, found) = (groups(expected), groups(found));
    let links: Vec<Vec<usize>> = expected
        .iter()
        .map(|group| {
            let shares = |other: &Value| !ids(group).is_disjoint(&ids(other));
            (0..found.len())
                .filter(|index| shares(&found[*index]))
                .collect()
        })
        .collect();
    let mut taken = vec![None; found.len()];
    let pairs = (0..expected.len())
        .filter(|group| find_partner(*group, &links, &mut taken, &mut BTreeSet::new()))
        .count();
    let left = |all: usize| (all - pairs) as u64;
    (pairs as u64, left(found.len()), left(expected.len()))
}

fn count_detected(total: &mut Detected, expected: &Value, actual: &Value) {
    let expected = expected.as_array().unwrap();
    let mut left = actual["rows"].as_array().unwrap().clone();
    let mut needs_attention = false;
    for row in expected {
        let same = |other: &Value| other[0] == row[0] && other[1] == row[1];
        let found = left.iter().position(same).map(|index| left.remove(index));
        let state = found
            .as_ref()
            .map_or("", |found| found[2].as_str().unwrap());
        let is_right = found.as_ref() == Some(row);
        total.components += 1;
        total.right += u64::from(is_right);
        total.accounted += u64::from(found.is_some());
        needs_attention |= row[2] != "not_affected";
        total.false_clear += u64::from(row[2] != "not_affected" && state == "not_affected");
        let reported = found.as_ref().map_or(&Value::Null, |found| &found[3]);
        let (matched, extra, missing) = matched_groups(&row[3], reported);
        total.true_positive += matched;
        total.false_positive += extra;
        total.false_negative += missing;
        match row[2].as_str().unwrap() {
            "affected" => total.affected += 1,
            "unresolved" => {
                total.unresolved += 1;
                total.unresolved_right += u64::from(is_right);
            }
            "not_affected" => total.true_negative += u64::from(is_right),
            other => panic!("unknown label {other}"),
        }
    }
    total.invented += left.len() as u64;
    for row in &left {
        total.false_positive += matched_groups(&Value::Null, &row[3]).1;
    }
    total.false_clear += u64::from(needs_attention && actual["code"] == 0);
}

fn measure_detection() -> (Detected, u64, u64) {
    let known = heldout();
    let cases = known["cases"].as_array().unwrap();
    let mut total = Detected::default();
    let mut stable = 0;
    for case in cases {
        let results: Vec<_> = (0..REPEATS).map(|_| detect(case)).collect();
        let before = total.right;
        count_detected(&mut total, &case["expected"], &results[0]);
        if total.right - before != case["expected"].as_array().unwrap().len() as u64 {
            eprintln!(
                "{}: expected {}, found {}",
                word(case, "id"),
                case["expected"],
                results[0]
            );
        }
        stable += u64::from(results.iter().all(|result| *result == results[0]));
    }
    (total, stable, cases.len() as u64)
}

fn dataset(version: &Value, scope: &str, samples: usize, files: BTreeSet<PathBuf>) -> Value {
    let mut context = Context::new(&SHA256);
    for file in files {
        context.update(&fs::read(file).unwrap());
    }
    let digest = context.finish();
    let digest: String = digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    json!({"version": version, "scope": scope, "samples": samples, "sha256": digest})
}

fn datasets(cases: &[Value]) -> Value {
    let manifest = bench().join("manifest.json");
    let mut files = BTreeSet::from([manifest.clone()]);
    for entry in fs::read_dir(bench().join("cases")).unwrap() {
        files.insert(entry.unwrap().path());
    }
    let reports = dataset(
        &read(&manifest)["version"],
        "Synthetic reports of other tools",
        cases.len(),
        files,
    );
    let known = inventory();
    let labelled = known["cases"].as_array().unwrap();
    let mut files = BTreeSet::from([bench().join("inventory/manifest.json")]);
    for case in labelled {
        let folder = bench().join("inventory").join(word(case, "folder"));
        files.extend(["package.json", "yarn.lock"].map(|name| folder.join(name)));
    }
    let locks = dataset(
        &known["version"],
        word(&known, "scope"),
        labelled.len(),
        files,
    );
    let known = heldout();
    let detection = dataset(
        &known["version"],
        word(&known, "scope"),
        known["cases"].as_array().unwrap().len(),
        BTreeSet::from([bench().join("detection/heldout.json")]),
    );
    json!({"reports": reports, "inventory": locks, "independent_detection": detection})
}

fn score(cases: &[Value]) -> Value {
    let mut totals: BTreeMap<(&str, String), (u64, u64)> = SCORECARDS
        .iter()
        .flat_map(|card| {
            DOMAINS
                .iter()
                .map(move |domain| ((*card, domain.to_string()), (0, 0)))
        })
        .collect();
    for case in cases {
        let results: Vec<_> = (0..REPEATS).map(|_| evaluate(case)).collect();
        let actual = &results[0];
        let expected = &case["expected"];
        let domain = word(case, "domain");
        let card = word(case, "scorecard");
        let found = match card {
            "import_fidelity" => score_import(case, actual),
            "coverage_accounting" => {
                let is_right = expected["status"] == actual["status"];
                BTreeMap::from([(domain.to_string(), (u64::from(is_right), 1))])
            }
            other => panic!("no way to score {other}"),
        };
        if found.values().any(|(won, of)| won != of) {
            eprintln!("{}: expected {expected}, found {actual}", word(case, "id"));
        }
        let is_stable = results.iter().all(|result| result == actual);
        let stable = BTreeMap::from([(domain.to_string(), (u64::from(is_stable), 1))]);
        let card = SCORECARDS.iter().find(|name| **name == card).unwrap();
        for (card, found) in [(*card, found), ("reliability", stable)] {
            for (domain, (won, of)) in found {
                let total = totals.get_mut(&(card, domain)).unwrap();
                total.0 += won;
                total.1 += of;
            }
        }
    }
    for case in inventory()["cases"].as_array().unwrap() {
        let results: Vec<_> = (0..REPEATS).map(|_| read_inventory(case)).collect();
        let actual = &results[0];
        let found = score_inventory(case, actual);
        if found.0 != found.1 {
            eprintln!("{}: expected {case}, found {actual}", word(case, "id"));
        }
        let is_stable = results.iter().all(|result| result == actual);
        let stable = (u64::from(is_stable), 1);
        for (card, (won, of)) in [("inventory_completeness", found), ("reliability", stable)] {
            let total = totals.get_mut(&(card, "dependencies".into())).unwrap();
            total.0 += won;
            total.1 += of;
        }
    }
    let (found, stable, samples) = measure_detection();
    let whole = (found.right, found.components + found.invented);
    for (card, (won, of)) in [("accuracy", whole), ("reliability", (stable, samples))] {
        let total = totals.get_mut(&(card, "dependencies".into())).unwrap();
        total.0 += won;
        total.1 += of;
    }
    let ratio = |won: u64, of: u64| (of > 0).then_some(won as f64 / of as f64);
    let detection = json!({
        "ecosystem": "yarn_classic",
        "matcher": MATCHER,
        "scoring_unit": SCORING_UNIT,
        "exact_rows": found.right,
        "affected_components": found.affected,
        "precision": ratio(found.true_positive, found.true_positive + found.false_positive),
        "recall": ratio(found.true_positive, found.true_positive + found.false_negative),
        "true_positive": found.true_positive,
        "false_positive": found.false_positive,
        "false_negative": found.false_negative,
        "true_negative": found.true_negative,
        "unresolved": found.unresolved,
        "unresolved_right": found.unresolved_right,
        "components": found.components,
        "accounted": found.accounted,
        "invented": found.invented,
        "false_clear": found.false_clear,
    });
    let is_detection_measured = DOMAINS
        .iter()
        .all(|domain| totals[&("accuracy", domain.to_string())].1 > 0);
    let mut scorecard = json!({
        "manifest_version": 1,
        "repeats": REPEATS,
        "datasets": datasets(cases),
        "detection": detection,
        "independent_detection": if is_detection_measured { "measured" } else { "preview" },
    });
    for ((card, domain), (won, of)) in totals {
        let is_measured = of > 0;
        scorecard[card][domain] = json!({
            "state": if is_measured { "measured" } else { "unmeasured" },
            "numerator": won,
            "denominator": of,
            "value": is_measured.then_some(won as f64 / of as f64),
        });
    }
    scorecard
}

#[test]
fn the_scorecard_matches_the_committed_one() {
    let path = bench().join("scorecard.json");
    let measured = score(&cases()).to_string();
    let measured: Value = serde_json::from_str(&measured).unwrap();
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
    assert_eq!(scorecard["independent_detection"], "preview");
    for domain in DOMAINS.iter().filter(|name| **name != "dependencies") {
        assert_eq!(scorecard["accuracy"][domain]["state"], "unmeasured");
        assert_eq!(scorecard["accuracy"][domain]["value"], Value::Null);
    }
}

#[test]
fn the_held_out_set_is_large_enough_and_meets_the_targets() {
    let known = heldout();
    let cases = known["cases"].as_array().unwrap();
    let mut ids = BTreeSet::new();
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for case in cases {
        assert!(ids.insert(word(case, "id")), "{}", word(case, "id"));
        assert_eq!(word(case, "split"), "heldout");
        *kinds.entry(word(case, "kind")).or_default() += 1;
        let states: BTreeSet<_> = case["expected"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row[2].as_str().unwrap())
            .collect();
        let kind = match (states.contains("unresolved"), states.contains("affected")) {
            (true, _) => "incomplete",
            (false, true) => "positive",
            (false, false) => "benign",
        };
        assert_eq!(word(case, "kind"), kind, "{}", word(case, "id"));
    }
    for (kind, least) in [("positive", 100), ("benign", 100), ("incomplete", 30)] {
        assert!(kinds[kind] >= least, "{kinds:?}");
    }
    let detection = &read(&bench().join("scorecard.json"))["detection"];
    assert!(detection["recall"].as_f64().unwrap() >= 0.9);
    assert!(detection["precision"].as_f64().unwrap() >= 0.95);
    assert_eq!(detection["accounted"], detection["components"]);
    assert_eq!(detection["false_clear"], 0);
}

#[test]
fn a_wrong_answer_lowers_the_detection_score() {
    let expected = json!([
        ["a", "1.0.0", "affected", [["X"]]],
        ["b", "1.0.0", "not_affected", []],
        ["c", null, "unresolved", []]
    ]);
    let of = |code: u8, rows: Value| {
        let mut total = Detected::default();
        count_detected(&mut total, &expected, &json!({"code": code, "rows": rows}));
        total
    };
    let right = Detected {
        components: 3,
        right: 3,
        accounted: 3,
        affected: 1,
        true_positive: 1,
        true_negative: 1,
        unresolved: 1,
        unresolved_right: 1,
        ..Detected::default()
    };
    assert_eq!(of(3, expected.clone()), right);
    let refused = of(2, json!([]));
    assert_eq!((refused.accounted, refused.false_negative), (0, 1));
    let wrong = of(
        0,
        json!([
            ["a", "1.0.0", "not_affected", []],
            ["b", "1.0.0", "affected", [["X"]]],
            ["c", null, "not_affected", []],
            ["d", "1.0.0", "affected", [["X"]]]
        ]),
    );
    assert_eq!((wrong.false_positive, wrong.false_negative), (2, 1));
    assert_eq!((wrong.false_clear, wrong.invented), (3, 1));
    let other_issue = of(3, json!([["a", "1.0.0", "affected", [["Y"]]]]));
    assert_eq!(other_issue.false_negative, 1);
}

#[test]
fn groups_are_matched_one_to_one_on_the_same_package() {
    let of = |expected: Value, found: Value| matched_groups(&expected, &found);
    let two = json!([["A"], ["B"]]);
    assert_eq!(of(two.clone(), two.clone()), (2, 0, 0));
    assert_eq!(of(json!([["A"]]), two.clone()), (1, 1, 0), "extra");
    assert_eq!(of(two.clone(), json!([["B"]])), (1, 0, 1), "missing");
    assert_eq!(of(json!([["A", "B"]]), two.clone()), (1, 1, 0), "split");
    assert_eq!(of(two, json!([["A", "B"]])), (1, 0, 1), "merged");
    let chain = of(json!([["A", "B"], ["A"]]), json!([["A"], ["B"]]));
    assert_eq!(chain, (2, 0, 0));
    let expected = json!([["a", "1.0.0", "affected", [["X"], ["Y"]]]]);
    let mut total = Detected::default();
    let found = json!({"code": 3, "rows": [["a", "1.0.0", "affected", [["X", "Z"]]]]});
    count_detected(&mut total, &expected, &found);
    let groups = (
        total.true_positive,
        total.false_positive,
        total.false_negative,
    );
    assert_eq!((groups, total.right, total.accounted), ((1, 0, 1), 0, 1));
}

#[test]
fn the_release_run_describes_the_current_matcher_and_data() {
    let run = read(&bench().join("detection/release-run.json"));
    let scorecard = read(&bench().join("scorecard.json"));
    let data = &scorecard["datasets"]["independent_detection"];
    assert_eq!(run["dataset_sha256"], data["sha256"]);
    assert_eq!(run["matcher"], MATCHER);
    assert_eq!(run["scoring_unit"], SCORING_UNIT);
    assert_eq!(run["is_blind"], false);
    assert_eq!(run["identical_results"], run["cases"]);
    assert!(run["repeats"].as_u64().unwrap() >= 3);
    for name in [
        "commit",
        "platform",
        "median_ms",
        "p95_ms",
        "peak_memory_mib",
    ] {
        assert!(!run[name].is_null(), "{name}");
    }
}

#[test]
fn invented_and_lost_records_lower_the_score() {
    let row = |rule: &str| json!({"rule": rule, "category": "secrets"});
    let case = json!({"domain": "secrets", "expected": {"findings": [row("a"), row("b")]}});
    let of = |status: &str, findings: Value| {
        score_import(&case, &json!({"status": status, "findings": findings}))["secrets"]
    };
    assert_eq!(of("complete", json!([row("b"), row("a")])), (3, 3));
    assert_eq!(of("complete", json!([row("a")])), (2, 3));
    assert_eq!(
        of("complete", json!([row("a"), row("a"), row("b")])),
        (3, 4)
    );
    let benign = json!({"domain": "secrets", "expected": {"findings": []}});
    let refused = json!({"status": "refused", "findings": []});
    assert_eq!(score_import(&benign, &refused)["secrets"], (0, 1));
}

#[test]
fn a_missing_invented_or_misread_package_lowers_the_inventory_score() {
    let of = |components: Value, missing_edges: bool| {
        let expected = json!({"is_refused": false, "missing_edges": false,
            "components": [["a", "1.0.0"], ["b", "1.0.0"]]});
        let actual =
            json!({"is_refused": false, "missing_edges": missing_edges, "components": components});
        score_inventory(&expected, &actual)
    };
    let all = json!([["b", "1.0.0"], ["a", "1.0.0"]]);
    assert_eq!(of(all.clone(), false), (3, 3));
    assert_eq!(of(all, true), (2, 3));
    assert_eq!(of(json!([["a", "1.0.0"]]), false), (2, 3));
    assert_eq!(of(json!([["a", "1.0.0"], ["b", "2.0.0"]]), false), (2, 4));
}

#[test]
fn component_accounting_is_separate_from_detection_and_scope_counts() {
    let contract = read(&bench().join("inventory/contract.json"));
    for case in contract["cases"].as_array().unwrap() {
        let assessed = case["assessed"].as_u64().unwrap();
        let excluded = case["excluded"].as_u64().unwrap();
        if let Some(total) = case["expected"].as_u64() {
            assert_eq!(
                total,
                contract["inventory"].as_array().unwrap().len() as u64
            );
            assert_eq!(
                total,
                assessed + excluded + case["unresolved"].as_u64().unwrap()
            );
            assert_eq!(
                case["scope_complete"],
                assessed > 0 && assessed == total - excluded
            );
        } else {
            assert!(case["unresolved"].is_null());
            assert_eq!(case["scope_complete"], false);
        }
    }
}
