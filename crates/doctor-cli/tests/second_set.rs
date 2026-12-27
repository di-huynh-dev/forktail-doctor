use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use aws_lc_rs::digest::{SHA256, digest};
use serde_json::{Value, json};

const CUT_AFTER_A_NAME: &str = "rawversion-08";

fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/detection/set-2")
}

fn read(name: &str) -> Value {
    serde_json::from_slice(&fs::read(folder().join(name)).unwrap()).unwrap()
}

fn assess(case: &Value) -> (Option<i32>, Value) {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: String| fs::write(dir.path().join(name), text).unwrap();
    write("yarn.lock", case["lockfile"].as_str().unwrap().into());
    write("package.json", case["manifest"].to_string());
    write("advisories.json", case["advisories"].to_string());
    let output = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"))
        .current_dir(dir.path())
        .args(["assess", "--lockfile", "yarn.lock", "--advisories"])
        .args(["advisories.json", "--format", "json"])
        .env_clear()
        .output()
        .unwrap();
    (
        output.status.code(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

fn sorted(mut rows: Vec<Value>) -> Vec<Value> {
    for row in &mut rows {
        for group in row[3].as_array_mut().unwrap() {
            group
                .as_array_mut()
                .unwrap()
                .sort_by_key(ToString::to_string);
        }
        row[3]
            .as_array_mut()
            .unwrap()
            .sort_by_key(ToString::to_string);
    }
    rows.sort_by_key(ToString::to_string);
    rows
}

#[test]
fn every_package_of_the_second_set_gets_its_labelled_answer() {
    let known = read("heldout-2.json");
    let mut different = Vec::new();
    for case in known["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let (code, report) = assess(case);
        let rows = report["detection"]["rows"].as_array();
        let rows = rows.into_iter().flatten().map(|row| {
            json!([row["name"], row["version"], row["state"], row["issues"], {
                "source": row["source"], "raw_version": row["raw_version"], "is_complete": row["is_complete"]}])
        });
        let expected = case["expected"].as_array().unwrap().clone();
        let exit = match case["kind"].as_str().unwrap() {
            "benign" => [0].as_slice(),
            "positive" => &[3],
            _ => &[3, 4],
        };
        if sorted(rows.collect()) != sorted(expected) || !exit.contains(&code.unwrap()) {
            different.push((id.to_string(), code, report["error"]["code"].clone()));
        }
    }
    let refused = (CUT_AFTER_A_NAME.into(), Some(2), "INVALID_RECORD".into());
    assert_eq!(different, [refused]);
}

#[test]
fn the_first_run_names_this_set_and_keeps_its_result() {
    let run = read("first-run.json");
    let bytes = fs::read(folder().join("heldout-2.json")).unwrap();
    let digest: String = digest(&SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(run["dataset_sha256"], digest);
    assert_eq!(run["is_blind"], true);
    let doctor = &run["tools"]["doctor"];
    assert_eq!(doctor["identical_results"], doctor["cases"]);
    assert_eq!(doctor["incomplete_with_exit_0"], 0);
    let supported = &doctor["supported"];
    assert_eq!(supported["accounted"], supported["components"]);
    assert_eq!(
        (&doctor["full"]["accounted"], &doctor["full"]["components"]),
        (&364.into(), &366.into())
    );
    assert_eq!(doctor["differences"].as_array().unwrap().len(), 1);
    assert_eq!(doctor["differences"][0]["case"], CUT_AFTER_A_NAME);
}
