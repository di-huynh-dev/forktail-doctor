use std::{fs, path::Path, process::Command};

use serde_json::{Value, json};

const LOCK: &str = "# yarn lockfile v1\n\n\nleft@^1.0.0:\n  version \"1.0.0\"\n\nleft@^2.0.0:\n  version \"2.0.0\"\n";
const MANIFEST: &str =
    r#"{"dependencies": {"left": "^1.0.0"}, "optionalDependencies": {"left": "^2.0.0"}}"#;

fn assess(folder: &Path, format: &str) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"))
        .current_dir(folder)
        .args(["assess", "--lockfile", "yarn.lock", "--advisories"])
        .args(["advisories.json", "--format", format])
        .env_clear()
        .output()
        .unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (
        output.status.code(),
        text(output.stdout),
        text(output.stderr),
    )
}

fn advisories(fixed: &str) -> String {
    json!([{"id": "GHSA-aaaa-bbbb-0001", "aliases": ["CVE-2099-0001"], "affected": [{
        "package": {"ecosystem": "npm", "name": "left"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}])
    .to_string()
}

#[test]
fn local_advisories_tell_two_versions_of_a_package_apart() {
    let folder = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| fs::write(folder.path().join(name), text).unwrap();
    write("yarn.lock", LOCK);
    write("package.json", MANIFEST);
    write("advisories.json", &advisories("1.5.0"));
    let (code, text, _) = assess(folder.path(), "json");
    assert_eq!(code, Some(3));
    let report: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["maturity"], "preview");
    assert_eq!(report["is_complete"], true);
    let rows = report["detection"]["rows"].as_array().unwrap();
    let states: Vec<_> = rows
        .iter()
        .map(|row| json!([row["version"], row["state"], row["issues"]]))
        .collect();
    assert_eq!(
        json!(states),
        json!([
            [
                "1.0.0",
                "affected",
                [["CVE-2099-0001", "GHSA-aaaa-bbbb-0001"]]
            ],
            ["2.0.0", "not_affected", []]
        ])
    );
    let (_, text, _) = assess(folder.path(), "text");
    assert!(text.contains("affected  left 1.0.0"), "{text}");
    assert!(
        text.contains("does not show that a package is safe"),
        "{text}"
    );

    write("advisories.json", &advisories("0.9.0"));
    assert_eq!(assess(folder.path(), "json").0, Some(0));
    write("advisories.json", &advisories("soon"));
    let (code, text, _) = assess(folder.path(), "json");
    assert_eq!(code, Some(4));
    assert!(text.contains(r#""is_complete": false"#), "{text}");
    write(
        "yarn.lock",
        &LOCK.replace(
            "  version \"1.0.0\"\n",
            "  resolved \"https://registry.example/left.tgz\"\n",
        ),
    );
    write("advisories.json", &advisories("0.9.0"));
    let (code, text, _) = assess(folder.path(), "text");
    assert_eq!(code, Some(4));
    assert!(text.contains("unresolved  left unknown"), "{text}");
    write("advisories.json", "{}");
    let (code, _, error) = assess(folder.path(), "json");
    assert_eq!(code, Some(2));
    assert!(error.contains("--advisories"), "{error}");
}

#[test]
fn a_lockfile_without_packages_is_not_a_pass() {
    let folder = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| fs::write(folder.path().join(name), text).unwrap();
    write("yarn.lock", "# yarn lockfile v1\n");
    write("package.json", "{}");
    write("advisories.json", "[]");
    assert_eq!(assess(folder.path(), "text").0, Some(4));
}
