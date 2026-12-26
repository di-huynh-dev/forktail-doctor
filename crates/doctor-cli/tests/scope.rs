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
