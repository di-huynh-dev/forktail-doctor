use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::OnceLock,
};

use serde_json::{Value, json};

const TOOLS: [&str; 5] = ["yarn", "bun", "npm", "gitleaks", "semgrep"];
const MARKER: &str = "SYNTHETIC-PRIVATE-NAME";

fn write_tool(folder: &Path, name: &str) {
    fs::create_dir_all(folder).unwrap();
    if cfg!(windows) {
        let script = "@echo off\r\n>\"%FAKE_DIR%\\%~n0.args\" echo %*\r\ncd > \"%FAKE_DIR%\\%~n0.cwd\"\r\ndir /b /a > \"%FAKE_DIR%\\%~n0.files\"\r\nif exist package.json copy package.json \"%FAKE_DIR%\\%~n0.manifest\" >nul\r\nif exist package-lock.json copy package-lock.json \"%FAKE_DIR%\\%~n0.lock\" >nul\r\nif exist \"%FAKE_DIR%\\%~n0.slow\" \"%SystemRoot%\\System32\\ping.exe\" -n 6 127.0.0.1 >nul\r\ntype \"%FAKE_DIR%\\%~n0.out\"\r\nset /p CODE=<\"%FAKE_DIR%\\%~n0.code\"\r\nexit /b %CODE%\r\n";
        fs::write(folder.join(format!("{name}.cmd")), script).unwrap();
        return;
    }
    let script = "#!/bin/sh\nPATH=/bin:/usr/bin\nlog=\"$FAKE_DIR/$(basename \"$0\")\"\necho \"$*\" > \"$log.args\"\npwd > \"$log.cwd\"\nls -A > \"$log.files\"\n[ -f package.json ] && cp package.json \"$log.manifest\"\n[ -f package-lock.json ] && cp package-lock.json \"$log.lock\"\n[ -f \"$log.slow\" ] && sleep 5\ncat \"$log.out\"\nexit \"$(cat \"$log.code\")\"\n";
    let path = folder.join(name);
    fs::write(&path, script).unwrap();
    make_runnable(&path);
}

#[cfg(unix)]
fn make_runnable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(not(unix))]
fn make_runnable(_: &Path) {}

fn tools() -> &'static Path {
    static FOLDER: OnceLock<tempfile::TempDir> = OnceLock::new();
    let folder = FOLDER.get_or_init(|| {
        let folder = tempfile::tempdir().unwrap();
        for name in TOOLS {
            write_tool(&folder.path().join(name), name);
        }
        write_tool(&folder.path().join("planted"), "gitleaks");
        folder
    });
    folder.path()
}

fn git_folder() -> PathBuf {
    let name = if cfg!(windows) { "git.exe" } else { "git" };
    let path = env::var_os("PATH").unwrap();
    env::split_paths(&path)
        .find(|folder| folder.join(name).is_file())
        .unwrap()
}

struct Desk(tempfile::TempDir);

impl Desk {
    fn new() -> Self {
        tools();
        let desk = Self(tempfile::tempdir().unwrap());
        for name in ["app", "fake", "home"] {
            fs::create_dir(desk.path(name)).unwrap();
        }
        desk.answer("yarn", &yarn(&[]), 0);
        desk.answer("bun", "{}", 0);
        desk.answer("npm", &npm(0, &[]), 0);
        desk.answer("gitleaks", &sarif("gitleaks", &[], false), 0);
        desk.answer("semgrep", &sarif("Semgrep OSS", &[], true), 0);
        desk
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.path("app").join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn answer(&self, tool: &str, output: &str, code: u8) {
        fs::write(self.path("fake").join(format!("{tool}.out")), output).unwrap();
        fs::write(
            self.path("fake").join(format!("{tool}.code")),
            code.to_string(),
        )
        .unwrap();
    }

    fn log(&self, tool: &str, what: &str) -> Option<String> {
        fs::read_to_string(self.path("fake").join(format!("{tool}.{what}"))).ok()
    }

    fn git(&self, words: &[&str]) {
        let output = Command::new(git_folder().join("git"))
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.com",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(words)
            .current_dir(self.path("app"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output.stderr));
    }

    fn yarn_project(&self) {
        self.write(
            "package.json",
            &json!({"name": MARKER, "scripts": {"preinstall": "exit 9"},
            "dependencies": {"left": "^1.0.0"}, "devDependencies": {"right": "^2.0.0"}})
            .to_string(),
        );
        self.write("yarn.lock", "# yarn lockfile v1\n\n\nleft@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/left/-/left-1.0.0.tgz#a\"\n\nright@^2.0.0:\n  version \"2.0.0\"\n  resolved \"https://registry.npmjs.org/right/-/right-2.0.0.tgz#b\"\n");
        self.write("src/a.js", "let a = 1;\n");
    }

    fn command(&self, tools_on_path: &[&str], words: &[&str]) -> Command {
        let folders = tools_on_path.iter().map(|name| match *name {
            "git" => git_folder(),
            name if Path::new(name).is_absolute() => name.into(),
            name => tools().join(name),
        });
        let mut command = Command::new(env!("CARGO_BIN_EXE_forktail-doctor"));
        command
            .args(words)
            .arg("--data-dir")
            .arg(self.path("data"))
            .arg("--project")
            .arg(self.path("app"))
            .env("PATH", env::join_paths(folders).unwrap())
            .env("FAKE_DIR", self.path("fake"))
            .env("HOME", self.path("home"))
            .env("USERPROFILE", self.path("home"))
            .env_remove("XDG_CONFIG_HOME");
        for (name, _) in env::vars_os() {
            let lower = name.to_string_lossy().to_lowercase();
            if lower.starts_with("npm_config_") || lower.starts_with("pnpm_config_") {
                command.env_remove(name);
            }
        }
        command
    }

    fn scan(&self, tools_on_path: &[&str], extra: &[&str]) -> (Option<i32>, Value) {
        let words = [&["scan", "--format", "json"], extra].concat();
        let output = self.command(tools_on_path, &words).output().unwrap();
        let value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{}", text(&output.stderr)));
        (output.status.code(), value)
    }

    fn scan_text(&self, tools_on_path: &[&str], extra: &[&str]) -> String {
        let words = [&["scan"], extra].concat();
        let output = self.command(tools_on_path, &words).output().unwrap();
        text(&output.stdout)
    }

    fn run(&self, words: &[&str]) -> Output {
        self.command(&[], words).output().unwrap()
    }
}

const ALL: [&str; 6] = ["yarn", "bun", "npm", "gitleaks", "semgrep", "git"];

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn yarn(found: &[(&str, u64, &str, &str)]) -> String {
    let mut counts = serde_json::Map::new();
    let mut lines = Vec::new();
    for (name, id, severity, version) in found {
        let count = counts.get(*severity).and_then(Value::as_u64).unwrap_or(0);
        counts.insert(severity.to_string(), (count + 1).into());
        lines.push(json!({"type": "auditAdvisory", "data": {"advisory": {"id": id, "module_name": name,
            "severity": severity, "title": "Synthetic issue", "url": format!("https://github.com/advisories/GHSA-aaaa-bbbb-{id:04}"),
            "cves": [format!("CVE-2026-{id:04}")], "vulnerable_versions": format!("<{version}.{id}.0"),
            "patched_versions": format!(">={version}.{id}.0"),
            "findings": [{"version": format!("{version}.0.0"), "paths": [name]}]}}}).to_string());
    }
    lines.push(
        json!({"type": "auditSummary", "data": {"vulnerabilities": counts, "totalDependencies": 2}})
            .to_string(),
    );
    lines.join("\n")
}

fn npm(total: usize, found: &[(&str, u64, &str, &str)]) -> String {
    let found: serde_json::Map<_, _> = found
        .iter()
        .map(|(name, id, severity, range)| {
            let via = json!({"source": id, "name": name, "dependency": name, "title": "Synthetic issue",
                "url": format!("https://github.com/advisories/GHSA-aaaa-bbbb-{id:04}"),
                "severity": severity, "range": range});
            (name.to_string(), json!({"name": name, "severity": severity, "via": [via]}))
        })
        .collect();
    json!({"auditReportVersion": 2, "vulnerabilities": found,
        "metadata": {"dependencies": {"total": total}}})
    .to_string()
}

fn sent_to_npm(desk: &Desk) -> Vec<String> {
    let lock: Value = serde_json::from_str(&desk.log("npm", "lock").unwrap()).unwrap();
    let packages = lock["packages"].as_object().unwrap();
    let mut sent: Vec<_> = packages
        .iter()
        .filter(|(place, _)| !place.is_empty())
        .map(|(_, package)| {
            let part = |name: &str| package[name].as_str().unwrap().to_string();
            format!("{}@{}", part("name"), part("version"))
        })
        .collect();
    sent.sort_unstable();
    sent
}

fn sarif(tool: &str, results: &[(&str, &str)], states_success: bool) -> String {
    let results: Vec<_> = results
        .iter()
        .map(|(rule, path)| {
            json!({"ruleId": rule, "level": "error", "partialFingerprints": {"place": path},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": 3}}}]})
        })
        .collect();
    let mut run =
        json!({"tool": {"driver": {"name": tool, "rules": [{"id": "one"}]}}, "results": results});
    if states_success {
        run["invocations"] = json!([{"executionSuccessful": true}]);
    }
    json!({"version": "2.1.0", "runs": [run]}).to_string()
}

fn check<'a>(report: &'a Value, category: &str) -> &'a Value {
    let checks = report["coverage"].as_array().unwrap();
    let found = checks.iter().find(|check| check["category"] == category);
    found.unwrap_or_else(|| panic!("{category}: {report:#}"))
}

fn is_left_behind(desk: &Desk) -> bool {
    let entries = fs::read_dir(desk.path("data")).unwrap();
    entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .any(|name| name.starts_with("scan-"))
}

#[test]
fn one_command_scans_and_says_what_to_do_first() {
    let desk = Desk::new();
    desk.yarn_project();
    desk.write(".gitignore", "ignored.txt\n");
    desk.write("ignored.txt", "x");
    desk.git(&["init", "-q"]);
    desk.git(&["add", "."]);
    desk.git(&["commit", "-qm", "one"]);
    let found = [
        ("left", 1, "high", "1"),
        ("left", 2, "critical", "1"),
        ("right", 3, "critical", "2"),
    ];
    desk.answer("yarn", &yarn(&found), 24);
    desk.answer(
        "gitleaks",
        &sarif("gitleaks", &[("api-key", "src/a.js")], false),
        0,
    );
    desk.answer(
        "semgrep",
        &sarif("Semgrep OSS", &[("rules.eval", "src/a.js")], true),
        1,
    );

    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(3));
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["revision"].as_str().unwrap().len(), 40);
    assert_eq!(report["has_uncommitted_changes"], false);
    let summary = &report["summary"];
    assert_eq!(summary["dependencies"]["critical"], 2);
    assert_eq!(summary["dependencies"]["high"], 1);
    assert_eq!(summary["secrets"]["unknown"], 1);
    assert_eq!(summary["source_security"]["unknown"], 1);
    assert_eq!(summary["total"]["critical"], 2);
    let steps = report["steps"].as_array().unwrap();
    let first = &steps[0];
    assert_eq!(first["kind"], "update_package");
    assert_eq!(first["subject"], "left");
    assert_eq!(first["installed"], "1.0.0");
    assert_eq!(first["target"]["version"], "1.2.0");
    assert_eq!(first["target"]["source"], "reported_fix");
    assert_eq!(first["target"]["is_major"], false);
    assert_eq!(
        first["advisories"],
        json!(["CVE-2026-0002", "CVE-2026-0001"])
    );
    assert_eq!(steps.len(), 4);
    assert_eq!(steps[1]["kind"], "remove_secret");
    assert_eq!(steps[1]["places"], json!(["src/a.js:3"]));
    for category in ["dependencies", "source_security", "secrets"] {
        let state = &check(&report, category)["state"];
        let expected = if category == "dependencies" {
            "unconfirmed"
        } else {
            "checked"
        };
        assert_eq!(state, expected, "{category}");
    }
    for category in ["infrastructure", "container"] {
        assert_eq!(check(&report, category)["state"], "not_scanned");
    }

    assert_eq!(desk.log("yarn", "args").unwrap().trim(), "audit --json");
    let manifest = desk.log("yarn", "manifest").unwrap();
    assert!(!manifest.contains(MARKER) && !manifest.contains("preinstall"));
    let files = desk.log("yarn", "files").unwrap();
    let mut files: Vec<_> = files.split_whitespace().collect();
    files.sort_unstable();
    assert_eq!(files, ["package.json", "yarn.lock"]);
    let seen = desk.log("gitleaks", "files").unwrap();
    assert!(seen.contains("src") && !seen.contains("ignored.txt"));
    assert!(!seen.split_whitespace().any(|name| name == ".git"));
    assert!(
        desk.log("gitleaks", "args")
            .unwrap()
            .contains("--redact=100")
    );
    let semgrep = desk.log("semgrep", "args").unwrap();
    assert!(semgrep.contains("--metrics=off") && semgrep.contains("p/default"));
    for tool in ["yarn", "gitleaks", "semgrep"] {
        let folder = desk.log(tool, "cwd").unwrap();
        assert!(!Path::new(folder.trim()).starts_with(desk.path("app").canonicalize().unwrap()));
        assert!(!Path::new(folder.trim()).exists(), "{folder}");
    }
    assert!(!is_left_behind(&desk));

    let shown = desk.scan_text(&ALL, &["--online"]);
    for part in [
        "Security summary",
        "critical 2, high 1",
        "What to do first",
        "Update left 1.0.0 to 1.2.0 or later",
        "severity unknown, reported as level error",
        "CVE-2026-0002",
        "Coverage",
        "Since the previous scan",
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    let summary = shown.find("  dependencies:").unwrap();
    assert!(
        summary < shown.find("  source security:").unwrap(),
        "{shown}"
    );
    let stored = desk.run(&["findings", "--format", "json"]);
    let stored: Value = serde_json::from_slice(&stored.stdout).unwrap();
    assert_eq!(stored["total"], 5);
}

#[test]
fn nothing_is_sent_without_permission() {
    let desk = Desk::new();
    desk.yarn_project();
    let (code, report) = desk.scan(&ALL, &[]);
    assert_eq!(code, Some(4));
    assert_eq!(desk.log("yarn", "args"), None);
    assert_eq!(desk.log("semgrep", "args"), None);
    assert!(desk.log("gitleaks", "args").is_some());
    let dependencies = check(&report, "dependencies");
    assert_eq!(dependencies["state"], "not_scanned");
    let detail = dependencies["detail"].as_str().unwrap();
    assert!(
        detail.contains("2 package names") && detail.contains("--online"),
        "{detail}"
    );
    let detail = check(&report, "source_security")["detail"]
        .as_str()
        .unwrap();
    assert!(
        detail.contains("--rules") && detail.contains("--online"),
        "{detail}"
    );
    assert_eq!(report["revision"], Value::Null);
}

#[test]
fn local_rules_need_no_network_and_reveal_no_path() {
    let desk = Desk::new();
    desk.write("a.js", "x");
    fs::create_dir(desk.path("rules")).unwrap();
    fs::write(desk.path("rules").join("one.yaml"), "rules: []\n").unwrap();
    let rules = desk.path("rules");
    let (_, report) = desk.scan(&ALL, &["--rules", rules.to_str().unwrap()]);
    assert_eq!(check(&report, "source_security")["state"], "checked");
    let args = desk.log("semgrep", "args").unwrap();
    assert!(args.contains("--config ../rules"), "{args}");
    assert!(!args.contains(rules.to_str().unwrap()), "{args}");
    let missing = desk.path("nowhere");
    let words = ["scan", "--rules", missing.to_str().unwrap()];
    assert_ne!(desk.run(&words).status.code(), Some(0));
}

#[test]
fn a_missing_or_broken_tool_is_never_a_clean_result() {
    let desk = Desk::new();
    desk.yarn_project();
    let (code, report) = desk.scan(&["git"], &["--online"]);
    assert_eq!(code, Some(4));
    for category in ["dependencies", "source_security", "secrets"] {
        let check = check(&report, category);
        assert_eq!(check["state"], "not_scanned");
        assert!(check["detail"].as_str().unwrap().contains("not installed"));
    }
    desk.answer("yarn", r#"{"type":"error","data":"offline"}"#, 1);
    desk.answer("gitleaks", "", 1);
    desk.answer("semgrep", &sarif("Semgrep OSS", &[], true), 2);
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(4));
    for category in ["dependencies", "source_security", "secrets"] {
        assert_eq!(check(&report, category)["state"], "failed", "{category}");
    }
    assert_eq!(report["steps"], json!([]));
    let shown = desk.scan_text(&ALL, &["--online"]);
    assert!(shown.contains("failed"), "{shown}");
    assert!(shown.contains("does not show that the project is free of problems"));
    assert!(!shown.to_lowercase().contains("clean"), "{shown}");
}

#[test]
fn private_package_names_are_never_sent() {
    let private = [
        "left@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://npm.private.example/left.tgz#a\"\n",
        "left@^1.0.0:\n  version \"1.0.0\"\n",
    ];
    for lock in private {
        let desk = Desk::new();
        desk.yarn_project();
        desk.write("yarn.lock", &format!("# yarn lockfile v1\n\n\n{lock}"));
        let (code, report) = desk.scan(&ALL, &["--online"]);
        assert_eq!(code, Some(4));
        assert_eq!(desk.log("yarn", "args"), None);
        let detail = check(&report, "dependencies")["detail"].as_str().unwrap();
        assert!(detail.contains("public registry"), "{detail}");
    }
    let desk = Desk::new();
    desk.yarn_project();
    desk.write(".npmrc", "registry=https://npm.private.example/\n");
    desk.scan(&ALL, &["--online"]);
    assert_eq!(desk.log("yarn", "args"), None);
    for lock in [
        r#"{"workspaces": {"": {}}, "packages": {"left": ["left@1.0.0", "https://npm.private.example/left.tgz", {}, "x"]}}"#,
        r#"{"workspaces": {"": {}}, "packages": {"ui": ["ui@workspace:packages/ui"]}}"#,
    ] {
        let desk = Desk::new();
        desk.write("package.json", "{}");
        desk.write("bun.lock", lock);
        desk.scan(&ALL, &["--online"]);
        assert_eq!(desk.log("bun", "args"), None);
    }
}

#[test]
fn a_bun_project_is_checked() {
    let desk = Desk::new();
    desk.write("package.json", r#"{"dependencies": {"left": "^1.0.0"}}"#);
    desk.write(
        "bun.lock",
        r#"{"workspaces": {"": {}}, "packages": {"left": ["left@1.0.0", "", {}, "x"],}}"#,
    );
    let report = json!({"left": [{"id": 1, "title": "Synthetic issue", "severity": "high",
        "url": "https://github.com/advisories/GHSA-aaaa-bbbb-0001", "vulnerable_versions": "<1.4.0"}]});
    desk.answer("bun", &report.to_string(), 1);
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(0));
    assert_eq!(check(&report, "dependencies")["tool"], "bun audit");
    let target = &report["steps"][0]["target"];
    assert_eq!(target["version"], "1.4.0");
    assert_eq!(target["source"], "outside_affected_range");
}

const NPM_LOCK: &str = r#"{"name": "SYNTHETIC-PRIVATE-NAME", "lockfileVersion": 3, "packages": {
    "": {"name": "SYNTHETIC-PRIVATE-NAME", "workspaces": ["web"], "dependencies": {"left": "^1.0.0"}},
    "web": {"name": "@acme/SYNTHETIC-PRIVATE-NAME", "version": "1.0.0", "devDependencies": {"left": "^2.0.0", "hidden": "1"}},
    "node_modules/@acme/SYNTHETIC-PRIVATE-NAME": {"resolved": "web", "link": true},
    "node_modules/left": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/left/-/left-1.0.0.tgz"},
    "web/node_modules/left": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/left/-/left-2.0.0.tgz", "dev": true},
    "node_modules/hidden": {"version": "1.0.0", "resolved": "https://npm.private.example/hidden/-/hidden-1.0.0.tgz"}}}"#;

#[test]
fn an_npm_project_with_workspaces_is_checked() {
    let desk = Desk::new();
    desk.write(
        "package.json",
        r#"{"name": "SYNTHETIC-PRIVATE-NAME", "workspaces": ["web"], "dependencies": {"left": "^1.0.0"}}"#,
    );
    desk.write(
        "web/package.json",
        r#"{"devDependencies": {"left": "^2.0.0", "hidden": "1"}}"#,
    );
    desk.write("package-lock.json", NPM_LOCK);
    desk.answer("npm", &npm(2, &[("left", 1, "high", "<1.4.0")]), 1);
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(0));
    let dependencies = check(&report, "dependencies");
    assert_eq!(dependencies["tool"], "npm audit");
    assert_eq!(dependencies["state"], "incomplete");
    assert_eq!(dependencies["checked"], 2);
    assert_eq!(dependencies["skipped"], 1);
    let detail = dependencies["detail"].as_str().unwrap();
    assert!(detail.contains("not sent"), "{detail}");
    let step = &report["steps"][0];
    assert_eq!(step["subject"], "left");
    assert_eq!(step["installed"], "1.0.0");
    assert_eq!(step["target"]["version"], "1.4.0");
    assert_eq!(sent_to_npm(&desk), ["left@1.0.0", "left@2.0.0"]);
    let args = desk.log("npm", "args").unwrap();
    for part in [
        "--package-lock-only",
        "--ignore-scripts",
        "registry.npmjs.org",
    ] {
        assert!(args.contains(part), "{args}");
    }
    let files = desk.log("npm", "files").unwrap();
    assert_eq!(
        files.split_whitespace().collect::<Vec<_>>(),
        ["package-lock.json", "package.json"]
    );
    for what in ["lock", "manifest"] {
        let sent = desk.log("npm", what).unwrap();
        assert!(!sent.contains(MARKER) && !sent.contains("hidden"), "{sent}");
    }
}

#[test]
fn a_pnpm_project_is_checked_with_npm() {
    let desk = Desk::new();
    desk.write("package.json", r#"{"dependencies": {"left": "^1.0.0"}}"#);
    desk.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left:\n        specifier: ^1.0.0\n        version: 1.0.0\n\npackages:\n\n  left@1.0.0:\n    resolution: {integrity: sha512-a==}\n\nsnapshots:\n\n  left@1.0.0: {}\n");
    desk.answer("npm", &npm(1, &[]), 0);
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(0));
    let dependencies = check(&report, "dependencies");
    assert_eq!(dependencies["state"], "checked");
    assert_eq!(dependencies["tool"], "npm audit");
    assert_eq!(sent_to_npm(&desk), ["left@1.0.0"]);

    fs::write(
        desk.path("home").join(".npmrc"),
        "registry=https://npm.private.example/\n",
    )
    .unwrap();
    fs::remove_file(desk.path("fake").join("npm.args")).unwrap();
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(4));
    assert_eq!(check(&report, "dependencies")["state"], "not_scanned");
    assert_eq!(desk.log("npm", "args"), None);
}

#[test]
fn npm_that_leaves_packages_out_or_fails_is_not_a_finished_check() {
    let desk = Desk::new();
    desk.write("package.json", r#"{"dependencies": {"left": "^1.0.0"}}"#);
    desk.write("package-lock.json", r#"{"lockfileVersion": 3, "packages": {"": {"dependencies": {"left": "^1.0.0"}},
        "node_modules/left": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/left/-/left-1.0.0.tgz"}}}"#);
    let state = |desk: &Desk| {
        let (_, report) = desk.scan(&ALL, &["--online"]);
        check(&report, "dependencies")["state"].clone()
    };
    desk.answer("npm", &npm(0, &[]), 0);
    assert_eq!(state(&desk), "incomplete");
    desk.answer("npm", r#"{"message": "offline", "error": {}}"#, 1);
    assert_eq!(state(&desk), "failed");
    desk.answer("npm", &npm(1, &[]), 0);
    assert_eq!(state(&desk), "checked");
}

#[test]
fn package_files_that_a_lockfile_does_not_cover_are_a_gap() {
    let desk = Desk::new();
    desk.write("package.json", r#"{"dependencies": {"left": "^1.0.0"}}"#);
    desk.write("package-lock.json", r#"{"lockfileVersion": 3, "packages": {"": {"dependencies": {"left": "^1.0.0"}},
        "node_modules/left": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/left/-/left-1.0.0.tgz"}}}"#);
    desk.write(
        "tools/package.json",
        r#"{"dependencies": {"right": "^1.0.0"}}"#,
    );
    desk.write("empty/package.json", "{}");
    desk.answer("npm", &npm(1, &[]), 0);
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(4));
    let gaps: Vec<_> = report["coverage"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|check| check["category"] == "dependencies" && check["state"] == "not_scanned")
        .collect();
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    let detail = gaps[0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("tools") && !detail.contains("empty"),
        "{detail}"
    );
}

#[test]
fn a_program_inside_the_project_is_never_run() {
    let desk = Desk::new();
    desk.write("a.js", "x");
    let planted = desk.path("app").join("node_modules/.bin");
    write_tool(&planted, "gitleaks");
    let planted = planted.to_str().unwrap();
    let (_, report) = desk.scan(&[planted], &[]);
    assert_eq!(desk.log("gitleaks", "args"), None);
    assert_eq!(check(&report, "secrets")["state"], "not_scanned");
}

#[test]
fn a_second_scan_shows_what_changed_and_respects_decisions() {
    let desk = Desk::new();
    desk.yarn_project();
    let first = [("left", 1, "high", "1"), ("left", 2, "critical", "1")];
    desk.answer("yarn", &yarn(&first), 24);
    let secret = [("api-key", "src/a.js")];
    desk.answer("gitleaks", &sarif("gitleaks", &secret, false), 0);
    let (_, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(report["changes"]["dependencies"], Value::Null);

    desk.answer(
        "yarn",
        &yarn(&[("left", 2, "critical", "1"), ("right", 3, "low", "2")]),
        24,
    );
    desk.answer("gitleaks", &sarif("gitleaks", &[], false), 0);
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(3));
    let changes = &report["changes"];
    assert_eq!(
        changes["dependencies"],
        json!({"new": 1, "still_reported": 1, "absent_in_comparable": 0, "resolved": 0, "no_longer_reported": 1})
    );
    assert_eq!(changes["secrets"]["absent_in_comparable"], 1);
    assert_eq!(changes["secrets"]["resolved"], 1);

    let finding = report["steps"][0]["findings"][0].as_str().unwrap();
    let words = [
        "decide",
        "--finding",
        finding,
        "--disposition",
        "false-positive",
        "--reason",
        "Not used",
    ];
    assert!(desk.run(&words).status.success());
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(0));
    assert_eq!(report["set_aside"], 1);
    assert_eq!(report["summary"]["total"]["critical"], 0);
}

#[test]
fn only_a_provably_complete_scan_verifies_an_updated_package() {
    let npm_project = |desk: &Desk, version: &str| {
        desk.write("package.json", r#"{"dependencies": {"left": "^1.0.0"}}"#);
        desk.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left:\n        specifier: ^1.0.0\n        version: VERSION\n\npackages:\n\n  left@VERSION:\n    resolution: {integrity: sha512-a==}\n\nsnapshots:\n\n  left@VERSION: {}\n".replace("VERSION", version).as_str());
    };
    let mark = |desk: &Desk, finding: &str| {
        let words = ["decide", "--finding", finding, "--reason", "Updated"];
        let words = [&words[..], &["--disposition", "verified-fixed"]].concat();
        desk.run(&words).status.code()
    };

    let desk = Desk::new();
    npm_project(&desk, "1.0.0");
    desk.answer("npm", &npm(1, &[("left", 1, "high", "<1.4.0")]), 1);
    let (_, report) = desk.scan(&ALL, &["--online"]);
    let finding = report["steps"][0]["findings"][0].as_str().unwrap();
    assert_eq!(mark(&desk, finding), Some(2));
    desk.answer("npm", &npm(0, &[]), 0);
    desk.scan(&ALL, &["--online"]);
    assert_eq!(mark(&desk, finding), Some(2));
    desk.answer("npm", &npm(1, &[]), 0);
    let (_, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(check(&report, "dependencies")["state"], "checked");
    assert_eq!(mark(&desk, finding), Some(2));
    npm_project(&desk, "1.4.0");
    let (_, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(check(&report, "dependencies")["state"], "checked");
    assert_eq!(mark(&desk, finding), Some(0));

    let desk = Desk::new();
    desk.yarn_project();
    desk.answer("yarn", &yarn(&[("left", 1, "high", "1")]), 8);
    let (_, report) = desk.scan(&ALL, &["--online"]);
    let finding = report["steps"][0]["findings"][0].as_str().unwrap();
    desk.answer("yarn", &yarn(&[]), 0);
    let (_, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(check(&report, "dependencies")["state"], "unconfirmed");
    assert_eq!(mark(&desk, finding), Some(2));
}

#[test]
fn a_tool_that_takes_too_long_is_stopped() {
    let desk = Desk::new();
    desk.write("a.js", "x");
    fs::write(desk.path("fake").join("gitleaks.slow"), "").unwrap();
    let started = std::time::Instant::now();
    let (code, report) = desk.scan(&ALL, &["--timeout", "1"]);
    assert!(started.elapsed().as_secs() < 5);
    assert_eq!(code, Some(4));
    let secrets = check(&report, "secrets");
    assert_eq!(secrets["state"], "failed");
    assert!(
        secrets["detail"]
            .as_str()
            .unwrap()
            .contains("longer than 1 seconds")
    );
}

#[test]
fn every_lockfile_is_accounted_for() {
    let desk = Desk::new();
    desk.yarn_project();
    for name in ["package.json", "yarn.lock"] {
        let copy = fs::read_to_string(desk.path("app").join(name)).unwrap();
        desk.write(&format!("site/{name}"), &copy);
    }
    desk.write("tool/package-lock.json", "{}");
    desk.write("server/go.sum", "");
    desk.write("mono/package.json", r#"{"workspaces": ["a"]}"#);
    desk.write("mono/yarn.lock", "# yarn lockfile v1\n");
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(4));
    let mut found: Vec<_> = report["coverage"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|check| check["category"] == "dependencies")
        .map(|check| {
            (
                check["scope"].as_str().unwrap(),
                check["state"].as_str().unwrap(),
            )
        })
        .collect();
    found.sort_unstable();
    assert_eq!(
        found,
        [
            ("mono", "not_scanned"),
            ("project", "unconfirmed"),
            ("server", "not_scanned"),
            ("site", "unconfirmed"),
            ("tool", "not_scanned"),
        ]
    );
}

#[test]
fn finished_checks_without_findings_make_no_safety_claim() {
    let desk = Desk::new();
    desk.write("a.js", "x");
    let shown = desk.scan_text(&ALL, &["--online"]);
    assert!(
        shown.contains("The checks that ran reported nothing"),
        "{shown}"
    );
    assert!(shown.contains("does not show that the project is free of problems"));
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(0));
    assert_eq!(check(&report, "dependencies")["state"], "nothing_to_check");
}

#[test]
fn a_folder_that_git_ignores_is_still_scanned() {
    let desk = Desk::new();
    desk.write("a.js", "x");
    fs::write(desk.0.path().join(".gitignore"), "app\n").unwrap();
    let output = Command::new(git_folder().join("git"))
        .args(["init", "-q"])
        .current_dir(desk.0.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    let (_, report) = desk.scan(&ALL, &[]);
    assert_eq!(check(&report, "secrets")["state"], "checked");
    assert!(desk.log("gitleaks", "files").unwrap().contains("a.js"));
}

#[test]
fn dependencies_without_a_lockfile_are_a_gap() {
    let desk = Desk::new();
    desk.write("package.json", r#"{"dependencies": {"left": "^1.0.0"}}"#);
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(4));
    let dependencies = check(&report, "dependencies");
    assert_eq!(dependencies["state"], "not_scanned");
    let detail = dependencies["detail"].as_str().unwrap();
    assert!(detail.contains("no lockfile"), "{detail}");
    assert_eq!(report["summary"]["dependencies"], Value::Null);
}

#[test]
fn a_decision_does_not_hide_a_finding_that_became_worse() {
    let desk = Desk::new();
    desk.yarn_project();
    desk.answer("yarn", &yarn(&[("left", 1, "high", "1")]), 8);
    let (_, report) = desk.scan(&ALL, &["--online"]);
    let finding = report["steps"][0]["findings"][0].as_str().unwrap();
    let words = [
        "decide",
        "--finding",
        finding,
        "--disposition",
        "false-positive",
        "--reason",
        "Not used",
    ];
    assert!(desk.run(&words).status.success());
    desk.answer("yarn", &yarn(&[("left", 1, "critical", "1")]), 16);
    let (code, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(code, Some(3));
    assert_eq!(report["set_aside"], 0);
}

#[test]
fn a_scan_without_packages_says_so_before_anything_else() {
    let desk = Desk::new();
    desk.yarn_project();
    let shown = desk.scan_text(&ALL, &[]);
    assert!(
        shown.starts_with("Dependencies were not scanned, so known issues in your packages are missing from this result."),
        "{shown}"
    );
    assert!(
        shown.contains("yarn audit sends 2 package names"),
        "{shown}"
    );
    let shown = desk.scan_text(&ALL, &["--offline"]);
    assert!(shown.starts_with("Dependencies were not"), "{shown}");
    let shown = desk.scan_text(&ALL, &["--online"]);
    assert!(shown.starts_with("Security summary"), "{shown}");
    let output = desk
        .command(&ALL, &["scan", "--online", "--offline"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", text(&output.stderr));
}

#[test]
fn a_development_server_open_to_the_network_comes_first() {
    let desk = Desk::new();
    desk.yarn_project();
    let found = [
        ("left", 1, "critical", "1"),
        ("left", 2, "critical", "1"),
        ("vite", 3, "critical", "2"),
    ];
    let lock = fs::read_to_string(desk.path("app").join("yarn.lock")).unwrap();
    desk.write("yarn.lock", &lock.replace("right", "vite"));
    desk.write(
        "package.json",
        r#"{"dependencies": {"left": "^1.0.0"}, "devDependencies": {"vite": "^2.0.0"}}"#,
    );
    desk.answer("yarn", &yarn(&found), 16);
    let (_, report) = desk.scan(&ALL, &["--online"]);
    assert_eq!(report["steps"][0]["subject"], "left");
    assert_eq!(report["steps"][0]["exposed_at"], Value::Null);

    desk.write(
        "vite.config.ts",
        "export default {\n  server: { host: true },\n};\n",
    );
    let (_, report) = desk.scan(&ALL, &["--online"]);
    let first = &report["steps"][0];
    assert_eq!(first["subject"], "vite");
    assert_eq!(first["dependency_use"], "development");
    assert_eq!(first["exposed_at"], "vite.config.ts:2");
    let shown = desk.scan_text(&ALL, &["--online"]);
    assert!(
        shown.contains("vite.config.ts:2 opens the development server to the network"),
        "{shown}"
    );
}

#[test]
fn a_key_that_every_visitor_gets_is_not_called_a_secret() {
    let desk = Desk::new();
    let key = format!("AIza{}", "x".repeat(35));
    desk.write("web.env", &format!("A=1\n\nVITE_FIREBASE_API_KEY={key}\n"));
    desk.write("server.env", &format!("A=1\n\nSERVER_API_KEY={key}\n"));
    let found = [("api-key", "web.env"), ("api-key", "server.env")];
    desk.answer("gitleaks", &sarif("gitleaks", &found, false), 0);
    let (_, report) = desk.scan(&ALL, &[]);
    let steps = report["steps"].as_array().unwrap();
    let shown: Vec<_> = steps
        .iter()
        .map(|step| (step["kind"].as_str().unwrap(), step["places"].clone()))
        .collect();
    assert_eq!(
        shown,
        [
            ("remove_secret", json!(["server.env:3"])),
            ("check_public_key", json!(["web.env:3"])),
        ]
    );
    assert_eq!(report["summary"]["secrets"]["unknown"], 2);
    let shown = desk.scan_text(&ALL, &[]);
    assert!(
        shown.contains("Check the public key found by api-key"),
        "{shown}"
    );
    assert!(!report.to_string().contains(&key) && !shown.contains(&key));
    for entry in fs::read_dir(desk.path("data")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = fs::read(&path).unwrap();
            let is_kept = bytes.windows(key.len()).any(|part| part == key.as_bytes());
            assert!(!is_kept, "{}", path.display());
        }
    }
}
