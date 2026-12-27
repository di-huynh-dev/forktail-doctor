#![cfg(all(feature = "scan", unix))]

use std::{
    ffi::OsString,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use doctor_core::{
    import::{ImportContext, ImportOptions, ReportFormat, import_report},
    input::{Limits, read_report},
    model::Category,
    store::Store,
};
use forktail_doctor_sdk::{
    Choice, Disposition, Doctor, Error, Offer, Progress, ScanOptions, Watch,
};

const REPORT: &str = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[{"ruleId":"api-key","partialFingerprints":{"place":"a"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.env"},"region":{"startLine":1}}}]}]}]}"#;
const LOCK: &str = "# yarn lockfile v1\n\n\nleft@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/left/-/left-1.0.0.tgz#a\"\n";

struct Desk(tempfile::TempDir);

impl Desk {
    fn new() -> Self {
        let desk = Self(tempfile::tempdir().unwrap());
        for name in ["app", "tools"] {
            fs::create_dir(desk.path(name)).unwrap();
        }
        fs::write(desk.path("app/a.env"), "KEY=synthetic\n").unwrap();
        let manifest = r#"{"dependencies":{"left":"^1.0.0"}}"#;
        fs::write(desk.path("app/package.json"), manifest).unwrap();
        fs::write(desk.path("app/yarn.lock"), LOCK).unwrap();
        desk
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn tool(&self, name: &str, script: &str) {
        let path = self.path("tools").join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn options(&self) -> ScanOptions {
        let mut path = OsString::from(self.path("tools"));
        path.push(":/bin:/usr/bin");
        ScanOptions {
            search_path: Some(path),
            is_embedded: true,
            ..ScanOptions::default()
        }
    }

    fn doctor(&self) -> Doctor {
        Doctor::open(self.path("data")).unwrap()
    }
}

fn is_running(id: &str) -> bool {
    let mut command = Command::new("kill");
    let status = command.args(["-0", id]).stderr(Stdio::null()).status();
    status.unwrap().success()
}

fn wait_for(path: &Path) -> String {
    let started = Instant::now();
    loop {
        match fs::read_to_string(path) {
            Ok(text) if text.ends_with('\n') => return text.trim().into(),
            _ if started.elapsed() > Duration::from_secs(20) => panic!("nothing was written"),
            _ => thread::sleep(Duration::from_millis(20)),
        }
    }
}

#[test]
fn an_application_can_preview_scan_and_decide() {
    let desk = Desk::new();
    desk.tool("gitleaks", &format!("cat <<'END'\n{REPORT}\nEND"));
    desk.tool("yarn", "exit 9");
    let (app, options) = (desk.path("app"), desk.options());
    let mut doctor = desk.doctor();
    let preview = doctor.preview_scan(&app, &options).unwrap();
    let offer = Offer::Packages {
        tool: "yarn audit",
        names: 1,
    };
    assert_eq!(preview.offers, [offer]);
    assert_eq!(preview.tools, ["yarn audit", "Gitleaks"]);
    let missing: Vec<_> = preview.gaps.iter().map(|gap| gap.tool.as_deref()).collect();
    assert_eq!(missing, [Some("Semgrep")]);
    assert!(doctor.projects().unwrap().projects.is_empty());

    let seen = Mutex::new(Vec::new());
    let watch = Watch {
        is_cancelled: &AtomicBool::new(false),
        on_progress: &|step| seen.lock().unwrap().push(step),
    };
    let report = doctor.scan(&app, &options, false, &watch).unwrap();
    let steps = [
        Progress::Started("Gitleaks"),
        Progress::Finished("Gitleaks"),
    ];
    assert_eq!(*seen.lock().unwrap(), steps);
    assert_eq!(report.findings.len(), 1);
    let rows = report.coverage.iter();
    let details: Vec<_> = rows.filter_map(|row| row.detail.as_deref()).collect();
    assert!(
        !details.iter().any(|detail| detail.contains("--")),
        "{details:?}"
    );

    let finding = report.findings[0].id.as_str();
    let choice = Choice {
        disposition: Disposition::FalsePositive,
        reason: "Synthetic",
        actor: "someone",
        expires_at: None,
    };
    let project = &report.project.id;
    doctor.decide(project, finding, &choice).unwrap();
    let unknown = doctor.decide(project, "f-0000000000000000", &choice);
    assert!(matches!(unknown, Err(Error::NotFound(_))));
    let report = doctor.report_for_path(&app).unwrap();
    assert!(!report.findings[0].is_open);
    assert_eq!(report.set_aside, 1);
}

#[test]
fn a_newer_report_replaces_the_row_of_the_scan_it_follows() {
    let desk = Desk::new();
    desk.tool("gitleaks", &format!("cat <<'END'\n{REPORT}\nEND"));
    let (app, options) = (desk.path("app"), desk.options());
    let watch = Watch {
        is_cancelled: &AtomicBool::new(false),
        on_progress: &|_| {},
    };
    let before = desk.doctor().scan(&app, &options, false, &watch).unwrap();
    assert_eq!(before.counted.len(), 1);

    let mut store = Store::open(&desk.path("data")).unwrap();
    let project = Store::describe_project(&app).unwrap();
    let path = desk.path("report.sarif");
    fs::write(&path, REPORT.replace("api-key", "other-key")).unwrap();
    let context = ImportContext {
        root: &project.approved_root,
        project_id: project.id.clone(),
        imported_at: jiff::Timestamp::now(),
        options: ImportOptions {
            category: Some(Category::Secrets),
            scope: Some(before.counted[0].scope.clone()),
            ..Default::default()
        },
    };
    let bytes = read_report(&path, &Limits::DEFAULT).unwrap();
    let batch = import_report(&bytes, ReportFormat::Sarif, &context, &Limits::DEFAULT).unwrap();
    store.save_import(&project, &batch).unwrap();

    let doctor = desk.doctor();
    let report = doctor.report_for_path(&app).unwrap();
    let list = doctor.projects().unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule, "other-key");
    for (counted, coverage) in [
        (&report.counted, &report.coverage),
        (&list.projects[0].counted, &list.projects[0].coverage),
    ] {
        assert_eq!(counted.len(), 1);
        assert!(counted[0].at > before.counted[0].at);
        let rows = coverage
            .iter()
            .filter(|row| row.category == Category::Secrets);
        let times: Vec<_> = rows.map(|row| row.at).collect();
        assert_eq!(times, [Some(counted[0].at)]);
    }
}

#[test]
fn a_cancelled_scan_stops_every_process_and_stores_nothing() {
    let desk = Desk::new();
    let marker = desk.path("child");
    let script = format!("sleep 60 &\necho $! > '{}'\nwait", marker.display());
    desk.tool("gitleaks", &script);
    let (app, options) = (desk.path("app"), desk.options());
    let is_cancelled = AtomicBool::new(false);
    let (result, child) = thread::scope(|scope| {
        let scan = scope.spawn(|| {
            let watch = Watch {
                is_cancelled: &is_cancelled,
                on_progress: &|_| {},
            };
            desk.doctor().scan(&app, &options, false, &watch).map(drop)
        });
        let child = wait_for(&marker);
        assert!(is_running(&child));
        is_cancelled.store(true, Ordering::Relaxed);
        (scan.join().unwrap(), child)
    });
    assert_eq!(result, Err(Error::Cancelled));
    let is_stopped = (0..100).any(|_| {
        thread::sleep(Duration::from_millis(20));
        !is_running(&child)
    });
    assert!(is_stopped);
    assert!(desk.doctor().projects().unwrap().projects.is_empty());
    let mut left = fs::read_dir(desk.path("data")).unwrap().flatten();
    assert!(!left.any(|entry| entry.file_name().to_string_lossy().starts_with("scan-")));
}

#[test]
fn a_tool_that_takes_too_long_is_explained_without_command_line_hints() {
    let desk = Desk::new();
    desk.tool("gitleaks", "sleep 60");
    let options = ScanOptions {
        timeout: Duration::from_millis(200),
        ..desk.options()
    };
    let watch = Watch {
        is_cancelled: &AtomicBool::new(false),
        on_progress: &|_| {},
    };
    let mut doctor = desk.doctor();
    let report = doctor
        .scan(desk.path("app"), &options, false, &watch)
        .unwrap();
    let mut details = report.coverage.iter().filter_map(|row| row.detail.as_ref());
    let slow = details.find(|detail| detail.contains("took longer"));
    let slow = slow.expect("the slow tool is reported");
    assert!(slow.ends_with("was stopped"), "{slow}");
}
