use std::process::Command;
fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_forktail-doctor"))
}

#[test]
fn reports_metadata_without_claiming_a_scan() {
    let output = cli()
        .arg("inspect")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Cargo.toml"));
    assert!(text.contains("Security checks: not run"));
}
#[test]
fn distinguishes_invalid_input_from_usage_errors() {
    assert_eq!(
        cli()
            .args(["inspect", "does-not-exist"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        cli().arg("unknown").output().unwrap().status.code(),
        Some(2)
    );
}
