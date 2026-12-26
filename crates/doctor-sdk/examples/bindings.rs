//! Regenerate the public TypeScript contract with pnpm generate.
use forktail_doctor_sdk::{ProjectList, Report};
use std::{fs, path::Path};
use ts_rs::{Config, TS};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packages/types/src/generated");
    if out.exists() {
        fs::remove_dir_all(&out)?;
    }
    let config = Config::default()
        .with_out_dir(&out)
        .with_large_int("number");
    ProjectList::export_all(&config)?;
    Report::export_all(&config)?;
    Ok(())
}
