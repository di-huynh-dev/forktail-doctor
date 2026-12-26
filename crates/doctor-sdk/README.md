# Forktail Doctor SDK

The SDK reads saved project reports directly from Doctor's local database. It does not launch the CLI, start an HTTP server or run scanners. Use it from a Rust application, including a Tauri backend. Opening a data directory can initialize or migrate the SQLite database.

## Local development

For sibling checkouts of Forktail and Forktail Doctor, the dependency in `forktail/src-tauri/Cargo.toml` is

```toml
[dependencies]
forktail-doctor-sdk = { path = "../../forktail-doctor/crates/doctor-sdk" }
```

The package is available locally. No registry release is required. The SDK builds without Node, the dashboard or the HTTP transport.

```rust
use forktail_doctor_sdk::{Doctor, Error, Report, Result};
use std::path::Path;

fn current_report(data_dir: &Path, repo: &Path) -> Result<Option<Report>> {
    let doctor = Doctor::open(data_dir)?;
    match doctor.report_for_path(repo) {
        Ok(report) => Ok(Some(report)),
        Err(Error::NotFound(_)) => Ok(None),
        Err(error) => Err(error),
    }
}
```

Use the same data directory as the CLI's `--data-dir`. The repository path is a separate argument. A lookup does not register a project. Treat a missing report, an unassessed category and a category with zero open findings as different states.

- `Doctor::project_id(path)` resolves the CLI identifier for an existing directory.
- `doctor.projects()` lists known projects with the most recently checked first.
- `doctor.report(id)` and `doctor.report_for_path(path)` return the same serializable report as the local web app.
- `report.assessment` is evaluated at read time. `report.gate` is a recorded decision and can be absent.
- `report.summary["total"]` counts open findings. `report.findings` also includes set-aside entries. Filter on `is_open` for the open set.

From the repository root, run the [Rust example](examples/summary.rs) against a Doctor data directory.

```sh
cargo run --locked -p forktail-doctor-sdk --example summary -- /path/to/doctor-data
```

## Tauri integration

Register two commands on the host's backend. Choose the data directory in trusted native code and grant access only to windows that may read local reports. SQLite calls are synchronous, so dispatch them to a blocking worker. For example, a host can manage a cloned data-directory path as state.

```rust
use forktail_doctor_sdk::{Doctor, ProjectList, Report};
use std::path::PathBuf;

struct DoctorDir(PathBuf);

#[tauri::command]
async fn doctor_projects(dir: tauri::State<'_, DoctorDir>) -> Result<ProjectList, String> {
    let path = dir.inner().0.clone();
    tauri::async_runtime::spawn_blocking(move || Doctor::open(path)?.projects())
        .await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())
}

#[tauri::command]
async fn doctor_report(dir: tauri::State<'_, DoctorDir>, id: String) -> Result<Report, String> {
    let path = dir.inner().0.clone();
    tauri::async_runtime::spawn_blocking(move || Doctor::open(path)?.report(&id))
        .await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())
}
```

Register `DoctorDir` with `.manage(...)` and include the commands in the host's `tauri::generate_handler![...]`. The [TypeScript adapter](../../packages/api-client/src/index.ts) accepts the host's `invoke` function. It expects those command names and the same response types as HTTP. The adapter and types are private workspace packages. A separate checkout must link or bundle both packages before importing them.

```ts
import { invoke } from "@tauri-apps/api/core";
import { desktopClient } from "@doctor/api-client";

const doctor = desktopClient(invoke);
const { projects } = await doctor.projects();
if (projects[0]) {
  const report = await doctor.report(projects[0].id);
  console.log(report.assessment.coverage);
}
```

The host owns command registration and permissions. This repository builds no Tauri runtime.
