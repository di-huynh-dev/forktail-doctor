<p align="center">
  <img src="docs/brand/forktail-doctor.png" width="112" height="112" alt="Forktail Doctor mark" />
</p>

<h1 align="center">Forktail Doctor</h1>

<p align="center">Local security review for the repositories you maintain.</p>

<p align="center">
  <strong>English</strong> · <a href="README.vi.md">Tiếng Việt</a> ·
  <a href="docs/user-guide.md">User guide</a> ·
  <a href="crates/doctor-sdk/README.md">Rust SDK</a> ·
  <a href="bench/README.md">Benchmarks</a>
</p>

Forktail Doctor brings findings, coverage and follow-up into one local workspace. Use the CLI to run installed tools or import their reports, the dashboard to decide what to fix, and the gate to evaluate a specific revision against your release policy. The app stores history on your machine and requires no account.

Doctor works on its own. [Forktail](https://github.com/di-huynh-dev/forktail) is the companion desktop Git client for repository management and pull request review.

## Quick start

Install Git, stable Rust, Node.js 24 and pnpm 11.25.0. From a checkout of this repo, build the executable and load the bundled sample report into a separate local data directory.

```sh
pnpm install --frozen-lockfile
pnpm build
cargo build --release --locked

./target/release/forktail-doctor import --project . --data-dir ../forktail-doctor-demo-data \
  --format sarif --input fixtures/sample.sarif
./target/release/forktail-doctor web --project . --data-dir ../forktail-doctor-demo-data
```

Open the loopback address printed by the CLI. The demo imports a sample report and does not need external scanners. Use a new directory for your first demo. Run the commands from the repo root and use `forktail-doctor.exe` on Windows. See the [build options](docs/user-guide.md#development) for a CLI-only build.

## What Doctor supports

| Area | Available today |
| --- | --- |
| Dependency assessment | Run installed Yarn, Bun or npm audit for [supported lockfiles](docs/user-guide.md#scanning-a-project). The independent offline matcher is a **preview** for Yarn Classic and a supplied npm OSV snapshot. |
| Source code and secrets | Run installed Semgrep and Gitleaks or import reports. Coverage records missing tools, failed checks and gaps. |
| Container and infrastructure | Import relevant SARIF reports. |
| OSV-Scanner comparison | Import a saved JSON report with run metadata and compare it with a Doctor assessment when revision, scope, lockfile and advisory data align. The adapter is a **preview**. |
| Review and follow-up | Review Findings, Coverage and Fix Center. Keep decisions and compare reports over time. A verified fix needs evidence from a later comparable check. |
| Policy and monitoring | Declare the scopes a gate requires. Save offline assessments with snapshot metadata and reassess a saved inventory when new data is supplied and the scheduled command runs. |

## Common workflows

- **Check a repository.** Open the [scan guide](docs/user-guide.md#scanning-a-project) for supported tools, network behavior and expected coverage. Start with Coverage before interpreting a finding count.
- **Assess dependencies offline.** Supply a Yarn Classic lockfile, its manifest and an npm OSV advisory file. Save the assessment with its snapshot metadata to make it available in the dashboard. [Offline assessment](docs/user-guide.md#offline-dependency-assessment-preview)
- **Compare or gate a revision.** Align revision, scope and advisory data before comparing providers. For a release decision, declare the required scopes and choose the applicable policy. [OSV-Scanner comparison](docs/user-guide.md#comparing-with-osv-scanner) · [Release checks](docs/user-guide.md#checking-a-change)
- **Understand accuracy.** The benchmark separates import fidelity, inventory coverage and labelled detection. Published matcher results apply to the measured Yarn Classic profiles and synthetic fixtures. [Benchmark methods and results](bench/README.md)

## Data and privacy

Reports and history are stored in local SQLite. Use `--data-dir` to select another location. The built-in Yarn Classic assessment reads a file you supply. Online audits, advisory lookup and default rule downloads have their own network requirements. Review the [data and tool details](docs/user-guide.md#your-data) before configuring them.

[Development and tests](docs/user-guide.md#development) · [Apache License 2.0](LICENSE)
