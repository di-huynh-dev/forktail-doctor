mod args;
mod assessment;
mod crosscheck;
mod dashboard;
mod desk;
mod evidence;
mod monitor;
mod net;
mod output;
mod release;
mod review;
mod scan;
mod scope;
mod trust;
#[cfg(feature = "web")]
mod web;

use std::{env, ffi::OsString, path::PathBuf, process::ExitCode};

use args::Args;
use output::{Failure, Outcome};

fn help() -> String {
    let web = if cfg!(feature = "web") {
        "Web app
  web        [--port N]
             Shows the stored results in your browser, for reading only. It answers only
             on this computer, at an address that changes every time. Stop it with Ctrl+C

"
    } else {
        ""
    };
    format!("Forktail Doctor

Usage: forktail-doctor inspect [DIRECTORY]
       forktail-doctor COMMAND [OPTIONS]
       forktail-doctor --version

inspect lists root manifests and checks for a .git marker. No security checks are run.
Inventory reads a local Yarn Classic lockfile. Nothing is sent over the network
unless you allow it with scan --online or monitor add-advisories.

{web}Scan
  scan       [--online | --offline] [--rules PATH] [--all] [--timeout SECONDS]
             [--format text|json]
             Runs the security tools installed on this computer, keeps their results and
             says what to do first. Uses yarn audit, bun audit, npm audit, Gitleaks and Semgrep.
             --online sends package names and versions to the npm registry and downloads
             Semgrep rules. Without it, a terminal asks first. --offline never asks.
             --rules uses your own Semgrep rules

Reports
  inventory  --lockfile yarn.lock [--manifest package.json] [--scope NAME] [--format text|json|html]
             Lists local dependencies. Save --format html output as an offline dashboard
  assess     --lockfile yarn.lock --advisories FILE [--manifest package.json] [--format text|json]
             Preview. Compares Yarn Classic packages with a local file of OSV records.
             Nothing is stored or sent. Exits with 3 for an affected package and 4 for a gap
  assess     --save --lockfile yarn.lock (--source NAME | --advisories FILE --info FILE)
             [--manifest package.json] [--scope NAME] [--revision SHA] [--max-age-hours N]
             Preview. Keeps the result, its inventory and the data it used. Nothing is sent.
             Also exits with 4 when the data is stale, incomplete or of unknown age
  assessment [--run ID | --scope NAME] [--max-age-hours N]
             A saved assessment with every package. JSON has the whole record
  advisories add   --file FILE --info FILE [--max-age-hours N]
             Checks and keeps a local file of npm OSV records. The info file gives
             schema_version, source, format, ecosystem, sha256, complete and published_at
  advisories list  files in use, their age and failed attempts
  import     --format sarif|cyclonedx|bun-audit|yarn-audit|npm-audit|osv-scanner --input FILE
             [--scope NAME] [--run-info FILE]
             [--category NAME] [--lockfile yarn.lock [--manifest package.json]] [--data-info FILE]
             [--revision SHA] [--ruleset NAME] [--tool-version V] [--observed-at TIME]
             [--skipped N] [--confirm-complete] [--output text|json]
             A signed statement replaces the options that describe the report:
             --statement FILE --signature FILE
             --run-info describes how osv-scanner ended
  crosscheck [--scope NAME] [--format text|json]
             Preview. Compares a saved assessment with an imported OSV-Scanner report of the
             same scope and says why they differ. Exits with 4 when the inputs differ or a
             report is incomplete
  report     [--latest | --run ID]
  findings   [--run ID | --all-runs] [--all-projects] [--revision SHA] [--tool NAME]
             [--category NAME] [--severity NAME] [--disposition NAME]
             [--use runtime|development|unknown] [--limit N] [--offset N]
  finding    --id ID [--run ID]
  impact     dependency issues across every imported project
  export     [--latest | --run ID], always JSON
  history    runs, snapshots and the baseline
  providers  data sources, licenses and attribution

Review
  scope set  --unit CATEGORY=SCOPE... [--exclude CATEGORY=SCOPE... --reason TEXT]
             [--allow-assessment dependencies=SCOPE]...
             the parts of the project that must be checked. Saved assessments count
             in the gate only for the parts named with --allow-assessment
  scope show
  decide     --finding ID --disposition NAME [--reason TEXT] [--expires TIME] [--actor NAME]
  snapshot   [--run ID]..., or the latest run of each tool and scope
  baseline   [--snapshot ID]
  diff       --base ID --head ID
  gate       --snapshot ID (--revision SHA | --revision-from-ci) [--base ID] [--at TIME]
             [--policy security|dependencies|quality] [--require CATEGORY]...
             [--max-age-hours N] [--enforce]
             security is the default and needs source security evidence. --enforce also
             needs a signed report and --revision-from-ci

Release
  deployment --environment NAME --status pending|succeeded|failed|rolled-back --at TIME
             (--revision SHA | --artifact ID) --provider NAME [--includes SHA]... [--link URL]
             For rolled-back, give the revision that is running now
             Or a signed statement: --statement FILE --signature FILE
  fix        --finding ID --stage fix-proposed|merged|verified-in-build|verified-in-environment
             [--revision SHA | --artifact ID] [--environment NAME] [--at TIME] [--link URL]
  fixes      --environment NAME
  passport   --release NAME --environment NAME --evaluation ID... [--show-links]
             or --include DIRECTORY=SHA... --policy NAME [--require CATEGORY]...
             [--max-age-hours N], or --id ID. Takes --format markdown|json.
             Exit code 0 means it was written, so read ready to see the result

Trust
  trust add    --name NAME --public-key FILE --repository NAME [--environment NAME]...
               An Ed25519 key. Without --environment it can confirm reports only
  trust list   | trust remove --key ID

Monitoring
  status                  every project, with stale and incomplete reports
  digest                  [--days N], changes over the last 7 days by default
  monitor add-folder      --folder DIRECTORY --format sarif|cyclonedx|bun-audit|yarn-audit|npm-audit [--scope NAME]
                          [--category NAME] [--ruleset NAME] [--output text|json]
  monitor add-advisories  shows what would be sent, add --yes to allow it
  monitor add-assessment  --source NAME
                          compares saved inventories again when local advisory data changes
  monitor schedule        --source ID --every manual|day|week|6h [--time 09:00]
                          [--weekday mon] [--time-zone Asia/Ho_Chi_Minh]
  monitor run             [--source ID] [--notify], runs what is due
  monitor list | pause --source ID | resume --source ID | remove --source ID
  monitor cancel          --job N
  monitor inbox           [--all] [--mark-seen]

Cleanup
  prune      [--days N] [--yes], 90 days by default, keeps the baseline
  forget     [--yes], removes the history of the project

Every command takes --project DIRECTORY and --data-dir DIRECTORY. Most take --format text|json.

Exit codes: 0 done or policy passed, 1 file or storage failure, 2 invalid input,
3 policy violation, 4 not enough evidence to decide")
}

type Command = fn(&Args) -> Result<Outcome, Failure>;

struct Entry {
    name: &'static str,
    run: Command,
    options: &'static [&'static str],
    switches: &'static [&'static str],
}

const COMMANDS: &[Entry] = &[
    Entry {
        name: "scan",
        run: scan::scan,
        options: &["--project", "--rules", "--timeout", "--format"],
        switches: &["--online", "--offline", "--all"],
    },
    #[cfg(feature = "web")]
    Entry {
        name: "web",
        run: web::web,
        options: &["--project", "--port"],
        switches: &[],
    },
    Entry {
        name: "inventory",
        run: evidence::inventory,
        options: &[
            "--project",
            "--lockfile",
            "--manifest",
            "--scope",
            "--format",
        ],
        switches: &[],
    },
    Entry {
        name: "assess",
        run: evidence::assess,
        options: &[
            "--project",
            "--lockfile",
            "--manifest",
            "--advisories",
            "--info",
            "--source",
            "--scope",
            "--revision",
            "--max-age-hours",
            "--format",
        ],
        switches: &["--save"],
    },
    Entry {
        name: "assessment",
        run: assessment::show,
        options: &[
            "--project",
            "--run",
            "--scope",
            "--max-age-hours",
            "--format",
        ],
        switches: &[],
    },
    Entry {
        name: "advisories add",
        run: assessment::add_advisories,
        options: &[
            "--project",
            "--file",
            "--info",
            "--max-age-hours",
            "--format",
        ],
        switches: &[],
    },
    Entry {
        name: "advisories list",
        run: assessment::list_advisories,
        options: &["--project", "--max-age-hours", "--format"],
        switches: &[],
    },
    Entry {
        name: "import",
        run: evidence::import,
        options: &[
            "--project",
            "--format",
            "--input",
            "--scope",
            "--category",
            "--revision",
            "--ruleset",
            "--tool-version",
            "--observed-at",
            "--skipped",
            "--output",
            "--data-info",
            "--statement",
            "--signature",
            "--lockfile",
            "--manifest",
            "--run-info",
        ],
        switches: &["--confirm-complete"],
    },
    Entry {
        name: "crosscheck",
        run: crosscheck::crosscheck,
        options: &["--project", "--scope", "--format"],
        switches: &[],
    },
    Entry {
        name: "report",
        run: evidence::report,
        options: &["--project", "--run", "--format"],
        switches: &["--latest"],
    },
    Entry {
        name: "export",
        run: evidence::export,
        options: &["--project", "--run"],
        switches: &["--latest"],
    },
    Entry {
        name: "findings",
        run: evidence::findings,
        options: &[
            "--project",
            "--run",
            "--revision",
            "--tool",
            "--category",
            "--severity",
            "--disposition",
            "--use",
            "--limit",
            "--offset",
            "--format",
        ],
        switches: &["--all-runs", "--all-projects"],
    },
    Entry {
        name: "finding",
        run: evidence::finding,
        options: &["--project", "--id", "--run", "--format"],
        switches: &[],
    },
    Entry {
        name: "impact",
        run: evidence::impact,
        options: &["--project", "--format"],
        switches: &[],
    },
    Entry {
        name: "history",
        run: evidence::history,
        options: &["--project", "--format"],
        switches: &[],
    },
    Entry {
        name: "providers",
        run: evidence::providers,
        options: &["--format"],
        switches: &[],
    },
    Entry {
        name: "prune",
        run: evidence::prune,
        options: &["--project", "--days", "--format"],
        switches: &["--yes"],
    },
    Entry {
        name: "forget",
        run: evidence::forget,
        options: &["--project", "--format"],
        switches: &["--yes"],
    },
    Entry {
        name: "decide",
        run: review::decide,
        options: &[
            "--project",
            "--finding",
            "--run",
            "--disposition",
            "--reason",
            "--expires",
            "--actor",
            "--format",
        ],
        switches: &[],
    },
    Entry {
        name: "snapshot",
        run: review::snapshot,
        options: &["--project", "--run", "--format"],
        switches: &[],
    },
    Entry {
        name: "baseline",
        run: review::baseline,
        options: &["--project", "--snapshot", "--format"],
        switches: &[],
    },
    Entry {
        name: "diff",
        run: review::diff,
        options: &["--project", "--base", "--head", "--format"],
        switches: &[],
    },
    Entry {
        name: "gate",
        run: review::gate,
        options: &[
            "--project",
            "--snapshot",
            "--revision",
            "--base",
            "--policy",
            "--require",
            "--max-age-hours",
            "--at",
            "--format",
        ],
        switches: &["--revision-from-ci", "--enforce"],
    },
    Entry {
        name: "deployment",
        run: release::deployment,
        options: &[
            "--project",
            "--environment",
            "--status",
            "--at",
            "--revision",
            "--artifact",
            "--provider",
            "--includes",
            "--link",
            "--statement",
            "--signature",
            "--format",
        ],
        switches: &[],
    },
    Entry {
        name: "fix",
        run: release::fix,
        options: &[
            "--project",
            "--finding",
            "--run",
            "--stage",
            "--revision",
            "--artifact",
            "--environment",
            "--at",
            "--link",
            "--format",
        ],
        switches: &[],
    },
    Entry {
        name: "fixes",
        run: release::fixes,
        options: &["--project", "--environment", "--format"],
        switches: &[],
    },
    Entry {
        name: "passport",
        run: release::passport,
        options: &[
            "--project",
            "--release",
            "--environment",
            "--include",
            "--evaluation",
            "--policy",
            "--require",
            "--max-age-hours",
            "--id",
            "--format",
        ],
        switches: &["--show-links"],
    },
    Entry {
        name: "scope set",
        run: scope::set,
        options: &[
            "--project",
            "--unit",
            "--allow-assessment",
            "--exclude",
            "--reason",
            "--format",
        ],
        switches: &[],
    },
    Entry {
        name: "scope show",
        run: scope::show,
        options: &["--project", "--format"],
        switches: &[],
    },
    Entry {
        name: "trust add",
        run: trust::add,
        options: &[
            "--project",
            "--name",
            "--public-key",
            "--repository",
            "--environment",
            "--format",
        ],
        switches: &[],
    },
    Entry {
        name: "trust list",
        run: trust::list,
        options: &["--project", "--format"],
        switches: &[],
    },
    Entry {
        name: "trust remove",
        run: trust::remove,
        options: &["--project", "--key", "--format"],
        switches: &[],
    },
    Entry {
        name: "status",
        run: monitor::status,
        options: &["--project", "--format"],
        switches: &[],
    },
    Entry {
        name: "digest",
        run: monitor::digest,
        options: &["--project", "--days", "--format"],
        switches: &[],
    },
    Entry {
        name: "monitor add-folder",
        run: monitor::add_folder,
        options: &[
            "--project",
            "--folder",
            "--format",
            "--scope",
            "--category",
            "--ruleset",
            "--output",
        ],
        switches: &[],
    },
    Entry {
        name: "monitor add-advisories",
        run: monitor::add_advisories,
        options: &["--project", "--format"],
        switches: &["--yes"],
    },
    Entry {
        name: "monitor add-assessment",
        run: monitor::add_assessment,
        options: &["--project", "--source", "--format"],
        switches: &[],
    },
    Entry {
        name: "monitor schedule",
        run: monitor::schedule,
        options: &[
            "--project",
            "--source",
            "--every",
            "--time",
            "--weekday",
            "--time-zone",
            "--format",
        ],
        switches: &[],
    },
    Entry {
        name: "monitor run",
        run: monitor::run,
        options: &["--project", "--source", "--format"],
        switches: &["--notify"],
    },
    Entry {
        name: "monitor list",
        run: monitor::list,
        options: &["--project", "--format"],
        switches: &[],
    },
    Entry {
        name: "monitor pause",
        run: monitor::pause,
        options: &["--project", "--source", "--format"],
        switches: &[],
    },
    Entry {
        name: "monitor resume",
        run: monitor::resume,
        options: &["--project", "--source", "--format"],
        switches: &[],
    },
    Entry {
        name: "monitor remove",
        run: monitor::remove,
        options: &["--project", "--source"],
        switches: &[],
    },
    Entry {
        name: "monitor cancel",
        run: monitor::cancel,
        options: &["--project", "--job"],
        switches: &[],
    },
    Entry {
        name: "monitor inbox",
        run: monitor::inbox,
        options: &["--project", "--format"],
        switches: &["--all", "--mark-seen"],
    },
];

fn asks_for_json(words: &[OsString], option: &str) -> bool {
    words
        .windows(2)
        .any(|pair| pair[0] == option && pair[1] == "json")
}

fn run(entry: &Entry, words: Vec<OsString>) -> ExitCode {
    let format = if entry.options.contains(&"--output") {
        "--output"
    } else {
        "--format"
    };
    let as_json = entry.name == "export" || asks_for_json(&words, format);
    let outcome = Args::parse(words.into_iter(), entry.options, entry.switches)
        .and_then(|args| (entry.run)(&args));
    match outcome {
        Ok(outcome) => ExitCode::from(outcome.write()),
        Err(failure) => {
            let failure = Failure {
                message: format!("Cannot {}: {}", entry.name, failure.message),
                ..failure
            };
            ExitCode::from(failure.report(as_json))
        }
    }
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    let name = command.as_deref().and_then(|s| s.to_str());
    let full_name = match name {
        Some(group @ ("advisories" | "monitor" | "scope" | "trust")) => args
            .next()
            .map(|action| format!("{group} {}", action.to_string_lossy())),
        _ => name.map(str::to_string),
    };
    if let Some(entry) = COMMANDS
        .iter()
        .find(|entry| Some(entry.name) == full_name.as_deref())
    {
        return run(entry, args.collect());
    }
    match name {
        Some("inspect") if args.len() <= 1 => {
            let root = args.next().map(PathBuf::from).unwrap_or_else(|| ".".into());
            match doctor_core::inspect(&root) {
                Ok(project) => {
                    println!("Git marker: {}", project.git_root);
                    println!(
                        "Manifests: {}",
                        if project.manifests.is_empty() {
                            "none detected".into()
                        } else {
                            project.manifests.join(", ")
                        }
                    );
                    println!("Security checks: not run");
                }
                Err(error) => {
                    eprintln!("Cannot inspect {}: {error}", root.display());
                    return ExitCode::FAILURE;
                }
            }
        }
        Some("--version" | "-V") if args.len() == 0 => {
            println!("Forktail Doctor {}", env!("CARGO_PKG_VERSION"))
        }
        Some("--help" | "-h") if args.len() == 0 => println!("{}", help()),
        None if command.is_none() => println!("{}", help()),
        _ => {
            let words: Vec<_> = args.collect();
            if asks_for_json(&words, "--format") || asks_for_json(&words, "--output") {
                let failure = Failure {
                    message: "Unknown command. Run forktail-doctor --help for the commands".into(),
                    reason: "UNKNOWN_COMMAND",
                    code: 2,
                };
                return ExitCode::from(failure.report(true));
            }
            eprintln!("{}", help());
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
