# Forktail Doctor user guide

[Overview](../README.md) · [Tiếng Việt](../README.vi.md)

A local-first Rust SDK, CLI and web dashboard for reviewing security reports made by other tools. It can run the scanners you already have with one command, keeps a private history on your computer, compares reports, applies a release policy and records which fixes reached an environment. Apart from a [preview](#offline-dependency-assessment-preview) that compares Yarn Classic packages with advisories you supply, it finds no issues by itself.

It works offline and needs no account. Two features use the network, `scan --online` and an advisory lookup. Both stay off until you allow them.

## Quick start

Building the dashboard from source requires stable Rust, Node.js 24 and pnpm 11.25.0. Run these commands from the workspace root. The resulting executable embeds the dashboard and needs no Node.js runtime.

```sh
pnpm install --frozen-lockfile
pnpm build
cargo build --release --locked
alias forktail-doctor="$PWD/target/release/forktail-doctor"

forktail-doctor scan --project .
forktail-doctor web --project .
forktail-doctor inspect .
forktail-doctor import --project . --format sarif --input fixtures/sample.sarif
forktail-doctor report --project . --latest --format json
forktail-doctor history --project .
forktail-doctor --help
```

`inspect` lists recognized manifest files in one directory and checks for a Git marker. It does not read manifests or establish coverage.

## What it can do today

| Area | Reads reports | Uses a data provider | Finds issues itself |
|---|---|---|---|
| Dependencies | Yes, and can run `yarn audit`, `bun audit` and `npm audit` | Only refreshes details of advisories it already knows | Preview, for Yarn Classic lockfiles and advisory files you supply |
| Source security | Yes, SARIF, and can run Semgrep | No | No |
| Secrets | Yes, SARIF, and can run Gitleaks | No | No |
| Infrastructure | Yes, SARIF | No | No |
| Containers | Yes, SARIF | No | No |

The [scorecard](../bench) measures separately how faithfully reports are read and how completely Yarn Classic lockfiles are listed. Independent detection is a preview. It is [measured on synthetic samples](../bench#detection) for Yarn Classic dependencies only, and Doctor makes no claim about how many real vulnerabilities it finds.

## Scanning a project

```sh
forktail-doctor scan --project .
forktail-doctor scan --project . --online
forktail-doctor scan --project . --rules my-semgrep-rules --format json
```

`scan` runs the tools it finds on this computer, stores their results and answers five questions: how many issues are open, which packages or places they are in, what to do first, what was not scanned, and what changed since the previous scan.

| Area | Tool | Needs `--online` |
|---|---|---|
| Dependencies in `yarn.lock` from Yarn 1 | `yarn audit` | Yes, sends package names and versions to the npm registry |
| Dependencies in `bun.lock` | `bun audit` | Yes, sends package names and versions to the npm registry |
| Dependencies in `package-lock.json`, `npm-shrinkwrap.json` and `pnpm-lock.yaml`, with workspaces | `npm audit` from npm 7 or later | Yes, sends package names and versions to the npm registry |
| Secrets | Gitleaks 8.19 or later | No |
| Source security | Semgrep | Only to download its default rules. `--rules` uses your own rules offline |

Without `--online`, `scan` in a terminal shows what would be sent and asks before it sends anything. Scripts and `--format json` are never asked, and `--offline` turns the question off. When dependencies were not scanned, the result starts with that.

Forktail Doctor does not install these tools. A tool that is missing, fails or runs longer than `--timeout` seconds (600 by default) is listed under Coverage and never counts as a passed check.

What happens to your project:

- The tools read a temporary copy in the data folder, which is removed when the scan ends. If the scan is interrupted, the copy stays until a later scan finds it more than a day old.
- The copy holds the files that Git tracks or would add. Ignored files, such as a local `.env`, and earlier commits are not scanned.
- `yarn audit` and `bun audit` get only the lockfile and the dependency lists of `package.json`, without its name and scripts. `npm audit` gets a new lockfile that lists only the names and versions to check, without the names of your project, workspaces or folders. Project scripts are not run.
- For Yarn and Bun, no package name is sent when a package comes from another registry, Git or a folder, or when `.npmrc`, `.yarnrc` or `bunfig.toml` in the project names another host.
- For npm and pnpm, a package from another registry, Git or a folder is left out and counted as skipped, and the check is then incomplete. So is every package of a scope that `.npmrc` or `pnpm-workspace.yaml` sends to another registry. When the default registry is another one, nothing is sent. Settings in your home folder and `npm_config_` variables count too.
- `pnpm-lock.yaml` does not name the registry of a package. If a private scope is set up only on another computer, Doctor cannot tell, and its package names are sent. Add the scope to the `.npmrc` of the project to keep them back.
- Programs inside the project folder are never run.

### Seeing the results in a browser

```sh
forktail-doctor web
```

Open the private address printed in the terminal. Use **Projects** to switch repositories, **Overview** to see priorities, **Findings** to filter and inspect a report, **Coverage** to identify gaps and **History** to compare checks. Press Cmd+K or Ctrl+K to jump between views and projects. The dashboard loads saved results when you return to the tab. Refresh also reloads scope and policy data. Neither action runs a scan.

**Projects** sorts the latest reported counts by severity and includes set-aside findings. Each count names the tools, scopes and times it adds up, and the gaps that it says nothing about. No evidence is distinct from zero reported findings. **Fix Center** prioritizes open actions. Filter by reported or inferred version, review possible breaking changes, and group by the recorded parent package. A parent is an attribution, not a complete dependency path. Select a row to see the matching findings for that action. An upgrade suggestion is not proof that a fix works.

**History** never calls an absent finding fixed. A finding is absent in a comparable report when a complete check of the same tool, scope and rules no longer lists it. After a failed or partial check, other rules, or advisory data that is older or unknown, it counts as absent but not comparable. The lists show the latest 300 reports. Older reports still count and still mark a returning finding as reopened.

`decide --disposition verified-fixed` needs that evidence too. Doctor refuses it while the latest report lists the finding in any scope, or when no later comparable check has run. The decision keeps the runs that confirmed it. If the finding comes back, it is open again. An older decision without such a run also counts as open. After `scan`, npm and pnpm packages can be verified this way. Yarn and Bun packages cannot, because `yarn audit` and `bun audit` do not prove that they checked every package.

In JSON, `absent_in_comparable` holds the first number in `scan`, `digest` and the dashboard data. `resolved` holds the same value for older readers and is not a confirmed fix.

Overview and Coverage show usable scopes against the declared total for each area. A missing scope stays visible even when another scope has a complete report. Report age and advisory data age are evaluated separately. Coverage shows the advisory source, revision, publication and acquisition times when available.

The dashboard uses the latest saved gate policy when the evidence and scope declaration still match and no later scan has run. Otherwise it uses the default security policy. The recorded decision reflects its original evaluation time. The dashboard recalculates coverage at refresh time without saving a new decision.

The page is only for reading. To record a decision, copy the command that an issue shows. The server listens only on this computer, and the address contains a random part that changes at every start. Anyone on this computer who has the address can read the results while the command runs, so do not share it. Nothing is loaded from the internet.

### Limits

Yarn and Bun workspaces, other lockfiles, containers and infrastructure files are not scanned yet. Lockfiles that are not supported are listed as gaps. pnpm lockfiles need version 6 or 9, which pnpm 8 and later write.

Below an npm or pnpm lockfile, a `package.json` that lists dependencies but is not one of its workspaces is listed as a gap.

The first steps are ordered by severity, with packages used only for development later. Vite and webpack-dev-server keep their full priority when a config file, or a Vite script in `package.json`, opens the development server to the network. Only a fixed value such as `host: true` is recognised.

A Firebase web API key or a web push public key is shown as a public key to check, not as a secret to revoke. It is recognised by the name of its variable and the form of its value, and it still counts as a result.

A suggested version is the lowest one that settles the issues with a known fix. `yarn audit` reports fixed versions. `bun audit` and `npm audit` do not, so the version comes from the affected range. When the range only names the last affected version, the step asks for a later one. Check that it exists.

Findings with an accepted risk or a false positive decision are counted separately and return when they become more severe.

Exit code 3 means that a critical issue is open. Exit code 4 means that dependencies, source or secrets were not scanned or a check failed. An unconfirmed or incomplete check does not change the exit code. Use [`gate`](#checking-a-change) for a release decision.

## Offline dependency inventory

To try the bundled Yarn Classic example, run this from the workspace root.

```sh
forktail-doctor inventory --lockfile bench/inventory/yarn.lock --scope worker
forktail-doctor inventory --lockfile bench/inventory/yarn.lock --scope worker --format json
```

The example has three components in one scope. The CLI reads the adjacent
`package.json` unless you provide `--manifest`. It lists direct and transitive
relationships, runtime and development use, and unknown context. The JSON includes
separate SHA-256 digests of the lockfile and manifest. The command never runs
package scripts, creates evidence or changes the gate. The result always says
`security_assessment: not_performed`.

Supported entries with the same package and version count once. Multiple versions
stay distinct. Missing or inferred links are flagged by `missing_edges`.
Workspace membership remains unknown. Unsupported sources and unresolved usage
are counted under `unresolved`. This describes inventory quality only.
Malformed lockfiles, including entries without versions, are refused.

### Interactive offline dashboard

```sh
forktail-doctor inventory --lockfile bench/inventory/yarn.lock --scope worker --format html > inventory.html
```

Open the saved file in a browser. The report includes its own styles, scripts and
inventory data. It works offline without a server. Use the chart labels to filter
the table or press `/` to search. Select a row to see every version of a package.
The **Multiple versions** tab counts distinct package names while its table lists
each corresponding component. **Export JSON** downloads the complete inventory
even when filters are active.

This is a snapshot. Regenerate it when the lockfile changes. The HTML contains
package names, versions, scope and input digests. Keep it outside public folders
for private projects.

### Advisory data metadata for imported reports

If you know which advisory dataset an unsigned Yarn 1 or Bun audit used, you can
supply a local JSON file with `--data-info`. Here is an example using fictional
data. Times are UTC.

```json
{
  "source": "synthetic",
  "revision": "edition-1",
  "published_at": "2026-01-02T08:00:00Z",
  "acquired_at": "2026-01-02T09:00:00Z"
}
```

```sh
forktail-doctor import --format yarn-audit --input bench/cases/yarn-empty.jsonl \
  --lockfile bench/inventory/yarn.lock --scope worker \
  --observed-at 2026-01-02T10:00:00Z --data-info data-info.json --output json
```

Save the JSON as `data-info.json` before running the example. This historical
example is intentionally incomplete. The metadata describes a report and is
user-stated. Doctor does not download, verify or search a vulnerability database
during import. Signed statements cannot be supplemented with these options.

- The metadata file is limited to 4 KiB. Source is required. Source and revision
  accept up to 256 ASCII letters, numbers, dots, hyphens, colons or underscores.
- Data age starts at publication. Acquisition, observation and import are separate.
  The report summary uses 24 hours. The gate uses the policy age limit. Exactly
  at the limit the data is current. Reimporting a file cannot refresh publication.
- With metadata attached, missing revision or times and inconsistent observation
  times give `ADVISORY_DATA_UNKNOWN`. Acquisition before publication is rejected
  at import. Expired data gives `ADVISORY_DATA_STALE`.
- With both metadata and inventory attached, empty or unresolved inventories,
  workspaces and missing or inferred links give `INVENTORY_INCOMPLETE`.
  These gaps lead to exit 4 unless a blocker requires exit 3. Without metadata
  the existing report policy is unchanged.
- The run stores the inventory summary and the supplied metadata. A different
  data revision produces a separate record. Older records stay unchanged.
  Inventory counts never replace the declared scope counts or establish that
  every component was checked.

## Offline dependency assessment (preview)

`assess` compares the packages of a Yarn Classic lockfile with advisories in a local file. It needs no audit report and sends nothing. Without `--save` it also stores nothing.

```sh
forktail-doctor assess --lockfile yarn.lock --advisories advisories.json --format json
```

The file is a JSON array of [OSV](https://ossf.github.io/osv-schema/) records that you provide. Doctor does not include or download advisories for this command. Every package gets one state:

| State | Meaning |
|---|---|
| `affected` | The installed version is inside a listed range. Advisories that share an ID or alias are one issue |
| `not_affected` | No advisory in the file covers this version |
| `unresolved` | The package comes from Git, a URL or a folder, its version cannot be read, or an advisory for it has no readable range |

Each entry of the lockfile is a package of its own, with its source (registry, Git, URL, file or link), the version text as written and the lockfile line. An npm advisory describes the registry package only, so a copy from another source stays `unresolved` even when its name and version are the same. Doctor names the host of a source only for well-known public hosts.

A package can be `affected` and still have a gap, for example when a second advisory for it cannot be read. It stays `affected`, `is_complete` is `false`, and the advisories that could not be read are listed with the reason. The same holds for the whole result: known issues and open gaps are shown next to each other.

Each issue says where its severity comes from, and whether a fixed version is listed, is missing or cannot be read.

The exit code is 3 when a package is affected, 4 when something is unresolved or missing, and 0 otherwise. A 0 covers only the advisories in the file. Workspaces always leave a gap, because the lockfile does not say which packages belong to which workspace. Without `--save` the result does not reach the gate or the dashboard.

### Keeping an assessment

Describe the advisory file in a second JSON file, so Doctor can check it and tell how old the data is:

```json
{
  "schema_version": 1,
  "source": "local",
  "format": "osv-json",
  "ecosystem": "npm",
  "sha256": "<SHA-256 of advisories.json>",
  "complete": true,
  "published_at": "2026-01-02T08:00:00Z"
}
```

```sh
forktail-doctor assess --save --lockfile yarn.lock --scope web --revision "$(git rev-parse HEAD)" \
  --advisories advisories.json --info info.json
forktail-doctor assessment --scope web
```

`--save` keeps the inventory, the state of every package, the data it used and the version of the matcher, and prints the assessment ID. Saving the same inputs again keeps the first record. `assessment` shows a saved record, and `--format json` has every package.

- The digest must match the file. A file that is damaged or does not match is refused, the last usable file stays in use, and the failed attempt is listed by `advisories list`.
- `published_at` can be left out. The age of the data is then unknown. Doctor never uses the time it received a file as the publication time.
- Publication, acquisition and assessment times are kept apart. Reading the same content again does not make it newer.
- A file that is older than one you supplied before is kept but not used. A file without a publication time replaces the one in use, and its age stays unknown until you supply a newer dated file.
- `source`, `published_at` and `complete` are your statement. Doctor checks only the digest and the format.

| Exit code of `assess --save` | Meaning |
|---|---|
| 3 | At least one package is affected |
| 4 | Packages are unresolved, or the data is stale, incomplete or of unknown age |
| 0 | None of these |

Data is stale after 24 hours. Change the limit with `--max-age-hours`.

The dashboard shows a saved assessment as fresh, stale, incomplete, of unknown age or unavailable. A part without a check is never shown as zero, and a zero links to the assessment behind it.

### Using it in the gate

A saved assessment does not count in the gate until you allow it for that part of the project:

```sh
forktail-doctor scope set --project . --unit dependencies=web --allow-assessment dependencies=web
```

The gate then needs the assessment of the same revision, with complete and current data and no unresolved package. Anything else is a gap and leads to exit 4 unless a blocker requires exit 3. An assessment made by an earlier version of the matcher is a gap too, so save it again after an update. Assessments are not signed, so they never satisfy `--enforce`.

### Comparing again when the data changes

```sh
forktail-doctor monitor add-assessment --source local
forktail-doctor monitor schedule --source "$SOURCE_ID" --every 1h
forktail-doctor advisories add --file advisories.json --info info.json
forktail-doctor monitor run
```

`monitor add-assessment` prints the source ID. A newer file makes Doctor compare the saved inventories again. It does not read the project files, so a changed lockfile needs a new `assess --save`. Each change says whether it comes from the inventory, the advisory data or the matcher. `monitor inbox` lists advisories that were added, corrected, withdrawn or left out of the new file.

An issue that disappears because the advisory data changed is reported as no longer matched. It never counts as a verified fix. The same holds for reports of other tools that come with a lockfile: a fix is not verified while the affected version is still installed. Without a lockfile Doctor cannot check this, so add `--lockfile` to such imports.

When an advisory is withdrawn, the earlier assessment of the same revision still lists it, so the gate stays inconclusive. Record a `false-positive` decision to settle it.

`status` and the dashboard show the last reassessment, the last accepted file, the next due time and whether it is overdue. Doctor runs only when something starts `monitor run`, so the delay depends on how often you schedule it and how soon you supply new files. Doctor does not download advisory files.

## Supported reports

| `--format` | Input | Notes |
|---|---|---|
| `sarif` | SARIF 2.1.0 JSON | Severity comes from `security-severity` only: 9.0 critical, 7.0 high, 4.0 medium, above 0 low. A plain `error` or `warning` level stays unknown |
| `cyclonedx` | CycloneDX 1.6 JSON | Keeps components, versions, relationships and listed vulnerabilities. An inventory without vulnerabilities is never treated as a clean check |
| `bun-audit` | `bun audit --json` | Bun gives no installed version, fixed version or skip count here. Add `--lockfile` for the versions and `--skipped N` if you know it |
| `npm-audit` | `npm audit --json` from npm 7 or later | npm gives no installed version, fixed version or skip count here. `scan` adds the installed versions, an imported report has none |
| `yarn-audit` | `yarn audit --json` from Yarn 1 | Add `--lockfile`, because Yarn does not say which packages it left out |
| `osv-scanner` | `osv-scanner scan source --format json --all-packages` | The report does not say how the run ended, so describe it with `--run-info`. See [Comparing with OSV-Scanner](#comparing-with-osv-scanner) |

These SARIF tools get a category from their name: Bandit, Brakeman, CodeQL, gosec, Semgrep (source security), Gitleaks, TruffleHog (secrets), OSV-Scanner (dependencies), Checkov, KICS, tfsec (infrastructure), Hadolint (container), Clippy, ESLint (code quality). Any other tool is `unknown` until you pass `--category`.

If one tool mixes several kinds of issues in a run and has no known category, each result gets its category from the tags `vulnerability`, `secret` or `misconfiguration`. A result with none or several of them stays `unknown`. The run itself also stays `unknown`, so it does not count as a check of any category.

Result messages and code snippets are never stored, because tools often quote secrets in them. Findings show the rule description instead. If a result or its rule has a tag with the word `secret` or `secrets`, or the category is secrets, they show only the rule ID. For SARIF reports imported by an earlier version, Doctor cannot tell whether a title was checked. It shows the rule ID instead everywhere, including `export` and `monitor inbox`, and adds the warning `TITLES_HIDDEN` to the run. The stored record is unchanged, so the database file and its `.bak` copies can still hold the old titles. Do not share those files. Importing the same report again keeps the old record. The next new report shows its titles again. A report can be at most 25 MiB with 50,000 results and 64 nesting levels, and its repeated texts can grow to 64 MiB. Passwords and query strings are removed from web addresses in every stored text.

Many tools do not say when they ran or whether they finished. Add `--observed-at`, `--confirm-complete` and `--ruleset` when you know the answer. Without them the evidence stays incomplete.

### Comparing with OSV-Scanner

Doctor can keep a report of OSV-Scanner next to its own assessment and explain where they differ. Doctor does not run or include OSV-Scanner. The adapter is a preview. It is tested with version 2.8.1 on macOS, with synthetic projects only.

The JSON report has no exit code, version or diagnostics. Write them to a file, here `run-info.json`:

```json
{
  "schema_version": 1,
  "tool_version": "2.8.1",
  "exit_code": 127,
  "lists_all_packages": true,
  "ecosystems": ["npm"],
  "diagnostics": [{ "code": "missing_cache", "ecosystem": "GIT" }]
}
```

`lists_all_packages` says that the run used `--all-packages`. `ecosystems` lists the advisory data the tool had. A diagnostic `code` is `missing_cache`, `unreadable_advisory`, `unreadable_file` or `other`. Doctor refuses other text here, so messages with paths or names are never stored. An address or path in the place of a package name or version is not stored either. Doctor keeps the kind of source and the last part of the name.

To compare the findings, both tools need the same advisory data. State it with `--data-info`, with the same `source` as the assessment and `sha256:` plus the digest of the advisory file as `revision`.

```sh
forktail-doctor import --format osv-scanner --input osv.json --run-info run-info.json \
  --lockfile yarn.lock --data-info data-info.json --observed-at "$OBSERVED_AT" \
  --scope web --revision "$(git rev-parse HEAD)"
forktail-doctor crosscheck --scope web
```

- Read the standard error of OSV-Scanner before you write the description. Version 2.8.1 ends with 1 when it has findings, even if it could not load the data for another ecosystem, and it says so only there.
- Exit code 0 of OSV-Scanner does not make a report complete. A missing cache, an unreadable file, an unknown version or a package from another source stays a gap. Without an exit code in `--run-info` the report stays partial, whatever else you confirm. When nothing is missing, confirm it with `--confirm-complete`.
- Findings are counted as shared or different only when revision, scope and advisory data are known to be the same. A lockfile that differs also stops the count.
- Each difference has a reason: a package that one tool did not list, another source or version, another reading of an advisory, another grouping, or missing data. Doctor does not say which tool is right.
- The dashboard shows and counts an issue that both tools report once, names both tools, and keeps both records. **Projects** still adds up the reports, as its footer says.

`crosscheck` ends with 0 when the inputs are the same and both reports are complete, and with 4 otherwise. It does not change the gate.

### Reading yarn.lock

```sh
yarn audit --json > audit.json
forktail-doctor import --project . --format yarn-audit --input audit.json --lockfile yarn.lock
forktail-doctor findings --project . --use runtime
```

`yarn audit` ends with a nonzero exit code when it finds problems, and it sends your package names to the registry. Doctor only reads its output.

With `--lockfile`, Doctor reads `yarn.lock` and the `package.json` next to it, or the one given with `--manifest`. It works with `yarn-audit` and `bun-audit` reports and adds:

- The installed version, and the direct dependency that brings the package in. There may be more than one, and Doctor shows the nearest
- Whether a package is used at runtime or for development only. A package that both need counts as runtime. Yarn's own `dev` field is ignored, because it is always false
- Packages that `yarn audit` cannot check, such as those installed under an alias, and totals that are too small for the lockfile. The evidence then stays partial

Yarn counts a package once for every place it is installed, so its total can hide a package that was left out. Doctor therefore never calls a Yarn report complete by itself. Add `--confirm-complete` if you know that the audit covered everything

"Runtime" means that a package is reached from `dependencies`. It does not prove that your code runs the affected part. Development packages still count in the gate, because they run on developer and build machines. With Yarn workspaces, when a runtime dependency is missing from the lockfile, or when the lockfile has packages that the `package.json` does not explain, the use stays unknown instead of development only. In a workspace project, use the `package.json` at the root. If you pass the one of a single workspace, Doctor cannot always notice.

Lockfiles from Yarn 2 and later are not supported, and a lockfile cannot be added to a signed report.

## Checking a change

```sh
forktail-doctor import --project . --format sarif --input base.sarif --revision "$BASE_SHA"
forktail-doctor snapshot --project . --format json
forktail-doctor baseline --project . --snapshot "$BASE_SNAPSHOT"

forktail-doctor import --project . --format sarif --input head.sarif --revision "$HEAD_SHA"
forktail-doctor snapshot --project . --format json
forktail-doctor gate --project . --snapshot "$HEAD_SNAPSHOT" --revision "$HEAD_SHA" --format json
```

New critical findings block, and so does a finding whose severity rises to critical. New high findings and new findings of unknown severity wait for `decide`. Missing, stale, failed or mismatched evidence is inconclusive and never passes.

A decision covers what was reviewed: the severity, the number of matches and, for tools without fingerprints, the lines. More or worse findings need a new decision. A changed ruleset makes the baseline incomparable, so set a new baseline or give a stable name with `--ruleset`.

If one tool writes a report for each language or folder, import each one with its own `--scope`. Otherwise the gate reports `REPORTS_DISAGREE` when a later report lacks serious findings of an earlier one for the same revision.

### Saying what must be checked

```sh
forktail-doctor scope set --project . --unit source-security=web --unit source-security=api \
  --unit dependencies=web --exclude container=image --reason "No image yet"
forktail-doctor scope show --project .
```

Each part is a category and a scope name. Import reports with exactly the same name in `--scope`. A blank name is refused, and leaving out `--scope` uses `project`. A name that Doctor cannot keep exactly is also refused: longer than 8192 bytes, or with tabs, line breaks, control characters, or a web address that holds a password or query. This includes the part name that Doctor adds when a SARIF report has several runs. If an earlier version stored a name that it may have changed, that part stays indeterminate until you run `scope set` and import the report again. The gate then counts every declared part, for example `Coverage: Incomplete. source security 1 of 2 checked`, and a missing or unfinished part makes the decision inconclusive. A blocking finding still blocks, and the missing parts are listed with it.

Without a declaration, Doctor shows `Coverage: Unknown`. The decision and exit code then follow the policy alone, so a pass covers only the reports listed and not the whole project.

`Coverage: Complete` needs a finished, current check of every declared part, and at least one declared part for each category the policy requires. With `--enforce` the checks must also be verified.

If the declared scope has no part to check for a category that the policy requires, the decision is inconclusive with `REQUIRED_CATEGORY_NOT_DECLARED`, even when a report of that category exists. This also applies when you use another policy, such as `quality`, on a project that declared only security parts.

An excluded part needs a reason, stays visible, and never replaces a category that the policy requires. Earlier declarations are kept, and a passport uses the one its evaluation was made with. If there was none, the current one can add gaps, but the coverage stays unknown. The gate shows only the parts its policy looks at, and marks the others as not evaluated.

Every violation, gap and note comes with a next step, in text and as `next_action` in JSON.

### Policies

| `--policy` | Needs | Decides about |
|---|---|---|
| `security` (default) | Source security evidence | Everything except code quality |
| `dependencies` | Dependency evidence | Everything except code quality |
| `quality` | Code quality evidence | Code quality only. It never says anything about security |

Add more categories with `--require` and change the 24 hour age limit with `--max-age-hours`. The output lists what the decision covers and which security categories it does not cover. Each decision is saved with its full policy and gets an evaluation ID.

### Verified evidence

Revisions, categories and deployments that you type in are kept and labelled as unverified. They are enough for a local review. To enforce a decision in CI, sign the evidence and let Doctor check the signature:

```sh
openssl genpkey -algorithm ed25519 -out ci-key.pem
openssl pkey -in ci-key.pem -pubout -out ci-key.pub.pem

forktail-doctor trust add --project . --name "Release CI" --public-key ci-key.pub.pem \
  --repository acme/shop --environment production

openssl pkeyutl -sign -rawin -inkey ci-key.pem -in statement.json -out statement.sig
forktail-doctor import --project . --format sarif --input head.sarif \
  --statement statement.json --signature statement.sig
forktail-doctor gate --project . --snapshot "$HEAD_SNAPSHOT" --revision-from-ci --enforce
```

Keep the private key in the CI secret store. A key belongs to one project and one repository name, and confirms deployments only to the environments you list. Trust comes from the key, never from a tool or provider name. `trust remove` makes everything the key confirmed unverified again.

A statement about reports names the exact files by SHA-256. `category`, `scope`, `ruleset`, `tool_version`, `observed_at`, `skipped` and `complete` are optional for each report:

```json
{"schema_version": 1, "type": "report", "repository": "acme/shop",
 "revision": "<commit>", "reports": [{"sha256": "<digest of head.sarif>", "ruleset": "r1"}]}
```

A statement about a deployment names a commit in `revision`, or an `artifact` that ends with its `sha256:` digest. `includes` and `link` are optional:

```json
{"schema_version": 1, "type": "deployment", "repository": "acme/shop", "environment": "production",
 "revision": "<commit>", "status": "succeeded", "occurred_at": "2026-01-02T03:04:05Z"}
```

With `--enforce`, reports that are not verified are not listed under "Covers", but their findings still block. `--enforce` needs verified reports and `--revision-from-ci`, which reads the commit from GitHub Actions or GitLab CI. In a GitHub pull request job that commit is the merge commit, so scan the same one. Run the job from a protected workflow, because anyone who can edit it can change the options.

### Release passports

```sh
forktail-doctor deployment --project . --statement deployment.json --signature deployment.sig
forktail-doctor passport --project . --release v1 --environment production --evaluation "$EVALUATION"
```

A passport evaluates the same snapshot again with the policy of the evaluation. `--include DIRECTORY=SHA` needs an explicit `--policy`, otherwise the decision is `POLICY_UNAVAILABLE`. A project is ready only when its decision passes, its reports are verified, a verified deployment put the revision in that environment and its recorded fixes are verified. A later rollback or failed deployment removes readiness from new passports. Existing passports never change.

Fix steps are always recorded by hand. They can hold a release back but cannot make it ready. The exit code only says that the passport was written, so read `ready`.

| Exit code | Meaning |
|---|---|
| 0 | Done, or the policy passed. An import makes no policy decision |
| 1 | File, storage or internal failure |
| 2 | Invalid arguments or input |
| 3 | Policy violation |
| 4 | Not enough evidence to decide |

With JSON output, a failed command prints one object and keeps its exit code. `code` is stable, `message` may change:

```json
{"schema_version": 1, "error": {"code": "NOT_FOUND", "message": "Cannot report: no such run in this project. Use history to list its runs"}}
```

## Your data

Reports are stored in SQLite in your user data folder: `~/Library/Application Support/forktail-doctor` on macOS, `$XDG_DATA_HOME/forktail-doctor` or `~/.local/share/forktail-doctor` on Linux, `%LOCALAPPDATA%\forktail-doctor` on Windows. Use `--data-dir` to choose another folder outside the project. The database is backed up before an upgrade and is never reset automatically.

Upgrading from a build before trusted keys keeps every run, deployment and passport. Records without a signature count as unverified, so a release that was ready from typed evidence needs signed statements to be ready again. Older passports still open and say that they were made before policies were stored.

`prune` removes unpinned history older than 90 days and `forget` removes a project. Both only show what would be deleted until you add `--yes`. Neither runs by itself.

Monitoring runs only when `monitor run` is started, so schedule that command with your system scheduler or CI. `monitor add-advisories` shows the destination and every advisory ID before you allow it. Run `forktail-doctor providers` for data sources, licenses and attribution.

JSON output carries `schema_version` 1. Readers should ignore fields they do not know.

## Development

The Cargo workspace contains [doctor-core](../crates/doctor-core) for evidence and policy, [doctor-scan](../crates/doctor-scan) for running the installed tools, the [Rust SDK](../crates/doctor-sdk) for other applications, [doctor-api](../crates/doctor-api) for the loopback Axum service and [doctor-cli](../crates/doctor-cli) for the executable. The SDK guide includes a Rust example and a Tauri integration sketch.

The pnpm workspace uses Turborepo. [The React app](../apps/web) consumes the shared [API clients](../packages/api-client), [generated TypeScript contract](../packages/types), [UI components](../packages/ui) and [theme tokens](../packages/design-tokens). Vite emits relative asset URLs so the page works under the random session path. The offline inventory export is independent of the web app.

### Local development

```sh
pnpm install --frozen-lockfile
pnpm dev
```

The development server uses generated sample reports from a temporary database. To see your saved reports, build the frontend and run the embedded server instead. Repeat both commands after changing frontend code. The generated bundle in `apps/web/dist` stays out of Git.

```sh
pnpm build
cargo run --locked -p doctor-cli -- web
```

For a Rust-only CLI without the web command, skip npm dependencies and run `cargo build --locked --release -p doctor-cli --no-default-features`.

### Checks

Regenerate and commit the output of `pnpm generate` whenever the SDK report types change. The optional `bindings` feature uses ts-rs. CI checks the generated files for drift.

```sh
pnpm generate
pnpm lint
pnpm typecheck
pnpm test
pnpm build
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
pnpm --filter @doctor/web exec playwright install chromium
pnpm test:e2e
```

Playwright exercises the embedded dashboard with synthetic reports. To use a locally installed Google Chrome, set `DOCTOR_BROWSER=chrome` instead of installing Chromium. CI runs the Rust and frontend checks on Linux, macOS and Windows and the browser test on Linux.

## License

[Apache License 2.0](../LICENSE)
