# Scorecard

`manifest.json` lists synthetic reports and the answers they should give. The answers were written from the content of each report, not copied from Doctor's output. `scorecard.json` holds the measured result.

| Scorecard | What it counts |
|---|---|
| `import_fidelity` | Records kept with the right rule, severity, category, place and version, out of all labelled records. An invented record lowers the score, and so does a report that is refused by mistake. Each record counts under its own category |
| `inventory_completeness` | Packages of a labelled lockfile that are listed with the right name, version, use and relationship. A missing, invented or misread package lowers the score. Yarn Classic only |
| `coverage_accounting` | Reports whose status is right: complete, partial, failed or refused |
| `reliability` | Cases that give the same result three times in a row |
| `accuracy` | Packages that `assess` gives the right state and the right issues by itself, out of all labelled packages. Measured for dependencies in Yarn Classic lockfiles only. Every other area is unmeasured |

These are separate measurements. Reading a report or a lockfile well says nothing about finding issues, so `independent_detection` stays `preview` until every area under `accuracy` is measured on labelled samples without imported findings.

`datasets` records the version, scope, number of samples and a SHA-256 digest of the labelled files for each measurement. Raise `version` in a manifest when you change its cases.

A case that cannot be read still counts. When there is nothing to measure, the state is `unmeasured` and the value is empty.

These scores come from small synthetic files. They show that Doctor follows its rules, and say nothing about how many real vulnerabilities are found.

Cases of the same family always stay in the same split, `open` or `heldout`.

```sh
cargo test -p doctor-cli --test scorecard
```

The test fails when the result differs from `scorecard.json`. After a change you intended, write the new one with `WRITE_SCORECARD=1` and review the difference.

`inventory/manifest.json` labels seven Yarn Classic lockfiles: direct and transitive packages, a package shared by runtime and development, scopes and an alias, optional packages, a missing entry, another source and a damaged file. A package installed under an alias is listed under its real name.

`inventory/yarn.lock` describes one scope with three components.
The rows in `contract.json` give the expected name, installed version, usage and relationship.
The accounting examples describe possible outcomes, including an unknown denominator.
They are public contract tests and carry no detection credit. An inventory alone has zero
assessed components.

## Detection

`detection/heldout.json` holds 291 synthetic projects with local OSV advisories: 126 with an affected package, 126 without one and 39 that cannot be decided in full. The labels were written from the rules, without access to Doctor's code, tests or output. [How they were made](detection/README.md) also lists what the set leaves out.

`detection` in `scorecard.json` holds the counts behind the score. The targets are a recall of at least 90%, a precision of at least 95%, every package accounted for and no false clear.

The score counts groups of advisories. Each reported group can match one labelled group of the same package, and only when they share an ID. An extra, missing, split or merged group lowers the score. This is scoring unit 2. Packages are counted separately:

- `accounted` is the number of labelled packages that get any state.
- `exact_rows` is the number of packages with exactly the labelled state and groups.
- `false_clear` counts packages or projects that are reported as fine although they are affected or undecided.

| Measurement | Unit | Recall | Precision | Accounted | False clear |
|---|---|---|---|---|---|
| First, before any change (`detection/first-measurement.json`) | 1, affected packages | 142 of 142 | 142 of 143 | 423 of 429 | 0 |
| Now | 2, advisory groups | 152 of 152 | 152 of 152 | 429 of 429 | 0 |

The two rows use different units, so do not compare their counts. The first measurement keeps its original numbers. It missed the target for accounted packages and showed two faults, which were then fixed:

- A range whose `last_affected` stood before an `introduced` at the same version stayed open for later versions.
- One package without a version made `assess` refuse the whole lockfile. It is now unresolved.

No label was changed. Because the fixes were made with knowledge of this set, the current result is a regression check, not a blind result. The second set below was made for a new blind result.

The result covers Yarn Classic inventories matched offline against supplied npm OSV snapshots, and nothing else.

### Second set

`detection/set-2/heldout-2.json` holds 186 more synthetic projects: 76 positive, 66 benign and 44 incomplete, with 366 packages. The labels also cover the source, the version text and whether the check of each package is complete. Its author saw only [the contract](detection/set-2/CONTRACT.md). [How it was made](detection/set-2/README.md) also lists its limits.

The code and the set were committed before Doctor read the set for the first time. `detection/set-2/first-run.json` keeps that first run unchanged:

| Scope | Packages accounted for | Groups found | Groups too many |
|---|---|---|---|
| Registry packages that can be decided | 306 of 306 | 107 of 107 | 0 |
| All packages | 364 of 366 | 107 of 107 | 0 |

None of the 44 incomplete projects ended with exit code 0. One project was refused with exit code 2, which left out its two packages. Its lockfile ends with a package name and nothing below it, like a file that was cut off. Doctor refuses such a file on purpose, so neither the label nor the code was changed. A first attempt stopped inside the comparison script, because it expected a result for that project. Only the script was corrected before the recorded run.

After that run the script was made stricter about unfinished runs, extra packages and exit codes. Doctor's result on this set stayed the same.

Later results on this set are regression checks. A test expects every labelled answer except that one refusal.

### Comparing with OSV-Scanner

`detection/compare.py` runs a labelled set three times with Doctor and, when you name the program, with OSV-Scanner. Both tools read the same files, and on macOS the network is blocked. The output keeps the versions, the digests of programs and data, the platform, unfinished runs, and incomplete projects that ended with exit code 0. 
```sh
python3 -I bench/detection/compare.py --set bench/detection/set-2/heldout-2.json --osv-scanner /path/to/osv-scanner
```

`detection/paired-run.json` and `detection/set-2/paired-run.json` keep one run of each set with OSV-Scanner 2.8.1 on macOS arm64. Both tools got the same npm advisories, and OSV-Scanner got no other data:

| | Doctor, set 1 | OSV-Scanner, set 1 | Doctor, set 2 | OSV-Scanner, set 2 |
|---|---|---|---|---|
| Runs that finished | 291 of 291 | 285 of 291 | 185 of 186 | 176 of 186 |
| Groups found | 152 of 152 | 152 of 152 | 107 of 107 | 105 of 107 |
| Groups too many, registry packages that can be decided | 0 | 6 | 0 | 6 |
| Groups too many, all packages | 0 | 22 | 0 | 21 |
| Incomplete projects that ended with exit code 0 | 0 of 39 | 11 of 39 | 0 of 44 | 13 of 44 |

Read this with care:

- The labels follow the rules of these sets, which are also the rules Doctor follows. Many differences are another reading of a rule, not a fault. OSV-Scanner reports a package when it cannot read the version or the advisory, and Doctor leaves it unresolved.
- Doctor was corrected with knowledge of set 1. Its result on set 2 repeats the first run.
- The two groups that OSV-Scanner did not report depend on build metadata in a version list and on a withdrawal date in the future.
- The unfinished runs of OSV-Scanner ended with 127, because it had no data for Git packages. With that data they may finish.
- The sets are full of rare cases. The numbers do not show how the tools do on real projects.

`producers/captured.json` holds eight reports captured from OSV-Scanner 2.8.1. `producers/cases.json` holds 13 synthetic pairs of a project and an OSV-Scanner report, with the differences that `crosscheck` should explain. Those 13 reports were written by hand to cover what the adapter must handle, and the real tool gives another answer for some of them. Neither file says how well a tool finds issues.

### Release run

`detection/release-run.json` records one run of a release build: the commit, dataset digest, matcher version, scoring unit, platform, three repetitions of every case, median and 95th percentile time, and peak memory. It also times a synthetic project with 2,000 packages and 10,000 advisories. The script builds the committed source itself. Times include starting the program and hold only for the named platform.

```sh
python3 -I bench/detection/measure.py
```

### Delay after new advisory data

A test in `doctor-core` simulates 120 new advisory files with a trigger every hour, 12 failed attempts to read a file and one missed trigger. The change reached the inbox within 65 minutes for 119 of 120 files. The median was 30 minutes and the longest delay was 94 minutes, after the missed trigger. The time is simulated. It shows how the schedule behaves, and does not measure a real scheduler or a real advisory source.
