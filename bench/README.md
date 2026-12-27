# Scorecard

`manifest.json` lists synthetic reports and the answers they should give. The answers were written from the content of each report, not copied from Doctor's output. `scorecard.json` holds the measured result.

| Scorecard | What it counts |
|---|---|
| `import_fidelity` | Records kept with the right rule, severity, category, place and version, out of all labelled records. An invented record lowers the score, and so does a report that is refused by mistake. Each record counts under its own category |
| `inventory_completeness` | Packages of a labelled lockfile that are listed with the right name, version, use and relationship. A missing, invented or misread package lowers the score. Yarn Classic only |
| `coverage_accounting` | Reports whose status is right: complete, partial, failed or refused |
| `reliability` | Cases that give the same result three times in a row |
| `accuracy` | Issues that Doctor finds by itself. Not measured, because Doctor only reads reports from other tools today |

These are separate measurements. Reading a report or a lockfile well says nothing about finding issues, so `independent_detection` stays `preview` until every area under `accuracy` is measured on labelled samples without imported findings.

`datasets` records the version, scope, number of samples and a SHA-256 digest of the labelled files for each measurement. Raise `version` in a manifest when you change its cases.

A case that cannot be read still counts. When there is nothing to measure, the state is `unmeasured` and the value is empty.

These scores show that Doctor reads reports faithfully. They come from small synthetic files, so they say nothing about how many real vulnerabilities are found.

Cases of the same family always stay in the same split, `open` or `heldout`.

```sh
cargo test -p doctor-cli --test scorecard
```

The test fails when the result differs from `scorecard.json`. After a change you intended, write the new one with `WRITE_SCORECARD=1` and review the difference.

`inventory/manifest.json` labels seven Yarn Classic lockfiles: direct and transitive packages, a package shared by runtime and development, scopes and an alias, optional packages, a missing entry, another source and a damaged file. Doctor does not resolve the real name of an alias yet, so that package counts as misread.

`inventory/yarn.lock` describes one scope with three components.
The rows in `contract.json` give the expected name, installed version, usage and relationship.
The accounting examples describe possible outcomes, including an unknown denominator.
They are public contract tests and carry no detection credit. An inventory alone has zero
assessed components. No held-out detection set has been evaluated.
