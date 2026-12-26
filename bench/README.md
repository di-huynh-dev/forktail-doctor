# Scorecard

`manifest.json` lists synthetic reports and the answers they should give. The answers were written from the content of each report, not copied from Doctor's output. `scorecard.json` holds the measured result.

| Scorecard | What it counts |
|---|---|
| `import_fidelity` | Records kept with the right rule, severity, category, place and version, out of all labelled records. An invented record lowers the score, and so does a report that is refused by mistake. Each record counts under its own category |
| `coverage_accounting` | Reports whose status is right: complete, partial, failed or refused |
| `reliability` | Cases that give the same result three times in a row |
| `accuracy` | Issues that Doctor finds by itself. Not measured, because Doctor only reads reports from other tools today |

A case that cannot be read still counts. When there is nothing to measure, the state is `unmeasured` and the value is empty.

These scores show that Doctor reads reports faithfully. They come from small synthetic files, so they say nothing about how many real vulnerabilities are found.

Cases of the same family always stay in the same split, `open` or `heldout`.

```sh
cargo test -p doctor-cli --test scorecard
```

The test fails when the result differs from `scorecard.json`. After a change you intended, write the new one with `WRITE_SCORECARD=1` and review the difference.

The synthetic files under `inventory/` describe one scope with three components.
The rows in `contract.json` give the expected name, installed version, usage and relationship.
The accounting examples describe possible outcomes, including an unknown denominator.
They are public contract tests and carry no detection credit. An inventory alone has zero
assessed components. No held-out detection set has been evaluated.
