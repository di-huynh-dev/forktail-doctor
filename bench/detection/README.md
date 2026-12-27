# Held-out set for an offline npm vulnerability matcher

`heldout.json` holds 291 labelled cases: Yarn Classic lockfiles, their manifests, npm advisories in OSV format, and the expected state of every component. All package names, advisory IDs and hosts are synthetic.

## How the labels were made

1. Each case is a hand-written row in `table_a.txt`, `table_b.txt` or `table_c.txt`. The row states the installed versions, the advisories, the state of each component, the issue groups and the kind of the case.
2. `generate.py` only renders those rows into `package.json` objects, `yarn.lock` text and OSV records. It does not work out any state. It turns the advisory letters of a written group into their IDs and aliases.
3. `check.py` is a separate reference checker. It reads only `heldout.json`, parses the lockfiles, applies the label rules, and compares the result with the labels. It also checks structure: unique case IDs, kinds that match the states, every component listed once, every dependency pattern present as a lockfile key, no unused keys, and installed versions inside their ranges.

The author did not see the matcher, its source, its tests or its documents. The tables and the checker have the same author, so a rule misread in both places would not show up as a difference.

## Result of the cross-check

The first comparison found 0 differences, so no label was changed. It found 20 structure problems: 19 lockfile keys that nothing depended on, and one version outside its declared range. They were fixed by adding dependent packages and correcting the range. A few package names were then changed to avoid names that might exist. The final run has 0 differences and 0 structure problems. As a test of the checker, 30 labels were deliberately changed in a copy, and it reported all 30.

## Rules settled where the contract left room

- A version that is present but not valid SemVer is written as null in `expected`, as is a missing version.
- Validity is strict SemVer 2.0: two-part or four-part versions, leading zeros and empty identifiers are invalid.
- Numbers have no upper size, although npm itself refuses numbers above 2^53 - 1.
- A GitHub shorthand range counts as git. A tarball URL range counts as a URL even when it points at the npm registry.
- A component from git, a URL, `file:` or `link:` is unresolved even when no advisory names it.
- A GIT range beside a SEMVER range or a versions list is ignored, and the advisory is still readable.
- A range with an invalid event makes the advisory unreadable for that package, even when another range of it can be read and does not match.
- Groups are formed per component, from the advisories that apply to that component. `related` IDs do not join groups.
- `limit` caps the whole range, as in the OSV evaluation algorithm.
- A `name` line that Yarn writes in a merged alias entry is not the real name. The real name comes from the `npm:` range.

These situations are left out because the contract does not settle them: several limits in one range, an introduced event after a limit, fixed and introduced at the same version, an advisory with neither ranges nor versions, a versions list that differs from the installed version only in build metadata, an invalid event in an advisory that also has matching data, the same name and version from both a registry and git, and a component with no usable real name.

## Counts

| Family | Positive | Benign | Incomplete |
| --- | --- | --- | --- |
| boundaries | 10 | 10 | 0 |
| open-ended | 5 | 4 | 0 |
| multiple-ranges | 7 | 6 | 0 |
| out-of-order-events | 6 | 6 | 0 |
| prereleases | 11 | 10 | 0 |
| build-metadata | 5 | 5 | 0 |
| big-numbers | 6 | 6 | 0 |
| aliases | 8 | 6 | 0 |
| scoped-packages | 5 | 5 | 0 |
| two-versions | 5 | 4 | 0 |
| transitive | 6 | 4 | 0 |
| merged-patterns | 5 | 5 | 0 |
| lockfile-syntax | 5 | 5 | 0 |
| withdrawn | 3 | 5 | 0 |
| other-ecosystem | 3 | 5 | 0 |
| similar-names | 3 | 5 | 0 |
| versions-list | 6 | 6 | 0 |
| last-affected | 6 | 6 | 0 |
| alias-id-groups | 8 | 4 | 0 |
| limit | 5 | 5 | 0 |
| empty-advisory-list | 0 | 4 | 0 |
| unsupported-source | 0 | 0 | 13 |
| unusable-version | 0 | 0 | 10 |
| unreadable-advisory | 3 | 4 | 12 |
| mixed | 5 | 6 | 4 |
| **Total** | **126** | **126** | **39** |

Components: 142 affected, 245 not affected, 42 unresolved.

## Reproduce

```
python3 -I generate.py
python3 -I check.py
```
