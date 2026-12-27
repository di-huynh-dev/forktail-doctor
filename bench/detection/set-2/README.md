# Held-out set 2: npm packages in Yarn Classic lockfiles against OSV advisories

186 cases, written from `CONTRACT.md` alone. No scanner, network, existing set or other folder was used.

## How the labels were made

- `tables/*.txt` holds every case in a compact text form. The kind, state, groups, source, raw version and completeness of each component were written there by hand, next to the packages and advisories, before any checking code existed.
- `generate.py` turns the tables into `heldout-2.json`. It fills in lockfile syntax, quotes, resolved lines, hashes and long identifiers. It computes no state, group, source or kind.
- `check.py` reads only `heldout-2.json`. It has its own lockfile parser, SemVer comparison and range evaluation, applies the contract, and compares the result with the labels.
- `prove.py` alters labels in a temporary copy and confirms that `check.py` reports them.

Table notation: `i` introduced, `f` fixed, `l` last_affected, `x` limit; `S` SEMVER, `E` ECOSYSTEM, `G` GIT, `T:` any other type, `V` version list; `G:` GHSA-test-, `C:` CVE-2099-; `AFF`, `NOT`, `UNR` for the state; `gap` for not complete; `;;` between items, `=>` version, `@@` resolved line, `%%` name line, `->` dependencies, `?` optional.

## Cross-check

First run of the checker over all 186 cases and 366 components: 0 differences and 0 structure problems.

- Labels changed after the cross-check: 0.
- Checker rules changed after the cross-check: 0. Later edits to `check.py` only simplified one expression and fixed the handling of the `--families` option.
- Changed before the first run, on rereading the tables: `bigproject-03` had a prerelease outside its range and a package that nothing used. The range and one dependency line were corrected; no label changed.

The labels and the checker have the same author. Agreement shows that the labels are free of slips, not that every reading of the contract below is the intended one.

Proof that the checker can fail: 32 altered labels (18 states, 6 groups, 2 sources, 2 raw versions, 2 completeness flags, 1 name, 1 version) in 32 cases were all reported, as were 7 structure faults (kind, missing row, extra row, unused key, missing key, version outside its range, duplicate id). No unaltered case was reported.

## Readings of the contract

1. Only records that match the component can link others into a group. A record that does not match, is withdrawn or is unreadable neither links nor adds identifiers (`aliaschain-06`, `aliaschain-07`, `withdrawn-03`, `withdrawn-05`, `mixedreadable-03`).
2. `last_affected` and a later `introduced` at one version: only that version itself is tested (`lastaffected-06`). Whether later versions are affected is not settled, so it is left out.
3. When one of two entries for the same name in one record is unreadable and the other does not match, the record is unreadable (`unreadable-09`).
4. SemVer 2.0 has no upper bound for numbers, so numbers above 2^53 are valid and compare exactly (`boundary-09`, `boundary-10`).
5. The real name of an `npm:` alias comes from the pattern, also when the entry has a `name` line with the alias (`npmalias-07`).
6. `raw_version` is the text without the surrounding quotes.
7. "Ends in .git" is applied to the path of the address, without query and fragment (`gitsource-04`, `localsource-05`).
8. Names are compared with upper and lower case kept apart (`nearname-03`).
9. An `affected` entry with `ranges: []` and `versions: []` counts as having neither (`unreadable-04`).
10. Two lock entries from git with one name and version are two rows with equal content (`gitsource-05`).
11. All hosts are under `example.invalid`, except `registry.yarnpkg.com`, which the contract names, and `codeload.github.com`, which Yarn writes for `github:user/repo` and `user/repo`. The users and repositories are invented.

Names were invented without looking them up in the registry, because the network was not used.

## Families

| family | positive | benign | incomplete |
|---|---|---|---|
| aliaschain | 7 | 1 | 0 |
| bigproject | 2 | 3 | 3 |
| boundary | 5 | 5 | 0 |
| buildmeta | 2 | 2 | 0 |
| ecosystem | 2 | 3 | 1 |
| eventorder | 4 | 4 | 0 |
| gitsource | 0 | 0 | 5 |
| lastaffected | 4 | 4 | 0 |
| limit | 4 | 4 | 0 |
| localsource | 0 | 0 | 5 |
| merged | 3 | 2 | 1 |
| mixedreadable | 1 | 1 | 5 |
| multipackage | 3 | 3 | 1 |
| multirange | 5 | 4 | 0 |
| multiversion | 5 | 3 | 0 |
| nearname | 1 | 5 | 0 |
| nested | 3 | 3 | 1 |
| npmalias | 6 | 3 | 1 |
| prerelease | 5 | 4 | 0 |
| quoting | 3 | 2 | 0 |
| rawversion | 1 | 1 | 7 |
| samename | 0 | 0 | 4 |
| scoped | 3 | 2 | 1 |
| unreadable | 0 | 1 | 8 |
| versionlist | 4 | 3 | 0 |
| withdrawn | 3 | 3 | 1 |
| total | 76 | 66 | 44 |

Components: 101 affected, 205 not affected, 60 unresolved.

## Reproduce

Python 3 standard library only; each command takes under a few seconds.

```
python3 -I generate.py
python3 -I check.py --families
python3 -I prove.py
```
