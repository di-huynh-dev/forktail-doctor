import argparse
import collections
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REPEATS = 3
WORKERS = 4
EXITS = {
    "doctor": {"benign": {0}, "positive": {3}, "incomplete": {3, 4}},
    "osv_scanner": {"benign": {0}, "positive": {1}, "incomplete": {1, 127, 128, 129, 130}},
}
SCORING_UNIT = 2
DENY = "(version 1)(allow default)(deny network*)"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def isolated(words):
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        return ["sandbox-exec", "-p", DENY, *words]
    return words


def run(words, folder, env):
    done = subprocess.run(isolated(words), cwd=folder, env=env, capture_output=True, timeout=60)
    try:
        report = json.loads(done.stdout)
    except ValueError:
        report = None
    return done.returncode, report


def read_doctor(program, folder):
    words = ["assess", "--lockfile", "yarn.lock", "--advisories", "advisories.json", "--format", "json"]
    code, report = run([program, *words], folder, {})
    report = report if report and "detection" in report else {}
    rows = report.get("detection", {}).get("rows", [])
    return {
        "code": code,
        "is_finished": code in (0, 3, 4) and bool(report),
        "says_incomplete": not report.get("is_complete", False),
        "rows": [
            {
                "name": row["name"],
                "raw": row["raw_version"],
                "source": row["source"],
                "state": row["state"],
                "is_complete": row["is_complete"],
                "groups": [sorted(group) for group in row["issues"]],
            }
            for row in rows
        ],
    }


def read_osv(program, folder):
    cache = folder / "cache"
    archive = cache / "osv-scalibr/npm/all.zip"
    archive.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive, "w") as target:
        for record in json.loads((folder / "advisories.json").read_text()):
            target.writestr(record["id"] + ".json", json.dumps(record))
    words = ["scan", "source", "--offline", "--format", "json", "--all-packages", "-L", "yarn.lock"]
    env = {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(cache), "HOME": str(folder)}
    code, report = run([program, *words], folder, env)
    rows = []
    for source in (report or {}).get("results") or []:
        for entry in source.get("packages") or []:
            package = entry["package"]
            groups = [
                sorted({*(group.get("ids") or []), *(group.get("aliases") or [])})
                for group in entry.get("groups") or []
            ]
            rows.append(
                {
                    "name": package.get("name"),
                    "raw": package.get("version") or None,
                    "source": None,
                    "state": "affected" if groups else None,
                    "is_complete": None,
                    "groups": groups,
                }
            )
    is_finished = code in (0, 1) and isinstance(report, dict) and "results" in report
    return {"code": code, "is_finished": is_finished, "says_incomplete": not is_finished, "rows": rows}


def labels(case):
    rows = []
    for name, version, state, groups, *facts in case["expected"]:
        known = facts[0] if facts else {}
        rows.append(
            {
                "name": name,
                "raw": known.get("raw_version", version),
                "source": known.get("source"),
                "state": state,
                "is_complete": known.get("is_complete", True if facts else None) if state != "unresolved" else False,
                "groups": groups,
            }
        )
    return sorted(rows, key=lambda row: (row["source"] or "", row["state"]) if row["source"] != "registry" else ("", ""))


def pair_rows(expected, found, has_raw):
    left = list(found)
    pairs = []
    for want in expected:
        def fits(row):
            same_text = row["raw"] == want["raw"] or not has_raw and want["raw"] is None
            same_source = None in (row["source"], want["source"]) or row["source"] == want["source"]
            return row["name"] == want["name"] and same_text and same_source

        match = next((row for row in left if fits(row)), None)
        if match is not None:
            left.remove(match)
        pairs.append((want, match))
    return pairs, left


def match_groups(expected, found):
    links = [[i for i, other in enumerate(found) if set(group) & set(other)] for group in expected]
    taken = {}

    def place(group, tried):
        for other in links[group]:
            if other in tried:
                continue
            tried.add(other)
            if other not in taken or place(taken[other], tried):
                taken[other] = group
                return True
        return False

    matched = sum(place(group, set()) for group in range(len(expected)))
    return matched, len(found) - matched, len(expected) - matched


def is_supported(row):
    return row["source"] in (None, "registry") and bool(row["raw"]) and row["state"] != "unresolved"


def ratio(part, whole):
    return round(part / whole, 4) if whole else None


def score(cases, results, exits):
    total = {name: collections.Counter() for name in ("supported", "full")}
    count = collections.Counter()
    wrong = []
    for case, result in zip(cases, results):
        expected = labels(case)
        has_raw = len(case["expected"][0]) > 4 if case["expected"] else True
        pairs, left = pair_rows(expected, result["rows"], has_raw)
        problems = []
        count["finished"] += result["is_finished"]
        count["incomplete_cases"] += case["kind"] == "incomplete"
        is_silent = case["kind"] == "incomplete" and result["code"] == 0
        count["incomplete_with_exit_0"] += is_silent
        if is_silent:
            problems.append("exit 0 with a required gap")
        if not result["is_finished"]:
            problems.append(f"ended with {result['code']}")
        is_right_exit = result["code"] in exits[case["kind"]]
        count["exit_codes_right"] += is_right_exit
        if not is_right_exit and result["is_finished"] and not is_silent:
            problems.append(f"ended with {result['code']}, which does not fit a {case['kind']} case")
        inside, outside = set(), set()
        for want in expected:
            (inside if is_supported(want) else outside).add(want["name"])
        count["identities"] += len(expected)
        count["identities_extra"] += len(left)
        for want, row in pairs:
            matched, extra, missing = match_groups(want["groups"], row["groups"] if row else [])
            scopes = ["full"]
            if is_supported(want):
                scopes.append("supported")
            for scope in scopes:
                total[scope].update(
                    components=1, accounted=int(row is not None), matched=matched, extra=extra, missing=missing
                )
            count["identities_exact"] += row is not None
            count["unresolved_required"] += want["state"] == "unresolved"
            count["unresolved_stated"] += bool(row) and want["state"] == row["state"] == "unresolved"
            count["open_required"] += want["is_complete"] is False
            count["open_stated"] += bool(row) and want["is_complete"] is row["is_complete"] is False
            count["states_right"] += bool(row) and row["state"] == want["state"]
            place = f"{want['name']} {want['raw']} {want['source'] or ''}".strip()
            if row is None:
                problems.append(f"{place}: not listed")
            elif row["state"] is not None and row["state"] != want["state"]:
                problems.append(f"{place}: {row['state']}, expected {want['state']}")
            elif None not in (row["is_complete"], want["is_complete"]) and row["is_complete"] != want["is_complete"]:
                problems.append(f"{place}: completeness {row['is_complete']}")
            if extra or missing:
                problems.append(f"{place}: {extra} groups too many, {missing} missing")
        for row in left:
            extra = len(row["groups"])
            total["full"].update(extra=extra)
            if row["source"] in (None, "registry") and row["name"] not in outside - inside:
                total["supported"].update(extra=extra)
            problems.append(f"{row['name']} {row['raw']}: not expected")
        if problems:
            wrong.append({"case": case["id"], "problems": problems})
    report = {"cases": len(cases), **count}
    for name, scope in total.items():
        found, asked = scope["matched"] + scope["extra"], scope["matched"] + scope["missing"]
        report[name] = {
            **scope,
            "precision": ratio(scope["matched"], found),
            "recall": ratio(scope["matched"], asked),
        }
    report["differences"] = wrong
    return report


def measure(cases, program, read, exits):
    with tempfile.TemporaryDirectory() as name:

        def measure_case(index):
            case = cases[index]
            folder = Path(name).resolve() / str(index)
            folder.mkdir()
            (folder / "yarn.lock").write_text(case["lockfile"])
            (folder / "package.json").write_text(json.dumps(case["manifest"]))
            (folder / "advisories.json").write_text(json.dumps(case["advisories"]))
            return [read(program, folder) for _ in range(REPEATS)]

        with ThreadPoolExecutor(WORKERS) as pool:
            runs = list(pool.map(measure_case, range(len(cases))))
    stable = sum(all(other == case[0] for other in case) for case in runs)
    results = [case[0] for case in runs]
    version = subprocess.run(isolated([program, "--version"]), env={}, capture_output=True, text=True)
    version = version.stdout.strip().splitlines()
    return {
        "version": version[0] if version else None,
        "executable_sha256": sha256(program),
        "identical_results": stable,
        **score(cases, results, exits),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--set", default=str(HERE / "heldout.json"))
    parser.add_argument("--osv-scanner")
    parser.add_argument("--blind", action="store_true")
    parser.add_argument("--out")
    args = parser.parse_args()
    git = lambda *words: subprocess.run(
        ["git", "-C", str(ROOT), *words], check=True, capture_output=True, text=True
    ).stdout.strip()
    if git("status", "--porcelain", "crates", "Cargo.lock", os.path.relpath(args.set, ROOT)):
        sys.exit("Commit the source and the set first, so the run can name what it measured")
    subprocess.run(["cargo", "build", "--release", "--locked", "-p", "doctor-cli"], cwd=ROOT, check=True)
    known = json.loads(Path(args.set).read_text())
    cases = known["cases"]
    tools = {"doctor": (str(ROOT / "target/release/forktail-doctor"), read_doctor)}
    if args.osv_scanner:
        tools["osv_scanner"] = (str(Path(args.osv_scanner).resolve()), read_osv)
    snapshots = hashlib.sha256()
    for case in cases:
        snapshots.update(json.dumps(case["advisories"], sort_keys=True).encode())
    report = {
        "schema_version": 1,
        "is_blind": args.blind,
        "commit": git("rev-parse", "HEAD"),
        "dataset": os.path.relpath(args.set, ROOT),
        "dataset_sha256": sha256(args.set),
        "advisories_sha256": snapshots.hexdigest(),
        "scoring_unit": SCORING_UNIT,
        "normalization": "Groups are sorted lists of IDs and aliases. Packages are paired by name, raw version and, where stated, source. Rows with equal text are counted one by one",
        "platform": f"{platform.system()} {platform.release()} {platform.machine()}",
        "network": "blocked" if len(isolated([])) else "not blocked",
        "repeats": REPEATS,
        "tools": {name: measure(cases, *tool, EXITS[name]) for name, tool in tools.items()},
    }
    text = json.dumps(report, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text)
    print(text)


main()
