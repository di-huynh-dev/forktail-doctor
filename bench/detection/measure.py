import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPEATS = 3
SCORING_UNIT = 2
PACKAGES = 2000
ADVISORIES = 10000


def write(folder, lockfile, manifest, advisories):
    (folder / "yarn.lock").write_text(lockfile)
    (folder / "package.json").write_text(json.dumps(manifest))
    (folder / "advisories.json").write_text(json.dumps(advisories))


def assess(program, folder):
    words = ["assess", "--lockfile", "yarn.lock", "--advisories", "advisories.json", "--format", "json"]
    with (folder / "out").open("w+b") as out, (folder / "err").open("w+b") as err:
        start = time.perf_counter()
        child = subprocess.Popen([program, *words], cwd=folder, stdout=out, stderr=err, env={})
        _, status, usage = os.wait4(child.pid, 0)
        spent = (time.perf_counter() - start) * 1000
        child.returncode = os.waitstatus_to_exitcode(status)
        if child.returncode not in (0, 3, 4):
            err.seek(0)
            sys.exit(err.read().decode())
        out.seek(0)
        return spent, usage.ru_maxrss, child.returncode, json.loads(out.read())


def peak_memory(runs):
    peak = max(memory for _, memory, _, _ in runs)
    return round(peak / (1 << 20 if sys.platform == "darwin" else 1 << 10), 1)


def summary(times):
    ordered = sorted(times)
    place = max(0, -(-len(ordered) * 95 // 100) - 1)
    return {"median_ms": round(statistics.median(ordered), 1), "p95_ms": round(ordered[place], 1)}


def large(folder):
    lines = ["# yarn lockfile v1", "", ""]
    for index in range(PACKAGES):
        lines += [f"package-{index}@^1.0.0:", '  version "1.5.0"', ""]
    manifest = {"dependencies": {f"package-{index}": "^1.0.0" for index in range(PACKAGES)}}
    advisories = [
        {
            "id": f"TEST-{index}",
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": f"package-{index}"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.6.0"}]}],
                }
            ],
        }
        for index in range(ADVISORIES)
    ]
    write(folder, "\n".join(lines), manifest, advisories)


def main():
    git = lambda *words: subprocess.run(
        ["git", "-C", str(ROOT), *words], check=True, capture_output=True, text=True
    ).stdout.strip()
    if git("status", "--porcelain", "crates", "Cargo.lock"):
        sys.exit("Commit the source first, so the run can name the commit it measured")
    subprocess.run(["cargo", "build", "--release", "--locked"], cwd=ROOT, check=True)
    name = "forktail-doctor.exe" if sys.platform == "win32" else "forktail-doctor"
    program = str(ROOT / "target/release" / name)
    text = (ROOT / "bench/detection/heldout.json").read_bytes()
    cases = json.loads(text)["cases"]
    done, same, matcher = [], 0, None
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        for case in cases:
            write(folder, case["lockfile"], case["manifest"], case["advisories"])
            runs = [assess(program, folder) for _ in range(REPEATS)]
            done += runs
            same += all(run[2:] == runs[0][2:] for run in runs)
            matcher = runs[0][3].get("matcher", matcher)
        large(folder)
        runs = [assess(program, folder) for _ in range(20)]
        found = runs[0][3]["detection"]
    report = {
        "schema_version": 1,
        "is_blind": False,
        "commit": git("rev-parse", "HEAD"),
        "dataset_sha256": hashlib.sha256(text).hexdigest(),
        "matcher": matcher,
        "scoring_unit": SCORING_UNIT,
        "platform": f"{platform.system()} {platform.release()} {platform.machine()}",
        "repeats": REPEATS,
        "cases": len(cases),
        "identical_results": same,
        **summary([spent for spent, *_ in done]),
        "peak_memory_mib": peak_memory(done),
        "large_synthetic": {
            "packages": found["components"],
            "advisories": found["advisories"],
            "affected": found["affected"],
            "runs": len(runs),
            **summary([spent for spent, *_ in runs]),
            "peak_memory_mib": peak_memory(runs),
        },
    }
    target = ROOT / "bench/detection/release-run.json"
    target.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


main()
