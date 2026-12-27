import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
document = json.loads((HERE / "heldout-2.json").read_text())
cases = {case["id"]: case for case in document["cases"]}
OTHER = {"affected": "not_affected", "not_affected": "affected", "unresolved": "not_affected"}

LABELS = [
    ("boundary-02", "state"), ("boundary-06", "state"), ("prerelease-03", "state"),
    ("prerelease-08", "state"), ("eventorder-06", "state"), ("multirange-03", "state"),
    ("limit-02", "state"), ("lastaffected-01", "state"), ("versionlist-02", "state"),
    ("buildmeta-01", "state"), ("npmalias-02", "state"), ("scoped-02", "state"),
    ("ecosystem-03", "state"), ("withdrawn-02", "state"), ("unreadable-05", "state"),
    ("gitsource-02", "state"), ("samename-02", "state"), ("bigproject-04", "state"),
    ("aliaschain-01", "groups"), ("aliaschain-02", "groups"), ("aliaschain-06", "groups"),
    ("withdrawn-03", "groups"), ("mixedreadable-03", "groups"), ("bigproject-02", "groups"),
    ("gitsource-04", "source"), ("localsource-05", "source"), ("rawversion-03", "raw"),
    ("rawversion-04", "raw"), ("mixedreadable-01", "complete"), ("unreadable-02", "complete"),
    ("npmalias-05", "name"), ("rawversion-01", "version"),
]
STRUCTURE = [
    ("nested-01", "kind"), ("merged-05", "drop row"), ("multiversion-06", "extra row"),
    ("nested-02", "unused key"), ("quoting-01", "missing key"), ("boundary-01", "outside range"),
    ("boundary-04", "duplicate id"),
]


def change(case, what):
    rows = case["expected"]
    row = rows[0]
    if what == "state":
        row[2] = OTHER[row[2]]
    elif what == "groups":
        grouped = next(r for r in rows if r[3])
        ids = sorted({i for g in grouped[3] for i in g})
        grouped[3] = [ids[:-1]] if len(grouped[3]) == 1 else [ids]
    elif what == "source":
        row[4]["source"] = "url" if row[4]["source"] == "git" else "git"
    elif what == "raw":
        row[4]["raw_version"] = "1.0.0"
    elif what == "complete":
        row[4]["is_complete"] = not row[4]["is_complete"]
    elif what == "name":
        row[0] = "vexil"
    elif what == "version":
        row[1] = "1.2"
    elif what == "kind":
        case["kind"] = "benign"
    elif what == "drop row":
        rows.pop()
    elif what == "extra row":
        rows.append(json.loads(json.dumps(row)))
    elif what == "unused key":
        case["lockfile"] += "\nunasked@^1.0.0:\n  version \"1.0.0\"\n"
    elif what == "missing key":
        case["manifest"]["dependencies"]["unlocked"] = "^1.0.0"
    elif what == "outside range":
        case["manifest"]["dependencies"]["quillow"] = "^2.0.0"
        case["lockfile"] = case["lockfile"].replace("quillow@^1.0.0", "quillow@^2.0.0")
    elif what == "duplicate id":
        document["cases"].append(json.loads(json.dumps(case)))


for case_id, what in LABELS + STRUCTURE:
    before = json.dumps(document)
    change(cases[case_id], what)
    if json.dumps(document) == before:
        sys.exit("no change made in " + case_id)
target = HERE / "altered.json"
target.write_text(json.dumps(document))
run = subprocess.run([sys.executable, "-I", str(HERE / "check.py"), str(target)], capture_output=True, text=True)
target.unlink()
differences = {line.split()[0] for line in run.stdout.splitlines() if " DIFFERENCE " in line}
problems = {line.split()[0] for line in run.stdout.splitlines() if " PROBLEM " in line or line.endswith("duplicate id")}
labels = {case_id for case_id, _ in LABELS}
structure = {case_id for case_id, _ in STRUCTURE}
reported = differences | problems
print("labels altered", len(labels), "reported as differences", len(labels & differences))
print("structure faults", len(structure), "reported", len(structure & reported))
print("missed", sorted((labels - differences) | (structure - reported)))
print("reported without a change", sorted(reported - labels - structure))
print("exit code of the checker", run.returncode)
ok = labels <= differences and structure <= reported and reported <= labels | structure and run.returncode == 1
sys.exit(0 if ok else 1)
