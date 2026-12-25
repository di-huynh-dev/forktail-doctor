CREATE TABLE decisions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_key TEXT NOT NULL,
    disposition TEXT NOT NULL,
    expires_ms INTEGER,
    record TEXT NOT NULL
) STRICT;

CREATE INDEX decisions_latest ON decisions (project_id, finding_key, seq DESC);

CREATE TABLE snapshots (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;

CREATE TABLE snapshot_runs (
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    PRIMARY KEY (snapshot_id, run_id)
) STRICT;

CREATE INDEX snapshot_runs_by_run ON snapshot_runs (run_id);

CREATE TABLE baselines (
    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id)
) STRICT;
