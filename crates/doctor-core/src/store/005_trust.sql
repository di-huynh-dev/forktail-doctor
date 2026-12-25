CREATE TABLE trusted_keys (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;

CREATE INDEX trusted_keys_by_project ON trusted_keys (project_id);

CREATE TABLE evaluations (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;

CREATE INDEX evaluations_by_snapshot ON evaluations (snapshot_id);
CREATE INDEX evaluations_by_project ON evaluations (project_id);

ALTER TABLE imports ADD COLUMN noted INTEGER NOT NULL DEFAULT 1;

UPDATE runs SET order_ms = (SELECT imported_ms FROM imports WHERE seq = runs.import_seq)
    WHERE order_ms > (SELECT imported_ms FROM imports WHERE seq = runs.import_seq);
