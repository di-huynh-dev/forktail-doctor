CREATE TABLE scans (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scanned_ms INTEGER NOT NULL,
    record TEXT NOT NULL
) STRICT;

CREATE INDEX scans_by_project ON scans (project_id, scanned_ms DESC);
