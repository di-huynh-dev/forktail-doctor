CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    name TEXT NOT NULL,
    root TEXT NOT NULL UNIQUE
) STRICT;

CREATE TABLE imports (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    format TEXT NOT NULL,
    imported_ms INTEGER NOT NULL,
    UNIQUE (project_id, key)
) STRICT;

CREATE TABLE runs (
    id TEXT PRIMARY KEY,
    import_seq INTEGER NOT NULL REFERENCES imports(seq) ON DELETE CASCADE,
    run_index INTEGER NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    tool TEXT NOT NULL,
    scope TEXT NOT NULL,
    category TEXT NOT NULL,
    revision TEXT,
    order_ms INTEGER NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0,
    record TEXT NOT NULL,
    components TEXT NOT NULL,
    UNIQUE (import_seq, run_index)
) STRICT;

CREATE INDEX runs_latest ON runs (project_id, tool, scope, order_ms DESC, import_seq DESC);

CREATE TABLE findings (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    key TEXT NOT NULL,
    category TEXT NOT NULL,
    severity INTEGER NOT NULL,
    no_path INTEGER NOT NULL,
    path TEXT NOT NULL,
    no_line INTEGER NOT NULL,
    line INTEGER NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (run_id, id)
) STRICT;

CREATE INDEX findings_order ON findings (severity, project_id, no_path, path, no_line, line, id);
CREATE INDEX findings_key ON findings (project_id, key);
