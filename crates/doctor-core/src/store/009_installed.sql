CREATE TABLE installed_packages (
    import_seq INTEGER PRIMARY KEY REFERENCES imports(seq) ON DELETE CASCADE,
    record TEXT NOT NULL
) STRICT;
