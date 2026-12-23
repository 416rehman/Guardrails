CREATE TABLE IF NOT EXISTS directory_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL
);
INSERT OR IGNORE INTO directory_meta (id, revision) VALUES (1, 0);
CREATE TABLE IF NOT EXISTS cell (
    cell_id TEXT PRIMARY KEY,
    origin TEXT NOT NULL,
    region TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS organisation_shard (
    organisation_id TEXT NOT NULL,
    bucket_lo INTEGER NOT NULL,
    bucket_hi INTEGER NOT NULL,
    cell_id TEXT NOT NULL REFERENCES cell (cell_id),
    state TEXT NOT NULL,
    PRIMARY KEY (organisation_id, bucket_lo),
    CHECK (bucket_lo <= bucket_hi)
);
CREATE TABLE IF NOT EXISTS provider_member (
    provider_id TEXT NOT NULL,
    organisation_id TEXT NOT NULL,
    PRIMARY KEY (provider_id, organisation_id)
);
