-- One schema for SQLite and PostgreSQL. The tests run it on both.
-- A release is identified by the hash of its SBOM file, so loading the same
-- file twice cannot create a second copy.

CREATE TABLE IF NOT EXISTS release (
    sha256   TEXT PRIMARY KEY,
    label    TEXT NOT NULL,
    built_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS component (
    release_sha256 TEXT    NOT NULL REFERENCES release (sha256),
    position       INTEGER NOT NULL,  -- order in the file; names can repeat
    name           TEXT    NOT NULL,
    version        TEXT    NOT NULL,
    type           TEXT    NOT NULL,
    purl           TEXT    NOT NULL,  -- '' when the SBOM has none
    cpe            TEXT    NOT NULL,  -- '' when the SBOM has none
    status         TEXT    NOT NULL CHECK (status IN ('matchable', 'no_identifier', 'unusable_version')),
    reason         TEXT    NOT NULL,
    PRIMARY KEY (release_sha256, position),
    CHECK ((status = 'matchable') = (reason = ''))  -- a flagged component always says why
);

CREATE INDEX IF NOT EXISTS component_by_name ON component (release_sha256, name, version);

CREATE TABLE IF NOT EXISTS component_change (
    old_sha256  TEXT    NOT NULL REFERENCES release (sha256),
    new_sha256  TEXT    NOT NULL REFERENCES release (sha256),
    position    INTEGER NOT NULL,
    name        TEXT    NOT NULL,
    kind        TEXT    NOT NULL CHECK (kind IN ('added', 'removed', 'upgraded', 'downgraded', 'changed')),
    old_version TEXT    NOT NULL,  -- '' for an added component
    new_version TEXT    NOT NULL,  -- '' for a removed component
    PRIMARY KEY (old_sha256, new_sha256, position)
);
