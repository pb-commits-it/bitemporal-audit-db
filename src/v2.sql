CREATE TABLE temporal_fks (
    tenant     TEXT    NOT NULL,
    child_key  TEXT    NOT NULL,
    parent_key TEXT    NOT NULL,
    created_at INTEGER NOT NULL CHECK (created_at >= 1 AND created_at <= 64),
    PRIMARY KEY (tenant, child_key, parent_key),
    CHECK (child_key != parent_key),
    FOREIGN KEY (tenant, child_key, created_at) REFERENCES events (tenant, key, n)
) STRICT;

CREATE TABLE event_fks (
    tenant     TEXT    NOT NULL,
    n          INTEGER NOT NULL CHECK (n >= 1 AND n <= 64),
    parent_key TEXT    NOT NULL,
    PRIMARY KEY (tenant, n),
    FOREIGN KEY (tenant, n) REFERENCES events (tenant, n)
) STRICT;

CREATE TRIGGER temporal_fks_no_update
BEFORE UPDATE ON temporal_fks
BEGIN
    SELECT RAISE(ABORT, 'temporal_fks immutable');
END;

CREATE TRIGGER temporal_fks_no_delete
BEFORE DELETE ON temporal_fks
BEGIN
    SELECT RAISE(ABORT, 'temporal_fks immutable');
END;

CREATE TRIGGER event_fks_no_update
BEFORE UPDATE ON event_fks
BEGIN
    SELECT RAISE(ABORT, 'event_fks immutable');
END;

CREATE TRIGGER event_fks_no_delete
BEFORE DELETE ON event_fks
BEGIN
    SELECT RAISE(ABORT, 'event_fks immutable');
END;
