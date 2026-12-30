CREATE TABLE events (
    tenant  TEXT    NOT NULL,
    n       INTEGER NOT NULL CHECK (n >= 1 AND n <= 64),
    request TEXT    NOT NULL,
    stamp   TEXT    NOT NULL,
    key     TEXT    NOT NULL,
    lo      TEXT    NOT NULL,
    hi      TEXT             CHECK (hi IS NULL OR lo < hi),
    tag     TEXT    NOT NULL,
    PRIMARY KEY (tenant, n),
    UNIQUE (tenant, request),
    UNIQUE (tenant, key, n)
) STRICT;

CREATE TABLE segments (
    tenant TEXT    NOT NULL,
    key    TEXT    NOT NULL,
    born   INTEGER NOT NULL,
    dead   INTEGER,
    lo     TEXT    NOT NULL,
    hi     TEXT,
    tag    TEXT    NOT NULL,
    origin INTEGER NOT NULL,
    PRIMARY KEY (tenant, key, born, lo),
    CHECK (hi IS NULL OR lo < hi),
    CHECK (origin >= 1 AND origin <= born AND born <= 64),
    CHECK (dead IS NULL OR (born < dead AND dead <= 64)),
    FOREIGN KEY (tenant, key, born)   REFERENCES events (tenant, key, n),
    FOREIGN KEY (tenant, key, origin) REFERENCES events (tenant, key, n),
    FOREIGN KEY (tenant, key, dead)   REFERENCES events (tenant, key, n)
) STRICT;

CREATE TRIGGER events_no_update
BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'events immutable');
END;

CREATE TRIGGER events_no_delete
BEFORE DELETE ON events
BEGIN
    SELECT RAISE(ABORT, 'events immutable');
END;

CREATE TRIGGER segments_no_delete
BEFORE DELETE ON segments
BEGIN
    SELECT RAISE(ABORT, 'segments immutable');
END;

CREATE TRIGGER segments_only_close
BEFORE UPDATE ON segments
WHEN OLD.dead IS NOT NULL
  OR NEW.dead IS NULL
  OR NEW.tenant != OLD.tenant
  OR NEW.key != OLD.key
  OR NEW.born != OLD.born
  OR NEW.lo != OLD.lo
  OR NOT (NEW.hi IS OLD.hi)
  OR NEW.tag != OLD.tag
  OR NEW.origin != OLD.origin
BEGIN
    SELECT RAISE(ABORT, 'segments only close');
END;
