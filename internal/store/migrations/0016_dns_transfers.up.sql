-- Zone transfers (AXFR): secondary zones copied from other DNS servers, and
-- who may copy the zones of this server.

-- Definition of a secondary zone (configuration, replicated).
CREATE TABLE secondary_zones (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,      -- never the name of a row of zones
    primaries   TEXT NOT NULL,             -- JSON array of IP:port, in the order tried
    tsig_key_id TEXT NOT NULL DEFAULT '',  -- '' = not signed
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

-- Content of the secondary zones: each node fetches its own copy, so these
-- two tables are not replicated and not in the backups. No foreign key: a
-- replicated row of secondary_zones may be replaced.
CREATE TABLE secondary_zone_state (
    zone_id        TEXT PRIMARY KEY,
    serial         INTEGER NOT NULL,
    records        INTEGER NOT NULL,
    primary_addr   TEXT NOT NULL,          -- server of the last transfer
    transferred_at INTEGER NOT NULL,
    checked_at     INTEGER NOT NULL        -- last time a primary confirmed the content
);
CREATE TABLE secondary_zone_data (
    zone_id TEXT PRIMARY KEY,
    data    BLOB NOT NULL                  -- records in wire format, gzip
);

-- Who may copy a zone, and who is told of its changes (JSON object, '' = nobody).
ALTER TABLE zones ADD COLUMN transfer TEXT NOT NULL DEFAULT '';

-- A key signs either dynamic updates (the keys created before) or transfers,
-- never both.
ALTER TABLE tsig_keys ADD COLUMN usage TEXT NOT NULL DEFAULT 'update';
