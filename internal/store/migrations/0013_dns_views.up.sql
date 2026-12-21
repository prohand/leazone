-- Split-horizon DNS: named groups of networks, and records limited to one.

CREATE TABLE dns_views (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    networks   TEXT NOT NULL,              -- JSON array of CIDRs, each in one view only
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

-- '' = every client. No foreign key: a record of an unknown view is never
-- served, and the column can be dropped again.
ALTER TABLE records ADD COLUMN view_id TEXT NOT NULL DEFAULT '';
