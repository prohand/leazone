-- DNS automation: TSIG keys of the dynamic updates (RFC 2136) and API
-- tokens limited to some zones.

-- A key may change the manual records of its zones, optionally only some
-- names and types. The secret is sealed with the data key.
CREATE TABLE tsig_keys (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,           -- key name, lowercase, without the final dot
    algorithm  TEXT NOT NULL CHECK (algorithm IN ('hmac-sha256', 'hmac-sha512')),
    secret_enc TEXT NOT NULL,
    zones      TEXT NOT NULL DEFAULT '[]',     -- JSON array of zone ids
    names      TEXT NOT NULL DEFAULT '[]',     -- JSON array of name patterns, [] = every name
    types      TEXT NOT NULL DEFAULT '[]',     -- JSON array of record types, [] = every type
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

-- JSON array of zone ids; NULL = not limited (tokens created before).
ALTER TABLE api_tokens ADD COLUMN zones TEXT;
