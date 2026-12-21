-- DHCPv6 with address assignment: scopes, reservations and leases.

CREATE TABLE dhcp6_scopes (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    enabled      INTEGER NOT NULL DEFAULT 1,
    network      TEXT NOT NULL,              -- IPv6 prefix, /64 or longer
    range_start  TEXT NOT NULL,
    range_end    TEXT NOT NULL,
    exclusions   TEXT NOT NULL DEFAULT '[]', -- JSON [{start,end}]
    preferred    INTEGER NOT NULL,           -- lifetimes, in seconds
    valid        INTEGER NOT NULL,
    dns_servers  TEXT NOT NULL DEFAULT '[]',
    domain       TEXT NOT NULL DEFAULT '',   -- search domain
    rapid_commit INTEGER NOT NULL DEFAULT 0,
    ddns_enabled INTEGER NOT NULL DEFAULT 1,
    ddns_domain  TEXT NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

CREATE TABLE dhcp6_reservations (
    id          TEXT PRIMARY KEY,
    scope_id    TEXT NOT NULL REFERENCES dhcp6_scopes(id) ON DELETE CASCADE,
    ip          TEXT NOT NULL,
    duid        TEXT NOT NULL DEFAULT '',
    mac         TEXT NOT NULL DEFAULT '',
    hostname    TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    UNIQUE (scope_id, ip)
);

-- Leases are state, synchronized between the nodes like dhcp_leases.
CREATE TABLE dhcp6_leases (
    scope_id   TEXT NOT NULL REFERENCES dhcp6_scopes(id) ON DELETE CASCADE,
    ip         TEXT NOT NULL,
    duid       TEXT NOT NULL DEFAULT '',
    iaid       TEXT NOT NULL DEFAULT '',
    mac        TEXT NOT NULL DEFAULT '',
    hostname   TEXT NOT NULL DEFAULT '',
    state      TEXT NOT NULL CHECK (state IN ('bound', 'released', 'expired', 'declined')),
    starts     INTEGER NOT NULL,
    ends       INTEGER NOT NULL,
    relay      TEXT NOT NULL DEFAULT '',
    dns_name   TEXT NOT NULL DEFAULT '',
    owner_node TEXT NOT NULL DEFAULT '',
    hlc        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (scope_id, ip)
);
