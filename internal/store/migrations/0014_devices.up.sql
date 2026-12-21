-- Names, notes and tags given to the devices by the users (configuration).
CREATE TABLE devices (
    id           TEXT PRIMARY KEY, -- MAC address, or IP address of a device without a known MAC
    name         TEXT NOT NULL DEFAULT '',
    note         TEXT NOT NULL DEFAULT '',
    tags         TEXT NOT NULL DEFAULT '[]', -- JSON list
    forgotten_at INTEGER NOT NULL DEFAULT 0, -- forgotten by a user: hidden until it is seen again
    updated_at   INTEGER NOT NULL
);

-- Last activity of the known devices. Local to each node, like the rest of
-- the table: both nodes learn it from the synchronized leases.
ALTER TABLE known_devices ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0;
ALTER TABLE known_devices ADD COLUMN last_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE known_devices ADD COLUMN last_hostname TEXT NOT NULL DEFAULT '';
ALTER TABLE known_devices ADD COLUMN last_scope_id TEXT NOT NULL DEFAULT '';
UPDATE known_devices SET last_ip = ip, last_hostname = hostname, last_scope_id = scope_id;
