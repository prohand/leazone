-- Devices seen on the network (MAC of an active DHCP lease), to tell when a
-- new one appears. Local to each node: both nodes learn from the leases,
-- which are synchronized.
CREATE TABLE known_devices (
    mac        TEXT PRIMARY KEY,
    first_seen INTEGER NOT NULL,
    ip         TEXT NOT NULL DEFAULT '',
    hostname   TEXT NOT NULL DEFAULT '',
    scope_id   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX known_devices_first_seen ON known_devices(first_seen);
