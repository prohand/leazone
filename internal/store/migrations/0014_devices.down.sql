ALTER TABLE known_devices DROP COLUMN last_scope_id;
ALTER TABLE known_devices DROP COLUMN last_hostname;
ALTER TABLE known_devices DROP COLUMN last_ip;
ALTER TABLE known_devices DROP COLUMN last_seen;
DROP TABLE devices;
