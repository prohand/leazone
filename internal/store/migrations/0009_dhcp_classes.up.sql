-- DHCP client classes (PXE...), boot settings, "known clients only" and
-- per-reservation options. JSON columns, like the other scope settings:
-- they are always read with their scope or reservation. Replication and
-- backups pick up new columns by themselves (triggers built from the schema).
ALTER TABLE dhcp_scopes ADD COLUMN next_server TEXT NOT NULL DEFAULT '';
ALTER TABLE dhcp_scopes ADD COLUMN boot_file TEXT NOT NULL DEFAULT '';
ALTER TABLE dhcp_scopes ADD COLUMN classes TEXT NOT NULL DEFAULT '[]'; -- JSON [{name,vendorClass,userClass,arch,macPrefix,nextServer,bootFile,options}]
ALTER TABLE dhcp_scopes ADD COLUMN known_clients_only INTEGER NOT NULL DEFAULT 0;
ALTER TABLE dhcp_reservations ADD COLUMN next_server TEXT NOT NULL DEFAULT '';
ALTER TABLE dhcp_reservations ADD COLUMN boot_file TEXT NOT NULL DEFAULT '';
ALTER TABLE dhcp_reservations ADD COLUMN options TEXT NOT NULL DEFAULT '[]'; -- JSON [{code,type,value}]
