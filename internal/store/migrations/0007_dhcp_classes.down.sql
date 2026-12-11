-- The replication triggers name every column: drop them first (they are
-- recreated from the schema at the next start).
DROP TRIGGER IF EXISTS repl_dhcp_scopes_i;
DROP TRIGGER IF EXISTS repl_dhcp_scopes_u;
DROP TRIGGER IF EXISTS repl_dhcp_scopes_d;
DROP TRIGGER IF EXISTS repl_dhcp_reservations_i;
DROP TRIGGER IF EXISTS repl_dhcp_reservations_u;
DROP TRIGGER IF EXISTS repl_dhcp_reservations_d;
ALTER TABLE dhcp_reservations DROP COLUMN options;
ALTER TABLE dhcp_reservations DROP COLUMN boot_file;
ALTER TABLE dhcp_reservations DROP COLUMN next_server;
ALTER TABLE dhcp_scopes DROP COLUMN known_clients_only;
ALTER TABLE dhcp_scopes DROP COLUMN classes;
ALTER TABLE dhcp_scopes DROP COLUMN boot_file;
ALTER TABLE dhcp_scopes DROP COLUMN next_server;
