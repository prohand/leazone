DROP INDEX IF EXISTS records_dhcp_owner;
-- Replication triggers name the api_tokens columns; they are recreated at start.
DROP TRIGGER IF EXISTS repl_api_tokens_i;
DROP TRIGGER IF EXISTS repl_api_tokens_u;
DROP TRIGGER IF EXISTS repl_api_tokens_d;
ALTER TABLE api_tokens DROP COLUMN created_via;
