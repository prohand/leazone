-- An older version ignores the zone limit: a limited token would get every
-- right of its owner. Such tokens are revoked first.
UPDATE api_tokens SET revoked_at = CAST(strftime('%s', 'now') AS INTEGER) * 1000
    WHERE zones IS NOT NULL AND revoked_at IS NULL;
-- Replication triggers name the api_tokens columns; they are recreated at start.
DROP TRIGGER IF EXISTS repl_api_tokens_i;
DROP TRIGGER IF EXISTS repl_api_tokens_u;
DROP TRIGGER IF EXISTS repl_api_tokens_d;
ALTER TABLE api_tokens DROP COLUMN zones;
DROP TABLE tsig_keys;
