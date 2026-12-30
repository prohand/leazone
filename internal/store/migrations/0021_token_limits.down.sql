-- An older version does not know these tokens (their hash covers the limits):
-- they are revoked, so that they are not listed as usable.
UPDATE api_tokens SET revoked_at = CAST(strftime('%s', 'now') AS INTEGER) * 1000
    WHERE limits IS NOT NULL AND revoked_at IS NULL;
-- Replication triggers name the api_tokens columns; they are recreated at start.
DROP TRIGGER IF EXISTS repl_api_tokens_i;
DROP TRIGGER IF EXISTS repl_api_tokens_u;
DROP TRIGGER IF EXISTS repl_api_tokens_d;
ALTER TABLE api_tokens DROP COLUMN limits;
