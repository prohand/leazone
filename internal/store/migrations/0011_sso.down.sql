-- An older version does not know these sessions: some skipped the local
-- second factor.
UPDATE sessions SET revoked_at = CAST(strftime('%s', 'now') AS INTEGER) * 1000
    WHERE login_via <> '' AND revoked_at IS NULL;
ALTER TABLE sessions DROP COLUMN login_via;
DROP TABLE sso_links;
DELETE FROM settings WHERE key = 'sso';
