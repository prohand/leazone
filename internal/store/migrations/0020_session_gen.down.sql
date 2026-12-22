-- An older version does not compare the numbers: end what they end.
UPDATE sessions SET revoked_at = CAST(strftime('%s', 'now') AS INTEGER) * 1000
    WHERE revoked_at IS NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = sessions.user_id
        AND (u.sessions_gen = sessions.user_gen OR (u.sessions_kept <> '' AND u.sessions_kept = sessions.public_id)));
-- Replication triggers name the columns; they are recreated at start.
DROP TRIGGER IF EXISTS repl_users_i;
DROP TRIGGER IF EXISTS repl_users_u;
DROP TRIGGER IF EXISTS repl_users_d;
DROP TRIGGER IF EXISTS repl_sessions_i;
DROP TRIGGER IF EXISTS repl_sessions_u;
DROP TRIGGER IF EXISTS repl_sessions_d;
ALTER TABLE sessions DROP COLUMN user_gen;
ALTER TABLE users DROP COLUMN sessions_kept;
ALTER TABLE users DROP COLUMN sessions_gen;
