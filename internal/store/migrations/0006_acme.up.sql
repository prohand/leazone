-- Let's Encrypt (ACME DNS-01): a new source of the HTTPS certificate.
-- SQLite cannot change a CHECK constraint: the table is rebuilt.
-- (Replication triggers are recreated at start.)
CREATE TABLE certificates_new (
    id         TEXT PRIMARY KEY,
    source     TEXT NOT NULL CHECK (source IN ('selfsigned', 'import', 'acme')),
    active     INTEGER NOT NULL DEFAULT 0,
    cert_pem   TEXT NOT NULL,
    key_enc    TEXT NOT NULL,
    not_after  INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
INSERT INTO certificates_new SELECT id, source, active, cert_pem, key_enc, not_after, created_at FROM certificates;
DROP TABLE certificates;
ALTER TABLE certificates_new RENAME TO certificates;
