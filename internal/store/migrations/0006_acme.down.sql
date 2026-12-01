-- Let's Encrypt certificates and settings are removed: a self-signed
-- certificate is generated at the next start when none is left active.
DROP TRIGGER IF EXISTS repl_certificates_i;
DROP TRIGGER IF EXISTS repl_certificates_u;
DROP TRIGGER IF EXISTS repl_certificates_d;
DELETE FROM certificates WHERE source = 'acme';
DELETE FROM settings WHERE key IN ('tls.acme', 'tls.acme.status');
CREATE TABLE certificates_old (
    id         TEXT PRIMARY KEY,
    source     TEXT NOT NULL CHECK (source IN ('selfsigned', 'import')),
    active     INTEGER NOT NULL DEFAULT 0,
    cert_pem   TEXT NOT NULL,
    key_enc    TEXT NOT NULL,
    not_after  INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
INSERT INTO certificates_old SELECT id, source, active, cert_pem, key_enc, not_after, created_at FROM certificates;
DROP TABLE certificates;
ALTER TABLE certificates_old RENAME TO certificates;
