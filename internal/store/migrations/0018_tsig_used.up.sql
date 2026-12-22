-- Signatures (TSIG) of the dynamic DNS updates already received: a copy of one
-- is refused after a restart and on the other node too (replicated as state).
CREATE TABLE tsig_used (
    id         TEXT PRIMARY KEY, -- SHA-256 of the key name and the signature
    expires_at INTEGER NOT NULL  -- unix ms, the signature is too old from then on
);
CREATE INDEX tsig_used_expires ON tsig_used(expires_at);
