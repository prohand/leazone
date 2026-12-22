-- Identities of the SSO provider that get no account by themselves
-- (automatic creation): the first user name refused to an identity, so that
-- it cannot ask for others, and the identities unlinked from an account.
-- An administrator removes them.
CREATE TABLE sso_refusals (
    id         TEXT PRIMARY KEY,
    issuer     TEXT NOT NULL,
    subject    TEXT NOT NULL,
    label      TEXT NOT NULL DEFAULT '',  -- name shown in the interface only
    username   TEXT NOT NULL,             -- name asked, or account it was linked to
    reason     TEXT NOT NULL,             -- 'name' or 'unlinked'
    created_at INTEGER NOT NULL,
    UNIQUE (issuer, subject)
);
