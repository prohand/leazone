-- Single sign-on (OpenID Connect): the account of the identity provider
-- linked to a local account. The settings are in the settings table (key
-- "sso", secret sealed with the data key).

-- An identity is the issuer and the subject of the ID token, never an e-mail
-- address or a user name. One identity per account.
CREATE TABLE sso_links (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    issuer     TEXT NOT NULL,
    subject    TEXT NOT NULL,
    label      TEXT NOT NULL DEFAULT '',  -- name shown in the interface only
    created_at INTEGER NOT NULL,
    UNIQUE (issuer, subject)
);

-- How the session was opened: '' (password, passkey), 'sso' (provider), or
-- 'sso_mfa' (provider trusted for the second factor too).
ALTER TABLE sessions ADD COLUMN login_via TEXT NOT NULL DEFAULT '';
