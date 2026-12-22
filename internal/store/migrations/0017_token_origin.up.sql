-- API tokens created from a session opened by the SSO provider: they are
-- revoked with it (provider turned off or changed, account unlinked).

-- How that session was opened, as sessions.login_via ('' = password,
-- passkey, or token created before).
ALTER TABLE api_tokens ADD COLUMN created_via TEXT NOT NULL DEFAULT '';

-- The records of a DHCP lease are looked up at each of its changes: without
-- an index, that reads the whole table.
CREATE INDEX records_dhcp_owner ON records(dhcp_owner) WHERE source = 'dhcp';
