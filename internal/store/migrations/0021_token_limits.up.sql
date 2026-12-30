-- Limits of an API token besides its zones, in JSON (see auth.TokenLimits):
-- addresses it may be used from, names and types of the records it may change.
ALTER TABLE api_tokens ADD COLUMN limits TEXT;
