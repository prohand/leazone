-- Every reset that ends the sessions of an account (password, second factors,
-- role, deactivation) gives it a new number, copied in the sessions opened
-- from then on. A session with another number was opened without knowing the
-- reset (on a node cut off): it is over, whatever the clocks of the nodes say.
ALTER TABLE users ADD COLUMN sessions_gen TEXT NOT NULL DEFAULT '';
-- Public id of the session that the last reset spared (the one that asked
-- for it), '' for none.
ALTER TABLE users ADD COLUMN sessions_kept TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN user_gen TEXT NOT NULL DEFAULT '';
