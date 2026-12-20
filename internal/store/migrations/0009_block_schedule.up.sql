-- Blocking policies limited to some hours of some days (JSON, '' = always).
ALTER TABLE block_policies ADD COLUMN schedule TEXT NOT NULL DEFAULT '';
