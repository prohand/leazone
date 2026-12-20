-- Replication triggers name the block_policies columns; they are recreated at start.
DROP TRIGGER IF EXISTS repl_block_policies_i;
DROP TRIGGER IF EXISTS repl_block_policies_u;
DROP TRIGGER IF EXISTS repl_block_policies_d;
ALTER TABLE block_policies DROP COLUMN schedule;
