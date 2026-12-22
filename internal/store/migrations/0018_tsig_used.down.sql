DROP TRIGGER IF EXISTS repl_tsig_used_i;
DROP TRIGGER IF EXISTS repl_tsig_used_u;
DROP TABLE tsig_used;
DELETE FROM state_outbox WHERE tbl = 'tsig_used';
