-- An older version would give these records to every client.
DELETE FROM records WHERE view_id != '';
ALTER TABLE records DROP COLUMN view_id;
DROP TABLE dns_views;
