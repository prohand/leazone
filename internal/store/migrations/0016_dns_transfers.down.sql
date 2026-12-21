-- An older version knows neither the transfer keys nor the secondary zones.
DELETE FROM tsig_keys WHERE usage != 'update';
ALTER TABLE tsig_keys DROP COLUMN usage;
ALTER TABLE zones DROP COLUMN transfer;
DROP TABLE secondary_zone_data;
DROP TABLE secondary_zone_state;
DROP TABLE secondary_zones;
