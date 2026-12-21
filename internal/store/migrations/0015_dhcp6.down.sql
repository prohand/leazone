-- DNS records of DHCPv6 leases: the previous version would never remove them.
DELETE FROM records WHERE source = 'dhcp' AND dhcp_owner LIKE 'v6|%';
DROP TABLE dhcp6_leases;
DROP TABLE dhcp6_reservations;
DROP TABLE dhcp6_scopes;
