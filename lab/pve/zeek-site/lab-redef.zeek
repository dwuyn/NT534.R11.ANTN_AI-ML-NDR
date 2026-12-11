##! Lab topology redefinitions for the copied qth24/NDR site scripts.
##!
##! The teammate's production subnets are mapped to the PVE lab-v3 topology;
##! no detection threshold is changed.
##!
##!   192.168.217.0/24 (LAN)   -> 10.77.0.0/24  (guests are /32 via 10.77.0.1)
##!   192.168.230.0/24 (MGMT)  -> not present in the lab (no guest network)
##!   192.168.85.0/24  (WAN)   -> 10.88.0.0/24  (attacker CT 201, no Internet)
##!   resolver 192.168.217.2   -> 10.77.0.30
##!   attacker DNS 192.168.85.2 -> 10.88.0.20
##!
##! The attacker WAN must stay *outside* beacon_local_nets: D5 beacons point at
##! 10.88.0.20 and are exactly what the detector must see.

module NDR;

redef beacon_orig_nets = { 10.77.0.0/24 };

redef beacon_local_nets = {
	10.77.0.0/24,   # LAN
	224.0.0.0/4,    # multicast
	255.255.255.255/32,
	[fe80::]/10, [ff00::]/8,
};

redef beacon_ignore_resp = {
	[10.77.0.30, 53/udp], [10.77.0.30, 53/tcp],
	[10.88.0.20, 53/udp], [10.88.0.20, 53/tcp],
};
