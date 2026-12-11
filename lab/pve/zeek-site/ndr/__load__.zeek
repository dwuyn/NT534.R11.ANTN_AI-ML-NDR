# Copied from qth24/NDR commit feb2ed5 sensor/zeek/site/ndr/__load__.zeek on 2026-12-12.
# Lab-only copy; thresholds are unchanged. Site-specific redefinitions live
# in lab-redef.zeek (subnets and lab addresses) and local.zeek (paths).
##! NDR lab (NT534) detection scripts.
##! Phase 5: SSH/FTP brute force, port scan. Phase 6: C2 beaconing, DNS tunneling, Intel.
@load ./detect-bruteforce
@load ./detect-scan
@load ./detect-beacon
@load ./detect-dns-tunnel
@load ./intel
