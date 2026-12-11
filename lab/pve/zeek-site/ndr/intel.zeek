# Copied from qth24/NDR commit feb2ed5 sensor/zeek/site/ndr/intel.zeek on 2026-12-12.
# Lab-only copy; thresholds are unchanged. Site-specific redefinitions live
# in lab-redef.zeek (subnets and lab addresses) and local.zeek (paths).
##! NDR: Intel framework (known C2 IP and attacker domain), MITRE T1071.
##!
##! frameworks/intel/seen + do_notice are already loaded in local.zeek; loading
##! them again here is harmless and keeps this module self-contained.
##!
##! Zeek 9.0.1 matches Intel::DOMAIN only on the EXACT query name
##! (policy/frameworks/intel/seen/dns.zeek -> Intel::seen($indicator=query)),
##! there is no suffix matching. So "ndr-lab.test" in intel.dat would never hit
##! "12-abc.exfil.ndr-lab.test". To make a parent-domain IOC useful, this script
##! additionally reports every parent suffix of each DNS query (down to 2 labels)
##! to Intel::seen.

@load frameworks/intel/seen
@load frameworks/intel/do_notice

module NDR;

redef Intel::read_files += { "/usr/local/zeek/share/zeek/site/ndr/intel.dat" };

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
	{
	local labels = split_string(to_lower(query), /\./);
	if ( |labels| > 0 && labels[|labels| - 1] == "" )
		labels = labels[0:|labels| - 1];
	# i = 1 .. n-2: strip i leading labels; i = 0 (the full name) is done by seen/dns.zeek
	local i = 1;
	while ( i + 2 <= |labels| )
		{
		Intel::seen(Intel::Seen($indicator=join_string_vec(labels[i:], "."),
		                        $indicator_type=Intel::DOMAIN,
		                        $conn=c,
		                        $where=DNS::IN_REQUEST));
		++i;
		}
	}
