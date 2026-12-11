# Copied from qth24/NDR commit feb2ed5 sensor/zeek/site/local.zeek on 2026-12-12.
# Lab-v3 changes: dropped "@load packages" (the zkg JA3 package
# zeek/salesforce/ja3 is not installed in zeek/zeek:9.0.1), rebased the Intel
# paths to /usr/local/zeek/share/zeek/site, and load ./lab-redef last.
# Lab-only copy; thresholds are unchanged. Site-specific redefinitions live
# in lab-redef.zeek (subnets and lab addresses) and local.zeek (paths).
redef digest_salt = "Please change this value.";
@load misc/loaded-scripts
@load misc/capture-loss
@load misc/stats
@load frameworks/software/vulnerable
@load frameworks/software/version-changes
@load-sigs frameworks/signatures/detect-windows-shells
@load protocols/ftp/software
@load protocols/smtp/software
@load protocols/ssh/software
@load protocols/http/software
@load protocols/dns/detect-external-names
@load protocols/ftp/detect
@load protocols/conn/known-hosts
@load protocols/conn/known-services
@load protocols/ssl/known-certs
@load protocols/ssl/validate-certs
@load protocols/ssl/log-hostcerts-only
@load protocols/ssh/geo-data
@load protocols/ssh/detect-bruteforcing
@load protocols/ssh/interesting-hostnames
@load protocols/http/detect-sql-injection
@load frameworks/files/hash-all-files
@load frameworks/files/detect-MHR
@load policy/frameworks/notice/extend-email/hostnames
redef LogAscii::use_json = T;
@load policy/protocols/ssh/detect-bruteforcing
@load policy/frameworks/intel/seen
@load policy/frameworks/intel/do_notice
redef Intel::read_files += { "/usr/local/zeek/share/zeek/site/intel.dat" };
@load policy/protocols/conn/community-id-logging
@load policy/frameworks/notice/community-id
@load ./ndr

# Lab topology and lab-only addresses (kept out of the copied scripts).
@load ./lab-redef
