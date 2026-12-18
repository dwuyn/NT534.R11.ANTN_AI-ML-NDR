#!/bin/bash
# ndr-victim (CT 200): SSH admin, vsftpd, Apache+PHP, node-exporter, rsync.
set -euo pipefail
source /tmp/ndr-common.sh

apt-get install -y -qq --no-install-recommends \
    apache2 php libapache2-mod-php vsftpd sshpass

cat > /etc/vsftpd.conf <<'EOF'
listen=YES
listen_ipv6=NO
anonymous_enable=YES
anon_upload_enable=NO
anon_mkdir_write_enable=NO
local_enable=YES
write_enable=YES
local_umask=022
dirmessage_enable=YES
use_localtime=YES
xferlog_enable=YES
connect_from_port_20=YES
chroot_local_user=YES
allow_writeable_chroot=YES
secure_chroot_dir=/var/run/vsftpd/empty
pam_service_name=vsftpd
ssl_enable=NO
pasv_enable=YES
pasv_min_port=40000
pasv_max_port=40100
EOF
systemctl enable --now vsftpd
systemctl restart vsftpd

# Hydra's parallel SSH attempts trip OpenSSH 10 PerSourcePenalties, which
# disables all children before any auth failure is logged. The lab needs the
# failed attempts (D3 features and Zeek ssh.log).
if ! grep -q '^PerSourcePenalties no' /etc/ssh/sshd_config; then
    printf '\nMaxStartups 100:30:200\nPerSourcePenalties no\n' >> /etc/ssh/sshd_config
fi
sshd -t
systemctl restart ssh

cat > /var/www/html/index.html <<'EOF'
<!doctype html>
<html><head><title>NDR lab victim</title></head>
<body><h1>ndr-victim</h1><p>lab-v3 static site</p></body></html>
EOF
systemctl enable --now apache2
systemctl restart apache2

# The benign FTP action logs in as anonymous; keep the remaining samples
# readable from the FTP root without enabling anonymous uploads.
install -d -m 0555 /srv/ftp
echo ndr-victim > /srv/ftp/readme.txt
chmod 0444 /srv/ftp/readme.txt
