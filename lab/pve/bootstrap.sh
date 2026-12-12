#!/bin/bash
# Idempotent PVE provisioning for the NDR lab-v3 collection network.
#
# Creates vmbr1/vmbr2, the client containers, the replay container and the
# Windows VM, installs guest services, capture/benign units and the attacker
# isolation firewall, then gates on `ndr labgen inventory`.
#
#   lab/pve/bootstrap.sh                 # topology + timers, tracecat stays up
#   lab/pve/bootstrap.sh --collection    # also stop tracecat/agents (collection)
#   lab/pve/bootstrap.sh --restore       # re-enable and start tracecat/agents
set -euo pipefail

SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SELF_DIR/../.." && pwd)
LAB_ROOT=${NDR_LAB_ROOT:-/mnt/hdd-other/ndr-lab}
COLLECTION_STATE=/etc/ndr-lab/collection-onboot
REPO_HOST=/opt/ndr-lab/repo
WIN_ISO=${WIN_ISO:-/mnt/hdd-other/template/iso/win2022-eval.iso}
VIRTIO_ISO=${VIRTIO_ISO:-/mnt/hdd-other/template/iso/virtio-win.iso}
TEMPLATE=${TEMPLATE:-local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst}
ANS_ISO_SRC=/mnt/hdd-other/template/iso/ndr-unattend.iso
RULES_REGISTRY="$LAB_ROOT/rules"
COLLECTION=0
RESTORE=0

for arg in "$@"; do
    case "$arg" in
        --collection) COLLECTION=1 ;;
        --restore) RESTORE=1 ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "bootstrap must run as root on the PVE host" >&2; exit 1; }

log() { printf '==> %s\n' "$*"; }

# --------------------------------------------------------------------------
# Secrets (generated once, mode 600, loaded by the systemd units)
# --------------------------------------------------------------------------
install -d -m 0700 /etc/ndr-lab
if [ ! -s /etc/ndr-lab/secrets.env ]; then
    (
        umask 077
        {
            echo "NDR_LAB_SSH_PASSWORD=Lab-$(openssl rand -hex 16)!"
            echo "NDR_LAB_SMB_PASSWORD=Lab-$(openssl rand -hex 16)!"
            echo "NDR_LAB_WIN_ADMIN_PASSWORD=Lab-$(openssl rand -hex 16)!"
        } > /etc/ndr-lab/secrets.env
    )
fi
chmod 600 /etc/ndr-lab/secrets.env
set -a
# shellcheck disable=SC1091
source /etc/ndr-lab/secrets.env
set +a

# --------------------------------------------------------------------------
# Network bridges (persistent)
# --------------------------------------------------------------------------
log "network bridges"
cat > /etc/network/interfaces.d/ndr-lab <<'EOF'
# NDR lab collection bridges (managed outside the PVE GUI).
auto vmbr1
iface vmbr1 inet static
	address 10.77.0.1/24
	bridge-ports none
	bridge-stp off
	bridge-fd 0

auto vmbr2
iface vmbr2 inet static
	address 10.88.0.1/24
	bridge-ports none
	bridge-stp off
	bridge-fd 0
EOF
ifup vmbr1 >/dev/null 2>&1 || true
ifup vmbr2 >/dev/null 2>&1 || true
ip link set vmbr1 up
ip link set vmbr2 up

# --------------------------------------------------------------------------
# Lab directories, repo copies, host uv
# --------------------------------------------------------------------------
log "lab directories and repository"
install -d -m 0775 "$LAB_ROOT"/{pcap,raw,rules,iso,sim,windows,provisioned,tmp}
if [ "$REPO_ROOT" != "$REPO_HOST" ]; then
    rsync -a --delete \
        --exclude .venv --exclude data --exclude models --exclude models-lab \
        "$REPO_ROOT/" "$REPO_HOST/"
fi
rsync -a --delete --exclude .venv "$REPO_HOST/" "$LAB_ROOT/repo/"
rsync -a --delete "$SELF_DIR/zeek-site/" "$LAB_ROOT/zeek-site/"
# The replay container is unprivileged: host uid 100000 is its root, and the
# bind mount must be writable there before docker/uv run inside it.
chown -R 100000:100000 "$LAB_ROOT"

if ! command -v uv >/dev/null 2>&1; then
    curl -LsSf https://astral.sh/uv/install.sh | sh
    ln -sf /root/.local/bin/uv /usr/local/bin/uv
    ln -sf /root/.local/bin/uvx /usr/local/bin/uvx
fi
log "syncing the host virtualenv"
(cd "$REPO_HOST" && uv sync --no-dev >/dev/null)
cat > /usr/local/bin/ndr-lab <<'EOF'
#!/bin/sh
exec /usr/local/bin/uv run -q --project /opt/ndr-lab/repo ndr "$@"
EOF
chmod 0755 /usr/local/bin/ndr-lab

# --------------------------------------------------------------------------
# Collection mode: stop (never delete) tracecat and agents; --restore undoes it
# --------------------------------------------------------------------------
onboot_of() {
    local id=$1 value
    if [ -s "$COLLECTION_STATE/$id" ]; then
        cat "$COLLECTION_STATE/$id"
        return
    fi
    if [ "$id" = 300 ]; then
        value=$(qm config 300 | sed -n 's/^onboot: *//p')
    else
        value=$(pct config 101 | sed -n 's/^onboot: *//p')
    fi
    # No saved state and a current 0 is the old collection stop, not the
    # guest's original value: tracecat/agents booted before collection (1).
    if [ "${value:-1}" = 0 ]; then
        value=1
    fi
    printf '%s\n' "$value"
}

save_onboot() {
    local id=$1
    [ -s "$COLLECTION_STATE/$id" ] && return
    onboot_of "$id" > "$COLLECTION_STATE/$id"
}

stop_collection() {
    log "collection mode: stopping tracecat (300) and agents (101)"
    install -d -m 0700 "$COLLECTION_STATE"
    # Remember the pre-collection value so --restore can put it back instead
    # of assuming both guests booted before.
    save_onboot 300
    save_onboot 101
    qm set 300 --onboot 0 >/dev/null
    pct set 101 --onboot 0 >/dev/null
    # Graceful shutdown keeps the guest disk consistent; fall back to stop
    # only when the shutdown timeout expires.
    qm shutdown 300 --timeout 180 >/dev/null 2>&1 || \
        qm stop 300 --skiplock >/dev/null 2>&1 || true
    if pct config 101 | grep -q '^lock:'; then
        pct unlock 101 >/dev/null 2>&1 || true
    fi
    pct shutdown 101 --timeout 180 >/dev/null 2>&1 || \
        pct stop 101 >/dev/null 2>&1 || true
}

restore_collection() {
    log "restore mode: re-enabling tracecat (300) and agents (101)"
    qm set 300 --onboot "$(onboot_of 300)" >/dev/null
    pct set 101 --onboot "$(onboot_of 101)" >/dev/null
    rm -f "$COLLECTION_STATE/300" "$COLLECTION_STATE/101"
    qm start 300 >/dev/null 2>&1 || true
    pct start 101 >/dev/null 2>&1 || true
}

if [ "$RESTORE" -eq 1 ]; then
    restore_collection
fi
if [ "$COLLECTION" -eq 1 ]; then
    stop_collection
fi

# --------------------------------------------------------------------------
# Containers
# --------------------------------------------------------------------------
wait_ct() {
    local id=$1
    for _ in $(seq 1 45); do
        pct exec "$id" -- true >/dev/null 2>&1 && return 0
        sleep 2
    done
    echo "container $id did not become reachable" >&2
    return 1
}

create_ct() {
    local id=$1 name=$2 ip=$3 memory=$4 cores=$5 rootfs=$6
    if pct status "$id" >/dev/null 2>&1; then
        pct set "$id" --hostname "$name" >/dev/null 2>&1 || true
        return 0
    fi
    log "creating CT $id $name at $ip"
    pct create "$id" "$TEMPLATE" \
        --hostname "$name" --cores "$cores" --memory "$memory" --swap 512 \
        --rootfs "$rootfs" --unprivileged 1 --features nesting=1 \
        --net0 "name=eth0,bridge=vmbr1,gw=10.77.0.1,ip=$ip/32,type=veth" \
        --nameserver 1.1.1.1 --onboot 1 --description "ndr-lab-v3"
}

create_ct 210 ndr-client1 10.77.0.11 512 1 hdd-main:8
create_ct 211 ndr-client2 10.77.0.12 512 1 hdd-main:8
create_ct 212 ndr-client3 10.77.0.13 512 1 hdd-main:8

# iodine/dnscat2 need /dev/net/tun inside every tunnel endpoint: the clients
# run the tunnel clients and CT 201 runs the tunnel servers (iodined,
# dnscat2-server), so the server needs TUN too. LXC does not pass it through
# by default.
ensure_tun() {
    local id=$1 changed=0
    [ -f "/etc/pve/lxc/$id.conf" ] || {
        echo "container $id does not exist; cannot enable TUN" >&2
        return 1
    }
    grep -q "c 10:200 rwm" "/etc/pve/lxc/$id.conf" || {
        echo "lxc.cgroup2.devices.allow: c 10:200 rwm" >> "/etc/pve/lxc/$id.conf"
        changed=1
    }
    grep -q "lxc.mount.entry: /dev/net/tun" "/etc/pve/lxc/$id.conf" || {
        echo "lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file,optional" >> "/etc/pve/lxc/$id.conf"
        changed=1
    }
    # Only restart when the config actually changed: a plain bootstrap re-run
    # must not interrupt in-flight collection inside the containers.
    if [ "$changed" -eq 1 ] &&
        pct status "$id" 2>/dev/null | grep -q running; then
        pct reboot "$id" >/dev/null 2>&1 || true
    fi
}
for id in 201 210 211 212; do
    ensure_tun "$id"
done

if ! pct status 220 >/dev/null 2>&1; then
    log "creating CT 220 ndr-replay"
    pct create 220 "$TEMPLATE" \
        --hostname ndr-replay --cores 2 --memory 3072 --swap 1024 \
        --rootfs hdd-main:16 --unprivileged 1 --features nesting=1,keyctl=1 \
        --net0 name=eth0,bridge=vmbr0,ip=dhcp,type=veth \
        --mp0 "$LAB_ROOT,mp=/data" \
        --nameserver 1.1.1.1 --onboot 1 --description "ndr-lab-v3 replay"
fi

# Existing guests: ensure the expected names and the attacker WAN placement.
pct set 200 --hostname ndr-victim >/dev/null 2>&1 || true
pct set 202 --hostname ndr-service >/dev/null 2>&1 || true
if ! pct config 201 | grep -q 'ip=10.88.0.20/32'; then
    log "moving CT 201 to vmbr2 (10.88.0.20/32)"
    mac=$(pct config 201 | sed -n 's/.*hwaddr=\([0-9A-Fa-f:]*\).*/\1/p')
    net="name=eth0,bridge=vmbr2,gw=10.88.0.1,ip=10.88.0.20/32,type=veth"
    if [ -n "$mac" ]; then
        net="name=eth0,bridge=vmbr2,gw=10.88.0.1,hwaddr=$mac,ip=10.88.0.20/32,type=veth"
    fi
    pct set 201 --net0 "$net"
    pct set 201 --nameserver 1.1.1.1
    pct reboot 201 >/dev/null 2>&1 || pct start 201 >/dev/null 2>&1 || true
fi

for id in 200 201 202 210 211 212 220; do
    pct status "$id" >/dev/null 2>&1 || continue
    pct start "$id" >/dev/null 2>&1 || true
done
for id in 200 201 202 210 211 212 220; do
    wait_ct "$id"
done

# TUN is mounted at container start: check it before provisioning so a bad
# LXC config fails here rather than on the first iodine/dnscat2 run.
for id in 201 210 211 212; do
    if ! pct exec "$id" -- test -e /dev/net/tun; then
        echo "container $id has no /dev/net/tun; iodine/dnscat2 would fail" >&2
        exit 1
    fi
done

# --------------------------------------------------------------------------
# Guest provisioning (idempotent markers inside each container)
# --------------------------------------------------------------------------
provisioned() { pct exec "$1" -- test -f /root/.ndr-provisioned >/dev/null 2>&1; }
mark() { pct exec "$1" -- touch /root/.ndr-provisioned; }

push_common() {
    local id=$1
    pct push "$id" "$SELF_DIR/provision/common.sh" /tmp/ndr-common.sh
    pct push "$id" "$SELF_DIR/provision/$2" "/tmp/ndr-$2"
}

if ! provisioned 200; then
    log "provisioning ndr-victim"
    push_common 200 victim.sh
    pct exec 200 --keep-env 1 -- bash /tmp/ndr-victim.sh
    mark 200
fi
if ! provisioned 202; then
    log "provisioning ndr-service"
    push_common 202 service.sh
    pct exec 202 --keep-env 1 -- bash /tmp/ndr-service.sh
    mark 202
fi
# Simulation assets are refreshed on every run (cheap, keeps names stable).
pct exec 201 -- mkdir -p /opt/ndr-sim
for f in "$SELF_DIR"/sim/kali/*.py; do
    pct push 201 "$f" "/opt/ndr-sim/$(basename "$f")"
done
pct exec 201 -- sh -c 'chmod 0755 /opt/ndr-sim/*.py'

if ! provisioned 201; then
    log "temporary attacker NAT for package installation"
    iptables -t nat -A POSTROUTING -s 10.88.0.0/24 -o vmbr0 -j MASQUERADE
    iptables -I FORWARD 1 -s 10.88.0.0/24 -j ACCEPT
    trap 'iptables -D FORWARD -s 10.88.0.0/24 -j ACCEPT 2>/dev/null || true; iptables -t nat -D POSTROUTING -s 10.88.0.0/24 -o vmbr0 -j MASQUERADE 2>/dev/null || true' EXIT
    pct push 201 "$SELF_DIR/provision/attacker.sh" /tmp/ndr-attacker.sh
    pct exec 201 -- bash /tmp/ndr-attacker.sh
    mark 201
    iptables -D FORWARD -s 10.88.0.0/24 -j ACCEPT 2>/dev/null || true
    iptables -t nat -D POSTROUTING -s 10.88.0.0/24 -o vmbr0 -j MASQUERADE 2>/dev/null || true
    trap - EXIT
fi

# dnscat2 client is built on the attacker and copied to the clients.
if [ ! -x /tmp/ndr-dnscat2 ]; then
    pct pull 201 /usr/bin/dnscat2 /tmp/ndr-dnscat2
    chmod 0755 /tmp/ndr-dnscat2
fi
for id in 210 211 212; do
    pct exec "$id" -- mkdir -p /opt/ndr-sim
    for f in "$SELF_DIR"/sim/victim/*.py; do
        pct push "$id" "$f" "/opt/ndr-sim/$(basename "$f")"
    done
    pct exec "$id" -- sh -c 'chmod 0755 /opt/ndr-sim/*.py'
    pct push "$id" /tmp/ndr-dnscat2 /usr/bin/dnscat2
    pct exec "$id" -- chmod 0755 /usr/bin/dnscat2
    if provisioned "$id"; then
        continue
    fi
    log "provisioning CT $id"
    pct push "$id" "$SELF_DIR/provision/common.sh" /tmp/ndr-common.sh
    pct push "$id" "$SELF_DIR/provision/client.sh" /tmp/ndr-client.sh
    pct exec "$id" --keep-env 1 -- bash /tmp/ndr-client.sh
    mark "$id"
done

if ! provisioned 220; then
    log "provisioning ndr-replay (docker, uv, images)"
    pct push 220 "$SELF_DIR/provision/replay.sh" /tmp/ndr-replay.sh
    pct exec 220 -- bash /tmp/ndr-replay.sh
    mark 220
fi

# --------------------------------------------------------------------------
# ET Open snapshot (one network-enabled suricata-update run)
# --------------------------------------------------------------------------
RULES_DATE=${RULES_DATE:-$(cat "$RULES_REGISTRY/pinned" 2>/dev/null || date +%Y%m%d)}
RULES_DIR="$RULES_REGISTRY/$RULES_DATE"
if [ -s "$RULES_DIR/suricata.rules" ]; then
    log "reusing pinned ET Open snapshot $RULES_DATE"
else
    log "fetching ET Open rules snapshot into $RULES_DIR"
    install -d -m 0775 "$RULES_DIR"
    chown 100000:100000 "$RULES_DIR"
    # The volume path must be the CT's view (/data), not the host path.
    pct exec 220 -- docker run --rm --network host \
        -v "/data/rules/$RULES_DATE:/out" jasonish/suricata:8.0 \
        suricata-update --no-test -o /out
fi
ln -sfn "$RULES_DIR" "$RULES_REGISTRY/latest"
printf '%s\n' "$RULES_DATE" > "$RULES_REGISTRY/pinned"
chown 100000:100000 "$RULES_REGISTRY/pinned"

# --------------------------------------------------------------------------
# Firewall and capture/timers
# --------------------------------------------------------------------------
log "installing firewall, capture and systemd units"
apt-get install -y -qq tcpslice zstd >/dev/null 2>&1 || true
install -m 0755 "$SELF_DIR/firewall.sh" /usr/local/sbin/ndr-firewall.sh
install -m 0755 "$SELF_DIR/capture.sh" /usr/local/sbin/ndr-capture.sh
install -m 0755 "$SELF_DIR/merge-capture.sh" /usr/local/sbin/ndr-merge-capture.sh
install -m 0755 "$SELF_DIR/daily.sh" /usr/local/sbin/ndr-daily.sh
install -m 0755 "$SELF_DIR/benign-start.sh" /usr/local/sbin/ndr-benign-start.sh
install -m 0755 "$SELF_DIR/attack.sh" /usr/local/sbin/ndr-attack.sh
install -m 0644 "$SELF_DIR/systemd/ndr-capture.service" /etc/systemd/system/
install -m 0644 "$SELF_DIR/systemd/ndr-firewall.service" /etc/systemd/system/
install -m 0644 "$SELF_DIR/systemd/ndr-benign@.service" /etc/systemd/system/
install -m 0644 "$SELF_DIR/systemd/ndr-benign@.timer" /etc/systemd/system/
install -m 0644 "$SELF_DIR/systemd/ndr-daily.service" /etc/systemd/system/
install -m 0644 "$SELF_DIR/systemd/ndr-daily.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now ndr-firewall.service
systemctl enable ndr-capture.service
systemctl restart ndr-capture.service
for instance in victim service windows client-210 client-211 client-212; do
    systemctl enable --now "ndr-benign@$instance.timer" >/dev/null
done
systemctl enable --now ndr-daily.timer >/dev/null
systemctl daemon-reload
# The benign service is a oneshot starter now; restarting it is a no-op when
# the day's generator is already running (the transient unit check).
for instance in victim service windows client-210 client-211 client-212; do
    systemctl restart "ndr-benign@$instance.service" >/dev/null 2>&1 || true
done

# --------------------------------------------------------------------------
# Windows VM 400 (unattended install; started once, never rebuilt)
# --------------------------------------------------------------------------
if ! qm status 400 >/dev/null 2>&1; then
    [ -f "$WIN_ISO" ] || { echo "missing Windows ISO: $WIN_ISO" >&2; exit 1; }
    [ -f "$VIRTIO_ISO" ] || { echo "missing virtio ISO: $VIRTIO_ISO" >&2; exit 1; }
    win_size=$(stat -c %s "$WIN_ISO")
    if [ "$win_size" -lt 4500000000 ]; then
        echo "Windows ISO looks truncated ($win_size bytes): $WIN_ISO" >&2
        exit 1
    fi
    virtio_size=$(stat -c %s "$VIRTIO_ISO")
    if [ "$virtio_size" -lt 600000000 ]; then
        echo "virtio-win ISO looks truncated ($virtio_size bytes): $VIRTIO_ISO" >&2
        exit 1
    fi

    log "building unattended Windows answer ISO"
    bash "$SELF_DIR/windows/build-answer-iso.sh" \
        "$LAB_ROOT/windows/answer" "$ANS_ISO_SRC" /etc/ndr-lab/secrets.env

    log "creating VM 400 ndr-win"
    qm create 400 --name ndr-win --memory 4096 --cores 2 --sockets 1 --cpu host \
        --ostype win11 --scsihw virtio-scsi-pci \
        --scsi0 hdd-main:40,discard=on \
        --ide0 "hdd-other:iso/virtio-win.iso,media=cdrom" \
        --ide2 "hdd-other:iso/win2022-eval.iso,media=cdrom" \
        --ide3 "hdd-other:iso/ndr-unattend.iso,media=cdrom" \
        --net0 virtio,bridge=vmbr1 \
        --boot 'order=ide2;scsi0' --onboot 1 --agent enabled=1
    qm start 400
    # Windows boots the install ISO only after the "press any key" prompt.
    for _ in 1 2 3 4 5 6; do
        sleep 1
        qm sendkey 400 ret >/dev/null 2>&1 || true
    done
fi

if [ "${WAIT_WINDOWS:-0}" -gt 0 ]; then
    log "waiting up to ${WAIT_WINDOWS}s for the Windows guest agent"
    for _ in $(seq 1 "$WAIT_WINDOWS"); do
        if qm agent 400 ping >/dev/null 2>&1; then
            log "Windows guest agent is up"
            break
        fi
        sleep 1
    done
fi
if qm agent 400 ping >/dev/null 2>&1; then
    touch "$LAB_ROOT/provisioned/windows"
fi

# --------------------------------------------------------------------------
# Inventory gate
# --------------------------------------------------------------------------
chown -R 100000:100000 "$LAB_ROOT"
log "inventory"
ndr-lab labgen inventory --json > /tmp/ndr-inventory.json || true
cat /tmp/ndr-inventory.json
if ! python3 - <<'PY'
import json
import sys

report = json.load(open("/tmp/ndr-inventory.json", encoding="utf-8"))
sys.exit(0 if report.get("ok") and not report.get("missing") else 1)
PY
then
    echo "inventory gate failed (see /tmp/ndr-inventory.json)" >&2
    exit 1
fi
log "lab is ready"
