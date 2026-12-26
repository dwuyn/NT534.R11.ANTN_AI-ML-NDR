#!/bin/bash
# Nhân bản traffic trong phạm vi hiệu chỉnh từ vmbr1 sang card sensor của CT 220.
#
# Guest dùng /32 qua gateway nên mỗi gói LAN<->LAN vào vmbr1 đúng một lần rồi mới
# được định tuyến ra lại. Chỉ lấy chiều vào, giống `tcpdump -Q in` lúc thu dữ liệu.
# Chạy lặp vì CT 220 khởi động lại sẽ tạo card veth mới.
set -euo pipefail

SOURCE=${SPAN_SOURCE:-vmbr1}
SENSOR=${SPAN_SENSOR:-veth220i1}
PREF=770
HOSTS=(10.77.0.10/31 10.77.0.12/31 10.77.0.30/32 10.77.0.40/32 10.88.0.20/32)

clear_span() {
    tc filter del dev "$SOURCE" ingress pref "$PREF" 2>/dev/null || true
}

apply_span() {
    local want have src dst
    if ! want=$(cat "/sys/class/net/$SENSOR/ifindex" 2>/dev/null); then
        applied=
        return
    fi
    have=$(tc filter show dev "$SOURCE" ingress pref "$PREF" 2>/dev/null | grep -c "to device $SENSOR" || true)
    if [ "$want" = "${applied:-}" ] && [ "$have" -eq $((${#HOSTS[@]} * ${#HOSTS[@]})) ]; then
        return
    fi
    tc qdisc show dev "$SOURCE" | grep -q clsact || tc qdisc add dev "$SOURCE" clsact
    clear_span
    for src in "${HOSTS[@]}"; do
        for dst in "${HOSTS[@]}"; do
            tc filter add dev "$SOURCE" ingress pref "$PREF" protocol ip flower \
                src_ip "$src" dst_ip "$dst" action mirred egress mirror dev "$SENSOR"
        done
    done
    # Guests hand over frames larger than the MTU; Suricata would truncate them.
    ethtool -K "$SENSOR" tso off gso off 2>/dev/null || true
    applied=$want
    echo "span $SOURCE -> $SENSOR (ifindex $want)"
}

case "${1:-watch}" in
    once) apply_span ;;
    stop) clear_span ;;
    watch)
        trap 'clear_span; exit 0' TERM INT
        while :; do
            apply_span
            sleep 10 &
            wait $!
        done
        ;;
    *) echo "usage: $0 [watch|once|stop]" >&2; exit 2 ;;
esac
