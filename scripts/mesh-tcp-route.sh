#!/usr/bin/env bash
# Tune TCP originated by this Linux node for one peer on its existing TUN.
# No global sysctl changes. The host route disappears with the device.
set -euo pipefail
if [[ $# != 4 || ! $1 =~ ^(apply|remove)$ || ! $2 =~ ^[[:alnum:]_.-]+$ ]]; then
    echo "Usage: $0 apply|remove TUN LOCAL_VPN_IPV4 PEER_VPN_IPV4" >&2
    exit 2
fi
dev=$2
src=$3
dst=$4
for addr in "$src" "$dst"; do
    [[ $addr =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || exit 2
done
[[ $src != "$dst" && -e /sys/class/net/$dev/tun_flags ]] || exit 2
# A private metric distinguishes this route from the connected subnet.
route=("$dst/32" dev "$dev" src "$src" metric 4775)
existing=$(ip -4 route show exact "$dst/32")
if [[ $1 == remove ]]; then
    [[ $existing == *"initcwnd 384 "* && $existing == *"congctl cubic"* && $existing == *"metric 4775 "* && $existing != *$'\n'* ]] || exit 1
    ip -4 route del "${route[@]}"
    exit
fi
# Never take over a host route or divert a packet from another gateway.
[[ -z $existing ]] || { echo "Host route already exists" >&2; exit 1; }
current=$(ip -4 route get "$dst")
[[ "$current " == "$dst dev $dev src $src "* ]] || { echo "Unexpected path: $current" >&2; exit 1; }
ip -4 route add "${route[@]}" congctl cubic initcwnd 384 rto_min 1200ms
