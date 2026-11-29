#!/bin/bash
# This gate only runs as root inside a freshly created, disconnected network namespace.
set -euo pipefail
export LC_ALL=C
[[ $(id -u) == 0 && $(ip -o link show | wc -l) == 1 ]]
[[ -z $(ip -4 route show default) && -z $(ip -6 route show default) ]]
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
ip link show lo >/dev/null
fail() { printf 'IAC Internet gate: %s\n' "$1" >&2; exit 1; }

mode=$1
runner=$2
repo=$3
python=$4
work=$5
candidate=${6:-}
[[ $mode == browser || $mode == wire ]]
[[ $(id -u "$runner") != 0 && -d $work ]]
turn_uid=$(id -u nobody)
turn_gid=$(id -g nobody)
fixture=11.77.0.1
edge=192.0.2.1
peer=192.0.2.2
third=192.0.2.3
relay=
browser=
other_namespace=
cleanup() {
    for child in "$browser" "$relay" "$other_namespace"; do
        if [[ -n $child ]]; then
            kill "$child" 2>/dev/null || true
            wait "$child" 2>/dev/null || true
        fi
    done
}
trap cleanup EXIT
umask 077
if [[ $mode == browser ]]; then
    [[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
    # Chrome's WebRTC resolver also needs the exact fixture hostname when DNS is disconnected.
    printf '127.0.0.1 localhost\n::1 localhost\n%s call.hodlxxi.com\n' "$fixture" > "$work/hosts"
    chmod 0644 "$work/hosts"
    mount --bind "$work/hosts" /etc/hosts
    mount -o remount,bind,ro /etc/hosts
fi
ip link set dev lo up
ip addr add "$fixture/32" dev lo
# Model independent browser sources while keeping all three profiles and the proxy on lo.
for client in 11.77.0.2 11.77.0.3 11.77.0.4; do
    ip addr add "$client/32" dev lo
    [[ "$(ip -4 route get "$client")" == *"src $client"* ]]
done
unshare --net /bin/sleep 900 &
other_namespace=$!
for _ in {1..50}; do
    if [[ $(readlink "/proc/$other_namespace/ns/net") != "$(readlink /proc/self/ns/net)" ]]; then
        break
    fi
    sleep 0.1
done
[[ $(readlink "/proc/$other_namespace/ns/net") != "$(readlink /proc/self/ns/net)" ]]
ip link add iac-edge type veth peer name iac-peer
ip link set iac-peer netns "$other_namespace"
ip addr add "$edge/29" dev iac-edge
ip link set iac-edge up
if [[ $mode == browser ]]; then
    [[ $(getent ahostsv4 call.hodlxxi.com | awk '{print $1}' | sort -u) == "$fixture" ]] ||
        fail 'browser namespace did not resolve the exact HTTPS and TURN hostname'
fi
in_peer() { nsenter --net -t "$other_namespace" -- "$@"; }
in_peer ip link set lo up
in_peer ip addr add "$peer/29" dev iac-peer
in_peer ip addr add "$third/32" dev iac-peer
in_peer ip link set iac-peer up
in_peer ip route add "$fixture/32" via "$edge" src "$peer"
[[ -z $(in_peer ip -4 route show default) && -z $(in_peer ip -6 route show default) ]]

ops=$repo/ops/iac-internet-preview
sed -e "s/VERIFIED_VPS_PUBLIC_IPV4/$fixture/g" -e "s/BETA_TURN_UID/$turn_uid/g" \
    "$ops/firewall.nft.example" | nft -f -
nft -f - <<EOF
table ip iac_fixture {
    counter third_ingress_denied {}
    counter browser_turn_requests {}
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" ip daddr $fixture udp dport 13478 counter name browser_turn_requests accept
        iifname "lo" accept
        iifname "iac-edge" ip saddr $peer ip daddr $fixture udp dport 13478 accept
        iifname "iac-edge" ip saddr $third ip daddr $fixture udp dport 13478 counter name third_ingress_denied drop
    }
    chain output {
        type nat hook output priority dstnat; policy accept;
        ip daddr { $fixture, 11.77.0.2, 11.77.0.3, 11.77.0.4 } tcp dport 443 dnat to $fixture:18443
        ip daddr { 11.77.0.2, 11.77.0.3, 11.77.0.4 } udp dport 13478 dnat to $fixture:13478
    }
}
EOF

mkdir -m 0700 "$work/chrome" "$work/wire"
chown "$runner:" "$work/chrome" "$work/wire"
openssl rand -hex 32 > "$work/wire/secret"
chown "$runner:" "$work/wire/secret"
# Separate relay identity needs a private writable scratch directory, without the browser data.
mkdir -m 0700 "$work/turn"
chown "$turn_uid:$turn_gid" "$work/turn"
# Use file input substitution to keep the secret out of subprocess arguments.
awk -v ip="$fixture" -v scratch="$work/turn" '
    FNR == NR { key = $0; next }
    { gsub(/VERIFIED_VPS_PUBLIC_IPV4/, ip); gsub(/BETA_TURN_SECRET/, key); gsub(/\/tmp\/beta-turn/, scratch "/beta-turn"); print }
' "$work/wire/secret" "$ops/coturn.conf.example" > "$work/turn/turnserver.conf"
chown "$turn_uid:$turn_gid" "$work/turn/turnserver.conf"
chmod 0711 "$work"
runuser -u nobody -- test -r "$work/turn/turnserver.conf" || fail 'dedicated relay UID cannot read its scratch config'

if [[ $mode == browser ]]; then
    runuser -u "$runner" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
        PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH="$repo" "$python" \
        "$repo/tests/integration/iac_01_browser_acceptance.py" "$work/chrome" "$candidate" "$work/wire" &
    browser=$!
    for _ in {1..950}; do
        [[ -e $work/wire/start-turn ]] && break
        if ! kill -0 "$browser" 2>/dev/null; then
            wait "$browser"
            exit 1
        fi
        sleep 0.1
    done
    [[ -e $work/wire/start-turn ]] || fail 'browser did not complete its unavailable-relay check'
fi

listener() { ss -H -4lun 'sport = :13478' | awk '{print $4}' | sort -u; }
start_relay() {
    printf 'Starting dedicated UDP relay inside the isolated network.\n'
    setpriv --reuid="$turn_uid" --regid="$turn_gid" --clear-groups /usr/bin/turnserver \
        -c "$work/turn/turnserver.conf" >/dev/null 2>&1 &
    relay=$!
    for _ in {1..60}; do
        kill -0 "$relay" 2>/dev/null || fail 'dedicated relay exited before opening its UDP listener'
        [[ $(listener) == "$fixture:13478" ]] && break
        sleep 0.1
    done
    [[ $(listener) == "$fixture:13478" ]] || fail 'unexpected IPv4 UDP relay listener'
    [[ -z $(ss -H -ltn 'sport = :13478') && -z $(ss -H -6lun 'sport = :13478') ]] || fail 'unexpected TCP or IPv6 relay listener'
}
start_relay

in_peer runuser -u "$runner" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin PYTHONDONTWRITEBYTECODE=1 \
    "$python" "$repo/tests/integration/iac_internet_wire.py" "$work/wire/secret" "$fixture" "$edge" "$peer" "$third"

packets() {
    nft -j list counter "$1" "$2" "$3" | "$python" -c \
        'import json,sys; print(json.load(sys.stdin)["nftables"][1]["counter"]["packets"])'
}
[[ $(packets ip iac_fixture third_ingress_denied) -ge 1 ]]
[[ $(packets inet iac_call_beta allocation_ingress_denied) -ge 16 ]]
[[ $(packets inet iac_call_beta turn_egress_denied) -ge 1 ]]
relay_packets=$(packets inet iac_call_beta relay_local)
[[ $relay_packets -gt 0 ]]
printf 'Namespace firewall verified: third source, external allocation ingress, and off-range egress denied; %s local relay packets.\n' "$relay_packets"

if [[ $mode == browser ]]; then
    # Coturn can retain reservations after Refresh(0). Give browsers a fresh one-call window.
    kill "$relay"
    wait "$relay" || true
    relay=
    [[ -z $(listener) ]] || fail 'transport relay did not release its listener'
    start_relay
    before_replies=$(packets inet iac_call_beta listener_reply)
    before_requests=$(packets ip iac_fixture browser_turn_requests)
    touch "$work/wire/turn-ready"
    if ! wait "$browser"; then
        browser=
        replies=$(packets inet iac_call_beta listener_reply)
        requests=$(packets ip iac_fixture browser_turn_requests)
        printf 'Dedicated TURN received %s local UDP packets and sent %s replies during the browser run.\n' \
            "$((requests - before_requests))" "$((replies - before_replies))"
        fail 'browser matrix failed'
    fi
    browser=
    final_packets=$(packets inet iac_call_beta relay_local)
    [[ $final_packets -gt $relay_packets ]]
    printf 'Browser media added %s packets through the scoped relay firewall.\n' "$((final_packets - relay_packets))"
fi
