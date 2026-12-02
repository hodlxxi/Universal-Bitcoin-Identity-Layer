#!/bin/bash
# Run only in the dedicated GitHub-hosted acceptance VM.
set -Eeuo pipefail
export LC_ALL=C
[[ $EUID == 0 && ${GITHUB_ACTIONS:-} == true && ${ImageOS:-} == ubuntu24 ]]
[[ $(stat -f -c %T /sys/fs/cgroup) == cgroup2fs ]]
version=$(systemd --version)
printf '%s\n' "$version"
[[ $version == "systemd 255"* && $version == *" -BPF_FRAMEWORK "* ]]
[[ $(systemctl show -p Version --value) == 255* ]]
uname -r

repo=$1
unit=iac-turn-beta.service
root_unit=/run/systemd/system/$unit
cgroup=/sys/fs/cgroup/system.slice/$unit
approval=/run/iac-beta-approval
[[ $(systemctl show "$unit" -p LoadState --value) == not-found ]]
[[ ! -e $root_unit && ! -e $cgroup && ! -e $approval ]]
! getent passwd iac-turn-beta
! getent group iac-turn-beta
scratch=$(mktemp -d /opt/iac-bind-test.XXXXXXXX)
cleanup() {
    systemctl stop "$unit" || true
    rm -f -- "$root_unit" "$approval/turn-policy-verified"
    [[ ! -d $approval ]] || rmdir -- "$approval"
    systemctl daemon-reload
    if getent passwd iac-turn-beta >/dev/null; then userdel iac-turn-beta; fi
    if getent group iac-turn-beta >/dev/null; then groupdel iac-turn-beta; fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT
trap 'printf "TURN sandbox fixture failed at line %s.\n" "$LINENO" >&2' ERR
groupadd --system iac-turn-beta
useradd --system --gid iac-turn-beta --no-create-home --shell /usr/sbin/nologin iac-turn-beta
install -d -m 0755 "$scratch/rootfs" "$scratch/rootfs/usr/bin" "$scratch/rootfs/etc" \
    "$scratch/rootfs/run" "$scratch/rootfs/dev" "$scratch/rootfs/proc" "$scratch/rootfs/sys"
install -d -m 1777 "$scratch/rootfs/tmp"
install -d -m 0755 "$approval"
install -m 0644 /dev/null "$approval/turn-policy-verified"
policy=$scratch/iac-turn-bind-policy
ops=$repo/ops/iac-internet-preview
flags=(-O2 -Wall -Wextra -Werror -static)
cc "${flags[@]}" "$ops/iac-turn-bind-policy.c" -o "$policy"
cc "${flags[@]}" "$repo/tests/integration/iac_turn_bind_probe.c" -o "$scratch/rootfs/usr/bin/bind-probe"
if "$policy" --check > "$scratch/inactive.log" 2>&1; then exit 1; fi
grep -F 'exact cgroup v2 service directory is unavailable' "$scratch/inactive.log"
install -m 0755 /usr/bin/turnserver "$scratch/rootfs/usr/bin/turnserver"
ldd /usr/bin/turnserver | awk '/=> \// {print $3} $1 ~ /^\// {print $1}' > "$scratch/coturn-libs"
[[ -s $scratch/coturn-libs ]]
while IFS= read -r library; do
    cp -L --parents -- "$library" "$scratch/rootfs"
done < "$scratch/coturn-libs"
printf '%s\n' 'passwd: files' 'group: files' 'hosts: files' > "$scratch/rootfs/etc/nsswitch.conf"
getent passwd iac-turn-beta > "$scratch/rootfs/etc/passwd"
getent group iac-turn-beta > "$scratch/rootfs/etc/group"
umask 077
openssl rand -hex 32 > "$scratch/synthetic-key"
awk -v ip=127.0.0.1 '
    FNR == NR { key = $0; next }
    {gsub(/VERIFIED_VPS_PUBLIC_IPV4/, ip); gsub(/BETA_TURN_SECRET/, key); print}
' "$scratch/synthetic-key" "$ops/coturn.conf.example" > "$scratch/turnserver.conf"
sed -e "s|/opt/iac-call-beta/releases/VERIFIED_RELEASE_SHA/host-bin/iac-turn-bind-policy|$policy|" \
    -e "s|/opt/iac-call-beta/releases/VERIFIED_RELEASE_SHA/turn-rootfs|$scratch/rootfs|" \
    -e "s|/etc/iac-call-beta/turnserver.conf|$scratch/turnserver.conf|" \
    -e 's|^ExecStart=/usr/bin/turnserver|ExecStart=/usr/bin/bind-probe /usr/bin/turnserver|' \
    -e 's/^StandardOutput=null$/StandardOutput=journal/' \
    -e 's/^StandardError=null$/StandardError=journal/' \
    "$ops/iac-turn-beta.service.example" > "$scratch/template"
printf '\nPrivateNetwork=yes\n' >> "$scratch/template"

install_unit() {
    install -m 0644 "$1" "$root_unit"
    systemctl daemon-reload
}

failure_without_exec() {
    local expected=$1
    if systemctl start "$unit"; then
        printf 'TURN unexpectedly activated without the required policy.\n' >&2
        exit 1
    fi
    [[ $(systemctl show "$unit" -p MainPID --value) == 0 ]]
    [[ $(systemctl show "$unit" -p ExecMainStartTimestampMonotonic --value) == 0 ]]
    journalctl --sync
    journalctl --unit "$unit" -o cat --no-pager > "$scratch/failure.log"
    if ! grep -E -- "$expected" "$scratch/failure.log"; then
        # The daemon has never executed in these cases. Only the installer and systemd can report.
        cat "$scratch/failure.log" >&2
        return 1
    fi
    systemctl reset-failed "$unit"
}

sed '/^ExecStartPre=/s/$/ --check/' "$scratch/template" > "$scratch/missing"
install_unit "$scratch/missing"
failure_without_exec "required kernel attachment is missing"
sed 's|^ExecStartPre=+|ExecStartPre=+/usr/bin/setpriv --bounding-set=-bpf,-net_admin,-sys_admin |' \
    "$scratch/template" > "$scratch/unprivileged"
install_unit "$scratch/unprivileged"
failure_without_exec '^(query IAC cgroup BPF attachments|load fixed IAC socket policy|attach fixed IAC socket policy): Operation not permitted$'
printf 'Missing policy and a rejected kernel BPF operation prevented ExecStart.\n'

mkdir "$scratch/verify"
# systemd-analyze v255 checks executable paths on the host, outside RootDirectory.
sed 's|^ExecStart=/usr/bin/bind-probe |ExecStart=|' "$scratch/template" > "$scratch/verify/$unit"
systemd-analyze verify "$scratch/verify/$unit"
install_unit "$scratch/template"

check_live() {
    local pid listener
    pid=$(systemctl show "$unit" -p MainPID --value)
    [[ "$pid" =~ ^[1-9][0-9]*$ ]]
    "$policy" --check
    [[ $(cat "/proc/$pid/cgroup") == "0::${cgroup#/sys/fs/cgroup}" ]]
    [[ $(readlink "/proc/$pid/ns/net") != "$(readlink /proc/1/ns/net)" ]]
    [[ $(stat -Lc %d:%i "/proc/$pid/root") == "$(stat -Lc %d:%i "$scratch/rootfs")" ]]
    awk '$5 == "/" && $6 ~ /^ro(,|$)/ {ok=1} END {exit !ok}' "/proc/$pid/mountinfo"
    awk '
        $1=="CapEff:" && $2=="0000000000000000" {eff=1}
        $1=="CapBnd:" && $2=="0000000000000000" {bnd=1}
        $1=="NoNewPrivs:" && $2==1 {nnp=1}
        $1=="Seccomp:" && $2==2 {seccomp=1}
        END {exit !(eff && bnd && nnp && seccomp)}
    ' "/proc/$pid/status"
    for _ in {1..100}; do
        listener=$(nsenter -t "$pid" --net ss -H -4lun 'sport = :13478' | awk '{print $4}' | sort -u)
        [[ $listener == 127.0.0.1:13478 ]] && break
        sleep 0.1
    done
    [[ $listener == 127.0.0.1:13478 ]]
    [[ -z $(nsenter -t "$pid" --net ss -H -ltn 'sport = :13478') ]]
    [[ -z $(nsenter -t "$pid" --net ss -H -6lun 'sport = :13478') ]]
    [[ -z $(nsenter -t "$pid" --net ip route show default) ]]
    journalctl --sync
    journalctl --unit "$unit" "_PID=$pid" -o cat --no-pager > "$scratch/service.log"
    grep -F "TURN probe: 17 UDP ports allowed, 8 forbidden UDP bind calls returned EPERM, TCP and IPv6 denied." \
        "$scratch/service.log"
    printf 'Dedicated coturn started in its read-only root with no capabilities, NNP and seccomp.\n'
}

if ! systemctl start "$unit"; then
    journalctl --unit "$unit" -o cat --no-pager | grep -E 'socket policy|BPF|status=[0-9]+/|Failed' || true
    exit 1
fi
check_live
first_pid=$(systemctl show "$unit" -p MainPID --value)
systemctl restart "$unit"
check_live
[[ $(systemctl show "$unit" -p MainPID --value) != "$first_pid" ]]
systemctl stop "$unit"
[[ $(systemctl show "$unit" -p MainPID --value) == 0 ]]
for _ in {1..60}; do
    [[ ! -e $cgroup ]] && break
    sleep 0.1
done
[[ ! -e $cgroup ]]
if "$policy" --check; then
    printf 'Socket policy outlived its dedicated service cgroup.\n' >&2
    exit 1
fi
printf 'Restart reapplied or verified the policy. Stop removed the cgroup and its attachments.\n'
