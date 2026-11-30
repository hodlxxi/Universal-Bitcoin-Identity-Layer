# IAC TURN socket-bind enforcement

Ubuntu 24.04 systemd 255 can parse `SocketBindAllow` and `SocketBindDeny` in a build without `BPF_FRAMEWORK`. Such a build cannot install those programs. This template requires a successful host-side `ExecStartPre` that loads and verifies the kernel policy through the BPF syscall. Kernel support, administrator capabilities and effective attachment must all be present. [systemd v255 socket-bind implementation](https://github.com/systemd/systemd/blob/v255/src/core/bpf-socket-bind.c)

The helper acts only inside `/system.slice/iac-turn-beta.service`. It loads a socket-creation program that permits IPv4 UDP, an IPv4 bind program that permits 13478 and 20000–20015, and an IPv6 bind program that denies all binds. It verifies the direct and effective kernel program IDs before returning success. Existing foreign or inherited programs cause startup to fail. The privileged trusted helper runs from the root-owned release directory. Coturn runs afterward with the existing unprivileged user, root directory, resource limits, seccomp, no new privileges and empty capabilities. Unix IPC and the separate UID-scoped nftables rules stay in place. Explicit INET `bind()` calls are the port-policy boundary. The existing nftables policy still controls output, including traffic from any implicit UDP autobind. [Linux cgroup BPF implementation](https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/cgroup.c) · [systemd pre-start ordering](https://www.freedesktop.org/software/systemd/man/255/systemd.service.html#ExecStartPre=)

The kernel holds the attachments on the service cgroup. There are no bpffs pins, separate policy daemons or detach hooks. A retained cgroup can reuse matching programs, and a fresh cgroup receives a fresh policy. An unsuccessful pre-start prevents the daemon from executing. Stop removes the cgroup after its processes exit. Keep the firewall approval marker and the placeholder vhost procedures from [the Internet Preview runbook](IAC_01_INTERNET_PREVIEW.md).

## Prepare the release offline

Use the reviewed candidate and an Ubuntu 24.04 build environment matching the VPS architecture. Copy the resulting binary through the approved immutable release process. No additional package is needed on the VPS to run the helper.

```bash
git status --short
git rev-parse HEAD
cc -O2 -Wall -Wextra -Werror -static \
  ops/iac-internet-preview/iac-turn-bind-policy.c -o iac-turn-bind-policy
sha256sum iac-turn-bind-policy
```

Place the reviewed binary at `/opt/iac-call-beta/releases/<reviewed SHA>/host-bin/iac-turn-bind-policy`. Own the release and binary as root and give the binary mode 0755. Record the digest with the rootfs provenance. Keep every parent above the helper free of group and world write access. The helper must stay on the host side of the coturn rootfs.

## Manual VPS activation after separate approval

Keep both beta services stopped and leave the HTTPS placeholder in place. Use the exact published head and real assigned beta IPv4 when setting these operator variables. The commands change only the existing inactive TURN unit through one named drop-in. Confirm the existing unit and drop-ins still match the approved deployment contract.

```bash
set -euo pipefail
read -r -p 'Reviewed candidate SHA ' beta_sha
[[ $beta_sha =~ ^[0-9a-f]{40}$ ]]
read -r -p 'Verified TURN IPv4 ' beta_ip
binary="/opt/iac-call-beta/releases/$beta_sha/host-bin/iac-turn-bind-policy"
override=/etc/systemd/system/iac-turn-beta.service.d/90-iac-bind-compat.conf
systemctl show iac-turn-beta.service -p FragmentPath -p DropInPaths -p ActiveState
systemctl show iac-call-beta.service -p ActiveState
test "$(systemctl show iac-turn-beta.service -p ActiveState --value)" = inactive
test "$(systemctl show iac-call-beta.service -p ActiveState --value)" = inactive
test "$(stat -f -c %T /sys/fs/cgroup)" = cgroup2fs
sudo test ! -e "$override"
sudo test ! -e /run/iac-beta-approval/turn-policy-verified
sudo test -x "$binary"
sudo stat -c '%a %U:%G %n' "$binary"
sudo sha256sum "$binary"
```

Compare the reported digest and owner with the approved artifact before installing the drop-in. If the service already uses the revised template from this candidate, verify its equivalent directives and skip drop-in installation.

```bash
sudo install -d -m 0755 /etc/systemd/system/iac-turn-beta.service.d
sudo tee "$override" >/dev/null <<EOF
[Service]
Type=exec
Slice=system.slice
Delegate=no
KillMode=control-group
RootDirectoryStartOnly=yes
SocketBindAllow=
SocketBindDeny=
ExecStartPre=+$binary
EOF
sudo systemctl daemon-reload
sudo systemd-analyze verify iac-turn-beta.service
systemctl show iac-turn-beta.service -p ExecStartPre -p Slice -p User -p Group -p RootDirectory
```

Restore and independently verify the approved dedicated nftables rules before writing the TURN approval marker. Keep ingress closed during this first startup check. If any command fails, stop TURN and remove its marker before investigating.

```bash
sudo nft list table inet iac_call_beta
sudo install -d -m 0755 /run/iac-beta-approval
sudo install -m 0644 /dev/null /run/iac-beta-approval/turn-policy-verified
sudo systemctl start iac-turn-beta.service
sudo "$binary" --check
pid=$(systemctl show iac-turn-beta.service -p MainPID --value)
[[ $pid =~ ^[1-9][0-9]*$ ]]
turn_root=$(systemctl show iac-turn-beta.service -p RootDirectory --value)
[[ $turn_root == /opt/iac-call-beta/releases/*/turn-rootfs ]]
test "$(sudo cat "/proc/$pid/cgroup")" = '0::/system.slice/iac-turn-beta.service'
test "$(sudo stat -Lc '%d:%i' "/proc/$pid/root")" = "$(sudo stat -Lc '%d:%i' "$turn_root")"
sudo awk '/^(Uid:|Gid:|CapEff:|CapBnd:|NoNewPrivs:|Seccomp:)/' "/proc/$pid/status"
sudo awk '$5 == "/" {print $5, $6}' "/proc/$pid/mountinfo"
test "$(sudo ss -H -4lun 'sport = :13478' | awk '{print $4}' | sort -u)" = "$beta_ip:13478"
test -z "$(sudo ss -H -6lun 'sport = :13478')"
test -z "$(sudo ss -H -ltn 'sport = :13478')"
if command -v bpftool >/dev/null; then
    sudo bpftool cgroup show /sys/fs/cgroup/system.slice/iac-turn-beta.service effective
fi
```

Require the three program IDs, the assigned IPv4 UDP listener, the matching rootfs device and inode, a read-only root, the approved TURN UID and GID, zero capabilities, NNP and seccomp. Require absence of TCP and IPv6 listeners. The disposable acceptance test exercises positive and forbidden binds inside the actual service. Live environment acceptance still requires the separately approved network gates.

## Stop and roll back the compatibility delta

```bash
sudo systemctl stop iac-call-beta.service iac-turn-beta.service
sudo rm -f -- /run/iac-beta-approval/turn-policy-verified /run/iac-beta-approval/web
test "$(systemctl show iac-turn-beta.service -p MainPID --value)" = 0
sudo test ! -e /sys/fs/cgroup/system.slice/iac-turn-beta.service
sudo ss -H -lunp 'sport = :13478'
sudo rm -f -- /etc/systemd/system/iac-turn-beta.service.d/90-iac-bind-compat.conf
sudo systemctl daemon-reload
```

Leave the unsupported native-only TURN unit stopped. Keep the HTTPS placeholder active and follow the existing Internet Preview rollback for any separately approved ingress or firewall changes. If the revised template itself was installed, restore the individually backed-up prior unit while both services remain stopped.
