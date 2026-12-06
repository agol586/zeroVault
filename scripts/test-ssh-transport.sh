#!/bin/sh
# Exercise OpenSSH over a private stdio transport, with disposable keys and no listening port.
set -eu
bin=${ZV_OPENSSH_DIR:?Set ZV_OPENSSH_DIR to an absolute OpenSSH 10.6p1 build directory}
umask 077
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
"$bin/ssh" -V 2>&1 | grep 'OpenSSH_10.6p1'
"$bin/ssh-keygen" -q -t ed25519 -N '' -f "$dir/host"
ssh="$bin/ssh"
identity="$dir/user"
agent=none
if [ "${1:-}" = "--agent-stdin" ]; then
    ssh=/usr/bin/ssh
    agent=${SSH_AUTH_SOCK:?ZeroVault Agent socket required}
    identity="$dir/user.pub"
    cat > "$identity"
elif [ "${1:-}" = "--fixture-stdin" ]; then
    cat > "$dir/user"
    "$bin/ssh-keygen" -y -f "$dir/user" > "$dir/user.pub"
else
    "$bin/ssh-keygen" -q -t mldsa44-ed25519 -N '' -f "$dir/user"
fi
cut -d' ' -f1,2 "$dir/host.pub" | sed 's/^/zv-interop /' > "$dir/known_hosts"
cat > "$dir/server" <<CONFIG
HostKey "$dir/host"
AuthorizedKeysFile "$dir/user.pub"
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
DisableForwarding yes
PermitTTY no
PermitUserRC no
ForceCommand /usr/bin/true
SshdSessionPath "$bin/sshd-session"
SshdAuthPath "$bin/sshd-auth"
CONFIG
for kex in mlkem768x25519-sha256 curve25519-sha256
do
    "$ssh" -vvv -E "$dir/client.log" -F /dev/null -T \
        -o "ProxyCommand=\"$bin/sshd\" -i -e -f \"$dir/server\"" \
        -o "UserKnownHostsFile=$dir/known_hosts" -o GlobalKnownHostsFile=/dev/null \
        -o "IdentityAgent=$agent" -o IdentitiesOnly=yes -i "$identity" -o BatchMode=yes \
        -o "KexAlgorithms=$kex" -o HostKeyAlgorithms=ssh-ed25519 \
        -o PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519 zv-interop true || { cat "$dir/client.log" >&2; exit 1; }
    grep -F "kex: algorithm: $kex" "$dir/client.log"
    grep -F 'kex: host key algorithm: ssh-ed25519' "$dir/client.log"
    grep -F 'signing using ssh-mldsa44-ed25519' "$dir/client.log"
    grep -F 'using "publickey"' "$dir/client.log"
    : > "$dir/client.log"
done
