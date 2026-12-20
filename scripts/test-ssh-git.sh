#!/bin/sh
# Runs in a private disposable directory with only the selected public key on disk.
set -eu
umask 077
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
git init -q -b main source
git -C source config user.name Mock
git -C source config user.email mock@example.invalid
git -C source config gpg.format ssh
git -C source config gpg.ssh.program /usr/bin/ssh-keygen
git -C source config user.signingKey "$PWD/mock.pub"
printf 'mock@example.invalid %s\n' "$(cat mock.pub)" > signers
git -C source config gpg.ssh.allowedSignersFile "$PWD/signers"
git -C source commit -q -S --allow-empty -m mock
git -C source verify-commit HEAD

# sshd runs over stdio, never listens on a network socket, and accepts only the mock key.
/usr/bin/ssh-keygen -q -t ed25519 -N '' -f host
printf 'mock.invalid %s\n' "$(cat host.pub)" > known_hosts
cat > server <<CONFIG
HostKey "$PWD/host"
SshdSessionPath "$ZV_OPENSSH_DIR/sshd-session"
SshdAuthPath "$ZV_OPENSSH_DIR/sshd-auth"
AuthorizedKeysFile "$PWD/mock.pub"
# Parent /private/tmp is shared. The test root itself is created with mode 0700.
StrictModes no
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
DisableForwarding yes
PermitTTY no
PermitUserRC no
ForceCommand /usr/bin/true
CONFIG
cat > client <<CONFIG
Host mock.invalid
  ProxyCommand "$ZV_OPENSSH_DIR/sshd" -i -e -f "$PWD/server"
  UserKnownHostsFile "$PWD/known_hosts"
  GlobalKnownHostsFile /dev/null
  IdentityFile "$PWD/mock.pub"
  IdentitiesOnly yes
  BatchMode yes
  StrictHostKeyChecking yes
CONFIG
/usr/bin/ssh -F "$PWD/client" -T mock.invalid true
sed -i '' "s|^ForceCommand .*|ForceCommand /usr/bin/git upload-pack '$PWD/source'|" server
git init -q checkout
GIT_SSH_COMMAND="/usr/bin/ssh -F '$PWD/client'" git -C checkout fetch -q mock.invalid:source main
test "$(git -C checkout rev-parse FETCH_HEAD)" = "$(git -C source rev-parse HEAD)"
