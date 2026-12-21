"""Use one public key from the isolated test vault in a private temporary Git repository."""
from pathlib import Path
import os
import subprocess
import tempfile
import sys

def run(project, key, sock):
    (project / 'mock.pub').write_bytes(key)
    tools = Path(__file__).resolve().parent/'openssh-10.6p1'
    if not (tools/'sshd').is_file():
        raise SystemExit('Missing local test OpenSSH 10.6p1')
    env = dict(HOME=str(project), PATH='/usr/bin:/bin', SSH_AUTH_SOCK=str(sock), ZV_OPENSSH_DIR=str(tools))
    subprocess.run(['/bin/sh', Path(__file__).resolve().with_name('test-ssh-git.sh')], cwd=project,
                   env=env, check=True, timeout=240)

if __name__ == '__main__':
    if len(sys.argv) != 2 or sys.argv[1] not in ('A','B'):
        raise SystemExit("Expected A or B")
    label = 'MV19-' + sys.argv[1]
    sock = Path.home()/'Library/Containers/agol586.zerovault.dev/Data/zv/agent.sock'
    if not sock.is_socket():
        raise SystemExit("请在隔离用户的候选应用中启动本机代理")
    keys = subprocess.check_output(['/usr/bin/ssh-add','-L'], env={'SSH_AUTH_SOCK': str(sock)}, timeout=10).splitlines()
    keys = [key for key in keys if key.split(maxsplit=2)[2:] == [label.encode()]]
    if len(keys) != 1:
        raise SystemExit("请核对普通 SSH 代理开关和公钥注释 " + label)
    print("只批准",label,"本次 Git 签名、mock.invalid 登录和拉取。")
    if input("确认处于隔离用户并输入 " + label + " 继续：") != label:
        raise SystemExit("取消")
    with tempfile.TemporaryDirectory(dir='/private/tmp') as folder:
        run(Path(folder), keys[0]+b'\n', sock)
    print("PASS",label,"Git 签名与验签、本机 SSH 登录、Git fetch")
