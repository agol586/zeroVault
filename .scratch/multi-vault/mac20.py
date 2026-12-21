"""Offline by default. --live requires a dedicated macOS test user."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import plistlib
import select
import subprocess
import tempfile
import time
from threading import Barrier

BUNDLE = 'agol586.zerovault.dev'
HASHES = {'arm64': 'a6979d8e09e9bf0234b1c7d43f4368a3deb18e31',
          'x86_64': '757059f2cbe4b7daa96d2f7009b1158bbf6267ed'}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def helper(app):
    contents = app.resolve() / 'Contents'
    info = plistlib.loads((contents / 'Info.plist').read_bytes())
    require(info['CFBundleIdentifier'] == BUNDLE and info['CFBundleVersion'] == '1901',
            '请选择 MV19-1901')
    subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '--deep',
                    '--all-architectures', app], check=True)
    for arch, digest in HASHES.items():
        signature = subprocess.check_output(['/usr/bin/codesign', '-d', '--arch', arch,
                                            '--verbose=4', app], stderr=subprocess.STDOUT)
        require(('CDHash=' + digest).encode() in signature.splitlines(), '候选包签名不同')
    return contents / 'Helpers/zv'


def rpc(process, ident, method, params):
    msg = dict(jsonrpc='2.0', method=method, params=params)
    if ident is not None:
        msg['id'] = ident
    process.stdin.write(json.dumps(msg).encode() + b'\n')
    process.stdin.flush()
    if ident is None:
        return
    deadline = time.monotonic() + 150
    row = bytearray()
    while not row.endswith(b'\n'):
        left = deadline - time.monotonic()
        require(left > 0 and select.select([process.stdout], [], [], left)[0], 'MCP 超时')
        data = os.read(process.stdout.fileno(), 8192)
        require(data and len(row) < 65536, 'MCP 断开或回包过长')
        row.extend(data)
    response = json.loads(row)
    require(response.get('id') == ident and 'result' in response, 'MCP 协议错误')
    return response['result']


def exercise(root, zv, live, label, paired):
    project = root / label
    project.mkdir()
    (project / '.zv.toml').write_text(
        f'vault = "MV19-{label}"\nset = "demo"\nvars = ["MV19_MARK"]\n'
        '[mcp.credentials]\ndemo = ["MV19_MARK"]\n')
    # Never inherit user credentials, shell hooks or a socket override.
    env = dict(HOME=str(Path.home() if live else root), PATH='/usr/bin:/bin',
               MV19_MARK='inherited', MV19_PARENT='mock')
    clean = ['--clean-env'] if label == 'B' else []
    parent = 'mock' if not clean else ''
    check = f'test "$MV19_MARK" = mock-{label} && test "${{MV19_PARENT-}}" = "{parent}"'
    argv = ['/bin/sh', '-c', check]
    result = subprocess.run([zv, 'run', *clean, '--set', 'demo', '--vars', 'MV19_MARK', '--', *argv],
                            cwd=project, env=env, capture_output=True, timeout=155)
    require((result.returncode == 0) == live and not result.stdout, f'{label} CLI 交付异常')
    with subprocess.Popen([zv, 'mcp', *clean], cwd=project, env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0) as server:
        try:
            hello = rpc(server, 1, 'initialize', dict(protocolVersion='2025-06-18',
                        capabilities={}, clientInfo=dict(name='mac20', version='1')))
            require(hello['serverInfo']['version'] == '0.5.1', 'MCP 版本不符')
            rpc(server, None, 'notifications/initialized', {})
            tools = rpc(server, 2, 'tools/list', {})['tools']
            require(sorted(t['name'] for t in tools) == ['list_credentials', 'run'], '工具不符')
            for i, (name, args, expected) in enumerate([
                ('list_credentials', {}, dict(credentials=['demo'], ssh_keys=[])),
                ('run', dict(credentials=['demo'], argv=argv), dict(exit_code=0, output_withheld=True)),
            ], 3):
                paired.wait(timeout=160)
                result = rpc(server, i, 'tools/call', dict(name=name, arguments=args))
                require(bool(result.get('isError')) != live, f'{label} MCP {name} 状态异常')
                if live:
                    require(json.loads(result['content'][0]['text']) == expected, f'{label} MCP {name} 结果不符')
        finally:
            server.stdin.close()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
    print('PASS', label, 'CLI / MCP' if live else '离线握手与无代理拒绝')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('app', type=Path)
    parser.add_argument('--live', action='store_true')
    options = parser.parse_args()
    zv = helper(options.app)
    if options.live:
        endpoint = Path.home() / 'Library/Containers' / BUNDLE / 'Data/zv/cli.sock'
        require(endpoint.is_socket(), '请先启动候选应用的本机代理')
        require(input('确认当前为隔离 macOS 用户，未登录个人 Apple 账号，输入 MV19 继续：') == 'MV19', '取消')
    with tempfile.TemporaryDirectory(dir='/private/tmp') as folder, ThreadPoolExecutor(2) as pool:
        paired = Barrier(2)
        def run(label):
            try:
                exercise(Path(folder), zv, options.live, label, paired)
            except BaseException:
                paired.abort()
                raise
        futures = [pool.submit(run, label) for label in 'AB']
        for future in futures:
            future.result()
