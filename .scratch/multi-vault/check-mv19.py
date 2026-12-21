"""Verify the pinned local MV19 zip against this Mac without opening the app."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import plistlib
import subprocess
import tempfile

SHA = '65c9ee3aa2d30540c8c7d6a4032e0ff8c303ecaf1b02a222cebba3734f0d0a0f'
BUNDLE = 'agol586.zerovault.dev'
TEAM = 'Y9L4G2WAGN'


def read(*args):
    return subprocess.check_output(args)


def require(ok, message):
    if not ok:
        raise SystemExit('FAIL ' + message)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('archive', type=Path)
    args = cli.parse_args()
    hardware = json.loads(read('/usr/sbin/system_profiler', 'SPHardwareDataType', '-json'))['SPHardwareDataType'][0]
    device = hardware.get('provisioning_UDID')
    require(device, 'Missing local provisioning UDID')
    print('Mac', hardware['machine_model'], 'macOS', read('/usr/bin/sw_vers', '-productVersion').decode().strip())
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        archive = tmp / 'candidate.zip'
        archive.write_bytes(args.archive.read_bytes())
        require(hashlib.sha256(archive.read_bytes()).hexdigest() == SHA, 'Different archive')
        read('/usr/bin/ditto', '-x', '-k', archive, directory)
        app = tmp / 'ZeroVault Dev.app'
        read('/usr/bin/codesign', '--verify', '--strict', '--deep', '--all-architectures', app)
        eligible = True
        for component, identifier in [(app, BUNDLE), (app/'Contents/PlugIns/ZeroVaultCredentials.appex', BUNDLE+'.credentials')]:
            info = plistlib.loads((component/'Contents/Info.plist').read_bytes())
            require(info['CFBundleIdentifier'] == identifier and info['CFBundleVersion'] == '1901', 'Wrong build')
            profile = plistlib.loads(read('/usr/bin/security', 'cms', '-D', '-i', component/'Contents/embedded.provisionprofile'))
            require(profile['Entitlements']['com.apple.application-identifier'] == TEAM+'.'+identifier, 'Wrong profile')
            expires = profile['ExpirationDate'].replace(tzinfo=datetime.timezone.utc)
            require(expires > datetime.datetime.now(datetime.timezone.utc), 'Expired profile')
            devices = profile['ProvisionedDevices']
            included = device.upper() in {d.upper() for d in devices}
            print(identifier, 'registered devices', len(devices), 'this Mac', 'YES' if included else 'NO')
            eligible &= included
        require(eligible, 'This Mac is not covered by both development profiles')
        print('PASS MV19-1901 archive, signatures and local device coverage')


if __name__ == '__main__':
    main()
