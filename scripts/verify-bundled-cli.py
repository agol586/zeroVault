#!/usr/bin/env python3
"""Check the identity embedded by embed-zv.sh in each macOS host slice."""
import argparse
from pathlib import Path
import plistlib
import re
import subprocess
import tempfile

from verify_signing import components


def architectures(binary):
    return set(subprocess.check_output(["/usr/bin/lipo", "-archs", binary], text=True).split())


def cdhash(helper, arch):
    signature = subprocess.check_output(
        ["/usr/bin/codesign", "-d", "--verbose=4", "--arch", arch, helper],
        stderr=subprocess.STDOUT)
    digest = re.search(rb"^CDHash=([0-9a-f]{40})$", signature, re.MULTILINE)
    if not digest:
        raise ValueError(f"Missing {arch} CLI CDHash")
    return digest[1]


def verify(app, acceptance=False, universal=False):
    contents = app / "Contents"
    helper = contents / "Helpers/zv"
    application, provider = components(app, Path("Contents"))
    host = application.executable
    # Xcode can put the app implementation in a separate Debug image.
    debug = host.with_name(host.name + ".debug.dylib")
    linked = subprocess.check_output(["/usr/bin/otool", "-L", host], text=True)
    image = debug if f"@rpath/{debug.name} (" in linked else host
    archs = architectures(host)
    if not archs:
        raise ValueError("Missing host architecture")
    required = {"arm64", "x86_64"} if universal else archs
    for binary in (host, provider.executable):
        missing = required - (archs if binary == host else architectures(binary))
        if missing:
            raise ValueError(f"{binary.name}: missing architectures {sorted(missing)}")
    if (image != host and architectures(image) != archs) or architectures(helper) != archs:
        raise ValueError("Host and bundled CLI architectures differ")

    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "--all-architectures", helper], check=True)
    hashes = {arch: cdhash(helper, arch) for arch in sorted(archs)}
    with tempfile.TemporaryDirectory() as folder:
        for arch in sorted(archs):
            code = image
            if len(archs) > 1:
                code = Path(folder) / "host"
                subprocess.run(["/usr/bin/lipo", image, "-thin", arch, "-output", code], check=True)
            data = code.read_bytes()
            if (b"mock-delivery-marker" in data) != acceptance:
                raise ValueError(f"Unexpected Access test entry point in {arch} host")
            # The host and the invoking terminal may run different slices.
            for target, digest in hashes.items():
                if digest not in data:
                    raise ValueError(f"{arch} host does not contain the {target} CLI CDHash")
    print(f"PASS {app.name} bundled CLI identity ({', '.join(sorted(archs))})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("--acceptance", action="store_true", help="Expect the signed Access test host")
    parser.add_argument("--universal", action="store_true", help="Require both Mac architectures on every component")
    args = parser.parse_args()
    try:
        verify(args.app, args.acceptance, args.universal)
    except (OSError, KeyError, ValueError, plistlib.InvalidFileException, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Bundled CLI check failed: {error}\n")
