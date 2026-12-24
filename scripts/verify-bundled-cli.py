#!/usr/bin/env python3
"""Check the arm64 macOS binaries and the identity embedded by embed-zv.sh."""
import argparse
from pathlib import Path
import plistlib
import re
import subprocess

from verify_signing import components


def architectures(binary):
    return set(subprocess.check_output(["/usr/bin/lipo", "-archs", binary], text=True).split())


def cdhash(helper):
    signature = subprocess.check_output(
        ["/usr/bin/codesign", "-d", "--verbose=4", helper],
        stderr=subprocess.STDOUT)
    digest = re.search(rb"^CDHash=([0-9a-f]{40})$", signature, re.MULTILINE)
    if not digest:
        raise ValueError("Missing CLI CDHash")
    return digest[1]


def verify(app, acceptance=False):
    contents = app / "Contents"
    helper = contents / "Helpers/zv"
    application, provider = components(app, Path("Contents"))
    host = application.executable
    # Xcode can put the app implementation in a separate Debug image.
    debug = host.with_name(host.name + ".debug.dylib")
    linked = subprocess.check_output(["/usr/bin/otool", "-L", host], text=True)
    image = debug if f"@rpath/{debug.name} (" in linked else host
    for binary in dict.fromkeys((host, image, provider.executable, helper)):
        archs = architectures(binary)
        if archs != {"arm64"}:
            raise ValueError(f"{binary.name}: expected only arm64, found {sorted(archs)}")

    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", helper], check=True)
    data = image.read_bytes()
    if (b"mock-delivery-marker" in data) != acceptance:
        raise ValueError("Unexpected Access test entry point in host")
    if cdhash(helper) not in data:
        raise ValueError("Host does not contain the bundled CLI CDHash")
    print(f"PASS {app.name} bundled CLI identity (arm64)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("--acceptance", action="store_true", help="Expect the signed Access test host")
    args = parser.parse_args()
    try:
        verify(args.app, args.acceptance)
    except (OSError, KeyError, ValueError, plistlib.InvalidFileException, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Bundled CLI check failed: {error}\n")
