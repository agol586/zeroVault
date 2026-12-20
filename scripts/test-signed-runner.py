#!/usr/bin/env python3
"""Probe a one-shot, status-only signed runner with mock credentials on macOS."""
from pathlib import Path
import os
import plistlib
import re
import time
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def sign(path, identity, name):
    subprocess.run(["codesign", "--force", "--options", "runtime", "--timestamp=none",
                    "--identifier", name, "--sign", identity, path], check=True)
    subprocess.run(["codesign", "--verify", "--strict", path], check=True)


def exists(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def interruptions(work, producer, identity, team):
    bundle = work / "Mock.app"
    contents = bundle / "Contents"
    host, zv = contents / "MacOS/interrupt", contents / "Helpers/zv"
    host.parent.mkdir(parents=True)
    zv.parent.mkdir()
    (contents / "Info.plist").write_bytes(plistlib.dumps(dict(
        CFBundleIdentifier="local.zerovault.interrupt", CFBundleExecutable="interrupt",
        CFBundlePackageType="APPL", CFBundleVersion="1")))
    subprocess.run(["swiftc", ROOT / "scripts/test-support/RunnerInterruption.swift", "-o", host], check=True)
    subprocess.run(["go", "build", "-o", zv, "."], cwd=ROOT / "CLI", check=True)
    sign(zv, identity, "local.zerovault.zv")
    sign(bundle, identity, "local.zerovault.interrupt")
    requirement = ('anchor apple generic and identifier "local.zerovault.zv" '
                   f'and certificate leaf[subject.OU] = "{team}"')
    for action in ("revoke", "disconnect", "host-exit"):
        project = work / action
        project.mkdir()
        (project / ".zv.toml").write_text('vault = "mock"\n[mcp.credentials]\ndev = ["API_TOKEN"]\n')
        subprocess.run([host, action, producer, zv, requirement], cwd=project, timeout=8, check=True)
        pids = [int(s) for name in ("child.pid", "runner.pid") for s in (project / name).read_text().split()]
        deadline = time.monotonic() + 3
        while any(map(exists, pids)) and time.monotonic() < deadline:
            time.sleep(0.025)
        if len(set(pids)) != 3 or any(map(exists, pids)):
            raise SystemExit(f"{action}: expected runner, command and grandchild to exit")
        print(f"PASS signed zv _execute: {action}, child group reaped")


def main():
    project = (ROOT / "macOS/ZeroVault.xcodeproj/project.pbxproj").read_text()
    team = re.search(r"DEVELOPMENT_TEAM = ([A-Z0-9]{10});", project)[1]
    identities = subprocess.check_output(["security", "find-identity", "-v", "-p", "codesigning"], text=True)
    certificates = subprocess.check_output(["security", "find-certificate", "-a", "-p", "-c", "Apple Development"])
    identity = None
    for cert in re.findall(b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", certificates, re.S):
        info = subprocess.check_output(["openssl", "x509", "-noout", "-subject", "-fingerprint", "-sha1"],
                                       input=cert + bytes([10])).decode()
        fingerprint = info.splitlines()[-1].split("=")[-1].replace(":", "")
        if team in info and fingerprint in identities:
            identity = fingerprint
            break
    if not identity:
        raise SystemExit("Missing Apple Development signing identity for project team")
    with tempfile.TemporaryDirectory(prefix="zv-runner-") as tmp:
        work = Path(tmp)
        host, runner, wrong = (work / name for name in ("host", "runner", "wrong"))
        subprocess.run(["swiftc", ROOT / "scripts/test-support/RunnerProbe.swift", "-o", host], check=True)
        subprocess.run(["go", "test", "-c", "-o", runner], cwd=ROOT / "CLI", check=True)
        shutil.copy2(runner, wrong)
        sign(host, identity, "local.zerovault.probe-host")
        sign(runner, identity, "local.zerovault.probe-runner")
        sign(wrong, identity, "local.zerovault.probe-other")
        metadata = subprocess.check_output(["codesign", "-dvvv", runner], stderr=subprocess.STDOUT, text=True)
        digest = re.search(r"^CDHash=([0-9a-f]+)$", metadata, re.M)[1]
        requirement = ('anchor apple generic and identifier "local.zerovault.probe-runner" '
                       f'and certificate leaf[subject.OU] = "{team}" and cdhash H"{digest}"')
        status = subprocess.check_output([host, runner, requirement, wrong], cwd=work,
                                         stderr=subprocess.STDOUT, timeout=30)
        if status != b"23\n":
            raise SystemExit("Unexpected bridge output")
        print("PASS signed runner: one delivery, status only, wrong identity, direct launch, "
              "replay, launch failure, mock lock, disconnect")
        interruptions(work, runner, identity, team)


if __name__ == "__main__":
    main()
