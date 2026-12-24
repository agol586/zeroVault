#!/usr/bin/env python3
"""Build and notarize a tagged macOS release. Only publish writes to GitHub."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
TEAM = "Y9L4G2WAGN"
BUNDLE = "agol586.zerovault"
REPO = "agol586/zeroVault"
APP = "ZeroVault.app"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*cmd, **kwargs):
    subprocess.run(cmd, check=True, **kwargs)


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def tag_commit(tag):
    require(re.fullmatch(r"v[0-9]+\.[0-9]+(?:\.[0-9]+)?", tag), "Expected vX.Y or vX.Y.Z")
    return output("git", "-C", ROOT, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")


def tag_state(tag):
    commit = tag_commit(tag)
    project = subprocess.check_output(["git", "-C", ROOT, "show",
                                       f"{commit}:macOS/ZeroVault.xcodeproj/project.pbxproj"])
    objects = json.loads(subprocess.check_output(
        ["plutil", "-convert", "json", "-o", "-", "--", "-"], input=project))["objects"]
    release_settings = [o["buildSettings"] for o in objects.values()
                        if o.get("name") == "Release" and "buildSettings" in o]
    require(any(s.get("ARCHS[sdk=macosx*]") == "arm64" for s in release_settings),
            "The release tag must configure macOS for arm64 only")
    settings = [s for s in release_settings if "MARKETING_VERSION" in s]
    require(len(settings) == 2 and all("v" + s["MARKETING_VERSION"] == tag for s in settings),
            "Host and extension Release versions must match the tag")
    numbers = {str(s["CURRENT_PROJECT_VERSION"]) for s in settings}
    require(len(numbers) == 1, "Host and extension build numbers differ")
    return dict(tag=tag, commit=commit, build=numbers.pop())


def drive_settings():
    """Resolve just the public macOS Release OAuth settings, never copy the local signing file."""
    settings = json.loads(output("xcodebuild", "-project", ROOT / "macOS/ZeroVault.xcodeproj",
                                 "-scheme", "ZeroVault", "-configuration", "Release",
                                 "-destination", "generic/platform=macOS", "-showBuildSettings", "-json"))
    host = next((target["buildSettings"] for target in settings if target["target"] == "ZeroVault"), None)
    require(host and host["PRODUCT_BUNDLE_IDENTIFIER"] == BUNDLE, "Unexpected Release bundle identifier")
    client = host.get("ZV_GOOGLE_DRIVE_CLIENT_ID", "")
    if not client:
        return {}
    match = re.fullmatch(r"([a-zA-Z0-9_-]+)\.apps\.googleusercontent\.com", client)
    require(match, "Invalid Google Drive Release client ID")
    scheme = "com.googleusercontent.apps." + match[1]
    require(host.get("ZV_GOOGLE_DRIVE_CALLBACK_SCHEME") == scheme, "Google Drive Release callback mismatch")
    return {"ZV_GOOGLE_DRIVE_MAC_CLIENT_ID": client, "ZV_GOOGLE_DRIVE_MAC_CALLBACK_SCHEME": scheme}


def check_drive(app, settings):
    if not settings:
        return
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    require(info.get("ZeroVaultGoogleDriveClientID") == settings["ZV_GOOGLE_DRIVE_MAC_CLIENT_ID"] and
            any(settings["ZV_GOOGLE_DRIVE_MAC_CALLBACK_SCHEME"] in item.get("CFBundleURLSchemes", [])
                for item in info.get("CFBundleURLTypes", [])), "Google Drive configuration missing from archive")


def prepare(state, drive):
    tag = state["tag"]
    base = ROOT / "build"
    base.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f"release-{tag}-", dir=base))
    print(f"Release directory: {work}", flush=True)
    source = work / "source"
    source.mkdir()
    archive = work / "source.tar"
    run("git", "-C", ROOT, "archive", "-o", archive, state["commit"])
    run("tar", "-xf", archive, "-C", source)
    archive.unlink()
    with (source / "macOS/Signing/Cloud.local.xcconfig").open("x") as f:
        f.write(f'#include "Development.xcconfig"\nDEVELOPMENT_TEAM = {TEAM}\n')
        for key, value in drive.items():
            f.write(f"{key} = {value}\n")
    (work / "release.json").write_text(json.dumps(state, indent=2))
    return work


def xcode(work, step, *args, cwd=None):
    log = work / (step + ".log")
    print(f"{step} → {log}", flush=True)
    with log.open("w") as f:
        run("xcodebuild", *args, cwd=cwd, stdout=f, stderr=subprocess.STDOUT)


def export(work, archive, step, destination="export"):
    options = dict(method="developer-id", teamID=TEAM, signingStyle="automatic",
                   destination=destination, iCloudContainerEnvironment="Production",
                   manageAppVersionAndBuildNumber=False)
    config = work / (step + ".plist")
    config.write_bytes(plistlib.dumps(options))
    xcode(work, step, "-exportArchive", "-archivePath", archive, "-exportPath", work / step,
          "-exportOptionsPlist", config, "-allowProvisioningUpdates")
    return work / step / APP


def check_version(app, state):
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    require(info["CFBundleIdentifier"] == BUNDLE and "v" + info["CFBundleShortVersionString"] == state["tag"]
            and info["CFBundleVersion"] == state["build"], "Unexpected application, version or build")


def verify(app, state, before=False):
    check_version(app, state)
    flags = ["--before-notarization"] if before else []
    run(SCRIPTS / "verify-macos-release.sh", app, TEAM, *flags)
    run(sys.executable, "-B", SCRIPTS / "test-signed-access.py", "--bundled", app, BUNDLE)
    run("xcrun", "swift", SCRIPTS / "test-localization.swift", app)


def sign(work, state, drive):
    source = work / "source"
    run(sys.executable, "-B", source / "scripts/prepare-dependencies.py", cwd=source)

    def archive(name):
        path = work / (name + ".xcarchive")
        xcode(work, name, "-quiet", "-project", "macOS/ZeroVault.xcodeproj", "-scheme", "ZeroVault",
              "-configuration", "Release", "-destination", "generic/platform=macOS",
              "-derivedDataPath", work / "DerivedData", "-archivePath", path,
              "ENABLE_HARDENED_RUNTIME=YES", "archive", cwd=source)
        app = path / "Products/Applications" / APP
        check_version(app, state)
        check_drive(app, drive)
        run(SCRIPTS / "verify-macos-release.sh", app, "--local")
        return path

    # Xcode re-signs embedded tools on export. Pin the exported helper in the host.
    first = export(work, archive("First"), "signing-pass")
    check_version(first, state)
    run(sys.executable, "-B", SCRIPTS / "verify_signing.py", first, TEAM, "--production")
    helper = first / "Contents/Helpers/zv"
    # The replacement is confined to the temporary git archive.
    hook = source / "scripts/embed-zv.sh"
    command = shlex.join(["/bin/sh", str(SCRIPTS / "embed-zv.sh"), "--signed-cli", str(helper)])
    hook.write_text("#!/bin/sh\nexec " + command + "\n")
    final = archive("Release")
    verify(export(work, final, "signed"), state, before=True)
    return final


def filename(state):
    return f"ZeroVault-{state['tag']}-macOS-arm64.zip"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_zip(path, state):
    with tempfile.TemporaryDirectory() as folder:
        run("ditto", "-x", "-k", path, folder)
        root = Path(folder)
        require({p.name for p in root.iterdir()} == {APP} and not (root / APP).is_symlink(),
                "Expected only ZeroVault.app in the distribution ZIP")
        verify(root / APP, state)
    return digest(path)


def finish(work, state, timeout):
    # Xcode exports an app with a stapled ticket only after Apple's acceptance.
    app = work / "notarized" / APP
    require(app.is_dir() or (work / "Release.xcarchive").is_dir(), "Missing Release.xcarchive")
    deadline = time.monotonic() + timeout
    while not app.exists():
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            try:
                xcode(work, "receipt", "-exportNotarizedApp", "-archivePath",
                      work / "Release.xcarchive", "-exportPath", Path(tmp) / "export")
            except subprocess.CalledProcessError:
                if time.monotonic() >= deadline:
                    raise
                print("No receipt yet. Retrying in up to 30s. Check receipt.log for errors.", flush=True)
                time.sleep(min(30, max(0, deadline - time.monotonic())))
                continue
            (Path(tmp) / "export").rename(app.parent)
    run("xcrun", "stapler", "validate", app)
    path = work / filename(state)
    if not path.exists():
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            zipfile = Path(tmp) / path.name
            run("ditto", "-c", "-k", "--keepParent", app, zipfile)
            zipfile.rename(path)
    checksum = verify_zip(path, state)
    receipt = work / "SHA256.txt"
    if receipt.exists():
        require(receipt.read_text().split()[0] == checksum, "Previously verified ZIP changed")
    receipt.write_text(f"{checksum}  {path.name}\n")
    print(f"Verified: {path}\nSHA-256: {checksum}")


def load_state(work):
    state = json.loads((work / "release.json").read_text())
    require(tag_state(state["tag"]) == state, "Local release tag or build changed")
    return state


def api(path, *options):
    raw = output("gh", "api", f"repos/{REPO}/{path}", *options)
    return json.loads(raw) if raw else None


def remote_check(state):
    tag = state["tag"]
    refs = output("git", "ls-remote", f"https://github.com/{REPO}.git",
                  f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}")
    targets = {ref: sha for sha, ref in (line.split() for line in refs.splitlines())}
    require(targets.get(f"refs/tags/{tag}^{{}}", targets.get(f"refs/tags/{tag}")) == state["commit"],
            "Remote tag is missing or points at a different commit")


def asset(release, name):
    matches = [a for a in release["assets"] if a["name"] == name]
    require(len(matches) == 1, f"Expected one GitHub asset named {name}")
    return matches[0]


def download_check(release, name, checksum):
    item = asset(release, name)
    require(item["state"] == "uploaded" and item["digest"] == "sha256:" + checksum,
            "GitHub asset digest mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        run("gh", "release", "download", release["tag_name"], "-R", REPO, "-p", name, "-D", tmp)
        require(digest(Path(tmp) / name) == checksum, "Downloaded ZIP differs from local ZIP")


def rename(item, name):
    api(f"releases/assets/{item['id']}", "-X", "PATCH", "-f", "name=" + name)


def publish(work, state, notes, replace):
    tag = state["tag"]
    name = filename(state)
    path = work / name
    checksum = (work / "SHA256.txt").read_text().split()[0]
    require(digest(path) == checksum, "ZIP changed since notarization")
    require(verify_zip(path, state) == checksum, "ZIP changed during verification")
    remote_check(state)
    text = notes.read_text().strip()
    require(text, "Provide release notes")
    body = work / "published.md"
    body.write_text(text + f"\n\n## macOS 下载与验证\n\n`{name}` 适用于搭载 Apple 芯片的 Mac。"
                    f"已使用 Developer ID 签名并通过 Apple 公证。\n\nSHA-256：`{checksum}`\n")
    if not replace:
        tags = output("gh", "api", f"repos/{REPO}/releases", "--paginate", "--jq", ".[].tag_name")
        require(tag not in tags.splitlines(), "Release or draft already exists. Inspect it before continuing")
        draft = api("releases", "-f", "tag_name=" + tag, "-f", "name=ZeroVault " + tag,
                    "-F", "draft=true", "-F", "body=@" + str(body))
        require(draft["draft"], "Expected a draft release")
        endpoint = f"releases/{draft['id']}"
        run("gh", "release", "upload", tag, path, "-R", REPO)
        download_check(api(endpoint), name, checksum)
        remote_check(state)
        api(endpoint, "-X", "PATCH", "-F", "draft=false")
    else:
        previous = api("releases/tags/" + tag)
        require(not previous["draft"] and not previous.get("immutable"), "Release cannot be replaced")
        old = asset(previous, name)
        require(old["digest"] != "sha256:" + checksum, "The verified ZIP is already published")
        endpoint = f"releases/{previous['id']}"
        backup = work / f"previous-{old['id']}.json"
        backup.write_text(json.dumps(previous, ensure_ascii=False, indent=2))
        staged = f"{path.stem}-{checksum[:12]}.zip"
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            candidate = Path(tmp) / staged
            shutil.copyfile(path, candidate)
            run("gh", "release", "upload", tag, candidate, "-R", REPO)
        download_check(api(endpoint), staged, checksum)
        live = api(endpoint)
        new = asset(live, staged)
        remote_check(state)
        require(asset(live, name)["id"] == old["id"] and live["body"] == previous["body"]
                and new["digest"] == "sha256:" + checksum,
                "Release changed during upload")
        rename(old, f"{path.stem}-previous-{old['id']}.zip")
        try:
            rename(new, name)
            download_check(api(endpoint), name, checksum)
            api(endpoint, "-X", "PATCH", "-F", "body=@" + str(body))
        except Exception:
            current = api(endpoint)
            if any(a["id"] == new["id"] and a["name"] == name for a in current["assets"]):
                rename(new, staged)
            rename(old, name)
            raise
    final = api(endpoint)
    require(not final["draft"] and checksum in final["body"], "Check the GitHub release notes")
    download_check(final, name, checksum)
    if replace:
        remote_check(state)
        require(asset(final, name)["id"] == new["id"], "Unexpected replacement asset")
        api(f"releases/assets/{old['id']}", "-X", "DELETE")
    print(final["html_url"], asset(final, name)["browser_download_url"], sep="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    actions = {
        "check": "Check tag and Xcode versions offline",
        "build": "Archive, cloud sign, submit for Apple notarization and package",
        "finish": "Retrieve a previous submission without uploading again",
        "verify": "Verify a trusted local ZIP against its tag",
        "publish": "Publish a verified build to GitHub (requires gh)",
    }
    for action, help_text in actions.items():
        sub = commands.add_parser(action, help=help_text)
        if action in ("check", "build", "verify"):
            sub.add_argument("tag")
        else:
            sub.add_argument("work", type=Path)
        if action in ("build", "finish"):
            sub.add_argument("--timeout", type=int, default=1200, help="Seconds to poll for acceptance")
        if action == "verify":
            sub.add_argument("zip", type=Path)
        if action == "publish":
            sub.add_argument("--notes", type=Path, required=True)
            sub.add_argument("--replace", action="store_true", help="Replace this tag's existing ZIP and notes")
    args = parser.parse_args()
    if args.command in ("check", "build", "verify"):
        state = tag_state(args.tag)
        print("{tag} ({build}) @ {commit}".format(**state), flush=True)
        if args.command == "verify":
            print("SHA-256:", verify_zip(args.zip.resolve(), state))
            return
        # Xcode resolves the workspace packages even for -showBuildSettings.
        run(sys.executable, "-B", SCRIPTS / "prepare-dependencies.py", cwd=ROOT)
        drive = drive_settings()
        print("Google Drive: " + ("configured" if drive else "not configured"))
        if args.command == "check":
            return
        work = prepare(state, drive)
        archive = sign(work, state, drive)
        print(f"Resume without resubmitting: {shlex.join([sys.argv[0], 'finish', str(work)])}", flush=True)
        export(work, archive, "upload", "upload")
    else:
        work = args.work.resolve()
        state = load_state(work)
        if args.command == "publish":
            publish(work, state, args.notes, args.replace)
            return
    finish(work, state, args.timeout)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Release stopped: {error}")
