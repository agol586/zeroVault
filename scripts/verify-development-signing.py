#!/usr/bin/env python3
"""Check a ZeroVault development app and its embedded credential provider on macOS."""
import argparse
import datetime
import fnmatch
import plistlib
import re
import subprocess
import sys
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def plist(path):
    with path.open("rb") as stream:
        return plistlib.load(stream)


def signed_entitlements(path):
    # Security.framework also reads modern DER-only signatures.
    source = """
import Foundation
import Security
let url = URL(fileURLWithPath: CommandLine.arguments.last!) as CFURL
var code: SecStaticCode?
var info: CFDictionary?
guard SecStaticCodeCreateWithPath(url, [], &code) == errSecSuccess,
      let code,
      SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
      let dict = info as? [String: Any],
      let entitlements = dict[kSecCodeInfoEntitlementsDict as String] else { exit(1) }
FileHandle.standardOutput.write(try PropertyListSerialization.data(fromPropertyList: entitlements, format: .xml, options: 0))
"""
    return plistlib.loads(subprocess.check_output(["xcrun", "swift", "-e", source, str(path.resolve())]))


def verify(app, team, bundle):
    mac = (app / "Contents").is_dir()
    contents = Path("Contents") if mac else Path(".")
    standalone = app.suffix == ".appex"
    provider = app if standalone else app / contents / "PlugIns/ZeroVaultCredentials.appex"
    profile = "embedded.provisionprofile" if mac else "embedded.mobileprovision"
    group = (team + "." if mac else "group.") + bundle
    container = "iCloud." + bundle
    shared_key = None

    def signature(path):
        subprocess.run(["codesign", "--verify", "--strict", "--all-architectures",
                        f'-R=anchor apple generic and certificate leaf[subject.OU] = "{team}"',
                        str(path)], check=True)

    targets = [(provider, bundle + ".credentials")]
    if not standalone:
        targets.insert(0, (app, bundle))
    for path, identifier in targets:
        info = plist(path / contents / "Info.plist")
        require(info["CFBundleIdentifier"] == identifier, f"{path.name}: unexpected bundle ID")
        signature(path)
        embedded = path / contents / profile
        require(embedded.is_file(), f"{path.name}: no development profile")
        provisioning = plistlib.loads(subprocess.check_output(["security", "cms", "-D", "-i", str(embedded)]))
        require(team in provisioning["TeamIdentifier"], f"{path.name}: wrong team")
        require(provisioning["ExpirationDate"] > datetime.datetime.utcnow(), f"{path.name}: expired profile")
        prefix = provisioning["ApplicationIdentifierPrefix"][0] + "."
        key = prefix + bundle + ".autofill"
        require(shared_key in (None, key), "Application identifier prefixes differ")
        shared_key = key
        require(info.get("ZeroVaultAppGroup") == group and info.get("ZeroVaultKeychainGroup") == key,
                f"{path.name}: Info.plist group settings do not match")
        signed = signed_entitlements(path)
        granted = provisioning["Entitlements"]
        app_id = "com.apple.application-identifier" if mac else "application-identifier"
        autofill = "com.apple.developer.authentication-services.autofill-credential-provider"
        cloud = "com.apple.developer.icloud-container-identifiers"
        services = "com.apple.developer.icloud-services"
        push = "com.apple.developer.aps-environment" if mac else "aps-environment"
        for kind, ent in [("signature", signed), ("profile", granted)]:
            label = f"{path.name} {kind}"
            require(ent.get(app_id) == prefix + identifier, f"{label}: application ID mismatch")
            require(ent.get(autofill) is True, f"{label}: missing AutoFill")
            if kind == "signature" or not mac:
                require(group in ent.get("com.apple.security.application-groups", []), f"{label}: missing App Group")
            groups = ent.get("keychain-access-groups", [])
            matches = key in groups if kind == "signature" else any(fnmatch.fnmatchcase(key, g) for g in groups)
            require(matches, f"{label}: missing Keychain Group")
            if path != provider:
                require(container in ent.get(cloud, []), f"{label}: wrong CloudKit container")
                allowed = ent.get(services, [])
                require("CloudKit" in allowed or (kind == "profile" and "*" in allowed), f"{label}: missing CloudKit")
                require(ent.get(push) == "development", f"{label}: wrong push environment")
        if path != provider:
            require(signed.get("com.apple.developer.icloud-container-environment") == "Development",
                    "Expected the CloudKit development environment")
            require(info.get("ZeroVaultCloudContainer") == container, "Info.plist CloudKit mismatch")
        else:
            require(not any(signed.get(k) for k in (cloud, services, push)), "Provider has host-only permissions")
            require(info["NSExtension"]["NSExtensionPointIdentifier"] ==
                    "com.apple.authentication-services-credential-provider-ui", "Incorrect extension point")
    if mac and not standalone:
        signature(app / "Contents/Helpers/zv")
    print(f"Verified {app.name} for team {team}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("team")
    parser.add_argument("--bundle", default="agol586.zerovault.dev")
    args = parser.parse_args()
    if not re.fullmatch("[A-Z0-9]{10}", args.team):
        parser.error("Invalid Team ID")
    try:
        verify(args.app, args.team, args.bundle)
    except (OSError, KeyError, ValueError, plistlib.InvalidFileException, subprocess.CalledProcessError) as error:
        sys.exit(f"Signing check failed: {error}")
