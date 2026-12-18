#!/usr/bin/env python3
"""Check a ZeroVault app and its embedded credential provider on macOS."""
import argparse
import datetime
import fnmatch
import os
import plistlib
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple


def require(condition, message):
    if not condition:
        raise ValueError(message)


def plist(path):
    with path.open("rb") as stream:
        return plistlib.load(stream)


def signed_entitlements(path, executable):
    # Security.framework also reads modern DER-only signatures.
    source = """
import Foundation
import Security
let url = URL(fileURLWithPath: CommandLine.arguments[1]) as CFURL
let attributes = [kSecCodeAttributeArchitecture as String: CommandLine.arguments[2]] as CFDictionary
var code: SecStaticCode?
var info: CFDictionary?
guard SecStaticCodeCreateWithPathAndAttributes(url, [], attributes, &code) == errSecSuccess,
      let code,
      SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
      let dict = info as? [String: Any],
      let entitlements = dict[kSecCodeInfoEntitlementsDict as String] else { exit(1) }
FileHandle.standardOutput.write(try PropertyListSerialization.data(fromPropertyList: entitlements, format: .xml, options: 0))
"""
    architectures = subprocess.check_output(["/usr/bin/lipo", "-archs", executable], text=True).split()
    require(architectures, f"{path.name}: missing executable architecture")
    for arch in architectures:
        data = subprocess.check_output(["xcrun", "swift", "-e", source, str(path.resolve()), arch])
        yield arch, plistlib.loads(data)


def verify_slices(path, executable, check, **scope):
    for arch, signed in signed_entitlements(path, executable):
        try:
            check(signed, **scope)
        except ValueError as error:
            raise ValueError(f"{path.name} {arch} signature: {error}") from error


def verify_provider(info):
    extension = info.get("NSExtension", {})
    require(extension.get("NSExtensionPointIdentifier") == "com.apple.authentication-services-credential-provider-ui",
            "Incorrect extension point")
    require(extension.get("NSExtensionPrincipalClass") == "ZeroVaultCredentials.CredentialProviderController",
            "Incorrect AutoFill controller")
    capabilities = extension.get("NSExtensionAttributes", {}).get("ASCredentialProviderExtensionCapabilities", {})
    for name in ("ProvidesPasswords", "ProvidesPasskeys", "ProvidesOneTimeCodes"):
        require(capabilities.get(name) is True, f"AutoFill capability missing or disabled: {name}")


def verify_runtime(signed, *, mac, provider, production):
    if production:
        require(not signed.get("com.apple.security.get-task-allow") and not signed.get("get-task-allow"),
                "Debugging enabled in production")
    if mac:
        require(signed.get("com.apple.security.app-sandbox") is True, "Missing App Sandbox")
    if provider:
        forbidden = ("com.apple.developer.icloud-container-environment", "com.apple.developer.icloud-container-identifiers",
                     "com.apple.developer.icloud-services", "com.apple.developer.aps-environment", "aps-environment")
        require(not any(signed.get(k) for k in forbidden), "Provider has host-only permissions")
    for permission in ("network.client", "network.server", "files.user-selected.read-write"):
        enabled = signed.get("com.apple.security." + permission, False)
        if provider:
            require(enabled is False, f"Provider has host-only permission: {permission}")
        elif mac:
            require(enabled is True, f"Missing host sandbox permission: {permission}")


def verify_isolation(signed, *, mac, provider, team, app_id, group, key, container, production):
    # Profiles may allow wildcards. The installed binary must use only its own environment.
    require(signed.get("com.apple.developer.team-identifier") == team, "Wrong signing team entitlement")
    require(signed.get("com.apple.security.application-groups") == [group], "Unexpected App Group")
    require(signed.get("keychain-access-groups") == [app_id, key], "Unexpected default or shared Keychain Group")
    identifier = "com.apple.application-identifier" if mac else "application-identifier"
    require(signed.get(identifier) == app_id, "Application ID mismatch")
    require(signed.get("com.apple.developer.authentication-services.autofill-credential-provider") is True,
            "Missing AutoFill")
    verify_runtime(signed, mac=mac, provider=provider, production=production)
    if not provider:
        require(signed.get("com.apple.developer.icloud-container-identifiers") == [container],
                "Unexpected CloudKit container")
        require(signed.get("com.apple.developer.icloud-services") == ["CloudKit"], "Unexpected iCloud services")
        environment = "Production" if production else "Development"
        require(signed.get("com.apple.developer.icloud-container-environment") == environment,
                f"Expected the CloudKit {environment} environment")
        push = "com.apple.developer.aps-environment" if mac else "aps-environment"
        require(signed.get(push) == environment.lower(), "Wrong push environment")


def require_executable(app, binary, label):
    require(binary.is_file() and os.access(binary, os.X_OK)
            and binary.resolve() == app.resolve() / binary.relative_to(app),
            f"{label} {binary}: expected an executable file inside the bundle without symlinks")


class Component(NamedTuple):
    path: Path
    info: dict
    executable: Path
    is_provider: bool


def components(app, contents):
    standalone = app.suffix == ".appex"
    provider = app if standalone else app / contents / "PlugIns/ZeroVaultCredentials.appex"
    if not standalone:
        require(set(provider.parent.glob("*.appex")) == {provider}, "Unexpected or missing app extension")
        if contents.name == "Contents":
            require_executable(app, app / contents / "Helpers/zv", "Bundled CLI")
    versions = {}
    for path in ([provider] if standalone else [app, provider]):
        root = path / contents
        info = plist(root / "Info.plist")
        for field in ("CFBundleShortVersionString", "CFBundleVersion"):
            value = info.get(field)
            require(isinstance(value, str) and value.strip(), f"{path.name}: missing {field}")
            require(versions.setdefault(field, value) == value, f"{path.name}: {field} differs from host")
        name = info.get("CFBundleExecutable")
        require(isinstance(name, str) and name and Path(name).name == name, f"{path.name}: invalid CFBundleExecutable")
        binary = root / ("MacOS" if contents.name == "Contents" else "") / name
        require_executable(app, binary, "CFBundleExecutable")
        if path == provider:
            verify_provider(info)
        yield Component(path, info, binary, path == provider)


def verify(app, team, bundle, *, metadata_only=False, production=False):
    mac = (app / "Contents").is_dir()
    contents = Path("Contents") if mac else Path(".")
    standalone = app.suffix == ".appex"
    profile = "embedded.provisionprofile" if mac else "embedded.mobileprovision"
    group = (team + "." if mac else "group.") + bundle
    container = "iCloud." + bundle

    def signature(path):
        subprocess.run(["codesign", "--verify", "--strict", "--all-architectures",
                        f'-R=anchor apple generic and certificate leaf[subject.OU] = "{team}"',
                        str(path)], check=True)

    for path, info, executable, is_provider in components(app, contents):
        identifier = bundle + ".credentials" if is_provider else bundle
        require(info["CFBundleIdentifier"] == identifier, f"{path.name}: unexpected bundle ID")
        key = team + "." + bundle + ".autofill"
        require(info.get("ZeroVaultAppGroup") == group and info.get("ZeroVaultKeychainGroup") == key,
                f"{path.name}: Info.plist group settings do not match")
        if not is_provider:
            require(info.get("ZeroVaultCloudContainer") == container, "Info.plist CloudKit mismatch")
        if metadata_only:
            continue
        signature(path)
        embedded = path / contents / profile
        require(embedded.is_file(), f"{path.name}: missing provisioning profile")
        provisioning = plistlib.loads(subprocess.check_output(["security", "cms", "-D", "-i", str(embedded)]))
        require(team in provisioning["TeamIdentifier"], f"{path.name}: wrong team")
        require(provisioning["ExpirationDate"] > datetime.datetime.utcnow(), f"{path.name}: expired profile")
        prefix = provisioning["ApplicationIdentifierPrefix"][0] + "."
        require(prefix == team + ".", f"{path.name}: unexpected application identifier prefix")
        verify_slices(path, executable, verify_isolation, mac=mac, provider=is_provider, team=team,
                      app_id=prefix + identifier, group=group, key=key, container=container, production=production)
        granted = provisioning["Entitlements"]
        app_id = "com.apple.application-identifier" if mac else "application-identifier"
        autofill = "com.apple.developer.authentication-services.autofill-credential-provider"
        cloud = "com.apple.developer.icloud-container-identifiers"
        services = "com.apple.developer.icloud-services"
        push = "com.apple.developer.aps-environment" if mac else "aps-environment"
        require(granted.get(app_id) == prefix + identifier, f"{path.name} profile: application ID mismatch")
        require(granted.get(autofill) is True, f"{path.name} profile: missing AutoFill")
        if not is_provider:
            require(granted.get(push) == ("production" if production else "development"),
                    f"{path.name} profile: wrong push environment")
        if not mac:
            require(group in granted.get("com.apple.security.application-groups", []), f"{path.name} profile: missing App Group")
        groups = granted.get("keychain-access-groups", [])
        for required in (prefix + identifier, key):
            require(any(fnmatch.fnmatchcase(required, g) for g in groups),
                    f"{path.name} profile: missing Keychain Group {required}")
        if not is_provider:
            require(container in granted.get(cloud, []), f"{path.name} profile: wrong CloudKit container")
            allowed = granted.get(services, [])
            require("CloudKit" in allowed or "*" in allowed, f"{path.name} profile: missing CloudKit")
    if metadata_only:
        print(f"Verified {app.name} metadata only ({bundle})")
        return
    if mac and not standalone:
        signature(app / "Contents/Helpers/zv")
    print(f"Verified {app.name} for team {team}")


def verify_local_archive(app):
    # No selected team or production profile required for a local Release archive.
    for component in components(app, Path("Contents")):
        subprocess.run(["/usr/bin/codesign", "--verify", "--all-architectures", "--strict", component.path], check=True)
        verify_slices(component.path, component.executable, verify_runtime,
                      mac=True, provider=component.is_provider, production=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("team", nargs="?")
    parser.add_argument("--bundle")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--local", action="store_true", help="Check a signed local macOS archive without a distribution team")
    mode.add_argument("--production", action="store_true", help="Require production entitlements and profiles")
    mode.add_argument("--metadata-only", action="store_true", help="Check bundle metadata and executables without verifying signatures")
    args = parser.parse_args()
    if args.local and (args.team or args.bundle):
        parser.error("--local does not check a team or bundle ID")
    if not args.local and not re.fullmatch("[A-Z0-9]{10}", args.team or ""):
        parser.error("Invalid Team ID")
    try:
        if args.local:
            verify_local_archive(args.app)
            sys.exit(0)
        bundle = args.bundle or ("agol586.zerovault" if args.production else "agol586.zerovault.dev")
        verify(args.app, args.team, bundle, metadata_only=args.metadata_only, production=args.production)
    except (OSError, KeyError, ValueError, plistlib.InvalidFileException, subprocess.CalledProcessError) as error:
        sys.exit(f"App check failed: {error}")
