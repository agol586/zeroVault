#!/usr/bin/env python3
"""Exercise the release checks with disposable, ad-hoc signed mock binaries."""
from pathlib import Path
import plistlib
import subprocess
import tempfile
import unittest

from verify_signing import signed_entitlements, verify, verify_isolation


class SigningTests(unittest.TestCase):
    scope = dict(mac=True, team="MOCKTEAM00", app_id="MOCKTEAM00.mock", group="MOCKTEAM00.mock",
                 key="MOCKTEAM00.mock.autofill", container="iCloud.mock", production=True)
    shared = {
        "com.apple.developer.team-identifier": scope["team"],
        "com.apple.application-identifier": scope["app_id"],
        "com.apple.security.application-groups": [scope["group"]],
        "keychain-access-groups": [scope["app_id"], scope["key"]],
        "com.apple.developer.authentication-services.autofill-credential-provider": True,
        "com.apple.security.app-sandbox": True,
    }
    host_permissions = {
        "com.apple.security.network.client": True,
        "com.apple.security.network.server": True,
        "com.apple.security.files.user-selected.read-write": True,
    }
    host = {
        **shared, **host_permissions,
        "com.apple.developer.icloud-container-identifiers": [scope["container"]],
        "com.apple.developer.icloud-services": ["CloudKit"],
        "com.apple.developer.icloud-container-environment": "Production",
        "com.apple.developer.aps-environment": "production",
    }

    def test_scope(self):
        verify_isolation(self.shared, provider=True, **self.scope)
        for key, value in {
            "com.apple.security.get-task-allow": True,
            "com.apple.security.application-groups": [self.scope["group"], "extra"],
            "com.apple.security.app-sandbox": False,
            "keychain-access-groups": [self.scope["key"]],
            "com.apple.developer.authentication-services.autofill-credential-provider": False,
            "com.apple.developer.icloud-container-identifiers": ["iCloud.mock.dev"],
            "com.apple.developer.aps-environment": "development",
        }.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify_isolation({**self.host, key: value}, provider=False, **self.scope)
        for key in ("com.apple.developer.icloud-container-identifiers", "com.apple.developer.aps-environment"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "host-only"):
                verify_isolation({**self.shared, key: self.host[key]}, provider=True, **self.scope)

    def test_mac_permissions_are_scoped_to_the_host(self):
        for permission in self.host_permissions:
            missing = dict(self.host)
            del missing[permission]
            with self.subTest(missing=permission), self.assertRaises(ValueError):
                verify_isolation(missing, provider=False, **self.scope)
            with self.subTest(extra=permission), self.assertRaises(ValueError):
                verify_isolation({**self.shared, permission: True}, provider=True, **self.scope)

    def test_provider_metadata_requires_all_supported_credentials(self):
        with tempfile.TemporaryDirectory() as folder:
            for mac in (True, False):
                app = Path(folder) / ("Mac.app" if mac else "iOS.app")
                host = app / "Contents" if mac else app
                provider = host / "PlugIns/ZeroVaultCredentials.appex"
                contents = provider / "Contents" if mac else provider
                contents.mkdir(parents=True)
                binaries = []
                for root in (host, contents):
                    binary = root / "MacOS/mock" if mac else root / "mock"
                    binary.parent.mkdir(exist_ok=True)
                    binaries.append(binary)
                if mac:
                    helper = host / "Helpers/zv"
                    helper.parent.mkdir()
                    binaries.append(helper)
                for binary in binaries:
                    binary.write_bytes(b"mock")
                    binary.chmod(0o755)
                capabilities = dict(ProvidesPasswords=True, ProvidesPasskeys=True, ProvidesOneTimeCodes=True)
                extension = dict(NSExtensionPointIdentifier="com.apple.authentication-services-credential-provider-ui",
                                 NSExtensionPrincipalClass="ZeroVaultCredentials.CredentialProviderController",
                                 NSExtensionAttributes=dict(ASCredentialProviderExtensionCapabilities=capabilities))
                info = dict(CFBundleIdentifier="mock.credentials", CFBundleShortVersionString="0.4",
                            CFBundleVersion="4", CFBundleExecutable="mock",
                            ZeroVaultAppGroup=self.scope["group"] if mac else "group.mock",
                            ZeroVaultKeychainGroup=self.scope["key"])

                (host / "Info.plist").write_bytes(plistlib.dumps(dict(
                    info, CFBundleIdentifier="mock", ZeroVaultCloudContainer="iCloud.mock")))
                info["NSExtension"] = extension

                def check():
                    (contents / "Info.plist").write_bytes(plistlib.dumps(info))
                    verify(app, self.scope["team"], "mock", metadata_only=True)

                check()
                verify(provider, self.scope["team"], "mock", metadata_only=True)
                for binary in binaries:
                    binary.chmod(0o644)
                    with self.subTest(binary=binary), self.assertRaisesRegex(ValueError, "executable"):
                        check()
                    binary.chmod(0o755)
                if mac:
                    helper.unlink()
                    helper.symlink_to(host / "MacOS/mock")
                    with self.assertRaisesRegex(ValueError, "executable"):
                        check()
                    helper.unlink()
                    helper.write_bytes(b"mock")
                    helper.chmod(0o755)
                extra = provider.with_name("Unexpected.appex")
                extra.mkdir()
                with self.subTest(mac=mac), self.assertRaisesRegex(ValueError, "extension"):
                    check()
                extra.rmdir()
                for field in ("CFBundleVersion", "CFBundleShortVersionString", "CFBundleExecutable"):
                    original = info[field]
                    info[field] = "99"
                    with self.subTest(mac=mac, invalid=field), self.assertRaisesRegex(ValueError, field):
                        check()
                    info[field] = original
                for name in list(capabilities):
                    del capabilities[name]
                    with self.subTest(mac=mac, missing=name), self.assertRaises(ValueError):
                        check()
                    capabilities[name] = True
                extension["NSExtensionPrincipalClass"] = "Mock.WrongController"
                with self.subTest(mac=mac), self.assertRaises(ValueError):
                    check()

    def test_each_slice_has_its_own_entitlements(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            entitlements = root / "mock.plist"
            binary = root / "universal"
            for arch in ("arm64", "x86_64"):
                policy = dict(self.host)
                if arch == "x86_64":
                    policy["com.apple.developer.icloud-container-environment"] = "Development"
                entitlements.write_bytes(plistlib.dumps(policy))
                subprocess.run(["/usr/bin/clang", "-arch", arch, "-x", "c", "-", "-o", root / arch],
                               input=b"int main(void) { return 0; }", check=True)
                subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--entitlements",
                                entitlements, root / arch], check=True)
            subprocess.run(["/usr/bin/lipo", "-create", root / "arm64", root / "x86_64",
                            "-output", binary], check=True)
            slices = dict(signed_entitlements(binary, binary))
            self.assertEqual(set(slices), {"arm64", "x86_64"})
            verify_isolation(slices["arm64"], provider=False, **self.scope)
            with self.assertRaisesRegex(ValueError, "CloudKit Production"):
                verify_isolation(slices["x86_64"], provider=False, **self.scope)


if __name__ == "__main__":
    unittest.main()
