#!/usr/bin/env python3
"""Isolated release orchestration checks. No Apple or GitHub writes."""
from copy import deepcopy
from pathlib import Path
import json
import plistlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import release_macos as release


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.state = dict(tag="v1.2", commit="mock", build="8")
        self.name = "ZeroVault-v1.2-macOS-arm64.zip"
        self.zip = self.work / self.name
        self.zip.write_bytes(b"mock signed zip")
        self.checksum = release.digest(self.zip)
        (self.work / "SHA256.txt").write_text(self.checksum)
        self.notes = self.work / "notes.md"
        self.notes.write_text("mock notes")
        self.old = dict(id=1, name=self.name, digest="sha256:old", state="uploaded")
        self.live = dict(id=7, tag_name="v1.2", body="old notes", draft=False, assets=[self.old.copy()],
                         html_url="mock")
        self.events = []
        self.fail_swap = False
        self.bad_upload = False
        self.tags = ""

    def test_drive_settings_only_copy_matching_release_values(self):
        client = "1234-mock.apps.googleusercontent.com"
        scheme = "com.googleusercontent.apps.1234-mock"
        host = dict(PRODUCT_BUNDLE_IDENTIFIER=release.BUNDLE, ZV_GOOGLE_DRIVE_CLIENT_ID=client,
                    ZV_GOOGLE_DRIVE_CALLBACK_SCHEME=scheme, ZV_GOOGLE_DRIVE_DEV_MAC_CLIENT_ID="mock-dev",
                    OTHER_SETTING="mock-private")
        def settings():
            with patch.object(release, "output", return_value=json.dumps([dict(target="ZeroVault", buildSettings=host)])):
                return release.drive_settings()

        drive = settings()
        self.assertEqual(drive, {"ZV_GOOGLE_DRIVE_MAC_CLIENT_ID": client, "ZV_GOOGLE_DRIVE_MAC_CALLBACK_SCHEME": scheme})
        contents = self.work / "Contents"
        contents.mkdir()
        info = dict(ZeroVaultGoogleDriveClientID=client, CFBundleURLTypes=[dict(CFBundleURLSchemes=[scheme])])
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        release.check_drive(self.work, drive)
        info.pop("CFBundleURLTypes")
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        with self.assertRaisesRegex(ValueError, "missing from archive"):
            release.check_drive(self.work, drive)
        host["ZV_GOOGLE_DRIVE_CALLBACK_SCHEME"] = "mock.invalid"
        with self.assertRaisesRegex(ValueError, "callback mismatch"):
            settings()
        host["ZV_GOOGLE_DRIVE_CLIENT_ID"] = ""
        self.assertEqual(settings(), {})
        host["PRODUCT_BUNDLE_IDENTIFIER"] += ".dev"
        with self.assertRaisesRegex(ValueError, "bundle identifier"):
            settings()

    def test_wrong_application_version(self):
        contents = self.work / "Contents"
        contents.mkdir()
        info = dict(CFBundleIdentifier=release.BUNDLE, CFBundleShortVersionString="1.2", CFBundleVersion="8")
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        release.check_version(self.work, self.state)
        for changed in (dict(tag="v1.3"), dict(build="9")):
            with self.assertRaisesRegex(ValueError, "Unexpected application"):
                release.check_version(self.work, dict(self.state, **changed))

    def test_no_upload_on_failed_preflight(self):
        self.zip.write_bytes(b"changed")
        with patch.object(release, "api") as api, self.assertRaisesRegex(ValueError, "ZIP changed"):
            release.publish(self.work, self.state, self.notes, False)
        api.assert_not_called()

    def test_remote_tag_must_match_peeled_commit(self):
        with patch.object(release, "output", return_value="tag refs/tags/v1.2\nmock refs/tags/v1.2^{}"):
            release.remote_check(self.state)
            with self.assertRaisesRegex(ValueError, "Remote tag"):
                release.remote_check(dict(self.state, commit="wrong"))

    def test_second_pass_and_submission_are_separate(self):
        source = self.work / "source"
        (source / "scripts").mkdir(parents=True)
        with patch.object(release, "run"), patch.object(release, "check_version"), \
                patch.object(release, "verify", side_effect=ValueError("wrong CDHash")), \
                patch.object(release, "xcode") as xcode:
            with self.assertRaisesRegex(ValueError, "CDHash"):
                release.sign(self.work, self.state, {})
        self.assertEqual([call.args[1] for call in xcode.call_args_list],
                         ["First", "signing-pass", "Release", "signed"])
        self.assertIn("--signed-cli", (source / "scripts/embed-zv.sh").read_text())
        for step in ("signing-pass", "signed"):
            options = plistlib.loads((self.work / (step + ".plist")).read_bytes())
            self.assertEqual(options["destination"], "export")
            self.assertEqual(options["method"], "developer-id")
            self.assertEqual(options["iCloudContainerEnvironment"], "Production")

    def test_receipt_timeout_never_resubmits(self):
        (self.work / "Release.xcarchive").mkdir()
        with patch.object(release, "xcode", side_effect=subprocess.CalledProcessError(1, "mock")) as xcode:
            with self.assertRaises(subprocess.CalledProcessError):
                release.finish(self.work, self.state, 0)
        xcode.assert_called_once()
        self.assertEqual(xcode.call_args.args[2], "-exportNotarizedApp")

    def api(self, path, *flags):
        if path == "releases":
            self.live.update(draft=True, assets=[], body=self.checksum)
            self.events.append("draft")
        elif path.startswith("releases/assets/"):
            item = next(a for a in self.live["assets"] if path == "releases/assets/" + str(a["id"]))
            if "DELETE" in flags:
                self.events.append("delete")
                self.live["assets"].remove(item)
            else:
                if self.fail_swap and item["id"] == 2:
                    raise ValueError("mock rename failure")
                item["name"] = flags[-1].split("=", 1)[1]
        elif "draft=false" in flags:
            self.events.append("public")
            self.live["draft"] = False
        elif "PATCH" in flags:
            self.live["body"] = (self.work / "published.md").read_text()
        return deepcopy(self.live)

    def gh(self, *args):
        self.assertEqual(args[:2], ("gh", "release"))
        self.events.append(args[2])
        if args[2] == "upload":
            path = Path(args[4])
            self.live["assets"].append(dict(name=path.name, state="uploaded", id=2,
                digest="sha256:" + release.digest(path), browser_download_url="mock"))
        else:
            self.assertEqual(args[2], "download")
            target = Path(args[-1]) / args[args.index("-p") + 1]
            target.write_bytes(b"invalid" if self.bad_upload else self.zip.read_bytes())

    def publish(self, replace):
        with patch.object(release, "verify_zip", return_value=self.checksum), \
                patch.object(release, "remote_check"), patch.object(release, "api", self.api), \
                patch.object(release, "output", return_value=self.tags), patch.object(release, "run", self.gh):
            release.publish(self.work, self.state, self.notes, replace)

    def test_existing_release_or_draft_blocks_upload(self):
        self.tags = "v1.3\nv1.2\nv1.1"
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.publish(False)
        self.assertEqual(self.events, [])

    def test_new_release_checked_before_publication(self):
        self.publish(False)
        self.assertEqual(self.events, ["draft", "upload", "download", "public", "download"])
        self.assertIn("适用于搭载 Apple 芯片的 Mac", (self.work / "published.md").read_text())

    def test_replace_keeps_download_name_and_deletes_old_last(self):
        self.publish(True)
        self.assertEqual(self.events[-2:], ["download", "delete"])
        self.assertEqual(release.asset(self.live, self.name)["id"], 2)

    def test_corrupt_upload_preserves_old_asset(self):
        self.bad_upload = True
        with self.assertRaisesRegex(ValueError, "Downloaded ZIP"):
            self.publish(True)
        self.assertEqual(release.asset(self.live, self.name), self.old)
        self.assertNotIn("delete", self.events)

    def test_rename_failure_restores_old_name(self):
        self.fail_swap = True
        with self.assertRaisesRegex(ValueError, "rename failure"):
            self.publish(True)
        self.assertEqual(release.asset(self.live, self.name), self.old)
        self.assertNotIn("delete", self.events)


if __name__ == "__main__":
    unittest.main()
