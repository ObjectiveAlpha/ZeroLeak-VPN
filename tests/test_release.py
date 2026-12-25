"""What the build and the release workflow need, without building anything."""

import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import build_exe
import tests  # noqa: F401  (redirects all data paths)
from tools import release, third_party
from zeroleak import __version__
from zeroleak.core import releases


class ReleaseTest(unittest.TestCase):
    def test_the_changelog_describes_this_version(self):
        self.assertGreater(len(releases.parse_notes(release.notes())), 0)

    def test_a_version_without_a_description_is_not_published(self):
        with mock.patch.object(release, "__version__", "99.0.0"), self.assertRaises(SystemExit):
            release.notes()

    def test_the_tag_has_to_fit(self):
        with mock.patch.object(release, "UPDATE_REPOSITORY", "owner/name"), mock.patch.dict("os.environ", GITHUB_REPOSITORY="Owner/Name"):
            release.check(f"v{__version__}")
            for tag in ("v0.9.0", __version__):
                with self.assertRaises(SystemExit):
                    release.check(tag)
            with mock.patch.dict("os.environ", GITHUB_REPOSITORY="somebody/else"), self.assertRaises(SystemExit):
                release.check(f"v{__version__}")

    def package(self):
        """Returns (file name of the package, its files)."""
        with tempfile.TemporaryDirectory() as folder:
            program = Path(folder) / "built.exe"
            program.write_bytes(b"MZ")
            _, archive = build_exe.package(program, "ZeroLeakVPN", Path(folder))
            with zipfile.ZipFile(archive) as package:
                return archive.name, {name.split("/")[-1]: package.read(name) for name in package.namelist()}

    def test_a_package_has_everything_and_a_name_that_the_app_knows(self):
        archive, files = self.package()
        self.assertEqual(releases._PACKAGE.fullmatch(archive).groups(), (__version__,))
        self.assertEqual(
            set(files),
            {
                "ZeroLeakVPN.exe", "Install.bat", "Uninstall.bat", "READ_ME.txt", "LICENSE.txt", "THIRD_PARTY_LICENSES.txt", "EMERGENCY_RESTORE.bat",
                "emergency_restore.ps1", "CHANGE_VERSION.bat", "change_version.ps1",
            },
        )  # fmt: skip
        for name, data in files.items():
            if name.endswith((".bat", ".ps1")):
                self.assertEqual(data.count(b"\n"), data.count(b"\r\n"), name)
                self.assertNotRegex(data.decode("ascii"), r"@[A-Z_]{2,}@", name)

    def test_the_licenses_of_everything_inside_are_included(self):
        files = self.package()[1]
        self.assertIn(b"GNU GENERAL PUBLIC LICENSE", files["LICENSE.txt"])
        text = files["THIRD_PARTY_LICENSES.txt"].decode("utf-8")
        for name in (*third_party.PACKAGES, "Microsoft WebView2 SDK", "proxy_tools", "Python"):
            with self.subTest(name):
                self.assertRegex(text, rf"={{70,}}\r\n{re.escape(name)}")

    def test_updates_are_only_promised_when_the_app_knows_their_place(self):
        for repository in ("", "owner/name"):
            with self.subTest(repository), mock.patch.object(build_exe, "UPDATE_REPOSITORY", repository):
                text = self.package()[1]["READ_ME.txt"].decode("utf-8-sig")
                self.assertNotRegex(text, r"@[A-Z_]{2,}@")
                self.assertEqual("downloads later versions" in text, bool(repository))


if __name__ == "__main__":
    unittest.main()
