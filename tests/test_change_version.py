"""CHANGE_VERSION.bat and Install.bat work without the app, so their script is checked on its own."""

import ctypes
import os
import shutil
import subprocess
import unittest
from pathlib import Path

import tests
from tests import fake_versions
from zeroleak import paths
from zeroleak.system import versions
from zeroleak.system.shell import system32

SCRIPT = Path(__file__).resolve().parent.parent / "tools" / "change_version.ps1"


@unittest.skipUnless(fake_versions.COMPILER.exists(), "needs the C# compiler of Windows")
class ChangeVersionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tests.FOLDER / "by_script"
        cls.folder.mkdir()
        names = {"switch": "Local\\unused", "works": "Local\\unused", "log": cls.folder / "log.txt"}
        cls.builds = {v: fake_versions.build(cls.folder, v, "good", **names) for v in ("1.0.0", "1.1.0", "1.2.0")}
        cls.builds["unmarked"] = fake_versions.build(cls.folder, "1.3.0", "unmarked", **names)

    def setUp(self):
        self.installed = tests.FOLDER / "installed"
        for folder in (paths.DATA_DIR, paths.VERSIONS_DIR, self.installed):
            tests.empty(folder)
        self.program = self.installed / "ZeroLeakVPN.exe"
        shutil.copy(SCRIPT, self.installed)
        self.mutex = f"Local\\zl_test_open_{os.getpid()}"

    def install(self, version):
        shutil.copy(self.builds[version], self.program)

    def put(self, *known):
        for version in known:
            (paths.VERSIONS_DIR / version).mkdir(parents=True)
            shutil.copy(self.builds[version], paths.VERSIONS_DIR / version / "ZeroLeakVPN.exe")

    def run_script(self, *arguments, answers=None):
        command = [
            system32(r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(self.installed / SCRIPT.name), "-Program", str(self.program), "-NoStart",
            "-Versions", str(paths.VERSIONS_DIR), "-Mutex", self.mutex, *map(str, arguments),
        ]  # fmt: skip
        done = subprocess.run(
            command, input=answers, capture_output=True, text=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW
        )
        return done.returncode, done.stdout + done.stderr

    def test_the_installer_keeps_the_version_from_before(self):
        self.install("1.0.0")
        code, text = self.run_script("-ReplacedBy", self.builds["1.1.0"])
        self.assertEqual((code, versions.kept(), versions.left_by_script()), (0, ["1.0.0"], ""), text)
        self.assertEqual(versions.version_of(self.program), "1.0.0")

    def test_a_program_that_cannot_be_watched_is_not_kept(self):
        self.install("unmarked")
        code, text = self.run_script("-ReplacedBy", self.builds["1.1.0"])
        self.assertEqual((code, versions.kept(), versions.left_by_script()), (0, [], ""), text)

    def test_an_older_version_installed_by_hand_stays(self):
        self.install("1.1.0")
        code, text = self.run_script("-ReplacedBy", self.builds["1.0.0"])
        self.assertEqual((code, versions.kept()), (0, ["1.1.0"]), text)
        self.assertEqual(versions.left_by_script(), "1.1.0")
        self.assertEqual(versions.left_by_script(), "")  # it counts once

    def test_back_from_a_version_that_does_not_start(self):
        self.install("1.2.0")
        self.put("1.0.0", "1.1.0")
        code, text = self.run_script(answers="x\n7\n\n")  # Enter takes the newest of the others
        self.assertEqual((code, versions.version_of(self.program)), (0, "1.1.0"), text)
        self.assertEqual((versions.kept(), versions.left_by_script()), (["1.2.0", "1.1.0", "1.0.0"], "1.2.0"))
        self.assertFalse(list(self.installed.glob("*.new")))

    def test_a_version_without_its_first_test_is_not_offered(self):
        self.install("1.0.0")
        self.put("1.1.0")
        (paths.VERSIONS_DIR / "1.1.0" / "untested").touch()
        code, text = self.run_script("-Choice", "1.1.0")
        self.assertEqual((code, versions.version_of(self.program)), (1, "1.0.0"), text)
        self.assertIn("No other version is on this computer.", text)

    def test_the_app_has_to_be_closed(self):
        self.install("1.1.0")
        self.put("1.0.0")
        handle = ctypes.windll.kernel32.CreateMutexW(None, False, self.mutex)
        try:
            code, text = self.run_script("-Choice", "1.0.0")
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
        self.assertEqual((code, versions.version_of(self.program)), (1, "1.1.0"), text)
        self.assertIn("still open", text)

    def test_without_another_version(self):
        self.install("1.0.0")
        code, text = self.run_script("-Choice", "1.1.0")
        self.assertEqual(code, 1)
        self.assertIn("No other version", text)


if __name__ == "__main__":
    unittest.main()
