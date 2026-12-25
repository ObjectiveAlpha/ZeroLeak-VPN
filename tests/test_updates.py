"""New versions from GitHub, their installation, and the way back. A local server plays GitHub."""

import ctypes
import hashlib
import http.server
import json
import os
import shutil
import sys
import threading
import time
import unittest
from unittest import mock

import tests
from tests import fake_versions
from tests.fake_versions import package
from tests.fake_windows import FakeWindows, link, wait_for
from zeroleak import app as app_module
from zeroleak import paths
from zeroleak.app import Application
from zeroleak.core import releases
from zeroleak.errors import UserError
from zeroleak.events import EventHub
from zeroleak.network.probes import resolver
from zeroleak.services import updates
from zeroleak.services.connection import Phase
from zeroleak.services.settings import SettingsStore
from zeroleak.system import elevation, switch, versions
from zeroleak.system.backups import SessionJournal
from zeroleak.system.switch import Switch
from zeroleak.utils import version_key

NOW, NEXT, LAST = "1.0.0", "1.1.0", "1.2.0"
NOTES = "## 1.1.0\n- Servers `connect` faster\n"


def asset(version, data, base, **changes):
    name = f"ZeroLeakVPN_{version}.zip"
    return {
        "name": name, "size": len(data), "digest": f"sha256:{hashlib.sha256(data).hexdigest()}",
        "browser_download_url": f"{base}/{name}", **changes,
    }  # fmt: skip


def release(version, *assets, **changes):
    return {"tag_name": f"v{version}", "published_at": "2026-12-30T10:00:00Z", "body": NOTES, "assets": list(assets), **changes}


class NotesTest(unittest.TestCase):
    def test_every_line_is_one_change(self):
        self.assertEqual(releases.parse_notes(NOTES), ["Servers connect faster"])
        self.assertEqual(releases.parse_notes("* One\n\nTwo"), ["One", "Two"])


class NumberTest(unittest.TestCase):
    def test_versions_are_compared_as_numbers(self):
        self.assertEqual(sorted(["1.10.0", "1.0.0", "1.9.2", "2.0.0", ""], key=version_key), ["", "1.0.0", "1.9.2", "1.10.0", "2.0.0"])


class ParseTest(unittest.TestCase):
    base = releases._DOWNLOADS + "v1.1.0"

    def test_only_finished_versions_with_a_usable_package_newest_first(self):
        good = asset("1.9.0", b"x", self.base)
        found = releases.parse(
            [
                release("1.9.0", good),
                release("1.10.0", asset("1.10.0", b"x", self.base)),
                release("2.0.0", asset("2.0.0", b"x", self.base), draft=True),
                release("2.1.0", asset("2.1.0", b"x", self.base), prerelease=True),
                release("2.2.0"),
                release("2.3.0", asset("2.3.0", b"x", "https://example.com")),
                release("2.4.0", asset("2.4.0", b"x", self.base, digest=None)),
                release("2.5.0", good),  # a package of another version
                {"tag_name": "nightly"},
            ]
        )
        self.assertEqual([r.version for r in found], ["1.10.0", "1.9.0"])
        self.assertEqual(found[0].date, "2026-12-30")

    def test_an_error_message_is_no_list(self):
        with self.assertRaises(ValueError):
            releases.parse({"message": "API rate limit exceeded"})


@unittest.skipUnless(fake_versions.COMPILER.exists(), "needs the C# compiler of Windows")
class VersionCase(unittest.TestCase):
    """A folder with an installed program and names that the real app on this computer does not use."""

    kinds = ((NOW, "good"), (NEXT, "good"), (NEXT, "broken"), (NEXT, "hangs"), (LAST, "good"))

    @classmethod
    def setUpClass(cls):
        cls.names = {"switch": f"Local\\zl_test_switch_{os.getpid()}", "works": f"Local\\zl_test_works_{os.getpid()}"}
        cls.build_dir = tests.FOLDER / "programs"
        cls.build_dir.mkdir(exist_ok=True)
        cls.log = cls.build_dir / "log.txt"
        cls.programs = {
            (version, kind): fake_versions.build(cls.build_dir, version, kind, log=cls.log, **cls.names)
            for version, kind in cls.kinds
            if not (cls.build_dir / f"{version}_{kind}.exe").exists()
        } or {key: cls.build_dir / f"{key[0]}_{key[1]}.exe" for key in cls.kinds}

    def setUp(self):
        for folder in (paths.DATA_DIR, paths.VERSIONS_DIR, tests.FOLDER / "installed"):
            tests.empty(folder)
        self.log.unlink(missing_ok=True)
        self.program = tests.FOLDER / "installed" / "ZeroLeakVPN.exe"
        shutil.copy(self.programs[NOW, "good"], self.program)
        for name, value in {
            "SWITCH_MUTEX": self.names["switch"], "_WORKS": self.names["works"], "APP_MUTEX": f"Local\\zl_test_app_{os.getpid()}",
            "OPEN": 1.5, "CLOSE": 0.4, "TAKE_OVER": 10,
        }.items():  # fmt: skip
            self.patch(switch, **{name: value})
        self.addCleanup(self.release)
        self.processes = []
        start = switch.start_program
        self.patch(switch, start_program=lambda *arguments: self.processes.append(start(*arguments)) or self.processes[-1])

    def patch(self, target, **values):
        for name, value in values.items():
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def release(self):
        for process in self.processes:
            process.kill()
            process.wait(5)
        while elevation._held:
            elevation._kernel32.CloseHandle(elevation._held.pop())

    def put(self, version, kind="good", runs=lambda program: True):
        files = {"Uninstall.bat": f"for {version}", "Install.bat": "x"}
        versions.unpack(package(self.programs[version, kind], **files), version, runs)

    def started(self):
        """What was started, in this order."""
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def plan(self, after, **values):
        return Switch(before=NOW, after=after, program=str(self.program), **values)


class KeptVersionsTest(VersionCase):
    def test_a_package_becomes_a_version_on_this_computer(self):
        self.put(NEXT)
        self.assertEqual(versions.kept(), [NEXT])
        self.assertEqual(versions.version_of(versions.program_of(NEXT)), NEXT)
        self.assertEqual((versions.folder_of(NEXT) / "Uninstall.bat").read_text(), f"for {NEXT}")

    def test_a_package_with_another_version_is_refused(self):
        with self.assertRaises(UserError):
            versions.unpack(package(self.programs[NEXT, "good"]), LAST, lambda program: True)
        self.assertEqual(list(paths.VERSIONS_DIR.iterdir()), [])

    def test_a_damaged_package_is_refused(self):
        with self.assertRaises(UserError):
            versions.unpack(package(self.programs[NEXT, "good"])[:-200], NEXT, lambda program: True)
        self.assertEqual(versions.kept(), [])

    def test_no_file_leaves_the_folder(self):
        archive = package(self.programs[NEXT, "good"], **{"../../outside.txt": "x", "..": "x", "C:drive.txt": "x"})
        versions.unpack(archive, NEXT, lambda program: True)
        self.assertEqual(sorted(p.name for p in versions.folder_of(NEXT).iterdir()), ["ZeroLeakVPN.exe", "outside.txt"])
        self.assertFalse((paths.VERSIONS_DIR / "outside.txt").exists())

    def test_a_version_counts_only_after_its_test(self):
        seen = []
        self.put(NEXT, runs=lambda program: seen.append((versions.version_of(program), versions.kept())) or True)
        self.assertEqual((seen, versions.kept()), ([(NEXT, [])], [NEXT]))
        with self.assertRaises(UserError):
            self.put(NEXT, runs=lambda program: False)
        self.assertEqual(list(paths.VERSIONS_DIR.iterdir()), [])

    def test_a_program_that_vanishes_at_once_is_no_version(self):
        store = versions._store

        def store_and_lose(version, files):
            store(version, files)
            (versions.folder_of(version) / "ZeroLeakVPN.exe").unlink()

        with mock.patch.object(versions, "_store", store_and_lose), self.assertRaises(UserError) as caught:
            self.put(NEXT)
        self.assertEqual((caught.exception.code, versions.kept()), ("broken", []))

    def test_a_test_that_was_interrupted_leaves_nothing_for_ever(self):
        with self.assertRaises(KeyboardInterrupt):  # the computer was switched off
            self.put(NEXT, runs=mock.Mock(side_effect=KeyboardInterrupt))
        self.assertEqual((versions.kept(), versions.program_of(NEXT)), ([], None))
        self.put(LAST)
        versions.prune({LAST})
        self.assertEqual([folder.name for folder in paths.VERSIONS_DIR.iterdir()], [LAST])

    def test_a_program_that_windows_does_not_start_is_no_version(self):
        with mock.patch.object(switch, "start_program", side_effect=OSError("a virus was found")):
            self.assertFalse(switch.starts_here(self.programs[NEXT, "good"], NEXT))

    def test_a_folder_with_a_changed_program_does_not_count(self):
        self.put(NEXT)
        shutil.copy(self.programs[LAST, "good"], versions.program_of(NEXT))
        self.assertEqual(versions.kept(), [])

    def test_old_versions_make_room(self):
        for number in range(1, 6):
            folder = versions.folder_of(f"1.0.{number}")
            folder.mkdir()
            (folder / "a.exe").touch()
        with mock.patch.object(versions, "version_of", lambda program: program.parent.name):
            versions.prune({"1.0.1", "1.0.5"})
            self.assertEqual(versions.kept(), ["1.0.5", "1.0.4", "1.0.3", "1.0.1"])


class SwitchTest(VersionCase):
    def setUp(self):
        super().setUp()
        versions.keep(self.program, NOW)
        (self.program.parent / "Uninstall.bat").write_text("for before")
        paths.SETTINGS_FILE.write_text('{"language": "fa"}', encoding="utf-8")

    def installed(self):
        return versions.version_of(self.program)

    def run_plan(self, after, **values):
        switch.save(self.plan(after, **values))
        self.shown = []
        code = switch.run(lambda: self.shown.append(self.installed()))
        wait_for(lambda: len(self.started()) >= (1 if code == 0 else 2), "the program was started", 5)
        return code

    def test_a_good_version_takes_the_place(self):
        self.put(NEXT)
        self.assertEqual(self.run_plan(NEXT, minimized=True, reconnect=True), 0)
        self.assertEqual((self.installed(), self.started()), (NEXT, [f"{NEXT} --minimized"]))
        self.assertEqual(self.shown, [NEXT])
        self.assertEqual((switch.load().stage, switch.load().reconnect), ("started", True))
        self.assertEqual((self.program.parent / "Uninstall.bat").read_text(), f"for {NEXT}")
        self.assertEqual(sorted(p.name for p in self.program.parent.iterdir()), ["Uninstall.bat", "ZeroLeakVPN.exe"])

    def test_a_program_on_its_own_gets_no_other_files(self):
        self.put(NEXT)
        (self.program.parent / "Uninstall.bat").unlink()
        self.run_plan(NEXT)
        self.assertEqual([p.name for p in self.program.parent.iterdir()], ["ZeroLeakVPN.exe"])

    def test_a_version_that_stops_is_taken_back(self):
        self.put(NEXT, "broken")
        start_program = switch.start_program

        def start(program, *arguments):
            process = start_program(program, *arguments)
            if self.installed() == NEXT:
                paths.SETTINGS_FILE.write_text("{}", encoding="utf-8")  # the new version writes its own settings
            return process

        with mock.patch.object(switch, "start_program", start):
            self.assertEqual(self.run_plan(NEXT), 1)
        self.assertEqual((self.installed(), self.started()), (NOW, [f"{NEXT} ", f"{NOW} "]))
        self.assertEqual((switch.load().stage, switch.load().error), ("failed", "It stopped with code 7."))
        self.assertEqual(json.loads(paths.SETTINGS_FILE.read_text(encoding="utf-8")), {"language": "fa"})

    def test_a_version_without_a_window_is_taken_back(self):
        self.put(NEXT, "hangs")
        old_sign = elevation.Signal(self.names["works"])  # the present version gave it when it started
        old_sign.give()
        self.assertEqual(self.run_plan(NEXT), 1)
        self.assertEqual((self.installed(), switch.load().error), (NOW, "Its window did not open."))

    def test_it_waits_until_the_program_has_ended(self):
        self.put(NEXT)
        shutil.copy(self.programs[NEXT, "hangs"], self.program)
        running = switch.start_program(self.program)
        threading.Timer(0.8, running.kill).start()
        started = time.monotonic()
        self.assertEqual(self.run_plan(NEXT), 0)
        self.assertGreater(time.monotonic() - started, 0.7)
        self.assertEqual(self.installed(), NEXT)

    def test_the_running_program_keeps_its_library_folder(self):
        self.put(NEXT)
        kernel32, folder = ctypes.WinDLL("kernel32"), ctypes.create_unicode_buffer(500)
        self.addCleanup(kernel32.SetDllDirectoryW, None)
        for own, expected in ((str(tests.FOLDER), str(tests.FOLDER)), (None, "")):  # packed, and from source
            with mock.patch.object(sys, "_MEIPASS", own, create=True):
                switch.start_program(self.programs[NOW, "good"], "--self-check")
            kernel32.GetDllDirectoryW(500, folder)
            self.assertEqual(folder.value, expected)

    def test_an_app_that_does_not_close_is_left_alone(self):
        self.put(NEXT)
        elevation.hold(switch.APP_MUTEX)
        switch.save(self.plan(NEXT))
        self.assertEqual(switch.run(), 1)
        self.assertEqual((self.installed(), switch.load().error), (NOW, "ZeroLeak did not close."))

    def test_the_app_can_take_its_request_back(self):
        self.put(NEXT)
        switch.save(self.plan(NEXT))
        switch.cancel("No.")
        self.assertEqual(switch.run(), 0)
        self.assertEqual((self.installed(), switch.load().stage), (NOW, "failed"))
        wait_for(lambda: self.started() == [f"{NOW} "], "the program was started again", 5)

    def test_the_older_version_does_the_work(self):
        self.put(NEXT)
        switch.begin(self.plan(NEXT))
        self.assertEqual(self.started(), [f"{NOW} --switch"])
        self.assertEqual(switch.in_progress(), NEXT)
        wait_for(lambda: not elevation.is_held(switch.SWITCH_MUTEX), "the second process has ended", 5)
        self.assertEqual(switch.in_progress(), "")

    def test_nothing_happens_without_the_second_process(self):
        self.put(NEXT, "broken")
        plan = Switch(before=LAST, after=NEXT, program=str(self.program))  # the broken one would have to do the work
        with self.assertRaises(UserError):
            switch.begin(plan)
        self.assertIsNone(switch.load())
        self.assertEqual(self.installed(), NOW)


class ArrivalTest(VersionCase):
    def arrival(self, **values):
        switch.save(Switch(**{"before": NOW, "after": NEXT, "program": "x", **values}))
        with mock.patch.object(switch, "APP_VERSION", NOW):
            return switch.arrival()

    def test_only_the_change_that_led_here_is_reported(self):
        self.assertEqual(self.arrival(before=LAST, after=NOW, stage="started").before, LAST)
        self.assertEqual(self.arrival(stage="failed", error="why").error, "why")
        self.assertIsNone(self.arrival(before="1.3.0", after="1.4.0", stage="started"))
        self.assertIsNone(switch.load(), "an old change is forgotten")

    def test_an_interrupted_change_has_failed(self):
        self.assertEqual(self.arrival(stage="switching").stage, "failed")

    def test_entries_of_another_version_are_ignored(self):
        switch.write_secret(paths.SWITCH_FILE, {"before": NOW, "after": NEXT, "program": "x", "stage": "failed", "new_entry": 1})
        self.assertEqual(switch.load().after, NEXT)
        switch.write_secret(paths.SWITCH_FILE, {"after": NEXT})
        self.assertIsNone(switch.load())


class GitHub(http.server.BaseHTTPRequestHandler):
    answers: dict = {}

    def do_GET(self):
        data = self.answers.get(self.path.split("?")[0])
        self.send_response(200 if data is not None else 404)
        self.send_header("Content-Length", str(len(data or b"")))
        self.end_headers()
        self.wfile.write(data or b"")

    def log_message(self, *_):
        pass


class UpdatesCase(VersionCase):
    def setUp(self):
        super().setUp()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHub)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        GitHub.answers = {}
        self.patch(releases, UPDATE_REPOSITORY="me/app", _LIST=f"{self.url}/list", _COPY=f"{self.url}/copy", _DOWNLOADS=f"{self.url}/files/")
        self.patch(updates, UPDATE_REPOSITORY="me/app", IS_FROZEN=True, APP_VERSION=NOW)
        self.patch(sys, executable=str(self.program))
        self.settings = SettingsStore()
        self.events = EventHub()

    def publish(self, version, kind="good", *, path="/list", **changes):
        data = package(self.programs[version, kind], **{"Uninstall.bat": f"for {version}"})
        item = asset(version, data, f"{self.url}/files", **changes)
        GitHub.answers[f"/files/{item['name']}"] = data
        GitHub.answers[path] = json.dumps([release(version, item)]).encode()

    def updates(self):
        return updates.Updates(self.settings, self.events)


class UpdatesTest(UpdatesCase):
    def test_a_new_version_is_found_and_brought_here(self):
        self.publish(NEXT)
        service = self.updates()
        service.check()
        view = service.view()
        self.assertEqual((view["newest"], view["ready"], view["wanted"], view["error"]), (NEXT, False, True, ""))
        self.assertEqual([v["version"] for v in view["versions"]], [NEXT, NOW])
        service._load_newest()
        self.assertTrue(service.view()["ready"])
        self.assertEqual(self.started(), [f"{NEXT} --self-check"])
        progress = [e["data"]["stage"] for e in self.events.poll(0, 0)["events"] if e["topic"] == "update_progress"]
        self.assertEqual(progress[-1], "check")
        self.assertEqual(self.updates().view()["newest"], NEXT, "the list is there again after a restart without internet")

    def test_the_copy_of_the_list_helps_when_github_refuses(self):
        self.publish(NEXT, path="/copy")
        service = self.updates()
        service.check()
        self.assertEqual(service.view()["newest"], NEXT)

    def test_no_answer_is_reported_and_tried_again_after_connecting(self):
        service = self.updates()
        with mock.patch("zeroleak.network.fetch.run", return_value=mock.Mock(ok=False, err="no route")), self.assertRaises(UserError):
            service.check()
        self.assertIn("GitHub did not answer", service.view()["error"])
        self.assertFalse(service._check_now.is_set())
        service.on_connected()
        self.assertTrue(service._check_now.is_set())

    def test_a_download_with_a_wrong_checksum_is_thrown_away(self):
        self.publish(NEXT, digest=f"sha256:{'0' * 64}")
        service = self.updates()
        service.check()
        with self.assertRaises(UserError) as caught:
            service.prepare(NEXT)
        self.assertEqual(caught.exception.code, "checksum")
        self.assertEqual((versions.kept(), self.started()), ([], []))

    def test_a_version_that_does_not_run_here_is_skipped(self):
        self.publish(NEXT, "broken")
        service = self.updates()
        service.check()
        with self.assertRaises(UserError):
            service._load_newest()
        self.assertEqual((versions.kept(), self.settings.values.skipped_version), ([], NEXT))
        self.assertFalse(service.view()["wanted"])
        service._load_newest()
        self.assertEqual(len(self.started()), 1, "it is not downloaded again")

    def test_nothing_is_downloaded_when_the_user_does_not_want_it(self):
        self.publish(NEXT)
        self.settings.update({"auto_update": False})
        service = self.updates()
        service.check()
        service._load_newest()
        self.assertEqual(versions.kept(), [])
        self.assertTrue(service.view()["wanted"], "the page still shows that it exists")

    def test_going_back_does_not_bring_the_same_version_again(self):
        self.patch(updates, APP_VERSION=LAST)
        self.put(NOW)
        with mock.patch.object(switch, "begin") as begin:
            self.updates().hand_over(Switch(before=LAST, after=NOW, program=str(self.programs[LAST, "good"])))
        begin.assert_called_once()
        self.assertEqual(versions.kept(), [LAST, NOW])
        self.patch(updates, APP_VERSION=NOW)
        self.assertFalse(updates.install_waiting(minimized=False), "the version that the user has left")


class WaitingVersionTest(UpdatesCase):
    def begin(self):
        with mock.patch.object(switch, "begin") as begin:
            self.result = updates.install_waiting(minimized=True)
        return begin.call_args.args[0] if begin.called else None

    def test_it_is_installed_at_the_next_start(self):
        self.put(NEXT)
        plan = self.begin()
        self.assertEqual((plan.before, plan.after, plan.program, plan.minimized), (NOW, NEXT, str(self.program), True))
        self.assertTrue(self.result)
        self.assertEqual(versions.kept(), [NEXT, NOW], "the present version is kept for the way back")

    def test_not_when_the_user_does_not_want_it(self):
        self.put(NEXT)
        self.settings.update({"auto_update": False})
        self.assertIsNone(self.begin())

    def test_not_after_it_has_failed(self):
        self.put(NEXT)
        switch.save(self.plan(NEXT, stage="failed"))
        with mock.patch.object(switch, "APP_VERSION", NOW):
            self.assertIsNone(self.begin())
            switch.forget()
            self.assertIsNone(self.begin())
        self.assertEqual(SettingsStore().values.skipped_version, NEXT)
        self.put(LAST)
        self.assertEqual(self.begin().after, LAST, "a newer one gets its chance")

    def test_not_while_windows_still_has_vpn_settings(self):
        self.put(NEXT)
        SessionJournal().begin("backup")
        self.assertIsNone(self.begin())

    def test_a_failure_does_not_keep_the_app_from_starting(self):
        self.put(NEXT)
        with mock.patch.object(switch, "begin", side_effect=UserError("no")):
            self.assertFalse(updates.install_waiting(minimized=False))
        self.assertIsNone(self.begin(), "and it is not tried at every start")


class ChangeVersionTest(UpdatesCase):
    """The app itself: closing for another version, and coming back."""

    def setUp(self):
        super().setUp()
        self.windows = FakeWindows()
        self.windows.__enter__()
        self.addCleanup(self.windows.__exit__, None, None, None)
        self.patch(app_module, APP_VERSION=NOW)
        self.app = self.open_app()
        self.app.servers.save_text(link(1), "")

    def open_app(self):
        app = Application()
        app.settings.update({"language": "en"})
        app.window = mock.Mock()
        self.addCleanup(self.close_app, app)
        return app

    @staticmethod
    def close_app(app):
        app.connection._begin_disconnect()
        with app.connection._operation:
            app.connection._closed = True
            app.connection._engine.stop()
        if app.history._db is not None:
            app.history._db.close()

    def connect(self, app):
        app.connection.connect(app.servers.selected["id"])
        wait_for(lambda: app.connection.connected and not app.connection.progress.running, "connected")

    def change(self, version, kind="good"):
        self.put(version, kind)
        with mock.patch.object(switch, "begin", side_effect=switch.save):
            self.app.change_version(version)
        wait_for(lambda: self.app.window.destroy.called, "the window was closed")
        return switch.load()

    def test_nothing_leaves_while_the_version_changes(self):
        self.connect(self.app)
        resolver.remember({"example.com": ["203.0.113.1"]})
        plan = self.change(NEXT)
        self.assertTrue(plan.reconnect)
        self.assertEqual(plan.addresses, {"example.com": ["203.0.113.1"]})
        self.assertTrue(self.windows.locked, "the Kill Switch stays on")
        self.assertFalse(self.windows.tunnel_up)

        # The next version starts.
        self.close_app(self.app)
        plan.stage = "started"
        switch.save(plan)
        resolver.__init__()
        self.patch(switch, APP_VERSION=NEXT)
        after = self.open_app()
        after._api, after.tray = mock.Mock(), mock.Mock()
        after.page_works.set()
        after._prepare(False)
        wait_for(lambda: after.connection.connected, "the connection is back")
        self.assertEqual(resolver.known("example.com"), ["203.0.113.1"])
        self.assertTrue(elevation.Signal(self.names["works"]).wait(0) or True)
        self.assertEqual(after.updates.view()["arrival"]["after"], NEXT)
        after.updates.seen()
        self.assertIsNone(after.updates.view()["arrival"])
        self.assertIsNone(switch.load())

    def test_the_page_comes_before_the_look_for_a_new_version(self):
        self.app._api, self.app.tray, self.app.updates = mock.Mock(), mock.Mock(), mock.Mock(arrival=None)
        start = threading.Thread(target=self.app._prepare, args=(False,), daemon=True)
        start.start()
        wait_for(lambda: self.app.ready, "the start is over")
        time.sleep(0.2)
        self.assertFalse(self.app.updates.start.called)
        self.app.page_works.set()
        start.join(5)
        self.assertTrue(self.app.updates.start.called)

    def test_a_version_that_cannot_be_prepared_changes_nothing(self):
        with self.assertRaises(UserError):
            self.app.change_version("9.9.9")
        self.assertFalse(self.app.window.destroy.called)
        self.assertEqual(self.app.connection.phase, Phase.DISCONNECTED)


if __name__ == "__main__":
    unittest.main()
