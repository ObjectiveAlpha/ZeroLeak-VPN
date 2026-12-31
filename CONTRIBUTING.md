# Contributing

[README.md](README.md) shows how to run the app from source and how to build the exe. By sending a change you agree that it is published under the [GPL, version 3](LICENSE).

## Tests

```
python -m unittest discover -s tests -t .
```

These tests change nothing in Windows and do not touch your servers or settings. The test of the Kill Switch on real Windows is separate and needs a terminal with administrator rights:

```
python tools/test_killswitch.py
```

Its lock only applies to three copies of a small test program, so the computer stays online.

## Languages

The texts in the code are English, and the English text is also the key of each translation.

| File in `zeroleak/ui/web/js` | Content |
|---|---|
| `ru.js`, `fa.js` | the interface, the menu next to the clock and the message boxes |
| `learn-en.js`, `learn-ru.js`, `learn-fa.js` | the tutorial |
| `help.js`, `diagrams.js` | the help windows and the drawings, all languages together |

`tests/test_texts.py` fails when a translation is missing, is no longer used, or has other placeholders than the English text.

## Project structure

```
main.py                 start of the program
build_exe.py            builds the exe
CHANGELOG.md            changes of each version, also shown in the app
zeroleak/
  app.py                starting and closing the app
  texts.py              translations for the menu next to the clock and the message boxes
  system/               Windows: Kill Switch, DNS, clock and region, backup, sleep and shutdown, versions
  core/                 sing-box and Xray: download, reading links and files, configuration, running
  dns_servers.py        the list of the DNS changer
  network/              ping, speed, DNS questions, leak tests, subscriptions, packet capture
  services/             connection, DNS changer, Guardian, modes, servers, routes, usage, restore, updates
  ui/                   window, icon next to the clock, and the pages (ui/web)
tests/                  tests with a simulated Windows and server
tools/                  build and release, emergency restore, change of version, Kill Switch test
ZeroLeak_Data/          servers, settings, backups and logs (not in git)
ZeroLeak_Core/          sing-box.exe, wintun.dll and maybe xray.exe (not in git)
```

## Publish a new version

Installed apps get new versions from the Releases page. GitHub Actions builds and publishes them (`.github/workflows/release.yml`).

The app downloads without a password, so this only works with a public repository. Its name is written in `zeroleak/constants.py` as `UPDATE_REPOSITORY`. In a fork, change it to your own, or your users will be updated to the versions of this repository.

For each version:

1. Change the version number in `zeroleak/__init__.py`.
2. Describe the changes in `CHANGELOG.md`. The app shows this text under "What is new".
3. Commit, and push a tag with the same number:

```
git tag v1.0.1
git push origin main v1.0.1
```

Nothing is published if the tag and the version number differ, if the changelog has no entry for the version, or if a test fails.

## Checklist before a release

These points only show up on real Windows. Before you start, disconnect every other VPN and close it completely. If something goes wrong, write down the time and export the logs.

**Installation and versions**
- [ ] Run `Install.bat`. The app opens from the desktop icon and offers to install the core.
- [ ] After the next version is published, the app finds it and installs it the next time you open it. Servers and settings are still there.
- [ ] The earlier version is then listed in Settings, and "Go back" opens it. Return to the new one with `CHANGE_VERSION.bat`.

**Closing, sleep and shutdown**
- [ ] Press the X with the VPN off: the app closes completely, and the icon next to the clock disappears.
- [ ] Press the X with the VPN on: the app asks what to do. Try "Disconnect and close" with and without the tick "Keep the internet blocked until I start ZeroLeak again", then "Keep running next to the clock".
- [ ] Shut Windows down with "Prevent sleep" and "Prevent shutdown and restart as well" on: Windows shows the name ZeroLeak and waits.
- [ ] The same with "Prevent sleep" off, once with the VPN connected: Windows shuts down without delay, and clock and DNS are correct after the next start.
- [ ] The title bar has the color of the app in the light and the dark theme.

**Kill Switch**
- [ ] `python tools/test_killswitch.py` prints no line with `FAILED`.
- [ ] End `sing-box.exe` in Task Manager while connected. The internet stays blocked until the app has reconnected.
- [ ] Printers and shared folders of the home network work while connected. With "Strict Kill Switch" they do not.
- [ ] End the app itself in Task Manager while connected. The internet stays blocked, and the app offers to restore everything when you open it again.
- [ ] After disconnecting, clock, region, date format and DNS are as before.

**Servers**
- [ ] Test ping and speed with the VPN off, and again while connected. A working server must not be shown as broken.
- [ ] Connect to an XHTTP server. If Xray is not installed, the app offers to install it first.
- [ ] Add a WireGuard file and an OpenVPN file, and connect with each.
- [ ] Add an IKEv2 server under "Type it in", connect and disconnect. The connection "ZeroLeak IKEv2" must be gone from Windows afterwards.
- [ ] Choose "Copy all server links" and paste them into a text file.

**Guardian**
- [ ] Close the browsers, turn this mode on and connect. All six points turn green, and the risk is 0%.
- [ ] Set the DNS of the network card to 8.8.8.8 by hand, then change the Windows clock. Both come back within seconds.
- [ ] Open a website that wants your location. The browser must not ask.
- [ ] After disconnecting and reopening the browser, the message "Managed by your organization" is gone.

**The rest of the app**
- [ ] "Connect to the best server" picks a working server, and "Cancel" works at once during connecting.
- [ ] Add a website to the direct routes. The VPN address stays the same, and the website opens directly.
- [ ] Turn on ad blocking and open a website with many ads. The counter goes up.
- [ ] The menu of the icon next to the clock, the shortcut `Ctrl+Alt+V`, and "Start with Windows".
- [ ] Switch to Russian and to Persian and look at every page. Persian runs from right to left.
- [ ] `BUILD.bat` creates a zip and a folder. Try them on a computer that never had the app: the core is downloaded, and connecting works.
