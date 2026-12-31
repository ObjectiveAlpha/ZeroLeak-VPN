# ZeroLeak VPN

A VPN app for 64-bit Windows 10 and 11. You add your own servers, and the app sends the internet traffic of the whole computer through them.

It reads links for VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC and SOCKS5, subscription addresses, and WireGuard and OpenVPN files. You can also add servers for IKEv2, OpenConnect (Cisco AnyConnect), SSH, Tailscale, NaiveProxy, AnyTLS, ShadowTLS, Hysteria 1, Snell and HTTP proxies. The [sing-box](https://github.com/SagerNet/sing-box) core makes the connections. Only XHTTP servers need a second core, [Xray](https://github.com/XTLS/Xray-core).

The app has a second mode that changes only the DNS server of Windows, without a VPN.

The app starts in English. Russian and Persian can be chosen in the first window or in Settings.

![The home page while the VPN is connected](docs/home.png)

## Install

1. Download `ZeroLeakVPN_<version>.zip` from the [Releases page](https://github.com/ObjectiveAlpha/ZeroLeak-VPN/releases/latest) and extract it completely (Extract All).
2. Run `Install.bat`. To use the app without installing it, open `ZeroLeakVPN.exe`.
3. In the window about the VPN core, press "Download and install". The app gets the core from GitHub and the network driver from wintun.net, so it needs internet access.
4. Add the link or file of your server.

If you cannot reach GitHub, press "Open core folder" in the same window. Copy `sing-box.exe` and `wintun.dll` there from a computer on which the app works, and open the app again.

The app downloads and installs later versions itself.

While another VPN with a sing-box core is running, the app does not connect and does not change the Windows settings.

## Change only the DNS

Choose "DNS" at the top of the menu. The list has public DNS servers such as Google, Cloudflare, Quad9 and AdGuard. You can delete entries and add your own, and "Find the fastest" sorts them by answer time.

Before a change the app asks the new server for an address and saves your present DNS. After it, the app reads the settings from Windows again, looks up a website and shows which operator answers. If Windows did not take the new DNS or finds no websites with it, your former DNS comes back.

Your former DNS also returns when you press "Restore my former DNS", connect the VPN or close the app. A DNS server does not encrypt your traffic or hide your address.

![The DNS mode with sample data](docs/dns.png)

## Go back to an earlier version

- In Settings, under "Updates and versions", press "Go back" next to the version you want.
- If the window does not open, right-click the icon next to the clock and go back from its menu.
- If the app does not start at all, run `CHANGE_VERSION.bat` in the app folder.

Your servers and settings stay. The version you left is not installed automatically again, but the one after it is.

## If the internet stays blocked

1. Press "Reconnect" on the home page. Until the VPN is back, only ZeroLeak can go online. The app also tries this by itself. You can switch that off in Settings.
2. To go online without the VPN, press "Restore my internet". If that does not help, press "Find the problem" on the Repair page.
3. If the app does not open, run `EMERGENCY_RESTORE.bat`. It removes the Kill Switch and resets DNS.
4. You can do the same from a command line with `ZeroLeakVPN.exe --restore`, or `python main.py --restore` when you run the source.

## Send a report

"Export logs" on the Logs page saves a zip file to your desktop. Links, passwords and keys are removed from it. Addresses of servers and websites may still be in there.

If the app does not open, send the folder `C:\ProgramData\ZeroLeakVPN\logs`. When you run the source, it is `ZeroLeak_Data\logs`. These files contain no links or passwords either.

## Privacy

ZeroLeak has no accounts and collects no data about you. Your servers are stored encrypted on your computer.

The app itself connects to these places:

| Place | Why |
|---|---|
| Your servers, and the address of your subscription | to connect, test and refresh |
| `github.com` | new versions, sing-box, Xray and the block lists |
| `wintun.net` | the network driver |
| `1.1.1.1` (Cloudflare) | DNS, through the VPN |
| `1.1.1.1`, `8.8.8.8`, `9.9.9.9`, and the DNS servers of your network | the address of your VPN server while the Kill Switch blocks the internet |
| The DNS servers in the list | when you choose one or press "Find the fastest" |
| `ip-api.com`, `ipwho.is`, `ipify.org` | your present address and its country |
| `cp.cloudflare.com`, `www.gstatic.com` | whether the connection works, its ping, and the correct time |
| `speed.cloudflare.com`, `cachefly.net`, `speedtest.tele2.net` | the small download of the speed test |
| `bash.ws`, `ip-api.com`, STUN servers of Google and Cloudflare | leak tests. `ip-api.com` also shows which operator answers after a DNS change |
| `1.1.1.1`, `8.8.8.8`, `9.9.9.9` | "Find the problem", to see whether you are online |

"What opens?" also visits the websites in its list. The search for servers on the map sends their addresses to `ip-api.com`, and the app asks you first.

## Run from source

1. Install 64-bit Python, 3.10 to 3.13, and tick "Add python.exe to PATH".
2. Run `RUN.bat`. The first time it installs the libraries, so it needs internet access.

Servers and settings are kept in `ZeroLeak_Data`, and the core in `ZeroLeak_Core`. If the core is missing, the app offers to download it. Automatic updates are only for the exe. Update the source with `git pull`.

To see the interface without running the app, open `zeroleak/ui/web/index.html` in a browser. It shows sample data and connects to nothing.

## Build the exe

Run `BUILD.bat`. It creates a zip and a folder in `release`. Your servers and settings are never included.

| Command | Result |
|---|---|
| `BUILD.bat --name MyVPN --icon my.ico` | your own name and icon |
| `BUILD.bat --dest D:\release` | your own output folder |

The core is not part of the build. The app offers to download it at the first start, and does the same for Xray when you connect to an XHTTP server.

## Contribute

Bug reports and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains the tests, the translations and the structure of the project. Please leave server links and real addresses out of issues. For security problems, see [SECURITY.md](SECURITY.md).

## License

Copyright (C) 2026 Objective Alpha

ZeroLeak VPN is free software under the [GNU General Public License, version 3](LICENSE). You may use, change and share it. If you share a changed version, its source code has to be available under the same license. There is no warranty.

[THIRD_PARTY.md](THIRD_PARTY.md) lists the software and data of other people.
