# Changelog

The app shows these texts under "What is new". Write one line for each change.

## 1.1.0

- New DNS mode: choose "DNS" at the top of the menu to change only the DNS server of Windows, without a VPN. You can add your own servers, delete entries and find the fastest one.
- After every DNS change, ZeroLeak reads the settings from Windows again, looks up a website and shows which operator answers. If the new DNS does not work, your former one comes back.
- Your former DNS returns when you close ZeroLeak, connect the VPN or shut Windows down.
- When the Kill Switch blocks the internet, the home page has a "Reconnect" button.
- "Reconnect" and "Connect to the best server" let only ZeroLeak go online. All other programs stay blocked until the VPN is back.
- ZeroLeak also reconnects by itself while the internet is blocked. You can switch this off in Settings.

## 1.0.0

- All internet traffic of your computer goes through your own server. Paste links of VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC and SOCKS5 or a subscription address, and connect.
- You can also add WireGuard files and links, and OpenVPN files.
- IKEv2, OpenConnect (Cisco AnyConnect), SSH, Tailscale, NaiveProxy, AnyTLS, ShadowTLS, Hysteria 1, Snell, XHTTP and HTTP proxy servers work as well.
- Without a link, use "Type it in" to add a server by its address, user name and password.
- The Kill Switch blocks the internet whenever the tunnel is down. Printers and shared folders in your home network keep working, and the settings of the Windows firewall stay as they are.
- The region of Windows follows the country of the server, and your own settings come back after disconnecting.
- Guardian recognizes servers in your own country and does not connect to them.
- Leak tests and the privacy score count direct websites as well.
- You can test the ping and speed of servers while you are connected, too.
- The server list is stored encrypted on your computer. To take your servers to another computer, copy all links at once.
- "Prevent sleep" can also stop an unwanted shutdown or restart.
- ZeroLeak gets new versions from GitHub and installs them itself. If a version does not open, the one from before comes back by itself.
- The app speaks English, Russian and Persian and has a tutorial and help.
