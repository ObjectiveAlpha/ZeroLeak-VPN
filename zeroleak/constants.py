"""Application-wide identifiers."""

from __future__ import annotations

from . import __version__

APP_NAME = "ZeroLeak VPN"
APP_VERSION = __version__
APP_DIR_NAME = "ZeroLeakVPN"
APP_MUTEX = "Global\\ZeroLeakVPN_SingleInstance"
SWITCH_MUTEX = APP_MUTEX + "_Switch"  # held while another process exchanges the program

# "owner/name" on GitHub. New versions are published there, see .github/workflows/release.yml.
UPDATE_REPOSITORY = "ObjectiveAlpha/ZeroLeak-VPN"

# Virtual network adapter
TUN_NAME = "ZeroLeakNext"
TUN_IPV4 = "172.19.64.1"
TUN_DNS = "172.19.64.2"
TUN_IPV4_CIDR = "172.19.64.1/30"
TUN_IPV6_CIDR = "fdfe:dcba:9877::1/126"
TUN_IPV4_NET = "172.19.64.0/30"
TUN_IPV6_NET = "fdfe:dcba:9877::/126"
DEFAULT_TUN_MTU = 1400

FIREWALL_GROUP = "ZeroLeakNext"

# Traces of another copy of ZeroLeak, used only to detect conflicts and leftovers
OTHER_TUN_NAME = "ZeroLeakTUN"
IKEV2_NAMES = "ZeroLeak IKEv2", "ZeroLeak IKEv2 test"  # connections of Windows and their adapters
OTHER_TUN_DNS = "172.19.0.2"
OTHER_RULE_PREFIX = "ZeroLeakVPN_"
OTHER_NRPT_COMMENT = "ZeroLeakVPN_NRPT"

# DNS servers that only exist while a tunnel is up; they must never end up in a backup
TUNNEL_DNS_SERVERS = frozenset({TUN_DNS, OTHER_TUN_DNS})

CORE_EXE_NAME = "sing-box.exe"
XRAY_EXE_NAME = "xray.exe"
WINTUN_DLL_NAME = "wintun.dll"
CRONET_DLL_NAME = "libcronet.dll"
CLASH_API_PORT = 19190
XRAY_PORT = 19290
SPEED_PROBE_PORT = 29200

# The two cores. Their settings change from version to version, so only these tested versions are
# downloaded. Packages by processor: (file name, SHA-256)
SINGBOX_VERSION = "1.14.4"
SINGBOX_RELEASES_PAGE = f"https://github.com/SagerNet/sing-box/releases/tag/v{SINGBOX_VERSION}"
SINGBOX_PACKAGES = {
    "amd64": (f"sing-box-{SINGBOX_VERSION}-windows-amd64.zip", "99185d75d314a07dbba4a130c8ad986cbeb629a07927975636b341ca61f991df"),
    "arm64": (f"sing-box-{SINGBOX_VERSION}-windows-arm64.zip", "8cd0a4d0cd8cd480be5731ac31f17038969a42d12add9feb6e031fd43d85bbae"),
}
WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"

XRAY_VERSION = "26.11.9"  # the second core, for XHTTP servers
XRAY_RELEASES_PAGE = f"https://github.com/XTLS/Xray-core/releases/tag/v{XRAY_VERSION}"
XRAY_PACKAGES = {
    "amd64": ("Xray-windows-64.zip", "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d"),
    "arm64": ("Xray-windows-arm64-v8a.zip", "9fdd48ff890e54ffdc37f92df9037c940fe4d4f914755b70cc644b97e9678a83"),
}
WEBVIEW2_URL = "https://developer.microsoft.com/microsoft-edge/webview2/"

# Pages the UI is allowed to open in the default browser
ALLOWED_EXTERNAL_URLS = frozenset({SINGBOX_RELEASES_PAGE, XRAY_RELEASES_PAGE, WEBVIEW2_URL})
