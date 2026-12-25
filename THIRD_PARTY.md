# Third-party software and data

ZeroLeak VPN is licensed under the [GPL, version 3](LICENSE). It uses the work of other people under their own licenses. It is not affiliated with any of these projects.

## Inside the program

The license texts are in `THIRD_PARTY_LICENSES.txt` in the download. The build collects them.

| Component | License |
|---|---|
| Python | PSF |
| pywebview | BSD-3-Clause |
| Microsoft WebView2 SDK | BSD-3-Clause |
| pythonnet, clr_loader, bottle, six, setuptools | MIT |
| pystray | LGPL-3.0 |
| Pillow | MIT-CMU |
| psutil, pycparser, proxy_tools | BSD-3-Clause |
| cffi | MIT-0 |
| typing_extensions | PSF-2.0 |
| packaging | Apache-2.0 or BSD-2-Clause |
| PyInstaller (start of the exe) | GPL-2.0-or-later with an exception for the built program |
| Vazirmatn, Lalezar | [OFL-1.1](zeroleak/ui/web/fonts/LICENSE.txt) |

## Downloaded by the app

These files are not part of the repository or the exe. The app gets them from their publishers.

| Component | License |
|---|---|
| [sing-box](https://github.com/SagerNet/sing-box) | GPL-3.0-or-later |
| [Xray](https://github.com/XTLS/Xray-core), only for XHTTP servers | MPL-2.0 |
| [Wintun](https://www.wintun.net) | see `LICENSE.txt` in its download |
| Ad list of [sing-geosite](https://github.com/SagerNet/sing-geosite) | see its repository |
| Malware and phishing lists of [Iran-sing-box-rules](https://github.com/Chocolate4U/Iran-sing-box-rules) | GPL-3.0 |

## Data

`zeroleak/iran_ranges.py` is made from the registry of [RIPE NCC](https://www.ripe.net) and from GeoLite2 data created by MaxMind, available from [maxmind.com](https://www.maxmind.com), as published by [sing-geoip](https://github.com/SagerNet/sing-geoip).
