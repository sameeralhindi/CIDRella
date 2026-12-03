# CIDRella

<p align="center"><img src="logo-readme.png" alt="CIDRella" width="360"></p>

<p align="center"><b>Free, open-source IP subnet manager (IPAM) for ISPs and network teams.</b><br>Divide your address blocks, give them to customers, and always know who has what.</p>

<p align="center">
<a href="../../releases/latest"><img src="https://img.shields.io/github/v/release/sameeralhindi/CIDRella?label=download" alt="Latest release"></a>
<a href="../../releases"><img src="https://img.shields.io/github/downloads/sameeralhindi/CIDRella/total" alt="Downloads"></a>
<a href="LICENSE"><img src="https://img.shields.io/github/license/sameeralhindi/CIDRella" alt="GPL-3.0 License"></a>
<a href="../../stargazers"><img src="https://img.shields.io/github/stars/sameeralhindi/CIDRella?style=social" alt="Stars"></a>
</p>

### Highlights
- **"Give me a free /29":** pick a size and CIDRella finds the best-fitting free space across all your blocks, carves it out and gives it to the customer in one step, so big blocks are never chopped up by accident.
- **Visual divide and join planner:** split any block in two with a click, join the pieces back, any depth. Every subnet you add lands in the right place in the tree on its own.
- **Ping map:** ping a whole block and see every address on one map, green where something answers. It shows which customer each live address belongs to and warns when an address answers inside space marked free (in use but never recorded).
- **Health check and running-out forecast:** one page lists messy data (customers without contact details, the same customer spelled two ways, expired reservations, names breaking your naming rule), and the home page warns when a block runs low and forecasts how many months the free IPv4 will last.
- **Customer records and print sheet:** one record per customer that every subnet follows, and a one-click sheet with their blocks, masks, gateways, usable ranges and VLANs, ready to send on activation.
- **Find anything by IP:** type any address and see which subnet it is in and who has it. A read-only API with tokens lets billing or monitoring tools ask the same.
- **One exe, nothing to install:** no database server, no Docker, no PHP. It runs its own HTTPS, updates itself when an admin uploads a new version, and backs itself up every day. Your data stays on your machine.
- **Built in the open:** every release is built and tested by GitHub Actions from this code.

### Also included
Gateways set once and shown on everything inside · site/POP, VLAN, service, contract and "hold until" on every subnet · records for single IPs (router, static IP) · dated notes per subnet · subnet calculator · filters for given-out and free space · full change history · naming rule · Excel/CSV import with a check before saving, and export · team accounts with sign-up approval and per-user permissions · backup, restore and start fresh from the app · IPv4 and IPv6 · right-click menus · dark mode.

Free and open source (GNU GPL v3). If CIDRella helps your team, a star helps others find it.

## Screenshots
*All names and addresses below are made-up demo data.*

![Home page: every main block with how much of it is given out](docs/screenshots/home.png)
![Inside a /24: usage strip and the planner for dividing, joining and giving pieces to customers](docs/screenshots/subnet-planner.png)

| Right-click anything | Pick a customer |
|---|---|
| ![Right-click menu with the Divide all into submenu](docs/screenshots/right-click-menu.png) | ![Customer picker filtering as you type](docs/screenshots/customer-picker.png) |
| **Subnet calculator** | **Dark mode** |
| ![Subnet calculator dividing a /24](docs/screenshots/calculator.png) | ![Home page in dark mode](docs/screenshots/home-dark.png) |

## Install (Windows, the easy way)
1. Download `CIDRella.exe` from the [latest release](../../releases/latest) and put it in a permanent folder, for example `C:\CIDRella`.
2. Double-click it. CIDRella opens in its own window and lives in the system tray (bottom right, next to the clock). Right-click the icon to open it again or quit.
3. On first start there are no accounts: click your name (top right) › **Users** and create your admin account. Sign-in is on from then on. Set your organisation name or AS number in **Settings**.

No Python needed. Everything (subnets, customers, users, history) is saved in `cidrella.db` next to the exe. Windows may show SmartScreen the first time (More info › Run anyway).

## Coworkers
Run one CIDRella on a PC that stays on, and have everyone open `https://<that-pc>:8820` in their browser. They need port 8820 open in that PC's Windows Firewall (allow it when Windows asks, or):
```
netsh advfirewall firewall add rule name="CIDRella" dir=in action=allow protocol=TCP localport=8820 profile=domain,private remoteip=localsubnet
```
Give each person an account in **Users** and tick what they may do: see customers, see history, edit.

## From source (any OS, needs Python 3.11+)
`pip install cryptography` (for HTTPS) then `python server.py 8820` and open https://localhost:8820. Rebuild the exe with `build.bat`.

## Security
- **Sign-in:** passwords are stored salted and hashed (PBKDF2). New passwords need 8+ characters. 5 wrong passwords from one computer lock it out for 15 minutes. Sessions last 7 days and end on sign-out or password change.
- **First run:** until the first admin account exists, anyone at the server PC is admin. Create your account straight away.
- **Web protection:** requests addressed to a foreign host name are refused (blocks DNS rebinding), changes only accept JSON (blocks cross-site forms), and standard security headers are set (no framing, strict content policy).
- **HTTPS (on by default):** on first start CIDRella makes its own small certificate authority for the server PC and issues the website certificate from it. Other computers show a "not private" warning until they trust it once.
- **Updates:** only an admin can install a new version, and the upload must be a real CIDRella exe.
- **Privacy:** nothing leaves your network. The data lives in one file next to the program, and the optional ping check only pings addresses you choose.

## Users and login
**Users** (admins only). An **admin** can do everything. For everyone else, tick what they may do: **see customers** (names, contacts, contracts), **see history**, **edit** (which includes seeing customers). Without "see customers" a user sees the subnets but every customer detail is hidden, in the pages, in search and in the history. People can also request an account from the sign-in page; an admin approves it.

## Update to a new version

Already running CIDRella? Updating keeps all subnets, customers, users and history.

1. Download `CIDRella.exe` from the [latest release](https://github.com/sameeralhindi/CIDRella/releases/latest).
2. Open CIDRella in the browser and sign in with an **admin** account.
3. Click your name (top right) › **Update CIDRella…**, pick the downloaded exe and click **Upload and restart**.
4. The page reloads by itself after a few seconds. The version number is in the footer.

You can also put the new exe in the same folder as the old one on the server PC and run it: it takes over from the older copy that is running.

## Backups and starting fresh

Everything is kept in `cidrella.db` next to the program. An admin can do all of this from the app, under their name › **Settings**:

- **Download a backup**: one `.db` file with all subnets, customers, users, history and settings.
- **Restore this backup**: replaces everything with a backup file.
- **Start fresh**: wipes everything and begins from zero, keeping or removing the user accounts. Removing them goes back to first-time setup.

**Automatic backups** are on by default: once a day CIDRella saves a copy in the backups folder (or the folder you choose) and keeps the newest 14 (you can change both). Under **Settings** you can also set the low-space warning percentage.

Before any restore or fresh start, CIDRella saves a full copy in the `backups` folder next to the program, so nothing is lost by mistake.
To hand CIDRella to another team, give them only the exe: it starts empty and they set it up themselves.

## API (read only)

An admin creates a token under **Settings › API tokens** (shown once, copy it then). A token can only read: any request that is not a GET is refused. It works for `/api/c/*` and `/api/export.csv`:

| Endpoint | Returns |
|---|---|
| `/api/c/subnets` | every subnet, plus free gaps and customers |
| `/api/c/subnets/<id>` | one subnet in detail |
| `/api/c/lookup?q=` | find by network ID, IP or customer name |
| `/api/c/customers` | the customer records |
| `/api/c/health` | the health check |
| `/api/export.csv` | everything as CSV |

```
curl -H "Authorization: Bearer <token>" https://<server>:8820/api/c/lookup?q=203.0.113.16
```

Use `-k` with curl if you rely on the self-made HTTPS certificate.

## Build the exe

```
build.bat
```

It installs PyInstaller, pystray, Pillow and cryptography, then writes `dist\CIDRella.exe`.

## Tests

```
python test_cidrella.py
```

The tests use a temporary database, never `cidrella.db`.

## Files

| File | What it is |
|---|---|
| `cidrella.py` | subnet logic: tree, divide, gateways, customers, lookup, import/export |
| `server.py` | web server: accounts, permissions, HTTPS, updates |
| `index.html` | the whole user interface |
| `launcher.py` | the Windows exe: tray icon, app window, newer-copy-takes-over |
| `test_cidrella.py` | checks |

Example addresses in the docs and tests use the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 (RFC 5737).

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

Release builds are made from this repository by GitHub Actions (`.github/workflows/build.yml`) and every signing request is approved by hand.

- Committers and reviewers: [Sameer Alhindi](https://github.com/sameeralhindi)
- Approvers: [Sameer Alhindi](https://github.com/sameeralhindi)

**Privacy:** this program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. (Everything stays in the `cidrella.db` file next to the program; the optional ping check only sends pings to addresses the user chooses.)

## Terms and credits

Created by Sameer Alhindi. **Contributors:** Mohammad Wahaj.

Terms of use: [TERMS.txt](TERMS.txt) (also shown at `/terms` in the app).

Copyright (C) 2026 Sameer Alhindi.

CIDRella is free software: you can redistribute it and/or modify it under the terms of the
[GNU General Public License](LICENSE) as published by the Free Software Foundation, either version 3
of the License, or (at your option) any later version. It is distributed in the hope that it will be
useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
A PARTICULAR PURPOSE. See the [LICENSE](LICENSE) file for details.

In short: anyone may use, change and share CIDRella, but whoever shares a changed version must share
its source under the same license.
