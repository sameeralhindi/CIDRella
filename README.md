# CIDRella

<p align="center"><img src="logo-readme.png" alt="CIDRella" width="360"></p>

*Every block finds its perfect fit.*

CIDRella is a small subnet planner (IPAM) for ISPs, campuses and data centres. It runs as one Windows exe, or as a plain Python script anywhere, and everyone on the network uses it from their browser.

- **Main → sub-main → smaller subnets.** Add a big block, divide it, divide again. Every subnet lands in the right place on its own.
- **Gateways** on sub-main subnets, shown on everything inside them.
- **Customers:** name, contact, phone, email, allocation date and status (active, inactive, reserved, admin use) on any subnet. Each customer gets a page with all of their subnets.
- **Network ID lookup:** type the first IP of a subnet (or any IP inside it, or part of a customer name) to see who has it.
- **Used / free view** with counts, filters and the space not divided out yet.
- A **planner** table to divide and join blocks visually, a **subnet calculator**, a **history** of every change and an optional **naming rule**.
- **Import** from Excel / CSV, or paste plain notes like `203.0.113.16 255.255.255.248`. **Export** to CSV.
- **Accounts:** sign-in, access requests an admin approves, and tick boxes for what each user may see or do.
- **HTTPS** out of the box through a small certificate authority made on the server PC.
- **Updates from the browser:** an admin uploads a new exe and CIDRella restarts itself with all data kept.
- **Backups** you download from the app, **restore**, or **start fresh** for a new team.
- Right-click menus everywhere, light and dark mode. IPv4 and IPv6.

**Download:** get `CIDRella.exe` from the [latest release](https://github.com/sameeralhindi/cidrella/releases/latest) and run it. No install needed.

## Screenshots

*All names and addresses below are made-up demo data.*

![Home page: every main block with how much of it is given out](docs/screenshots/home.png)

![Inside a /24: usage strip and the planner table for dividing, joining and giving pieces to customers](docs/screenshots/subnet-planner.png)

| Right-click anything | Pick a customer |
|---|---|
| ![Right-click menu with the Divide all into submenu](docs/screenshots/right-click-menu.png) | ![Customer picker filtering as you type](docs/screenshots/customer-picker.png) |
| **Subnet calculator** | **Dark mode** |
| ![Subnet calculator dividing a /24](docs/screenshots/calculator.png) | ![Home page in dark mode](docs/screenshots/home-dark.png) |

## Run it

**Windows exe:** put `CIDRella.exe` in a permanent folder (for example `C:\CIDRella`) and double-click it. It opens its own window and sits in the tray. Other people open `https://<that-pc>:8820`.

**From source** (Python 3.11+):

```
pip install cryptography        # for HTTPS; without it CIDRella runs on plain http
python server.py 8820
```

On first start no accounts exist: whoever sits at the server PC is admin. Go to **Users** and create your admin account; sign-in is on from then on. Set your organisation name or AS number in **Settings**.

Everything is stored in `cidrella.db` next to the exe or script. Back up that one file.

## Backups and starting fresh

Everything is kept in `cidrella.db` next to the program. An admin can do all of this from the app, under their name › **Settings**:

- **Download a backup**: one `.db` file with all subnets, customers, users, history and settings.
- **Restore this backup**: replaces everything with a backup file.
- **Start fresh**: wipes everything and begins from zero, keeping or removing the user accounts. Removing them goes back to first-time setup.

Before any restore or fresh start, CIDRella saves a full copy in the `backups` folder next to the program, so nothing is lost by mistake.
To hand CIDRella to another team, give them only the exe: it starts empty and they set it up themselves.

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

## Credits

Created by Sameer Alhindi.

## Terms

See [TERMS.txt](TERMS.txt) (also shown at `/terms` in the app).

## License

Copyright (C) 2026 Sameer Alhindi.

CIDRella is free software: you can redistribute it and/or modify it under the terms of the
[GNU General Public License](LICENSE) as published by the Free Software Foundation, either version 3
of the License, or (at your option) any later version. It is distributed in the hope that it will be
useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
A PARTICULAR PURPOSE. See the [LICENSE](LICENSE) file for details.

In short: anyone may use, change and share CIDRella, but whoever shares a changed version must share
its source under the same license.
