"""CIDRella desktop launcher (built into CIDRella.exe by build.bat): starts the server, opens the app window, sits in the tray.
Same startup rules as Blitzkrieg: if this version is already running it just opens the window; an older copy started
from this folder is asked to quit and this one takes over, so updating = drop the new exe in the folder and run it.

Copyright (C) 2026 Sameer Alhindi
This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License
as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
It is distributed WITHOUT ANY WARRANTY; see the LICENSE file for details.  SPDX-License-Identifier: GPL-3.0-or-later
"""
import json, os, ssl, subprocess, sys, threading, time, urllib.error, urllib.request, webbrowser
import server

BACKGROUND = "--background" in sys.argv[1:]
PORT = next((int(a) for a in sys.argv[1:] if a.isdigit()), 8820)
_ctx = ssl.create_default_context()
_ctx.check_hostname = False              # this PC's own self-made certificate
_ctx.verify_mode = ssl.CERT_NONE
_scheme = "https"


def url():
    return f"{_scheme}://localhost:{PORT}"


def open_window():
    """Own app window via Edge/Chrome app mode (no tabs, no address bar); plain browser as last resort."""
    for exe in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe"),
                r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"):
        if os.path.exists(exe):
            subprocess.Popen([exe, f"--app={url()}", "--window-size=1400,860",
                              f"--user-data-dir={os.path.join(os.environ.get('LOCALAPPDATA', server.HERE), 'CIDRella', 'window')}"],
                             creationflags=0x00000008)
            return
    webbrowser.open(url())


def running():
    """(app, version) of whatever answers on the port, or None if the port is free."""
    global _scheme
    for scheme in ("https", "http"):
        try:
            j = json.loads(urllib.request.urlopen(f"{scheme}://localhost:{PORT}/api/version", timeout=1, context=_ctx).read())
            _scheme = scheme
            return j.get("app"), j.get("version")
        except urllib.error.HTTPError:
            _scheme = scheme
            return None, "?"
        except Exception:
            continue
    return None


def fail(msg):
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, msg, "CIDRella", 0x10)
    except Exception:
        print(msg)
    os._exit(1)


def remove_leftovers():
    """The exe replaced by the last update stays locked until its old process has exited: keep trying for 2 minutes."""
    for _ in range(24):
        left = [p for p in (sys.executable + ".old", sys.executable + ".new") if os.path.exists(p)]
        for p in left:
            try:
                os.remove(p)
            except OSError:
                pass
        if not left:
            return
        time.sleep(5)


def trust_ca():
    """Ask Windows, once per CA, to trust this PC's CIDRella certificate so the window opens without a warning."""
    if os.name != "nt" or not server.TLS or BACKGROUND:
        return
    der = server.ca_der()
    if not der:
        return
    try:
        if any(c == der for c, enc, trust in ssl.enum_certificates("ROOT")):
            return
    except Exception:
        return
    import hashlib
    thumb = hashlib.sha1(der).hexdigest()
    if server.setting("ca_asked") == thumb:
        return
    with server.db() as c:
        c.execute("INSERT OR REPLACE INTO settings VALUES('ca_asked',?)", (thumb,))
    try:
        subprocess.run(["certutil", "-user", "-addstore", "Root", server.CA_CERT], capture_output=True, timeout=300, creationflags=0x08000000)
    except Exception:
        pass


def main():
    p = sys.executable.lower()
    if getattr(sys, "frozen", False) and "\\temp\\" in p and ".zip" in p:
        fail("CIDRella is running from inside the zip file.\n\nRight-click the zip, Extract All, pick a permanent folder "
             "(for example C:\\CIDRella) and run it from there. Otherwise your subnets are lost when Windows cleans its Temp folder.")
    if BACKGROUND:                                # restarted by an uploaded update: the old copy exits by itself in a second
        for _ in range(50):
            if running() is None:
                break
            time.sleep(0.2)
    threading.Thread(target=remove_leftovers, daemon=True).start()
    old = running()
    if old and old[0] not in (None, "CIDRella"):
        fail(f"Port {PORT} is used by {old[0]}. Run CIDRella.exe {PORT + 1} instead.")
    if old and old[1] == server.VERSION:          # same build already running: just show it
        open_window()
        return
    if old:                                       # older CIDRella running: ask it to quit, then take over
        try:
            key = server.quit_key() if os.path.exists(server.QUIT_KEY_FILE) else ""
            urllib.request.urlopen(urllib.request.Request(f"{_scheme}://localhost:{PORT}/api/quit", data=json.dumps({"key": key}).encode(),
                                                          headers={"Content-Type": "application/json"}), timeout=3, context=_ctx)
        except Exception:
            pass
        for _ in range(25):
            time.sleep(0.2)
            if running() is None:
                break
    server.init()
    threading.Thread(target=server.serve, args=(PORT,), daemon=True).start()
    for _ in range(30):                           # never sit in the tray while serving nothing
        time.sleep(0.5)
        r = running()
        if r and r[1] == server.VERSION:
            break
    else:
        fail(f"CIDRella could not start: port {PORT} is in use by another program. Close it (or run CIDRella.exe {PORT + 1}) and try again.")
    trust_ca()
    if not BACKGROUND:
        open_window()
    try:
        import pystray
        from PIL import Image
        pystray.Icon("CIDRella", Image.open(os.path.join(server.ASSETS, "logo-64.png")), "CIDRella subnet planner",
                     menu=pystray.Menu(pystray.MenuItem("Open CIDRella", lambda: open_window(), default=True),
                                       pystray.MenuItem("Quit", lambda: os._exit(0)))).run()
    except Exception:
        while True:          # no tray available: keep serving until the process is killed
            time.sleep(3600)


if __name__ == "__main__":
    main()
