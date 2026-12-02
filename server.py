"""CIDRella - subnet planner (every block finds its perfect fit).
Run: python server.py [port]   then open https://<this-pc>:8820 from any machine on the LAN.
Accounts, HTTPS and the newer-copy-takes-over startup work the same way as in Blitzkrieg.

Copyright (C) 2026 Sameer Alhindi
This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License
as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
It is distributed WITHOUT ANY WARRANTY; see the LICENSE file for details.  SPDX-License-Identifier: GPL-3.0-or-later
"""
import glob, ipaddress, json, os, re, secrets, socket, sqlite3, ssl, sys, threading, time, hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
import cidrella

VERSION = "2026.12.02.02"     # bump on every release; a newer exe replaces an older running copy
APP = "CIDRella"
FROZEN = getattr(sys, "frozen", False)
HERE = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(os.path.abspath(__file__))   # database lives here
ASSETS = getattr(sys, "_MEIPASS", HERE)                                                             # bundled page + images
DB = os.path.join(HERE, "cidrella.db")
CERT, CERT_KEY = os.path.join(HERE, "cidrella.crt"), os.path.join(HERE, "cidrella.key")
CA_CERT, CA_KEY = os.path.join(HERE, "cidrella-ca.crt"), os.path.join(HERE, "cidrella-ca.key")
TLS = False          # set by serve()
QUIT_KEY_FILE = os.path.join(HERE, ".cidrella-key")      # local secret: only a copy started from this folder may stop this one
MIN_PW = 8
SESSION_DAYS = 7
DEFAULTS = dict(listen="network", https="1", ca_asked="", org="",    # org: your network's name or AS number, shown in the header
                backup_auto="1", backup_dir="", backup_keep="14", backup_last="", warn_pct="10")   # backup_dir "" = the backups folder next to the database
# what an admin can let each viewer see or do (admins can do everything); every account can see the subnets themselves
PERMS = {"customers": "See customer names and dates", "history": "See the change history", "edit": "Add, divide and assign subnets"}
VIEWER_DEFAULT = ("customers", "history")


def db():
    c = sqlite3.connect(DB, check_same_thread=False, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    return c


def init():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt TEXT, hash TEXT, role TEXT DEFAULT 'viewer', created REAL, perms TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user TEXT, created REAL);
        CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, name TEXT, created REAL, last_used REAL);""")
        cidrella.init(c)


BACKUPS = os.path.join(HERE, "backups")


def snapshot(why, folder=None):
    """A dated copy of the whole database in backups/ (taken before anything that wipes or replaces it)."""
    folder = folder or BACKUPS
    os.makedirs(folder, exist_ok=True)
    stem, k = os.path.join(folder, f"cidrella-{time.strftime('%Y-%m-%d-%H%M%S')}-{why}"), 1
    path = stem + ".db"
    while os.path.exists(path):                      # two in the same second must not overwrite each other
        k += 1
        path = f"{stem}-{k}.db"
    src, dst = db(), sqlite3.connect(path)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    return path


def auto_backup():
    """Once a day: a copy in the backup folder, then the oldest automatic ones beyond backup_keep are deleted. Returns the new file, or None."""
    if setting("backup_auto") != "1" or time.time() - float(setting("backup_last") or 0) < 86400:
        return None
    folder = setting("backup_dir") or BACKUPS
    path = snapshot("auto", folder)
    with db() as c:
        c.execute("INSERT OR REPLACE INTO settings VALUES('backup_last',?)", (str(time.time()),))
    stamp = lambda p: re.search(r"-(\d{4}-\d\d-\d\d-\d{6})-auto(?:-(\d+))?\.db$", p)       # oldest first: the date, then the same-second counter
    olds = sorted((p for p in glob.glob(os.path.join(glob.escape(folder), "*-auto*.db")) if stamp(p)), key=lambda p: (stamp(p)[1], int(stamp(p)[2] or 1)))
    for p in olds[:max(0, len(olds) - max(1, int(setting("backup_keep") or 14)))]:
        try:
            os.remove(p)
        except OSError:
            pass
    return path


def backup_loop():
    while True:
        try:
            auto_backup()
        except Exception as e:                       # a full disk or a missing folder must not kill the thread
            print("automatic backup failed:", e)
        time.sleep(1800)


def restore_db(data, user):
    """Replace everything with an uploaded backup, after checking it really is a CIDRella database."""
    if not data.startswith(b"SQLite format 3\x00"):
        raise ValueError("that file is not a CIDRella backup (.db)")
    os.makedirs(BACKUPS, exist_ok=True)
    tmp = os.path.join(BACKUPS, f"upload-{secrets.token_hex(4)}.db")
    with open(tmp, "wb") as f:
        f.write(data)
    try:
        src = sqlite3.connect(tmp)
        try:
            names = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"subnets", "users", "settings"} <= names or src.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ValueError("that file is not a CIDRella backup, or it is damaged")
            before = snapshot("before-restore")
            dst = db()
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
    except sqlite3.DatabaseError:
        raise ValueError("that file is not a CIDRella backup, or it is damaged")
    finally:
        os.remove(tmp)
    init()                                           # an older backup gets any newer columns
    with db() as c:
        cidrella.log(c, user, "settings", f"restored a backup (the data before it was saved as {os.path.basename(before)})")


def pw_hash(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex()


def setting(k):
    with db() as c:
        r = c.execute("SELECT value FROM settings WHERE key=?", (k,)).fetchone()
    return r["value"] if r else DEFAULTS.get(k, "")


def logev(user, msg):
    with db() as c:
        cidrella.log(c, user, "accounts", msg)


def auth_required():
    """Login is on as soon as one real account exists (pending sign-up requests do not count)."""
    with db() as c:
        return bool(c.execute("SELECT 1 FROM users WHERE role IN ('admin','viewer')").fetchone())


def quit_key():
    try:
        with open(QUIT_KEY_FILE) as f:
            return f.read().strip()
    except OSError:
        k = secrets.token_hex(16)
        with open(QUIT_KEY_FILE, "w") as f:
            f.write(k)
        return k


_own = {"at": -1e9, "names": ()}


def own_names():
    if time.monotonic() - _own["at"] > 300:      # getfqdn() is a reverse DNS lookup: don't run it on every request
        _own["names"] = (socket.gethostname().lower(), socket.getfqdn().lower())
        _own["at"] = time.monotonic()
    return _own["names"]


def host_allowed(host_header):
    """True when the Host header names this PC (by IP, localhost or its own name). Blocks DNS rebinding."""
    h = (host_header or "").lower().strip()
    h = h[1:h.find("]")] if h.startswith("[") else h.rsplit(":", 1)[0]
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return h == "localhost" or h in own_names()


def ensure_cert():
    """HTTPS through this PC's own small certificate authority (same scheme as Blitzkrieg). True when HTTPS can be used."""
    try:
        import datetime
        from cryptography import x509
        from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        print("HTTPS off: the cryptography package is missing")
        return os.path.exists(CERT) and os.path.exists(CERT_KEY)
    now = datetime.datetime.now(datetime.timezone.utc)
    host = socket.gethostname()
    names = sorted({n.lower() for n in ("localhost", host, socket.getfqdn()) if n and n.isascii()})
    ips = {"127.0.0.1", "::1"}
    try:
        ips |= set(socket.gethostbyname_ex(host)[2])
    except Exception:
        pass
    pem = lambda x: x.public_bytes(serialization.Encoding.PEM)
    keypem = lambda k: k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    def write(path, data):
        with open(path + ".tmp", "wb") as f:
            f.write(data)
        os.replace(path + ".tmp", path)

    leaf = None
    if os.path.exists(CERT) and os.path.exists(CERT_KEY):
        try:
            with open(CERT, "rb") as f:
                leaf = x509.load_pem_x509_certificate(f.read())
            if [a.value for a in leaf.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)] != [APP]:
                return True                                    # your own (company) certificate: use as is
        except Exception as e:
            print("certificate unreadable, keeping it:", e)
            return True
    ca = ca_key = None
    if os.path.exists(CA_CERT) and os.path.exists(CA_KEY):
        try:
            with open(CA_CERT, "rb") as f:
                ca = x509.load_pem_x509_certificate(f.read())
            with open(CA_KEY, "rb") as f:
                ca_key = serialization.load_pem_private_key(f.read(), password=None)
        except Exception as e:
            print("CA unreadable, making a new one:", e)
            ca = ca_key = None
    if ca is None:
        ca_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{APP} CA on {host}"[:64]), x509.NameAttribute(NameOID.ORGANIZATION_NAME, APP)])
        ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
              .serial_number(x509.random_serial_number())
              .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                           key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
              .sign(ca_key, hashes.SHA256()))
        write(CA_KEY, keypem(ca_key))
        write(CA_CERT, pem(ca))
    if leaf is not None:
        try:
            san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            have = {n.lower() for n in san.get_values_for_type(x509.DNSName)} | {str(i) for i in san.get_values_for_type(x509.IPAddress)}
            if leaf.issuer == ca.subject and set(names) | ips <= have and leaf.not_valid_after_utc - now > datetime.timedelta(days=30):
                return True
        except Exception:
            pass
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{APP} on {host}"[:64]), x509.NameAttribute(NameOID.ORGANIZATION_NAME, APP)])
    leaf = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca.subject).public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=397))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names] +
                                                       [x509.IPAddress(ipaddress.ip_address(i)) for i in sorted(ips)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    write(CERT_KEY, keypem(leaf_key))
    write(CERT, pem(leaf) + pem(ca))
    return True


def install_update(data, user):
    """Swap in an uploaded CIDRella.exe and restart. Windows allows renaming a running exe, not overwriting it."""
    if not FROZEN:
        raise RuntimeError("this copy runs from source (python server.py): replace the files by hand")
    if len(data) < 1_000_000 or data[:2] != b"MZ" or b"cidrella" not in data:     # the module name sits uncompressed in every CIDRella build
        raise RuntimeError("that file is not a CIDRella.exe")
    import subprocess
    exe = sys.executable
    with open(exe + ".new", "wb") as f:
        f.write(data)
    try:
        os.remove(exe + ".old")
    except OSError:
        pass
    os.replace(exe, exe + ".old")
    os.replace(exe + ".new", exe)
    logev(user, f"uploaded an update (was {VERSION}), restarting")
    args = [exe] + [a for a in sys.argv[1:] if a != "--background"] + ["--background"]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("_PYI", "_MEI"))}
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"   # else the new exe attaches to this copy's unpacked files and the old one never exits
    subprocess.Popen(args, cwd=HERE, close_fds=True, env=env, creationflags=0x00000008 | 0x00000200)   # detached, own group
    threading.Timer(1.0, lambda: os._exit(0)).start()


def ca_der():
    try:
        with open(CA_CERT) as f:
            return ssl.PEM_cert_to_DER_cert(f.read())
    except Exception:
        return None


def cookie_name():
    return "__Host-cr" if TLS else "cr"


LOGIN_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CIDRella: sign in</title>
<link rel="icon" href="/favicon.ico"><style>
:root{--bg:#f5f3fa;--card:#fff;--line:#ddd8ea;--inb:#bdb5d1;--fg:#1d1830;--mute:#6f6888;--acc:#7c3aed;--bad:#dc2f2f;--good:#15a34a;--on:#fff}
:root[data-theme=dark]{--bg:#110e1b;--card:#1a1528;--line:#2e2645;--inb:#3b3258;--fg:#e8e4f3;--mute:#9a92b5;--acc:#a78bfa;--bad:#ff5c5c;--good:#2ee38a;--on:#120f1c}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;background:var(--bg);font:14px "Bahnschrift","Segoe UI Variable Text","Segoe UI",system-ui,sans-serif;color:var(--fg)}
.credit{margin-top:14px;font-size:12px;color:var(--mute)}.credit a{color:var(--acc)}
.c{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:26px 30px 22px;width:330px;max-width:calc(100vw - 32px);box-sizing:border-box;box-shadow:0 12px 40px #0002}.top{text-align:center}.top img{width:64px;height:64px}.top h1{font-size:15px;letter-spacing:.14em;margin:6px 0 2px}.top p{margin:0 0 16px;color:var(--mute);font-size:12px}
.tabs{display:flex;border-bottom:1px solid var(--line);margin-bottom:14px}.tabs button{flex:1;background:none;border:0;border-bottom:2px solid transparent;padding:7px;font:inherit;color:var(--mute);cursor:pointer}.tabs button.on{color:var(--fg);border-bottom-color:var(--acc)}
label{display:block;font-size:12px;color:var(--mute);margin:0 0 3px}input{width:100%;box-sizing:border-box;font:inherit;padding:8px 10px;background:var(--card);color:var(--fg);border:1px solid var(--inb);border-radius:5px;margin-bottom:10px}input:focus{outline:2px solid var(--acc);outline-offset:-1px}
.go{width:100%;font:inherit;font-weight:600;padding:9px;background:var(--acc);color:var(--on);border:0;border-radius:5px;cursor:pointer}.go:disabled{opacity:.6}
.msg{min-height:18px;margin-top:10px;font-size:12px}.bad{color:var(--bad)}.good{color:var(--good)}.hint{color:var(--mute);font-size:12px;margin-top:12px;text-align:center}</style>
<script>try{if(localStorage.getItem('theme')==='dark')document.documentElement.dataset.theme='dark'}catch(e){}</script></head>
<body><div class="c"><div class="top"><img src="/logo.png" alt=""><h1>CIDRELLA</h1><p>every block finds its perfect fit</p></div>
<div class="tabs"><button id="t1" class="on" onclick="mode(1)">Sign in</button><button id="t2" onclick="mode(2)">Request access</button></div>
<form id="f" onsubmit="return go(event)">
<label for="u">User name</label><input id="u" autocomplete="username" autofocus required>
<label for="p">Password</label><input id="p" type="password" autocomplete="current-password" required>
<div id="cw" style="display:none"><label for="p2">Repeat password</label><input id="p2" type="password" autocomplete="new-password"></div>
<button class="go" id="b">Sign in</button><div class="msg" id="m"></div></form>
<div class="hint" id="h">Forgot your password? Ask an admin to reset it.</div></div>
<div class="credit">CIDRella v__VERSION__ &middot; created by Sameer Alhindi &middot; free software under the <a href="/license" target="_blank" rel="noopener">GNU GPL v3 or later</a> &middot; <a href="/terms" target="_blank" rel="noopener">Terms</a> &middot; no warranty</div>
<script>let M=1;const $=i=>document.getElementById(i);
function mode(n){M=n;$('t1').classList.toggle('on',n===1);$('t2').classList.toggle('on',n===2);$('cw').style.display=n===2?'':'none';$('b').textContent=n===1?'Sign in':'Send request';
 $('h').textContent=n===1?'Forgot your password? Ask an admin to reset it.':'An admin approves new accounts. You can sign in once approved.';$('m').textContent='';$('u').focus()}
async function go(ev){ev.preventDefault();const u=$('u').value.trim(),p=$('p').value,m=$('m');m.className='msg';
 if(M===2&&p!==$('p2').value){m.className='msg bad';m.textContent='The two passwords do not match.';return}
 $('b').disabled=true;try{const r=await fetch(M===1?'/api/login':'/api/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user:u,password:p})});const j=await r.json().catch(()=>({}));
 if(r.ok&&M===1){location.reload();return}if(r.ok){m.className='msg good';m.textContent='Request sent. You can sign in after an admin approves it.';$('p').value=$('p2').value='';return}
 m.className='msg bad';m.textContent=j.error||'Something went wrong.'}catch(e){m.className='msg bad';m.textContent='Cannot reach CIDRella.'}finally{$('b').disabled=false}}</script></body></html>"""

# ---------- HTTP ----------
login_fails = {}     # ip -> (failures, last failure time)
signups = {}         # ip -> [request times]
LOCK_AFTER, LOCK_SECS = 5, 900
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
STATIC = {"/logo.png": "image/png", "/logo-64.png": "image/png", "/favicon.ico": "image/x-icon"}


class H(BaseHTTPRequestHandler):
    timeout = 30
    server_version = APP
    sys_version = ""

    def log_message(self, *a):
        pass

    def end_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        super().end_headers()

    def loopback(self):
        return self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def send(self, obj, code=200, ctype="application/json", headers=()):
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if ctype.startswith(("text/html", "application/json")):
            self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def token(self):
        c = self.headers.get("Cookie", "")
        return dict(x.strip().split("=", 1) for x in c.split(";") if "=" in x).get(cookie_name(), "")

    def who(self):
        """(user, role): the signed-in account, or ('anyone', admin on this PC / viewer elsewhere) before any account exists."""
        if self._who is None:
            r = None
            bearer = self.headers.get("Authorization", "")
            if bearer.startswith("Bearer "):                  # a read-only API token: acts as api:<name>, never a login
                h = hashlib.sha256(bearer[7:].strip().encode()).hexdigest()
                with db() as c:
                    t = c.execute("SELECT name FROM tokens WHERE hash=?", (h,)).fetchone()
                    if t:
                        c.execute("UPDATE tokens SET last_used=? WHERE hash=?", (time.time(), h))
                self._who = (f"api:{t[0]}", "viewer") if t else (None, None)
                return self._who
            if not auth_required():
                r = ("anyone", "admin") if self.loopback() else ("anyone", "viewer")
            elif self.token():
                with db() as c:
                    r = c.execute("""SELECT u.name,u.role FROM sessions s JOIN users u ON u.name=s.user
                        WHERE s.token=? AND s.created>? AND u.role IN ('admin','viewer')""",
                                  (self.token(), time.time() - SESSION_DAYS * 86400)).fetchone()
            self._who = tuple(r) if r else (None, None)
        return self._who

    def perms(self):
        user, role = self.who()
        if role == "admin":
            return set(PERMS)
        if user and user.startswith("api:"):          # user names can't contain ":", so no account can pose as a token
            return {"customers", "history"}
        if role != "viewer" or user == "anyone":
            return set()
        with db() as c:
            r = c.execute("SELECT perms FROM users WHERE name=?", (user,)).fetchone()
        p = set(VIEWER_DEFAULT) if not r or r[0] is None else set(r[0].split(",")) & set(PERMS)
        return p | {"customers"} if "edit" in p else p      # you can't assign customers you can't see

    def do_GET(self):
        self._who = None
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/api/version":
            return self.send({"version": VERSION, "app": APP})
        if not host_allowed(self.headers.get("Host")):
            return self.send({"error": "wrong host name"}, 421)
        if u.path in ("/license", "/terms"):      # public: GPL asks that people can read the license from the app
            with open(os.path.join(ASSETS, "LICENSE" if u.path == "/license" else "TERMS.txt"), "rb") as f:
                return self.send(f.read(), ctype="text/plain; charset=utf-8")
        if u.path in STATIC:
            with open(os.path.join(ASSETS, u.path[1:]), "rb") as f:
                return self.send(f.read(), ctype=STATIC[u.path])
        if u.path == "/api/cert":                 # public: coworkers install it once so the browser stops warning
            try:
                with open(CA_CERT, "rb") as f:
                    data = f.read()
            except OSError:
                return self.send({"error": "HTTPS is off on this PC"}, 404)
            return self.send(data, ctype="application/x-x509-ca-cert",
                             headers=[("Content-Disposition", f'attachment; filename="CIDRella-{socket.gethostname()}.crt"')])
        if u.path == "/":
            if self.who()[0] is None:
                return self.send(LOGIN_HTML.replace("__VERSION__", VERSION).encode(), ctype="text/html; charset=utf-8")
            with open(os.path.join(ASSETS, "index.html"), "rb") as f:
                return self.send(f.read(), ctype="text/html; charset=utf-8")
        if not u.path.startswith("/api/"):
            return self.send({"error": "not found"}, 404)
        if self.who()[0] is None:
            return self.send({"error": "login required"}, 401)
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            return self.send({"error": "cross-site request refused"}, 403)
        user, role = self.who()
        if user.startswith("api:") and not (u.path.startswith("/api/c/") or u.path == "/api/export.csv"):
            return self.send({"error": "API tokens can only read /api/c/... and /api/export.csv"}, 403)
        if u.path == "/api/me":
            with db() as c:
                pending = c.execute("SELECT COUNT(*) FROM users WHERE role='pending'").fetchone()[0] if role == "admin" else 0
            return self.send(dict(user=user, role=role, perms=sorted(self.perms()), perm_names=PERMS, version=VERSION,
                                  auth=auth_required(), pending=pending, statuses=cidrella.STATUSES, tls=TLS, frozen=FROZEN, org=setting("org"),
                                  backup_last=float(setting("backup_last") or 0), warn_pct=int(setting("warn_pct") or 10)))
        if u.path in ("/api/settings", "/api/tokens"):
            if role != "admin":
                return self.send({"error": "admins only"}, 403)
            if u.path == "/api/settings":
                return self.send(dict(org=setting("org"), backup_auto=setting("backup_auto"), backup_dir=setting("backup_dir") or BACKUPS,
                                      backup_keep=int(setting("backup_keep") or 14), warn_pct=int(setting("warn_pct") or 10)))
            with db() as c:                             # never the token or its hash: only the first 8 characters to tell them apart
                return self.send([dict(id=r["hash"][:8], name=r["name"], created=r["created"], last_used=r["last_used"])
                                  for r in c.execute("SELECT * FROM tokens ORDER BY created")])
        if u.path == "/api/users":
            if role != "admin":
                return self.send({"error": "admins only"}, 403)
            with db() as c:
                return self.send([dict(r, perms=list(VIEWER_DEFAULT) if r["perms"] is None else [p for p in r["perms"].split(",") if p])
                                  for r in c.execute("SELECT name,role,created,perms FROM users ORDER BY name")])
        if u.path == "/api/backup":                   # the whole database: subnets, customers, users, history, settings
            if role != "admin":
                return self.send({"error": "admins only"}, 403)
            path = snapshot("download")
            with open(path, "rb") as f:
                return self.send(f.read(), ctype="application/octet-stream", headers=[("Content-Disposition", f'attachment; filename="{os.path.basename(path)}"')])
        if u.path in ("/api/export.csv", "/api/template.csv"):
            with db() as c:
                data = cidrella.export_csv(c, "customers" in self.perms()) if u.path == "/api/export.csv" else cidrella.TEMPLATE.encode("utf-8-sig")
            name = f"cidrella-subnets-{time.strftime('%Y-%m-%d')}.csv" if u.path == "/api/export.csv" else "cidrella-template.csv"
            return self.send(data, ctype="text/csv; charset=utf-8", headers=[("Content-Disposition", f'attachment; filename="{name}"')])
        if u.path.startswith("/api/c/"):
            return self.core("GET", u, q, {})
        return self.send({"error": "not found"}, 404)

    def core(self, method, u, q, body):
        parts = u.path.split("/")[3:]
        try:
            if parts == ["rules"] and method == "POST" and self.who()[1] != "admin":
                raise PermissionError("only an admin can change the naming rule")
            with db() as c:
                out = cidrella.route(c, method, parts, q, body, self.who()[0], self.perms() | ({"admin"} if self.who()[1] == "admin" else set()))
        except PermissionError as e:
            return self.send({"error": str(e)}, 403)
        except KeyError:
            return self.send({"error": "not found"}, 404)
        except ValueError as e:
            return self.send({"error": str(e)}, 400)
        return self.send(out) if out is not None else self.send({"error": "not found"}, 404)

    def do_POST(self):
        self._who = None
        if not host_allowed(self.headers.get("Host")):
            self.close_connection = True
            return self.send({"error": "wrong host name"}, 421)
        if self.headers.get("Authorization", "").startswith("Bearer "):      # API tokens only read
            self.close_connection = True
            return self.send({"error": "API tokens are read-only"}, 403)
        try:
            n = int(self.headers.get("Content-Length", 0))
        except ValueError:
            n = -1
        if urlparse(self.path).path == "/api/update/upload":   # raw exe body; octet-stream needs a CORS preflight, so no CSRF
            if not self.headers.get("Content-Type", "").startswith("application/octet-stream"):
                return self.send({"error": "send the exe as application/octet-stream"}, 415)
            if self.who()[1] != "admin":                       # decide before reading 15 MB from a stranger
                self.close_connection = True
                return self.send({"error": "admins only"}, 403 if self.who()[0] else 401)
            if not 1_000_000 < n < 300_000_000:
                self.close_connection = True
                return self.send({"error": "that file is not a CIDRella.exe"}, 400)
            data = self.rfile.read(n)
            try:
                install_update(data, self.who()[0])
            except Exception as e:
                return self.send({"error": str(e)}, 400)
            return self.send({"ok": True})
        if urlparse(self.path).path == "/api/restore":
            if not self.headers.get("Content-Type", "").startswith("application/octet-stream"):
                return self.send({"error": "send the backup as application/octet-stream"}, 415)
            if self.who()[1] != "admin":
                self.close_connection = True
                return self.send({"error": "admins only"}, 403 if self.who()[0] else 401)
            if not 100 < n < 500_000_000:
                self.close_connection = True
                return self.send({"error": "that file is not a CIDRella backup (.db)"}, 400)
            data = self.rfile.read(n)
            try:
                restore_db(data, self.who()[0])
            except ValueError as e:
                return self.send({"error": str(e)}, 400)
            return self.send({"ok": True})
        if not self.headers.get("Content-Type", "").startswith("application/json"):   # JSON only: forms from other sites can't post here
            return self.send({"error": "json only"}, 415)
        if not 0 <= n <= 10_000_000:
            self.close_connection = True
            return self.send({"error": "request too large"}, 413)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            assert isinstance(body, dict)
        except Exception:
            return self.send({"error": "bad request"}, 400)
        u = urlparse(self.path)
        ip = self.client_address[0]
        if u.path == "/api/quit":          # a newer copy started from this same folder is taking over
            if not (self.loopback() and secrets.compare_digest(str(body.get("key", "")), quit_key())):
                return self.send({"error": "refused"}, 403)
            self.send({"ok": True})
            threading.Timer(0.3, lambda: os._exit(0)).start()
            return
        if u.path == "/api/login":
            nfail, tfail = login_fails.get(ip, (0, 0))
            if nfail >= LOCK_AFTER and time.time() - tfail < LOCK_SECS:
                wait = int((LOCK_SECS - (time.time() - tfail)) // 60) + 1
                return self.send({"error": f"Too many wrong passwords from this computer. Try again in {wait} min, or ask an admin."}, 429)
            name = str(body.get("user", "")).strip()[:64]
            with db() as c:
                row = c.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
            good = secrets.compare_digest(pw_hash(str(body.get("password", "")), row["salt"] if row else "0" * 16), row["hash"] if row else "x")
            if row and good:
                login_fails.pop(ip, None)
                if row["role"] == "pending":
                    return self.send({"error": "Your request is waiting for an admin to approve it."}, 403)
                tok = secrets.token_hex(16)
                with db() as c:
                    c.execute("INSERT INTO sessions VALUES(?,?,?)", (tok, name, time.time()))
                logev(name, f"signed in from {ip}")
                return self.send({"ok": True}, headers=[("Set-Cookie", f"{cookie_name()}={tok}; Path=/; HttpOnly; SameSite=Lax; "
                                                                       f"Max-Age={SESSION_DAYS * 86400}{'; Secure' if TLS else ''}")])
            nfail = (nfail if time.time() - tfail < LOCK_SECS else 0) + 1
            login_fails[ip] = (nfail, time.time())
            if nfail <= LOCK_AFTER:
                logev(name or "?", f"wrong password from {ip}" + (f" (locked for {LOCK_SECS // 60} min)" if nfail == LOCK_AFTER else ""))
            return self.send({"error": "Wrong user name or password."}, 403)
        if u.path == "/api/register":            # sign-up request, waits for an admin
            name, pw = str(body.get("user", "")).strip(), str(body.get("password", ""))
            if not auth_required():
                return self.send({"error": "No accounts exist yet. Open CIDRella on its own PC and create the admin account."}, 400)
            if not re.match(r"^[\w.@-]{2,32}$", name):
                return self.send({"error": "User name: 2-32 letters, digits, . _ @ -"}, 400)
            if len(pw) < MIN_PW:
                return self.send({"error": f"Password must be at least {MIN_PW} characters."}, 400)
            recent = [t for t in signups.get(ip, []) if time.time() - t < 3600]
            if len(recent) >= 3:
                return self.send({"error": "Too many requests from this computer. Ask an admin."}, 429)
            signups[ip] = recent + [time.time()]
            with db() as c:
                if c.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
                    return self.send({"error": "That user name is taken."}, 400)
                if c.execute("SELECT COUNT(*) FROM users WHERE role='pending'").fetchone()[0] >= 20:
                    return self.send({"error": "Too many open requests. Ask an admin."}, 429)
                salt = secrets.token_hex(8)
                c.execute("INSERT INTO users(name,salt,hash,role,created) VALUES(?,?,?,?,?)", (name, salt, pw_hash(pw, salt), "pending", time.time()))
                cidrella.log(c, name, "accounts", f"access requested from {ip}")
            return self.send({"ok": True})
        user, role = self.who()
        if user is None:
            return self.send({"error": "login required"}, 401)
        if u.path == "/api/logout":
            with db() as c:
                c.execute("DELETE FROM sessions WHERE token=?", (self.token(),))
            return self.send({"ok": True})
        if u.path == "/api/password":           # any account may change its own password
            with db() as c:
                row = c.execute("SELECT * FROM users WHERE name=?", (user,)).fetchone()
                if not row or not secrets.compare_digest(pw_hash(str(body.get("old", "")), row["salt"]), row["hash"]):
                    return self.send({"error": "current password is wrong"}, 403)
                if len(str(body.get("new", ""))) < MIN_PW:
                    return self.send({"error": f"New password must be at least {MIN_PW} characters."}, 400)
                salt = secrets.token_hex(8)
                c.execute("UPDATE users SET salt=?,hash=? WHERE name=?", (salt, pw_hash(str(body["new"]), salt), user))
                c.execute("DELETE FROM sessions WHERE user=? AND token<>?", (user, self.token()))   # sign out other devices
                cidrella.log(c, user, "accounts", "changed own password")
            return self.send({"ok": True})
        if u.path.startswith("/api/c/"):
            return self.core("POST", u, {}, body)
        if role != "admin":
            return self.send({"error": "admins only"}, 403)
        with db() as c:
            if u.path == "/api/reset":              # start from zero, for a new team or a new network
                if str(body.get("confirm", "")).strip().upper() != "START FRESH":
                    return self.send({"error": "type START FRESH to confirm"}, 400)
                path = snapshot("before-start-fresh")
                for t in ("subnets", "history", "settings", "customers", "ips", "notes", "pings", "tokens"):
                    c.execute(f"DELETE FROM {t}")
                if body.get("keep_users"):
                    cidrella.log(c, user, "settings", f"started fresh (user accounts kept; the old data was saved as {os.path.basename(path)})")
                else:
                    c.execute("DELETE FROM users")
                    c.execute("DELETE FROM sessions")
                return self.send({"ok": True, "backup": os.path.basename(path)})
            if u.path == "/api/settings":           # only the keys sent are changed
                new = {}
                try:
                    if "org" in body:
                        new["org"] = str(body["org"]).strip()[:40]
                    if "backup_auto" in body:
                        new["backup_auto"] = "1" if body["backup_auto"] in (True, 1, "1") else "0"
                    for k, lo, hi in (("backup_keep", 1, 365), ("warn_pct", 1, 90)):
                        if k in body:
                            if not lo <= int(str(body[k]).strip()) <= hi:
                                raise ValueError
                            new[k] = str(int(str(body[k]).strip()))
                except ValueError:
                    return self.send({"error": "backup copies to keep: 1 to 365; low-space warning: 1 to 90 percent"}, 400)
                if "backup_dir" in body:
                    d = str(body["backup_dir"]).strip()
                    if d:                                # the folder must exist (or be creatable) and take a file
                        try:
                            os.makedirs(d, exist_ok=True)
                            probe = os.path.join(d, f".write-test-{secrets.token_hex(3)}")
                            open(probe, "w").close()
                            os.remove(probe)
                        except OSError as e:
                            return self.send({"error": f"can't save backups in that folder ({e.strerror or e})"}, 400)
                    new["backup_dir"] = d
                for k, v in new.items():
                    c.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, v))
                    cidrella.log(c, user, "settings", f"organisation name set to '{v}'" if k == "org" else f"{k} set to '{v}'")
                return self.send({"ok": True})
            if u.path == "/api/tokens":             # read-only API token: shown once, only its hash is kept
                name = str(body.get("name", "")).strip()[:40]
                if not name:
                    return self.send({"error": "give the token a name, like Grafana or billing"}, 400)
                tok = secrets.token_urlsafe(32)
                h = hashlib.sha256(tok.encode()).hexdigest()
                c.execute("INSERT INTO tokens VALUES(?,?,?,NULL)", (h, name, time.time()))
                cidrella.log(c, user, "accounts", f"API token '{name}' created")
                return self.send({"ok": True, "token": tok, "id": h[:8], "name": name})
            if u.path == "/api/tokens/delete":
                row = c.execute("SELECT hash,name FROM tokens WHERE substr(hash,1,8)=?", (str(body.get("id", "")),)).fetchone()
                if not row:
                    return self.send({"error": "not found"}, 404)
                c.execute("DELETE FROM tokens WHERE hash=?", (row["hash"],))
                cidrella.log(c, user, "accounts", f"API token '{row['name']}' deleted")
                return self.send({"ok": True})
            if u.path == "/api/users":              # create, approve, reset password, change role or tick boxes
                name = str(body.get("name", "")).strip()
                if not re.match(r"^[\w.@-]{2,32}$", name):
                    return self.send({"error": "user name: 2-32 letters, digits, . _ @ -"}, 400)
                first = not c.execute("SELECT 1 FROM users WHERE role IN ('admin','viewer')").fetchone()
                role_new = "admin" if body.get("role") == "admin" or first else "viewer"
                if name == user and role_new != "admin":
                    return self.send({"error": "you cannot remove your own admin role"}, 400)
                pw = str(body.get("password", ""))
                prev = c.execute("SELECT role FROM users WHERE name=?", (name,)).fetchone()
                if pw:
                    if len(pw) < MIN_PW:
                        return self.send({"error": f"Password must be at least {MIN_PW} characters."}, 400)
                    salt = secrets.token_hex(8)
                    if prev:
                        c.execute("UPDATE users SET salt=?,hash=?,role=? WHERE name=?", (salt, pw_hash(pw, salt), role_new, name))
                    else:
                        c.execute("INSERT INTO users(name,salt,hash,role,created) VALUES(?,?,?,?,?)", (name, salt, pw_hash(pw, salt), role_new, time.time()))
                    c.execute("DELETE FROM sessions WHERE user=? AND token<>?", (name, self.token()))   # reset signs that user out everywhere
                elif prev:
                    c.execute("UPDATE users SET role=? WHERE name=?", (role_new, name))
                else:
                    return self.send({"error": "password required for a new user"}, 400)
                if isinstance(body.get("perms"), list):     # the viewer's tick boxes
                    c.execute("UPDATE users SET perms=? WHERE name=?", (",".join(k for k in PERMS if k in body["perms"]), name))
                what = "approved" if prev and prev[0] == "pending" else "updated" if prev else "created"
                cidrella.log(c, user, "accounts", f"user {name} {what} ({role_new})")
                return self.send({"ok": True})
            if u.path == "/api/users/delete":
                name = str(body.get("name", ""))
                if name == user:
                    return self.send({"error": "you cannot delete the account you are signed in with"}, 400)
                c.execute("DELETE FROM users WHERE name=?", (name,))
                c.execute("DELETE FROM sessions WHERE user=?", (name,))
                cidrella.log(c, user, "accounts", f"user {name} deleted")
                return self.send({"ok": True})
        self.send({"error": "not found"}, 404)


class PlainH(H):
    """Plain http:// on the HTTPS port: send the browser to https://, but keep answering version checks."""
    timeout = 10

    def go(self):
        if urlparse(self.path).path == "/api/version":
            return H.do_GET(self)
        host = self.headers.get("Host") or f"localhost:{self.server.server_address[1]}"
        if not host_allowed(host):
            self.send_response(421)
            self.send_header("Content-Length", "0")
            return self.end_headers()
        self.send_response(307)
        self.send_header("Location", f"https://{host}{self.path}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_HEAD = do_POST = go


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False      # Windows otherwise lets 2 copies share the port
    ctx = None

    def process_request_thread(self, request, client_address):
        try:
            if self.ctx:
                try:
                    request.settimeout(10)
                    first = request.recv(1, socket.MSG_PEEK)     # TLS starts with 0x16; plain HTTP with a letter
                    if not first:
                        return
                    if first == b"\x16":
                        request = self.ctx.wrap_socket(request, server_side=True)
                except OSError:
                    return
                if first != b"\x16":
                    try:
                        PlainH(request, client_address, self)
                    except OSError:
                        pass
                    except Exception:
                        self.handle_error(request, client_address)
                    return
            try:
                self.finish_request(request, client_address)
            except Exception:
                self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)


def serve(port=8820):
    global TLS
    bind = "127.0.0.1" if setting("listen") == "local" else "0.0.0.0"
    quit_key()
    TLS = setting("https") != "0" and ensure_cert()
    ctx = None
    if TLS:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(CERT, CERT_KEY)
        except (OSError, ssl.SSLError) as e:
            print("HTTPS off, the certificate could not be loaded:", e)
            TLS, ctx = False, None
    for attempt in range(20):                        # the previous copy may still be letting go of the port
        try:
            srv = Server((bind, port), H)
            break
        except OSError:
            if attempt == 19:
                raise
            time.sleep(0.5)
    srv.ctx = ctx
    threading.Thread(target=backup_loop, daemon=True).start()
    print(f"CIDRella on {'https' if TLS else 'http'}://{bind}:{port}")
    srv.serve_forever()


if __name__ == "__main__":
    init()
    serve(int(sys.argv[1]) if len(sys.argv) > 1 else 8820)
