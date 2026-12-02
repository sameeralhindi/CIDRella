"""CIDRella checks: python test_cidrella.py  (uses a temporary database, never cidrella.db)
Copyright (C) 2026 Sameer Alhindi
This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License
as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
It is distributed WITHOUT ANY WARRANTY; see the LICENSE file for details.  SPDX-License-Identifier: GPL-3.0-or-later
"""
import http.cookiejar, json, os, sqlite3, tempfile, threading, time, urllib.error, urllib.request
import cidrella, server

tmp = tempfile.mkdtemp()
server.DB = os.path.join(tmp, "test.db")
server.BACKUPS = os.path.join(tmp, "backups")
server.init()
c = sqlite3.connect(server.DB)
c.row_factory = sqlite3.Row
U = "tester"

# ---- parsing: the ways people write a subnet ----
assert str(cidrella.net("203.0.113.16 255.255.255.248")) == "203.0.113.16/29"
assert str(cidrella.net("203.0.113.16/255.255.255.248")) == "203.0.113.16/29"
assert str(cidrella.net(" 203.0.113.16 / 29 ")) == "203.0.113.16/29"
for bad, word in (("203.0.113.17/29", "203.0.113.16/29"), ("203.0.113.16", "needs a size"), ("hello/24", "not a valid")):
    try:
        cidrella.net(bad)
        raise AssertionError(bad)
    except ValueError as e:
        assert word in str(e), e
k = cidrella.calc(cidrella.net("203.0.113.16/29"))
assert (k["network"], k["mask"], k["span"], k["size"], k["usable"], k["broadcast"]) == ("203.0.113.16", "255.255.255.248", "16 to 23", "8", "6", "203.0.113.23")

# ---- his notes pasted as they are: main, sub-main, then the smaller ones ----
notes = """203.0.113.0 255.255.255.240   (starting from 0 to 15) 16 ips
203.0.113.16 255.255.255.248  (starting from 16 to 23) 8 ips
203.0.113.24 255.255.255.248  (starting from 24 to 31) 8 ips
203.0.113.32 255.255.255.252  (starting from 32 to 35) 4 ips
203.0.113.36 255.255.255.252  (starting from 36 to 39) 4 ips
203.0.113.40 255.255.255.248  (starting from 40 to 47) 8 ips"""
r = cidrella.import_csv(c, notes, U, dry=True)
assert r["added"] == 6 and not r["problems"], r
assert c.execute("SELECT COUNT(*) FROM subnets").fetchone()[0] == 0, "a check must save nothing"
cidrella.add_subnet(c, {"cidr": "203.0.113.0/24", "name": "Main block"}, U)
sub = cidrella.add_subnet(c, {"cidr": "203.0.113.0 255.255.255.192", "name": "Sub-main A", "gateway": "203.0.113.1"}, U)["id"]
r = cidrella.import_csv(c, notes, U, dry=False)
assert r["added"] == 6, r
assert cidrella.import_csv(c, notes, U, dry=False)["skipped"].__len__() == 6      # second time: all already there

rows = {r["cidr"]: r for r in cidrella.tree(c)}
assert rows["203.0.113.0/24"]["level"] == "Main subnet"
assert rows["203.0.113.0/26"]["level"] == "Sub-main subnet"
assert rows["203.0.113.16/29"]["level"] == "Smaller subnet"
assert rows["203.0.113.16/29"]["gw"] == "203.0.113.1" and rows["203.0.113.16/29"]["gw_from"] == "203.0.113.0/26"

# ---- gateway rules ----
for gw, word in (("203.0.113.0", "network ID"), ("203.0.113.63", "broadcast"), ("198.51.100.1", "outside"), ("abc", "not an IP")):
    try:
        cidrella.update(c, sub, {"gateway": gw}, U)
        raise AssertionError(gw)
    except ValueError as e:
        assert word in str(e), e

# ---- customers: a name alone makes it active, dated today ----
s16 = rows["203.0.113.16/29"]["id"]
cidrella.update(c, s16, {"customer": "Acme Trading"}, U)
d = cidrella.detail(c, s16)
assert d["status"] == "active" and d["allocated"] == time.strftime("%Y-%m-%d"), d
cidrella.update(c, rows["203.0.113.24/29"]["id"], {"status": "Admin use"}, U)
cidrella.update(c, rows["203.0.113.32/30"]["id"], {"customer": "Old Co", "status": "inactive", "allocated": "29/11/2025"}, U)
assert cidrella.detail(c, rows["203.0.113.32/30"]["id"])["allocated"] == "2025-11-29"
try:
    cidrella.update(c, s16, {"customer": "x", "status": "sleeping"}, U)
    raise AssertionError("bad status")
except ValueError:
    pass

# ---- look up by network ID ----
L = cidrella.lookup(c, "203.0.113.16")
assert L["kind"] == "network_id" and L["results"][0]["customer"] == "Acme Trading", L
L = cidrella.lookup(c, "203.0.113.0")                       # one network ID starts the /28, the /26 and the /24
assert [x["cidr"] for x in L["results"]] == ["203.0.113.0/28", "203.0.113.0/26", "203.0.113.0/24"], L
L = cidrella.lookup(c, "203.0.113.18")
assert L["kind"] == "inside" and L["results"][0]["cidr"] == "203.0.113.16/29", L
assert cidrella.lookup(c, "acme")["results"][0]["cidr"] == "203.0.113.16/29"
assert cidrella.lookup(c, "acme", cust=False)["results"] == []          # can't find customers you can't see
assert cidrella.lookup(c, "203.0.113.16", cust=False)["results"][0]["customer"] == ""

# ---- used / free ----
A = cidrella.list_subnets(c)
st = {s["cidr"]: s["state"] for s in A["subnets"]}
assert st["203.0.113.16/29"] == "used" and st["203.0.113.24/29"] == "used" and st["203.0.113.36/30"] == "free" and st["203.0.113.0/26"] == "split"
gaps = sorted(g["cidr"] for g in A["gaps"])
assert gaps == ["203.0.113.128/25", "203.0.113.48/28", "203.0.113.64/26"], gaps
assert {s["cidr"]: s["given"] for s in A["subnets"]}["203.0.113.0/26"] == 3
assert all(s["customer"] == "" for s in cidrella.list_subnets(c, cust=False)["subnets"])

# ---- divide all free space ----
main = rows["203.0.113.0/24"]["id"]
p = cidrella.pieces(c, main, 26)
assert [x["free"] for x in p["items"]] == [False, True, True, True] and p["next_free"] == "203.0.113.64/26"
assert cidrella.divide(c, main, 26, U)["made"] == 3
assert {s["cidr"] for s in cidrella.list_subnets(c)["subnets"]} >= {"203.0.113.64/26", "203.0.113.128/26", "203.0.113.192/26"}
try:
    cidrella.divide(c, main, 26, U)
    raise AssertionError("nothing left to divide")
except ValueError:
    pass

# ---- spreadsheet with columns, and the export reads back in ----
sheet = "Network ID;Subnet Mask;Customer Name;Allocation Date;Status;Gateway\n203.0.113.64;255.255.255.248;Beta;2026-01-05;Active;\n203.0.113.72;255.255.255.248;;;nonsense;\n203.0.113.80;255.255.255.248;;;;203.0.113.99\n"
r = cidrella.import_csv(c, sheet, U, dry=False)
assert r["added"] == 1 and len(r["problems"]) == 2, r
c.commit()
out = cidrella.export_csv(c).decode("utf-8-sig")
c2 = sqlite3.connect(":memory:")
c2.row_factory = sqlite3.Row
c2.execute("CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT)")
cidrella.init(c2)
r = cidrella.import_csv(c2, out, U, dry=False)
assert r["added"] == c.execute("SELECT COUNT(*) FROM subnets").fetchone()[0] and not r["problems"], r
assert cidrella.lookup(c2, "203.0.113.16")["results"][0]["customer"] == "Acme Trading"

# ---- naming rule, delete, history ----
cidrella.route(c, "POST", ["rules"], {}, {"name_rule": "[A-Z0-9 -]+"}, U, {"edit"})
try:
    cidrella.update(c, sub, {"name": "lower case", "gateway": "203.0.113.1"}, U)
    raise AssertionError("rule")
except ValueError:
    pass
cidrella.route(c, "POST", ["rules"], {}, {"name_rule": ""}, U, {"edit"})
assert cidrella.del_subnet(c, sub, U)["parent"] == main
assert cidrella.detail(c, s16)["path"][-1]["cidr"] == "203.0.113.0/24"      # its smaller subnets moved up
h = [x["msg"] for x in cidrella.route(c, "GET", ["history"], {"target": "203.0.113.16/29"}, {}, U, {"history", "customers"})]
assert any("Acme Trading" in m for m in h), h
c.commit()

# ---- contact details, taking single pieces, older databases ----
old = sqlite3.connect(":memory:"); old.row_factory = sqlite3.Row
old.executescript("""CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE subnets(id INTEGER PRIMARY KEY, cidr TEXT UNIQUE NOT NULL, name TEXT DEFAULT '', gateway TEXT DEFAULT '',
  customer TEXT DEFAULT '', allocated TEXT DEFAULT '', status TEXT DEFAULT '', descr TEXT DEFAULT '', created REAL);
INSERT INTO subnets(cidr,customer) VALUES('192.0.2.0/24','Old Client');""")
cidrella.init(old)                                                    # a database from before contacts gets the new columns
assert cidrella.lookup(old, "192.0.2.0")["results"][0]["contact"] == ""
big = cidrella.add_subnet(c, {"cidr": "192.0.2.0/23"}, U)["id"]
t1 = cidrella.take(c, big, 29, U)
t2 = cidrella.take(c, big, 28, U)
t3 = cidrella.take(c, big, 29, U)
assert (t1["cidr"], t2["cidr"], t3["cidr"]) == ("192.0.2.0/29", "192.0.2.16/28", "192.0.2.8/29"), (t1, t2, t3)   # lowest free spot that fits
assert len([s for s in cidrella.list_subnets(c)["subnets"] if s["parent"] == big]) == 3   # only what was asked for, the rest stays free
cidrella.update(c, t1["id"], {"customer": "Delta Shipping", "contact": "Omar", "phone": "+966 50 000 0000", "email": "noc@delta.example"}, U)
d = cidrella.lookup(c, "192.0.2.0")["results"][0]
assert (d["cidr"], d["contact"], d["email"]) == ("192.0.2.0/29", "Omar", "noc@delta.example"), d
assert cidrella.lookup(c, "omar")["results"][0]["cidr"] == "192.0.2.0/29"            # search finds contacts too
assert cidrella.lookup(c, "192.0.2.0", cust=False)["results"][0]["phone"] == ""      # hidden without the customers tick
try:
    cidrella.update(c, t1["id"], {"customer": "x", "email": "not-an-email"}, U)
    raise AssertionError("bad email")
except ValueError:
    pass
r = cidrella.import_csv(c, "Subnet,Client,Contact Person,Mobile,E-mail\n192.0.3.0/29,Echo Ltd,Sara,0500,sara@echo.example\n", U, dry=False)
assert r["added"] == 1 and cidrella.lookup(c, "192.0.3.0")["results"][0]["phone"] == "0500", r
assert "Omar" in cidrella.export_csv(c).decode("utf-8-sig") and "Omar" not in cidrella.export_csv(c, cust=False).decode("utf-8-sig")
c.commit()

# ---- join pieces back ----
j = cidrella.add_subnet(c, {"cidr": "192.0.4.0/24"}, U)["id"]
cidrella.divide(c, j, 26, U)
q26 = {r["cidr"]: r["id"] for r in cidrella.tree(c) if r["cidr"].startswith("192.0.4.")}
cidrella.divide(c, q26["192.0.4.0/26"], 28, U)
cidrella.update(c, q26["192.0.4.64/26"], {"customer": "Busy Co"}, U)
try:
    cidrella.join(c, "192.0.4.0/24", U)
    raise AssertionError("joined over a client")
except ValueError as e:
    assert "Busy Co" in str(e), e
assert cidrella.join(c, "192.0.4.0/26", U)["removed"] == 4                    # the four /28s go, the /26 stays
assert cidrella.join(c, "192.0.4.128/25", U)["removed"] == 2                  # a half that isn't a saved subnet works too
left = sorted(r["cidr"] for r in cidrella.tree(c) if r["cidr"].startswith("192.0.4."))
assert left == ["192.0.4.0/24", "192.0.4.0/26", "192.0.4.64/26"], left
try:
    cidrella.join(c, "192.0.4.0/26", U)
    raise AssertionError("nothing to join")
except ValueError:
    pass
c.commit()

# ---- review fixes: divide beyond the first 256 slots, IPv6 lists, history hidden from non-customer accounts ----
w = cidrella.add_subnet(c, {"cidr": "10.250.0.0/16"}, U)["id"]
cidrella.take(c, w, 17, U)                                                     # first half taken: free space starts at 10.250.128.0
r1 = cidrella.divide(c, w, 26, U)
assert r1["made"] == 256 and r1["more"], r1                                     # 512 free /26s, made 256 at a time
assert cidrella.divide(c, w, 26, U)["made"] == 256                              # the second click makes the rest (it used to refuse)
try:
    cidrella.divide(c, w, 26, U)
    raise AssertionError("nothing left")
except ValueError:
    pass
r = cidrella.import_csv(c, "2001:db8:100::/48\n2001:db8:200::/48\n2001:db8:300::1/48\n", U, dry=True)
assert r["added"] == 2 and len(r["problems"]) == 1 and "did you mean" in r["problems"][0]["why"], r
h = cidrella.route(c, "GET", ["history"], {"target": "192.0.2.0/29"}, {}, U, {"history"})
assert h and not any("Delta" in x["msg"] or "Omar" in x["msg"] for x in h), h          # no client details without the customers tick
assert any("Delta" in x["msg"] for x in cidrella.route(c, "GET", ["history"], {"target": "192.0.2.0/29"}, {}, U, {"history", "customers"}))
# ---- progress meter: IPs given out, not just divided (giving a piece away used to leave the bar unchanged) ----
m = cidrella.add_subnet(c, {"cidr": "10.251.0.0/24"}, U)["id"]
cidrella.divide(c, m, 26, U)
row = lambda: next(x for x in cidrella.list_subnets(c)["subnets"] if x["id"] == m)
assert row()["used_space"] == "0" and row()["child_space"] == "256"
q = next(x for x in cidrella.list_subnets(c)["subnets"] if x["cidr"] == "10.251.0.64/26")
cidrella.update(c, q["id"], {"customer": "Acme", "status": "active"}, U)
assert row()["used_space"] == "64", row()
cidrella.take(c, q["id"], 28, U)                                               # dividing a given-out block again must not count it twice
assert row()["used_space"] == "64", row()
# ---- audit fixes: one spelling per customer, no "Active" with nobody, given-out blocks stay given out, dates ----
z = cidrella.add_subnet(c, {"cidr": "10.252.0.0/24", "customer": "Zeta  Corp"}, U)["id"]
z2 = cidrella.add_subnet(c, {"cidr": "10.252.1.0/24", "customer": "zeta corp"}, U)["id"]
names = {x["customer"] for x in cidrella.list_subnets(c)["subnets"] if x["id"] in (z, z2)}
assert names == {"Zeta Corp"}, names                                          # case and double spaces join the first spelling
try:
    cidrella.add_subnet(c, {"cidr": "10.252.2.0/24", "status": "active"}, U)
    raise AssertionError("active with nobody")
except ValueError as e:
    assert "needs a customer" in str(e), e
cidrella.add_subnet(c, {"cidr": "10.252.2.0/24", "status": "reserved"}, U)      # reserved without a customer is fine
cidrella.divide(c, z, 26, U)                                                   # Zeta's whole /24 cut into pieces
rows = {x["cidr"]: x for x in cidrella.list_subnets(c)["subnets"]}
assert rows["10.252.0.0/24"]["assigned"] and rows["10.252.0.0/24"]["state"] == "split"
assert rows["10.252.0.64/26"]["held"] and rows["10.252.0.64/26"]["state"] == "used"   # not free for another customer
assert rows["10.252.0.0/24"]["gap_count"] == 0
cidrella.update(c, z2, {"customer": "Zeta Corp", "allocated": ""}, U)            # clearing the date of an existing customer keeps it empty
assert c.execute("SELECT allocated FROM subnets WHERE id=?", (z2,)).fetchone()[0] == ""
r = cidrella.import_csv(c, "network id,mask,customer" + chr(10) + "10.253.0.0,255.255.255.0,Imported Co" + chr(10), U, dry=False)
assert r["added"] == 1 and c.execute("SELECT customer FROM subnets WHERE cidr='10.253.0.0/24'").fetchone()[0] == "Imported Co" and c.execute("SELECT allocated FROM subnets WHERE cidr='10.253.0.0/24'").fetchone()[0] == "", r   # import does not invent dates
c.commit()
print("core checks passed")

# ---- HTTP: accounts and tick boxes ----
srv = server.Server(("127.0.0.1", 0), server.H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{srv.server_address[1]}"


def client():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(op, path, body=None):
    rq = urllib.request.Request(BASE + path, data=None if body is None else json.dumps(body).encode(),
                                headers={"Content-Type": "application/json"})
    try:
        with op.open(rq) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


a = client()
assert call(a, "/api/me")[1]["role"] == "admin"                    # no accounts yet: this PC is admin
assert call(a, "/api/users", {"name": "boss", "password": "longpassword1", "role": "viewer"})[0] == 200
assert call(a, "/api/me")[0] == 401                                 # sign-in is on now
assert call(a, "/api/login", {"user": "boss", "password": "nope"})[0] == 403
assert call(a, "/api/login", {"user": "boss", "password": "longpassword1"})[0] == 200
assert call(a, "/api/me")[1]["role"] == "admin"                     # the first account is always admin
call(a, "/api/users", {"name": "noc", "password": "longpassword2", "role": "viewer", "perms": ["history"]})
v = client()
call(v, "/api/login", {"user": "noc", "password": "longpassword2"})
code, j = call(v, "/api/c/lookup?q=203.0.113.16")
assert code == 200 and j["results"][0]["customer"] == "", j          # no "customers" tick: names hidden
assert call(v, "/api/c/subnets", {"cidr": "10.0.0.0/8"})[0] == 403
assert call(v, "/api/users")[0] == 403
call(a, "/api/users", {"name": "noc", "role": "viewer", "perms": ["edit"]})
assert call(v, "/api/c/lookup?q=203.0.113.16")[1]["results"][0]["customer"] == "Acme Trading"   # edit brings customers with it
assert call(v, "/api/c/subnets", {"cidr": "10.0.0.0/8"})[0] == 200
assert call(v, "/api/c/history")[0] == 403                          # history box no longer ticked
assert call(a, "/api/me")[1]["org"] == ""                            # no organisation name until an admin sets one
assert call(a, "/api/settings", {"org": "AS64500"})[0] == 200
assert call(v, "/api/me")[1]["org"] == "AS64500"
assert call(v, "/api/settings", {"org": "hijack"})[0] == 403
with urllib.request.urlopen(BASE + "/license") as r:                 # readable without signing in
    assert b"GNU GENERAL PUBLIC LICENSE" in r.read()
with urllib.request.urlopen(BASE + "/terms") as r:
    assert b"Created by Sameer Alhindi" in r.read()
p = client()
assert call(p, "/api/register", {"user": "newbie", "password": "longpassword3"})[0] == 200
assert call(p, "/api/login", {"user": "newbie", "password": "longpassword3"})[0] == 403    # waits for approval
call(a, "/api/users", {"name": "newbie", "role": "viewer"})
assert call(p, "/api/login", {"user": "newbie", "password": "longpassword3"})[0] == 200
assert set(call(p, "/api/me")[1]["perms"]) == set(server.VIEWER_DEFAULT)
rq = urllib.request.Request(BASE + "/api/c/subnets", data=b"cidr=1.0.0.0/8", headers={"Content-Type": "application/x-www-form-urlencoded"})
try:
    a.open(rq)
    raise AssertionError("form post accepted")
except urllib.error.HTTPError as e:
    assert e.code == 415
with a.open(BASE + "/api/export.csv") as r:
    assert b"Acme Trading" in r.read()

def upload(op, data=b"MZ" + b"x" * 2_000_000):
    rq = urllib.request.Request(BASE + "/api/update/upload", data=data, headers={"Content-Type": "application/octet-stream"})
    try:
        with op.open(rq) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except OSError:                     # a refused upload is cut off unread, so the reply body can be lost: the code is what counts
            return e.code, {}


assert upload(v)[0] == 403                                          # only admins update
assert upload(client())[0] == 401
code, j = upload(a)
assert code == 400 and "from source" in j["error"], j               # a source copy never swaps itself
server.FROZEN = True
code, j = upload(a, b"MZ" + b"blitzkrieg" * 200_000)
assert code == 400 and "not a CIDRella" in j["error"], j            # someone else's exe is refused before anything is touched
server.FROZEN = False
# ---- standalone: download a backup, start fresh, restore, back to first-time setup ----
def raw(op, path, data):
    rq = urllib.request.Request(BASE + path, data=data, headers={"Content-Type": "application/octet-stream"})
    try:
        with op.open(rq) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


try:
    v.open(BASE + "/api/backup")
    raise AssertionError("viewer downloaded a backup")
except urllib.error.HTTPError as e:
    assert e.code == 403
with a.open(BASE + "/api/backup") as r:
    backup = r.read()
    assert backup.startswith(b"SQLite format 3") and "attachment" in r.headers["Content-Disposition"]
assert call(v, "/api/reset", {"confirm": "START FRESH"})[0] == 403
assert call(a, "/api/reset", {"confirm": "yes"})[0] == 400                       # must type the words
code, j = call(a, "/api/reset", {"confirm": "start fresh", "keep_users": True})
assert code == 200 and os.path.exists(os.path.join(server.BACKUPS, j["backup"])), j
assert call(a, "/api/c/subnets")[1]["subnets"] == [] and call(a, "/api/me")[1]["org"] == ""   # empty, still signed in
assert raw(v, "/api/restore", backup)[0] == 403
assert raw(a, "/api/restore", b"not a database" * 20)[0] == 400
assert raw(a, "/api/restore", backup)[0] == 200
assert any(x["customer"] == "Acme Trading" for x in call(a, "/api/c/subnets")[1]["subnets"])    # everything is back
assert call(a, "/api/me")[1]["org"] == "AS64500"
assert call(a, "/api/reset", {"confirm": "START FRESH"})[0] == 200               # users removed too
assert len(os.listdir(server.BACKUPS)) == 4, os.listdir(server.BACKUPS)      # download, 2x start fresh, restore: none overwritten
me = call(client(), "/api/me")[1]
assert me["role"] == "admin" and not me["auth"], me                               # first-time setup again
srv.shutdown()
print("all CIDRella checks passed")
