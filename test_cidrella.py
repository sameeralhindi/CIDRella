"""CIDRella checks: python test_cidrella.py  (uses a temporary database, never cidrella.db)
Copyright (C) 2026 Sameer Alhindi
This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License
as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
It is distributed WITHOUT ANY WARRANTY; see the LICENSE file for details.  SPDX-License-Identifier: GPL-3.0-or-later
"""
import glob, http.cookiejar, json, os, sqlite3, tempfile, threading, time, urllib.error, urllib.request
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


def refused(fn, word, exc=ValueError):
    try:
        fn()
    except exc as e:
        assert word in str(e), e
        return
    raise AssertionError(f"accepted: {word}")


E = {"edit", "customers", "history"}
# ---- new subnet fields: site, vlan, service, contract, hold until ----
v1 = cidrella.add_subnet(c, {"cidr": "198.18.0.0/16", "name": "Lab"}, U)["id"]
for bad, word in (({"vlan": "0"}, "VLAN"), ({"vlan": "4095"}, "VLAN"), ({"vlan": "x"}, "VLAN"), ({"hold_until": "soon"}, "hold until"), ({"hold_until": "2026-02-30"}, "real date")):
    refused(lambda: cidrella.update(c, v1, bad, U), word)
cidrella.update(c, v1, {"name": "Lab", "site": "Jeddah POP", "vlan": "0120", "service": "Fibre", "contract": "TKT-9", "hold_until": "31/12/2030"}, U)
d = cidrella.detail(c, v1)
assert (d["site"], d["vlan"], d["service"], d["contract"], d["hold_until"]) == ("Jeddah POP", "120", "Fibre", "TKT-9", "2030-12-31"), d
assert cidrella.detail(c, v1, cust=False)["contract"] == "" and cidrella.detail(c, v1, cust=False)["site"] == "Jeddah POP"   # contract is customer data
assert cidrella.lookup(c, "tkt-9")["results"] and not cidrella.lookup(c, "tkt-9", cust=False)["results"]
assert any("contract (hidden)" in x["msg"] for x in cidrella.route(c, "GET", ["history"], {"target": "198.18.0.0/16"}, {}, U, {"history"}))
x = cidrella.export_csv(c).decode("utf-8-sig")
assert x.splitlines()[0].endswith("site,vlan,service,contract,hold until") and "Jeddah POP,120,Fibre,TKT-9,2030-12-31" in x
assert "TKT-9" not in cidrella.export_csv(c, cust=False).decode("utf-8-sig")
c3 = sqlite3.connect(":memory:")
c3.row_factory = sqlite3.Row
c3.execute("CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT)")
cidrella.init(c3)
r = cidrella.import_csv(c3, cidrella.TEMPLATE, U, dry=False)                    # the template imports clean, new columns included
assert r["added"] == 4 and not r["problems"], r
t4 = cidrella.lookup(c3, "203.0.113.16")["results"][0]
assert (t4["site"], t4["vlan"], t4["service"], t4["contract"]) == ("Riyadh POP", "120", "Fibre 100M", "TKT-1042"), t4
assert cidrella.lookup(c3, "203.0.113.24")["results"][0]["hold_until"] == "2027-03-01"
r = cidrella.import_csv(c3, "Subnet,POP,VLAN ID,Product,Ticket,Expires\n198.51.100.0/24,Dammam,77,IPTV,T-1,2031-01-02\n", U, dry=False)
assert r["added"] == 1 and cidrella.lookup(c3, "198.51.100.0/24")["results"][0]["vlan"] == "77", r        # spreadsheet headings people use
assert cidrella.import_csv(c3, "Subnet,VLAN\n198.51.101.0/24,9999\n", U, dry=True)["problems"]
c.commit()

# ---- one record per customer: overlay, upsert, edit, rename ----
o1 = cidrella.add_subnet(c, {"cidr": "198.18.1.0/24", "customer": "Omega Net", "contact": "Lina", "phone": "111", "email": "l@omega.example"}, U)["id"]
o2 = cidrella.add_subnet(c, {"cidr": "198.18.2.0/24", "customer": "omega  net"}, U)["id"]         # a second subnet with no details of its own
assert c.execute("SELECT contact||phone||email FROM subnets WHERE id=?", (o1,)).fetchone()[0] == ""   # kept on the record, not the subnet
assert cidrella.detail(c, o2)["contact"] == "Lina" and cidrella.detail(c, o2, cust=False)["contact"] == ""
cu = cidrella.route(c, "GET", ["customers"], {}, {}, U, {"customers"})
assert cu["Omega Net"] == dict(contact="Lina", phone="111", email="l@omega.example", account="", notes="", subnets=2), cu["Omega Net"]
assert cu["Old Co"]["subnets"] == 1 and cu["Old Co"]["contact"] == ""
refused(lambda: cidrella.route(c, "GET", ["customers"], {}, {}, U, {"history"}), "can't see", PermissionError)
assert cidrella.list_subnets(c)["customers"]["Omega Net"]["contact"] == "Lina" and cidrella.list_subnets(c, cust=False)["customers"] == {}
cidrella.update(c, o2, {"customer": "Omega Net", "phone": "222"}, U)                              # saving a subnet only adds, never blanks the record
cu = cidrella.customers(c)["Omega Net"]
assert (cu["contact"], cu["phone"]) == ("Lina", "222"), cu
refused(lambda: cidrella.route(c, "POST", ["customers"], {}, {"name": "Omega Net", "email": "nope"}, U, E), "email")
cidrella.route(c, "POST", ["customers"], {}, {"name": "omega net", "contact": "Lina K", "phone": "222", "account": "A-77", "notes": "VIP"}, U, E)
assert cidrella.customers(c)["Omega Net"] | {} == dict(contact="Lina K", phone="222", email="", account="A-77", notes="VIP", subnets=2)
refused(lambda: cidrella.route(c, "POST", ["customers"], {}, {"name": "Omega Net", "new_name": "old co"}, U, E), "already exists")
assert cidrella.route(c, "POST", ["customers"], {}, {"name": "Omega Net", "new_name": "Omega Networks", "contact": "Lina K", "account": "A-77"}, U, E)["name"] == "Omega Networks"
assert {r["customer"] for r in cidrella.tree(c) if r["id"] in (o1, o2)} == {"Omega Networks"} and "Omega Net" not in cidrella.customers(c)
assert cidrella.customers(c)["Omega Networks"]["subnets"] == 2 and cidrella.detail(c, o1)["contact"] == "Lina K"
refused(lambda: cidrella.route(c, "POST", ["customers"], {}, {"name": "Nobody At All"}, U, E), "", KeyError)
h = cidrella.route(c, "GET", ["history"], {"target": "customer:Omega Networks"}, {}, U, {"history", "customers"})
assert h and "renamed from 'Omega Net'" in h[-1]["msg"], h
assert not [r for r in cidrella.route(c, "GET", ["history"], {}, {}, U, {"history"}) if r["target"].startswith("customer:")]   # customer names stay hidden
old2 = sqlite3.connect(":memory:"); old2.row_factory = sqlite3.Row                                 # an older database: records are made from the subnets' own details
old2.executescript("""CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE subnets(id INTEGER PRIMARY KEY, cidr TEXT UNIQUE NOT NULL, name TEXT DEFAULT '', gateway TEXT DEFAULT '', customer TEXT DEFAULT '',
  allocated TEXT DEFAULT '', status TEXT DEFAULT '', descr TEXT DEFAULT '', created REAL, contact TEXT DEFAULT '', phone TEXT DEFAULT '', email TEXT DEFAULT '');
INSERT INTO subnets(cidr,customer) VALUES('192.0.2.0/25','Mig Co'),('192.0.2.128/25','mig co');
UPDATE subnets SET phone='555' WHERE cidr='192.0.2.128/25';""")
cidrella.init(old2)
assert cidrella.lookup(old2, "192.0.2.0")["results"][0]["phone"] == "555" and cidrella.customers(old2)["Mig Co"]["subnets"] == 2
c.commit()

# ---- free block finder: best fit, within, never inside a given-out block ----
al = cidrella.add_subnet(c, {"cidr": "198.19.0.0/24"}, U)["id"]
cidrella.divide(c, al, 26, U)
q = {x["cidr"]: x["id"] for x in cidrella.tree(c) if x["cidr"].startswith("198.19.0.")}
cidrella.update(c, q["198.19.0.0/26"], {"customer": "Held Co"}, U)
cidrella.divide(c, q["198.19.0.0/26"], 28, U)                                                    # four /28s inside Held Co's block: not free
cidrella.divide(c, q["198.19.0.64/26"], 28, U)                                                   # four free /28s
A1 = cidrella.allocate(c, {"prefix": 29, "within": al, "customer": "Alloc Co", "contact": "Ann", "site": "Taif"}, U)
assert A1["cidr"] == "198.19.0.64/29", A1                                                       # smallest free space that fits, lowest address, not Held Co's .0/28
d = cidrella.detail(c, A1["id"])
assert (d["customer"], d["status"], d["contact"], d["site"]) == ("Alloc Co", "active", "Ann", "Taif"), d
A2 = cidrella.allocate(c, {"prefix": 29, "within": al}, U)
assert A2["cidr"] == "198.19.0.72/29", A2                                                       # the free /29 left inside the /28 beats every bigger block
before = c.execute("SELECT COUNT(*) FROM subnets").fetchone()[0]
A3 = cidrella.allocate(c, {"prefix": 28, "within": al, "name": "Same size"}, U)
assert A3["cidr"] == "198.19.0.80/28" and A3["id"] == c.execute("SELECT id FROM subnets WHERE cidr='198.19.0.80/28'").fetchone()[0] and c.execute("SELECT COUNT(*) FROM subnets").fetchone()[0] == before, A3   # an existing free /28 is used as it is
A4 = cidrella.allocate(c, {"prefix": 29, "within": q["198.19.0.128/26"]}, U)
assert A4["cidr"] == "198.19.0.128/29", A4                                                      # restricted to one block
refused(lambda: cidrella.allocate(c, {"prefix": 25, "within": al}, U), "no free /25 left in 198.19.0.0/24")
refused(lambda: cidrella.allocate(c, {"prefix": 25, "within": q["198.19.0.128/26"]}, U), "in 198.19.0.128/26")
refused(lambda: cidrella.allocate(c, {"prefix": 33}, U), "pick a size")
refused(lambda: cidrella.allocate(c, {"prefix": 29, "within": q["198.19.0.0/26"]}, U), "no free /29 left")     # inside a given-out block: nothing
refused(lambda: cidrella.allocate(c, {"prefix": 29, "within": 99999}, U), "", KeyError)
c.commit()

# ---- health check ----
cidrella.add_subnet(c, {"cidr": "198.18.3.0/24", "status": "reserved"}, U)
c.execute("UPDATE subnets SET created=? WHERE cidr='198.18.3.0/24'", (time.time() - 100 * 86400,))             # reserved for 100 days
cidrella.add_subnet(c, {"cidr": "198.18.4.0/24", "status": "reserved", "hold_until": "2020-01-01"}, U)         # a hold that ran out (and no "long reserved")
c.execute("INSERT INTO subnets(cidr,status,created) VALUES('198.18.5.0/24','active',?)", (time.time(),))       # older data: active with nobody
cidrella.add_subnet(c, {"cidr": "198.18.6.0/24", "customer": "acme-trading", "contact": "x"}, U)               # looks like "Acme Trading"
cidrella.route(c, "POST", ["rules"], {}, {"name_rule": "[A-Z]+"}, U, {"edit"})
H = {x["kind"]: x for x in cidrella.health(c)}
cidrs = lambda k: {i["cidr"] for i in H[k]["items"]}
assert "203.0.113.32/30" in cidrs("no_contact") and "198.18.6.0/24" not in cidrs("no_contact") and "198.18.1.0/24" not in cidrs("no_contact")
assert {"203.0.113.16/29", "198.18.6.0/24"} <= cidrs("same_customer") and "Acme Trading / acme-trading" in H["same_customer"]["items"][0]["detail"]
assert cidrs("hold_expired") == {"198.18.4.0/24"} and cidrs("long_reserved") == {"198.18.3.0/24"} and cidrs("active_nobody") == {"198.18.5.0/24"}
assert "198.18.0.0/16" in cidrs("name_rule") and H["name_rule"]["count"] == len(H["name_rule"]["items"])
cidrella.route(c, "POST", ["rules"], {}, {"name_rule": ""}, U, {"edit"})
Hn = cidrella.route(c, "GET", ["health"], {}, {}, U, {"history"})
assert {x["kind"] for x in Hn} == {"hold_expired", "long_reserved", "name_rule", "active_nobody"} and all(i["detail"] == "" for x in Hn for i in x["items"])
c.commit()

# ---- addresses ----
S = {"edit", "customers"}
cidrella.route(c, "POST", ["ips"], {}, {"addr": "198.18.1.10", "label": "Omega router", "status": "reserved", "notes": "core"}, U, S)
cidrella.route(c, "POST", ["ips"], {}, {"addr": "198.18.1.2", "label": "gw"}, U, S)
cidrella.route(c, "POST", ["ips"], {}, {"addr": "198.18.1.10", "label": "Omega edge"}, U, S)               # same address again = edit
cidrella.route(c, "POST", ["ips"], {}, {"addr": "198.18.2.7", "label": "other subnet"}, U, S)
L = cidrella.route(c, "GET", ["ips"], {"cidr": "198.18.1.0/24"}, {}, U, S)
assert [(x["addr"], x["label"], x["status"]) for x in L] == [("198.18.1.2", "gw", "used"), ("198.18.1.10", "Omega edge", "used")], L   # sorted as numbers, only this subnet
assert all(x["label"] == "" and x["notes"] == "" for x in cidrella.route(c, "GET", ["ips"], {"cidr": "198.18.1.0/24"}, {}, U, {"history"}))
assert len(cidrella.route(c, "GET", ["ips"], {"cidr": "198.18.0.0/16"}, {}, U, S)) == 3                      # a bigger block lists everything inside
refused(lambda: cidrella.route(c, "POST", ["ips"], {}, {"addr": "8.8.8.8"}, U, S), "not inside")
refused(lambda: cidrella.route(c, "POST", ["ips"], {}, {"addr": "nope"}, U, S), "not an IP")
refused(lambda: cidrella.route(c, "POST", ["ips"], {}, {"addr": "198.18.1.3", "status": "dead"}, U, S), "status")
h = [x["msg"] for x in cidrella.route(c, "GET", ["history"], {"target": "198.18.1.0/24"}, {}, U, {"history", "customers"})]
assert any("198.18.1.10" in m for m in h) and not any("Omega edge" in m for m in h), h              # logged on the smallest subnet, label kept out
cidrella.route(c, "POST", ["ips", "delete"], {}, {"addr": "198.18.1.2"}, U, S)
refused(lambda: cidrella.route(c, "POST", ["ips", "delete"], {}, {"addr": "198.18.1.2"}, U, S), "", KeyError)
assert len(cidrella.route(c, "GET", ["ips"], {"cidr": "198.18.1.0/24"}, {}, U, S)) == 1
refused(lambda: cidrella.route(c, "POST", ["ips"], {}, {"addr": "198.18.1.9"}, U, {"customers"}), "can't change", PermissionError)

# ---- notes journal ----
n1 = cidrella.route(c, "POST", ["notes"], {}, {"cidr": "198.18.1.0/24", "text": "  called, router swapped  "}, "ann", S)["id"]
n2 = cidrella.route(c, "POST", ["notes"], {}, {"cidr": "198.18.1.0/24", "text": "second"}, "bob", S)["id"]
N = cidrella.route(c, "GET", ["notes"], {"cidr": "198.18.1.0/24"}, {}, U, S)
assert [x["text"] for x in N] == ["second", "called, router swapped"] and N[0]["user"] == "bob", N          # newest first
refused(lambda: cidrella.route(c, "GET", ["notes"], {"cidr": "198.18.1.0/24"}, {}, U, {"history"}), "can't see", PermissionError)
refused(lambda: cidrella.route(c, "POST", ["notes"], {}, {"cidr": "198.18.1.0/24", "text": "  "}, U, S), "1 to 2000")
refused(lambda: cidrella.route(c, "POST", ["notes"], {}, {"cidr": "198.18.1.0/24", "text": "x" * 2001}, U, S), "1 to 2000")
refused(lambda: cidrella.route(c, "POST", ["notes"], {}, {"cidr": "198.18.77.0/24", "text": "hi"}, U, S), "not one of your")
refused(lambda: cidrella.route(c, "POST", ["notes", "delete"], {}, {"id": n1}, "bob", S), "your own", PermissionError)
cidrella.route(c, "POST", ["notes", "delete"], {}, {"id": n1}, "ann", S)
cidrella.route(c, "POST", ["notes", "delete"], {}, {"id": n2}, "boss", S | {"admin"})                      # admins may remove anyone's
assert cidrella.route(c, "GET", ["notes"], {"cidr": "198.18.1.0/24"}, {}, U, S) == []
refused(lambda: cidrella.route(c, "POST", ["notes", "delete"], {}, {"id": n2}, "boss", S | {"admin"}), "", KeyError)

# ---- ping check, with a fake pinger ----
real_ping = cidrella.PING
cidrella.PING = lambda ip: ip.endswith((".1", ".5", ".14"))
pg = cidrella.add_subnet(c, {"cidr": "198.18.9.0/28"}, U)["id"]
assert cidrella.detail(c, pg)["ping"] is None
r = cidrella.route(c, "POST", ["subnets", str(pg), "ping"], {}, {}, U, {"edit"})
assert r["alive"] == ["198.18.9.1", "198.18.9.5", "198.18.9.14"] and r["total"] == 14, r              # all usable addresses asked, not the network ID or broadcast
assert cidrella.detail(c, pg)["ping"]["alive"] == r["alive"] and abs(cidrella.detail(c, pg)["ping"]["ts"] - time.time()) < 60
big22 = cidrella.add_subnet(c, {"cidr": "198.18.16.0/22"}, U)["id"]
assert len(cidrella.route(c, "POST", ["subnets", str(big22), "ping"], {}, {}, U, {"edit"})["alive"]) == 4 * 3   # /22 is allowed: .1 .5 .14 in each of its four /24s
big21 = cidrella.add_subnet(c, {"cidr": "198.18.24.0/21"}, U)["id"]
refused(lambda: cidrella.ping_subnet(c, big21), "/22")
refused(lambda: cidrella.ping_subnet(c, cidrella.add_subnet(c, {"cidr": "2001:db8:9::/64"}, U)["id"]), "IPv4")
refused(lambda: cidrella.route(c, "POST", ["subnets", str(pg), "ping"], {}, {}, U, {"customers"}), "can't change", PermissionError)
cidrella.del_subnet(c, pg, U)
assert c.execute("SELECT COUNT(*) FROM pings WHERE cidr='198.18.9.0/28'").fetchone()[0] == 0              # a deleted subnet forgets its ping
cidrella.PING = real_ping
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

# ---- settings: automatic backups, low-space warning; only the keys sent change ----
def sdb(sql):
    x = server.db()
    x.execute(sql)
    x.commit()
    x.close()


assert call(a, "/api/settings", {"warn_pct": 20})[0] == 200 and call(a, "/api/me")[1]["org"] == "AS64500"
st = call(a, "/api/settings")[1]
assert (st["org"], st["backup_auto"], st["backup_keep"], st["warn_pct"], st["backup_dir"]) == ("AS64500", "1", 14, 20, server.BACKUPS), st
assert call(v, "/api/settings")[0] == 403
for bad in ({"backup_keep": 0}, {"backup_keep": 366}, {"backup_keep": "x"}, {"warn_pct": 91}, {"warn_pct": 0}):
    assert call(a, "/api/settings", bad)[0] == 400, bad
open(os.path.join(tmp, "blocker"), "w").close()
assert call(a, "/api/settings", {"backup_dir": os.path.join(tmp, "blocker", "sub")})[0] == 400      # a folder that can't be made
adir = os.path.join(tmp, "auto-backups")
assert call(a, "/api/settings", {"backup_dir": adir, "backup_keep": 2, "backup_auto": True})[0] == 200 and os.path.isdir(adir)
me = call(a, "/api/me")[1]
assert me["warn_pct"] == 20 and me["backup_last"] == 0 and call(v, "/api/me")[1]["warn_pct"] == 20, me
open(os.path.join(adir, "cidrella-2020-01-01-000000-download.db"), "w").close()                  # not an automatic one: never pruned
for d in (1, 2, 3, 4):                                                                          # four older automatic copies
    open(os.path.join(adir, f"cidrella-2020-01-0{d}-000000-auto.db"), "w").close()
sdb("DELETE FROM settings WHERE key='backup_last'")                                              # a day has passed
made = [server.auto_backup()]
assert made[0] and server.auto_backup() is None                                                 # twice in one day: no
assert sorted(os.listdir(adir)) == ["cidrella-2020-01-01-000000-download.db", "cidrella-2020-01-04-000000-auto.db", os.path.basename(made[0])], os.listdir(adir)   # newest 2 kept
assert time.time() - call(a, "/api/me")[1]["backup_last"] < 60
bk = sqlite3.connect(made[-1])
assert bk.execute("SELECT COUNT(*) FROM subnets").fetchone()[0] > 0                              # a real copy
bk.close()
assert call(a, "/api/settings", {"backup_auto": False})[0] == 200
sdb("DELETE FROM settings WHERE key='backup_last'")
assert server.auto_backup() is None                                                             # switched off
call(a, "/api/settings", {"backup_auto": True})
# ---- customers, allocate, health, addresses, notes, ping over HTTP ----
assert call(v, "/api/c/customers")[1]["Acme Trading"]["subnets"] == 1
assert call(v, "/api/c/customers", {"name": "Acme Trading", "contact": "Omar K", "account": "AC-1"})[0] == 200
assert call(v, "/api/c/customers")[1]["Acme Trading"]["contact"] == "Omar K"
assert call(p, "/api/c/customers")[0] == 200 and call(client(), "/api/c/customers")[0] == 401
wid = next(x["id"] for x in call(v, "/api/c/subnets")[1]["subnets"] if x["cidr"] == "198.19.0.0/24")
code, j = call(v, "/api/c/allocate", {"prefix": 30, "within": wid, "customer": "Http Co"})
assert code == 200 and j["cidr"].startswith("198.19.0.") and call(v, "/api/c/lookup?q=" + j["cidr"].split("/")[0])[1]["results"][0]["customer"] == "Http Co", (code, j)
assert call(v, "/api/c/allocate", {"prefix": 8})[0] == 400 and call(p, "/api/c/allocate", {"prefix": 30})[0] == 403
hl = call(v, "/api/c/health")[1]
assert any(x["kind"] == "no_contact" and x["items"] for x in hl)
assert call(v, "/api/c/ips", {"addr": "198.18.1.77", "label": "web"})[0] == 200 and call(v, "/api/c/ips?cidr=198.18.1.0/24")[1][-1]["label"] == "web"
assert call(v, "/api/c/ips/delete", {"addr": "198.18.1.77"})[0] == 200 and call(v, "/api/c/ips/delete", {"addr": "198.18.1.77"})[0] == 404
assert call(v, "/api/c/notes", {"cidr": "198.18.1.0/24", "text": "from noc"})[0] == 200
nid = call(v, "/api/c/notes?cidr=198.18.1.0/24")[1][0]["id"]
assert call(p, "/api/c/notes/delete", {"id": nid})[0] == 403                                    # no edit tick
assert call(a, "/api/c/notes/delete", {"id": nid})[0] == 200                                    # an admin can remove anyone's
sid_ping = call(v, "/api/c/subnets", {"cidr": "198.18.40.0/29"})[1]["id"]
real_ping = cidrella.PING
cidrella.PING = lambda ip: ip == "198.18.40.2"
assert call(v, f"/api/c/subnets/{sid_ping}/ping", {})[1]["alive"] == ["198.18.40.2"] and call(p, f"/api/c/subnets/{sid_ping}/ping", {})[0] == 403
cidrella.PING = real_ping
# ---- read-only API tokens ----
assert call(v, "/api/tokens")[0] == 403 and call(v, "/api/tokens", {"name": "x"})[0] == 403
assert call(a, "/api/tokens", {"name": "  "})[0] == 400
code, j = call(a, "/api/tokens", {"name": "grafana"})
tok, tid = j["token"], j["id"]
assert code == 200 and len(tok) >= 40 and len(tid) == 8
listed = call(a, "/api/tokens")[1]
assert [(x["name"], x["id"], x["last_used"]) for x in listed] == [("grafana", tid, None)] and tok not in json.dumps(listed)
tdb = sqlite3.connect(server.DB)
assert tok not in tdb.execute("SELECT group_concat(hash) FROM tokens").fetchone()[0]             # only a hash is stored
tdb.close()


def bearer(path, body=None, t=None):
    rq = urllib.request.Request(BASE + path, data=None if body is None else json.dumps(body).encode(),
                                headers={"Content-Type": "application/json", "Authorization": "Bearer " + (t or tok)})
    try:
        with urllib.request.urlopen(rq) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


code, body = bearer("/api/c/lookup?q=203.0.113.16")
assert code == 200 and json.loads(body)["results"][0]["customer"] == "Acme Trading"              # reads customers like a viewer
assert bearer("/api/c/subnets")[0] == 200 and bearer("/api/c/history")[0] == 200 and bearer("/api/c/health")[0] == 200
assert b"Acme Trading" in bearer("/api/export.csv")[1]
assert bearer("/api/c/subnets", {"cidr": "9.9.9.0/24"})[0] == 403                              # GET only
assert bearer("/api/c/customers", {"name": "Acme Trading", "contact": "x"})[0] == 403
assert bearer("/api/password", {"old": "a", "new": "bbbbbbbbbb"})[0] == 403 and bearer("/api/tokens", {"name": "more"})[0] == 403
for path in ("/api/me", "/api/users", "/api/tokens", "/api/settings", "/api/backup"):
    assert bearer(path)[0] == 403, path
assert bearer("/api/c/subnets", t="not-a-token")[0] == 401
assert call(a, "/api/tokens")[1][0]["last_used"] is not None
assert call(a, "/api/tokens/delete", {"id": "zzzzzzzz"})[0] == 404 and call(v, "/api/tokens/delete", {"id": tid})[0] == 403
assert call(a, "/api/tokens/delete", {"id": tid})[0] == 200 and bearer("/api/c/subnets")[0] == 401 and call(a, "/api/tokens")[1] == []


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
