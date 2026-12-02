"""CIDRella core: a subnet plan for any network (ISP, campus, data centre).
Main subnets -> sub-main subnets (with a gateway) -> smaller subnets given to customers.
Plain functions over a sqlite connection; server.py does logins and permissions.

Copyright (C) 2026 Sameer Alhindi
This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License
as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
It is distributed WITHOUT ANY WARRANTY; see the LICENSE file for details.  SPDX-License-Identifier: GPL-3.0-or-later
"""
import csv, io, ipaddress, itertools, re, time

STATUSES = {"active": "Active", "inactive": "Inactive", "reserved": "Reserved", "admin": "Admin use"}
FIELDS = ("name", "gateway", "customer", "contact", "phone", "email", "allocated", "status", "descr")
LEVELS = ("Main subnet", "Sub-main subnet", "Smaller subnet")
CUSTOMER_FIELDS = ("customer", "contact", "phone", "email", "allocated")      # hidden from accounts without the "customers" tick box
HIDE = re.compile(r"\b(customer|contact|phone|email|allocated) '.*?'(?: -> '.*?')?(?=[;,)]|$)")    # those fields as history writes them


def init(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS subnets(id INTEGER PRIMARY KEY, cidr TEXT UNIQUE NOT NULL, name TEXT DEFAULT '',
      gateway TEXT DEFAULT '', customer TEXT DEFAULT '', allocated TEXT DEFAULT '', status TEXT DEFAULT '',
      descr TEXT DEFAULT '', created REAL);
    CREATE TABLE IF NOT EXISTS history(ts REAL, user TEXT, target TEXT, msg TEXT);
    CREATE INDEX IF NOT EXISTS history_target ON history(target, ts);""")
    have = {r[1] for r in c.execute("PRAGMA table_info(subnets)")}
    for col in ("contact", "phone", "email"):          # added in 2026.11.30: older databases get the columns on start
        if col not in have:
            c.execute(f"ALTER TABLE subnets ADD COLUMN {col} TEXT DEFAULT ''")


# ---------- subnet math ----------

def net(s):
    """'203.0.113.16/29', '203.0.113.16 255.255.255.248' or '2001:db8::/48' -> ip_network."""
    s = re.sub(r"\s*/\s*|\s+", "/", str(s).strip())
    if "/" not in s:
        raise ValueError(f"'{s}' needs a size too, like {s or '203.0.113.16'}/29 or {s or '203.0.113.16'} 255.255.255.248")
    try:
        return ipaddress.ip_network(s)
    except ValueError:
        try:
            n = ipaddress.ip_network(s, strict=False)
        except ValueError:
            raise ValueError(f"'{s}' is not a valid subnet (try 203.0.113.16/29 or 203.0.113.16 255.255.255.248)")
        raise ValueError(f"{s}: the network ID of that size is {n.network_address}, so did you mean {n}?")


def calc(n):
    small = n.version == 6 or n.prefixlen >= 31          # /31, /32 and IPv6 keep no network ID / broadcast aside
    d = dict(cidr=str(n), version=n.version, network=str(n.network_address), prefix=n.prefixlen, end=str(n[-1]),
             size=str(n.num_addresses), usable=str(n.num_addresses - (0 if small else 2)),   # strings: IPv6 counts overflow JS
             first=str(n[0] if small else n[1]), last=str(n[-1] if small else n[-2]))
    if n.version == 4:
        d.update(mask=str(n.netmask), wildcard=str(n.hostmask), broadcast=None if small else str(n.broadcast_address),
                 span=f"{int(n[0]) & 255} to {int(n[-1]) & 255}" if n.prefixlen >= 24 else f"{n[0]} to {n[-1]}")
    return d


def tree(c):
    """All subnets sorted, each with its smallest containing subnet as parent and its depth (0 = main)."""
    rows = [dict(r) for r in c.execute("SELECT * FROM subnets")]
    for r in rows:
        r["net"] = ipaddress.ip_network(r["cidr"])
    rows.sort(key=lambda r: (r["net"].version, r["net"].network_address, r["net"].prefixlen))
    stack = []                                                     # sorted order puts every container right before its contents
    for r in rows:
        while stack and not (stack[-1]["net"].version == r["net"].version and r["net"].subnet_of(stack[-1]["net"])):
            stack.pop()
        r["parent"], r["depth"] = (stack[-1]["id"] if stack else None), len(stack)
        r["level"] = LEVELS[min(r["depth"], 2)]
        stack.append(r)
    by = {r["id"]: r for r in rows}
    for r in rows:                                                 # gateway: its own, else the nearest bigger subnet's
        p = r
        while p and not p["gateway"]:
            p = by.get(p["parent"])
        r["gw"], r["gw_from"] = (p["gateway"], None if p is r else p["cidr"]) if p else ("", None)
    return rows


def free_blocks(parent, kids):
    free = [parent]
    for k in kids:
        out = []
        for f in free:
            if k.subnet_of(f):
                out.extend(f.address_exclude(k))
            elif not f.subnet_of(k):
                out.append(f)
        free = out
    return sorted(free)


def find(rows, sid):
    s = next((r for r in rows if r["id"] == sid), None)
    if not s:
        raise KeyError(sid)
    return s


def pub(r, cust=True):
    return {k: ("" if not cust and k in CUSTOMER_FIELDS else v) for k, v in r.items() if k != "net"}


def assigned(r):
    return bool(r["status"] or r["customer"])


def list_subnets(c, cust=True):
    """Every subnet with its state ('split' / 'used' / 'free'), plus the gaps not divided out yet (always free)."""
    rows = tree(c)
    by = {r["id"]: r for r in rows}
    children, given, space = {}, {}, {}
    for r in rows:                                   # one pass up the tree (comparing every pair took 12 s at 3,000 subnets)
        children.setdefault(r["parent"], []).append(r)
        if assigned(r):
            p, top = r["parent"], True
            while p:
                given[p] = given.get(p, 0) + 1
                top = top and not assigned(by[p])
                p = by[p]["parent"]
            p = r["parent"]
            while p and top:                         # IPs given out, counted once even when a given-out block is divided again
                space[p] = space.get(p, 0) + r["net"].num_addresses
                p = by[p]["parent"]
    held = {}                                        # inside a block already given to a customer: not free for anyone else
    for r in rows:
        p = by.get(r["parent"])
        held[r["id"]] = bool(p and (assigned(p) or held[p["id"]]))
    out, gaps = [], []
    for r in rows:
        kids = children.get(r["id"], [])
        inner = assigned(r) or held[r["id"]]
        free = free_blocks(r["net"], [k["net"] for k in kids]) if kids else []
        out.append(pub(r, cust) | calc(r["net"]) | dict(
            kids=len(kids), child_space=str(sum(k["net"].num_addresses for k in kids)), given=given.get(r["id"], 0), used_space=str(space.get(r["id"], 0)),
            assigned=assigned(r), held=held[r["id"]], gap_count=0 if inner else len(free),
            gap_space=str(0 if inner else sum(g.num_addresses for g in free)),
            state="split" if kids else "used" if assigned(r) or held[r["id"]] else "free"))
        gaps += [calc(g) | dict(parent=r["id"], gap=True, held=inner, state="used" if inner else "free", depth=r["depth"] + 1, level=LEVELS[min(r["depth"] + 1, 2)])
                 for g in free[:200]]
    return dict(subnets=out, gaps=gaps)


def detail(c, sid, cust=True):
    rows = tree(c)
    s = find(rows, sid)
    n = s["net"]
    base, size, v4 = int(n.network_address), n.num_addresses, n.version == 4
    kids = [r for r in rows if r["parent"] == sid]

    def span(x, kind, **kw):
        off = int(x.network_address) - base
        return calc(x) | dict(kind=kind, start=off / size, frac=x.num_addresses / size, **kw)

    blocks = [span(k["net"], "used" if assigned(k) or any(r["parent"] == k["id"] for r in rows) else "empty",
                   id=k["id"], name=k["name"], customer=k["customer"] if cust else "", status=k["status"]) for k in kids]
    blocks += [span(f, "free") for f in free_blocks(n, [k["net"] for k in kids])[:500]]
    blocks.sort(key=lambda b: b["start"])
    path, p = [], s["parent"]
    while p:
        a = find(rows, p)
        path.insert(0, dict(id=a["id"], cidr=a["cidr"], name=a["name"], level=a["level"]))
        p = a["parent"]
    return pub(s, cust) | calc(n) | dict(blocks=blocks, path=path, kids=len(kids),
                                         coverage=sum(k["net"].num_addresses for k in kids) / size)


def pieces(c, sid, prefix):
    """Preview of dividing a subnet into pieces of one size: which are free."""
    rows = tree(c)
    s = find(rows, sid)
    n = s["net"]
    if not n.prefixlen < prefix <= n.max_prefixlen:
        raise ValueError(f"pick a size between /{n.prefixlen + 1} and /{n.max_prefixlen}")
    kids = [r for r in rows if r["parent"] == sid]
    items = []
    for x in itertools.islice(n.subnets(new_prefix=prefix), 256):
        hit = next((k for k in kids if x.overlaps(k["net"])), None)
        items.append(dict(cidr=str(x), network=str(x.network_address), free=hit is None, taken_by=hit and (hit["name"] or hit["cidr"])))
    fit = next((f for f in free_blocks(n, [k["net"] for k in kids]) if f.prefixlen <= prefix), None)   # lowest free block big enough
    return dict(total=str(2 ** (prefix - n.prefixlen)), items=items,
                next_free=str(next(fit.subnets(new_prefix=prefix))) if fit else None)


def join(c, cidr, user):
    """Undo dividing: remove every subnet inside `cidr` so it is one piece again. Refused while any of them has a client or status."""
    n = net(cidr)
    inside = [r for r in tree(c) if r["net"] != n and r["net"].version == n.version and r["net"].subnet_of(n)]
    busy = [r for r in inside if assigned(r)]
    if busy:
        names = ", ".join(f"{r['cidr']} ({r['customer'] or STATUSES.get(r['status'], r['status'])})" for r in busy[:3])
        raise ValueError(f"can't join: {names}{' and more' if len(busy) > 3 else ''} {'is' if len(busy) == 1 else 'are'} in use - free {'it' if len(busy) == 1 else 'them'} first")
    if not inside:
        raise ValueError(f"{n} isn't divided, nothing to join")
    c.executemany("DELETE FROM subnets WHERE id=?", [(r["id"],) for r in inside])
    log(c, user, str(n), f"joined back into one: removed {len(inside)} smaller subnet{'s' if len(inside) != 1 else ''}")
    return {"removed": len(inside)}


def take(c, sid, prefix, user):
    """Carve just one piece of the chosen size out of a subnet: the lowest free one. The rest stays as it is."""
    s = find(tree(c), sid)
    nxt = pieces(c, sid, prefix)["next_free"]
    if not nxt:
        raise ValueError(f"no free /{prefix} left in {s['cidr']}")
    cur = c.execute("INSERT INTO subnets(cidr,created) VALUES(?,?)", (nxt, time.time()))
    log(c, user, nxt, f"taken out of {s['cidr']}")
    return {"id": cur.lastrowid, "cidr": nxt}


def divide(c, sid, prefix, user):
    """Cut every free part of a subnet into pieces of one size, in one go (at most 256)."""
    rows = tree(c)
    s = find(rows, sid)
    n = s["net"]
    if not n.prefixlen < prefix <= n.max_prefixlen:
        raise ValueError(f"pick a size between /{n.prefixlen + 1} and /{n.max_prefixlen}")
    free, more = [], False
    for f in free_blocks(n, [r["net"] for r in rows if r["parent"] == sid]):    # from the free space itself, not the first 256 slots of the block
        if f.prefixlen <= prefix:
            for x in f.subnets(new_prefix=prefix):
                if len(free) == 256:
                    more = True
                    break
                free.append(str(x))
        if more:
            break
    if not free:
        raise ValueError(f"no free /{prefix} pieces left in {s['cidr']}")
    for cidr in free:
        c.execute("INSERT INTO subnets(cidr,created) VALUES(?,?)", (cidr, time.time()))
    log(c, user, s["cidr"], f"divided into {len(free)} pieces of /{prefix}" + (" (256 at a time: there is more free space)" if more else ""))
    return {"made": len(free), "more": more}


# ---------- records + validation ----------

def text(b, k):
    return str(b.get(k) or "").strip()[:200]


def setting(c, k):
    r = c.execute("SELECT value FROM settings WHERE key=?", (k,)).fetchone()
    return r[0] if r else ""


def log(c, user, target, msg):
    c.execute("INSERT INTO history VALUES(?,?,?,?)", (time.time(), user, target, msg))


STATUS_WORDS = {"": "", "free": "", "active": "active", "used": "active", "in use": "active", "assigned": "active",
                "inactive": "inactive", "disabled": "inactive", "suspended": "inactive", "reserved": "reserved", "reserve": "reserved",
                "admin": "admin", "admin use": "admin", "admin-use": "admin", "admin_use": "admin", "internal": "admin"}


def fields(c, b, n, stamp=True):
    d = {k: text(b, k) for k in FIELDS}
    if d["customer"]:                                # one spelling per customer: "acme  co" joins an existing "Acme Co"
        d["customer"] = " ".join(d["customer"].split())
        same = c.execute("SELECT customer FROM subnets WHERE customer=? COLLATE NOCASE LIMIT 1", (d["customer"],)).fetchone()
        if same:
            d["customer"] = same[0]
    rx = setting(c, "name_rule")
    if rx and d["name"] and not re.fullmatch(rx, d["name"]):
        raise ValueError(f"name '{d['name']}' breaks the naming rule {rx}")
    if d["gateway"]:
        try:
            g = ipaddress.ip_address(d["gateway"])
        except ValueError:
            raise ValueError(f"gateway '{d['gateway']}' is not an IP address")
        if g not in n:
            raise ValueError(f"gateway {g} is outside {n} ({n[0]} to {n[-1]})")
        if n.version == 4 and n.prefixlen < 31 and g in (n.network_address, n.broadcast_address):
            raise ValueError(f"gateway {g} is the {'network ID' if g == n.network_address else 'broadcast'} of {n}, pick another address")
        d["gateway"] = str(g)
    if d["email"] and not re.fullmatch(r"[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+", d["email"]):
        raise ValueError(f"'{d['email']}' doesn't look like an email address")
    st = STATUS_WORDS.get(d["status"].lower(), d["status"].lower())
    if st not in STATUSES and st:
        raise ValueError(f"status must be one of: {', '.join(STATUSES.values())}")
    d["status"] = st or ("active" if d["customer"] else "")   # a customer with no status is an active customer
    if d["allocated"]:
        m = re.fullmatch(r"(\d{4})-(\d{1,2})-(\d{1,2})", d["allocated"]) or re.fullmatch(r"(\d{1,2})[/.](\d{1,2})[/.](\d{4})", d["allocated"])
        if not m:
            raise ValueError(f"allocation date '{d['allocated']}': use YYYY-MM-DD, e.g. 2026-11-29")
        y, mo, dd = (m[1], m[2], m[3]) if len(m[1]) == 4 else (m[3], m[2], m[1])    # 29/11/2026 is day/month/year
        try:
            d["allocated"] = time.strftime("%Y-%m-%d", time.strptime(f"{y}-{mo}-{dd}", "%Y-%m-%d"))
        except ValueError:
            raise ValueError(f"allocation date '{d['allocated']}' is not a real date")
    elif d["customer"] and stamp:                    # only a new allocation gets today's date
        d["allocated"] = time.strftime("%Y-%m-%d")
    return d


def nobody(d):
    if d["status"] in ("active", "inactive") and not d["customer"]:
        raise ValueError(f"'{STATUSES[d['status']]}' needs a customer: give it to a customer first (or use Reserved / Admin use)")


def add_subnet(c, b, user, history=True, stamp=True):
    n = net(b.get("cidr", ""))
    d = fields(c, b, n, stamp)
    nobody(d)
    try:
        cur = c.execute(f"INSERT INTO subnets(cidr,created,{','.join(d)}) VALUES(?,?{',?' * len(d)})", (str(n), time.time(), *d.values()))
    except Exception as e:
        if "UNIQUE" in str(e):
            raise ValueError(f"{n} already exists")
        raise
    if history:
        log(c, user, str(n), "created" + "".join(f", {k} '{v}'" for k, v in d.items() if v))
    return {"id": cur.lastrowid}


def update(c, sid, b, user, cust=True):
    old = c.execute("SELECT * FROM subnets WHERE id=?", (sid,)).fetchone()
    if not old:
        raise KeyError(sid)
    new = fields(c, b if cust else {**b, **{k: old[k] for k in CUSTOMER_FIELDS}}, ipaddress.ip_network(old["cidr"]), stamp=not old["customer"])
    if new["status"] != (old["status"] or "") or old["customer"]:   # old rows already "active with nobody" can still be renamed
        nobody(new)
    c.execute(f"UPDATE subnets SET {', '.join(f + '=?' for f in new)} WHERE id=?", (*new.values(), sid))
    changes = [f"{k} '{old[k]}' -> '{v}'" for k, v in new.items() if (old[k] or "") != v]
    if changes:
        log(c, user, old["cidr"], "; ".join(changes))
    return {"ok": True}


def del_subnet(c, sid, user):
    rows = tree(c)
    s = find(rows, sid)
    c.execute("DELETE FROM subnets WHERE id=?", (sid,))
    log(c, user, s["cidr"], "deleted" + (f" (was {s['name']})" if s["name"] else "") + (f", customer '{s['customer']}'" if s["customer"] else ""))
    return {"ok": True, "parent": s["parent"]}


def lookup(c, q, cust=True):
    """Network ID (or any IP inside) -> the subnets and their customers. Otherwise searches names, customers and notes."""
    q = q.strip()
    if not q:
        return dict(kind="none", results=[])
    rows = tree(c)
    out = lambda rs: [pub(r, cust) | calc(r["net"]) for r in rs][:200]
    try:
        n = net(q) if re.search(r"[/\s]", q) else None
    except ValueError:
        n = None
    if n:
        return dict(kind="subnet", results=out([r for r in rows if r["net"] == n]))
    try:
        ip = ipaddress.ip_address(q)
    except ValueError:
        ql = q.lower()
        keys = ("name", "descr", "gateway", *(CUSTOMER_FIELDS if cust else ()))
        return dict(kind="text", results=out([r for r in rows if any(ql in str(r[k] or "").lower() for k in keys)]))
    exact = sorted([r for r in rows if r["net"].network_address == ip], key=lambda r: -r["net"].prefixlen)
    if exact:                                                       # one network ID can start a main, a sub-main and a smaller subnet
        return dict(kind="network_id", results=out(exact))
    inside = sorted([r for r in rows if ip in r["net"]], key=lambda r: -r["net"].prefixlen)
    return dict(kind="inside", results=out(inside[:1]))


# ---------- spreadsheets ----------

def export_csv(c, cust=True):
    f = io.StringIO()
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["subnet", "level", "network id", "mask", "range", "ips", "name", "gateway", "customer", "contact", "phone", "email",
                "allocated", "status", "notes"])
    for r in tree(c):
        k = calc(r["net"])
        w.writerow([r["cidr"], r["level"], k["network"], k.get("mask", "/" + str(k["prefix"])), f"{r['net'][0]} - {r['net'][-1]}", k["size"],
                    r["name"], r["gateway"], *(r[f] if cust else "" for f in ("customer", "contact", "phone", "email", "allocated")),
                    STATUSES.get(r["status"], ""), r["descr"]])
    return f.getvalue().encode("utf-8-sig")       # BOM so Excel reads names right


TEMPLATE = ("network id,mask,name,gateway,customer,contact,phone,email,allocated,status,notes\n"
            "203.0.113.0,255.255.255.0,Main block,,,,,,,,\n"
            "203.0.113.0,255.255.255.192,Sub-main A,203.0.113.1,,,,,,,\n"
            "203.0.113.16,255.255.255.248,,,Acme Trading,Omar,+966 50 000 0000,noc@acme.example,2026-11-01,active,\n"
            "203.0.113.24,255.255.255.248,,,,,,,,reserved,keep for the new tower\n")

# spreadsheet headings people actually use -> our field
ALIASES = {"cidr": ("subnet", "block", "cidr", "prefix", "subnet/mask", "range/prefix"),
           "netid": ("network id", "network", "network address", "net id", "networkid", "network_id", "ip", "ip address", "address", "start"),
           "mask": ("mask", "subnet mask", "netmask", "net mask", "size", "prefix length"),
           "name": ("name", "subnet name", "label"), "gateway": ("gateway", "gw", "default gateway", "router"),
           "customer": ("customer", "customer name", "client", "client name", "company", "assigned to"),
           "contact": ("contact", "contact person", "contact name", "person", "attention"),
           "phone": ("phone", "phone number", "mobile", "tel", "telephone", "contact number", "cell"),
           "email": ("email", "e-mail", "mail", "email address", "contact email"),
           "allocated": ("allocated", "allocation date", "date", "allocated on", "assigned on", "since"),
           "status": ("status", "state", "use"), "descr": ("notes", "note", "descr", "description", "comment", "comments")}
LINE = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s*(?:/\s*(\d{1,2})\b|\s+(\d+\.\d+\.\d+\.\d+))")   # "203.0.113.0 255.255.255.240 ..." or ".../28"


def read_sheet(data):
    """CSV / pasted Excel / plain notes -> list of (row number, {field: value})."""
    data = data.lstrip("﻿").replace("\r\n", "\n").replace("\r", "\n")
    first = data.split("\n", 1)[0]
    delim = max(",;\t", key=first.count)            # Excel pastes tabs; some regional Excels save with semicolons
    rows = list(csv.reader(io.StringIO(data), delimiter=delim))
    if not rows:
        raise ValueError("the file is empty")
    look = {a: f for f, names in ALIASES.items() for a in names}
    head = [look.get(h.strip().lower()) for h in rows[0]]
    if "cidr" not in head and "netid" not in head:
        # no column names: read plain notes, one subnet per line ("203.0.113.0 255.255.255.240 (0 to 15) 16 ips")
        out = []
        for n, line in enumerate(data.split("\n"), 1):
            m = LINE.search(line)
            if m:
                out.append((n, {"cidr": f"{m[1]}/{m[2] or m[3]}"}))
            elif "/" in line.split()[0] if line.strip() else False:
                out.append((n, {"cidr": line.split()[0]}))      # IPv6 like 2001:db8::/48: add_subnet checks it and explains any mistake
            elif line.strip():
                out.append((n, {}))                     # reported back as "no subnet in this row", so typos don't vanish
        if not any(d for _, d in out):
            raise ValueError("couldn't find any subnets: give the first row column names (download the template) "
                             "or paste lines like 203.0.113.0 255.255.255.240")
        return out
    out = []
    for n, r in enumerate(rows[1:], 2):
        if any(x.strip() for x in r):
            d = {}
            for f, v in zip(head, r):
                if f and (v.strip() or f not in d):      # two columns meaning the same thing: an empty one must not wipe the other
                    d[f] = v.strip()
            if not d.get("cidr") and d.get("netid"):
                d["cidr"] = d["netid"] if re.search(r"[/\s]", d["netid"]) else f"{d['netid']}/{d.get('mask', '').lstrip('/')}"
            out.append((n, d))
    return out


def import_csv(c, data, user, dry=True):
    """dry=True checks everything and saves nothing."""
    rows = read_sheet(data)
    if len(rows) > 20000:
        raise ValueError("more than 20,000 rows: split the file")
    rep = dict(dry=dry, added=0, skipped=[], problems=[])
    c.execute("SAVEPOINT cidrella_import")
    try:
        for n, r in rows:
            try:
                if not r.get("cidr"):
                    raise ValueError("no subnet in this row")
                add_subnet(c, r, user, history=False, stamp=False)
                rep["added"] += 1
            except ValueError as e:
                (rep["skipped"] if "already exists" in str(e) else rep["problems"]).append(dict(row=n, why=str(e)))
        if not dry and rep["added"]:
            log(c, user, "import", f"imported {rep['added']} subnets ({len(rep['skipped'])} already there, {len(rep['problems'])} rows with problems)")
    except Exception:
        c.execute("ROLLBACK TO cidrella_import")
        c.execute("RELEASE cidrella_import")
        raise
    c.execute("ROLLBACK TO cidrella_import" if dry else "RELEASE cidrella_import")
    if dry:
        c.execute("RELEASE cidrella_import")
    return rep


# ---------- routing (server.py checked the user may look; perms says what else they may do) ----------

def route(c, method, p, q, b, user, perms):
    cust = "customers" in perms
    if method == "POST" and "edit" not in perms:
        raise PermissionError("your account can't change subnets")
    if p == ["calc"]:
        try:
            return calc(ipaddress.ip_network(re.sub(r"\s*/\s*|\s+", "/", q.get("cidr", "").strip()), strict=False))
        except ValueError:
            raise ValueError("type something like 203.0.113.0/28 or 203.0.113.0 255.255.255.240")
    if p == ["subnets"]:
        return list_subnets(c, cust) if method == "GET" else add_subnet(c, b, user)
    if p[:1] == ["subnets"] and len(p) >= 2:
        sid = int(p[1])
        if p[2:] == ["pieces"]:
            return pieces(c, sid, int(q.get("prefix", 0)))
        if p[2:] == ["divide"] and method == "POST":
            return divide(c, sid, int(b.get("prefix", 0)), user)
        if p[2:] == ["take"] and method == "POST":
            return take(c, sid, int(b.get("prefix", 0)), user)
        if p[2:] == ["delete"] and method == "POST":
            return del_subnet(c, sid, user)
        if len(p) == 2:
            return detail(c, sid, cust) if method == "GET" else update(c, sid, b, user, cust)
    if p == ["lookup"]:
        return lookup(c, q.get("q", ""), cust)
    if p == ["join"] and method == "POST":
        return join(c, text(b, "cidr"), user)
    if p == ["import"] and method == "POST":
        return import_csv(c, str(b.get("csv") or ""), user, dry=bool(b.get("dry", True)))
    if p == ["history"]:
        if "history" not in perms:
            raise PermissionError("your account can't see the history")
        sql, args = "SELECT * FROM history", []
        if q.get("target"):
            sql, args = sql + " WHERE target=?", [q["target"]]
        rows = [dict(r) for r in c.execute(sql + " ORDER BY ts DESC LIMIT ?", (*args, min(int(q.get("limit", 200)), 2000)))]
        if not cust:                                    # the log quotes client details: blank them for accounts that may not see clients
            for r in rows:
                r["msg"] = HIDE.sub(r"\1 (hidden)", r["msg"])
        return rows
    if p == ["rules"]:
        if method == "GET":
            return {"name_rule": setting(c, "name_rule")}
        try:
            re.compile(text(b, "name_rule"))
        except re.error as e:
            raise ValueError(f"not a valid pattern ({e})")
        c.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", ("name_rule", text(b, "name_rule")))
        log(c, user, "naming rule", f"set to '{text(b, 'name_rule')}'")
        return {"ok": True}
    return None
