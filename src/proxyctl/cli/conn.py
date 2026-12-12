"""conn list|add|import-config|remove|rename|show|export, the list/add/remove shortcuts, use."""
import json
import os
import sys

from proxyctl import links
from proxyctl.cli.common import (
    Fail,
    add_parser,
    change,
    cols,
    fit,
    groups,
    in_use,
    kind,
    load_state,
    numbered,
    resolve,
    route_text,
    test_text,
    warn_dangling,
)
from proxyctl.cli.status import header
from proxyctl.model import Connection, Origin, new_name
from proxyctl.sources.coreconfig import ConfigError, outbounds_for


def report_skipped(out, skipped):
    for why, count in skipped.items():
        out.say(f"skipped {count}: {why}")


# ---------- list ----------

def cmd_list(ctx, args, out):
    state = load_state(ctx)
    current, _ = in_use(ctx, state)
    if out.as_json:
        out.json([{"number": i, "name": c.name, "remark": c.remark, "kind": kind(c),
                   "origin": c.origin.to_dict(), "test": c.test.to_dict() if c.test else None,
                   "in_use": c.name == current}
                  for i, c in enumerate(numbered(state), 1)])
        return
    header(ctx, state, out)
    conns = state.connections
    if not conns:
        return
    kw = max(len(kind(c)) for c in conns)
    res = max(len(test_text(c.test)) for c in conns)
    nw = max(8, min(max(len(c.name) for c in conns), cols() - 7 - kw - 2 - res - 2))
    i = 0
    for title, cs in groups(state):
        if not cs:
            if title.startswith("subscription "):
                out.say(fit(f"{title}: no connections; fetch them with: proxyctl sub update "
                            f"{title[13:]}"))
            continue
        out.say(fit(f"{title} ({len(cs)}):"))
        for c in cs:
            i += 1
            mark = out.green("*") if c.name == current else " "
            res_text = test_text(c.test)
            if c.test and not c.test.ok:
                res_text = out.red(res_text)
            out.say(f" {mark}{i:>3}  {fit(c.name, nw):<{nw}}  {kind(c):<{kw}}  {res_text}"
                    .rstrip())
    if current:
        out.say(fit("* traffic goes through this one now. Use a name or number with use, "
                    "remove, test."))


# ---------- add ----------

def read_links(items):
    if items == ["-"]:
        items = sys.stdin.read().split()
    return [x.strip() for x in items if "://" in x]


def cmd_add(ctx, args, out):
    link_list = read_links(args.links)
    if not link_list:
        raise Fail("no share links given")
    def fn(state):
        added, skipped = links.add_to_state(state, link_list, Origin("link"), ctx.core.supports,
                                            args.name if len(link_list) == 1 else None)
        report_skipped(out, skipped)
        if not added:
            raise Fail("nothing added")
        return ["added: " + ", ".join(added)]

    change(ctx, out, fn)


def cmd_import_config(ctx, args, out):
    try:
        if args.file == "-":
            text = sys.stdin.read()
        else:
            with open(os.path.expanduser(args.file), encoding="utf-8") as f:
                text = f.read()
    except OSError as e:
        raise Fail(f"can't read {args.file}: {e.strerror}") from None
    try:
        cfg = json.loads(text)
    except ValueError:
        raise Fail("that isn't JSON") from None
    try:
        obs = outbounds_for(cfg, args.tag)
    except ConfigError as e:
        raise Fail(str(e)) from None

    def fn(state):
        conn = Connection("x", raw=obs, raw_core=ctx.core.kind, origin=Origin("config"))
        for c in state.connections:
            if c.ident() == conn.ident():
                raise Fail(f"that server is already there as {c.name}")
        conn.name = new_name(args.name or "config", conn.protocol(), set(state.names()))
        conn.remark = args.name or ""
        state.connections.append(conn)
        extra = f", via {len(obs) - 1} more" if len(obs) > 1 else ""
        return [f"added: {conn.name} ({conn.protocol()}{extra})"]

    change(ctx, out, fn)


# ---------- remove, rename ----------

def cmd_remove(ctx, args, out):
    def fn(state):
        names = resolve(state, args.names)
        if len(set(names)) == len(state.connections) and ctx.settings.managed:
            raise Fail("that would leave no connections; add another one first")
        gone = state.remove(names)
        lines = [f"unpinned port {p} (it went through {n})" for p, n in sorted(gone.items())]
        return lines + ["removed: " + ", ".join(dict.fromkeys(names))]

    state = change(ctx, out, fn)
    warn_dangling(state, out)


def cmd_rename(ctx, args, out):
    def fn(state):
        old = resolve(state, [args.old])[0]
        state.rename(old, args.new)
        return [f"renamed: {old} -> {args.new}"]

    change(ctx, out, fn)


# ---------- show, export ----------

def cmd_show(ctx, args, out):
    state = load_state(ctx)
    name = resolve(state, [args.name])[0]
    c = state.get(name)
    pins = sorted(p for p, n in state.pins.items() if n == name)
    routes = [i for i, r in enumerate(state.routes, 1) if r.via == name]
    origin = c.origin.kind + (f" {c.origin.ref}" if c.origin.ref else "")
    if out.as_json:
        out.json({"name": c.name, "remark": c.remark, "kind": kind(c), "origin": origin,
                  "test": c.test.to_dict() if c.test else None, "pins": pins, "routes": routes,
                  "active": state.active == name})
        return
    ok, why = (ctx.core.supports(c.endpoint) if c.endpoint else (True, None))
    out.say(f"name:    {c.name}", f"remark:  {c.remark or '-'}", f"kind:    {kind(c)}",
            f"origin:  {origin}")
    if not ok:
        out.say(f"usable:  no ({why})")
    if c.test:
        out.say(f"test:    {test_text(c.test, pad=False)}" + (f" at {c.test.at}"
                                                                if c.test.at else ""))
    if state.active == name:
        out.say("active:  yes (proxyctl use)")
    if pins:
        out.say("pinned:  " + ", ".join(f"127.0.0.1:{p}" for p in pins))
    for i in routes:
        out.say(fit(f"route {i}: {route_text(state, state.routes[i - 1])}"))


def cmd_export(ctx, args, out):
    if not sys.stdout.isatty():
        raise Fail("export prints a secret link, so it only writes to a terminal")
    state = load_state(ctx)
    c = state.get(resolve(state, [args.name])[0])
    if c.endpoint is None:
        raise Fail("this one came from a core config, so it has no share link")
    print(links.to_link(c.endpoint, c.remark))


# ---------- use ----------

def cmd_use(ctx, args, out):
    from proxyctl.cli.status import show_active
    name = args.name
    if name is None:
        cmd_list(ctx, args, out)
        if not sys.stdin.isatty():
            raise Fail("say which: proxyctl use NUMBER, NAME or auto")
        try:
            name = input("number, name or auto (Enter keeps it as it is): ").strip()
        except EOFError:
            name = ""
        if not name:
            out.say("nothing changed")
            return
    def fn(state):
        state.active = "auto" if name == "auto" else resolve(state, [name])[0]

    state = load_state(ctx)
    target = "auto" if name == "auto" else resolve(state, [name])[0]
    if state.active == target:
        out.say("that is already the setting")
    else:
        state = change(ctx, out, fn)
    show_active(ctx, state, out, wait=15 if target == "auto" else 0)


# ---------- parser ----------

def register(sp):
    conn = add_parser(sp, "conn", "connections: list, add, import-config, remove, rename, show, "
                      "export", examples=["proxyctl conn list",
                                          "proxyctl conn add 'vless://...#de-1'",
                                          "proxyctl conn rename de-1 de-fast"])
    csp = conn.add_subparsers(dest="action", metavar="ACTION", required=True)
    for parent in (csp, sp):   # conn list/add/remove, and the list/add/remove shortcuts
        p = add_parser(parent, "list", "connections, numbered and grouped, without secrets",
                       examples=["proxyctl list", "proxyctl list --json"])
        p.set_defaults(fn=cmd_list)
        p = add_parser(parent, "add", "add share links (vless, vmess, trojan, ss); '-' reads "
                       "them from stdin", examples=["proxyctl add 'vless://...#de-1'",
                                                    "proxyctl add - < links.txt"])
        p.add_argument("links", nargs="+", metavar="LINK")
        p.add_argument("--name", help="name for a single link (default: its remark)")
        p.set_defaults(fn=cmd_add)
        p = add_parser(parent, "remove", "remove connections by name or list number; their "
                       "pinned ports go too, their routes block",
                       examples=["proxyctl remove de-1", "proxyctl remove 3 4"])
        p.add_argument("names", nargs="+", metavar="N")
        p.set_defaults(fn=cmd_remove)
    p = add_parser(csp, "import-config", "add the connection from a core config file (for "
                   "example v2rayN's); '-' reads stdin",
                   examples=["proxyctl conn import-config config.json --name office"])
    p.add_argument("file")
    p.add_argument("--tag", default="proxy", help="outbound to take (default: %(default)s)")
    p.add_argument("--name", help="name for the connection (default: config)")
    p.set_defaults(fn=cmd_import_config)
    p = add_parser(csp, "rename", "rename a connection; routes, pins and use follow it",
                   examples=["proxyctl conn rename 3 de-fast"])
    p.add_argument("old", metavar="OLD")
    p.add_argument("new", metavar="NEW")
    p.set_defaults(fn=cmd_rename)
    p = add_parser(csp, "show", "one connection: kind, origin, last test, routes and pins "
                   "(no address or key)", examples=["proxyctl conn show de-1"])
    p.add_argument("name", metavar="N")
    p.set_defaults(fn=cmd_show)
    p = add_parser(csp, "export", "print a connection's share link (only to a terminal)",
                   examples=["proxyctl conn export de-1"])
    p.add_argument("name", metavar="N")
    p.set_defaults(fn=cmd_export)

    p = add_parser(sp, "use", "send traffic through one connection, or 'auto' (the fastest); "
                   "without an argument, pick from a menu",
                   examples=["proxyctl use de-1", "proxyctl use 3", "proxyctl use auto"])
    p.add_argument("name", nargs="?", metavar="NAME|auto")
    p.set_defaults(fn=cmd_use)
