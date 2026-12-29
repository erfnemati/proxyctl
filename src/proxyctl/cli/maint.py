"""core, geo, sub, test and update: everything that downloads or measures."""
import contextlib
import os

from proxyctl import autoupdate, geo, pipeline, probe, subscriptions, updates
from proxyctl.cli.common import (
    SAFE_ERRORS,
    Fail,
    add_parser,
    change,
    cols,
    fit,
    in_use,
    load_state,
    need_root,
    numbered,
    resolve,
    test_text,
    warn_dangling,
)
from proxyctl.model import GEO_SOURCE_RE, Subscription, name_ok, slug, unpinned_lines


def _save_after(ctx, out, fn):
    """Under the lock: load, let fn change the state (it may restart the core), save."""
    need_root(ctx)
    with ctx.store.locked():
        state = ctx.store.load()
        lines = fn(state) or []
        ctx.store.save(state)
    for line in lines:
        out.say(*str(line).splitlines())
    return state


# ---------- core ----------

def cmd_core_list(ctx, args, out):
    core = ctx.core
    cur, prev = core.linked_version(), core.linked_version("previous")
    vs = core.versions()
    if out.as_json:
        out.json({"kind": core.kind, "versions": vs, "current": cur, "previous": prev})
        return
    if not vs:
        out.say(f"{core.kind}: not installed (proxyctl core install)")
    for v in vs:
        mark = " (current)" if v == cur else " (previous)" if v == prev else ""
        out.say(f"{core.kind} {v}{mark}")


def cmd_core_install(ctx, args, out):
    if args.from_file:
        try:
            with open(os.path.expanduser(args.from_file), "rb") as f:
                data = f.read()
        except OSError as e:
            raise Fail(f"can't read {args.from_file}: {e.strerror}") from None
        _save_after(ctx, out, lambda s: [updates.install_core(ctx, s, data, force=args.force)])
        return
    if ctx.core.installed() and not args.force:
        out.say(f"{ctx.core.kind} {ctx.core.linked_version()} is installed; "
                "use proxyctl core update for a newer one")
        return
    _save_after(ctx, out, lambda s: [updates.update_core(ctx, s, force=True)])


def cmd_core_update(ctx, args, out):
    if not ctx.core.installed():
        raise Fail("the core is not installed yet (proxyctl core install)")
    _save_after(ctx, out, lambda s: [updates.update_core(ctx, s, force=args.force)])


def cmd_core_rollback(ctx, args, out):
    need_root(ctx)
    with ctx.store.locked():
        out.say(updates.rollback_core(ctx))


# ---------- geo ----------

def cmd_geo_list(ctx, args, out):
    state = load_state(ctx)
    rows = []
    for name in sorted(set(state.geo) | {"default"}):
        src = state.geo.get(name)
        for kind in geo.KINDS:
            path = os.path.join(ctx.paths.geo, geo.file_name(kind, name))
            gf = getattr(src, kind) if src else None
            try:
                count = len(geo.categories(path))
            except geo.GeoError:
                count = None
            rows.append({"source": name, "kind": kind, "file": os.path.basename(path),
                         "version": gf.version if gf else None,
                         "url": bool(updates.geo_url(ctx, name, kind, gf)),
                         "categories": count})
    if out.as_json:
        out.json(rows)
        return
    for r in rows:
        state_text = (f"{r['categories']} lists" if r["categories"] is not None else
                      out.red("missing"))
        out.say(fit(f"{r['source']:<10} {r['kind']:<8} {state_text:<12} "
                    f"{r['version'] or '-'}" + ("" if r["url"] else "  (no update URL)")))


def _checked_geo_name(name):
    if not GEO_SOURCE_RE.fullmatch(name):
        raise Fail("a geo source name is lower-case letters, digits, '_' and '-'")
    return name


def cmd_geo_add(ctx, args, out):
    name = _checked_geo_name(args.name)
    if not args.geosite and not args.geoip:
        raise Fail("give --geosite and/or --geoip (a URL or a file)")
    _save_after(ctx, out, lambda s: updates.install_geo(
        ctx, s, name, {"geosite": args.geosite, "geoip": args.geoip}, force=True))


def cmd_geo_update(ctx, args, out):
    _save_after(ctx, out, lambda s: updates.update_geo(
        ctx, s, [args.name] if args.name else None, force=args.force))


def cmd_geo_remove(ctx, args, out):
    _save_after(ctx, out, lambda s: updates.remove_geo(ctx, s, args.name) or
                [f"removed geo source {args.name}"])


def cmd_geo_search(ctx, args, out):
    state = load_state(ctx)
    paths = {n: os.path.join(ctx.paths.geo, geo.file_name("geosite", n))
             for n in set(state.geo) | {"default"}}
    found = geo.search(paths, args.word)
    if out.as_json:
        out.json([{"source": s, "category": c} for s, c in found])
        return
    if not found:
        out.say(f"no geosite category contains '{args.word}'")
    for s, c in found:
        out.say(f"geosite:{c}" if s == "default" else f"geosite:{s}:{c}")


# ---------- subscriptions ----------

def cmd_sub_list(ctx, args, out):
    state = load_state(ctx)
    rows = {n: [c.name for c in state.from_origin("sub", n)] for n in state.subscriptions}
    if out.as_json:
        out.json([{"name": n, "connections": cs} for n, cs in rows.items()])
        return
    if not rows:
        out.say("no subscriptions; add one with: proxyctl sub add URL --name NAME")
    for n, cs in rows.items():
        out.say(fit(f"{n}: {len(cs)} connections" + (": " + ", ".join(cs) if cs else "")))


def _apply_subs(ctx, out, names_of):
    def fn(state):
        lines = []
        for name in names_of(state):
            lines += subscriptions.update(ctx, state, name)
        return lines

    state = change(ctx, out, fn)
    warn_dangling(state, out)


def cmd_sub_add(ctx, args, out):
    if "://" not in args.url:
        raise Fail("that is not a URL")

    def names_of(state):
        base = slug(args.name or "sub") or "sub"
        if not name_ok(base):
            raise Fail(f"'{args.name}' is not a usable name")
        name, i = base, 2
        while name in state.subscriptions:
            name, i = f"{base}-{i}", i + 1
        for s in state.subscriptions.values():
            if s.url == args.url:
                raise Fail("that subscription is already there")
        state.subscriptions[name] = Subscription(args.url, args.user_agent)
        return [name]

    _apply_subs(ctx, out, names_of)


def cmd_sub_update(ctx, args, out):
    def names_of(state):
        if args.name:
            if args.name not in state.subscriptions:
                raise Fail(f"no such subscription: {args.name}")
            return [args.name]
        if not state.subscriptions:
            raise Fail("no subscriptions yet")
        return list(state.subscriptions)

    _apply_subs(ctx, out, names_of)


def cmd_sub_remove(ctx, args, out):
    def fn(state):
        if args.name not in state.subscriptions:
            raise Fail(f"no such subscription: {args.name}")
        mine = [c.name for c in state.from_origin("sub", args.name)]
        if len(mine) == len(state.connections) and mine and ctx.settings.managed:
            raise Fail("that would leave no connections; add another one first")
        del state.subscriptions[args.name]
        gone = state.remove(mine)
        return (unpinned_lines(gone)
                + [f"removed subscription {args.name} and its {len(mine)} connections"])

    warn_dangling(change(ctx, out, fn), out)


# ---------- test ----------

def cmd_test(ctx, args, out):
    need_root(ctx)
    state = load_state(ctx)
    order = numbered(state)
    want = set(resolve(state, args.names)) if args.names else None
    conns = [c for c in order if want is None or c.name in want]
    if not conns:
        raise Fail("nothing to test")
    results = probe.run(ctx, conns, timeout=args.timeout, speed_mb=args.speed, say=out.say)
    with ctx.store.locked():   # the state may have changed while testing; keep those changes
        state = ctx.store.load()
        for c in state.connections:
            if c.name in results:
                c.test = results[c.name]
        ctx.store.save(state)
    number = {c.name: i for i, c in enumerate(numbered(state), 1)}
    tested = [c for c in numbered(state) if c.name in results]
    if out.as_json:
        out.json([dict(c.test.to_dict(), name=c.name, number=number[c.name]) for c in tested])
    else:
        current, _ = in_use(ctx, state)

        def rank(c):
            r = c.test
            if not r.ok:
                return (1, 0, 0, number[c.name])
            return (0, -(r.mbs or 0) if args.speed else 0, r.ms, 0)

        res = max(len(test_text(c.test)) for c in tested)
        width = max(8, min(max(len(c.name) for c in tested), cols() - 7 - res - 2))
        for c in sorted(tested, key=rank):
            mark = out.green("*") if c.name == current else " "
            text = test_text(c.test)
            out.say(f" {mark}{number[c.name]:>3}  {fit(c.name, width):<{width}}  "
                    f"{out.red(text) if not c.test.ok else text}".rstrip())
        ok = sum(c.test.ok for c in tested)
        out.say(f"{ok} of {len(tested)} work, best first. Pick one with: proxyctl use NUMBER "
                "(or use auto)")
    if not any(r.ok for r in results.values()):
        raise Fail("no connection works")


# ---------- update ----------

class NothingNew(Exception):
    """Leaves change() without applying anything."""


def cmd_update_auto(ctx, args, out):
    if args.switch:
        need_root(ctx)
        autoupdate.switch(ctx, args.switch == "on")
        line = autoupdate.sync(ctx)
        if args.switch == "on" and autoupdate.why_off(ctx):
            raise Fail(line)
    else:
        line = autoupdate.describe(ctx)
    if out.as_json:
        out.json({"on": autoupdate.why_off(ctx) is None,
                  "interval": ctx.settings.update.interval, "parts": autoupdate.parts(ctx)})
    out.say(line)


def _scheduled_parts(ctx, out):
    """What a run of the timer updates now."""
    need_root(ctx)
    line = autoupdate.sync(ctx)      # config.toml may have changed since the timer was set up
    if autoupdate.why_off(ctx):
        out.say(line)
        return []
    if ctx.settings.managed and not pipeline.core_running(ctx):
        out.say("the core is not running, so nothing is updated")
        return []
    if not ctx.platform.update_due(ctx.settings.update.interval):
        return []
    return autoupdate.parts(ctx)


def cmd_update(ctx, args, out):
    if args.what == "auto":
        return cmd_update_auto(ctx, args, out)
    if args.switch:
        raise Fail("on and off go with auto: proxyctl update auto on|off")
    if args.scheduled:
        parts = _scheduled_parts(ctx, out)
    else:
        parts = ["core", "geo", "subs"] if args.what == "all" else [args.what]
    failed = []

    def step(label, fn):   # one part failing must not stop the others
        try:
            fn()
        except SAFE_ERRORS as e:
            out.warn(f"{label}: {e}")
            failed.append(label)

    def core():
        if ctx.core.installed():
            _save_after(ctx, out, lambda s: [updates.update_core(ctx, s, force=args.force)])
        elif args.what == "core":
            raise Fail("the core is not installed yet (proxyctl core install)")

    def geo_files(state):
        lines = []
        for name in sorted(state.geo):
            step(f"geo {name}", lambda name=name: lines.extend(
                updates.update_geo(ctx, state, [name], force=args.force)))
        return lines

    def subs(state):
        lines, before = [], len(failed)
        for name in state.subscriptions:
            step(f"sub {name}", lambda name=name: lines.extend(
                subscriptions.update(ctx, state, name)))
        if len(failed) - before == len(state.subscriptions):
            raise NothingNew     # every one failed: nothing to apply
        return lines

    for part in parts:
        if part == "core" and ctx.settings.managed:
            step("core", core)
        elif part == "geo":
            step("geo", lambda: _save_after(ctx, out, geo_files))
        elif part == "subs" and load_state(ctx).subscriptions:
            with contextlib.suppress(NothingNew):
                step("subs", lambda: warn_dangling(change(ctx, out, subs), out))
        elif part == "self":
            need_root(ctx)
            step("self", lambda: out.say(updates.update_self(ctx, force=args.force)))
    if failed:
        raise Fail("not updated: " + ", ".join(failed))
    if args.scheduled and parts:
        ctx.platform.update_done()


# ---------- parser ----------

def register(sp):
    core = add_parser(sp, "core", "the proxy core: list, install, update, rollback",
                      description="Core binaries are kept side by side, so `rollback` goes back "
                      "to the version before. Downloads go through the local proxy when it runs "
                      "and are checked against the published SHA-256.",
                      examples=["proxyctl core install", "proxyctl core install --from "
                                "Xray-linux-64.zip", "proxyctl core update",
                                "proxyctl core rollback"])
    csp = core.add_subparsers(dest="action", metavar="ACTION", required=True)
    add_parser(csp, "list", "installed versions").set_defaults(fn=cmd_core_list)
    p = add_parser(csp, "install", "download and install the latest core, or one from a file",
                   examples=["proxyctl core install --from Xray-linux-64.zip"])
    p.add_argument("--from", dest="from_file", metavar="FILE",
                   help="a release zip or a binary you downloaded yourself")
    p.add_argument("--force", action="store_true", help="install even if already installed")
    p.set_defaults(fn=cmd_core_install)
    p = add_parser(csp, "update", "install the latest release if it is newer",
                   examples=["proxyctl core update --force"])
    p.add_argument("--force", action="store_true", help="reinstall even if it is the latest")
    p.set_defaults(fn=cmd_core_update)
    add_parser(csp, "rollback", "go back to the previous version").set_defaults(
        fn=cmd_core_rollback)

    g = add_parser(sp, "geo", "geo files: list, add, remove, update, search",
                   description="A geo source is a geosite and a geoip file. \"default\" is what "
                   "geosite:NAME and geoip:CC use; another source NAME is used as "
                   "geosite:NAME:CATEGORY. Files from URLs need a published SHA-256.",
                   examples=["proxyctl geo add extra --geosite https://example.com/extra.dat",
                             "proxyctl geo update", "proxyctl geo search google"])
    gsp = g.add_subparsers(dest="action", metavar="ACTION", required=True)
    add_parser(gsp, "list", "geo sources and their files").set_defaults(fn=cmd_geo_list)
    p = add_parser(gsp, "add", "add a geo source, or replace its files",
                   examples=["proxyctl geo add default --geosite URL --geoip URL"])
    p.add_argument("name", metavar="NAME")
    p.add_argument("--geosite", metavar="URL|FILE")
    p.add_argument("--geoip", metavar="URL|FILE")
    p.set_defaults(fn=cmd_geo_add)
    p = add_parser(gsp, "remove", "remove a geo source no route uses")
    p.add_argument("name", metavar="NAME")
    p.set_defaults(fn=cmd_geo_remove)
    p = add_parser(gsp, "update", "download newer files for sources that have URLs")
    p.add_argument("name", nargs="?", metavar="NAME")
    p.add_argument("--force", action="store_true", help="download even if unchanged")
    p.set_defaults(fn=cmd_geo_update)
    p = add_parser(gsp, "search", "geosite categories whose name contains a word",
                   examples=["proxyctl geo search google"])
    p.add_argument("word", metavar="WORD")
    p.set_defaults(fn=cmd_geo_search)

    s = add_parser(sp, "sub", "subscriptions: list, add, update, remove",
                   description="A subscription URL answers with share links, base64 or a JSON "
                   "list of core configs. An update replaces its connections; the same names "
                   "come back, so routes and pins keep working.",
                   examples=["proxyctl sub add https://example.com/sub --name main",
                             "proxyctl sub update", "proxyctl sub remove main"])
    ssp = s.add_subparsers(dest="action", metavar="ACTION", required=True)
    add_parser(ssp, "list", "subscriptions and their connections").set_defaults(fn=cmd_sub_list)
    p = add_parser(ssp, "add", "add a subscription and fetch it")
    p.add_argument("url", metavar="URL")
    p.add_argument("--name", help="name for it (default: sub)")
    p.add_argument("--user-agent", metavar="UA", help="some panels answer by user agent "
                   f"(default: {subscriptions.DEFAULT_USER_AGENT})")
    p.set_defaults(fn=cmd_sub_add)
    p = add_parser(ssp, "update", "fetch one subscription, or all of them")
    p.add_argument("name", nargs="?", metavar="NAME")
    p.set_defaults(fn=cmd_sub_update)
    p = add_parser(ssp, "remove", "remove a subscription and its connections")
    p.add_argument("name", metavar="NAME")
    p.set_defaults(fn=cmd_sub_remove)

    p = add_parser(sp, "test", "try connections through a temporary core, best first",
                   description="Try every connection (or the names and numbers given) through "
                   "a separate, temporary core, so live traffic is not touched. Latency is "
                   "measured in parallel; --speed downloads through each working connection, "
                   "one at a time (mind data caps).",
                   examples=["proxyctl test", "proxyctl test --speed", "proxyctl test de-1 3"])
    p.add_argument("names", nargs="*", metavar="NAME")
    p.add_argument("--timeout", type=float, default=10, metavar="S",
                   help="seconds per try (default: %(default)s)")
    p.add_argument("--speed", nargs="?", type=float, const=10, metavar="MB",
                   help="also download up to MB megabytes (default 10) through each working one")
    p.set_defaults(fn=cmd_test)

    p = add_parser(sp, "update", "update the core, geo files and subscriptions; automatic updates",
                   description="`update` alone does the core, the geo files and the "
                   "subscriptions. `update self` installs proxyctl's own latest release, when it "
                   "was installed from the .deb.\n\nA systemd timer (a launchd job "
                   "on macOS) updates by itself: daily, geo files and subscriptions, unless "
                   "[update] in config.toml says otherwise. `update auto` shows what is on, "
                   "`update auto off` turns it off and `update auto on` on again.",
                   examples=["proxyctl update", "proxyctl update geo", "proxyctl update self",
                             "proxyctl update auto", "proxyctl update auto off"])
    p.add_argument("what", nargs="?", choices=["core", "geo", "subs", "self", "all", "auto"],
                   default="all", help="what to update (default: all, which leaves self out), or "
                   "auto for the automatic updates")
    p.add_argument("switch", nargs="?", choices=["on", "off"],
                   help="with auto: turn the automatic updates on or off")
    p.add_argument("--force", action="store_true", help="reinstall even if unchanged")
    p.add_argument("--scheduled", action="store_true",
                   help="what the timer runs: the parts config.toml says, if the core runs")
    p.set_defaults(fn=cmd_update)
