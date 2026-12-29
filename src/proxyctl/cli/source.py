"""source list|import|add|sync|remove: profiles from v2rayN, copied once or mirrored."""
import contextlib
import os
import shlex
import sys

from proxyctl import pipeline
from proxyctl.cli.common import Fail, add_parser, change, fit, load_state, need_root, warn_dangling
from proxyctl.guard.apply import command
from proxyctl.model import GEO_SOURCE_RE, Source, unpinned_lines
from proxyctl.sources import v2rayn


def _types(text):
    types = tuple(t for t in (text or "").replace(" ", "").split(",") if t)
    for t in types:
        if t not in v2rayn.CHAIN_TYPES:
            raise Fail("--include-types takes socks and/or http")
    return types


def _name(text):
    if not GEO_SOURCE_RE.fullmatch(text):
        raise Fail("a source name is lower-case letters, digits, '_' and '-'")
    return text


def _snapshot(ctx, db, selected=False):
    """(snapshot, db path or None) from --db PATH, --db - (stdin) or the default place."""
    try:
        if db == "-":
            data = sys.stdin.buffer.read()
            if selected:
                raise Fail("--selected needs the database's own folder, not --db -")
            with contextlib.closing(v2rayn.open_snapshot(data=data)) as db_:
                return v2rayn.read(db_), None
        path = os.path.abspath(os.path.expanduser(db)) if db else v2rayn.default_db(ctx.paths)
        with contextlib.closing(v2rayn.open_snapshot(path)) as db_:
            return v2rayn.read(db_, v2rayn.selected_id(path)), path
    except v2rayn.SourceError as e:
        raise Fail(str(e)) from None


def cmd_list(ctx, args, out):
    state = load_state(ctx)
    rows = []
    for name, s in state.sources.items():
        n = len(state.from_origin("source", name))
        rows.append({"name": name, "kind": s.kind, "db": s.db, "sync": s.sync,
                     "connections": n, "options": s.options})
    if out.as_json:
        out.json(rows)
        return
    if not rows:
        out.say("no sources; copy v2rayN's profiles with: proxyctl source import v2rayn")
    for r in rows:
        how = "mirrored (sync)" if r["sync"] else "imported once"
        out.say(fit(f"{r['name']}: {r['kind']}, {how}, {r['connections']} connections"
                    + (f", from {r['db']}" if r["db"] else "")))


def cmd_import(ctx, args, out):
    name = _name(args.name)
    snap, path = _snapshot(ctx, args.db, args.selected)

    def fn(state):
        s = state.sources.get(name)
        if s is not None and s.sync:
            raise Fail(f"source {name} is mirrored (sync); use proxyctl source sync {name}")
        try:
            return v2rayn.import_once(state, snap, name, ctx.core.supports, db=path,
                                      only=args.only, include_types=_types(args.include_types),
                                      selected=args.selected, replace=args.replace)
        except v2rayn.SourceError as e:
            raise Fail(str(e)) from None

    warn_dangling(change(ctx, out, fn), out)


def _units(ctx, name, path):
    service, unit = v2rayn.unit_names(name)
    cmd = " ".join(shlex.quote(a) for a in command(ctx.paths))
    stext, ptext = v2rayn.units(cmd, name, path)
    ctx.platform.install_unit(service, stext)
    ctx.platform.install_unit(unit, ptext)
    ctx.platform.service("enable", unit)
    ctx.platform.service("start", unit)
    return unit


def cmd_add(ctx, args, out):
    if not args.sync:
        raise Fail("source add mirrors v2rayN and needs --sync (for a one-time copy: "
                   "proxyctl source import v2rayn)")
    if not ctx.platform.can_mirror:
        raise Fail("mirroring v2rayN is not available on macOS yet; nothing was changed (copy its "
                   "profiles once with: proxyctl source import v2rayn --db PATH)")
    name = _name(args.name)
    snap, path = _snapshot(ctx, args.db)
    types = _types(args.include_types)

    def fn(state):
        if name in state.sources:
            raise Fail(f"there is a source named {name} already (proxyctl source list)")
        state.sources[name] = Source(v2rayn.KIND, path, True, None,
                                     {"only": list(args.only or []), "include_types": list(types)})
        try:
            _changed, lines = v2rayn.sync(state, snap, name, ctx.core.supports,
                                          managed=ctx.settings.managed)
        except v2rayn.SourceError as e:
            raise Fail(str(e)) from None
        return lines

    state = change(ctx, out, fn)
    warn_dangling(state, out)
    if path:
        unit = _units(ctx, name, path)
        out.say(f"{unit} watches the database and syncs when v2rayN changes it")
    else:
        out.say(f"no database file to watch; sync with: proxyctl source sync {name} --db -")


def cmd_sync(ctx, args, out):
    need_root(ctx)
    state = load_state(ctx)
    names = [args.name] if args.name else [n for n, s in state.sources.items() if s.sync]
    if args.name and (args.name not in state.sources or not state.sources[args.name].sync):
        raise Fail(f"no mirrored source named {args.name} (proxyctl source list)")
    if not names:
        raise Fail("no mirrored sources (proxyctl source add v2rayn --sync)")
    if args.db and len(names) > 1:
        raise Fail("--db goes with one source name")
    failed = []
    for name in names:
        db = args.db or state.sources[name].db
        if not db:
            raise Fail(f"source {name} has no database file; use --db PATH or --db -")
        snap, _ = _snapshot(ctx, db)
        if args.dry_run:
            try:
                _c, lines = v2rayn.sync(state.copy(), snap, name, ctx.core.supports,
                                        dry_run=True, managed=ctx.settings.managed)
            except v2rayn.SourceError as e:
                raise Fail(str(e)) from None
            out.say(*lines, "(dry run: nothing changed)")
            continue
        try:
            with ctx.store.locked():
                st = ctx.store.load()
                changed, lines = v2rayn.sync(st, snap, name, ctx.core.supports,
                                             managed=ctx.settings.managed)
                if changed:
                    verdict = pipeline.apply(ctx, st)
                    out.info(verdict)
        except v2rayn.SourceError as e:
            out.warn(str(e))
            failed.append(name)
            continue
        out.say(*lines)
        if changed:
            warn_dangling(st, out)
    if failed:
        raise Fail("not synced: " + ", ".join(failed))


def cmd_remove(ctx, args, out):
    def fn(state):
        if args.name not in state.sources:
            raise Fail(f"no source named {args.name}")
        mine = [c.name for c in state.from_origin("source", args.name)]
        if mine and len(mine) == len(state.connections) and ctx.settings.managed:
            raise Fail("that would leave no connections; add another one first")
        del state.sources[args.name]
        gone = state.remove(mine)
        return (unpinned_lines(gone)
                + [f"removed source {args.name} and its {len(mine)} connections"])

    state = change(ctx, out, fn)
    warn_dangling(state, out)
    for unit in reversed(v2rayn.unit_names(args.name)):
        path = os.path.join(ctx.paths.units, unit)
        if os.path.exists(path):
            ctx.platform.service("disable", unit)
            ctx.platform.service("stop", unit)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)


def register(sp):
    s = add_parser(sp, "source", "profiles from v2rayN: import once, or mirror (sync)",
                   description="Reads v2rayN's database (guiConfigs/guiNDB.db, read only). "
                   "`import` copies the profiles once; v2rayN subscriptions with a URL become "
                   "proxyctl subscriptions. `add --sync` mirrors them: every sync makes this "
                   "source's connections equal to v2rayN's profiles, and a path unit syncs when "
                   "v2rayN changes its database. Connections added any other way are never "
                   "touched. Custom configs, hysteria2, tuic, wireguard, anytls, policy groups "
                   "and chains are skipped; socks and http only with --include-types.",
                   examples=["proxyctl source import v2rayn",
                             "proxyctl source add v2rayn --sync --db ~alice/.local/share/v2rayN/"
                             "guiConfigs/guiNDB.db",
                             "ssh desktop cat ~/.local/share/v2rayN/guiConfigs/guiNDB.db | "
                             "sudo proxyctl source sync v2rayn --db -"])
    ssp = s.add_subparsers(dest="action", metavar="ACTION", required=True)
    add_parser(ssp, "list", "sources and how many connections each has").set_defaults(
        fn=cmd_list)

    def common(p):
        p.add_argument("kind", choices=["v2rayn"], metavar="v2rayn")
        p.add_argument("--db", metavar="PATH|-",
                       help="the database (default: the sudo user's, or the only one under "
                       "/home); '-' reads a copy from stdin")
        p.add_argument("--name", default="v2rayn", help="name of the source (default: "
                       "%(default)s)")
        p.add_argument("--only", nargs="+", metavar="GROUP",
                       help="only these v2rayN groups (subscription names; 'none' for "
                       "profiles in no group)")
        p.add_argument("--include-types", metavar="socks,http",
                       help="also take socks and http profiles")

    p = add_parser(ssp, "import", "copy v2rayN's profiles once",
                   examples=["proxyctl source import v2rayn --selected",
                             "proxyctl source import v2rayn --only main --replace"])
    common(p)
    p.add_argument("--selected", action="store_true", help="only the profile selected in v2rayN")
    p.add_argument("--replace", action="store_true",
                   help="drop the connections of an earlier import of this source first")
    p.set_defaults(fn=cmd_import)
    p = add_parser(ssp, "add", "mirror v2rayN's profiles (needs --sync)",
                   examples=["proxyctl source add v2rayn --sync"])
    common(p)
    p.add_argument("--sync", action="store_true", help="keep mirroring v2rayN (required)")
    p.set_defaults(fn=cmd_add)
    p = add_parser(ssp, "sync", "mirror v2rayN now (all mirrored sources, or one)",
                   examples=["proxyctl source sync", "proxyctl source sync v2rayn --dry-run"])
    p.add_argument("name", nargs="?", metavar="NAME")
    p.add_argument("--db", metavar="PATH|-", help="read this database instead ('-': stdin)")
    p.add_argument("--dry-run", action="store_true", help="say what would change")
    p.set_defaults(fn=cmd_sync)
    p = add_parser(ssp, "remove", "remove a source and its connections")
    p.add_argument("name", metavar="NAME")
    p.set_defaults(fn=cmd_remove)
