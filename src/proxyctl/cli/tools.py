"""tools list|status|on|off and doctor."""
from proxyctl import doctor, tools
from proxyctl.cli.common import Fail, add_parser, load_state, need_root, wrap
from proxyctl.tools.base import OFF, ON, ToolError


def _column(name):
    """A tool's name as the first column."""
    return f"{name:<12}" if len(name) < 12 else name + " "


def _chosen(ctx, args):
    names = [tools.ALIASES.get(n, n) for n in args.tools] or tools.names(ctx.platform.name)
    users = args.user or []
    return [tools.get(ctx, n, users) for n in dict.fromkeys(names)]


def _rows(ctx, args):
    rows = []
    for t in _chosen(ctx, args):
        row = {"name": t.name, "installed": False, "state": None, "detail": "",
               "changes": t.summary}
        try:
            row["installed"] = t.installed()
            state, detail = t.state()
            row["state"], row["detail"] = state, detail or ("" if row["installed"] else
                                                            t.missing())
        except ToolError as e:
            row["detail"] = str(e)
        rows.append(row)
    return rows


def cmd_list(ctx, args, out):
    rows = _rows(ctx, args)
    if out.as_json:
        out.json(rows)
        return
    for r in rows:
        state = r["state"] or "?"
        out.say(f"{_column(r['name'])}{state:<6}" + ("" if r["installed"] else "(not installed) "))
        out.say(wrap(r["changes"], indent="    "))


def cmd_status(ctx, args, out):
    rows = _rows(ctx, args)
    if out.as_json:
        out.json(rows)
        return
    for r in rows:
        state = r["state"] or "?"
        state = out.green(f"{state:<6}") if state == ON else f"{state:<6}"
        detail = r["detail"]
        out.say(f"{_column(r['name'])}{state}{detail}".rstrip())


def _switch(ctx, args, out, on):
    need_root(ctx)
    failed = []
    if on and not ctx.platform.port_open(ctx.settings.proxy.port, ctx.settings.proxy.address):
        out.warn(f"nothing listens on the proxy port {ctx.settings.proxy.port} yet; the tools "
                 "will fail until it runs")
    for t in _chosen(ctx, args):
        try:
            if on and not t.installed():
                out.say(f"{_column(t.name)}skipped: {t.missing()}")
                continue
            if not on and t.state()[0] == OFF and not t.record():
                out.say(f"{_column(t.name)}off")
                continue
            out.say(f"{_column(t.name)}{t.on() if on else t.off()}")
        except (ToolError, OSError) as e:
            why = str(e) if isinstance(e, ToolError) else f"{type(e).__name__}: {e.strerror}"
            out.warn(f"{t.name}: {why}")
            failed.append(t.name)
    if failed:
        raise Fail(("not turned on: " if on else "not turned off: ") + ", ".join(failed))
    if on:
        out.say("new sessions get the proxy; prove it with: proxyctl doctor --tools")
    elif not args.tools and ctx.settings.managed:
        out.say("the core keeps running")


def cmd_on(ctx, args, out):
    _switch(ctx, args, out, True)


def cmd_off(ctx, args, out):
    _switch(ctx, args, out, False)


def cmd_doctor(ctx, args, out):
    need_root(ctx)
    state = load_state(ctx)
    results = doctor.run(ctx, state, tools_only=args.tools, guard_only=args.guard,
                         users=args.user or [])
    failed = sum(r.status == doctor.FAIL for r in results)
    if out.as_json:
        out.json([r.to_dict() for r in results])
    else:
        for r in results:
            head = f"{r.status:<5} {_column(r.part)}"
            text = wrap(head + r.text, subsequent=" " * len(head))
            if r.status == doctor.FAIL:
                text = out.red(text[:5]) + text[5:]
            out.say(text)
        out.say("", f"{failed} check(s) failed" if failed else "all checks passed")
    if failed:
        raise Fail(f"{failed} check(s) failed")


def register(sp):
    t = add_parser(sp, "tools", "point apt, the shell, git, ssh, Docker and Claude Code at the "
                   "proxy, or undo it",
                   description="Each tool gets its own small settings file (or block), named "
                   "after proxyctl, and `off` takes exactly that away again. Tools that are not "
                   "installed are skipped. system-proxy is the proxy in the settings of macOS "
                   "and Windows; apt and docker are for Linux. Claude Code is set per user "
                   "(default: the one behind sudo).",
                   examples=["proxyctl tools on", "proxyctl tools on apt git",
                             "proxyctl tools on claude-code --user alice",
                             "proxyctl tools off"])
    tsp = t.add_subparsers(dest="action", metavar="ACTION", required=True)
    for name, help, fn in (("list", "the tools and what each one changes", cmd_list),
                           ("status", "which tools are on", cmd_status),
                           ("on", "point tools at the proxy (default: all installed)", cmd_on),
                           ("off", "take the proxy settings away again (default: all)",
                            cmd_off)):
        p = add_parser(tsp, name, help, examples=[f"proxyctl tools {name}"])
        p.add_argument("tools", nargs="*", metavar="TOOL", help=", ".join(tools.NAMES))
        p.add_argument("--user", action="append", metavar="NAME",
                       help="whose Claude Code settings (repeatable)")
        p.set_defaults(fn=fn)

    p = add_parser(sp, "doctor", "real requests that prove each part works",
                   description="Check that the core runs and listens on this machine only, "
                   "that requests go through the proxy, that every tool that is on really uses "
                   "it (the core's log must show the request as sent to a proxy), and that "
                   "guard blocks what it should. Exit status 1 when something fails.",
                   examples=["proxyctl doctor", "proxyctl doctor --tools",
                             "proxyctl doctor --guard --json"])
    p.add_argument("--tools", action="store_true", help="only the tools")
    p.add_argument("--guard", action="store_true", help="only guard")
    p.add_argument("--user", action="append", metavar="NAME",
                   help="whose Claude Code settings (repeatable)")
    p.set_defaults(fn=cmd_doctor)
