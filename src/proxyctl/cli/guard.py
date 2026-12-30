"""guard ..., guard kill ..., dns ...: the kill switch and split DNS."""
import argparse
import os
import traceback

from proxyctl import match, pipeline
from proxyctl.cli.common import Fail, add_parser, load_state, need_root, wrap
from proxyctl.guard import apply as gapply
from proxyctl.guard import checks
from proxyctl.guard import env as genv
from proxyctl.guard import plan as gplan
from proxyctl.guard import wrap as gwrap
from proxyctl.model import DnsRule
from proxyctl.store import StoreError


def current_plan(ctx, state=None):
    """(policy, plan) from config.toml, state.json and the machine as it is now."""
    state = state if state is not None else load_state(ctx)
    policy = gplan.inputs_from(ctx.settings, state)
    try:
        return policy, gplan.build(policy, genv.gather(ctx.paths, ctx.platform, policy, state))
    except gplan.PlanError as e:
        raise Fail(str(e)) from None


def _state_or_none(ctx):
    try:
        return load_state(ctx)
    except (StoreError, OSError):
        return None


def _need_config(ctx):
    if getattr(ctx, "config_error", None):
        raise Fail(ctx.config_error)


def _notes(out, notes):
    for n in dict.fromkeys(notes):
        out.say(wrap(f"note: {n}", subsequent="      "))


# ---------- guard ----------

def cmd_render(ctx, args, out):
    _, p = current_plan(ctx)
    files = ctx.platform.guard().render(p, ctx.paths.guard)
    if args.to:
        os.makedirs(args.to, exist_ok=True)
        for name, text in files.items():
            with open(os.path.join(args.to, name), "w", encoding="utf-8") as f:
                f.write(text)
        out.say(f"written to {args.to}: " + " ".join(files))
    else:
        for name, text in files.items():
            print(f"==> {name} <==")
            print(text)
    for n in p.notes:
        out.warn("note: " + n)


def cmd_status(ctx, args, out):
    state = _state_or_none(ctx)
    policy = None
    if not ctx.config_error and state is not None:
        policy = gplan.inputs_from(ctx.settings, state)
    info = gapply.status(ctx, policy)
    if out.as_json:
        out.json(dict(info, config_error=ctx.config_error))
        return
    if info["on"] and info["trial"]:
        t = info["trial"]
        out.say(f"guard: ON, trial: it goes back by itself in {t['seconds_left']} s unless: "
                "proxyctl guard keep")
        if not t["timer"]:
            out.say(out.red("warning: the trial's timer is not running; end the trial with "
                            "proxyctl guard revert or keep"))
    elif info["on"]:
        out.say("guard: ON")
    elif info["boot"] == "on":
        out.say("guard: OFF until the next reboot (proxyctl guard on to turn it on now)")
    else:
        out.say("guard: OFF")
    out.say(f"at boot: {info['boot']}" + ("" if info["kept"] else " (nothing kept yet)"))
    ks = info["kill_switch"]
    if ks == "domains":
        out.say("kill switch: domains (only the kill list is closed to all but the proxy)")
    elif ks == "all":
        out.say("kill switch: all (only the proxy may reach the internet)")
    if info["on"]:
        n = info["kill_set"]
        doh = "" if info["doh"] is None else \
            f", DoH {'running' if info['doh'] else out.red('NOT running')}"
        out.say(f"DNS: {'running' if info['dns'] else out.red('NOT running')}{doh}; kill-set "
                f"addresses so far: {'?' if n is None else n}")
        if info["rules_loaded"] is False:
            out.say(out.red("warning: the firewall does not have guard's rules; load them again "
                            "with: proxyctl guard refresh"))
    if info["settings_changed"]:
        out.say("note: the guard settings in config.toml changed since guard was turned on; "
                "try them with: proxyctl guard try")
    if ctx.config_error:
        out.say(out.red(f"config.toml cannot be read: {ctx.config_error}"))


def _print(out, lines, warnings):
    for line in lines:
        out.say(line)
    _notes(out, warnings)


def cmd_try(ctx, args, out):
    need_root(ctx)
    _need_config(ctx)
    state = load_state(ctx)
    policy = gplan.inputs_from(ctx.settings, state)
    seconds = args.seconds or ctx.settings.guard.trial_seconds
    lines, warnings = gapply.start_trial(ctx, policy, state, seconds)
    _print(out, lines, warnings)
    _run_checks(ctx, out, policy, state)


def cmd_on(ctx, args, out):
    need_root(ctx)
    _need_config(ctx)
    state = load_state(ctx)
    policy = gplan.inputs_from(ctx.settings, state)
    lines, warnings = gapply.turn_on(ctx, policy, state, no_trial=args.no_trial)
    _print(out, lines, warnings)
    if gapply.trial(ctx.paths):
        _run_checks(ctx, out, policy, state)


def cmd_keep(ctx, args, out):
    need_root(ctx)
    out.say(gapply.keep(ctx))


def cmd_off(ctx, args, out):
    need_root(ctx)
    msg, problems = gapply.turn_off(ctx, disable=args.action == "disable")
    out.say(msg)
    for p in problems:
        out.warn(p)
    if problems:
        raise Fail("guard is off, but not everything went back cleanly (see above)")


def cmd_revert(ctx, args, out):
    need_root(ctx)
    try:
        out.say(gapply.revert(ctx, token=args.timer))
    except Exception as e:
        # A revert that fails must still leave the machine reachable.
        if args.verbose:
            traceback.print_exc()
        problems = gapply.deactivate(ctx)
        raise Fail(f"the revert failed ({type(e).__name__}), so guard was turned off"
                   + ("; " + "; ".join(problems) if problems else "")) from None


def cmd_boot(ctx, args, out):
    need_root(ctx)
    try:
        out.say("proxyctl guard: " + gapply.boot(ctx))
    except Exception as e:
        problems = gapply.deactivate(ctx)
        raise Fail(f"guard could not start at boot ({type(e).__name__}); it is off"
                   + ("; " + "; ".join(problems) if problems else "")) from None


def cmd_serve_dns(ctx, args, out):
    system = ctx.platform.guard()
    if not hasattr(system, "serve_dns"):
        raise Fail("guard has no DNS service of its own on this system")
    status = system.serve_dns()
    if status:
        raise Fail("guard's DNS ended")


def cmd_refresh(ctx, args, out):
    need_root(ctx)
    lines, warnings = gapply.refresh(ctx, _state_or_none(ctx))
    _print(out, lines, warnings)


def _run_checks(ctx, out, policy, state):
    a = gapply.applied(ctx.paths)
    if not a:
        return 0
    try:
        p = gplan.build(a["policy"] or policy, genv.gather(ctx.paths, ctx.platform,
                                                         a["policy"] or policy, state))
    except gplan.PlanError as e:
        raise Fail(str(e)) from None
    bad = 0
    for ok, text in checks.run(ctx, a["policy"] or policy, p):
        word = "note " if ok is None else "ok   " if ok else out.red("FAIL ")
        out.say(f"{word} {text}")
        bad += ok is False
    return bad


def cmd_check(ctx, args, out):
    need_root(ctx)
    if not gapply.applied(ctx.paths):
        raise Fail("guard is off")
    state = load_state(ctx)
    bad = _run_checks(ctx, out, gplan.inputs_from(ctx.settings, state), state)
    if bad:
        raise Fail(f"{bad} check(s) failed")


def cmd_setup(ctx, args, out):
    need_root(ctx)
    _need_config(ctx)
    policy, _ = current_plan(ctx)
    for line in ctx.platform.guard().setup(ctx, policy):
        out.say(line)


def cmd_teardown(ctx, args, out):
    need_root(ctx)
    for line in ctx.platform.guard().teardown(ctx):
        out.say(line)


def cmd_wrap(ctx, args, out):
    if not ctx.platform.guard().can_wrap:
        raise Fail("guard wrap is not available on this system: a program cannot be started under "
                   "another group here, so let only the core out")
    need_root(ctx)
    _need_config(ctx)
    for line in gwrap.wrap(ctx, args.user, args.exec):
        out.say(line)


def cmd_unwrap(ctx, args, out):
    need_root(ctx)
    for line in gwrap.unwrap(ctx, args.user):
        out.say(line)


# ---------- changes to the DNS rules and the kill list ----------

def change_rules(ctx, out, fn):
    """Under the state lock: change, apply to guard when it is on (nothing is saved if that
    fails), save. The core config does not depend on these lists."""
    need_root(ctx)
    with ctx.store.locked():
        state = ctx.store.load()
        lines = fn(state) or []
        state = state.copy()
        lines += gapply.apply_rules(ctx, state)
        pipeline.save(ctx, state)
    for line in lines:
        out.say(line)
    return state


def _number(text, count, what):
    if not (text.isdigit() and 1 <= int(text) <= count):
        raise Fail(f"no {what} number {text}")
    return int(text) - 1


def show_kill(state, out):
    if out.as_json:
        out.json([{"number": i, "match": m} for i, m in enumerate(state.kill, 1)])
        return
    if not state.kill:
        out.say("the kill list is empty; add to it with: proxyctl guard kill add MATCH...")
    for i, m in enumerate(state.kill, 1):
        out.say(f"  {i:>2}  {m}")


def cmd_kill_list(ctx, args, out):
    show_kill(load_state(ctx), out)


def cmd_kill_add(ctx, args, out):
    try:
        ms = match.check(args.match, match.KILL)
    except match.BadMatch as e:
        raise Fail(str(e)) from None

    def fn(state):
        new = [m for m in ms if m not in state.kill]
        if not new:
            raise Fail("all of them are on the kill list already")
        state.kill += new
        return [f"added to the kill list: {', '.join(new)}"]

    show_kill(change_rules(ctx, out, fn), out)


def cmd_kill_remove(ctx, args, out):
    def fn(state):
        drop = {_number(k, len(state.kill), "kill entry") for k in args.numbers}
        state.kill = [m for i, m in enumerate(state.kill) if i not in drop]

    show_kill(change_rules(ctx, out, fn), out)


def show_dns(state, out):
    if out.as_json:
        out.json([dict(r.to_dict(), number=i) for i, r in enumerate(state.dns, 1)])
        return
    if not state.dns:
        out.say("no DNS rules; names go where dns.other says (see: proxyctl dns which NAME)")
    for i, r in enumerate(state.dns, 1):
        out.say(wrap(", ".join(r.match) + f" -> {r.via}", indent=f"  {i:>2}  ",
                     subsequent=" " * 6))


def cmd_dns_list(ctx, args, out):
    show_dns(load_state(ctx), out)


def cmd_dns_add(ctx, args, out):
    _need_config(ctx)
    try:
        ms = match.check(args.match, match.DNS)
    except match.BadMatch as e:
        raise Fail(str(e)) from None
    via = args.via
    if via not in ("network", "proxy") and via not in ctx.settings.dns.resolver_names():
        raise Fail(f"--via takes network, proxy or a resolver from config.toml "
                   f"({', '.join(ctx.settings.dns.resolver_names()) or 'none there'})")

    def fn(state):
        taken = {match.dns_key(m): i for i, r in enumerate(state.dns, 1) for m in r.match}
        for m in ms:
            if match.dns_key(m) in taken:
                raise Fail(f"{m}: DNS rule {taken[match.dns_key(m)]} already names it (remove that "
                           "one first)")
        state.dns.append(DnsRule(ms, via))
        kill = {match.parse(k).value for k in state.kill
                if match.parse(k).kind in (match.DOMAIN, match.FULL)}
        lines = []
        for m in ms:
            pm = match.parse(m)
            if pm.kind in (match.DOMAIN, match.FULL) and gplan.under(pm.value, kill):
                lines.append(f"note: {m} is on or under the kill list, which wins")
        return lines

    show_dns(change_rules(ctx, out, fn), out)


def cmd_dns_remove(ctx, args, out):
    def fn(state):
        drop = {_number(k, len(state.dns), "DNS rule") for k in args.numbers}
        state.dns = [r for i, r in enumerate(state.dns) if i not in drop]

    show_dns(change_rules(ctx, out, fn), out)


def cmd_dns_which(ctx, args, out):
    a = gapply.applied(ctx.paths)
    state = load_state(ctx)
    policy = (a or {}).get("policy") or gplan.inputs_from(ctx.settings, state)
    try:
        p = gplan.build(policy, genv.gather(ctx.paths, ctx.platform, policy, state))
    except gplan.PlanError as e:
        raise Fail(str(e)) from None
    entry, ups, why = p.which(args.name)
    where = ", ".join("DoH through the proxy" if u == gplan.DOH else u for u in ups)
    if out.as_json:
        out.json({"name": args.name, "upstreams": ups, "why": why,
                  "kill": bool(entry and entry.kill), "guard_on": bool(a)})
        return
    out.say(f"{args.name}: {where}")
    out.say(f"  because: {why}")
    if not a:
        out.say("  (guard is off: this is what it would do)")


# ---------- parser ----------

def register(sp):
    g = add_parser(sp, "guard", "the kill switch and split DNS",
                   description="Guard keeps traffic on the proxy: the firewall closes the kill "
                   "list to everyone but the proxy (kill_switch = domains) or everything but "
                   "the proxy (all), and a DNS server on this machine splits DNS between the "
                   "network's DNS, named resolvers and DoH through the proxy.\n\n"
                   "Safety: `try` turns guard on with "
                   "a timer that turns it back unless `keep` is run; `on` with settings that "
                   "were never kept is a trial too; `off` works whatever the config says.",
                   examples=["proxyctl guard try 300", "proxyctl guard check",
                             "proxyctl guard keep", "proxyctl guard off"])
    gsp = g.add_subparsers(dest="action", metavar="ACTION", required=True)
    p = add_parser(gsp, "status", "on, off or trial; what is closed; the DNS services")
    p.set_defaults(fn=cmd_status, lenient=True)
    p = add_parser(gsp, "try", "turn guard on for a trial; it goes back by itself unless kept",
                   examples=["proxyctl guard try", "proxyctl guard try 600"])
    p.add_argument("seconds", nargs="?", type=int, metavar="SECONDS",
                   help="how long (default: guard.trial_seconds)")
    p.set_defaults(fn=cmd_try)
    add_parser(gsp, "keep", "end the trial and keep guard on, also after reboots").set_defaults(
        fn=cmd_keep, lenient=True)
    p = add_parser(gsp, "on", "turn guard on (a trial when these settings were never kept)")
    p.add_argument("--no-trial", action="store_true", help="no trial: on and kept at once")
    p.set_defaults(fn=cmd_on)
    add_parser(gsp, "off", "turn guard off until the next reboot; works with a broken config"
               ).set_defaults(fn=cmd_off, lenient=True)
    add_parser(gsp, "disable", "turn guard off, also after reboots").set_defaults(
        fn=cmd_off, lenient=True)
    p = add_parser(gsp, "revert", "end a trial now: back to the kept rules, or off")
    p.add_argument("--timer", metavar="TOKEN", help=argparse.SUPPRESS)
    p.set_defaults(fn=cmd_revert, lenient=True)
    add_parser(gsp, "check", "real requests that prove guard works").set_defaults(fn=cmd_check)
    add_parser(gsp, "refresh", "rebuild the DNS rules for the network as it is now (hooks run "
               "this)").set_defaults(fn=cmd_refresh, lenient=True)
    p = add_parser(gsp, "render", "print the files guard would use, changing nothing",
                   examples=["proxyctl guard render", "proxyctl guard render --to /tmp/guard"])
    p.add_argument("--to", metavar="DIR", help="write them into DIR instead of printing")
    p.set_defaults(fn=cmd_render)
    add_parser(gsp, "boot", "what the boot unit runs: the kept rules, or nothing"
               ).set_defaults(fn=cmd_boot, lenient=True)
    # Only for launchd on macOS; without help= it is listed nowhere.
    p = gsp.add_parser("serve-dns", description="Guard's DNS service on macOS. Not for people.")
    p.set_defaults(fn=cmd_serve_dns, lenient=True)
    add_parser(gsp, "setup", "system hooks: NetworkManager, WireGuard marks, DHCP clients, "
               "the boot unit").set_defaults(fn=cmd_setup)
    add_parser(gsp, "teardown", "remove what setup installed (guard must be off)"
               ).set_defaults(fn=cmd_teardown, lenient=True)

    p = add_parser(gsp, "wrap", "start v2rayN under the allowed group (setup C)",
                   description="Adds the user to guard.allow_groups' first group and makes "
                   "v2rayN start under it, through desktop-entry overrides in the user's own "
                   "folders, so kill_switch = \"all\" lets v2rayN out and nothing else.",
                   examples=["proxyctl guard wrap v2rayn --user alice"])
    p.add_argument("app", choices=["v2rayn"], metavar="v2rayn")
    p.add_argument("--user", required=True, help="the desktop user who runs v2rayN")
    p.add_argument("--exec", metavar="PATH",
                   help="the program to start (default: from v2rayN's desktop entry)")
    p.set_defaults(fn=cmd_wrap)
    p = add_parser(gsp, "unwrap", "undo guard wrap")
    p.add_argument("--user", help="the wrapped user (default: the one wrap recorded)")
    p.set_defaults(fn=cmd_unwrap, lenient=True)

    k = add_parser(gsp, "kill", "the kill list: names and addresses only the proxy may reach",
                   description="Kill-list names are looked up as DoH through the proxy, and "
                   "the addresses handed out are closed to everyone but the proxy. MATCH: "
                   "domain:NAME (a bare name means this), full:NAME, geosite:[SOURCE:]NAME or "
                   "a CIDR. A change applies at once when guard is on.",
                   examples=["proxyctl guard kill add domain:example.org 198.51.100.0/24",
                             "proxyctl guard kill remove 2"])
    ksp = k.add_subparsers(dest="kill_action", metavar="ACTION", required=True)
    add_parser(ksp, "list", "the kill list").set_defaults(fn=cmd_kill_list)
    p = add_parser(ksp, "add", "add names, geosite lists or CIDRs")
    p.add_argument("match", nargs="+", metavar="MATCH")
    p.set_defaults(fn=cmd_kill_add)
    p = add_parser(ksp, "remove", "remove entries by number")
    p.add_argument("numbers", nargs="+", metavar="N")
    p.set_defaults(fn=cmd_kill_remove)

    d = add_parser(sp, "dns", "DNS rules: which DNS answers which names",
                   description="A DNS rule sends names to the network's DNS, to DoH through "
                   "the proxy, or to a resolver named in config.toml (used while its VPN "
                   "connection is up). The most specific name wins, so rules have no order; "
                   "the kill list wins over any rule. MATCH: domain:NAME, full:NAME or "
                   "geosite:[SOURCE:]NAME. A change applies at once when guard is on.",
                   examples=["proxyctl dns add geosite:ir domain:lan --via network",
                             "proxyctl dns add domain:corp.example --via office",
                             "proxyctl dns which www.example.org"])
    dsp = d.add_subparsers(dest="action", metavar="ACTION", required=True)
    add_parser(dsp, "list", "DNS rules").set_defaults(fn=cmd_dns_list)
    p = add_parser(dsp, "add", "add a rule")
    p.add_argument("match", nargs="+", metavar="MATCH")
    p.add_argument("--via", required=True, help="network, proxy or a resolver name")
    p.set_defaults(fn=cmd_dns_add)
    p = add_parser(dsp, "remove", "remove rules by number")
    p.add_argument("numbers", nargs="+", metavar="N")
    p.set_defaults(fn=cmd_dns_remove)
    p = add_parser(dsp, "which", "which DNS answers a name, and why")
    p.add_argument("name", metavar="NAME")
    p.set_defaults(fn=cmd_dns_which)
