"""route list|add|remove|move and pin list|add|remove."""
from proxyctl import match
from proxyctl.cli.common import (
    Fail,
    add_parser,
    change,
    fit,
    load_state,
    pin_text,
    resolve,
    route_text,
    wrap,
)
from proxyctl.model import ROUTE_TARGETS, Route


def show_routes(state, out):
    if out.as_json:
        out.json([dict(r.to_dict(), number=i) for i, r in enumerate(state.routes, 1)])
        return
    if not state.routes:
        out.say("no routes; add one with: proxyctl route add MATCH... --via CONNECTION")
        return
    for i, r in enumerate(state.routes, 1):
        out.say(wrap(route_text(state, r), indent=f"  {i:>2}  ", subsequent=" " * 6))
    out.say("Checked after private addresses: --always routes first, then pinned ports, then "
            "the rest top to bottom; everything else goes through the active connection.")


def _number(text, count, what="route"):
    if not (text.isdigit() and 1 <= int(text) <= count):
        raise Fail(f"no {what} number {text} (see: proxyctl {what} list)")
    return int(text)


def cmd_route_list(ctx, args, out):
    show_routes(load_state(ctx), out)


def cmd_route_add(ctx, args, out):
    try:
        ms = match.check(args.match, match.ROUTE)
    except match.BadMatch as e:
        raise Fail(str(e)) from None

    def fn(state):
        via = args.via if args.via in ROUTE_TARGETS else resolve(state, [args.via])[0]
        r = Route(ms, via, args.always)
        if args.at is not None:
            if not 1 <= args.at <= len(state.routes) + 1:
                raise Fail(f"--at takes 1 to {len(state.routes) + 1}")
            state.routes.insert(args.at - 1, r)
        else:
            state.routes.append(r)

    state = change(ctx, out, fn)
    show_routes(state, out)


def cmd_route_remove(ctx, args, out):
    def fn(state):
        drop = {_number(k, len(state.routes)) - 1 for k in args.numbers}
        state.routes = [r for i, r in enumerate(state.routes) if i not in drop]

    show_routes(change(ctx, out, fn), out)


def cmd_route_move(ctx, args, out):
    def fn(state):
        n = len(state.routes)
        src, dst = _number(args.number, n), _number(args.to, n)
        r = state.routes.pop(src - 1)
        state.routes.insert(dst - 1, r)

    show_routes(change(ctx, out, fn), out)


def show_pins(state, out):
    if out.as_json:
        out.json({str(p): n for p, n in sorted(state.pins.items())})
        return
    if not state.pins:
        out.say("no pinned ports; add one with: proxyctl pin add PORT NAME")
    for p, n in sorted(state.pins.items()):
        out.say(fit(pin_text(state, p, n)))


def cmd_pin_list(ctx, args, out):
    show_pins(load_state(ctx), out)


def cmd_pin_add(ctx, args, out):
    port = args.port
    if not 1024 <= port <= 65535:
        raise Fail("PORT must be a number from 1024 to 65535")
    if port in (ctx.settings.proxy.port, ctx.settings.proxy.api_port):
        raise Fail(f"port {port} is already the core's own; pick another one")

    def fn(state):
        name = resolve(state, [args.name])[0]
        if port not in state.pins and ctx.platform.port_open(port):
            raise Fail(f"something already listens on port {port}")
        state.pins[port] = name

    show_pins(change(ctx, out, fn), out)


def cmd_pin_remove(ctx, args, out):
    def fn(state):
        if state.pins.pop(args.port, None) is None:
            raise Fail(f"port {args.port} is not pinned")
        return [f"port {args.port} is closed"]

    change(ctx, out, fn)


def register(sp):
    route = add_parser(sp, "route", "send sites through a connection, direct, or nowhere",
                       description="Routes send what matches through one connection (by name), "
                       "the fastest one (auto, whatever `use` says), direct, or nowhere (block). "
                       "A named connection has no fallback: if it is removed, the route blocks "
                       "instead of leaking.\n\nMATCH: geosite:NAME, "
                       "geosite:SOURCE:NAME, geoip:CC, domain:NAME (a bare name means this), "
                       "full:NAME, keyword:WORD, regexp:RE or a CIDR.",
                       examples=["proxyctl route add geosite:github domain:example.org "
                                 "--via de-1",
                                 "proxyctl route add domain:example.com 192.0.2.0/24 --via "
                                 "direct --always",
                                 "proxyctl route add geosite:google geosite:github --via auto",
                                 "proxyctl route add 'regexp:.*' 0.0.0.0/0 ::/0 --via direct",
                                 "proxyctl route move 3 1", "proxyctl route remove 2"])
    rsp = route.add_subparsers(dest="action", metavar="ACTION", required=True)
    add_parser(rsp, "list", "routes in the order they are checked").set_defaults(
        fn=cmd_route_list)
    p = add_parser(rsp, "add", "add a route", examples=[
        "proxyctl route add geosite:github --via de-1 --at 1"])
    p.add_argument("match", nargs="+", metavar="MATCH")
    p.add_argument("--via", required=True, help="connection name or number, auto, direct, or "
                   "block")
    p.add_argument("--at", type=int, metavar="N", help="put it at this position (default: last)")
    p.add_argument("--always", action="store_true",
                   help="check it before pinned ports (for example a region's own sites, "
                   "direct)")
    p.set_defaults(fn=cmd_route_add)
    p = add_parser(rsp, "remove", "remove routes by number",
                   examples=["proxyctl route remove 2 3"])
    p.add_argument("numbers", nargs="+", metavar="N")
    p.set_defaults(fn=cmd_route_remove)
    p = add_parser(rsp, "move", "move route N to position M", examples=["proxyctl route move 3 1"])
    p.add_argument("number", metavar="N")
    p.add_argument("to", metavar="M")
    p.set_defaults(fn=cmd_route_move)

    pin = add_parser(sp, "pin", "an extra local port tied to one connection",
                     description="A pinned port is an extra port on 127.0.0.1 that always goes "
                     "through one connection, whatever `use` says. Point only the tool that "
                     "needs a fixed exit at it.",
                     examples=["proxyctl pin add 10810 de-1", "proxyctl pin remove 10810"])
    psp = pin.add_subparsers(dest="action", metavar="ACTION", required=True)
    add_parser(psp, "list", "pinned ports").set_defaults(fn=cmd_pin_list)
    p = add_parser(psp, "add", "pin a port to a connection",
                   examples=["proxyctl pin add 10810 de-1"])
    p.add_argument("port", type=int, metavar="PORT")
    p.add_argument("name", metavar="NAME")
    p.set_defaults(fn=cmd_pin_add)
    p = add_parser(psp, "remove", "close a pinned port", examples=["proxyctl pin remove 10810"])
    p.add_argument("port", type=int, metavar="PORT")
    p.set_defaults(fn=cmd_pin_remove)
