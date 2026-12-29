"""status and apply."""
import time

from proxyctl import autoupdate, pipeline
from proxyctl.cli.common import (
    add_parser,
    auto_now,
    change,
    fit,
    in_use,
    load_state,
    pin_text,
    route_text,
    test_text,
)


def show_active(ctx, state, out, wait=0):
    """Which connection traffic goes through; in auto mode wait up to `wait` seconds for the
    core's first pick."""
    current, how = in_use(ctx, state)
    for _ in range(int(wait)):
        if current:
            break
        time.sleep(1)
        current, how = in_use(ctx, state)
    c = state.get(current) if current else None
    test = test_text(c.test, pad=False) if c and c.test else ""
    tail = f"; last test: {test}" if test else ""
    if state.active_name():
        out.say(fit(f"active: {current} ({how}{tail})"))
        if state.auto_routes():
            pick, how = auto_now(ctx, state)
            out.say(fit(f"auto routes: {pick} ({how})" if pick else f"auto routes: {how}"))
    elif current:
        out.say(fit(f"active: auto -> {current} ({how}{tail})"))
    else:
        out.say(fit(f"active: auto ({how})"))


def header(ctx, state, out):
    """What runs and where traffic goes: core, active connection, pins, routes, last test."""
    s = ctx.settings
    if s.managed:
        if not ctx.core.installed():
            out.say(f"core: {s.core.kind} is not installed (proxyctl core install)")
        else:
            up = pipeline.core_running(ctx)
            ver = ctx.core.linked_version() or "?"
            out.say(f"core: {s.core.kind} {ver} "
                    + ("running" if up else out.red("NOT running"))
                    + f" on {s.proxy.address}:{s.proxy.port}")
    else:
        out.say(f"mode: external (the proxy at {s.proxy.address}:{s.proxy.port} is another "
                "app's)")
    if not state.connections:
        out.say("no connections; add one with: proxyctl add LINK")
        return
    show_active(ctx, state, out)
    for p, n in sorted(state.pins.items()):
        out.say(fit(pin_text(state, p, n)))
    for r in state.routes:
        text = route_text(state, r)
        out.say(fit(f"route: {text}", tail=len(text.split(" -> ")[-1]) + 4))
    tested = max((c.test.at for c in state.connections if c.test and c.test.at), default=None)
    if tested:
        out.say(f"last test: {tested} (proxyctl test)")


def cmd_status(ctx, args, out):
    state = load_state(ctx)
    if out.as_json:
        current, how = in_use(ctx, state)
        out.json({
            "mode": ctx.settings.mode,
            "core": {"kind": ctx.settings.core.kind, "installed": ctx.core.installed(),
                     "version": ctx.core.linked_version(),
                     "running": pipeline.core_running(ctx) if ctx.settings.managed else None},
            "proxy": {"address": ctx.settings.proxy.address, "port": ctx.settings.proxy.port},
            "active": state.active, "in_use": current, "how": how,
            "auto_routes_use": auto_now(ctx, state)[0] if state.auto_routes() else None,
            "connections": len(state.connections),
            "pins": {str(p): n for p, n in sorted(state.pins.items())},
            "routes": [r.to_dict() for r in state.routes],
        })
        return
    header(ctx, state, out)


def cmd_apply(ctx, args, out):
    change(ctx, out, lambda state: ["applied"], force_restart=True)
    out.info(autoupdate.sync(ctx))


def register(sp):
    p = add_parser(sp, "status", "what runs and where traffic goes (no connection list)",
                   examples=["proxyctl status", "proxyctl status --json"])
    p.set_defaults(fn=cmd_status)
    p = add_parser(sp, "apply", "render the core config again from the state and restart the "
                   "core (rolls back if it does not come up)", examples=["proxyctl apply"])
    p.set_defaults(fn=cmd_apply)
