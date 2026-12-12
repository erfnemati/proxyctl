"""Subscriptions: fetch through the proxy, read share links, base64 or a JSON list of core
configs, and replace the subscription's connections.

An update drops the subscription's connections and adds what it answers now; the same names
come back, so routes and pins that name them keep working. Pins whose connection did not come
back are removed and reported; routes that lose their connection block (fail closed). An answer
with no usable connection changes nothing, so an expired subscription does not empty the list.
"""
import json

from proxyctl import links, net
from proxyctl.model import Connection, Origin, new_name
from proxyctl.sources.coreconfig import ConfigError, outbounds_for

# Old enough that panels answer with plain share links (some look at the user agent).
DEFAULT_USER_AGENT = "v2rayN/6.0"


class SubError(Exception):
    """Safe to print (never contains the URL)."""


def parse_answer(text, state, name, core):
    """Add the connections of a subscription answer to `state`. Returns (added, skipped)."""
    origin = Origin("sub", name)
    text = text.strip()
    if text[:1] and text[:1] in "{[":
        try:
            configs = json.loads(text)
        except ValueError:
            raise SubError(f"subscription {name}: the answer is not valid JSON") from None
        taken, seen = set(state.names()), {c.ident() for c in state.connections}
        added, skipped = [], {}
        for cfg in configs if isinstance(configs, list) else [configs]:
            try:
                obs = outbounds_for(cfg)
            except ConfigError as e:
                skipped[str(e)] = skipped.get(str(e), 0) + 1
                continue
            remark = str(cfg.get("remarks", "")) if isinstance(cfg, dict) else ""
            conn = Connection("x", raw=obs, raw_core=core.kind, remark=remark, origin=origin)
            if conn.ident() in seen:
                skipped["already there"] = skipped.get("already there", 0) + 1
                continue
            seen.add(conn.ident())
            conn.name = new_name(remark, conn.protocol(), taken)
            state.connections.append(conn)
            added.append(conn.name)
        return added, skipped
    found = links.split(text)
    if not found:
        raise SubError(f"subscription {name}: the answer has no share links")
    return links.add_to_state(state, found, origin, core.supports)


def update(ctx, state, name):
    """Fetch one subscription and replace its connections in `state`. Returns lines to print."""
    sub = state.subscriptions[name]
    try:
        body = net.fetch(ctx, sub.url, user_agent=sub.user_agent or DEFAULT_USER_AGENT)
    except net.NetError as e:
        raise SubError(f"subscription {name}: {e}") from None
    mine = [c for c in state.connections if c.origin.kind == "sub" and c.origin.ref == name]
    old_names = {c.name for c in mine}
    state.connections = [c for c in state.connections if c not in mine]
    try:
        added, skipped = parse_answer(body.decode("utf-8", "replace"), state, name, ctx.core)
    except SubError:
        if not mine:
            raise
        added, skipped = [], {}
    lines = [f"skipped {n}: {why}" for why, n in skipped.items()]
    if not added and mine:
        state.connections.extend(mine)
        raise SubError(f"subscription {name}: no usable connections in the answer; kept the "
                       f"{len(mine)} it had")
    gone = old_names - set(added)
    for port, n in sorted(state.pins.items()):
        if n in gone:
            del state.pins[port]
            lines.append(f"unpinned port {port} (its connection {n} is gone)")
    if state.active in gone:
        lines.append(f"active: back to auto ({state.active} is gone)")
        state.active = "auto"
    lines.append(f"subscription {name}: {len(added)} connections"
                 + (f" ({len(gone)} gone)" if gone else ""))
    return lines
